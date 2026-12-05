//! Le [`Conduit`] : relie une [`Session`] à l'interface.
//!
//! ```text
//!  Session ──recevoir──▶ fil de pompage ──▶ Filtre ──▶ Coalesceur ──▶ File bornée ──▶ interface
//!     ▲                                                                                │
//!     └──── ecrire / redimensionner / fermer ◀── Conduit (fil de l'interface) ◀───────┘
//! ```
//!
//! - Un **fil de pompage** par session (sync, `std` seulement) : il reçoit
//!   de la session, filtre, découpe, et pousse dans la file. Quand la file
//!   est pleine, il attend : c'est la contre-pression.
//! - L'**entrée** ne passe pas par ce fil : frappes, collages et
//!   redimensionnements sont envoyés depuis le fil appelant, directement à
//!   la session. Une sortie bloquée n'empêche donc jamais Ctrl-C.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use filtre_vt::{CollageProtege, Evenement, Filtre, Politique, proteger_collage};

use crate::coalescence::{Coalesceur, Reglages, max_unite_pour};
use crate::erreur::Erreur;
use crate::file::{File, verrouiller};
use crate::message::{FinSession, MessageInterface};
use crate::redimensionnement::LimiteurRedimensionnement;
use crate::session::{EvenementSession, Session, Taille};

/// Attente maximale du fil de pompage sur la session : borne le temps de
/// réaction à l'arrêt du conduit et aux échéances.
const TIC_MAX: Duration = Duration::from_millis(50);
/// Attente minimale (garde contre une boucle active).
const TIC_MIN: Duration = Duration::from_millis(1);

const DEBUT_COLLAGE: &[u8] = b"\x1b[200~";
const FIN_COLLAGE: &[u8] = b"\x1b[201~";

/// État partagé entre le conduit et son fil de pompage.
struct Partage {
    filtre: Mutex<Filtre>,
    redim: Mutex<LimiteurRedimensionnement>,
    collage_crochets: AtomicBool,
    arret: AtomicBool,
}

/// Collage nettoyé par [`filtre_vt::proteger_collage`], prêt à envoyer par
/// [`Conduit::envoyer_collage`]. L'interface consulte
/// [`CollagePrepare::confirmation_conseillee`] et les signalements, et
/// décide d'envoyer ou non.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollagePrepare {
    protege: CollageProtege,
}

impl CollagePrepare {
    /// Texte nettoyé et signalements.
    pub fn protege(&self) -> &CollageProtege {
        &self.protege
    }

    /// `true` si un signalement justifie une confirmation explicite.
    pub fn confirmation_conseillee(&self) -> bool {
        self.protege.confirmation_conseillee()
    }

    /// Octets envoyés au serveur : sauts de ligne (`\r\n`, `\n`) changés en
    /// `\r`, comme le fait un terminal (xterm, xterm.js) ; encadrés de
    /// `ESC[200~ … ESC[201~` si le serveur a activé le mode 2004. Le texte
    /// nettoyé ne contient plus aucun ESC : le cadre ne peut pas être forcé.
    pub fn octets(&self, collage_crochets: bool) -> Vec<u8> {
        let t = self.protege.texte.replace("\r\n", "\r").replace('\n', "\r");
        let mut o = Vec::with_capacity(t.len() + DEBUT_COLLAGE.len() + FIN_COLLAGE.len());
        if collage_crochets {
            o.extend_from_slice(DEBUT_COLLAGE);
        }
        o.extend_from_slice(t.as_bytes());
        if collage_crochets {
            o.extend_from_slice(FIN_COLLAGE);
        }
        o
    }
}

/// Conduit entre une session et l'interface. Le détruire ferme la session
/// et arrête son fil de pompage.
pub struct Conduit {
    session: Arc<dyn Session>,
    file: Arc<File>,
    partage: Arc<Partage>,
    reglages: Reglages,
    pompe: Option<JoinHandle<()>>,
}

impl core::fmt::Debug for Conduit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Conduit")
            .field("reglages", &self.reglages)
            .field("messages_en_file", &self.file.longueur())
            .finish_non_exhaustive()
    }
}

impl Conduit {
    /// Démarre le conduit : crée le filtre avec `politique` et lance le fil
    /// de pompage.
    pub fn demarrer(
        session: Arc<dyn Session>,
        politique: Politique,
        reglages: Reglages,
    ) -> Result<Self, Erreur> {
        reglages.valider()?;
        let coalesceur = Coalesceur::nouveau(&reglages, &politique);
        let file = Arc::new(File::nouvelle(
            reglages.capacite_file_messages,
            reglages.capacite_file_octets,
        ));
        let partage = Arc::new(Partage {
            filtre: Mutex::new(Filtre::new(politique)),
            redim: Mutex::new(LimiteurRedimensionnement::nouveau(
                reglages.intervalle_redimensionnement,
            )),
            collage_crochets: AtomicBool::new(false),
            arret: AtomicBool::new(false),
        });
        let pompe = {
            let (session, file, partage) = (session.clone(), file.clone(), partage.clone());
            std::thread::Builder::new()
                .name("flux-terminal".into())
                .spawn(move || pomper(&*session, &file, &partage, coalesceur))
                .map_err(|e| Erreur::Systeme(e.to_string()))?
        };
        Ok(Self {
            session,
            file,
            partage,
            reglages,
            pompe: Some(pompe),
        })
    }

    /// Prochain message pour l'interface, en attendant au plus `delai`.
    /// `Ok(None)` : rien pendant le délai. `Err(Fermee)` : le dernier
    /// message ([`MessageInterface::Fin`]) a déjà été livré.
    pub fn recevoir(&self, delai: Duration) -> Result<Option<MessageInterface>, Erreur> {
        self.file.recevoir(delai)
    }

    /// Envoie une frappe telle quelle (octets déjà encodés par le terminal
    /// de l'interface : touches, séquences de touches, réponses aux
    /// requêtes autorisées par le filtre).
    pub fn frappe(&self, octets: &[u8]) -> Result<(), Erreur> {
        self.session.ecrire(octets)
    }

    /// Nettoie un collage ([`filtre_vt::proteger_collage`]) sans l'envoyer.
    pub fn preparer_collage(&self, texte: &str) -> Result<CollagePrepare, Erreur> {
        let max = self.reglages.taille_max_collage;
        if texte.len() > max {
            return Err(Erreur::CollageTropGrand {
                taille: texte.len(),
                max,
            });
        }
        Ok(CollagePrepare {
            protege: proteger_collage(texte),
        })
    }

    /// Envoie un collage préparé, encadré si le serveur a activé le mode
    /// collage entre crochets (2004).
    pub fn envoyer_collage(&self, collage: &CollagePrepare) -> Result<(), Erreur> {
        self.session
            .ecrire(&collage.octets(self.mode_collage_crochets()))
    }

    /// `true` si le serveur a activé le mode collage entre crochets, d'après
    /// la sortie filtrée.
    pub fn mode_collage_crochets(&self) -> bool {
        self.partage.collage_crochets.load(Ordering::Acquire)
    }

    /// Demande un redimensionnement. Dédoublonné et limité en fréquence :
    /// envoyé tout de suite, ignoré (taille déjà connue du serveur) ou
    /// différé (la dernière taille différée part à l'échéance, envoyée par
    /// le fil de pompage).
    pub fn redimensionner(&self, taille: Taille) -> Result<(), Erreur> {
        let taille = taille.valider()?;
        let mut r = verrouiller(&self.partage.redim);
        // Verrou tenu pendant l'envoi : l'ordre des tailles envoyées par ce
        // fil et par le fil de pompage est préservé.
        if let Some(t) = r.proposer(taille, Instant::now())
            && let Err(e) = self.session.redimensionner(t)
        {
            r.echec(t);
            return Err(e);
        }
        Ok(())
    }

    /// Suspend ou rétablit les requêtes d'état vers le terminal
    /// ([`filtre_vt::Filtre::suspendre_requetes`]), p. ex. pendant la saisie
    /// d'un mot de passe.
    pub fn suspendre_requetes(&self, actif: bool) {
        verrouiller(&self.partage.filtre).suspendre_requetes(actif);
    }

    /// Reprend l'affichage suspendu sur flux binaire
    /// ([`filtre_vt::Filtre::reprendre_affichage`]).
    pub fn reprendre_affichage(&self) -> Option<Evenement> {
        verrouiller(&self.partage.filtre).reprendre_affichage()
    }

    /// Change la politique du filtre en cours de session.
    pub fn definir_politique(&self, politique: Politique) {
        verrouiller(&self.partage.filtre).definir_politique(politique);
    }

    /// Poids des messages en attente dans la file (diagnostic ; toujours
    /// ≤ capacité + un message).
    pub fn octets_en_file(&self) -> usize {
        self.file.poids()
    }

    /// Ferme la session. La fin arrive ensuite par
    /// [`Conduit::recevoir`] ([`MessageInterface::Fin`]).
    pub fn fermer(&self) -> Result<(), Erreur> {
        self.session.fermer()
    }
}

impl Drop for Conduit {
    fn drop(&mut self) {
        self.partage.arret.store(true, Ordering::Release);
        self.file.partir();
        // Erreur ignorée : la session est peut-être déjà fermée, et il n'y
        // a plus personne à qui la rapporter.
        let _ = self.session.fermer();
        if let Some(p) = self.pompe.take() {
            // Le fil s'arrête au plus tard au bout de `TIC_MAX` (attente
            // sur la session) : la file l'a déjà réveillé s'il attendait.
            let _ = p.join();
        }
    }
}

/// Termine la production de la file quoi qu'il arrive (fin, arrêt, panique
/// du fil de pompage) : l'interface n'attend jamais un message qui ne
/// viendra pas.
struct GardeProduction<'a>(&'a File);

impl Drop for GardeProduction<'_> {
    fn drop(&mut self) {
        self.0.terminer_production();
    }
}

/// Boucle du fil de pompage.
fn pomper(session: &dyn Session, file: &File, partage: &Partage, mut c: Coalesceur) {
    let _garde = GardeProduction(file);
    let arrete = || partage.arret.load(Ordering::Acquire);

    let fin = loop {
        if arrete() {
            return;
        }
        let maintenant = Instant::now();

        // Redimensionnement différé arrivé à échéance.
        let incident = {
            let mut r = verrouiller(&partage.redim);
            match r.echeance(maintenant) {
                Some(t) => session.redimensionner(t).err().inspect(|_| r.echec(t)),
                None => None,
            }
        };
        if let Some(e) = incident
            && file.pousser(MessageInterface::Incident(e)).is_err()
        {
            return;
        }

        // Trames prêtes. `pousser` attend si la file est pleine :
        // contre-pression, on ne lit plus la session.
        while let Some(t) = c.extraire(Instant::now()) {
            if file.pousser(MessageInterface::Trame(t)).is_err() {
                return;
            }
        }

        let maintenant = Instant::now();
        let attente = [
            Some(TIC_MAX),
            c.delai_restant(maintenant),
            verrouiller(&partage.redim).delai_restant(maintenant),
        ]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(TIC_MAX)
        .max(TIC_MIN);

        match session.recevoir(attente) {
            Ok(None) => {}
            Ok(Some(EvenementSession::Donnees(d))) => {
                let (sortie, max_unite) = {
                    let mut f = verrouiller(&partage.filtre);
                    let s = f.traiter(&d);
                    (s, max_unite_pour(f.politique()))
                };
                c.definir_max_unite(max_unite);
                c.ajouter(&sortie.octets, sortie.evenements);
                partage
                    .collage_crochets
                    .store(c.collage_crochets(), Ordering::Release);
            }
            Ok(Some(EvenementSession::Fin { code, signal })) => {
                break FinSession::Terminee { code, signal };
            }
            Ok(Some(EvenementSession::Erreur(e))) | Err(e) => break FinSession::Erreur(e),
        }
    };

    // Fin de flux : tout ce qui reste, puis la fin.
    while let Some(t) = c.vider() {
        if file.pousser(MessageInterface::Trame(t)).is_err() {
            return;
        }
    }
    let _ = file.pousser(MessageInterface::Fin(fin));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collage_cadre_et_sauts_de_ligne() {
        let c = CollagePrepare {
            protege: proteger_collage("a\r\nb\nc\x1b[201~"),
        };
        assert_eq!(c.octets(false), b"a\rb\rc");
        assert_eq!(c.octets(true), b"\x1b[200~a\rb\rc\x1b[201~");
        assert!(c.confirmation_conseillee());
    }
}
