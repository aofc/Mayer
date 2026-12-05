//! Session de bouclage, pour les tests : aucune connexion, un « serveur »
//! piloté par le test ([`ServeurBouclage`]) de l'autre côté.
//!
//! Elle tient le contrat de [`Session`], contre-pression comprise : le
//! tampon serveur → client est borné ([`ReglagesBouclage::capacite`]), et
//! [`ServeurBouclage::envoyer`] attend qu'il se vide, comme un serveur SSH
//! attend la réouverture de la fenêtre du canal. Dans l'autre sens, le
//! tampon client → serveur est borné de même. En mode écho, ce que le
//! client écrit revient dans sa sortie (comme l'écho d'un pty).

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::erreur::Erreur;
use crate::file::verrouiller;
use crate::session::{EvenementSession, Session, Taille};

/// Réglages de la session de bouclage.
#[derive(Clone, Debug)]
pub struct ReglagesBouclage {
    /// Octets au plus en attente dans chaque sens (> 0).
    pub capacite: usize,
    /// Taille maximale d'un paquet livré par [`Session::recevoir`] (> 0).
    pub taille_paquet: usize,
    /// Renvoyer dans la sortie ce que le client écrit.
    pub echo: bool,
}

impl Default for ReglagesBouclage {
    fn default() -> Self {
        Self {
            capacite: 64 * 1024,
            taille_paquet: 32 * 1024,
            echo: false,
        }
    }
}

#[derive(Debug)]
struct Etat {
    capacite: usize,
    taille_paquet: usize,
    echo: bool,
    /// Serveur → client.
    sortie: VecDeque<u8>,
    /// Client → serveur.
    entree: VecDeque<u8>,
    tailles: Vec<Taille>,
    /// Fin en attente de livraison au client.
    fin: Option<EvenementSession>,
    fin_livree: bool,
    fermee_par_client: bool,
    acceptes: u64,
}

impl Etat {
    fn terminee(&self) -> bool {
        self.fin.is_some() || self.fin_livree
    }
}

#[derive(Debug)]
struct Partage {
    etat: Mutex<Etat>,
    changement: Condvar,
}

impl Partage {
    fn attendre<'a>(
        &self,
        e: std::sync::MutexGuard<'a, Etat>,
        delai: Duration,
    ) -> std::sync::MutexGuard<'a, Etat> {
        self.changement
            .wait_timeout(e, delai)
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0
    }

    /// Ajoute `octets` à la file choisie, en attendant la place.
    fn pousser(
        &self,
        octets: &[u8],
        file: fn(&mut Etat) -> &mut VecDeque<u8>,
        compter: bool,
    ) -> Result<(), Erreur> {
        let mut reste = octets;
        let mut e = verrouiller(&self.etat);
        while !reste.is_empty() {
            if e.terminee() {
                return Err(Erreur::Fermee);
            }
            let libre = e.capacite.saturating_sub(file(&mut e).len());
            if libre == 0 {
                e = self.attendre(e, Duration::from_millis(100));
                continue;
            }
            let n = libre.min(reste.len());
            file(&mut e).extend(&reste[..n]);
            if compter {
                e.acceptes += n as u64;
            }
            reste = &reste[n..];
            self.changement.notify_all();
        }
        Ok(())
    }
}

/// Côté client : la [`Session`] passée au conduit.
#[derive(Debug, Clone)]
pub struct SessionBouclage {
    partage: Arc<Partage>,
}

/// Côté serveur, piloté par le test.
#[derive(Debug, Clone)]
pub struct ServeurBouclage {
    partage: Arc<Partage>,
}

/// Crée une paire session / serveur reliés.
pub fn bouclage(reglages: ReglagesBouclage) -> (SessionBouclage, ServeurBouclage) {
    let partage = Arc::new(Partage {
        etat: Mutex::new(Etat {
            capacite: reglages.capacite.max(1),
            taille_paquet: reglages.taille_paquet.max(1),
            echo: reglages.echo,
            sortie: VecDeque::new(),
            entree: VecDeque::new(),
            tailles: Vec::new(),
            fin: None,
            fin_livree: false,
            fermee_par_client: false,
            acceptes: 0,
        }),
        changement: Condvar::new(),
    });
    (
        SessionBouclage {
            partage: partage.clone(),
        },
        ServeurBouclage { partage },
    )
}

impl Session for SessionBouclage {
    fn ecrire(&self, octets: &[u8]) -> Result<(), Erreur> {
        let echo = verrouiller(&self.partage.etat).echo;
        self.partage.pousser(octets, |e| &mut e.entree, false)?;
        if echo {
            self.partage.pousser(octets, |e| &mut e.sortie, false)?;
        }
        Ok(())
    }

    fn redimensionner(&self, taille: Taille) -> Result<(), Erreur> {
        let mut e = verrouiller(&self.partage.etat);
        if e.terminee() {
            return Err(Erreur::Fermee);
        }
        e.tailles.push(taille);
        drop(e);
        self.partage.changement.notify_all();
        Ok(())
    }

    fn fermer(&self) -> Result<(), Erreur> {
        let mut e = verrouiller(&self.partage.etat);
        e.fermee_par_client = true;
        if !e.terminee() {
            e.fin = Some(EvenementSession::Fin {
                code: None,
                signal: None,
            });
        }
        drop(e);
        self.partage.changement.notify_all();
        Ok(())
    }

    fn recevoir(&self, delai: Duration) -> Result<Option<EvenementSession>, Erreur> {
        let echeance = Instant::now().checked_add(delai);
        let mut e = verrouiller(&self.partage.etat);
        loop {
            if !e.sortie.is_empty() {
                let n = e.taille_paquet.min(e.sortie.len());
                let paquet: Vec<u8> = e.sortie.drain(..n).collect();
                drop(e);
                self.partage.changement.notify_all();
                return Ok(Some(EvenementSession::Donnees(paquet)));
            }
            if let Some(fin) = e.fin.take() {
                e.fin_livree = true;
                return Ok(Some(fin));
            }
            if e.fin_livree {
                return Err(Erreur::Fermee);
            }
            let reste = echeance.map_or(Duration::from_secs(3600), |t| {
                t.saturating_duration_since(Instant::now())
            });
            if reste.is_zero() {
                return Ok(None);
            }
            e = self.partage.attendre(e, reste);
        }
    }
}

impl ServeurBouclage {
    /// Envoie des octets au client, en attendant que son tampon (borné) ait
    /// de la place. `Err(Fermee)` si la session est terminée.
    pub fn envoyer(&self, octets: &[u8]) -> Result<(), Erreur> {
        self.partage.pousser(octets, |e| &mut e.sortie, true)
    }

    /// Termine la session normalement (`exit-status`, `exit-signal`).
    pub fn terminer(&self, code: Option<u32>, signal: Option<String>) {
        self.finir(EvenementSession::Fin { code, signal });
    }

    /// Termine la session sur une erreur fatale du moteur.
    pub fn echouer(&self, erreur: Erreur) {
        self.finir(EvenementSession::Erreur(erreur));
    }

    fn finir(&self, ev: EvenementSession) {
        let mut e = verrouiller(&self.partage.etat);
        if !e.terminee() {
            e.fin = Some(ev);
        }
        drop(e);
        self.partage.changement.notify_all();
    }

    /// Retire ce que le client a écrit, en attendant au plus `delai` qu'il y
    /// ait quelque chose.
    pub fn lire_entree(&self, delai: Duration) -> Vec<u8> {
        let echeance = Instant::now() + delai;
        let mut e = verrouiller(&self.partage.etat);
        while e.entree.is_empty() {
            let reste = echeance.saturating_duration_since(Instant::now());
            if reste.is_zero() {
                break;
            }
            e = self.partage.attendre(e, reste);
        }
        let v = e.entree.drain(..).collect();
        drop(e);
        self.partage.changement.notify_all();
        v
    }

    /// Lit l'entrée du client jusqu'à en avoir `n` octets ou jusqu'à
    /// `delai`.
    pub fn lire_entree_au_moins(&self, n: usize, delai: Duration) -> Vec<u8> {
        let echeance = Instant::now() + delai;
        let mut v = Vec::new();
        while v.len() < n {
            let reste = echeance.saturating_duration_since(Instant::now());
            if reste.is_zero() {
                break;
            }
            v.extend(self.lire_entree(reste));
        }
        v
    }

    /// Tailles annoncées par le client, dans l'ordre.
    pub fn tailles(&self) -> Vec<Taille> {
        verrouiller(&self.partage.etat).tailles.clone()
    }

    /// `true` si le client a fermé la session.
    pub fn fermee_par_client(&self) -> bool {
        verrouiller(&self.partage.etat).fermee_par_client
    }

    /// Octets envoyés par le serveur et acceptés par la session (en tampon
    /// ou déjà reçus par le client).
    pub fn octets_acceptes(&self) -> u64 {
        verrouiller(&self.partage.etat).acceptes
    }

    /// Octets serveur → client encore dans le tampon de la session.
    pub fn octets_en_tampon(&self) -> usize {
        verrouiller(&self.partage.etat).sortie.len()
    }
}

#[cfg(test)]
mod tests {
    use std::thread;

    use super::*;

    fn d(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    #[test]
    fn aller_retour_et_fin() {
        let (s, srv) = bouclage(ReglagesBouclage {
            echo: true,
            ..ReglagesBouclage::default()
        });
        s.ecrire(b"ls\r").unwrap();
        assert_eq!(srv.lire_entree(d(100)), b"ls\r");
        assert_eq!(
            s.recevoir(d(100)).unwrap(),
            Some(EvenementSession::Donnees(b"ls\r".to_vec()))
        );
        srv.envoyer(b"x").unwrap();
        srv.terminer(Some(3), None);
        // Les données passent avant la fin.
        assert_eq!(
            s.recevoir(d(100)).unwrap(),
            Some(EvenementSession::Donnees(b"x".to_vec()))
        );
        assert_eq!(
            s.recevoir(d(100)).unwrap(),
            Some(EvenementSession::Fin {
                code: Some(3),
                signal: None
            })
        );
        assert_eq!(s.recevoir(d(1)), Err(Erreur::Fermee));
        assert_eq!(s.ecrire(b"a"), Err(Erreur::Fermee));
    }

    #[test]
    fn tampon_borne_et_paquets_bornes() {
        let (s, srv) = bouclage(ReglagesBouclage {
            capacite: 10,
            taille_paquet: 4,
            echo: false,
        });
        let srv2 = srv.clone();
        let t = thread::spawn(move || srv2.envoyer(&[b'a'; 25]));
        thread::sleep(d(50));
        assert!(!t.is_finished());
        assert_eq!(srv.octets_acceptes(), 10);
        let mut recu = 0;
        while recu < 25 {
            if let Some(EvenementSession::Donnees(p)) = s.recevoir(d(100)).unwrap() {
                assert!(p.len() <= 4);
                recu += p.len();
            }
        }
        t.join().unwrap().unwrap();
    }

    #[test]
    fn fermeture_par_le_client() {
        let (s, srv) = bouclage(ReglagesBouclage::default());
        s.redimensionner(Taille::nouvelle(80, 24)).unwrap();
        s.fermer().unwrap();
        s.fermer().unwrap();
        assert!(srv.fermee_par_client());
        assert_eq!(srv.tailles(), vec![Taille::nouvelle(80, 24)]);
        assert!(matches!(
            s.recevoir(d(10)),
            Ok(Some(EvenementSession::Fin { code: None, .. }))
        ));
        assert_eq!(srv.envoyer(b"x"), Err(Erreur::Fermee));
    }

    #[test]
    fn delai_ecoule() {
        let (s, _srv) = bouclage(ReglagesBouclage::default());
        assert_eq!(s.recevoir(d(5)), Ok(None));
    }
}
