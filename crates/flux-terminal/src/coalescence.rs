//! Découpage de la sortie filtrée en trames pour l'interface, avec
//! coalescence par budget de temps et de taille.
//!
//! Le [`Coalesceur`] est une machine d'état pure : l'heure lui est fournie
//! (`maintenant`), ce qui rend son comportement testable sans horloge.
//!
//! Règles :
//! - une trame ne se termine qu'à une **frontière sûre** (ni caractère UTF-8
//!   ni séquence d'échappement coupés), voir [`crate::frontiere`] ;
//! - **taille** : une trame fait au plus [`Reglages::taille_trame`] octets,
//!   sauf si une seule séquence est plus longue (image sixel autorisée) :
//!   elle part alors seule, entière ;
//! - **temps** (« front montant ») : si aucune trame n'est partie depuis
//!   [`Reglages::delai_coalescence`], les octets partent tout de suite (écho
//!   d'une frappe sans latence ajoutée) ; sinon ils attendent la fin du
//!   délai, ce qui borne la cadence à une trame par délai hors trames
//!   pleines ;
//! - une trame part aussi dès que [`Reglages::max_evenements_trame`]
//!   événements du filtre attendent ;
//! - **garde-fou** : une séquence inachevée plus longue que
//!   [`Coalesceur::max_unite`] (impossible avec le filtre actuel, dont les
//!   séquences émises sont bornées) est livrée coupée, avec
//!   [`Trame::sequence_coupee`] = `true`, plutôt que de faire croître la
//!   mémoire.

use std::time::{Duration, Instant};

use filtre_vt::{CAPACITE_OSC, Evenement, Politique};

use crate::erreur::Erreur;
use crate::frontiere::Frontiere;

/// Réglages du conduit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reglages {
    /// Taille visée d'une trame, en octets (> 0). Défaut : 32 Kio.
    pub taille_trame: usize,
    /// Délai de coalescence (cadence maximale des trames partielles).
    /// Défaut : 8 ms (≈ 120 trames par seconde).
    pub delai_coalescence: Duration,
    /// Nombre d'événements du filtre au-delà duquel une trame part sans
    /// attendre (> 0). Défaut : 256.
    pub max_evenements_trame: usize,
    /// Capacité de la file vers l'interface, en messages (> 0). Défaut : 16.
    pub capacite_file_messages: usize,
    /// Capacité de la file vers l'interface, en octets (poids estimé, > 0).
    /// Défaut : 512 Kio.
    pub capacite_file_octets: usize,
    /// Intervalle minimal entre deux redimensionnements envoyés au serveur.
    /// Défaut : 50 ms.
    pub intervalle_redimensionnement: Duration,
    /// Taille maximale d'un collage, en octets (> 0). Défaut : 1 Mio.
    pub taille_max_collage: usize,
}

impl Default for Reglages {
    fn default() -> Self {
        Self {
            taille_trame: 32 * 1024,
            delai_coalescence: Duration::from_millis(8),
            max_evenements_trame: 256,
            capacite_file_messages: 16,
            capacite_file_octets: 512 * 1024,
            intervalle_redimensionnement: Duration::from_millis(50),
            taille_max_collage: 1024 * 1024,
        }
    }
}

impl Reglages {
    /// Vérifie qu'aucune borne n'est nulle.
    pub fn valider(&self) -> Result<(), Erreur> {
        let nuls: [(usize, &'static str); 5] = [
            (self.taille_trame, "taille_trame nulle"),
            (self.max_evenements_trame, "max_evenements_trame nul"),
            (self.capacite_file_messages, "capacite_file_messages nulle"),
            (self.capacite_file_octets, "capacite_file_octets nulle"),
            (self.taille_max_collage, "taille_max_collage nulle"),
        ];
        for (v, quoi) in nuls {
            if v == 0 {
                return Err(Erreur::ReglagesInvalides(quoi));
            }
        }
        Ok(())
    }
}

/// Une trame destinée à l'interface.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Trame {
    /// Octets sûrs à rendre (sortie du filtre). UTF-8 valide, et, sauf si
    /// [`Trame::sequence_coupee`], ne se terminant jamais au milieu d'un
    /// caractère ou d'une séquence.
    pub octets: Vec<u8>,
    /// Événements du filtre (blocages, titre ignoré, dossier courant…)
    /// produits depuis la trame précédente. Leur champ `position` (dans le
    /// flux reçu) permet de les situer.
    pub evenements: Vec<Evenement>,
    /// `true` si la trame se termine au milieu d'une séquence : garde-fou de
    /// mémoire déclenché, ou fin de flux sur une séquence inachevée.
    pub sequence_coupee: bool,
}

impl Trame {
    /// Les octets sous forme de texte (toujours de l'UTF-8 valide en sortie
    /// du filtre ; l'erreur ne survient qu'en cas de défaut du filtre).
    pub fn texte(&self) -> Result<&str, core::str::Utf8Error> {
        core::str::from_utf8(&self.octets)
    }

    /// Poids estimé, pour la borne en octets de la file.
    pub(crate) fn poids(&self) -> usize {
        self.octets.len() + self.evenements.len() * POIDS_EVENEMENT
    }
}

/// Poids forfaitaire d'un événement (structure, aperçu borné des octets
/// bloqués, textes bornés par le filtre).
pub(crate) const POIDS_EVENEMENT: usize = 128;

/// Marge ajoutée à la plus longue séquence que le filtre peut émettre.
const MARGE_UNITE: usize = 1024;

/// Plus longue séquence que le filtre peut émettre d'un seul tenant avec
/// cette politique, majorée : image sixel (données ≤ `taille_max_sixel`) ou
/// OSC (≤ [`CAPACITE_OSC`]), plus l'en-tête.
pub fn max_unite_pour(politique: &Politique) -> usize {
    politique
        .taille_max_sixel
        .max(CAPACITE_OSC)
        .saturating_add(MARGE_UNITE)
}

/// Découpeur-coalesceur de la sortie filtrée.
#[derive(Debug)]
pub struct Coalesceur {
    taille_trame: usize,
    delai: Duration,
    max_evenements: usize,
    max_unite: usize,
    /// Octets en attente ; `tampon[..complet]` se termine à une frontière.
    tampon: Vec<u8>,
    complet: usize,
    /// Automate positionné à la fin de `tampon`.
    frontiere: Frontiere,
    evenements: Vec<Evenement>,
    derniere_emission: Option<Instant>,
}

impl Coalesceur {
    /// Coalesceur réglé par `reglages`, avec la borne de séquence de la
    /// politique du filtre ([`max_unite_pour`]).
    pub fn nouveau(reglages: &Reglages, politique: &Politique) -> Self {
        Self {
            taille_trame: reglages.taille_trame.max(1),
            delai: reglages.delai_coalescence,
            max_evenements: reglages.max_evenements_trame.max(1),
            max_unite: max_unite_pour(politique),
            tampon: Vec::new(),
            complet: 0,
            frontiere: Frontiere::default(),
            evenements: Vec::new(),
            derniere_emission: None,
        }
    }

    /// Borne du garde-fou : longueur maximale d'une séquence inachevée
    /// conservée.
    pub fn max_unite(&self) -> usize {
        self.max_unite
    }

    /// Change la borne (changement de politique du filtre).
    pub fn definir_max_unite(&mut self, max: usize) {
        self.max_unite = max.max(1);
    }

    /// Octets en attente (complets ou non).
    pub fn octets_en_attente(&self) -> usize {
        self.tampon.len()
    }

    /// Mode collage entre crochets demandé par le serveur, d'après la sortie
    /// filtrée vue jusqu'ici.
    pub fn collage_crochets(&self) -> bool {
        self.frontiere.collage_crochets()
    }

    /// Ajoute la sortie d'un appel au filtre.
    pub fn ajouter(&mut self, octets: &[u8], evenements: Vec<Evenement>) {
        self.evenements.extend(evenements);
        self.tampon.reserve(octets.len());
        for &b in octets {
            self.tampon.push(b);
            if self.frontiere.avancer(b) {
                self.complet = self.tampon.len();
            }
        }
    }

    fn incomplet(&self) -> usize {
        self.tampon.len() - self.complet
    }

    fn rien_de_complet(&self) -> bool {
        self.complet == 0 && self.evenements.is_empty()
    }

    fn plein(&self) -> bool {
        self.complet >= self.taille_trame || self.evenements.len() >= self.max_evenements
    }

    /// Délai avant que [`Coalesceur::extraire`] ait quelque chose à livrer :
    /// `None` s'il n'y a rien de livrable (rien, ou seulement une séquence
    /// inachevée), `Some(ZERO)` si une trame est prête.
    pub fn delai_restant(&self, maintenant: Instant) -> Option<Duration> {
        if self.incomplet() > self.max_unite {
            return Some(Duration::ZERO);
        }
        if self.rien_de_complet() {
            return None;
        }
        if self.plein() {
            return Some(Duration::ZERO);
        }
        Some(match self.derniere_emission {
            None => Duration::ZERO,
            Some(t) => (t + self.delai).saturating_duration_since(maintenant),
        })
    }

    /// Livre la prochaine trame prête, ou `None`. À appeler en boucle
    /// jusqu'à `None`.
    pub fn extraire(&mut self, maintenant: Instant) -> Option<Trame> {
        if self.delai_restant(maintenant)? > Duration::ZERO {
            return None;
        }
        let trame = if self.incomplet() > self.max_unite {
            self.couper_tout()
        } else {
            self.couper_a_frontiere()
        };
        self.derniere_emission = Some(maintenant);
        Some(trame)
    }

    /// Fin de flux : livre tout ce qui reste, sans tenir compte du temps,
    /// une trame par appel. La dernière peut se terminer sur une séquence
    /// inachevée (envoyée telle quelle, marquée
    /// [`Trame::sequence_coupee`]).
    pub fn vider(&mut self) -> Option<Trame> {
        if !self.rien_de_complet() {
            Some(self.couper_a_frontiere())
        } else if !self.tampon.is_empty() {
            Some(self.couper_tout())
        } else {
            None
        }
    }

    /// Garde-fou : tout le tampon part, séquence coupée comprise. L'automate
    /// garde son état (la suite de la séquence suivra).
    fn couper_tout(&mut self) -> Trame {
        self.complet = 0;
        Trame {
            octets: core::mem::take(&mut self.tampon),
            evenements: core::mem::take(&mut self.evenements),
            sequence_coupee: true,
        }
    }

    /// Coupe à la dernière frontière ≤ `taille_trame`, ou, si la première
    /// unité est plus longue, juste après elle.
    fn couper_a_frontiere(&mut self) -> Trame {
        let coupe = if self.complet <= self.taille_trame {
            self.complet
        } else {
            // Le tampon commence toujours à une frontière : on rejoue
            // l'automate depuis l'état « sol ». Coût proportionnel aux
            // octets livrés.
            let mut f = Frontiere::default();
            let mut derniere = 0;
            let mut premiere_apres = None;
            for (i, &b) in self.tampon[..self.complet].iter().enumerate() {
                if f.avancer(b) {
                    if i < self.taille_trame {
                        derniere = i + 1;
                    } else {
                        premiere_apres = Some(i + 1);
                        break;
                    }
                }
            }
            if derniere > 0 {
                derniere
            } else {
                premiere_apres.unwrap_or(self.complet)
            }
        };
        let octets: Vec<u8> = self.tampon.drain(..coupe).collect();
        self.complet -= coupe;
        Trame {
            octets,
            evenements: core::mem::take(&mut self.evenements),
            sequence_coupee: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reglages(taille: usize, delai_ms: u64) -> Reglages {
        Reglages {
            taille_trame: taille,
            delai_coalescence: Duration::from_millis(delai_ms),
            ..Reglages::default()
        }
    }

    fn coalesceur(taille: usize, delai_ms: u64) -> Coalesceur {
        Coalesceur::nouveau(&reglages(taille, delai_ms), &Politique::strict())
    }

    fn tout(c: &mut Coalesceur, t: Instant) -> Vec<Trame> {
        std::iter::from_fn(|| c.extraire(t)).collect()
    }

    #[test]
    fn front_montant_puis_coalescence() {
        let t0 = Instant::now();
        let mut c = coalesceur(1024, 8);
        c.ajouter(b"a", vec![]);
        // Rien n'est parti depuis longtemps : livraison immédiate.
        assert_eq!(c.extraire(t0).unwrap().octets, b"a");
        c.ajouter(b"b", vec![]);
        c.ajouter(b"c", vec![]);
        assert_eq!(c.delai_restant(t0), Some(Duration::from_millis(8)));
        assert!(c.extraire(t0 + Duration::from_millis(7)).is_none());
        let tr = c.extraire(t0 + Duration::from_millis(8)).unwrap();
        assert_eq!(tr.octets, b"bc");
        assert!(c.extraire(t0 + Duration::from_secs(1)).is_none());
        assert_eq!(c.delai_restant(t0), None);
    }

    #[test]
    fn taille_pleine_part_sans_attendre() {
        let t0 = Instant::now();
        let mut c = coalesceur(4, 1000);
        c.ajouter(b"x", vec![]);
        c.extraire(t0).unwrap();
        c.ajouter(b"0123456789", vec![]);
        let trames = tout(&mut c, t0);
        assert_eq!(trames.len(), 2);
        assert_eq!(trames[0].octets, b"0123");
        assert_eq!(trames[1].octets, b"4567");
        // Le reste (< taille) attend le délai.
        assert_eq!(c.octets_en_attente(), 2);
    }

    #[test]
    fn jamais_de_caractere_coupe() {
        let t0 = Instant::now();
        let mut c = coalesceur(5, 0);
        c.ajouter("ééé€".as_bytes(), vec![]);
        let trames = tout(&mut c, t0);
        for tr in &trames {
            assert!(tr.texte().is_ok());
            assert!(tr.octets.len() <= 5);
        }
        let tout: Vec<u8> = trames.iter().flat_map(|t| t.octets.clone()).collect();
        assert_eq!(tout, "ééé€".as_bytes());
    }

    #[test]
    fn sequence_plus_longue_que_la_trame_part_seule() {
        let t0 = Instant::now();
        let mut c = coalesceur(4, 0);
        c.ajouter(b"ab\x1b[38;2;10;20;30mcd", vec![]);
        let trames = tout(&mut c, t0);
        let o: Vec<&[u8]> = trames.iter().map(|t| t.octets.as_slice()).collect();
        assert_eq!(o, vec![&b"ab"[..], b"\x1b[38;2;10;20;30m", b"cd"]);
    }

    #[test]
    fn sequence_inachevee_retenue() {
        let t0 = Instant::now();
        let mut c = coalesceur(1024, 0);
        c.ajouter(b"ok\x1bPq#0~~", vec![]);
        assert_eq!(c.extraire(t0).unwrap().octets, b"ok");
        assert!(c.extraire(t0).is_none());
        assert_eq!(c.delai_restant(t0), None);
        c.ajouter(b"~\x1b\\fin", vec![]);
        assert_eq!(c.extraire(t0).unwrap().octets, b"\x1bPq#0~~~\x1b\\fin");
    }

    #[test]
    fn garde_fou_coupe_et_signale() {
        let t0 = Instant::now();
        let mut c = coalesceur(16, 1000);
        c.definir_max_unite(8);
        c.ajouter(b"\x1bPq", vec![]);
        assert!(c.extraire(t0).is_none());
        c.ajouter(b"0123456789", vec![]);
        let tr = c.extraire(t0).unwrap();
        assert!(tr.sequence_coupee);
        assert_eq!(tr.octets, b"\x1bPq0123456789");
        // La suite de la séquence reste reconnue comme telle.
        c.ajouter(b"\x1b\\z", vec![]);
        let tr = c.vider().unwrap();
        assert_eq!(tr.octets, b"\x1b\\z");
        assert!(!tr.sequence_coupee);
    }

    #[test]
    fn evenements_seuls_et_plafond() {
        let t0 = Instant::now();
        let mut c = Coalesceur::nouveau(
            &Reglages {
                max_evenements_trame: 2,
                delai_coalescence: Duration::from_secs(1),
                ..Reglages::default()
            },
            &Politique::strict(),
        );
        let ev = filtre_vt::Filtre::default()
            .traiter(b"\x1b]2;a\x07\x1b]2;b\x07")
            .evenements;
        assert_eq!(ev.len(), 2);
        c.ajouter(b"", vec![ev[0].clone()]);
        // Événement seul, premier envoi : livré tout de suite.
        assert_eq!(c.extraire(t0).unwrap().evenements.len(), 1);
        c.ajouter(b"", vec![ev[0].clone()]);
        assert!(c.extraire(t0).is_none());
        c.ajouter(b"", vec![ev[1].clone()]);
        // Plafond atteint : part sans attendre le délai.
        assert_eq!(c.extraire(t0).unwrap().evenements.len(), 2);
    }

    #[test]
    fn vider_livre_tout() {
        let mut c = coalesceur(2, 1000);
        c.ajouter(b"abcde\x1b[3", vec![]);
        let mut v = Vec::new();
        while let Some(t) = c.vider() {
            v.push(t);
        }
        assert_eq!(v.len(), 4);
        assert_eq!(v[2].octets, b"e");
        assert!(v[3].sequence_coupee);
        assert_eq!(v[3].octets, b"\x1b[3");
        assert_eq!(c.octets_en_attente(), 0);
    }

    #[test]
    fn reglages_nuls_refuses() {
        assert!(Reglages::default().valider().is_ok());
        let r = Reglages {
            taille_trame: 0,
            ..Reglages::default()
        };
        assert!(matches!(r.valider(), Err(Erreur::ReglagesInvalides(_))));
    }
}
