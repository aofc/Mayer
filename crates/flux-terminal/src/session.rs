//! Le trait [`Session`], indépendant du moteur SSH (client OpenSSH encadré,
//! libssh…), et les types qu'il échange.

use std::time::Duration;

use crate::erreur::Erreur;

/// Nombre maximal de colonnes ou de lignes admis par
/// [`crate::Conduit::redimensionner`].
pub const TAILLE_MAX: u16 = 4096;

/// Taille du terminal, en cellules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Taille {
    /// Nombre de colonnes.
    pub colonnes: u16,
    /// Nombre de lignes.
    pub lignes: u16,
}

impl Taille {
    /// Taille donnée en colonnes × lignes.
    pub const fn nouvelle(colonnes: u16, lignes: u16) -> Self {
        Self { colonnes, lignes }
    }

    /// Vérifie que la taille est non nulle et dans les bornes.
    pub fn valider(self) -> Result<Self, Erreur> {
        let ok = |n: u16| (1..=TAILLE_MAX).contains(&n);
        if ok(self.colonnes) && ok(self.lignes) {
            Ok(self)
        } else {
            Err(Erreur::TailleInvalide(self))
        }
    }
}

/// Ce qu'une session livre au conduit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvenementSession {
    /// Octets bruts reçus du serveur (canal de session : stdout et stderr
    /// du pty, déjà mêlés côté serveur). Non filtrés : le conduit les passe
    /// tous par [`filtre_vt::Filtre`].
    Donnees(Vec<u8>),
    /// Fin normale du canal. Dernier événement de la session.
    Fin {
        /// Code de sortie (`exit-status` SSH), s'il est connu.
        code: Option<u32>,
        /// Signal ayant terminé le processus distant (`exit-signal` SSH,
        /// nom sans le préfixe `SIG`), s'il est connu.
        signal: Option<String>,
    },
    /// Erreur fatale du moteur (connexion perdue…). Dernier événement de la
    /// session.
    Erreur(Erreur),
}

/// Une session terminal ouverte par un moteur SSH.
///
/// Contrat (que le conduit suppose et que chaque moteur doit tenir) :
/// - [`Session::recevoir`] n'est appelée que par **un seul fil** (celui du
///   conduit), les autres méthodes par n'importe quel fil, en même temps :
///   une écriture ne doit jamais attendre un `recevoir` en cours (l'entrée,
///   Ctrl-C compris, reste utilisable quand la sortie est bloquée) ;
/// - **contre-pression** : tant que `recevoir` n'est pas appelée, le moteur
///   cesse de lire le réseau au-delà d'un tampon **borné** (fenêtre du canal
///   SSH non réouverte, tube du processus `ssh` non lu) ; il n'accumule
///   jamais une quantité de données arbitraire ;
/// - les paquets de [`EvenementSession::Donnees`] sont bornés (de l'ordre
///   de 32 Kio, taille d'un paquet SSH) ;
/// - après [`EvenementSession::Fin`] ou [`EvenementSession::Erreur`],
///   `recevoir` ne livre plus rien d'autre que `Err(Erreur::Fermee)` ;
/// - une fonctionnalité que le moteur ne sait pas faire renvoie
///   [`Erreur::NonImplemente`], jamais un faux succès.
pub trait Session: Send + Sync {
    /// Envoie des octets au serveur (entrée du pty), dans l'ordre.
    fn ecrire(&self, octets: &[u8]) -> Result<(), Erreur>;

    /// Annonce une nouvelle taille au serveur (`window-change` SSH). Le
    /// conduit dédoublonne et limite déjà la fréquence des appels.
    fn redimensionner(&self, taille: Taille) -> Result<(), Erreur>;

    /// Ferme la session (EOF puis fermeture du canal). La fin arrive
    /// ensuite par [`Session::recevoir`]. Idempotente.
    fn fermer(&self) -> Result<(), Erreur>;

    /// Attend au plus `delai` le prochain événement. `Ok(None)` : délai
    /// écoulé sans rien recevoir.
    fn recevoir(&self, delai: Duration) -> Result<Option<EvenementSession>, Erreur>;
}
