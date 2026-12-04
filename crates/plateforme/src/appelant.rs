//! Identité du processus à l'autre bout d'une [`Connexion`] IPC.
//!
//! | OS | Mécanisme prévu |
//! |---|---|
//! | macOS | audit token + SecCode (signature liée au processus, sans course sur le PID) |
//! | Windows | PID client du tube nommé + vérification Authenticode de l'image |
//! | Linux | SO_PEERCRED (+ pidfd) + fs-verity de l'exécutable |

use std::path::PathBuf;

use crate::{Connexion, Erreur, EtatSignature};

/// Identité constatée de l'appelant.
///
/// Les champs absents (`None`) n'ont pas pu être établis par le noyau :
/// une politique d'accès doit les traiter comme non fiables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Appelant {
    /// PID du pair au moment de la connexion.
    pub pid: Option<u32>,
    /// UID effectif (Unix).
    pub uid: Option<u32>,
    /// GID effectif (Unix).
    pub gid: Option<u32>,
    /// Exécutable du pair. Sous Linux, lu via `/proc/<pid>/exe` après coup :
    /// sujet à une course sur la réutilisation du PID, ne pas l'utiliser seul
    /// comme preuve.
    pub executable: Option<PathBuf>,
    /// Signature du pair, si l'implémentation sait la lier atomiquement au
    /// processus (macOS : SecCode depuis l'audit token). Sinon
    /// [`EtatSignature::NonVerifiee`].
    pub signature: EtatSignature,
}

/// Établit l'identité du pair d'une connexion.
pub trait IdentificationAppelant: Send + Sync {
    /// Interroge le noyau sur le pair de `connexion`.
    fn identifier(&self, connexion: &Connexion) -> Result<Appelant, Erreur>;
}
