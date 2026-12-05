//! Identité de l'appelant sur les OS sans implémentation dédiée : non
//! implémenté. Linux : `linux/appelant.rs` ; macOS : `appelant_macos.rs` ;
//! Windows : `appelant_windows.rs`.

// getsockopt/getpeereid n'ont pas d'équivalent stable dans std.
#![allow(unsafe_code)]

use crate::ipc::GenreConnexion;
use crate::{Appelant, Connexion, Erreur, IdentificationAppelant};

/// Identification native du pair d'une connexion IPC.
#[derive(Debug, Default)]
pub struct IdentificationNative;

impl IdentificationNative {
    /// Constructeur.
    pub fn nouvelle() -> Self {
        IdentificationNative
    }
}

impl IdentificationAppelant for IdentificationNative {
    fn identifier(&self, connexion: &Connexion) -> Result<Appelant, Erreur> {
        match &connexion.genre {
            #[cfg(unix)]
            GenreConnexion::Unix(flux) => identifier_unix(flux),
            #[cfg(windows)]
            GenreConnexion::TubeNomme(_) => Err(Erreur::non_implemente(
                "IdentificationAppelant::identifier",
                "GetNamedPipeClientProcessId + vérification Authenticode de l'image",
            )),
            #[cfg(any(test, feature = "simulation"))]
            GenreConnexion::Simulee(_) => Err(Erreur::AppelantNonIdentifiable(
                "connexion simulée : utiliser IdentificationSimulee".into(),
            )),
        }
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn identifier_unix(_: &std::os::unix::net::UnixStream) -> Result<Appelant, Erreur> {
    Err(Erreur::non_implemente(
        "IdentificationAppelant::identifier",
        "getpeereid / LOCAL_PEERCRED",
    ))
}
