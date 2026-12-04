//! Identification simulée : renvoie l'identité déclarée par
//! [`super::TransportIpcSimule`].

use std::sync::Mutex;

use super::verrou;
use crate::ipc::GenreConnexion;
use crate::{Appelant, Connexion, Erreur, IdentificationAppelant};

/// Identification de l'appelant simulée.
#[derive(Debug, Default)]
pub struct IdentificationSimulee {
    refus: Mutex<Option<String>>,
}

impl IdentificationSimulee {
    /// Constructeur.
    pub fn nouvelle() -> Self {
        Self::default()
    }

    /// Fait échouer les prochaines identifications
    /// ([`Erreur::AppelantNonIdentifiable`]) ; `None` rétablit.
    pub fn definir_refus(&self, raison: Option<String>) {
        *verrou(&self.refus) = raison;
    }
}

impl IdentificationAppelant for IdentificationSimulee {
    fn identifier(&self, connexion: &Connexion) -> Result<Appelant, Erreur> {
        if let Some(raison) = verrou(&self.refus).clone() {
            return Err(Erreur::AppelantNonIdentifiable(raison));
        }
        match &connexion.genre {
            GenreConnexion::Simulee(f) => Ok(f.pair.clone()),
            #[allow(unreachable_patterns)]
            _ => Err(Erreur::AppelantNonIdentifiable(
                "connexion réelle : utiliser IdentificationNative".into(),
            )),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn connexion_reelle_refusee_et_refus_force() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let id = IdentificationSimulee::nouvelle();
        let c = Connexion::depuis_unix(a);
        assert!(matches!(
            id.identifier(&c),
            Err(Erreur::AppelantNonIdentifiable(_))
        ));
        id.definir_refus(Some("test".into()));
        assert!(matches!(
            id.identifier(&c),
            Err(Erreur::AppelantNonIdentifiable(r)) if r == "test"
        ));
    }
}
