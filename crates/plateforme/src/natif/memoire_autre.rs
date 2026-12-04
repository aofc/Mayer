//! Systèmes ni Unix ni Windows : aucune protection mémoire disponible.

use crate::{Erreur, MesuresVidage, ProtectionMemoire};

const PISTE: &str = "aucune implémentation prévue pour cet OS";

/// Protection mémoire native (indisponible sur cet OS).
#[derive(Debug)]
pub struct ProtectionMemoireNative {
    page: usize,
}

impl ProtectionMemoireNative {
    /// Échoue toujours sur cet OS.
    pub fn nouvelle() -> Result<Self, Erreur> {
        Err(Erreur::non_implemente("ProtectionMemoire", PISTE))
    }
}

impl ProtectionMemoire for ProtectionMemoireNative {
    fn taille_page(&self) -> usize {
        self.page
    }
    fn verrouiller(&self, _: &[u8]) -> Result<(), Erreur> {
        Err(Erreur::non_implemente(
            "ProtectionMemoire::verrouiller",
            PISTE,
        ))
    }
    fn deverrouiller(&self, _: &[u8]) -> Result<(), Erreur> {
        Err(Erreur::non_implemente(
            "ProtectionMemoire::deverrouiller",
            PISTE,
        ))
    }
    fn interdire_vidages(&self) -> Result<MesuresVidage, Erreur> {
        Err(Erreur::non_implemente(
            "ProtectionMemoire::interdire_vidages",
            PISTE,
        ))
    }
}
