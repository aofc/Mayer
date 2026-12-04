//! Vérification locale de signature de code.
//!
//! | OS | Mécanisme prévu |
//! |---|---|
//! | macOS | codesign (`SecStaticCodeCheckValidity` + exigence d'équipe) |
//! | Windows | Authenticode (`WinVerifyTrust` + empreinte de l'éditeur) |
//! | Linux | fs-verity (signature intégrée) ou IMA |

use std::path::Path;

use crate::Erreur;

/// Résultat d'une vérification de signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EtatSignature {
    /// Pas de vérification effectuée (mécanisme indisponible ou non demandé).
    NonVerifiee,
    /// Le code n'est pas signé.
    NonSignee,
    /// Signature valide et conforme à l'exigence.
    Valide {
        /// Signataire constaté (Team ID, empreinte d'éditeur, clé fs-verity).
        signataire: String,
    },
    /// Signature présente mais invalide ou non conforme.
    Invalide {
        /// Raison lisible.
        raison: String,
    },
}

impl EtatSignature {
    /// Vrai seulement pour [`EtatSignature::Valide`].
    pub fn est_valide(&self) -> bool {
        matches!(self, EtatSignature::Valide { .. })
    }
}

/// Signataire attendu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExigenceSignature {
    /// Team ID (macOS), empreinte SHA-256 du certificat éditeur (Windows) ou
    /// identifiant de la clé fs-verity (Linux).
    pub signataire: String,
}

/// Vérification de signature de code sur cet appareil.
pub trait SignatureLocale: Send + Sync {
    /// Vérifie un fichier exécutable contre `exigence`.
    fn verifier_fichier(
        &self,
        chemin: &Path,
        exigence: &ExigenceSignature,
    ) -> Result<EtatSignature, Erreur>;

    /// Vérifie le processus courant (en mémoire, pas seulement son fichier
    /// quand l'OS le permet).
    fn verifier_processus_courant(
        &self,
        exigence: &ExigenceSignature,
    ) -> Result<EtatSignature, Erreur>;
}
