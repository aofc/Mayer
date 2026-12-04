//! Signature locale simulée : états de signature déclarés par le test.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use super::verrou;
use crate::{Erreur, EtatSignature, ExigenceSignature, SignatureLocale};

#[derive(Debug)]
struct Etat {
    fichiers: HashMap<PathBuf, EtatSignature>,
    processus_courant: EtatSignature,
}

/// Vérification de signature simulée. Fichier inconnu : non signé.
#[derive(Debug)]
pub struct SignatureLocaleSimulee {
    etat: Mutex<Etat>,
}

impl SignatureLocaleSimulee {
    /// Processus courant et fichiers : non signés.
    pub fn nouvelle() -> Self {
        SignatureLocaleSimulee {
            etat: Mutex::new(Etat {
                fichiers: HashMap::new(),
                processus_courant: EtatSignature::NonSignee,
            }),
        }
    }

    /// Déclare l'état de signature d'un fichier.
    pub fn definir_fichier(&self, chemin: impl Into<PathBuf>, etat: EtatSignature) {
        verrou(&self.etat).fichiers.insert(chemin.into(), etat);
    }

    /// Déclare l'état de signature du processus courant.
    pub fn definir_processus_courant(&self, etat: EtatSignature) {
        verrou(&self.etat).processus_courant = etat;
    }
}

impl Default for SignatureLocaleSimulee {
    fn default() -> Self {
        Self::nouvelle()
    }
}

/// Une signature valide d'un autre signataire est non conforme.
fn confronter(etat: EtatSignature, exigence: &ExigenceSignature) -> EtatSignature {
    match etat {
        EtatSignature::Valide { signataire } if signataire != exigence.signataire => {
            EtatSignature::Invalide {
                raison: format!(
                    "signataire « {signataire} » au lieu de « {} »",
                    exigence.signataire
                ),
            }
        }
        autre => autre,
    }
}

impl SignatureLocale for SignatureLocaleSimulee {
    fn verifier_fichier(
        &self,
        chemin: &Path,
        exigence: &ExigenceSignature,
    ) -> Result<EtatSignature, Erreur> {
        let etat = verrou(&self.etat)
            .fichiers
            .get(chemin)
            .cloned()
            .unwrap_or(EtatSignature::NonSignee);
        Ok(confronter(etat, exigence))
    }

    fn verifier_processus_courant(
        &self,
        exigence: &ExigenceSignature,
    ) -> Result<EtatSignature, Erreur> {
        let etat = verrou(&self.etat).processus_courant.clone();
        Ok(confronter(etat, exigence))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exigence_confrontee() {
        let s = SignatureLocaleSimulee::nouvelle();
        let x = ExigenceSignature {
            signataire: "EQUIPE".into(),
        };
        assert_eq!(
            s.verifier_fichier(Path::new("/a"), &x).unwrap(),
            EtatSignature::NonSignee
        );
        s.definir_fichier(
            "/a",
            EtatSignature::Valide {
                signataire: "EQUIPE".into(),
            },
        );
        assert!(
            s.verifier_fichier(Path::new("/a"), &x)
                .unwrap()
                .est_valide()
        );
        s.definir_processus_courant(EtatSignature::Valide {
            signataire: "AUTRE".into(),
        });
        assert!(matches!(
            s.verifier_processus_courant(&x).unwrap(),
            EtatSignature::Invalide { .. }
        ));
    }
}
