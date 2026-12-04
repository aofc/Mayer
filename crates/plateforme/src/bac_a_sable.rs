//! Bac à sable pour exécuter une commande de construction non fiable.
//!
//! | OS | Mécanisme prévu |
//! |---|---|
//! | macOS | sandbox-exec (profil généré) |
//! | Windows | AppContainer |
//! | Linux | bubblewrap |

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use crate::Erreur;

/// Commande à exécuter. L'environnement n'est PAS hérité : seules les
/// variables de [`CommandeBac::environnement`] sont transmises.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandeBac {
    /// Programme à lancer.
    pub programme: PathBuf,
    /// Arguments.
    pub arguments: Vec<OsString>,
    /// Répertoire de travail (accessible en écriture).
    pub repertoire: PathBuf,
    /// Chemins supplémentaires en lecture seule.
    pub lecture: Vec<PathBuf>,
    /// Chemins supplémentaires en écriture.
    pub ecriture: Vec<PathBuf>,
    /// Accès réseau (faux par défaut).
    pub reseau: bool,
    /// Variables d'environnement transmises.
    pub environnement: Vec<(OsString, OsString)>,
    /// Durée maximale avant arrêt forcé.
    pub delai: Option<Duration>,
}

impl CommandeBac {
    /// Commande sans réseau, sans environnement, sans chemin supplémentaire.
    pub fn nouvelle(programme: impl Into<PathBuf>, repertoire: impl Into<PathBuf>) -> Self {
        CommandeBac {
            programme: programme.into(),
            arguments: Vec::new(),
            repertoire: repertoire.into(),
            lecture: Vec::new(),
            ecriture: Vec::new(),
            reseau: false,
            environnement: Vec::new(),
            delai: None,
        }
    }
}

/// Résultat d'une exécution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResultatBac {
    /// Code de sortie (`None` si tué par un signal ou par le délai).
    pub code: Option<i32>,
    /// Sortie standard.
    pub sortie: Vec<u8>,
    /// Sortie d'erreur.
    pub erreurs: Vec<u8>,
}

/// Bac à sable de construction.
pub trait BacASableBuild: Send + Sync {
    /// Vérifie que le mécanisme est utilisable ici (outil installé,
    /// fonctionnalité du noyau présente…).
    fn verifier_disponibilite(&self) -> Result<(), Erreur>;

    /// Exécute la commande dans le bac à sable et attend sa fin.
    fn executer(&self, commande: &CommandeBac) -> Result<ResultatBac, Erreur>;
}
