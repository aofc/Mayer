//! Isolation du processus coffre.
//!
//! | OS | Mécanisme prévu |
//! |---|---|
//! | macOS | sandbox (profil) + hardened runtime (signature) |
//! | Windows | AppContainer + jeton restreint + Job Object (au lancement) |
//! | Linux | seccomp + Landlock + espaces de noms |

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Child;

use crate::Erreur;

/// Ce que le processus isolé a le droit de faire. Tout ce qui n'est pas
/// listé est interdit ; [`ProfilIsolation::default`] interdit tout.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfilIsolation {
    /// Chemins (fichiers ou répertoires) accessibles en lecture.
    pub lecture: Vec<PathBuf>,
    /// Chemins accessibles en lecture et écriture.
    pub ecriture: Vec<PathBuf>,
    /// Points IPC (sockets) que le processus peut créer ou joindre.
    pub points_ipc: Vec<PathBuf>,
    /// Accès réseau autorisé.
    pub reseau: bool,
    /// Création de processus autorisée.
    pub creation_processus: bool,
}

/// Mesure d'isolation effectivement appliquée.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Mesure {
    /// Profil de bac à sable macOS.
    BacASableMacos,
    /// Hardened runtime macOS (vérifié, pas appliqué : dépend de la signature).
    RuntimeRenforce,
    /// AppContainer Windows.
    AppContainer,
    /// Jeton restreint Windows.
    JetonRestreint,
    /// Job Object Windows (pas de processus enfant, limites).
    JobObject,
    /// Filtre d'appels système seccomp (Linux).
    Seccomp,
    /// Restriction du système de fichiers Landlock (Linux).
    Landlock,
    /// Espaces de noms Linux (réseau, montage, PID…).
    EspacesDeNoms,
    /// Mesure simulée (tests) : aucune protection réelle.
    Simulee,
}

/// Mesures disponibles sur cet appareil.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapacitesIsolation {
    /// Mesures que l'implémentation sait appliquer ici.
    pub disponibles: Vec<Mesure>,
}

/// Mesures appliquées par une opération d'isolation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RapportIsolation {
    /// Mesures effectivement en place.
    pub mesures: Vec<Mesure>,
}

/// Processus lancé sous isolation.
#[derive(Debug)]
pub struct ProcessusIsole {
    pid: u32,
    rapport: RapportIsolation,
    genre: GenreProcessus,
}

#[derive(Debug)]
enum GenreProcessus {
    Reel(Child),
    #[cfg(any(test, feature = "simulation"))]
    Simule {
        code: Option<i32>,
    },
}

impl ProcessusIsole {
    /// Enveloppe un processus réel déjà isolé (pour les implémentations de
    /// [`Isolation`]).
    pub fn depuis_enfant(enfant: Child, rapport: RapportIsolation) -> Self {
        ProcessusIsole {
            pid: enfant.id(),
            rapport,
            genre: GenreProcessus::Reel(enfant),
        }
    }

    #[cfg(any(test, feature = "simulation"))]
    pub(crate) fn simule(pid: u32, rapport: RapportIsolation, code: Option<i32>) -> Self {
        ProcessusIsole {
            pid,
            rapport,
            genre: GenreProcessus::Simule { code },
        }
    }

    /// Identifiant du processus.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Mesures appliquées au lancement.
    pub fn rapport(&self) -> &RapportIsolation {
        &self.rapport
    }

    /// Attend la fin et renvoie le code de sortie (`None` si tué par un signal).
    pub fn attendre(&mut self) -> Result<Option<i32>, Erreur> {
        match &mut self.genre {
            GenreProcessus::Reel(e) => Ok(e.wait()?.code()),
            #[cfg(any(test, feature = "simulation"))]
            GenreProcessus::Simule { code } => Ok(*code),
        }
    }

    /// Termine le processus.
    pub fn tuer(&mut self) -> Result<(), Erreur> {
        match &mut self.genre {
            GenreProcessus::Reel(e) => Ok(e.kill()?),
            #[cfg(any(test, feature = "simulation"))]
            GenreProcessus::Simule { code } => {
                *code = None;
                Ok(())
            }
        }
    }
}

/// Isolation du coffre.
pub trait Isolation: Send + Sync {
    /// Mesures disponibles sur cet appareil.
    fn capacites(&self) -> Result<CapacitesIsolation, Erreur>;

    /// Restreint le processus courant, de façon irréversible. Échoue plutôt
    /// que d'appliquer silencieusement une isolation partielle : le rapport
    /// liste exactement les mesures en place.
    fn restreindre_processus_courant(
        &self,
        profil: &ProfilIsolation,
    ) -> Result<RapportIsolation, Erreur>;

    /// Lance `programme` isolé dès sa création (nécessaire sous Windows,
    /// où AppContainer ne s'applique qu'au lancement).
    fn lancer_isole(
        &self,
        programme: &Path,
        arguments: &[OsString],
        profil: &ProfilIsolation,
    ) -> Result<ProcessusIsole, Erreur>;
}
