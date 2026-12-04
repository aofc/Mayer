//! IPC locale entre l'application et le processus coffre.
//!
//! | OS | Mécanisme prévu |
//! |---|---|
//! | macOS | socket Unix dans un répertoire privé (0700) |
//! | Windows | tube nommé avec ACL restreinte à l'utilisateur, `PIPE_REJECT_REMOTE_CLIENTS` |
//! | Linux | socket Unix dans `$XDG_RUNTIME_DIR` (0700) |

use std::fmt;
use std::io::{self, Read, Write};

use crate::Erreur;

/// Nom logique d'un point IPC (`coffre`, `agent`…) : 1 à 48 caractères
/// parmi `a-z`, `0-9`, `-`. L'implémentation le traduit en chemin de socket
/// ou en nom de tube ; aucun chemin arbitraire n'est accepté.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NomPoint(String);

impl NomPoint {
    /// Valide un nom de point.
    pub fn nouveau(nom: &str) -> Result<Self, Erreur> {
        let valide = !nom.is_empty()
            && nom.len() <= 48
            && nom
                .bytes()
                .all(|o| o.is_ascii_lowercase() || o.is_ascii_digit() || o == b'-');
        if valide {
            Ok(NomPoint(nom.to_owned()))
        } else {
            Err(Erreur::DonneesInvalides(
                "nom de point IPC : 1 à 48 caractères parmi a-z 0-9 -".into(),
            ))
        }
    }

    /// Nom sous forme de chaîne.
    pub fn comme_str(&self) -> &str {
        &self.0
    }
}

/// Connexion IPC établie, flux d'octets bidirectionnel.
///
/// Type concret (et non trait) afin que [`crate::IdentificationAppelant`]
/// puisse interroger le descripteur natif (SO_PEERCRED, PID du tube…).
pub struct Connexion {
    pub(crate) genre: GenreConnexion,
}

pub(crate) enum GenreConnexion {
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
    #[cfg(windows)]
    TubeNomme(std::fs::File),
    #[cfg(any(test, feature = "simulation"))]
    Simulee(crate::simule::ipc::FluxSimule),
}

impl Connexion {
    /// Enveloppe un socket Unix connecté.
    #[cfg(unix)]
    pub fn depuis_unix(flux: std::os::unix::net::UnixStream) -> Self {
        Connexion {
            genre: GenreConnexion::Unix(flux),
        }
    }

    /// Socket Unix sous-jacent, si c'en est un.
    #[cfg(unix)]
    pub fn comme_unix(&self) -> Option<&std::os::unix::net::UnixStream> {
        match &self.genre {
            GenreConnexion::Unix(s) => Some(s),
            #[cfg(any(test, feature = "simulation"))]
            _ => None,
        }
    }

    /// Enveloppe l'extrémité connectée d'un tube nommé.
    #[cfg(windows)]
    pub fn depuis_tube_nomme(tube: std::os::windows::io::OwnedHandle) -> Self {
        Connexion {
            genre: GenreConnexion::TubeNomme(std::fs::File::from(tube)),
        }
    }

    #[cfg(any(test, feature = "simulation"))]
    pub(crate) fn simulee(flux: crate::simule::ipc::FluxSimule) -> Self {
        Connexion {
            genre: GenreConnexion::Simulee(flux),
        }
    }
}

impl fmt::Debug for Connexion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let genre = match &self.genre {
            #[cfg(unix)]
            GenreConnexion::Unix(_) => "socket Unix",
            #[cfg(windows)]
            GenreConnexion::TubeNomme(_) => "tube nommé",
            #[cfg(any(test, feature = "simulation"))]
            GenreConnexion::Simulee(_) => "simulée",
        };
        write!(f, "Connexion({genre})")
    }
}

impl Read for Connexion {
    fn read(&mut self, tampon: &mut [u8]) -> io::Result<usize> {
        match &mut self.genre {
            #[cfg(unix)]
            GenreConnexion::Unix(s) => s.read(tampon),
            #[cfg(windows)]
            GenreConnexion::TubeNomme(t) => t.read(tampon),
            #[cfg(any(test, feature = "simulation"))]
            GenreConnexion::Simulee(s) => s.read(tampon),
        }
    }
}

impl Write for Connexion {
    fn write(&mut self, octets: &[u8]) -> io::Result<usize> {
        match &mut self.genre {
            #[cfg(unix)]
            GenreConnexion::Unix(s) => s.write(octets),
            #[cfg(windows)]
            GenreConnexion::TubeNomme(t) => t.write(octets),
            #[cfg(any(test, feature = "simulation"))]
            GenreConnexion::Simulee(s) => s.write(octets),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.genre {
            #[cfg(unix)]
            GenreConnexion::Unix(s) => s.flush(),
            #[cfg(windows)]
            GenreConnexion::TubeNomme(t) => t.flush(),
            #[cfg(any(test, feature = "simulation"))]
            GenreConnexion::Simulee(_) => Ok(()),
        }
    }
}

/// Point d'écoute IPC.
pub trait Ecouteur: Send {
    /// Attend la prochaine connexion. L'identité de l'appelant n'est PAS
    /// vérifiée ici : passer la connexion à [`crate::IdentificationAppelant`].
    fn accepter(&mut self) -> Result<Connexion, Erreur>;
}

/// Transport IPC local.
pub trait TransportIpc: Send + Sync {
    /// Crée un point d'écoute, accessible au seul utilisateur courant.
    /// Échoue si le nom est déjà en écoute.
    fn ecouter(&self, nom: &NomPoint) -> Result<Box<dyn Ecouteur>, Erreur>;

    /// Se connecte à un point existant ([`Erreur::PointIpcIntrouvable`] sinon).
    fn connecter(&self, nom: &NomPoint) -> Result<Connexion, Erreur>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noms_de_point() {
        assert!(NomPoint::nouveau("coffre").is_ok());
        assert!(NomPoint::nouveau("agent-2").is_ok());
        assert!(NomPoint::nouveau("").is_err());
        assert!(NomPoint::nouveau("../x").is_err());
        assert!(NomPoint::nouveau("Coffre").is_err());
        assert!(NomPoint::nouveau(&"a".repeat(49)).is_err());
    }
}
