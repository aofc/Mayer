//! Ce que le conduit livre à l'interface.

use crate::coalescence::{POIDS_EVENEMENT, Trame};
use crate::erreur::Erreur;

/// Message du conduit vers l'interface, dans l'ordre du flux.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MessageInterface {
    /// Sortie filtrée du serveur, prête à rendre.
    Trame(Trame),
    /// Erreur non fatale (p. ex. redimensionnement refusé par le moteur) ;
    /// la session continue.
    Incident(Erreur),
    /// Fin de la session : toujours le dernier message, après toutes les
    /// trames.
    Fin(FinSession),
}

/// Comment la session s'est terminée.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FinSession {
    /// Fin normale du canal.
    Terminee {
        /// Code de sortie distant, s'il est connu.
        code: Option<u32>,
        /// Signal distant, s'il est connu.
        signal: Option<String>,
    },
    /// Erreur fatale du moteur.
    Erreur(Erreur),
}

impl MessageInterface {
    pub(crate) fn poids(&self) -> usize {
        match self {
            Self::Trame(t) => t.poids(),
            Self::Incident(_) | Self::Fin(_) => POIDS_EVENEMENT,
        }
    }
}
