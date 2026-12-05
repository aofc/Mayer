//! Erreurs du conduit et des sessions. Aucune ne transporte de secret :
//! les messages d'un moteur SSH sont du texte de diagnostic, jamais des
//! octets du terminal.

use core::fmt;

use crate::session::Taille;

/// Erreur du conduit ou d'une session.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Erreur {
    /// Fonctionnalité non écrite (jamais de faux succès).
    NonImplemente(&'static str),
    /// La session, ou l'autre extrémité du conduit, est fermée.
    Fermee,
    /// Taille de terminal refusée (zéro ou au-delà de [`crate::TAILLE_MAX`]).
    TailleInvalide(Taille),
    /// Collage plus long que [`crate::Reglages::taille_max_collage`].
    CollageTropGrand {
        /// Taille du collage, en octets.
        taille: usize,
        /// Taille maximale admise.
        max: usize,
    },
    /// Réglages incohérents (valeur nulle…).
    ReglagesInvalides(&'static str),
    /// Erreur rapportée par le moteur SSH (message de diagnostic).
    Moteur(String),
    /// Erreur du système (création du fil de pompage…).
    Systeme(String),
}

impl fmt::Display for Erreur {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonImplemente(quoi) => write!(f, "non implémenté : {quoi}"),
            Self::Fermee => write!(f, "session fermée"),
            Self::TailleInvalide(t) => write!(
                f,
                "taille de terminal invalide : {} colonnes × {} lignes",
                t.colonnes, t.lignes
            ),
            Self::CollageTropGrand { taille, max } => {
                write!(f, "collage trop grand : {taille} octets (maximum {max})")
            }
            Self::ReglagesInvalides(quoi) => write!(f, "réglages invalides : {quoi}"),
            Self::Moteur(m) => write!(f, "moteur SSH : {m}"),
            Self::Systeme(m) => write!(f, "système : {m}"),
        }
    }
}

impl std::error::Error for Erreur {}
