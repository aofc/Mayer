//! Trait minimal par lequel la plateforme (trousseau, TPM, FIDO2, saisie de
//! phrase de passe…) fournit le matériau d'un verrou.
//!
//! La crate `plateforme` l'implémentera ; `coffre` n'en dépend pas.

use core::fmt;

use zeroize::Zeroizing;

use crate::verrou::{DeclarationVerrou, IdVerrou, TypeVerrou};

/// Taille minimale du matériau d'un verrou non étiré (trousseau, FIDO2…).
pub const TAILLE_MIN_MATERIAU: usize = 32;
/// Taille maximale du matériau d'un verrou (phrase de passe comprise).
pub const TAILLE_MAX_MATERIAU: usize = 1024;

/// Moment de la demande.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Création du coffre : la source peut enrôler (générer et ranger un
    /// secret dans le trousseau, faire confirmer une phrase de passe…).
    Creation,
    /// Ouverture : la source doit rendre exactement le même matériau.
    Ouverture,
}

/// Défi public adressé à une source.
#[derive(Debug, Clone, Copy)]
pub struct DefiVerrou<'a> {
    /// Verrou concerné.
    pub id: IdVerrou,
    /// Nature du verrou.
    pub type_verrou: TypeVerrou,
    /// Sel public propre au verrou, stocké dans l'en-tête. Sert de `salt`
    /// FIDO2 `hmac-secret`, de défi PIV, etc.
    pub sel: &'a [u8; 32],
    /// Création ou ouverture.
    pub phase: Phase,
}

/// Matériau secret rendu par une source. Effacé à la destruction ; son
/// `Debug` ne montre rien.
pub struct MateriauVerrou(Zeroizing<Vec<u8>>);

impl MateriauVerrou {
    /// Prend possession d'un matériau (déjà dans un tampon effaçable).
    pub fn new(octets: Zeroizing<Vec<u8>>) -> Self {
        Self(octets)
    }

    /// Copie un matériau depuis une tranche (l'appelant efface l'original).
    pub fn depuis_tranche(octets: &[u8]) -> Self {
        Self(Zeroizing::new(octets.to_vec()))
    }

    pub(crate) fn octets(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for MateriauVerrou {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MateriauVerrou(<masqué>)")
    }
}

/// Échec d'une source, sans aucun détail secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErreurSource {
    /// L'utilisateur a annulé (saisie, présence, biométrie).
    Annule,
    /// Le support est absent ou injoignable.
    Indisponible,
    /// Autre échec, décrit sans secret.
    Echec(String),
}

impl fmt::Display for ErreurSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Annule => write!(f, "annulé"),
            Self::Indisponible => write!(f, "indisponible"),
            Self::Echec(m) => write!(f, "échec : {m}"),
        }
    }
}

impl std::error::Error for ErreurSource {}

/// Source du matériau d'un verrou.
///
/// Pour les verrous de la famille « ce que tu sais » ([`TypeVerrou::est_etire`]),
/// le matériau est la phrase de passe ou le PIN brut (1 à
/// [`TAILLE_MAX_MATERIAU`] octets) : le coffre l'étire lui-même par Argon2id.
/// Pour les autres, c'est un secret à haute entropie d'au moins
/// [`TAILLE_MIN_MATERIAU`] octets.
pub trait SourceVerrou {
    /// Déclaration publique du verrou (identifiant, type, support).
    fn declaration(&self) -> DeclarationVerrou;

    /// Matériau secret du verrou pour ce défi.
    fn materiau(&mut self, defi: &DefiVerrou<'_>) -> Result<MateriauVerrou, ErreurSource>;
}
