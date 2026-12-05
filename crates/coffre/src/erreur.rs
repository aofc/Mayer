//! Erreurs du coffre. Aucune ne transporte de secret.

use core::fmt;

use crate::entree::IdEntree;
use crate::source::ErreurSource;
use crate::verrou::{ErreurPolitique, IdVerrou};

/// Erreur de lecture d'un format sérialisé (en-tête ou entrée).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErreurFormat {
    /// Données tronquées.
    Tronque,
    /// Signature de format inconnue.
    MagiqueInconnue,
    /// Version de format non prise en charge.
    VersionNonPriseEnCharge(u16),
    /// Octets superflus après la fin attendue.
    OctetsEnTrop,
    /// Code de type de verrou inconnu.
    TypeInconnu(u8),
    /// Octet d'option différent de 0 ou 1, ou incohérent avec le type.
    OptionInvalide,
    /// Verrous hors de l'ordre canonique (ou en double).
    OrdreNonCanonique,
    /// Paramètres Argon2id hors bornes.
    ParametresArgon2Invalides,
    /// Identifiant d'entrée invalide.
    IdEntreeInvalide,
    /// L'ensemble de verrous ou la politique lus sont invalides.
    Politique(ErreurPolitique),
}

impl fmt::Display for ErreurFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tronque => write!(f, "données tronquées"),
            Self::MagiqueInconnue => write!(f, "signature de format inconnue"),
            Self::VersionNonPriseEnCharge(v) => {
                write!(f, "version de format {v} non prise en charge")
            }
            Self::OctetsEnTrop => write!(f, "octets superflus"),
            Self::TypeInconnu(c) => write!(f, "type de verrou inconnu : {c:#04x}"),
            Self::OptionInvalide => write!(f, "option invalide"),
            Self::OrdreNonCanonique => write!(f, "verrous hors de l'ordre canonique"),
            Self::ParametresArgon2Invalides => write!(f, "paramètres Argon2id hors bornes"),
            Self::IdEntreeInvalide => write!(f, "identifiant d'entrée invalide"),
            Self::Politique(e) => write!(f, "politique invalide : {e}"),
        }
    }
}

impl std::error::Error for ErreurFormat {}

/// Erreur du coffre.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErreurCoffre {
    /// Ensemble de verrous refusé (plancher, cohérence) : rien n'est créé.
    Politique(ErreurPolitique),
    /// Paramètres Argon2id sous le plancher ou au-dessus des bornes.
    ParametresArgon2Invalides,
    /// L'aléa du système est indisponible.
    AleaIndisponible,
    /// Un verrou déclaré dans l'en-tête n'a pas de source : on n'ouvre pas.
    VerrouManquant(IdVerrou),
    /// Une source fournie ne correspond à aucun verrou de l'en-tête.
    VerrouInattendu(IdVerrou),
    /// Deux sources pour le même verrou.
    SourceEnDouble(IdVerrou),
    /// La déclaration d'une source contredit l'en-tête (type ou support).
    VerrouIncoherent(IdVerrou),
    /// Matériau de longueur invalide.
    MateriauInvalide(IdVerrou),
    /// Une source a échoué.
    Source {
        /// Verrou concerné.
        id: IdVerrou,
        /// Cause.
        erreur: ErreurSource,
    },
    /// La DEK ne se désenveloppe pas : un verrou est faux ou l'en-tête a été
    /// altéré. Volontairement indistinct.
    OuvertureRefusee,
    /// Une entrée ne se déchiffre pas : chiffré, identifiant ou version altérés.
    EntreeRefusee,
    /// L'entrée appartient à un autre coffre.
    MauvaisCoffre,
    /// Identifiant d'entrée vide ou trop long.
    IdEntreeInvalide,
    /// Échec interne d'une primitive de chiffrement.
    Chiffrement,
    /// Format sérialisé invalide.
    Format(ErreurFormat),
    /// Rotation : le verrou à retirer ne figure pas dans l'en-tête.
    RetraitInconnu(IdVerrou),
    /// Rotation : le verrou à ajouter figure déjà dans l'en-tête (même
    /// s'il est retiré dans la même opération : un identifiant ne se
    /// réutilise pas).
    VerrouDejaPresent(IdVerrou),
    /// Renouvellement de la DEK : deux entrées portent le même identifiant.
    EntreeEnDouble(IdEntree),
}

impl fmt::Display for ErreurCoffre {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Politique(e) => write!(f, "verrous refusés : {e}"),
            Self::ParametresArgon2Invalides => write!(f, "paramètres Argon2id invalides"),
            Self::AleaIndisponible => write!(f, "aléa du système indisponible"),
            Self::VerrouManquant(id) => write!(f, "verrou manquant : {id:?}"),
            Self::VerrouInattendu(id) => write!(f, "verrou inattendu : {id:?}"),
            Self::SourceEnDouble(id) => write!(f, "source en double : {id:?}"),
            Self::VerrouIncoherent(id) => write!(f, "verrou incohérent avec l'en-tête : {id:?}"),
            Self::MateriauInvalide(id) => write!(f, "matériau invalide pour {id:?}"),
            Self::Source { id, erreur } => write!(f, "source {id:?} : {erreur}"),
            Self::OuvertureRefusee => write!(f, "ouverture refusée"),
            Self::EntreeRefusee => write!(f, "entrée refusée"),
            Self::MauvaisCoffre => write!(f, "entrée d'un autre coffre"),
            Self::IdEntreeInvalide => write!(f, "identifiant d'entrée invalide"),
            Self::Chiffrement => write!(f, "échec de chiffrement"),
            Self::Format(e) => write!(f, "format : {e}"),
            Self::RetraitInconnu(id) => write!(f, "verrou à retirer inconnu : {id:?}"),
            Self::VerrouDejaPresent(id) => write!(f, "verrou déjà présent : {id:?}"),
            Self::EntreeEnDouble(id) => write!(f, "entrée en double : {:?}", id.as_str()),
        }
    }
}

impl std::error::Error for ErreurCoffre {}

impl From<ErreurPolitique> for ErreurCoffre {
    fn from(e: ErreurPolitique) -> Self {
        Self::Politique(e)
    }
}

impl From<ErreurFormat> for ErreurCoffre {
    fn from(e: ErreurFormat) -> Self {
        Self::Format(e)
    }
}
