//! Erreurs des profils. Aucune ne recopie une valeur refusée : elles nomment
//! le champ et la règle, jamais le contenu (qui peut être hostile).

use core::fmt;

use crate::noms::NomProfil;

/// Erreur de construction, de validation ou de lecture des profils.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErreurProfils {
    /// Une valeur ne respecte pas la règle de son champ.
    ValeurInvalide {
        /// Champ concerné (« hôte », « port », « utilisateur »…).
        champ: &'static str,
        /// Règle enfreinte.
        raison: &'static str,
    },
    /// Trop d'éléments dans une liste bornée.
    TropDElements {
        /// Liste concernée.
        champ: &'static str,
        /// Nombre maximal accepté.
        max: usize,
    },
    /// Élément en double dans une liste qui les interdit.
    EnDouble {
        /// Liste concernée.
        champ: &'static str,
    },
    /// Deux profils portent le même nom (sans tenir compte de la casse).
    NomEnDouble(NomProfil),
    /// Profil introuvable.
    ProfilInconnu(NomProfil),
    /// Un saut désigne un profil absent du carnet.
    SautInconnu {
        /// Profil qui déclare le saut.
        profil: NomProfil,
        /// Profil désigné, introuvable.
        saut: NomProfil,
    },
    /// Boucle de sauts : la chaîne revient sur un profil déjà traversé.
    Boucle(Vec<NomProfil>),
    /// La chaîne de sauts dépliée dépasse [`crate::MAX_SAUTS`].
    ChaineTropLongue(NomProfil),
    /// La même destination (hôte, port) apparaît deux fois dans la chaîne
    /// dépliée d'un profil, cible comprise.
    DestinationRepetee(NomProfil),
    /// Le profil ne peut pas être retiré : un autre l'utilise comme saut.
    ProfilUtilise {
        /// Profil qu'on voulait retirer.
        profil: NomProfil,
        /// Profil qui s'en sert comme saut.
        par: NomProfil,
    },
    /// Données plus volumineuses que la borne acceptée.
    TropVolumineux {
        /// Borne en octets.
        max: usize,
    },
    /// Le texte n'est pas de l'UTF-8.
    Encodage,
    /// Lecture d'un fichier impossible (message du système).
    Lecture(String),
    /// Le document n'est pas un carnet de profils Mayer.
    FormatInconnu,
    /// Version de format non prise en charge.
    VersionNonPriseEnCharge(u32),
    /// Document mal formé (syntaxe JSON, champ inconnu, type…), avec le
    /// message du lecteur.
    Format(String),
}

impl fmt::Display for ErreurProfils {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ValeurInvalide { champ, raison } => write!(f, "{champ} invalide : {raison}"),
            Self::TropDElements { champ, max } => {
                write!(f, "{champ} : au plus {max} éléments")
            }
            Self::EnDouble { champ } => write!(f, "{champ} : élément en double"),
            Self::NomEnDouble(n) => write!(f, "nom de profil en double : {n}"),
            Self::ProfilInconnu(n) => write!(f, "profil inconnu : {n}"),
            Self::SautInconnu { profil, saut } => {
                write!(f, "le profil {profil} passe par un profil inconnu : {saut}")
            }
            Self::Boucle(chemin) => {
                write!(f, "boucle de sauts : ")?;
                for (i, n) in chemin.iter().enumerate() {
                    if i > 0 {
                        write!(f, " -> ")?;
                    }
                    write!(f, "{n}")?;
                }
                Ok(())
            }
            Self::ChaineTropLongue(n) => write!(
                f,
                "chaîne de sauts trop longue pour {n} (au plus {})",
                crate::MAX_SAUTS
            ),
            Self::DestinationRepetee(n) => {
                write!(
                    f,
                    "la chaîne de {n} passe deux fois par la même destination"
                )
            }
            Self::ProfilUtilise { profil, par } => {
                write!(f, "le profil {profil} sert de saut à {par}")
            }
            Self::TropVolumineux { max } => {
                write!(f, "données trop volumineuses (max {max} octets)")
            }
            Self::Encodage => write!(f, "texte non UTF-8"),
            Self::Lecture(m) => write!(f, "lecture impossible : {m}"),
            Self::FormatInconnu => write!(f, "ce n'est pas un carnet de profils Mayer"),
            Self::VersionNonPriseEnCharge(v) => {
                write!(f, "version de format {v} non prise en charge")
            }
            Self::Format(m) => write!(f, "document mal formé : {m}"),
        }
    }
}

impl std::error::Error for ErreurProfils {}

/// Raccourci pour une valeur invalide.
pub(crate) const fn invalide(champ: &'static str, raison: &'static str) -> ErreurProfils {
    ErreurProfils::ValeurInvalide { champ, raison }
}
