//! Erreurs du partage de Shamir. Aucune ne transporte de secret.

use core::fmt;

/// Erreur de lecture d'une part sérialisée.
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
    /// Seuil hors de `2..=255`.
    SeuilInvalide(u8),
    /// Index 0 : ce serait le secret lui-même, jamais une part.
    IndexNul,
    /// Longueur des données hors de `1..=TAILLE_MAX_SECRET`.
    LongueurInvalide(u16),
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
            Self::SeuilInvalide(k) => write!(f, "seuil invalide : {k}"),
            Self::IndexNul => write!(f, "index de part nul"),
            Self::LongueurInvalide(l) => write!(f, "longueur de part invalide : {l}"),
        }
    }
}

impl std::error::Error for ErreurFormat {}

/// Erreur du partage ou de la reconstruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErreurShamir {
    /// Paramètres hors de `2 ≤ seuil ≤ nombre ≤ 255`.
    ParametresInvalides {
        /// Seuil demandé.
        seuil: u8,
        /// Nombre de parts demandé.
        nombre: u8,
    },
    /// Secret vide.
    SecretVide,
    /// Secret plus long que `TAILLE_MAX_SECRET`.
    SecretTropLong(usize),
    /// L'aléa du système est indisponible.
    AleaIndisponible,
    /// Aucune part fournie.
    AucunePart,
    /// Parts de deux partages différents (identifiants distincts).
    PartagesMelanges,
    /// Parts d'un même partage qui annoncent des seuils différents.
    SeuilsIncoherents,
    /// Parts de longueurs différentes.
    LongueursIncoherentes,
    /// Deux parts portent le même index.
    IndexEnDouble(u8),
    /// Moins de parts que le seuil.
    PartsInsuffisantes {
        /// Parts fournies.
        fournies: usize,
        /// Seuil annoncé par les parts.
        seuil: u8,
    },
    /// Plus de parts que le seuil, mais les parts surnuméraires ne sont pas
    /// sur le même polynôme : au moins une part est fausse.
    PartsIncoherentes,
    /// Part sérialisée invalide.
    Format(ErreurFormat),
}

impl fmt::Display for ErreurShamir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ParametresInvalides { seuil, nombre } => write!(
                f,
                "paramètres invalides : seuil {seuil} parmi {nombre} (exigé : 2 ≤ seuil ≤ nombre ≤ 255)"
            ),
            Self::SecretVide => write!(f, "secret vide"),
            Self::SecretTropLong(l) => write!(f, "secret trop long : {l} octets"),
            Self::AleaIndisponible => write!(f, "aléa du système indisponible"),
            Self::AucunePart => write!(f, "aucune part fournie"),
            Self::PartagesMelanges => write!(f, "parts de partages différents"),
            Self::SeuilsIncoherents => write!(f, "seuils incohérents entre les parts"),
            Self::LongueursIncoherentes => write!(f, "longueurs incohérentes entre les parts"),
            Self::IndexEnDouble(i) => write!(f, "index de part en double : {i}"),
            Self::PartsInsuffisantes { fournies, seuil } => {
                write!(
                    f,
                    "parts insuffisantes : {fournies} pour un seuil de {seuil}"
                )
            }
            Self::PartsIncoherentes => write!(f, "parts incohérentes entre elles"),
            Self::Format(e) => write!(f, "format : {e}"),
        }
    }
}

impl std::error::Error for ErreurShamir {}

impl From<ErreurFormat> for ErreurShamir {
    fn from(e: ErreurFormat) -> Self {
        Self::Format(e)
    }
}
