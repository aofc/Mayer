//! Erreurs de la crate.

use core::fmt;

/// Clé publique (ou certificat) mal formée au format fil SSH.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErreurCle {
    /// Données tronquées.
    Tronque,
    /// Octets superflus après la fin de la structure.
    OctetsEnTrop,
    /// Clé plus grande que [`crate::TAILLE_MAX_CLE`].
    TropGrande,
    /// Type de clé inconnu ou non pris en charge (`ssh-dss` compris).
    TypeNonPrisEnCharge,
    /// Courbe ECDSA incohérente avec le type annoncé.
    CourbeIncoherente,
    /// Point ECDSA de longueur ou de forme invalide (seule la forme non
    /// compressée `04‖X‖Y` existe en SSH).
    PointInvalide,
    /// Clé Ed25519 qui ne fait pas 32 octets.
    LongueurEd25519,
    /// Entier `mpint` non canonique ou négatif.
    EntierInvalide,
    /// Module RSA hors bornes (1024 à 16384 bits, comme OpenSSH).
    TailleRsa,
    /// La clé de signature d'un certificat est elle-même un certificat.
    AutoriteCertificat,
    /// Texte `.pub` : base64 invalide.
    Base64Invalide,
    /// Texte `.pub` : le type écrit ne correspond pas à la clé.
    TypeIncoherent,
}

impl fmt::Display for ErreurCle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tronque => "clé tronquée",
            Self::OctetsEnTrop => "octets superflus après la clé",
            Self::TropGrande => "clé trop grande",
            Self::TypeNonPrisEnCharge => "type de clé non pris en charge",
            Self::CourbeIncoherente => "courbe ECDSA incohérente avec le type",
            Self::PointInvalide => "point ECDSA invalide",
            Self::LongueurEd25519 => "clé Ed25519 de longueur invalide",
            Self::EntierInvalide => "entier mpint invalide",
            Self::TailleRsa => "module RSA hors bornes",
            Self::AutoriteCertificat => "autorité de certificat elle-même certifiée",
            Self::Base64Invalide => "base64 invalide",
            Self::TypeIncoherent => "type écrit incohérent avec la clé",
        })
    }
}

impl std::error::Error for ErreurCle {}

/// Raison pour laquelle une ligne de known_hosts est ignorée. La ligne est
/// conservée telle quelle à l'écriture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErreurLigne {
    /// Ligne plus longue que [`crate::LONGUEUR_MAX_LIGNE`] : pas analysée.
    TropLongue,
    /// Marqueur `@…` inconnu, mal placé ou répété.
    MarqueurInconnu,
    /// Champ manquant (noms, type ou clé).
    ChampManquant,
    /// Nom haché qui n'est pas de la forme `|1|sel|hmac` (20 octets chacun).
    HachageInvalide,
    /// Champ de clé qui n'est pas du base64 canonique.
    Base64Invalide,
    /// Le type écrit dans la ligne ne correspond pas à celui de la clé.
    TypeIncoherent,
    /// Clé invalide.
    Cle(ErreurCle),
    /// Certificat là où une clé simple est attendue (hors `@revoked`).
    CertificatInattendu,
}

impl fmt::Display for ErreurLigne {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TropLongue => f.write_str("ligne trop longue"),
            Self::MarqueurInconnu => f.write_str("marqueur inconnu"),
            Self::ChampManquant => f.write_str("champ manquant"),
            Self::HachageInvalide => f.write_str("nom haché invalide"),
            Self::Base64Invalide => f.write_str("base64 invalide"),
            Self::TypeIncoherent => f.write_str("type de clé incohérent"),
            Self::Cle(e) => write!(f, "clé invalide : {e}"),
            Self::CertificatInattendu => f.write_str("certificat inattendu"),
        }
    }
}

impl std::error::Error for ErreurLigne {}

/// Erreur de la crate.
#[derive(Debug)]
pub enum Erreur {
    /// Entrée/sortie.
    Io(std::io::Error),
    /// Fichier plus grand que [`crate::TAILLE_MAX_FICHIER`].
    FichierTropGros,
    /// Nom d'hôte vide, trop long ou contenant un caractère interdit (blanc,
    /// contrôle, non ASCII, `,` `*` `?` `!` `[` `]` `#` `|` `@`) ; port nul.
    HoteInvalide,
    /// Commentaire contenant un caractère de contrôle (saut de ligne…).
    CommentaireInvalide,
    /// Le fichier a changé sur le disque depuis sa lecture : rien n'est écrit.
    ModifieEntreTemps,
    /// Un certificat ne s'ajoute pas comme clé d'hôte (ajouter la clé
    /// certifiée, ou déclarer l'autorité par `@cert-authority`).
    CertificatNonAjoutable,
    /// Clé invalide.
    Cle(ErreurCle),
    /// Échec d'une primitive OpenSSL (aléa, HMAC).
    Crypto,
}

impl fmt::Display for Erreur {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "entrée/sortie : {e}"),
            Self::FichierTropGros => f.write_str("fichier known_hosts trop gros"),
            Self::HoteInvalide => f.write_str("nom d'hôte ou port invalide"),
            Self::CommentaireInvalide => f.write_str("commentaire invalide"),
            Self::ModifieEntreTemps => f.write_str("le fichier a été modifié depuis sa lecture"),
            Self::CertificatNonAjoutable => {
                f.write_str("un certificat ne s'ajoute pas comme clé d'hôte")
            }
            Self::Cle(e) => write!(f, "clé invalide : {e}"),
            Self::Crypto => f.write_str("échec d'une primitive cryptographique"),
        }
    }
}

impl std::error::Error for Erreur {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Cle(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Erreur {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<ErreurCle> for Erreur {
    fn from(e: ErreurCle) -> Self {
        Self::Cle(e)
    }
}
