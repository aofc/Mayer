//! Modèle des verrous : types, catégorie de compromission, règle de comptage
//! et plancher.
//!
//! Règle de comptage : un verrou ne compte que s'il exige une compromission
//! **différente** des autres.
//!
//! - Trousseau + TPM + biométrie = 1 (« cet appareil ») ; la biométrie n'est
//!   qu'une façon de débloquer cet appareil, elle ne compte jamais à part.
//! - Phrase de passe + PIN saisis sur la même machine = 1 (« ce que tu sais »).
//! - Chaque objet physique distinct = 1 ; deux verrous portés par le même
//!   objet (FIDO2 et PIV sur la même clé matérielle) = 1.
//! - Une part Shamir sous garde séparée (tiers, coffre-fort…) = 1 par gardien.
//!
//! Plancher : au moins [`PLANCHER_INDEPENDANTS`] compromissions indépendantes,
//! dont obligatoirement le trousseau système, un secret et un autre objet
//! physique. Une [`Politique`] peut exiger davantage (sous-coffres), jamais moins.

use core::fmt;

use crate::primitives;

/// Nombre minimal absolu de verrous indépendants.
pub const PLANCHER_INDEPENDANTS: u8 = 3;
/// Nombre maximal de verrous déclarés sur un même coffre (borne de format).
pub const MAXIMUM_VERROUS: usize = 16;

/// Nature d'un verrou. Le code numérique est figé : il fait partie du format
/// sérialisé et de l'ordre canonique.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum TypeVerrou {
    /// Secret aléatoire gardé par le trousseau système (Keychain, DPAPI/
    /// Credential Manager, Secret Service). Obligatoire.
    Trousseau = 0x01,
    /// Secret scellé par le TPM / Secure Enclave de cette machine.
    Tpm = 0x02,
    /// Secret du trousseau débloqué par biométrie. Ne compte pas à part.
    Biometrie = 0x03,
    /// Phrase de passe, étirée par Argon2id.
    PhrasePasse = 0x10,
    /// PIN de token, étiré par Argon2id.
    PinToken = 0x11,
    /// Sortie `hmac-secret` d'un authentificateur FIDO2.
    Fido2HmacSecret = 0x20,
    /// Secret dérivé d'une carte PIV.
    CartePiv = 0x21,
    /// Secret fourni par un téléphone appairé.
    TelephoneAppaire = 0x22,
    /// Part Shamir gardée sur un second appareil de l'utilisateur.
    PartShamirAppareil = 0x23,
    /// Part Shamir sous garde séparée (tiers de confiance, coffre physique).
    PartShamirGardeSeparee = 0x30,
}

impl TypeVerrou {
    /// Tous les types connus, dans l'ordre des codes.
    pub const TOUS: [TypeVerrou; 10] = [
        TypeVerrou::Trousseau,
        TypeVerrou::Tpm,
        TypeVerrou::Biometrie,
        TypeVerrou::PhrasePasse,
        TypeVerrou::PinToken,
        TypeVerrou::Fido2HmacSecret,
        TypeVerrou::CartePiv,
        TypeVerrou::TelephoneAppaire,
        TypeVerrou::PartShamirAppareil,
        TypeVerrou::PartShamirGardeSeparee,
    ];

    /// Code figé du format.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Type correspondant à un code du format, s'il existe.
    pub fn depuis_code(code: u8) -> Option<Self> {
        Self::TOUS.into_iter().find(|t| t.code() == code)
    }

    /// Famille de compromission (sans l'identité du support).
    pub const fn famille(self) -> Famille {
        match self {
            TypeVerrou::Trousseau | TypeVerrou::Tpm | TypeVerrou::Biometrie => Famille::CetAppareil,
            TypeVerrou::PhrasePasse | TypeVerrou::PinToken => Famille::CeQueTuSais,
            TypeVerrou::Fido2HmacSecret
            | TypeVerrou::CartePiv
            | TypeVerrou::TelephoneAppaire
            | TypeVerrou::PartShamirAppareil => Famille::ObjetPhysique,
            TypeVerrou::PartShamirGardeSeparee => Famille::GardeSeparee,
        }
    }

    /// Le matériau de ce verrou est-il un secret mémorisé, à étirer par Argon2id ?
    pub const fn est_etire(self) -> bool {
        matches!(self.famille(), Famille::CeQueTuSais)
    }

    /// Ce type exige-t-il un identifiant de support (objet ou gardien) ?
    pub const fn exige_support(self) -> bool {
        matches!(
            self.famille(),
            Famille::ObjetPhysique | Famille::GardeSeparee
        )
    }
}

/// Famille de compromission d'un type de verrou.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Famille {
    /// Prendre la main sur cette machine (session ouverte, trousseau, TPM).
    CetAppareil,
    /// Obtenir un secret saisi sur cette machine.
    CeQueTuSais,
    /// Voler ou détourner un objet physique précis.
    ObjetPhysique,
    /// Obtenir une part confiée à un gardien précis.
    GardeSeparee,
}

/// Compromission précise qu'exige un verrou. Deux verrous de même
/// compromission comptent pour un.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Compromission {
    /// Cet appareil.
    CetAppareil,
    /// Un secret saisi sur cet appareil.
    CeQueTuSais,
    /// Cet objet physique-là.
    ObjetPhysique(IdSupport),
    /// Ce gardien-là.
    GardeSeparee(IdSupport),
}

/// Identifiant stable et public d'un verrou (16 octets, tirés au hasard par
/// la source au moment de l'enrôlement).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdVerrou(pub [u8; 16]);

impl IdVerrou {
    /// Identifiant aléatoire.
    pub fn aleatoire() -> Result<Self, crate::ErreurCoffre> {
        let mut o = [0u8; 16];
        primitives::alea_public(&mut o).map_err(|_| crate::ErreurCoffre::AleaIndisponible)?;
        Ok(Self(o))
    }
}

impl fmt::Debug for IdVerrou {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IdVerrou(")?;
        ecrire_hex(f, &self.0)?;
        write!(f, ")")
    }
}

/// Identifiant public du support d'un verrou : l'objet physique (clé FIDO2,
/// carte, téléphone, second appareil) ou le gardien d'une part Shamir.
///
/// Deux verrous de même support exigent la même compromission.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdSupport(pub [u8; 32]);

impl IdSupport {
    /// Condense un identifiant fourni par la plateforme (numéro de série,
    /// identifiant d'authentificateur…) avec séparation de domaine.
    pub fn depuis_identifiant(identifiant: &[u8]) -> Self {
        Self(primitives::sha256(&[
            b"mayer/coffre/v1/support\0",
            identifiant,
        ]))
    }
}

impl fmt::Debug for IdSupport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IdSupport(")?;
        ecrire_hex(f, &self.0[..8])?;
        write!(f, "…)")
    }
}

fn ecrire_hex(f: &mut fmt::Formatter<'_>, octets: &[u8]) -> fmt::Result {
    octets.iter().try_for_each(|o| write!(f, "{o:02x}"))
}

/// Ce qu'une source déclare d'elle-même : public, sans secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeclarationVerrou {
    /// Identifiant du verrou.
    pub id: IdVerrou,
    /// Nature du verrou.
    pub type_verrou: TypeVerrou,
    /// Support (objet physique ou gardien) ; requis exactement pour les
    /// familles [`Famille::ObjetPhysique`] et [`Famille::GardeSeparee`].
    pub support: Option<IdSupport>,
}

impl DeclarationVerrou {
    /// Clé de l'ordre canonique interne : (code du type, identifiant).
    pub fn cle_canonique(&self) -> (u8, [u8; 16]) {
        (self.type_verrou.code(), self.id.0)
    }

    /// Compromission exigée, si la déclaration est cohérente.
    pub fn compromission(&self) -> Result<Compromission, ErreurPolitique> {
        match (self.type_verrou.famille(), self.support) {
            (Famille::CetAppareil, None) => Ok(Compromission::CetAppareil),
            (Famille::CeQueTuSais, None) => Ok(Compromission::CeQueTuSais),
            (Famille::ObjetPhysique, Some(s)) => Ok(Compromission::ObjetPhysique(s)),
            (Famille::GardeSeparee, Some(s)) => Ok(Compromission::GardeSeparee(s)),
            (_, None) => Err(ErreurPolitique::SupportManquant(self.id)),
            (_, Some(_)) => Err(ErreurPolitique::SupportInattendu(self.id)),
        }
    }
}

/// Exigence du plancher non satisfaite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exigence {
    /// Aucun verrou [`TypeVerrou::Trousseau`] (« cet appareil » obligatoire).
    Trousseau,
    /// Aucun secret (« ce que tu sais »).
    Secret,
    /// Aucun objet physique autre que cet appareil.
    ObjetPhysique,
    /// Pas assez de compromissions indépendantes au total.
    NombreIndependants,
}

/// Erreurs de validation d'un ensemble de verrous ou d'une politique.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErreurPolitique {
    /// Aucun verrou fourni.
    AucunVerrou,
    /// Trop de verrous pour le format.
    TropDeVerrous {
        /// Nombre fourni.
        nombre: usize,
        /// Maximum accepté.
        maximum: usize,
    },
    /// Deux verrous portent le même identifiant.
    IdentifiantEnDouble(IdVerrou),
    /// Un verrou d'objet physique ou de garde séparée sans support.
    SupportManquant(IdVerrou),
    /// Un verrou d'appareil ou de secret avec un support.
    SupportInattendu(IdVerrou),
    /// Le plancher n'est pas atteint ; le coffre n'est pas créé.
    PlancherNonAtteint {
        /// Compromissions indépendantes réellement comptées.
        independants: usize,
        /// Minimum exigé par la politique.
        requis: u8,
        /// Toutes les exigences manquantes.
        manques: Vec<Exigence>,
    },
    /// Politique demandant moins que le plancher absolu.
    MinimumSousPlancher(u8),
    /// Nom de groupe vide, trop long ou contenant des caractères de contrôle.
    NomGroupeInvalide,
}

impl fmt::Display for ErreurPolitique {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AucunVerrou => write!(f, "aucun verrou"),
            Self::TropDeVerrous { nombre, maximum } => {
                write!(f, "{nombre} verrous, au plus {maximum}")
            }
            Self::IdentifiantEnDouble(id) => write!(f, "identifiant de verrou en double : {id:?}"),
            Self::SupportManquant(id) => write!(f, "support manquant pour {id:?}"),
            Self::SupportInattendu(id) => write!(f, "support inattendu pour {id:?}"),
            Self::PlancherNonAtteint {
                independants,
                requis,
                manques,
            } => write!(
                f,
                "plancher non atteint : {independants} verrou(s) indépendant(s) sur {requis} requis, manque {manques:?}"
            ),
            Self::MinimumSousPlancher(n) => write!(
                f,
                "minimum {n} inférieur au plancher absolu {PLANCHER_INDEPENDANTS}"
            ),
            Self::NomGroupeInvalide => write!(f, "nom de groupe invalide"),
        }
    }
}

impl std::error::Error for ErreurPolitique {}

/// Politique d'un coffre ou sous-coffre : nombre de compromissions
/// indépendantes exigées (≥ [`PLANCHER_INDEPENDANTS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Politique {
    minimum_independants: u8,
}

impl Politique {
    /// Politique au plancher (3 verrous indépendants).
    pub const PLANCHER: Politique = Politique {
        minimum_independants: PLANCHER_INDEPENDANTS,
    };

    /// Politique exigeant `minimum` verrous indépendants ; refusée sous le plancher.
    pub fn new(minimum: u8) -> Result<Self, ErreurPolitique> {
        if minimum < PLANCHER_INDEPENDANTS {
            return Err(ErreurPolitique::MinimumSousPlancher(minimum));
        }
        Ok(Self {
            minimum_independants: minimum,
        })
    }

    /// Nombre de compromissions indépendantes exigées.
    pub fn minimum_independants(&self) -> u8 {
        self.minimum_independants
    }
}

/// Nom du groupe d'un sous-coffre (« Maison », « Production »…). Public : il
/// figure en clair dans l'en-tête (authentifié, non chiffré).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NomGroupe(String);

impl NomGroupe {
    /// Longueur maximale en octets UTF-8.
    pub const LONGUEUR_MAX: usize = 64;

    /// Valide et construit un nom de groupe.
    pub fn new(nom: &str) -> Result<Self, ErreurPolitique> {
        if nom.is_empty() || nom.len() > Self::LONGUEUR_MAX || nom.chars().any(char::is_control) {
            return Err(ErreurPolitique::NomGroupeInvalide);
        }
        Ok(Self(nom.to_owned()))
    }

    /// Le nom.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Résultat du comptage d'un ensemble de verrous.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyseVerrous {
    /// Compromissions indépendantes distinctes.
    pub independants: usize,
    /// Un verrou [`TypeVerrou::Trousseau`] est présent.
    pub trousseau: bool,
    /// Un secret (« ce que tu sais ») est présent.
    pub secret: bool,
    /// Nombre d'objets physiques distincts.
    pub objets_physiques: usize,
    /// Nombre de gardiens distincts.
    pub gardes_separees: usize,
}

/// Compte les compromissions indépendantes d'un ensemble de déclarations,
/// en vérifiant leur cohérence (identifiants uniques, supports).
pub fn analyser(declarations: &[DeclarationVerrou]) -> Result<AnalyseVerrous, ErreurPolitique> {
    if declarations.is_empty() {
        return Err(ErreurPolitique::AucunVerrou);
    }
    if declarations.len() > MAXIMUM_VERROUS {
        return Err(ErreurPolitique::TropDeVerrous {
            nombre: declarations.len(),
            maximum: MAXIMUM_VERROUS,
        });
    }
    let mut ids = std::collections::BTreeSet::new();
    let mut compromissions = std::collections::BTreeSet::new();
    for d in declarations {
        if !ids.insert(d.id) {
            return Err(ErreurPolitique::IdentifiantEnDouble(d.id));
        }
        compromissions.insert(d.compromission()?);
    }
    Ok(AnalyseVerrous {
        independants: compromissions.len(),
        trousseau: declarations
            .iter()
            .any(|d| d.type_verrou == TypeVerrou::Trousseau),
        secret: compromissions.contains(&Compromission::CeQueTuSais),
        objets_physiques: compromissions
            .iter()
            .filter(|c| matches!(c, Compromission::ObjetPhysique(_)))
            .count(),
        gardes_separees: compromissions
            .iter()
            .filter(|c| matches!(c, Compromission::GardeSeparee(_)))
            .count(),
    })
}

/// Vérifie qu'un ensemble de verrous satisfait le plancher et la politique.
/// Toutes les exigences manquantes sont rapportées d'un coup.
pub fn valider(
    declarations: &[DeclarationVerrou],
    politique: Politique,
) -> Result<AnalyseVerrous, ErreurPolitique> {
    let analyse = analyser(declarations)?;
    let mut manques = Vec::new();
    if !analyse.trousseau {
        manques.push(Exigence::Trousseau);
    }
    if !analyse.secret {
        manques.push(Exigence::Secret);
    }
    if analyse.objets_physiques == 0 {
        manques.push(Exigence::ObjetPhysique);
    }
    if analyse.independants < usize::from(politique.minimum_independants) {
        manques.push(Exigence::NombreIndependants);
    }
    if manques.is_empty() {
        Ok(analyse)
    } else {
        Err(ErreurPolitique::PlancherNonAtteint {
            independants: analyse.independants,
            requis: politique.minimum_independants,
            manques,
        })
    }
}
