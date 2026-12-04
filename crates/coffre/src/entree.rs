//! Entrées chiffrées du coffre (clés privées, secrets) et leur format.
//!
//! # Format v1
//!
//! ```text
//! magique          8   "MAYERENT"
//! version          u16 = 1
//! id_coffre        16
//! longueur id      u8 (1..=255), puis l'identifiant UTF-8
//! nonce            12
//! longueur chiffré u32, puis chiffré ‖ étiquette (AES-256-GCM-SIV)
//! ```
//!
//! Données associées de l'AEAD : domaine ‖ tout ce qui précède le nonce.
//! Changer la version, le coffre ou l'identifiant d'une entrée invalide donc
//! son étiquette.

use crate::entete::{IdCoffre, Lecteur};
use crate::erreur::{ErreurCoffre, ErreurFormat};
use crate::primitives::{TAILLE_ETIQUETTE, TAILLE_NONCE};

/// Signature d'une entrée.
pub const MAGIQUE_ENTREE: [u8; 8] = *b"MAYERENT";
/// Version courante du format d'entrée.
pub const VERSION_ENTREE: u16 = 1;

/// Identifiant d'une entrée (public, authentifié) : 1 à 255 octets UTF-8.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdEntree(String);

impl IdEntree {
    /// Valide et construit un identifiant d'entrée.
    pub fn new(id: &str) -> Result<Self, ErreurCoffre> {
        if id.is_empty() || id.len() > 255 {
            return Err(ErreurCoffre::IdEntreeInvalide);
        }
        Ok(Self(id.to_owned()))
    }

    /// L'identifiant.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Entrée chiffrée par la DEK. Ne contient aucun clair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntreeChiffree {
    pub(crate) id_coffre: IdCoffre,
    pub(crate) id: IdEntree,
    pub(crate) nonce: [u8; TAILLE_NONCE],
    pub(crate) chiffre: Vec<u8>,
}

impl EntreeChiffree {
    /// Identifiant de l'entrée.
    pub fn id(&self) -> &IdEntree {
        &self.id
    }

    /// Coffre auquel appartient l'entrée.
    pub fn id_coffre(&self) -> IdCoffre {
        self.id_coffre
    }

    /// Partie authentifiée qui précède le nonce.
    pub(crate) fn prefixe(id_coffre: IdCoffre, id: &IdEntree) -> Vec<u8> {
        let mut o = Vec::with_capacity(27 + id.0.len());
        o.extend_from_slice(&MAGIQUE_ENTREE);
        o.extend_from_slice(&VERSION_ENTREE.to_be_bytes());
        o.extend_from_slice(&id_coffre.0);
        o.push(id.0.len() as u8);
        o.extend_from_slice(id.0.as_bytes());
        o
    }

    /// Sérialise l'entrée.
    pub fn vers_octets(&self) -> Vec<u8> {
        let mut o = Self::prefixe(self.id_coffre, &self.id);
        o.extend_from_slice(&self.nonce);
        // Taille bornée à la création (voir `Coffre::chiffrer_entree`).
        o.extend_from_slice(&(self.chiffre.len() as u32).to_be_bytes());
        o.extend_from_slice(&self.chiffre);
        o
    }

    /// Lit une entrée (stricte, sans octet superflu). N'en prouve pas
    /// l'authenticité : seul le déchiffrement le fait.
    pub fn depuis_octets(octets: &[u8]) -> Result<Self, ErreurFormat> {
        let mut l = Lecteur(octets);
        if l.tableau::<8>()? != MAGIQUE_ENTREE {
            return Err(ErreurFormat::MagiqueInconnue);
        }
        let version = u16::from_be_bytes(l.tableau()?);
        if version != VERSION_ENTREE {
            return Err(ErreurFormat::VersionNonPriseEnCharge(version));
        }
        let id_coffre = IdCoffre(l.tableau()?);
        let n = usize::from(l.octet()?);
        let id = core::str::from_utf8(l.tranche(n)?).map_err(|_| ErreurFormat::IdEntreeInvalide)?;
        let id = IdEntree::new(id).map_err(|_| ErreurFormat::IdEntreeInvalide)?;
        let nonce = l.tableau()?;
        let longueur = u32::from_be_bytes(l.tableau()?) as usize;
        if longueur < TAILLE_ETIQUETTE {
            return Err(ErreurFormat::Tronque);
        }
        let chiffre = l.tranche(longueur)?.to_vec();
        if !l.0.is_empty() {
            return Err(ErreurFormat::OctetsEnTrop);
        }
        Ok(Self {
            id_coffre,
            id,
            nonce,
            chiffre,
        })
    }
}
