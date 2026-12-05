//! Une part de Shamir et son format sérialisé versionné.
//!
//! # Format v1 (entiers gros-boutistes)
//!
//! ```text
//! magique          8   "MAYERSHM"
//! version          u16 = 1
//! id_partage       16  identifiant public, aléatoire, commun aux n parts
//! seuil            u8  k, dans 2..=255
//! index            u8  x, dans 1..=255 (0 serait le secret)
//! longueur         u16 L, dans 1..=TAILLE_MAX_SECRET
//! données          L   y = p(x), octet par octet
//! ```
//!
//! Lecture stricte : signature, version, bornes, longueur exacte (aucun octet
//! superflu). Ce format n'est **pas authentifié** : une part altérée se lit
//! sans erreur et donne un faux secret (voir `NOTES.md`).

use core::fmt;

use zeroize::Zeroizing;

use crate::erreur::ErreurFormat;

/// Signature d'une part sérialisée.
pub const MAGIQUE_PART: [u8; 8] = *b"MAYERSHM";
/// Version courante du format de part.
pub const VERSION_PART: u16 = 1;
/// Taille maximale d'un secret partagé (et donc des données d'une part).
/// Alignée sur le matériau maximal d'un verrou de `coffre`.
pub const TAILLE_MAX_SECRET: usize = 1024;
/// Taille de l'en-tête d'une part sérialisée (tout sauf les données).
pub const TAILLE_ENTETE_PART: usize = 8 + 2 + 16 + 1 + 1 + 2;

/// Identifiant public d'un partage : commun à toutes ses parts, il permet de
/// refuser un mélange de parts de deux partages. Ce n'est pas un secret.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdPartage(pub [u8; 16]);

impl fmt::Debug for IdPartage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IdPartage(")?;
        for o in self.0 {
            write!(f, "{o:02x}")?;
        }
        write!(f, ")")
    }
}

/// Une part : point `(index, p(index))` du polynôme secret, octet par octet.
///
/// Une part est un secret (assez de parts redonnent le secret) : ses données
/// sont effacées à la destruction, ne sont jamais affichées par `Debug` et ne
/// sortent que sérialisées dans un tampon effaçable.
pub struct Part {
    pub(crate) id_partage: IdPartage,
    pub(crate) seuil: u8,
    pub(crate) index: u8,
    pub(crate) donnees: Zeroizing<Vec<u8>>,
}

impl Part {
    /// Identifiant du partage auquel appartient la part.
    pub fn id_partage(&self) -> IdPartage {
        self.id_partage
    }

    /// Seuil k du partage.
    pub fn seuil(&self) -> u8 {
        self.seuil
    }

    /// Index x de la part (jamais 0).
    pub fn index(&self) -> u8 {
        self.index
    }

    /// Longueur du secret partagé, en octets.
    pub fn longueur(&self) -> usize {
        self.donnees.len()
    }

    /// Sérialise la part (format v1) dans un tampon effacé à la destruction.
    pub fn vers_octets(&self) -> Zeroizing<Vec<u8>> {
        let mut sortie =
            Zeroizing::new(Vec::with_capacity(TAILLE_ENTETE_PART + self.donnees.len()));
        sortie.extend_from_slice(&MAGIQUE_PART);
        sortie.extend_from_slice(&VERSION_PART.to_be_bytes());
        sortie.extend_from_slice(&self.id_partage.0);
        sortie.push(self.seuil);
        sortie.push(self.index);
        // Invariant : 1 ≤ longueur ≤ TAILLE_MAX_SECRET < 2^16, garanti par
        // `partager` et `depuis_octets`, seuls constructeurs.
        let longueur = u16::try_from(self.donnees.len()).unwrap_or(u16::MAX);
        sortie.extend_from_slice(&longueur.to_be_bytes());
        sortie.extend_from_slice(&self.donnees);
        sortie
    }

    /// Lit une part sérialisée (format v1), strictement.
    pub fn depuis_octets(octets: &[u8]) -> Result<Self, ErreurFormat> {
        let mut l = Lecteur(octets);
        if l.prendre(8)? != MAGIQUE_PART {
            return Err(ErreurFormat::MagiqueInconnue);
        }
        let version = l.u16()?;
        if version != VERSION_PART {
            return Err(ErreurFormat::VersionNonPriseEnCharge(version));
        }
        let mut id = [0u8; 16];
        id.copy_from_slice(l.prendre(16)?);
        let seuil = l.u8()?;
        if seuil < 2 {
            return Err(ErreurFormat::SeuilInvalide(seuil));
        }
        let index = l.u8()?;
        if index == 0 {
            return Err(ErreurFormat::IndexNul);
        }
        let longueur = l.u16()?;
        if longueur == 0 || usize::from(longueur) > TAILLE_MAX_SECRET {
            return Err(ErreurFormat::LongueurInvalide(longueur));
        }
        let donnees = Zeroizing::new(l.prendre(usize::from(longueur))?.to_vec());
        if !l.0.is_empty() {
            return Err(ErreurFormat::OctetsEnTrop);
        }
        Ok(Part {
            id_partage: IdPartage(id),
            seuil,
            index,
            donnees,
        })
    }
}

impl fmt::Debug for Part {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Part")
            .field("id_partage", &self.id_partage)
            .field("seuil", &self.seuil)
            .field("index", &self.index)
            .field("longueur", &self.donnees.len())
            .finish_non_exhaustive()
    }
}

/// Curseur de lecture sur une tranche.
struct Lecteur<'a>(&'a [u8]);

impl<'a> Lecteur<'a> {
    fn prendre(&mut self, n: usize) -> Result<&'a [u8], ErreurFormat> {
        if self.0.len() < n {
            return Err(ErreurFormat::Tronque);
        }
        let (tete, reste) = self.0.split_at(n);
        self.0 = reste;
        Ok(tete)
    }

    fn u8(&mut self) -> Result<u8, ErreurFormat> {
        Ok(self.prendre(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ErreurFormat> {
        let o = self.prendre(2)?;
        Ok(u16::from_be_bytes([o[0], o[1]]))
    }
}
