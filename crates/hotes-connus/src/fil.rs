//! Lecture du format fil SSH (RFC 4251 §5) : `uint32`, `uint64`, `string`,
//! `mpint`. Toute lecture est bornée par les données restantes.

use crate::erreur::ErreurCle;

pub(crate) struct Lecteur<'a> {
    donnees: &'a [u8],
    pos: usize,
}

impl<'a> Lecteur<'a> {
    pub(crate) fn nouveau(donnees: &'a [u8]) -> Self {
        Self { donnees, pos: 0 }
    }

    pub(crate) fn position(&self) -> usize {
        self.pos
    }

    pub(crate) fn fini(&self) -> bool {
        self.pos == self.donnees.len()
    }

    pub(crate) fn exiger_fin(&self) -> Result<(), ErreurCle> {
        if self.fini() {
            Ok(())
        } else {
            Err(ErreurCle::OctetsEnTrop)
        }
    }

    fn octets(&mut self, n: usize) -> Result<&'a [u8], ErreurCle> {
        let fin = self.pos.checked_add(n).ok_or(ErreurCle::Tronque)?;
        let tranche = self.donnees.get(self.pos..fin).ok_or(ErreurCle::Tronque)?;
        self.pos = fin;
        Ok(tranche)
    }

    pub(crate) fn u32(&mut self) -> Result<u32, ErreurCle> {
        let o = self.octets(4)?;
        Ok(u32::from_be_bytes([o[0], o[1], o[2], o[3]]))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, ErreurCle> {
        let o = self.octets(8)?;
        let mut t = [0u8; 8];
        t.copy_from_slice(o);
        Ok(u64::from_be_bytes(t))
    }

    pub(crate) fn chaine(&mut self) -> Result<&'a [u8], ErreurCle> {
        let n = self.u32()? as usize;
        self.octets(n)
    }

    /// `mpint` positif sous forme canonique ; renvoie sa longueur en bits.
    pub(crate) fn mpint_positif(&mut self) -> Result<u32, ErreurCle> {
        let o = self.chaine()?;
        let Some(&premier) = o.first() else {
            return Err(ErreurCle::EntierInvalide); // zéro
        };
        if premier & 0x80 != 0 {
            return Err(ErreurCle::EntierInvalide); // négatif
        }
        let significatifs = if premier == 0 {
            // Un zéro de tête n'est permis que devant un octet de bit fort à 1.
            match o.get(1) {
                Some(&b) if b & 0x80 != 0 => &o[1..],
                _ => return Err(ErreurCle::EntierInvalide),
            }
        } else {
            o
        };
        let bits = (significatifs.len() as u64) * 8 - u64::from(significatifs[0].leading_zeros());
        u32::try_from(bits).map_err(|_| ErreurCle::TropGrande)
    }
}

/// Écrit une `string` SSH.
pub(crate) fn ecrire_chaine(sortie: &mut Vec<u8>, donnees: &[u8]) {
    // Les longueurs sont bornées par TAILLE_MAX_CLE bien avant u32::MAX.
    sortie.extend_from_slice(&(donnees.len() as u32).to_be_bytes());
    sortie.extend_from_slice(donnees);
}
