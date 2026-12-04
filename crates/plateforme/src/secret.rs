//! Types porteurs de secrets.
//!
//! Règles communes :
//! - le contenu est effacé à la destruction (`Zeroizing`) ;
//! - `Debug` n'affiche jamais le contenu ;
//! - pas de `Clone`, pas de `Display`, pas de comparaison : toute copie ou
//!   tout accès passe par une méthode explicite (`exposer`).

use std::fmt;

use zeroize::{Zeroize, Zeroizing};

use crate::Erreur;

/// Taille en octets d'un [`Secret32`].
pub const TAILLE_SECRET: usize = 32;

/// Secret de 32 octets (clé de verrou, sortie hmac-secret…).
pub struct Secret32(Zeroizing<[u8; TAILLE_SECRET]>);

impl Secret32 {
    /// Prend possession d'un tableau. Attention : le tableau étant `Copy`,
    /// l'appelant reste responsable d'effacer sa propre copie ; préférer
    /// [`Secret32::depuis_tranche_effacee`] quand c'est possible.
    pub fn depuis_octets(octets: [u8; TAILLE_SECRET]) -> Self {
        Secret32(Zeroizing::new(octets))
    }

    /// Copie `source` puis l'efface. Échoue (sans rien effacer) si la
    /// longueur n'est pas exactement [`TAILLE_SECRET`].
    pub fn depuis_tranche_effacee(source: &mut [u8]) -> Result<Self, Erreur> {
        if source.len() != TAILLE_SECRET {
            return Err(Erreur::DonneesInvalides(format!(
                "secret de {} octets au lieu de {TAILLE_SECRET}",
                source.len()
            )));
        }
        let mut s = Zeroizing::new([0u8; TAILLE_SECRET]);
        s.copy_from_slice(source);
        source.zeroize();
        Ok(Secret32(s))
    }

    /// Accès en lecture au contenu. Ne pas copier le résultat hors d'un
    /// conteneur effacé à la destruction.
    pub fn exposer(&self) -> &[u8; TAILLE_SECRET] {
        &self.0
    }
}

impl fmt::Debug for Secret32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret32([MASQUÉ])")
    }
}

/// PIN d'un token FIDO2 (CTAP2 : au moins 4 caractères, au plus 63 octets
/// UTF-8, sans caractère nul).
pub struct Pin(Zeroizing<String>);

impl Pin {
    /// Valide et prend possession du PIN. La chaîne est effacée même en cas
    /// de refus.
    pub fn nouveau(pin: String) -> Result<Self, Erreur> {
        let pin = Zeroizing::new(pin);
        let caracteres = pin.chars().count();
        if caracteres < 4 {
            return Err(Erreur::DonneesInvalides(
                "PIN trop court (4 caractères minimum)".into(),
            ));
        }
        if pin.len() > 63 {
            return Err(Erreur::DonneesInvalides(
                "PIN trop long (63 octets maximum)".into(),
            ));
        }
        if pin.contains('\0') {
            return Err(Erreur::DonneesInvalides(
                "PIN contenant un caractère nul".into(),
            ));
        }
        Ok(Pin(pin))
    }

    /// Accès en lecture au PIN.
    pub fn exposer(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pin([MASQUÉ])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_ne_montre_pas_le_secret() {
        let s = Secret32::depuis_octets([0xAB; 32]);
        let d = format!("{s:?}");
        assert_eq!(d, "Secret32([MASQUÉ])");
        assert!(!d.to_lowercase().contains("ab"));
        let p = Pin::nouveau("123456".into()).unwrap();
        assert_eq!(format!("{p:?}"), "Pin([MASQUÉ])");
        assert_eq!(format!("{:?}", Some(&p)), "Some(Pin([MASQUÉ]))");
    }

    #[test]
    fn tranche_effacee_apres_copie() {
        let mut src = [7u8; 32];
        let s = Secret32::depuis_tranche_effacee(&mut src).unwrap();
        assert_eq!(s.exposer(), &[7u8; 32]);
        assert_eq!(src, [0u8; 32]);
    }

    #[test]
    fn tranche_de_mauvaise_taille_refusee_et_intacte() {
        let mut src = [7u8; 31];
        assert!(matches!(
            Secret32::depuis_tranche_effacee(&mut src),
            Err(Erreur::DonneesInvalides(_))
        ));
        assert_eq!(src, [7u8; 31]);
    }

    #[test]
    fn validation_du_pin() {
        assert!(Pin::nouveau("123".into()).is_err());
        assert!(Pin::nouveau("1234".into()).is_ok());
        // 4 caractères multi-octets : accepté.
        assert!(Pin::nouveau("éèàù".into()).is_ok());
        assert!(Pin::nouveau("a".repeat(63)).is_ok());
        assert!(Pin::nouveau("a".repeat(64)).is_err());
        assert!(Pin::nouveau("12\u{0}3".into()).is_err());
        assert_eq!(Pin::nouveau("4321".into()).unwrap().exposer(), "4321");
    }
}
