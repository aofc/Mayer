//! Détection de flux binaire (ex. `cat /bin/ls`, archive affichée par erreur).
//!
//! Heuristique, en flux, sur les octets bruts :
//! - signatures fortes (gzip, ELF, PNG, ZIP) : suspension immédiate ;
//! - signature faible (`%PDF-`, purement ASCII) : ne fait que deviner le type ;
//! - par bloc de [`BLOC`] octets : suspension si au moins [`SEUIL_NULS`]
//!   octets nuls, ou [`SEUIL_INVALIDES`] octets UTF-8 invalides, ou
//!   [`SEUIL_C0_RARES`] contrôles C0 inhabituels.
//!
//! Les seuils tolèrent un texte Latin-1 accentué (quelques % d'UTF-8 invalide)
//! mais pas un exécutable ou une archive.

use crate::evenement::TypeBinaire;

/// Taille d'un bloc d'observation.
pub const BLOC: usize = 256;
/// Octets nuls par bloc déclenchant la suspension.
pub const SEUIL_NULS: usize = 4;
/// Octets UTF-8 invalides par bloc déclenchant la suspension.
pub const SEUIL_INVALIDES: usize = 32;
/// Contrôles C0 inhabituels par bloc déclenchant la suspension.
pub const SEUIL_C0_RARES: usize = 16;
/// Distance (octets) pendant laquelle une signature faible reste pertinente.
const PORTEE_SIGNATURE: u64 = 4096;

const SIGNATURES_FORTES: &[(&[u8], TypeBinaire)] = &[
    (&[0x1F, 0x8B, 0x08], TypeBinaire::Gzip),
    (&[0x7F, b'E', b'L', b'F'], TypeBinaire::Elf),
    (
        &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A],
        TypeBinaire::Png,
    ),
    (&[b'P', b'K', 0x03, 0x04], TypeBinaire::Zip),
];
const SIGNATURE_PDF: &[u8] = b"%PDF-";

/// Classe d'un octet du point de vue « texte propre ».
fn est_c0_rare(b: u8) -> bool {
    matches!(b, 0x01..=0x06 | 0x10..=0x1A | 0x1C..=0x1F | 0x7F)
}

#[derive(Debug, Default)]
pub(crate) struct DetecteurBinaire {
    recents: [u8; 8],
    /// Octets de continuation UTF-8 encore attendus.
    utf8_attendus: u8,
    bloc_octets: usize,
    bloc_nuls: usize,
    bloc_invalides: usize,
    bloc_c0: usize,
    signature_faible: Option<(TypeBinaire, u64)>,
    /// Octets « propres » consécutifs (pour la reprise automatique).
    pub(crate) propres_consecutifs: usize,
}

impl DetecteurBinaire {
    pub(crate) fn reinitialiser(&mut self) {
        *self = Self::default();
    }

    /// Observe un octet. Retourne `Some(type)` si l'affichage doit être
    /// suspendu. Met aussi à jour le compteur d'octets propres consécutifs.
    pub(crate) fn observer(&mut self, b: u8, pos: u64) -> Option<TypeBinaire> {
        self.recents.copy_within(1.., 0);
        self.recents[7] = b;

        // Validation UTF-8 approximative (suffisante pour une heuristique).
        let mut invalide = false;
        if b < 0x80 {
            if self.utf8_attendus > 0 {
                invalide = true;
                self.utf8_attendus = 0;
            }
        } else if (0x80..=0xBF).contains(&b) {
            if self.utf8_attendus > 0 {
                self.utf8_attendus -= 1;
            } else {
                invalide = true;
            }
        } else {
            if self.utf8_attendus > 0 {
                invalide = true;
            }
            self.utf8_attendus = match b {
                0xC2..=0xDF => 1,
                0xE0..=0xEF => 2,
                0xF0..=0xF4 => 3,
                _ => {
                    invalide = true;
                    0
                }
            };
        }

        let nul = b == 0;
        let c0 = est_c0_rare(b);
        if nul || invalide || c0 {
            self.propres_consecutifs = 0;
        } else {
            self.propres_consecutifs = self.propres_consecutifs.saturating_add(1);
        }

        self.bloc_octets += 1;
        self.bloc_nuls += usize::from(nul);
        self.bloc_invalides += usize::from(invalide);
        self.bloc_c0 += usize::from(c0);

        for (sig, t) in SIGNATURES_FORTES {
            if self.recents.ends_with(sig) {
                return Some(*t);
            }
        }
        if self.recents.ends_with(SIGNATURE_PDF) {
            self.signature_faible = Some((TypeBinaire::Pdf, pos));
        }

        let declenche = self.bloc_nuls >= SEUIL_NULS
            || self.bloc_invalides >= SEUIL_INVALIDES
            || self.bloc_c0 >= SEUIL_C0_RARES;
        if self.bloc_octets >= BLOC || declenche {
            self.bloc_octets = 0;
            self.bloc_nuls = 0;
            self.bloc_invalides = 0;
            self.bloc_c0 = 0;
        }
        if declenche {
            let t = match self.signature_faible {
                Some((t, p)) if pos.saturating_sub(p) <= PORTEE_SIGNATURE => t,
                _ => TypeBinaire::Inconnu,
            };
            return Some(t);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn premier_declenchement(d: &[u8]) -> Option<(usize, TypeBinaire)> {
        let mut det = DetecteurBinaire::default();
        d.iter()
            .enumerate()
            .find_map(|(i, &b)| det.observer(b, i as u64).map(|t| (i, t)))
    }

    #[test]
    fn texte_ordinaire_ne_declenche_pas() {
        let t = "Bonjour, ceci est un texte accentué : éèàçù — « ok ».\r\n".repeat(200);
        assert_eq!(premier_declenchement(t.as_bytes()), None);
    }

    #[test]
    fn latin1_modere_ne_declenche_pas() {
        // Texte Latin-1 (é = 0xE9) : ~3 % d'octets invalides.
        let mut t = Vec::new();
        for _ in 0..100 {
            t.extend_from_slice(b"Le caf\xE9 est servi au jardin, merci bien. ");
        }
        assert_eq!(premier_declenchement(&t), None);
    }

    #[test]
    fn signatures_fortes() {
        assert_eq!(
            premier_declenchement(b"xx\x1f\x8b\x08\x00"),
            Some((4, TypeBinaire::Gzip))
        );
        assert_eq!(
            premier_declenchement(b"\x7fELF\x02\x01"),
            Some((3, TypeBinaire::Elf))
        );
        assert_eq!(
            premier_declenchement(b"\x89PNG\r\n\x1a\n"),
            Some((7, TypeBinaire::Png))
        );
        assert_eq!(
            premier_declenchement(b"PK\x03\x04"),
            Some((3, TypeBinaire::Zip))
        );
    }

    #[test]
    fn pdf_seul_ne_declenche_pas_mais_type_devine() {
        assert_eq!(premier_declenchement(b"%PDF-1.7\n"), None);
        let mut d = b"%PDF-1.7\n%".to_vec();
        d.extend_from_slice(&[0xE2, 0xE3, 0xCF, 0xD3]);
        d.extend(std::iter::repeat_n(0u8, 8));
        assert_eq!(
            premier_declenchement(&d).map(|x| x.1),
            Some(TypeBinaire::Pdf)
        );
    }

    #[test]
    fn octets_nuls() {
        assert!(premier_declenchement(b"a\0b\0c\0d\0").is_some());
    }
}
