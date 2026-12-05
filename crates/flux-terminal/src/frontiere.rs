//! Repérage des frontières sûres dans la sortie **filtrée** : positions où
//! l'on peut couper le flux sans couper un caractère UTF-8 ni une séquence
//! d'échappement en cours.
//!
//! La sortie de [`filtre_vt::Filtre`] est canonique (UTF-8 valide, aucun C1,
//! séquences ré-écrites par le filtre), mais l'automate reste défini pour
//! n'importe quel octet : un octet inattendu ne le bloque jamais.
//!
//! L'automate suit aussi le mode « collage entre crochets » (DEC 2004)
//! demandé par le serveur : `CSI ? … 2004 … h/l`, remis à zéro par RIS
//! (`ESC c`).

const ESC: u8 = 0x1B;
const BEL: u8 = 0x07;
const CAN: u8 = 0x18;
const SUB: u8 = 0x1A;

/// Longueur maximale d'une séquence CSI analysée pour le suivi des modes.
/// La forme canonique la plus longue (32 paramètres de 5 chiffres) tient
/// largement ; au-delà, la séquence est ignorée pour ce suivi seulement.
const MAX_CSI_SUIVI: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Etat {
    /// Hors séquence, hors caractère : frontière.
    Sol,
    /// Caractère UTF-8 en cours : nombre d'octets de continuation attendus.
    Utf8(u8),
    /// Après ESC.
    Esc,
    /// Après ESC et au moins un intermédiaire (0x20–0x2F).
    EscInter,
    /// Dans `ESC [` … jusqu'à l'octet final.
    Csi,
    /// Dans `ESC ]` … jusqu'à BEL ou ST.
    Osc,
    /// ESC vu dans un OSC (ST attendu).
    OscEsc,
    /// Dans `ESC P` (ou SOS/PM/APC) … jusqu'à ST.
    Chaine,
    /// ESC vu dans une chaîne DCS (ST attendu).
    ChaineEsc,
}

/// Automate de frontières. Démarre (et se trouve après chaque frontière)
/// dans l'état « sol ».
#[derive(Clone, Debug)]
pub(crate) struct Frontiere {
    etat: Etat,
    /// Octets du CSI en cours (entre `ESC [` et l'octet final), pour le
    /// suivi du mode 2004 ; `None` si trop long.
    csi: Option<Vec<u8>>,
    /// Dernier état connu du mode collage entre crochets.
    collage_crochets: bool,
}

impl Default for Frontiere {
    fn default() -> Self {
        Self {
            etat: Etat::Sol,
            csi: None,
            collage_crochets: false,
        }
    }
}

impl Frontiere {
    /// `true` si l'automate est à une frontière (rien d'entamé).
    pub(crate) fn a_frontiere(&self) -> bool {
        self.etat == Etat::Sol
    }

    /// Mode collage entre crochets, tel que demandé par le serveur.
    pub(crate) fn collage_crochets(&self) -> bool {
        self.collage_crochets
    }

    /// Consomme un octet ; renvoie `true` si l'on est à une frontière juste
    /// après lui.
    pub(crate) fn avancer(&mut self, b: u8) -> bool {
        self.etat = self.transition(self.etat, b);
        self.a_frontiere()
    }

    fn transition(&mut self, etat: Etat, b: u8) -> Etat {
        match etat {
            Etat::Sol => match b {
                ESC => Etat::Esc,
                0xC2..=0xDF => Etat::Utf8(1),
                0xE0..=0xEF => Etat::Utf8(2),
                0xF0..=0xF4 => Etat::Utf8(3),
                // ASCII, contrôles C0, octets isolés invalides : unités
                // d'un octet.
                _ => Etat::Sol,
            },
            Etat::Utf8(n) => match b {
                0x80..=0xBF if n > 1 => Etat::Utf8(n - 1),
                0x80..=0xBF => Etat::Sol,
                // Caractère interrompu (impossible en sortie du filtre) :
                // l'octet est traité comme un début d'unité.
                _ => self.transition(Etat::Sol, b),
            },
            Etat::Esc => match b {
                b'[' => {
                    self.csi = Some(Vec::new());
                    Etat::Csi
                }
                b']' => Etat::Osc,
                b'P' | b'X' | b'^' | b'_' => Etat::Chaine,
                0x20..=0x2F => Etat::EscInter,
                b'c' => {
                    // RIS : réinitialisation complète, modes compris.
                    self.collage_crochets = false;
                    Etat::Sol
                }
                0x30..=0x7E => Etat::Sol,
                ESC => Etat::Esc,
                CAN | SUB => Etat::Sol,
                // Contrôle C0 exécuté au milieu de la séquence.
                0x00..=0x1F => Etat::Esc,
                _ => Etat::Sol,
            },
            Etat::EscInter => match b {
                0x20..=0x2F => Etat::EscInter,
                0x30..=0x7E => Etat::Sol,
                ESC => Etat::Esc,
                CAN | SUB => Etat::Sol,
                0x00..=0x1F => Etat::EscInter,
                _ => Etat::Sol,
            },
            Etat::Csi => match b {
                0x40..=0x7E => {
                    self.fin_csi(b);
                    Etat::Sol
                }
                ESC => Etat::Esc,
                CAN | SUB => Etat::Sol,
                _ => {
                    if let Some(c) = &mut self.csi {
                        if c.len() < MAX_CSI_SUIVI {
                            c.push(b);
                        } else {
                            self.csi = None;
                        }
                    }
                    Etat::Csi
                }
            },
            Etat::Osc => match b {
                BEL | CAN | SUB => Etat::Sol,
                ESC => Etat::OscEsc,
                _ => Etat::Osc,
            },
            // ESC suivi d'autre chose que `\` : la chaîne est close et une
            // nouvelle séquence commence.
            Etat::OscEsc | Etat::ChaineEsc => match b {
                b'\\' => Etat::Sol,
                _ => self.transition(Etat::Esc, b),
            },
            Etat::Chaine => match b {
                ESC => Etat::ChaineEsc,
                CAN | SUB => Etat::Sol,
                _ => Etat::Chaine,
            },
        }
    }

    /// Fin d'un CSI : suivi de `CSI ? … 2004 … h/l`.
    fn fin_csi(&mut self, final_: u8) {
        let Some(c) = self.csi.take() else { return };
        let actif = match final_ {
            b'h' => true,
            b'l' => false,
            _ => return,
        };
        let Some(params) = c.strip_prefix(b"?") else {
            return;
        };
        if params.split(|&b| b == b';').any(|p| p == b"2004") {
            self.collage_crochets = actif;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Positions (après l'octet d'indice i) qui sont des frontières.
    fn frontieres(o: &[u8]) -> Vec<usize> {
        let mut f = Frontiere::default();
        o.iter()
            .enumerate()
            .filter_map(|(i, &b)| f.avancer(b).then_some(i + 1))
            .collect()
    }

    #[test]
    fn utf8_jamais_coupe() {
        // a (1) é (2) € (3) 😀 (4)
        let t = "aé€😀".as_bytes();
        assert_eq!(frontieres(t), vec![1, 3, 6, 10]);
    }

    #[test]
    fn sequences_entieres() {
        assert_eq!(frontieres(b"\x1b[1;31mx"), vec![7, 8]);
        assert_eq!(frontieres(b"\x1b]8;;http://a\x1b\\y"), vec![15, 16]);
        assert_eq!(frontieres(b"\x1b]2;t\x07z"), vec![6, 7]);
        assert_eq!(frontieres(b"\x1bPq#0~~\x1b\\"), vec![9]);
        assert_eq!(frontieres(b"\x1b(B\x1b#8\x1b7"), vec![3, 6, 8]);
    }

    #[test]
    fn sequence_inachevee_sans_frontiere() {
        assert!(frontieres(b"\x1b[38;2;1").is_empty());
        assert!(frontieres(b"\x1bPq#0~~~~").is_empty());
        assert!(frontieres(b"\x1b]52;c;aGk=").is_empty());
    }

    #[test]
    fn esc_interrompt_chaine() {
        // ESC suivi d'autre chose que `\` dans un OSC : nouvelle séquence.
        assert_eq!(frontieres(b"\x1b]0;t\x1b[m"), vec![8]);
    }

    #[test]
    fn suivi_collage_crochets() {
        let mut f = Frontiere::default();
        let mut passer = |o: &[u8]| {
            for &b in o {
                f.avancer(b);
            }
            f.collage_crochets()
        };
        assert!(passer(b"\x1b[?2004h"));
        assert!(!passer(b"\x1b[?1049;2004l"));
        assert!(passer(b"\x1b[?25;2004;1h"));
        // Mode ANSI 2004 (sans `?`) : autre chose, ignoré.
        assert!(passer(b"\x1b[2004l"));
        assert!(passer(b"\x1b[?20040l"));
        // RIS.
        assert!(!passer(b"\x1bc"));
    }
}
