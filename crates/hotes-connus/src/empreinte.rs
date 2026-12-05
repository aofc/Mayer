//! Empreintes SHA-256 et art visuel, au format d'OpenSSH.

use core::fmt;

use crate::base64;
use crate::primitives::sha256;

/// Empreinte SHA-256 d'une clé simple. S'affiche comme OpenSSH :
/// `SHA256:` suivi du base64 **sans remplissage** du condensat.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Empreinte([u8; 32]);

impl Empreinte {
    pub(crate) fn de_blob(blob: &[u8]) -> Self {
        Self(sha256(blob))
    }

    /// Condensat brut.
    pub fn octets(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Empreinte {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SHA256:{}", base64::encoder(&self.0, false))
    }
}

impl fmt::Debug for Empreinte {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

const BASE: usize = 8;
const HAUTEUR: usize = BASE + 1;
const LARGEUR: usize = BASE * 2 + 1;
const AUGMENTATION: &[u8] = b" .o+=*BOX@%&#/^SE";

/// « Drunken bishop » de `fingerprint_randomart()` (sshkey.c d'OpenSSH),
/// reproduit à l'identique, titre et pied compris.
pub(crate) fn art_visuel(nom_court: &str, bits: u32, empreinte: &Empreinte) -> String {
    let max = AUGMENTATION.len() - 1;
    let mut champ = [[0usize; HAUTEUR]; LARGEUR];
    let (mut x, mut y) = ((LARGEUR / 2) as isize, (HAUTEUR / 2) as isize);
    for &octet in empreinte.octets() {
        let mut entree = octet;
        for _ in 0..4 {
            x += if entree & 1 != 0 { 1 } else { -1 };
            y += if entree & 2 != 0 { 1 } else { -1 };
            x = x.clamp(0, LARGEUR as isize - 1);
            y = y.clamp(0, HAUTEUR as isize - 1);
            let case = &mut champ[x as usize][y as usize];
            if *case < max - 2 {
                *case += 1;
            }
            entree >>= 2;
        }
    }
    champ[LARGEUR / 2][HAUTEUR / 2] = max - 1;
    champ[x as usize][y as usize] = max;

    // snprintf dans un tampon de LARGEUR octets : au plus LARGEUR - 1 caractères ;
    // si « [type bits] » déborde, OpenSSH se rabat sur « [type] » (lui-même tronqué).
    let mut titre = format!("[{nom_court} {bits}]");
    if titre.len() > LARGEUR {
        titre = format!("[{nom_court}]");
    }
    titre.truncate(LARGEUR - 1);
    let pied = "[SHA256]";

    let mut s = String::with_capacity((LARGEUR + 3) * (HAUTEUR + 2));
    bordure(&mut s, &titre);
    s.push('\n');
    for y in 0..HAUTEUR {
        s.push('|');
        for colonne in &champ {
            s.push(char::from(AUGMENTATION[colonne[y].min(max)]));
        }
        s.push_str("|\n");
    }
    bordure(&mut s, pied);
    s
}

fn bordure(s: &mut String, texte: &str) {
    s.push('+');
    let avant = (LARGEUR - texte.len()) / 2;
    s.extend(core::iter::repeat_n('-', avant));
    s.push_str(texte);
    s.extend(core::iter::repeat_n('-', LARGEUR - avant - texte.len()));
    s.push('+');
}
