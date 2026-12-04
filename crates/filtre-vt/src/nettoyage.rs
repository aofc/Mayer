//! Nettoyage des chaînes destinées à l'UI (titres, noms de fichiers,
//! notifications, URL) : retrait des contrôles C0/C1, de DEL et des
//! contrôles bidirectionnels (attaques de type « Trojan Source »).

/// `true` pour les caractères de contrôle de direction Unicode
/// (ALM, LRM, RLM, LRE/RLE/PDF/LRO/RLO, LRI/RLI/FSI/PDI).
pub fn est_controle_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// `true` pour un caractère à retirer de tout texte affiché hors grille :
/// C0, DEL, C1, bidi, séparateurs de ligne/paragraphe Unicode, BOM.
pub fn est_interdit_hors_grille(c: char) -> bool {
    c.is_control() // C0, DEL, C1
        || est_controle_bidi(c)
        || matches!(c, '\u{2028}' | '\u{2029}' | '\u{FEFF}')
}

/// Résultat détaillé d'un nettoyage, pour signaler toute modification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nettoye {
    /// Texte nettoyé.
    pub texte: String,
    /// Caractères retirés (contrôles, bidi…).
    pub retires: usize,
    /// Dont contrôles bidirectionnels.
    pub bidi: usize,
    /// `true` si le texte a été tronqué à la longueur maximale.
    pub tronque: bool,
}

/// Nettoie une chaîne (octets quelconques, décodés en UTF-8 avec
/// remplacement), la borne à `max` caractères et compte les retraits.
pub fn nettoyer_detail(octets: &[u8], max: usize) -> Nettoye {
    let mut r = Nettoye {
        texte: String::new(),
        retires: 0,
        bidi: 0,
        tronque: false,
    };
    let mut n = 0;
    for c in String::from_utf8_lossy(octets).chars() {
        if est_interdit_hors_grille(c) {
            r.retires += 1;
            r.bidi += usize::from(est_controle_bidi(c));
        } else if n < max {
            r.texte.push(c);
            n += 1;
        } else {
            r.tronque = true;
        }
    }
    r
}

/// Nettoie une chaîne (octets quelconques, décodés en UTF-8 avec
/// remplacement) et la borne à `max` caractères.
pub fn nettoyer(octets: &[u8], max: usize) -> String {
    nettoyer_detail(octets, max).texte
}

/// Joint des paramètres OSC (séparés par `;` par l'analyseur) puis nettoie.
pub fn joindre_nettoyer(params: &[&[u8]], max: usize) -> Nettoye {
    let mut brut = Vec::new();
    for (i, p) in params.iter().enumerate() {
        if i > 0 {
            brut.push(b';');
        }
        brut.extend_from_slice(p);
    }
    nettoyer_detail(&brut, max)
}

/// Décodage base64 standard minimal (tolère l'absence de bourrage).
/// Retourne `None` si un caractère est invalide.
pub fn decoder_base64(entree: &[u8]) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    }
    let mut sortie = Vec::with_capacity(entree.len() / 4 * 3);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &c in entree {
        if c == b'=' {
            break;
        }
        acc = (acc << 6) | val(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            sortie.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(sortie)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retire_c0_c1_bidi() {
        let t = "ti\u{1b}tre\u{9b}\u{202E}gpj.exe\u{2066}\u{7f}";
        assert_eq!(nettoyer(t.as_bytes(), 100), "titregpj.exe");
    }

    #[test]
    fn borne_la_longueur() {
        assert_eq!(nettoyer("ééééé".as_bytes(), 3), "ééé");
    }

    #[test]
    fn utf8_invalide_remplace() {
        assert_eq!(nettoyer(b"a\xffb", 10), "a\u{FFFD}b");
    }

    #[test]
    fn base64() {
        assert_eq!(decoder_base64(b"Zm9vLnR4dA==").unwrap(), b"foo.txt");
        assert_eq!(decoder_base64(b"Zm9v").unwrap(), b"foo");
        assert!(decoder_base64(b"Zm9v!").is_none());
    }
}
