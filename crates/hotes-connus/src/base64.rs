//! Base64 standard (RFC 4648 §4), strict. Ce n'est pas de la cryptographie :
//! écrit ici pour maîtriser la rigueur du décodage (aucun caractère hors
//! alphabet, remplissage obligatoire et exact, bits de fin nuls), comme
//! `b64_pton` d'OpenSSH.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encode, avec ou sans remplissage `=`.
pub(crate) fn encoder(donnees: &[u8], remplissage: bool) -> String {
    let mut s = String::with_capacity(donnees.len().div_ceil(3) * 4);
    for bloc in donnees.chunks(3) {
        let b0 = bloc[0];
        let b1 = bloc.get(1).copied().unwrap_or(0);
        let b2 = bloc.get(2).copied().unwrap_or(0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        let car = |i: u32| char::from(ALPHABET[((n >> (18 - 6 * i)) & 0x3f) as usize]);
        s.push(car(0));
        s.push(car(1));
        if bloc.len() > 1 {
            s.push(car(2));
        } else if remplissage {
            s.push('=');
        }
        if bloc.len() > 2 {
            s.push(car(3));
        } else if remplissage {
            s.push('=');
        }
    }
    s
}

fn valeur(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some(u32::from(c - b'A')),
        b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Décode une chaîne base64 remplie, sous forme canonique. `None` si invalide.
pub(crate) fn decoder(texte: &[u8]) -> Option<Vec<u8>> {
    if texte.is_empty() || !texte.len().is_multiple_of(4) {
        return None;
    }
    let mut sortie = Vec::with_capacity(texte.len() / 4 * 3);
    let (blocs, _) = texte.as_chunks::<4>();
    let nb_blocs = blocs.len();
    for (i, bloc) in blocs.iter().enumerate() {
        let dernier = i + 1 == nb_blocs;
        let rempl = bloc.iter().rev().take_while(|&&c| c == b'=').count();
        if rempl > 2 || (rempl > 0 && !dernier) {
            return None;
        }
        let mut n = 0u32;
        for &c in &bloc[..4 - rempl] {
            n = (n << 6) | valeur(c)?;
        }
        n <<= 6 * rempl as u32;
        let octets = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        let utiles = 3 - rempl;
        // Bits de fin non nuls : encodage non canonique, refusé.
        if octets[utiles..].iter().any(|&o| o != 0) {
            return None;
        }
        sortie.extend_from_slice(&octets[..utiles]);
    }
    Some(sortie)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4648() {
        for (clair, code) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encoder(clair.as_bytes(), true), code);
            if !clair.is_empty() {
                assert_eq!(decoder(code.as_bytes()).unwrap(), clair.as_bytes());
            }
        }
        assert_eq!(encoder(b"f", false), "Zg");
    }

    #[test]
    fn refus() {
        for mauvais in [
            "", "Zg", "Zg=", "Z===", "Zh==", "Zm9=", "Zg==Zg==", "Zm9v!A==", "Zm 9v", "====",
        ] {
            assert!(decoder(mauvais.as_bytes()).is_none(), "{mauvais}");
        }
    }

    #[test]
    fn croise_openssl() {
        let donnees: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
        for n in 0..donnees.len() {
            let attendu = openssl::base64::encode_block(&donnees[..n]);
            assert_eq!(encoder(&donnees[..n], true), attendu);
            if n > 0 {
                assert_eq!(decoder(attendu.as_bytes()).unwrap(), &donnees[..n]);
            }
        }
    }
}
