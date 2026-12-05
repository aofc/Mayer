//! Primitives cryptographiques, isolées derrière une interface minimale.
//!
//! Tout le reste de la crate passe par ce module : aucun autre module
//! n'importe de crate cryptographique. Backend : **OpenSSL 3.5 LTS**
//! (compilé depuis les sources, lié statiquement), via le crate `openssl` :
//!
//! - AEAD : AES-256-GCM-SIV (RFC 8452), obtenu par `EVP_CIPHER_fetch`
//!   (fournisseur par défaut, OpenSSL ≥ 3.2) ; résistant à la réutilisation
//!   de nonce. Remplace XChaCha20-Poly1305, absent d'OpenSSL (voir `NOTES.md`).
//! - HKDF-SHA-512 : `EVP_KDF` « HKDF ».
//! - Argon2id : `EVP_KDF` « ARGON2ID » (OpenSSL ≥ 3.2).
//! - SHA-256 : `SHA256_*`.
//! - Aléa : `RAND_priv_bytes` pour les secrets, `RAND_bytes` pour les valeurs
//!   publiques (sels, nonces, identifiants), comme le recommande OpenSSL.
//!
//! Aucune fonction ici ne journalise ni ne formate de secret.

use openssl::cipher::Cipher;
use openssl::cipher_ctx::CipherCtx;
use openssl::kdf::{HkdfMode, argon2id as ossl_argon2id, hkdf};
use openssl::md::Md;
use openssl::rand::{rand_bytes, rand_priv_bytes};
use openssl::sha::Sha256;
use zeroize::{Zeroize, Zeroizing};

/// Taille d'une clé symétrique (DEK, KEK, facteur normalisé) : 256 bits.
pub(crate) const TAILLE_CLE: usize = 32;
/// Taille du nonce AES-GCM-SIV : 96 bits (RFC 8452).
pub(crate) const TAILLE_NONCE: usize = 12;
/// Taille de l'étiquette d'authentification.
pub(crate) const TAILLE_ETIQUETTE: usize = 16;

/// Nom de l'algorithme AEAD auprès du fournisseur OpenSSL.
const NOM_AEAD: &str = "AES-256-GCM-SIV";

/// Clé symétrique de 256 bits, effacée à la destruction. Pas de `Debug`.
pub(crate) type Cle = Zeroizing<[u8; TAILLE_CLE]>;

/// Échec opaque d'une primitive. Volontairement sans détail : un échec
/// d'authentification ne doit rien révéler de plus que « refusé ».
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EchecPrimitive;

/// Aléa pour une valeur publique (sel, nonce, identifiant) : `RAND_bytes`.
pub(crate) fn alea_public(sortie: &mut [u8]) -> Result<(), EchecPrimitive> {
    rand_bytes(sortie).map_err(|_| EchecPrimitive)
}

/// Nouvelle clé secrète aléatoire de 256 bits : `RAND_priv_bytes`.
pub(crate) fn cle_aleatoire() -> Result<Cle, EchecPrimitive> {
    let mut cle = Zeroizing::new([0u8; TAILLE_CLE]);
    rand_priv_bytes(cle.as_mut_slice()).map_err(|_| EchecPrimitive)?;
    Ok(cle)
}

/// HKDF-SHA-512 (RFC 5869) : extraction avec `sel`, puis expansion avec `info`
/// vers une clé de 256 bits.
pub(crate) fn hkdf_sha512(sel: &[u8], ikm: &[u8], info: &[u8]) -> Result<Cle, EchecPrimitive> {
    let mut sortie = Zeroizing::new([0u8; TAILLE_CLE]);
    hkdf(
        Md::sha512(),
        ikm,
        Some(sel),
        Some(info),
        HkdfMode::ExtractAndExpand,
        None,
        sortie.as_mut_slice(),
    )
    .map_err(|_| EchecPrimitive)?;
    Ok(sortie)
}

/// Argon2id (RFC 9106, version 0x13) vers une clé de 256 bits.
///
/// `m_kio` en kibioctets, `t` passes, `p` voies.
pub(crate) fn argon2id(
    secret: &[u8],
    sel: &[u8],
    m_kio: u32,
    t: u32,
    p: u32,
) -> Result<Cle, EchecPrimitive> {
    let mut sortie = Zeroizing::new([0u8; TAILLE_CLE]);
    ossl_argon2id(
        None,
        secret,
        sel,
        None,
        None,
        t,
        p,
        m_kio,
        sortie.as_mut_slice(),
    )
    .map_err(|_| EchecPrimitive)?;
    Ok(sortie)
}

/// Égalité de deux secrets en temps constant (`CRYPTO_memcmp`). Des
/// longueurs différentes (publiques) rendent `false` sans comparer.
pub(crate) fn egal_temps_constant(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && openssl::memcmp::eq(a, b)
}

/// SHA-256 (sert uniquement à condenser des identifiants publics).
pub(crate) fn sha256(morceaux: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for m in morceaux {
        h.update(m);
    }
    h.finish()
}

fn aead() -> Result<Cipher, EchecPrimitive> {
    Cipher::fetch(None, NOM_AEAD, None).map_err(|_| EchecPrimitive)
}

/// Chiffre `clair` avec AES-256-GCM-SIV ; renvoie `chiffré ‖ étiquette`.
pub(crate) fn aead_chiffrer(
    cle: &[u8; TAILLE_CLE],
    nonce: &[u8; TAILLE_NONCE],
    aad: &[u8],
    clair: &[u8],
) -> Result<Vec<u8>, EchecPrimitive> {
    let algo = aead()?;
    let mut ctx = CipherCtx::new().map_err(|_| EchecPrimitive)?;
    // Marge d'un bloc : `cipher_update` exige une sortie au moins aussi
    // grande que l'entrée plus la taille de bloc annoncée.
    let mut tampon = vec![0u8; clair.len() + 2 * TAILLE_ETIQUETTE];
    let resultat = (|| {
        ctx.encrypt_init(Some(&algo), Some(cle), Some(nonce))?;
        ctx.cipher_update(aad, None)?;
        // GCM-SIV (deux passes) n'accepte le message qu'en un seul appel.
        let mut n = ctx.cipher_update(clair, Some(&mut tampon))?;
        n += ctx.cipher_final(&mut tampon[n..])?;
        let mut etiquette = [0u8; TAILLE_ETIQUETTE];
        ctx.tag(&mut etiquette)?;
        Ok::<_, openssl::error::ErrorStack>((n, etiquette))
    })();
    match resultat {
        Ok((n, etiquette)) if n == clair.len() => {
            tampon.truncate(n);
            tampon.extend_from_slice(&etiquette);
            Ok(tampon)
        }
        _ => {
            // Le tampon peut contenir des restes : on l'efface.
            tampon.zeroize();
            Err(EchecPrimitive)
        }
    }
}

/// Déchiffre `chiffré ‖ étiquette` ; le clair n'est jamais rendu si
/// l'étiquette est invalide (et le tampon est alors effacé).
pub(crate) fn aead_dechiffrer(
    cle: &[u8; TAILLE_CLE],
    nonce: &[u8; TAILLE_NONCE],
    aad: &[u8],
    chiffre: &[u8],
) -> Result<Zeroizing<Vec<u8>>, EchecPrimitive> {
    let longueur = chiffre
        .len()
        .checked_sub(TAILLE_ETIQUETTE)
        .ok_or(EchecPrimitive)?;
    let (corps, etiquette) = chiffre.split_at(longueur);
    let algo = aead()?;
    let mut ctx = CipherCtx::new().map_err(|_| EchecPrimitive)?;
    let mut tampon = Zeroizing::new(vec![0u8; longueur + 2 * TAILLE_ETIQUETTE]);
    let n = (|| {
        ctx.decrypt_init(Some(&algo), Some(cle), Some(nonce))?;
        // GCM-SIV : l'étiquette sert d'IV au CTR, elle doit être connue avant.
        ctx.set_tag(etiquette)?;
        ctx.cipher_update(aad, None)?;
        let mut n = ctx.cipher_update(corps, Some(&mut tampon))?;
        n += ctx.cipher_final(&mut tampon[n..])?;
        Ok::<_, openssl::error::ErrorStack>(n)
    })()
    .map_err(|_| EchecPrimitive)?;
    if n != longueur {
        return Err(EchecPrimitive);
    }
    tampon.truncate(n);
    Ok(tampon)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn de_hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Vecteurs AES-256-GCM-SIV de la RFC 8452, annexe C.2.
    #[test]
    fn aes256gcmsiv_vecteurs_rfc8452() {
        // (clé, nonce, aad, clair, chiffré ‖ étiquette)
        let cas = [
            (
                "0100000000000000000000000000000000000000000000000000000000000000",
                "030000000000000000000000",
                "",
                "",
                "07f5f4169bbf55a8400cd47ea6fd400f",
            ),
            (
                "0100000000000000000000000000000000000000000000000000000000000000",
                "030000000000000000000000",
                "",
                "0100000000000000",
                "c2ef328e5c71c83b843122130f7364b761e0b97427e3df28",
            ),
            (
                "0100000000000000000000000000000000000000000000000000000000000000",
                "030000000000000000000000",
                "01",
                "0200000000000000",
                "1de22967237a813291213f267e3b452f02d01ae33e4ec854",
            ),
        ];
        for (cle, nonce, aad, clair, attendu) in cas {
            let cle: [u8; 32] = de_hex(cle).try_into().unwrap();
            let nonce: [u8; 12] = de_hex(nonce).try_into().unwrap();
            let (aad, clair, attendu) = (de_hex(aad), de_hex(clair), de_hex(attendu));
            let chiffre = aead_chiffrer(&cle, &nonce, &aad, &clair).unwrap();
            assert_eq!(chiffre, attendu);
            let rendu = aead_dechiffrer(&cle, &nonce, &aad, &chiffre).unwrap();
            assert_eq!(rendu.as_slice(), clair.as_slice());
            let mut altere = chiffre.clone();
            *altere.last_mut().unwrap() ^= 1;
            assert!(aead_dechiffrer(&cle, &nonce, &aad, &altere).is_err());
        }
    }

    #[test]
    fn hkdf_sha512_depend_de_chaque_entree() {
        let a = hkdf_sha512(b"sel", b"ikm", b"info").unwrap();
        assert_ne!(*a, *hkdf_sha512(b"sel2", b"ikm", b"info").unwrap());
        assert_ne!(*a, *hkdf_sha512(b"sel", b"ikm2", b"info").unwrap());
        assert_ne!(*a, *hkdf_sha512(b"sel", b"ikm", b"info2").unwrap());
    }

    #[test]
    fn dechiffrement_refuse_chiffre_trop_court() {
        let cle = [0u8; 32];
        let nonce = [0u8; 12];
        assert!(aead_dechiffrer(&cle, &nonce, b"", &[0u8; 15]).is_err());
    }

    #[test]
    fn egalite_temps_constant() {
        assert!(egal_temps_constant(b"", b""));
        assert!(egal_temps_constant(&[7; 32], &[7; 32]));
        assert!(!egal_temps_constant(&[7; 32], &[7; 31]));
        let mut autre = [7u8; 32];
        autre[31] = 8;
        assert!(!egal_temps_constant(&[7; 32], &autre));
    }

    #[test]
    fn version_openssl_lts() {
        // Garde-fou : on lie bien la 3.5 LTS épinglée.
        let v = openssl::version::number();
        assert_eq!(v >> 20, 0x305, "OpenSSL inattendu : {v:#x}");
    }

    /// Tests croisés : OpenSSL et RustCrypto donnent exactement les mêmes
    /// sorties (RustCrypto n'est qu'une dépendance de test).
    mod croises {
        use super::super::*;
        use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(64))]

            #[test]
            fn aead_identique_a_rustcrypto(
                cle in proptest::array::uniform32(any::<u8>()),
                nonce in proptest::array::uniform12(any::<u8>()),
                aad in proptest::collection::vec(any::<u8>(), 0..64),
                clair in proptest::collection::vec(any::<u8>(), 0..300),
            ) {
                let ossl = aead_chiffrer(&cle, &nonce, &aad, &clair).unwrap();
                let rc = aes_gcm_siv::Aes256GcmSiv::new_from_slice(&cle)
                    .unwrap()
                    .encrypt(&nonce.into(), Payload { msg: &clair, aad: &aad })
                    .unwrap();
                prop_assert_eq!(&ossl, &rc);
                let rendu = aead_dechiffrer(&cle, &nonce, &aad, &rc).unwrap();
                prop_assert_eq!(rendu.as_slice(), clair.as_slice());
            }

            #[test]
            fn hkdf_identique_a_rustcrypto(
                sel in proptest::collection::vec(any::<u8>(), 0..64),
                ikm in proptest::collection::vec(any::<u8>(), 1..200),
                info in proptest::collection::vec(any::<u8>(), 0..200),
            ) {
                let ossl = hkdf_sha512(&sel, &ikm, &info).unwrap();
                let mut rc = [0u8; 32];
                hkdf::Hkdf::<sha2::Sha512>::new(Some(&sel), &ikm)
                    .expand(&info, &mut rc)
                    .unwrap();
                prop_assert_eq!(*ossl, rc);
            }
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(8))]

            #[test]
            fn argon2id_identique_a_rustcrypto(
                secret in proptest::collection::vec(any::<u8>(), 1..64),
                sel in proptest::collection::vec(any::<u8>(), 8..32),
                t in 1u32..3,
                p in 1u32..4,
            ) {
                let m = 32 * p;
                let ossl = argon2id(&secret, &sel, m, t, p).unwrap();
                let params = argon2::Params::new(m, t, p, Some(32)).unwrap();
                let mut rc = [0u8; 32];
                argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
                    .hash_password_into(&secret, &sel, &mut rc)
                    .unwrap();
                prop_assert_eq!(*ossl, rc);
            }
        }

        #[test]
        fn sha256_identique_a_rustcrypto() {
            use sha2::Digest;
            let attendu: [u8; 32] = sha2::Sha256::digest(b"abcdef").into();
            assert_eq!(sha256(&[b"abc", b"def"]), attendu);
        }
    }
}
