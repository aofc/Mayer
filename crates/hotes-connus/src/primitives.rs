//! Primitives cryptographiques, confinées ici : aucun autre module n'importe
//! de crate cryptographique. Backend unique : OpenSSL 3.5 LTS (comme `coffre`).
//!
//! - SHA-256 : empreintes `SHA256:…` d'OpenSSH ;
//! - HMAC-SHA1 : noms d'hôtes hachés `|1|sel|hmac`. SHA-1 n'y sert qu'à
//!   **anonymiser** les noms (rendre la liste des hôtes illisible à qui lit le
//!   fichier) ; il n'intervient dans aucune décision d'authenticité. C'est le
//!   format d'OpenSSH, il n'existe pas de variante plus moderne ;
//! - aléa public (`RAND_bytes`) : sels des noms hachés et suffixes des
//!   fichiers temporaires. Rien de secret n'est manipulé par cette crate.

use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::rand::rand_bytes;
use openssl::sign::Signer;

/// Taille d'un condensat SHA-1 (et donc d'un HMAC-SHA1).
pub(crate) const TAILLE_SHA1: usize = 20;

/// Échec opaque d'une primitive OpenSSL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EchecPrimitive;

/// SHA-256.
pub(crate) fn sha256(donnees: &[u8]) -> [u8; 32] {
    openssl::sha::sha256(donnees)
}

/// HMAC-SHA1 (RFC 2104), clé = sel du nom haché.
pub(crate) fn hmac_sha1(cle: &[u8], donnees: &[u8]) -> Result<[u8; TAILLE_SHA1], EchecPrimitive> {
    let cle = PKey::hmac(cle).map_err(|_| EchecPrimitive)?;
    let mut signataire = Signer::new(MessageDigest::sha1(), &cle).map_err(|_| EchecPrimitive)?;
    signataire.update(donnees).map_err(|_| EchecPrimitive)?;
    let mut sortie = [0u8; TAILLE_SHA1];
    let n = signataire.sign(&mut sortie).map_err(|_| EchecPrimitive)?;
    if n != TAILLE_SHA1 {
        return Err(EchecPrimitive);
    }
    Ok(sortie)
}

/// Aléa pour une valeur publique (sel, suffixe de fichier) : `RAND_bytes`.
pub(crate) fn alea_public(sortie: &mut [u8]) -> Result<(), EchecPrimitive> {
    rand_bytes(sortie).map_err(|_| EchecPrimitive)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 2202, cas de test 1 et 2 de HMAC-SHA1.
    #[test]
    fn hmac_sha1_rfc2202() {
        let r = hmac_sha1(&[0x0b; 20], b"Hi There").unwrap();
        assert_eq!(hex(&r), "b617318655057264e28bc0b6fb378c8ef146be00");
        let r = hmac_sha1(b"Jefe", b"what do ya want for nothing?").unwrap();
        assert_eq!(hex(&r), "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
    }

    #[test]
    fn sha256_vide() {
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    fn hex(o: &[u8]) -> String {
        o.iter().map(|b| format!("{b:02x}")).collect()
    }
}
