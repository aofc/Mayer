//! Point 6 : vérification d'un certificat d'HÔTE OpenSSH côté application.
//!
//! libssh 0.12.2 accepte de négocier `ssh-ed25519-cert-v01@openssh.com` comme
//! algorithme de clé d'hôte et vérifie la signature d'échange de clés avec la
//! clé contenue dans le certificat, mais il ne vérifie NI la signature de
//! l'AC, NI la validité, NI les principals, et son parseur known_hosts
//! IGNORE les lignes `@cert-authority` / `@revoked` (knownhosts.c:284).
//! Ce module fait ce travail, avec OpenSSL pour la vérification Ed25519.
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Result};
use openssl::pkey::{Id, PKey};

use crate::vault::Rd;

#[derive(Debug)]
pub struct HostCert {
    pub key_id: String,
    pub principals: Vec<String>,
    pub cert_type: u32,
    pub valid_after: u64,
    pub valid_before: u64,
    pub ca_blob: Vec<u8>,
}

/// Décode un blob `ssh-ed25519-cert-v01@openssh.com` et vérifie la signature
/// de l'AC (seules les AC ed25519 sont gérées par le spike).
pub fn parse_and_verify_ed25519_cert(blob: &[u8]) -> Result<HostCert> {
    let mut r = Rd(blob);
    if r.str()? != "ssh-ed25519-cert-v01@openssh.com" {
        bail!("type de certificat non géré");
    }
    let _nonce = r.string()?;
    let _pk = r.string()?;
    let _serial = r.u64()?;
    let cert_type = r.u32()?;
    let key_id = r.str()?;
    let mut pr = Rd(r.string()?);
    let mut principals = Vec::new();
    while !pr.0.is_empty() {
        principals.push(pr.str()?);
    }
    let valid_after = r.u64()?;
    let valid_before = r.u64()?;
    let _crit = r.string()?;
    let _ext = r.string()?;
    let _reserved = r.string()?;
    let ca_blob = r.string()?.to_vec();
    let signed_len = blob.len() - r.0.len();
    let mut sig = Rd(r.string()?);
    if !r.0.is_empty() {
        bail!("octets en trop après la signature");
    }
    let sig_alg = sig.str()?;
    let sig_bytes = sig.string()?;
    let mut ca = Rd(&ca_blob);
    if ca.str()? != "ssh-ed25519" || sig_alg != "ssh-ed25519" {
        bail!("AC non ed25519 : non géré par le spike");
    }
    let ca_pk = PKey::public_key_from_raw_bytes(ca.string()?, Id::ED25519)?;
    let ok = openssl::sign::Verifier::new_without_digest(&ca_pk)?.verify_oneshot(sig_bytes, &blob[..signed_len])?;
    if !ok {
        bail!("signature de l'AC invalide");
    }
    Ok(HostCert { key_id, principals, cert_type, valid_after, valid_before, ca_blob })
}

fn glob(pat: &str, s: &str) -> bool {
    match pat.split_once('*') {
        None => pat == s,
        Some((a, b)) => s.starts_with(a) && s[a.len()..].ends_with(b) && s.len() >= a.len() + b.len(),
    }
}

/// Verdict « à la OpenSSH » : le certificat est signé par une AC listée en
/// `@cert-authority` pour `host_pattern_target` (ex. `[127.0.0.1]:23022`), est
/// un certificat d'hôte (type 2), est dans sa fenêtre de validité et contient
/// `hostname` dans ses principals.
pub fn check_host_cert(blob: &[u8], known_hosts: &Path, host_pattern_target: &str, hostname: &str) -> Result<HostCert> {
    let cert = parse_and_verify_ed25519_cert(blob)?;
    let ca_b64 = openssl::base64::encode_block(&cert.ca_blob);
    let trusted = std::fs::read_to_string(known_hosts)?.lines().any(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        f.len() >= 4
            && f[0] == "@cert-authority"
            && f[1].split(',').any(|p| glob(p, host_pattern_target) || glob(p, hostname))
            && f[3] == ca_b64
    });
    if !trusted {
        bail!("AC du certificat non listée en @cert-authority pour {host_pattern_target}");
    }
    if cert.cert_type != 2 {
        bail!("ce n'est pas un certificat d'hôte (type {})", cert.cert_type);
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    if now < cert.valid_after || now >= cert.valid_before {
        bail!("certificat hors de sa période de validité");
    }
    if !cert.principals.iter().any(|p| p == hostname) {
        bail!("{hostname} absent des principals {:?}", cert.principals);
    }
    Ok(cert)
}
