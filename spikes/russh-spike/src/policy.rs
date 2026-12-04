//! Politique de vérification de la clé d'hôte côté client.
//!
//! russh 0.65.4 délègue entièrement la décision de confiance à
//! `Handler::check_server_key` (il vérifie seulement la signature de l'échange
//! de clés). Son module `known_hosts` ne connaît PAS `@cert-authority` ni
//! `@revoked` : on s'appuie donc sur le parseur `ssh_key::known_hosts` et on
//! implémente la logique OpenSSH nous-mêmes (cf. RAPPORT.md, point 6).

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Result};
use russh::keys::ssh_key::certificate::CertType;
use russh::keys::ssh_key::known_hosts::{Entry, HostPatterns, KnownHosts, Marker};
use russh::keys::ssh_key::public::KeyData;
use russh::keys::{HashAlg, PublicKeyOrCertificate};

#[derive(Debug, Clone)]
pub struct HostKeyPolicy {
    /// Contenu au format known_hosts (lignes simples, `@cert-authority`, `@revoked`).
    pub known_hosts: String,
    /// Taille minimale des clés RSA acceptées (bits).
    pub min_rsa_bits: u32,
    /// Refuser `ssh-rsa` (signature SHA-1) même si la négociation l'a retenu.
    pub refuse_sha1: bool,
    /// Accepter n'importe quelle clé (TOFU de test) — les contrôles RSA/SHA-1
    /// restent appliqués.
    pub accept_any: bool,
}

impl HostKeyPolicy {
    /// Politique durcie : RSA >= 3072, pas de SHA-1, known_hosts obligatoire.
    pub fn strict(known_hosts: impl Into<String>) -> Self {
        Self {
            known_hosts: known_hosts.into(),
            min_rsa_bits: 3072,
            refuse_sha1: true,
            accept_any: false,
        }
    }

    /// Accepte toute clé, mais garde les contrôles algorithmiques durcis.
    pub fn accept_any_hardened() -> Self {
        Self {
            known_hosts: String::new(),
            min_rsa_bits: 3072,
            refuse_sha1: true,
            accept_any: true,
        }
    }

    /// Comportement « laxiste » = ce que fait russh si l'appli ne contrôle rien.
    pub fn accept_anything() -> Self {
        Self {
            known_hosts: String::new(),
            min_rsa_bits: 0,
            refuse_sha1: false,
            accept_any: true,
        }
    }

    fn entries(&self) -> Result<Vec<Entry>> {
        KnownHosts::new(&self.known_hosts)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| anyhow!("known_hosts invalide : {e}"))
    }

    fn check_key_strength(&self, key: &KeyData, hash: Option<HashAlg>, is_cert: bool) -> Result<()> {
        if let Some(rsa) = key.rsa() {
            let bits = rsa.key_size();
            if bits < self.min_rsa_bits {
                bail!("clé RSA de {bits} bits refusée (minimum {})", self.min_rsa_bits);
            }
            // NB : on ne peut PAS détecter `ssh-rsa` ici : russh 0.65.4 passe
            // toujours hash_alg=None à check_server_key (cert.rs,
            // `impl From<PublicKey> for PublicKeyOrCertificate`). Le refus
            // SHA-1 se fait dans `check_negotiated` (appelé depuis kex_done).
            let _ = (hash, is_cert);
        }
        Ok(())
    }

    /// Vérifie les algorithmes négociés (appelé depuis `Handler::kex_done`,
    /// qui s'exécute après check_server_key mais AVANT toute authentification).
    pub fn check_negotiated(&self, names: &russh::Names) -> Result<()> {
        if self.refuse_sha1 && names.key == (russh::keys::Algorithm::Rsa { hash: None }) {
            bail!("algorithme de clé d'hôte ssh-rsa (SHA-1) refusé");
        }
        Ok(())
    }

    /// Vérifie la clé ou le certificat présenté par le serveur `host:port`.
    pub fn check(&self, host: &str, port: u16, key: &PublicKeyOrCertificate) -> Result<String> {
        let entries = self.entries()?;
        let revoked = |k: &KeyData| {
            entries.iter().any(|e| {
                e.marker() == Some(&Marker::Revoked) && e.public_key().key_data() == k
            })
        };
        match key {
            PublicKeyOrCertificate::PublicKey { key, hash_alg } => {
                self.check_key_strength(key.key_data(), *hash_alg, false)?;
                if revoked(key.key_data()) {
                    bail!("clé d'hôte révoquée (@revoked)");
                }
                if self.accept_any {
                    return Ok(format!("accepté (accept_any) {}", key.algorithm()));
                }
                let known = entries.iter().any(|e| {
                    e.marker().is_none()
                        && host_matches(e.host_patterns(), host, port)
                        && e.public_key().key_data() == key.key_data()
                });
                if known {
                    Ok(format!("clé connue {}", key.fingerprint(HashAlg::Sha256)))
                } else {
                    bail!("clé d'hôte inconnue pour {host}:{port}")
                }
            }
            PublicKeyOrCertificate::Certificate(cert) => {
                if cert.cert_type() != CertType::Host {
                    bail!("certificat de type {:?} présenté comme certificat d'hôte", cert.cert_type());
                }
                self.check_key_strength(cert.public_key(), None, true)?;
                if revoked(cert.public_key()) || revoked(cert.signature_key()) {
                    bail!("clé ou AC révoquée (@revoked)");
                }
                let cas: Vec<_> = entries
                    .iter()
                    .filter(|e| {
                        e.marker() == Some(&Marker::CertAuthority)
                            && host_matches(e.host_patterns(), host, port)
                    })
                    .map(|e| e.public_key().fingerprint(HashAlg::Sha256))
                    .collect();
                if cas.is_empty() {
                    // Comme OpenSSH : sans AC applicable, on retombe sur la
                    // clé brute du certificat.
                    let known = entries.iter().any(|e| {
                        e.marker().is_none()
                            && host_matches(e.host_patterns(), host, port)
                            && e.public_key().key_data() == cert.public_key()
                    });
                    if known || self.accept_any {
                        return Ok("certificat ignoré (aucune AC), clé brute connue".into());
                    }
                    bail!("aucune @cert-authority ne couvre {host}:{port} et clé inconnue");
                }
                let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
                // validate_at : signature de l'AC + AC de confiance + fenêtre de validité.
                cert.validate_at(now, cas.iter())
                    .map_err(|e| anyhow!("certificat d'hôte rejeté : {e}"))?;
                // OpenSSH : principals vides = refus pour un certificat d'hôte.
                if !cert.valid_principals().iter().any(|p| p == host) {
                    bail!("{host} absent des principals {:?}", cert.valid_principals());
                }
                if !cert.critical_options().is_empty() {
                    bail!("options critiques inconnues dans un certificat d'hôte");
                }
                Ok(format!(
                    "certificat d'hôte valide id={:?} principals={:?} AC={}",
                    cert.key_id(),
                    cert.valid_principals(),
                    cert.signature_key().fingerprint(HashAlg::Sha256)
                ))
            }
        }
    }
}

/// Correspondance d'un nom d'hôte avec des motifs known_hosts
/// (`host`, `[host]:port`, jokers `*`/`?`, négation `!`).
pub fn host_matches(p: &HostPatterns, host: &str, port: u16) -> bool {
    let name = if port == 22 {
        host.to_string()
    } else {
        format!("[{host}]:{port}")
    };
    match p {
        HostPatterns::Patterns(pats) => {
            let mut matched = false;
            for pat in pats {
                if let Some(neg) = pat.strip_prefix('!') {
                    if glob(neg, &name) {
                        return false;
                    }
                } else if glob(pat, &name) {
                    matched = true;
                }
            }
            matched
        }
        // Les noms hachés (HashKnownHosts) demandent HMAC-SHA1 : hors spike.
        HostPatterns::HashedName { .. } => false,
    }
}

fn glob(pat: &str, s: &str) -> bool {
    fn rec(p: &[u8], s: &[u8]) -> bool {
        match (p.first(), s.first()) {
            (None, None) => true,
            (Some(b'*'), _) => rec(&p[1..], s) || (!s.is_empty() && rec(p, &s[1..])),
            (Some(b'?'), Some(_)) => rec(&p[1..], &s[1..]),
            (Some(a), Some(b)) if a.eq_ignore_ascii_case(b) => rec(&p[1..], &s[1..]),
            _ => false,
        }
    }
    rec(pat.as_bytes(), s.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        let p: HostPatterns = "*.spike.test,!evil.spike.test".parse().unwrap();
        assert!(host_matches(&p, "sshd.spike.test", 22));
        assert!(!host_matches(&p, "evil.spike.test", 22));
        let p: HostPatterns = "[sshd.spike.test]:22022".parse().unwrap();
        assert!(host_matches(&p, "sshd.spike.test", 22022));
        assert!(!host_matches(&p, "sshd.spike.test", 22));
    }
}
