//! russh-spike : briques communes aux vérifications du jalon M1.
//!
//! Tout ce module est portable (macOS / Windows / Linux) : aucune API
//! spécifique à un OS. Les tests d'intégration (dossier `tests/`) pilotent un
//! sshd OpenSSH réel lancé dans Docker par `scripts/run-all.sh`.

pub mod policy;
pub mod probe;
pub mod sk;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use russh::client::{self, Handle};
use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PublicKey, PublicKeyOrCertificate};
use russh::{cipher, compression, kex, mac, ChannelMsg, Preferred};

pub use policy::HostKeyPolicy;

/// Backend crypto avec lequel russh a été compilé.
pub fn crypto_backend() -> &'static str {
    if cfg!(feature = "backend-aws-lc") {
        "aws-lc-rs"
    } else if cfg!(feature = "backend-ring") {
        "ring"
    } else {
        "aucun"
    }
}

/// Version d'OpenSSL liée statiquement dans le binaire (si la feature est active).
pub fn openssl_version() -> Option<String> {
    #[cfg(feature = "openssl-static")]
    {
        Some(format!(
            "{} (OPENSSL_VERSION_NUMBER=0x{:x})",
            openssl::version::version(),
            openssl::version::number()
        ))
    }
    #[cfg(not(feature = "openssl-static"))]
    {
        None
    }
}

// ---------------------------------------------------------------------------
// Environnement de test
// ---------------------------------------------------------------------------

/// Les tests « live » ne tournent que si `SPIKE_LIVE=1` (posé par run-all.sh).
pub fn live() -> bool {
    std::env::var("SPIKE_LIVE").map(|v| v == "1").unwrap_or(false)
}

pub fn host() -> String {
    std::env::var("SPIKE_HOST").unwrap_or_else(|_| "127.0.0.1".into())
}

pub fn port(var: &str, default: u16) -> u16 {
    std::env::var(var)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

pub fn fixtures_dir() -> PathBuf {
    std::env::var("SPIKE_FIXTURES")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures"))
}

pub fn fixture(name: &str) -> PathBuf {
    fixtures_dir().join(name)
}

pub fn read_fixture(name: &str) -> Result<String> {
    std::fs::read_to_string(fixture(name)).with_context(|| format!("lecture fixture {name}"))
}

// ---------------------------------------------------------------------------
// Configuration « durcie » recommandée pour le client
// ---------------------------------------------------------------------------

/// Préférences d'algorithmes durcies :
/// - KEX : mlkem768x25519 (PQ hybride) puis curve25519, aucun DH/ECDH NIST ;
/// - clés d'hôte : pas de `ssh-rsa` (SHA-1) ;
/// - certificats d'hôte annoncés (ed25519 / ecdsa / rsa-sha2) ;
/// - pas de compression.
pub fn hardened_preferred() -> Preferred {
    const KEX: &[kex::Name] = &[
        kex::MLKEM768X25519_SHA256,
        kex::CURVE25519,
        kex::CURVE25519_PRE_RFC_8731,
        kex::EXTENSION_SUPPORT_AS_CLIENT,
        kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
    ];
    const KEYS: &[Algorithm] = &[
        Algorithm::Ed25519,
        Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 },
        Algorithm::Ecdsa { curve: EcdsaCurve::NistP384 },
        Algorithm::Ecdsa { curve: EcdsaCurve::NistP521 },
        Algorithm::Rsa { hash: Some(HashAlg::Sha512) },
        Algorithm::Rsa { hash: Some(HashAlg::Sha256) },
    ];
    const CERTS: &[Algorithm] = &[
        Algorithm::Ed25519,
        Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 },
        Algorithm::Rsa { hash: Some(HashAlg::Sha512) },
        Algorithm::Rsa { hash: Some(HashAlg::Sha256) },
    ];
    const CIPHERS: &[cipher::Name] = &[
        cipher::CHACHA20_POLY1305,
        cipher::AES_256_GCM,
        cipher::AES_256_CTR,
    ];
    const MACS: &[mac::Name] = &[mac::HMAC_SHA512_ETM, mac::HMAC_SHA256_ETM];
    const COMP: &[compression::Name] = &[compression::NONE];
    Preferred {
        kex: KEX.into(),
        key: KEYS.into(),
        host_key_certificates: CERTS.into(),
        cipher: CIPHERS.into(),
        mac: MACS.into(),
        compression: COMP.into(),
    }
}

pub fn hardened_config() -> client::Config {
    client::Config {
        preferred: hardened_preferred(),
        inactivity_timeout: Some(Duration::from_secs(60)),
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------
// Handler qui enregistre ce qui se passe pendant la session
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
pub struct Observed {
    pub kex: Option<String>,
    pub host_key_algorithm: Option<String>,
    pub cipher: Option<String>,
    pub server_key: Option<String>,
    pub host_key_verdict: Option<std::result::Result<String, String>>,
    pub announced_hostkeys: Option<Vec<PublicKey>>,
    pub disconnect_reason: Option<String>,
}

pub type Shared = Arc<Mutex<Observed>>;

pub struct SpikeHandler {
    pub policy: HostKeyPolicy,
    pub host: String,
    pub port: u16,
    pub obs: Shared,
}

impl client::Handler for SpikeHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let desc = match key {
            PublicKeyOrCertificate::PublicKey { key, hash_alg } => format!(
                "clé {} hash={:?} {}",
                key.algorithm(),
                hash_alg,
                key.fingerprint(HashAlg::Sha256)
            ),
            PublicKeyOrCertificate::Certificate(c) => format!(
                "certificat {} id={:?} type={:?}",
                c.algorithm(),
                c.key_id(),
                c.cert_type()
            ),
        };
        let verdict = self.policy.check(&self.host, self.port, key);
        let ok = verdict.is_ok();
        let mut o = self.obs.lock().unwrap();
        o.server_key = Some(desc);
        o.host_key_verdict = Some(verdict.map_err(|e| format!("{e:#}")));
        Ok(ok)
    }

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &russh::Names,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let mut o = self.obs.lock().unwrap();
        o.kex = Some(names.kex.as_ref().to_string());
        o.host_key_algorithm = Some(names.key.to_string());
        o.cipher = Some(names.cipher.as_ref().to_string());
        if let Err(e) = self.policy.check_negotiated(names) {
            o.host_key_verdict = Some(Err(format!("{e:#}")));
            // Interrompt la connexion avant l'authentification.
            return Err(russh::Error::UnknownKey);
        }
        Ok(())
    }

    async fn openssh_ext_host_keys_announced(
        &mut self,
        keys: Vec<PublicKey>,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        self.obs.lock().unwrap().announced_hostkeys = Some(keys);
        Ok(())
    }

    async fn disconnected(
        &mut self,
        reason: client::DisconnectReason<Self::Error>,
    ) -> Result<(), Self::Error> {
        let s = format!("{reason:?}");
        self.obs.lock().unwrap().disconnect_reason = Some(s);
        match reason {
            client::DisconnectReason::ReceivedDisconnect(_) => Ok(()),
            client::DisconnectReason::Error(e) => Err(e),
        }
    }
}

/// Ouvre une connexion SSH (TCP + KEX + vérification de la clé d'hôte).
pub async fn connect(
    port: u16,
    config: client::Config,
    policy: HostKeyPolicy,
) -> Result<(Handle<SpikeHandler>, Shared)> {
    let obs: Shared = Default::default();
    let host = host();
    let handler = SpikeHandler {
        policy,
        host: host_alias(),
        port,
        obs: obs.clone(),
    };
    let h = client::connect(Arc::new(config), (host.as_str(), port), handler)
        .await
        .with_context(|| {
            format!(
                "connexion {host}:{port} (observé : {:?})",
                obs.lock().unwrap()
            )
        })?;
    Ok((h, obs))
}

/// Nom d'hôte « logique » utilisé pour la vérification (known_hosts, principals).
pub fn host_alias() -> String {
    std::env::var("SPIKE_HOST_ALIAS").unwrap_or_else(|_| "sshd.spike.test".into())
}

/// Exécute une commande et renvoie (stdout, code de sortie).
pub async fn exec<H: client::Handler>(h: &Handle<H>, cmd: &str) -> Result<(String, Option<u32>)> {
    let mut ch = h.channel_open_session().await?;
    ch.exec(true, cmd).await?;
    let mut out = Vec::new();
    let mut code = None;
    while let Some(msg) = ch.wait().await {
        match msg {
            ChannelMsg::Data { data } => out.extend_from_slice(&data),
            ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status),
            ChannelMsg::Eof | ChannelMsg::Close => {
                if code.is_some() {
                    break;
                }
            }
            _ => {}
        }
    }
    Ok((String::from_utf8_lossy(&out).into_owned(), code))
}

/// Logs sshd du conteneur (preuve côté serveur).
pub fn sshd_log(log_name: &str) -> Result<String> {
    let container =
        std::env::var("SPIKE_CONTAINER").unwrap_or_else(|_| "russh-spike-sshd".into());
    let out = std::process::Command::new("docker")
        .args(["exec", &container, "cat", &format!("/var/log/{log_name}")])
        .output()
        .context("docker exec")?;
    if !out.status.success() {
        bail!("docker exec a échoué : {}", String::from_utf8_lossy(&out.stderr));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Lignes de log sshd ajoutées depuis `since` (nombre d'octets lus auparavant).
pub fn sshd_log_since(log_name: &str, since: usize) -> Result<String> {
    let all = sshd_log(log_name)?;
    Ok(all.get(since..).unwrap_or("").to_string())
}

pub fn sshd_log_len(log_name: &str) -> usize {
    sshd_log(log_name).map(|s| s.len()).unwrap_or(0)
}

/// Affiche une preuve dans la sortie des tests (visible avec --nocapture).
#[macro_export]
macro_rules! evidence {
    ($point:expr, $($arg:tt)*) => {
        println!("[PREUVE {}] {}", $point, format!($($arg)*));
    };
}

#[cfg(test)]
mod tests {
    #[test]
    fn backend_is_selected() {
        assert_ne!(super::crypto_backend(), "aucun");
    }
}
