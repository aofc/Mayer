//! libssh-spike : libssh 0.12.2 (backend OpenSSL 3.5 LTS statique) derrière
//! une frontière FFI Rust minimale, authentification signée par un coffre
//! externe via le protocole agent SSH.
//!
//! - `ffi`      : déclarations `extern "C"` écrites à la main (couche -sys) ;
//! - `ssh`      : enveloppe sûre (propriété, Drop, Result) ;
//! - `vault`    : coffre de test (processus séparé, crypto OpenSSL) ;
//! - `hostcert` : vérification applicative des certificats d'hôte.
pub mod ffi;
pub mod hostcert;
pub mod ssh;
pub mod vault;

use std::path::PathBuf;

pub fn live() -> bool {
    std::env::var("SPIKE_LIVE").map(|v| v == "1").unwrap_or(false)
}

pub fn fixtures_dir() -> PathBuf {
    std::env::var("SPIKE_FIXTURES")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures"))
}

pub fn fixture(name: &str) -> PathBuf {
    fixtures_dir().join(name)
}

/// Version d'OpenSSL réellement liée (même libcrypto.a que libssh).
pub fn openssl_version() -> String {
    format!("{} (0x{:x})", openssl::version::version(), openssl::version::number())
}
