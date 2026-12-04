//! `russh-spike` : petit binaire utilitaire.
//!   russh-spike info         -> backend crypto, version OpenSSL liée
//!   russh-spike sk-pubkeys   -> lignes authorized_keys des clés FIDO2 virtuelles
use russh_spike::sk::{VirtualSk, SEED_ED25519, SEED_P256};

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("sk-pubkeys") => {
            println!("{}", VirtualSk::ed25519(SEED_ED25519).authorized_key_line());
            println!("{}", VirtualSk::ecdsa_p256(SEED_P256).authorized_key_line());
        }
        _ => {
            println!("russh            : 0.65.4");
            println!("backend crypto   : {}", russh_spike::crypto_backend());
            println!(
                "OpenSSL statique : {}",
                russh_spike::openssl_version().unwrap_or_else(|| "non lié".into())
            );
        }
    }
}
