//! Coffre de test, PROCESSUS séparé de ssh.
//!
//!   vault serve --socket S --log L [--fixtures D] [--deny-all | --host-key FICHIER.pub] ID...
//!   vault sk-pubkeys
//!
//! ID ∈ ed25519 | unknown | sk-ed25519 | sk-ecdsa | sk-ed25519-nouser | cert-<short|expired|wrongprinc|rogue>
//! Une connexion agent = un thread (ssh garde parfois la connexion ouverte).
use std::io::Write;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use openssh_spike::vault::{identity_by_name, serve_conn, Identity, Policy, SK_FLAG_USER_PRESENT};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("sk-pubkeys") => {
            println!("{}", Identity::sk_ed25519(SK_FLAG_USER_PRESENT)?.openssh_line()?);
            println!("{}", Identity::sk_ecdsa(SK_FLAG_USER_PRESENT)?.openssh_line()?);
            Ok(())
        }
        Some("serve") => serve(&args[1..]),
        _ => bail!("usage : vault serve --socket S --log L [--deny-all|--host-key F] ID... | vault sk-pubkeys"),
    }
}

fn serve(args: &[String]) -> Result<()> {
    let (mut sock, mut logp, mut fx, mut names) = (None, None, openssh_spike::fixtures_dir(), vec![]);
    let mut policy = Policy::Allow;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--socket" => sock = it.next().map(PathBuf::from),
            "--log" => logp = it.next().map(PathBuf::from),
            "--fixtures" => fx = it.next().map(PathBuf::from).context("--fixtures")?,
            "--deny-all" => policy = Policy::DenyAll,
            "--host-key" => {
                let line = std::fs::read_to_string(it.next().context("--host-key")?)?;
                let b64 = line.split_whitespace().nth(1).context("clé d'hôte vide")?;
                policy = Policy::HostKey(openssl::base64::decode_block(b64)?);
            }
            n => names.push(n.to_string()),
        }
    }
    let sock = sock.context("--socket")?;
    let logp = logp.context("--log")?;
    // Vérifie les identités une fois ; chaque connexion recharge les siennes
    // (pas de verrou tenu pendant toute une connexion agent).
    names.iter().map(|n| identity_by_name(&fx, n)).collect::<Result<Vec<_>>>()?;
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock)?;
    let logf = Arc::new(Mutex::new(std::fs::OpenOptions::new().create(true).append(true).open(&logp)?));
    let pid = std::process::id();
    writeln!(logf.lock().unwrap(), "vault[{pid}] prêt, identités : {names:?}, politique : {policy:?}")?;
    for conn in listener.incoming() {
        let mut c = conn?;
        let (names, fx, logf, policy) = (names.clone(), fx.clone(), logf.clone(), policy.clone());
        std::thread::spawn(move || {
            let mut log = |l: String| {
                let _ = writeln!(logf.lock().unwrap(), "vault[{pid}] {l}");
            };
            let mut ids = match names.iter().map(|n| identity_by_name(&fx, n)).collect::<Result<Vec<_>>>() {
                Ok(v) => v,
                Err(e) => return log(format!("identités : {e}")),
            };
            if let Err(e) = serve_conn(&mut c, &mut ids, &policy, &mut log) {
                log(format!("connexion terminée sur erreur : {e}"));
            }
        });
    }
    Ok(())
}
