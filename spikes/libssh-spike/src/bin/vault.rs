//! Coffre de test, PROCESSUS séparé du moteur.
//!
//!   vault serve --socket /chemin/sock --log /chemin/log [--fixtures D] ID...
//!   vault sk-pubkeys
//!
//! ID ∈ ed25519 | unknown | sk-ed25519 | sk-ecdsa | sk-ed25519-nouser | cert-<short|expired|wrongprinc|rogue>
use std::io::Write;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use libssh_spike::vault::{identity_by_name, serve_conn, Identity, SK_FLAG_USER_PRESENT};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("sk-pubkeys") => {
            println!("{}", Identity::sk_ed25519(SK_FLAG_USER_PRESENT)?.openssh_line()?);
            println!("{}", Identity::sk_ecdsa(SK_FLAG_USER_PRESENT)?.openssh_line()?);
            Ok(())
        }
        Some("serve") => serve(&args[1..]),
        _ => bail!("usage : vault serve --socket S --log L [--fixtures D] ID... | vault sk-pubkeys"),
    }
}

fn serve(args: &[String]) -> Result<()> {
    let (mut sock, mut logp, mut fx, mut names) = (None, None, libssh_spike::fixtures_dir(), vec![]);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--socket" => sock = it.next().map(PathBuf::from),
            "--log" => logp = it.next().map(PathBuf::from),
            "--fixtures" => fx = it.next().map(PathBuf::from).unwrap(),
            n => names.push(n.to_string()),
        }
    }
    let sock = sock.context("--socket")?;
    let logp = logp.context("--log")?;
    let mut ids = names.iter().map(|n| identity_by_name(&fx, n)).collect::<Result<Vec<_>>>()?;
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock)?;
    let mut logf = std::fs::OpenOptions::new().create(true).append(true).open(&logp)?;
    let pid = std::process::id();
    writeln!(logf, "vault[{pid}] prêt, identités : {names:?}")?;
    // Connexions traitées l'une après l'autre : suffisant pour le spike.
    for conn in listener.incoming() {
        let mut c = conn?;
        let mut log = |l: String| {
            let _ = writeln!(logf, "vault[{pid}] {l}");
        };
        if let Err(e) = serve_conn(&mut c, &mut ids, &mut log) {
            log(format!("connexion terminée sur erreur : {e}"));
        }
    }
    Ok(())
}
