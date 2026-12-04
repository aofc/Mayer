//! Q1 : le ssh.exe construit contre OpenSSL 3.5 fonctionne-t-il ?
//! Version, algorithmes, interopérabilité (serveur russh : autre
//! implémentation de X25519, ML-KEM-768, ChaCha20-Poly1305, AES-GCM…).
#![cfg(windows)]
mod common;
use common::*;
use std::time::Duration;

use openssh_windows_spike::win::Sandbox;

#[test]
fn w1_version_et_algorithmes() {
    let out = std::process::Command::new(ssh_exe()).arg("-V").output().unwrap();
    let v = String::from_utf8_lossy(&out.stderr).trim().to_string();
    openssh_windows_spike::evidence(&format!("w1-{}", variant()), &format!("ssh -V : {v}"));
    let kex = std::process::Command::new(ssh_exe()).args(["-Q", "kex"]).output().unwrap();
    let kex = String::from_utf8_lossy(&kex.stdout).replace('\n', " ");
    openssh_windows_spike::evidence(&format!("w1-{}", variant()), &format!("ssh -Q kex : {kex}"));
    if patched() {
        assert!(v.contains("OpenSSL 3.5"), "pas OpenSSL 3.5 : {v}");
    }
    assert!(kex.contains("mlkem768x25519-sha256"));
}

/// Trois combinaisons : toute erreur dans X25519, ML-KEM, Poly1305 ou
/// AES-GCM (remplacés par OpenSSL dans notre build) casserait l'échange de
/// clés ou le premier paquet chiffré.
#[test]
fn w1_interop_kex_chiffrements() {
    for (i, (kex, cipher, mac)) in [
        ("mlkem768x25519-sha256", "chacha20-poly1305@openssh.com", "hmac-sha2-256-etm@openssh.com"),
        ("curve25519-sha256", "aes256-gcm@openssh.com", "hmac-sha2-256-etm@openssh.com"),
        ("diffie-hellman-group16-sha512", "aes128-ctr", "hmac-sha2-256-etm@openssh.com"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut s = setup(&format!("w1-interop-{i}"), false);
        s.params.kex = kex.into();
        s.params.request_tty = false;
        s.params.log_level = "DEBUG";
        s.params.injected_first = vec![format!("Ciphers {cipher}"), format!("MACs {mac}")];
        let mut c = s.launch(Sandbox::none(), &["echo", "interop"], &[], None, None);
        let code = c.wait(Duration::from_secs(30));
        let out = String::from_utf8_lossy(&c.stdout()).into_owned();
        let err = c.stderr();
        let neg: Vec<&str> = err.lines().filter(|l| l.contains("kex: algorithm:") || l.contains("kex: client->server cipher")).collect();
        s.ev(&format!("{kex} / {cipher} : code={code:?} sortie={out:?} négocié={neg:?}"));
        assert_eq!(code, Some(0), "stderr : {err}\nserveur : {:?}", s.srv.log());
        assert!(out.contains("exec-ok:echo interop"));
        assert!(err.contains(&format!("kex: algorithm: {kex}")), "{err}");
        assert!(err.contains(&format!("cipher: {cipher}")), "{err}");
    }
}
