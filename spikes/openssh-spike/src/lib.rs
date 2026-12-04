//! Spike : le client OpenSSH comme moteur SSH encadré, piloté par Mayer.
//!
//! - [`config`] : génération de la configuration `-F` (unique source de
//!   configuration de ssh) et de la ligne de commande ;
//! - [`sandbox`] : bac à sable Linux (Landlock + seccomp) appliqué entre
//!   `fork` et `execve`, sans allocation ;
//! - [`session`] : lancement de ssh dans un pty (ou sur des tubes), sortie
//!   passée par `filtre-vt` avant tout « rendu » ;
//! - [`vault`] : coffre-agent de test (repris du spike libssh).
pub mod config;
pub mod sandbox;
pub mod session;
pub mod vault;

use std::path::PathBuf;
use std::process::Command;

pub fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}
pub fn fixtures_dir() -> PathBuf {
    root().join("fixtures")
}
/// Binaire ssh patché (crypto OpenSSL + transport hérité).
pub fn ssh_bin() -> PathBuf {
    root().join("build/openssh/ssh")
}
/// Binaire ssh tel que publié (référence).
pub fn ssh_vanilla_bin() -> PathBuf {
    root().join("build/openssh-vanilla/ssh")
}

/// Contenu courant du journal d'une instance sshd du conteneur de test.
pub fn sshd_log(container: &str, port: u16) -> String {
    let out = Command::new("docker")
        .args(["exec", container, "cat", &format!("/var/log/sshd-{port}.log")])
        .output()
        .expect("docker exec");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Lignes de journal sshd apparues depuis `before` (longueur précédente).
pub fn sshd_log_since(container: &str, port: u16, before: usize) -> String {
    let l = sshd_log(container, port);
    l.get(before..).unwrap_or("").to_string()
}
