//! Configuration ssh générée par Mayer : c'est la SEULE que ssh lit (`-F`).
//! Reprise de spikes/openssh-spike/src/config.rs, adaptée à Windows :
//! chemins Windows (antislashs doublés : `argv_split` d'OpenSSH les
//! interprète comme échappements), coffre = tube nommé.
//!
//! Règle de construction (inchangée) : options de sécurité en tête, hors de
//! tout bloc `Host` ; pour ssh, la première valeur lue l'emporte.
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};

/// Algorithmes dont toute la crypto passe par OpenSSL avec le binaire patché.
/// `mlkem768nistp256-sha256` (connu de 10.6 amont) est omis : Win32-OpenSSH
/// 10.4 ne le connaît pas forcément, et un nom inconnu est une erreur fatale.
pub const KEX: &str = "mlkem768x25519-sha256,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256";
pub const HOSTKEY_ALGS: &str = "ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com,ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp521-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256";
pub const PUBKEY_ALGS: &str = "ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com,ssh-ed25519,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256";
pub const CIPHERS: &str = "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr";
pub const MACS: &str = "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256";

#[derive(Clone, Debug)]
pub enum Transport {
    /// ssh ouvre lui-même la connexion TCP.
    Direct { ip: String, port: u16 },
    /// Mayer ouvre la connexion et la passe en fd 3 (patch 0002 +
    /// mécanisme d'héritage de descripteurs de Win32-OpenSSH).
    InheritedFd3,
}

#[derive(Clone, Debug)]
pub struct Params {
    pub transport: Transport,
    pub user: String,
    pub host_key_alias: String,
    pub known_hosts: PathBuf,
    /// Tube nommé du coffre, ex. `\\.\pipe\mayer-vault-1234`.
    pub agent: String,
    pub kex: String,
    pub log_level: &'static str,
    pub request_tty: bool,
    /// Lignes insérées AVANT les options de sécurité : tests adverses
    /// uniquement (simule un bogue de Mayer qui injecterait une option).
    pub injected_first: Vec<String>,
}

impl Params {
    pub fn new(transport: Transport, known_hosts: &Path, agent: &str) -> Params {
        Params {
            transport,
            user: "spike".into(),
            host_key_alias: "serveur.spike.test".into(),
            known_hosts: known_hosts.into(),
            agent: agent.into(),
            kex: KEX.into(),
            log_level: "VERBOSE",
            request_tty: true,
            injected_first: vec![],
        }
    }
}

/// Jeton simple : pas d'espace, de guillemet, de `%`, de contrôle, ni de `-` initial.
pub fn check_token(what: &str, s: &str) -> Result<()> {
    let ok = !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('-')
        && s.chars().all(|c| c.is_ascii_alphanumeric() || "._-:[]@".contains(c));
    if !ok {
        bail!("{what} refusé (caractères non autorisés) : {s:?}");
    }
    Ok(())
}

/// Chaîne de chemin écrite entre guillemets pour ssh_config :
/// `\` doublé (échappement d'`argv_split`), `%` doublé (jetons `%x`).
/// Refuse `"`, `'` et les contrôles.
pub fn quote(s: &str) -> Result<String> {
    if s.chars().any(|c| c == '"' || c == '\'' || c.is_control()) {
        bail!("chemin refusé : {s:?}");
    }
    Ok(format!("\"{}\"", s.replace('\\', "\\\\").replace('%', "%%")))
}

pub fn quote_path(p: &Path) -> Result<String> {
    let s = p.to_str().ok_or_else(|| anyhow::anyhow!("chemin non UTF-8"))?;
    quote(s)
}

impl Params {
    pub fn render(&self) -> Result<String> {
        check_token("utilisateur", &self.user)?;
        check_token("alias d'hôte", &self.host_key_alias)?;
        let mut c = String::new();
        let w = &mut c;
        writeln!(w, "# Généré par Mayer. Seule configuration lue par ssh (-F).")?;
        if !self.injected_first.is_empty() {
            writeln!(w, "# INJECTÉ (test adverse) :")?;
        }
        for l in &self.injected_first {
            writeln!(w, "{l}")?;
        }
        writeln!(w, "# --- 1. Sécurité : en tête, hors bloc Host (première valeur gagnante) ---")?;
        writeln!(w, "ProxyCommand {}", match self.transport { Transport::Direct { .. } => "none", Transport::InheritedFd3 => "-" })?;
        writeln!(w, "ProxyJump none")?;
        writeln!(w, "ProxyUseFdpass no")?;
        writeln!(w, "PermitLocalCommand no")?;
        writeln!(w, "LocalCommand none")?;
        writeln!(w, "KnownHostsCommand none")?;
        writeln!(w, "PKCS11Provider none")?;
        writeln!(w, "SecurityKeyProvider internal")?;
        writeln!(w, "EnableSSHKeysign no")?;
        writeln!(w, "HostbasedAuthentication no")?;
        writeln!(w, "BatchMode yes")?;
        writeln!(w, "EscapeChar none")?;
        writeln!(w, "EnableEscapeCommandline no")?;
        writeln!(w, "ForkAfterAuthentication no")?;
        writeln!(w, "ClearAllForwardings yes")?;
        writeln!(w, "ForwardAgent no")?;
        writeln!(w, "ForwardX11 no")?;
        writeln!(w, "ForwardX11Trusted no")?;
        writeln!(w, "Tunnel no")?;
        writeln!(w, "GatewayPorts no")?;
        writeln!(w, "PermitRemoteOpen none")?;
        writeln!(w, "ExitOnForwardFailure yes")?;
        writeln!(w, "ControlMaster no")?;
        writeln!(w, "ControlPath none")?;
        writeln!(w, "ControlPersist no")?;
        writeln!(w, "SendEnv -*")?;
        writeln!(w, "CanonicalizeHostname no")?;
        writeln!(w, "VerifyHostKeyDNS no")?;
        writeln!(w, "CheckHostIP no")?;
        writeln!(w, "Compression no")?;
        writeln!(w, "StrictHostKeyChecking yes")?;
        writeln!(w, "UserKnownHostsFile {}", quote_path(&self.known_hosts)?)?;
        writeln!(w, "GlobalKnownHostsFile none")?;
        writeln!(w, "RevokedHostKeys none")?;
        writeln!(w, "HashKnownHosts no")?;
        writeln!(w, "UpdateHostKeys no")?;
        writeln!(w, "IdentityAgent {}", quote(&self.agent)?)?;
        writeln!(w, "IdentitiesOnly no")?;
        writeln!(w, "IdentityFile none")?;
        writeln!(w, "AddKeysToAgent no")?;
        writeln!(w, "PreferredAuthentications publickey")?;
        writeln!(w, "PubkeyAuthentication yes")?;
        writeln!(w, "PasswordAuthentication no")?;
        writeln!(w, "KbdInteractiveAuthentication no")?;
        writeln!(w, "NumberOfPasswordPrompts 0")?;
        writeln!(w, "KexAlgorithms {}", self.kex)?;
        writeln!(w, "HostKeyAlgorithms {HOSTKEY_ALGS}")?;
        writeln!(w, "PubkeyAcceptedAlgorithms {PUBKEY_ALGS}")?;
        writeln!(w, "Ciphers {CIPHERS}")?;
        writeln!(w, "MACs {MACS}")?;
        writeln!(w, "RequiredRSASize 3072")?;
        writeln!(w, "ServerAliveInterval 15")?;
        writeln!(w, "ServerAliveCountMax 3")?;
        writeln!(w, "TCPKeepAlive no")?;
        writeln!(w, "ConnectTimeout 10")?;
        writeln!(w, "ConnectionAttempts 1")?;
        writeln!(w, "RequestTTY {}", if self.request_tty { "force" } else { "no" })?;
        writeln!(w, "LogLevel {}", self.log_level)?;
        writeln!(w, "# --- 2. Cible ---")?;
        writeln!(w, "Host mayer")?;
        if let Transport::Direct { ip, port } = &self.transport {
            check_token("adresse", ip)?;
            writeln!(w, "  HostName {ip}")?;
            writeln!(w, "  Port {port}")?;
        } else {
            writeln!(w, "  HostName {}", self.host_key_alias)?;
        }
        writeln!(w, "  User {}", self.user)?;
        writeln!(w, "  HostKeyAlias {}", self.host_key_alias)?;
        Ok(c)
    }

    /// Arguments de ssh (sans argv[0]) : `-F cfg -e none [-tt] -- mayer [cmd]`.
    pub fn args(&self, cfg: &Path, remote: &[&str]) -> Vec<String> {
        let mut v = vec!["-F".into(), cfg.display().to_string(), "-e".into(), "none".into()];
        if self.request_tty {
            v.push("-tt".into());
        }
        v.push("--".into());
        v.push("mayer".into());
        v.extend(remote.iter().map(|s| s.to_string()));
        v
    }

    /// Écrit la config dans `dir/ssh_config` et le known_hosts.
    pub fn write(&self, dir: &Path, known_hosts_line: &str) -> Result<PathBuf> {
        if let Some(p) = self.known_hosts.parent() {
            std::fs::create_dir_all(p)?;
        }
        std::fs::write(&self.known_hosts, format!("{known_hosts_line}\n"))?;
        let cfg = dir.join("ssh_config");
        std::fs::write(&cfg, self.render()?)?;
        Ok(cfg)
    }
}
