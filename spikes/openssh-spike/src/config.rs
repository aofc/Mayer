//! Configuration ssh générée par Mayer : c'est la SEULE que ssh lit (`-F`).
//!
//! Règle de construction : les options de sécurité sont écrites en tête,
//! hors de tout bloc `Host`. Pour ssh, la première valeur lue l'emporte :
//! rien de ce qui suit (bloc de la cible) ne peut les rouvrir.
//! Aucune donnée saisie par l'utilisateur n'arrive sur la ligne de commande :
//! la destination est le littéral `mayer`, et tout le reste passe par ce
//! fichier, après validation.
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};

/// Algorithmes dont TOUTE la crypto passe par OpenSSL avec le binaire patché
/// (patch 0001). Exclus : sntrup761 (interne), ssh-mldsa44-ed25519 (ML-DSA
/// interne), UMAC (interne), tout SHA-1, ssh-rsa, DSA.
pub const KEX: &str = "mlkem768x25519-sha256,mlkem768nistp256-sha256,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256";
pub const HOSTKEY_ALGS: &str = "ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com,ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp521-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256";
pub const PUBKEY_ALGS: &str = "ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com,ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp521-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,ssh-ed25519,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256";
pub const CA_SIG_ALGS: &str = "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,rsa-sha2-256";
pub const CIPHERS: &str = "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr";
pub const MACS: &str = "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256";

/// Comment ssh joint le serveur.
#[derive(Clone, Debug)]
pub enum Transport {
    /// ssh ouvre lui-même la connexion TCP (le bac à sable autorise ce port).
    Direct { ip: String, port: u16 },
    /// Mayer fournit la connexion sur le descripteur 3 (patch 0002,
    /// `ProxyCommand -` + `MAYER_SSH_TRANSPORT=fd3`) : ssh n'a aucun réseau.
    InheritedFd3,
}

#[derive(Clone, Debug)]
pub struct Params {
    pub transport: Transport,
    pub user: String,
    /// Identifiant logique de l'hôte chez Mayer (clé de known_hosts).
    pub host_key_alias: String,
    pub known_hosts: PathBuf,
    /// Fichier de révocation (`@revoked` équivalent) ; vide si absent.
    pub revoked_host_keys: Option<PathBuf>,
    pub agent_sock: PathBuf,
    /// Avec `IdentitiesOnly yes` : clé PUBLIQUE (ou certificat) à utiliser
    /// parmi celles du coffre. `None` : toutes les identités du coffre.
    pub identity_pub: Option<PathBuf>,
    pub kex: String,
    pub keepalive_interval: u32,
    pub keepalive_count: u32,
    pub update_host_keys: bool,
    pub strict_host_key_checking: &'static str,
    pub log_level: &'static str,
    pub request_tty: bool,
    /// Lignes insérées AVANT les options de sécurité : uniquement pour les
    /// tests adverses (simuler un bogue de Mayer qui injecterait une option).
    pub injected_first: Vec<String>,
    /// Lignes ajoutées après le bloc de la cible (tests : hôte de rebond).
    pub extra_after: Vec<String>,
    /// Ne pas écrire `ProxyCommand`/`ProxyJump` (test du ProxyJump interne).
    pub allow_proxy_jump: bool,
}

impl Params {
    pub fn new(transport: Transport, user: &str, alias: &str, known_hosts: &Path, agent_sock: &Path) -> Params {
        Params {
            transport,
            user: user.into(),
            host_key_alias: alias.into(),
            known_hosts: known_hosts.into(),
            revoked_host_keys: None,
            agent_sock: agent_sock.into(),
            identity_pub: None,
            kex: KEX.into(),
            keepalive_interval: 15,
            keepalive_count: 3,
            update_host_keys: false,
            strict_host_key_checking: "yes",
            log_level: "VERBOSE",
            request_tty: true,
            injected_first: vec![],
            extra_after: vec![],
            allow_proxy_jump: false,
        }
    }
}

/// Jeton simple (utilisateur, alias, adresse) : pas d'espace, de guillemet,
/// de `%` (jetons ssh), de `#`, de caractère de contrôle, ni de `-` initial.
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

/// Chemin écrit entre guillemets, avec `%` doublé (les options de chemin
/// d'OpenSSH développent les jetons `%x`). Refuse `"` et les contrôles.
pub fn quote_path(p: &Path) -> Result<String> {
    let s = p.to_str().ok_or_else(|| anyhow::anyhow!("chemin non UTF-8"))?;
    if !p.is_absolute() || s.chars().any(|c| c == '"' || c.is_control()) {
        bail!("chemin refusé : {s:?}");
    }
    Ok(format!("\"{}\"", s.replace('%', "%%")))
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
        // Aucune exécution locale
        // NB : `ProxyCommand` écrit en premier neutralise aussi tout
        // `ProxyJump` ultérieur (ssh garde le premier des deux).
        if !self.allow_proxy_jump {
            writeln!(w, "ProxyCommand {}", match self.transport { Transport::Direct { .. } => "none", Transport::InheritedFd3 => "-" })?;
            writeln!(w, "ProxyJump none")?;
        }
        writeln!(w, "ProxyUseFdpass no")?;
        writeln!(w, "PermitLocalCommand no")?;
        writeln!(w, "LocalCommand none")?;
        writeln!(w, "KnownHostsCommand none")?;
        writeln!(w, "SecurityKeyProvider internal")?;
        writeln!(w, "EnableSSHKeysign no")?;
        writeln!(w, "HostbasedAuthentication no")?;
        writeln!(w, "XAuthLocation /nonexistent")?;
        writeln!(w, "BatchMode yes")?;
        writeln!(w, "EscapeChar none")?;
        writeln!(w, "EnableEscapeCommandline no")?;
        writeln!(w, "ForkAfterAuthentication no")?;
        // Aucune redirection
        writeln!(w, "ClearAllForwardings yes")?;
        writeln!(w, "ForwardAgent no")?;
        writeln!(w, "ForwardX11 no")?;
        writeln!(w, "ForwardX11Trusted no")?;
        writeln!(w, "Tunnel no")?;
        writeln!(w, "GatewayPorts no")?;
        writeln!(w, "PermitRemoteOpen none")?;
        writeln!(w, "ExitOnForwardFailure yes")?;
        writeln!(w, "StreamLocalBindUnlink no")?;
        // Pas de multiplexage
        writeln!(w, "ControlMaster no")?;
        writeln!(w, "ControlPath none")?;
        writeln!(w, "ControlPersist no")?;
        // Rien d'implicite envoyé ni résolu
        writeln!(w, "SendEnv -*")?;
        writeln!(w, "CanonicalizeHostname no")?;
        writeln!(w, "VerifyHostKeyDNS no")?;
        writeln!(w, "CheckHostIP no")?;
        writeln!(w, "Compression no")?;
        // Identité de l'hôte : known_hosts de Mayer uniquement
        writeln!(w, "StrictHostKeyChecking {}", self.strict_host_key_checking)?;
        writeln!(w, "UserKnownHostsFile {}", quote_path(&self.known_hosts)?)?;
        writeln!(w, "GlobalKnownHostsFile none")?;
        match &self.revoked_host_keys {
            Some(p) => writeln!(w, "RevokedHostKeys {}", quote_path(p)?)?,
            None => writeln!(w, "RevokedHostKeys none")?,
        }
        writeln!(w, "HashKnownHosts no")?;
        writeln!(w, "UpdateHostKeys {}", if self.update_host_keys { "yes" } else { "no" })?;
        writeln!(w, "NoHostAuthenticationForLocalhost no")?;
        // Authentification : coffre uniquement
        writeln!(w, "IdentityAgent {}", quote_path(&self.agent_sock)?)?;
        match &self.identity_pub {
            Some(p) => {
                writeln!(w, "IdentitiesOnly yes")?;
                writeln!(w, "IdentityFile {}", quote_path(p)?)?;
            }
            None => {
                writeln!(w, "IdentitiesOnly no")?;
                writeln!(w, "IdentityFile none")?;
            }
        }
        writeln!(w, "AddKeysToAgent no")?;
        writeln!(w, "PreferredAuthentications publickey")?;
        writeln!(w, "PubkeyAuthentication yes")?;
        writeln!(w, "PasswordAuthentication no")?;
        writeln!(w, "KbdInteractiveAuthentication no")?;
        writeln!(w, "NumberOfPasswordPrompts 0")?;
        // Algorithmes
        writeln!(w, "KexAlgorithms {}", self.kex)?;
        writeln!(w, "HostKeyAlgorithms {HOSTKEY_ALGS}")?;
        writeln!(w, "PubkeyAcceptedAlgorithms {PUBKEY_ALGS}")?;
        writeln!(w, "CASignatureAlgorithms {CA_SIG_ALGS}")?;
        writeln!(w, "Ciphers {CIPHERS}")?;
        writeln!(w, "MACs {MACS}")?;
        writeln!(w, "RequiredRSASize 3072")?;
        // Vie de la connexion
        writeln!(w, "ServerAliveInterval {}", self.keepalive_interval)?;
        writeln!(w, "ServerAliveCountMax {}", self.keepalive_count)?;
        writeln!(w, "TCPKeepAlive no")?;
        writeln!(w, "ConnectTimeout 10")?;
        writeln!(w, "ConnectionAttempts 1")?;
        writeln!(w, "RequestTTY {}", if self.request_tty { "force" } else { "no" })?;
        writeln!(w, "SessionType default")?;
        writeln!(w, "StdinNull no")?;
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
        for l in &self.extra_after {
            writeln!(w, "{l}")?;
        }
        Ok(c)
    }

    /// Ligne de commande : `ssh -F cfg -e none -- mayer [commande distante]`.
    pub fn argv(&self, ssh: &Path, cfg: &Path, remote: &[&str]) -> Vec<String> {
        let mut v = vec![
            ssh.display().to_string(),
            "-F".into(),
            cfg.display().to_string(),
            "-e".into(),
            "none".into(),
            "--".into(),
            "mayer".into(),
        ];
        v.extend(remote.iter().map(|s| s.to_string()));
        v
    }

    /// Variante sous-système (`-s sftp`) : pas de pty, stdio = flux SFTP.
    pub fn argv_subsystem(&self, ssh: &Path, cfg: &Path, subsystem: &str) -> Vec<String> {
        vec![
            ssh.display().to_string(),
            "-F".into(),
            cfg.display().to_string(),
            "-e".into(),
            "none".into(),
            "-s".into(),
            "--".into(),
            "mayer".into(),
            subsystem.into(),
        ]
    }
}

/// Environnement transmis à ssh : vidé, sauf TERM (pty-req) et le
/// sélecteur de transport hérité.
pub fn env_for(p: &Params) -> Vec<(String, String)> {
    let mut e = vec![("TERM".into(), "xterm-256color".into())];
    if matches!(p.transport, Transport::InheritedFd3) {
        e.push(("MAYER_SSH_TRANSPORT".into(), "fd3".into()));
    }
    e
}
