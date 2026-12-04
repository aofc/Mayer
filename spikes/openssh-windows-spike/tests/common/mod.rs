//! Banc de test Windows commun : serveur de test, coffre sur tube nommé,
//! config `-F`, lancement de ssh.exe (sans console, tubes) avec ou sans
//! encadrement.
//!
//! Variables d'environnement :
//! - `MAYER_SSH_EXE`     : ssh.exe testé (obligatoire) ;
//! - `MAYER_SSH_VARIANT` : `mayer` (notre build OpenSSL 3.5 + patches) ou
//!   `vanilla` (release Microsoft, LibreSSL, sans patch).
#![allow(dead_code)]
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use openssh_windows_spike::agent::Identity;
use openssh_windows_spike::config::{Params, Transport};
use openssh_windows_spike::server::{self, TestServer};
use openssh_windows_spike::win::{self, AppContainer, Child, Launch, Sandbox, Vault, VaultPolicy};
use openssh_windows_spike::workdir;

pub fn ssh_exe() -> PathBuf {
    let p = PathBuf::from(std::env::var("MAYER_SSH_EXE").expect("MAYER_SSH_EXE"));
    assert!(p.exists(), "{} introuvable", p.display());
    p
}

pub fn variant() -> String {
    std::env::var("MAYER_SSH_VARIANT").unwrap_or_else(|_| "mayer".into())
}

/// Notre build (patches 0001–0004) ?
pub fn patched() -> bool {
    variant() == "mayer"
}

/// Profil AppContainer unique du spike, avec les droits de fichiers
/// nécessaires (dossier de ssh.exe : lecture/exécution).
pub fn appcontainer() -> Arc<AppContainer> {
    static AC: OnceLock<Arc<AppContainer>> = OnceLock::new();
    AC.get_or_init(|| {
        let ac = AppContainer::create("mayer.spike.ssh").expect("AppContainer");
        let dir = ssh_exe().parent().unwrap().to_path_buf();
        ac.grant(&dir, "(OI)(CI)(RX)").expect("grant ssh dir");
        Arc::new(ac)
    })
    .clone()
}

pub struct S {
    pub name: String,
    pub d: PathBuf,
    pub id: Arc<Identity>,
    pub srv: TestServer,
    pub vault: Vault,
    pub params: Params,
    pub ac: Option<Arc<AppContainer>>,
}

/// Prépare serveur + coffre + config. `ac` : prépare aussi les droits de
/// l'AppContainer (dossier de travail en lecture/écriture, coffre autorisé).
pub fn setup(name: &str, ac: bool) -> S {
    let d = workdir(name);
    let ac = if ac { Some(appcontainer()) } else { None };
    if let Some(ac) = &ac {
        // Lecture/écriture du dossier de travail : la config et les
        // marqueurs. Ainsi, si un marqueur n'apparaît pas sous AppContainer,
        // c'est que le PROCESSUS n'a pas été créé, pas un refus d'écriture.
        ac.grant(&d, "(OI)(CI)(M)").unwrap();
    }
    let id = Arc::new(Identity::generate().unwrap());
    let srv = server::start(id.raw_public()).unwrap();
    let policy = VaultPolicy { expected_image: Some(ssh_exe()), require_pid: true, ..Default::default() };
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let vname = format!("mayer-vault-{}-{name}-{n}", std::process::id());
    let vault = win::start_vault(&vname, id.clone(), ac.as_ref().map(|a| a.sid_string.as_str()), policy).unwrap();
    let params = Params::new(
        Transport::Direct { ip: "127.0.0.1".into(), port: srv.port },
        &d.join("kh").join("known_hosts"),
        &vault.pipe,
    );
    S { name: name.into(), d, id, srv, vault, params, ac }
}

impl S {
    pub fn write_cfg(&self) -> PathBuf {
        self.params.write(&self.d, &self.srv.known_hosts_line(&self.params.host_key_alias)).unwrap()
    }

    /// Lance ssh.exe avec la config courante ; le PID est enregistré auprès
    /// du coffre (seuls les ssh lancés par Mayer sont servis).
    pub fn launch(&self, sandbox: Sandbox, remote: &[&str], extra_env: &[(&str, &str)], socket: Option<&std::net::TcpStream>, winsize: Option<(u16, u16)>) -> Child {
        let cfg = self.write_cfg();
        let exe = ssh_exe();
        let mut env = win::base_env();
        for (k, v) in extra_env {
            env.push((k.to_string(), v.to_string()));
        }
        let c = win::spawn(Launch { exe: &exe, args: self.params.args(&cfg, remote), env, sandbox, socket, winsize }).expect("spawn ssh");
        self.vault.allow_pid(c.pid);
        c
    }

    /// Session interactive complète : attend le flux du serveur, envoie
    /// `input` puis le marqueur de fin, attend la sortie de ssh.
    pub fn session(&self, mut c: Child, input: &[u8]) -> (Option<u32>, Vec<u8>, String) {
        let got = c.wait_stdout(b"FIN-VT\r\n", Duration::from_secs(20));
        if got {
            c.write(input).ok();
            c.write(server::END_MARK).ok();
        }
        let code = c.wait(Duration::from_secs(20));
        (code, c.stdout(), c.stderr())
    }

    pub fn ev(&self, l: &str) {
        openssh_windows_spike::evidence(&format!("{}-{}", self.name, variant()), l);
    }
}

/// Chemin avec des `/` (accepté par cmd.exe pour une redirection, et sans
/// échappement dans ssh_config).
pub fn fwd(p: &Path) -> String {
    p.display().to_string().replace('\\', "/")
}

pub fn user_profile() -> PathBuf {
    PathBuf::from(std::env::var("USERPROFILE").expect("USERPROFILE"))
}

/// Le binaire publié (vanilla) ne démarre pas en AppContainer : il ouvre
/// toujours NUL (`sanitise_stdfd`), refusé ; corrigé par le patch 0005.
/// Retourne `true` (et journalise) quand un test AppContainer doit être sauté.
pub fn skip_appcontainer(s: &S, what: &str) -> bool {
    if patched() {
        return false;
    }
    s.ev(&format!("{what} : non applicable au binaire publié (ne démarre pas en AppContainer sans le patch 0005)"));
    true
}

impl S {
    /// Transport hérité (fd 3) : Mayer ouvre la connexion TCP. Obligatoire
    /// en AppContainer sans capacité réseau (ssh ne peut rien ouvrir).
    pub fn inherit(&mut self) -> std::net::TcpStream {
        self.params.transport = Transport::InheritedFd3;
        std::net::TcpStream::connect(("127.0.0.1", self.srv.port)).unwrap()
    }
    /// En AppContainer (binaire patché) : transport hérité ; sinon direct.
    pub fn transport_for(&mut self, ac: bool) -> Option<std::net::TcpStream> {
        if ac && patched() {
            Some(self.inherit())
        } else {
            None
        }
    }
}
