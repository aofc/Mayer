//! Outillage commun des tests (vivants : sshd Docker démarré par
//! scripts/sshd-up.sh, binaires construits par scripts/build-deps.sh).
#![allow(dead_code)]
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use openssh_spike::config::{env_for, Params, Transport};
use openssh_spike::sandbox::Policy;
use openssh_spike::session::{render, spawn, Spawn, Ssh, Stdio};

pub const MAIN: &str = "openssh-spike-sshd";
pub const KA: &str = "openssh-spike-sshd-ka";
pub const ALIAS: &str = "sshd.spike.test";

pub fn fx(name: &str) -> PathBuf {
    openssh_spike::fixtures_dir().join(name)
}

pub struct Ctx {
    pub dir: PathBuf,
    children: Vec<Child>,
}

impl Drop for Ctx {
    fn drop(&mut self) {
        for c in &mut self.children {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

pub struct Run {
    pub code: Option<i32>,
    pub raw: Vec<u8>,
    pub shown: String,
    pub events: Vec<filtre_vt::Evenement>,
    pub err: String,
}

impl Run {
    pub fn print(&self, title: &str) {
        println!("--- {title} : code={:?}", self.code);
        if !self.shown.trim().is_empty() {
            println!("  rendu (après filtre-vt) : {:?}", self.shown.trim());
        }
        for l in self.err.lines().filter(|l| !l.trim().is_empty()) {
            println!("  ssh stderr | {l}");
        }
    }
}

impl Ctx {
    pub fn new(name: &str) -> Ctx {
        let dir = openssh_spike::root().join("target/spike-tmp").join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("kh")).unwrap();
        Ctx { dir, children: vec![] }
    }

    /// Démarre un coffre (processus séparé) ; renvoie (socket, journal).
    pub fn vault(&mut self, tag: &str, ids: &[&str], extra: &[&str]) -> (PathBuf, PathBuf) {
        let sock = self.dir.join(format!("{tag}.sock"));
        let log = self.dir.join(format!("{tag}.log"));
        let child = Command::new(openssh_spike::root().join("target/debug/vault"))
            .arg("serve")
            .arg("--socket")
            .arg(&sock)
            .arg("--log")
            .arg(&log)
            .args(extra)
            .args(ids)
            .spawn()
            .expect("vault");
        self.children.push(child);
        let t = Instant::now();
        while !sock.exists() && t.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(20));
        }
        (sock, log)
    }

    pub fn spawn_child(&mut self, c: Child) {
        self.children.push(c);
    }

    /// Copie un known_hosts de fixtures dans le dossier (inscriptible) de Mayer.
    pub fn known_hosts(&self, fixture: &str) -> PathBuf {
        let p = self.dir.join("kh/known_hosts");
        if fixture.is_empty() {
            std::fs::write(&p, "").unwrap();
        } else {
            std::fs::copy(fx(fixture), &p).unwrap();
        }
        p
    }

    pub fn params(&self, port: u16, kh: &Path, sock: &Path) -> Params {
        Params::new(Transport::Direct { ip: "127.0.0.1".into(), port }, "spike", ALIAS, kh, sock)
    }

    pub fn write_cfg(&self, p: &Params, name: &str) -> PathBuf {
        let cfg = self.dir.join(name);
        std::fs::write(&cfg, p.render().unwrap()).unwrap();
        cfg
    }

    /// Politique du bac à sable déduite des paramètres.
    pub fn policy(&self, p: &Params, cfg: &Path, ssh: &Path) -> Policy {
        let mut s = Policy::base(ssh);
        s.read.push(cfg.into());
        if let Some(i) = &p.identity_pub {
            s.read.push(i.clone());
        }
        s.write_dirs.push(p.known_hosts.parent().unwrap().into());
        match &p.transport {
            Transport::Direct { port, .. } => {
                s.inet = true;
                s.tcp_connect.push(*port);
            }
            Transport::InheritedFd3 => s.inet = false,
        }
        s
    }

    /// Lance `ssh` encadré dans un pty et attend sa fin.
    pub fn run(&self, p: &Params, remote: &[&str], sandbox: bool, timeout: Duration) -> Run {
        self.run_with(p, remote, sandbox, timeout, &openssh_spike::ssh_bin(), None, |_| {})
    }

    pub fn run_with(
        &self,
        p: &Params,
        remote: &[&str],
        sandbox: bool,
        timeout: Duration,
        ssh: &Path,
        fd3: Option<std::os::fd::OwnedFd>,
        during: impl FnOnce(&mut Ssh),
    ) -> Run {
        let cfg = self.write_cfg(p, "ssh_config");
        let policy = sandbox.then(|| self.policy(p, &cfg, ssh));
        let mut s = spawn(Spawn {
            argv: p.argv(ssh, &cfg, remote),
            env: env_for(p),
            stdio: Stdio::Pty { cols: 100, rows: 30 },
            fd3,
            sandbox: policy,
        })
        .expect("spawn ssh");
        during(&mut s);
        let code = s.wait(timeout);
        if code.is_none() {
            s.kill();
        }
        let raw = s.out().bytes();
        let (shown, events) = render(&raw);
        Run { code, raw, shown, events, err: s.err.text() }
    }
}

/// Nombre d'occurrences de `pat` dans un texte.
pub fn count(hay: &str, pat: &str) -> usize {
    hay.matches(pat).count()
}

/// Lignes d'un journal contenant l'un des motifs (pour l'affichage des preuves).
pub fn grep<'a>(hay: &'a str, pats: &[&str]) -> Vec<&'a str> {
    hay.lines().filter(|l| pats.iter().any(|p| l.contains(p))).collect()
}

pub fn show(title: &str, lines: &[&str]) {
    println!("  [{title}]");
    for l in lines {
        println!("    {}", l.trim());
    }
}

pub fn log_len(container: &str, port: u16) -> usize {
    openssh_spike::sshd_log(container, port).len()
}
