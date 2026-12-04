//! Lancement de ssh par Mayer : pty (vue terminal) ou tubes (SFTP, saut -W),
//! environnement vidé, bac à sable optionnel, aucun shell local.
//!
//! La sortie du pty est conservée BRUTE (pour les preuves) et passée par
//! `filtre_vt::Filtre` pour produire ce qui serait rendu.
use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};

use crate::sandbox::{Policy, Prepared};

/// Entrées/sorties de ssh.
pub enum Stdio {
    /// pty : ssh voit un terminal (mode brut, SIGWINCH -> window-change).
    Pty { cols: u16, rows: u16 },
    /// Descripteurs fournis (ex. tubes pour SFTP, socketpair pour un saut).
    Fds { stdin: OwnedFd, stdout: OwnedFd },
}

pub struct Spawn {
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    pub stdio: Stdio,
    /// Descripteur placé en fd 3 (transport hérité, patch 0002).
    pub fd3: Option<OwnedFd>,
    pub sandbox: Option<Policy>,
}

#[derive(Default)]
struct Buf {
    data: Vec<u8>,
    eof: bool,
}

/// Flux lu en tâche de fond.
#[derive(Clone)]
pub struct Stream(Arc<(Mutex<Buf>, Condvar)>);

impl Stream {
    fn spawn_reader(mut f: File) -> Stream {
        let s = Stream(Arc::new((Mutex::new(Buf::default()), Condvar::new())));
        let s2 = s.clone();
        std::thread::spawn(move || {
            let mut b = [0u8; 8192];
            loop {
                match f.read(&mut b) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let (m, c) = &*s2.0;
                        m.lock().unwrap().data.extend_from_slice(&b[..n]);
                        c.notify_all();
                    }
                }
            }
            let (m, c) = &*s2.0;
            m.lock().unwrap().eof = true;
            c.notify_all();
        });
        s
    }
    pub fn bytes(&self) -> Vec<u8> {
        self.0 .0.lock().unwrap().data.clone()
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes()).into_owned()
    }
    /// Attend que `needle` apparaisse (ou la fin du flux / le délai).
    pub fn wait_for(&self, needle: &[u8], timeout: Duration) -> bool {
        let (m, c) = &*self.0;
        let deadline = Instant::now() + timeout;
        let mut g = m.lock().unwrap();
        loop {
            if g.data.windows(needle.len().max(1)).any(|w| w == needle) {
                return true;
            }
            let now = Instant::now();
            if g.eof || now >= deadline {
                return false;
            }
            g = c.wait_timeout(g, deadline - now).unwrap().0;
        }
    }
    pub fn wait_eof(&self, timeout: Duration) -> bool {
        let (m, c) = &*self.0;
        let deadline = Instant::now() + timeout;
        let mut g = m.lock().unwrap();
        while !g.eof {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            g = c.wait_timeout(g, deadline - now).unwrap().0;
        }
        true
    }
}

pub struct Ssh {
    pub pid: libc::pid_t,
    /// Maître du pty (ou extrémité d'écriture de stdin en mode Fds : None).
    pub master: Option<File>,
    /// Sortie du pty (brute).
    pub out: Option<Stream>,
    /// stderr de ssh : SES propres messages (jamais mêlés au flux distant
    /// en session pty).
    pub err: Stream,
    status: Option<i32>,
}

fn cstr(s: &str) -> CString {
    CString::new(s).expect("NUL dans un argument")
}

fn high_dup(fd: RawFd) -> RawFd {
    let r = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 100) };
    assert!(r >= 0, "fcntl F_DUPFD_CLOEXEC");
    r
}

pub fn spawn(spec: Spawn) -> Result<Ssh> {
    // --- Tout est préparé AVANT fork (aucune allocation dans l'enfant).
    let argv_c: Vec<CString> = spec.argv.iter().map(|s| cstr(s)).collect();
    let mut argv_p: Vec<*const libc::c_char> = argv_c.iter().map(|c| c.as_ptr()).collect();
    argv_p.push(std::ptr::null());
    let env_c: Vec<CString> = spec.env.iter().map(|(k, v)| cstr(&format!("{k}={v}"))).collect();
    let mut env_p: Vec<*const libc::c_char> = env_c.iter().map(|c| c.as_ptr()).collect();
    env_p.push(std::ptr::null());
    let path_ptr = argv_c[0].as_ptr();
    let prepared = match &spec.sandbox {
        Some(p) => Some(Prepared::new(p, path_ptr)?),
        None => None,
    };

    let mut errp = [0i32; 2];
    if unsafe { libc::pipe2(errp.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        bail!("pipe2");
    }
    let err_w = high_dup(errp[1]);
    unsafe { libc::close(errp[1]) };

    let (master, child_in, child_out, setctty) = match spec.stdio {
        Stdio::Pty { cols, rows } => {
            let (mut m, mut s) = (0, 0);
            let ws = libc::winsize { ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0 };
            if unsafe { libc::openpty(&mut m, &mut s, std::ptr::null_mut(), std::ptr::null(), &ws) } != 0 {
                bail!("openpty");
            }
            unsafe { libc::fcntl(m, libc::F_SETFD, libc::FD_CLOEXEC) };
            let s2 = high_dup(s);
            unsafe { libc::close(s) };
            (Some(m), s2, s2, true)
        }
        Stdio::Fds { stdin, stdout } => {
            let i = high_dup(stdin.as_raw_fd());
            let o = high_dup(stdout.as_raw_fd());
            (None, i, o, false)
        }
    };
    let fd3 = spec.fd3.as_ref().map(|f| high_dup(f.as_raw_fd())).unwrap_or(-1);
    let ruleset_fd = prepared.as_ref().map(|p| p.ruleset_fd()).unwrap_or(-1);

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        bail!("fork");
    }
    if pid == 0 {
        // ===== ENFANT : appels système uniquement =====
        unsafe {
            libc::setsid();
            if setctty {
                libc::ioctl(child_in, libc::TIOCSCTTY, 0);
            }
            libc::dup2(child_in, 0);
            libc::dup2(child_out, 1);
            libc::dup2(err_w, 2);
            if fd3 >= 0 {
                libc::dup2(fd3, 3);
            }
            let keep_from = if fd3 >= 0 { 4 } else { 3 };
            if let Some(p) = &prepared {
                if let Err(e) = p.enter() {
                    let msg = b"mayer: echec du bac a sable\n";
                    libc::write(2, msg.as_ptr().cast(), msg.len());
                    libc::_exit(100 + (e & 0x1f));
                }
            }
            let _ = ruleset_fd;
            // Ferme tout le reste (le jeu de règles Landlock compris).
            libc::syscall(libc::SYS_close_range, keep_from as u32, u32::MAX, 0u32);
            libc::execve(path_ptr, argv_p.as_ptr(), env_p.as_ptr());
            let msg = b"mayer: execve a echoue\n";
            libc::write(2, msg.as_ptr().cast(), msg.len());
            libc::_exit(127);
        }
    }
    // ===== PARENT =====
    unsafe {
        libc::close(err_w);
        libc::close(child_in);
        if child_out != child_in {
            libc::close(child_out);
        }
        if fd3 >= 0 {
            libc::close(fd3);
        }
    }
    drop(spec.fd3);
    drop(prepared);
    let err = Stream::spawn_reader(unsafe { File::from_raw_fd(errp[0]) });
    let (master, out) = match master {
        Some(m) => {
            let w = unsafe { File::from_raw_fd(m) };
            let r = w.try_clone()?;
            (Some(w), Some(Stream::spawn_reader(r)))
        }
        None => (None, None),
    };
    Ok(Ssh { pid, master, out, err, status: None })
}

impl Ssh {
    /// Clavier -> entrée de ssh.
    pub fn send(&mut self, data: &[u8]) -> Result<()> {
        match &mut self.master {
            Some(m) => Ok(m.write_all(data)?),
            None => bail!("pas de pty"),
        }
    }
    pub fn resize(&self, cols: u16, rows: u16) {
        if let Some(m) = &self.master {
            let ws = libc::winsize { ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0 };
            unsafe { libc::ioctl(m.as_raw_fd(), libc::TIOCSWINSZ, &ws) };
        }
    }
    pub fn out(&self) -> &Stream {
        self.out.as_ref().expect("session pty")
    }
    /// Code de sortie (ou 128+signal). `None` si toujours vivant au délai.
    pub fn wait(&mut self, timeout: Duration) -> Option<i32> {
        if self.status.is_some() {
            return self.status;
        }
        let deadline = Instant::now() + timeout;
        loop {
            let mut st = 0;
            let r = unsafe { libc::waitpid(self.pid, &mut st, libc::WNOHANG) };
            if r == self.pid {
                let code = if libc::WIFEXITED(st) { libc::WEXITSTATUS(st) } else { 128 + libc::WTERMSIG(st) };
                self.status = Some(code);
                // Laisse les lecteurs vider les tubes.
                self.err.wait_eof(Duration::from_millis(500));
                return self.status;
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    pub fn kill(&mut self) {
        if self.status.is_none() {
            unsafe { libc::kill(self.pid, libc::SIGKILL) };
            self.wait(Duration::from_secs(5));
        }
    }
}

impl Drop for Ssh {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Passe un flux brut par filtre-vt (profil standard) : octets rendus + événements.
pub fn render(raw: &[u8]) -> (String, Vec<filtre_vt::Evenement>) {
    let mut f = filtre_vt::Filtre::new(filtre_vt::Politique::standard());
    let s = f.traiter(raw);
    (String::from_utf8_lossy(&s.octets).into_owned(), s.evenements)
}

/// socketpair Unix (transport hérité / chaînage de sauts).
pub fn socketpair() -> Result<(OwnedFd, OwnedFd)> {
    let mut sv = [0; 2];
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0, sv.as_mut_ptr()) } != 0 {
        bail!("socketpair");
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) })
}

/// Tube (lecture, écriture).
pub fn pipe() -> Result<(OwnedFd, OwnedFd)> {
    let mut p = [0; 2];
    if unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        bail!("pipe2");
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(p[0]), OwnedFd::from_raw_fd(p[1])) })
}

pub fn into_file(fd: OwnedFd) -> File {
    unsafe { File::from_raw_fd(fd.into_raw_fd()) }
}
