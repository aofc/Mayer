//! Bac à sable Linux pour le processus ssh : Landlock + seccomp-bpf, posés
//! dans l'enfant entre `fork` et `execve`.
//!
//! Tout est PRÉPARÉ dans le parent (règles Landlock dans un descripteur,
//! programme BPF en mémoire) : l'enfant ne fait que des appels système, sans
//! allocation (sûr après `fork` dans un programme multithread).
//!
//! Ce qui est fermé :
//! - Landlock (système de fichiers) : exécution limitée au binaire ssh et à
//!   l'interpréteur ELF ; lecture limitée aux bibliothèques, à quelques
//!   fichiers de /etc et aux fichiers de Mayer ; écriture seulement dans le
//!   dossier de known_hosts de Mayer (UpdateHostKeys) ;
//! - Landlock (réseau, ABI ≥ 4) : `bind` TCP interdit, `connect` TCP limité
//!   aux ports listés (aucun en transport hérité) ;
//! - Landlock (portée, ABI ≥ 6) : pas de socket Unix abstraite ni de signal
//!   hors du domaine ;
//! - seccomp : aucun nouveau processus (`clone` sans CLONE_THREAD, `clone3`,
//!   `fork`, `vfork`), aucun `execve` sauf celui du lancement (adresse exacte
//!   du chemin, connue avant le `fork`), pas d'`execveat`, pas de `listen`,
//!   familles de sockets limitées, pas de `ptrace`, `TIOCSTI`, `mount`…
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

// --- Landlock (uapi) ---------------------------------------------------------
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
const LANDLOCK_RULE_NET_PORT: u32 = 2;
const FS_EXECUTE: u64 = 1 << 0;
const FS_WRITE_FILE: u64 = 1 << 1;
const FS_READ_FILE: u64 = 1 << 2;
const FS_READ_DIR: u64 = 1 << 3;
const FS_REMOVE_FILE: u64 = 1 << 5;
const FS_MAKE_REG: u64 = 1 << 8;
const FS_TRUNCATE: u64 = 1 << 14;
const FS_IOCTL_DEV: u64 = 1 << 15;
const NET_BIND_TCP: u64 = 1 << 0;
const NET_CONNECT_TCP: u64 = 1 << 1;
const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const SCOPE_SIGNAL: u64 = 1 << 1;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}
#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}
#[repr(C)]
struct NetPortAttr {
    allowed_access: u64,
    port: u64,
}

/// Ce que ssh a le droit de faire.
#[derive(Clone, Debug, Default)]
pub struct Policy {
    /// Fichiers exécutables (binaire ssh, interpréteur ELF).
    pub exec: Vec<PathBuf>,
    /// Fichiers ou dossiers en lecture seule.
    pub read: Vec<PathBuf>,
    /// Fichiers en lecture + écriture (ex. /dev/null).
    pub rw_files: Vec<PathBuf>,
    /// Dossiers où ssh peut créer / remplacer des fichiers (known_hosts).
    pub write_dirs: Vec<PathBuf>,
    /// Ports TCP joignables (vide : aucun).
    pub tcp_connect: Vec<u16>,
    /// Autoriser `socket(AF_INET|AF_INET6|AF_NETLINK)` (transport direct).
    pub inet: bool,
    /// Autoriser `listen` (uniquement pour l'évaluation de ControlMaster).
    pub allow_listen: bool,
}

impl Policy {
    /// Base commune : binaire ssh, interpréteur, bibliothèques, NSS minimal.
    pub fn base(ssh: &Path) -> Policy {
        let mut p = Policy::default();
        p.exec.push(ssh.into());
        for ld in ["/lib/ld-linux-aarch64.so.1", "/lib64/ld-linux-x86-64.so.2"] {
            if Path::new(ld).exists() {
                p.exec.push(ld.into());
            }
        }
        for r in [
            "/usr/lib",
            "/lib",
            "/etc/ld.so.cache",
            "/etc/nsswitch.conf",
            "/etc/passwd",
            "/etc/group",
            "/etc/localtime",
        ] {
            if Path::new(r).exists() {
                p.read.push(r.into());
            }
        }
        p.rw_files.push("/dev/null".into());
        p
    }
}

/// Bac à sable préparé (dans le parent).
pub struct Prepared {
    ruleset: Option<OwnedFd>,
    pub abi: i64,
    filter: Vec<libc::sock_filter>,
}

fn sys_ruleset_version() -> i64 {
    unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    }
}

pub fn landlock_abi() -> i64 {
    sys_ruleset_version()
}

fn open_path(p: &Path) -> Result<OwnedFd> {
    let c = CString::new(p.as_os_str().as_encoded_bytes())?;
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        bail!("open(O_PATH) {} : {}", p.display(), std::io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn add_path(ruleset: &OwnedFd, p: &Path, access: u64) -> Result<()> {
    let fd = open_path(p)?;
    let is_dir = std::fs::metadata(p)?.is_dir();
    // Sur un fichier, seuls les droits « fichier » sont valides.
    let file_rights = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV;
    let access = if is_dir { access } else { access & file_rights };
    let attr = PathBeneathAttr { allowed_access: access, parent_fd: fd.as_raw_fd() };
    let r = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset.as_raw_fd(),
            LANDLOCK_RULE_PATH_BENEATH,
            &attr as *const PathBeneathAttr,
            0u32,
        )
    };
    if r != 0 {
        bail!("landlock_add_rule {} : {}", p.display(), std::io::Error::last_os_error());
    }
    Ok(())
}

impl Prepared {
    /// `exec_path` : pointeur EXACT que l'enfant passera à `execve` (seul
    /// `execve` autorisé par seccomp).
    pub fn new(policy: &Policy, exec_path: *const libc::c_char) -> Result<Prepared> {
        let abi = sys_ruleset_version();
        if abi < 1 {
            bail!("Landlock indisponible (abi={abi})");
        }
        let mut fs: u64 = (1 << 13) - 1; // ABI 1..
        if abi >= 2 {
            fs |= 1 << 13; // REFER
        }
        if abi >= 3 {
            fs |= FS_TRUNCATE;
        }
        if abi >= 5 {
            fs |= FS_IOCTL_DEV;
        }
        let net = if abi >= 4 { NET_BIND_TCP | NET_CONNECT_TCP } else { 0 };
        let scoped = if abi >= 6 { SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL } else { 0 };
        let attr = RulesetAttr { handled_access_fs: fs, handled_access_net: net, scoped };
        let size = if abi >= 6 {
            std::mem::size_of::<RulesetAttr>()
        } else if abi >= 4 {
            16
        } else {
            8
        };
        let fd = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, &attr as *const RulesetAttr, size, 0u32) };
        if fd < 0 {
            bail!("landlock_create_ruleset : {}", std::io::Error::last_os_error());
        }
        // Descripteur haut placé : ne doit pas être écrasé par les dup2 de l'enfant.
        let hi = unsafe { libc::fcntl(fd as i32, libc::F_DUPFD_CLOEXEC, 64) };
        unsafe { libc::close(fd as i32) };
        let ruleset = unsafe { OwnedFd::from_raw_fd(hi) };

        for p in &policy.exec {
            add_path(&ruleset, p, FS_EXECUTE | FS_READ_FILE).with_context(|| p.display().to_string())?;
        }
        for p in &policy.read {
            add_path(&ruleset, p, FS_READ_FILE | FS_READ_DIR)?;
        }
        for p in &policy.rw_files {
            add_path(&ruleset, p, FS_READ_FILE | FS_WRITE_FILE | (fs & FS_TRUNCATE))?;
        }
        for p in &policy.write_dirs {
            add_path(
                &ruleset,
                p,
                FS_READ_FILE | FS_READ_DIR | FS_WRITE_FILE | FS_MAKE_REG | FS_REMOVE_FILE | (fs & (FS_TRUNCATE | (1 << 13))),
            )?;
        }
        if abi >= 4 {
            for &port in &policy.tcp_connect {
                let a = NetPortAttr { allowed_access: NET_CONNECT_TCP, port: port as u64 };
                let r = unsafe {
                    libc::syscall(libc::SYS_landlock_add_rule, ruleset.as_raw_fd(), LANDLOCK_RULE_NET_PORT, &a as *const NetPortAttr, 0u32)
                };
                if r != 0 {
                    bail!("landlock net port {port} : {}", std::io::Error::last_os_error());
                }
            }
        }
        Ok(Prepared { ruleset: Some(ruleset), abi, filter: seccomp_filter(policy, Some(exec_path as u64)) })
    }

    /// Appelé dans l'ENFANT, après `fork`, juste avant `execve`.
    /// Uniquement des appels système ; renvoie errno en cas d'échec.
    ///
    /// # Safety
    /// À n'appeler que dans l'enfant d'un `fork`.
    pub unsafe fn enter(&self) -> Result<(), i32> {
        let err = || *libc::__errno_location();
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(err());
        }
        if let Some(r) = &self.ruleset {
            if libc::syscall(libc::SYS_landlock_restrict_self, r.as_raw_fd(), 0u32) != 0 {
                return Err(err());
            }
        }
        let prog = libc::sock_fprog { len: self.filter.len() as u16, filter: self.filter.as_ptr() as *mut _ };
        if libc::syscall(libc::SYS_seccomp, 1 /* SET_MODE_FILTER */, 0u32, &prog as *const libc::sock_fprog) != 0 {
            return Err(err());
        }
        Ok(())
    }

    pub fn ruleset_fd(&self) -> i32 {
        self.ruleset.as_ref().map(|r| r.as_raw_fd()).unwrap_or(-1)
    }
}

// --- seccomp-bpf --------------------------------------------------------------
const RET_ALLOW: u32 = 0x7fff_0000;
const RET_ERRNO: u32 = 0x0005_0000;
const RET_KILL_PROCESS: u32 = 0x8000_0000;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7;
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E;
const TIOCSTI: u32 = 0x5412;

fn stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter { code, jt: 0, jf: 0, k }
}
fn jeq(k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16, jt, jf, k }
}
fn ld(off: u32) -> libc::sock_filter {
    stmt((libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16, off)
}
fn ret(k: u32) -> libc::sock_filter {
    stmt((libc::BPF_RET | libc::BPF_K) as u16, k)
}
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
fn arg_lo(i: u32) -> u32 {
    16 + 8 * i
}
fn arg_hi(i: u32) -> u32 {
    20 + 8 * i
}

/// Construit le filtre. Chaque règle est un petit bloc autonome qui
/// recharge `nr` à la fin ; défaut : ALLOW (liste de refus).
fn seccomp_filter(policy: &Policy, exec_ptr: Option<u64>) -> Vec<libc::sock_filter> {
    let eperm = RET_ERRNO | libc::EPERM as u32;
    let mut f = vec![ld(OFF_ARCH), jeq(AUDIT_ARCH, 1, 0), ret(RET_KILL_PROCESS), ld(OFF_NR)];

    // Appels refusés sans condition.
    let mut deny: Vec<i64> = vec![
        libc::SYS_execveat,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_io_uring_setup,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_kexec_load,
    ];
    #[cfg(target_arch = "x86_64")]
    deny.extend([libc::SYS_fork, libc::SYS_vfork]);
    if !policy.allow_listen {
        deny.push(libc::SYS_listen);
    }
    for nr in deny {
        f.push(jeq(nr as u32, 0, 1));
        f.push(ret(eperm));
    }
    // clone3 : ENOSYS (la glibc se replie sur clone, dont on lit les drapeaux).
    f.push(jeq(libc::SYS_clone3 as u32, 0, 1));
    f.push(ret(RET_ERRNO | libc::ENOSYS as u32));
    // clone : seulement des threads (CLONE_THREAD), jamais un processus.
    f.push(jeq(libc::SYS_clone as u32, 0, 4));
    f.push(ld(arg_lo(0)));
    f.push(stmt((libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16, libc::CLONE_THREAD as u32));
    f.last_mut().unwrap().jt = 1; // CLONE_THREAD présent -> ALLOW
    f.push(ret(eperm));
    f.push(ret(RET_ALLOW));
    // execve : seulement avec le pointeur exact du lancement. (Variante
    // bubblewrap : le filtre est posé par bwrap juste avant SON execve, qu'on
    // ne peut pas distinguer ; execve reste permis mais sans fork il ne
    // peut que remplacer ssh par un binaire autorisé dans l'espace de noms.)
    if let Some(exec_ptr) = exec_ptr {
        f.push(jeq(libc::SYS_execve as u32, 0, 6));
        f.push(ld(arg_lo(0)));
        f.push(jeq(exec_ptr as u32, 0, 3));
        f.push(ld(arg_hi(0)));
        f.push(jeq((exec_ptr >> 32) as u32, 0, 1));
        f.push(ret(RET_ALLOW));
        f.push(ret(eperm));
    }
    // socket : familles autorisées.
    f.push(jeq(libc::SYS_socket as u32, 0, 7));
    f.push(ld(arg_lo(0)));
    f.push(jeq(libc::AF_UNIX as u32, 4, 0));
    let inet_ok = if policy.inet { 3 } else { 0 };
    f.push(jeq(libc::AF_INET as u32, inet_ok, 0));
    f.push(jeq(libc::AF_INET6 as u32, inet_ok.saturating_sub(1), 0));
    f.push(jeq(libc::AF_NETLINK as u32, inet_ok.saturating_sub(2), 0));
    f.push(ret(RET_ERRNO | libc::EAFNOSUPPORT as u32));
    f.push(ret(RET_ALLOW));
    // ioctl(TIOCSTI) : pas d'injection dans le terminal.
    f.push(jeq(libc::SYS_ioctl as u32, 0, 3));
    f.push(ld(arg_lo(1)));
    f.push(jeq(TIOCSTI, 0, 1));
    f.push(ret(eperm));
    f.push(ret(RET_ALLOW));
    f
}

/// Programme BPF brut pour `bwrap --seccomp FD` (sans la règle execve).
pub fn seccomp_program_bytes(policy: &Policy) -> Vec<u8> {
    let mut out = Vec::new();
    for i in seccomp_filter(policy, None) {
        out.extend_from_slice(&i.code.to_ne_bytes());
        out.push(i.jt);
        out.push(i.jf);
        out.extend_from_slice(&i.k.to_ne_bytes());
    }
    out
}
