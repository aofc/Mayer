//! Windows : lancement encadré de ssh.exe et coffre sur tube nommé.
//!
//! Lancement (`spawn`) :
//! - `CreateProcessW` direct (aucun shell), `DETACHED_PROCESS` : ssh n'a
//!   AUCUNE console, donc pas de conhost ni de ConPTY ; stdin/stdout/stderr
//!   sont des tubes anonymes, Mayer lit les octets bruts ;
//! - handles transmis par `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (rien d'autre
//!   n'est hérité) ; environnement explicite et minimal ;
//! - encadrement au choix : Job object (`ActiveProcessLimit = 1` : aucun
//!   processus enfant), politique « pas de processus enfant »
//!   (`PROCESS_CREATION_CHILD_PROCESS_RESTRICTED`), AppContainer sans
//!   capacité (jeton AppContainer, intégrité basse, pas de réseau, accès
//!   fichiers limité à ce qui est explicitement accordé) ;
//! - transport hérité : une socket TCP ouverte par Mayer devient le fd 3 de
//!   ssh via le mécanisme d'héritage de Win32-OpenSSH (`POSIX_FD_STATE`),
//!   sélectionné par `MAYER_SSH_TRANSPORT=fd3` (patch 0002) ;
//! - taille du terminal : `MAYER_SSH_WINSIZE` + tube hérité (patch 0004).
//!
//! Coffre (`Vault`) : serveur de tube nommé ; DACL limitée à l'utilisateur
//! (et au SID de l'AppContainer), étiquette d'intégrité basse pour qu'un
//! processus AppContainer puisse y écrire ; identification de l'appelant par
//! `GetNamedPipeClientProcessId` + chemin de l'image + PID attendu.
use std::ffi::c_void;
use std::fs::File;
use std::io::{Read, Write};
use std::os::windows::io::{AsRawSocket, FromRawHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Authorization::*;
use windows_sys::Win32::Security::Isolation::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
use windows_sys::Win32::System::JobObjects::*;
use windows_sys::Win32::System::Pipes::*;
use windows_sys::Win32::System::Threading::*;

use crate::agent::Identity;

// ---------------------------------------------------------------------------
// Utilitaires
// ---------------------------------------------------------------------------

pub struct Owned(pub HANDLE);
impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}
unsafe impl Send for Owned {}
unsafe impl Sync for Owned {}

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn from_wide(p: *const u16) -> String {
    let mut n = 0;
    unsafe {
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }
}

fn last(ctx: &str) -> anyhow::Error {
    let e = std::io::Error::last_os_error();
    anyhow::anyhow!("{ctx} : {e}")
}

/// Tube anonyme ; `inherit_read`/`inherit_write` : extrémités héritables.
fn pipe(inherit_read: bool, inherit_write: bool) -> Result<(Owned, Owned)> {
    let (mut r, mut w) = (null_mut(), null_mut());
    if unsafe { CreatePipe(&mut r, &mut w, null(), 0) } == 0 {
        return Err(last("CreatePipe"));
    }
    unsafe {
        SetHandleInformation(r, HANDLE_FLAG_INHERIT, if inherit_read { HANDLE_FLAG_INHERIT } else { 0 });
        SetHandleInformation(w, HANDLE_FLAG_INHERIT, if inherit_write { HANDLE_FLAG_INHERIT } else { 0 });
    }
    Ok((Owned(r), Owned(w)))
}

fn into_file(h: Owned) -> File {
    let f = unsafe { File::from_raw_handle(h.0 as _) };
    std::mem::forget(h);
    f
}

/// Ligne de commande Windows (règles de CommandLineToArgvW / CRT).
pub fn quote_arg(a: &str) -> String {
    if !a.is_empty() && !a.contains([' ', '\t', '"']) {
        return a.into();
    }
    let mut s = String::from("\"");
    let mut bs = 0;
    for c in a.chars() {
        match c {
            '\\' => bs += 1,
            '"' => {
                s.push_str(&"\\".repeat(bs * 2 + 1));
                s.push('"');
                bs = 0;
            }
            _ => {
                s.push_str(&"\\".repeat(bs));
                s.push(c);
                bs = 0;
            }
        }
    }
    s.push_str(&"\\".repeat(bs * 2));
    s.push('"');
    s
}

/// SID de l'utilisateur courant, en chaîne (S-1-5-21-…).
pub fn current_user_sid() -> Result<String> {
    unsafe {
        let mut tok = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
            return Err(last("OpenProcessToken"));
        }
        let tok = Owned(tok);
        let mut buf = vec![0u8; 256];
        let mut n = 0u32;
        if GetTokenInformation(tok.0, TokenUser, buf.as_mut_ptr() as _, buf.len() as u32, &mut n) == 0 {
            return Err(last("GetTokenInformation"));
        }
        let tu = &*(buf.as_ptr() as *const TOKEN_USER);
        sid_string(tu.User.Sid)
    }
}

fn sid_string(sid: PSID) -> Result<String> {
    let mut s: *mut u16 = null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut s) } == 0 {
        return Err(last("ConvertSidToStringSidW"));
    }
    let r = from_wide(s);
    unsafe { LocalFree(s as _) };
    Ok(r)
}

/// Chemin de l'image d'un processus (QueryFullProcessImageNameW).
pub fn process_image(pid: u32) -> Result<PathBuf> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return Err(last("OpenProcess"));
        }
        let h = Owned(h);
        let mut buf = vec![0u16; 1024];
        let mut n = buf.len() as u32;
        if QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut n) == 0 {
            return Err(last("QueryFullProcessImageNameW"));
        }
        Ok(PathBuf::from(String::from_utf16_lossy(&buf[..n as usize])))
    }
}

/// Comparaison de chemins Windows (insensible à la casse, sans préfixe \\?\).
pub fn same_path(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| {
        let p = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        p.to_string_lossy().trim_start_matches(r"\\?\").to_lowercase()
    };
    norm(a) == norm(b)
}

/// Processus dont le parent est `pid` (instantané ToolHelp).
pub fn children_of(pid: u32) -> Vec<(u32, String)> {
    let mut v = vec![];
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return v;
        }
        let snap = Owned(snap);
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap.0, &mut e);
        while ok != 0 {
            if e.th32ParentProcessID == pid {
                v.push((e.th32ProcessID, from_wide(e.szExeFile.as_ptr())));
            }
            ok = Process32NextW(snap.0, &mut e);
        }
    }
    v
}

// ---------------------------------------------------------------------------
// AppContainer
// ---------------------------------------------------------------------------

pub struct AppContainer {
    pub name: String,
    sid: PSID,
    pub sid_string: String,
}
unsafe impl Send for AppContainer {}
unsafe impl Sync for AppContainer {}

impl AppContainer {
    /// Crée (ou retrouve) le profil AppContainer `name`, SANS capacité.
    pub fn create(name: &str) -> Result<AppContainer> {
        let n = wide(name);
        let mut sid: PSID = null_mut();
        let hr = unsafe { CreateAppContainerProfile(n.as_ptr(), n.as_ptr(), n.as_ptr(), null(), 0, &mut sid) };
        if hr < 0 {
            // HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS) : profil déjà présent.
            let hr2 = unsafe { DeriveAppContainerSidFromAppContainerName(n.as_ptr(), &mut sid) };
            if hr2 < 0 {
                bail!("CreateAppContainerProfile {hr:#x}, Derive… {hr2:#x}");
            }
        }
        let sid_string = sid_string(sid)?;
        Ok(AppContainer { name: name.into(), sid, sid_string })
    }

    /// Accorde au SID de l'AppContainer des droits sur un chemin (icacls ;
    /// Mayer le ferait par SetNamedSecurityInfoW, même effet).
    pub fn grant(&self, path: &Path, perms: &str) -> Result<()> {
        let out = std::process::Command::new("icacls")
            .arg(path)
            .arg("/grant")
            .arg(format!("*{}:{perms}", self.sid_string))
            .output()?;
        if !out.status.success() {
            bail!("icacls {} : {}", path.display(), String::from_utf8_lossy(&out.stdout));
        }
        Ok(())
    }
}

impl Drop for AppContainer {
    fn drop(&mut self) {
        unsafe { FreeSid(self.sid) };
    }
}

// ---------------------------------------------------------------------------
// Lancement encadré
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
pub struct Sandbox {
    /// Job object : `ActiveProcessLimit = 1`, tué à la fermeture du job.
    pub job_one_process: bool,
    /// `PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY` = RESTRICTED.
    pub no_child_policy: bool,
    pub appcontainer: Option<Arc<AppContainer>>,
}

impl Sandbox {
    pub fn none() -> Sandbox {
        Sandbox::default()
    }
    pub fn job() -> Sandbox {
        Sandbox { job_one_process: true, no_child_policy: true, appcontainer: None }
    }
    pub fn full(ac: Arc<AppContainer>) -> Sandbox {
        Sandbox { job_one_process: true, no_child_policy: true, appcontainer: Some(ac) }
    }
    pub fn describe(&self) -> String {
        let mut v = vec![];
        if self.job_one_process {
            v.push("job(ActiveProcessLimit=1)");
        }
        if self.no_child_policy {
            v.push("ChildProcessPolicy=RESTRICTED");
        }
        if self.appcontainer.is_some() {
            v.push("AppContainer(sans capacité)");
        }
        if v.is_empty() {
            "AUCUN".into()
        } else {
            v.join(" + ")
        }
    }
}

pub struct Launch<'a> {
    pub exe: &'a Path,
    pub args: Vec<String>,
    /// Environnement COMPLET de l'enfant (rien n'est hérité de Mayer).
    pub env: Vec<(String, String)>,
    pub sandbox: Sandbox,
    /// Socket TCP déjà connectée, transmise comme fd 3 (transport hérité).
    pub socket: Option<&'a std::net::TcpStream>,
    /// Taille initiale ; si `Some`, un tube de redimensionnement est créé.
    pub winsize: Option<(u16, u16)>,
}

/// Environnement minimal de ssh sous Mayer (Winsock exige SystemRoot).
pub fn base_env() -> Vec<(String, String)> {
    vec![
        ("SystemRoot".into(), std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())),
        ("TERM".into(), "xterm-256color".into()),
        // Win32-OpenSSH s'arrête (fatal, code 255, AVANT toute journalisation)
        // sans ProgramData (init_prog_paths) ; avec -F, le ssh_config global
        // qui s'y trouve n'est de toute façon pas lu.
        ("ProgramData".into(), std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into())),
    ]
}

pub struct Child {
    pub pid: u32,
    process: Owned,
    job: Option<Owned>,
    stdin: Option<File>,
    winsize: Option<File>,
    out: Arc<Mutex<Vec<u8>>>,
    err: Arc<Mutex<Vec<u8>>>,
    readers: Vec<std::thread::JoinHandle<()>>,
}

/// Encodage de l'état des descripteurs hérités de Win32-OpenSSH
/// (contrib/win32/win32compat/w32fd.c, `fd_encode_state`) :
/// `struct std_fd_state { int num_inherited; char in, out, err, pad; }`
/// suivi de `struct inh_fd_state { int handle; short index; char type; char pad; }`.
fn posix_fd_state(socket: usize, index: i16) -> String {
    const NONSOCK_SYNC_FD: u8 = 3;
    const SOCK_FD: u8 = 1;
    let mut b = Vec::new();
    b.extend_from_slice(&1i32.to_le_bytes());
    b.extend_from_slice(&[NONSOCK_SYNC_FD, NONSOCK_SYNC_FD, NONSOCK_SYNC_FD, 0]);
    b.extend_from_slice(&(socket as i32).to_le_bytes());
    b.extend_from_slice(&index.to_le_bytes());
    b.extend_from_slice(&[SOCK_FD, 0]);
    openssl::base64::encode_block(&b)
}
pub const POSIX_FD_STATE: &str = "c28fc6f98a2c44abbbd89d6a3037d0d9_POSIX_FD_STATE";

pub fn spawn(l: Launch) -> Result<Child> {
    let (in_r, in_w) = pipe(true, false)?;
    let (out_r, out_w) = pipe(false, true)?;
    let (err_r, err_w) = pipe(false, true)?;
    let mut inherit: Vec<HANDLE> = vec![in_r.0, out_w.0, err_w.0];
    let mut env = l.env.clone();

    let ws = match l.winsize {
        Some((c, r)) => {
            let (ws_r, ws_w) = pipe(true, false)?;
            inherit.push(ws_r.0);
            env.push(("MAYER_SSH_WINSIZE".into(), format!("{c}x{r}")));
            env.push(("MAYER_SSH_WINSIZE_PIPE".into(), format!("{}", ws_r.0 as usize)));
            Some((ws_r, ws_w))
        }
        None => None,
    };
    if l.sandbox.appcontainer.is_some() {
        // CreateProcessW en AppContainer échoue (ERROR_ENVVAR_NOT_FOUND, 203)
        // si l'environnement fourni n'a pas ces variables : Windows les
        // redirige vers le dossier du paquet AppContainer.
        for k in ["USERPROFILE", "LOCALAPPDATA", "TEMP", "TMP"] {
            if !env.iter().any(|(e, _)| e.eq_ignore_ascii_case(k)) {
                if let Ok(v) = std::env::var(k) {
                    env.push((k.into(), v));
                }
            }
        }
    }
    if let Some(s) = l.socket {
        let raw = s.as_raw_socket() as usize;
        unsafe { SetHandleInformation(raw as HANDLE, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
        inherit.push(raw as HANDLE);
        env.push(("MAYER_SSH_TRANSPORT".into(), "fd3".into()));
        env.push((POSIX_FD_STATE.into(), posix_fd_state(raw, 3)));
    }

    // Bloc d'environnement UTF-16 trié, « K=V\0…\0\0 ».
    env.sort_by_key(|(k, _)| k.to_uppercase());
    let mut envb: Vec<u16> = vec![];
    for (k, v) in &env {
        envb.extend(format!("{k}={v}").encode_utf16());
        envb.push(0);
    }
    envb.push(0);

    let mut cmd = quote_arg(&l.exe.display().to_string());
    for a in &l.args {
        cmd.push(' ');
        cmd.push_str(&quote_arg(a));
    }
    let mut cmdw = wide(&cmd);
    let exew = wide(&l.exe.display().to_string());

    unsafe {
        let mut nattr = 1u32;
        if l.sandbox.no_child_policy {
            nattr += 1;
        }
        if l.sandbox.appcontainer.is_some() {
            nattr += 1;
        }
        let mut size = 0usize;
        InitializeProcThreadAttributeList(null_mut(), nattr, 0, &mut size);
        let mut attr_buf = vec![0u8; size];
        let attrs = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
        if InitializeProcThreadAttributeList(attrs, nattr, 0, &mut size) == 0 {
            return Err(last("InitializeProcThreadAttributeList"));
        }
        if UpdateProcThreadAttribute(
            attrs,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            inherit.as_ptr() as *const c_void,
            inherit.len() * std::mem::size_of::<HANDLE>(),
            null_mut(),
            null(),
        ) == 0
        {
            return Err(last("HANDLE_LIST"));
        }
        let child_policy: u32 = windows_sys::Win32::System::WindowsProgramming::PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
        if l.sandbox.no_child_policy
            && UpdateProcThreadAttribute(
                attrs,
                0,
                PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY as usize,
                &child_policy as *const u32 as *const c_void,
                std::mem::size_of::<u32>(),
                null_mut(),
                null(),
            ) == 0
        {
            return Err(last("CHILD_PROCESS_POLICY"));
        }
        let mut caps: SECURITY_CAPABILITIES = std::mem::zeroed();
        if let Some(ac) = &l.sandbox.appcontainer {
            caps.AppContainerSid = ac.sid;
            caps.Capabilities = null_mut();
            caps.CapabilityCount = 0;
            if UpdateProcThreadAttribute(
                attrs,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                &caps as *const SECURITY_CAPABILITIES as *const c_void,
                std::mem::size_of::<SECURITY_CAPABILITIES>(),
                null_mut(),
                null(),
            ) == 0
            {
                return Err(last("SECURITY_CAPABILITIES"));
            }
        }

        let mut si: STARTUPINFOEXW = std::mem::zeroed();
        si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = in_r.0;
        si.StartupInfo.hStdOutput = out_w.0;
        si.StartupInfo.hStdError = err_w.0;
        si.lpAttributeList = attrs;
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | DETACHED_PROCESS;
        let ok = CreateProcessW(
            exew.as_ptr(),
            cmdw.as_mut_ptr(),
            null(),
            null(),
            1,
            flags,
            envb.as_ptr() as *const c_void,
            null(),
            &si.StartupInfo,
            &mut pi,
        );
        DeleteProcThreadAttributeList(attrs);
        if ok == 0 {
            return Err(last(&format!("CreateProcessW {}", l.exe.display())));
        }
        let process = Owned(pi.hProcess);
        let thread = Owned(pi.hThread);

        let job = if l.sandbox.job_one_process {
            let j = CreateJobObjectW(null(), null());
            if j.is_null() {
                TerminateProcess(process.0, 1);
                return Err(last("CreateJobObjectW"));
            }
            let j = Owned(j);
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags =
                JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
            info.BasicLimitInformation.ActiveProcessLimit = 1;
            if SetInformationJobObject(
                j.0,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) == 0
                || AssignProcessToJobObject(j.0, process.0) == 0
            {
                TerminateProcess(process.0, 1);
                return Err(last("job object"));
            }
            Some(j)
        } else {
            None
        };
        ResumeThread(thread.0);

        // Fermer nos copies des extrémités de l'enfant.
        drop(in_r);
        drop(out_w);
        drop(err_w);
        let (ws_file, _ws_r) = match ws {
            Some((r, w)) => (Some(into_file(w)), Some(r)),
            None => (None, None),
        };
        let out = Arc::new(Mutex::new(Vec::new()));
        let err = Arc::new(Mutex::new(Vec::new()));
        let mut readers = vec![];
        for (h, buf) in [(out_r, out.clone()), (err_r, err.clone())] {
            let mut f = into_file(h);
            readers.push(std::thread::spawn(move || {
                let mut b = [0u8; 8192];
                loop {
                    match f.read(&mut b) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.lock().unwrap().extend_from_slice(&b[..n]),
                    }
                }
            }));
        }
        Ok(Child {
            pid: pi.dwProcessId,
            process,
            job,
            stdin: Some(into_file(in_w)),
            winsize: ws_file,
            out,
            err,
            readers,
        })
    }
}

impl Child {
    pub fn write(&mut self, b: &[u8]) -> Result<()> {
        let f = self.stdin.as_mut().context("stdin fermé")?;
        f.write_all(b)?;
        f.flush()?;
        Ok(())
    }
    pub fn close_stdin(&mut self) {
        self.stdin = None;
    }
    /// Envoie une nouvelle taille (patch 0004).
    pub fn resize(&mut self, cols: u16, rows: u16) -> Result<()> {
        let f = self.winsize.as_mut().context("pas de tube de taille")?;
        let mut rec = cols.to_le_bytes().to_vec();
        rec.extend_from_slice(&rows.to_le_bytes());
        f.write_all(&rec)?;
        Ok(())
    }
    pub fn stdout(&self) -> Vec<u8> {
        self.out.lock().unwrap().clone()
    }
    pub fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.err.lock().unwrap()).into_owned()
    }
    /// Attend que stdout contienne `needle`.
    pub fn wait_stdout(&self, needle: &[u8], timeout: Duration) -> bool {
        let t = Instant::now();
        while t.elapsed() < timeout {
            if self.out.lock().unwrap().windows(needle.len()).any(|w| w == needle) {
                return true;
            }
            if self.exited().is_some() {
                std::thread::sleep(Duration::from_millis(100));
                return self.out.lock().unwrap().windows(needle.len()).any(|w| w == needle);
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        false
    }
    pub fn exited(&self) -> Option<u32> {
        unsafe {
            if WaitForSingleObject(self.process.0, 0) == WAIT_OBJECT_0 {
                let mut c = 0u32;
                GetExitCodeProcess(self.process.0, &mut c);
                Some(c)
            } else {
                None
            }
        }
    }
    /// Attend la fin (délai) ; tue le processus si le délai expire.
    pub fn wait(&mut self, timeout: Duration) -> Option<u32> {
        let r = unsafe { WaitForSingleObject(self.process.0, timeout.as_millis() as u32) };
        if r != WAIT_OBJECT_0 {
            self.kill();
            return None;
        }
        let c = self.exited();
        self.stdin = None;
        for h in self.readers.drain(..) {
            let _ = h.join();
        }
        c
    }
    pub fn kill(&mut self) {
        unsafe { TerminateProcess(self.process.0, 9) };
    }
    /// Comptabilité du job : (processus créés au total, actifs).
    pub fn job_accounting(&self) -> Option<(u32, u32)> {
        let j = self.job.as_ref()?;
        unsafe {
            let mut a: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = std::mem::zeroed();
            if QueryInformationJobObject(
                j.0,
                JobObjectBasicAccountingInformation,
                &mut a as *mut _ as *mut c_void,
                std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                null_mut(),
            ) == 0
            {
                return None;
            }
            Some((a.TotalProcesses, a.ActiveProcesses))
        }
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        if self.exited().is_none() {
            self.kill();
        }
    }
}

// ---------------------------------------------------------------------------
// Coffre sur tube nommé
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
pub struct VaultPolicy {
    /// Image attendue de l'appelant (chemin de notre ssh.exe).
    pub expected_image: Option<PathBuf>,
    /// Si non vide : seuls ces PID (les ssh lancés par Mayer) sont servis.
    pub allowed_pids: Arc<Mutex<Vec<u32>>>,
    pub require_pid: bool,
}

pub struct Vault {
    /// Nom du tube, ex. `\\.\pipe\mayer-vault-<pid>-<n>`.
    pub pipe: String,
    pub log: Arc<Mutex<Vec<String>>>,
    pub policy: VaultPolicy,
}

impl Vault {
    pub fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
    pub fn allow_pid(&self, pid: u32) {
        self.policy.allowed_pids.lock().unwrap().push(pid);
    }
}

/// Démarre le coffre. `appcontainer_sid` : SID d'AppContainer autorisé en
/// plus de l'utilisateur (sinon un processus AppContainer est refusé par la
/// DACL avant même d'arriver au coffre).
pub fn start_vault(name: &str, id: Arc<Identity>, appcontainer_sid: Option<&str>, policy: VaultPolicy) -> Result<Vault> {
    let pipe = format!(r"\\.\pipe\{name}");
    let user = current_user_sid()?;
    // DACL protégée : SYSTEM, l'utilisateur, et éventuellement le SID de
    // l'AppContainer (lecture/écriture). Étiquette d'intégrité BASSE
    // (no-write-up) : un processus AppContainer (intégrité basse) peut écrire.
    let mut sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;{user})");
    if let Some(ac) = appcontainer_sid {
        sddl.push_str(&format!("(A;;GRGW;;;{ac})"));
    }
    sddl.push_str("S:(ML;;NW;;;LW)");
    let log = Arc::new(Mutex::new(vec![format!("coffre prêt sur {pipe}, SDDL {sddl}")]));
    let v = Vault { pipe: pipe.clone(), log: log.clone(), policy: policy.clone() };
    let (tx, rx) = std::sync::mpsc::channel::<Result<()>>();
    std::thread::spawn(move || {
        let mut first = true;
        loop {
            let h = match create_instance(&pipe, &sddl, first) {
                Ok(h) => h,
                Err(e) => {
                    if first {
                        let _ = tx.send(Err(e));
                    } else {
                        log.lock().unwrap().push(format!("instance : {e}"));
                    }
                    return;
                }
            };
            if first {
                let _ = tx.send(Ok(()));
                first = false;
            }
            let c = unsafe { ConnectNamedPipe(h.0, null_mut()) };
            if c == 0 && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
                continue;
            }
            let mut pid = 0u32;
            unsafe { GetNamedPipeClientProcessId(h.0, &mut pid) };
            let image = process_image(pid).map(|p| p.display().to_string()).unwrap_or_else(|e| format!("? ({e})"));
            let verdict = check_caller(&policy, pid, &image);
            log.lock().unwrap().push(format!(
                "appelant pid={pid} image={image} -> {}",
                match &verdict {
                    Ok(()) => "ACCEPTÉ".into(),
                    Err(e) => format!("REFUSÉ ({e})"),
                }
            ));
            if verdict.is_err() {
                unsafe { DisconnectNamedPipe(h.0) };
                continue;
            }
            let (id, log) = (id.clone(), log.clone());
            std::thread::spawn(move || {
                let mut f = into_file(h);
                let mut lg = |l: String| log.lock().unwrap().push(format!("[pid {pid}] {l}"));
                if let Err(e) = crate::agent::serve_conn(&mut f, &id, &mut lg) {
                    lg(format!("connexion terminée sur erreur : {e}"));
                }
            });
        }
    });
    rx.recv()??;
    Ok(v)
}

fn check_caller(p: &VaultPolicy, pid: u32, image: &str) -> Result<(), String> {
    if let Some(exp) = &p.expected_image {
        if !same_path(Path::new(image), exp) {
            return Err(format!("image différente de {}", exp.display()));
        }
    }
    if p.require_pid && !p.allowed_pids.lock().unwrap().contains(&pid) {
        return Err("PID non lancé par Mayer".into());
    }
    Ok(())
}

fn create_instance(pipe: &str, sddl: &str, first: bool) -> Result<Owned> {
    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let s = wide(sddl);
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(s.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) == 0 {
            return Err(last("SDDL"));
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let n = wide(pipe);
        let mut open = PIPE_ACCESS_DUPLEX;
        if first {
            open |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let h = CreateNamedPipeW(
            n.as_ptr(),
            open,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            65536,
            65536,
            0,
            &sa,
        );
        LocalFree(sd as _);
        if h == INVALID_HANDLE_VALUE {
            return Err(last("CreateNamedPipeW"));
        }
        Ok(Owned(h))
    }
}

/// Client de tube nommé minimal (pour simuler un autre processus qui
/// tenterait de joindre le coffre, ou pour sonder l'agent système).
pub fn pipe_exists(name: &str) -> bool {
    let n = wide(name);
    unsafe { WaitNamedPipeW(n.as_ptr(), 0) != 0 || GetLastError() == ERROR_SEM_TIMEOUT }
}
