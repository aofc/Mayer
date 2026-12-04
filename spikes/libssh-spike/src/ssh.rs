//! Enveloppe Rust sûre au-dessus de `ffi` : c'est ici que se trouve TOUTE la
//! frontière C/Rust du moteur. Règles appliquées :
//!
//! - chaque objet C (`ssh_session`, `ssh_key`, `ssh_channel`) a un unique
//!   propriétaire Rust qui le libère dans `Drop` ;
//! - les chaînes passent par `CString` (pas de NUL interne) et les chaînes
//!   rendues par libssh sont copiées immédiatement (`CStr::to_string_lossy`) ;
//! - les codes de retour sont convertis en `Result`/enums Rust, le message
//!   d'erreur est lu avec `ssh_get_error` juste après l'appel fautif ;
//! - une `Session` est `Send` mais pas `Sync` : libssh interdit l'usage d'une
//!   même session depuis deux threads simultanément ;
//! - le moteur n'a PAS d'API pour charger une clé privée en production :
//!   `Key::private_from_file` n'existe que pour la référence du point 2.
use std::ffi::{c_int, c_void, CStr, CString};
use std::path::Path;
use std::ptr;
use std::sync::{Mutex, Once};

use anyhow::{anyhow, bail, Result};

use crate::ffi;

static INIT: Once = Once::new();
static LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Rappel de journalisation libssh → mémoire Rust. Le rappel n'est pas par
/// session mais par THREAD (voir `init`) : à garder en tête pour le moteur.
unsafe extern "C" fn log_cb(prio: c_int, func: *const std::ffi::c_char, buf: *const std::ffi::c_char, _ud: *mut c_void) {
    let f = if func.is_null() { "".into() } else { CStr::from_ptr(func).to_string_lossy() };
    let b = if buf.is_null() { "".into() } else { CStr::from_ptr(buf).to_string_lossy() };
    if let Ok(mut l) = LOG.lock() {
        l.push(format!("[{prio}] {f}: {b}"));
    }
}

thread_local! {
    static LOG_CB_SET: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Initialise libssh une fois par processus et branche le journal en mémoire
/// une fois PAR THREAD : dans libssh, le rappel de journal et le niveau de
/// journal sont des variables `LIBSSH_THREAD` (thread-local, log.c:45-47).
/// Un thread qui ne l'a pas posé écrit sur stderr.
pub fn init() {
    INIT.call_once(|| unsafe {
        assert_eq!(ffi::ssh_init(), ffi::SSH_OK, "ssh_init");
    });
    LOG_CB_SET.with(|c| {
        if !c.get() {
            unsafe { ffi::ssh_set_log_callback(Some(log_cb)) };
            c.set(true);
        }
    });
}

/// Vide et renvoie le journal libssh accumulé.
pub fn take_log() -> Vec<String> {
    std::mem::take(&mut *LOG.lock().unwrap())
}

/// Chaîne de version libssh, qui inclut le backend crypto (`/openssl/`).
pub fn version() -> String {
    init();
    unsafe { CStr::from_ptr(ffi::ssh_version(0)).to_string_lossy().into_owned() }
}

fn cstr(s: &str) -> Result<CString> {
    CString::new(s).map_err(|_| anyhow!("NUL interne dans {s:?}"))
}

unsafe fn opt_str(p: *const std::ffi::c_char) -> Option<String> {
    (!p.is_null()).then(|| CStr::from_ptr(p).to_string_lossy().into_owned())
}

// ---------------------------------------------------------------------------
// Clés
// ---------------------------------------------------------------------------

pub struct Key(ffi::ssh_key);
unsafe impl Send for Key {}

impl Drop for Key {
    fn drop(&mut self) {
        unsafe { ffi::ssh_key_free(self.0) }
    }
}

impl Key {
    pub fn public_from_file(p: &Path) -> Result<Key> {
        init();
        let c = cstr(&p.to_string_lossy())?;
        let mut k = ptr::null_mut();
        match unsafe { ffi::ssh_pki_import_pubkey_file(c.as_ptr(), &mut k) } {
            ffi::SSH_OK => Ok(Key(k)),
            rc => bail!("import clé publique {} : rc={rc}", p.display()),
        }
    }

    /// Importe une ligne `type base64 [commentaire]` (ex. clé sk du coffre).
    pub fn public_from_line(line: &str) -> Result<Key> {
        init();
        let mut it = line.split_whitespace();
        let (_t, b64) = (it.next(), it.next().ok_or_else(|| anyhow!("ligne vide"))?);
        // Le type est déduit du blob quand on passe SSH_KEYTYPE_UNKNOWN (0) ?
        // Non : ssh_pki_import_pubkey_base64 exige le type exact.
        let ty = match _t.unwrap_or("") {
            "ssh-ed25519" => ffi::SSH_KEYTYPE_ED25519,
            "sk-ssh-ed25519@openssh.com" => ffi::SSH_KEYTYPE_SK_ED25519,
            "sk-ecdsa-sha2-nistp256@openssh.com" => ffi::SSH_KEYTYPE_SK_ECDSA,
            other => bail!("type non géré par le spike : {other}"),
        };
        let c = cstr(b64)?;
        let mut k = ptr::null_mut();
        match unsafe { ffi::ssh_pki_import_pubkey_base64(c.as_ptr(), ty, &mut k) } {
            ffi::SSH_OK => Ok(Key(k)),
            rc => bail!("import base64 : rc={rc}"),
        }
    }

    pub fn cert_from_file(p: &Path) -> Result<Key> {
        init();
        let c = cstr(&p.to_string_lossy())?;
        let mut k = ptr::null_mut();
        match unsafe { ffi::ssh_pki_import_cert_file(c.as_ptr(), &mut k) } {
            ffi::SSH_OK => Ok(Key(k)),
            rc => bail!("import certificat {} : rc={rc}", p.display()),
        }
    }

    /// RÉFÉRENCE UNIQUEMENT (point 2) : le moteur charge la clé privée.
    /// C'est exactement ce que l'architecture Mayer interdit en production.
    pub fn private_from_file_for_reference_only(p: &Path) -> Result<Key> {
        init();
        let c = cstr(&p.to_string_lossy())?;
        let mut k = ptr::null_mut();
        match unsafe { ffi::ssh_pki_import_privkey_file(c.as_ptr(), ptr::null(), None, ptr::null_mut(), &mut k) } {
            ffi::SSH_OK => Ok(Key(k)),
            rc => bail!("import clé privée {} : rc={rc}", p.display()),
        }
    }

    pub fn type_name(&self) -> String {
        unsafe { opt_str(ffi::ssh_key_type_to_char(ffi::ssh_key_type(self.0))).unwrap_or_default() }
    }

    pub fn type_id(&self) -> i32 {
        unsafe { ffi::ssh_key_type(self.0) }
    }

    /// Blob de la clé (ou du certificat complet) en base64.
    pub fn to_base64(&self) -> Result<String> {
        let mut out = ptr::null_mut();
        let rc = unsafe { ffi::ssh_pki_export_pubkey_base64(self.0, &mut out) };
        if rc != ffi::SSH_OK || out.is_null() {
            bail!("export base64 : rc={rc}");
        }
        let s = unsafe { CStr::from_ptr(out).to_string_lossy().into_owned() };
        unsafe { ffi::ssh_string_free_char(out) };
        Ok(s)
    }
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Auth {
    Success,
    Denied,
    Partial,
    Error,
}

impl Auth {
    fn from_rc(rc: c_int) -> Auth {
        match rc {
            ffi::SSH_AUTH_SUCCESS => Auth::Success,
            ffi::SSH_AUTH_DENIED => Auth::Denied,
            ffi::SSH_AUTH_PARTIAL => Auth::Partial,
            _ => Auth::Error,
        }
    }
}

/// Résultat d'une sonde publickey SANS signature (point 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// Le serveur a répondu SSH_MSG_USERAUTH_PK_OK : la clé serait acceptée.
    PkOk,
    /// SSH_MSG_USERAUTH_FAILURE.
    Denied,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnownHost {
    Ok,
    Changed,
    Other,
    Unknown,
    NotFound,
    Error,
}

pub struct Session {
    raw: ffi::ssh_session,
}
// Transférable entre threads, jamais partagée (pas de Sync).
unsafe impl Send for Session {}

impl Drop for Session {
    fn drop(&mut self) {
        unsafe {
            if ffi::ssh_is_connected(self.raw) != 0 {
                ffi::ssh_disconnect(self.raw);
            }
            ffi::ssh_free(self.raw);
        }
    }
}

impl Session {
    pub fn new(host: &str, port: u16, user: &str) -> Result<Session> {
        init();
        let raw = unsafe { ffi::ssh_new() };
        if raw.is_null() {
            bail!("ssh_new a renvoyé NULL");
        }
        let mut s = Session { raw };
        // Ne JAMAIS lire ~/.ssh/config ni ~/.ssh/known_hosts implicitement.
        let no: c_int = 0;
        s.opt_raw(ffi::SSH_OPTIONS_PROCESS_CONFIG, &no as *const c_int as *const c_void)?;
        s.set_str(ffi::SSH_OPTIONS_HOST, host)?;
        let p: c_int = port as c_int;
        s.opt_raw(ffi::SSH_OPTIONS_PORT, &p as *const c_int as *const c_void)?;
        s.set_str(ffi::SSH_OPTIONS_USER, user)?;
        s.set_str(ffi::SSH_OPTIONS_KNOWNHOSTS, "/dev/null")?;
        s.set_str(ffi::SSH_OPTIONS_GLOBAL_KNOWNHOSTS, "/dev/null")?;
        let verb: c_int = std::env::var("SPIKE_LIBSSH_LOG").ok().and_then(|v| v.parse().ok()).unwrap_or(ffi::SSH_LOG_DEBUG);
        s.opt_raw(ffi::SSH_OPTIONS_LOG_VERBOSITY, &verb as *const c_int as *const c_void)?;
        Ok(s)
    }

    fn opt_raw(&mut self, opt: c_int, v: *const c_void) -> Result<()> {
        match unsafe { ffi::ssh_options_set(self.raw, opt, v) } {
            ffi::SSH_OK => Ok(()),
            _ => bail!("ssh_options_set({opt}) : {}", self.error()),
        }
    }

    pub fn set_str(&mut self, opt: c_int, v: &str) -> Result<()> {
        let c = cstr(v)?;
        self.opt_raw(opt, c.as_ptr() as *const c_void)
    }

    pub fn set_int(&mut self, opt: c_int, v: c_int) -> Result<()> {
        self.opt_raw(opt, &v as *const c_int as *const c_void)
    }

    pub fn set_timeout_secs(&mut self, secs: i64) -> Result<()> {
        let v: libc::c_long = secs as libc::c_long;
        self.opt_raw(ffi::SSH_OPTIONS_TIMEOUT, &v as *const libc::c_long as *const c_void)
    }

    pub fn error(&self) -> String {
        unsafe { opt_str(ffi::ssh_get_error(self.raw as *mut c_void)).unwrap_or_default() }
    }

    pub fn connect(&mut self) -> Result<()> {
        match unsafe { ffi::ssh_connect(self.raw) } {
            ffi::SSH_OK => Ok(()),
            _ => bail!("ssh_connect : {}", self.error()),
        }
    }

    pub fn kex_algo(&self) -> Option<String> {
        unsafe { opt_str(ffi::ssh_get_kex_algo(self.raw)) }
    }
    pub fn cipher_in(&self) -> Option<String> {
        unsafe { opt_str(ffi::ssh_get_cipher_in(self.raw)) }
    }
    pub fn hmac_in(&self) -> Option<String> {
        unsafe { opt_str(ffi::ssh_get_hmac_in(self.raw)) }
    }

    pub fn server_key(&self) -> Result<Key> {
        let mut k = ptr::null_mut();
        match unsafe { ffi::ssh_get_server_publickey(self.raw, &mut k) } {
            ffi::SSH_OK => Ok(Key(k)),
            _ => bail!("ssh_get_server_publickey : {}", self.error()),
        }
    }

    pub fn known_host(&self) -> KnownHost {
        match unsafe { ffi::ssh_session_is_known_server(self.raw) } {
            ffi::SSH_KNOWN_HOSTS_OK => KnownHost::Ok,
            ffi::SSH_KNOWN_HOSTS_CHANGED => KnownHost::Changed,
            ffi::SSH_KNOWN_HOSTS_OTHER => KnownHost::Other,
            ffi::SSH_KNOWN_HOSTS_UNKNOWN => KnownHost::Unknown,
            ffi::SSH_KNOWN_HOSTS_NOT_FOUND => KnownHost::NotFound,
            _ => KnownHost::Error,
        }
    }

    pub fn auth_none(&mut self) -> Auth {
        Auth::from_rc(unsafe { ffi::ssh_userauth_none(self.raw, ptr::null()) })
    }

    /// Point 3 : `SSH_MSG_USERAUTH_REQUEST` publickey avec has_signature=FALSE.
    /// libssh renvoie SSH_AUTH_SUCCESS quand le serveur répond PK_OK.
    pub fn probe_publickey(&mut self, pubkey: &Key) -> Probe {
        match unsafe { ffi::ssh_userauth_try_publickey(self.raw, ptr::null(), pubkey.0) } {
            ffi::SSH_AUTH_SUCCESS => Probe::PkOk,
            ffi::SSH_AUTH_DENIED => Probe::Denied,
            _ => Probe::Error,
        }
    }

    /// RÉFÉRENCE (point 2) : signature par libssh avec une clé privée en mémoire.
    pub fn auth_with_private_key(&mut self, privkey: &Key) -> Auth {
        Auth::from_rc(unsafe { ffi::ssh_userauth_publickey(self.raw, ptr::null(), privkey.0) })
    }

    /// Point 11 : authentification SIGNÉE PAR LE COFFRE. Le moteur passe à
    /// libssh un descripteur déjà connecté au coffre (protocole agent SSH) ;
    /// libssh demande la liste des identités puis une signature par identité
    /// acceptée (PK_OK). libssh devient propriétaire du descripteur.
    #[cfg(unix)]
    pub fn auth_with_vault(&mut self, vault: std::os::unix::net::UnixStream) -> Result<Auth> {
        use std::os::fd::IntoRawFd;
        let fd = vault.into_raw_fd();
        if unsafe { ffi::ssh_set_agent_socket(self.raw, fd) } != ffi::SSH_OK {
            unsafe { libc::close(fd) };
            bail!("ssh_set_agent_socket : {}", self.error());
        }
        Ok(Auth::from_rc(unsafe { ffi::ssh_userauth_agent(self.raw, ptr::null()) }))
    }

    /// Exécute une commande et renvoie (stdout, code de sortie).
    pub fn exec(&mut self, cmd: &str) -> Result<(String, Option<u32>)> {
        let ch = Channel::open(self)?;
        let c = cstr(cmd)?;
        if unsafe { ffi::ssh_channel_request_exec(ch.0, c.as_ptr()) } != ffi::SSH_OK {
            bail!("exec : {}", self.error());
        }
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = unsafe { ffi::ssh_channel_read_timeout(ch.0, buf.as_mut_ptr() as *mut c_void, buf.len() as u32, 0, 30_000) };
            if n > 0 {
                out.extend_from_slice(&buf[..n as usize]);
            } else if n == 0 {
                if unsafe { ffi::ssh_channel_is_eof(ch.0) } != 0 {
                    break;
                }
            } else {
                bail!("lecture canal : {}", self.error());
            }
        }
        unsafe { ffi::ssh_channel_send_eof(ch.0) };
        let mut code: u32 = 0;
        let mut sig = ptr::null_mut();
        let mut core: c_int = 0;
        let st = unsafe { ffi::ssh_channel_get_exit_state(ch.0, &mut code, &mut sig, &mut core) };
        if !sig.is_null() {
            unsafe { ffi::ssh_string_free_char(sig) };
        }
        Ok((String::from_utf8_lossy(&out).into_owned(), (st == ffi::SSH_OK).then_some(code)))
    }

    /// Point 9 : keepalive@openssh.com avec want_reply=1, via le symbole
    /// PRIVÉ `ssh_global_request` (cf. ffi.rs). Bloque jusqu'à la réponse ou
    /// jusqu'à SSH_OPTIONS_TIMEOUT. OpenSSH répond REQUEST_FAILURE, ce que
    /// libssh traite comme une réponse (rc = SSH_ERROR mais session vivante).
    pub fn keepalive(&mut self) -> KeepaliveOutcome {
        let req = c"keepalive@openssh.com";
        let rc = unsafe { ffi::ssh_global_request(self.raw, req.as_ptr(), ptr::null_mut(), 1) };
        let alive = unsafe { ffi::ssh_is_connected(self.raw) } != 0;
        KeepaliveOutcome { rc, alive, error: self.error() }
    }

    pub fn is_connected(&self) -> bool {
        unsafe { ffi::ssh_is_connected(self.raw) != 0 }
    }
}

#[derive(Debug)]
pub struct KeepaliveOutcome {
    pub rc: i32,
    pub alive: bool,
    pub error: String,
}

struct Channel(ffi::ssh_channel);

impl Channel {
    fn open(s: &Session) -> Result<Channel> {
        let ch = unsafe { ffi::ssh_channel_new(s.raw) };
        if ch.is_null() {
            bail!("ssh_channel_new : {}", s.error());
        }
        let ch = Channel(ch);
        if unsafe { ffi::ssh_channel_open_session(ch.0) } != ffi::SSH_OK {
            bail!("open_session : {}", s.error());
        }
        Ok(ch)
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        unsafe {
            ffi::ssh_channel_close(self.0);
            ffi::ssh_channel_free(self.0);
        }
    }
}
