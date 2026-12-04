//! Couche `-sys` écrite à la main : uniquement les ~45 fonctions de libssh
//! 0.12.2 dont le spike a besoin (l'API publique en compte ~410).
//!
//! Conventions :
//! - types opaques = pointeurs vers des structs vides `#[repr(C)]` ;
//! - toutes les valeurs d'enum sont vérifiées par `src/ffi_check.c`
//!   (`_Static_assert`) à chaque build ;
//! - aucune fonction ici n'est sûre : la sûreté est assurée par `crate::ssh`.
#![allow(non_camel_case_types, dead_code)]

use std::ffi::{c_char, c_int, c_void};

#[repr(C)]
pub struct ssh_session_struct {
    _p: [u8; 0],
}
#[repr(C)]
pub struct ssh_key_struct {
    _p: [u8; 0],
}
#[repr(C)]
pub struct ssh_channel_struct {
    _p: [u8; 0],
}
#[repr(C)]
pub struct ssh_buffer_struct {
    _p: [u8; 0],
}
pub type ssh_session = *mut ssh_session_struct;
pub type ssh_key = *mut ssh_key_struct;
pub type ssh_channel = *mut ssh_channel_struct;
pub type ssh_buffer = *mut ssh_buffer_struct;

#[cfg(unix)]
pub type socket_t = c_int;
#[cfg(windows)]
pub type socket_t = usize; // SOCKET

pub const SSH_OK: c_int = 0;
pub const SSH_ERROR: c_int = -1;
pub const SSH_AGAIN: c_int = -2;
pub const SSH_EOF: c_int = -127;

// enum ssh_options_e (sous-ensemble)
pub const SSH_OPTIONS_HOST: c_int = 0;
pub const SSH_OPTIONS_PORT: c_int = 1;
pub const SSH_OPTIONS_USER: c_int = 4;
pub const SSH_OPTIONS_KNOWNHOSTS: c_int = 8;
pub const SSH_OPTIONS_TIMEOUT: c_int = 9;
pub const SSH_OPTIONS_LOG_VERBOSITY: c_int = 13;
pub const SSH_OPTIONS_CIPHERS_C_S: c_int = 15;
pub const SSH_OPTIONS_CIPHERS_S_C: c_int = 16;
pub const SSH_OPTIONS_KEY_EXCHANGE: c_int = 24;
pub const SSH_OPTIONS_HOSTKEYS: c_int = 25;
pub const SSH_OPTIONS_HMAC_C_S: c_int = 29;
pub const SSH_OPTIONS_HMAC_S_C: c_int = 30;
pub const SSH_OPTIONS_GLOBAL_KNOWNHOSTS: c_int = 35;
pub const SSH_OPTIONS_PUBLICKEY_ACCEPTED_TYPES: c_int = 37;
pub const SSH_OPTIONS_PROCESS_CONFIG: c_int = 38;
pub const SSH_OPTIONS_RSA_MIN_SIZE: c_int = 41;
pub const SSH_OPTIONS_IDENTITY_AGENT: c_int = 42;

// enum ssh_auth_e
pub const SSH_AUTH_SUCCESS: c_int = 0;
pub const SSH_AUTH_DENIED: c_int = 1;
pub const SSH_AUTH_PARTIAL: c_int = 2;
pub const SSH_AUTH_INFO: c_int = 3;
pub const SSH_AUTH_AGAIN: c_int = 4;
pub const SSH_AUTH_ERROR: c_int = -1;

// enum ssh_keytypes_e (sous-ensemble)
pub const SSH_KEYTYPE_RSA: c_int = 2;
pub const SSH_KEYTYPE_ED25519: c_int = 5;
pub const SSH_KEYTYPE_RSA_CERT01: c_int = 7;
pub const SSH_KEYTYPE_ECDSA_P256: c_int = 8;
pub const SSH_KEYTYPE_ED25519_CERT01: c_int = 14;
pub const SSH_KEYTYPE_SK_ECDSA: c_int = 15;
pub const SSH_KEYTYPE_SK_ED25519: c_int = 17;

// enum ssh_known_hosts_e
pub const SSH_KNOWN_HOSTS_ERROR: c_int = -2;
pub const SSH_KNOWN_HOSTS_NOT_FOUND: c_int = -1;
pub const SSH_KNOWN_HOSTS_UNKNOWN: c_int = 0;
pub const SSH_KNOWN_HOSTS_OK: c_int = 1;
pub const SSH_KNOWN_HOSTS_CHANGED: c_int = 2;
pub const SSH_KNOWN_HOSTS_OTHER: c_int = 3;

pub const SSH_LOG_DEBUG: c_int = 3;
pub const SSH_LOG_TRACE: c_int = 4;

pub type ssh_logging_callback = Option<
    unsafe extern "C" fn(priority: c_int, function: *const c_char, buffer: *const c_char, userdata: *mut c_void),
>;
pub type ssh_auth_callback = Option<
    unsafe extern "C" fn(prompt: *const c_char, buf: *mut c_char, len: usize, echo: c_int, verify: c_int, userdata: *mut c_void) -> c_int,
>;

extern "C" {
    // --- bibliothèque
    pub fn ssh_init() -> c_int;
    pub fn ssh_finalize() -> c_int;
    pub fn ssh_version(req_version: c_int) -> *const c_char;
    pub fn ssh_set_log_callback(cb: ssh_logging_callback) -> c_int;
    pub fn ssh_set_log_level(level: c_int) -> c_int;

    // --- session
    pub fn ssh_new() -> ssh_session;
    pub fn ssh_free(session: ssh_session);
    pub fn ssh_options_set(session: ssh_session, typ: c_int, value: *const c_void) -> c_int;
    pub fn ssh_connect(session: ssh_session) -> c_int;
    pub fn ssh_disconnect(session: ssh_session);
    pub fn ssh_get_error(error: *mut c_void) -> *const c_char;
    pub fn ssh_is_connected(session: ssh_session) -> c_int;
    pub fn ssh_get_kex_algo(session: ssh_session) -> *const c_char;
    pub fn ssh_get_cipher_in(session: ssh_session) -> *const c_char;
    pub fn ssh_get_hmac_in(session: ssh_session) -> *const c_char;
    pub fn ssh_get_server_publickey(session: ssh_session, key: *mut ssh_key) -> c_int;
    pub fn ssh_session_is_known_server(session: ssh_session) -> c_int;
    pub fn ssh_send_ignore(session: ssh_session, data: *const c_char) -> c_int;

    // --- clés (aucune clé privée n'est jamais chargée par le moteur, sauf p02)
    pub fn ssh_key_free(key: ssh_key);
    pub fn ssh_key_type(key: ssh_key) -> c_int;
    pub fn ssh_key_type_to_char(typ: c_int) -> *const c_char;
    pub fn ssh_pki_import_pubkey_file(filename: *const c_char, pkey: *mut ssh_key) -> c_int;
    pub fn ssh_pki_import_pubkey_base64(b64: *const c_char, typ: c_int, pkey: *mut ssh_key) -> c_int;
    pub fn ssh_pki_import_cert_file(filename: *const c_char, pkey: *mut ssh_key) -> c_int;
    pub fn ssh_pki_import_privkey_file(
        filename: *const c_char,
        passphrase: *const c_char,
        auth_fn: ssh_auth_callback,
        auth_data: *mut c_void,
        pkey: *mut ssh_key,
    ) -> c_int;
    pub fn ssh_pki_export_pubkey_base64(key: ssh_key, b64: *mut *mut c_char) -> c_int;
    pub fn ssh_string_free_char(s: *mut c_char);

    // --- authentification
    pub fn ssh_userauth_none(session: ssh_session, username: *const c_char) -> c_int;
    pub fn ssh_userauth_try_publickey(session: ssh_session, username: *const c_char, pubkey: ssh_key) -> c_int;
    pub fn ssh_userauth_publickey(session: ssh_session, username: *const c_char, privkey: ssh_key) -> c_int;
    pub fn ssh_userauth_agent(session: ssh_session, username: *const c_char) -> c_int;
    pub fn ssh_set_agent_socket(session: ssh_session, fd: socket_t) -> c_int;

    // --- canaux
    pub fn ssh_channel_new(session: ssh_session) -> ssh_channel;
    pub fn ssh_channel_open_session(channel: ssh_channel) -> c_int;
    pub fn ssh_channel_request_exec(channel: ssh_channel, cmd: *const c_char) -> c_int;
    pub fn ssh_channel_read_timeout(channel: ssh_channel, dest: *mut c_void, count: u32, is_stderr: c_int, timeout_ms: c_int) -> c_int;
    pub fn ssh_channel_is_eof(channel: ssh_channel) -> c_int;
    pub fn ssh_channel_send_eof(channel: ssh_channel) -> c_int;
    pub fn ssh_channel_close(channel: ssh_channel) -> c_int;
    pub fn ssh_channel_free(channel: ssh_channel);
    pub fn ssh_channel_get_exit_state(
        channel: ssh_channel,
        pexit_code: *mut u32,
        pexit_signal: *mut *mut c_char,
        pcore_dumped: *mut c_int,
    ) -> c_int;

    // --- SYMBOLE PRIVÉ (non déclaré dans les en-têtes publics, mais présent
    // dans libssh.a) : seul moyen d'envoyer un keepalive@openssh.com avec
    // réponse depuis un client compilé sans WITH_SERVER. Voir RAPPORT.md §9.
    pub fn ssh_global_request(session: ssh_session, request: *const c_char, buffer: ssh_buffer, reply: c_int) -> c_int;
}

