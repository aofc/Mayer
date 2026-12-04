//! Les 11 vérifications du spike libssh contre un vrai sshd OpenSSH 10.2.
//! Lancer via scripts/run-all.sh (SPIKE_LIVE=1, --test-threads=1).
//! Sans SPIKE_LIVE=1, les tests live affichent SKIP.
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use libssh_spike::ffi;
use libssh_spike::hostcert::check_host_cert;
use libssh_spike::ssh::{self, Auth, KnownHost, Probe, Session};
use libssh_spike::vault::{Wr, SSH2_AGENTC_SIGN_REQUEST, SSH_AGENT_FAILURE};
use libssh_spike::{fixture, live};

const H: &str = "127.0.0.1";
const MAIN: u16 = 23022; // sshd :22   ed25519 + cert d'hôte, ecdsa
const RSA_SHA1: u16 = 23222; // :2222 ssh-rsa seulement, RSA 2048
const SNTRUP: u16 = 23223; // :2223 sntrup761 seulement
const RSA2048: u16 = 23224; // :2224 rsa-sha2-512, RSA 2048
const RSA3072: u16 = 23225; // :2225 rsa-sha2-512, RSA 3072
const CLIENTALIVE: u16 = 23226; // :2226 ClientAliveInterval 1, CountMax 2
const KA: u16 = 23122; // conteneur séparé (docker pause)

macro_rules! live_or_skip {
    () => {
        if !live() {
            eprintln!("SKIP (SPIKE_LIVE != 1)");
            return;
        }
    };
}

// ---------------------------------------------------------------------------
// Outils : journaux sshd, coffre, sessions
// ---------------------------------------------------------------------------

fn container_port(port: u16) -> (&'static str, u16) {
    match port {
        KA => ("libssh-spike-sshd-ka", 22),
        p => ("libssh-spike-sshd", if p == MAIN { 22 } else { p - 21000 }),
    }
}

fn sshd_log_all(port: u16) -> String {
    let (c, p) = container_port(port);
    let o = Command::new("docker").args(["exec", c, "cat", &format!("/var/log/sshd-{p}.log")]).output().unwrap();
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// Marque la fin actuelle du journal sshd ; `.new()` rend ce qui a été ajouté.
struct LogMark(u16, usize);
impl LogMark {
    fn at(port: u16) -> Self {
        LogMark(port, sshd_log_all(port).len())
    }
    fn new(&self) -> String {
        std::thread::sleep(Duration::from_millis(300));
        sshd_log_all(self.0)[self.1..].to_string()
    }
}

fn grep<'a>(log: &'a str, pats: &[&str]) -> Vec<&'a str> {
    log.lines().filter(|l| pats.iter().any(|p| l.contains(p))).collect()
}

fn show(title: &str, lines: &[&str]) {
    println!("  {title}");
    for l in lines {
        println!("    | {}", l.trim());
    }
}

/// Coffre = processus séparé (binaire `vault`), socket Unix privé.
struct Vault {
    child: Child,
    sock: PathBuf,
    log: PathBuf,
}
impl Vault {
    fn start(tag: &str, ids: &[&str]) -> Vault {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/vault-tmp").join(format!("{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (sock, log) = (dir.join("agent.sock"), dir.join("vault.log"));
        let child = Command::new(env!("CARGO_BIN_EXE_vault"))
            .args(["serve", "--socket", sock.to_str().unwrap(), "--log", log.to_str().unwrap()])
            .args(ids)
            .spawn()
            .expect("lancement du coffre");
        for _ in 0..100 {
            if sock.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Vault { child, sock, log }
    }
    fn connect(&self) -> UnixStream {
        UnixStream::connect(&self.sock).expect("connexion au coffre")
    }
    fn log(&self) -> String {
        std::thread::sleep(Duration::from_millis(100));
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }
}
impl Drop for Vault {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn session(port: u16) -> Session {
    let mut s = Session::new(H, port, "spike").unwrap();
    s.set_timeout_secs(10).unwrap();
    s
}

fn connected(port: u16) -> Session {
    let mut s = session(port);
    s.connect().unwrap();
    s
}

fn auth_vault(s: &mut Session, v: &Vault) -> Auth {
    s.auth_with_vault(v.connect()).unwrap()
}

fn libssh_log_matching(pats: &[&str]) -> Vec<String> {
    ssh::take_log().into_iter().filter(|l| pats.iter().any(|p| l.contains(p))).collect()
}

// ---------------------------------------------------------------------------
// 1. Build / backend
// ---------------------------------------------------------------------------

#[test]
fn p01_backend_is_openssl_35() {
    let v = ssh::version();
    let o = libssh_spike::openssl_version();
    println!("  libssh = {v} ; OpenSSL = {o}");
    assert!(v.starts_with("0.12.2/openssl"), "{v}");
    assert!(o.starts_with("OpenSSL 3.5."), "{o}");
    // Le même libcrypto sert à libssh et au crate openssl : une seule copie
    // (vérifié par scripts/p01-crypto-audit.sh avec nm).
}

// ---------------------------------------------------------------------------
// 2. Auth Ed25519 (référence : clé chargée par le moteur)
// ---------------------------------------------------------------------------

#[test]
fn p02_ed25519_publickey_auth() {
    live_or_skip!();
    let m = LogMark::at(MAIN);
    let mut s = connected(MAIN);
    let k = ssh::Key::private_from_file_for_reference_only(&fixture("user_ed25519")).unwrap();
    assert_eq!(k.type_name(), "ssh-ed25519");
    assert_eq!(s.auth_with_private_key(&k), Auth::Success, "{}", s.error());
    let (out, code) = s.exec("id -un").unwrap();
    println!("  kex={:?} cipher={:?} id -un -> {:?} (exit {:?})", s.kex_algo(), s.cipher_in(), out.trim(), code);
    assert_eq!(out.trim(), "spike");
    let log = m.new();
    let acc = grep(&log, &["Accepted publickey"]);
    show("sshd :", &acc);
    assert!(acc.iter().any(|l| l.contains("ED25519")));
}

// ---------------------------------------------------------------------------
// 3. Sonde sans signature + PK_OK
// ---------------------------------------------------------------------------

#[test]
fn p03_probe_without_signature() {
    live_or_skip!();
    let m = LogMark::at(MAIN);
    let mut s = connected(MAIN);
    // Le moteur ne dispose QUE de clés publiques.
    let installed = ssh::Key::public_from_file(&fixture("user_ed25519.pub")).unwrap();
    let unknown = ssh::Key::public_from_file(&fixture("user_unknown.pub")).unwrap();
    let cert = ssh::Key::cert_from_file(&fixture("user_cert_short-cert.pub")).unwrap();
    let sk_ed = ssh::Key::public_from_line(&std::fs::read_to_string(fixture("sk_ed25519.pub")).unwrap()).unwrap();
    let sk_ec = ssh::Key::public_from_line(&std::fs::read_to_string(fixture("sk_ecdsa.pub")).unwrap()).unwrap();
    let mut pkok = 0;
    for i in 0..5 {
        let r = s.probe_publickey(&installed);
        println!("  sonde {i} ed25519 installée -> {r:?}");
        assert_eq!(r, Probe::PkOk);
        pkok += 1;
    }
    for (n, k) in [("certificat", &cert), ("sk-ed25519", &sk_ed), ("sk-ecdsa", &sk_ec)] {
        let r = s.probe_publickey(k);
        println!("  sonde {n} ({}) -> {r:?}", k.type_name());
        assert_eq!(r, Probe::PkOk);
        pkok += 1;
    }
    // Auth réelle (signée par le coffre) APRÈS 8 sondes, avec MaxAuthTries 3.
    let v = Vault::start("p03", &["ed25519"]);
    assert_eq!(auth_vault(&mut s, &v), Auth::Success, "{}", s.error());
    println!("  {pkok} sondes PK_OK puis auth signée : Success (MaxAuthTries 3 non consommé)");

    let mut s2 = connected(MAIN);
    let r = s2.probe_publickey(&unknown);
    println!("  sonde clé non installée -> {r:?}");
    assert_eq!(r, Probe::Denied);

    let log = m.new();
    let probes = grep(&log, &["Postponed publickey"]);
    show(&format!("sshd : {} sondes sans signature (PK_OK)", probes.len()), &probes[..probes.len().min(2)]);
    show("sshd :", &grep(&log, &["Accepted publickey", "Failed publickey"])[..]);
    assert!(probes.len() >= 9);
}

// ---------------------------------------------------------------------------
// 4. sk-ssh-ed25519 / sk-ecdsa (authentificateur virtuel DANS LE COFFRE)
// ---------------------------------------------------------------------------

#[test]
fn p04_sk_keys_via_vault() {
    live_or_skip!();
    for (id, tag) in [("sk-ed25519", "ED25519-SK"), ("sk-ecdsa", "ECDSA-SK")] {
        let m = LogMark::at(MAIN);
        let v = Vault::start(id, &[id]);
        let mut s = connected(MAIN);
        let r = auth_vault(&mut s, &v);
        println!("  {id} -> {r:?}");
        assert_eq!(r, Auth::Success, "{}", s.error());
        show("coffre :", &v.log().lines().filter(|l| l.contains("SIGN")).collect::<Vec<_>>());
        let log = m.new();
        let acc = grep(&log, &["Accepted publickey"]);
        show("sshd :", &acc);
        assert!(acc.iter().any(|l| l.contains(tag)));
    }
    // Contre-épreuve : flags = 0 (pas de présence utilisateur).
    let m = LogMark::at(MAIN);
    let v = Vault::start("sk-noup", &["sk-ed25519-nouser"]);
    let mut s = connected(MAIN);
    let r = auth_vault(&mut s, &v);
    println!("  sk-ed25519 flags=0 -> {r:?}");
    assert_ne!(r, Auth::Success);
    let log = m.new();
    let l = grep(&log, &["user presence"]);
    show("sshd :", &l);
    assert!(!l.is_empty());
}

// ---------------------------------------------------------------------------
// 5. Certificats utilisateur (signés par le coffre)
// ---------------------------------------------------------------------------

#[test]
fn p05_user_certificates() {
    live_or_skip!();
    for (v_, expect, pat) in [
        ("short", Auth::Success, "Accepted certificate ID"),
        ("expired", Auth::Denied, "expired"),
        ("wrongprinc", Auth::Denied, "not a listed principal"),
        ("rogue", Auth::Denied, "is not listed"),
    ] {
        let m = LogMark::at(MAIN);
        let id = format!("cert-{v_}");
        let v = Vault::start(&id, &[&id]);
        let mut s = connected(MAIN);
        let r = auth_vault(&mut s, &v);
        println!("  {id} -> {r:?}");
        assert_eq!(r, expect, "{}", s.error());
        let log = m.new();
        let l = grep(&log, &[pat]);
        show("sshd :", &l[..l.len().min(2)]);
        assert!(!l.is_empty(), "motif {pat:?} absent du journal sshd");
    }
}

// ---------------------------------------------------------------------------
// 6. Certificats d'hôte + @cert-authority
// ---------------------------------------------------------------------------

#[test]
fn p06_host_certificates() {
    live_or_skip!();
    let _ = ssh::take_log();
    let m = LogMark::at(MAIN);
    let mut s = session(MAIN);
    // On DEMANDE explicitement le certificat d'hôte…
    s.set_str(ffi::SSH_OPTIONS_HOSTKEYS, "ssh-ed25519-cert-v01@openssh.com,ssh-ed25519").unwrap();
    s.set_str(ffi::SSH_OPTIONS_KNOWNHOSTS, fixture("known_hosts_ca").to_str().unwrap()).unwrap();
    s.connect().unwrap();
    let hk = match s.server_key() {
        Ok(k) => k,
        Err(e) => {
            for l in libssh_log_matching(&["host key", "Negotiated", "Signature verified"]) {
                println!("    libssh | {l}");
            }
            show("sshd :", &grep(&m.new(), &["host key algorithm", "kex"]));
            panic!("clé d'hôte indisponible : {e}");
        }
    };
    // …mais libssh retire les types *-cert-v01 de l'offre client (kex.c:725
    // « This removes the certificate types, unsupported for now »).
    let offer = libssh_log_matching(&["Order of wanted host keys", "Changing host key method"]);
    for l in &offer {
        println!("    libssh | {l}");
    }
    println!("  certificat demandé ; clé d'hôte négociée : {}", hk.type_name());
    let patched = std::env::var("LIBSSH_HOSTCERT_PATCH").is_ok();
    if !patched {
        assert_eq!(hk.type_id(), ffi::SSH_KEYTYPE_ED25519, "libssh non patché : pas de cert d'hôte");
    }
    let kh = s.known_host();
    println!("  ssh_session_is_known_server avec un fichier ne contenant que @cert-authority -> {kh:?}");
    assert_ne!(kh, KnownHost::Ok, "libssh ignore @cert-authority");
    show("sshd :", &grep(&m.new(), &["host key algorithm"]));

    // Ce que l'appli devra faire elle-même (ici sur le certificat d'hôte lu
    // dans les fixtures, ou sur celui négocié si libssh est patché).
    let blob = if hk.type_id() == ffi::SSH_KEYTYPE_ED25519_CERT01 {
        println!("  (libssh patché : certificat reçu du serveur)");
        openssl::base64::decode_block(&hk.to_base64().unwrap()).unwrap()
    } else {
        let l = std::fs::read_to_string(fixture("ssh_host_ed25519_key-cert.pub")).unwrap();
        openssl::base64::decode_block(l.split_whitespace().nth(1).unwrap()).unwrap()
    };
    let ok = check_host_cert(&blob, &fixture("known_hosts_ca"), "[127.0.0.1]:23022", "sshd.spike.test");
    println!("  vérif. applicative (Rust + OpenSSL), AC de confiance -> {:?}", ok.as_ref().map(|c| (&c.key_id, &c.principals)));
    assert!(ok.is_ok());
    let rogue = check_host_cert(&blob, &fixture("known_hosts_rogue_ca"), "[127.0.0.1]:23022", "sshd.spike.test");
    println!("  AC non reconnue -> {:?}", rogue.as_ref().err().map(|e| e.to_string()));
    assert!(rogue.is_err());
    let princ = check_host_cert(&blob, &fixture("known_hosts_ca"), "[127.0.0.1]:23022", "autre.spike.test");
    println!("  principal absent -> {:?}", princ.as_ref().err().map(|e| e.to_string()));
    assert!(princ.is_err());

    // known_hosts « plat » : géré par libssh.
    let mut s = session(MAIN);
    s.set_str(ffi::SSH_OPTIONS_KNOWNHOSTS, fixture("known_hosts_plain").to_str().unwrap()).unwrap();
    s.connect().unwrap();
    let kh = s.known_host();
    println!("  clé nue {} + known_hosts simple -> {kh:?}", s.server_key().unwrap().type_name());
    assert_eq!(kh, KnownHost::Ok);
}

// ---------------------------------------------------------------------------
// 7. hostkeys-00@openssh.com
// ---------------------------------------------------------------------------

#[test]
fn p07_update_hostkeys() {
    live_or_skip!();
    let m = LogMark::at(MAIN);
    let _ = ssh::take_log();
    let v = Vault::start("p07", &["ed25519"]);
    let mut s = connected(MAIN);
    assert_eq!(auth_vault(&mut s, &v), Auth::Success);
    let _ = s.exec("true").unwrap(); // laisse passer les paquets post-auth
    let _ = s.keepalive(); // aller-retour : garantit que tout ce qui précède est lu
    // Client compilé sans WITH_SERVER : aucun gestionnaire pour
    // SSH_MSG_GLOBAL_REQUEST (80) ; libssh répond SSH_MSG_UNIMPLEMENTED (3).
    let l = libssh_log_matching(&["packet type 80", "wrote [type=3,"]);
    println!("  journal libssh :");
    for x in &l {
        println!("    | {x}");
    }
    show("sshd :", &grep(&m.new(), &["hostkeys", "notify_hostkeys"]));
    assert!(l.iter().any(|x| x.contains("Couldn't do anything with packet type 80")));
}

// ---------------------------------------------------------------------------
// 8. KEX post-quantiques
// ---------------------------------------------------------------------------

#[test]
fn p08_pq_kex() {
    live_or_skip!();
    for (port, kex, expect) in [
        (MAIN, None, "mlkem768x25519-sha256"),
        (MAIN, Some("mlkem768x25519-sha256"), "mlkem768x25519-sha256"),
        (SNTRUP, None, "sntrup761x25519-sha512"),
        (SNTRUP, Some("sntrup761x25519-sha512@openssh.com"), "sntrup761x25519-sha512@openssh.com"),
    ] {
        let m = LogMark::at(port);
        let mut s = session(port);
        if let Some(k) = kex {
            s.set_str(ffi::SSH_OPTIONS_KEY_EXCHANGE, k).unwrap();
        }
        s.connect().unwrap();
        let got = s.kex_algo().unwrap_or_default();
        println!("  port {port} KEX demandé {kex:?} -> négocié {got} (cipher {:?}, mac {:?})", s.cipher_in(), s.hmac_in());
        assert_eq!(got, expect);
        show("sshd :", &grep(&m.new(), &["kex: algorithm:"]));
    }
}

// ---------------------------------------------------------------------------
// 9. Keepalive
// ---------------------------------------------------------------------------

#[test]
fn p09a_client_keepalive() {
    live_or_skip!();
    let m = LogMark::at(MAIN);
    let v = Vault::start("p09a", &["ed25519"]);
    let mut s = connected(MAIN);
    assert_eq!(auth_vault(&mut s, &v), Auth::Success);
    for i in 0..3 {
        let o = s.keepalive();
        println!("  keepalive {i} -> {o:?}");
        assert!(o.alive);
    }
    let l = m.new();
    let ka = grep(&l, &["keepalive@openssh.com"]);
    show("sshd :", &ka);
    assert!(ka.len() >= 3);
}

#[test]
fn p09b_server_clientalive_answered() {
    live_or_skip!();
    let m = LogMark::at(CLIENTALIVE);
    let v = Vault::start("p09b", &["ed25519"]);
    let mut s = connected(CLIENTALIVE);
    assert_eq!(auth_vault(&mut s, &v), Auth::Success);
    let t = Instant::now();
    let (out, _) = s.exec("sleep 4; echo vivant").unwrap();
    println!("  exec 4 s sous ClientAliveInterval=1/CountMax=2 -> {:?} en {:?}", out.trim(), t.elapsed());
    assert_eq!(out.trim(), "vivant");
    let l = m.new();
    let ka = grep(&l, &["keepalive", "client_alive"]);
    show(&format!("sshd ({} lignes keepalive) :", ka.len()), &ka[..ka.len().min(4)]);
    assert!(!ka.is_empty());
}

#[test]
fn p09c_dead_peer_detection() {
    live_or_skip!();
    let v = Vault::start("p09c", &["ed25519"]);
    let mut s = connected(KA);
    assert_eq!(auth_vault(&mut s, &v), Auth::Success);
    s.set_timeout_secs(3).unwrap();
    assert!(Command::new("docker").args(["pause", "libssh-spike-sshd-ka"]).status().unwrap().success());
    let t = Instant::now();
    let o = s.keepalive();
    let el = t.elapsed();
    let _ = Command::new("docker").args(["unpause", "libssh-spike-sshd-ka"]).status();
    println!("  pair gelé : keepalive -> {o:?} après {el:?} ; connecté = {}", s.is_connected());
    assert!(el < Duration::from_secs(6));
    assert!(o.rc != ffi::SSH_OK);
}

// ---------------------------------------------------------------------------
// 10. Refus SHA-1 et RSA < 3072
// ---------------------------------------------------------------------------

fn try_connect(port: u16, rsa_min: Option<i32>, hostkeys: Option<&str>) -> Result<String, String> {
    let mut s = session(port);
    if let Some(n) = rsa_min {
        s.set_int(ffi::SSH_OPTIONS_RSA_MIN_SIZE, n).unwrap();
    }
    if let Some(h) = hostkeys {
        s.set_str(ffi::SSH_OPTIONS_HOSTKEYS, h).unwrap();
    }
    s.connect().map_err(|e| e.to_string())?;
    Ok(format!("connecté, clé {}", s.server_key().unwrap().type_name()))
}

#[test]
fn p10_refuse_sha1_and_short_rsa() {
    live_or_skip!();
    let r = try_connect(RSA_SHA1, None, None);
    println!("  ssh-rsa (SHA-1) seul, config PAR DÉFAUT -> {r:?}");
    assert!(r.is_err());
    let r = try_connect(RSA_SHA1, None, Some("ssh-rsa"));
    println!("  ssh-rsa réactivé explicitement (contrôle) -> {r:?}");
    assert!(r.is_ok());
    let r = try_connect(RSA2048, None, None);
    println!("  RSA-2048 rsa-sha2-512, config PAR DÉFAUT (min 1024) -> {r:?}");
    assert!(r.is_ok(), "défaut non sûr attendu");
    let r = try_connect(RSA2048, Some(3072), None);
    println!("  RSA-2048 avec SSH_OPTIONS_RSA_MIN_SIZE=3072 -> {r:?}");
    assert!(r.is_err());
    let r = try_connect(RSA3072, Some(3072), None);
    println!("  RSA-3072 avec SSH_OPTIONS_RSA_MIN_SIZE=3072 -> {r:?}");
    assert!(r.is_ok());
    show("sshd 2222 :", &grep(&sshd_log_all(RSA_SHA1), &["no matching host key"])[..1.min(grep(&sshd_log_all(RSA_SHA1), &["no matching host key"]).len())]);
}

// ---------------------------------------------------------------------------
// 11. Signature déléguée au coffre (processus séparé)
// ---------------------------------------------------------------------------

#[test]
fn p11_delegated_signature_vault_process() {
    live_or_skip!();
    let m = LogMark::at(MAIN);
    // Le coffre expose d'abord une clé NON installée, puis la bonne.
    let v = Vault::start("p11", &["unknown", "ed25519"]);
    let engine_pid = std::process::id();
    let vault_pid = v.child.id();
    assert_ne!(engine_pid, vault_pid);
    let mut s = connected(MAIN);
    let r = auth_vault(&mut s, &v);
    println!("  moteur pid={engine_pid}, coffre pid={vault_pid} -> {r:?}");
    assert_eq!(r, Auth::Success, "{}", s.error());
    let (out, _) = s.exec("id -un").unwrap();
    assert_eq!(out.trim(), "spike");
    let vl = v.log();
    for l in vl.lines() {
        println!("    coffre | {l}");
    }
    // libssh sonde chaque identité et ne demande une signature qu'après PK_OK :
    assert_eq!(vl.matches("SIGN accordé").count(), 1, "une seule signature attendue");
    assert!(vl.contains("identité=ed25519 user=spike alg=ssh-ed25519"));
    let log = m.new();
    show("sshd :", &grep(&log, &["Accepted publickey", "Failed publickey", "publickey test pkalg"]));

    // Le coffre refuse de signer autre chose qu'une requête d'auth SSH.
    // (libssh garde la connexion agent ouverte tant que la session vit ;
    // le coffre du spike traite une connexion à la fois.)
    drop(s);
    let mut c = v.connect();
    let pk = std::fs::read_to_string(fixture("user_ed25519.pub")).unwrap();
    let blob = openssl::base64::decode_block(pk.split_whitespace().nth(1).unwrap()).unwrap();
    let mut req = Wr::default();
    req.u8(SSH2_AGENTC_SIGN_REQUEST).string(&blob).string(b"donnees arbitraires").u32(0);
    c.write_all(&(req.0.len() as u32).to_be_bytes()).unwrap();
    c.write_all(&req.0).unwrap();
    let mut len = [0u8; 4];
    c.read_exact(&mut len).unwrap();
    let mut rep = vec![0u8; u32::from_be_bytes(len) as usize];
    c.read_exact(&mut rep).unwrap();
    println!("  SIGN_REQUEST sur données arbitraires -> réponse {}", rep[0]);
    assert_eq!(rep[0], SSH_AGENT_FAILURE);
    assert!(v.log().contains("SIGN refusé"));
}
