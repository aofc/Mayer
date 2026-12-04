//! Vérifications M1 contre un vrai sshd OpenSSH 10.2 (Docker).
//!
//! Lancer via `scripts/run-all.sh` (pose SPIKE_LIVE=1, génère les fixtures,
//! démarre les conteneurs). Sans SPIKE_LIVE=1, les tests « live » sont ignorés
//! (ils affichent SKIP) pour que `cargo test` reste vert hors environnement.
//!
//! Chaque test imprime des lignes `[PREUVE pN] ...` (voir --nocapture) et
//! extrait les lignes pertinentes du log sshd côté serveur.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use russh::client::{self, AuthResult};
use russh::keys::{load_public_key, load_secret_key, Certificate, PrivateKeyWithHashAlg};
use russh::{kex, Preferred};
use russh_spike::probe::{probe_publickey, ProbeOutcome};
use russh_spike::sk::{VirtualSk, VirtualSkSigner, SEED_ED25519, SEED_P256};
use russh_spike::*;

const USER: &str = "spike";

fn main_port() -> u16 {
    port("SPIKE_PORT_MAIN", 22022)
}

macro_rules! live_or_skip {
    () => {
        if !live() {
            eprintln!("SKIP : SPIKE_LIVE!=1 (lancer scripts/run-all.sh)");
            return Ok(());
        }
    };
}

fn plain_policy() -> HostKeyPolicy {
    HostKeyPolicy::strict(read_fixture("known_hosts_plain").unwrap())
}

/// Config durcie mais sans demander de certificat d'hôte (points 2-5, 7-9).
fn config_no_hostcert() -> client::Config {
    let mut c = hardened_config();
    c.preferred.host_key_certificates = (&[][..]).into();
    c
}

fn grep(log: &str, needles: &[&str]) -> Vec<String> {
    log.lines()
        .filter(|l| needles.iter().any(|n| l.contains(n)))
        .map(|l| l.trim().to_string())
        .collect()
}

fn show_log(point: &str, log: &str, needles: &[&str]) -> Vec<String> {
    let lines = grep(log, needles);
    for l in &lines {
        evidence!(point, "sshd> {l}");
    }
    lines
}

async fn auth_ed25519(h: &mut client::Handle<SpikeHandler>) -> Result<AuthResult> {
    let key = load_secret_key(fixture("user_ed25519"), None)?;
    Ok(h
        .authenticate_publickey(USER, PrivateKeyWithHashAlg::new(Arc::new(key), None))
        .await?)
}

// ---------------------------------------------------------------------------
// Point 1 : backend crypto / OpenSSL statique
// ---------------------------------------------------------------------------
#[test]
fn p01_backend_and_openssl() {
    evidence!("p1", "backend russh = {}", crypto_backend());
    evidence!("p1", "OpenSSL lié = {:?}", openssl_version());
    // sntrup n'existe pas dans la table KEX de russh (preuve code-level, point 8)
    assert!(kex::Name::try_from("sntrup761x25519-sha512").is_err());
    if cfg!(feature = "openssl-static") {
        assert!(openssl_version().unwrap().starts_with("OpenSSL 3.5."));
    }
}

// ---------------------------------------------------------------------------
// Point 2 : auth Ed25519
// ---------------------------------------------------------------------------
#[tokio::test]
async fn p02_ed25519_publickey_auth() -> Result<()> {
    live_or_skip!();
    let off = sshd_log_len("sshd-22.log");
    let (mut h, obs) = connect(main_port(), config_no_hostcert(), plain_policy()).await?;
    let r = auth_ed25519(&mut h).await?;
    evidence!("p2", "AuthResult = {r:?}");
    assert!(matches!(r, AuthResult::Success));
    let (out, code) = exec(&h, "id -un").await?;
    evidence!("p2", "exec `id -un` -> {:?} (code {:?})", out.trim(), code);
    assert_eq!(out.trim(), USER);
    evidence!("p2", "observé : {:?}", obs.lock().unwrap());
    let log = sshd_log_since("sshd-22.log", off)?;
    let l = show_log("p2", &log, &["Accepted publickey"]);
    assert!(l.iter().any(|l| l.contains("ED25519 SHA256:")));
    Ok(())
}

// ---------------------------------------------------------------------------
// Point 3 : sonde publickey sans signature -> PK_OK
// ---------------------------------------------------------------------------
#[tokio::test]
async fn p03_probe_without_signature() -> Result<()> {
    live_or_skip!();
    let off = sshd_log_len("sshd-22.log");
    let (mut h, _obs) = connect(main_port(), config_no_hostcert(), plain_policy()).await?;

    // Clé PUBLIQUE seulement : aucune clé privée chargée.
    let installed = load_public_key(fixture("user_ed25519.pub"))?;
    let unknown = load_public_key(fixture("user_unknown.pub"))?;

    let r = probe_publickey(&mut h, USER, unknown.clone(), None).await?;
    evidence!("p3", "sonde clé non installée -> {r:?}");
    assert!(matches!(r, ProbeOutcome::Refused { .. }));

    // MaxAuthTries=3 côté serveur : 5 sondes PK_OK prouvent qu'elles ne
    // consomment pas de tentative.
    for i in 1..=5 {
        let r = probe_publickey(&mut h, USER, installed.clone(), None).await?;
        evidence!("p3", "sonde #{i} clé installée -> {r:?}");
        assert_eq!(r, ProbeOutcome::PkOk);
    }
    // Les sondes FIDO2 virtuelles aussi (sans toucher le « token »).
    let vsk = VirtualSk::ed25519(SEED_ED25519);
    let r = probe_publickey(&mut h, USER, vsk.public_key(), None).await?;
    evidence!("p3", "sonde clé sk-ed25519 -> {r:?} (touches={})", vsk.touches);
    assert_eq!(r, ProbeOutcome::PkOk);

    // Sonde d'un certificat (même mécanisme via authenticate_certificate_with).
    let cert = Certificate::read_file(&fixture("user_cert_short-cert.pub"))?;
    let rc = h
        .authenticate_certificate_with(USER, cert, None, &mut russh_spike::probe::NeverSign)
        .await;
    evidence!("p3", "sonde certificat utilisateur -> {:?}", rc.as_ref().map(|_| ()).map_err(|e| format!("{e:?}")));
    assert!(matches!(rc, Err(russh_spike::probe::ProbeError::PkOkReceived { .. })));

    // La session reste utilisable : vraie auth signée ensuite.
    let r = auth_ed25519(&mut h).await?;
    evidence!("p3", "auth signée après 7 sondes + 1 refus -> {r:?}");
    assert!(matches!(r, AuthResult::Success));

    let log = sshd_log_since("sshd-22.log", off)?;
    let lines = show_log(
        "p3",
        &log,
        &["Postponed publickey", "Accepted publickey", "Failed publickey", "test pkalg", "have_sig 0", "have signature 0"],
    );
    let postponed = lines.iter().filter(|l| l.contains("Postponed publickey")).count();
    evidence!("p3", "{postponed} lignes « Postponed publickey » (= PK_OK envoyés par sshd)");
    assert!(postponed >= 7);
    Ok(())
}

// ---------------------------------------------------------------------------
// Point 4 : FIDO2 sk-ssh-ed25519 / sk-ecdsa avec authentificateur virtuel
// ---------------------------------------------------------------------------
async fn sk_auth(mut vsk: VirtualSk, label: &str) -> Result<(AuthResult, u32)> {
    let (mut h, _obs) = connect(main_port(), config_no_hostcert(), plain_policy()).await?;
    let pk = vsk.public_key();
    let r = h
        .authenticate_publickey_with(USER, pk, None, &mut VirtualSkSigner(&mut vsk))
        .await
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    if matches!(r, AuthResult::Success) {
        let (out, _) = exec(&h, "id -un").await?;
        evidence!("p4", "{label}: exec -> {}", out.trim());
    }
    Ok((r, vsk.touches))
}

#[tokio::test]
async fn p04_fido2_sk_keys_virtual_authenticator() -> Result<()> {
    live_or_skip!();
    let off = sshd_log_len("sshd-22.log");

    let (r, touches) = sk_auth(VirtualSk::ed25519(SEED_ED25519), "sk-ed25519").await?;
    evidence!("p4", "sk-ssh-ed25519@openssh.com -> {r:?}, signatures={touches}");
    assert!(matches!(r, AuthResult::Success));
    assert_eq!(touches, 1);

    let (r, touches) = sk_auth(VirtualSk::ecdsa_p256(SEED_P256), "sk-ecdsa").await?;
    evidence!("p4", "sk-ecdsa-sha2-nistp256@openssh.com -> {r:?}, signatures={touches}");
    assert!(matches!(r, AuthResult::Success));

    // Contre-épreuve : sans le flag « user present », sshd doit refuser
    // (prouve qu'il vérifie bien notre format flags/counter).
    let mut no_up = VirtualSk::ed25519(SEED_ED25519);
    no_up.flags = 0;
    let (r, _) = sk_auth(no_up, "sk-ed25519 sans UP").await?;
    evidence!("p4", "sk-ed25519 flags=0 (pas de présence) -> {r:?}");
    assert!(matches!(r, AuthResult::Failure { .. }));

    let log = sshd_log_since("sshd-22.log", off)?;
    let l = show_log("p4", &log, &["Accepted publickey", "user presence", "presence"]);
    assert!(l.iter().any(|l| l.contains("ED25519-SK")));
    assert!(l.iter().any(|l| l.contains("ECDSA-SK")));
    Ok(())
}

// ---------------------------------------------------------------------------
// Point 5 : certificats utilisateur
// ---------------------------------------------------------------------------
async fn cert_auth(name: &str) -> Result<AuthResult> {
    let key = load_secret_key(fixture(name), None)?;
    let cert = Certificate::read_file(&fixture(&format!("{name}-cert.pub")))?;
    let (mut h, _obs) = connect(main_port(), config_no_hostcert(), plain_policy()).await?;
    Ok(h.authenticate_openssh_cert(USER, Arc::new(key), cert).await?)
}

#[tokio::test]
async fn p05_user_certificates() -> Result<()> {
    live_or_skip!();
    let off = sshd_log_len("sshd-22.log");
    let cert = Certificate::read_file(&fixture("user_cert_short-cert.pub"))?;
    let life = cert.valid_before() - cert.valid_after();
    evidence!(
        "p5",
        "cert {} id={:?} principals={:?} durée de vie={}s",
        cert.algorithm().to_certificate_type(),
        cert.key_id(),
        cert.valid_principals(),
        life
    );
    assert!(life <= 11 * 60);

    let r = cert_auth("user_cert_short").await?;
    // NB : un certificat expiré côté client n'est pas filtré par russh ; c'est
    // le serveur qui refuse (voir log). L'appli devra vérifier valid_before.
    evidence!("p5", "cert courte durée signé par l'AC -> {r:?}");
    assert!(matches!(r, AuthResult::Success));

    for (name, why) in [
        ("user_cert_expired", "expiré"),
        ("user_cert_wrongprinc", "principal 'root'"),
        ("user_cert_rogue", "AC non reconnue"),
    ] {
        let r = cert_auth(name).await?;
        evidence!("p5", "cert {why} -> {r:?}");
        assert!(matches!(r, AuthResult::Failure { .. }));
    }
    // La clé nue du certificat n'est PAS dans authorized_keys :
    let key = load_secret_key(fixture("user_certkey"), None)?;
    let (mut h, _) = connect(main_port(), config_no_hostcert(), plain_policy()).await?;
    let r = h
        .authenticate_publickey(USER, PrivateKeyWithHashAlg::new(Arc::new(key), None))
        .await?;
    evidence!("p5", "même clé sans certificat -> {r:?}");
    assert!(matches!(r, AuthResult::Failure { .. }));

    let log = sshd_log_since("sshd-22.log", off)?;
    let l = show_log(
        "p5",
        &log,
        &["Accepted publickey", "Accepted certificate", "Refusing certificate", "is not listed in", "Failed publickey"],
    );
    assert!(l.iter().any(|l| l.contains("Accepted publickey") && l.contains("ID spike-short-lived")));
    Ok(())
}

// ---------------------------------------------------------------------------
// Point 6 : certificats d'hôte + @cert-authority
// ---------------------------------------------------------------------------
#[tokio::test]
async fn p06_host_certificates_cert_authority() -> Result<()> {
    live_or_skip!();
    // a) AC de confiance
    let pol = HostKeyPolicy::strict(read_fixture("known_hosts_ca")?);
    evidence!("p6", "known_hosts : {}", pol.known_hosts.trim());
    let (mut h, obs) = connect(main_port(), hardened_config(), pol).await?;
    let o = obs.lock().unwrap().clone();
    evidence!("p6", "serveur a présenté : {:?}", o.server_key);
    evidence!("p6", "verdict : {:?}", o.host_key_verdict);
    assert!(o.server_key.as_deref().unwrap().starts_with("certificat"));
    assert!(matches!(o.host_key_verdict, Some(Ok(ref s)) if s.contains("certificat d'hôte valide")));
    assert!(matches!(auth_ed25519(&mut h).await?, AuthResult::Success));

    // b) AC inconnue -> connexion refusée
    let pol = HostKeyPolicy::strict(read_fixture("known_hosts_rogue_ca")?);
    let obs: Shared = Default::default();
    let handler = SpikeHandler { policy: pol, host: host_alias(), port: main_port(), obs: obs.clone() };
    let r = client::connect(Arc::new(hardened_config()), (host().as_str(), main_port()), handler).await;
    evidence!("p6", "AC non reconnue -> connect = {:?}", r.as_ref().err());
    evidence!("p6", "verdict : {:?}", obs.lock().unwrap().host_key_verdict);
    assert!(r.is_err());

    // c) Bonne AC mais nom d'hôte hors principals -> refus
    let pol = HostKeyPolicy::strict(read_fixture("known_hosts_ca")?.replace("sshd.spike.test,[sshd.spike.test]:*", "*"));
    let obs: Shared = Default::default();
    let handler = SpikeHandler { policy: pol, host: "autre.spike.test".into(), port: main_port(), obs: obs.clone() };
    let r = client::connect(Arc::new(hardened_config()), (host().as_str(), main_port()), handler).await;
    evidence!("p6", "principal absent -> verdict {:?}", obs.lock().unwrap().host_key_verdict);
    assert!(r.is_err());

    // d) Sans certificate dans Preferred (défaut russh) : le serveur présente la clé nue.
    let (_h, obs) = connect(main_port(), config_no_hostcert(), HostKeyPolicy::accept_any_hardened()).await?;
    evidence!("p6", "Preferred::host_key_certificates vide -> {:?}", obs.lock().unwrap().server_key);
    Ok(())
}

// ---------------------------------------------------------------------------
// Point 7 : hostkeys-00@openssh.com + hostkeys-prove-00@openssh.com
// ---------------------------------------------------------------------------
#[tokio::test]
async fn p07_update_hostkeys() -> Result<()> {
    live_or_skip!();
    let off = sshd_log_len("sshd-22.log");
    let (mut h, obs) = connect(main_port(), config_no_hostcert(), plain_policy()).await?;
    assert!(matches!(auth_ed25519(&mut h).await?, AuthResult::Success));
    let t0 = Instant::now();
    let keys = loop {
        if let Some(k) = obs.lock().unwrap().announced_hostkeys.clone() {
            break k;
        }
        assert!(t0.elapsed() < Duration::from_secs(5), "hostkeys-00 non reçu");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    for k in &keys {
        evidence!("p7", "annoncée : {} {}", k.algorithm(), k.fingerprint(Default::default()));
    }
    assert_eq!(keys.len(), 2);
    h.hostkeys_prove(keys.clone()).await?;
    evidence!("p7", "hostkeys_prove({} clés) -> Ok (signatures vérifiées)", keys.len());

    // Contre-épreuve : demander la preuve d'une clé que le serveur n'a pas.
    let bogus = load_public_key(fixture("user_unknown.pub"))?;
    let r = h.hostkeys_prove(vec![bogus]).await;
    evidence!("p7", "prove d'une clé étrangère -> {r:?}");
    assert!(r.is_err());

    let log = sshd_log_since("sshd-22.log", off)?;
    show_log("p7", &log, &["hostkeys", "notify_hostkeys", "hostkeys-prove"]);
    Ok(())
}

// ---------------------------------------------------------------------------
// Point 8 : KEX post-quantiques
// ---------------------------------------------------------------------------
#[tokio::test]
async fn p08_pq_kex() -> Result<()> {
    live_or_skip!();
    let off = sshd_log_len("sshd-22.log");
    let mut cfg = config_no_hostcert();
    const ONLY_MLKEM: &[kex::Name] = &[
        kex::MLKEM768X25519_SHA256,
        kex::EXTENSION_SUPPORT_AS_CLIENT,
        kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
    ];
    cfg.preferred.kex = ONLY_MLKEM.into();
    let (mut h, obs) = connect(main_port(), cfg, plain_policy()).await?;
    assert!(matches!(auth_ed25519(&mut h).await?, AuthResult::Success));
    let kex_done = obs.lock().unwrap().kex.clone();
    evidence!("p8", "KEX négocié (client) = {kex_done:?}");
    assert_eq!(kex_done.as_deref(), Some("mlkem768x25519-sha256"));
    // Défaut russh : mlkem en tête aussi
    evidence!("p8", "Preferred::DEFAULT.kex[0] = {}", Preferred::DEFAULT.kex[0].as_ref());
    let log = sshd_log_since("sshd-22.log", off)?;
    show_log("p8", &log, &["kex: algorithm"]);

    // sntrup761x25519-sha512 : serveur qui n'accepte que lui.
    let off = sshd_log_len("sshd-2223.log");
    let r = connect(port("SPIKE_PORT_SNTRUP", 22223), Default::default(), HostKeyPolicy::accept_any_hardened()).await;
    evidence!("p8", "serveur sntrup-only, config russh par défaut -> {:?}", r.as_ref().err().map(|e| format!("{e:#}")));
    assert!(r.is_err());
    let log = sshd_log_since("sshd-2223.log", off)?;
    show_log("p8", &log, &["no matching key exchange", "Unable to negotiate"]);
    assert!(kex::Name::try_from("sntrup761x25519-sha512").is_err());
    evidence!("p8", "kex::Name::try_from(\"sntrup761x25519-sha512\") = Err (algorithme absent de russh)");
    Ok(())
}

// ---------------------------------------------------------------------------
// Point 9 : keepalive
// ---------------------------------------------------------------------------
#[tokio::test]
async fn p09a_client_keepalive_sent() -> Result<()> {
    live_or_skip!();
    let off = sshd_log_len("sshd-22.log");
    let mut cfg = config_no_hostcert();
    cfg.keepalive_interval = Some(Duration::from_secs(1));
    cfg.keepalive_max = 3;
    let (mut h, _) = connect(main_port(), cfg, plain_policy()).await?;
    assert!(matches!(auth_ed25519(&mut h).await?, AuthResult::Success));
    tokio::time::sleep(Duration::from_millis(3600)).await;
    let (out, _) = exec(&h, "echo vivant").await?;
    assert_eq!(out.trim(), "vivant");
    let log = sshd_log_since("sshd-22.log", off)?;
    let l = show_log("p9", &log, &["keepalive@openssh.com"]);
    evidence!("p9", "{} keepalives reçus par sshd en 3,6 s (interval=1s)", l.len());
    assert!(l.len() >= 2);
    Ok(())
}

#[tokio::test]
async fn p09b_server_clientalive_answered() -> Result<()> {
    live_or_skip!();
    // ClientAliveInterval 1 / ClientAliveCountMax 2 : sshd coupe en ~3 s si
    // le client ne répond pas.
    let p = port("SPIKE_PORT_CLIENTALIVE", 22226);
    let (mut h, _) = connect(p, config_no_hostcert(), plain_policy()).await?;
    assert!(matches!(auth_ed25519(&mut h).await?, AuthResult::Success));
    tokio::time::sleep(Duration::from_secs(5)).await;
    let (out, _) = exec(&h, "echo toujours-la").await?;
    evidence!("p9", "après 5 s avec ClientAliveInterval=1/CountMax=2 : exec -> {}", out.trim());
    assert_eq!(out.trim(), "toujours-la");
    let log = sshd_log("sshd-2226.log")?;
    let n = grep(&log, &["for keepalive"]);
    evidence!("p9", "{} réponses client aux keepalive serveur (log cumulé), ex. : {:?}", n.len(), n.first());
    assert!(!n.is_empty());
    Ok(())
}

struct Unpause(&'static str);
impl Drop for Unpause {
    fn drop(&mut self) {
        let _ = std::process::Command::new("docker").args(["unpause", self.0]).status();
    }
}

#[tokio::test]
async fn p09c_dead_peer_detected() -> Result<()> {
    live_or_skip!();
    let p = port("SPIKE_PORT_KA", 22122);
    let mut cfg = config_no_hostcert();
    cfg.keepalive_interval = Some(Duration::from_secs(1));
    cfg.keepalive_max = 2;
    cfg.inactivity_timeout = None;
    let (mut h, obs) = connect(p, cfg, plain_policy()).await?;
    assert!(matches!(auth_ed25519(&mut h).await?, AuthResult::Success));
    let st = std::process::Command::new("docker").args(["pause", "russh-spike-sshd-ka"]).status()?;
    assert!(st.success());
    let _guard = Unpause("russh-spike-sshd-ka");
    let t0 = Instant::now();
    while !h.is_closed() {
        assert!(t0.elapsed() < Duration::from_secs(20), "pair mort non détecté en 20 s");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    evidence!(
        "p9",
        "serveur gelé (docker pause) : session fermée par russh après {:.1} s (interval=1s, max=2) ; raison={:?}",
        t0.elapsed().as_secs_f32(),
        obs.lock().unwrap().disconnect_reason
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Point 10 : refus SHA-1 (ssh-rsa) et RSA < 3072
// ---------------------------------------------------------------------------
#[tokio::test]
async fn p10_refuse_sha1_and_short_rsa() -> Result<()> {
    live_or_skip!();
    let p_sha1 = port("SPIKE_PORT_RSA_SHA1", 22222);
    let p_2048 = port("SPIKE_PORT_RSA2048", 22224);
    let p_3072 = port("SPIKE_PORT_RSA3072", 22225);

    // a) russh par défaut + aucune politique applicative : SHA-1 accepté !
    let r = connect(p_sha1, Default::default(), HostKeyPolicy::accept_anything()).await;
    let o = r.as_ref().map(|(_, o)| o.lock().unwrap().clone());
    evidence!("p10", "DÉFAUT russh vs serveur ssh-rsa/2048 -> ok={} ; clé={:?}", r.is_ok(),
        o.as_ref().ok().and_then(|o| o.server_key.clone()));
    assert!(r.is_ok(), "attendu : russh par défaut accepte ssh-rsa (SHA-1)");

    // b) Preferred durci : ssh-rsa n'est plus proposé -> négociation impossible
    let off = sshd_log_len("sshd-2222.log");
    let r = connect(p_sha1, hardened_config(), HostKeyPolicy::accept_anything()).await;
    evidence!("p10", "Preferred durci vs ssh-rsa -> {:?}", r.as_ref().err().map(|e| format!("{e:#}")));
    assert!(r.is_err());
    show_log("p10", &sshd_log_since("sshd-2222.log", off)?, &["no matching host key type", "Unable to negotiate"]);

    // c) Défense en profondeur : Preferred par défaut mais politique refuse SHA-1
    let r = connect(p_sha1, Default::default(), HostKeyPolicy::accept_any_hardened()).await;
    evidence!("p10", "Preferred défaut + politique refuse_sha1 -> {:?}", r.as_ref().err().map(|e| format!("{e:#}")));
    assert!(r.is_err());

    // c bis) Même chose sans contrôle de taille : c'est bien le refus SHA-1
    // (fait dans kex_done, avant toute authentification) qui coupe.
    let mut only_sha1 = HostKeyPolicy::accept_any_hardened();
    only_sha1.min_rsa_bits = 0;
    let obs: Shared = Default::default();
    let handler = SpikeHandler { policy: only_sha1, host: host_alias(), port: p_sha1, obs: obs.clone() };
    let r = client::connect(Arc::new(client::Config::default()), (host().as_str(), p_sha1), handler).await;
    let o = obs.lock().unwrap().clone();
    evidence!("p10", "Preferred défaut + refuse_sha1 seul -> ok={} hostkey négociée={:?} verdict={:?}", r.is_ok(), o.host_key_algorithm, o.host_key_verdict);
    assert!(r.is_err());
    assert!(matches!(o.host_key_verdict, Some(Err(ref e)) if e.contains("SHA-1")));

    // d) RSA 2048 en rsa-sha2-512 : refusé par la politique (min 3072)
    let obs: Shared = Default::default();
    let handler = SpikeHandler { policy: HostKeyPolicy::accept_any_hardened(), host: host_alias(), port: p_2048, obs: obs.clone() };
    let r = client::connect(Arc::new(hardened_config()), (host().as_str(), p_2048), handler).await;
    let o = obs.lock().unwrap().clone();
    evidence!("p10", "RSA-2048/rsa-sha2-512 -> ok={} clé={:?} verdict={:?}", r.is_ok(), o.server_key, o.host_key_verdict);
    assert!(r.is_err());

    // e) RSA 3072 en rsa-sha2-512 : accepté
    let (mut h, obs) = connect(p_3072, hardened_config(), HostKeyPolicy::accept_any_hardened()).await?;
    let o = obs.lock().unwrap().clone();
    evidence!("p10", "RSA-3072 -> clé={:?} algo négocié={:?} verdict={:?}", o.server_key, o.host_key_algorithm, o.host_key_verdict);
    assert_eq!(o.host_key_algorithm.as_deref(), Some("rsa-sha2-512"));
    assert!(matches!(auth_ed25519(&mut h).await?, AuthResult::Success));
    Ok(())
}
