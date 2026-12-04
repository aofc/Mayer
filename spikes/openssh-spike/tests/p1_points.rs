//! Partie 1 : les 11 points, avec le client OpenSSH patché, ENCADRÉ
//! (config -F de Mayer, environnement vidé, bac à sable Landlock + seccomp)
//! et authentifié par le coffre-agent (processus séparé).
//! Lancer avec `--test-threads=1` (journaux sshd attribuables).
mod common;
use std::time::Duration;

use common::*;

const T: Duration = Duration::from_secs(20);

#[test]
fn p01_crypto_openssl_interop() {
    // Le patch 0001 remplace X25519, ML-KEM-768, Poly1305 et l'aléa par
    // OpenSSL ; une négociation réussie contre sshd 10.2 prouve que ces
    // implémentations interopèrent (l'audit nm est dans p01-crypto-audit.txt).
    let mut c = Ctx::new("p01");
    let (sock, _) = c.vault("v", &["ed25519"], &[]);
    let kh = c.known_hosts("known_hosts_plain");
    for (kex, cipher) in [
        ("mlkem768x25519-sha256", "chacha20-poly1305@openssh.com"),
        ("curve25519-sha256", "aes256-gcm@openssh.com"),
        ("ecdh-sha2-nistp256", "aes128-ctr"),
    ] {
        let before = log_len(MAIN, 22);
        let mut p = c.params(24022, &kh, &sock);
        p.kex = kex.into();
        p.injected_first.push(format!("Ciphers {cipher}"));
        if cipher == "aes128-ctr" {
            p.injected_first.push("MACs hmac-sha2-256-etm@openssh.com".into());
        }
        let r = c.run(&p, &["echo", "ok-crypto"], true, T);
        r.print(&format!("KEX {kex} / {cipher}"));
        let log = openssh_spike::sshd_log_since(MAIN, 22, before);
        show("sshd", &grep(&log, &["kex: algorithm", "kex: client->server cipher", "Accepted publickey"]));
        assert_eq!(r.code, Some(0));
        assert!(log.contains(&format!("kex: algorithm: {kex}")));
        assert!(log.contains(&format!("cipher: {cipher}")));
    }
}

#[test]
fn p02_ed25519_via_vault() {
    let mut c = Ctx::new("p02");
    let (sock, vlog) = c.vault("v", &["ed25519"], &[]);
    let kh = c.known_hosts("known_hosts_plain");
    let before = log_len(MAIN, 22);
    let r = c.run(&c.params(24022, &kh, &sock), &["id", "-un"], true, T);
    r.print("ed25519 via coffre");
    let log = openssh_spike::sshd_log_since(MAIN, 22, before);
    show("sshd", &grep(&log, &["Accepted publickey"]));
    show("coffre", &grep(&std::fs::read_to_string(&vlog).unwrap(), &["SIGN", "session-bind"]));
    assert_eq!(r.code, Some(0));
    assert!(r.shown.contains("spike"));
    assert!(log.contains("Accepted publickey for spike") && log.contains("ED25519"));
}

#[test]
fn p03_pk_ok_probe_without_burning_key() {
    // Coffre en politique DenyAll avec 4 identités acceptables : ssh sonde
    // chacune (has_signature=0), reçoit PK_OK, DEMANDE la signature au coffre
    // (preuve de l'acceptation), qui REFUSE. MaxAuthTries=3 côté sshd :
    // 4 sondes acceptées sans déconnexion prouvent qu'elles ne comptent pas.
    let mut c = Ctx::new("p03");
    let (sock, vlog) = c.vault("deny", &["ed25519", "sk-ed25519", "sk-ecdsa", "cert-short"], &["--deny-all"]);
    let kh = c.known_hosts("known_hosts_plain");
    let before = log_len(MAIN, 22);
    let r = c.run(&c.params(24022, &kh, &sock), &["true"], true, T);
    r.print("sonde (coffre DenyAll)");
    let log = openssh_spike::sshd_log_since(MAIN, 22, before);
    let vl = std::fs::read_to_string(&vlog).unwrap();
    show("coffre", &grep(&vl, &["REFUSÉ"]));
    show("sshd", &grep(&log, &["Postponed", "Accepted", "Failed", "maximum authentication", "test pkalg"]));
    assert_eq!(r.code, Some(255));
    assert!(r.err.contains("Permission denied (publickey)"));
    assert_eq!(count(&vl, "REFUSÉ (politique DenyAll)"), 4, "4 PK_OK vus par le coffre");
    assert!(count(&log, "Postponed publickey") >= 4);
    assert_eq!(count(&log, "Accepted publickey"), 0);
    assert_eq!(count(&log, "Failed publickey"), 0, "aucune tentative comptée comme échec");
    assert!(!log.contains("maximum authentication attempts"));

    // La clé n'est pas « brûlée » : la même clé s'authentifie juste après.
    let (sock2, _) = c.vault("allow", &["ed25519"], &[]);
    let r2 = c.run(&c.params(24022, &kh, &sock2), &["true"], true, T);
    r2.print("auth réelle ensuite");
    assert_eq!(r2.code, Some(0));

    // Clé inconnue : pas de PK_OK, donc pas de demande de signature, et la
    // tentative est comptée par sshd (Failed publickey).
    let (sock3, vlog3) = c.vault("unknown", &["unknown"], &["--deny-all"]);
    let before = log_len(MAIN, 22);
    let r3 = c.run(&c.params(24022, &kh, &sock3), &["true"], true, T);
    r3.print("clé inconnue");
    let log = openssh_spike::sshd_log_since(MAIN, 22, before);
    show("sshd", &grep(&log, &["Failed publickey", "Postponed"]));
    assert!(!std::fs::read_to_string(&vlog3).unwrap().contains("SIGN"));
    assert!(log.contains("Failed publickey"));
}

#[test]
fn p04_sk_keys_signed_by_vault() {
    let mut c = Ctx::new("p04");
    let kh = c.known_hosts("known_hosts_plain");
    for (id, expect_ok, marker) in [
        ("sk-ed25519", true, "ED25519-SK"),
        ("sk-ecdsa", true, "ECDSA-SK"),
        ("sk-ed25519-nouser", false, "user presence"),
    ] {
        let (sock, _) = c.vault(id, &[id], &[]);
        let before = log_len(MAIN, 22);
        let r = c.run(&c.params(24022, &kh, &sock), &["true"], true, T);
        r.print(id);
        let log = openssh_spike::sshd_log_since(MAIN, 22, before);
        show("sshd", &grep(&log, &["Accepted publickey", "user presence", "rejected"]));
        assert_eq!(r.code == Some(0), expect_ok);
        assert!(log.contains(marker));
    }
}

#[test]
fn p05_user_certificates_from_agent() {
    let mut c = Ctx::new("p05");
    let kh = c.known_hosts("known_hosts_plain");
    for (id, ok, marker) in [
        ("cert-short", true, "Accepted certificate ID \"spike-short-lived\""),
        ("cert-expired", false, "expired"),
        ("cert-wrongprinc", false, "not a listed principal"),
        ("cert-rogue", false, "is not listed"),
    ] {
        let (sock, _) = c.vault(id, &[id], &[]);
        let before = log_len(MAIN, 22);
        let r = c.run(&c.params(24022, &kh, &sock), &["true"], true, T);
        r.print(id);
        let log = openssh_spike::sshd_log_since(MAIN, 22, before);
        show("sshd", &grep(&log, &["certificate", "Certificate", "principal", "CA "]));
        assert_eq!(r.code == Some(0), ok, "{id}");
        assert!(log.contains(marker), "{id}");
    }
}

#[test]
fn p06_host_certificates_cert_authority() {
    let mut c = Ctx::new("p06");
    let (sock, _) = c.vault("v", &["ed25519"], &[]);
    // AC d'hôte de confiance : le certificat est négocié et accepté.
    let kh = c.known_hosts("known_hosts_ca");
    let before = log_len(MAIN, 22);
    let r = c.run(&c.params(24022, &kh, &sock), &["true"], true, T);
    r.print("@cert-authority (AC de confiance)");
    let log = openssh_spike::sshd_log_since(MAIN, 22, before);
    show("sshd", &grep(&log, &["host key algorithm"]));
    assert_eq!(r.code, Some(0));
    assert!(log.contains("kex: host key algorithm: ssh-ed25519-cert-v01@openssh.com"));
    // AC inconnue : refus avant l'authentification.
    let kh = c.known_hosts("known_hosts_rogue_ca");
    let r = c.run(&c.params(24022, &kh, &sock), &["true"], true, T);
    r.print("@cert-authority (AC étrangère)");
    assert_eq!(r.code, Some(255));
    assert!(r.err.contains("Host key verification failed"));
    // Bonne AC mais principal différent (alias Mayer ≠ principal du certificat).
    let kh = c.known_hosts("known_hosts_ca");
    std::fs::write(&kh, std::fs::read_to_string(&kh).unwrap().replace("sshd.spike.test", "autre.spike.test")).unwrap();
    let mut p = c.params(24022, &kh, &sock);
    p.host_key_alias = "autre.spike.test".into();
    let r = c.run(&p, &["true"], true, T);
    r.print("@cert-authority, principal absent");
    assert_eq!(r.code, Some(255));
    assert!(r.err.contains("Certificate invalid") || r.err.contains("Host key verification failed"));
}

#[test]
fn p07_update_hostkeys_with_mayer_known_hosts() {
    let mut c = Ctx::new("p07");
    let (sock, _) = c.vault("v", &["ed25519"], &[]);
    let kh = c.known_hosts("known_hosts_plain");
    let avant = std::fs::read_to_string(&kh).unwrap();
    let before = log_len(MAIN, 22);
    let mut p = c.params(24022, &kh, &sock);
    p.update_host_keys = true;
    // Clé brute seulement (pas de certificat) : UpdateHostKeys ne s'applique
    // pas à un hôte authentifié par certificat.
    p.injected_first.push("HostKeyAlgorithms ssh-ed25519,ecdsa-sha2-nistp256".into());
    let r = c.run(&p, &["sleep", "1"], true, T);
    r.print("UpdateHostKeys yes");
    let apres = std::fs::read_to_string(&kh).unwrap();
    let log = openssh_spike::sshd_log_since(MAIN, 22, before);
    show("sshd", &grep(&log, &["hostkeys", "notify_hostkeys"]));
    println!("  known_hosts avant :\n{avant}  known_hosts après :\n{apres}");
    assert_eq!(r.code, Some(0));
    assert!(log.contains("server_input_hostkeys_prove") || log.contains("hostkeys-prove"));
    assert!(apres.contains("ecdsa-sha2-nistp256"), "clé ECDSA apprise");
    assert!(apres.contains("ssh-ed25519"));
}

#[test]
fn p08_pq_kex() {
    let mut c = Ctx::new("p08");
    let (sock, _) = c.vault("v", &["ed25519"], &[]);
    let kh = c.known_hosts("known_hosts_plain");
    let before = log_len(MAIN, 22);
    let r = c.run(&c.params(24022, &kh, &sock), &["true"], true, T);
    let log = openssh_spike::sshd_log_since(MAIN, 22, before);
    r.print("défaut Mayer");
    show("sshd", &grep(&log, &["kex: algorithm"]));
    assert!(log.contains("kex: algorithm: mlkem768x25519-sha256"));
    // Serveur sntrup761 seul : refusé par la liste Mayer (sntrup est interne)…
    let r = c.run(&c.params(24223, &kh, &sock), &["true"], true, T);
    r.print("serveur sntrup seul, liste Mayer");
    assert_eq!(r.code, Some(255));
    assert!(r.err.contains("no matching key exchange method"));
    // …accepté si on l'ajoute explicitement (exception documentée).
    let before = log_len(MAIN, 2223);
    let mut p = c.params(24223, &kh, &sock);
    p.kex = format!("{},sntrup761x25519-sha512", p.kex);
    let r = c.run(&p, &["true"], true, T);
    r.print("serveur sntrup seul, sntrup ajouté");
    let log = openssh_spike::sshd_log_since(MAIN, 2223, before);
    show("sshd", &grep(&log, &["kex: algorithm"]));
    assert_eq!(r.code, Some(0));
    assert!(log.contains("kex: algorithm: sntrup761x25519-sha512"));
}

#[test]
fn p09_keepalive_and_dead_peer() {
    let mut c = Ctx::new("p09");
    let (sock, _) = c.vault("v", &["ed25519"], &[]);
    let kh = c.known_hosts("known_hosts_plain");
    // a) Keepalive du serveur (ClientAliveInterval 1, CountMax 2) : la session survit.
    let before = log_len(MAIN, 2226);
    let r = c.run(&c.params(24226, &kh, &sock), &["sleep", "4;", "echo", "survit"], true, T);
    r.print("ClientAlive serveur");
    let log = openssh_spike::sshd_log_since(MAIN, 2226, before);
    println!("  sshd : {} réponses keepalive vues", count(&log, "keepalive"));
    assert_eq!(r.code, Some(0));
    assert!(r.shown.contains("survit"));
    // b) Keepalive client : sshd voit des keepalive@openssh.com.
    let before = log_len(MAIN, 22);
    let mut p = c.params(24022, &kh, &sock);
    p.keepalive_interval = 1;
    p.keepalive_count = 2;
    let r = c.run(&p, &["sleep", "3"], true, T);
    let log = openssh_spike::sshd_log_since(MAIN, 22, before);
    r.print("ServerAliveInterval 1");
    let n = count(&log, "keepalive@openssh.com");
    println!("  sshd : {n} × keepalive@openssh.com reçus");
    assert!(n >= 2);
    // c) Pair mort : docker pause du conteneur KA pendant la session.
    let mut p = c.params(24122, &kh, &sock);
    p.keepalive_interval = 1;
    p.keepalive_count = 2;
    let mut t0 = None;
    let r = c.run_with(&p, &["sleep", "30"], true, Duration::from_secs(20), &openssh_spike::ssh_bin(), None, |s| {
        std::thread::sleep(Duration::from_millis(1500));
        let _ = s;
        std::process::Command::new("docker").args(["pause", KA]).status().unwrap();
        t0 = Some(std::time::Instant::now());
    });
    let dt = t0.unwrap().elapsed();
    std::process::Command::new("docker").args(["unpause", KA]).status().unwrap();
    r.print("pair mort (docker pause)");
    println!("  détection en {:.1} s", dt.as_secs_f64());
    assert_eq!(r.code, Some(255));
    assert!(r.err.contains("not responding"));
    assert!(dt < Duration::from_secs(6));
}

#[test]
fn p10_refuse_sha1_and_short_rsa() {
    let mut c = Ctx::new("p10");
    let (sock, _) = c.vault("v", &["ed25519"], &[]);
    let kh = c.known_hosts("known_hosts_all");
    let r = c.run(&c.params(24222, &kh, &sock), &["true"], true, T);
    r.print("serveur ssh-rsa (SHA-1) seul");
    assert_eq!(r.code, Some(255));
    assert!(r.err.contains("no matching host key type"));
    let r = c.run(&c.params(24224, &kh, &sock), &["true"], true, T);
    r.print("RSA-2048 en rsa-sha2-512");
    assert_eq!(r.code, Some(255));
    assert!(r.err.contains("Bad server host key: Invalid key length"));
    let before = log_len(MAIN, 2225);
    let r = c.run(&c.params(24225, &kh, &sock), &["true"], true, T);
    r.print("RSA-3072 en rsa-sha2-512");
    let log = openssh_spike::sshd_log_since(MAIN, 2225, before);
    show("sshd", &grep(&log, &["host key algorithm"]));
    assert_eq!(r.code, Some(0));
    assert!(log.contains("host key algorithm: rsa-sha2-512"));
}

#[test]
fn p11_engine_never_holds_keys() {
    // ssh ne PEUT PAS lire les clés privées : le bac à sable ne lui ouvre
    // pas fixtures/. Si Mayer, par bogue, lui donnait IdentityFile vers une
    // clé privée, ssh échouerait à la charger (et n'aurait que le coffre).
    let mut c = Ctx::new("p11");
    let (sock, vlog) = c.vault("empty", &[], &[]);
    let kh = c.known_hosts("known_hosts_plain");
    let mut p = c.params(24022, &kh, &sock);
    p.injected_first.push(format!("IdentityFile {}", fx("user_ed25519").display()));
    let r = c.run(&p, &["true"], false, T);
    r.print("SANS bac à sable : ssh lit la clé privée lui-même (contrôle)");
    assert_eq!(r.code, Some(0));
    let r = c.run(&p, &["true"], true, T);
    r.print("AVEC bac à sable : lecture de la clé refusée");
    assert_eq!(r.code, Some(255));
    assert!(!std::fs::read_to_string(&vlog).unwrap().contains("SIGN accordé"));
}
