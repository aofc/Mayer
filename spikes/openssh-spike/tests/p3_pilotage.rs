//! Partie 3 : comment Mayer connaît l'état de la connexion.
mod common;
use std::time::Duration;

use common::*;

const T: Duration = Duration::from_secs(20);

#[test]
fn s01_exit_codes_and_messages() {
    // Le code de sortie seul ne distingue pas les échecs (tous 255) : il
    // faut un second signal. Tableau des cas, LogLevel ERROR puis VERBOSE.
    let mut c = Ctx::new("s01");
    let (sock, vlog) = c.vault("v", &["ed25519"], &[]);
    let (sock_unknown, _) = c.vault("u", &["unknown"], &[]);
    let wrong = c.dir.join("kh/wrong");
    std::fs::write(&wrong, format!("{ALIAS} {}", std::fs::read_to_string(fx("evil_host_ed25519_key.pub")).unwrap())).unwrap();
    for level in ["ERROR", "VERBOSE"] {
        println!("=== LogLevel {level}");
        let cases: Vec<(&str, u16, &str, &std::path::Path)> = vec![
            ("succès, statut distant 7", 24022, "known_hosts_plain", &sock),
            ("clé d'hôte inconnue", 24022, "", &sock),
            ("clé d'hôte CHANGÉE", 24022, "WRONG", &sock),
            ("authentification refusée", 24022, "known_hosts_plain", &sock_unknown),
            ("port fermé", 24999, "known_hosts_plain", &sock),
            ("pas d'algorithme commun", 24222, "known_hosts_plain", &sock),
        ];
        for (name, port, khf, agent) in cases {
            let kh = if khf == "WRONG" {
                let p = c.dir.join("kh/known_hosts");
                std::fs::copy(&wrong, &p).unwrap();
                p
            } else {
                c.known_hosts(khf)
            };
            let mut p = c.params(port, &kh, agent);
            p.log_level = if level == "ERROR" { "ERROR" } else { "VERBOSE" };
            let r = c.run(&p, &["exit", "7"], true, T);
            let first = r.err.lines().find(|l| !l.trim().is_empty() && !l.starts_with('@')).unwrap_or("").trim();
            println!("  {name:<28} code={:<4} stderr: {first:?}", format!("{:?}", r.code.unwrap_or(-1)));
            if name.starts_with("succès") {
                assert_eq!(r.code, Some(7));
            } else {
                assert_eq!(r.code, Some(255));
            }
        }
    }
    let _ = vlog;
}

#[test]
fn s02_vault_events_as_structured_signals() {
    // Le coffre est un canal STRUCTURÉ contrôlé par Mayer :
    // - session-bind@openssh.com arrive après la vérification de la clé d'hôte ;
    // - SIGN = authentification en cours pour l'hôte lié.
    // Hôte inconnu : le coffre ne voit RIEN (aucune clé proposée).
    let mut c = Ctx::new("s02");
    let (sock, vlog) = c.vault("v", &["ed25519"], &[]);
    let kh = c.known_hosts("");
    let r = c.run(&c.params(24022, &kh, &sock), &["true"], true, T);
    let v1 = std::fs::read_to_string(&vlog).unwrap();
    println!("  hôte inconnu : code={:?} ; événements coffre = {}", r.code, v1.lines().count() - 1);
    assert_eq!(v1.lines().count(), 1, "seule la ligne « prêt »");
    let kh = c.known_hosts("known_hosts_plain");
    let r = c.run(&c.params(24022, &kh, &sock), &["true"], true, T);
    let v2 = std::fs::read_to_string(&vlog).unwrap();
    println!("  hôte connu : code={:?}", r.code);
    for l in v2.lines().skip(1) {
        println!("    {l}");
    }
    let bind = v2.find("session-bind").unwrap();
    let sign = v2.find("SIGN accordé").unwrap();
    assert!(bind < sign);
}

#[test]
fn s03_tofu_discovery_without_offering_keys() {
    // Premier contact : known_hosts TEMPORAIRE + accept-new + aucune méthode
    // d'auth. ssh vérifie la signature d'échange de clés, écrit la clé, puis
    // échoue avant toute authentification. Mayer montre l'empreinte et, si
    // l'utilisateur accepte, la recopie dans son known_hosts.
    let mut c = Ctx::new("s03");
    let (sock, vlog) = c.vault("v", &["ed25519"], &[]);
    let kh = c.known_hosts("");
    let mut p = c.params(24022, &kh, &sock);
    p.injected_first = vec!["StrictHostKeyChecking accept-new".into(), "PubkeyAuthentication no".into()];
    let r = c.run(&p, &["true"], true, T);
    r.print("découverte de la clé d'hôte");
    let learned = std::fs::read_to_string(&kh).unwrap();
    println!("  known_hosts temporaire : {learned}");
    assert_eq!(r.code, Some(255));
    assert!(learned.starts_with(&format!("{ALIAS} ssh-ed25519 ")));
    assert_eq!(std::fs::read_to_string(&vlog).unwrap().lines().count(), 1, "le coffre n'a rien vu");
}

#[test]
fn s04_window_change_through_pty() {
    let mut c = Ctx::new("s04");
    let (sock, _) = c.vault("v", &["ed25519"], &[]);
    let kh = c.known_hosts("known_hosts_plain");
    let p = c.params(24022, &kh, &sock);
    let r = c.run_with(&p, &["stty", "size;", "sleep", "1;", "stty", "size"], true, T, &openssh_spike::ssh_bin(), None, |s| {
        assert!(s.out().wait_for(b"30 100", T));
        s.resize(132, 43);
    });
    r.print("redimensionnement (TIOCSWINSZ -> SIGWINCH -> window-change)");
    assert!(r.shown.contains("30 100") && r.shown.contains("43 132"));
}
