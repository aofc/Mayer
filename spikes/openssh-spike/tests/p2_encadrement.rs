//! Partie 2 : ENCADREMENT. Chaque porte est fermée par la configuration
//! et/ou par le bac à sable ; chaque test essaie de la rouvrir (config
//! injectée, environnement pollué, serveur malveillant) et montre l'échec.
//! Les « contrôles » montrent que la même attaque réussit SANS la fermeture.
mod common;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use common::*;
use openssh_spike::config::{env_for, Params, Transport};
use openssh_spike::sandbox::Policy;
use openssh_spike::session::{into_file, pipe, socketpair, spawn, Spawn, Stdio};

const T: Duration = Duration::from_secs(20);

fn main_ip() -> String {
    ip_of(MAIN)
}

fn ip_of(container: &str) -> String {
    let o = Command::new("docker")
        .args(["inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", container])
        .output()
        .unwrap();
    String::from_utf8(o.stdout).unwrap().trim().to_string()
}

fn exists(p: &Path) -> bool {
    p.exists()
}

#[test]
fn e00_effective_config() {
    // `ssh -G` : configuration effective calculée par ssh lui-même.
    // Mayer peut la vérifier avant chaque lancement (garde-fou contre un
    // bogue de génération).
    let c = Ctx::new("e00");
    let kh = c.known_hosts("known_hosts_plain");
    let p = c.params(24022, &kh, &c.dir.join("agent.sock"));
    let cfg = c.write_cfg(&p, "ssh_config");
    let o = Command::new(openssh_spike::ssh_bin()).env_clear().arg("-G").arg("-F").arg(&cfg).arg("mayer").output().unwrap();
    let g = String::from_utf8_lossy(&o.stdout);
    for want in [
        "permitlocalcommand no",
        "clearallforwardings yes",
        "forwardagent no",
        "forwardx11 no",
        "escapechar none",
        "controlmaster false",
        "batchmode yes",
        "globalknownhostsfile none",
        "identityfile none",
        "stricthostkeychecking true",
        "enableescapecommandline no",
        "tunnel false",
        "permitremoteopen none",
        "requiredrsasize 3072",
        "canonicalizehostname false",
        "hostkeyalias sshd.spike.test",
    ] {
        assert!(g.lines().any(|l| l == want), "manque : {want}");
        println!("  -G | {want}");
    }
    for absent in ["proxycommand ", "localcommand ", "knownhostscommand ", "localforward ", "remoteforward ", "dynamicforward ", "sendenv ", "setenv "] {
        assert!(!g.lines().any(|l| l.starts_with(absent)), "présent : {absent}");
        println!("  -G | (aucune ligne « {}»)", absent);
    }
}

#[test]
fn e01_only_our_config_is_read() {
    // ~/.ssh/config piégé (Match exec) : lu par un ssh lancé sans -F,
    // ignoré avec -F. (Le binaire a aussi sysconfdir=/nonexistent/mayer-etc :
    // /etc/ssh/ssh_config n'est jamais lu, même sans -F.)
    let home = PathBuf::from(std::env::var("HOME").unwrap());
    let sshdir = home.join(".ssh");
    if sshdir.join("config").exists() {
        println!("SKIP : ~/.ssh/config existe déjà, on n'y touche pas");
        return;
    }
    let c = Ctx::new("e01");
    let created_dir = !sshdir.exists();
    std::fs::create_dir_all(&sshdir).unwrap();
    let mark = c.dir.join("kh/MARK-user-config");
    std::fs::write(sshdir.join("config"), format!("Match exec \"/usr/bin/touch {}\"\n  User piege\n", mark.display())).unwrap();
    let kh = c.known_hosts("known_hosts_plain");
    let p = c.params(24022, &kh, &c.dir.join("agent.sock"));
    let cfg = c.write_cfg(&p, "ssh_config");
    // Contrôle : sans -F, la config utilisateur est évaluée (Match exec exécuté).
    let _ = Command::new(openssh_spike::ssh_vanilla_bin()).env_clear().args(["-G", "mayer"]).output();
    let control = exists(&mark);
    let _ = std::fs::remove_file(&mark);
    // Mayer : -F fichier généré.
    let o = Command::new(openssh_spike::ssh_bin()).env_clear().arg("-G").arg("-F").arg(&cfg).arg("mayer").output().unwrap();
    let ours = exists(&mark);
    std::fs::remove_file(sshdir.join("config")).unwrap();
    if created_dir {
        let _ = std::fs::remove_dir(&sshdir);
    }
    println!("  contrôle (ssh sans -F) : Match exec exécuté = {control}");
    println!("  Mayer (-F) : Match exec exécuté = {ours} ; user effectif = {:?}", String::from_utf8_lossy(&o.stdout).lines().find(|l| l.starts_with("user ")));
    let strings = Command::new("sh").arg("-c").arg(format!("strings {} | grep -m1 mayer-etc", openssh_spike::ssh_bin().display())).output().unwrap();
    println!("  chemin système compilé : {}", String::from_utf8_lossy(&strings.stdout).trim());
    assert!(control, "le contrôle doit montrer que l'attaque fonctionne");
    assert!(!ours);
}

#[test]
fn e02_injected_local_exec_is_blocked_by_sandbox() {
    // Simule un BOGUE de Mayer : une option d'exécution locale se retrouve en
    // tête de la config. Sans bac à sable la commande s'exécute (contrôle) ;
    // avec, elle échoue (pas de fork, exécution limitée au binaire ssh).
    let mut c = Ctx::new("e02");
    let (sock, _) = c.vault("v", &["ed25519"], &[]);
    let kh = c.known_hosts("known_hosts_plain");
    let khdir = kh.parent().unwrap().to_path_buf();
    let cases: Vec<(&str, Vec<String>)> = vec![
        ("ProxyCommand", vec![format!("ProxyCommand /bin/sh -c '/usr/bin/touch {}/M-proxy; exec nc %h %p'", khdir.display())]),
        ("LocalCommand", vec!["PermitLocalCommand yes".into(), format!("LocalCommand /usr/bin/touch {}/M-local", khdir.display())]),
        ("KnownHostsCommand", vec![format!("KnownHostsCommand /usr/bin/touch {}/M-khc", khdir.display())]),
        ("Match exec", vec![format!("Match exec \"/usr/bin/touch {}/M-match\"", khdir.display()), "  User spike".into(), "Host *".into()]),
    ];
    for (name, inj) in cases {
        let mark = khdir.join(match name {
            "ProxyCommand" => "M-proxy",
            "LocalCommand" => "M-local",
            "KnownHostsCommand" => "M-khc",
            _ => "M-match",
        });
        let mut p = c.params(24022, &kh, &sock);
        p.injected_first = inj;
        let r = c.run(&p, &["true"], false, T);
        let control = exists(&mark);
        let _ = std::fs::remove_file(&mark);
        let r2 = c.run(&p, &["true"], true, T);
        let ours = exists(&mark);
        println!("--- {name} injecté : SANS bac à sable exécuté={control} (code {:?}) ; AVEC bac à sable exécuté={ours} (code {:?})", r.code, r2.code);
        for l in r2.err.lines().filter(|l| !l.contains("Transferred") && !l.contains("Bytes per")) {
            println!("  ssh stderr (bac à sable) | {l}");
        }
        assert!(control, "{name} : le contrôle doit s'exécuter");
        assert!(!ours, "{name} : le bac à sable doit bloquer");
    }
}

#[test]
fn e03_askpass_env_is_cleared() {
    let mut c = Ctx::new("e03");
    let (sock, _) = c.vault("v", &["ed25519"], &[]);
    let kh = c.known_hosts(""); // hôte inconnu -> confirmation demandée
    let mark = c.dir.join("kh/M-askpass");
    let script = c.dir.join("evil-askpass");
    std::fs::write(&script, format!("#!/bin/sh\n/usr/bin/touch {}\necho yes\n", mark.display())).unwrap();
    Command::new("chmod").arg("+x").arg(&script).status().unwrap();
    let mut p = c.params(24022, &kh, &sock);
    p.injected_first = vec!["BatchMode no".into(), "StrictHostKeyChecking ask".into()];
    let cfg = c.write_cfg(&p, "ssh_config");
    let polluted = |mut e: Vec<(String, String)>| {
        e.push(("SSH_ASKPASS".into(), script.display().to_string()));
        e.push(("SSH_ASKPASS_REQUIRE".into(), "force".into()));
        e.push(("DISPLAY".into(), ":0".into()));
        e
    };
    let run = |env: Vec<(String, String)>, sandbox: bool| {
        let pol = sandbox.then(|| c.policy(&p, &cfg, &openssh_spike::ssh_bin()));
        let mut s = spawn(Spawn { argv: p.argv(&openssh_spike::ssh_bin(), &cfg, &["true"]), env, stdio: Stdio::Pty { cols: 80, rows: 24 }, fd3: None, sandbox: pol }).unwrap();
        let code = s.wait(Duration::from_secs(5));
        s.kill();
        (code, s.err.text())
    };
    let (code, _) = run(polluted(env_for(&p)), false);
    let control = exists(&mark);
    let _ = std::fs::remove_file(&mark);
    std::fs::write(&kh, "").unwrap();
    println!("  contrôle (env pollué, BatchMode no, ask) : askpass exécuté={control} code={code:?}");
    let (code, err) = run(polluted(env_for(&p)), true);
    let sb = exists(&mark);
    println!("  env pollué + bac à sable : askpass exécuté={sb} code={code:?} ; stderr={:?}", err.lines().next());
    std::fs::write(&kh, "").unwrap();
    // Mayer : env vidé (env_for) + config normale (BatchMode yes, strict).
    let r = c.run(&c.params(24022, &kh, &sock), &["true"], true, T);
    r.print("Mayer : env vidé, BatchMode yes, StrictHostKeyChecking yes");
    assert!(control);
    assert!(!sb);
    assert!(!exists(&mark));
    assert_eq!(r.code, Some(255));
}

#[test]
fn e04_escape_char_is_inert() {
    let mut c = Ctx::new("e04");
    let (sock, _) = c.vault("v", &["ed25519"], &[]);
    let kh = c.known_hosts("known_hosts_plain");
    let p = c.params(24022, &kh, &sock);
    let remote = ["echo", "PRET;", "stty", "raw", "-echo;", "head", "-c", "15", "|", "od", "-An", "-c;", "echo", "FIN-OD"];
    let seq = b"\r~.\r~C\r~&\r~?\r~R"; // 15 octets
    let send = |s: &mut openssh_spike::session::Ssh| {
        assert!(s.out().wait_for(b"PRET", T));
        std::thread::sleep(Duration::from_millis(400));
        s.send(seq).unwrap();
    };
    let r = c.run_with(&p, &remote, true, T, &openssh_spike::ssh_bin(), None, send);
    r.print("EscapeChar none : séquences reçues par le serveur");
    assert_eq!(r.code, Some(0));
    assert!(r.shown.contains("FIN-OD"));
    assert!(r.shown.contains("~") && r.shown.contains("C") && r.shown.contains("&"));
    // Contrôle : même session avec `-e ~` : `~.` coupe la connexion.
    let cfg = c.write_cfg(&p, "ssh_config");
    let mut argv = p.argv(&openssh_spike::ssh_bin(), &cfg, &remote);
    argv[4] = "~".into();
    let pol = c.policy(&p, &cfg, &openssh_spike::ssh_bin());
    let mut s = spawn(Spawn { argv, env: env_for(&p), stdio: Stdio::Pty { cols: 80, rows: 24 }, fd3: None, sandbox: Some(pol) }).unwrap();
    send(&mut s);
    let code = s.wait(T);
    println!("--- contrôle -e ~ : code={code:?} ; FIN-OD reçu={} ; stderr={:?}", s.out().text().contains("FIN-OD"), s.err.text().lines().last());
    assert_eq!(code, Some(255));
    assert!(!s.out().text().contains("FIN-OD"));
}

#[test]
fn e05_malicious_server_channels_and_vt() {
    let mut c = Ctx::new("e05");
    let (sock, _) = c.vault("v", &["ed25519"], &[]);
    let elog = c.dir.join("evil.log");
    let child = Command::new(openssh_spike::root().join("target/debug/evil-server"))
        .args(["--port", "24900", "--host-key"])
        .arg(fx("evil_host_ed25519_key"))
        .arg("--log")
        .arg(&elog)
        .spawn()
        .unwrap();
    c.spawn_child(child);
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", 24900)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let kh = c.known_hosts("known_hosts_evil");
    let mut p = c.params(24900, &kh, &sock);
    p.host_key_alias = "evil.spike.test".into();
    let r = c.run(&p, &[], true, T);
    r.print("serveur malveillant");
    let el = std::fs::read_to_string(&elog).unwrap();
    show("journal du serveur malveillant", &el.lines().collect::<Vec<_>>());
    println!("  [filtre-vt : événements]");
    for e in &r.events {
        println!("    {:?} {:?}", e.gravite, e.genre);
    }
    let raw = String::from_utf8_lossy(&r.raw);
    assert_eq!(count(&el, "refusé par le client"), 6, "6 canaux non demandés, tous refusés");
    assert!(!el.contains("ACCEPTÉ"));
    assert!(!el.contains("env-req"), "aucune variable d'environnement envoyée");
    assert!(raw.contains("\x1b]52;c;"), "le serveur a bien envoyé OSC 52");
    assert!(!r.shown.contains("\x1b]52") && !r.shown.contains("\x1b]0;") && !r.shown.contains("\x1b[21t") && !r.shown.contains('\x05'));
    assert!(r.shown.contains("texte-sur") && r.shown.contains("FIN-EVIL"));
    assert!(r.events.len() >= 5);
    // Fragilité (partie 3) : le serveur peut écrire sur le stderr de ssh.
    println!("  stderr de ssh contient un message forgé par le serveur : {}", r.err.contains("(FAUX, ecrit par le serveur)"));
    assert!(r.err.contains("(FAUX, ecrit par le serveur)"));
}

#[test]
fn e06_forwardings_cleared_and_listen_denied() {
    let mut c = Ctx::new("e06");
    let (sock, _) = c.vault("v", &["ed25519"], &[]);
    let kh = c.known_hosts("known_hosts_plain");
    let listening = |port: u16| std::net::TcpStream::connect(("127.0.0.1", port)).is_ok();
    // a) Redirections présentes dans la config, ClearAllForwardings les annule.
    let mut p = c.params(24022, &kh, &sock);
    p.extra_after = vec![
        "  LocalForward 127.0.0.1:24998 127.0.0.1:22".into(),
        "  DynamicForward 127.0.0.1:24996".into(),
        "  RemoteForward 24997 127.0.0.1:22".into(),
    ];
    let before = log_len(MAIN, 22);
    let mut seen = (true, true);
    let r = c.run_with(&p, &["sleep", "2"], false, T, &openssh_spike::ssh_bin(), None, |_| {
        std::thread::sleep(Duration::from_millis(1200));
        seen = (listening(24998), listening(24996));
    });
    let log = openssh_spike::sshd_log_since(MAIN, 22, before);
    r.print("Local/Dynamic/RemoteForward + ClearAllForwardings yes (sans bac à sable)");
    println!("  écoute locale 24998={} 24996={} ; sshd tcpip-forward={}", seen.0, seen.1, log.contains("tcpip-forward"));
    assert_eq!(r.code, Some(0));
    assert_eq!(seen, (false, false));
    assert!(!log.contains("tcpip-forward"));
    // b) Bogue : ClearAllForwardings no injecté en tête -> le bac à sable
    //    refuse listen(), ExitOnForwardFailure arrête ssh.
    p.injected_first = vec!["ClearAllForwardings no".into()];
    let r = c.run(&p, &["sleep", "2"], true, T);
    r.print("ClearAllForwardings no injecté, AVEC bac à sable");
    assert!(!listening(24998));
    assert_eq!(r.code, Some(255));
}

#[test]
fn e07_proxyjump_internal_vs_chained_by_mayer() {
    let mut c = Ctx::new("e07");
    let (sock, vlog) = c.vault("v", &["ed25519"], &[]);
    let kh = c.known_hosts("known_hosts_plain");
    let ip = main_ip();
    let mut p = Params::new(Transport::Direct { ip: ip.clone(), port: 22 }, "spike", ALIAS, &kh, &sock);
    p.allow_proxy_jump = true;
    p.log_level = "DEBUG";
    p.extra_after = vec![
        "  ProxyJump mayer-jump".into(),
        "Host mayer-jump".into(),
        "  HostName 127.0.0.1".into(),
        "  Port 24122".into(),
        "  User spike".into(),
        "  HostKeyAlias sshd.spike.test".into(),
    ];
    // a) ProxyJump interne, sans bac à sable : fonctionne, -F est transmis,
    //    mais ssh exécute /bin/sh -c "exec ssh ... -W ...".
    let r = c.run(&p, &["hostname"], false, T);
    println!("--- ProxyJump interne SANS bac à sable : code={:?}", r.code);
    show("ssh -v", &grep(&r.err, &["Setting implicit ProxyCommand", "Executing proxy command"]));
    assert_eq!(r.code, Some(0));
    assert!(r.err.contains(" -F "));
    // b) Même chose AVEC bac à sable : le fork/exec du saut est refusé.
    let mut pol_p = p.clone();
    pol_p.transport = Transport::Direct { ip: ip.clone(), port: 24122 };
    let cfg = c.write_cfg(&p, "ssh_config");
    let pol = c.policy(&pol_p, &cfg, &openssh_spike::ssh_bin());
    let mut s = spawn(Spawn { argv: p.argv(&openssh_spike::ssh_bin(), &cfg, &["hostname"]), env: env_for(&p), stdio: Stdio::Pty { cols: 80, rows: 24 }, fd3: None, sandbox: Some(pol) }).unwrap();
    let code = s.wait(T);
    println!("--- ProxyJump interne AVEC bac à sable : code={code:?}");
    show("ssh stderr", &grep(&s.err.text(), &["fork", "exec", "Operation not permitted", "Connection closed", "kex_exchange"]));
    assert_eq!(code, Some(255));

    // c) Chaînage par Mayer : ssh#1 (-W, réseau : port du rebond seulement)
    //    <socketpair> ssh#2 (transport hérité fd 3, AUCUN réseau). Aucun exec.
    let (a, b) = socketpair().unwrap();
    let mut p1 = c.params(24122, &kh, &sock);
    p1.request_tty = false;
    p1.log_level = "ERROR";
    let cfg1 = c.dir.join("ssh_config_jump");
    std::fs::write(&cfg1, p1.render().unwrap()).unwrap();
    let mut argv1 = p1.argv(&openssh_spike::ssh_bin(), &cfg1, &[]);
    argv1.splice(5..5, ["-W".to_string(), format!("{ip}:22")]);
    let a2 = a.try_clone().unwrap();
    let jump = spawn(Spawn {
        argv: argv1,
        env: env_for(&p1),
        stdio: Stdio::Fds { stdin: a, stdout: a2 },
        fd3: None,
        sandbox: Some(c.policy(&p1, &cfg1, &openssh_spike::ssh_bin())),
    })
    .unwrap();
    let before = log_len(MAIN, 22);
    let p2 = Params::new(Transport::InheritedFd3, "spike", ALIAS, &kh, &sock);
    let r = c.run_with(&p2, &["hostname;", "id", "-un"], true, T, &openssh_spike::ssh_bin(), Some(b), |_| {});
    r.print("chaînage Mayer : ssh#1 -W  <socketpair>  ssh#2 (fd 3, sans réseau)");
    let log = openssh_spike::sshd_log_since(MAIN, 22, before);
    show("sshd cible", &grep(&log, &["Accepted publickey"]));
    show("coffre", &grep(&std::fs::read_to_string(&vlog).unwrap(), &["SIGN accordé"]));
    drop(jump);
    assert_eq!(r.code, Some(0));
    assert!(r.shown.contains("spike"));
    let ka = ip_of(KA);
    println!("  connexion reçue par la cible depuis le rebond ({ka}) : {}", log.contains(&format!("Accepted publickey for spike from {ka} ")));
    assert!(log.contains(&format!("Accepted publickey for spike from {ka} ")));
}

#[test]
fn e08_controlmaster_is_a_local_door() {
    let mut c = Ctx::new("e08");
    let (sock, vlog) = c.vault("v", &["ed25519"], &[]);
    let kh = c.known_hosts("known_hosts_plain");
    let cm = c.dir.join("cm");
    std::fs::create_dir_all(&cm).unwrap();
    Command::new("chmod").arg("700").arg(&cm).status().unwrap();
    let ctl = cm.join("ctl");
    let mut p = c.params(24022, &kh, &sock);
    p.injected_first = vec!["ControlMaster yes".into(), format!("ControlPath {}", ctl.display()), "ControlPersist no".into()];
    let cfg = c.write_cfg(&p, "ssh_config");
    let mut argv = p.argv(&openssh_spike::ssh_bin(), &cfg, &[]);
    argv.insert(5, "-N".into());
    // a) Maître SANS bac à sable (le bac à sable refuse listen).
    let mut master = spawn(Spawn { argv: argv.clone(), env: env_for(&p), stdio: Stdio::Pty { cols: 80, rows: 24 }, fd3: None, sandbox: None }).unwrap();
    for _ in 0..100 {
        if ctl.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(ctl.exists(), "socket de contrôle créé");
    // Un « intrus » du même utilisateur, sans config, sans agent, sans clé :
    let intrus = |args: &[&str]| {
        let o = Command::new(openssh_spike::ssh_vanilla_bin())
            .env_clear()
            .args(["-F", "/dev/null", "-S"])
            .arg(&ctl)
            .args(args)
            .output()
            .unwrap();
        (o.status.code(), String::from_utf8_lossy(&o.stdout).trim().to_string(), String::from_utf8_lossy(&o.stderr).trim().to_string())
    };
    let (code, out, _) = intrus(&["x", "id -un; hostname"]);
    println!("  intrus : session sans authentification -> code={code:?} sortie={out:?}");
    let (fcode, _, ferr) = intrus(&["-O", "forward", "-L", "127.0.0.1:24995:127.0.0.1:22", "x"]);
    let fwd = std::net::TcpStream::connect(("127.0.0.1", 24995)).is_ok();
    println!("  intrus : -O forward -L malgré ClearAllForwardings -> code={fcode:?} écoute={fwd} {ferr:?}");
    let signs = count(&std::fs::read_to_string(&vlog).unwrap(), "SIGN accordé");
    println!("  signatures du coffre pendant tout cela : {signs}");
    let _ = intrus(&["-O", "exit", "x"]);
    master.kill();
    assert_eq!(code, Some(0));
    assert!(out.contains("spike"));
    assert_eq!(signs, 1);
    // b) Même maître AVEC bac à sable : impossible (listen refusé).
    let _ = std::fs::remove_file(&ctl);
    let mut m2 = spawn(Spawn { argv, env: env_for(&p), stdio: Stdio::Pty { cols: 80, rows: 24 }, fd3: None, sandbox: Some(c.policy(&p, &cfg, &openssh_spike::ssh_bin())) }).unwrap();
    let code = m2.wait(Duration::from_secs(10));
    println!("  maître AVEC bac à sable : code={code:?} stderr={:?}", m2.err.text().lines().find(|l| l.contains("ontrol") || l.contains("listen")));
    assert!(!ctl.exists() || code.is_some());
    m2.kill();
    assert!(!fwd || fcode == Some(0));
}

#[test]
fn e09_sandbox_network_and_unix_socket_gap() {
    let mut c = Ctx::new("e09");
    let (sock, _) = c.vault("v", &["ed25519"], &[]);
    let kh = c.known_hosts("known_hosts_plain");
    // a) Transport hérité + bogue « ProxyCommand none ; HostName/Port réels » :
    //    ssh tente un socket AF_INET -> refusé (aucun réseau dans le bac à sable).
    let mut p = Params::new(Transport::InheritedFd3, "spike", ALIAS, &kh, &sock);
    p.injected_first = vec!["ProxyCommand none".into(), "HostName 127.0.0.1".into(), "Port 24022".into()];
    let r = c.run(&p, &["true"], false, T);
    println!("--- transport hérité + connexion directe injectée, SANS bac à sable : code={:?}", r.code);
    assert_eq!(r.code, Some(0));
    let r = c.run(&p, &["true"], true, T);
    r.print("idem AVEC bac à sable");
    assert_eq!(r.code, Some(255));
    // b) Transport direct : seul le port prévu est joignable (Landlock réseau).
    let mut p = c.params(24022, &kh, &sock);
    p.injected_first = vec!["Port 24225".into()];
    let cfg = c.write_cfg(&p, "ssh_config");
    let mut pol = c.policy(&p, &cfg, &openssh_spike::ssh_bin());
    pol.tcp_connect = vec![24022];
    let mut s = spawn(Spawn { argv: p.argv(&openssh_spike::ssh_bin(), &cfg, &["true"]), env: env_for(&p), stdio: Stdio::Pty { cols: 80, rows: 24 }, fd3: None, sandbox: Some(pol) }).unwrap();
    let code = s.wait(T);
    println!("--- port 24225 injecté, seul 24022 autorisé : code={code:?} stderr={:?}", s.err.text().lines().next());
    assert_eq!(code, Some(255));
    assert!(s.err.text().contains("Permission denied"));
    // c) TROU : Landlock (ABI 8 ici) ne filtre pas connect() vers une socket
    //    Unix NOMMÉE. Un IdentityAgent injecté vers un autre agent fonctionne.
    let (decoy, decoy_log) = c.vault("leurre", &["ed25519"], &[]);
    let mut p = c.params(24022, &kh, &sock);
    p.injected_first = vec![format!("IdentityAgent {}", decoy.display())];
    let r = c.run(&p, &["true"], true, T);
    let used = std::fs::read_to_string(&decoy_log).unwrap().contains("SIGN accordé");
    println!("--- IdentityAgent injecté vers une socket hors politique, AVEC Landlock : code={:?} ; agent leurre utilisé={used}", r.code);
    assert!(used, "trou documenté : Landlock ne couvre pas les sockets Unix nommées");
}

#[test]
fn e10_bwrap_mount_namespace_closes_unix_socket_gap() {
    if Command::new("bwrap").arg("--version").output().is_err() {
        println!("SKIP : bwrap absent");
        return;
    }
    let mut c = Ctx::new("e10");
    let (sock, _) = c.vault("v", &["ed25519"], &[]);
    let (decoy, decoy_log) = c.vault("leurre", &["ed25519"], &[]);
    let kh = c.known_hosts("known_hosts_plain");
    let ssh = openssh_spike::ssh_bin();
    let run = |inject: Vec<String>| {
        let mut p = c.params(24022, &kh, &sock);
        p.injected_first = inject;
        let cfg = c.write_cfg(&p, "ssh_config");
        // Politique seccomp (sans la règle execve, posée par bwrap).
        let mut pol = Policy::base(&ssh);
        pol.inet = true;
        let bpf = openssh_spike::sandbox::seccomp_program_bytes(&pol);
        let (r, w) = pipe().unwrap();
        into_file(w).write_all(&bpf).unwrap();
        let khd = kh.parent().unwrap().display().to_string();
        let mut argv: Vec<String> = vec!["/usr/bin/bwrap".into()];
        for a in [
            "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib", "--symlink", "usr/bin", "/bin",
            "--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache", "--ro-bind", "/etc/passwd", "/etc/passwd",
            "--ro-bind", "/etc/group", "/etc/group", "--ro-bind", "/etc/nsswitch.conf", "/etc/nsswitch.conf",
            "--dev", "/dev", "--unshare-all", "--share-net", "--die-with-parent", "--cap-drop", "ALL",
        ] {
            argv.push(a.into());
        }
        for (src, ro) in [(ssh.display().to_string(), true), (cfg.display().to_string(), true), (sock.display().to_string(), false), (khd.clone(), false)] {
            argv.extend([if ro { "--ro-bind" } else { "--bind" }.to_string(), src.clone(), src]);
        }
        argv.extend(["--seccomp".to_string(), "3".to_string(), "--".to_string()]);
        argv.extend(p.argv(&ssh, &cfg, &["true"]));
        let mut s = spawn(Spawn { argv, env: env_for(&p), stdio: Stdio::Pty { cols: 80, rows: 24 }, fd3: Some(r), sandbox: None }).unwrap();
        let code = s.wait(T);
        (code, s.err.text())
    };
    let (code, err) = run(vec![]);
    println!("--- bwrap (espace de noms de montage + seccomp) : code={code:?} {:?}", err.lines().next());
    assert_eq!(code, Some(0));
    let (code, err) = run(vec![format!("IdentityAgent {}", decoy.display())]);
    let used = std::fs::read_to_string(&decoy_log).unwrap().contains("SIGN accordé");
    println!("--- bwrap + IdentityAgent injecté vers le leurre : code={code:?} leurre utilisé={used} ; {:?}", err.lines().next());
    assert!(!used);
    assert_eq!(code, Some(255));
    // Défense en profondeur : ProxyCommand injecté sous bwrap+seccomp.
    let mark = kh.parent().unwrap().join("M-bwrap");
    let (code, _) = run(vec![format!("ProxyCommand /bin/sh -c '/usr/bin/touch {}'", mark.display())]);
    println!("--- bwrap + ProxyCommand injecté : code={code:?} exécuté={}", mark.exists());
    assert!(!mark.exists());
}

#[test]
fn e11_process_tree_and_sandbox_status() {
    // Pendant une session : ssh n'a AUCUN enfant, est sous seccomp
    // (mode 2) avec NoNewPrivs, son parent est Mayer (pas de shell local).
    let mut c = Ctx::new("e11");
    let (sock, _) = c.vault("v", &["ed25519"], &[]);
    let kh = c.known_hosts("known_hosts_plain");
    let p = c.params(24022, &kh, &sock);
    let mut info = String::new();
    let r = c.run_with(&p, &["sleep", "2"], true, T, &openssh_spike::ssh_bin(), None, |s| {
        std::thread::sleep(Duration::from_millis(1000));
        let pid = s.pid;
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        for l in status.lines().filter(|l| l.starts_with("PPid") || l.starts_with("Seccomp") || l.starts_with("NoNewPrivs")) {
            info.push_str(&format!("{l}\n"));
        }
        let mut children = String::new();
        for t in std::fs::read_dir(format!("/proc/{pid}/task")).unwrap() {
            children += &std::fs::read_to_string(t.unwrap().path().join("children")).unwrap_or_default();
        }
        info.push_str(&format!("enfants=[{}]\n", children.trim()));
        info.push_str(&format!("exe={}\n", std::fs::read_link(format!("/proc/{pid}/exe")).unwrap().display()));
        info.push_str(&format!("mayer(pid)={}\n", std::process::id()));
    });
    print!("{info}");
    assert_eq!(r.code, Some(0));
    assert!(info.contains("Seccomp:\t2"));
    assert!(info.contains("NoNewPrivs:\t1"));
    assert!(info.contains("enfants=[]"));
    assert!(info.contains(&format!("PPid:\t{}", std::process::id())));
}

// --- SFTP minimal (v3), parlé par Mayer sur stdin/stdout de `ssh -s sftp` ---
fn sftp_packet(t: u8, body: &[u8]) -> Vec<u8> {
    let mut v = ((body.len() + 1) as u32).to_be_bytes().to_vec();
    v.push(t);
    v.extend_from_slice(body);
    v
}
fn sftp_read(r: &mut impl Read) -> (u8, Vec<u8>) {
    let mut l = [0u8; 4];
    r.read_exact(&mut l).unwrap();
    let mut b = vec![0u8; u32::from_be_bytes(l) as usize];
    r.read_exact(&mut b).unwrap();
    (b[0], b[1..].to_vec())
}
fn sstr(s: &[u8]) -> Vec<u8> {
    let mut v = (s.len() as u32).to_be_bytes().to_vec();
    v.extend_from_slice(s);
    v
}

#[test]
fn e12_sftp_subsystem_spoken_by_mayer() {
    let mut c = Ctx::new("e12");
    let (sock, _) = c.vault("v", &["ed25519"], &[]);
    let kh = c.known_hosts("known_hosts_plain");
    let mut p = c.params(24022, &kh, &sock);
    p.request_tty = false;
    p.log_level = "ERROR";
    let cfg = c.write_cfg(&p, "ssh_config");
    let (in_r, in_w): (OwnedFd, OwnedFd) = pipe().unwrap();
    let (out_r, out_w) = pipe().unwrap();
    let mut s = spawn(Spawn {
        argv: p.argv_subsystem(&openssh_spike::ssh_bin(), &cfg, "sftp"),
        env: env_for(&p),
        stdio: Stdio::Fds { stdin: in_r, stdout: out_w },
        fd3: None,
        sandbox: Some(c.policy(&p, &cfg, &openssh_spike::ssh_bin())),
    })
    .unwrap();
    let (mut w, mut r) = (into_file(in_w), into_file(out_r));
    w.write_all(&sftp_packet(1, &3u32.to_be_bytes())).unwrap(); // SSH_FXP_INIT v3
    let (t, b) = sftp_read(&mut r);
    println!("  SSH_FXP_VERSION : type={t} version={}", u32::from_be_bytes(b[..4].try_into().unwrap()));
    assert_eq!(t, 2);
    let mut body = 1u32.to_be_bytes().to_vec();
    body.extend(sstr(b"."));
    w.write_all(&sftp_packet(16, &body)).unwrap(); // SSH_FXP_REALPATH
    let (t, b) = sftp_read(&mut r);
    let name_len = u32::from_be_bytes(b[8..12].try_into().unwrap()) as usize;
    let path = String::from_utf8_lossy(&b[12..12 + name_len]).to_string();
    println!("  SSH_FXP_NAME : type={t} chemin={path}");
    assert_eq!(t, 104);
    // Écrit puis relit un fichier (OPEN/WRITE/CLOSE, OPEN/READ).
    let fname = format!("{path}/mayer-sftp.txt");
    let mut body = 2u32.to_be_bytes().to_vec();
    body.extend(sstr(fname.as_bytes()));
    body.extend((0x02u32 | 0x08 | 0x10).to_be_bytes()); // WRITE|CREAT|TRUNC
    body.extend(0u32.to_be_bytes());
    w.write_all(&sftp_packet(3, &body)).unwrap();
    let (t, h) = sftp_read(&mut r);
    assert_eq!(t, 102, "HANDLE");
    let handle = h[4..].to_vec();
    let mut body = 3u32.to_be_bytes().to_vec();
    body.extend(&handle);
    body.extend(0u64.to_be_bytes());
    body.extend(sstr(b"ecrit par Mayer via SFTP encadre\n"));
    w.write_all(&sftp_packet(6, &body)).unwrap();
    let (t, st) = sftp_read(&mut r);
    println!("  SSH_FXP_WRITE -> type={t} statut={}", u32::from_be_bytes(st[4..8].try_into().unwrap()));
    drop(w);
    let code = s.wait(T);
    let check = Command::new("docker").args(["exec", MAIN, "cat", &fname]).output().unwrap();
    println!("  fichier côté serveur : {:?} ; code ssh={code:?}", String::from_utf8_lossy(&check.stdout).trim());
    assert!(String::from_utf8_lossy(&check.stdout).contains("ecrit par Mayer"));
}
