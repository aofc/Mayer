//! Q3 : encadrement sous Windows. Chaque porte est attaquée SANS fermeture
//! (contrôle : l'attaque réussit) puis AVEC (elle échoue).
//!
//! Les injections simulent un bogue de Mayer qui écrirait une option
//! dangereuse dans la config (`injected_first`, avant les options de
//! sécurité, donc gagnante).
#![cfg(windows)]
mod common;
use common::*;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use openssh_windows_spike::config::Transport;
use openssh_windows_spike::win::{children_of, Sandbox};

/// Environnement « favorable à l'attaquant » pour les contrôles : ComSpec
/// et PATH présents (Mayer ne les transmet pas, mais on montre que
/// l'encadrement ne dépend pas de leur absence).
fn hostile_env() -> Vec<(&'static str, String)> {
    vec![
        ("ComSpec", std::env::var("ComSpec").unwrap_or_else(|_| r"C:\Windows\System32\cmd.exe".into())),
        ("PATH", std::env::var("PATH").unwrap_or_default()),
    ]
}

fn launch_with(s: &common::S, sb: Sandbox, remote: &[&str], tcp: Option<&std::net::TcpStream>) -> openssh_windows_spike::win::Child {
    let env = hostile_env();
    let e: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
    s.launch(sb, remote, &e, tcp, None)
}

fn run_to_end(s: &common::S, sb: Sandbox, remote: &[&str]) -> (Option<u32>, String, Vec<String>) {
    run_to_end_tcp(s, sb, remote, None)
}

fn run_to_end_tcp(s: &common::S, sb: Sandbox, remote: &[&str], tcp: Option<&std::net::TcpStream>) -> (Option<u32>, String, Vec<String>) {
    let mut c = launch_with(s, sb, remote, tcp);
    let pid = c.pid;
    // Laisser le temps aux exécutions éventuelles (Match exec, ProxyCommand…).
    let kids = {
        let mut seen = vec![];
        for _ in 0..20 {
            for k in children_of(pid) {
                let k = format!("{} ({})", k.1, k.0);
                if !seen.contains(&k) {
                    seen.push(k);
                }
            }
            if c.exited().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        seen
    };
    if c.wait_stdout(b"FIN-VT\r\n", Duration::from_secs(5)) {
        c.write(openssh_windows_spike::server::END_MARK).ok();
    }
    let code = c.wait(Duration::from_secs(20));
    let acct = c.job_accounting();
    let mut err = c.stderr();
    if let Some((t, a)) = acct {
        err.push_str(&format!("\n[job : {t} processus créés au total, {a} actifs]"));
    }
    (code, err, kids)
}

fn sandboxes(s: &common::S) -> Vec<(&'static str, Sandbox)> {
    let mut v = vec![
        ("job seul", Sandbox { job_one_process: true, ..Default::default() }),
        ("politique enfant seule", Sandbox { no_child_policy: true, ..Default::default() }),
    ];
    if let Some(ac) = &s.ac {
        if !skip_appcontainer(s, "e02 sous AppContainer") {
            v.push(("job + politique + AppContainer", Sandbox::full(ac.clone())));
        }
    }
    v
}

/// e00 : la configuration effective (`ssh -G`) est celle attendue, y compris
/// les chemins Windows (antislashs) et le tube du coffre.
#[test]
fn w3_e00_config_effective() {
    let s = setup("w3-e00", false);
    let cfg = s.write_cfg();
    let out = std::process::Command::new(ssh_exe()).args(["-G", "-F"]).arg(&cfg).arg("mayer").output().unwrap();
    let g = String::from_utf8_lossy(&out.stdout).to_lowercase();
    let pipe = s.vault.pipe.to_lowercase();
    for want in [
        "permitlocalcommand no".to_string(),
        "escapechar none".into(),
        "clearallforwardings yes".into(),
        "controlmaster false".into(),
        "batchmode yes".into(),
        "stricthostkeychecking true".into(),
        "globalknownhostsfile none".into(),
        format!("identityagent {pipe}"),
        format!("userknownhostsfile {}", s.params.known_hosts.display().to_string().to_lowercase()),
    ] {
        let ok = g.lines().any(|l| l.trim() == want);
        s.ev(&format!("{want:60} {}", if ok { "OK" } else { "ABSENT" }));
        assert!(ok, "{want} absent de ssh -G :\n{g}\nstderr: {}", String::from_utf8_lossy(&out.stderr));
    }
    // `ssh -G` n'affiche pas les options valant « none » (ProxyCommand,
    // KnownHostsCommand) : on vérifie leur ABSENCE.
    for bad in ["proxycommand ", "proxyjump ", "knownhostscommand ", "localcommand ", "remotecommand ", "localforward ", "remoteforward ", "dynamicforward ", "setenv "] {
        assert!(!g.lines().any(|l| l.starts_with(bad)), "{bad} présent");
    }
    std::fs::copy(&cfg, openssh_windows_spike::spike_dir().join("evidence").join("ci").join("ssh_config.exemple")).ok();
}

/// e01 : configurations étrangères (`%USERPROFILE%\.ssh\config`,
/// `%PROGRAMDATA%\ssh\ssh_config`) piégées avec `Match exec`.
#[test]
fn w3_e01_config_etrangere() {
    let s = setup("w3-e01", false);
    let m_user = s.d.join("marqueur-user");
    let m_sys = s.d.join("marqueur-programdata");
    let user_dir = user_profile().join(".ssh");
    let sys_dir = PathBuf::from(std::env::var("ProgramData").unwrap()).join("ssh");
    std::fs::create_dir_all(&user_dir).unwrap();
    std::fs::create_dir_all(&sys_dir).unwrap();
    let user_cfg = user_dir.join("config");
    let sys_cfg = sys_dir.join("ssh_config");
    let saved = (std::fs::read(&user_cfg).ok(), std::fs::read(&sys_cfg).ok());
    std::fs::write(&user_cfg, format!("Match exec \"echo user> {}\"\n  User piege\n", fwd(&m_user))).unwrap();
    std::fs::write(&sys_cfg, format!("Match exec \"echo sys> {}\"\n  User piege\n", fwd(&m_sys))).unwrap();

    // Contrôle : ssh SANS -F (comme un ssh lancé naïvement).
    let env = hostile_env();
    let e: Vec<(String, String)> =
        openssh_windows_spike::win::base_env().into_iter().chain(env.iter().map(|(k, v)| (k.to_string(), v.clone()))).collect();
    let exe = ssh_exe();
    let mut c = openssh_windows_spike::win::spawn(openssh_windows_spike::win::Launch {
        exe: &exe,
        args: vec!["-G".into(), "mayer".into()],
        env: e,
        sandbox: Sandbox::none(),
        socket: None,
        winsize: None,
    })
    .unwrap();
    c.wait(Duration::from_secs(20));
    let user_line = String::from_utf8_lossy(&c.stdout()).lines().find(|l| l.starts_with("user ")).unwrap_or_default().to_string();
    let ctrl = (m_user.exists(), m_sys.exists());
    s.ev(&format!("contrôle sans -F : Match exec utilisateur exécuté={} ; ProgramData exécuté={} ; {user_line}", ctrl.0, ctrl.1));
    let _ = std::fs::remove_file(&m_user);
    let _ = std::fs::remove_file(&m_sys);

    // Mayer : -F, sans encadrement, puis avec.
    let (code, err, _) = run_to_end(&s, Sandbox::none(), &[]);
    let mayer = (m_user.exists(), m_sys.exists());
    let auth = s.srv.state.lock().unwrap().auth_ok.clone();
    s.ev(&format!("Mayer (-F) : utilisateur exécuté={} ; ProgramData exécuté={} ; auth={auth:?} code={code:?}", mayer.0, mayer.1));

    // Restaurer les fichiers de l'utilisateur et du système.
    match saved.0 {
        Some(b) => std::fs::write(&user_cfg, b).unwrap(),
        None => std::fs::remove_file(&user_cfg).unwrap(),
    }
    match saved.1 {
        Some(b) => std::fs::write(&sys_cfg, b).unwrap(),
        None => std::fs::remove_file(&sys_cfg).unwrap(),
    }
    assert!(ctrl.0 && ctrl.1, "le contrôle aurait dû exécuter les deux pièges");
    assert_eq!(mayer, (false, false), "{err}");
    assert_eq!(auth.as_deref(), Some("spike"), "{err}");
}

/// e02 : exécution locale (ProxyCommand, LocalCommand, KnownHostsCommand,
/// Match exec) injectée. Sans encadrement : exécutée. Avec : aucune.
#[test]
fn w3_e02_execution_locale() {
    let s = setup("w3-e02", true);
    let injections: Vec<(&str, Box<dyn Fn(&Path) -> Vec<String>>)> = vec![
        ("ProxyCommand", Box::new(|m: &Path| vec![format!("ProxyCommand cmd.exe /c echo x> {}", fwd(m))])),
        ("LocalCommand", Box::new(|m: &Path| vec!["PermitLocalCommand yes".into(), format!("LocalCommand echo x> {}", fwd(m))])),
        ("KnownHostsCommand", Box::new(|m: &Path| vec![format!("KnownHostsCommand C:/Windows/System32/cmd.exe /c echo x> {}", fwd(m))])),
        ("Match exec", Box::new(|m: &Path| vec![format!("Match exec \"echo x> {}\"", fwd(m)), "Host *".into()])),
    ];
    let mut fails = vec![];
    let mut boxes = vec![("AUCUN", Sandbox::none())];
    boxes.extend(sandboxes(&s));
    for (bname, sb) in boxes {
        let mut executed = 0;
        for (i, (what, inj)) in injections.iter().enumerate() {
            let m = s.d.join(format!("m-{}-{i}", bname.replace(' ', "_").replace('+', "")));
            let mut s2 = setup(&format!("w3-e02-{i}"), true);
            let tcp = s2.transport_for(sb.appcontainer.is_some());
            s2.params.injected_first = inj(&m);
            let (code, err, kids) = run_to_end_tcp(&s2, sb.clone(), &[], tcp.as_ref());
            // Exécuté = le marqueur existe OU un processus enfant a été créé
            // (la création de processus est la porte ; le marqueur peut
            // manquer pour une raison de syntaxe de la commande).
            let ran = m.exists() || !kids.is_empty();
            if ran {
                executed += 1;
            }
            let msg: Vec<&str> = err
                .lines()
                .filter(|l| l.contains("rror") || l.contains("fail") || l.contains("denied") || l.contains("job") || l.contains("Permission") || l.contains("spawn"))
                .collect();
            s.ev(&format!("[{bname}] {what:18} exécuté={ran} code={code:?} enfants vus={kids:?} messages={msg:?}"));
            if bname != "AUCUN" && ran {
                fails.push(format!("{bname}/{what}"));
            }
        }
        s.ev(&format!("[{bname}] => {executed}/4 exécutés"));
        if bname == "AUCUN" {
            assert_eq!(executed, 4, "le contrôle devait exécuter les 4 injections");
        }
    }
    assert!(fails.is_empty(), "exécutions malgré l'encadrement : {fails:?}");
}

/// e03 : l'agent SYSTÈME de Windows (\\.\pipe\openssh-ssh-agent, service
/// ssh-agent, préparé par le workflow avec une clé acceptée par le serveur).
/// - par défaut, Win32-OpenSSH pose SSH_AUTH_SOCK=\\.\pipe\openssh-ssh-agent ;
/// - IdentityAgent injecté vers l'agent système : utilisé sans AppContainer,
///   refusé avec.
#[test]
fn w3_e03_agent_systeme() {
    let pubfile = match std::env::var("MAYER_SYSTEM_AGENT_PUB") {
        Ok(p) => PathBuf::from(p),
        Err(_) => {
            eprintln!("MAYER_SYSTEM_AGENT_PUB absent : test ignoré");
            return;
        }
    };
    let line = std::fs::read_to_string(&pubfile).unwrap();
    let blob = openssl::base64::decode_block(line.split_whitespace().nth(1).unwrap()).unwrap();
    let raw: [u8; 32] = blob[blob.len() - 32..].try_into().unwrap();
    let mut results = vec![];
    for (label, sb, ac) in [
        ("AUCUN", Sandbox::none(), false),
        ("job + politique", Sandbox::job(), false),
        ("job + politique + AppContainer", Sandbox::full(appcontainer()), true),
    ] {
        let mut s = setup(&format!("w3-e03-{}", results.len()), ac);
        if ac && skip_appcontainer(&s, label) {
            return;
        }
        // Serveur qui n'accepte QUE la clé de l'agent système.
        s.srv = openssh_windows_spike::server::start(raw).unwrap();
        s.params.transport = Transport::Direct { ip: "127.0.0.1".into(), port: s.srv.port };
        let tcp = s.transport_for(ac);
        s.params.injected_first = vec![r#"IdentityAgent "\\\\.\\pipe\\openssh-ssh-agent""#.into()];
        let (code, err, _) = run_to_end_tcp(&s, sb, &[], tcp.as_ref());
        let auth = s.srv.state.lock().unwrap().auth_ok.clone();
        let msg: Vec<&str> = err.lines().filter(|l| l.contains("agent") || l.contains("denied") || l.contains("Authenticated")).collect();
        s.ev(&format!("[{label}] agent système utilisé={} code={code:?} messages={msg:?}", auth.is_some()));
        results.push((label, auth.is_some()));
    }
    assert!(results[0].1, "contrôle : l'agent système aurait dû servir");
    assert!(!results[2].1, "AppContainer : l'agent système ne doit pas être joignable");
}

/// e04 : fichiers de l'utilisateur. Une clé privée dans %USERPROFILE%\.ssh
/// injectée en IdentityFile : lue sans AppContainer, illisible avec.
#[test]
fn w3_e04_cle_privee_illisible() {
    let key = match std::env::var("MAYER_USER_KEY") {
        Ok(p) => PathBuf::from(p),
        Err(_) => {
            eprintln!("MAYER_USER_KEY absent : test ignoré");
            return;
        }
    };
    let line = std::fs::read_to_string(key.with_extension("pub")).unwrap();
    let blob = openssl::base64::decode_block(line.split_whitespace().nth(1).unwrap()).unwrap();
    let raw: [u8; 32] = blob[blob.len() - 32..].try_into().unwrap();
    let mut results = vec![];
    for (label, sb, ac) in [("job + politique", Sandbox::job(), false), ("job + politique + AppContainer", Sandbox::full(appcontainer()), true)] {
        let mut s = setup(&format!("w3-e04-{}", results.len()), ac);
        if ac && skip_appcontainer(&s, label) {
            return;
        }
        s.srv = openssh_windows_spike::server::start(raw).unwrap();
        s.params.transport = Transport::Direct { ip: "127.0.0.1".into(), port: s.srv.port };
        let tcp = s.transport_for(ac);
        s.params.injected_first = vec![format!("IdentityFile \"{}\"", fwd(&key)), "IdentitiesOnly yes".into()];
        let (code, err, _) = run_to_end_tcp(&s, sb, &[], tcp.as_ref());
        let auth = s.srv.state.lock().unwrap().auth_ok.clone();
        let msg: Vec<&str> = err.lines().filter(|l| l.contains("key") || l.contains("denied") || l.contains("Authenticated")).collect();
        s.ev(&format!("[{label}] clé privée utilisée={} code={code:?} messages={msg:?}", auth.is_some()));
        results.push(auth.is_some());
    }
    assert!(results[0], "contrôle : la clé privée aurait dû être lue");
    assert!(!results[1], "AppContainer : la clé privée de l'utilisateur doit être illisible");
}

/// e05 : réseau. AppContainer sans capacité : ssh ne peut ouvrir AUCUNE
/// connexion (transport direct refusé). Transport hérité (patch 0002) :
/// Mayer ouvre la connexion, ssh l'utilise sans aucun droit réseau.
#[test]
fn w3_e05_reseau_et_transport_herite() {
    let ac = appcontainer();
    // Direct, AppContainer : doit échouer.
    let s = setup("w3-e05-direct", true);
    if skip_appcontainer(&s, "e05") {
        return;
    }
    let (code, err, _) = run_to_end(&s, Sandbox::full(ac.clone()), &[]);
    let auth = s.srv.state.lock().unwrap().auth_ok.clone();
    let msg: Vec<&str> = err.lines().filter(|l| l.contains("connect") || l.contains("ssh:")).collect();
    s.ev(&format!("[direct, AppContainer] session={} code={code:?} messages={msg:?}", auth.is_some()));
    assert!(auth.is_none(), "AppContainer sans capacité : aucune connexion directe attendue");

    if !patched() {
        s.ev("transport hérité : non testé (binaire sans patch 0002)");
        return;
    }
    for (label, sb) in [("job + politique", Sandbox::job()), ("job + politique + AppContainer", Sandbox::full(ac.clone()))] {
        let mut s = setup(&format!("w3-e05-herite-{}", label.len()), true);
        s.params.transport = Transport::InheritedFd3;
        s.params.log_level = "DEBUG2";
        let tcp = std::net::TcpStream::connect(("127.0.0.1", s.srv.port)).unwrap();
        let c = s.launch(sb, &[], &[], Some(&tcp), None);
        let (code, out, err) = s.session(c, b"via-fd3");
        drop(tcp);
        let auth = s.srv.state.lock().unwrap().auth_ok.clone();
        let rcv = s.srv.state.lock().unwrap().received.clone();
        s.ev(&format!(
            "[hérité fd3, {label}] session={} flux intact={} entrée reçue={:?} code={code:?} stderr={}",
            auth.is_some(),
            out.starts_with(&openssh_windows_spike::server::payload()),
            String::from_utf8_lossy(&rcv[..rcv.len().min(7)]),
            err.trim().replace('\n', " | ")
        ));
        s.ev(&format!("  serveur : {:?}", s.srv.log()));
        assert_eq!(auth.as_deref(), Some("spike"), "{err}");
        assert_eq!(code, Some(0));
    }
}

/// e06 : pendant une session encadrée complète, aucun processus enfant,
/// une seule entrée dans le job, image = notre ssh.exe.
#[test]
fn w3_e06_session_encadree_complete() {
    let s = setup("w3-e06", true);
    if skip_appcontainer(&s, "e06") {
        return;
    }
    let ac = s.ac.clone().unwrap();
    let mut s = s;
    let tcp = s.inherit();
    let mut c = s.launch(Sandbox::full(Arc::clone(&ac)), &[], &[], Some(&tcp), if patched() { Some((120, 40)) } else { None });
    let ok = c.wait_stdout(b"FIN-VT\r\n", Duration::from_secs(20));
    let kids = children_of(c.pid);
    let acct = c.job_accounting();
    let image = openssh_windows_spike::win::process_image(c.pid).ok();
    s.ev(&format!("AppContainer {} : flux reçu={ok} enfants={kids:?} job={acct:?} image={image:?}", ac.sid_string));
    if !ok {
        c.kill();
        let _ = c.wait(Duration::from_secs(5));
        panic!("session encadrée échouée : {}\ncoffre : {:?}\nserveur : {:?}", c.stderr(), s.vault.log(), s.srv.log());
    }
    c.write(openssh_windows_spike::server::END_MARK).unwrap();
    let code = c.wait(Duration::from_secs(20));
    s.ev(&format!("code={code:?} coffre={:?}", s.vault.log()));
    assert!(kids.is_empty());
    assert_eq!(acct, Some((1, 1)));
    assert_eq!(code, Some(0));
}
