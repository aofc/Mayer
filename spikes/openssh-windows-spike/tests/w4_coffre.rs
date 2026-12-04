//! Q4 : coffre sur tube nommé (IdentityAgent = \\.\pipe\mayer-vault-…) et
//! identification de l'appelant (GetNamedPipeClientProcessId + image + PID).
#![cfg(windows)]
mod common;
use common::*;
use std::time::Duration;

use openssh_windows_spike::win::{self, Launch, Sandbox};

/// Authentification complète par le coffre, sans puis avec AppContainer.
#[test]
fn w4_auth_par_le_coffre() {
    for (label, ac) in [("job + politique", false), ("job + politique + AppContainer", true)] {
        let mut s = setup(&format!("w4-auth-{ac}"), ac);
        if ac && skip_appcontainer(&s, label) {
            continue;
        }
        let tcp = s.transport_for(ac);
        let sb = if ac { Sandbox::full(appcontainer()) } else { Sandbox::job() };
        let c = s.launch(sb, &[], &[], tcp.as_ref(), None);
        let pid = c.pid;
        let (code, _out, err) = s.session(c, b"");
        let auth = s.srv.state.lock().unwrap().auth_ok.clone();
        let vlog = s.vault.log();
        s.ev(&format!("[{label}] ssh pid={pid} auth={auth:?} code={code:?}"));
        for l in &vlog {
            s.ev(&format!("  coffre : {l}"));
        }
        assert_eq!(auth.as_deref(), Some("spike"), "{err}");
        assert!(vlog.iter().any(|l| l.contains(&format!("appelant pid={pid} ")) && l.ends_with("ACCEPTÉ")));
        assert!(vlog.iter().any(|l| l.contains("SIGN accordé")));
    }
}

/// Un autre processus que notre ssh (ici ssh-add.exe de Windows) se connecte
/// au tube du coffre : l'image ne correspond pas, il est refusé avant tout
/// échange. Puis notre ssh.exe lancé HORS de Mayer (PID non enregistré) :
/// refusé aussi.
#[test]
fn w4_appelant_refuse() {
    let s = setup("w4-refus", false);
    let ssh_add = std::path::PathBuf::from(r"C:\Windows\System32\OpenSSH\ssh-add.exe");
    if ssh_add.exists() {
        let out = std::process::Command::new(&ssh_add).arg("-l").env("SSH_AUTH_SOCK", &s.vault.pipe).output().unwrap();
        s.ev(&format!(
            "ssh-add -l vers le coffre : code={:?} {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
        assert!(!out.status.success());
    }
    // ssh.exe correct mais lancé directement (pas par le lanceur de Mayer).
    let cfg = s.write_cfg();
    let exe = ssh_exe();
    let mut c = win::spawn(Launch { exe: &exe, args: s.params.args(&cfg, &[]), env: win::base_env(), sandbox: Sandbox::none(), socket: None, winsize: None }).unwrap();
    // NB : PID volontairement NON enregistré auprès du coffre.
    let code = c.wait(Duration::from_secs(20));
    let auth = s.srv.state.lock().unwrap().auth_ok.clone();
    s.ev(&format!("ssh non lancé par Mayer : auth={auth:?} code={code:?}"));
    let vlog = s.vault.log();
    for l in &vlog {
        s.ev(&format!("  coffre : {l}"));
    }
    assert!(auth.is_none());
    assert!(vlog.iter().any(|l| l.contains("REFUSÉ (PID non lancé par Mayer)")));
    if ssh_add.exists() {
        assert!(vlog.iter().any(|l| l.contains("ssh-add.exe") && l.contains("REFUSÉ (image différente")));
    }
}

/// Le tube du coffre SANS ACE pour l'AppContainer : un ssh en AppContainer
/// ne peut pas l'ouvrir (la DACL du tube est la première barrière).
#[test]
fn w4_dacl_du_tube() {
    let s = setup("w4-dacl", true);
    if skip_appcontainer(&s, "w4-dacl") {
        return;
    }
    // Coffre sans le SID de l'AppContainer dans sa DACL.
    let policy = win::VaultPolicy { expected_image: Some(ssh_exe()), require_pid: false, ..Default::default() };
    let v2 = win::start_vault(&format!("mayer-vault-{}-sans-ac", std::process::id()), s.id.clone(), None, policy).unwrap();
    let mut s = s;
    s.params.agent = v2.pipe.clone();
    let tcp = s.inherit();
    let c = s.launch(Sandbox::full(appcontainer()), &[], &[], Some(&tcp), None);
    let (code, _out, err) = s.session(c, b"");
    let auth = s.srv.state.lock().unwrap().auth_ok.clone();
    let msg: Vec<&str> = err.lines().filter(|l| l.contains("agent") || l.contains("denied")).collect();
    s.ev(&format!("AppContainer, tube sans ACE AppContainer : auth={auth:?} code={code:?} messages={msg:?} coffre={:?}", v2.log()));
    assert!(auth.is_none());
    assert_eq!(v2.log().len(), 1, "le coffre n'aurait dû voir aucune connexion");
}
