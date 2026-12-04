//! Q2 : flux terminal sans ConPTY. ssh.exe est lancé SANS console
//! (DETACHED_PROCESS), stdin/stdout/stderr = tubes anonymes, `-tt` force le
//! pty distant. Mayer lit les octets bruts.
#![cfg(windows)]
mod common;
use common::*;
use std::time::Duration;

use openssh_windows_spike::server::{payload, END_MARK};
use openssh_windows_spike::win::{children_of, Sandbox};
use openssh_windows_spike::{escape, render};

/// Le flux VT du serveur arrive octet pour octet (y compris OSC 52, OSC 0,
/// DECRQSS, C1 8 bits, UTF-8 invalide, LF nu et les 256 valeurs d'octet),
/// puis filtre-vt le voit intact et le neutralise.
#[test]
fn w2_flux_vt_octet_pour_octet() {
    let s = setup("w2-flux", false);
    let c = s.launch(Sandbox::job(), &[], &[], None, None);
    let pid = c.pid;
    assert!(c.wait_stdout(b"FIN-VT\r\n", Duration::from_secs(20)), "stderr : {}\nserveur : {:?}", c.stderr(), s.srv.log());
    // Pendant la session : aucun processus enfant (pas de conhost.exe).
    let kids = children_of(pid);
    s.ev(&format!("enfants de ssh pendant la session : {kids:?}"));
    assert!(kids.is_empty());
    let (code, out, err) = s.session(c, b"");
    let want = payload();
    let pos = out.windows(want.len()).position(|w| w == want.as_slice());
    s.ev(&format!("code={code:?}, {} octets reçus, flux du serveur ({} octets) trouvé intact à l'offset {pos:?}", out.len(), want.len()));
    s.ev(&format!("stderr ssh : {}", err.trim().replace('\n', " | ")));
    assert!(pos.is_some(), "flux modifié. Reçu : {}", escape(&out));
    // Rien n'a été ajouté AVANT le flux du serveur (pas de séquence de
    // console injectée par ssh ou par Windows).
    s.ev(&format!("octets avant le flux : {:?}", escape(&out[..pos.unwrap()])));
    assert_eq!(pos, Some(0), "octets ajoutés avant le flux : {}", escape(&out[..pos.unwrap()]));
    assert_eq!(code, Some(0));
    let (rendu, evts) = render(&out);
    s.ev(&format!("filtre-vt : {} événements", evts.len()));
    for e in &evts {
        s.ev(&format!("  {e:?}"));
    }
    assert!(!rendu.contains("\x1b]52"), "OSC 52 non filtré");
    assert!(!rendu.contains("titre-impose"), "titre non filtré");
    assert!(!evts.is_empty());
    assert_eq!(s.srv.state.lock().unwrap().pty.as_ref().map(|p| p.0.clone()), Some("xterm-256color".into()));
}

/// L'entrée clavier arrive au serveur octet pour octet : Ctrl-C (pas de
/// console, donc pas de CTRL_C_EVENT), séquences d'échappement de ssh
/// (`~.`, `~C` : EscapeChar none), NUL, 0xFF, UTF-8, CR, LF.
#[test]
fn w2_entree_octet_pour_octet() {
    let s = setup("w2-entree", false);
    let c = s.launch(Sandbox::job(), &[], &[], None, None);
    let input: &[u8] = b"ls\r\x03\x1b[A\r~.\r~C\r~&\x00\xff\xc3\xa9\r\n\nfin";
    let (code, _out, err) = s.session(c, input);
    let rcv = s.srv.state.lock().unwrap().received.clone();
    let mut want = input.to_vec();
    want.extend_from_slice(END_MARK);
    s.ev(&format!("envoyé  : {}", escape(&want)));
    s.ev(&format!("reçu    : {}", escape(&rcv)));
    s.ev(&format!("code={code:?} stderr={}", err.trim().replace('\n', " | ")));
    assert_eq!(rcv, want);
    assert_eq!(code, Some(0));
}

/// Taille du terminal sans console.
/// - ssh publié (vanilla) : `TIOCGWINSZ` lit la console ; sans console, la
///   taille envoyée est 0x0 et aucun window-change n'est possible.
/// - notre build (patch 0004) : taille initiale + tube de redimensionnement.
#[test]
fn w2_taille_et_redimensionnement() {
    let mut s = setup("w2-taille", false);
    s.params.log_level = "DEBUG3";
    let mut c = s.launch(Sandbox::job(), &[], &[], None, if patched() { Some((100, 30)) } else { None });
    assert!(c.wait_stdout(b"FIN-VT\r\n", Duration::from_secs(20)), "{}", c.stderr());
    let pty = s.srv.state.lock().unwrap().pty.clone();
    s.ev(&format!("pty-req reçu par le serveur : {pty:?}"));
    if patched() {
        assert_eq!(pty.as_ref().map(|p| (p.1, p.2)), Some((100, 30)));
        // 1) redimensionnement seul : window-change immédiat ?
        c.resize(132, 43).unwrap();
        let immediat = s.srv.wait(Duration::from_secs(3), |st| st.winch.contains(&(132, 43)));
        // 2) sinon : envoyé à la prochaine activité (une frappe) ?
        let apres_frappe = immediat || {
            c.write(b" ").unwrap();
            s.srv.wait(Duration::from_secs(3), |st| st.winch.contains(&(132, 43)))
        };
        let dbg: Vec<String> = c
            .stderr()
            .lines()
            .filter(|l| l.contains("mayer") || l.contains("window") || l.contains("signal") || l.contains("pselect") || l.contains("notify"))
            .map(String::from)
            .collect();
        s.ev(&format!("132x43 : window-change immédiat={immediat}, après une frappe={apres_frappe}"));
        s.ev(&format!("journal ssh (taille) : {dbg:?}"));
        c.resize(80, 24).unwrap();
        c.write(b" ").unwrap();
        let second = s.srv.wait(Duration::from_secs(3), |st| st.winch.contains(&(80, 24)));
        s.ev(&format!("80x24 (avec frappe) : window-change={second}"));
        assert!(apres_frappe && second, "{:?}\n{}", s.srv.log(), c.stderr());
    } else {
        assert_eq!(pty.as_ref().map(|p| (p.1, p.2)), Some((0, 0)));
    }
    let winch = s.srv.state.lock().unwrap().winch.clone();
    s.ev(&format!("window-change reçus : {winch:?}"));
    let (code, out, _err) = s.session(c, b"");
    // Le redimensionnement n'a rien injecté dans le flux de sortie.
    let winch = s.srv.state.lock().unwrap().winch.clone();
    s.ev(&format!("window-change reçus au total : {winch:?}"));
    assert!(out.starts_with(&payload()));
    assert_eq!(code, Some(0));
}
