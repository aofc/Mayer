//! Contrôle sous Linux (pas en CI Windows) : même serveur, même coffre
//! (socket Unix), même config, client = ssh du spike Linux lancé SANS pty
//! (tubes) avec `-tt`. Sert à valider le banc de test lui-même.
#![cfg(unix)]
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use openssh_windows_spike::config::{Params, Transport};
use openssh_windows_spike::{agent, server, workdir};

#[test]
fn l0_flux_brut_par_tubes_linux() {
    let ssh = openssh_windows_spike::spike_dir().join("../openssh-spike/build/openssh/ssh");
    if !ssh.exists() {
        eprintln!("ssh Linux absent ({}), test ignoré", ssh.display());
        return;
    }
    let d = workdir("l0");
    let id = Arc::new(agent::Identity::generate().unwrap());
    let srv = server::start(id.raw_public()).unwrap();
    let sock = d.join("v.sock");
    let l = UnixListener::bind(&sock).unwrap();
    let id2 = id.clone();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let mut c = c.unwrap();
            let id3 = id2.clone();
            std::thread::spawn(move || {
                let _ = agent::serve_conn(&mut c, &id3, &mut |l| eprintln!("coffre: {l}"));
            });
        }
    });
    let p = Params::new(
        Transport::Direct { ip: "127.0.0.1".into(), port: srv.port },
        &d.join("kh").join("known_hosts"),
        sock.to_str().unwrap(),
    );
    let cfg = p.write(&d, &srv.known_hosts_line(&p.host_key_alias)).unwrap();
    let mut child = Command::new(&ssh)
        .args(p.args(&cfg, &[]))
        .env_clear()
        .env("TERM", "xterm-256color")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    assert!(srv.wait(Duration::from_secs(10), |s| s.received.is_empty() && s.pty.is_some()), "{:?}", srv.log());
    std::thread::sleep(Duration::from_millis(500));
    child.stdin.as_mut().unwrap().write_all(b"abc\x03\x1b[A").unwrap();
    child.stdin.as_mut().unwrap().write_all(server::END_MARK).unwrap();
    let mut out = vec![];
    child.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    let mut err = String::new();
    child.stderr.take().unwrap().read_to_string(&mut err).unwrap();
    let st = child.wait().unwrap();
    eprintln!("stderr: {err}\nserveur: {:#?}", srv.log());
    let want = server::payload();
    assert!(out.windows(want.len()).any(|w| w == want.as_slice()), "flux différent : {}", openssh_windows_spike::escape(&out));
    assert_eq!(st.code(), Some(0));
    let rcv = srv.state.lock().unwrap().received.clone();
    assert!(rcv.starts_with(b"abc\x03\x1b[A"), "{}", openssh_windows_spike::escape(&rcv));
    eprintln!("pty={:?}", srv.state.lock().unwrap().pty);
}
