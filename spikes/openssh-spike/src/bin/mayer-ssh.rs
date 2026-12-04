//! Démonstrateur de l'enveloppe : lance ssh encadré et affiche ce que Mayer
//! rendrait (sortie passée par filtre-vt) et les événements du filtre.
//!
//!   mayer-ssh --port P --user U --alias A --known-hosts F --agent S
//!             [--inherited] [--no-sandbox] [--print-config] [-- commande distante...]
//!
//! Sans commande distante, l'entrée standard est recopiée vers ssh (pas de
//! mode brut : démonstration seulement).
use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use openssh_spike::config::{env_for, Params, Transport};
use openssh_spike::sandbox::Policy;
use openssh_spike::session::{render, spawn, Spawn, Stdio};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let split = args.iter().position(|a| a == "--").unwrap_or(args.len());
    let (opts, remote) = (&args[..split], args.get(split + 1..).unwrap_or(&[]));
    let get = |k: &str| opts.iter().position(|a| a == k).and_then(|i| opts.get(i + 1)).cloned();
    let has = |k: &str| opts.iter().any(|a| a == k);
    let port: u16 = get("--port").context("--port")?.parse()?;
    let inherited = has("--inherited");
    let transport = if inherited { Transport::InheritedFd3 } else { Transport::Direct { ip: "127.0.0.1".into(), port } };
    let kh = PathBuf::from(get("--known-hosts").context("--known-hosts")?);
    let agent = PathBuf::from(get("--agent").context("--agent")?);
    let p = Params::new(transport, &get("--user").unwrap_or("spike".into()), &get("--alias").unwrap_or("sshd.spike.test".into()), &kh, &agent);
    let dir = std::env::temp_dir().join(format!("mayer-ssh-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let cfg = dir.join("ssh_config");
    std::fs::write(&cfg, p.render()?)?;
    if has("--print-config") {
        print!("{}", p.render()?);
    }
    let ssh = openssh_spike::ssh_bin();
    let sandbox = (!has("--no-sandbox")).then(|| {
        let mut s = Policy::base(&ssh);
        s.read.extend([cfg.clone(), agent.clone()]);
        s.write_dirs.push(kh.parent().unwrap().into());
        if inherited {
            s.inet = false;
        } else {
            s.inet = true;
            s.tcp_connect.push(port);
        }
        s
    });
    let fd3 = if inherited {
        let tcp = std::net::TcpStream::connect(("127.0.0.1", port))?;
        Some(std::os::fd::OwnedFd::from(tcp))
    } else {
        None
    };
    let rem: Vec<&str> = remote.iter().map(String::as_str).collect();
    let mut s = spawn(Spawn { argv: p.argv(&ssh, &cfg, &rem), env: env_for(&p), stdio: Stdio::Pty { cols: 100, rows: 30 }, fd3, sandbox })?;
    if rem.is_empty() {
        let mut input = Vec::new();
        std::io::stdin().read_to_end(&mut input)?;
        s.send(&input)?;
    }
    let code = s.wait(Duration::from_secs(30));
    let (shown, events) = render(&s.out().bytes());
    std::io::stdout().write_all(shown.as_bytes())?;
    eprintln!("--- stderr de ssh ---\n{}", s.err.text());
    for e in events {
        eprintln!("filtre-vt : {:?}", e.genre);
    }
    eprintln!("code de sortie : {code:?}");
    std::fs::remove_dir_all(&dir).ok();
    std::process::exit(code.unwrap_or(255));
}
