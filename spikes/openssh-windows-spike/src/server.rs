//! Serveur SSH de TEST (russh, in-process), écouté sur 127.0.0.1:port.
//!
//! - n'accepte que la clé du coffre (signature vérifiée par russh) ;
//! - journalise pty-req (terminal, taille), window-change, env-req, exec ;
//! - à l'ouverture du shell, envoie `PAYLOAD` (flux VT connu, y compris des
//!   séquences que filtre-vt doit voir et les 256 valeurs d'octet) ;
//! - enregistre tous les octets reçus du client ; quand il reçoit
//!   `END_MARK`, termine la session (exit-status 0).
//!
//! Comme ce serveur n'a pas de vrai pty, ce qu'il envoie arrive tel quel au
//! client : toute différence observée côté Mayer vient donc du client ssh
//! (ou de la console Windows, si elle était sur le chemin).
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::PrivateKey;
use russh::server::{Auth, Msg, Session};
use russh::{Channel, ChannelId};

/// Flux VT émis par le serveur : séquences dangereuses ou sensibles que
/// filtre-vt doit voir intactes, octets C1 8 bits, UTF-8 invalide, LF nu,
/// puis les 256 valeurs d'octet, puis un marqueur de fin.
pub fn payload() -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(b"debut\r\n");
    p.extend_from_slice(b"\x1b]52;c;cm0gLXJmIH4K\x07"); // OSC 52 : écrire le presse-papiers
    p.extend_from_slice(b"\x1b]52;c;?\x1b\\"); // OSC 52 : LIRE le presse-papiers (ST)
    p.extend_from_slice(b"\x1b]0;titre-impose-par-le-serveur\x07"); // OSC 0 : titre
    p.extend_from_slice(b"\x1b]2;autre-titre\x1b\\"); // OSC 2
    p.extend_from_slice(b"\x1bP$qm\x1b\\"); // DECRQSS
    p.extend_from_slice(b"\x1b[21t"); // rapport de titre
    p.extend_from_slice(b"\x1b[6n"); // DSR position du curseur
    p.extend_from_slice(b"\x1b[c\x1b[>c"); // DA1 / DA2
    p.extend_from_slice(b"\x1b[>q"); // XTVERSION
    p.extend_from_slice(b"\x05"); // ENQ
    p.extend_from_slice(b"\x1b]8;;file:///C:/Windows/win.ini\x07lien\x1b]8;;\x07"); // OSC 8
    p.extend_from_slice(b"\x1b]7;file://hote/chemin\x07"); // OSC 7
    p.extend_from_slice(b"\x1b[?1049h\x1b[?2004h\x1b[?1h"); // écran alternatif, collage, DECCKM
    p.extend_from_slice(b"\x9b31m\x9d0;c1-osc\x9c"); // CSI et OSC en C1 8 bits
    p.extend_from_slice(b"\xff\xfe\xc3("); // UTF-8 invalide
    p.extend_from_slice("é€😀".as_bytes()); // UTF-8 valide multi-octets
    p.extend_from_slice(b"\nLF-nu\n"); // LF sans CR
    p.extend_from_slice(b"\x1b[?1049l\x1b[0m");
    p.extend_from_slice(b"\r\nOCTETS:");
    p.extend((0u8..=255).collect::<Vec<_>>());
    p.extend_from_slice(b"\r\nFIN-VT\r\n");
    p
}

/// Marqueur que le client envoie pour terminer la session.
pub const END_MARK: &[u8] = b"\x1d\x1dFIN-CLIENT";

#[derive(Default, Debug)]
pub struct State {
    pub log: Vec<String>,
    pub auth_ok: Option<String>,
    pub pty: Option<(String, u32, u32)>,
    pub winch: Vec<(u32, u32)>,
    pub env: Vec<String>,
    pub exec: Vec<String>,
    pub received: Vec<u8>,
    pub sessions: u32,
}

pub struct TestServer {
    pub port: u16,
    /// Blob de la clé d'hôte (pour le known_hosts de Mayer).
    pub host_key_blob: Vec<u8>,
    pub state: Arc<Mutex<State>>,
    _rt: tokio::runtime::Runtime,
}

impl TestServer {
    pub fn known_hosts_line(&self, alias: &str) -> String {
        format!("{alias} ssh-ed25519 {}", openssl::base64::encode_block(&self.host_key_blob))
    }
    /// Attend qu'une condition sur l'état soit vraie (ou délai).
    pub fn wait(&self, timeout: Duration, f: impl Fn(&State) -> bool) -> bool {
        let t = Instant::now();
        while t.elapsed() < timeout {
            if f(&self.state.lock().unwrap()) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        f(&self.state.lock().unwrap())
    }
    pub fn log(&self) -> Vec<String> {
        self.state.lock().unwrap().log.clone()
    }
}

#[derive(Clone)]
struct H {
    allowed: [u8; 32],
    st: Arc<Mutex<State>>,
}

impl H {
    fn log(&self, l: String) {
        self.st.lock().unwrap().log.push(l);
    }
}

impl russh::server::Server for H {
    type Handler = Self;
    fn new_client(&mut self, _peer: Option<std::net::SocketAddr>) -> Self {
        self.clone()
    }
}

impl russh::server::Handler for H {
    type Error = russh::Error;

    async fn auth_publickey(&mut self, user: &str, key: russh::server::VerifiedPublicKey<'_>) -> Result<Auth, Self::Error> {
        let ok = key.public_key.key_data().ed25519().map(|k| k.0 == self.allowed).unwrap_or(false);
        self.log(format!("auth publickey user={user} alg={:?} -> {}", key.algorithm, if ok { "ACCEPTÉE" } else { "refusée" }));
        if ok {
            self.st.lock().unwrap().auth_ok = Some(user.to_string());
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.st.lock().unwrap().sessions += 1;
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        cols: u32,
        rows: u32,
        _pw: u32,
        _ph: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.log(format!("pty-req term={term} {cols}x{rows}"));
        self.st.lock().unwrap().pty = Some((term.to_string(), cols, rows));
        session.channel_success(channel)?;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        _channel: ChannelId,
        cols: u32,
        rows: u32,
        _pw: u32,
        _ph: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.log(format!("window-change {cols}x{rows}"));
        self.st.lock().unwrap().winch.push((cols, rows));
        Ok(())
    }

    async fn env_request(&mut self, channel: ChannelId, name: &str, value: &str, session: &mut Session) -> Result<(), Self::Error> {
        self.log(format!("env-req REÇU {name}={value}"));
        self.st.lock().unwrap().env.push(format!("{name}={value}"));
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn exec_request(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).into_owned();
        self.log(format!("exec {cmd:?}"));
        self.st.lock().unwrap().exec.push(cmd.clone());
        session.channel_success(channel)?;
        let h = session.handle();
        tokio::spawn(async move {
            let _ = h.data(channel, format!("exec-ok:{cmd}\r\n").into_bytes()).await;
            let _ = h.exit_status_request(channel, 0).await;
            let _ = h.eof(channel).await;
            let _ = h.close(channel).await;
        });
        Ok(())
    }

    async fn shell_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        self.log("shell".into());
        session.channel_success(channel)?;
        let h = session.handle();
        tokio::spawn(async move {
            let _ = h.data(channel, payload()).await;
        });
        Ok(())
    }

    async fn data(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        let done = {
            let mut st = self.st.lock().unwrap();
            st.received.extend_from_slice(data);
            st.received.windows(END_MARK.len()).any(|w| w == END_MARK)
        };
        if done {
            self.log("marqueur de fin reçu : fin de session".into());
            let h = session.handle();
            tokio::spawn(async move {
                let _ = h.data(channel, b"\r\nFIN-SESSION\r\n".to_vec()).await;
                let _ = h.exit_status_request(channel, 0).await;
                let _ = h.eof(channel).await;
                let _ = h.close(channel).await;
            });
        }
        Ok(())
    }
}

/// Démarre le serveur ; `allowed` = clé publique Ed25519 brute du coffre.
pub fn start(allowed: [u8; 32]) -> Result<TestServer> {
    let mut seed = [0u8; 32];
    openssl::rand::rand_bytes(&mut seed)?;
    let kp = Ed25519Keypair::from_seed(&seed);
    let mut blob = crate::agent::Wr::default();
    blob.string(b"ssh-ed25519").string(&kp.public.0);
    let host_key_blob = blob.0;
    let key = PrivateKey::from(kp);
    let config = Arc::new(russh::server::Config {
        keys: vec![key],
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        inactivity_timeout: Some(Duration::from_secs(60)),
        ..Default::default()
    });
    let st = Arc::new(Mutex::new(State::default()));
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
    let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))?;
    let port = listener.local_addr()?.port();
    let h = H { allowed, st: st.clone() };
    rt.spawn(async move {
        loop {
            let Ok((sock, peer)) = listener.accept().await else { break };
            h.log(format!("connexion TCP de {peer}"));
            let (cfg, h2) = (config.clone(), h.clone());
            tokio::spawn(async move {
                match russh::server::run_stream(cfg, sock, h2.clone()).await {
                    Ok(s) => {
                        if let Err(e) = s.await {
                            h2.log(format!("session terminée sur erreur : {e}"));
                        }
                    }
                    Err(e) => h2.log(format!("échec de session : {e}")),
                }
            });
        }
    });
    Ok(TestServer { port, host_key_blob, state: st, _rt: rt })
}
