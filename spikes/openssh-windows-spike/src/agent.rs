//! Protocole agent SSH du coffre de test (repris, réduit, de
//! spikes/openssh-spike/src/vault.rs) : une identité Ed25519, crypto OpenSSL.
//!
//! Le coffre ne signe QUE des requêtes d'authentification SSH bien formées
//! (RFC 4252 §7) pour sa clé, et journalise chaque événement. Le transport
//! (tube nommé Windows, identification de l'appelant) est dans `win::vault`.
use std::io::{Read, Write};

use anyhow::{anyhow, bail, Result};
use openssl::pkey::{Id, PKey, Private};
use openssl::sha::sha256;

pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENT_SUCCESS: u8 = 6;
pub const SSH2_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH2_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH2_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH2_AGENT_SIGN_RESPONSE: u8 = 14;
pub const SSH_AGENTC_EXTENSION: u8 = 27;

pub struct Rd<'a>(pub &'a [u8]);
impl<'a> Rd<'a> {
    pub fn u8(&mut self) -> Result<u8> {
        let (&b, r) = self.0.split_first().ok_or_else(|| anyhow!("tronqué"))?;
        self.0 = r;
        Ok(b)
    }
    pub fn u32(&mut self) -> Result<u32> {
        if self.0.len() < 4 {
            bail!("tronqué");
        }
        let v = u32::from_be_bytes(self.0[..4].try_into().unwrap());
        self.0 = &self.0[4..];
        Ok(v)
    }
    pub fn string(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        if self.0.len() < n {
            bail!("chaîne tronquée");
        }
        let (s, r) = self.0.split_at(n);
        self.0 = r;
        Ok(s)
    }
    pub fn str(&mut self) -> Result<String> {
        Ok(String::from_utf8_lossy(self.string()?).into_owned())
    }
}

#[derive(Default)]
pub struct Wr(pub Vec<u8>);
impl Wr {
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn string(&mut self, s: &[u8]) -> &mut Self {
        self.u32(s.len() as u32);
        self.0.extend_from_slice(s);
        self
    }
}

/// Identité Ed25519 du coffre, générée par OpenSSL au démarrage du test
/// (aucune clé privée sur disque ni dans le dépôt).
pub struct Identity {
    pub key: PKey<Private>,
    /// Blob de clé publique SSH (`string "ssh-ed25519" || string pk`).
    pub blob: Vec<u8>,
}

impl Identity {
    pub fn generate() -> Result<Identity> {
        let key = PKey::generate_ed25519()?;
        Self::from_key(key)
    }
    pub fn from_key(key: PKey<Private>) -> Result<Identity> {
        if key.id() != Id::ED25519 {
            bail!("Ed25519 attendu");
        }
        let mut w = Wr::default();
        w.string(b"ssh-ed25519").string(&key.raw_public_key()?);
        Ok(Identity { key, blob: w.0 })
    }
    pub fn raw_public(&self) -> [u8; 32] {
        self.key.raw_public_key().unwrap().try_into().unwrap()
    }
    pub fn openssh_line(&self, comment: &str) -> String {
        format!("ssh-ed25519 {} {comment}", openssl::base64::encode_block(&self.blob))
    }
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>> {
        let sig = openssl::sign::Signer::new_without_digest(&self.key)?.sign_oneshot_to_vec(data)?;
        let mut w = Wr::default();
        w.string(b"ssh-ed25519").string(&sig);
        Ok(w.0)
    }
}

/// Données à signer (RFC 4252 §7) : seule forme acceptée par le coffre.
#[derive(Debug)]
pub struct UserauthToSign {
    pub session_id: Vec<u8>,
    pub user: String,
    pub key_blob: Vec<u8>,
    pub hostbound_hostkey: Option<Vec<u8>>,
}

pub fn parse_userauth_request(data: &[u8]) -> Result<UserauthToSign> {
    let mut r = Rd(data);
    let session_id = r.string()?.to_vec();
    if r.u8()? != 50 {
        bail!("pas un SSH_MSG_USERAUTH_REQUEST");
    }
    let user = r.str()?;
    let service = r.str()?;
    let method = r.str()?;
    let has_sig = r.u8()?;
    let _algorithm = r.str()?;
    let key_blob = r.string()?.to_vec();
    let hostbound_hostkey = match method.as_str() {
        "publickey" => None,
        "publickey-hostbound-v00@openssh.com" => Some(r.string()?.to_vec()),
        _ => bail!("méthode d'auth inattendue : {method}"),
    };
    if service != "ssh-connection" || has_sig != 1 || !r.0.is_empty() {
        bail!("requête d'auth inattendue ({service}/{method}/{has_sig})");
    }
    Ok(UserauthToSign { session_id, user, key_blob, hostbound_hostkey })
}

fn read_msg(s: &mut impl Read) -> Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    if let Err(e) = s.read_exact(&mut len) {
        return match e.kind() {
            std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::BrokenPipe => Ok(None),
            // ERROR_BROKEN_PIPE (109) : le client a fermé le tube nommé.
            _ if e.raw_os_error() == Some(109) => Ok(None),
            _ => Err(e.into()),
        };
    }
    let n = u32::from_be_bytes(len) as usize;
    if n == 0 || n > 256 * 1024 {
        bail!("message agent de taille invalide : {n}");
    }
    let mut m = vec![0u8; n];
    s.read_exact(&mut m)?;
    Ok(Some(m))
}

fn write_msg(s: &mut impl Write, m: &[u8]) -> Result<()> {
    let mut v = (m.len() as u32).to_be_bytes().to_vec();
    v.extend_from_slice(m);
    s.write_all(&v)?;
    s.flush()?;
    Ok(())
}

/// Traite une connexion agent jusqu'à sa fermeture.
pub fn serve_conn(stream: &mut (impl Read + Write), id: &Identity, log: &mut dyn FnMut(String)) -> Result<()> {
    while let Some(m) = read_msg(stream)? {
        let mut r = Rd(&m);
        let reply = match r.u8()? {
            SSH2_AGENTC_REQUEST_IDENTITIES => {
                log("REQUEST_IDENTITIES -> 1 identité".into());
                let mut w = Wr::default();
                w.u8(SSH2_AGENT_IDENTITIES_ANSWER).u32(1).string(&id.blob).string(b"vault-ed25519");
                w.0
            }
            SSH2_AGENTC_SIGN_REQUEST => {
                let key = r.string()?.to_vec();
                let data = r.string()?.to_vec();
                let _flags = r.u32()?;
                if key != id.blob {
                    log("SIGN refusé : clé inconnue du coffre".into());
                    vec![SSH_AGENT_FAILURE]
                } else {
                    match parse_userauth_request(&data) {
                        Ok(req) if req.key_blob == key => {
                            log(format!(
                                "SIGN accordé : user={} session_id={}… hostbound={}",
                                req.user,
                                hex(&req.session_id[..8.min(req.session_id.len())]),
                                req.hostbound_hostkey.as_deref().map(fp).unwrap_or_else(|| "non".into())
                            ));
                            let mut w = Wr::default();
                            w.u8(SSH2_AGENT_SIGN_RESPONSE).string(&id.sign(&data)?);
                            w.0
                        }
                        Ok(_) => {
                            log("SIGN refusé : la clé de la requête diffère".into());
                            vec![SSH_AGENT_FAILURE]
                        }
                        Err(e) => {
                            log(format!("SIGN refusé : {e}"));
                            vec![SSH_AGENT_FAILURE]
                        }
                    }
                }
            }
            SSH_AGENTC_EXTENSION => {
                let name = r.str()?;
                if name == "session-bind@openssh.com" {
                    let hostkey = r.string()?.to_vec();
                    let _sid = r.string()?;
                    let _sig = r.string()?;
                    let fwd = r.u8()?;
                    log(format!("EXTENSION session-bind@openssh.com : hôte={} forwarding={fwd}", fp(&hostkey)));
                    if fwd != 0 {
                        vec![SSH_AGENT_FAILURE]
                    } else {
                        vec![SSH_AGENT_SUCCESS]
                    }
                } else {
                    log(format!("EXTENSION {name} non gérée"));
                    vec![SSH_AGENT_FAILURE]
                }
            }
            other => {
                log(format!("message agent {other} non géré"));
                vec![SSH_AGENT_FAILURE]
            }
        };
        write_msg(stream, &reply)?;
    }
    Ok(())
}

/// Empreinte lisible d'un blob de clé publique SSH : `type SHA256:…`.
pub fn fp(blob: &[u8]) -> String {
    format!(
        "{} SHA256:{}",
        Rd(blob).str().unwrap_or_default(),
        openssl::base64::encode_block(&sha256(blob)).trim_end_matches('=')
    )
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
