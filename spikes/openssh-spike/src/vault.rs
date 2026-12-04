//! Coffre de test (repris de spikes/libssh-spike/src/vault.rs, étendu :
//! politique « refuser tout » pour le point 3, extension
//! `session-bind@openssh.com` qu'envoie le client OpenSSH, liaison à l'hôte).
//!
//! Coffre : un processus SÉPARÉ du moteur, qui détient les clés et
//! signe sur demande en parlant le protocole agent SSH
//! (draft-miller-ssh-agent : REQUEST_IDENTITIES=11 / SIGN_REQUEST=13).
//!
//! Toute la crypto passe par OpenSSL (crate `openssl`, lié au même
//! libcrypto.a 3.5 LTS que libssh) : Ed25519, ECDSA P-256, SHA-256.
//!
//! Politique : le coffre ne signe QUE des données qui ont la forme d'une
//! requête d'authentification SSH (RFC 4252 §7) pour la clé demandée, et
//! journalise chaque signature (utilisateur, algo, identifiant de session).
//! Il refuse tout le reste (ex. une signature de données arbitraires).
//!
//! Clés FIDO2 « virtuelles » (point 4) : graines fixes, TEST UNIQUEMENT.
use std::io::{Read, Write};
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey, EcPoint, PointConversionForm};
use openssl::ecdsa::EcdsaSig;
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Private};
use openssl::sha::sha256;

pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH2_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH2_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH2_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH2_AGENT_SIGN_RESPONSE: u8 = 14;

pub const SSH_AGENT_SUCCESS: u8 = 6;
pub const SSH_AGENTC_EXTENSION: u8 = 27;

pub const SK_FLAG_USER_PRESENT: u8 = 0x01;

/// Politique de signature du coffre.
#[derive(Clone, Debug, Default)]
pub enum Policy {
    /// Signe toute requête d'authentification bien formée.
    #[default]
    Allow,
    /// Ne signe JAMAIS : sert à sonder (PK_OK) sans brûler la clé.
    DenyAll,
    /// Ne signe que si la clé d'hôte liée (publickey-hostbound) est celle-ci.
    HostKey(Vec<u8>),
}

// ---------------------------------------------------------------------------
// Encodage SSH (RFC 4251)
// ---------------------------------------------------------------------------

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
    pub fn u64(&mut self) -> Result<u64> {
        Ok(((self.u32()? as u64) << 32) | self.u32()? as u64)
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
    pub fn mpint(&mut self, bn: &[u8]) -> &mut Self {
        let mut v: Vec<u8> = bn.iter().copied().skip_while(|&b| b == 0).collect();
        if v.first().is_some_and(|&b| b & 0x80 != 0) {
            v.insert(0, 0);
        }
        self.string(&v)
    }
}

// ---------------------------------------------------------------------------
// Identités
// ---------------------------------------------------------------------------

pub enum KeyMaterial {
    Ed25519(PKey<Private>),
    SkEd25519 { key: PKey<Private>, application: String, flags: u8, counter: u32 },
    SkEcdsaP256 { key: EcKey<Private>, application: String, flags: u8, counter: u32 },
}

pub struct Identity {
    pub name: String,
    /// Blob présenté au serveur : clé nue ou CERTIFICAT complet.
    pub blob: Vec<u8>,
    pub key: KeyMaterial,
}

fn ed25519_pub(k: &PKey<Private>) -> Result<Vec<u8>> {
    Ok(k.raw_public_key()?)
}

fn b64(s: &str) -> Result<Vec<u8>> {
    Ok(openssl::base64::decode_block(s.trim())?)
}

/// Lit une clé privée OpenSSH `openssh-key-v1` NON chiffrée de type ssh-ed25519.
/// (Le vrai coffre stockera ses clés chiffrées ; hors sujet ici.)
pub fn load_openssh_ed25519(path: &Path) -> Result<PKey<Private>> {
    let txt = std::fs::read_to_string(path).with_context(|| path.display().to_string())?;
    let body: String = txt.lines().filter(|l| !l.starts_with("-----")).collect();
    let raw = b64(&body)?;
    let magic = b"openssh-key-v1\0";
    if !raw.starts_with(magic) {
        bail!("pas une clé openssh-key-v1");
    }
    let mut r = Rd(&raw[magic.len()..]);
    let (cipher, kdf, _kdfopts) = (r.str()?, r.str()?, r.string()?);
    if cipher != "none" || kdf != "none" {
        bail!("clé chiffrée non gérée par le spike");
    }
    if r.u32()? != 1 {
        bail!("une seule clé attendue");
    }
    let _pubblob = r.string()?;
    let mut p = Rd(r.string()?);
    if p.u32()? != p.u32()? {
        bail!("checkint incohérent");
    }
    if p.str()? != "ssh-ed25519" {
        bail!("seul ssh-ed25519 est géré par le spike");
    }
    let _pk = p.string()?;
    let sk = p.string()?; // graine(32) || publique(32)
    Ok(PKey::private_key_from_raw_bytes(&sk[..32], Id::ED25519)?)
}

impl Identity {
    /// Clé ed25519 nue, lue dans un fichier OpenSSH.
    pub fn ed25519_file(name: &str, path: &Path) -> Result<Identity> {
        let key = load_openssh_ed25519(path)?;
        let mut w = Wr::default();
        w.string(b"ssh-ed25519").string(&ed25519_pub(&key)?);
        Ok(Identity { name: name.into(), blob: w.0, key: KeyMaterial::Ed25519(key) })
    }

    /// Certificat `*-cert.pub` + clé privée correspondante.
    pub fn ed25519_cert(name: &str, key_path: &Path, cert_path: &Path) -> Result<Identity> {
        let key = load_openssh_ed25519(key_path)?;
        let line = std::fs::read_to_string(cert_path)?;
        let blob = b64(line.split_whitespace().nth(1).ok_or_else(|| anyhow!("cert vide"))?)?;
        Ok(Identity { name: name.into(), blob, key: KeyMaterial::Ed25519(key) })
    }

    pub fn sk_ed25519(flags: u8) -> Result<Identity> {
        let key = PKey::private_key_from_raw_bytes(&[0x11u8; 32], Id::ED25519)?;
        let application = "ssh:".to_string();
        let mut w = Wr::default();
        w.string(b"sk-ssh-ed25519@openssh.com").string(&ed25519_pub(&key)?).string(application.as_bytes());
        Ok(Identity {
            name: format!("sk-ed25519(flags={flags:#x})"),
            blob: w.0,
            key: KeyMaterial::SkEd25519 { key, application, flags, counter: 41 },
        })
    }

    pub fn sk_ecdsa(flags: u8) -> Result<Identity> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
        let d = BigNum::from_slice(&[0x22u8; 32])?;
        let mut ctx = BigNumContext::new()?;
        let mut q = EcPoint::new(&group)?;
        q.mul_generator2(&group, &d, &mut ctx)?;
        let key = EcKey::from_private_components(&group, &d, &q)?;
        let q_bytes = q.to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)?;
        let application = "ssh:".to_string();
        let mut w = Wr::default();
        w.string(b"sk-ecdsa-sha2-nistp256@openssh.com").string(b"nistp256").string(&q_bytes).string(application.as_bytes());
        Ok(Identity {
            name: format!("sk-ecdsa(flags={flags:#x})"),
            blob: w.0,
            key: KeyMaterial::SkEcdsaP256 { key, application, flags, counter: 41 },
        })
    }

    pub fn openssh_line(&self) -> Result<String> {
        let ty = Rd(&self.blob).str()?;
        Ok(format!("{ty} {} vault-{}", openssl::base64::encode_block(&self.blob), self.name))
    }

    /// Produit la signature SSH (blob `string alg | string sig [| flags | counter]`).
    pub fn sign(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let mut w = Wr::default();
        match &mut self.key {
            KeyMaterial::Ed25519(k) => {
                let sig = openssl::sign::Signer::new_without_digest(k)?.sign_oneshot_to_vec(data)?;
                w.string(b"ssh-ed25519").string(&sig);
            }
            // PROTOCOL.u2f : l'authentificateur signe
            //   SHA256(application) || flags || counter || SHA256(message)
            KeyMaterial::SkEd25519 { key, application, flags, counter } => {
                *counter += 1;
                let m = sk_message(application, *flags, *counter, data);
                let sig = openssl::sign::Signer::new_without_digest(key)?.sign_oneshot_to_vec(&m)?;
                w.string(b"sk-ssh-ed25519@openssh.com").string(&sig).u8(*flags).u32(*counter);
            }
            KeyMaterial::SkEcdsaP256 { key, application, flags, counter } => {
                *counter += 1;
                let m = sk_message(application, *flags, *counter, data);
                let sig = EcdsaSig::sign(&sha256(&m), key)?;
                let mut inner = Wr::default();
                inner.mpint(&sig.r().to_vec()).mpint(&sig.s().to_vec());
                w.string(b"sk-ecdsa-sha2-nistp256@openssh.com").string(&inner.0).u8(*flags).u32(*counter);
            }
        }
        Ok(w.0)
    }
}

fn sk_message(application: &str, flags: u8, counter: u32, data: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(69);
    m.extend_from_slice(&sha256(application.as_bytes()));
    m.push(flags);
    m.extend_from_slice(&counter.to_be_bytes());
    m.extend_from_slice(&sha256(data));
    m
}

/// Données à signer décodées (RFC 4252 §7) : seule forme acceptée par le coffre.
#[derive(Debug)]
pub struct UserauthToSign {
    pub session_id: Vec<u8>,
    pub user: String,
    pub algorithm: String,
    pub key_blob: Vec<u8>,
    /// `publickey-hostbound-v00@openssh.com` : clé d'hôte du serveur liée à
    /// la signature (le coffre peut la confronter à sa propre politique).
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
    let algorithm = r.str()?;
    let key_blob = r.string()?.to_vec();
    // libssh 0.12 utilise l'extension OpenSSH publickey-hostbound-v00 quand
    // le serveur l'annonce (ext-info) : la clé d'hôte est ajoutée en fin.
    let hostbound_hostkey = match method.as_str() {
        "publickey" => None,
        "publickey-hostbound-v00@openssh.com" => Some(r.string()?.to_vec()),
        _ => bail!("méthode d'auth inattendue : {method}"),
    };
    if service != "ssh-connection" || has_sig != 1 || !r.0.is_empty() {
        bail!("requête d'auth inattendue ({service}/{method}/{has_sig})");
    }
    Ok(UserauthToSign { session_id, user, algorithm, key_blob, hostbound_hostkey })
}

// ---------------------------------------------------------------------------
// Serveur agent
// ---------------------------------------------------------------------------

fn read_msg(s: &mut impl Read) -> Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    if let Err(e) = s.read_exact(&mut len) {
        return if e.kind() == std::io::ErrorKind::UnexpectedEof { Ok(None) } else { Err(e.into()) };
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
    s.write_all(&(m.len() as u32).to_be_bytes())?;
    s.write_all(m)?;
    Ok(())
}

/// Traite une connexion agent jusqu'à sa fermeture. `log` reçoit une ligne
/// par événement (identités demandées, signature accordée/refusée).
pub fn serve_conn(
    stream: &mut (impl Read + Write),
    ids: &mut [Identity],
    policy: &Policy,
    log: &mut dyn FnMut(String),
) -> Result<()> {
    while let Some(m) = read_msg(stream)? {
        let mut r = Rd(&m);
        let reply = match r.u8()? {
            SSH2_AGENTC_REQUEST_IDENTITIES => {
                log(format!("REQUEST_IDENTITIES -> {} identité(s)", ids.len()));
                let mut w = Wr::default();
                w.u8(SSH2_AGENT_IDENTITIES_ANSWER).u32(ids.len() as u32);
                for id in ids.iter() {
                    w.string(&id.blob).string(format!("vault-{}", id.name).as_bytes());
                }
                w.0
            }
            SSH2_AGENTC_SIGN_REQUEST => {
                let key = r.string()?.to_vec();
                let data = r.string()?.to_vec();
                let flags = r.u32()?;
                match ids.iter_mut().find(|i| i.blob == key) {
                    None => {
                        log("SIGN refusé : clé inconnue du coffre".into());
                        vec![SSH_AGENT_FAILURE]
                    }
                    Some(id) => match parse_userauth_request(&data) {
                        Err(e) => {
                            log(format!("SIGN refusé pour {} : {e}", id.name));
                            vec![SSH_AGENT_FAILURE]
                        }
                        Ok(req) if req.key_blob != key => {
                            log(format!("SIGN refusé pour {} : la clé de la requête diffère", id.name));
                            vec![SSH_AGENT_FAILURE]
                        }
                        Ok(req) if matches!(policy, Policy::DenyAll) => {
                            log(format!(
                                "SIGN demandé puis REFUSÉ (politique DenyAll) : identité={} user={} alg={} hostbound={} => le serveur a répondu PK_OK pour cette clé",
                                id.name,
                                req.user,
                                req.algorithm,
                                req.hostbound_hostkey.as_deref().map(fp).unwrap_or_else(|| "non".into()),
                            ));
                            vec![SSH_AGENT_FAILURE]
                        }
                        Ok(req) if matches!(policy, Policy::HostKey(k) if req.hostbound_hostkey.as_deref() != Some(k.as_slice())) => {
                            log(format!(
                                "SIGN refusé pour {} : hôte lié {} différent de l'hôte attendu",
                                id.name,
                                req.hostbound_hostkey.as_deref().map(fp).unwrap_or_else(|| "absent".into())
                            ));
                            vec![SSH_AGENT_FAILURE]
                        }
                        Ok(req) => {
                            let sig = id.sign(&data)?;
                            log(format!(
                                "SIGN accordé : identité={} user={} alg={} session_id={}… hostbound={} flags={flags:#x} ({} octets signés par OpenSSL)",
                                id.name,
                                req.user,
                                req.algorithm,
                                hex(&req.session_id[..8.min(req.session_id.len())]),
                                req.hostbound_hostkey.as_deref().map(|h| format!("{} SHA256:{}", Rd(h).str().unwrap_or_default(), openssl::base64::encode_block(&sha256(h)).trim_end_matches('='))).unwrap_or_else(|| "non".into()),
                                data.len()
                            ));
                            let mut w = Wr::default();
                            w.u8(SSH2_AGENT_SIGN_RESPONSE).string(&sig);
                            w.0
                        }
                    },
                }
            }
            SSH_AGENTC_EXTENSION => {
                let name = r.str()?;
                if name == "session-bind@openssh.com" {
                    // hostkey, session_id, signature, is_forwarding
                    let hostkey = r.string()?.to_vec();
                    let sid = r.string()?.to_vec();
                    let _sig = r.string()?;
                    let fwd = r.u8()?;
                    log(format!(
                        "EXTENSION session-bind@openssh.com : hôte={} session_id={}… forwarding={fwd}",
                        fp(&hostkey),
                        hex(&sid[..8.min(sid.len())])
                    ));
                    if fwd != 0 {
                        log("session-bind refusé : agent relayé (forwarding) interdit".into());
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

/// Construit une identité à partir de son nom de code (cf. tests/m1.rs).
pub fn identity_by_name(fixtures: &Path, name: &str) -> Result<Identity> {
    Ok(match name {
        "ed25519" => Identity::ed25519_file(name, &fixtures.join("user_ed25519"))?,
        "unknown" => Identity::ed25519_file(name, &fixtures.join("user_unknown"))?,
        "sk-ed25519" => Identity::sk_ed25519(SK_FLAG_USER_PRESENT)?,
        "sk-ecdsa" => Identity::sk_ecdsa(SK_FLAG_USER_PRESENT)?,
        "sk-ed25519-nouser" => Identity::sk_ed25519(0)?,
        n if n.starts_with("cert-") => {
            let v = &n[5..];
            Identity::ed25519_cert(
                n,
                &fixtures.join(format!("user_cert_{v}")),
                &fixtures.join(format!("user_cert_{v}-cert.pub")),
            )?
        }
        other => bail!("identité inconnue : {other}"),
    })
}
