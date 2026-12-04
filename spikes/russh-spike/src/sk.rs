//! Point 4 : authentificateur FIDO2 VIRTUEL (logiciel) pour
//! `sk-ssh-ed25519@openssh.com` et `sk-ecdsa-sha2-nistp256@openssh.com`.
//!
//! But : prouver que le CHEMIN russh (sonde, demande de signature via
//! `Signer`, encodage du message USERAUTH_REQUEST) accepte les clés sk, et que
//! le format de signature produit est accepté par un vrai sshd. Le jour où un
//! vrai token est branché (libfido2 / CTAP2 via ctap-hid-fido2 ou
//! webauthn-authenticator-rs), seule la fonction `sign` change : elle relaiera
//! `SHA256(message)` au token (clientDataHash) et récupérera
//! (signature, flags, counter).
//!
//! Format (OpenSSH PROTOCOL.u2f) — données signées par l'authentificateur :
//! ```text
//!   byte[32] SHA256(application)
//!   byte     flags        (0x01 = user present, 0x04 = user verified)
//!   uint32   counter
//!   byte[32] SHA256(message)      (message = données d'auth SSH)
//! ```
//! Signature SSH :
//! ```text
//!   string "sk-ssh-ed25519@openssh.com" | string sig(64) | byte flags | uint32 counter
//!   string "sk-ecdsa-sha2-nistp256@openssh.com" | string(mpint r, mpint s) | byte flags | uint32 counter
//! ```
//! AUCUNE clé privée ici ne doit servir en production : graines fixes de test.

use russh::keys::agent::AgentIdentity;
use russh::keys::ssh_key::public::{EcdsaPublicKey, Ed25519PublicKey, KeyData, SkEcdsaSha2NistP256, SkEd25519};
use russh::keys::{HashAlg, PublicKey};
use russh::{SendError, Signer};
use sha2::{Digest, Sha256};

pub const FLAG_USER_PRESENT: u8 = 0x01;
pub const FLAG_USER_VERIFIED: u8 = 0x04;

pub enum SkKind {
    Ed25519(ed25519_dalek::SigningKey),
    EcdsaP256(p256::ecdsa::SigningKey),
}

pub struct VirtualSk {
    pub kind: SkKind,
    pub application: String,
    pub counter: u32,
    pub flags: u8,
    /// Nombre de signatures produites (≈ nombre de « touchers »).
    pub touches: u32,
}

impl VirtualSk {
    pub fn ed25519(seed: [u8; 32]) -> Self {
        Self::new(SkKind::Ed25519(ed25519_dalek::SigningKey::from_bytes(&seed)))
    }

    pub fn ecdsa_p256(seed: [u8; 32]) -> Self {
        let k = p256::ecdsa::SigningKey::from_slice(&seed).expect("graine P-256 valide");
        Self::new(SkKind::EcdsaP256(k))
    }

    fn new(kind: SkKind) -> Self {
        Self {
            kind,
            application: "ssh:".into(),
            counter: 41,
            flags: FLAG_USER_PRESENT,
            touches: 0,
        }
    }

    pub fn public_key(&self) -> PublicKey {
        let kd = match &self.kind {
            SkKind::Ed25519(k) => KeyData::SkEd25519(SkEd25519::new(
                Ed25519PublicKey(k.verifying_key().to_bytes()),
                self.application.clone(),
            )),
            SkKind::EcdsaP256(k) => {
                let sec1 = k.verifying_key().to_sec1_point(false);
                let EcdsaPublicKey::NistP256(p) =
                    EcdsaPublicKey::from_sec1_bytes(sec1.as_bytes()).expect("point P-256")
                else {
                    unreachable!()
                };
                KeyData::SkEcdsaSha2NistP256(SkEcdsaSha2NistP256::new(p, self.application.clone()))
            }
        };
        PublicKey::new(kd, "virtual-fido2")
    }

    /// Ligne authorized_keys.
    pub fn authorized_key_line(&self) -> String {
        self.public_key().to_openssh().expect("encodage openssh")
    }

    /// Produit le blob de signature SSH complet pour `message`.
    pub fn sign(&mut self, message: &[u8]) -> Vec<u8> {
        self.counter += 1;
        self.touches += 1;
        let mut tbs = Vec::with_capacity(69);
        tbs.extend_from_slice(&Sha256::digest(self.application.as_bytes()));
        tbs.push(self.flags);
        tbs.extend_from_slice(&self.counter.to_be_bytes());
        tbs.extend_from_slice(&Sha256::digest(message));

        let mut blob = Vec::new();
        match &self.kind {
            SkKind::Ed25519(k) => {
                use ed25519_dalek::Signer as _;
                let sig = k.sign(&tbs);
                put_string(&mut blob, b"sk-ssh-ed25519@openssh.com");
                put_string(&mut blob, &sig.to_bytes());
            }
            SkKind::EcdsaP256(k) => {
                use p256::ecdsa::signature::Signer as _;
                // ECDSA-SHA256 sur tbs (le hachage est fait par `sign`).
                let sig: p256::ecdsa::Signature = k.sign(&tbs);
                let (r, s) = sig.split_bytes();
                let mut inner = Vec::new();
                put_mpint(&mut inner, &r);
                put_mpint(&mut inner, &s);
                put_string(&mut blob, b"sk-ecdsa-sha2-nistp256@openssh.com");
                put_string(&mut blob, &inner);
            }
        }
        blob.push(self.flags);
        blob.extend_from_slice(&self.counter.to_be_bytes());
        blob
    }
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

fn put_mpint(out: &mut Vec<u8>, be: &[u8]) {
    let mut v: &[u8] = be;
    while let [0, rest @ ..] = v {
        v = rest;
    }
    let pad = v.first().is_some_and(|b| b & 0x80 != 0);
    out.extend_from_slice(&((v.len() + pad as usize) as u32).to_be_bytes());
    if pad {
        out.push(0);
    }
    out.extend_from_slice(v);
}

/// Adaptateur `russh::Signer` : c'est ce qui serait branché sur un vrai token.
pub struct VirtualSkSigner<'a>(pub &'a mut VirtualSk);

#[derive(Debug)]
pub struct SkSignError;

impl From<SendError> for SkSignError {
    fn from(_: SendError) -> Self {
        SkSignError
    }
}

impl Signer for VirtualSkSigner<'_> {
    type Error = SkSignError;

    async fn auth_sign(
        &mut self,
        _key: &AgentIdentity,
        _hash_alg: Option<HashAlg>,
        mut to_sign: Vec<u8>,
    ) -> Result<Vec<u8>, Self::Error> {
        // russh attend : données_à_signer || string(blob_signature)
        let blob = self.0.sign(&to_sign);
        put_string(&mut to_sign, &blob);
        Ok(to_sign)
    }
}

/// Graines fixes (fixtures reproductibles).
pub const SEED_ED25519: [u8; 32] = [0x11; 32];
pub const SEED_P256: [u8; 32] = [0x22; 32];
