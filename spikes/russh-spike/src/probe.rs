//! Point 3 : sonde « clé installée ? » sans signature.
//!
//! Dans russh 0.65.4, toute authentification publickey commence par un
//! SSH_MSG_USERAUTH_REQUEST avec has_signature=false (voir
//! `client/encrypted.rs::write_auth_request`, `self.write.push(0); // This is a probe`).
//! Avec `Handle::authenticate_publickey_with`, la signature n'est demandée au
//! `Signer` QUE si le serveur a répondu SSH_MSG_USERAUTH_PK_OK. Un `Signer` qui
//! refuse de signer transforme donc l'appel en sonde pure :
//!   - Signer appelé  => PK_OK reçu (la clé est autorisée), aucune signature émise ;
//!   - AuthResult::Failure sans appel => USERAUTH_FAILURE (clé non autorisée).
//! Seule la clé PUBLIQUE est nécessaire.

use anyhow::{bail, Result};
use russh::client::{Handle, Handler};
use russh::keys::agent::AgentIdentity;
use russh::keys::{HashAlg, PublicKey};
use russh::{MethodSet, SendError, Signer};

#[derive(Debug, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// Le serveur a répondu SSH_MSG_USERAUTH_PK_OK.
    PkOk,
    /// Le serveur a répondu SSH_MSG_USERAUTH_FAILURE.
    Refused { remaining_methods: Vec<String> },
}

#[derive(Debug)]
pub enum ProbeError {
    /// Émis volontairement : PK_OK reçu, on n'envoie pas de signature.
    PkOkReceived { signed_data_len: usize },
    Send,
}

impl From<SendError> for ProbeError {
    fn from(_: SendError) -> Self {
        ProbeError::Send
    }
}

/// Signer qui ne signe jamais.
pub struct NeverSign;

impl Signer for NeverSign {
    type Error = ProbeError;

    async fn auth_sign(
        &mut self,
        _key: &AgentIdentity,
        _hash_alg: Option<HashAlg>,
        to_sign: Vec<u8>,
    ) -> Result<Vec<u8>, Self::Error> {
        Err(ProbeError::PkOkReceived {
            signed_data_len: to_sign.len(),
        })
    }
}

/// Envoie une requête publickey sans signature et renvoie la réponse du serveur.
pub async fn probe_publickey<H: Handler>(
    h: &mut Handle<H>,
    user: &str,
    key: PublicKey,
    hash_alg: Option<HashAlg>,
) -> Result<ProbeOutcome> {
    match h
        .authenticate_publickey_with(user, key, hash_alg, &mut NeverSign)
        .await
    {
        Err(ProbeError::PkOkReceived { .. }) => Ok(ProbeOutcome::PkOk),
        Ok(russh::client::AuthResult::Failure {
            remaining_methods, ..
        }) => Ok(ProbeOutcome::Refused {
            remaining_methods: methods(&remaining_methods),
        }),
        Ok(russh::client::AuthResult::Success) => {
            bail!("succès sans signature : impossible avec un sshd conforme")
        }
        Err(ProbeError::Send) => bail!("session fermée pendant la sonde"),
    }
}

fn methods(m: &MethodSet) -> Vec<String> {
    m.iter().map(|k| format!("{k:?}")).collect()
}
