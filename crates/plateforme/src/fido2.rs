//! Tokens FIDO2 : hmac-secret (verrou du coffre), signature sk-ssh, PIN et
//! toucher.
//!
//! | OS | Mécanisme prévu |
//! |---|---|
//! | macOS | libfido2 (HID) |
//! | Windows | webauthn.dll (obligatoire : accès HID direct réservé aux administrateurs) |
//! | Linux | libfido2 (hidraw + règles udev) |
//!
//! Toutes les méthodes sont bloquantes (attente du toucher) : les appeler
//! hors du fil de l'interface, après avoir invité l'utilisateur à toucher sa
//! clé.

use std::fmt;

use crate::{Erreur, Pin, Secret32};

/// Identifiant d'un token branché (chemin hidraw, identifiant WebAuthn…).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IdToken(pub String);

/// Algorithme de la clé d'un identifiant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithme {
    /// ECDSA P-256 (`sk-ecdsa-sha2-nistp256@openssh.com`).
    Es256,
    /// Ed25519 (`sk-ssh-ed25519@openssh.com`).
    Ed25519,
}

/// Description d'un token branché.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfoToken {
    /// Identifiant à passer aux opérations.
    pub id: IdToken,
    /// Nom lisible (fabricant, modèle).
    pub nom: String,
    /// L'extension hmac-secret est-elle prise en charge ?
    pub hmac_secret: bool,
    /// Un PIN est-il configuré ?
    pub pin_configure: bool,
    /// Algorithmes pris en charge.
    pub algorithmes: Vec<Algorithme>,
}

/// Identifiant de « relying party » (application). Pour SSH, il commence par
/// `ssh:` (convention OpenSSH).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Application(String);

impl Application {
    /// Application SSH par défaut d'OpenSSH.
    pub fn ssh() -> Self {
        Application("ssh:".into())
    }

    /// Valide une application : 1 à 255 octets ASCII imprimables.
    pub fn nouvelle(nom: &str) -> Result<Self, Erreur> {
        if nom.is_empty() || nom.len() > 255 || !nom.bytes().all(|o| o.is_ascii_graphic()) {
            return Err(Erreur::DonneesInvalides(
                "application FIDO2 : 1 à 255 caractères ASCII imprimables".into(),
            ));
        }
        Ok(Application(nom.to_owned()))
    }

    /// Vrai si l'application suit la convention SSH (`ssh:`…).
    pub fn est_ssh(&self) -> bool {
        self.0.starts_with("ssh:")
    }

    /// Nom sous forme de chaîne.
    pub fn comme_str(&self) -> &str {
        &self.0
    }
}

/// Paramètres de création d'un identifiant (makeCredential).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DemandeCreation {
    /// Application (relying party).
    pub application: Application,
    /// Algorithme demandé.
    pub algorithme: Algorithme,
    /// Activer l'extension hmac-secret (nécessaire pour un verrou de coffre).
    pub hmac_secret: bool,
    /// Identifiant résident (découvrable) sur le token.
    pub residente: bool,
    /// Exiger la vérification de l'utilisateur (PIN) à chaque usage
    /// (équivalent de `verify-required` d'OpenSSH).
    pub verification_requise: bool,
    /// Nom d'utilisateur associé (non secret).
    pub utilisateur: String,
}

/// Preuves d'utilisateur fournies pour une opération.
#[derive(Debug, Default)]
pub struct Verification {
    /// PIN (vérification de l'utilisateur), s'il est fourni.
    pub pin: Option<Pin>,
    /// Exiger un toucher (présence). Toujours exigé à la création.
    pub presence: bool,
}

impl Verification {
    /// Toucher seul, sans PIN.
    pub fn toucher() -> Self {
        Verification {
            pin: None,
            presence: true,
        }
    }

    /// PIN et toucher.
    pub fn pin_et_toucher(pin: Pin) -> Self {
        Verification {
            pin: Some(pin),
            presence: true,
        }
    }
}

/// Identifiant FIDO2 créé sur un token (aucune donnée secrète : l'identifiant
/// d'un identifiant non résident est chiffré par le token lui-même).
#[derive(Clone, PartialEq, Eq)]
pub struct Identifiant {
    /// Token qui l'a créé.
    pub token: IdToken,
    /// Identifiant opaque (credential ID).
    pub id: Vec<u8>,
    /// Application associée.
    pub application: Application,
    /// Algorithme de la clé.
    pub algorithme: Algorithme,
    /// Clé publique (point non compressé SEC1 pour ES256, 32 octets pour Ed25519).
    pub cle_publique: Vec<u8>,
    /// hmac-secret activé à la création.
    pub hmac_secret: bool,
    /// Vérification (PIN) exigée à chaque usage.
    pub verification_requise: bool,
}

impl fmt::Debug for Identifiant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identifiant")
            .field("token", &self.token)
            .field("id", &format_args!("{} octets", self.id.len()))
            .field("application", &self.application)
            .field("algorithme", &self.algorithme)
            .field("hmac_secret", &self.hmac_secret)
            .field("verification_requise", &self.verification_requise)
            .finish_non_exhaustive()
    }
}

/// Drapeau « utilisateur présent » (toucher) des données d'authentification.
pub const DRAPEAU_PRESENCE: u8 = 0x01;
/// Drapeau « utilisateur vérifié » (PIN) des données d'authentification.
pub const DRAPEAU_VERIFICATION: u8 = 0x04;

/// Signature au format attendu par sk-ssh (OpenSSH `PROTOCOL.u2f`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureSk {
    /// Signature brute (ECDSA DER ou Ed25519 64 octets) sur
    /// `SHA-256(application) ‖ drapeaux ‖ compteur ‖ SHA-256(message)`.
    pub signature: Vec<u8>,
    /// Drapeaux ([`DRAPEAU_PRESENCE`], [`DRAPEAU_VERIFICATION`]).
    pub drapeaux: u8,
    /// Compteur de signatures du token.
    pub compteur: u32,
}

/// Accès aux tokens FIDO2.
pub trait TokenFido2: Send + Sync {
    /// Liste les tokens branchés.
    fn lister(&self) -> Result<Vec<InfoToken>, Erreur>;

    /// Crée un identifiant (toucher toujours exigé ; PIN exigé si le token en
    /// a un).
    fn creer_identifiant(
        &self,
        token: &IdToken,
        demande: &DemandeCreation,
        verification: &Verification,
    ) -> Result<Identifiant, Erreur>;

    /// Calcule hmac-secret pour `sel`. La sortie est un secret (clé de
    /// verrou). Comme en CTAP 2.1, la sortie peut différer selon que
    /// l'utilisateur est vérifié (PIN) ou non : utiliser toujours la même
    /// [`Verification`] pour un même verrou.
    fn hmac_secret(
        &self,
        identifiant: &Identifiant,
        sel: &[u8; 32],
        verification: &Verification,
    ) -> Result<Secret32, Erreur>;

    /// Signe `message` pour sk-ssh. L'application doit être SSH
    /// ([`Application::est_ssh`]).
    fn signer_sk_ssh(
        &self,
        identifiant: &Identifiant,
        message: &[u8],
        verification: &Verification,
    ) -> Result<SignatureSk, Erreur>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applications() {
        assert!(Application::ssh().est_ssh());
        assert!(Application::nouvelle("ssh:mayer").unwrap().est_ssh());
        assert!(!Application::nouvelle("mayer.local").unwrap().est_ssh());
        assert!(Application::nouvelle("").is_err());
        assert!(Application::nouvelle("a b").is_err());
    }

    #[test]
    fn verification_debug_masque_le_pin() {
        let v = Verification::pin_et_toucher(Pin::nouveau("987654".into()).unwrap());
        let d = format!("{v:?}");
        assert!(!d.contains("987654"));
        assert!(d.contains("MASQUÉ"));
    }
}
