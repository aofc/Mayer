//! Implémentations natives pas encore écrites. Chaque méthode renvoie
//! [`Erreur::NonImplemente`] avec le mécanisme prévu pour l'OS courant :
//! jamais de faux succès.

#[cfg(not(target_os = "linux"))]
use std::ffi::OsString;
use std::path::Path;

use crate::{
    BacASableBuild, CapacitesTrousseau, CommandeBac, DemandeCreation, Erreur, EtatSignature,
    Etiquette, ExigenceSignature, IdToken, Identifiant, InfoToken, PolitiqueScellement,
    ResultatBac, Scelle, Secret32, SignatureLocale, SignatureSk, TokenFido2, Trousseau,
    Verification,
};
// Linux : isolation réelle dans `isolation_linux`.
#[cfg(not(target_os = "linux"))]
use crate::{CapacitesIsolation, Isolation, ProcessusIsole, ProfilIsolation, RapportIsolation};
// macOS : transport IPC réel dans `ipc_macos.rs`.
#[cfg(not(target_os = "macos"))]
use crate::{Connexion, Ecouteur, NomPoint, TransportIpc};

/// Mécanismes prévus, par OS.
#[cfg(target_os = "macos")]
mod pistes {
    pub const TROUSSEAU: &str = "Keychain + clé Secure Enclave, ACL liée à l'exigence de signature";
    pub const FIDO2: &str = "libfido2 (HID)";
    pub const ISOLATION: &str = "sandbox (profil) + hardened runtime";
    pub const SIGNATURE: &str = "codesign (SecStaticCodeCheckValidity + exigence d'équipe)";
    pub const BAC_A_SABLE: &str = "sandbox-exec avec profil généré";
}

#[cfg(windows)]
mod pistes {
    pub const TROUSSEAU: &str = "CNG + fournisseur TPM (Platform Crypto Provider) + Windows Hello";
    pub const FIDO2: &str = "webauthn.dll";
    pub const ISOLATION: &str = "AppContainer + jeton restreint + Job Object";
    pub const IPC: &str = "tube nommé avec ACL utilisateur et PIPE_REJECT_REMOTE_CLIENTS";
    pub const SIGNATURE: &str = "Authenticode (WinVerifyTrust + empreinte de l'éditeur)";
    pub const BAC_A_SABLE: &str = "AppContainer";
}

#[cfg(target_os = "linux")]
mod pistes {
    pub const TROUSSEAU: &str = "Secret Service, sinon TPM2 (PolicyAuthorize), sinon systemd-creds";
    pub const FIDO2: &str = "libfido2 (hidraw + règles udev)";
    // ISOLATION : implémentée (isolation_linux).
    pub const IPC: &str = "socket Unix dans $XDG_RUNTIME_DIR (0700)";
    pub const SIGNATURE: &str = "fs-verity (signature intégrée) ou IMA";
    pub const BAC_A_SABLE: &str = "bubblewrap";
}

#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
mod pistes {
    const AUCUNE: &str = "aucune implémentation prévue pour cet OS";
    pub const TROUSSEAU: &str = AUCUNE;
    pub const FIDO2: &str = AUCUNE;
    pub const ISOLATION: &str = AUCUNE;
    pub const IPC: &str = AUCUNE;
    pub const SIGNATURE: &str = AUCUNE;
    pub const BAC_A_SABLE: &str = AUCUNE;
}

macro_rules! struct_native {
    ($(#[$doc:meta])* $nom:ident) => {
        $(#[$doc])*
        #[derive(Debug, Default)]
        pub struct $nom;

        impl $nom {
            /// Constructeur.
            pub fn nouveau() -> Self {
                $nom
            }
        }
    };
}

struct_native!(
    /// Trousseau natif (non implémenté).
    TrousseauNatif
);
struct_native!(
    /// Accès FIDO2 natif (non implémenté).
    TokenFido2Natif
);
#[cfg(not(target_os = "linux"))]
struct_native!(
    /// Isolation native (non implémentée).
    IsolationNative
);
#[cfg(not(target_os = "macos"))]
struct_native!(
    /// Transport IPC natif (non implémenté).
    TransportIpcNatif
);
struct_native!(
    /// Vérification de signature native (non implémentée).
    SignatureLocaleNative
);
struct_native!(
    /// Bac à sable de construction natif (non implémenté).
    BacASableNatif
);

impl Trousseau for TrousseauNatif {
    fn capacites(&self) -> Result<CapacitesTrousseau, Erreur> {
        Err(Erreur::non_implemente(
            "Trousseau::capacites",
            pistes::TROUSSEAU,
        ))
    }

    fn sceller(
        &self,
        _: &Etiquette,
        _: &Secret32,
        _: &PolitiqueScellement,
    ) -> Result<Scelle, Erreur> {
        Err(Erreur::non_implemente(
            "Trousseau::sceller",
            pistes::TROUSSEAU,
        ))
    }

    fn desceller(&self, _: &Scelle) -> Result<Secret32, Erreur> {
        Err(Erreur::non_implemente(
            "Trousseau::desceller",
            pistes::TROUSSEAU,
        ))
    }

    fn oublier(&self, _: &Etiquette) -> Result<(), Erreur> {
        Err(Erreur::non_implemente(
            "Trousseau::oublier",
            pistes::TROUSSEAU,
        ))
    }
}

impl TokenFido2 for TokenFido2Natif {
    fn lister(&self) -> Result<Vec<InfoToken>, Erreur> {
        Err(Erreur::non_implemente("TokenFido2::lister", pistes::FIDO2))
    }

    fn creer_identifiant(
        &self,
        _: &IdToken,
        _: &DemandeCreation,
        _: &Verification,
    ) -> Result<Identifiant, Erreur> {
        Err(Erreur::non_implemente(
            "TokenFido2::creer_identifiant",
            pistes::FIDO2,
        ))
    }

    fn hmac_secret(
        &self,
        _: &Identifiant,
        _: &[u8; 32],
        _: &Verification,
    ) -> Result<Secret32, Erreur> {
        Err(Erreur::non_implemente(
            "TokenFido2::hmac_secret",
            pistes::FIDO2,
        ))
    }

    fn signer_sk_ssh(
        &self,
        _: &Identifiant,
        _: &[u8],
        _: &Verification,
    ) -> Result<SignatureSk, Erreur> {
        Err(Erreur::non_implemente(
            "TokenFido2::signer_sk_ssh",
            pistes::FIDO2,
        ))
    }
}

#[cfg(not(target_os = "linux"))]
impl Isolation for IsolationNative {
    fn capacites(&self) -> Result<CapacitesIsolation, Erreur> {
        Err(Erreur::non_implemente(
            "Isolation::capacites",
            pistes::ISOLATION,
        ))
    }

    fn restreindre_processus_courant(
        &self,
        _: &ProfilIsolation,
    ) -> Result<RapportIsolation, Erreur> {
        Err(Erreur::non_implemente(
            "Isolation::restreindre_processus_courant",
            pistes::ISOLATION,
        ))
    }

    fn lancer_isole(
        &self,
        _: &Path,
        _: &[OsString],
        _: &ProfilIsolation,
    ) -> Result<ProcessusIsole, Erreur> {
        Err(Erreur::non_implemente(
            "Isolation::lancer_isole",
            pistes::ISOLATION,
        ))
    }
}

#[cfg(not(target_os = "macos"))]
impl TransportIpc for TransportIpcNatif {
    fn ecouter(&self, _: &NomPoint) -> Result<Box<dyn Ecouteur>, Erreur> {
        Err(Erreur::non_implemente("TransportIpc::ecouter", pistes::IPC))
    }

    fn connecter(&self, _: &NomPoint) -> Result<Connexion, Erreur> {
        Err(Erreur::non_implemente(
            "TransportIpc::connecter",
            pistes::IPC,
        ))
    }
}

impl SignatureLocale for SignatureLocaleNative {
    fn verifier_fichier(&self, _: &Path, _: &ExigenceSignature) -> Result<EtatSignature, Erreur> {
        Err(Erreur::non_implemente(
            "SignatureLocale::verifier_fichier",
            pistes::SIGNATURE,
        ))
    }

    fn verifier_processus_courant(&self, _: &ExigenceSignature) -> Result<EtatSignature, Erreur> {
        Err(Erreur::non_implemente(
            "SignatureLocale::verifier_processus_courant",
            pistes::SIGNATURE,
        ))
    }
}

impl BacASableBuild for BacASableNatif {
    fn verifier_disponibilite(&self) -> Result<(), Erreur> {
        Err(Erreur::non_implemente(
            "BacASableBuild::verifier_disponibilite",
            pistes::BAC_A_SABLE,
        ))
    }

    fn executer(&self, _: &CommandeBac) -> Result<ResultatBac, Erreur> {
        Err(Erreur::non_implemente(
            "BacASableBuild::executer",
            pistes::BAC_A_SABLE,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Garde-fou : aucune implémentation non écrite ne doit réussir.
    #[test]
    fn aucun_faux_succes() {
        let e = Etiquette::nouvelle("x").unwrap();
        let s = Secret32::depuis_octets([1; 32]);
        let t = TrousseauNatif::nouveau();
        assert!(t.capacites().unwrap_err().est_non_implemente());
        let sc = t.sceller(&e, &s, &PolitiqueScellement::default());
        assert!(sc.unwrap_err().est_non_implemente());
        let sc = Scelle::nouveau(crate::Fournisseur::Tpm2, e.clone(), vec![]).unwrap();
        assert!(t.desceller(&sc).unwrap_err().est_non_implemente());
        assert!(t.oublier(&e).unwrap_err().est_non_implemente());

        let f = TokenFido2Natif::nouveau();
        assert!(f.lister().unwrap_err().est_non_implemente());

        #[cfg(not(target_os = "linux"))]
        {
            let i = IsolationNative::nouveau();
            let p = ProfilIsolation::default();
            assert!(i.capacites().unwrap_err().est_non_implemente());
            let r = i.restreindre_processus_courant(&p);
            assert!(r.unwrap_err().est_non_implemente());
            let r = i.lancer_isole(Path::new("/bin/true"), &[], &p);
            assert!(r.unwrap_err().est_non_implemente());
        }

        #[cfg(not(target_os = "macos"))]
        {
            let ipc = TransportIpcNatif::nouveau();
            let n = NomPoint::nouveau("coffre").unwrap();
            assert!(ipc.ecouter(&n).err().unwrap().est_non_implemente());
            assert!(ipc.connecter(&n).unwrap_err().est_non_implemente());
        }

        let sig = SignatureLocaleNative::nouveau();
        let x = ExigenceSignature {
            signataire: "X".into(),
        };
        let r = sig.verifier_fichier(Path::new("/bin/true"), &x);
        assert!(r.unwrap_err().est_non_implemente());
        let r = sig.verifier_processus_courant(&x);
        assert!(r.unwrap_err().est_non_implemente());

        let b = BacASableNatif::nouveau();
        assert!(b.verifier_disponibilite().unwrap_err().est_non_implemente());
        let r = b.executer(&CommandeBac::nouvelle("/bin/true", "/"));
        assert!(r.unwrap_err().est_non_implemente());
    }
}
