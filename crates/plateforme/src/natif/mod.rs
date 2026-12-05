//! Implémentations natives pour l'OS de compilation.
//!
//! Réel aujourd'hui : [`ProtectionMemoireNative`] (Unix, Windows sauf
//! exclusion WER), [`IdentificationNative`] (Linux, macOS) et
//! [`TransportIpcNatif`] (macOS). Tout le reste renvoie
//! [`crate::Erreur::NonImplemente`], jamais un faux succès.

#[cfg(not(target_os = "macos"))]
mod appelant;
#[cfg(target_os = "macos")]
#[path = "appelant_macos.rs"]
mod appelant;
#[cfg(target_os = "macos")]
#[path = "ipc_macos.rs"]
mod ipc;
mod non_implemente;

#[cfg(not(any(unix, windows)))]
#[path = "memoire_autre.rs"]
mod memoire;
#[cfg(all(unix, not(target_os = "macos")))]
#[path = "memoire_unix.rs"]
mod memoire;
#[cfg(target_os = "macos")]
#[path = "memoire_macos.rs"]
mod memoire;
#[cfg(windows)]
#[path = "memoire_windows.rs"]
mod memoire;

pub use appelant::IdentificationNative;
#[cfg(target_os = "macos")]
pub use appelant::JetonAudit;
#[cfg(target_os = "macos")]
pub use ipc::TransportIpcNatif;
pub use memoire::ProtectionMemoireNative;
#[cfg(not(target_os = "macos"))]
pub use non_implemente::TransportIpcNatif;
pub use non_implemente::{
    BacASableNatif, IsolationNative, SignatureLocaleNative, TokenFido2Natif, TrousseauNatif,
};
