//! Implémentations natives pour l'OS de compilation.
//!
//! Réel aujourd'hui : [`ProtectionMemoireNative`] (Unix, Windows sauf
//! exclusion WER) et [`IdentificationNative`] (Linux, macOS). Tout le reste
//! renvoie [`crate::Erreur::NonImplemente`], jamais un faux succès.

#[cfg(not(windows))]
mod appelant;
#[cfg(windows)]
#[path = "appelant_windows.rs"]
mod appelant;
#[cfg(windows)]
#[path = "ipc_windows.rs"]
mod ipc;
// Sous Windows, le `TransportIpcNatif` de ce module est remplacé par celui
// de `ipc_windows.rs` et n'y est donc plus construit hors des tests.
#[cfg_attr(windows, allow(dead_code))]
mod non_implemente;
#[cfg(windows)]
#[path = "securite_windows.rs"]
mod securite_windows;

#[cfg(not(any(unix, windows)))]
#[path = "memoire_autre.rs"]
mod memoire;
#[cfg(unix)]
#[path = "memoire_unix.rs"]
mod memoire;
#[cfg(windows)]
#[path = "memoire_windows.rs"]
mod memoire;

pub use appelant::IdentificationNative;
#[cfg(windows)]
pub use ipc::TransportIpcNatif;
pub use memoire::ProtectionMemoireNative;
#[cfg(not(windows))]
pub use non_implemente::TransportIpcNatif;
pub use non_implemente::{
    BacASableNatif, IsolationNative, SignatureLocaleNative, TokenFido2Natif, TrousseauNatif,
};
