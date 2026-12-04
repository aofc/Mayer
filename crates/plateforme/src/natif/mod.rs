//! Implémentations natives pour l'OS de compilation.
//!
//! Réel aujourd'hui : [`ProtectionMemoireNative`] (Unix, Windows sauf
//! exclusion WER) et [`IdentificationNative`] (Linux, macOS). Tout le reste
//! renvoie [`crate::Erreur::NonImplemente`], jamais un faux succès.

mod appelant;
mod non_implemente;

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
pub use memoire::ProtectionMemoireNative;
pub use non_implemente::{
    BacASableNatif, IsolationNative, SignatureLocaleNative, TokenFido2Natif, TransportIpcNatif,
    TrousseauNatif,
};
