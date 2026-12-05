//! Implémentations natives pour l'OS de compilation.
//!
//! Réel aujourd'hui : [`ProtectionMemoireNative`] (Unix, Windows sauf
//! exclusion WER) et [`IdentificationNative`] (Linux, macOS), ainsi que
//! [`TransportIpcNatif`] sous Linux (module `linux`). Tout le reste
//! renvoie [`crate::Erreur::NonImplemente`], jamais un faux succès.

#[cfg(not(target_os = "linux"))]
mod appelant;
#[cfg(target_os = "linux")]
mod linux;
// Sous Linux, `TransportIpcNatif` vient de `linux` : la version non
// implémentée y reste compilée (et testée) mais n'est pas exportée.
#[cfg_attr(target_os = "linux", allow(dead_code))]
mod non_implemente;

#[cfg(not(any(unix, windows)))]
#[path = "memoire_autre.rs"]
mod memoire;
#[cfg(all(unix, not(target_os = "linux")))]
#[path = "memoire_unix.rs"]
mod memoire;
#[cfg(windows)]
#[path = "memoire_windows.rs"]
mod memoire;

#[cfg(not(target_os = "linux"))]
pub use appelant::IdentificationNative;
#[cfg(target_os = "linux")]
pub use linux::{IdentificationNative, ProtectionMemoireNative, TransportIpcNatif};
#[cfg(not(target_os = "linux"))]
pub use memoire::ProtectionMemoireNative;
#[cfg(not(target_os = "linux"))]
pub use non_implemente::TransportIpcNatif;
pub use non_implemente::{
    BacASableNatif, IsolationNative, SignatureLocaleNative, TokenFido2Natif, TrousseauNatif,
};
