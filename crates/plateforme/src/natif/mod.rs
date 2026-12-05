//! Implémentations natives pour l'OS de compilation.
//!
//! Réel aujourd'hui : [`ProtectionMemoireNative`] (Unix, Windows sauf
//! exclusion WER), [`IdentificationNative`] (Linux, macOS) et
//! [`IsolationNative`] (Linux : Landlock + seccomp). Tout le reste
//! renvoie [`crate::Erreur::NonImplemente`], jamais un faux succès.

mod appelant;
#[cfg(target_os = "linux")]
mod isolation_linux;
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
#[cfg(target_os = "linux")]
pub use isolation_linux::{
    ABI_LANDLOCK_MINIMALE, CapacitesLinux, DetailIsolation, IsolationNative, OptionsLancement,
};
pub use memoire::ProtectionMemoireNative;
#[cfg(not(target_os = "linux"))]
pub use non_implemente::IsolationNative;
pub use non_implemente::{
    BacASableNatif, SignatureLocaleNative, TokenFido2Natif, TransportIpcNatif, TrousseauNatif,
};
