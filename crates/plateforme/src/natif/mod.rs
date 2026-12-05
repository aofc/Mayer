//! Implémentations natives pour l'OS de compilation.
//!
//! Réel aujourd'hui :
//! - [`ProtectionMemoireNative`] : Linux, macOS, Windows (et repli Unix) ;
//! - [`IdentificationNative`] et [`TransportIpcNatif`] : Linux (module
//!   `linux`), macOS, Windows ;
//! - [`IsolationNative`] : Linux (Landlock + seccomp).
//!
//! Tout le reste renvoie [`crate::Erreur::NonImplemente`], jamais un faux
//! succès.

#[cfg(target_os = "linux")]
mod isolation_linux;
#[cfg(target_os = "linux")]
mod linux;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod appelant;
#[cfg(target_os = "macos")]
#[path = "appelant_macos.rs"]
mod appelant;
#[cfg(windows)]
#[path = "appelant_windows.rs"]
mod appelant;

#[cfg(target_os = "macos")]
#[path = "ipc_macos.rs"]
mod ipc;
#[cfg(windows)]
#[path = "ipc_windows.rs"]
mod ipc;
#[cfg(windows)]
#[path = "securite_windows.rs"]
mod securite_windows;

// Là où un transport IPC (ou une isolation) réel existe, la version non
// implémentée y reste compilée (et testée) mais n'est pas exportée.
#[cfg_attr(any(target_os = "linux", windows), allow(dead_code))]
mod non_implemente;

#[cfg(not(any(unix, windows)))]
#[path = "memoire_autre.rs"]
mod memoire;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
#[path = "memoire_unix.rs"]
mod memoire;
#[cfg(target_os = "macos")]
#[path = "memoire_macos.rs"]
mod memoire;
#[cfg(windows)]
#[path = "memoire_windows.rs"]
mod memoire;

#[cfg(target_os = "linux")]
pub use isolation_linux::{
    ABI_LANDLOCK_MINIMALE, CapacitesLinux, DetailIsolation, IsolationNative, OptionsLancement,
};
#[cfg(target_os = "linux")]
pub use linux::{IdentificationNative, ProtectionMemoireNative, TransportIpcNatif};

#[cfg(not(target_os = "linux"))]
pub use appelant::IdentificationNative;
#[cfg(target_os = "macos")]
pub use appelant::JetonAudit;
#[cfg(any(target_os = "macos", windows))]
pub use ipc::TransportIpcNatif;
#[cfg(not(target_os = "linux"))]
pub use memoire::ProtectionMemoireNative;
#[cfg(not(target_os = "linux"))]
pub use non_implemente::IsolationNative;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub use non_implemente::TransportIpcNatif;
pub use non_implemente::{BacASableNatif, SignatureLocaleNative, TokenFido2Natif, TrousseauNatif};
