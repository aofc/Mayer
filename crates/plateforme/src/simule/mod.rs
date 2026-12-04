//! Implémentations simulées de tous les traits, pour les tests (feature
//! `simulation`).
//!
//! Elles reproduisent les comportements observables (erreurs, compteurs,
//! liaison à l'appareil, PIN, toucher…) **sans aucune protection réelle** et
//! avec des dérivations non cryptographiques. Ne jamais les utiliser dans un
//! binaire livré.
//!
//! Toutes sont pilotables (`alterer_application`, `definir_toucher`…) pour
//! provoquer les cas d'erreur dans les tests des autres crates. Elles sont
//! `Send + Sync` et peuvent être partagées par `Arc` entre le code testé et le
//! test lui-même.

mod appelant;
mod bac_a_sable;
mod fido2;
pub(crate) mod ipc;
mod isolation;
mod memoire;
mod signature;
mod trousseau;

pub use appelant::IdentificationSimulee;
pub use bac_a_sable::BacASableSimule;
pub use fido2::{ConfigJetonSimule, ReponseToucher, TokenFido2Simule};
pub use ipc::TransportIpcSimule;
pub use isolation::{IsolationSimulee, LancementSimule};
pub use memoire::ProtectionMemoireSimulee;
pub use signature::SignatureLocaleSimulee;
pub use trousseau::TrousseauSimule;

use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Dérivation déterministe de 32 octets, NON cryptographique (SipHash à clé
/// fixe). Les longueurs étant hachées, `[a, b]` et `[ab]` diffèrent.
pub(crate) fn deriver(contexte: &[&[u8]]) -> [u8; 32] {
    let mut sortie = [0u8; 32];
    for (i, bloc) in sortie.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let mut h = DefaultHasher::new();
        i.hash(&mut h);
        contexte.hash(&mut h);
        *bloc = h.finish().to_le_bytes();
    }
    sortie
}

/// Verrouille un mutex en ignorant l'empoisonnement (un test qui panique ne
/// doit pas en faire échouer d'autres en cascade).
pub(crate) fn verrou<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derivation_deterministe_et_separee() {
        assert_eq!(deriver(&[b"a", b"b"]), deriver(&[b"a", b"b"]));
        assert_ne!(deriver(&[b"a", b"b"]), deriver(&[b"ab"]));
        assert_ne!(deriver(&[b"a"]), deriver(&[b"b"]));
    }
}
