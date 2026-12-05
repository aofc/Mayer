//! Cœur cryptographique du coffre de clés de Mayer.
//!
//! Les clés vivent dans le coffre, chiffrées par une DEK (AES-256-GCM-SIV),
//! elle-même enveloppée par une KEK dérivée par HKDF-SHA-512 de **tous** les
//! verrous déclarés : il n'existe aucun chemin qui ouvre avec moins.
//!
//! - [`verrou`] : types de verrous, règle de comptage des compromissions
//!   indépendantes, plancher (cet appareil + un secret + un autre objet
//!   physique, 3 au minimum) et politiques de sous-coffres.
//! - [`source`] : trait [`SourceVerrou`] que la plateforme implémentera.
//! - [`Coffre`] : création, ouverture, chiffrement des entrées, rotation
//!   (ajout et retrait de verrous, renouvellement de la DEK).
//! - [`EnteteCoffre`], [`EntreeChiffree`] : formats sérialisés versionnés.
//!
//! # Sous-coffres
//!
//! Un sous-coffre par groupe (« Maison », « Production »…) est simplement un
//! [`Coffre`] distinct : sa propre DEK, son propre en-tête, son propre
//! [`NomGroupe`] et sa propre [`Politique`] (par exemple 3 verrous pour
//! Maison, 5 pour Production). Les entrées portent l'identifiant de leur
//! coffre et ne se déchiffrent dans aucun autre.
//!
//! Les primitives sont confinées au module privé `primitives` (backend
//! OpenSSL 3.5 LTS lié statiquement, voir `NOTES.md`).

// Dépendance d'épinglage seulement (OpenSSL 3.5 LTS, voir Cargo.toml) :
// cette ligne la déclare utilisée.
use openssl_src as _;

mod coffre;
mod entete;
mod entree;
mod erreur;
mod primitives;
pub mod source;
pub mod verrou;

#[cfg(test)]
mod tests;

pub use coffre::{Coffre, Renouvellement, TAILLE_MAX_ENTREE};
pub use entete::{
    DescripteurVerrou, EnteteCoffre, IdCoffre, MAGIQUE_ENTETE, ParametresArgon2, VERSION_ENTETE,
};
pub use entree::{EntreeChiffree, IdEntree, MAGIQUE_ENTREE, VERSION_ENTREE};
pub use erreur::{ErreurCoffre, ErreurFormat};
pub use source::{DefiVerrou, ErreurSource, MateriauVerrou, Phase, SourceVerrou};
pub use verrou::{
    Compromission, DeclarationVerrou, ErreurPolitique, Exigence, IdSupport, IdVerrou, NomGroupe,
    Politique, TypeVerrou,
};
pub use zeroize::Zeroizing;
