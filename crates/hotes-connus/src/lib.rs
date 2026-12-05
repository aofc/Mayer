//! # hotes-connus
//!
//! Lecture, écriture et décision de confiance sur le format OpenSSH
//! `known_hosts`, indépendamment du moteur SSH.
//!
//! - Noms en clair, motifs (`*`, `?`, négation `!`), `[hôte]:port`, noms
//!   hachés `|1|sel|hmac` (HMAC-SHA1 : imposé par le format, SHA-1 n'y sert
//!   qu'à anonymiser les noms, jamais à authentifier), marqueurs
//!   `@cert-authority` et `@revoked`.
//! - Commentaires, lignes vides et lignes invalides conservés octet pour
//!   octet ([`HotesConnus::octets`]) ; écriture atomique
//!   ([`HotesConnus::enregistrer`]).
//! - [`Decision`] pour (hôte, port, clé ou certificat présentés) : connue,
//!   inconnue, changée, révoquée (l'emporte toujours), signée par une
//!   autorité connue, ou certificat refusé.
//! - Clés au format fil SSH ([`ClePublique`]) : ed25519, ecdsa-sha2-nistp*,
//!   ssh-rsa, sk-*, certificats `*-cert-v01@openssh.com`. Analyse suffisante
//!   pour l'empreinte et la comparaison : **aucune signature n'est
//!   vérifiée**, en particulier pas celle d'un certificat par son autorité.
//! - Empreintes `SHA256:…` ([`Empreinte`]) et art visuel identiques à
//!   `ssh-keygen -lv`.
//!
//! Crypto : OpenSSL 3.5 LTS seulement, confiné au module `primitives`.
//!
//! ```
//! use hotes_connus::{ClePublique, Decision, Hote, HotesConnus, OptionsAjout};
//!
//! let cle = ClePublique::depuis_texte_openssh(
//!     "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINpiUbz9Efuk41tG1+48kf5Zgn/mRrVXiZd3nL09Md4r",
//! )?;
//! let hote = Hote::nouveau("serveur.exemple.org", 2222)?;
//! let mut f = HotesConnus::analyser(b"# mes hotes\n")?;
//! assert!(matches!(f.decider(&hote, &cle, 0), Decision::Inconnue { .. }));
//! f.ajouter(&hote, &cle, &OptionsAjout::default())?;
//! assert_eq!(f.decider(&hote, &cle, 0), Decision::Connue);
//! assert_eq!(
//!     cle.empreinte().to_string(),
//!     "SHA256:8paA533BAa3v83lNqY2UPRHohk5wFBtcPTnc4GvTYeo"
//! );
//! # Ok::<(), hotes_connus::Erreur>(())
//! ```

// Dépendance d'épinglage seulement (OpenSSL 3.5 LTS, voir Cargo.toml) :
// cette ligne la déclare utilisée.
use openssl_src as _;

mod base64;
mod cle;
mod decision;
mod empreinte;
mod erreur;
mod fichier;
mod fil;
mod hote;
mod ligne;
mod primitives;

pub use cle::{
    Algorithme, Certificat, ClePublique, OptionCertificat, TAILLE_MAX_CLE, TypeCertificat,
};
pub use decision::{Decision, RaisonRefus, decider};
pub use empreinte::Empreinte;
pub use erreur::{Erreur, ErreurCle, ErreurLigne};
pub use fichier::{HotesConnus, OptionsAjout, TAILLE_MAX_FICHIER};
pub use hote::{Hote, PORT_SSH};
pub use ligne::{Contenu, Entree, HacheOpaque, LONGUEUR_MAX_LIGNE, Ligne, Marqueur, Noms};
