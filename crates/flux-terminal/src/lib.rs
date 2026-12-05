//! # flux-terminal
//!
//! Le conduit entre un moteur SSH (client OpenSSH encadré ou libssh, pas
//! encore choisi) et l'interface, sans dépendance à Tauri ni à un runtime
//! asynchrone.
//!
//! - [`Session`] : ce qu'un moteur doit fournir (écrire, redimensionner,
//!   fermer, recevoir des [`EvenementSession`]) ; [`bouclage`] en donne une
//!   implémentation de test.
//! - [`Conduit`] : **sortie** — chaque octet du serveur passe par
//!   [`filtre_vt::Filtre`], puis est découpé en [`Trame`]s qui ne coupent
//!   jamais un caractère UTF-8 ni une séquence d'échappement, coalescées
//!   par budget de temps et de taille ([`Reglages`]), livrées par une file
//!   **bornée** (contre-pression jusqu'au moteur, jamais de mémoire non
//!   bornée) ; **entrée** — frappes telles quelles, collage protégé
//!   ([`filtre_vt::proteger_collage`], collage entre crochets si le serveur
//!   l'a demandé), redimensionnement dédoublonné et limité en fréquence.
//!
//! ```
//! use std::sync::Arc;
//! use std::time::Duration;
//! use flux_terminal::{Conduit, MessageInterface, Reglages, Session};
//! use flux_terminal::bouclage::{bouclage, ReglagesBouclage};
//! use filtre_vt::Politique;
//!
//! let (session, serveur) = bouclage(ReglagesBouclage::default());
//! let conduit = Conduit::demarrer(Arc::new(session), Politique::standard(), Reglages::default())?;
//! serveur.envoyer(b"\x1b]2;titre\x07bonjour")?;
//! serveur.terminer(Some(0), None);
//! let mut texte = Vec::new();
//! loop {
//!     match conduit.recevoir(Duration::from_secs(5))? {
//!         Some(MessageInterface::Trame(t)) => texte.extend(t.octets),
//!         Some(MessageInterface::Fin(_)) => break,
//!         _ => {}
//!     }
//! }
//! assert_eq!(texte, b"bonjour"); // le titre n'atteint jamais le rendu
//! # Ok::<(), flux_terminal::Erreur>(())
//! ```

#![forbid(unsafe_code)]

pub mod bouclage;
mod coalescence;
mod conduit;
mod erreur;
mod file;
mod frontiere;
mod message;
mod redimensionnement;
mod session;

pub use coalescence::{Coalesceur, Reglages, Trame, max_unite_pour};
pub use conduit::{CollagePrepare, Conduit};
pub use erreur::Erreur;
pub use message::{FinSession, MessageInterface};
pub use redimensionnement::LimiteurRedimensionnement;
pub use session::{EvenementSession, Session, TAILLE_MAX, Taille};
