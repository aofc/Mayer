//! # filtre-vt
//!
//! Filtre de sécurité placé entre le flux reçu d'un serveur SSH et le rendu
//! (xterm.js côté Tauri, ou terminal hôte pour la TUI). Tout octet du serveur
//! passe par [`Filtre::traiter`] avant affichage.
//!
//! Principes :
//! - **liste blanche** : seules les séquences connues et sûres sont
//!   transmises, ré-écrites sous forme canonique ; tout le reste est retiré ;
//! - **jamais de blocage silencieux** : chaque retrait produit un
//!   [`Evenement`] (type, octets tronqués, position) pour l'UI ;
//! - **strict par défaut**, assouplissable par [`Politique`] (champ par champ) ;
//! - **flux** : l'état persiste entre appels (séquences coupées) ;
//! - **binaire** : un flux binaire suspend l'affichage
//!   ([`Genre::AffichageSuspendu`]) ;
//! - **collage protégé** côté entrée : [`proteger_collage`].
//!
//! Code 100 % portable, sans dépendance au système d'exploitation.
//!
//! ```
//! use filtre_vt::{Filtre, Politique, Genre, Categorie};
//!
//! let mut f = Filtre::new(Politique::strict());
//! // Rapport de titre : la réponse serait réinjectée dans l'entrée.
//! let s = f.traiter(b"ok\x1b[21t");
//! assert_eq!(s.octets, b"ok");
//! assert!(matches!(
//!     &s.evenements[0].genre,
//!     Genre::SequenceBloquee { categorie: Categorie::RapportTitre, .. }
//! ));
//! ```

#![forbid(unsafe_code)]

mod binaire;
mod collage;
mod csi;
mod evenement;
mod filtre;
mod nettoyage;
mod politique;

pub use collage::{CollageProtege, Signalement, proteger_collage};
pub use csi::{MODES_ANSI, MODES_DEC};
pub use evenement::{
    APERCU_MAX, Categorie, ContexteTexte, Evenement, Genre, Gravite, TypeBinaire, apercu_echappe,
};
pub use filtre::{CAPACITE_OSC, Filtre, MAX_EVENEMENTS, Sortie};
pub use nettoyage::{Nettoye, est_controle_bidi, nettoyer, nettoyer_detail};
pub use politique::{ModeHyperliens, Politique};
