//! # filtre-vt
//!
//! Filtre de sécurité placé entre le flux reçu d'un serveur SSH et le rendu
//! (xterm.js côté Tauri, ou terminal hôte pour la TUI). Tout octet du serveur
//! passe par [`Filtre::traiter`] avant affichage.
//!
//! **Une fenêtre sur le serveur, pas une porte ouverte** : le serveur affiche
//! du contenu ; il ne configure pas l'application et n'apprend d'elle que le
//! strict nécessaire à l'interaction. Concrètement :
//! - le texte, ses attributs et ses couleurs SGR (16/256/truecolor) sont du
//!   contenu, rendu avec la palette du profil de l'application ;
//! - le serveur ne fixe jamais le nom de la fenêtre ou de l'onglet (OSC 0/1/2
//!   remontés en [`Genre::TitreIgnore`]), ni la palette ou les couleurs de
//!   fond/premier plan (OSC 4, 10…19, 104, 105, 110…119 retirés,
//!   [`Genre::CouleursIgnorees`]) ;
//! - le filtre ne répond jamais lui-même : il décide quelles **requêtes**
//!   atteignent le terminal, et seules celles nécessaires à bash, zsh,
//!   fish 4, vim, neovim et tmux passent, en profil [`Politique::standard`]
//!   (aucune en [`Politique::strict`]) ; voir [`Requete`] et la table dans
//!   [`Politique`] ;
//! - les requêtes transmises sont plafonnées ([`Politique::plafond_requetes`]
//!   par tranche de [`TRANCHE_DEBIT`] octets) et peuvent être suspendues
//!   pendant la saisie d'un mot de passe ([`Filtre::suspendre_requetes`]) ;
//! - l'intégration shell n'atteint jamais le rendu : OSC 7 et OSC 133
//!   remontent en événements structurés ([`Genre::DossierCourant`],
//!   [`Genre::MarqueShell`]).
//!
//! Principes de mise en œuvre :
//! - **liste blanche** : seules les séquences connues et sûres sont
//!   transmises, ré-écrites sous forme canonique ; tout le reste est retiré ;
//! - **jamais de blocage silencieux** : chaque retrait produit un
//!   [`Evenement`] (type, octets tronqués, position) pour l'UI, éventuellement
//!   agrégé par appel ;
//! - **strict par défaut**, assouplissable par [`Politique`] (champ par champ) ;
//! - **flux** : l'état persiste entre appels (séquences coupées) ; les
//!   octets produits ne dépendent pas du découpage en paquets ;
//! - **binaire** : un flux binaire suspend l'affichage
//!   ([`Genre::AffichageSuspendu`]) ;
//! - **collage protégé** côté entrée : [`proteger_collage`].
//!
//! Code 100 % portable, sans dépendance au système d'exploitation.
//!
//! ```
//! use filtre_vt::{Filtre, Politique, Genre, Categorie, Requete};
//!
//! let mut f = Filtre::new(Politique::standard());
//! // Le titre n'est jamais appliqué ; XTVERSION est bloqué même en standard ;
//! // DA1 passe.
//! let s = f.traiter(b"\x1b]2;titre\x07ok\x1b[>q\x1b[c");
//! assert_eq!(s.octets, b"ok\x1b[c");
//! assert!(matches!(&s.evenements[0].genre, Genre::TitreIgnore { texte, .. } if texte == "titre"));
//! assert!(matches!(
//!     &s.evenements[1].genre,
//!     Genre::SequenceBloquee { categorie: Categorie::Requete(Requete::Xtversion), .. }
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
    APERCU_MAX, Categorie, ContexteTexte, Evenement, Genre, Gravite, Marque, Requete, TypeBinaire,
    apercu_echappe,
};
pub use filtre::{CAPACITE_OSC, Filtre, MAX_EVENEMENTS, Sortie, TRANCHE_DEBIT};
pub use nettoyage::{Nettoye, est_controle_bidi, nettoyer, nettoyer_detail};
pub use politique::{ModeHyperliens, Politique};
