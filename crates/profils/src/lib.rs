//! # profils
//!
//! Profils de connexion de Mayer, indépendants du moteur SSH.
//!
//! - [`Profil`] : hôte, port, utilisateur, chaîne de sauts ([`Saut`] : un
//!   autre profil ou une adresse), identité (**référence** [`RefIdentite`]
//!   vers une entrée du coffre, jamais une clé ni un chemin de clé),
//!   [`Options`] d'une liste blanche typée, dossier et étiquettes.
//! - [`Carnet`] : ensemble toujours valide (noms uniques, références
//!   présentes, aucune boucle, chaînes bornées à [`MAX_SAUTS`]).
//! - Format : JSON versionné et strict ([`Carnet::vers_json`],
//!   [`Carnet::depuis_json`]), tout champ inconnu refusé.
//! - [`import`] : lecture **seule** d'un `ssh_config` OpenSSH. Rien n'y est
//!   exécuté, aucun `Include` n'est suivi ; seuls les mots-clés de la liste
//!   blanche sont importés, et tout le reste est rapporté ([`Constat`]).
//!
//! Cette crate ne produit pas de `ssh_config` : c'est le rôle du moteur, qui
//! impose en plus ses options de sécurité.
//!
//! ```
//! use profils::{Carnet, Hote, NomProfil, Profil, Saut};
//!
//! let rebond = Profil::new(NomProfil::new("rebond")?, Hote::new("rebond.exemple.org")?);
//! let mut cible = Profil::new(NomProfil::new("web")?, Hote::new("10.0.0.8")?);
//! cible.sauts.push(Saut::Profil(NomProfil::new("rebond")?));
//! let carnet = Carnet::depuis_profils(vec![rebond, cible])?;
//! assert_eq!(carnet.chaine_effective("web")?.len(), 1);
//! let relu = Carnet::depuis_json(&carnet.vers_json()?)?;
//! assert_eq!(relu, carnet);
//! # Ok::<(), profils::ErreurProfils>(())
//! ```

mod carnet;
mod erreur;
mod format;
mod hote;
pub mod import;
mod noms;
mod options;
mod profil;

pub use carnet::{Carnet, Etape, MAX_PROFILS, MAX_SAUTS};
pub use erreur::ErreurProfils;
pub use format::{FORMAT, TAILLE_MAX_DOCUMENT, VERSION_FORMAT};
pub use hote::{Hote, Port};
pub use import::{Constat, Import, Nature};
pub use noms::{
    CheminDossier, Etiquette, IdEntreeCoffre, Libelle, NomDossier, NomGroupeCoffre, NomProfil,
    PROFONDEUR_MAX_DOSSIER, RefIdentite, Utilisateur,
};
pub use options::{
    AlgoCleHote, AlgoClePublique, AlgoKex, Algorithmes, Bouclage, Chiffrement, DelaiConnexion,
    Destination, Ecoute, Keepalive, ListeAlgos, MAX_REDIRECTIONS, Mac, Options, Redirection,
};
pub use profil::{AdresseSaut, MAX_ETIQUETTES, Profil, Saut};
