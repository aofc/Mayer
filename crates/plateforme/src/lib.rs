//! # plateforme
//!
//! Couche d'abstraction desktop de Mayer (macOS, Windows, Linux).
//!
//! Le cœur ne dépend que des traits définis ici ; chaque OS fournit une
//! implémentation native ([`natif`]) et chaque trait a une implémentation
//! simulée ([`simule`], feature `simulation`) pour les tests.
//!
//! | Trait | Rôle |
//! |---|---|
//! | [`Trousseau`] | sceller un secret de 32 octets lié à l'appareil et à l'intégrité de l'application (verrou F1) |
//! | [`TokenFido2`] | hmac-secret, signature sk-ssh, PIN et toucher |
//! | [`Isolation`] | restreindre ou lancer isolé le processus coffre |
//! | [`TransportIpc`] | IPC locale entre application et coffre |
//! | [`IdentificationAppelant`] | identité du processus pair d'une connexion IPC |
//! | [`ProtectionMemoire`] | verrouillage en RAM, interdiction des vidages |
//! | [`SignatureLocale`] | vérification de signature de code |
//! | [`BacASableBuild`] | exécution d'une commande de construction confinée |
//!
//! Garanties de conception :
//! - les secrets ([`Secret32`], [`Pin`], [`TamponVerrouille`]) sont effacés
//!   à la destruction et leur `Debug` n'affiche jamais le contenu ;
//! - une fonctionnalité native non écrite renvoie
//!   [`Erreur::NonImplemente`], jamais un faux succès ;
//! - `unsafe` est interdit hors des modules d'appels système, où chaque bloc
//!   est justifié par un commentaire `SÉCURITÉ :`.

mod appelant;
mod bac_a_sable;
mod erreur;
mod fido2;
mod ipc;
mod isolation;
mod memoire;
pub mod natif;
mod secret;
mod signature;
mod trousseau;

#[cfg(any(test, feature = "simulation"))]
pub mod simule;

use std::sync::Arc;

pub use appelant::{Appelant, IdentificationAppelant};
pub use bac_a_sable::{BacASableBuild, CommandeBac, ResultatBac};
pub use erreur::Erreur;
pub use fido2::{
    Algorithme, Application, DRAPEAU_PRESENCE, DRAPEAU_VERIFICATION, DemandeCreation, IdToken,
    Identifiant, InfoToken, SignatureSk, TokenFido2, Verification,
};
pub use ipc::{Connexion, Ecouteur, NomPoint, TransportIpc};
pub use isolation::{
    CapacitesIsolation, Isolation, Mesure, ProcessusIsole, ProfilIsolation, RapportIsolation,
};
pub use memoire::{MesuresVidage, ProtectionMemoire, TamponVerrouille};
pub use secret::{Pin, Secret32, TAILLE_SECRET};
pub use signature::{EtatSignature, ExigenceSignature, SignatureLocale};
pub use trousseau::{
    CapacitesTrousseau, Etiquette, Fournisseur, Materiel, PolitiqueScellement, Scelle, Trousseau,
};

/// Ensemble des services de plateforme, injecté dans le cœur.
///
/// Les champs sont des `Arc<dyn …>` : un test peut garder une référence à
/// une simulation pour la piloter tout en la passant au code testé.
#[derive(Clone)]
pub struct Plateforme {
    /// Trousseau de l'appareil.
    pub trousseau: Arc<dyn Trousseau>,
    /// Tokens FIDO2.
    pub fido2: Arc<dyn TokenFido2>,
    /// Isolation du coffre.
    pub isolation: Arc<dyn Isolation>,
    /// Transport IPC.
    pub ipc: Arc<dyn TransportIpc>,
    /// Identité de l'appelant.
    pub appelant: Arc<dyn IdentificationAppelant>,
    /// Protection mémoire.
    pub memoire: Arc<dyn ProtectionMemoire>,
    /// Signature locale.
    pub signature: Arc<dyn SignatureLocale>,
    /// Bac à sable de construction.
    pub bac_a_sable: Arc<dyn BacASableBuild>,
}

impl Plateforme {
    /// Implémentations natives de l'OS courant. Les services non encore
    /// écrits sont présents mais renvoient [`Erreur::NonImplemente`].
    pub fn native() -> Result<Self, Erreur> {
        Ok(Plateforme {
            trousseau: Arc::new(natif::TrousseauNatif::nouveau()),
            fido2: Arc::new(natif::TokenFido2Natif::nouveau()),
            isolation: Arc::new(natif::IsolationNative::nouveau()),
            ipc: Arc::new(natif::TransportIpcNatif::nouveau()),
            appelant: Arc::new(natif::IdentificationNative::nouvelle()),
            memoire: Arc::new(natif::ProtectionMemoireNative::nouvelle()?),
            signature: Arc::new(natif::SignatureLocaleNative::nouveau()),
            bac_a_sable: Arc::new(natif::BacASableNatif::nouveau()),
        })
    }

    /// Implémentations simulées, avec leurs réglages par défaut. Pour piloter
    /// une simulation, construire la structure champ par champ, par exemple
    /// `Plateforme { trousseau: mon_arc.clone(), ..Plateforme::simulee() }`.
    #[cfg(any(test, feature = "simulation"))]
    pub fn simulee() -> Self {
        Plateforme {
            trousseau: Arc::new(simule::TrousseauSimule::nouveau()),
            fido2: Arc::new(simule::TokenFido2Simule::nouveau()),
            isolation: Arc::new(simule::IsolationSimulee::nouvelle()),
            ipc: Arc::new(simule::TransportIpcSimule::nouveau()),
            appelant: Arc::new(simule::IdentificationSimulee::nouvelle()),
            memoire: Arc::new(simule::ProtectionMemoireSimulee::nouvelle()),
            signature: Arc::new(simule::SignatureLocaleSimulee::nouvelle()),
            bac_a_sable: Arc::new(simule::BacASableSimule::nouveau()),
        }
    }
}

impl std::fmt::Debug for Plateforme {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Plateforme").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plateforme_simulee_pilotable() {
        let t = Arc::new(simule::TrousseauSimule::nouveau());
        let p = Plateforme {
            trousseau: t.clone(),
            ..Plateforme::simulee()
        };
        let e = Etiquette::nouvelle("coffre").unwrap();
        let s = Secret32::depuis_octets([4; 32]);
        let sc = p
            .trousseau
            .sceller(&e, &s, &PolitiqueScellement::default())
            .unwrap();
        t.definir_application_integre(false);
        assert!(matches!(
            p.trousseau.desceller(&sc),
            Err(Erreur::IntegriteApplication)
        ));
    }

    #[test]
    fn plateforme_native_construite() {
        let p = Plateforme::native();
        // Unix et Windows : la protection mémoire est réelle.
        if cfg!(any(unix, windows)) {
            let p = p.unwrap();
            assert!(p.memoire.taille_page().is_power_of_two());
            assert!(p.trousseau.capacites().unwrap_err().est_non_implemente());
        }
    }

    /// Les traits sont utilisables en objets et partageables entre fils.
    #[test]
    fn traits_objets_send_sync() {
        fn verifier<T: Send + Sync + ?Sized>() {}
        verifier::<dyn Trousseau>();
        verifier::<dyn TokenFido2>();
        verifier::<dyn Isolation>();
        verifier::<dyn TransportIpc>();
        verifier::<dyn IdentificationAppelant>();
        verifier::<dyn ProtectionMemoire>();
        verifier::<dyn SignatureLocale>();
        verifier::<dyn BacASableBuild>();
        verifier::<Plateforme>();
    }
}
