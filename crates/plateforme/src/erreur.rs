//! Type d'erreur commun à tous les traits de la crate.

use std::io;

/// Erreur renvoyée par toute opération de plateforme.
///
/// Les variantes sont volontairement précises : le cœur doit pouvoir
/// distinguer « pas encore écrit » ([`Erreur::NonImplemente`]), « refusé par
/// l'utilisateur » ([`Erreur::Annule`]) ou « intégrité compromise »
/// ([`Erreur::IntegriteApplication`]) sans analyser de message.
///
/// Aucune variante ne transporte de secret : l'affichage (`Display`, `Debug`)
/// d'une erreur est toujours sûr à journaliser.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Erreur {
    /// Fonctionnalité pas encore implémentée sur ce système. Jamais un faux
    /// succès : l'appelant doit traiter ce cas comme une indisponibilité.
    #[error("non implémenté sur {os} : {fonctionnalite} (prévu : {piste})")]
    NonImplemente {
        /// Opération demandée, par exemple `Trousseau::sceller`.
        fonctionnalite: &'static str,
        /// Système d'exploitation courant (`std::env::consts::OS`).
        os: &'static str,
        /// Mécanisme natif prévu pour cette opération sur cet OS.
        piste: &'static str,
    },

    /// Ressource ou service système absent ou inutilisable (pas de TPM,
    /// trousseau verrouillé, démon absent…).
    #[error("ressource indisponible : {0}")]
    Indisponible(String),

    /// Échec d'un appel système, avec l'erreur d'origine.
    #[error("échec de l'appel système {operation}")]
    Systeme {
        /// Nom de l'appel système ou de la fonction native.
        operation: &'static str,
        /// Erreur d'origine (errno, GetLastError…).
        #[source]
        source: io::Error,
    },

    /// Paramètre ou donnée refusé par validation.
    #[error("donnée invalide : {0}")]
    DonneesInvalides(String),

    /// Scellé illisible, corrompu ou dont la clé a été oubliée.
    #[error("scellé invalide, corrompu ou révoqué")]
    ScelleInvalide,

    /// Scellé produit sur un autre appareil : il ne peut pas être descellé ici.
    #[error("scellé produit par un autre appareil")]
    AutreAppareil,

    /// L'intégrité (signature) de l'application ne correspond pas à celle
    /// exigée au scellement : descellement refusé.
    #[error("intégrité de l'application non vérifiée : descellement refusé")]
    IntegriteApplication,

    /// Aucun token FIDO2 correspondant n'est branché.
    #[error("token FIDO2 absent")]
    TokenAbsent,

    /// L'identifiant FIDO2 n'est pas connu du token.
    #[error("identifiant FIDO2 inconnu de ce token")]
    IdentifiantInconnu,

    /// Le token ne prend pas en charge l'extension demandée.
    #[error("extension FIDO2 non prise en charge : {0}")]
    ExtensionNonPriseEnCharge(&'static str),

    /// Un PIN est exigé et n'a pas été fourni.
    #[error("PIN requis")]
    PinRequis,

    /// Un PIN a été fourni alors que le token n'en a pas.
    #[error("aucun PIN configuré sur ce token")]
    PinNonConfigure,

    /// PIN incorrect.
    #[error("PIN incorrect{}", essais_restants.map(|n| format!(" ({n} essai(s) restant(s))")).unwrap_or_default())]
    PinIncorrect {
        /// Nombre d'essais restants, si le token l'indique.
        essais_restants: Option<u8>,
    },

    /// PIN bloqué : le token doit être réinitialisé.
    #[error("PIN bloqué")]
    PinBloque,

    /// L'utilisateur n'a pas touché le token à temps.
    #[error("présence de l'utilisateur non obtenue avant expiration")]
    ToucherExpire,

    /// Opération refusée ou annulée par l'utilisateur.
    #[error("opération annulée ou refusée par l'utilisateur")]
    Annule,

    /// Impossible d'établir l'identité du processus pair.
    #[error("appelant non identifiable : {0}")]
    AppelantNonIdentifiable(String),

    /// Aucun point IPC n'écoute sous ce nom.
    #[error("point IPC introuvable : {0}")]
    PointIpcIntrouvable(String),

    /// Erreur d'entrée-sortie (IPC, processus…).
    #[error("entrée-sortie")]
    Io(#[from] io::Error),
}

impl Erreur {
    /// Construit [`Erreur::NonImplemente`] pour l'OS courant.
    pub fn non_implemente(fonctionnalite: &'static str, piste: &'static str) -> Self {
        Erreur::NonImplemente {
            fonctionnalite,
            os: std::env::consts::OS,
            piste,
        }
    }

    /// Construit [`Erreur::Systeme`] à partir de la dernière erreur de l'OS
    /// (`errno` ou `GetLastError`). À appeler immédiatement après l'échec.
    pub fn systeme(operation: &'static str) -> Self {
        Erreur::Systeme {
            operation,
            source: io::Error::last_os_error(),
        }
    }

    /// Vrai si l'erreur signale une fonctionnalité non implémentée.
    pub fn est_non_implemente(&self) -> bool {
        matches!(self, Erreur::NonImplemente { .. })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn affichage_pin_incorrect() {
        let e = Erreur::PinIncorrect {
            essais_restants: Some(3),
        };
        assert_eq!(e.to_string(), "PIN incorrect (3 essai(s) restant(s))");
        let e = Erreur::PinIncorrect {
            essais_restants: None,
        };
        assert_eq!(e.to_string(), "PIN incorrect");
    }

    #[test]
    fn non_implemente_porte_l_os_courant() {
        let e = Erreur::non_implemente("X::y", "mécanisme");
        assert!(e.est_non_implemente());
        assert!(e.to_string().contains(std::env::consts::OS));
    }
}
