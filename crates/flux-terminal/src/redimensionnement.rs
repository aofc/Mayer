//! Redimensionnement dédoublonné et limité en fréquence.
//!
//! Un glissement de bord de fenêtre produit des dizaines de tailles par
//! seconde ; chacune coûte un message `window-change` et un `SIGWINCH` (avec
//! redessin complet) côté serveur. Règles :
//! - une taille égale à la dernière envoyée est ignorée (et annule une
//!   taille différée en attente) ;
//! - au plus un envoi par [`crate::Reglages::intervalle_redimensionnement`] :
//!   une taille arrivée trop tôt est différée, et seule la **dernière**
//!   taille différée part à l'échéance (rien n'est perdu de ce qui compte :
//!   la taille finale arrive toujours).
//!
//! Machine d'état pure (heure fournie), pilotée par le conduit.

use std::time::{Duration, Instant};

use crate::session::Taille;

/// Limiteur de redimensionnement.
#[derive(Debug)]
pub struct LimiteurRedimensionnement {
    intervalle: Duration,
    dernier_envoi: Option<Instant>,
    derniere_taille: Option<Taille>,
    en_attente: Option<Taille>,
}

impl LimiteurRedimensionnement {
    /// Limiteur avec l'intervalle minimal donné.
    pub fn nouveau(intervalle: Duration) -> Self {
        Self {
            intervalle,
            dernier_envoi: None,
            derniere_taille: None,
            en_attente: None,
        }
    }

    fn libre(&self, maintenant: Instant) -> bool {
        self.dernier_envoi
            .is_none_or(|d| maintenant >= d + self.intervalle)
    }

    fn envoyer(&mut self, t: Taille, maintenant: Instant) -> Taille {
        self.derniere_taille = Some(t);
        self.dernier_envoi = Some(maintenant);
        self.en_attente = None;
        t
    }

    /// Nouvelle taille demandée par l'interface. `Some(t)` : à envoyer
    /// maintenant ; `None` : ignorée (doublon) ou différée.
    pub fn proposer(&mut self, t: Taille, maintenant: Instant) -> Option<Taille> {
        if Some(t) == self.derniere_taille {
            self.en_attente = None;
            return None;
        }
        if self.libre(maintenant) {
            Some(self.envoyer(t, maintenant))
        } else {
            self.en_attente = Some(t);
            None
        }
    }

    /// Taille différée arrivée à échéance, à envoyer maintenant.
    pub fn echeance(&mut self, maintenant: Instant) -> Option<Taille> {
        let t = self.en_attente?;
        self.libre(maintenant).then(|| self.envoyer(t, maintenant))
    }

    /// Délai avant la prochaine échéance, s'il y a une taille différée.
    pub fn delai_restant(&self, maintenant: Instant) -> Option<Duration> {
        self.en_attente?;
        Some(match self.dernier_envoi {
            None => Duration::ZERO,
            Some(d) => (d + self.intervalle).saturating_duration_since(maintenant),
        })
    }

    /// L'envoi de `t` a échoué : elle n'est plus considérée comme connue du
    /// serveur (une nouvelle demande identique ne sera pas ignorée).
    pub fn echec(&mut self, t: Taille) {
        if self.derniere_taille == Some(t) {
            self.derniere_taille = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T1: Taille = Taille::nouvelle(80, 24);
    const T2: Taille = Taille::nouvelle(100, 30);
    const T3: Taille = Taille::nouvelle(120, 40);

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn doublons_ignores() {
        let t0 = Instant::now();
        let mut l = LimiteurRedimensionnement::nouveau(ms(50));
        assert_eq!(l.proposer(T1, t0), Some(T1));
        assert_eq!(l.proposer(T1, t0 + ms(100)), None);
        assert_eq!(l.delai_restant(t0), None);
    }

    #[test]
    fn frequence_limitee_derniere_taille_gagne() {
        let t0 = Instant::now();
        let mut l = LimiteurRedimensionnement::nouveau(ms(50));
        assert_eq!(l.proposer(T1, t0), Some(T1));
        assert_eq!(l.proposer(T2, t0 + ms(10)), None);
        assert_eq!(l.proposer(T3, t0 + ms(20)), None);
        assert_eq!(l.delai_restant(t0 + ms(20)), Some(ms(30)));
        assert_eq!(l.echeance(t0 + ms(49)), None);
        assert_eq!(l.echeance(t0 + ms(50)), Some(T3));
        assert_eq!(l.echeance(t0 + ms(200)), None);
        // Après l'intervalle, envoi immédiat.
        assert_eq!(l.proposer(T2, t0 + ms(200)), Some(T2));
    }

    #[test]
    fn retour_a_la_taille_envoyee_annule_l_attente() {
        let t0 = Instant::now();
        let mut l = LimiteurRedimensionnement::nouveau(ms(50));
        l.proposer(T1, t0);
        assert_eq!(l.proposer(T2, t0 + ms(5)), None);
        assert_eq!(l.proposer(T1, t0 + ms(6)), None);
        assert_eq!(l.echeance(t0 + ms(100)), None);
    }

    #[test]
    fn echec_permet_de_reessayer() {
        let t0 = Instant::now();
        let mut l = LimiteurRedimensionnement::nouveau(ms(0));
        assert_eq!(l.proposer(T1, t0), Some(T1));
        l.echec(T1);
        assert_eq!(l.proposer(T1, t0), Some(T1));
    }
}
