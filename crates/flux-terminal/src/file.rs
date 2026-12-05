//! File bornée entre le fil de pompage (producteur) et l'interface
//! (consommateur) : c'est elle qui porte la **contre-pression**.
//!
//! Bornes : [`crate::Reglages::capacite_file_messages`] messages et
//! [`crate::Reglages::capacite_file_octets`] octets (poids estimé). Un
//! message plus lourd que la capacité n'est admis que dans une file vide :
//! la file contient donc au plus `capacite + un message`. Quand elle est
//! pleine, [`File::pousser`] **attend** : le fil de pompage cesse alors
//! d'appeler [`crate::Session::recevoir`], et le moteur cesse de lire le
//! réseau (voir le contrat de [`crate::Session`]).

use std::collections::VecDeque;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::erreur::Erreur;
use crate::message::MessageInterface;

#[derive(Debug)]
struct Etat {
    messages: VecDeque<MessageInterface>,
    poids: usize,
    max_messages: usize,
    max_poids: usize,
    /// Le producteur ne poussera plus rien (fin de flux).
    production_terminee: bool,
    /// Le consommateur est parti : plus personne ne lira.
    consommateur_parti: bool,
}

/// File bornée de messages vers l'interface.
#[derive(Debug)]
pub(crate) struct File {
    etat: Mutex<Etat>,
    /// Signalée quand de la place se libère (ou que le consommateur part).
    place: Condvar,
    /// Signalée quand un message arrive (ou que la production se termine).
    dispo: Condvar,
}

/// Verrouille en ignorant l'empoisonnement : chaque section critique laisse
/// l'état cohérent (aucune n'appelle de code pouvant paniquer au milieu
/// d'une mise à jour), et un fil paniqué ne doit pas bloquer l'autre.
pub(crate) fn verrouiller<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl File {
    pub(crate) fn nouvelle(max_messages: usize, max_poids: usize) -> Self {
        Self {
            etat: Mutex::new(Etat {
                messages: VecDeque::new(),
                poids: 0,
                max_messages: max_messages.max(1),
                max_poids: max_poids.max(1),
                production_terminee: false,
                consommateur_parti: false,
            }),
            place: Condvar::new(),
            dispo: Condvar::new(),
        }
    }

    /// Ajoute un message, en attendant qu'il y ait de la place.
    /// `Err(Fermee)` si le consommateur est parti (le message est perdu :
    /// personne ne l'aurait lu).
    pub(crate) fn pousser(&self, m: MessageInterface) -> Result<(), Erreur> {
        let poids = m.poids();
        let mut e = verrouiller(&self.etat);
        loop {
            if e.consommateur_parti {
                return Err(Erreur::Fermee);
            }
            let admis = e.messages.is_empty()
                || (e.messages.len() < e.max_messages && e.poids + poids <= e.max_poids);
            if admis {
                break;
            }
            e = self.place.wait(e).unwrap_or_else(PoisonError::into_inner);
        }
        e.poids += poids;
        e.messages.push_back(m);
        drop(e);
        self.dispo.notify_one();
        Ok(())
    }

    /// Retire le prochain message, en attendant au plus `delai`.
    /// `Ok(None)` : délai écoulé. `Err(Fermee)` : production terminée et
    /// file vide (plus rien ne viendra).
    pub(crate) fn recevoir(&self, delai: Duration) -> Result<Option<MessageInterface>, Erreur> {
        let echeance = Instant::now().checked_add(delai);
        let mut e = verrouiller(&self.etat);
        loop {
            if let Some(m) = e.messages.pop_front() {
                e.poids -= m.poids();
                drop(e);
                self.place.notify_one();
                return Ok(Some(m));
            }
            if e.production_terminee {
                return Err(Erreur::Fermee);
            }
            let reste = match echeance {
                Some(t) => t.saturating_duration_since(Instant::now()),
                None => Duration::from_secs(3600),
            };
            if reste.is_zero() {
                return Ok(None);
            }
            e = self
                .dispo
                .wait_timeout(e, reste)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Poids des messages en attente.
    pub(crate) fn poids(&self) -> usize {
        verrouiller(&self.etat).poids
    }

    /// Nombre de messages en attente.
    pub(crate) fn longueur(&self) -> usize {
        verrouiller(&self.etat).messages.len()
    }

    /// Le producteur a fini (après son dernier message).
    pub(crate) fn terminer_production(&self) {
        verrouiller(&self.etat).production_terminee = true;
        self.dispo.notify_all();
    }

    /// Le consommateur s'en va : les messages en attente sont libérés et
    /// tout producteur bloqué est réveillé.
    pub(crate) fn partir(&self) {
        let mut e = verrouiller(&self.etat);
        e.consommateur_parti = true;
        e.messages.clear();
        e.poids = 0;
        drop(e);
        self.place.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::thread;

    use super::*;
    use crate::coalescence::Trame;

    fn trame(n: usize) -> MessageInterface {
        MessageInterface::Trame(Trame {
            octets: vec![b'x'; n],
            ..Trame::default()
        })
    }

    #[test]
    fn bornee_en_messages_et_en_octets() {
        let f = Arc::new(File::nouvelle(2, 100));
        f.pousser(trame(10)).unwrap();
        f.pousser(trame(10)).unwrap();
        // Pleine en messages : le producteur attend.
        let f2 = f.clone();
        let p = thread::spawn(move || f2.pousser(trame(10)));
        thread::sleep(Duration::from_millis(50));
        assert!(!p.is_finished());
        assert_eq!(f.longueur(), 2);
        f.recevoir(Duration::ZERO).unwrap().unwrap();
        p.join().unwrap().unwrap();
        assert_eq!(f.longueur(), 2);
        assert_eq!(f.poids(), 20);
    }

    #[test]
    fn message_lourd_admis_seulement_file_vide() {
        let f = Arc::new(File::nouvelle(8, 100));
        f.pousser(trame(500)).unwrap();
        let f2 = f.clone();
        let p = thread::spawn(move || f2.pousser(trame(1)));
        thread::sleep(Duration::from_millis(50));
        assert!(!p.is_finished(), "500 + 1 > 100 : doit attendre");
        f.recevoir(Duration::ZERO).unwrap().unwrap();
        p.join().unwrap().unwrap();
    }

    #[test]
    fn fermetures() {
        let f = Arc::new(File::nouvelle(1, 100));
        assert_eq!(f.recevoir(Duration::from_millis(1)), Ok(None));
        f.pousser(trame(1)).unwrap();
        f.terminer_production();
        // Ce qui reste est livré, puis la fin.
        assert!(f.recevoir(Duration::ZERO).unwrap().is_some());
        assert_eq!(f.recevoir(Duration::ZERO), Err(Erreur::Fermee));

        let f = Arc::new(File::nouvelle(1, 100));
        f.pousser(trame(1)).unwrap();
        let f2 = f.clone();
        let p = thread::spawn(move || f2.pousser(trame(1)));
        thread::sleep(Duration::from_millis(20));
        f.partir();
        assert_eq!(p.join().unwrap(), Err(Erreur::Fermee));
        assert_eq!(f.poids(), 0);
    }
}
