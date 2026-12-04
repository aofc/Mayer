//! IPC simulée en mémoire : registre de points, flux bidirectionnels
//! bloquants, identité du pair déclarée par le test.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex};

use super::verrou;
use crate::{Appelant, Connexion, Ecouteur, Erreur, EtatSignature, NomPoint, TransportIpc};

#[derive(Default)]
struct Tube {
    etat: Mutex<EtatTube>,
    signal: Condvar,
}

#[derive(Default)]
struct EtatTube {
    donnees: VecDeque<u8>,
    /// Une des extrémités a disparu.
    ferme: bool,
}

impl Tube {
    fn fermer(&self) {
        verrou(&self.etat).ferme = true;
        self.signal.notify_all();
    }
}

/// Extrémité d'une connexion simulée.
pub(crate) struct FluxSimule {
    lecture: Arc<Tube>,
    ecriture: Arc<Tube>,
    /// Identité du processus à l'autre bout.
    pub(crate) pair: Appelant,
}

impl FluxSimule {
    fn paire(client: Appelant, serveur: Appelant) -> (FluxSimule, FluxSimule) {
        let vers_serveur = Arc::new(Tube::default());
        let vers_client = Arc::new(Tube::default());
        (
            FluxSimule {
                lecture: vers_client.clone(),
                ecriture: vers_serveur.clone(),
                pair: serveur,
            },
            FluxSimule {
                lecture: vers_serveur,
                ecriture: vers_client,
                pair: client,
            },
        )
    }

    pub(crate) fn read(&mut self, tampon: &mut [u8]) -> io::Result<usize> {
        if tampon.is_empty() {
            return Ok(0);
        }
        let mut etat = verrou(&self.lecture.etat);
        while etat.donnees.is_empty() && !etat.ferme {
            etat = self
                .lecture
                .signal
                .wait(etat)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        let n = tampon.len().min(etat.donnees.len());
        for (dst, src) in tampon.iter_mut().zip(etat.donnees.drain(..n)) {
            *dst = src;
        }
        Ok(n)
    }

    pub(crate) fn write(&mut self, octets: &[u8]) -> io::Result<usize> {
        let mut etat = verrou(&self.ecriture.etat);
        if etat.ferme {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        etat.donnees.extend(octets);
        self.ecriture.signal.notify_all();
        Ok(octets.len())
    }
}

impl Drop for FluxSimule {
    fn drop(&mut self) {
        // Le pair lit EOF après avoir vidé le tube, et ses écritures échouent.
        self.ecriture.fermer();
        self.lecture.fermer();
    }
}

type Registre = Arc<Mutex<HashMap<String, (Sender<Connexion>, Appelant)>>>;

/// Transport IPC simulé. Les clones partagent le même registre : donner un
/// clone au « serveur » et un autre au « client ».
#[derive(Clone)]
pub struct TransportIpcSimule {
    registre: Registre,
    identite_locale: Arc<Mutex<Appelant>>,
}

impl TransportIpcSimule {
    /// Identité par défaut : PID 4242, UID/GID 1000, signature valide
    /// « simulation ».
    pub fn nouveau() -> Self {
        TransportIpcSimule {
            registre: Arc::default(),
            identite_locale: Arc::new(Mutex::new(Appelant {
                pid: Some(4242),
                uid: Some(1000),
                gid: Some(1000),
                executable: None,
                signature: EtatSignature::Valide {
                    signataire: "simulation".into(),
                },
            })),
        }
    }

    /// Identité présentée par les prochains `ecouter` et `connecter` de
    /// toutes les instances clonées.
    pub fn definir_identite(&self, identite: Appelant) {
        *verrou(&self.identite_locale) = identite;
    }

    /// Se connecte en se présentant avec une identité donnée (pour simuler
    /// un appelant hostile ou non signé).
    pub fn connecter_en_tant_que(
        &self,
        nom: &NomPoint,
        identite: Appelant,
    ) -> Result<Connexion, Erreur> {
        let registre = verrou(&self.registre);
        let (envoi, serveur) = registre
            .get(nom.comme_str())
            .ok_or_else(|| Erreur::PointIpcIntrouvable(nom.comme_str().into()))?;
        let (client, cote_serveur) = FluxSimule::paire(identite, serveur.clone());
        envoi
            .send(Connexion::simulee(cote_serveur))
            .map_err(|_| Erreur::PointIpcIntrouvable(nom.comme_str().into()))?;
        Ok(Connexion::simulee(client))
    }
}

impl Default for TransportIpcSimule {
    fn default() -> Self {
        Self::nouveau()
    }
}

impl std::fmt::Debug for TransportIpcSimule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransportIpcSimule").finish_non_exhaustive()
    }
}

struct EcouteurSimule {
    nom: String,
    reception: Receiver<Connexion>,
    registre: Registre,
}

impl Ecouteur for EcouteurSimule {
    fn accepter(&mut self) -> Result<Connexion, Erreur> {
        self.reception
            .recv()
            .map_err(|_| Erreur::Indisponible("écouteur simulé fermé".into()))
    }
}

impl Drop for EcouteurSimule {
    fn drop(&mut self) {
        verrou(&self.registre).remove(&self.nom);
    }
}

impl TransportIpc for TransportIpcSimule {
    fn ecouter(&self, nom: &NomPoint) -> Result<Box<dyn Ecouteur>, Erreur> {
        let mut registre = verrou(&self.registre);
        if registre.contains_key(nom.comme_str()) {
            return Err(Erreur::Indisponible(format!(
                "point IPC déjà en écoute : {}",
                nom.comme_str()
            )));
        }
        let (envoi, reception) = mpsc::channel();
        let identite = verrou(&self.identite_locale).clone();
        registre.insert(nom.comme_str().into(), (envoi, identite));
        Ok(Box::new(EcouteurSimule {
            nom: nom.comme_str().into(),
            reception,
            registre: self.registre.clone(),
        }))
    }

    fn connecter(&self, nom: &NomPoint) -> Result<Connexion, Erreur> {
        let identite = verrou(&self.identite_locale).clone();
        self.connecter_en_tant_que(nom, identite)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::thread;

    use super::*;
    use crate::IdentificationAppelant;
    use crate::simule::IdentificationSimulee;

    fn nom() -> NomPoint {
        NomPoint::nouveau("coffre").unwrap()
    }

    #[test]
    fn echo_entre_fils_et_identites() {
        let serveur = TransportIpcSimule::nouveau();
        let client = serveur.clone();
        let mut ecouteur = serveur.ecouter(&nom()).unwrap();
        let fil = thread::spawn(move || {
            let mut c = ecouteur.accepter().unwrap();
            let qui = IdentificationSimulee::nouvelle().identifier(&c).unwrap();
            let mut t = [0u8; 5];
            c.read_exact(&mut t).unwrap();
            c.write_all(&t).unwrap();
            qui
        });
        let hostile = Appelant {
            pid: Some(666),
            uid: Some(1000),
            gid: Some(1000),
            executable: None,
            signature: EtatSignature::NonSignee,
        };
        let mut c = client
            .connecter_en_tant_que(&nom(), hostile.clone())
            .unwrap();
        c.write_all(b"salut").unwrap();
        let mut t = [0u8; 5];
        c.read_exact(&mut t).unwrap();
        assert_eq!(&t, b"salut");
        assert_eq!(fil.join().unwrap(), hostile);
        // Côté client, le pair est le serveur (identité par défaut).
        let s = IdentificationSimulee::nouvelle().identifier(&c).unwrap();
        assert_eq!(s.pid, Some(4242));
    }

    #[test]
    fn fin_de_flux_et_tube_casse() {
        let t = TransportIpcSimule::nouveau();
        let mut e = t.ecouter(&nom()).unwrap();
        let mut c = t.connecter(&nom()).unwrap();
        let mut s = e.accepter().unwrap();
        c.write_all(b"ab").unwrap();
        drop(c);
        let mut tout = Vec::new();
        s.read_to_end(&mut tout).unwrap();
        assert_eq!(tout, b"ab");
        assert_eq!(s.write(b"x").unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn point_absent_occupe_puis_libere() {
        let t = TransportIpcSimule::nouveau();
        assert!(matches!(
            t.connecter(&nom()),
            Err(Erreur::PointIpcIntrouvable(_))
        ));
        let e = t.ecouter(&nom()).unwrap();
        assert!(matches!(t.ecouter(&nom()), Err(Erreur::Indisponible(_))));
        drop(e);
        assert!(t.ecouter(&nom()).is_ok());
    }
}
