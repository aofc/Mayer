//! Trousseau simulé : chaque instance est un « appareil » distinct.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use zeroize::Zeroizing;

use super::verrou;
use crate::{
    CapacitesTrousseau, Erreur, Etiquette, Fournisseur, Materiel, PolitiqueScellement, Scelle,
    Secret32, Trousseau,
};

static PROCHAIN_APPAREIL: AtomicU64 = AtomicU64::new(1);

struct Entree {
    etiquette: Etiquette,
    secret: Zeroizing<[u8; 32]>,
    politique: PolitiqueScellement,
}

struct Etat {
    entrees: HashMap<u64, Entree>,
    prochain: u64,
    application_integre: bool,
    presence_accordee: bool,
    disponible: bool,
}

/// Trousseau simulé. Deux instances sont deux appareils : un scellé de l'une
/// est refusé par l'autre ([`Erreur::AutreAppareil`]).
pub struct TrousseauSimule {
    appareil: u64,
    etat: Mutex<Etat>,
}

impl TrousseauSimule {
    /// Nouvel appareil simulé, application intègre, présence accordée.
    pub fn nouveau() -> Self {
        TrousseauSimule {
            appareil: PROCHAIN_APPAREIL.fetch_add(1, Ordering::Relaxed),
            etat: Mutex::new(Etat {
                entrees: HashMap::new(),
                prochain: 1,
                application_integre: true,
                presence_accordee: true,
                disponible: true,
            }),
        }
    }

    /// Simule une application modifiée (signature invalide) : les scellés
    /// liés à l'intégrité ne se descellent plus.
    pub fn definir_application_integre(&self, integre: bool) {
        verrou(&self.etat).application_integre = integre;
    }

    /// Simule l'acceptation ou le refus de Touch ID / Windows Hello.
    pub fn definir_presence_accordee(&self, accordee: bool) {
        verrou(&self.etat).presence_accordee = accordee;
    }

    /// Simule un trousseau verrouillé ou absent ([`Erreur::Indisponible`]).
    pub fn definir_disponible(&self, disponible: bool) {
        verrou(&self.etat).disponible = disponible;
    }

    /// Nombre de secrets actuellement scellés.
    pub fn nombre_scelles(&self) -> usize {
        verrou(&self.etat).entrees.len()
    }
}

impl Default for TrousseauSimule {
    fn default() -> Self {
        Self::nouveau()
    }
}

impl std::fmt::Debug for TrousseauSimule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrousseauSimule")
            .field("appareil", &self.appareil)
            .finish_non_exhaustive()
    }
}

impl Trousseau for TrousseauSimule {
    fn capacites(&self) -> Result<CapacitesTrousseau, Erreur> {
        Ok(CapacitesTrousseau {
            materiel: Materiel::Simule,
            liaison_integrite: true,
            presence_utilisateur: true,
        })
    }

    fn sceller(
        &self,
        etiquette: &Etiquette,
        secret: &Secret32,
        politique: &PolitiqueScellement,
    ) -> Result<Scelle, Erreur> {
        let mut etat = verrou(&self.etat);
        if !etat.disponible {
            return Err(Erreur::Indisponible("trousseau simulé indisponible".into()));
        }
        let id = etat.prochain;
        etat.prochain += 1;
        etat.entrees.insert(
            id,
            Entree {
                etiquette: etiquette.clone(),
                secret: Zeroizing::new(*secret.exposer()),
                politique: *politique,
            },
        );
        let mut donnees = self.appareil.to_be_bytes().to_vec();
        donnees.extend_from_slice(&id.to_be_bytes());
        Scelle::nouveau(Fournisseur::Simule, etiquette.clone(), donnees)
    }

    fn desceller(&self, scelle: &Scelle) -> Result<Secret32, Erreur> {
        let etat = verrou(&self.etat);
        if !etat.disponible {
            return Err(Erreur::Indisponible("trousseau simulé indisponible".into()));
        }
        if scelle.fournisseur() != Fournisseur::Simule || scelle.donnees().len() != 16 {
            return Err(Erreur::ScelleInvalide);
        }
        let (a, i) = scelle.donnees().split_at(8);
        let lire = |o: &[u8]| {
            let mut t = [0u8; 8];
            t.copy_from_slice(o);
            u64::from_be_bytes(t)
        };
        if lire(a) != self.appareil {
            return Err(Erreur::AutreAppareil);
        }
        let entree = etat.entrees.get(&lire(i)).ok_or(Erreur::ScelleInvalide)?;
        if entree.etiquette != *scelle.etiquette() {
            return Err(Erreur::ScelleInvalide);
        }
        if entree.politique.lier_integrite_application && !etat.application_integre {
            return Err(Erreur::IntegriteApplication);
        }
        if entree.politique.exiger_presence_utilisateur && !etat.presence_accordee {
            return Err(Erreur::Annule);
        }
        Ok(Secret32::depuis_octets(*entree.secret))
    }

    fn oublier(&self, etiquette: &Etiquette) -> Result<(), Erreur> {
        verrou(&self.etat)
            .entrees
            .retain(|_, e| e.etiquette != *etiquette);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(n: &str) -> Etiquette {
        Etiquette::nouvelle(n).unwrap()
    }

    fn s(o: u8) -> Secret32 {
        Secret32::depuis_octets([o; 32])
    }

    #[test]
    fn aller_retour_et_persistance() {
        let t = TrousseauSimule::nouveau();
        let sc = t
            .sceller(&e("coffre"), &s(9), &PolitiqueScellement::default())
            .unwrap();
        // Le scellé survit à une sérialisation.
        let sc = Scelle::depuis_octets(&sc.en_octets()).unwrap();
        assert_eq!(t.desceller(&sc).unwrap().exposer(), &[9; 32]);
    }

    #[test]
    fn autre_appareil_refuse() {
        let a = TrousseauSimule::nouveau();
        let b = TrousseauSimule::nouveau();
        let sc = a
            .sceller(&e("coffre"), &s(1), &PolitiqueScellement::default())
            .unwrap();
        assert!(matches!(b.desceller(&sc), Err(Erreur::AutreAppareil)));
    }

    #[test]
    fn integrite_de_l_application() {
        let t = TrousseauSimule::nouveau();
        let lie = t
            .sceller(&e("lie"), &s(1), &PolitiqueScellement::default())
            .unwrap();
        let libre = t
            .sceller(
                &e("libre"),
                &s(2),
                &PolitiqueScellement {
                    lier_integrite_application: false,
                    exiger_presence_utilisateur: false,
                },
            )
            .unwrap();
        t.definir_application_integre(false);
        assert!(matches!(
            t.desceller(&lie),
            Err(Erreur::IntegriteApplication)
        ));
        assert_eq!(t.desceller(&libre).unwrap().exposer(), &[2; 32]);
        t.definir_application_integre(true);
        assert!(t.desceller(&lie).is_ok());
    }

    #[test]
    fn presence_refusee() {
        let t = TrousseauSimule::nouveau();
        let p = PolitiqueScellement {
            exiger_presence_utilisateur: true,
            ..Default::default()
        };
        let sc = t.sceller(&e("x"), &s(3), &p).unwrap();
        t.definir_presence_accordee(false);
        assert!(matches!(t.desceller(&sc), Err(Erreur::Annule)));
    }

    #[test]
    fn oubli_et_falsifications() {
        let t = TrousseauSimule::nouveau();
        let p = PolitiqueScellement::default();
        let a = t.sceller(&e("a"), &s(1), &p).unwrap();
        let b = t.sceller(&e("b"), &s(2), &p).unwrap();
        // Étiquette substituée : refusé.
        let faux = Scelle::nouveau(Fournisseur::Simule, e("b"), a.donnees().to_vec()).unwrap();
        assert!(matches!(t.desceller(&faux), Err(Erreur::ScelleInvalide)));
        // Fournisseur différent : refusé.
        let faux = Scelle::nouveau(Fournisseur::Tpm2, e("a"), a.donnees().to_vec()).unwrap();
        assert!(matches!(t.desceller(&faux), Err(Erreur::ScelleInvalide)));
        t.oublier(&e("a")).unwrap();
        assert_eq!(t.nombre_scelles(), 1);
        assert!(matches!(t.desceller(&a), Err(Erreur::ScelleInvalide)));
        assert!(t.desceller(&b).is_ok());
    }

    #[test]
    fn indisponible() {
        let t = TrousseauSimule::nouveau();
        t.definir_disponible(false);
        let r = t.sceller(&e("a"), &s(1), &PolitiqueScellement::default());
        assert!(matches!(r, Err(Erreur::Indisponible(_))));
    }
}
