//! Isolation simulée : enregistre les demandes, n'isole rien.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use super::verrou;
use crate::{
    CapacitesIsolation, Erreur, Isolation, Mesure, ProcessusIsole, ProfilIsolation,
    RapportIsolation,
};

/// Lancement enregistré par [`IsolationSimulee`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LancementSimule {
    /// Programme demandé.
    pub programme: PathBuf,
    /// Arguments demandés.
    pub arguments: Vec<OsString>,
    /// Profil demandé.
    pub profil: ProfilIsolation,
}

#[derive(Debug, Default)]
struct Etat {
    profils: Vec<ProfilIsolation>,
    lancements: Vec<LancementSimule>,
    indisponible: bool,
    code_sortie: Option<i32>,
}

/// Isolation simulée. **N'applique aucune restriction.**
#[derive(Debug, Default)]
pub struct IsolationSimulee {
    etat: Mutex<Etat>,
}

impl IsolationSimulee {
    /// Constructeur (code de sortie simulé des processus : 0).
    pub fn nouvelle() -> Self {
        let s = Self::default();
        verrou(&s.etat).code_sortie = Some(0);
        s
    }

    /// Fait échouer les prochaines demandes ([`Erreur::Indisponible`]).
    pub fn definir_indisponible(&self, indisponible: bool) {
        verrou(&self.etat).indisponible = indisponible;
    }

    /// Code de sortie des prochains processus simulés.
    pub fn definir_code_sortie(&self, code: Option<i32>) {
        verrou(&self.etat).code_sortie = code;
    }

    /// Profils appliqués au processus courant, dans l'ordre.
    pub fn profils_appliques(&self) -> Vec<ProfilIsolation> {
        verrou(&self.etat).profils.clone()
    }

    /// Lancements demandés, dans l'ordre.
    pub fn lancements(&self) -> Vec<LancementSimule> {
        verrou(&self.etat).lancements.clone()
    }
}

fn rapport() -> RapportIsolation {
    RapportIsolation {
        mesures: vec![Mesure::Simulee],
    }
}

impl Isolation for IsolationSimulee {
    fn capacites(&self) -> Result<CapacitesIsolation, Erreur> {
        Ok(CapacitesIsolation {
            disponibles: vec![Mesure::Simulee],
        })
    }

    fn restreindre_processus_courant(
        &self,
        profil: &ProfilIsolation,
    ) -> Result<RapportIsolation, Erreur> {
        let mut etat = verrou(&self.etat);
        if etat.indisponible {
            return Err(Erreur::Indisponible(
                "isolation simulée indisponible".into(),
            ));
        }
        etat.profils.push(profil.clone());
        Ok(rapport())
    }

    fn lancer_isole(
        &self,
        programme: &Path,
        arguments: &[OsString],
        profil: &ProfilIsolation,
    ) -> Result<ProcessusIsole, Erreur> {
        let mut etat = verrou(&self.etat);
        if etat.indisponible {
            return Err(Erreur::Indisponible(
                "isolation simulée indisponible".into(),
            ));
        }
        etat.lancements.push(LancementSimule {
            programme: programme.to_owned(),
            arguments: arguments.to_vec(),
            profil: profil.clone(),
        });
        let pid = 10_000 + u32::try_from(etat.lancements.len()).unwrap_or(u32::MAX - 10_000);
        Ok(ProcessusIsole::simule(pid, rapport(), etat.code_sortie))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enregistre_et_simule() {
        let i = IsolationSimulee::nouvelle();
        let p = ProfilIsolation {
            lecture: vec!["/coffre".into()],
            ..Default::default()
        };
        let r = i.restreindre_processus_courant(&p).unwrap();
        assert_eq!(r.mesures, vec![Mesure::Simulee]);
        assert_eq!(i.profils_appliques(), vec![p.clone()]);

        i.definir_code_sortie(Some(3));
        let mut proc = i
            .lancer_isole(Path::new("/bin/coffre"), &["--x".into()], &p)
            .unwrap();
        assert_eq!(proc.attendre().unwrap(), Some(3));
        proc.tuer().unwrap();
        assert_eq!(proc.attendre().unwrap(), None);
        assert_eq!(i.lancements()[0].programme, Path::new("/bin/coffre"));

        i.definir_indisponible(true);
        assert!(i.restreindre_processus_courant(&p).is_err());
    }
}
