//! Bac à sable de construction simulé : enregistre les commandes, n'exécute
//! rien.

use std::sync::Mutex;

use super::verrou;
use crate::{BacASableBuild, CommandeBac, Erreur, ResultatBac};

#[derive(Debug, Default)]
struct Etat {
    commandes: Vec<CommandeBac>,
    resultat: ResultatBac,
    indisponible: bool,
}

/// Bac à sable simulé. **N'exécute aucune commande.**
#[derive(Debug, Default)]
pub struct BacASableSimule {
    etat: Mutex<Etat>,
}

impl BacASableSimule {
    /// Résultat par défaut : code 0, sorties vides.
    pub fn nouveau() -> Self {
        let s = Self::default();
        verrou(&s.etat).resultat.code = Some(0);
        s
    }

    /// Résultat renvoyé par les prochaines exécutions.
    pub fn definir_resultat(&self, resultat: ResultatBac) {
        verrou(&self.etat).resultat = resultat;
    }

    /// Simule l'absence de l'outil (bubblewrap non installé…).
    pub fn definir_indisponible(&self, indisponible: bool) {
        verrou(&self.etat).indisponible = indisponible;
    }

    /// Commandes reçues, dans l'ordre.
    pub fn commandes(&self) -> Vec<CommandeBac> {
        verrou(&self.etat).commandes.clone()
    }
}

impl BacASableBuild for BacASableSimule {
    fn verifier_disponibilite(&self) -> Result<(), Erreur> {
        if verrou(&self.etat).indisponible {
            return Err(Erreur::Indisponible(
                "bac à sable simulé indisponible".into(),
            ));
        }
        Ok(())
    }

    fn executer(&self, commande: &CommandeBac) -> Result<ResultatBac, Erreur> {
        self.verifier_disponibilite()?;
        let mut etat = verrou(&self.etat);
        etat.commandes.push(commande.clone());
        Ok(etat.resultat.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enregistre_et_renvoie_le_resultat() {
        let b = BacASableSimule::nouveau();
        let c = CommandeBac::nouvelle("cargo", "/src");
        assert!(!c.reseau);
        assert_eq!(b.executer(&c).unwrap().code, Some(0));
        b.definir_resultat(ResultatBac {
            code: Some(1),
            sortie: b"o".to_vec(),
            erreurs: b"e".to_vec(),
        });
        assert_eq!(b.executer(&c).unwrap().erreurs, b"e");
        assert_eq!(b.commandes().len(), 2);
        b.definir_indisponible(true);
        assert!(b.executer(&c).is_err());
    }
}
