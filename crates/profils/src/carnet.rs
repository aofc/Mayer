//! Carnet de profils : ensemble validé, avec références, boucles et
//! profondeur des chaînes de sauts vérifiées.

use std::collections::{BTreeSet, HashMap, HashSet};

use crate::erreur::ErreurProfils;
use crate::hote::{Hote, Port};
use crate::noms::{CheminDossier, Etiquette, NomProfil, RefIdentite, Utilisateur};
use crate::profil::{Profil, Saut};

/// Nombre maximal de profils dans un carnet.
pub const MAX_PROFILS: usize = 10_000;

/// Nombre maximal de sauts d'une chaîne **dépliée** (sauts des profils de
/// rebond compris, cible non comprise). Borne aussi la profondeur de
/// récursion de la validation.
pub const MAX_SAUTS: usize = 8;

/// Étape d'une chaîne de sauts dépliée, dans l'ordre de connexion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Etape {
    /// Profil d'origine du saut, s'il en a un (ses options s'appliquent).
    pub profil: Option<NomProfil>,
    /// Hôte de rebond.
    pub hote: Hote,
    /// Port.
    pub port: Port,
    /// Utilisateur.
    pub utilisateur: Option<Utilisateur>,
    /// Identité (référence au coffre) du profil de rebond.
    pub identite: Option<RefIdentite>,
}

impl Etape {
    fn depuis_profil(p: &Profil) -> Self {
        Etape {
            profil: Some(p.nom.clone()),
            hote: p.hote.clone(),
            port: p.port,
            utilisateur: p.utilisateur.clone(),
            identite: p.identite.clone(),
        }
    }
}

/// Ensemble de profils **toujours valide** : chaque mutation est vérifiée
/// sur une copie avant d'être appliquée.
///
/// Invariants : au plus [`MAX_PROFILS`] profils ; noms uniques sans tenir
/// compte de la casse ; chaque profil satisfait [`Profil::valider`] ; chaque
/// saut vers un profil désigne un profil présent (nom exact) ; aucune boucle ;
/// chaque chaîne dépliée a au plus [`MAX_SAUTS`] étapes et ne passe jamais
/// deux fois par la même destination (hôte, port), cible comprise.
///
/// La comparaison des destinations est textuelle : deux noms qui résolvent
/// vers la même adresse ne sont pas détectés ici.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Carnet {
    profils: Vec<Profil>,
}

impl Carnet {
    /// Carnet vide.
    pub fn vide() -> Self {
        Self::default()
    }

    /// Valide un ensemble de profils et en fait un carnet. Renvoie la
    /// première erreur rencontrée (voir [`Carnet::diagnostiquer`] pour toutes).
    pub fn depuis_profils(profils: Vec<Profil>) -> Result<Self, ErreurProfils> {
        if profils.len() > MAX_PROFILS {
            return Err(ErreurProfils::TropDElements {
                champ: "profils",
                max: MAX_PROFILS,
            });
        }
        if let Some((_, e)) = diagnostiquer(&profils).into_iter().next() {
            return Err(e);
        }
        Ok(Carnet { profils })
    }

    /// Diagnostic de chaque profil d'un ensemble : `(indice, erreur)` pour
    /// chaque profil refusé, dans l'ordre. Vide si l'ensemble est valide
    /// (hors borne du nombre de profils).
    pub fn diagnostiquer(profils: &[Profil]) -> Vec<(usize, ErreurProfils)> {
        diagnostiquer(profils)
    }

    /// Les profils, dans l'ordre d'insertion.
    pub fn profils(&self) -> &[Profil] {
        &self.profils
    }

    /// Nombre de profils.
    pub fn len(&self) -> usize {
        self.profils.len()
    }

    /// Carnet vide ?
    pub fn is_empty(&self) -> bool {
        self.profils.is_empty()
    }

    /// Profil de ce nom exact.
    pub fn profil(&self, nom: &str) -> Option<&Profil> {
        self.profils.iter().find(|p| p.nom.as_str() == nom)
    }

    /// Ajoute un profil (refusé s'il casse un invariant).
    pub fn ajouter(&mut self, profil: Profil) -> Result<(), ErreurProfils> {
        let mut v = self.profils.clone();
        v.push(profil);
        *self = Carnet::depuis_profils(v)?;
        Ok(())
    }

    /// Remplace le profil de même nom (exact).
    pub fn remplacer(&mut self, profil: Profil) -> Result<(), ErreurProfils> {
        let i = self
            .indice(profil.nom.as_str())
            .ok_or_else(|| ErreurProfils::ProfilInconnu(profil.nom.clone()))?;
        let mut v = self.profils.clone();
        v[i] = profil;
        *self = Carnet::depuis_profils(v)?;
        Ok(())
    }

    /// Retire un profil ; refusé si un autre s'en sert comme saut.
    pub fn retirer(&mut self, nom: &NomProfil) -> Result<Profil, ErreurProfils> {
        let i = self
            .indice(nom.as_str())
            .ok_or_else(|| ErreurProfils::ProfilInconnu(nom.clone()))?;
        if let Some(par) = self.profils.iter().find(|p| {
            p.sauts
                .iter()
                .any(|s| matches!(s, Saut::Profil(n) if n == nom))
        }) {
            return Err(ErreurProfils::ProfilUtilise {
                profil: nom.clone(),
                par: par.nom.clone(),
            });
        }
        Ok(self.profils.remove(i))
    }

    /// Chaîne de sauts dépliée du profil, dans l'ordre de connexion, cible
    /// non comprise. Vide pour une connexion directe.
    pub fn chaine_effective(&self, nom: &str) -> Result<Vec<Etape>, ErreurProfils> {
        let Some(i) = self.indice(nom) else {
            // Un nom invalide ne peut désigner aucun profil : on renvoie
            // l'erreur de validation, sans recopier le nom.
            return Err(match NomProfil::new(nom) {
                Ok(n) => ErreurProfils::ProfilInconnu(n),
                Err(e) => e,
            });
        };
        chaine(&self.profils, &index_exact(&self.profils), i)
    }

    /// Dossiers utilisés (chaque chemin et tous ses parents), triés.
    pub fn dossiers(&self) -> BTreeSet<CheminDossier> {
        let mut d = BTreeSet::new();
        for p in &self.profils {
            let n = p.dossier.niveaux();
            for k in 1..=n.len() {
                if let Ok(c) = CheminDossier::new(n[..k].to_vec()) {
                    d.insert(c);
                }
            }
        }
        d
    }

    /// Profils de ce dossier ou de ses sous-dossiers.
    pub fn dans_dossier<'a>(
        &'a self,
        dossier: &'a CheminDossier,
    ) -> impl Iterator<Item = &'a Profil> + 'a {
        self.profils
            .iter()
            .filter(move |p| p.dossier.est_dans(dossier))
    }

    /// Profils portant cette étiquette.
    pub fn avec_etiquette<'a>(&'a self, e: &'a Etiquette) -> impl Iterator<Item = &'a Profil> + 'a {
        self.profils.iter().filter(move |p| p.a_etiquette(e))
    }

    fn indice(&self, nom: &str) -> Option<usize> {
        self.profils.iter().position(|p| p.nom.as_str() == nom)
    }
}

fn index_exact(profils: &[Profil]) -> HashMap<&str, usize> {
    // En cas de doublon exact (ensemble non encore validé), le premier gagne.
    let mut m = HashMap::new();
    for (i, p) in profils.iter().enumerate() {
        m.entry(p.nom.as_str()).or_insert(i);
    }
    m
}

fn diagnostiquer(profils: &[Profil]) -> Vec<(usize, ErreurProfils)> {
    let index = index_exact(profils);
    let mut cles = HashSet::new();
    let mut erreurs = Vec::new();
    for (i, p) in profils.iter().enumerate() {
        let r = if !cles.insert(p.nom.cle()) {
            Err(ErreurProfils::NomEnDouble(p.nom.clone()))
        } else {
            p.valider()
                .and_then(|()| chaine(profils, &index, i).map(|_| ()))
        };
        if let Err(e) = r {
            erreurs.push((i, e));
        }
    }
    erreurs
}

/// Déplie la chaîne du profil `i` et vérifie destinations et longueur.
fn chaine(
    profils: &[Profil],
    index: &HashMap<&str, usize>,
    i: usize,
) -> Result<Vec<Etape>, ErreurProfils> {
    let mut sortie = Vec::new();
    let mut pile = Vec::new();
    deplier(profils, index, i, i, &mut pile, &mut sortie)?;
    let cible = &profils[i];
    let mut vues = HashSet::new();
    let toutes = sortie
        .iter()
        .map(|e| (&e.hote, e.port))
        .chain(std::iter::once((&cible.hote, cible.port)));
    for d in toutes {
        if !vues.insert(d) {
            return Err(ErreurProfils::DestinationRepetee(cible.nom.clone()));
        }
    }
    Ok(sortie)
}

fn deplier(
    profils: &[Profil],
    index: &HashMap<&str, usize>,
    racine: usize,
    i: usize,
    pile: &mut Vec<usize>,
    sortie: &mut Vec<Etape>,
) -> Result<(), ErreurProfils> {
    if let Some(pos) = pile.iter().position(|&j| j == i) {
        let mut chemin: Vec<NomProfil> = pile[pos..]
            .iter()
            .map(|&j| profils[j].nom.clone())
            .collect();
        chemin.push(profils[i].nom.clone());
        return Err(ErreurProfils::Boucle(chemin));
    }
    // Chaque niveau de la pile produira au moins une étape : une pile plus
    // profonde que MAX_SAUTS dépasserait la borne.
    if pile.len() > MAX_SAUTS {
        return Err(ErreurProfils::ChaineTropLongue(profils[racine].nom.clone()));
    }
    pile.push(i);
    for s in &profils[i].sauts {
        match s {
            Saut::Profil(n) => {
                let j = *index
                    .get(n.as_str())
                    .ok_or_else(|| ErreurProfils::SautInconnu {
                        profil: profils[i].nom.clone(),
                        saut: n.clone(),
                    })?;
                deplier(profils, index, racine, j, pile, sortie)?;
                sortie.push(Etape::depuis_profil(&profils[j]));
            }
            Saut::Adresse(a) => sortie.push(Etape {
                profil: None,
                hote: a.hote.clone(),
                port: a.port,
                utilisateur: a.utilisateur.clone(),
                identite: None,
            }),
        }
        if sortie.len() > MAX_SAUTS {
            return Err(ErreurProfils::ChaineTropLongue(profils[racine].nom.clone()));
        }
    }
    pile.pop();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profil::AdresseSaut;

    fn p(nom: &str, hote: &str, sauts: &[&str]) -> Profil {
        let mut p = Profil::new(NomProfil::new(nom).unwrap(), Hote::new(hote).unwrap());
        p.sauts = sauts
            .iter()
            .map(|s| Saut::Profil(NomProfil::new(s).unwrap()))
            .collect();
        p
    }

    #[test]
    fn chaine_depliee() {
        let c = Carnet::depuis_profils(vec![
            p("rebond1", "r1", &[]),
            p("rebond2", "r2", &["rebond1"]),
            p("cible", "c", &["rebond2"]),
        ])
        .unwrap();
        let ch = c.chaine_effective("cible").unwrap();
        let hotes: Vec<String> = ch.iter().map(|e| e.hote.to_string()).collect();
        assert_eq!(hotes, ["r1", "r2"]);
        assert!(c.chaine_effective("rebond1").unwrap().is_empty());
        assert!(matches!(
            c.chaine_effective("absent"),
            Err(ErreurProfils::ProfilInconnu(_))
        ));
        assert!(c.chaine_effective("a b").is_err());
    }

    #[test]
    fn boucles_refusees() {
        let e = Carnet::depuis_profils(vec![
            p("a", "ha", &["b"]),
            p("b", "hb", &["c"]),
            p("c", "hc", &["a"]),
        ])
        .unwrap_err();
        assert!(
            matches!(&e, ErreurProfils::Boucle(ch) if ch.len() == 4),
            "{e}"
        );
        assert!(matches!(
            Carnet::depuis_profils(vec![p("a", "ha", &["a"])]),
            Err(ErreurProfils::Boucle(_))
        ));
    }

    #[test]
    fn references_et_doublons() {
        assert!(matches!(
            Carnet::depuis_profils(vec![p("a", "ha", &["x"])]),
            Err(ErreurProfils::SautInconnu { .. })
        ));
        assert!(matches!(
            Carnet::depuis_profils(vec![p("a", "ha", &[]), p("A", "hb", &[])]),
            Err(ErreurProfils::NomEnDouble(_))
        ));
        // Référence exacte : « A » ne désigne pas « a ».
        assert!(Carnet::depuis_profils(vec![p("a", "ha", &[]), p("b", "hb", &["A"])]).is_err());
    }

    #[test]
    fn profondeur_bornee() {
        // Chaîne linéaire de 10 profils : 9 sauts pour le dernier.
        let mut v = vec![p("p0", "h0", &[])];
        for k in 1..10 {
            v.push(p(
                &format!("p{k}"),
                &format!("h{k}"),
                &[&format!("p{}", k - 1)],
            ));
        }
        let diag = Carnet::diagnostiquer(&v);
        let refuses: Vec<usize> = diag.iter().map(|(i, _)| *i).collect();
        assert_eq!(refuses, [9]);
        assert!(matches!(diag[0].1, ErreurProfils::ChaineTropLongue(_)));
        // Une très longue chaîne ne fait pas déborder la pile.
        let mut v = vec![p("p0", "h0", &[])];
        for k in 1..5000 {
            v.push(p(
                &format!("p{k}"),
                &format!("h{k}"),
                &[&format!("p{}", k - 1)],
            ));
        }
        assert_eq!(Carnet::diagnostiquer(&v).len(), 5000 - 9);
    }

    #[test]
    fn destination_repetee() {
        let mut a = p("a", "h", &[]);
        a.sauts.push(Saut::Adresse(AdresseSaut {
            hote: Hote::new("H").unwrap(),
            port: Port::SSH,
            utilisateur: None,
        }));
        assert!(matches!(
            Carnet::depuis_profils(vec![a]),
            Err(ErreurProfils::DestinationRepetee(_))
        ));
        // Même hôte, autre port : permis.
        let mut b = p("b", "h", &[]);
        b.sauts.push(Saut::Adresse(AdresseSaut {
            hote: Hote::new("h").unwrap(),
            port: Port::new(2222).unwrap(),
            utilisateur: None,
        }));
        assert!(Carnet::depuis_profils(vec![b]).is_ok());
    }

    #[test]
    fn mutations_verifiees() {
        let mut c = Carnet::vide();
        c.ajouter(p("r", "r", &[])).unwrap();
        c.ajouter(p("c", "c", &["r"])).unwrap();
        assert!(c.ajouter(p("R", "x", &[])).is_err());
        assert_eq!(c.len(), 2);
        let r = NomProfil::new("r").unwrap();
        assert!(matches!(
            c.retirer(&r),
            Err(ErreurProfils::ProfilUtilise { .. })
        ));
        assert!(c.remplacer(p("r", "r", &["c"])).is_err());
        assert_eq!(c.profil("r").unwrap().sauts.len(), 0);
        c.retirer(&NomProfil::new("c").unwrap()).unwrap();
        c.retirer(&r).unwrap();
        assert!(c.is_empty());
    }

    #[test]
    fn dossiers_et_etiquettes() {
        use crate::noms::NomDossier;
        let mut a = p("a", "ha", &[]);
        a.dossier = CheminDossier::new(vec![
            NomDossier::new("Clients").unwrap(),
            NomDossier::new("ACME").unwrap(),
        ])
        .unwrap();
        let e = Etiquette::new("prod").unwrap();
        a.etiquettes.push(e.clone());
        let c = Carnet::depuis_profils(vec![a, p("b", "hb", &[])]).unwrap();
        assert_eq!(c.dossiers().len(), 2);
        let clients = CheminDossier::new(vec![NomDossier::new("Clients").unwrap()]).unwrap();
        assert_eq!(c.dans_dossier(&clients).count(), 1);
        assert_eq!(c.dans_dossier(&CheminDossier::racine()).count(), 2);
        assert_eq!(c.avec_etiquette(&e).count(), 1);
    }
}
