//! Profil de connexion et sauts.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::erreur::ErreurProfils;
use crate::hote::{Hote, Port};
use crate::noms::{CheminDossier, Etiquette, Libelle, NomProfil, RefIdentite, Utilisateur};
use crate::options::Options;

/// Nombre maximal d'étiquettes par profil.
pub const MAX_ETIQUETTES: usize = 32;

/// Saut donné par son adresse (hôte de rebond qui n'a pas de profil).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdresseSaut {
    /// Hôte de rebond.
    pub hote: Hote,
    /// Port (22 par défaut).
    #[serde(default = "Port::ssh", skip_serializing_if = "Port::est_ssh")]
    pub port: Port,
    /// Utilisateur sur le rebond (défaut du moteur s'il est absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub utilisateur: Option<Utilisateur>,
}

/// Un saut de la chaîne (`ProxyJump`) : un autre profil du carnet (avec ses
/// propres sauts, son identité et ses options) ou une simple adresse.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Saut {
    /// Profil du carnet, désigné par son nom exact.
    Profil(NomProfil),
    /// Adresse.
    Adresse(AdresseSaut),
}

/// Profil de connexion.
///
/// Les champs sont publics ; chaque champ est valide par construction, et les
/// contraintes entre champs ou entre profils (doublons, références, boucles,
/// profondeur) sont vérifiées par [`Profil::valider`] et par
/// [`crate::Carnet`], seul endroit d'où un moteur lit des profils.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profil {
    /// Nom unique dans le carnet.
    pub nom: NomProfil,
    /// Libellé affiché (le nom s'il est absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub libelle: Option<Libelle>,
    /// Hôte cible.
    pub hote: Hote,
    /// Port de la cible (22 par défaut).
    #[serde(default = "Port::ssh", skip_serializing_if = "Port::est_ssh")]
    pub port: Port,
    /// Utilisateur distant (défaut du moteur s'il est absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub utilisateur: Option<Utilisateur>,
    /// Sauts, du premier (le plus proche de cette machine) au dernier.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sauts: Vec<Saut>,
    /// Identité : référence vers une entrée du coffre. Absente : le moteur
    /// propose les identités du coffre selon sa politique.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identite: Option<RefIdentite>,
    /// Options de la liste blanche.
    #[serde(default, skip_serializing_if = "Options::est_vide")]
    pub options: Options,
    /// Dossier (racine s'il est absent).
    #[serde(default, skip_serializing_if = "CheminDossier::est_racine")]
    pub dossier: CheminDossier,
    /// Étiquettes, sans doublon.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub etiquettes: Vec<Etiquette>,
}

impl Profil {
    /// Profil minimal : un nom et un hôte, tout le reste par défaut.
    pub fn new(nom: NomProfil, hote: Hote) -> Self {
        Profil {
            nom,
            libelle: None,
            hote,
            port: Port::SSH,
            utilisateur: None,
            sauts: Vec::new(),
            identite: None,
            options: Options::default(),
            dossier: CheminDossier::racine(),
            etiquettes: Vec::new(),
        }
    }

    /// Contraintes propres au profil (sans regarder le reste du carnet) :
    /// étiquettes bornées et sans doublon, au plus [`crate::MAX_SAUTS`]
    /// sauts déclarés, pas de saut vers soi-même, options cohérentes.
    pub fn valider(&self) -> Result<(), ErreurProfils> {
        if self.etiquettes.len() > MAX_ETIQUETTES {
            return Err(ErreurProfils::TropDElements {
                champ: "étiquettes",
                max: MAX_ETIQUETTES,
            });
        }
        let mut vues = HashSet::new();
        if !self.etiquettes.iter().all(|e| vues.insert(e)) {
            return Err(ErreurProfils::EnDouble {
                champ: "étiquettes",
            });
        }
        if self.sauts.len() > crate::MAX_SAUTS {
            return Err(ErreurProfils::ChaineTropLongue(self.nom.clone()));
        }
        let soi = self.nom.cle();
        if self
            .sauts
            .iter()
            .any(|s| matches!(s, Saut::Profil(n) if n.cle() == soi))
        {
            return Err(ErreurProfils::Boucle(vec![
                self.nom.clone(),
                self.nom.clone(),
            ]));
        }
        self.options.valider()
    }

    /// Le profil porte-t-il cette étiquette ?
    pub fn a_etiquette(&self, e: &Etiquette) -> bool {
        self.etiquettes.contains(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(nom: &str) -> Profil {
        Profil::new(
            NomProfil::new(nom).unwrap(),
            Hote::new("exemple.org").unwrap(),
        )
    }

    #[test]
    fn json_minimal_et_champs_inconnus() {
        let a: Profil = serde_json::from_str(r#"{"nom":"a","hote":"exemple.org"}"#).unwrap();
        assert_eq!(a, p("a"));
        assert_eq!(
            serde_json::to_string(&a).unwrap(),
            r#"{"nom":"a","hote":"exemple.org"}"#
        );
        for ko in [
            r#"{"nom":"a","hote":"exemple.org","proxy_command":"sh"}"#,
            r#"{"nom":"a","hote":"exemple.org","port":0}"#,
            r#"{"nom":"a","hote":"exemple.org","port":"22"}"#,
            r#"{"nom":"a","hote":"exemple.org","port":22.0}"#,
            r#"{"nom":"a","hote":"exemple.org","port":65536}"#,
            r#"{"nom":"a","hote":"exemple.org","identite":"~/.ssh/id_rsa"}"#,
            r#"{"nom":"a","hote":"exemple.org","identite":{"groupe":"g","entree":"/home/a/.ssh/id_rsa"}}"#,
            r#"{"nom":"a","hote":"exemple.org","identite":{"groupe":"g","entree":"e","chemin":"/x"}}"#,
            r#"{"nom":"a","hote":"exemple.org","options":{"proxy_command":"sh"}}"#,
            r#"{"nom":"a","hote":"exemple.org","sauts":[{"commande":"nc %h %p"}]}"#,
            r#"{"nom":"a","nom":"b","hote":"exemple.org"}"#,
            r#"{"nom":"a"}"#,
        ] {
            assert!(serde_json::from_str::<Profil>(ko).is_err(), "{ko}");
        }
    }

    #[test]
    fn contraintes_locales() {
        let mut a = p("a");
        assert!(a.valider().is_ok());
        a.sauts.push(Saut::Profil(NomProfil::new("A").unwrap()));
        assert!(matches!(a.valider(), Err(ErreurProfils::Boucle(_))));
        let mut b = p("b");
        let e = Etiquette::new("prod").unwrap();
        b.etiquettes = vec![e.clone(), e];
        assert!(b.valider().is_err());
        let mut c = p("c");
        c.sauts = vec![
            Saut::Adresse(AdresseSaut {
                hote: Hote::new("r").unwrap(),
                port: Port::SSH,
                utilisateur: None,
            });
            crate::MAX_SAUTS + 1
        ];
        assert!(matches!(
            c.valider(),
            Err(ErreurProfils::ChaineTropLongue(_))
        ));
    }
}
