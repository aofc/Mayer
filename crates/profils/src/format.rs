//! Sérialisation versionnée et stricte du carnet (JSON).
//!
//! ```json
//! {
//!   "format": "mayer-profils",
//!   "version": 1,
//!   "profils": [ { "nom": "web", "hote": "web.exemple.org" } ]
//! }
//! ```
//!
//! Lecture en deux temps : un prélude ne lit que `format` et `version` (pour
//! refuser proprement un autre document ou une autre version), puis le
//! document entier est lu par la structure de sa version, qui refuse tout
//! champ inconnu à tous les niveaux. Les doublons de champ, les nombres
//! flottants ou négatifs pour un entier, les commentaires et les virgules
//! finales sont refusés par le lecteur JSON ; chaque valeur est validée par
//! son type, puis l'ensemble par [`Carnet::depuis_profils`].

use serde::{Deserialize, Serialize};

use crate::carnet::Carnet;
use crate::erreur::ErreurProfils;
use crate::profil::Profil;

/// Valeur du champ `format`.
pub const FORMAT: &str = "mayer-profils";
/// Version de format écrite et seule version lue.
pub const VERSION_FORMAT: u32 = 1;
/// Taille maximale d'un document lu.
pub const TAILLE_MAX_DOCUMENT: usize = 8 * 1024 * 1024;

/// Prélude : sans `deny_unknown_fields`, il saute le reste du document.
#[derive(Deserialize)]
struct Prelude {
    format: Option<String>,
    version: Option<u32>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DocumentV1 {
    format: String,
    version: u32,
    profils: Vec<Profil>,
}

#[derive(Serialize)]
struct DocumentV1Ref<'a> {
    format: &'static str,
    version: u32,
    profils: &'a [Profil],
}

fn erreur_json(e: serde_json::Error) -> ErreurProfils {
    ErreurProfils::Format(e.to_string())
}

impl Carnet {
    /// Sérialise le carnet (JSON indenté, champs par défaut omis).
    pub fn vers_json(&self) -> Result<String, ErreurProfils> {
        serde_json::to_string_pretty(&DocumentV1Ref {
            format: FORMAT,
            version: VERSION_FORMAT,
            profils: self.profils(),
        })
        .map_err(erreur_json)
    }

    /// Lit un carnet sérialisé (voir le module pour les règles).
    pub fn depuis_json(texte: &str) -> Result<Self, ErreurProfils> {
        if texte.len() > TAILLE_MAX_DOCUMENT {
            return Err(ErreurProfils::TropVolumineux {
                max: TAILLE_MAX_DOCUMENT,
            });
        }
        let prelude: Prelude = serde_json::from_str(texte).map_err(erreur_json)?;
        if prelude.format.as_deref() != Some(FORMAT) {
            return Err(ErreurProfils::FormatInconnu);
        }
        match prelude.version {
            Some(VERSION_FORMAT) => {}
            Some(v) => return Err(ErreurProfils::VersionNonPriseEnCharge(v)),
            None => return Err(ErreurProfils::Format("champ « version » absent".into())),
        }
        let doc: DocumentV1 = serde_json::from_str(texte).map_err(erreur_json)?;
        Carnet::depuis_profils(doc.profils)
    }

    /// Comme [`Carnet::depuis_json`], depuis des octets (UTF-8 exigé).
    pub fn depuis_octets(octets: &[u8]) -> Result<Self, ErreurProfils> {
        if octets.len() > TAILLE_MAX_DOCUMENT {
            return Err(ErreurProfils::TropVolumineux {
                max: TAILLE_MAX_DOCUMENT,
            });
        }
        let texte = core::str::from_utf8(octets).map_err(|_| ErreurProfils::Encodage)?;
        Carnet::depuis_json(texte)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXEMPLE: &str = r#"{
  "format": "mayer-profils",
  "version": 1,
  "profils": [
    {
      "nom": "bastion",
      "hote": "bastion.exemple.org",
      "utilisateur": "robin",
      "identite": { "groupe": "Production", "entree": "ed25519-bastion" }
    },
    {
      "nom": "base",
      "libelle": "Base de données",
      "hote": "10.0.0.5",
      "port": 2222,
      "sauts": [ { "profil": "bastion" }, { "adresse": { "hote": "relais", "port": 2200 } } ],
      "options": {
        "keepalive": { "intervalle_s": 30, "max_sans_reponse": 4 },
        "delai_connexion_s": 10,
        "algorithmes": { "chiffrements": ["aes256-gcm@openssh.com"] },
        "redirections": [
          { "locale": { "ecoute": { "port": 5432 }, "destination": { "hote": "localhost", "port": 5432 } } }
        ]
      },
      "dossier": ["Production", "Données"],
      "etiquettes": ["prod", "sql"]
    }
  ]
}"#;

    #[test]
    fn lecture_et_aller_retour() {
        let c = Carnet::depuis_json(EXEMPLE).unwrap();
        assert_eq!(c.len(), 2);
        assert_eq!(c.chaine_effective("base").unwrap().len(), 2);
        let j = c.vers_json().unwrap();
        assert_eq!(Carnet::depuis_json(&j).unwrap(), c);
        assert_eq!(Carnet::depuis_octets(j.as_bytes()).unwrap(), c);
    }

    #[test]
    fn refus_stricts() {
        type Attendu = fn(&ErreurProfils) -> bool;
        let cas: &[(&str, Attendu)] = &[
            ("", |e| matches!(e, ErreurProfils::Format(_))),
            ("[]", |e| matches!(e, ErreurProfils::Format(_))),
            (r#"{"version":1,"profils":[]}"#, |e| {
                matches!(e, ErreurProfils::FormatInconnu)
            }),
            (r#"{"format":"autre","version":1,"profils":[]}"#, |e| {
                matches!(e, ErreurProfils::FormatInconnu)
            }),
            (
                r#"{"format":"mayer-profils","version":2,"profils":[]}"#,
                |e| matches!(e, ErreurProfils::VersionNonPriseEnCharge(2)),
            ),
            (r#"{"format":"mayer-profils","profils":[]}"#, |e| {
                matches!(e, ErreurProfils::Format(_))
            }),
            (r#"{"format":"mayer-profils","version":1}"#, |e| {
                matches!(e, ErreurProfils::Format(_))
            }),
            (
                r#"{"format":"mayer-profils","version":1,"profils":[],"x":0}"#,
                |e| matches!(e, ErreurProfils::Format(_)),
            ),
            (
                r#"{"format":"mayer-profils","version":1,"version":1,"profils":[]}"#,
                |e| matches!(e, ErreurProfils::Format(_)),
            ),
            (
                r#"{"format":"mayer-profils","version":1.0,"profils":[]}"#,
                |e| matches!(e, ErreurProfils::Format(_)),
            ),
            (
                r#"{"format":"mayer-profils","version":1,"profils":[],}"#,
                |e| matches!(e, ErreurProfils::Format(_)),
            ),
            (
                "{\"format\":\"mayer-profils\",\"version\":1,\"profils\":[]} // x",
                |e| matches!(e, ErreurProfils::Format(_)),
            ),
            (
                r#"{"format":"mayer-profils","version":1,"profils":[{"nom":"a","hote":"h","sauts":[{"profil":"a"}]}]}"#,
                |e| matches!(e, ErreurProfils::Boucle(_)),
            ),
            (
                r#"{"format":"mayer-profils","version":1,"profils":[{"nom":"a","hote":"h","options":{"forward_agent":true}}]}"#,
                |e| matches!(e, ErreurProfils::Format(_)),
            ),
        ];
        for (texte, attendu) in cas {
            let e = Carnet::depuis_json(texte).unwrap_err();
            assert!(attendu(&e), "{texte} -> {e:?}");
        }
        assert!(matches!(
            Carnet::depuis_octets(b"\xff"),
            Err(ErreurProfils::Encodage)
        ));
        let gros = " ".repeat(TAILLE_MAX_DOCUMENT + 1);
        assert!(matches!(
            Carnet::depuis_json(&gros),
            Err(ErreurProfils::TropVolumineux { .. })
        ));
    }

    #[test]
    fn imbrication_profonde_sans_debordement() {
        let t = format!(
            r#"{{"format":"mayer-profils","version":1,"x":{}{}}}"#,
            "[".repeat(100_000),
            "]".repeat(100_000)
        );
        assert!(Carnet::depuis_json(&t).is_err());
    }
}
