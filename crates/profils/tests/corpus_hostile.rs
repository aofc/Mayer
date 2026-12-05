//! Corpus de `ssh_config` hostiles (`tests/corpus/*.conf`).
//!
//! Chaque fichier déclare ses attentes en tête :
//! ```text
//! #! profils: a, b        profils importés (exactement ceux-là)
//! #! refuses: c           profils refusés (au moins ceux-là)
//! #! dangers: 3           nombre exact de constats dangereux
//! ```
//! Et pour tous : toute valeur hostile contient le marqueur `PIEGE`, qui ne
//! doit apparaître ni dans le carnet importé, ni dans le rapport.

// Code de test : `unwrap` permis aussi hors des fonctions `#[test]`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::PathBuf;

use profils::import::{importer, importer_fichier, importer_octets};
use profils::{Carnet, Nature};

fn corpus() -> Vec<(String, Vec<u8>)> {
    let dossier = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/corpus");
    let mut v: Vec<_> = std::fs::read_dir(&dossier)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "conf"))
        .map(|p| {
            (
                p.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read(&p).unwrap(),
            )
        })
        .collect();
    v.sort();
    assert!(v.len() >= 10, "corpus incomplet");
    v
}

fn attente<'a>(texte: &'a str, cle: &str) -> Option<&'a str> {
    texte.lines().find_map(|l| {
        l.strip_prefix("#! ")
            .and_then(|r| r.strip_prefix(cle))
            .and_then(|r| r.strip_prefix(':'))
            .map(str::trim)
    })
}

fn liste(s: Option<&str>) -> BTreeSet<String> {
    s.unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(str::to_owned)
        .collect()
}

#[test]
fn corpus_hostile() {
    for (nom, octets) in corpus() {
        let texte = String::from_utf8_lossy(&octets).into_owned();
        let i = importer_octets(&octets).unwrap_or_else(|e| panic!("{nom} : {e}"));

        // Aucune valeur hostile n'atteint le carnet ni le rapport.
        let json = i.carnet.vers_json().unwrap();
        assert!(
            !json.to_lowercase().contains("piege"),
            "{nom} : carnet\n{json}"
        );
        for c in &i.constats {
            let s = format!("{c} | {c:?}");
            assert!(!s.to_lowercase().contains("piege"), "{nom} : rapport {s}");
        }
        // Le carnet importé est valide et se relit à l'identique.
        assert_eq!(Carnet::depuis_json(&json).unwrap(), i.carnet, "{nom}");
        // Aucun profil ne porte d'identité (rien ne vient d'IdentityFile).
        assert!(i.carnet.profils().iter().all(|p| p.identite.is_none()));

        let importes: BTreeSet<String> = i
            .carnet
            .profils()
            .iter()
            .map(|p| p.nom.to_string())
            .collect();
        assert_eq!(importes, liste(attente(&texte, "profils")), "{nom}");
        let refuses: BTreeSet<String> = i
            .constats
            .iter()
            .filter(|c| matches!(c.nature, Nature::ProfilRefuse(_)))
            .filter_map(|c| c.alias.as_ref().map(|a| a.to_string()))
            .collect();
        for r in liste(attente(&texte, "refuses")) {
            assert!(refuses.contains(&r), "{nom} : {r} non refusé ; {refuses:?}");
        }
        let dangers: usize = attente(&texte, "dangers").unwrap().parse().unwrap();
        let vus: Vec<String> = i.dangers().map(|c| c.to_string()).collect();
        assert_eq!(vus.len(), dangers, "{nom} : {vus:#?}");
    }
}

#[test]
fn redirections_publiques_jamais_importees() {
    let (_, octets) = corpus()
        .into_iter()
        .find(|(n, _)| n.starts_with("05-"))
        .unwrap();
    let i = importer_octets(&octets).unwrap();
    let a = i.carnet.profil("a").unwrap();
    // Seule la redirection sur le bouclage vers « base » survit.
    assert_eq!(a.options.redirections.len(), 1);
    let json = i.carnet.vers_json().unwrap();
    assert!(json.contains("\"base\"") && !json.contains("0.0.0.0"));
}

#[test]
fn include_jamais_suivi_meme_si_le_fichier_existe() {
    let dossier = std::env::temp_dir().join(format!("profils-include-{}", std::process::id()));
    std::fs::create_dir_all(&dossier).unwrap();
    let inclus = dossier.join("inclus.conf");
    std::fs::write(&inclus, "Host secret\n    HostName secret.exemple.org\n").unwrap();
    let principal = dossier.join("config");
    std::fs::write(
        &principal,
        format!(
            "Include {}\nInclude inclus.conf\nHost a\n",
            inclus.display()
        ),
    )
    .unwrap();
    let i = importer_fichier(&principal).unwrap();
    assert!(i.carnet.profil("secret").is_none());
    assert!(i.carnet.profil("a").is_some());
    assert_eq!(
        i.constats
            .iter()
            .filter(|c| c.nature == Nature::IncludeNonSuivi)
            .count(),
        2
    );
    // Lecture seule : les fichiers sont intacts.
    assert_eq!(
        std::fs::read_to_string(&inclus).unwrap(),
        "Host secret\n    HostName secret.exemple.org\n"
    );
    std::fs::remove_dir_all(&dossier).unwrap();
}

#[test]
fn fichier_trop_gros_ou_absent() {
    assert!(importer_fichier(std::path::Path::new("/inexistant/ssh_config")).is_err());
    let gros = "#".repeat(profils::import::TAILLE_MAX_SSH_CONFIG + 1);
    assert!(importer(&gros).is_err());
}
