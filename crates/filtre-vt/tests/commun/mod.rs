//! Utilitaires partagés par les tests d'intégration.
#![allow(dead_code)]

use filtre_vt::{Categorie, Filtre, Genre, Gravite, Politique, Sortie};

pub fn strict(entree: &[u8]) -> Sortie {
    Filtre::new(Politique::strict()).traiter(entree)
}

pub fn avec(p: Politique, entree: &[u8]) -> Sortie {
    Filtre::new(p).traiter(entree)
}

/// Traite l'entrée découpée en paquets d'un octet.
pub fn octet_par_octet(p: Politique, entree: &[u8]) -> Sortie {
    let mut f = Filtre::new(p);
    let mut s = Sortie::default();
    for b in entree {
        let r = f.traiter(std::slice::from_ref(b));
        s.octets.extend(r.octets);
        s.evenements.extend(r.evenements);
    }
    s
}

pub fn categories(s: &Sortie) -> Vec<Categorie> {
    s.evenements
        .iter()
        .filter_map(|e| match &e.genre {
            Genre::SequenceBloquee { categorie, .. } => Some(categorie.clone()),
            _ => None,
        })
        .collect()
}

pub fn a_categorie(s: &Sortie, f: impl Fn(&Categorie) -> bool) -> bool {
    categories(s).iter().any(f)
}

pub fn alertes(s: &Sortie) -> usize {
    s.evenements
        .iter()
        .filter(|e| e.gravite == Gravite::Alerte)
        .count()
}

/// Vrai si `aiguille` apparaît dans `botte`.
pub fn contient(botte: &[u8], aiguille: &[u8]) -> bool {
    botte.windows(aiguille.len()).any(|w| w == aiguille)
}

/// Invariants de sécurité valables pour toute sortie du filtre.
pub fn verifier_invariants(sortie: &[u8]) {
    let texte = std::str::from_utf8(sortie).expect("la sortie doit être de l'UTF-8 valide");
    for c in texte.chars() {
        assert!(
            !('\u{7f}'..='\u{9f}').contains(&c),
            "C1/DEL dans la sortie : {:?}",
            texte
        );
        assert!(
            !matches!(c, '\0'..='\u{6}' | '\u{10}'..='\u{1a}' | '\u{1c}'..='\u{1f}'),
            "contrôle C0 non autorisé dans la sortie : {:?}",
            texte
        );
    }
}
