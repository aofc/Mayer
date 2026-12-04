//! Cible de fuzzing du filtre : octets arbitraires, découpage arbitraire,
//! politique arbitraire. Vérifie les invariants de sécurité, l'indépendance
//! vis-à-vis du découpage et l'idempotence.
#![no_main]

use filtre_vt::{Filtre, Genre, ModeHyperliens, Politique};
use libfuzzer_sys::fuzz_target;

fn politique(o: u8) -> Politique {
    Politique {
        rapports_etat: o & 1 != 0,
        requetes_couleurs: o & 2 != 0,
        presse_papiers_ecriture: o & 4 != 0,
        notifications: o & 8 != 0,
        sixel: o & 16 != 0,
        hyperliens: if o & 32 != 0 {
            ModeHyperliens::Transmettre
        } else {
            ModeHyperliens::Retirer
        },
        detection_binaire: o & 64 != 0,
        seuil_reprise_binaire: 32,
        taille_max_sixel: 64,
        ..Politique::strict()
    }
}

fn contient(b: &[u8], a: &[u8]) -> bool {
    b.windows(a.len()).any(|w| w == a)
}

fuzz_target!(|donnees: &[u8]| {
    if donnees.len() < 2 {
        return;
    }
    let p = politique(donnees[0]);
    let pas = usize::from(donnees[1]).max(1);
    let entree = &donnees[2..];

    // Un seul bloc.
    let reference = Filtre::new(p.clone()).traiter(entree);

    // Paquets de taille `pas`.
    let mut f = Filtre::new(p.clone());
    let mut decoupe = Vec::new();
    for morceau in entree.chunks(pas) {
        decoupe.extend(f.traiter(morceau).octets);
    }
    assert_eq!(decoupe, reference.octets, "dépend du découpage");

    // Invariants de sortie.
    let texte = std::str::from_utf8(&reference.octets).expect("UTF-8 invalide en sortie");
    for c in texte.chars() {
        assert!(!('\u{7f}'..='\u{9f}').contains(&c), "C1/DEL en sortie");
        assert!(
            !matches!(c, '\0'..='\u{6}' | '\u{10}'..='\u{1a}' | '\u{1c}'..='\u{1f}'),
            "C0 interdit en sortie"
        );
    }
    for interdit in [
        &b"\x1b[21t"[..],
        b"\x1b[20t",
        b"\x1bP$q",
        b"\x1bP+q",
        b"\x1b]52;c;?",
        b"\x1b_",
        b"\x1b^",
        b"\x1bX",
        b"\x1b]1337",
        b"\x1b]50",
    ] {
        assert!(!contient(&reference.octets, interdit));
    }

    // Idempotence : la sortie refiltrée est identique et ne bloque rien.
    let mut p2 = p;
    p2.detection_binaire = false;
    let second = Filtre::new(p2).traiter(&reference.octets);
    assert_eq!(second.octets, reference.octets, "non idempotent");
    assert!(
        !second.evenements.iter().any(|e| matches!(
            e.genre,
            Genre::SequenceBloquee { .. } | Genre::ControlesRetires { .. }
        )),
        "la sortie contient encore des séquences bloquables"
    );
});
