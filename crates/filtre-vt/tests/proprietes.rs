//! Tests de propriétés (proptest) : invariants de sécurité, indépendance
//! vis-à-vis du découpage en paquets, idempotence.

mod commun;

use commun::*;
use filtre_vt::{Filtre, Genre, ModeHyperliens, Politique, proteger_collage};
use proptest::prelude::*;

/// Fragments « intéressants » mêlés à des octets aléatoires.
fn fragment() -> impl Strategy<Value = Vec<u8>> {
    let vocab: Vec<&'static [u8]> = vec![
        b"\x1b",
        b"\x1b[",
        b"\x1b]",
        b"\x1bP",
        b"\x1b_",
        b"\x1b^",
        b"\x1bX",
        b"\x1b\\",
        b"\x07",
        b"\x18",
        b"\x05",
        b"\x9b",
        b"\xc2\x9b",
        b"\xc2\x9d",
        b";",
        b":",
        b"?",
        b">",
        b"$",
        b"21t",
        b"52;c;?",
        b"52;c;aGk=",
        b"8;;https://a.fr/",
        b"0;titre",
        b"1049h",
        b"38;2;1;2;3m",
        b"$q",
        b"+q",
        b"q#0~~",
        b"Gf=1;AA",
        b"1337;File=name=YQ==:AA",
        "\u{202E}".as_bytes(),
        "é".as_bytes(),
        b"\x1f\x8b\x08",
        b"\0",
        b"\xff",
    ];
    prop_oneof![
        proptest::sample::select(vocab).prop_map(<[u8]>::to_vec),
        proptest::collection::vec(any::<u8>(), 0..8),
        "[ -~]{0,8}".prop_map(String::into_bytes),
    ]
}

fn flux() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(fragment(), 0..40).prop_map(|v| v.concat())
}

fn politiques() -> impl Strategy<Value = Politique> {
    (any::<bool>(), any::<bool>(), any::<bool>(), any::<bool>()).prop_map(|(a, b, c, d)| {
        Politique {
            rapports_etat: a,
            presse_papiers_ecriture: b,
            sixel: c,
            hyperliens: if d {
                ModeHyperliens::Transmettre
            } else {
                ModeHyperliens::Retirer
            },
            ..Politique::strict()
        }
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn invariants_de_sortie(e in flux(), p in politiques()) {
        let s = avec(p, &e);
        verifier_invariants(&s.octets);
        // Jamais de séquence « jamais assouplissable » en sortie.
        for interdit in [&b"\x1b[21t"[..], b"\x1b[20t", b"\x1bP$q", b"\x1bP+q", b"\x1b]52;c;?", b"\x1b_", b"\x1b]1337"] {
            prop_assert!(!contient(&s.octets, interdit));
        }
    }

    #[test]
    fn independance_du_decoupage(e in flux(), coupes in proptest::collection::vec(any::<prop::sample::Index>(), 0..6)) {
        let reference = strict(&e).octets;
        let mut positions: Vec<usize> = coupes.iter().map(|i| i.index(e.len() + 1)).collect();
        positions.sort_unstable();
        let mut f = Filtre::default();
        let mut sortie = Vec::new();
        let mut debut = 0;
        for p in positions.into_iter().chain([e.len()]) {
            sortie.extend(f.traiter(&e[debut..p]).octets);
            debut = p;
        }
        prop_assert_eq!(sortie, reference);
    }

    #[test]
    fn idempotence(e in flux(), p in politiques()) {
        let premier = avec(p.clone(), &e);
        let second = avec(p, &premier.octets);
        prop_assert_eq!(&second.octets, &premier.octets);
        // La sortie, refiltrée, ne déclenche aucun blocage.
        let bloquees: Vec<_> = second.evenements.iter()
            .filter(|ev| matches!(ev.genre, Genre::SequenceBloquee { .. } | Genre::ControlesRetires { .. }))
            .collect();
        prop_assert!(bloquees.is_empty(), "{:?}", bloquees);
    }

    #[test]
    fn collage_sans_controles(t in any::<String>()) {
        let c = proteger_collage(&t);
        prop_assert!(!c.texte.contains("\x1b[201~"));
        prop_assert!(c.texte.chars().all(|ch| !ch.is_control() || matches!(ch, '\t' | '\n' | '\r')));
        prop_assert!(c.texte.chars().all(|ch| !filtre_vt::est_controle_bidi(ch)));
    }
}
