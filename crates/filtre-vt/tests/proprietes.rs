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
        b"2;t",
        b"7;file://h/tmp",
        b"133;D;1",
        b"11;?",
        b"4;1;#000",
        b"c",
        b">c",
        b"=c",
        b">q",
        b"6n",
        b"?u",
        b">1u",
        b"14t",
        b"22t",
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
    (any::<u8>(), any::<u8>(), 0usize..40).prop_map(|(r, o, plafond)| Politique {
        attributs_terminal: r & 1 != 0,
        position_curseur: r & 2 != 0,
        requete_modes: r & 4 != 0,
        taille_texte: r & 8 != 0,
        taille_pixels: r & 16 != 0,
        requete_clavier: r & 32 != 0,
        modes_clavier: r & 64 != 0,
        plafond_requetes: plafond,
        presse_papiers_ecriture: o & 1 != 0,
        sixel: o & 2 != 0,
        notifications: o & 4 != 0,
        hyperliens: if o & 8 != 0 {
            ModeHyperliens::Transmettre
        } else {
            ModeHyperliens::Retirer
        },
        ..Politique::strict()
    })
}

/// Séquences qui n'apparaissent dans la sortie sous aucune politique.
const JAMAIS: &[&[u8]] = &[
    b"\x1b[21t",
    b"\x1b[20t",
    b"\x1b[22t",
    b"\x1b[22;0t",
    b"\x1b[22;1t",
    b"\x1b[22;2t",
    b"\x1b[23t",
    b"\x1b[23;0t",
    b"\x1b[23;1t",
    b"\x1b[23;2t",
    b"\x1bP$q",
    b"\x1bP+q",
    b"\x1b]52;c;?",
    b"\x1b_",
    b"\x1b]1337",
    b"\x1b]0;",
    b"\x1b]1;",
    b"\x1b]2;",
    b"\x1b]4",
    b"\x1b]1",
    b"\x1b]7",
    b"\x1b[=c",
    b"\x1b[>q",
    b"\x1bZ",
];

/// Requêtes du profil standard.
const REQUETES: &[&[u8]] = &[
    b"\x1b[c",
    b"\x1b[>c",
    b"\x1b[5n",
    b"\x1b[6n",
    b"\x1b[?6n",
    b"\x1b[?u",
    b"\x1b[18t",
    b"\x1b[14t",
    b"\x1b[16t",
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn invariants_de_sortie(e in flux(), p in politiques()) {
        let s = avec(p, &e);
        verifier_invariants(&s.octets);
        // Jamais de séquence « jamais assouplissable » en sortie.
        for interdit in JAMAIS {
            prop_assert!(!contient(&s.octets, interdit), "{:?}", String::from_utf8_lossy(interdit));
        }
    }

    #[test]
    fn aucune_requete_en_strict_ni_suspendu(e in flux(), p in politiques()) {
        let s = strict(&e);
        // Strict : pas de changement d'encodage du clavier non plus.
        prop_assert!(!contient(&s.octets, b"\x1b[>1u") && !contient(&s.octets, b"\x1b[>m"));
        let mut f = Filtre::new(p);
        f.suspendre_requetes(true);
        let suspendu = f.traiter(&e);
        for sortie in [&s.octets, &suspendu.octets] {
            for r in REQUETES {
                prop_assert!(!contient(sortie, r));
            }
        }
    }

    #[test]
    fn debit_respecte(e in flux(), p in politiques()) {
        // Flux courts (< une tranche) : au plus `plafond` requêtes en sortie.
        let plafond = p.plafond_requetes;
        let s = avec(p, &e);
        let n: usize = REQUETES.iter().map(|r| s.octets.windows(r.len()).filter(|w| w == r).count()).sum();
        prop_assert!(n <= plafond, "{} > {}", n, plafond);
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
