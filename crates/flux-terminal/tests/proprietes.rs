//! Propriétés du découpage en trames (proptest), sur la sortie réelle de
//! filtre-vt :
//! - aucune perte ni réordonnancement : la concaténation des trames est
//!   exactement ce que le filtre produit pour le flux entier, quel que soit
//!   le découpage en paquets (frontières UTF-8 quelconques comprises) et
//!   quels que soient la taille de trame et le rythme d'arrivée ;
//! - trames autonomes : chacune est de l'UTF-8 valide, et, refiltrée seule
//!   par un filtre neuf, se reproduit à l'identique (oracle indépendant de
//!   l'automate du conduit : une trame qui couperait un caractère ou une
//!   séquence perdrait ou altérerait des octets au refiltrage).

// Code de test : `unwrap` y signale un échec (clippy ne l'autorise d'office
// que dans les fonctions `#[test]`, pas dans leurs fonctions d'appui).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, Instant};

use filtre_vt::{Filtre, ModeHyperliens, Politique};
use flux_terminal::{Coalesceur, Reglages, Trame};
use proptest::prelude::*;

fn fragment() -> impl Strategy<Value = Vec<u8>> {
    let vocab: Vec<&'static [u8]> = vec![
        b"\x1b",
        b"\x1b[",
        b"\x1b]",
        b"\x1bP",
        b"\x1b\\",
        b"\x07",
        b"\x18",
        b"\x9b",
        b"\xc2\x9b",
        b";",
        b"?",
        b">",
        b"1;31m",
        b"38;2;1;2;3m",
        b"?2004h",
        b"?1049;2004l",
        b"c",
        b"6n",
        b"?u",
        b"18t",
        b"0;titre",
        b"52;c;aGk=",
        b"8;;https://a.fr/",
        b"7;file://h/tmp",
        b"133;D;1",
        b"q#0;2;0;0;0#0~~@@vv",
        b"(0",
        b"#8",
        "é".as_bytes(),
        "€".as_bytes(),
        "😀".as_bytes(),
        "\u{202E}".as_bytes(),
        b"\r\n",
        b"\0",
        b"\xff",
    ];
    prop_oneof![
        proptest::sample::select(vocab).prop_map(<[u8]>::to_vec),
        proptest::collection::vec(any::<u8>(), 0..6),
        any::<String>().prop_map(String::into_bytes),
        "[ -~]{0,12}".prop_map(String::into_bytes),
    ]
}

fn flux() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(fragment(), 0..60).prop_map(|v| v.concat())
}

/// Politiques variées. Hyperliens toujours retirés : une fermeture OSC 8
/// isolée n'est pas ré-émise par un filtre neuf, ce qui fausserait l'oracle
/// de refiltrage (sans rapport avec le découpage).
fn politiques() -> impl Strategy<Value = Politique> {
    (any::<u8>(), any::<bool>(), 0usize..40).prop_map(|(r, sixel, plafond)| Politique {
        attributs_terminal: r & 1 != 0,
        position_curseur: r & 2 != 0,
        requete_modes: r & 4 != 0,
        taille_texte: r & 8 != 0,
        requete_clavier: r & 16 != 0,
        modes_clavier: r & 32 != 0,
        presse_papiers_ecriture: r & 64 != 0,
        notifications: r & 128 != 0,
        sixel,
        plafond_requetes: plafond,
        hyperliens: ModeHyperliens::Retirer,
        ..Politique::strict()
    })
}

/// Fait passer `entree`, découpée aux `coupes`, par filtre + coalesceur,
/// avec des arrivées espacées de `ecarts` millisecondes.
fn passer(
    p: &Politique,
    entree: &[u8],
    coupes: &[usize],
    ecarts: &[u64],
    taille_trame: usize,
) -> Vec<Trame> {
    let mut f = Filtre::new(p.clone());
    let reglages = Reglages {
        taille_trame,
        delai_coalescence: Duration::from_millis(8),
        max_evenements_trame: 4,
        ..Reglages::default()
    };
    let mut c = Coalesceur::nouveau(&reglages, p);
    let mut t = Instant::now();
    let mut trames = Vec::new();
    let mut debut = 0;
    for (k, &fin) in coupes.iter().chain([&entree.len()]).enumerate() {
        t += Duration::from_millis(ecarts.get(k).copied().unwrap_or(1));
        let s = f.traiter(&entree[debut..fin]);
        c.ajouter(&s.octets, s.evenements);
        while let Some(tr) = c.extraire(t) {
            trames.push(tr);
        }
        debut = fin;
    }
    while let Some(tr) = c.vider() {
        trames.push(tr);
    }
    trames
}

fn coupes(n: usize, idx: &[prop::sample::Index]) -> Vec<usize> {
    let mut v: Vec<usize> = idx.iter().map(|i| i.index(n + 1)).collect();
    v.sort_unstable();
    v
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1500))]

    #[test]
    fn aucune_perte_ni_reordonnancement(
        e in flux(),
        p in politiques(),
        idx in proptest::collection::vec(any::<prop::sample::Index>(), 0..12),
        ecarts in proptest::collection::vec(0u64..20, 0..13),
        taille in 1usize..64,
    ) {
        let reference = Filtre::new(p.clone()).traiter(&e).octets;
        let trames = passer(&p, &e, &coupes(e.len(), &idx), &ecarts, taille);
        let concat: Vec<u8> = trames.iter().flat_map(|t| t.octets.iter().copied()).collect();
        prop_assert_eq!(concat, reference);
    }

    #[test]
    fn trames_autonomes(
        e in flux(),
        p in politiques(),
        idx in proptest::collection::vec(any::<prop::sample::Index>(), 0..12),
        ecarts in proptest::collection::vec(0u64..20, 0..13),
        taille in 1usize..64,
    ) {
        let trames = passer(&p, &e, &coupes(e.len(), &idx), &ecarts, taille);
        let n = trames.len();
        for (k, t) in trames.iter().enumerate() {
            prop_assert!(t.texte().is_ok(), "trame {} : UTF-8 invalide", k);
            if t.sequence_coupee {
                // Seulement en fin de flux, sur une image sixel inachevée.
                prop_assert!(k + 1 == n && p.sixel, "trame {} coupée", k);
                continue;
            }
            // Au-delà de la taille de trame : une seule unité entière
            // (séquence, ou caractère multi-octets plus long que la trame).
            if t.octets.len() > taille {
                let un_caractere = t.texte().is_ok_and(|s| s.chars().count() == 1);
                prop_assert!(t.octets[0] == 0x1b || un_caractere, "trame {} trop longue", k);
            }
            let refiltre = Filtre::new(p.clone()).traiter(&t.octets).octets;
            prop_assert_eq!(&refiltre, &t.octets, "trame {} non autonome", k);
        }
    }

    /// Texte Unicode quelconque, coupé n'importe où (y compris au milieu
    /// d'un caractère multi-octets) : chaque trame est de l'UTF-8 valide et
    /// le texte est restitué à l'identique (il est sûr, le filtre ne change
    /// rien).
    #[test]
    fn frontieres_utf8_quelconques(
        t in "[a-zà-ÿ€😀中 ]{0,80}",
        idx in proptest::collection::vec(any::<prop::sample::Index>(), 0..20),
        taille in 1usize..16,
    ) {
        let e = t.as_bytes();
        let trames = passer(&Politique::strict(), e, &coupes(e.len(), &idx), &[], taille);
        let mut concat = String::new();
        for tr in &trames {
            concat.push_str(tr.texte().map_err(|x| TestCaseError::fail(x.to_string()))?);
        }
        prop_assert_eq!(concat, t);
    }
}
