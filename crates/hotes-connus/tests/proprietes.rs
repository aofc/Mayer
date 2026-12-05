//! Propriétés : jamais de panique, conservation exacte, aller-retour.

// Fonctions d'aide des tests : `unwrap` y est voulu (échec = test rouge).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod commun;

use commun::vecteurs::*;
use commun::{MAINTENANT, cle};
use hotes_connus::{ClePublique, Decision, Hote, HotesConnus, OptionsAjout, decider};
use proptest::prelude::*;

/// Morceaux de lignes plausibles, pour atteindre les chemins profonds.
fn morceau() -> impl Strategy<Value = String> {
    let cles: Vec<String> = TOUS
        .iter()
        .map(|v| v.texte.to_string())
        .chain([CERT_USAGER.to_string(), CERT_EXPIRE.to_string()])
        .collect();
    prop_oneof![
        proptest::sample::select(cles),
        Just("@cert-authority".to_string()),
        Just("@revoked".to_string()),
        Just("|1|/xUGAGRfb0vNMBt2VJnxKbIA3N4=|IoqOlF3NcxZEpm5BBgkiIEjtTDk=".to_string()),
        "[a-z*?!,\\[\\]:0-9.]{0,20}",
        "[ \t#\r]{0,3}",
        "\\PC{0,10}",
    ]
}

fn ligne() -> impl Strategy<Value = String> {
    proptest::collection::vec(morceau(), 0..6).prop_map(|m| m.join(" "))
}

fn nom_hote() -> impl Strategy<Value = String> {
    "[a-z0-9][a-z0-9.:-]{0,30}"
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Octets arbitraires : jamais de panique, conservation exacte.
    #[test]
    fn octets_arbitraires(o in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let f = HotesConnus::analyser(&o).unwrap();
        prop_assert_eq!(f.octets(), o);
    }

    /// Lignes plausibles : conservation exacte, décisions sans panique.
    #[test]
    fn lignes_plausibles(
        lignes in proptest::collection::vec(ligne(), 0..12),
        saut in any::<bool>(),
        nom in nom_hote(),
        port in 1u16..,
        presentee in proptest::sample::select(TOUS.to_vec()),
        maintenant in any::<u64>(),
    ) {
        let mut texte = lignes.join("\n");
        if saut { texte.push('\n'); }
        let f = HotesConnus::analyser(texte.as_bytes()).unwrap();
        prop_assert_eq!(f.octets(), texte.as_bytes());
        let h = Hote::nouveau(&nom, port).unwrap();
        let _ = f.decider(&h, &cle(presentee.texte), maintenant);
        let mut g = f.clone();
        let _ = g.retirer(&h);
        let _ = g.remplacer(&h, &cle(ED25519.texte), &OptionsAjout::default()).unwrap();
        prop_assert_eq!(g.decider(&h, &cle(ED25519.texte), 0) == Decision::Revoquee
            || g.decider(&h, &cle(ED25519.texte), 0) == Decision::Connue, true);
    }

    /// Blobs arbitraires et mutations de blobs valides : jamais de panique ;
    /// une clé acceptée se réanalyse à l'identique.
    #[test]
    fn blobs(
        source in proptest::sample::select(TOUS.to_vec()),
        mutations in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..4),
        coupe in any::<prop::sample::Index>(),
        couper in any::<bool>(),
    ) {
        let mut b = cle(source.texte).blob().to_vec();
        for (i, o) in mutations {
            let i = i.index(b.len());
            b[i] = o;
        }
        if couper {
            b.truncate(coupe.index(b.len() + 1));
        }
        if let Ok(k) = ClePublique::depuis_blob(&b) {
            prop_assert_eq!(k.blob(), &b[..]);
            prop_assert_eq!(ClePublique::depuis_texte_openssh(&k.vers_texte_openssh()).unwrap(), k.clone());
            let _ = k.art_visuel();
            prop_assert!(k.empreinte().to_string().starts_with("SHA256:"));
        }
    }

    /// Aller-retour : des entrées ajoutées (hachées ou non) se relisent et
    /// donnent « connue » pour leur hôte, et seulement pour lui.
    #[test]
    fn aller_retour(
        entrees in proptest::collection::vec(
            (nom_hote(), 1u16.., proptest::sample::select(TOUS[..8].to_vec()), any::<bool>(), proptest::option::of("[a-z ]{0,12}")),
            1..8,
        ),
    ) {
        let mut f = HotesConnus::vide();
        let mut attendus = Vec::new();
        for (nom, port, v, hacher, commentaire) in &entrees {
            let h = Hote::nouveau(nom, *port).unwrap();
            let k = cle(v.texte);
            f.ajouter(&h, &k, &OptionsAjout { hacher: *hacher, commentaire: commentaire.clone() }).unwrap();
            attendus.push((h, k));
        }
        let octets = f.octets();
        let relu = HotesConnus::analyser(&octets).unwrap();
        prop_assert_eq!(relu.octets(), octets);
        prop_assert_eq!(relu.entrees().count(), f.entrees().count());
        for (h, k) in &attendus {
            prop_assert_eq!(decider(&[&relu], h, k, MAINTENANT), Decision::Connue);
        }
        let inconnu = Hote::nouveau("jamais-vu.invalid", 22).unwrap();
        let est_inconnue = matches!(
            relu.decider(&inconnu, &attendus[0].1, MAINTENANT),
            Decision::Inconnue { .. }
        );
        prop_assert!(est_inconnue);
    }
}
