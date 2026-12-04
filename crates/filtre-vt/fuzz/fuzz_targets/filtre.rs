//! Cible de fuzzing du filtre : octets arbitraires, découpage arbitraire,
//! politique arbitraire, suspension des requêtes arbitraire. Vérifie les
//! invariants de sécurité, l'indépendance vis-à-vis du découpage,
//! l'idempotence et le plafond de requêtes.
#![no_main]

use filtre_vt::{Filtre, Genre, ModeHyperliens, Politique};
use libfuzzer_sys::fuzz_target;

fn politique(r: u8, o: u8) -> Politique {
    Politique {
        attributs_terminal: r & 1 != 0,
        position_curseur: r & 2 != 0,
        requete_modes: r & 4 != 0,
        taille_texte: r & 8 != 0,
        taille_pixels: r & 16 != 0,
        requete_clavier: r & 32 != 0,
        modes_clavier: r & 64 != 0,
        plafond_requetes: if r & 128 != 0 { 32 } else { 3 },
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

/// Requêtes transmissibles (profil standard).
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

fn contient(b: &[u8], a: &[u8]) -> bool {
    b.windows(a.len()).any(|w| w == a)
}

fuzz_target!(|donnees: &[u8]| {
    if donnees.len() < 3 {
        return;
    }
    let p = politique(donnees[0], donnees[1]);
    let suspendre = donnees[1] & 1 != 0;
    let pas = usize::from(donnees[2]).max(1);
    let entree = &donnees[3..];

    // Un seul bloc.
    let mut f = Filtre::new(p.clone());
    f.suspendre_requetes(suspendre);
    let reference = f.traiter(entree);

    // Paquets de taille `pas`.
    let mut f = Filtre::new(p.clone());
    f.suspendre_requetes(suspendre);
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
        b"\x1b]0",
        b"\x1b]1",
        b"\x1b]2",
        b"\x1b]4",
        b"\x1b]7",
        b"\x1b[22t",
        b"\x1b[22;0t",
        b"\x1b[22;1t",
        b"\x1b[22;2t",
        b"\x1b[23t",
        b"\x1b[23;0t",
        b"\x1b[23;1t",
        b"\x1b[23;2t",
        b"\x1b[=c",
        b"\x1b[>q",
        b"\x1bZ",
    ] {
        assert!(!contient(&reference.octets, interdit));
    }

    // Suspension : aucune requête ; sinon, au plus le plafond (entrées
    // courtes : une seule tranche de débit).
    let n: usize = REQUETES
        .iter()
        .map(|r| reference.octets.windows(r.len()).filter(|w| w == r).count())
        .sum();
    if suspendre {
        assert_eq!(n, 0, "requête transmise pendant la suspension");
    } else if entree.len() < filtre_vt::TRANCHE_DEBIT as usize {
        assert!(n <= p.plafond_requetes, "plafond de requêtes dépassé");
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
