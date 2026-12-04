//! Classification des séquences CSI (liste blanche) et re-sérialisation.

use crate::evenement::{Categorie, Gravite, Requete};
use crate::politique::Politique;

/// Modes ANSI (SM/RM, `CSI … h/l`) autorisés : IRM (4), LNM (20).
pub const MODES_ANSI: &[u16] = &[4, 20];

/// Modes privés DEC (`CSI ? … h/l`) autorisés.
///
/// Curseur et affichage : 1 (DECCKM), 5 (DECSCNM), 6 (DECOM), 7 (DECAWM),
/// 8 (DECARM), 12 (clignotement), 25 (DECTCEM), 66 (DECNKM).
/// Écran alternatif : 47, 1047, 1048, 1049.
/// Souris : 9, 1000, 1002, 1003, 1005, 1006, 1007, 1015, 1016.
/// Focus : 1004 (la réponse `CSI I`/`CSI O` est fixe, sans donnée serveur).
/// Collage entre crochets : 2004. Sortie synchronisée : 2026.
///
/// Volontairement exclus : 1001 (suivi de surbrillance, peut bloquer le
/// terminal), 3 (DECCOLM, redimensionne la fenêtre), 1036/1039 (meta),
/// 1034, 1035, 2027 et tous les autres.
pub const MODES_DEC: &[u16] = &[
    1, 5, 6, 7, 8, 9, 12, 25, 47, 66, 1000, 1002, 1003, 1004, 1005, 1006, 1007, 1015, 1016, 1047,
    1048, 1049, 2004, 2026,
];

/// Décision pour une séquence CSI.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DecisionCsi {
    Transmettre,
    /// Séquence de modes filtrée paramètre par paramètre.
    Modes {
        gardes: Vec<u16>,
        retires: Vec<u16>,
    },
    /// Requête d'état : la décision (politique, suspension, débit) est
    /// prise par le filtre.
    Req(Requete),
    Bloquer(Categorie, Gravite),
}

/// Sépare le marqueur privé (`<`, `=`, `>`, `?`) des intermédiaires
/// (vte collecte les deux dans le même tableau).
pub(crate) fn separer_prive(inter: &[u8]) -> (Option<u8>, &[u8]) {
    match inter.first() {
        Some(&m @ 0x3C..=0x3F) => (Some(m), &inter[1..]),
        _ => (None, inter),
    }
}

fn modes(params: &[Vec<u16>], liste: &[u16]) -> DecisionCsi {
    let mut gardes = Vec::new();
    let mut retires = Vec::new();
    for g in params {
        match g.as_slice() {
            [m] if liste.contains(m) => gardes.push(*m),
            _ => retires.extend_from_slice(g),
        }
    }
    DecisionCsi::Modes { gardes, retires }
}

/// Classe une séquence CSI.
pub(crate) fn classer(
    params: &[Vec<u16>],
    prive: Option<u8>,
    inter: &[u8],
    ignore: bool,
    action: char,
    pol: &Politique,
) -> DecisionCsi {
    use DecisionCsi::*;
    if ignore {
        return Bloquer(Categorie::SequenceMalformee, Gravite::Info);
    }
    let clavier = || {
        if pol.modes_clavier {
            Transmettre
        } else {
            Bloquer(Categorie::ModeClavier, Gravite::Info)
        }
    };
    let p0 = params.first().and_then(|g| g.first()).copied().unwrap_or(0);
    let p1 = params.get(1).and_then(|g| g.first()).copied().unwrap_or(0);
    match (prive, inter, action) {
        // Curseur, effacements, insertion/suppression, défilement, SGR,
        // tabulations, marges, sauvegarde/restauration du curseur.
        (
            None,
            [],
            'A' | 'B' | 'C' | 'D' | 'E' | 'F' | 'G' | 'H' | 'f' | 'd' | 'e' | 'a' | '`' | 'I' | 'Z'
            | 'J' | 'K' | 'X' | 'P' | '@' | 'L' | 'M' | 'S' | 'b' | 'g' | 'r' | 'm' | 's' | 'u',
        ) => Transmettre,
        // SD ; avec 5 paramètres, `CSI … T` est l'initialisation du suivi de
        // surbrillance souris (non autorisé).
        (None, [], 'T') if params.len() <= 1 => Transmettre,
        // DECSED / DECSEL.
        (Some(b'?'), [], 'J' | 'K') => Transmettre,
        (None, [], 'h' | 'l') => modes(params, MODES_ANSI),
        (Some(b'?'), [], 'h' | 'l') => modes(params, MODES_DEC),
        // DECSCUSR (forme du curseur), DECSTR (réinitialisation douce).
        (None, [b' '], 'q') | (None, [b'!'], 'p') => Transmettre,
        // Opérations de fenêtre.
        (None, [], 't') => match p0 {
            // Pile de titres : sans objet, le titre n'est jamais appliqué.
            22 | 23 => Bloquer(Categorie::PileTitres, Gravite::Info),
            20 | 21 => Bloquer(Categorie::RapportTitre, Gravite::Alerte),
            11 => Req(Requete::EtatFenetre),
            13 => Req(Requete::PositionFenetre),
            14 if p1 == 2 => Req(Requete::TailleFenetrePixels),
            14 => Req(Requete::TailleZonePixels),
            16 => Req(Requete::TailleCellulePixels),
            15 | 19 => Req(Requete::TailleEcran),
            18 => Req(Requete::TailleTexte),
            _ => Bloquer(Categorie::ControleFenetre, Gravite::Info),
        },
        // DA1 / DA2 / DA3.
        (None, [], 'c') => Req(Requete::Da1),
        (Some(b'>'), [], 'c') => Req(Requete::Da2),
        (Some(b'='), [], 'c') => Req(Requete::Da3),
        // DSR état / position du curseur.
        (None, [], 'n') if p0 == 5 => Req(Requete::EtatTerminal),
        (None, [], 'n') if p0 == 6 => Req(Requete::PositionCurseur),
        // DECXCPR, puis les autres DSR privés (imprimante, UDK, clavier,
        // schéma de couleurs…).
        (Some(b'?'), [], 'n') if p0 == 6 => Req(Requete::PositionCurseurEtendue),
        (Some(b'?'), [], 'n') => Req(Requete::DsrPrive),
        // DECRQM (ANSI et privé).
        (None | Some(b'?'), [b'$'], 'p') => Req(Requete::Decrqm),
        // XTVERSION.
        (Some(b'>'), [], 'q') => Req(Requete::Xtversion),
        // DECREQTPARM.
        (None, [], 'x') => Req(Requete::Decreqtparm),
        // Requête clavier kitty, XTQMODKEYS, XTSMGRAPHICS.
        (Some(b'?'), [], 'u') => Req(Requete::ClavierKitty),
        (Some(b'?'), [], 'm') => Req(Requete::Xtqmodkeys),
        (Some(b'?'), [], 'S') => Req(Requete::Xtsmgraphics),
        // Protocole clavier kitty (empiler, dépiler, fixer) et XTMODKEYS :
        // changent l'encodage du clavier, rien ne sort.
        (Some(b'>' | b'<' | b'='), [], 'u') | (Some(b'>'), [], 'm') => clavier(),
        // DECRQPSR, DECRQTSR.
        (None, [b'$'], 'w') => Req(Requete::Decrqpsr),
        (None, [b'$'], 'u') => Req(Requete::Decrqtsr),
        // DECRQCRA : lecture de l'écran par somme de contrôle. Jamais.
        (None, [b'*'], 'y') => Bloquer(Categorie::LectureEcran, Gravite::Alerte),
        // Media copy / contrôleur d'imprimante.
        (None | Some(b'?'), [], 'i') => Bloquer(Categorie::ImpressionMedia, Gravite::Alerte),
        _ => Bloquer(Categorie::CsiNonAutorisee, Gravite::Info),
    }
}

/// Écrit un entier décimal sans allocation.
pub(crate) fn ecrire_nombre(sortie: &mut Vec<u8>, mut n: u16) {
    let mut tampon = [0u8; 5];
    let mut i = tampon.len();
    loop {
        i -= 1;
        tampon[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    sortie.extend_from_slice(&tampon[i..]);
}

/// Écrit une liste de paramètres (`;` entre paramètres, `:` entre
/// sous-paramètres). Un unique paramètre nul est omis : vte ne distingue
/// pas `CSI c` de `CSI 0 c`, et la forme vide (valeur par défaut) est la
/// plus fidèle.
pub(crate) fn ecrire_params(sortie: &mut Vec<u8>, params: &[Vec<u16>]) {
    if let [g] = params
        && g.as_slice() == [0]
    {
        return;
    }
    for (i, g) in params.iter().enumerate() {
        if i > 0 {
            sortie.push(b';');
        }
        for (j, &v) in g.iter().enumerate() {
            if j > 0 {
                sortie.push(b':');
            }
            ecrire_nombre(sortie, v);
        }
    }
}

/// Re-sérialise une séquence CSI sous forme canonique.
pub(crate) fn ecrire_csi(
    sortie: &mut Vec<u8>,
    prive: Option<u8>,
    params: &[Vec<u16>],
    inter: &[u8],
    action: char,
) {
    sortie.extend_from_slice(b"\x1b[");
    if let Some(m) = prive {
        sortie.push(m);
    }
    ecrire_params(sortie, params);
    sortie.extend_from_slice(inter);
    // `action` vient de vte : toujours dans 0x40..=0x7E.
    sortie.push(action as u8);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nombres() {
        for n in [0u16, 7, 10, 255, 65535] {
            let mut v = Vec::new();
            ecrire_nombre(&mut v, n);
            assert_eq!(v, n.to_string().into_bytes());
        }
    }

    #[test]
    fn modes_filtres() {
        let d = modes(&[vec![1049], vec![1001], vec![2004]], MODES_DEC);
        assert_eq!(
            d,
            DecisionCsi::Modes {
                gardes: vec![1049, 2004],
                retires: vec![1001]
            }
        );
    }
}
