//! Tests unitaires par catégorie de séquences.

mod commun;

use commun::*;
use filtre_vt::{
    Categorie, Filtre, Genre, Gravite, ModeHyperliens, Politique, TypeBinaire, apercu_echappe,
};

// ---------------------------------------------------------------- texte ---

#[test]
fn texte_simple_et_utf8() {
    let e = "Bonjour é 漢字 🚀\r\n".as_bytes();
    let s = strict(e);
    assert_eq!(s.octets, e);
    assert!(s.evenements.is_empty());
}

#[test]
fn utf8_coupe_entre_paquets() {
    let e = "é🚀".as_bytes();
    let s = octet_par_octet(Politique::strict(), e);
    assert_eq!(s.octets, e);
}

#[test]
fn utf8_invalide_remplace() {
    let s = strict(b"a\xffb");
    assert_eq!(s.octets, "a\u{FFFD}b".as_bytes());
}

// ------------------------------------------------------------------- C0 ---

#[test]
fn c0_autorises() {
    let e = b"\x07\x08\t\n\x0b\x0c\r\x0e\x0f";
    assert_eq!(strict(e).octets, e);
}

#[test]
fn c0_retires_agreges() {
    let s = strict(b"a\x01b\x02c\x7fd");
    assert_eq!(s.octets, b"abcd");
    assert_eq!(s.evenements.len(), 1);
    assert_eq!(s.evenements[0].position, 1);
    assert!(matches!(
        s.evenements[0].genre,
        Genre::ControlesRetires { c0: 3, c1: 0 }
    ));
}

#[test]
fn enq_bloque_alerte() {
    let s = strict(b"x\x05y");
    assert_eq!(s.octets, b"xy");
    assert!(a_categorie(&s, |c| *c == Categorie::Enq));
    assert_eq!(s.evenements[0].gravite, Gravite::Alerte);
    assert_eq!(s.evenements[0].position, 1);
}

#[test]
fn c1_brut_et_encode_retires() {
    // 0x9B brut (CSI 8 bits) puis U+009B encodé en UTF-8.
    let s = strict(b"\x9b21t|\xc2\x9b21t");
    assert_eq!(s.octets, b"21t|21t");
    assert!(
        s.evenements
            .iter()
            .any(|e| matches!(e.genre, Genre::ControlesRetires { c1: 2, .. }))
    );
}

#[test]
fn c1_encode_coupe_entre_paquets() {
    let s = octet_par_octet(Politique::strict(), b"\xc2\x9d0;x\x07");
    verifier_invariants(&s.octets);
    assert!(!contient(&s.octets, "\u{9d}".as_bytes()));
}

// ------------------------------------------------------------------ SGR ---

#[test]
fn sgr_16_256_truecolor() {
    for e in [
        &b"\x1b[1;31;42m"[..],
        b"\x1b[38;5;196m",
        b"\x1b[48;2;10;20;30m",
        b"\x1b[38:2:0:10:20:30m",
        b"\x1b[4:3m",
        b"\x1b[58;5;3m",
    ] {
        let s = strict(e);
        assert_eq!(s.octets, e, "{}", apercu_echappe(e));
        assert!(s.evenements.is_empty());
    }
}

#[test]
fn sgr_sans_parametre_canonique() {
    assert_eq!(strict(b"\x1b[0m").octets, b"\x1b[m");
}

// --------------------------------------------------- curseur / effacement ---

#[test]
fn curseur_et_effacements() {
    for e in [
        &b"\x1b[10;20H"[..],
        b"\x1b[3A",
        b"\x1b[2J",
        b"\x1b[1K",
        b"\x1b[?2J",
        b"\x1b[5X",
        b"\x1b[2P",
        b"\x1b[1;24r",
        b"\x1b[3 q",
        b"\x1b[!p",
        b"\x1b7",
        b"\x1b8",
        b"\x1bM",
        b"\x1b(0",
        b"\x1b(B",
        b"\x1b#8",
        b"\x1b[22;0t",
        b"\x1b[23;0t",
    ] {
        let s = strict(e);
        assert_eq!(s.octets, e, "{}", apercu_echappe(e));
        assert!(s.evenements.is_empty(), "{}", apercu_echappe(e));
    }
}

// ---------------------------------------------------------------- modes ---

#[test]
fn modes_autorises() {
    for e in [
        &b"\x1b[?1049h"[..],
        b"\x1b[?1049l",
        b"\x1b[?25l",
        b"\x1b[?1000h",
        b"\x1b[?1002h",
        b"\x1b[?1003h",
        b"\x1b[?1006h",
        b"\x1b[?2004h",
        b"\x1b[?2026h",
        b"\x1b[4h",
    ] {
        let s = strict(e);
        assert_eq!(s.octets, e, "{}", apercu_echappe(e));
        assert!(s.evenements.is_empty());
    }
}

#[test]
fn modes_filtres_parametre_par_parametre() {
    let s = strict(b"\x1b[?1049;1001;2004h");
    assert_eq!(s.octets, b"\x1b[?1049;2004h");
    assert!(a_categorie(&s, |c| matches!(
        c,
        Categorie::ModeNonAutorise { modes, prive: true } if modes == &vec![1001]
    )));
}

#[test]
fn mode_entierement_refuse() {
    let s = strict(b"\x1b[?3h");
    assert!(s.octets.is_empty());
    assert_eq!(s.evenements.len(), 1);
}

// ------------------------------------------------------------- rapports ---

#[test]
fn rapports_bloques_en_strict() {
    for e in [
        &b"\x1b[c"[..],
        b"\x1b[>c",
        b"\x1b[=c",
        b"\x1b[5n",
        b"\x1b[6n",
        b"\x1b[?6n",
        b"\x1b[?2004$p",
        b"\x1b[4$p",
        b"\x1b[>q",
        b"\x1b[x",
        b"\x1b[?u",
        b"\x1b[18t",
        b"\x1b[14t",
        b"\x1bZ",
    ] {
        let s = strict(e);
        assert!(s.octets.is_empty(), "{}", apercu_echappe(e));
        assert_eq!(
            categories(&s),
            vec![Categorie::RapportEtat],
            "{}",
            apercu_echappe(e)
        );
        // Octets bruts et position présents dans l'événement.
        match &s.evenements[0].genre {
            Genre::SequenceBloquee {
                octets, longueur, ..
            } => {
                assert_eq!(octets, e);
                assert_eq!(*longueur, e.len());
            }
            _ => unreachable!(),
        }
        assert_eq!(s.evenements[0].position, 0);
    }
}

#[test]
fn rapports_autorises_en_profil_compatible() {
    for e in [&b"\x1b[c"[..], b"\x1b[6n", b"\x1b[>c", b"\x1b[18t"] {
        let s = avec(Politique::compatible(), e);
        assert_eq!(s.octets, e);
        assert!(s.evenements.is_empty());
    }
}

#[test]
fn rapports_jamais_assouplis() {
    let p = Politique {
        rapports_etat: true,
        requetes_couleurs: true,
        presse_papiers_ecriture: true,
        notifications: true,
        sixel: true,
        hyperliens: ModeHyperliens::Transmettre,
        ..Politique::strict()
    };
    for (e, cat) in [
        (&b"\x1b[21t"[..], Categorie::RapportTitre),
        (b"\x1b[20t", Categorie::RapportTitre),
        (b"\x1bP$qm\x1b\\", Categorie::Decrqss),
        (b"\x1bP+q544e\x1b\\", Categorie::Xtgettcap),
        (b"\x1b[1;1;1;1;1;1*y", Categorie::LectureEcran),
        (b"\x1b]52;c;?\x07", Categorie::PressePapiersLecture),
    ] {
        let s = avec(p.clone(), e);
        assert!(
            !contient(&s.octets, &e[..e.len().min(4)]),
            "{}",
            apercu_echappe(e)
        );
        assert_eq!(categories(&s), vec![cat], "{}", apercu_echappe(e));
    }
    let s = avec(p, b"\x05");
    assert_eq!(categories(&s), vec![Categorie::Enq]);
}

#[test]
fn controle_fenetre_bloque() {
    let s = strict(b"\x1b[8;100;300t\x1b[3;0;0t");
    assert!(s.octets.is_empty());
    assert_eq!(
        categories(&s),
        vec![Categorie::ControleFenetre, Categorie::ControleFenetre]
    );
}

#[test]
fn impression_media() {
    let s = strict(b"\x1b[5i");
    assert_eq!(categories(&s), vec![Categorie::ImpressionMedia]);
}

// ---------------------------------------------------------------- titres ---

#[test]
fn titre_nettoye() {
    let s = strict(b"\x1b]0;mon \x9b\xe2\x80\xaetitre\x1b\\");
    // L'octet C1 brut devient U+FFFD (inoffensif), le RLO est retiré.
    assert_eq!(s.octets, "\x1b]0;mon \u{FFFD}titre\x1b\\".as_bytes());
}

#[test]
fn titre_avec_point_virgule_et_bel() {
    let s = strict(b"\x1b]2;a;b\x07");
    assert_eq!(s.octets, b"\x1b]2;a;b\x07");
}

#[test]
fn titre_borne() {
    let mut e = b"\x1b]2;".to_vec();
    e.extend(std::iter::repeat_n(b'x', 1000));
    e.push(7);
    let s = strict(&e);
    assert_eq!(s.octets.len(), 4 + 256 + 1);
}

#[test]
fn titre_desactive() {
    let p = Politique {
        titres: false,
        ..Politique::strict()
    };
    let s = avec(p, b"\x1b]2;x\x07");
    assert!(s.octets.is_empty());
    assert_eq!(categories(&s), vec![Categorie::OscNonAutorisee]);
}

// ------------------------------------------------------------- couleurs ---

#[test]
fn couleurs_ecriture_et_requete() {
    let s = strict(b"\x1b]4;1;rgb:ff/00/00\x1b\\\x1b]104\x07");
    assert_eq!(s.octets, b"\x1b]4;1;rgb:ff/00/00\x1b\\\x1b]104\x07");
    let s = strict(b"\x1b]11;?\x07");
    assert!(s.octets.is_empty());
    assert_eq!(categories(&s), vec![Categorie::RequeteCouleur]);
    let s = avec(Politique::compatible(), b"\x1b]11;?\x07");
    assert_eq!(s.octets, b"\x1b]11;?\x07");
}

// ----------------------------------------------------------- hyperliens ---

#[test]
fn hyperlien_retire_url_exposee() {
    let s = strict(b"voir \x1b]8;;https://exemple.fr/doc\x1b\\la doc\x1b]8;;\x1b\\ !");
    assert_eq!(s.octets, b"voir la doc !");
    let h = s
        .evenements
        .iter()
        .find_map(|e| match &e.genre {
            Genre::Hyperlien {
                url,
                texte,
                transmis,
                trompeur,
            } => Some((url.clone(), texte.clone(), *transmis, *trompeur, e.position)),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        h,
        (
            "https://exemple.fr/doc".into(),
            "la doc".into(),
            false,
            false,
            5
        )
    );
}

#[test]
fn hyperlien_trompeur_alerte() {
    let s = strict(b"\x1b]8;;https://evil.example/\x07https://banque.fr\x1b]8;;\x07");
    let e = s
        .evenements
        .iter()
        .find(|e| matches!(e.genre, Genre::Hyperlien { .. }))
        .unwrap();
    assert_eq!(e.gravite, Gravite::Alerte);
    assert!(matches!(e.genre, Genre::Hyperlien { trompeur: true, .. }));
}

#[test]
fn hyperlien_transmis_selon_schema() {
    let p = Politique {
        hyperliens: ModeHyperliens::Transmettre,
        ..Politique::strict()
    };
    let s = avec(p.clone(), b"\x1b]8;id=1;https://a.fr/\x1b\\a\x1b]8;;\x1b\\");
    assert_eq!(s.octets, b"\x1b]8;;https://a.fr/\x1b\\a\x1b]8;;\x1b\\");
    let s = avec(p, b"\x1b]8;;javascript:alert(1)\x1b\\a\x1b]8;;\x1b\\");
    assert_eq!(s.octets, b"a");
    assert!(s.evenements.iter().any(|e| matches!(
        e.genre,
        Genre::Hyperlien {
            transmis: false,
            ..
        }
    )));
}

#[test]
fn hyperlien_url_trop_longue() {
    let mut e = b"\x1b]8;;https://a.fr/".to_vec();
    e.extend(std::iter::repeat_n(b'a', 10_000));
    e.extend_from_slice(b"\x1b\\x");
    let s = strict(&e);
    assert_eq!(s.octets, b"x");
    assert_eq!(categories(&s), vec![Categorie::Hyperlien]);
}

// --------------------------------------------------------- presse-papiers ---

#[test]
fn osc52_ecriture_bloquee_par_defaut() {
    let s = strict(b"\x1b]52;c;aGVsbG8=\x07");
    assert!(s.octets.is_empty());
    assert!(a_categorie(&s, |c| matches!(
        c,
        Categorie::PressePapiersEcriture { taille_estimee: 6 }
    )));
    assert_eq!(s.evenements[0].gravite, Gravite::Alerte);
}

#[test]
fn osc52_ecriture_autorisee_explicitement() {
    let p = Politique {
        presse_papiers_ecriture: true,
        ..Politique::strict()
    };
    let s = avec(p.clone(), b"\x1b]52;c;aGVsbG8=\x07");
    assert_eq!(s.octets, b"\x1b]52;c;aGVsbG8=\x07");
    // Données non base64 : bloquées malgré la politique.
    let s = avec(p, b"\x1b]52;c;\xe2\x80\xae\x07");
    assert!(s.octets.is_empty());
}

// ------------------------------------------------------------ notifications ---

#[test]
fn notifications() {
    let s = strict(b"\x1b]9;coucou\x07");
    assert_eq!(categories(&s), vec![Categorie::Notification]);
    let p = Politique {
        notifications: true,
        ..Politique::strict()
    };
    let s = avec(p, b"\x1b]777;notify;Ti\x01tre;Co\xe2\x80\xaerps\x1b\\");
    assert!(s.octets.is_empty());
    assert!(s.evenements.iter().any(|e| e.genre
        == Genre::Notification {
            titre: "Titre".into(),
            corps: "Corps".into()
        }));
}

#[test]
fn conemu_progression_bloquee() {
    let s = strict(b"\x1b]9;4;1;50\x07");
    assert_eq!(categories(&s), vec![Categorie::OscNonAutorisee]);
}

#[test]
fn integration_shell_info() {
    let s = strict(b"\x1b]133;A\x07$ \x1b]7;file://h/tmp\x07");
    assert_eq!(s.octets, b"$ ");
    assert_eq!(
        categories(&s),
        vec![Categorie::IntegrationShell, Categorie::IntegrationShell]
    );
    assert_eq!(alertes(&s), 0);
}

// ------------------------------------------------- transferts propriétaires ---

#[test]
fn iterm_file_nom_decode() {
    // name = base64("../\u{202E}gpj.sh")
    let nom = "../\u{202E}gpj.sh";
    let b64 = encoder_base64(nom.as_bytes());
    let e = format!("\x1b]1337;File=name={b64};size=42;inline=1:AAAA\x07");
    let s = strict(e.as_bytes());
    assert!(s.octets.is_empty());
    assert_eq!(
        categories(&s),
        vec![Categorie::TransfertProprietaire {
            nom_fichier: Some("../gpj.sh".into()),
            taille: Some(42)
        }]
    );
}

fn encoder_base64(d: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in d.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                s.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

#[test]
fn kitty_graphique_et_apc() {
    let s = strict(b"a\x1b_Gf=100,a=T;AAAA\x1b\\b\x1b^pm\x1b\\c");
    assert_eq!(s.octets, b"abc");
    assert_eq!(
        categories(&s),
        vec![Categorie::GraphismeKitty, Categorie::ChaineApcPmSos]
    );
    assert_eq!(s.evenements[0].position, 1);
}

#[test]
fn apc_avorte_par_can() {
    let s = strict(b"\x1b_Gxx\x18ok");
    assert_eq!(s.octets, b"ok");
    assert_eq!(categories(&s), vec![Categorie::GraphismeKitty]);
}

// ------------------------------------------------------------------- DCS ---

#[test]
fn sixel_bloque_puis_autorise() {
    let e = b"\x1bP0;1;0q#0;2;0;0;0#0~~@@vv\x1b\\";
    let s = strict(e);
    assert!(s.octets.is_empty());
    assert_eq!(categories(&s), vec![Categorie::Sixel]);
    let p = Politique {
        sixel: true,
        ..Politique::strict()
    };
    let s = avec(p, e);
    assert_eq!(s.octets, e);
}

#[test]
fn sixel_trop_volumineux() {
    let p = Politique {
        sixel: true,
        taille_max_sixel: 4,
        ..Politique::strict()
    };
    let s = avec(p, b"\x1bPq~~~~~~~~\x1b\\x");
    assert_eq!(s.octets, b"\x1bPq~~~~\x1b\\x");
    assert_eq!(categories(&s), vec![Categorie::Sixel]);
}

#[test]
fn dcs_dangereuses() {
    let s = strict(b"\x1bP0|23/68656c6c6f\x1b\\");
    assert_eq!(categories(&s), vec![Categorie::DcsNonAutorisee]);
    assert_eq!(s.evenements[0].gravite, Gravite::Alerte);
    let s = strict(b"\x1bPtmux;\x1b\x1b]52;c;?\x07\x1b\\");
    assert!(a_categorie(&s, |c| *c == Categorie::DcsNonAutorisee));
    verifier_invariants(&s.octets);
    assert!(!contient(&s.octets, b"52"));
}

// ------------------------------------------------------------- malformées ---

#[test]
fn csi_ignoree_signalee() {
    // `?` au milieu des paramètres : vte ignore la séquence sans rappel.
    let s = strict(b"\x1b[1?2hX");
    assert_eq!(s.octets, b"X");
    assert_eq!(categories(&s), vec![Categorie::SequenceMalformee]);
}

#[test]
fn trop_de_parametres() {
    let mut e = b"\x1b[".to_vec();
    for _ in 0..100 {
        e.extend_from_slice(b"1;");
    }
    e.push(b'm');
    let s = strict(&e);
    assert!(s.octets.is_empty());
    assert_eq!(categories(&s), vec![Categorie::SequenceMalformee]);
}

#[test]
fn csi_avortee_par_can() {
    let s = strict(b"\x1b[31\x18m");
    assert_eq!(s.octets, b"m");
    assert_eq!(categories(&s), vec![Categorie::SequenceMalformee]);
}

#[test]
fn esc_inconnue() {
    let s = strict(b"\x1b%G\x1b F");
    assert!(s.octets.is_empty());
    assert_eq!(
        categories(&s),
        vec![Categorie::EscNonAutorisee, Categorie::EscNonAutorisee]
    );
}

#[test]
fn csi_inconnue() {
    let s = strict(b"\x1b[>4;1m");
    assert_eq!(categories(&s), vec![Categorie::CsiNonAutorisee]);
}

// ---------------------------------------------------------------- binaire ---

#[test]
fn binaire_gzip_suspend() {
    let mut e = b"$ cat f.gz\r\n".to_vec();
    e.extend_from_slice(&[0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 3]);
    e.extend(std::iter::repeat_n(0xAAu8, 500));
    let mut f = Filtre::default();
    let s = f.traiter(&e);
    assert!(f.est_suspendu());
    // Seul le texte précédant la signature est rendu.
    assert!(s.octets.starts_with(b"$ cat f.gz\r\n"));
    assert!(s.octets.len() <= 12 + 4);
    let susp = s
        .evenements
        .iter()
        .find(|e| matches!(e.genre, Genre::AffichageSuspendu { .. }))
        .unwrap();
    assert_eq!(
        susp.genre,
        Genre::AffichageSuspendu {
            type_devine: TypeBinaire::Gzip
        }
    );
    assert_eq!(susp.position, 14);
    assert!(s.evenements.iter().any(|e| matches!(
        e.genre,
        Genre::ContenuMasque { total, .. } if total == 500 + 8
    )));
    // Reprise manuelle.
    let r = f.reprendre_affichage().unwrap();
    assert!(matches!(
        r.genre,
        Genre::AffichageRepris {
            automatique: false,
            ..
        }
    ));
    assert_eq!(f.traiter(b"ok").octets, b"ok");
}

#[test]
fn binaire_nuls_puis_reprise_automatique() {
    let p = Politique {
        seuil_reprise_binaire: 64,
        ..Politique::strict()
    };
    let mut f = Filtre::new(p);
    let mut e = vec![0u8; 100];
    let texte: Vec<u8> = b"0123456789abcdef".repeat(8); // 128 octets propres
    e.extend_from_slice(&texte);
    let s = f.traiter(&e);
    assert!(!f.est_suspendu());
    assert!(s.evenements.iter().any(|e| matches!(
        e.genre,
        Genre::AffichageSuspendu {
            type_devine: TypeBinaire::Inconnu
        }
    )));
    assert!(s.evenements.iter().any(|e| matches!(
        e.genre,
        Genre::AffichageRepris {
            automatique: true,
            ..
        }
    )));
    // Le texte propre est rejoué intégralement.
    assert_eq!(s.octets, texte);
}

#[test]
fn binaire_elf_et_detection_desactivable() {
    let mut e = b"\x7fELF\x02\x01\x01".to_vec();
    e.extend(std::iter::repeat_n(0u8, 64));
    let s = strict(&e);
    assert!(s.evenements.iter().any(|e| e.genre
        == Genre::AffichageSuspendu {
            type_devine: TypeBinaire::Elf
        }));
    let p = Politique {
        detection_binaire: false,
        ..Politique::strict()
    };
    let s = avec(p, &e);
    assert!(
        !s.evenements
            .iter()
            .any(|e| matches!(e.genre, Genre::AffichageSuspendu { .. }))
    );
    verifier_invariants(&s.octets);
}

#[test]
fn binaire_ferme_sixel_ouvert() {
    let p = Politique {
        sixel: true,
        ..Politique::strict()
    };
    let s = avec(p, b"\x1bPq~~\x1f\x8b\x08rest");
    assert_eq!(s.octets, b"\x1bPq~~\x1b\\");
}

// ------------------------------------------------------------- limites ---

#[test]
fn nombre_d_evenements_borne() {
    let e = b"\x1b[c".repeat(1000);
    let s = strict(&e);
    assert_eq!(s.evenements.len(), filtre_vt::MAX_EVENEMENTS + 1);
    assert_eq!(
        s.evenements.last().unwrap().genre,
        Genre::EvenementsOmis {
            nombre: 1000 - filtre_vt::MAX_EVENEMENTS
        }
    );
}

#[test]
fn positions_absolues_entre_appels() {
    let mut f = Filtre::default();
    f.traiter(b"0123456789");
    let s = f.traiter(b"ab\x1b[21t");
    assert_eq!(s.evenements[0].position, 12);
    assert_eq!(f.position(), 17);
}

#[test]
fn apercu_lisible() {
    let s = strict(b"\x1b]52;c;?\x07");
    assert_eq!(
        s.evenements[0].apercu().unwrap(),
        "\\e]52;c;?\\x07".to_string()
    );
}

// ------------------------------------------------- nettoyage signalé ---

#[test]
fn titre_nettoye_signale() {
    use filtre_vt::ContexteTexte;
    // LF à l'intérieur de l'OSC : écarté par vte, mais compté et signalé.
    let s = strict(b"\x1b]2;a\nb\x07");
    assert_eq!(s.octets, b"\x1b]2;ab\x07");
    assert_eq!(
        s.evenements[0].genre,
        Genre::TexteNettoye {
            contexte: ContexteTexte::Titre,
            retires: 1,
            bidi: 0,
            tronque: false
        }
    );
    assert_eq!(s.evenements[0].gravite, Gravite::Info);
    // Bidi : gravité Alerte.
    let s = strict("\x1b]0;x\u{202E}y\x1b\\".as_bytes());
    assert_eq!(s.evenements[0].gravite, Gravite::Alerte);
    // Titre propre : aucun événement.
    assert!(strict(b"\x1b]0;propre\x07").evenements.is_empty());
}
