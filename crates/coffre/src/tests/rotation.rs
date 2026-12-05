//! Tests de la rotation : ajout et retrait de verrous, renouvellement de la
//! DEK, révocation (écart 7 de `NOTES.md`).

use super::*;

fn id(n: u8) -> IdVerrou {
    IdVerrou([n; 16])
}

fn ouvrir(octets: &[u8], sources: &mut [&mut dyn SourceVerrou]) -> Result<Coffre, ErreurCoffre> {
    Coffre::ouvrir(EnteteCoffre::depuis_octets(octets)?, sources)
}

fn ids(entete: &EnteteCoffre) -> Vec<IdVerrou> {
    entete.verrous().iter().map(|v| v.declaration.id).collect()
}

fn appels(sources: &[&SourceTest]) -> Vec<usize> {
    sources.iter().map(|s| s.appels.get()).collect()
}

fn entree(coffre: &Coffre, id: &str, clair: &[u8]) -> EntreeChiffree {
    coffre
        .chiffrer_entree(&IdEntree::new(id).unwrap(), clair)
        .unwrap()
}

// ---------------------------------------------------------------- ajout

#[test]
fn ajout_meme_dek_nouvel_entete() {
    let (mut a, mut b, mut c) = trio();
    let coffre = creer(&mut [&mut a, &mut b, &mut c]).unwrap();
    let e = entree(&coffre, "k", b"secret");
    let ancien = coffre.entete().vers_octets();

    let mut d = fido(4, 2);
    let nouveau = coffre
        .ajouter_verrous(&mut [&mut a, &mut b, &mut c], &mut [&mut d], ARGON2_TEST)
        .unwrap();
    assert_eq!(d.appels.get(), 1);
    let octets = nouveau.entete().vers_octets();
    assert_eq!(&octets[..10], b"MAYERCFR\x00\x01");
    assert_eq!(nouveau.entete().id(), coffre.entete().id());
    assert_eq!(nouveau.entete().groupe(), coffre.entete().groupe());
    assert_eq!(nouveau.entete().politique(), coffre.entete().politique());
    assert_ne!(nouveau.entete().sel_kek, coffre.entete().sel_kek);
    assert_ne!(
        nouveau.entete().nonce_enveloppe,
        coffre.entete().nonce_enveloppe
    );
    // Les verrous conservés gardent sel et paramètres.
    for v in coffre.entete().verrous() {
        assert!(nouveau.entete().verrous().contains(v));
    }
    assert_eq!(nouveau.dek_pour_tests(), coffre.dek_pour_tests());
    assert_eq!(nouveau.dechiffrer_entree(&e).unwrap().as_slice(), b"secret");

    // Le nouvel en-tête exige les quatre verrous, et eux seuls.
    assert_eq!(
        ouvrir(&octets, &mut [&mut a, &mut b, &mut c]).unwrap_err(),
        ErreurCoffre::VerrouManquant(d.declaration.id)
    );
    let rouvert = ouvrir(&octets, &mut [&mut d, &mut c, &mut b, &mut a]).unwrap();
    assert_eq!(rouvert.dechiffrer_entree(&e).unwrap().as_slice(), b"secret");
    // L'ancien en-tête s'ouvre toujours (même DEK) : une coupure avant ou
    // après le remplacement laisse un coffre lisible.
    let ancien = ouvrir(&ancien, &mut [&mut a, &mut b, &mut c]).unwrap();
    assert_eq!(ancien.dechiffrer_entree(&e).unwrap().as_slice(), b"secret");
}

#[test]
fn ajout_refuse_identifiant_existant_ou_en_double() {
    let (mut a, mut b, mut c) = trio();
    let coffre = creer(&mut [&mut a, &mut b, &mut c]).unwrap();
    let avant = appels(&[&a, &b, &c]);
    let mut meme_id = fido(3, 2);
    assert_eq!(
        coffre
            .ajouter_verrous(
                &mut [&mut a, &mut b, &mut c],
                &mut [&mut meme_id],
                ARGON2_TEST
            )
            .unwrap_err(),
        ErreurCoffre::VerrouDejaPresent(c.declaration.id)
    );
    // Retirer puis réutiliser l'identifiant dans la même opération : refusé.
    let mut remplacant = fido(3, 2);
    assert_eq!(
        coffre
            .changer_verrous(
                &mut [&mut a, &mut b, &mut c],
                &[id(3)],
                &mut [&mut remplacant],
                ARGON2_TEST
            )
            .unwrap_err(),
        ErreurCoffre::VerrouDejaPresent(c.declaration.id)
    );
    let (mut d1, mut d2) = (fido(4, 2), fido(4, 3));
    assert_eq!(
        coffre
            .ajouter_verrous(
                &mut [&mut a, &mut b, &mut c],
                &mut [&mut d1, &mut d2],
                ARGON2_TEST
            )
            .unwrap_err(),
        ErreurCoffre::SourceEnDouble(d1.declaration.id)
    );
    // Rien n'a été sollicité.
    assert_eq!(appels(&[&a, &b, &c]), avant);
    assert_eq!(appels(&[&d1, &d2, &meme_id, &remplacant]), vec![0; 4]);
}

#[test]
fn ajout_argon2_sous_le_plancher_refuse() {
    let (mut a, mut b, mut c) = trio();
    let coffre = creer(&mut [&mut a, &mut b, &mut c]).unwrap();
    let mut pin = SourceTest::new(5, TypeVerrou::PinToken, None, b"1234");
    let faible = ParametresArgon2 {
        m_kio: 4,
        t: 1,
        p: 1,
    };
    assert_eq!(
        coffre
            .ajouter_verrous(&mut [&mut a, &mut b, &mut c], &mut [&mut pin], faible)
            .unwrap_err(),
        ErreurCoffre::ParametresArgon2Invalides
    );
    // Un verrou non étiré ne consulte pas les paramètres.
    let mut d = fido(4, 2);
    assert!(
        coffre
            .ajouter_verrous(&mut [&mut a, &mut b, &mut c], &mut [&mut d], faible)
            .is_ok()
    );
    // Le PIN ajouté porte les paramètres fournis.
    let nouveau = coffre
        .ajouter_verrous(&mut [&mut a, &mut b, &mut c], &mut [&mut pin], ARGON2_TEST)
        .unwrap();
    let v = nouveau
        .entete()
        .verrous()
        .iter()
        .find(|v| v.declaration.id == pin.declaration.id)
        .unwrap();
    assert_eq!(v.argon2, Some(ARGON2_TEST));
}

// ---------------------------------------------------------------- retrait

#[test]
fn retrait_sous_le_plancher_refuse_sans_rien_solliciter() {
    let (mut a, mut b, mut c) = trio();
    let coffre = creer(&mut [&mut a, &mut b, &mut c]).unwrap();
    let avant = appels(&[&a, &b, &c]);
    match coffre.retirer_verrous(&mut [&mut a, &mut b, &mut c], &[id(3)]) {
        Err(ErreurCoffre::Politique(ErreurPolitique::PlancherNonAtteint { manques, .. })) => {
            assert_eq!(
                manques,
                vec![Exigence::ObjetPhysique, Exigence::NombreIndependants]
            )
        }
        autre => panic!("plancher attendu, obtenu {autre:?}"),
    }
    // Retirer le trousseau, ou tous les verrous : refusé aussi.
    assert!(matches!(
        coffre.retirer_verrous(&mut [&mut a, &mut b, &mut c], &[id(1)]),
        Err(ErreurCoffre::Politique(
            ErreurPolitique::PlancherNonAtteint { .. }
        ))
    ));
    assert_eq!(
        coffre
            .retirer_verrous(&mut [&mut a, &mut b, &mut c], &[id(1), id(2), id(3)])
            .unwrap_err(),
        ErreurCoffre::Politique(ErreurPolitique::AucunVerrou)
    );
    assert_eq!(appels(&[&a, &b, &c]), avant);
}

#[test]
fn retrait_respecte_la_politique_du_sous_coffre() {
    let production = Politique::new(4).unwrap();
    let (mut a, mut b, mut c) = trio();
    let mut tel = SourceTest::new(5, TypeVerrou::TelephoneAppaire, Some(2), &[5; 32]);
    let mut piv = SourceTest::new(6, TypeVerrou::CartePiv, Some(3), &[6; 32]);
    let coffre = Coffre::creer_avec_argon2(
        NomGroupe::new("Production").unwrap(),
        production,
        ARGON2_TEST,
        &mut [&mut a, &mut b, &mut c, &mut tel, &mut piv],
    )
    .unwrap();
    let nouveau = coffre
        .retirer_verrous(&mut [&mut a, &mut b, &mut c, &mut tel, &mut piv], &[id(6)])
        .unwrap();
    assert_eq!(nouveau.entete().politique(), production);
    // 4 restants = minimum de la politique : un retrait de plus est refusé,
    // bien que le plancher absolu (3) soit encore atteint.
    match nouveau.retirer_verrous(&mut [&mut a, &mut b, &mut c, &mut tel], &[id(5)]) {
        Err(ErreurCoffre::Politique(ErreurPolitique::PlancherNonAtteint {
            independants,
            requis,
            manques,
        })) => {
            assert_eq!((independants, requis), (3, 4));
            assert_eq!(manques, vec![Exigence::NombreIndependants]);
        }
        autre => panic!("politique attendue, obtenu {autre:?}"),
    }
}

#[test]
fn retrait_puis_ouverture() {
    let (mut a, mut b, mut c) = trio();
    let mut d = fido(4, 2);
    let coffre = creer(&mut [&mut a, &mut b, &mut c, &mut d]).unwrap();
    let e = entree(&coffre, "k", b"secret");
    let nouveau = coffre
        .retirer_verrous(&mut [&mut a, &mut b, &mut c, &mut d], &[id(3)])
        .unwrap();
    assert_eq!(
        ids(nouveau.entete()),
        vec![a.declaration.id, b.declaration.id, d.declaration.id]
    );
    let octets = nouveau.entete().vers_octets();
    assert_eq!(
        ouvrir(&octets, &mut [&mut a, &mut b, &mut c, &mut d]).unwrap_err(),
        ErreurCoffre::VerrouInattendu(c.declaration.id)
    );
    let rouvert = ouvrir(&octets, &mut [&mut a, &mut b, &mut d]).unwrap();
    assert_eq!(rouvert.dechiffrer_entree(&e).unwrap().as_slice(), b"secret");
}

#[test]
fn retrait_inconnu_refuse() {
    let (mut a, mut b, mut c) = trio();
    let coffre = creer(&mut [&mut a, &mut b, &mut c]).unwrap();
    let inconnu = IdVerrou([0x77; 16]);
    assert_eq!(
        coffre
            .retirer_verrous(&mut [&mut a, &mut b, &mut c], &[inconnu])
            .unwrap_err(),
        ErreurCoffre::RetraitInconnu(inconnu)
    );
}

// ---------------------------------------------------------------- preuve

#[test]
fn preuve_par_tous_les_verrous_actuels_exigee() {
    let (mut a, mut b, mut c) = trio();
    let mut d = fido(4, 2);
    let coffre = creer(&mut [&mut a, &mut b, &mut c, &mut d]).unwrap();

    // Le verrou retiré doit être fourni lui aussi.
    let avant = appels(&[&a, &b, &d]);
    assert_eq!(
        coffre
            .retirer_verrous(&mut [&mut a, &mut b, &mut d], &[id(3)])
            .unwrap_err(),
        ErreurCoffre::VerrouManquant(c.declaration.id)
    );
    assert_eq!(appels(&[&a, &b, &d]), avant);

    // Une phrase de passe fausse (conservée) : refus, et le verrou ajouté
    // n'est jamais sollicité.
    let mut fausse = phrase("correct horse battery stapler");
    let mut e = fido(5, 3);
    assert_eq!(
        coffre
            .ajouter_verrous(
                &mut [&mut a, &mut fausse, &mut c, &mut d],
                &mut [&mut e],
                ARGON2_TEST
            )
            .unwrap_err(),
        ErreurCoffre::OuvertureRefusee
    );
    assert_eq!(e.appels.get(), 0);

    // Le matériau faux d'un verrou qu'on retire est refusé aussi.
    let mut mauvaise_cle = SourceTest::new(3, TypeVerrou::Fido2HmacSecret, Some(1), &[9; 32]);
    assert_eq!(
        coffre
            .retirer_verrous(&mut [&mut a, &mut b, &mut mauvaise_cle, &mut d], &[id(3)])
            .unwrap_err(),
        ErreurCoffre::OuvertureRefusee
    );
}

#[test]
fn echec_d_une_source_ajoutee_ne_produit_rien() {
    let (mut a, mut b, mut c) = trio();
    let coffre = creer(&mut [&mut a, &mut b, &mut c]).unwrap();
    let e = entree(&coffre, "k", b"secret");
    let mut d = fido(4, 2);
    d.erreur = Some(ErreurSource::Annule);
    assert_eq!(
        coffre
            .ajouter_verrous(&mut [&mut a, &mut b, &mut c], &mut [&mut d], ARGON2_TEST)
            .unwrap_err(),
        ErreurCoffre::Source {
            id: d.declaration.id,
            erreur: ErreurSource::Annule
        }
    );
    // Le coffre d'origine est intact.
    assert_eq!(coffre.dechiffrer_entree(&e).unwrap().as_slice(), b"secret");
    assert!(
        ouvrir(
            &coffre.entete().vers_octets(),
            &mut [&mut a, &mut b, &mut c]
        )
        .is_ok()
    );
}

#[test]
fn changement_de_phrase_de_passe() {
    let (mut a, mut b, mut c) = trio();
    let coffre = creer(&mut [&mut a, &mut b, &mut c]).unwrap();
    let e = entree(&coffre, "k", b"secret");
    // Retirer seule la phrase ferait tomber sous le plancher : remplacement
    // en une opération.
    let mut nouvelle = SourceTest::new(9, TypeVerrou::PhrasePasse, None, b"tout autre phrase");
    let nouveau = coffre
        .changer_verrous(
            &mut [&mut a, &mut b, &mut c],
            &[id(2)],
            &mut [&mut nouvelle],
            ARGON2_TEST,
        )
        .unwrap();
    let octets = nouveau.entete().vers_octets();
    let mut ancienne_sous_nouvel_id = SourceTest::new(
        9,
        TypeVerrou::PhrasePasse,
        None,
        b"correct horse battery staple",
    );
    assert_eq!(
        ouvrir(&octets, &mut [&mut a, &mut ancienne_sous_nouvel_id, &mut c]).unwrap_err(),
        ErreurCoffre::OuvertureRefusee
    );
    let rouvert = ouvrir(&octets, &mut [&mut a, &mut nouvelle, &mut c]).unwrap();
    assert_eq!(rouvert.dechiffrer_entree(&e).unwrap().as_slice(), b"secret");
}

#[test]
fn reenveloppement_sans_changement() {
    let (mut a, mut b, mut c) = trio();
    let coffre = creer(&mut [&mut a, &mut b, &mut c]).unwrap();
    let nouveau = coffre
        .changer_verrous(&mut [&mut a, &mut b, &mut c], &[], &mut [], ARGON2_TEST)
        .unwrap();
    assert_eq!(ids(nouveau.entete()), ids(coffre.entete()));
    assert_ne!(
        nouveau.entete().vers_octets(),
        coffre.entete().vers_octets()
    );
    assert!(
        ouvrir(
            &nouveau.entete().vers_octets(),
            &mut [&mut a, &mut b, &mut c]
        )
        .is_ok()
    );
}

// ---------------------------------------------------------------- DEK

#[test]
fn renouvellement_de_la_dek() {
    let (mut a, mut b, mut c) = trio();
    let coffre = creer(&mut [&mut a, &mut b, &mut c]).unwrap();
    let anciennes = vec![
        entree(&coffre, "ssh/maison", b"cle 1"),
        entree(&coffre, "ssh/travail", b""),
        entree(&coffre, "jeton", &[0xab; 4096]),
    ];
    let r = coffre
        .renouveler_dek(&mut [&mut a, &mut b, &mut c], &anciennes)
        .unwrap();
    assert_ne!(r.coffre.dek_pour_tests(), coffre.dek_pour_tests());
    assert_eq!(r.coffre.entete().id(), coffre.entete().id());
    assert_eq!(ids(r.coffre.entete()), ids(coffre.entete()));
    assert_eq!(r.entrees.len(), anciennes.len());

    let octets = r.coffre.entete().vers_octets();
    let rouvert = ouvrir(&octets, &mut [&mut a, &mut b, &mut c]).unwrap();
    for (ancienne, nouvelle) in anciennes.iter().zip(&r.entrees) {
        assert_eq!(ancienne.id(), nouvelle.id());
        let nouvelle = EntreeChiffree::depuis_octets(&nouvelle.vers_octets()).unwrap();
        assert_eq!(
            rouvert.dechiffrer_entree(&nouvelle).unwrap(),
            coffre.dechiffrer_entree(ancienne).unwrap()
        );
        // Les générations ne se mélangent pas.
        assert_eq!(
            rouvert.dechiffrer_entree(ancienne).unwrap_err(),
            ErreurCoffre::EntreeRefusee
        );
        assert_eq!(
            coffre.dechiffrer_entree(&nouvelle).unwrap_err(),
            ErreurCoffre::EntreeRefusee
        );
    }
    // L'ancienne génération reste entière et lisible jusqu'à la bascule.
    let ancien = ouvrir(
        &coffre.entete().vers_octets(),
        &mut [&mut a, &mut b, &mut c],
    )
    .unwrap();
    assert_eq!(
        ancien.dechiffrer_entree(&anciennes[0]).unwrap().as_slice(),
        b"cle 1"
    );
}

#[test]
fn renouvellement_refuse_entrees_invalides_avant_toute_saisie() {
    let (mut a, mut b, mut c) = trio();
    let coffre = creer(&mut [&mut a, &mut b, &mut c]).unwrap();
    let autre = creer(&mut [&mut a, &mut b, &mut c]).unwrap();
    let bonne = entree(&coffre, "k", b"secret");
    let avant = appels(&[&a, &b, &c]);

    let etrangere = entree(&autre, "x", b"y");
    assert_eq!(
        coffre
            .renouveler_dek(&mut [&mut a, &mut b, &mut c], &[bonne.clone(), etrangere])
            .unwrap_err(),
        ErreurCoffre::MauvaisCoffre
    );
    let mut alteree = bonne.clone();
    alteree.chiffre[0] ^= 1;
    assert_eq!(
        coffre
            .renouveler_dek(&mut [&mut a, &mut b, &mut c], &[alteree])
            .unwrap_err(),
        ErreurCoffre::EntreeRefusee
    );
    let doublon = entree(&coffre, "k", b"autre");
    assert_eq!(
        coffre
            .renouveler_dek(&mut [&mut a, &mut b, &mut c], &[bonne, doublon])
            .unwrap_err(),
        ErreurCoffre::EntreeEnDouble(IdEntree::new("k").unwrap())
    );
    assert_eq!(appels(&[&a, &b, &c]), avant);
}

#[test]
fn renouvellement_sans_entree() {
    let (mut a, mut b, mut c) = trio();
    let coffre = creer(&mut [&mut a, &mut b, &mut c]).unwrap();
    let r = coffre
        .renouveler_dek(&mut [&mut a, &mut b, &mut c], &[])
        .unwrap();
    assert!(r.entrees.is_empty());
    assert_ne!(r.coffre.dek_pour_tests(), coffre.dek_pour_tests());
    assert!(
        ouvrir(
            &r.coffre.entete().vers_octets(),
            &mut [&mut a, &mut b, &mut c]
        )
        .is_ok()
    );
}

#[test]
fn revocation_d_une_cle_perdue_de_vue() {
    // La clé FIDO2 n°3 a été prêtée : on la remplace par la n°4 et on
    // renouvelle la DEK dans la même génération.
    let (mut a, mut b, mut c) = trio();
    let coffre = creer(&mut [&mut a, &mut b, &mut c]).unwrap();
    let anciennes = vec![entree(&coffre, "k", b"secret")];
    let ancien_entete = coffre.entete().vers_octets();
    let mut d = fido(4, 2);
    let r = coffre
        .changer_verrous_et_dek(
            &mut [&mut a, &mut b, &mut c],
            &[id(3)],
            &mut [&mut d],
            ARGON2_TEST,
            &anciennes,
        )
        .unwrap();
    let octets = r.coffre.entete().vers_octets();
    assert_eq!(
        ouvrir(&octets, &mut [&mut a, &mut b, &mut c]).unwrap_err(),
        ErreurCoffre::VerrouManquant(d.declaration.id)
    );
    let rouvert = ouvrir(&octets, &mut [&mut a, &mut b, &mut d]).unwrap();
    assert_eq!(
        rouvert.dechiffrer_entree(&r.entrees[0]).unwrap().as_slice(),
        b"secret"
    );
    // Avec une copie de l'ancien en-tête et l'ancienne clé, on n'obtient
    // que l'ancienne DEK, inutile pour la nouvelle génération.
    let vole = ouvrir(&ancien_entete, &mut [&mut a, &mut b, &mut c]).unwrap();
    assert_eq!(
        vole.dechiffrer_entree(&r.entrees[0]).unwrap_err(),
        ErreurCoffre::EntreeRefusee
    );
}

#[test]
fn renouvellement_debug_ne_montre_pas_la_dek() {
    let (mut a, mut b, mut c) = trio();
    let coffre = creer(&mut [&mut a, &mut b, &mut c]).unwrap();
    let r = coffre
        .renouveler_dek(
            &mut [&mut a, &mut b, &mut c],
            &[entree(&coffre, "k", b"secret")],
        )
        .unwrap();
    let rendu = format!("{r:?}");
    assert!(rendu.contains("<masquée>"));
    assert!(!rendu.contains(&hex(r.coffre.dek_pour_tests())));
    assert!(!rendu.contains(&format!("{:?}", r.coffre.dek_pour_tests())));
    assert!(!rendu.contains("secret"));
}

#[test]
fn rotation_du_vecteur_de_non_regression() {
    // Un coffre v1 existant (vecteur figé) se fait tourner et reste v1.
    let (mut a, mut b, mut c) = sources_vecteur();
    let entete = EnteteCoffre::depuis_octets(&de_hex(VECTEUR_ENTETE)).unwrap();
    let coffre = Coffre::ouvrir(entete, &mut [&mut a, &mut b, &mut c]).unwrap();
    let e = EntreeChiffree::depuis_octets(&de_hex(VECTEUR_ENTREE)).unwrap();
    let mut d = SourceTest::new(0xd4, TypeVerrou::CartePiv, Some(0x08), &[0x4d; 32]);
    let nouveau = coffre
        .ajouter_verrous(&mut [&mut a, &mut b, &mut c], &mut [&mut d], ARGON2_TEST)
        .unwrap();
    let octets = nouveau.entete().vers_octets();
    assert_eq!(&octets[..10], &de_hex(VECTEUR_ENTETE)[..10]);
    let rouvert = ouvrir(&octets, &mut [&mut a, &mut b, &mut c, &mut d]).unwrap();
    assert_eq!(
        rouvert.dechiffrer_entree(&e).unwrap().as_slice(),
        VECTEUR_CLAIR
    );
    let r = rouvert
        .renouveler_dek(&mut [&mut a, &mut b, &mut c, &mut d], &[e])
        .unwrap();
    let rouvert = ouvrir(
        &r.coffre.entete().vers_octets(),
        &mut [&mut a, &mut b, &mut c, &mut d],
    )
    .unwrap();
    let relue = EntreeChiffree::depuis_octets(&r.entrees[0].vers_octets()).unwrap();
    assert_eq!(
        rouvert.dechiffrer_entree(&relue).unwrap().as_slice(),
        VECTEUR_CLAIR
    );
}

// ---------------------------------------------------------------- proptest

/// Réserve de verrous possibles pour les suites d'opérations aléatoires.
fn reserve() -> Vec<SourceTest> {
    vec![
        trousseau(),
        phrase("correct horse battery staple"),
        fido(3, 1),
        fido(4, 2),
        SourceTest::new(5, TypeVerrou::PinToken, None, b"2468"),
        SourceTest::new(6, TypeVerrou::CartePiv, Some(1), &[6; 32]), // même objet que 3
        SourceTest::new(7, TypeVerrou::TelephoneAppaire, Some(3), &[7; 32]),
        SourceTest::new(8, TypeVerrou::PartShamirGardeSeparee, Some(4), &[8; 32]),
        SourceTest::new(9, TypeVerrou::Tpm, None, &[9; 32]),
    ]
}

/// Ensemble initial valide : trousseau, phrase, FIDO2 n°3.
const INITIAL: u16 = 0b0000_0111;

/// Sépare la réserve selon deux masques (verrous actuels, verrous ajoutés).
fn partager(
    reserve: &mut [SourceTest],
    actuels: u16,
    ajoutes: u16,
) -> (Vec<&mut dyn SourceVerrou>, Vec<&mut dyn SourceVerrou>) {
    let (mut act, mut aj): (Vec<&mut dyn SourceVerrou>, Vec<&mut dyn SourceVerrou>) =
        (Vec::new(), Vec::new());
    for (i, s) in reserve.iter_mut().enumerate() {
        if actuels & (1 << i) != 0 {
            act.push(s);
        } else if ajoutes & (1 << i) != 0 {
            aj.push(s);
        }
    }
    (act, aj)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Suite aléatoire de rotations : à chaque pas, le résultat est accepté
    /// exactement quand l'ensemble visé atteint le plancher ; un refus ne
    /// change rien ; un succès se persiste, se relit, s'ouvre avec
    /// exactement les verrous visés et déchiffre toutes les entrées.
    #[test]
    fn proptest_suite_de_rotations(
        etapes in proptest::collection::vec((1u16..(1 << 9), any::<bool>()), 1..6),
        clairs in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..64), 0..4),
    ) {
        let mut reserve = reserve();
        let mut actuel = INITIAL;
        let (mut coffre, mut entrees) = {
            let (mut act, _) = partager(&mut reserve, actuel, 0);
            let coffre = creer(&mut act).unwrap();
            let entrees: Vec<_> = clairs
                .iter()
                .enumerate()
                .map(|(i, c)| entree(&coffre, &format!("e{i}"), c))
                .collect();
            (coffre, entrees)
        };

        for (vise, renouveler) in etapes {
            let retires: Vec<IdVerrou> = (0..9)
                .filter(|i| actuel & !vise & (1 << i) != 0)
                .map(|i| reserve[i].declaration.id)
                .collect();
            let declarations_visees: Vec<_> = (0..9)
                .filter(|i| vise & (1 << i) != 0)
                .map(|i| reserve[i].declaration)
                .collect();
            let attendu = verrou::valider(&declarations_visees, Politique::PLANCHER);

            let resultat = {
                let (mut act, mut aj) = partager(&mut reserve, actuel, vise & !actuel);
                if renouveler {
                    coffre.changer_verrous_et_dek(&mut act, &retires, &mut aj, ARGON2_TEST, &entrees)
                } else {
                    coffre
                        .changer_verrous(&mut act, &retires, &mut aj, ARGON2_TEST)
                        .map(|c| Renouvellement { coffre: c, entrees: entrees.clone() })
                }
            };
            match (attendu, resultat) {
                (Err(e), Err(r)) => prop_assert_eq!(ErreurCoffre::Politique(e), r),
                (Ok(_), Ok(r)) => {
                    prop_assert_eq!(renouveler, r.coffre.dek_pour_tests() != coffre.dek_pour_tests());
                    // Persistance puis relecture de la nouvelle génération.
                    let octets = r.coffre.entete().vers_octets();
                    let relues: Vec<_> = r
                        .entrees
                        .iter()
                        .map(|e| EntreeChiffree::depuis_octets(&e.vers_octets()).unwrap())
                        .collect();
                    let (mut act, _) = partager(&mut reserve, vise, 0);
                    let rouvert = ouvrir(&octets, &mut act).unwrap();
                    prop_assert_eq!(rouvert.entete(), r.coffre.entete());
                    for (e, clair) in relues.iter().zip(&clairs) {
                        let rendu = rouvert.dechiffrer_entree(e).unwrap();
                        prop_assert_eq!(rendu.as_slice(), clair.as_slice());
                    }
                    coffre = rouvert;
                    entrees = relues;
                    actuel = vise;
                }
                (attendu, resultat) => {
                    return Err(TestCaseError::fail(format!(
                        "attendu {attendu:?}, obtenu {:?}",
                        resultat.map(|r| r.coffre)
                    )));
                }
            }
            // Le plancher tient toujours sur le coffre courant.
            let declarations: Vec<_> = coffre.entete().verrous().iter().map(|v| v.declaration).collect();
            prop_assert!(verrou::valider(&declarations, Politique::PLANCHER).is_ok());
        }
    }
}
