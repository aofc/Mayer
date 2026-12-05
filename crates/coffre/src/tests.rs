//! Tests unitaires du coffre (plancher, dérivation, formats, altérations).
//!
//! Ils vivent dans la crate pour bénéficier du plancher Argon2id abaissé
//! (`ParametresArgon2::PLANCHER_ACTIF` sous `cfg(test)`), sans quoi chaque
//! ouverture coûterait 64 Mio × 3 passes.

use std::cell::Cell;
use std::rc::Rc;

use proptest::prelude::*;

use crate::*;

mod rotation;

const ARGON2_TEST: ParametresArgon2 = ParametresArgon2 {
    m_kio: 8,
    t: 1,
    p: 1,
};

/// Source de test : rend toujours le même matériau et compte ses sollicitations.
struct SourceTest {
    declaration: DeclarationVerrou,
    materiau: Vec<u8>,
    appels: Rc<Cell<usize>>,
    erreur: Option<ErreurSource>,
}

impl SourceTest {
    fn new(n: u8, type_verrou: TypeVerrou, support: Option<u8>, materiau: &[u8]) -> Self {
        Self {
            declaration: DeclarationVerrou {
                id: IdVerrou([n; 16]),
                type_verrou,
                support: support.map(|s| IdSupport::depuis_identifiant(&[s])),
            },
            materiau: materiau.to_vec(),
            appels: Rc::new(Cell::new(0)),
            erreur: None,
        }
    }
}

impl SourceVerrou for SourceTest {
    fn declaration(&self) -> DeclarationVerrou {
        self.declaration
    }

    fn materiau(&mut self, _defi: &DefiVerrou<'_>) -> Result<MateriauVerrou, ErreurSource> {
        self.appels.set(self.appels.get() + 1);
        match &self.erreur {
            Some(e) => Err(e.clone()),
            None => Ok(MateriauVerrou::depuis_tranche(&self.materiau)),
        }
    }
}

fn trousseau() -> SourceTest {
    SourceTest::new(1, TypeVerrou::Trousseau, None, &[0x11; 32])
}
fn phrase(p: &str) -> SourceTest {
    SourceTest::new(2, TypeVerrou::PhrasePasse, None, p.as_bytes())
}
fn fido(n: u8, objet: u8) -> SourceTest {
    SourceTest::new(n, TypeVerrou::Fido2HmacSecret, Some(objet), &[n; 32])
}

fn groupe() -> NomGroupe {
    NomGroupe::new("Maison").unwrap()
}

fn creer(sources: &mut [&mut dyn SourceVerrou]) -> Result<Coffre, ErreurCoffre> {
    Coffre::creer_avec_argon2(groupe(), Politique::PLANCHER, ARGON2_TEST, sources)
}

fn plancher(r: Result<Coffre, ErreurCoffre>) -> (usize, Vec<Exigence>) {
    match r {
        Err(ErreurCoffre::Politique(ErreurPolitique::PlancherNonAtteint {
            independants,
            manques,
            ..
        })) => (independants, manques),
        autre => panic!("plancher attendu, obtenu {autre:?}"),
    }
}

fn hex(o: &[u8]) -> String {
    o.iter().map(|b| format!("{b:02x}")).collect()
}

fn de_hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

// ---------------------------------------------------------------- plancher

#[test]
fn plancher_refuse_deux_verrous() {
    let (n, manques) = plancher(creer(&mut [&mut trousseau(), &mut phrase("x")]));
    assert_eq!(n, 2);
    assert_eq!(
        manques,
        vec![Exigence::ObjetPhysique, Exigence::NombreIndependants]
    );
}

#[test]
fn plancher_refuse_trois_verrous_du_meme_type() {
    let mut a = SourceTest::new(1, TypeVerrou::PhrasePasse, None, b"a");
    let mut b = SourceTest::new(2, TypeVerrou::PhrasePasse, None, b"b");
    let mut c = SourceTest::new(3, TypeVerrou::PhrasePasse, None, b"c");
    let (n, manques) = plancher(creer(&mut [&mut a, &mut b, &mut c]));
    assert_eq!(n, 1);
    assert_eq!(
        manques,
        vec![
            Exigence::Trousseau,
            Exigence::ObjetPhysique,
            Exigence::NombreIndependants
        ]
    );

    let mut a = SourceTest::new(1, TypeVerrou::Trousseau, None, &[1; 32]);
    let mut b = SourceTest::new(2, TypeVerrou::Trousseau, None, &[2; 32]);
    let mut c = SourceTest::new(3, TypeVerrou::Trousseau, None, &[3; 32]);
    assert_eq!(plancher(creer(&mut [&mut a, &mut b, &mut c])).0, 1);

    // Trois verrous sur la même clé matérielle : un seul objet.
    let (mut a, mut b) = (fido(5, 9), fido(6, 9));
    let mut c = SourceTest::new(7, TypeVerrou::CartePiv, Some(9), &[7; 32]);
    let (n, manques) = plancher(creer(&mut [&mut a, &mut b, &mut c]));
    assert_eq!(n, 1);
    assert!(manques.contains(&Exigence::Trousseau) && manques.contains(&Exigence::Secret));
}

#[test]
fn plancher_biometrie_ne_compte_pas() {
    let mut bio = SourceTest::new(3, TypeVerrou::Biometrie, None, &[3; 32]);
    let (n, manques) = plancher(creer(&mut [&mut trousseau(), &mut bio, &mut phrase("x")]));
    assert_eq!(n, 2);
    assert!(manques.contains(&Exigence::ObjetPhysique));

    // Trousseau + TPM + biométrie = 1.
    let mut tpm = SourceTest::new(4, TypeVerrou::Tpm, None, &[4; 32]);
    let mut bio = SourceTest::new(3, TypeVerrou::Biometrie, None, &[3; 32]);
    assert_eq!(
        plancher(creer(&mut [&mut trousseau(), &mut tpm, &mut bio])).0,
        1
    );
}

#[test]
fn plancher_deux_secrets_comptent_pour_un() {
    let mut pin = SourceTest::new(3, TypeVerrou::PinToken, None, b"1234");
    let (n, _) = plancher(creer(&mut [&mut trousseau(), &mut phrase("x"), &mut pin]));
    assert_eq!(n, 2);
}

#[test]
fn plancher_garde_separee_compte_mais_ne_remplace_pas_l_objet() {
    let mut part = SourceTest::new(3, TypeVerrou::PartShamirGardeSeparee, Some(1), &[3; 32]);
    let (n, manques) = plancher(creer(&mut [&mut trousseau(), &mut phrase("x"), &mut part]));
    assert_eq!(n, 3);
    assert_eq!(manques, vec![Exigence::ObjetPhysique]);
}

#[test]
fn plancher_atteint_et_politique_superieure() {
    assert!(creer(&mut [&mut trousseau(), &mut phrase("x"), &mut fido(3, 1)]).is_ok());

    // Production : 5 exigés. Deux verrous sur le même objet n'en font qu'un.
    let production = Politique::new(5).unwrap();
    let mut piv_meme_objet = SourceTest::new(4, TypeVerrou::CartePiv, Some(1), &[4; 32]);
    let mut tel = SourceTest::new(5, TypeVerrou::TelephoneAppaire, Some(2), &[5; 32]);
    let r = Coffre::creer_avec_argon2(
        NomGroupe::new("Production").unwrap(),
        production,
        ARGON2_TEST,
        &mut [
            &mut trousseau(),
            &mut phrase("x"),
            &mut fido(3, 1),
            &mut piv_meme_objet,
            &mut tel,
        ],
    );
    let (n, manques) = plancher(r);
    assert_eq!((n, manques), (4, vec![Exigence::NombreIndependants]));

    let mut part = SourceTest::new(6, TypeVerrou::PartShamirGardeSeparee, Some(3), &[6; 32]);
    let mut tel = SourceTest::new(5, TypeVerrou::TelephoneAppaire, Some(2), &[5; 32]);
    let coffre = Coffre::creer_avec_argon2(
        NomGroupe::new("Production").unwrap(),
        production,
        ARGON2_TEST,
        &mut [
            &mut trousseau(),
            &mut phrase("x"),
            &mut fido(3, 1),
            &mut tel,
            &mut part,
        ],
    )
    .unwrap();
    assert_eq!(coffre.entete().politique().minimum_independants(), 5);
}

#[test]
fn politique_sous_le_plancher_refusee() {
    assert_eq!(
        Politique::new(2),
        Err(ErreurPolitique::MinimumSousPlancher(2))
    );
    assert!(Politique::new(3).is_ok());
}

#[test]
fn declarations_incoherentes_refusees() {
    let mut sans_support = SourceTest::new(3, TypeVerrou::Fido2HmacSecret, None, &[3; 32]);
    assert!(matches!(
        creer(&mut [&mut trousseau(), &mut phrase("x"), &mut sans_support]),
        Err(ErreurCoffre::Politique(ErreurPolitique::SupportManquant(_)))
    ));
    let mut avec_support = SourceTest::new(2, TypeVerrou::PhrasePasse, Some(1), b"x");
    assert!(matches!(
        creer(&mut [&mut trousseau(), &mut avec_support, &mut fido(3, 1)]),
        Err(ErreurCoffre::Politique(ErreurPolitique::SupportInattendu(
            _
        )))
    ));
    let mut doublon = fido(1, 1); // même identifiant que le trousseau
    assert!(matches!(
        creer(&mut [&mut trousseau(), &mut phrase("x"), &mut doublon]),
        Err(ErreurCoffre::Politique(
            ErreurPolitique::IdentifiantEnDouble(_)
        ))
    ));
    assert!(matches!(
        creer(&mut []),
        Err(ErreurCoffre::Politique(ErreurPolitique::AucunVerrou))
    ));
}

#[test]
fn argon2_sous_le_plancher_de_production_refuse() {
    let pp = ParametresArgon2::PLANCHER_PRODUCTION;
    assert!(ParametresArgon2::RECOMMANDES.verifier(&pp));
    assert!(pp.verifier(&pp));
    assert!(!ARGON2_TEST.verifier(&pp));
    assert!(!ParametresArgon2 { t: 2, ..pp }.verifier(&pp));
    assert!(
        !ParametresArgon2 {
            m_kio: pp.m_kio - 1,
            ..pp
        }
        .verifier(&pp)
    );
    let max = ParametresArgon2::MAXIMUM;
    assert!(
        !ParametresArgon2 {
            m_kio: max.m_kio + 1,
            ..max
        }
        .verifier(&pp)
    );
    assert!(
        !ParametresArgon2 {
            t: max.t + 1,
            ..max
        }
        .verifier(&pp)
    );
    assert!(
        !ParametresArgon2 {
            p: max.p + 1,
            ..max
        }
        .verifier(&pp)
    );
}

// ---------------------------------------------------------------- ouverture

fn trio() -> (SourceTest, SourceTest, SourceTest) {
    (
        trousseau(),
        phrase("correct horse battery staple"),
        fido(3, 1),
    )
}

#[test]
fn aller_retour_complet() {
    let (mut a, mut b, mut c) = trio();
    let coffre = creer(&mut [&mut a, &mut b, &mut c]).unwrap();
    let id = IdEntree::new("cle-ed25519-maison").unwrap();
    let entree = coffre
        .chiffrer_entree(&id, b"-----BEGIN OPENSSH PRIVATE KEY-----")
        .unwrap();
    let octets_entete = coffre.entete().vers_octets();
    let octets_entree = entree.vers_octets();
    coffre.fermer();

    let entete = EnteteCoffre::depuis_octets(&octets_entete).unwrap();
    let coffre = Coffre::ouvrir(entete, &mut [&mut a, &mut b, &mut c]).unwrap();
    let entree = EntreeChiffree::depuis_octets(&octets_entree).unwrap();
    assert_eq!(
        coffre.dechiffrer_entree(&entree).unwrap().as_slice(),
        b"-----BEGIN OPENSSH PRIVATE KEY-----"
    );
}

#[test]
fn mauvais_verrou_echoue() {
    let (mut a, mut b, mut c) = trio();
    let entete = creer(&mut [&mut a, &mut b, &mut c])
        .unwrap()
        .entete()
        .clone();

    let mut mauvaise_phrase = phrase("Correct horse battery staple");
    assert_eq!(
        Coffre::ouvrir(entete.clone(), &mut [&mut a, &mut mauvaise_phrase, &mut c]).unwrap_err(),
        ErreurCoffre::OuvertureRefusee
    );
    let mut mauvais_trousseau = SourceTest::new(1, TypeVerrou::Trousseau, None, &[0x12; 32]);
    assert_eq!(
        Coffre::ouvrir(
            entete.clone(),
            &mut [&mut mauvais_trousseau, &mut b, &mut c]
        )
        .unwrap_err(),
        ErreurCoffre::OuvertureRefusee
    );
    let mut mauvaise_cle = SourceTest::new(3, TypeVerrou::Fido2HmacSecret, Some(1), &[4; 32]);
    assert_eq!(
        Coffre::ouvrir(entete, &mut [&mut a, &mut b, &mut mauvaise_cle]).unwrap_err(),
        ErreurCoffre::OuvertureRefusee
    );
}

#[test]
fn verrou_manquant_echoue_sans_solliciter_les_sources() {
    let (mut a, mut b, mut c) = trio();
    let entete = creer(&mut [&mut a, &mut b, &mut c])
        .unwrap()
        .entete()
        .clone();
    let (appels_a, appels_b) = (a.appels.get(), b.appels.get());
    assert_eq!(
        Coffre::ouvrir(entete.clone(), &mut [&mut a, &mut b]).unwrap_err(),
        ErreurCoffre::VerrouManquant(c.declaration.id)
    );
    assert_eq!(
        Coffre::ouvrir(entete, &mut []).unwrap_err(),
        ErreurCoffre::VerrouManquant(a.declaration.id)
    );
    // Aucune sollicitation (ni saisie, ni présence) pour un ensemble incomplet.
    assert_eq!((a.appels.get(), b.appels.get()), (appels_a, appels_b));
}

#[test]
fn source_superflue_doublon_ou_incoherente_refusee() {
    let (mut a, mut b, mut c) = trio();
    let entete = creer(&mut [&mut a, &mut b, &mut c])
        .unwrap()
        .entete()
        .clone();

    let mut en_trop = fido(9, 2);
    assert_eq!(
        Coffre::ouvrir(entete.clone(), &mut [&mut a, &mut b, &mut c, &mut en_trop]).unwrap_err(),
        ErreurCoffre::VerrouInattendu(en_trop.declaration.id)
    );
    let mut c2 = fido(3, 1);
    assert_eq!(
        Coffre::ouvrir(entete.clone(), &mut [&mut a, &mut b, &mut c, &mut c2]).unwrap_err(),
        ErreurCoffre::SourceEnDouble(c.declaration.id)
    );
    // Même identifiant, autre objet physique.
    let mut autre_objet = fido(3, 2);
    assert_eq!(
        Coffre::ouvrir(entete, &mut [&mut a, &mut b, &mut autre_objet]).unwrap_err(),
        ErreurCoffre::VerrouIncoherent(c.declaration.id)
    );
}

#[test]
fn erreurs_de_source_et_materiau_court() {
    let (mut a, mut b, mut c) = trio();
    let entete = creer(&mut [&mut a, &mut b, &mut c])
        .unwrap()
        .entete()
        .clone();
    c.erreur = Some(ErreurSource::Annule);
    assert_eq!(
        Coffre::ouvrir(entete.clone(), &mut [&mut a, &mut b, &mut c]).unwrap_err(),
        ErreurCoffre::Source {
            id: c.declaration.id,
            erreur: ErreurSource::Annule
        }
    );
    let mut court = SourceTest::new(3, TypeVerrou::Fido2HmacSecret, Some(1), &[3; 31]);
    assert_eq!(
        Coffre::ouvrir(entete, &mut [&mut a, &mut b, &mut court]).unwrap_err(),
        ErreurCoffre::MateriauInvalide(court.declaration.id)
    );
    let mut vide = SourceTest::new(2, TypeVerrou::PhrasePasse, None, b"");
    assert!(matches!(
        creer(&mut [&mut a, &mut vide, &mut fido(3, 1)]),
        Err(ErreurCoffre::MateriauInvalide(_))
    ));
}

#[test]
fn ordre_indifferent_pour_l_utilisateur_canonique_en_interne() {
    let (mut a, mut b, mut c) = trio();
    let coffre = creer(&mut [&mut c, &mut a, &mut b]).unwrap();
    let ordre: Vec<_> = coffre
        .entete()
        .verrous()
        .iter()
        .map(|v| v.declaration.cle_canonique())
        .collect();
    let mut trie = ordre.clone();
    trie.sort();
    assert_eq!(ordre, trie);
    assert_eq!(
        ordre.iter().map(|k| k.0).collect::<Vec<_>>(),
        vec![0x01, 0x10, 0x20]
    );

    let entete = coffre.entete().clone();
    for permutation in [
        [0usize, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let mut sources = [Some(&mut a), Some(&mut b), Some(&mut c)];
        let mut ordonnees: Vec<&mut dyn SourceVerrou> = Vec::new();
        for i in permutation {
            ordonnees.push(sources[i].take().unwrap());
        }
        assert!(Coffre::ouvrir(entete.clone(), &mut ordonnees).is_ok());
    }

    // Un en-tête dont les verrous ne sont pas en ordre canonique est refusé.
    let octets = entete.vers_octets();
    let mut inverse = entete.clone();
    inverse.verrous.swap(0, 1);
    assert_eq!(
        EnteteCoffre::depuis_octets(&inverse.vers_octets()),
        Err(ErreurFormat::OrdreNonCanonique)
    );
    assert!(EnteteCoffre::depuis_octets(&octets).is_ok());
}

// ---------------------------------------------------------------- altérations

#[test]
fn toute_alteration_de_l_entete_echoue() {
    let (mut a, mut b, mut c) = trio();
    let octets = creer(&mut [&mut a, &mut b, &mut c])
        .unwrap()
        .entete()
        .vers_octets();
    for i in 0..octets.len() {
        for masque in [0x01u8, 0x80] {
            let mut altere = octets.clone();
            altere[i] ^= masque;
            if let Ok(entete) = EnteteCoffre::depuis_octets(&altere) {
                assert!(
                    Coffre::ouvrir(entete, &mut [&mut a, &mut b, &mut c]).is_err(),
                    "altération de l'octet {i} non détectée"
                );
            }
        }
    }
    // Troncature et octets superflus.
    for n in 0..octets.len() {
        assert!(EnteteCoffre::depuis_octets(&octets[..n]).is_err());
    }
    let mut long = octets.clone();
    long.push(0);
    assert_eq!(
        EnteteCoffre::depuis_octets(&long),
        Err(ErreurFormat::OctetsEnTrop)
    );
}

#[test]
fn toute_alteration_du_chiffre_echoue() {
    let (mut a, mut b, mut c) = trio();
    let coffre = creer(&mut [&mut a, &mut b, &mut c]).unwrap();
    let entree = coffre
        .chiffrer_entree(&IdEntree::new("k").unwrap(), b"secret")
        .unwrap();
    let octets = entree.vers_octets();
    for i in 0..octets.len() {
        let mut altere = octets.clone();
        altere[i] ^= 0x01;
        if let Ok(e) = EntreeChiffree::depuis_octets(&altere) {
            assert!(coffre.dechiffrer_entree(&e).is_err(), "octet {i}");
        }
    }
    // Renommer une entrée l'invalide.
    let mut renommee = entree.clone();
    renommee.id = IdEntree::new("l").unwrap();
    assert_eq!(
        coffre.dechiffrer_entree(&renommee).unwrap_err(),
        ErreurCoffre::EntreeRefusee
    );
}

#[test]
fn entree_d_un_autre_sous_coffre_refusee() {
    let (mut a, mut b, mut c) = trio();
    let maison = creer(&mut [&mut a, &mut b, &mut c]).unwrap();
    let autre = creer(&mut [&mut a, &mut b, &mut c]).unwrap();
    let entree = maison
        .chiffrer_entree(&IdEntree::new("k").unwrap(), b"secret")
        .unwrap();
    assert_eq!(
        autre.dechiffrer_entree(&entree).unwrap_err(),
        ErreurCoffre::MauvaisCoffre
    );
    // Même en falsifiant l'identifiant du coffre, la DEK diffère.
    let mut falsifiee = entree.clone();
    falsifiee.id_coffre = autre.entete().id();
    assert_eq!(
        autre.dechiffrer_entree(&falsifiee).unwrap_err(),
        ErreurCoffre::EntreeRefusee
    );
}

#[test]
fn aucun_debug_ne_montre_de_secret() {
    let m = MateriauVerrou::depuis_tranche(b"phrase-tres-secrete");
    assert_eq!(format!("{m:?}"), "MateriauVerrou(<masqué>)");
    let (mut a, mut b, mut c) = trio();
    let coffre = creer(&mut [&mut a, &mut b, &mut c]).unwrap();
    let rendu = format!("{coffre:?}");
    assert!(rendu.contains("<masquée>"));
    assert!(!rendu.contains(&hex(coffre_dek(&coffre))));
    assert!(!rendu.contains(&format!("{:?}", coffre_dek(&coffre))));
}

fn coffre_dek(c: &Coffre) -> &[u8] {
    // Accès réservé aux tests, via le module parent.
    c.dek_pour_tests()
}

// ---------------------------------------------------------------- non-régression

/// Matériaux fixes des sources du vecteur de non-régression.
fn sources_vecteur() -> (SourceTest, SourceTest, SourceTest) {
    (
        SourceTest::new(0xa1, TypeVerrou::Trousseau, None, &[0x5a; 32]),
        SourceTest::new(
            0xb2,
            TypeVerrou::PhrasePasse,
            None,
            "phrase de passe ✓".as_bytes(),
        ),
        SourceTest::new(0xc3, TypeVerrou::Fido2HmacSecret, Some(0x07), &[0x3c; 32]),
    )
}

const VECTEUR_ENTETE: &str = "\
    4d415945524346520001f7699ff0cc77692f624bd7d078b1eaf2064d6169736f
    6e03c9f4a46782ab60993fb8305e7153d4c850610a35bb2ae5254f8afb9edcda
    65330301a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a100e89c76a63eab33ccf3e2c2
    06a693fa166e7912c1e56189526417941b50665a830010b2b2b2b2b2b2b2b2b2
    b2b2b2b2b2b2b20041c76be84cd5a0c2477f079786156a4b9a0b79316d83c194
    1aeb92128f744f0f0100000008000000010000000120c3c3c3c3c3c3c3c3c3c3
    c3c3c3c3c3c301e17e7deff072b8e53c9ab17ac5d71a0758f314d367790e435d
    d64a168fa021a331e972f52a98fb44cc8db288a351dfb8e092e7a4a8d3c15bee
    81c5b78c504efa0013bf3bcb289885f4953494de01bd2ddb1670014008bba1f1
    dd8a9cdf911be1111f5faca74981b10f8ec23cc5c1d8f13cfd3991f78b75f18f
    6be0bd8e";
const VECTEUR_ENTREE: &str = "\
    4d41594552454e540001f7699ff0cc77692f624bd7d078b1eaf20a7373682f6d
    6169736f6e15b60ad3596394686a6830cc0000002c0af8bfc43721e1b0517209
    90440413e8447c4bc8c422c337dbd58b3a5879ea533e7d97c7c5eb023515c4f2
    ad";
const VECTEUR_CLAIR: &[u8] = b"cle privee de non-regression";

/// Régénère les vecteurs (à n'exécuter que lors d'un changement de format
/// assumé, accompagné d'une nouvelle version).
#[test]
#[ignore = "génère les vecteurs de non-régression"]
fn generer_vecteur() {
    let (mut a, mut b, mut c) = sources_vecteur();
    let coffre = Coffre::creer_avec_argon2(
        groupe(),
        Politique::PLANCHER,
        ARGON2_TEST,
        &mut [&mut a, &mut b, &mut c],
    )
    .unwrap();
    let e = coffre
        .chiffrer_entree(&IdEntree::new("ssh/maison").unwrap(), VECTEUR_CLAIR)
        .unwrap();
    println!("ENTETE {}", hex(&coffre.entete().vers_octets()));
    println!("ENTREE {}", hex(&e.vers_octets()));
}

#[test]
fn non_regression_format_v1() {
    let octets = de_hex(VECTEUR_ENTETE);
    // Structure figée : signature, version, groupe, politique, verrous.
    assert_eq!(&octets[..8], b"MAYERCFR");
    assert_eq!(&octets[8..10], &[0, 1]);
    let entete = EnteteCoffre::depuis_octets(&octets).unwrap();
    assert_eq!(entete.vers_octets(), octets, "sérialisation non stable");
    assert_eq!(entete.groupe().as_str(), "Maison");
    assert_eq!(entete.politique(), Politique::PLANCHER);
    let types: Vec<_> = entete
        .verrous()
        .iter()
        .map(|v| v.declaration.type_verrou)
        .collect();
    assert_eq!(
        types,
        vec![
            TypeVerrou::Trousseau,
            TypeVerrou::PhrasePasse,
            TypeVerrou::Fido2HmacSecret
        ]
    );
    assert_eq!(entete.verrous()[1].argon2, Some(ARGON2_TEST));

    // La dérivation complète (Argon2id, HKDF, enveloppe, entrée) est figée.
    let (mut a, mut b, mut c) = sources_vecteur();
    let coffre = Coffre::ouvrir(entete, &mut [&mut c, &mut b, &mut a]).unwrap();
    let entree = EntreeChiffree::depuis_octets(&de_hex(VECTEUR_ENTREE)).unwrap();
    assert_eq!(entree.vers_octets(), de_hex(VECTEUR_ENTREE));
    assert_eq!(entree.id().as_str(), "ssh/maison");
    assert_eq!(
        coffre.dechiffrer_entree(&entree).unwrap().as_slice(),
        VECTEUR_CLAIR
    );
}

// ---------------------------------------------------------------- proptest

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn proptest_aller_retour(
        cle_trousseau in proptest::array::uniform32(any::<u8>()),
        phrase_passe in "\\PC{1,40}",
        hmac in proptest::collection::vec(any::<u8>(), 32..64),
        clair in proptest::collection::vec(any::<u8>(), 0..512),
        id_entree in "[a-z0-9/._-]{1,40}",
        ordre_creation in Just([0usize, 1, 2]).prop_shuffle(),
        ordre_ouverture in Just([0usize, 1, 2]).prop_shuffle(),
    ) {
        let mut srcs = [
            SourceTest::new(1, TypeVerrou::Trousseau, None, &cle_trousseau),
            SourceTest::new(2, TypeVerrou::PhrasePasse, None, phrase_passe.as_bytes()),
            SourceTest::new(3, TypeVerrou::Fido2HmacSecret, Some(1), &hmac),
        ];
        let entete;
        let octets_entree;
        {
            let mut refs: Vec<Option<&mut SourceTest>> = srcs.iter_mut().map(Some).collect();
            let mut ordonnees: Vec<&mut dyn SourceVerrou> = Vec::new();
            for i in ordre_creation {
                ordonnees.push(refs[i].take().unwrap());
            }
            let coffre = creer(&mut ordonnees).unwrap();
            entete = coffre.entete().vers_octets();
            octets_entree = coffre
                .chiffrer_entree(&IdEntree::new(&id_entree).unwrap(), &clair)
                .unwrap()
                .vers_octets();
        }
        let mut refs: Vec<Option<&mut SourceTest>> = srcs.iter_mut().map(Some).collect();
        let mut ordonnees: Vec<&mut dyn SourceVerrou> = Vec::new();
        for i in ordre_ouverture {
            ordonnees.push(refs[i].take().unwrap());
        }
        let entete = EnteteCoffre::depuis_octets(&entete).unwrap();
        prop_assert_eq!(&entete.vers_octets(), &entete.clone().vers_octets());
        let coffre = Coffre::ouvrir(entete, &mut ordonnees).unwrap();
        let entree = EntreeChiffree::depuis_octets(&octets_entree).unwrap();
        let rendu = coffre.dechiffrer_entree(&entree).unwrap();
        prop_assert_eq!(rendu.as_slice(), clair.as_slice());
    }

    #[test]
    fn proptest_lecture_entete_ne_panique_pas(octets in proptest::collection::vec(any::<u8>(), 0..400)) {
        let _ = EnteteCoffre::depuis_octets(&octets);
        let _ = EntreeChiffree::depuis_octets(&octets);
    }
}
