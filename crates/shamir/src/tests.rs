//! Tests de la crate : vecteurs calculés à la main, implémentation de
//! référence indépendante (tables log/exp, écrite ici seulement), propriétés
//! (proptest) et lecture stricte du format.
//!
//! Les tests vivent dans `src/` pour accéder à `partager_avec` (coefficients
//! imposés), indispensable aux vecteurs fixes.

use proptest::prelude::*;

use crate::*;

const ID_TEST: IdPartage = IdPartage([0xA5; 16]);

/// Implémentation de référence, volontairement différente du code testé :
/// tables logarithme/exponentielle (générateur 0x03), évaluation naïve par
/// puissances, interpolation par divisions. Lente et non constante en temps :
/// tests seulement.
mod reference {
    pub struct Corps {
        exp: [u8; 255],
        log: [u8; 256],
    }

    impl Corps {
        pub fn nouveau() -> Self {
            let mut exp = [0u8; 255];
            let mut log = [0u8; 256];
            let mut x: u8 = 1;
            for (i, e) in exp.iter_mut().enumerate() {
                *e = x;
                log[x as usize] = i as u8;
                // x ← x · 3 = x · 2 + x, avec réduction par 0x11B.
                let double = if x & 0x80 != 0 {
                    (x << 1) ^ 0x1B
                } else {
                    x << 1
                };
                x ^= double;
            }
            assert_eq!(x, 1, "0x03 doit être d'ordre 255");
            Corps { exp, log }
        }

        pub fn mul(&self, a: u8, b: u8) -> u8 {
            if a == 0 || b == 0 {
                return 0;
            }
            let s = self.log[a as usize] as usize + self.log[b as usize] as usize;
            self.exp[s % 255]
        }

        pub fn div(&self, a: u8, b: u8) -> u8 {
            assert_ne!(b, 0);
            if a == 0 {
                return 0;
            }
            let d = 255 + self.log[a as usize] as usize - self.log[b as usize] as usize;
            self.exp[d % 255]
        }

        pub fn puissance(&self, x: u8, n: usize) -> u8 {
            (0..n).fold(1, |acc, _| self.mul(acc, x))
        }

        /// Σ c_i · x^i.
        pub fn evaluer(&self, coefficients: &[u8], x: u8) -> u8 {
            coefficients
                .iter()
                .enumerate()
                .fold(0, |acc, (i, &c)| acc ^ self.mul(c, self.puissance(x, i)))
        }

        /// Valeur en `x` du polynôme passant par les `points` (x_i distincts).
        pub fn interpoler(&self, points: &[(u8, u8)], x: u8) -> u8 {
            let mut somme = 0;
            for (i, &(xi, yi)) in points.iter().enumerate() {
                let mut terme = yi;
                for (j, &(xj, _)) in points.iter().enumerate() {
                    if i != j {
                        terme = self.mul(terme, self.div(x ^ xj, xi ^ xj));
                    }
                }
                somme ^= terme;
            }
            somme
        }
    }
}

fn part_brute(seuil: u8, index: u8, donnees: &[u8]) -> Part {
    Part {
        id_partage: ID_TEST,
        seuil,
        index,
        donnees: Zeroizing::new(donnees.to_vec()),
    }
}

fn trouver(parts: &[Part], index: u8) -> &Part {
    parts.iter().find(|p| p.index() == index).unwrap()
}

// ---------------------------------------------------------------------------
// Vecteurs calculés à la main (FIPS-197 §4.2 pour les produits).

#[test]
fn vecteur_seuil_2() {
    // p(X) = 0x42 + 0x57·X ; 0x57·0x83 = 0xC1, 0x57·0x13 = 0xFE,
    // 0x57·0x01 = 0x57, 0x57·0x02 = 0xAE.
    let parts = partager_avec(&[0x42], 2, 255, ID_TEST, &[0x57]).unwrap();
    assert_eq!(parts.len(), 255);
    assert_eq!(*trouver(&parts, 0x01).donnees, [0x42 ^ 0x57]);
    assert_eq!(*trouver(&parts, 0x02).donnees, [0x42 ^ 0xAE]);
    assert_eq!(*trouver(&parts, 0x13).donnees, [0x42 ^ 0xFE]);
    assert_eq!(*trouver(&parts, 0x83).donnees, [0x42 ^ 0xC1]);
    let s = reconstruire([trouver(&parts, 0x83), trouver(&parts, 0x13)]).unwrap();
    assert_eq!(*s, [0x42]);
}

#[test]
fn vecteur_seuil_3() {
    // p(X) = 1 + 2X + 3X² : p(1) = 1^2^3 = 0 ; p(2) = 1 ^ 4 ^ 3·4 = 1^4^0xC = 9 ;
    // p(3) = 1 ^ 2·3 ^ 3·(3·3) = 1 ^ 6 ^ 3·5 = 1^6^0xF = 8.
    let parts = partager_avec(&[0x01], 3, 3, ID_TEST, &[0x02, 0x03]).unwrap();
    let y: Vec<u8> = parts.iter().map(|p| p.donnees[0]).collect();
    assert_eq!(y, [0x00, 0x09, 0x08]);
    assert_eq!(*reconstruire(&parts).unwrap(), [0x01]);
}

#[test]
fn non_regression_format_v1() {
    let parts = partager_avec(&[0x42, 0x01], 2, 3, ID_TEST, &[0x57, 0x00]).unwrap();
    let octets = parts[1].vers_octets();
    let mut attendu = Vec::new();
    attendu.extend_from_slice(b"MAYERSHM");
    attendu.extend_from_slice(&[0x00, 0x01]); // version 1
    attendu.extend_from_slice(&[0xA5; 16]); // id_partage
    attendu.extend_from_slice(&[0x02, 0x02]); // seuil 2, index 2
    attendu.extend_from_slice(&[0x00, 0x02]); // longueur 2
    attendu.extend_from_slice(&[0x42 ^ 0xAE, 0x01]); // p(2) pour chaque octet
    assert_eq!(*octets, attendu);
    let relue = Part::depuis_octets(&octets).unwrap();
    assert_eq!(*relue.vers_octets(), attendu);
}

// ---------------------------------------------------------------------------
// Paramètres et reconstruction.

#[test]
fn parametres_refuses() {
    for (k, n) in [(0, 5), (1, 5), (1, 1), (6, 5), (3, 2), (255, 254)] {
        assert_eq!(
            partager(b"s", k, n).unwrap_err(),
            ErreurShamir::ParametresInvalides {
                seuil: k,
                nombre: n
            }
        );
    }
    assert_eq!(partager(b"", 2, 3).unwrap_err(), ErreurShamir::SecretVide);
    let long = vec![0u8; TAILLE_MAX_SECRET + 1];
    assert_eq!(
        partager(&long, 2, 3).unwrap_err(),
        ErreurShamir::SecretTropLong(TAILLE_MAX_SECRET + 1)
    );
    assert!(partager(&long[..TAILLE_MAX_SECRET], 2, 3).is_ok());
    // Coefficients de mauvaise longueur.
    assert!(partager_avec(b"ab", 2, 3, ID_TEST, &[1]).is_err());
}

#[test]
fn bornes_255_parmi_255() {
    let secret = b"bornes";
    let parts = partager(secret, 255, 255).unwrap();
    assert_eq!(parts.len(), 255);
    assert_eq!(parts.last().unwrap().index(), 255);
    assert_eq!(*reconstruire(parts.iter().rev()).unwrap(), secret);
    assert_eq!(
        reconstruire(&parts[1..]).unwrap_err(),
        ErreurShamir::PartsInsuffisantes {
            fournies: 254,
            seuil: 255
        }
    );
}

#[test]
fn toutes_les_combinaisons_petites() {
    // Pour n ≤ 6, tout sous-ensemble : ≥ k parts reconstruit, < k refusé.
    let secret = b"cle de 32 octets ou presque....";
    for n in 2..=6u8 {
        for k in 2..=n {
            let parts = partager(secret, k, n).unwrap();
            for masque in 1u32..(1 << n) {
                let choix: Vec<&Part> = (0..usize::from(n))
                    .filter(|i| masque & (1 << i) != 0)
                    .map(|i| &parts[i])
                    .collect();
                let r = reconstruire(choix.iter().copied());
                if choix.len() >= usize::from(k) {
                    assert_eq!(*r.unwrap(), secret, "k={k} n={n} masque={masque:b}");
                } else {
                    assert_eq!(
                        r.unwrap_err(),
                        ErreurShamir::PartsInsuffisantes {
                            fournies: choix.len(),
                            seuil: k
                        }
                    );
                }
            }
        }
    }
}

#[test]
fn reconstruction_refuse_les_melanges() {
    let a = partager(b"secret A", 2, 3).unwrap();
    let b = partager(b"secret B", 2, 3).unwrap();
    assert_ne!(a[0].id_partage(), b[0].id_partage());
    assert_eq!(
        reconstruire([&a[0], &b[1]]).unwrap_err(),
        ErreurShamir::PartagesMelanges
    );
    assert_eq!(
        reconstruire(std::iter::empty()).unwrap_err(),
        ErreurShamir::AucunePart
    );
    assert_eq!(
        reconstruire([&a[0], &a[0]]).unwrap_err(),
        ErreurShamir::IndexEnDouble(1)
    );
    // Même identifiant, seuils ou longueurs différents (parts forgées).
    assert_eq!(
        reconstruire([&part_brute(2, 1, &[1]), &part_brute(3, 2, &[1])]).unwrap_err(),
        ErreurShamir::SeuilsIncoherents
    );
    assert_eq!(
        reconstruire([&part_brute(2, 1, &[1]), &part_brute(2, 2, &[1, 2])]).unwrap_err(),
        ErreurShamir::LongueursIncoherentes
    );
}

#[test]
fn part_fausse_non_detectee_au_seuil_detectee_en_surnombre() {
    let secret = b"facteur de KEK";
    let parts = partager(secret, 2, 3).unwrap();
    let mut fausse = Part::depuis_octets(&parts[0].vers_octets()).unwrap();
    fausse.donnees[0] ^= 1;
    // Exactement k parts : faux secret, SANS erreur. C'est la limite de
    // Shamir ; l'usage (ouverture du coffre) doit le détecter.
    let r = reconstruire([&fausse, &parts[1]]).unwrap();
    assert_ne!(*r, secret);
    assert_eq!(r.len(), secret.len());
    // Une part surnuméraire honnête révèle l'incohérence.
    assert_eq!(
        reconstruire([&fausse, &parts[1], &parts[2]]).unwrap_err(),
        ErreurShamir::PartsIncoherentes
    );
    assert_eq!(
        reconstruire([&parts[1], &parts[2], &fausse]).unwrap_err(),
        ErreurShamir::PartsIncoherentes
    );
}

#[test]
fn deux_partages_du_meme_secret_different() {
    let s = [7u8; 32];
    let a = partager(&s, 3, 5).unwrap();
    let b = partager(&s, 3, 5).unwrap();
    assert_ne!(a[0].id_partage(), b[0].id_partage());
    // Probabilité d'égalité fortuite : 2^-256.
    assert_ne!(*a[0].donnees, *b[0].donnees);
}

#[test]
fn debug_ne_montre_pas_les_donnees() {
    let parts = partager_avec(&[0xAB; 4], 2, 2, ID_TEST, &[0xCD; 4]).unwrap();
    let texte = format!("{:?}", parts[0]);
    assert!(texte.contains("index: 1"), "{texte}");
    assert!(texte.contains("longueur: 4"), "{texte}");
    // p(1) = 0xAB ^ 0xCD = 0x66 = 102 : ni en hexadécimal ni en décimal.
    for interdit in ["66", "102", "donnees"] {
        assert!(!texte.contains(interdit), "{texte}");
    }
}

#[test]
fn version_openssl_lts() {
    // Garde-fou : on lie bien la 3.5 LTS épinglée, comme `coffre`.
    let v = openssl::version::number();
    assert_eq!(v >> 20, 0x305, "OpenSSL inattendu : {v:#x}");
}

// ---------------------------------------------------------------------------
// Lecture stricte du format.

#[test]
fn lecture_stricte() {
    let parts = partager_avec(&[1, 2, 3], 2, 2, ID_TEST, &[4, 5, 6]).unwrap();
    let bonne = parts[0].vers_octets();
    assert_eq!(bonne.len(), TAILLE_ENTETE_PART + 3);
    assert!(Part::depuis_octets(&bonne).is_ok());

    let modifie = |position: usize, valeur: u8| {
        let mut o = bonne.to_vec();
        o[position] = valeur;
        Part::depuis_octets(&o).unwrap_err()
    };
    assert_eq!(modifie(0, b'X'), ErreurFormat::MagiqueInconnue);
    assert_eq!(modifie(9, 2), ErreurFormat::VersionNonPriseEnCharge(2));
    assert_eq!(modifie(8, 1), ErreurFormat::VersionNonPriseEnCharge(257));
    assert_eq!(modifie(9, 0), ErreurFormat::VersionNonPriseEnCharge(0));
    assert_eq!(modifie(26, 0), ErreurFormat::SeuilInvalide(0));
    assert_eq!(modifie(26, 1), ErreurFormat::SeuilInvalide(1));
    assert_eq!(modifie(27, 0), ErreurFormat::IndexNul);
    assert_eq!(modifie(29, 0), ErreurFormat::LongueurInvalide(0));
    assert_eq!(modifie(29, 4), ErreurFormat::Tronque);
    assert_eq!(modifie(29, 2), ErreurFormat::OctetsEnTrop);
    assert_eq!(modifie(28, 0x04), ErreurFormat::LongueurInvalide(0x0403));

    // Toute troncature est refusée.
    for n in 0..bonne.len() {
        assert_eq!(
            Part::depuis_octets(&bonne[..n]).unwrap_err(),
            ErreurFormat::Tronque,
            "n = {n}"
        );
    }
    // Tout octet superflu est refusé.
    let mut trop = bonne.to_vec();
    trop.push(0);
    assert_eq!(
        Part::depuis_octets(&trop).unwrap_err(),
        ErreurFormat::OctetsEnTrop
    );

    // Longueur maximale acceptée, au-delà refusée.
    let max = partager(&[9u8; TAILLE_MAX_SECRET], 2, 2).unwrap();
    let o = max[0].vers_octets();
    assert_eq!(
        Part::depuis_octets(&o).unwrap().longueur(),
        TAILLE_MAX_SECRET
    );
    let mut au_dela = o.to_vec();
    au_dela[28..30].copy_from_slice(&((TAILLE_MAX_SECRET + 1) as u16).to_be_bytes());
    au_dela.push(0);
    assert_eq!(
        Part::depuis_octets(&au_dela).unwrap_err(),
        ErreurFormat::LongueurInvalide((TAILLE_MAX_SECRET + 1) as u16)
    );
}

// ---------------------------------------------------------------------------
// Secret parfait : k - 1 parts ne déterminent rien.

#[test]
fn seuil_2_une_part_est_uniforme_exhaustif() {
    // Pour k = 2, chaque index x ≠ 0 et chaque secret s, l'application
    // a ↦ s + a·x est une bijection de GF(2^8) : la part suit la loi
    // uniforme quel que soit le secret, donc ne révèle rien.
    for x in 1..=255u8 {
        for s in 0..=255u8 {
            let mut vus = [false; 256];
            for a in 0..=255u8 {
                vus[usize::from(gf256::evaluer(&[s, a], x))] = true;
            }
            assert!(vus.iter().all(|&v| v), "x = {x}, s = {s}");
        }
    }
}

/// Stratégie : (seuil, nombre, secret).
fn parametres() -> impl Strategy<Value = (u8, u8, Vec<u8>)> {
    (2u8..=12)
        .prop_flat_map(|k| (Just(k), k..=16u8))
        .prop_flat_map(|(k, n)| (Just(k), Just(n), prop::collection::vec(any::<u8>(), 1..=48)))
}

/// Stratégie : (seuil, nombre, secret, index de k parts dans un ordre quelconque).
fn parametres_et_choix() -> impl Strategy<Value = (u8, u8, Vec<u8>, Vec<usize>)> {
    parametres().prop_flat_map(|(k, n, s)| {
        let choix =
            prop::sample::subsequence((0..usize::from(n)).collect::<Vec<_>>(), usize::from(k))
                .prop_shuffle();
        (Just(k), Just(n), Just(s), choix)
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Toute combinaison de k parts, dans n'importe quel ordre, reconstruit ;
    /// k - 1 parts sont refusées.
    #[test]
    fn k_parts_quelconques_reconstruisent((k, n, secret, choix) in parametres_et_choix()) {
        let parts = partager(&secret, k, n).unwrap();
        prop_assert_eq!(parts.len(), usize::from(n));
        let selection: Vec<&Part> = choix.iter().map(|&i| &parts[i]).collect();
        prop_assert_eq!(&*reconstruire(selection.iter().copied()).unwrap(), &secret[..]);
        // En passant par le format sérialisé.
        let relues: Vec<Part> = selection
            .iter()
            .map(|p| Part::depuis_octets(&p.vers_octets()).unwrap())
            .collect();
        prop_assert_eq!(&*reconstruire(&relues).unwrap(), &secret[..]);
        // Toutes les parts (surnuméraires cohérentes) reconstruisent aussi.
        prop_assert_eq!(&*reconstruire(&parts).unwrap(), &secret[..]);
        // k - 1 parts : refusé.
        let r = reconstruire(selection[1..].iter().copied());
        prop_assert_eq!(
            r.unwrap_err(),
            ErreurShamir::PartsInsuffisantes { fournies: usize::from(k) - 1, seuil: k }
        );
    }

    /// k - 1 parts sont compatibles avec **n'importe quel** secret : pour tout
    /// secret candidat, il existe une k-ième part (calculée ici par la
    /// référence) qui, jointe aux k - 1 parts réelles, le reconstruit. Rien
    /// dans k - 1 parts ne permet donc de vérifier une hypothèse sur le secret.
    #[test]
    fn k_moins_1_parts_ne_determinent_rien(
        (k, n, secret, choix) in parametres_et_choix(),
        candidat_graine in any::<u8>(),
    ) {
        let corps = reference::Corps::nouveau();
        let parts = partager(&secret, k, n).unwrap();
        let connues: Vec<&Part> = choix[1..].iter().map(|&i| &parts[i]).collect();
        let candidat: Vec<u8> = secret.iter().map(|&o| o ^ candidat_graine ^ 0x5A).collect();
        // Index libre pour la part forgée (hors des k - 1 connues).
        let x_forge = (1..=255u8)
            .find(|x| connues.iter().all(|p| p.index() != *x))
            .unwrap();
        let donnees: Vec<u8> = (0..secret.len())
            .map(|b| {
                let mut points: Vec<(u8, u8)> =
                    connues.iter().map(|p| (p.index(), p.donnees[b])).collect();
                points.push((0, candidat[b]));
                corps.interpoler(&points, x_forge)
            })
            .collect();
        let forgee = Part {
            id_partage: parts[0].id_partage(),
            seuil: k,
            index: x_forge,
            donnees: Zeroizing::new(donnees),
        };
        let mut jeu = connues.clone();
        jeu.push(&forgee);
        prop_assert_eq!(&*reconstruire(jeu.iter().copied()).unwrap(), &candidat[..]);
    }

    /// Test croisé : parts produites identiques à l'évaluation de référence,
    /// et reconstruction identique à l'interpolation de référence.
    #[test]
    fn croise_avec_reference(
        (k, n, secret, choix) in parametres_et_choix(),
        graine in prop::collection::vec(any::<u8>(), 12 * 48),
    ) {
        let corps = reference::Corps::nouveau();
        let degre = usize::from(k - 1);
        let coefficients = &graine[..secret.len() * degre];
        let parts = partager_avec(&secret, k, n, ID_TEST, coefficients).unwrap();
        for (b, &octet) in secret.iter().enumerate() {
            let mut polynome = vec![octet];
            polynome.extend_from_slice(&coefficients[b * degre..(b + 1) * degre]);
            for p in &parts {
                prop_assert_eq!(p.donnees[b], corps.evaluer(&polynome, p.index()));
                prop_assert_eq!(p.donnees[b], gf256::evaluer(&polynome, p.index()));
            }
            let points: Vec<(u8, u8)> =
                choix.iter().map(|&i| (parts[i].index(), parts[i].donnees[b])).collect();
            prop_assert_eq!(corps.interpoler(&points, 0), octet);
        }
        let selection: Vec<&Part> = choix.iter().map(|&i| &parts[i]).collect();
        prop_assert_eq!(&*reconstruire(selection.iter().copied()).unwrap(), &secret[..]);
    }

    /// Multiplication : identique à la référence (tables log/exp).
    #[test]
    fn mul_croisee(a in any::<u8>(), b in any::<u8>()) {
        let corps = reference::Corps::nouveau();
        prop_assert_eq!(gf256::mul(a, b), corps.mul(a, b));
    }

    /// Lecture : jamais de panique, et toute part acceptée se resérialise à
    /// l'identique (format canonique).
    #[test]
    fn lecture_robuste(octets in prop::collection::vec(any::<u8>(), 0..80)) {
        if let Ok(p) = Part::depuis_octets(&octets) {
            prop_assert_eq!(&*p.vers_octets(), &octets[..]);
        }
    }
}

#[test]
fn mul_croisee_exhaustive() {
    let corps = reference::Corps::nouveau();
    for a in 0..=255u8 {
        for b in 0..=255u8 {
            assert_eq!(gf256::mul(a, b), corps.mul(a, b), "{a:#04x} · {b:#04x}");
        }
    }
}
