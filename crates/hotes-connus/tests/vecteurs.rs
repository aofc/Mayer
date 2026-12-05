//! Empreintes, art visuel, certificats et noms hachés comparés à ssh-keygen.

// Fonctions d'aide des tests : `unwrap` y est voulu (échec = test rouge).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod commun;

use commun::vecteurs::*;
use commun::{cle, hote, sans_commentaire};
use hotes_connus::{Algorithme, HotesConnus, TypeCertificat};

#[test]
fn empreintes_et_art_visuel() {
    for v in TOUS {
        let k = cle(v.texte);
        assert_eq!(k.empreinte().to_string(), v.empreinte, "{}", v.texte);
        assert_eq!(k.bits(), v.bits, "{}", v.texte);
        assert_eq!(k.nom_court(), v.nom_court, "{}", v.texte);
        assert_eq!(k.art_visuel(), v.art, "{}", v.texte);
        assert_eq!(k.vers_texte_openssh(), sans_commentaire(v.texte));
    }
}

#[test]
fn algorithmes() {
    for (v, a) in [
        (&ED25519, Algorithme::Ed25519),
        (&ECDSA_256, Algorithme::EcdsaNistp256),
        (&ECDSA_384, Algorithme::EcdsaNistp384),
        (&ECDSA_521, Algorithme::EcdsaNistp521),
        (&RSA_3072, Algorithme::Rsa),
        (&SK_ED25519, Algorithme::SkEd25519),
        (&SK_ECDSA, Algorithme::SkEcdsaNistp256),
        (&CERT_SK_ECDSA, Algorithme::SkEcdsaNistp256),
    ] {
        assert_eq!(cle(v.texte).algorithme(), a);
    }
}

#[test]
fn certificats() {
    let autorite = cle(AUTORITE.texte);
    for (c, simple) in [
        (&CERT_ED25519, &ED25519),
        (&CERT_ECDSA_384, &ECDSA_384),
        (&CERT_RSA_3072, &RSA_3072),
        (&CERT_SK_ED25519, &SK_ED25519),
        (&CERT_SK_ECDSA, &SK_ECDSA),
    ] {
        let k = cle(c.texte);
        let s = cle(simple.texte);
        assert!(k.est_certificat());
        assert_ne!(k, s);
        assert!(k.meme_cle(&s));
        assert_eq!(k.cle_simple(), s);
        assert_eq!(k.empreinte(), s.empreinte());
        let cert = k.certificat().unwrap();
        assert_eq!(cert.numero_serie(), 42);
        assert_eq!(cert.type_certificat(), TypeCertificat::Hote);
        assert_eq!(
            cert.principaux(),
            [
                b"serveur.exemple.org".to_vec(),
                b"*.grappe.exemple.org".to_vec()
            ]
        );
        assert_eq!(cert.valide_apres(), 1_767_225_600); // 2026-01-01
        assert_eq!(cert.valide_avant(), 2_082_758_400); // 2036-01-01
        assert!(cert.options_critiques().is_empty());
        assert_eq!(cert.autorite(), &autorite);
        // Données signées + string(signature) = blob complet.
        let signees = k.donnees_signees_certificat().unwrap();
        assert_eq!(signees.len() + 4 + cert.signature().len(), k.blob().len());
        assert!(s.donnees_signees_certificat().is_none());
    }
    let u = cle(CERT_USAGER);
    assert_eq!(
        u.certificat().unwrap().type_certificat(),
        TypeCertificat::Usager
    );
    assert_eq!(u.certificat().unwrap().extensions().len(), 5);
    let o = cle(CERT_OPTION_CRITIQUE);
    assert_eq!(
        o.certificat().unwrap().options_critiques()[0].0,
        b"force-command"
    );
    let n = cle(CERT_SANS_PRINCIPAL);
    assert!(n.certificat().unwrap().principaux().is_empty());
    assert_eq!(n.certificat().unwrap().valide_avant(), u64::MAX);
}

#[test]
fn noms_haches_de_ssh_keygen() {
    let f = HotesConnus::analyser(FICHIER_HACHE.as_bytes()).unwrap();
    let entrees: Vec<_> = f.entrees().collect();
    assert_eq!(entrees.len(), 4);
    let hotes = [
        hote("serveur.exemple.org", 22),
        hote("serveur.exemple.org", 2222),
        hote("192.0.2.7", 22),
        hote("2001:db8::1", 22022),
    ];
    for (i, h) in hotes.iter().enumerate() {
        assert_eq!(h.nom_recherche(), NOMS_EN_CLAIR[i]);
        for (j, e) in entrees.iter().enumerate() {
            assert_eq!(e.noms().correspond(h), i == j, "{i} {j}");
        }
    }
    // ssh met le nom en minuscules avant de chercher : nous aussi.
    assert!(
        entrees[0]
            .noms()
            .correspond(&hote("SERVEUR.Exemple.org", 22))
    );
    assert!(!entrees[0].noms().correspond(&hote("autre.exemple.org", 22)));
    assert_eq!(f.octets(), FICHIER_HACHE.as_bytes());
}
