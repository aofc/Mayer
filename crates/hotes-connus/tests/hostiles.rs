//! Entrées hostiles : rien ne panique, rien n'est accepté à tort, tout est
//! conservé à l'écriture.

// Fonctions d'aide des tests : `unwrap` y est voulu (échec = test rouge).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod commun;

use commun::vecteurs::*;
use commun::{MAINTENANT, cle, hote, sans_commentaire};
use hotes_connus::{
    ClePublique, Contenu, Decision, Erreur, ErreurCle, ErreurLigne, HotesConnus,
    LONGUEUR_MAX_LIGNE, TAILLE_MAX_CLE, TAILLE_MAX_FICHIER,
};

fn chaine(v: &mut Vec<u8>, o: &[u8]) {
    v.extend_from_slice(&(o.len() as u32).to_be_bytes());
    v.extend_from_slice(o);
}

fn blob(texte: &str) -> Vec<u8> {
    cle(texte).blob().to_vec()
}

fn erreur_ligne(ligne: &str) -> ErreurLigne {
    let f = HotesConnus::analyser(ligne.as_bytes()).unwrap();
    assert_eq!(f.octets(), ligne.as_bytes());
    match f.lignes()[0].contenu() {
        Contenu::Invalide(e) => *e,
        autre => panic!("ligne acceptée : {autre:?}"),
    }
}

#[test]
fn lignes_enormes() {
    let ed = sans_commentaire(ED25519.texte);
    // Ligne valide mais noyée dans un commentaire géant : trop longue.
    let ligne = format!("h {ed} {}", "x".repeat(LONGUEUR_MAX_LIGNE));
    assert_eq!(erreur_ligne(&ligne), ErreurLigne::TropLongue);
    // Champ de noms géant mais sous la limite : analysé, ne correspond pas.
    let noms = "*a".repeat(30_000) + "b";
    let f = HotesConnus::analyser(format!("{noms} {ed}").as_bytes()).unwrap();
    let h = hote(&"a".repeat(1000), 22);
    assert!(matches!(
        f.decider(&h, &cle(ED25519.texte), 0),
        Decision::Inconnue { .. }
    ));
    // Base64 géant : refusé avant décodage.
    let ligne = format!("h ssh-ed25519 {}", "A".repeat(100_000));
    assert_eq!(
        erreur_ligne(&ligne),
        ErreurLigne::Cle(ErreurCle::TropGrande)
    );
    // Fichier trop gros.
    let gros = vec![b'#'; TAILLE_MAX_FICHIER + 1];
    assert!(matches!(
        HotesConnus::analyser(&gros),
        Err(Erreur::FichierTropGros)
    ));
}

#[test]
fn marqueurs_et_champs() {
    let ed = sans_commentaire(ED25519.texte);
    for (ligne, attendu) in [
        (format!("@revoke * {ed}"), ErreurLigne::MarqueurInconnu),
        (format!("@Revoked * {ed}"), ErreurLigne::MarqueurInconnu),
        (format!("@ * {ed}"), ErreurLigne::MarqueurInconnu),
        (
            format!("@revoked @revoked * {ed}"),
            ErreurLigne::MarqueurInconnu,
        ),
        (format!("@revoked {ed}"), ErreurLigne::ChampManquant),
        ("@revoked".to_string(), ErreurLigne::ChampManquant),
        ("h ssh-ed25519".to_string(), ErreurLigne::ChampManquant),
        (format!("|1|x|y {ed}"), ErreurLigne::HachageInvalide),
        (format!("|2|AAAA|AAAA {ed}"), ErreurLigne::HachageInvalide),
        (
            "h ssh-ed25519 AAAA=AAA".to_string(),
            ErreurLigne::Base64Invalide,
        ),
        (
            "h ssh-ed25519 AAAAC3Nz\u{e9}".to_string(),
            ErreurLigne::Base64Invalide,
        ),
        (
            "h ssh-ed25519 AAAA".to_string(),
            ErreurLigne::Cle(ErreurCle::Tronque),
        ),
        (
            format!("h ecdsa-sha2-nistp256 {}", ed.split(' ').nth(1).unwrap()),
            ErreurLigne::TypeIncoherent,
        ),
        (
            format!("h {}", sans_commentaire(CERT_ED25519.texte)),
            ErreurLigne::CertificatInattendu,
        ),
        (
            format!("@cert-authority * {}", sans_commentaire(CERT_ED25519.texte)),
            ErreurLigne::CertificatInattendu,
        ),
    ] {
        assert_eq!(erreur_ligne(&ligne), attendu, "{ligne}");
    }
}

#[test]
fn octets_non_utf8_et_nuls_conserves() {
    let mut texte = b"\xff\xfe h\x00 ssh-ed25519 \x80\n".to_vec();
    texte.extend_from_slice(format!("h {} ", sans_commentaire(ED25519.texte)).as_bytes());
    texte.extend_from_slice(b"\xe9t\xe9 \xc3\x28\n");
    let f = HotesConnus::analyser(&texte).unwrap();
    assert_eq!(f.octets(), texte);
    assert_eq!(f.entrees().count(), 1);
}

#[test]
fn blobs_hostiles() {
    let ed = blob(ED25519.texte);
    // Toute troncature échoue proprement.
    for n in 0..ed.len() {
        assert!(ClePublique::depuis_blob(&ed[..n]).is_err());
    }
    let cert = blob(CERT_RSA_3072.texte);
    for n in 0..cert.len() {
        assert!(ClePublique::depuis_blob(&cert[..n]).is_err());
    }
    // Octets en trop.
    let mut plus = ed.clone();
    plus.push(0);
    assert_eq!(
        ClePublique::depuis_blob(&plus),
        Err(ErreurCle::OctetsEnTrop)
    );
    // Longueur annoncée gigantesque.
    let mut v = Vec::new();
    chaine(&mut v, b"ssh-ed25519");
    v.extend_from_slice(&u32::MAX.to_be_bytes());
    v.extend_from_slice(&[0; 32]);
    assert_eq!(ClePublique::depuis_blob(&v), Err(ErreurCle::Tronque));
    // Type inconnu, DSA compris.
    for t in [&b"ssh-dss"[..], b"", b"ssh-ed25519-cert-v02@openssh.com"] {
        let mut v = Vec::new();
        chaine(&mut v, t);
        chaine(&mut v, &[0; 32]);
        assert_eq!(
            ClePublique::depuis_blob(&v),
            Err(ErreurCle::TypeNonPrisEnCharge)
        );
    }
    // Ed25519 de mauvaise longueur.
    let mut v = Vec::new();
    chaine(&mut v, b"ssh-ed25519");
    chaine(&mut v, &[0; 31]);
    assert_eq!(
        ClePublique::depuis_blob(&v),
        Err(ErreurCle::LongueurEd25519)
    );
    // ECDSA : mauvaise courbe, point compressé.
    let mut v = Vec::new();
    chaine(&mut v, b"ecdsa-sha2-nistp256");
    chaine(&mut v, b"nistp384");
    chaine(&mut v, &[4; 65]);
    assert_eq!(
        ClePublique::depuis_blob(&v),
        Err(ErreurCle::CourbeIncoherente)
    );
    let mut v = Vec::new();
    chaine(&mut v, b"ecdsa-sha2-nistp256");
    chaine(&mut v, b"nistp256");
    chaine(&mut v, &[2; 33]);
    assert_eq!(ClePublique::depuis_blob(&v), Err(ErreurCle::PointInvalide));
    // RSA : module de 512 bits, mpint négatif, zéro de tête superflu.
    let rsa = |e: &[u8], n: &[u8]| {
        let mut v = Vec::new();
        chaine(&mut v, b"ssh-rsa");
        chaine(&mut v, e);
        chaine(&mut v, n);
        ClePublique::depuis_blob(&v)
    };
    let mut n512 = vec![0xc5; 64];
    n512.insert(0, 0);
    assert_eq!(rsa(&[1, 0, 1], &n512), Err(ErreurCle::TailleRsa));
    assert_eq!(rsa(&[0x81], &n512), Err(ErreurCle::EntierInvalide));
    assert_eq!(rsa(&[0, 1], &n512), Err(ErreurCle::EntierInvalide));
    assert_eq!(rsa(&[], &n512), Err(ErreurCle::EntierInvalide));
    assert_eq!(
        rsa(&[1, 0, 1], &vec![0x45; 2049]),
        Err(ErreurCle::TailleRsa)
    );
    // Blob trop grand.
    assert_eq!(
        ClePublique::depuis_blob(&vec![0; TAILLE_MAX_CLE + 1]),
        Err(ErreurCle::TropGrande)
    );
}

#[test]
fn texte_pub_invalide() {
    let code = ED25519.texte.split(' ').nth(1).unwrap();
    for (t, e) in [
        ("", ErreurCle::Tronque),
        ("ssh-ed25519", ErreurCle::Tronque),
        ("ssh-ed25519 AAAA!", ErreurCle::Base64Invalide),
        (&format!("ssh-rsa {code}"), ErreurCle::TypeIncoherent),
    ] {
        assert_eq!(ClePublique::depuis_texte_openssh(t), Err(e), "{t}");
    }
}

/// Un certificat dont l'autorité est elle-même un certificat est refusé
/// sans récursion.
#[test]
fn autorite_certifiee_refusee() {
    let cert = blob(CERT_ED25519.texte);
    let c = cle(CERT_ED25519.texte);
    let signees = c.donnees_signees_certificat().unwrap();
    // Reconstruire : tout jusqu'à la clé de signature, puis un certificat
    // à sa place, puis la signature.
    let ac = blob(AUTORITE.texte);
    let debut_ac = signees.len() - ac.len() - 4;
    let mut v = cert[..debut_ac].to_vec();
    chaine(&mut v, &cert);
    chaine(&mut v, c.certificat().unwrap().signature());
    assert_eq!(
        ClePublique::depuis_blob(&v),
        Err(ErreurCle::AutoriteCertificat)
    );
}

/// Un certificat qui prétend venir d'une autorité connue mais dont la
/// signature est fausse : la crate ne vérifie pas les signatures et le dit.
/// Ce test fige ce comportement documenté pour qu'il ne passe pas inaperçu.
#[test]
fn signature_de_certificat_non_verifiee() {
    let c = cle(CERT_ED25519.texte);
    let mut v = c.blob().to_vec();
    let n = v.len();
    v[n - 1] ^= 1; // dernier octet de la signature
    let falsifie = ClePublique::depuis_blob(&v).unwrap();
    let f = HotesConnus::analyser(
        format!("@cert-authority * {}", sans_commentaire(AUTORITE.texte)).as_bytes(),
    )
    .unwrap();
    assert!(matches!(
        f.decider(&hote("serveur.exemple.org", 22), &falsifie, MAINTENANT),
        Decision::SigneeParAutorite { .. }
    ));
}
