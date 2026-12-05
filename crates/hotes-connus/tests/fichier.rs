//! Conservation des lignes, ajout, retrait, remplacement, écriture atomique.

// Fonctions d'aide des tests : `unwrap` y est voulu (échec = test rouge).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod commun;

use std::fs;

use commun::vecteurs::*;
use commun::{cle, hote, sans_commentaire};
use hotes_connus::{
    Contenu, Decision, Erreur, ErreurLigne, HotesConnus, Marqueur, Noms, OptionsAjout,
};

fn en_clair() -> OptionsAjout {
    OptionsAjout {
        hacher: false,
        commentaire: None,
    }
}

#[test]
fn conservation_octet_pour_octet() {
    let mut texte = String::new();
    texte.push_str("# commentaire\n\n   \t\n");
    texte.push_str(&format!("a,b {}\r\n", ED25519.texte)); // CRLF
    texte.push_str("@inconnu * ssh-ed25519 AAAA\n");
    texte.push_str("ligne invalide\n");
    texte.push_str(&format!(
        "@revoked * {}  commentaire  avec  blancs ",
        ECDSA_256.texte
    ));
    texte.push_str("\nsans saut final");
    let f = HotesConnus::analyser(texte.as_bytes()).unwrap();
    assert_eq!(f.octets(), texte.as_bytes());
    let c: Vec<_> = f.lignes().iter().map(|l| l.contenu().clone()).collect();
    assert_eq!(c[0], Contenu::Commentaire);
    assert_eq!(c[1], Contenu::Vide);
    assert_eq!(c[2], Contenu::Vide);
    let e = f.lignes()[3].entree().unwrap();
    assert_eq!(e.commentaire(), Some(&b"vecteur-ed25519"[..]));
    assert_eq!(c[4], Contenu::Invalide(ErreurLigne::MarqueurInconnu));
    assert_eq!(c[5], Contenu::Invalide(ErreurLigne::ChampManquant));
    let r = f.lignes()[6].entree().unwrap();
    assert_eq!(r.marqueur(), Some(Marqueur::Revoquee));
    assert_eq!(
        r.commentaire(),
        Some(&b"vecteur-ecdsab256  commentaire  avec  blancs"[..])
    );
    assert_eq!(c[7], Contenu::Invalide(ErreurLigne::Base64Invalide));
}

#[test]
fn ajout_en_clair_et_hache() {
    let mut f = HotesConnus::analyser(b"# tete").unwrap();
    let k = cle(ED25519.texte);
    let h = hote("Serveur.Exemple.org", 2222);
    let opts = OptionsAjout {
        hacher: false,
        commentaire: Some("ajout\u{e9}".into()),
    };
    assert!(f.ajouter(&h, &k, &opts).unwrap());
    assert!(!f.ajouter(&h, &k, &opts).unwrap()); // pas de doublon
    let attendu = format!(
        "# tete\n[serveur.exemple.org]:2222 {} ajouté\n",
        sans_commentaire(ED25519.texte)
    );
    assert_eq!(String::from_utf8(f.octets()).unwrap(), attendu);

    let h2 = hote("192.0.2.9", 22);
    assert!(f.ajouter(&h2, &k, &OptionsAjout::default()).unwrap());
    let relu = HotesConnus::analyser(&f.octets()).unwrap();
    let derniere = relu.lignes().last().unwrap().entree().unwrap();
    assert!(matches!(derniere.noms(), Noms::Hache(_)));
    assert!(!String::from_utf8_lossy(&relu.octets()).contains("192.0.2.9"));
    assert_eq!(relu.decider(&h2, &k, 0), Decision::Connue);
    assert_eq!(relu.decider(&h, &k, 0), Decision::Connue);
    // Deux hachages du même nom diffèrent (sel aléatoire).
    let mut g = HotesConnus::vide();
    g.ajouter(&h2, &k, &OptionsAjout::default()).unwrap();
    g.ajouter(&h2, &cle(ECDSA_256.texte), &OptionsAjout::default())
        .unwrap();
    let lignes: Vec<_> = g.lignes().iter().map(|l| l.brut().to_vec()).collect();
    assert_ne!(
        lignes[0].split(|&c| c == b' ').next(),
        lignes[1].split(|&c| c == b' ').next()
    );
}

#[test]
fn ajout_refuse() {
    let mut f = HotesConnus::vide();
    let k = cle(ED25519.texte);
    let h = hote("h", 22);
    let mauvais = OptionsAjout {
        hacher: false,
        commentaire: Some("a\nb ssh-ed25519 AAAA".into()),
    };
    assert!(matches!(
        f.ajouter(&h, &k, &mauvais),
        Err(Erreur::CommentaireInvalide)
    ));
    assert!(
        f.ajouter(&h, &cle(CERT_ED25519.texte), &en_clair())
            .is_err()
    );
    assert!(f.octets().is_empty());
}

#[test]
fn retrait_et_remplacement() {
    let ed = sans_commentaire(ED25519.texte);
    let texte = format!(
        "# garde\n\
         h {ed}\n\
         a,h,b {ed} liste\n\
         *.exemple.org {ed}\n\
         @cert-authority h {ac}\n\
         @revoked h {ec}\n\
         autre {ed}\n",
        ac = sans_commentaire(AUTORITE.texte),
        ec = sans_commentaire(ECDSA_256.texte),
    );
    let mut f = HotesConnus::analyser(texte.as_bytes()).unwrap();
    let opts = OptionsAjout {
        hacher: true,
        ..Default::default()
    };
    let mut hache = HotesConnus::vide();
    hache
        .ajouter(&hote("h", 22), &cle(ED25519.texte), &opts)
        .unwrap();
    for l in hache.lignes() {
        f = HotesConnus::analyser(&[f.octets(), l.brut().to_vec(), b"\n".to_vec()].concat())
            .unwrap();
    }
    let rsa = cle(RSA_3072.texte);
    let n = f.remplacer(&hote("H", 22), &rsa, &en_clair()).unwrap();
    assert_eq!(n, 3); // ligne seule, liste réécrite, ligne hachée
    let attendu = format!(
        "# garde\n\
         a,b {ed} liste\n\
         *.exemple.org {ed}\n\
         @cert-authority h {ac}\n\
         @revoked h {ec}\n\
         autre {ed}\n\
         h {rsa}\n",
        ac = sans_commentaire(AUTORITE.texte),
        ec = sans_commentaire(ECDSA_256.texte),
        rsa = sans_commentaire(RSA_3072.texte),
    );
    assert_eq!(String::from_utf8(f.octets()).unwrap(), attendu);
    assert_eq!(f.decider(&hote("h", 22), &rsa, 0), Decision::Connue);
    assert_eq!(f.retirer(&hote("introuvable", 22)), 0);
}

#[cfg(unix)]
fn mode(p: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[test]
fn ecriture_atomique() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("known_hosts");
    // Fichier absent : ensemble vide, créé à l'écriture (0600 sous Unix).
    let mut f = HotesConnus::lire(&p).unwrap();
    assert_eq!(f.lignes().len(), 0);
    f.ajouter(&hote("h", 22), &cle(ED25519.texte), &en_clair())
        .unwrap();
    f.enregistrer(&p).unwrap();
    #[cfg(unix)]
    assert_eq!(mode(&p), 0o600);
    assert_eq!(fs::read(&p).unwrap(), f.octets());

    // Droits existants conservés.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o640)).unwrap();
    }
    let mut f = HotesConnus::lire(&p).unwrap();
    f.ajouter(&hote("h2", 22), &cle(ED25519.texte), &en_clair())
        .unwrap();
    f.enregistrer(&p).unwrap();
    #[cfg(unix)]
    assert_eq!(mode(&p), 0o640);
    // Deux écritures successives du même objet : l'instantané suit.
    f.ajouter(&hote("h3", 22), &cle(ED25519.texte), &en_clair())
        .unwrap();
    f.enregistrer(&p).unwrap();
    assert_eq!(HotesConnus::lire(&p).unwrap().entrees().count(), 3);

    // Modification concurrente : refus, rien n'est écrit.
    let mut f = HotesConnus::lire(&p).unwrap();
    fs::write(&p, b"# modifie par ssh\n").unwrap();
    f.ajouter(&hote("h4", 22), &cle(ED25519.texte), &en_clair())
        .unwrap();
    assert!(matches!(f.enregistrer(&p), Err(Erreur::ModifieEntreTemps)));
    assert_eq!(fs::read(&p).unwrap(), b"# modifie par ssh\n");

    // Absent à la lecture, créé entre-temps : refus aussi.
    let q = d.path().join("autre");
    let mut g = HotesConnus::lire(&q).unwrap();
    fs::write(&q, b"x\n").unwrap();
    assert!(matches!(g.enregistrer(&q), Err(Erreur::ModifieEntreTemps)));

    // Aucun fichier temporaire ne traîne.
    let noms: Vec<_> = fs::read_dir(d.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(noms.iter().all(|n| !n.ends_with(".tmp")), "{noms:?}");
}

#[cfg(unix)]
#[test]
fn lien_symbolique_suivi() {
    let d = tempfile::tempdir().unwrap();
    let vrai = d.path().join("vrai");
    let lien = d.path().join("lien");
    fs::write(&vrai, b"# vrai\n").unwrap();
    std::os::unix::fs::symlink(&vrai, &lien).unwrap();
    let mut f = HotesConnus::lire(&lien).unwrap();
    f.ajouter(&hote("h", 22), &cle(ED25519.texte), &en_clair())
        .unwrap();
    f.enregistrer(&lien).unwrap();
    assert!(
        fs::symlink_metadata(&lien)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(&vrai).unwrap(), f.octets());
}
