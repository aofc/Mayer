//! Comparaison en direct avec `ssh-keygen`, s'il est installé (sinon le test
//! le signale et s'arrête : les vecteurs figés de `vecteurs.rs` restent).

// Fonctions d'aide des tests : `unwrap` y est voulu (échec = test rouge).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod commun;

use std::path::Path;
use std::process::{Command, Output};

use commun::hote;
use hotes_connus::{ClePublique, Decision, HotesConnus, OptionsAjout};

fn ssh_keygen(args: &[&str]) -> Option<Output> {
    match Command::new("ssh-keygen").args(args).output() {
        Ok(o) => Some(o),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => panic!("ssh-keygen : {e}"),
    }
}

fn lire_pub(p: &Path) -> ClePublique {
    ClePublique::depuis_texte_openssh(&std::fs::read_to_string(p).unwrap()).unwrap()
}

#[test]
fn croise_avec_ssh_keygen() {
    if ssh_keygen(&["-V"]).is_none() && ssh_keygen(&["-?"]).is_none() {
        eprintln!("ssh-keygen absent : comparaison en direct non faite");
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let chemin = |n: &str| d.path().join(n);
    let s = |p: &Path| p.to_str().unwrap().to_owned();

    let types: &[(&str, &[&str])] = &[
        ("ed", &["-t", "ed25519"]),
        ("p256", &["-t", "ecdsa", "-b", "256"]),
        ("p384", &["-t", "ecdsa", "-b", "384"]),
        ("p521", &["-t", "ecdsa", "-b", "521"]),
        ("rsa", &["-t", "rsa", "-b", "2048"]),
        ("ca", &["-t", "ed25519"]),
    ];
    for (nom, args) in types {
        let f = s(&chemin(nom));
        let mut a = vec!["-q", "-N", "", "-C", "", "-f", &f];
        a.extend_from_slice(args);
        assert!(ssh_keygen(&a).unwrap().status.success());
    }
    let ca = s(&chemin("ca"));
    let ed_pub = s(&chemin("ed.pub"));
    let o = ssh_keygen(&[
        "-q",
        "-s",
        &ca,
        "-I",
        "essai",
        "-h",
        "-n",
        "h.exemple.org",
        &ed_pub,
    ])
    .unwrap();
    assert!(o.status.success());

    // Empreintes et art visuel identiques.
    for nom in ["ed", "p256", "p384", "p521", "rsa", "ed-cert"] {
        let p = chemin(&format!("{nom}.pub"));
        let k = lire_pub(&p);
        let o = ssh_keygen(&["-lv", "-f", &s(&p)]).unwrap();
        let sortie = String::from_utf8(o.stdout).unwrap();
        let mut lignes = sortie.lines();
        let premiere: Vec<&str> = lignes.next().unwrap().split(' ').collect();
        assert_eq!(premiere[0], k.bits().to_string(), "{nom}");
        assert_eq!(premiere[1], k.empreinte().to_string(), "{nom}");
        assert_eq!(*premiere.last().unwrap(), format!("({})", k.nom_court()));
        assert_eq!(
            lignes.collect::<Vec<_>>().join("\n"),
            k.art_visuel(),
            "{nom}"
        );
    }

    // Ce que nous écrivons, ssh-keygen le retrouve (haché ou non).
    let kh = chemin("known_hosts");
    let mut f = HotesConnus::lire(&kh).unwrap();
    let ed = lire_pub(&chemin("ed.pub"));
    let rsa = lire_pub(&chemin("rsa.pub"));
    f.ajouter(&hote("h.exemple.org", 2222), &ed, &OptionsAjout::default())
        .unwrap();
    let clair = OptionsAjout {
        hacher: false,
        commentaire: Some("en clair".into()),
    };
    f.ajouter(&hote("192.0.2.1", 22), &rsa, &clair).unwrap();
    f.enregistrer(&kh).unwrap();
    for (nom, cle) in [("[h.exemple.org]:2222", &ed), ("192.0.2.1", &rsa)] {
        let o = ssh_keygen(&["-F", nom, "-f", &s(&kh)]).unwrap();
        assert!(o.status.success(), "{nom}");
        let code = cle.vers_texte_openssh();
        assert!(String::from_utf8_lossy(&o.stdout).contains(&code), "{nom}");
    }
    assert!(
        !ssh_keygen(&["-F", "h.exemple.org", "-f", &s(&kh)])
            .unwrap()
            .status
            .success()
    );

    // Ce que ssh-keygen hache, nous le retrouvons.
    let kh2 = chemin("known_hosts2");
    std::fs::write(
        &kh2,
        format!("[h.exemple.org]:2222 {}\n", ed.vers_texte_openssh()),
    )
    .unwrap();
    assert!(
        ssh_keygen(&["-H", "-f", &s(&kh2)])
            .unwrap()
            .status
            .success()
    );
    let relu = HotesConnus::lire(&kh2).unwrap();
    assert!(String::from_utf8_lossy(&relu.octets()).starts_with("|1|"));
    assert_eq!(
        relu.decider(&hote("h.exemple.org", 2222), &ed, 0),
        Decision::Connue
    );

    // Le certificat produit est reconnu via l'autorité.
    let cert = lire_pub(&chemin("ed-cert.pub"));
    let ac = lire_pub(&chemin("ca.pub"));
    let f = HotesConnus::analyser(
        format!(
            "@cert-authority *.exemple.org {}\n",
            ac.vers_texte_openssh()
        )
        .as_bytes(),
    )
    .unwrap();
    let maintenant = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(
        f.decider(&hote("h.exemple.org", 22), &cert, maintenant),
        Decision::SigneeParAutorite { autorite: ac }
    );
}
