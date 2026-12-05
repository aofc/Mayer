//! Décisions de confiance.

// Fonctions d'aide des tests : `unwrap` y est voulu (échec = test rouge).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod commun;

use commun::vecteurs::*;
use commun::{MAINTENANT, cle, hote, sans_commentaire};
use hotes_connus::{Decision, HotesConnus, RaisonRefus, decider};

fn fichier(lignes: &[String]) -> HotesConnus {
    HotesConnus::analyser(lignes.join("\n").as_bytes()).unwrap()
}

fn l(noms: &str, v: &str) -> String {
    format!("{noms} {}", sans_commentaire(v))
}

#[test]
fn connue_inconnue_changee() {
    let f = fichier(&[
        l("serveur.exemple.org,192.0.2.7", ED25519.texte),
        l("serveur.exemple.org", ECDSA_256.texte),
        l("[serveur.exemple.org]:2222", RSA_3072.texte),
    ]);
    let h = hote("serveur.exemple.org", 22);
    assert_eq!(f.decider(&h, &cle(ED25519.texte), 0), Decision::Connue);
    assert_eq!(f.decider(&h, &cle(ECDSA_256.texte), 0), Decision::Connue);
    assert_eq!(
        f.decider(&hote("192.0.2.7", 22), &cle(ED25519.texte), 0),
        Decision::Connue
    );
    // Autre clé (même d'un autre type) : changée, avec les clés attendues.
    assert_eq!(
        f.decider(&h, &cle(RSA_3072.texte), 0),
        Decision::Changee {
            attendues: vec![cle(ED25519.texte), cle(ECDSA_256.texte)]
        }
    );
    // Le port compte.
    let h2222 = hote("serveur.exemple.org", 2222);
    assert_eq!(f.decider(&h2222, &cle(RSA_3072.texte), 0), Decision::Connue);
    assert!(matches!(
        f.decider(&h2222, &cle(ED25519.texte), 0),
        Decision::Changee { .. }
    ));
    assert_eq!(
        f.decider(&hote("autre.exemple.org", 22), &cle(ED25519.texte), 0),
        Decision::Inconnue {
            autorites_attendues: vec![]
        }
    );
}

#[test]
fn motifs_et_negation() {
    let f = fichier(&[
        l("*.exemple.org,!interdit.exemple.org", ED25519.texte),
        l("[*.exemple.org]:2222", ECDSA_384.texte),
        l("serv?ur.net", ECDSA_521.texte),
    ]);
    let k = cle(ED25519.texte);
    assert_eq!(
        f.decider(&hote("a.exemple.org", 22), &k, 0),
        Decision::Connue
    );
    assert!(matches!(
        f.decider(&hote("interdit.exemple.org", 22), &k, 0),
        Decision::Inconnue { .. }
    ));
    assert_eq!(
        f.decider(&hote("a.exemple.org", 2222), &cle(ECDSA_384.texte), 0),
        Decision::Connue
    );
    assert_eq!(
        f.decider(&hote("serveur.net", 22), &cle(ECDSA_521.texte), 0),
        Decision::Connue
    );
    assert!(matches!(
        f.decider(&hote("servXeur.net", 22), &cle(ECDSA_521.texte), 0),
        Decision::Inconnue { .. }
    ));
}

#[test]
fn revocation_l_emporte_toujours() {
    let k = cle(ED25519.texte);
    let h = hote("serveur.exemple.org", 22);
    // Connue ET révoquée (par une ligne qui vise un autre hôte) : révoquée.
    let f = fichier(&[
        l("serveur.exemple.org", ED25519.texte),
        l("@revoked autre.exemple.org", ED25519.texte),
    ]);
    assert_eq!(f.decider(&h, &k, 0), Decision::Revoquee);
    // Le certificat d'une clé révoquée est révoqué, même signé par une AC connue.
    let f = fichier(&[
        l("@cert-authority *.exemple.org", AUTORITE.texte),
        l("@revoked *", ED25519.texte),
    ]);
    assert_eq!(
        f.decider(&h, &cle(CERT_ED25519.texte), MAINTENANT),
        Decision::Revoquee
    );
    // Autorité révoquée : tous ses certificats le sont.
    let f = fichier(&[
        l("@cert-authority *.exemple.org", AUTORITE.texte),
        l("@revoked *", AUTORITE.texte),
    ]);
    assert_eq!(
        f.decider(&h, &cle(CERT_RSA_3072.texte), MAINTENANT),
        Decision::Revoquee
    );
    // Un certificat précis révoqué ; la clé nue, elle, reste acceptée.
    let f = fichier(&[
        l("serveur.exemple.org", ED25519.texte),
        l("@revoked *", CERT_ED25519.texte),
    ]);
    assert_eq!(
        f.decider(&h, &cle(CERT_ED25519.texte), MAINTENANT),
        Decision::Revoquee
    );
    assert_eq!(f.decider(&h, &k, 0), Decision::Connue);
    // Révocation dans un autre fichier (global).
    let utilisateur = fichier(&[l("serveur.exemple.org", ED25519.texte)]);
    let global = fichier(&[l("@revoked *", ED25519.texte)]);
    assert_eq!(
        decider(&[&utilisateur, &global], &h, &k, 0),
        Decision::Revoquee
    );
}

#[test]
fn certificats_et_autorites() {
    let ac = cle(AUTORITE.texte);
    // Comme OpenSSH, le champ de noms d'une autorité est comparé à
    // `[nom]:port` hors port 22.
    let f = fichier(&[l(
        "@cert-authority serveur.exemple.org,[*.grappe.exemple.org]:*",
        AUTORITE.texte,
    )]);
    let signee = Decision::SigneeParAutorite {
        autorite: ac.clone(),
    };
    for c in [
        &CERT_ED25519,
        &CERT_ECDSA_384,
        &CERT_RSA_3072,
        &CERT_SK_ED25519,
        &CERT_SK_ECDSA,
    ] {
        let k = cle(c.texte);
        assert_eq!(
            f.decider(&hote("serveur.exemple.org", 22), &k, MAINTENANT),
            signee
        );
        // Principal générique, et port non standard (le port n'entre pas
        // dans les principaux).
        assert_eq!(
            f.decider(&hote("n1.grappe.exemple.org", 2222), &k, MAINTENANT),
            signee
        );
    }
    let k = cle(CERT_ED25519.texte);
    let refus = |raison| Decision::CertificatRefuse {
        autorite: ac.clone(),
        raison,
    };
    // Période de validité.
    let h = hote("serveur.exemple.org", 22);
    assert_eq!(
        f.decider(&h, &k, 1_700_000_000),
        refus(RaisonRefus::PasEncoreValide)
    );
    assert_eq!(f.decider(&h, &k, 2_082_758_400), refus(RaisonRefus::Expire));
    assert_eq!(f.decider(&h, &k, 2_082_758_399), signee);
    assert_eq!(
        f.decider(&h, &cle(CERT_EXPIRE), MAINTENANT),
        refus(RaisonRefus::Expire)
    );
    assert_eq!(
        f.decider(&h, &cle(CERT_USAGER), MAINTENANT),
        refus(RaisonRefus::PasUnCertificatHote)
    );
    assert_eq!(
        f.decider(&h, &cle(CERT_SANS_PRINCIPAL), MAINTENANT),
        refus(RaisonRefus::SansPrincipal)
    );
    assert_eq!(
        f.decider(&h, &cle(CERT_OPTION_CRITIQUE), MAINTENANT),
        refus(RaisonRefus::OptionCritique)
    );
    // Autorité couvrant l'hôte mais principal absent du certificat.
    let f2 = fichier(&[l("@cert-authority *", AUTORITE.texte)]);
    assert_eq!(
        f2.decider(&hote("ailleurs.org", 22), &k, MAINTENANT),
        refus(RaisonRefus::PrincipalNonCorrespondant)
    );
}

#[test]
fn certificat_d_autorite_inconnue_evalue_comme_cle_nue() {
    let k = cle(CERT_ED25519.texte);
    let h = hote("serveur.exemple.org", 22);
    // Aucune autorité : repli sur la clé nue, connue.
    let f = fichier(&[l("serveur.exemple.org", ED25519.texte)]);
    assert_eq!(f.decider(&h, &k, MAINTENANT), Decision::Connue);
    // Une autre autorité est attendue pour cet hôte : inconnue, mais signalée.
    let f = fichier(&[l("@cert-authority *.exemple.org", ECDSA_256.texte)]);
    assert_eq!(
        f.decider(&h, &k, MAINTENANT),
        Decision::Inconnue {
            autorites_attendues: vec![cle(ECDSA_256.texte)]
        }
    );
    // Une clé nue présentée à un hôte couvert par une autorité : idem.
    assert_eq!(
        f.decider(&h, &cle(ED25519.texte), MAINTENANT),
        Decision::Inconnue {
            autorites_attendues: vec![cle(ECDSA_256.texte)]
        }
    );
    // La bonne autorité, mais déclarée pour d'autres hôtes : repli.
    let f = fichier(&[l("@cert-authority *.ailleurs.org", AUTORITE.texte)]);
    assert!(matches!(
        f.decider(&h, &k, MAINTENANT),
        Decision::Inconnue { .. }
    ));
    // Une clé d'autorité n'est jamais une clé d'hôte.
    let f = fichier(&[l("@cert-authority *", ED25519.texte)]);
    assert!(matches!(
        f.decider(&h, &cle(ED25519.texte), MAINTENANT),
        Decision::Inconnue { .. }
    ));
}

#[test]
fn noms_de_type_rsa_sha2_acceptes() {
    let code = RSA_3072.texte.split(' ').nth(1).unwrap();
    let f =
        HotesConnus::analyser(format!("h rsa-sha2-512 {code}\nh2 ssh-ed25519 {code}\n").as_bytes())
            .unwrap();
    assert_eq!(f.entrees().count(), 1);
    assert_eq!(
        f.decider(&hote("h", 22), &cle(RSA_3072.texte), 0),
        Decision::Connue
    );
}
