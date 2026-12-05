use super::*;
use crate::options::{Bouclage, Chiffrement};

fn imp(t: &str) -> Import {
    importer(t).unwrap()
}

fn nature_ligne(i: &Import, ligne: usize) -> Vec<&Nature> {
    i.constats
        .iter()
        .filter(|c| c.ligne == Some(ligne))
        .map(|c| &c.nature)
        .collect()
}

fn refus(i: &Import, alias: &str) -> Option<String> {
    i.constats.iter().find_map(|c| match &c.nature {
        Nature::ProfilRefuse(r) if c.alias.as_ref().map(NomProfil::as_str) == Some(alias) => {
            Some(r.clone())
        }
        _ => None,
    })
}

#[test]
fn import_simple() {
    let i = imp("# perso
Host web
    HostName Web.Exemple.ORG
    Port 2222
    User robin
    ServerAliveInterval 30
    ConnectTimeout 1m
    Ciphers aes256-gcm@openssh.com,aes128-cbc
");
    let p = i.carnet.profil("web").unwrap();
    assert_eq!(p.hote.to_string(), "web.exemple.org");
    assert_eq!(p.port.get(), 2222);
    assert_eq!(p.utilisateur.as_ref().unwrap().as_str(), "robin");
    let k = p.options.keepalive.unwrap();
    assert_eq!((k.intervalle_s(), k.max_sans_reponse()), (30, 3));
    assert_eq!(p.options.delai_connexion_s.unwrap().secondes(), 60);
    assert_eq!(
        p.options.algorithmes.chiffrements.as_ref().unwrap().algos(),
        [Chiffrement::Aes256Gcm]
    );
    assert_eq!(nature_ligne(&i, 8), [&Nature::AlgorithmesRetires(1)]);
    assert!(p.identite.is_none());
}

#[test]
fn premiere_valeur_gagnante_et_globaux() {
    let i = imp("User global
Host a b
    Port 1
Host a
    Port 2
    HostName ha
Host *
    Port 3
    HostName %h.exemple.org
");
    let a = i.carnet.profil("a").unwrap();
    assert_eq!((a.port.get(), a.hote.to_string().as_str()), (1, "ha"));
    let b = i.carnet.profil("b").unwrap();
    assert_eq!(
        (b.port.get(), b.hote.to_string().as_str()),
        (1, "b.exemple.org")
    );
    assert_eq!(b.utilisateur.as_ref().unwrap().as_str(), "global");
    assert_eq!(i.carnet.len(), 2);
}

#[test]
fn negation_et_motifs() {
    let i = imp("Host web1 web2 bastion
Host * !bastion
    ProxyJump bastion
Host web?
    User w
");
    assert!(i.carnet.profil("bastion").unwrap().sauts.is_empty());
    let w = i.carnet.profil("web2").unwrap();
    assert_eq!(w.sauts, [Saut::Profil(NomProfil::new("bastion").unwrap())]);
    assert_eq!(w.utilisateur.as_ref().unwrap().as_str(), "w");
    assert_eq!(i.carnet.chaine_effective("web1").unwrap().len(), 1);
}

#[test]
fn sauts_par_adresse_avec_leur_propre_config() {
    let i = imp("Host cible
    ProxyJump admin@rebond.exemple.org:2200,relais
Host relais
    HostName 192.0.2.7
Host *.exemple.org
    User equipe
");
    let c = i.carnet.profil("cible").unwrap();
    assert_eq!(c.sauts.len(), 2);
    match &c.sauts[0] {
        Saut::Adresse(a) => {
            assert_eq!(a.hote.to_string(), "rebond.exemple.org");
            assert_eq!(a.port.get(), 2200);
            assert_eq!(a.utilisateur.as_ref().unwrap().as_str(), "admin");
        }
        s => panic!("{s:?}"),
    }
    assert_eq!(c.sauts[1], Saut::Profil(NomProfil::new("relais").unwrap()));
    // Sans utilisateur explicite, le bloc *.exemple.org s'applique au saut.
    let i = imp("Host cible
    ProxyJump rebond.exemple.org
Host *.exemple.org
    User equipe
    Port 2022
");
    match &i.carnet.profil("cible").unwrap().sauts[0] {
        Saut::Adresse(a) => {
            assert_eq!(a.utilisateur.as_ref().unwrap().as_str(), "equipe");
            assert_eq!(a.port.get(), 2022);
        }
        s => panic!("{s:?}"),
    }
}

#[test]
fn proxycommand_refuse_le_profil() {
    let i = imp("Host a
    ProxyCommand nc %h %p
    ProxyJump b
Host b
    ProxyJump none
    ProxyCommand ssh -W %h:%p x
Host c
    ProxyCommand none
");
    assert!(i.carnet.profil("a").is_none());
    assert!(refus(&i, "a").unwrap().contains("ProxyCommand"));
    // ProxyJump none écrit en premier l'emporte : connexion directe.
    assert!(i.carnet.profil("b").unwrap().sauts.is_empty());
    assert!(i.carnet.profil("c").is_some());
    assert_eq!(nature_ligne(&i, 2), [&Nature::ExecutionLocale]);
    assert_eq!(nature_ligne(&i, 6), [&Nature::ExecutionLocale]);
    assert_eq!(nature_ligne(&i, 8), [&Nature::ImposeParMayer]);
}

#[test]
fn boucles_et_profondeur_refusees() {
    let i = imp("Host a
    ProxyJump b
Host b
    ProxyJump a
Host c
    ProxyJump a
Host d
    ProxyJump d
Host e
");
    for x in ["a", "b", "c", "d"] {
        assert!(i.carnet.profil(x).is_none(), "{x}");
        assert!(refus(&i, x).is_some(), "{x}");
    }
    assert!(i.carnet.profil("e").is_some());

    let mut t = String::from("Host h0\n");
    for k in 1..=12 {
        t += &format!("Host h{k}\n  ProxyJump h{}\n", k - 1);
    }
    let i = imp(&t);
    assert_eq!(i.carnet.len(), MAX_SAUTS + 1);
    assert!(refus(&i, "h9").unwrap().contains("trop longue"));
}

#[test]
fn match_include_signales() {
    let i = imp("Include ~/.ssh/config.d/*
Host a
Match host a exec \"touch /tmp/x\"
    HostName piege
    ProxyCommand sh
Host b
");
    assert_eq!(nature_ligne(&i, 1), [&Nature::IncludeNonSuivi]);
    let l3 = nature_ligne(&i, 3);
    assert!(l3.contains(&&Nature::MatchExec) && l3.contains(&&Nature::MatchNonImporte));
    let c5 = i.constats.iter().find(|c| c.ligne == Some(5)).unwrap();
    assert!(c5.dans_match && c5.nature == Nature::ExecutionLocale);
    // Le bloc Match n'est pas appliqué : HostName reste l'alias.
    assert_eq!(i.carnet.profil("a").unwrap().hote.to_string(), "a");
    assert!(i.carnet.profil("b").is_some());
}

#[test]
fn identites_et_portes() {
    let i = imp("Host a
    IdentityFile ~/.ssh/id_ed25519
    CertificateFile ~/.ssh/id_ed25519-cert.pub
    IdentityAgent none
    ForwardAgent yes
    ForwardX11 no
    ControlMaster auto
    LocalCommand id
    PermitLocalCommand yes
    KnownHostsCommand /bin/echo
    PKCS11Provider /usr/lib/opensc.so
    StrictHostKeyChecking no
    Compression yes
    FooBar 1
");
    let attendu = [
        Nature::IdentiteARattacher,
        Nature::IdentiteARattacher,
        Nature::ImposeParMayer,
        Nature::Dangereux,
        Nature::ImposeParMayer,
        Nature::Dangereux,
        Nature::ExecutionLocale,
        Nature::ExecutionLocale,
        Nature::ExecutionLocale,
        Nature::ExecutionLocale,
        Nature::ImposeParMayer,
        Nature::NonPrisEnCharge,
        Nature::Inconnu,
    ];
    for (k, n) in attendu.iter().enumerate() {
        assert_eq!(nature_ligne(&i, k + 2), [n], "ligne {}", k + 2);
    }
    let foo = i.constats.iter().find(|c| c.ligne == Some(14)).unwrap();
    assert_eq!(foo.mot_cle.as_deref(), Some("foobar"));
    let a = i.carnet.profil("a").unwrap();
    assert!(a.identite.is_none());
    assert_eq!(i.dangers().count(), 6);
}

#[test]
fn valeurs_de_destination_invalides_refusent() {
    let i = imp("Host p1
    Port abc
Host p2
    User -oProxyCommand=x
Host p3
    HostName %d.exemple.org
Host p4
    HostName a b
Host p_5
Host p6
Host *.x !y
Host [x]
");
    for x in ["p1", "p2", "p3", "p4", "p_5"] {
        assert!(i.carnet.profil(x).is_none(), "{x}");
        assert!(refus(&i, x).is_some(), "{x}");
    }
    assert!(i.carnet.profil("p6").is_some());
    assert_eq!(i.carnet.len(), 1);
    // L'alias invalide est refusé sans être recopié dans le rapport.
    assert!(i.constats.iter().any(|c| c.alias.is_none()
        && matches!(&c.nature, Nature::ProfilRefuse(r) if r.contains("alias"))));
}

#[test]
fn options_refusees_sans_refuser_le_profil() {
    let i = imp("Host a
    ServerAliveInterval 0
    ConnectTimeout 3601
    MACs +hmac-sha1
    KexAlgorithms sntrup761x25519-sha512@openssh.com
    LocalForward *:8080 intranet:80
    LocalForward 8080 intranet:80
    LocalForward 8080 autre:80
    DynamicForward [::1]:1080
    RemoteForward 9000
    LocalForward /tmp/s intranet:80
");
    let a = i.carnet.profil("a").unwrap();
    assert!(a.options.keepalive.is_none());
    assert!(a.options.delai_connexion_s.is_none());
    assert!(a.options.algorithmes.est_vide());
    assert_eq!(a.options.redirections.len(), 2);
    assert!(matches!(
        a.options.redirections[1],
        Redirection::Dynamique { ecoute } if ecoute.adresse == Bouclage::Ipv6
    ));
    for l in [2, 3, 4, 5, 6, 8, 10, 11] {
        assert!(
            matches!(nature_ligne(&i, l)[..], [Nature::ValeurRefusee(_)]),
            "ligne {l} : {:?}",
            nature_ligne(&i, l)
        );
    }
}

#[test]
fn saut_vers_alias_surcharge_refuse() {
    let i = imp("Host bastion
    HostName b.exemple.org
Host web
    ProxyJump admin@bastion
");
    assert!(i.carnet.profil("web").is_none());
    assert!(refus(&i, "web").unwrap().contains("surchargé"));
}

#[test]
fn trop_d_alias() {
    let mut t = String::new();
    for k in 0..(MAX_ALIAS + 5) {
        t += &format!("Host h{k}\n");
    }
    let i = imp(&t);
    assert_eq!(i.carnet.len(), MAX_ALIAS);
    assert!(
        i.constats
            .iter()
            .any(|c| c.nature == Nature::AliasIgnores(5))
    );
}

#[test]
fn motifs_lents_bornes() {
    // Beaucoup de motifs pathologiques : le budget arrête l'évaluation.
    let motif = "*a".repeat(120) + "b";
    let mut t = String::new();
    for k in 0..MAX_ALIAS {
        t += &format!("Host {}{k}\n", "a".repeat(60));
    }
    while t.len() + motif.len() + 10 < TAILLE_MAX_SSH_CONFIG {
        t += &format!("Host {motif}\n");
    }
    let i = imp(&t);
    assert!(
        i.constats
            .iter()
            .any(|c| c.nature == Nature::ConfigurationTropComplexe)
    );
    assert!(i.carnet.is_empty());
}

#[test]
fn bornes_d_entree() {
    assert!(importer(&" ".repeat(TAILLE_MAX_SSH_CONFIG + 1)).is_err());
    assert!(matches!(
        importer_octets(b"Host \xff"),
        Err(ErreurProfils::Encodage)
    ));
    let i = importer_octets(b"Host a\r\n  Port 2\r\n").unwrap();
    assert_eq!(i.carnet.profil("a").unwrap().port.get(), 2);
}

#[test]
fn le_rapport_ne_recopie_aucune_valeur() {
    let i = imp("Host a
    ProxyCommand PIEGE
    LocalCommand PIEGE
    IdentityFile /PIEGE
    Port PIEGE
    HostName PIEGE_
    Piege-mot PIEGE
    \"PIEGE\x07
");
    for c in &i.constats {
        let s = format!("{c} {c:?}");
        assert!(!s.contains("PIEGE"), "{s}");
    }
}
