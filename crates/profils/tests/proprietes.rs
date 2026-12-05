//! Propriétés : le parseur `ssh_config` et le lecteur JSON ne paniquent
//! jamais, et la sérialisation fait l'aller-retour à l'identique.

// Code de test : `unwrap` permis aussi hors des fonctions `#[test]`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{Ipv4Addr, Ipv6Addr};

use proptest::prelude::*;
use proptest::sample::subsequence;

use profils::import::importer;
use profils::*;

// --- Générateurs de valeurs valides -----------------------------------------

fn hote() -> impl Strategy<Value = Hote> {
    prop_oneof![
        "[a-z]([a-z0-9-]{0,8}[a-z0-9])?(\\.[a-z]{2,6}){0,2}".prop_map(|s| Hote::new(&s).unwrap()),
        any::<[u8; 4]>().prop_map(|o| Hote::Ipv4(Ipv4Addr::from(o))),
        any::<[u16; 8]>().prop_map(|s| Hote::Ipv6(Ipv6Addr::from(s))),
    ]
}

fn port() -> impl Strategy<Value = Port> {
    (1u16..=65535).prop_map(|p| Port::new(p).unwrap())
}

fn utilisateur() -> impl Strategy<Value = Utilisateur> {
    "[a-z_][a-z0-9_.@-]{0,10}[a-z0-9]".prop_map(|s| Utilisateur::new(&s).unwrap())
}

fn libelle() -> impl Strategy<Value = Libelle> {
    "\\PC{1,24}".prop_filter_map("libellé invalide", |s| Libelle::new(&s).ok())
}

fn identite() -> impl Strategy<Value = RefIdentite> {
    (
        "[A-Za-z0-9][A-Za-z0-9 é]{0,10}[A-Za-z0-9]",
        "[a-z][a-z0-9/_-]{0,20}",
    )
        .prop_map(|(g, e)| RefIdentite {
            groupe: NomGroupeCoffre::new(&g).unwrap(),
            entree: IdEntreeCoffre::new(&e).unwrap(),
        })
}

fn liste<T: Copy + Eq + std::hash::Hash + std::fmt::Debug + 'static>(
    tous: &'static [T],
) -> impl Strategy<Value = Option<ListeAlgos<T>>> {
    proptest::option::of(
        subsequence(tous.to_vec(), 1..=tous.len())
            .prop_shuffle()
            .prop_map(|v| ListeAlgos::new(v).unwrap()),
    )
}

fn ecoute() -> impl Strategy<Value = Ecoute> {
    (
        prop_oneof![Just(Bouclage::Ipv4), Just(Bouclage::Ipv6)],
        port(),
    )
        .prop_map(|(adresse, port)| Ecoute { adresse, port })
}

fn redirection() -> impl Strategy<Value = Redirection> {
    let dest = || (hote(), port()).prop_map(|(hote, port)| Destination { hote, port });
    prop_oneof![
        (ecoute(), dest()).prop_map(|(ecoute, destination)| Redirection::Locale {
            ecoute,
            destination
        }),
        (ecoute(), dest()).prop_map(|(ecoute, destination)| Redirection::Distante {
            ecoute,
            destination
        }),
        ecoute().prop_map(|ecoute| Redirection::Dynamique { ecoute }),
    ]
}

fn options() -> impl Strategy<Value = Options> {
    (
        proptest::option::of((1u16..=3600, 1u8..=60)),
        proptest::option::of(1u16..=300),
        (
            liste(AlgoKex::TOUS),
            liste(Chiffrement::TOUS),
            liste(Mac::TOUS),
            liste(AlgoCleHote::TOUS),
            liste(AlgoClePublique::TOUS),
        ),
        proptest::collection::vec(redirection(), 0..4),
    )
        .prop_map(|(k, d, (kex, ch, macs, ch_h, ch_p), redirections)| {
            let mut o = Options {
                keepalive: k.map(|(i, m)| Keepalive::new(i, m).unwrap()),
                delai_connexion_s: d.map(|d| DelaiConnexion::new(d).unwrap()),
                algorithmes: Algorithmes {
                    kex,
                    chiffrements: ch,
                    macs,
                    cles_hote: ch_h,
                    cles_publiques: ch_p,
                },
                redirections: Vec::new(),
            };
            for r in redirections {
                o.redirections.push(r);
                if o.valider().is_err() {
                    o.redirections.pop();
                }
            }
            o
        })
}

prop_compose! {
    fn profil()(
        nom in "[a-z0-9][a-z0-9._-]{0,15}",
        libelle in proptest::option::of(libelle()),
        hote in hote(),
        port in port(),
        utilisateur in proptest::option::of(utilisateur()),
        identite in proptest::option::of(identite()),
        options in options(),
        dossier in proptest::collection::vec("[A-Za-zé][A-Za-z0-9 ]{0,8}[A-Za-z0-9]", 0..4),
        etiquettes in proptest::collection::btree_set("[a-z]{1,8}", 0..4),
        sauts_bruts in proptest::collection::vec(
            prop_oneof![
                any::<proptest::sample::Index>().prop_map(Err),
                (hote(), port(), proptest::option::of(utilisateur()))
                    .prop_map(|(hote, port, utilisateur)| Ok(AdresseSaut { hote, port, utilisateur })),
            ],
            0..3,
        ),
    ) -> (Profil, Vec<Result<AdresseSaut, proptest::sample::Index>>) {
        let mut p = Profil::new(NomProfil::new(&nom).unwrap(), hote);
        p.libelle = libelle;
        p.port = port;
        p.utilisateur = utilisateur;
        p.identite = identite;
        p.options = options;
        p.dossier = CheminDossier::new(
            dossier.iter().map(|d| NomDossier::new(d).unwrap()).collect(),
        )
        .unwrap();
        p.etiquettes = etiquettes.iter().map(|e| Etiquette::new(e).unwrap()).collect();
        (p, sauts_bruts)
    }
}

/// Carnet valide : les sauts ne visent que des profils antérieurs ; les
/// profils que le carnet refuserait (doublons, profondeur…) sont retirés.
fn carnet() -> impl Strategy<Value = Carnet> {
    proptest::collection::vec(profil(), 0..10).prop_map(|v| {
        let mut profils: Vec<Profil> = Vec::new();
        for (k, (mut p, sauts)) in v.into_iter().enumerate() {
            for s in sauts {
                match s {
                    Ok(a) => p.sauts.push(Saut::Adresse(a)),
                    Err(i) if k > 0 && !profils.is_empty() => {
                        let cible = &profils[i.index(profils.len())];
                        p.sauts.push(Saut::Profil(cible.nom.clone()));
                    }
                    Err(_) => {}
                }
            }
            profils.push(p);
        }
        loop {
            let diag = Carnet::diagnostiquer(&profils);
            if diag.is_empty() {
                break;
            }
            for (i, _) in diag.into_iter().rev() {
                profils.remove(i);
            }
        }
        Carnet::depuis_profils(profils).unwrap()
    })
}

// --- Générateur de ssh_config plausibles ------------------------------------

fn regex(r: &str) -> proptest::string::RegexGeneratorStrategy<String> {
    proptest::string::string_regex(r).unwrap()
}

fn ssh_config() -> impl Strategy<Value = String> {
    let alias = "(a|b|c|web|bastion|h[0-9])";
    let directive = prop_oneof![
        "(HostName|hostname) ([a-z]{1,6}(\\.[a-z]{2,3})?|%h\\.ex\\.org|\\PC{0,6})",
        "Port[ =]([0-9]{1,5}|\\PC{0,4})",
        "User ([a-z]{1,6}|\\PC{0,6})",
        regex(&format!(
            "ProxyJump ((([a-z]{{1,3}}@)?({alias}|[a-z]{{1,4}}\\.org)(:[0-9]{{1,4}})?)(,({alias}|r[0-9])){{0,3}}|none)"
        )),
        "ProxyCommand (none|nc %h %p)",
        "ServerAliveInterval [0-9]{1,4}[sm]?",
        "ServerAliveCountMax [0-9]{1,3}",
        "ConnectTimeout [0-9]{1,3}[sm]?",
        "(Ciphers|MACs|KexAlgorithms|HostKeyAlgorithms) (aes256-gcm@openssh.com|hmac-sha2-256|curve25519-sha256|ssh-ed25519|aes128-cbc|\\+[a-z-]{1,8})(,(aes128-ctr|hmac-sha2-512|ssh-rsa|ecdh-sha2-nistp256)){0,2}",
        "(LocalForward|RemoteForward) ((127\\.0\\.0\\.1:|\\[::1\\]:|\\*:)?[0-9]{1,5}) ([a-z]{1,5}:[0-9]{1,4}|/tmp/s)",
        "DynamicForward (localhost:)?[0-9]{1,5}",
        "(IdentityFile|ForwardAgent|LocalCommand|Include|Match) \\PC{1,8}",
        "Match (host|exec) [a-z]{1,4}",
        "[A-Za-z]{1,12}[ =]\\PC{0,10}",
        "\\PC{0,20}",
    ];
    let bloc = (
        proptest::collection::vec(regex(&format!("!?({alias}|[a-z*?]{{1,4}})")), 0..3),
        proptest::collection::vec(directive, 0..6),
    )
        .prop_map(|(motifs, directives)| {
            let mut b = if motifs.is_empty() {
                String::new()
            } else {
                format!("Host {}\n", motifs.join(" "))
            };
            for d in directives {
                b.push_str("    ");
                b.push_str(&d);
                b.push('\n');
            }
            b
        });
    proptest::collection::vec(bloc, 0..8).prop_map(|v| v.concat())
}

fn verifier_import(texte: &str) -> Result<(), TestCaseError> {
    let i = importer(texte).unwrap();
    let json = i.carnet.vers_json().unwrap();
    prop_assert_eq!(&Carnet::depuis_json(&json).unwrap(), &i.carnet);
    prop_assert!(i.carnet.profils().iter().all(|p| p.identite.is_none()));
    for p in i.carnet.profils() {
        prop_assert!(i.carnet.chaine_effective(p.nom.as_str()).unwrap().len() <= MAX_SAUTS);
    }
    for c in &i.constats {
        let _ = c.to_string();
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    /// Importer n'importe quel texte ne panique jamais et donne un carnet
    /// valide qui se relit à l'identique.
    #[test]
    fn import_texte_quelconque(t in "\\PC{0,400}") {
        verifier_import(&t)?;
    }

    /// Idem avec des octets quelconques (refus propre du non-UTF-8).
    #[test]
    fn import_octets_quelconques(o in proptest::collection::vec(any::<u8>(), 0..400)) {
        if let Ok(i) = profils::import::importer_octets(&o) {
            let json = i.carnet.vers_json().unwrap();
            prop_assert_eq!(Carnet::depuis_json(&json).unwrap(), i.carnet);
        }
    }

    /// Idem avec des ssh_config plausibles (mots-clés réels).
    #[test]
    fn import_ssh_config_plausible(t in ssh_config()) {
        verifier_import(&t)?;
    }

    /// Aller-retour exact de la sérialisation, et sortie stable.
    #[test]
    fn aller_retour_json(c in carnet()) {
        let j = c.vers_json().unwrap();
        let relu = Carnet::depuis_json(&j).unwrap();
        prop_assert_eq!(&relu, &c);
        prop_assert_eq!(relu.vers_json().unwrap(), j);
    }

    /// Le lecteur JSON ne panique jamais sur un texte quelconque.
    #[test]
    fn json_quelconque(t in "\\PC{0,300}") {
        let _ = Carnet::depuis_json(&t);
    }

    /// Ni sur un document valide altéré (suppression, insertion, remplacement).
    #[test]
    fn json_altere(
        c in carnet(),
        pos in any::<proptest::sample::Index>(),
        longueur in 0usize..8,
        insertion in "\\PC{0,6}",
    ) {
        let j = c.vers_json().unwrap();
        let chars: Vec<char> = j.chars().collect();
        let i = pos.index(chars.len() + 1);
        let fin = (i + longueur).min(chars.len());
        let altere: String = chars[..i]
            .iter()
            .chain(insertion.chars().collect::<Vec<_>>().iter())
            .chain(chars[fin..].iter())
            .collect();
        if let Ok(relu) = Carnet::depuis_json(&altere) {
            // S'il est encore accepté, il est valide et stable.
            let j2 = relu.vers_json().unwrap();
            prop_assert_eq!(Carnet::depuis_json(&j2).unwrap(), relu);
        }
    }

    /// Hôte : jamais de panique ; une valeur acceptée se réécrit et se relit
    /// à l'identique.
    #[test]
    fn hote_quelconque(s in "\\PC{0,40}|[a-zA-Z0-9.:-]{0,40}") {
        if let Ok(h) = Hote::new(&s) {
            prop_assert_eq!(Hote::new(&h.to_string()).unwrap(), h);
        }
    }
}
