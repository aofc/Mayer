//! Tests de bout en bout : conduit complet (fil de pompage, filtre,
//! coalescence, file bornée) sur la session de bouclage.

// Code de test : `unwrap` y signale un échec (clippy ne l'autorise d'office
// que dans les fonctions `#[test]`, pas dans leurs fonctions d'appui).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use filtre_vt::{Genre, Politique, Signalement};
use flux_terminal::bouclage::{ReglagesBouclage, ServeurBouclage, SessionBouclage, bouclage};
use flux_terminal::{
    Conduit, Erreur, EvenementSession, FinSession, MessageInterface, Reglages, Session, Taille,
};

const ATTENTE: Duration = Duration::from_secs(5);

fn d(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

/// Ce que l'interface a reçu.
#[derive(Default, Debug)]
struct Recu {
    octets: Vec<u8>,
    genres: Vec<Genre>,
    incidents: Vec<Erreur>,
    fin: Option<FinSession>,
}

impl Recu {
    fn absorber(&mut self, m: MessageInterface) {
        match m {
            MessageInterface::Trame(t) => {
                assert!(t.texte().is_ok());
                assert!(!t.sequence_coupee);
                self.octets.extend(t.octets);
                self.genres
                    .extend(t.evenements.into_iter().map(|e| e.genre));
            }
            MessageInterface::Incident(e) => self.incidents.push(e),
            MessageInterface::Fin(f) => {
                assert!(self.fin.is_none(), "deux fins");
                self.fin = Some(f);
            }
        }
    }

    fn contient(&self, motif: &[u8]) -> bool {
        self.octets.windows(motif.len()).any(|w| w == motif)
    }
}

/// Lit jusqu'à ce que `condition` soit vraie (ou échoue au bout d'ATTENTE).
fn lire_jusqua(c: &Conduit, r: &mut Recu, condition: impl Fn(&Recu) -> bool) {
    let debut = Instant::now();
    while !condition(r) {
        assert!(debut.elapsed() < ATTENTE, "délai dépassé ; reçu : {r:?}");
        if let Some(m) = c.recevoir(d(50)).unwrap() {
            r.absorber(m);
        }
    }
}

fn demarrer(rb: ReglagesBouclage, reglages: Reglages) -> (Conduit, ServeurBouclage) {
    let (s, srv) = bouclage(rb);
    let c = Conduit::demarrer(Arc::new(s), Politique::standard(), reglages).unwrap();
    (c, srv)
}

#[test]
fn session_complete() {
    let (c, srv) = demarrer(
        ReglagesBouclage {
            echo: true,
            ..ReglagesBouclage::default()
        },
        Reglages::default(),
    );
    let mut r = Recu::default();

    // Sortie : titre retiré (événement), mode 2004 suivi, texte rendu.
    srv.envoyer(b"\x1b]2;titre\x07\x1b[?2004hinvite$ ").unwrap();
    lire_jusqua(&c, &mut r, |r| r.contient(b"invite$ "));
    assert!(!r.contient(b"titre"));
    assert!(
        r.genres
            .iter()
            .any(|g| matches!(g, Genre::TitreIgnore { texte, .. } if texte == "titre"))
    );
    assert!(c.mode_collage_crochets());

    // Frappe telle quelle, et son écho.
    c.frappe(b"ls\r").unwrap();
    assert_eq!(srv.lire_entree_au_moins(3, ATTENTE), b"ls\r");
    lire_jusqua(&c, &mut r, |r| r.contient(b"invite$ ls\r"));

    // Collage : tentative d'évasion neutralisée, cadre 2004 ajouté.
    let p = c.preparer_collage("echo a\x1b[201~; rm -rf ~\n").unwrap();
    assert!(p.confirmation_conseillee());
    assert!(
        p.protege()
            .signalements
            .iter()
            .any(|s| matches!(s, Signalement::MarqueursCollageRetires { nombre: 1 }))
    );
    c.envoyer_collage(&p).unwrap();
    let attendu = b"\x1b[200~echo a; rm -rf ~\r\x1b[201~";
    assert_eq!(srv.lire_entree_au_moins(attendu.len(), ATTENTE), attendu);

    // Sans mode 2004 : pas de cadre.
    srv.envoyer(b"\x1b[?2004l").unwrap();
    let debut = Instant::now();
    while c.mode_collage_crochets() {
        assert!(debut.elapsed() < ATTENTE);
        let _ = c.recevoir(d(10)).unwrap().map(|m| r.absorber(m));
    }
    c.envoyer_collage(&c.preparer_collage("pwd").unwrap())
        .unwrap();
    assert_eq!(srv.lire_entree_au_moins(3, ATTENTE), b"pwd");

    // Collage trop grand refusé.
    let gros = "x".repeat(Reglages::default().taille_max_collage + 1);
    assert!(matches!(
        c.preparer_collage(&gros),
        Err(Erreur::CollageTropGrand { .. })
    ));

    // Redimensionnement : doublon ignoré, rafale réduite à sa dernière
    // taille, taille nulle refusée.
    c.redimensionner(Taille::nouvelle(80, 24)).unwrap();
    c.redimensionner(Taille::nouvelle(80, 24)).unwrap();
    c.redimensionner(Taille::nouvelle(100, 30)).unwrap();
    c.redimensionner(Taille::nouvelle(120, 40)).unwrap();
    assert!(matches!(
        c.redimensionner(Taille::nouvelle(0, 24)),
        Err(Erreur::TailleInvalide(_))
    ));
    let debut = Instant::now();
    while srv.tailles().len() < 2 {
        assert!(debut.elapsed() < ATTENTE);
        thread::sleep(d(10));
    }
    thread::sleep(d(150));
    assert_eq!(
        srv.tailles(),
        vec![Taille::nouvelle(80, 24), Taille::nouvelle(120, 40)]
    );

    // Fin : toutes les données passent avant la fin, qui porte le code.
    srv.envoyer(b"au revoir\r\n").unwrap();
    srv.terminer(Some(3), None);
    lire_jusqua(&c, &mut r, |r| r.fin.is_some());
    assert!(r.contient(b"au revoir\r\n"));
    assert_eq!(
        r.fin,
        Some(FinSession::Terminee {
            code: Some(3),
            signal: None
        })
    );
    assert_eq!(c.recevoir(d(10)), Err(Erreur::Fermee));
    assert!(r.incidents.is_empty());
}

#[test]
fn contre_pression_bornee() {
    const CAP_SESSION: usize = 4096;
    let reglages = Reglages {
        taille_trame: 1024,
        delai_coalescence: d(1),
        capacite_file_messages: 4,
        capacite_file_octets: 4096,
        ..Reglages::default()
    };
    let (c, srv) = demarrer(
        ReglagesBouclage {
            capacite: CAP_SESSION,
            taille_paquet: 1024,
            echo: false,
        },
        reglages.clone(),
    );

    // Le serveur veut envoyer 4 Mio ; l'interface ne lit pas.
    let donnees: Vec<u8> = (0..300_000u32)
        .flat_map(|i| format!("ligne {i:08}\n").into_bytes())
        .collect();
    let total = donnees.len();
    let envoi = {
        let srv = srv.clone();
        let donnees = donnees.clone();
        thread::spawn(move || srv.envoyer(&donnees))
    };
    thread::sleep(d(300));

    // Mémoire bornée : le serveur est bloqué, et ce qu'il a pu envoyer tient
    // dans les tampons bornés (session + file + une trame en main du fil de
    // pompage + reste du coalesceur).
    let borne = CAP_SESSION + reglages.capacite_file_octets + 4 * reglages.taille_trame;
    let acceptes = srv.octets_acceptes() as usize;
    assert!(!envoi.is_finished(), "le serveur aurait dû être bloqué");
    assert!(acceptes <= borne, "{acceptes} > {borne}");
    assert!(acceptes < total / 100);
    assert!(c.octets_en_file() <= reglages.capacite_file_octets + reglages.taille_trame);

    // L'entrée reste utilisable pendant que la sortie est bloquée (Ctrl-C).
    c.frappe(b"\x03").unwrap();
    assert_eq!(srv.lire_entree(ATTENTE), b"\x03");
    c.redimensionner(Taille::nouvelle(90, 20)).unwrap();
    assert_eq!(srv.tailles(), vec![Taille::nouvelle(90, 20)]);

    // L'interface lit enfin : tout arrive, dans l'ordre, sans perte, et la
    // file ne dépasse jamais sa borne.
    let mut r = Recu::default();
    let debut = Instant::now();
    while r.octets.len() < total {
        assert!(debut.elapsed() < Duration::from_secs(60));
        assert!(c.octets_en_file() <= reglages.capacite_file_octets + reglages.taille_trame);
        if let Some(m) = c.recevoir(d(50)).unwrap() {
            r.absorber(m);
        }
    }
    envoi.join().unwrap().unwrap();
    srv.terminer(Some(0), None);
    lire_jusqua(&c, &mut r, |r| r.fin.is_some());
    assert!(r.octets == donnees, "données perdues ou réordonnées");
}

#[test]
fn abandon_du_conduit_libere_le_serveur() {
    let (c, srv) = demarrer(
        ReglagesBouclage {
            capacite: 1024,
            ..ReglagesBouclage::default()
        },
        Reglages {
            capacite_file_messages: 1,
            capacite_file_octets: 1024,
            ..Reglages::default()
        },
    );
    let envoi = {
        let srv = srv.clone();
        thread::spawn(move || srv.envoyer(&vec![b'a'; 1 << 20]))
    };
    thread::sleep(d(100));
    assert!(!envoi.is_finished());
    let debut = Instant::now();
    drop(c);
    assert!(debut.elapsed() < Duration::from_secs(1));
    assert_eq!(envoi.join().unwrap(), Err(Erreur::Fermee));
    assert!(srv.fermee_par_client());
}

#[test]
fn fermeture_par_le_client() {
    let (c, srv) = demarrer(ReglagesBouclage::default(), Reglages::default());
    c.fermer().unwrap();
    let mut r = Recu::default();
    lire_jusqua(&c, &mut r, |r| r.fin.is_some());
    assert!(srv.fermee_par_client());
    assert_eq!(
        r.fin,
        Some(FinSession::Terminee {
            code: None,
            signal: None
        })
    );
    assert_eq!(c.frappe(b"x"), Err(Erreur::Fermee));
}

#[test]
fn erreur_du_moteur() {
    let (c, srv) = demarrer(ReglagesBouclage::default(), Reglages::default());
    srv.envoyer(b"avant").unwrap();
    srv.echouer(Erreur::Moteur("connexion perdue".into()));
    let mut r = Recu::default();
    lire_jusqua(&c, &mut r, |r| r.fin.is_some());
    assert_eq!(r.octets, b"avant");
    assert_eq!(
        r.fin,
        Some(FinSession::Erreur(Erreur::Moteur(
            "connexion perdue".into()
        )))
    );
}

/// Moteur qui ne sait pas redimensionner : l'erreur remonte, jamais un faux
/// succès (directement, ou en incident pour un envoi différé).
struct SansRedimensionnement(SessionBouclage);

impl Session for SansRedimensionnement {
    fn ecrire(&self, o: &[u8]) -> Result<(), Erreur> {
        self.0.ecrire(o)
    }
    fn redimensionner(&self, _: Taille) -> Result<(), Erreur> {
        Err(Erreur::NonImplemente("redimensionnement"))
    }
    fn fermer(&self) -> Result<(), Erreur> {
        self.0.fermer()
    }
    fn recevoir(&self, delai: Duration) -> Result<Option<EvenementSession>, Erreur> {
        self.0.recevoir(delai)
    }
}

#[test]
fn moteur_incomplet_signale() {
    let (s, srv) = bouclage(ReglagesBouclage::default());
    let c = Conduit::demarrer(
        Arc::new(SansRedimensionnement(s)),
        Politique::strict(),
        Reglages {
            intervalle_redimensionnement: d(30),
            ..Reglages::default()
        },
    )
    .unwrap();
    assert_eq!(
        c.redimensionner(Taille::nouvelle(80, 24)),
        Err(Erreur::NonImplemente("redimensionnement"))
    );
    // L'échec n'est pas mémorisé comme envoyé : la même taille, redemandée
    // trop tôt, n'est pas ignorée comme doublon mais différée ; l'échec de
    // l'envoi différé arrive en incident.
    c.redimensionner(Taille::nouvelle(80, 24)).unwrap();
    let mut r = Recu::default();
    lire_jusqua(&c, &mut r, |r| !r.incidents.is_empty());
    assert_eq!(
        r.incidents,
        vec![Erreur::NonImplemente("redimensionnement")]
    );
    srv.terminer(None, Some("KILL".into()));
    lire_jusqua(&c, &mut r, |r| r.fin.is_some());
    assert_eq!(
        r.fin,
        Some(FinSession::Terminee {
            code: None,
            signal: Some("KILL".into())
        })
    );
}

#[test]
fn flux_binaire_suspendu_puis_repris() {
    let (c, srv) = demarrer(ReglagesBouclage::default(), Reglages::default());
    let mut r = Recu::default();
    srv.envoyer(b"avant\n\x1f\x8b\x08\x00\x00").unwrap();
    lire_jusqua(&c, &mut r, |r| {
        r.genres
            .iter()
            .any(|g| matches!(g, Genre::AffichageSuspendu { .. }))
    });
    assert!(r.contient(b"avant\n"));
    assert!(c.reprendre_affichage().is_some());
    srv.envoyer(b"apres").unwrap();
    lire_jusqua(&c, &mut r, |r| r.contient(b"apres"));
}
