//! Tests de la session de démonstration et du passage par filtre-vt.

use crate::pont::{MessageTerminal, Pont};
use crate::session::{
    ACCUEIL, DIMENSION_MAX, Demonstration, ECRITURE_MAX, ErreurSession, Session, Taille,
};

fn taille() -> Taille {
    Taille::nouvelle(80, 24).expect("taille valide")
}

/// Ferme la session puis relaie toute sa sortie à travers le pont.
fn relayer_tout(mut session: Demonstration) -> Vec<MessageTerminal> {
    let reception = session.recevoir().expect("première réception");
    drop(session);
    let mut messages = Vec::new();
    Pont::new().relayer(reception, |m| {
        messages.push(m);
        true
    });
    messages
}

fn texte(messages: &[MessageTerminal]) -> String {
    messages
        .iter()
        .filter_map(|m| match m {
            MessageTerminal::Octets { texte } => Some(texte.as_str()),
            _ => None,
        })
        .collect()
}

#[test]
fn accueil_puis_echo_des_frappes() {
    let mut s = Demonstration::ouvrir(taille());
    s.ecrire(b"ls -l\r").expect("écriture");
    s.ecrire(b"ab\x7f").expect("écriture");
    let messages = relayer_tout(s);
    assert_eq!(texte(&messages), format!("{ACCUEIL}ls -l\r\nab\x08 \x08"));
    assert_eq!(messages.last(), Some(&MessageTerminal::Fin));
    assert!(
        !messages
            .iter()
            .any(|m| matches!(m, MessageTerminal::Evenement { .. })),
        "aucun événement pour du texte simple"
    );
}

#[test]
fn reception_une_seule_fois() {
    let mut s = Demonstration::ouvrir(taille());
    assert!(s.recevoir().is_ok());
    assert_eq!(s.recevoir().err(), Some(ErreurSession::ReceptionDejaPrise));
}

#[test]
fn ecriture_bornee_et_session_fermee() {
    let mut s = Demonstration::ouvrir(taille());
    let trop = vec![b'a'; ECRITURE_MAX + 1];
    assert_eq!(
        s.ecrire(&trop),
        Err(ErreurSession::EcritureTropLongue {
            longueur: ECRITURE_MAX + 1
        })
    );
    assert!(s.ecrire(&vec![b'a'; ECRITURE_MAX]).is_ok());
    // Plus personne ne lit : l'écriture échoue explicitement.
    drop(s.recevoir().expect("réception"));
    assert_eq!(s.ecrire(b"x"), Err(ErreurSession::Fermee));
}

#[test]
fn redimensionnement_valide() {
    let mut s = Demonstration::ouvrir(taille());
    let t = Taille::nouvelle(132, 50).expect("taille valide");
    s.redimensionner(t).expect("redimensionnement");
    assert_eq!(s.taille(), t);
    for (c, l) in [(0, 24), (80, 0), (DIMENSION_MAX + 1, 24), (80, u16::MAX)] {
        assert_eq!(
            Taille::nouvelle(c, l),
            Err(ErreurSession::TailleInvalide {
                colonnes: c,
                lignes: l
            })
        );
    }
}

#[test]
fn l_echo_passe_par_le_filtre() {
    // Ce qu'un utilisateur (ou un collage) ferait renvoyer en écho : titre
    // de fenêtre (OSC 2), écriture du presse-papiers (OSC 52), requête
    // XTVERSION, puis une couleur SGR légitime.
    let mut s = Demonstration::ouvrir(taille());
    s.ecrire(b"\x1b]2;piege\x07\x1b]52;c;aGVsbG8=\x07\x1b[>q\x1b[31mrouge\x1b[0m")
        .expect("écriture");
    let messages = relayer_tout(s);
    let t = texte(&messages);

    // Le filtre réécrit les séquences sous forme canonique (`CSI 0 m` → `CSI m`).
    assert!(t.ends_with("\x1b[31mrouge\x1b[m"), "SGR conservé : {t:?}");
    assert!(!t.contains("piege"), "titre retiré");
    assert!(!t.contains("]52"), "OSC 52 retiré");
    assert!(!t.contains("[>q"), "XTVERSION retiré");

    let evenements: Vec<(bool, &str)> = messages
        .iter()
        .filter_map(|m| match m {
            MessageTerminal::Evenement {
                alerte,
                description,
            } => Some((*alerte, description.as_str())),
            _ => None,
        })
        .collect();
    assert!(
        evenements
            .iter()
            .any(|(a, d)| !a && d.contains("titre") && d.contains("piege")),
        "{evenements:?}"
    );
    assert!(
        evenements
            .iter()
            .any(|(a, d)| *a && d.contains("PressePapiersEcriture")),
        "{evenements:?}"
    );
    assert!(
        evenements.iter().any(|(_, d)| d.contains("Xtversion")),
        "{evenements:?}"
    );
}

#[test]
fn le_relais_s_arrete_si_la_page_ne_lit_plus() {
    let mut s = Demonstration::ouvrir(taille());
    s.ecrire(b"a").expect("écriture");
    let reception = s.recevoir().expect("réception");
    let mut envois = 0;
    // `relayer` doit rendre la main dès le premier refus, sans attendre
    // la fin de la session (qui est toujours ouverte ici).
    Pont::new().relayer(reception, |_| {
        envois += 1;
        false
    });
    assert_eq!(envois, 1);
}

#[test]
fn messages_serialises_pour_le_webview() {
    use tauri::ipc::{InvokeResponseBody, IpcResponse};
    // Sérialisation exacte faite par l'IPC de Tauri, lue par `main.js`.
    let json = |m: MessageTerminal| match m.body().expect("sérialisation") {
        InvokeResponseBody::Json(j) => j,
        InvokeResponseBody::Raw(_) => panic!("JSON attendu"),
    };
    assert_eq!(
        json(MessageTerminal::Octets { texte: "é".into() }),
        r#"{"type":"octets","texte":"é"}"#
    );
    assert_eq!(
        json(MessageTerminal::Evenement {
            alerte: true,
            description: "d".into()
        }),
        r#"{"type":"evenement","alerte":true,"description":"d"}"#
    );
    assert_eq!(json(MessageTerminal::Fin), r#"{"type":"fin"}"#);
}

#[test]
fn contexte_tauri_verrouille() {
    // Contexte réellement compilé dans l'application (configuration,
    // ressources embarquées après traitement par tauri-codegen).
    let contexte: tauri::Context<tauri::Wry> = tauri::generate_context!();
    let config = contexte.config();
    assert!(!config.app.with_global_tauri);
    assert!(config.app.windows.is_empty(), "fenêtre créée par le code");
    assert!(config.app.security.freeze_prototype);
    assert!(!config.app.security.asset_protocol.enable);

    let csp = config
        .app
        .security
        .csp
        .as_ref()
        .expect("CSP définie")
        .to_string();
    for attendu in [
        "default-src 'none'",
        "script-src 'self'",
        "style-src 'self'",
        "connect-src ipc: http://ipc.localhost",
        "object-src 'none'",
    ] {
        assert!(csp.contains(attendu), "{attendu} absent de {csp}");
    }
    // Chaque source autorisée est locale : l'application elle-même ou le
    // protocole IPC de Tauri (intercepté par le WebView, jamais le réseau).
    for directive in csp.split(';') {
        for source in directive.split_whitespace().skip(1) {
            assert!(
                ["'none'", "'self'", "ipc:", "http://ipc.localhost"].contains(&source),
                "source {source} non prévue dans {csp}"
            );
        }
    }

    let index = contexte
        .assets()
        .get(&"index.html".into())
        .expect("index.html embarqué");
    let index = String::from_utf8_lossy(&index);
    // Le <style> porteur reçoit le jeton remplacé par un nonce aléatoire à
    // chaque chargement (la CSP part en en-tête HTTP du protocole tauri://).
    assert!(
        index.contains(r#"id="porteur-nonce" nonce="__TAURI_STYLE_NONCE__""#)
            || index.contains(r#"nonce="__TAURI_STYLE_NONCE__" id="porteur-nonce""#),
        "{index}"
    );
    // Aucune ressource distante dans la page.
    for motif in [r#"src="http"#, r#"href="http"#, "//cdn", "<script>"] {
        assert!(!index.contains(motif), "{motif} dans index.html");
    }
}
