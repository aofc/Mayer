//! Commandes IPC exposées au WebView. Ce sont les **seules** commandes
//! autorisées (voir `build.rs` et `capabilities/principale.json`).
//!
//! Tout ce qui vient du WebView est validé ici : la page n'est pas une
//! source de confiance pour la taille, la longueur ou l'état.

use std::sync::Mutex;

use tauri::State;
use tauri::ipc::Channel;

use crate::pont::{MessageTerminal, Pont};
use crate::session::{Demonstration, ErreurSession, Session, Taille};

/// État partagé : la session de l'unique fenêtre.
#[derive(Default)]
pub struct Etat {
    session: Mutex<Option<Box<dyn Session>>>,
}

impl Etat {
    fn avec_session<T>(
        &self,
        f: impl FnOnce(&mut dyn Session) -> Result<T, ErreurSession>,
    ) -> Result<T, String> {
        let mut garde = self
            .session
            .lock()
            .map_err(|_| "état de session corrompu".to_string())?;
        let session = garde
            .as_mut()
            .ok_or_else(|| ErreurSession::Fermee.to_string())?;
        f(session.as_mut()).map_err(|e| e.to_string())
    }
}

/// Ouvre la session de démonstration et relaie sa sortie, filtrée, dans
/// `sortie`. Remplace la session précédente (rechargement de la page).
#[tauri::command]
pub fn ouvrir_session(
    etat: State<'_, Etat>,
    sortie: Channel<MessageTerminal>,
    colonnes: u16,
    lignes: u16,
) -> Result<(), String> {
    let taille = Taille::nouvelle(colonnes, lignes).map_err(|e| e.to_string())?;
    let mut session: Box<dyn Session> = Box::new(Demonstration::ouvrir(taille));
    let reception = session.recevoir().map_err(|e| e.to_string())?;
    std::thread::Builder::new()
        .name("mayer-relais-terminal".into())
        .spawn(move || Pont::new().relayer(reception, |m| sortie.send(m).is_ok()))
        .map_err(|e| format!("fil de relais : {e}"))?;
    let mut garde = etat
        .session
        .lock()
        .map_err(|_| "état de session corrompu".to_string())?;
    // L'ancienne session est détruite : son fil de relais se termine.
    *garde = Some(session);
    Ok(())
}

/// Transmet une saisie (événement `onData` de xterm.js) à la session.
#[tauri::command]
pub fn ecrire(etat: State<'_, Etat>, donnees: String) -> Result<(), String> {
    etat.avec_session(|s| s.ecrire(donnees.as_bytes()))
}

/// Transmet la nouvelle taille du terminal à la session.
#[tauri::command]
pub fn redimensionner(etat: State<'_, Etat>, colonnes: u16, lignes: u16) -> Result<(), String> {
    let taille = Taille::nouvelle(colonnes, lignes).map_err(|e| e.to_string())?;
    etat.avec_session(|s| s.redimensionner(taille))
}
