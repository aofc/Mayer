//! # mayer-app
//!
//! Squelette de l'application desktop Mayer (Tauri 2) : une seule fenêtre,
//! un terminal xterm.js alimenté par une [`session::Session`] dont la sortie
//! passe par `filtre-vt` ([`pont`]) avant d'atteindre le WebView.
//!
//! Le moteur SSH n'étant pas choisi, la seule session disponible est une
//! [`session::Demonstration`] locale (écho, aucune commande exécutée).
//! Voir `app/NOTES.md`.

pub mod commandes;
pub mod fenetre;
pub mod pont;
pub mod session;

#[cfg(test)]
mod tests;

use tauri::webview::NewWindowResponse;
use tauri::{WebviewUrl, WebviewWindowBuilder};

/// Lance l'application (boucle d'événements ; ne rend la main qu'à la
/// fermeture).
pub fn lancer() -> Result<(), tauri::Error> {
    tauri::Builder::default()
        .manage(commandes::Etat::default())
        .invoke_handler(tauri::generate_handler![
            commandes::ouvrir_session,
            commandes::ecrire,
            commandes::redimensionner,
        ])
        .setup(|app| {
            // Fenêtre créée ici plutôt que dans tauri.conf.json, pour y
            // attacher la garde de navigation.
            WebviewWindowBuilder::new(
                app,
                fenetre::ETIQUETTE,
                WebviewUrl::App("index.html".into()),
            )
            .title("Mayer")
            .inner_size(960.0, 600.0)
            .min_inner_size(480.0, 320.0)
            .on_navigation(fenetre::navigation_autorisee)
            .on_new_window(|_, _| NewWindowResponse::Deny)
            .build()?;
            Ok(())
        })
        .run(contexte())
}

/// Le contexte Tauri compilé dans l'application. Un seul appel à
/// `generate_context!` par crate : sous macOS, chaque appel embarque
/// l'Info.plist sous le même symbole (`_EMBED_INFO_PLIST`), et un second
/// appel (dans les tests) fait échouer l'édition de liens.
pub(crate) fn contexte() -> tauri::Context<tauri::Wry> {
    tauri::generate_context!()
}
