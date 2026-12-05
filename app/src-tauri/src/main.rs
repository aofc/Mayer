//! Point d'entrée de l'application desktop Mayer.

// Pas de console supplémentaire sous Windows en version publiée.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() -> std::process::ExitCode {
    match mayer_app::lancer() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Mayer : {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
