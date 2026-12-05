//! Génération du contexte Tauri. Déclarer les commandes ici active l'ACL de
//! l'application : une commande n'est appelable que si une capability
//! l'autorise explicitement (`capabilities/principale.json`).

fn main() {
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&["ouvrir_session", "ecrire", "redimensionner"]),
    ))
    .unwrap_or_else(|e| panic!("tauri-build : {e:#}"));
}
