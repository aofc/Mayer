//! Spike Windows : le client Win32-OpenSSH comme moteur SSH encadré.
//!
//! - `agent`  : protocole agent SSH du coffre (Ed25519 via OpenSSL), portable.
//! - `server` : serveur SSH de test (russh) qui émet un flux VT connu.
//! - `config` : configuration `-F` générée (seule config lue par ssh).
//! - `win`    : lancement de ssh sans console (tubes), Job object,
//!   AppContainer, transport hérité, coffre sur tube nommé (Windows seulement).
pub mod agent;
pub mod config;
pub mod server;
#[cfg(windows)]
pub mod win;

use std::path::PathBuf;

/// Racine du spike (pour retrouver patches, evidence…).
pub fn spike_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Dossier de travail propre à un test (sous target/, recréé vide).
pub fn workdir(name: &str) -> PathBuf {
    let base = std::env::var_os("MAYER_SPIKE_TMP")
        .map(PathBuf::from)
        .unwrap_or_else(|| spike_dir().join("target").join("spike-tmp"));
    let d = base.join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Affichage lisible d'octets (échappements pour les contrôles).
pub fn escape(b: &[u8]) -> String {
    b.iter().flat_map(|&c| std::ascii::escape_default(c)).map(char::from).collect()
}

/// Ajoute une ligne au journal de preuves du test (evidence/<test>.txt, et stdout).
pub fn evidence(test: &str, line: &str) {
    println!("[{test}] {line}");
    let dir = spike_dir().join("evidence").join("ci");
    let _ = std::fs::create_dir_all(&dir);
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(dir.join(format!("{test}.txt"))) {
        let _ = writeln!(f, "{line}");
    }
}

/// Passe un flux brut par filtre-vt (profil standard) : octets rendus + événements.
pub fn render(raw: &[u8]) -> (String, Vec<filtre_vt::Evenement>) {
    let mut f = filtre_vt::Filtre::new(filtre_vt::Politique::standard());
    let s = f.traiter(raw);
    (String::from_utf8_lossy(&s.octets).into_owned(), s.evenements)
}
