//! Fenêtre unique et garde de navigation du WebView.
//!
//! Le WebView n'affiche que les ressources embarquées de l'application :
//! toute navigation vers une autre origine est refusée, et aucune nouvelle
//! fenêtre ne peut être ouverte depuis la page.

use tauri::Url;

/// Étiquette de l'unique fenêtre (reprise dans `capabilities/principale.json`).
pub const ETIQUETTE: &str = "principale";

/// `true` si le WebView peut naviguer vers `url` : seulement l'origine des
/// ressources embarquées (`tauri://localhost` sous macOS et Linux,
/// `http://tauri.localhost` sous Windows).
pub fn navigation_autorisee(url: &Url) -> bool {
    let hote = url.host_str();
    let origine_app = match url.scheme() {
        "tauri" => hote == Some("localhost"),
        "http" => hote == Some("tauri.localhost"),
        _ => false,
    };
    origine_app && url.port().is_none() && url.username().is_empty() && url.password().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url {
        Url::parse(s).expect("URL de test valide")
    }

    #[test]
    fn origine_de_l_application_seulement() {
        assert!(navigation_autorisee(&url("tauri://localhost/index.html")));
        assert!(navigation_autorisee(&url("http://tauri.localhost/")));

        for refusee in [
            "https://example.com/",
            "http://localhost:1420/",
            "http://tauri.localhost.example.com/",
            "http://tauri.localhost:8080/",
            "https://tauri.localhost/",
            "file:///etc/passwd",
            "data:text/html,<script>1</script>",
            "javascript:alert(1)",
            "about:blank",
            "tauri://autre/",
            "http://x@tauri.localhost/",
        ] {
            assert!(!navigation_autorisee(&url(refusee)), "{refusee}");
        }
    }
}
