//! Pont entre une session et le WebView : **tout** octet reçu passe par
//! `filtre-vt` avant d'atteindre xterm.js.
//!
//! Le pont ne dépend pas de Tauri : il produit des [`MessageTerminal`]
//! sérialisables, que l'application pousse dans un canal IPC.

use filtre_vt::{Evenement, Filtre, Genre, Gravite, Politique};
use serde::Serialize;

use crate::session::Reception;

/// Nombre maximal de caractères d'une description d'événement envoyée à
/// l'interface (le filtre borne déjà les textes qu'il expose).
const DESCRIPTION_MAX: usize = 200;

/// Message poussé vers le WebView.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum MessageTerminal {
    /// Texte filtré à écrire dans xterm.js (UTF-8, séquences en liste
    /// blanche seulement).
    Octets {
        /// Texte filtré.
        texte: String,
    },
    /// Événement du filtre, pour le bandeau d'alerte. Affiché en texte
    /// brut (`textContent`), jamais interprété comme du HTML.
    Evenement {
        /// `true` pour une tentative potentiellement hostile.
        alerte: bool,
        /// Description lisible.
        description: String,
    },
    /// La session est terminée.
    Fin,
}

/// Filtre d'une session, du flux brut aux messages pour le WebView.
#[derive(Debug)]
pub struct Pont {
    filtre: Filtre,
}

impl Default for Pont {
    fn default() -> Self {
        Self::new()
    }
}

impl Pont {
    /// Pont avec la politique standard de `filtre-vt` (celle prévue pour
    /// bash, zsh, fish, vim, neovim et tmux).
    pub fn new() -> Self {
        Pont {
            filtre: Filtre::new(Politique::standard()),
        }
    }

    /// Filtre un paquet reçu. L'ordre est conservé : événements du paquet,
    /// puis texte filtré.
    pub fn traiter(&mut self, octets: &[u8]) -> Vec<MessageTerminal> {
        let sortie = self.filtre.traiter(octets);
        let mut messages: Vec<MessageTerminal> =
            sortie.evenements.iter().map(message_evenement).collect();
        if !sortie.octets.is_empty() {
            // Le filtre garantit de l'UTF-8 valide ; la conversion avec perte
            // n'est qu'un filet, sans panique possible.
            let texte = match String::from_utf8(sortie.octets) {
                Ok(t) => t,
                Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
            };
            messages.push(MessageTerminal::Octets { texte });
        }
        messages
    }

    /// Relaie une réception jusqu'à sa fin (ou jusqu'à ce que `envoyer`
    /// renvoie `false`, p. ex. parce que la page a été fermée), puis envoie
    /// [`MessageTerminal::Fin`]. Bloquant : à appeler dans un fil dédié.
    pub fn relayer(
        mut self,
        reception: Reception,
        mut envoyer: impl FnMut(MessageTerminal) -> bool,
    ) {
        while let Some(paquet) = reception.suivant() {
            for message in self.traiter(&paquet) {
                if !envoyer(message) {
                    return;
                }
            }
        }
        envoyer(MessageTerminal::Fin);
    }
}

fn message_evenement(evenement: &Evenement) -> MessageTerminal {
    let description = match &evenement.genre {
        Genre::SequenceBloquee { categorie, .. } => format!(
            "séquence bloquée ({categorie:?}) : {}",
            evenement.apercu().unwrap_or_default()
        ),
        Genre::TitreIgnore { texte, .. } => {
            format!("titre demandé par le serveur, ignoré : {texte}")
        }
        Genre::ControlesRetires { c0, c1 } => {
            format!("caractères de contrôle retirés : {c0} C0, {c1} C1")
        }
        autre => format!("{autre:?}"),
    };
    MessageTerminal::Evenement {
        alerte: evenement.gravite == Gravite::Alerte,
        description: description.chars().take(DESCRIPTION_MAX).collect(),
    }
}
