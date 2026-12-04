//! Politique de filtrage : niveau strict par défaut, assouplissements explicites.
//!
//! Chaque champ correspond à UN assouplissement nommé. Rien n'est déduit
//! implicitement.
//!
//! # Minimisation
//!
//! Le filtre ne répond jamais lui-même aux requêtes du serveur : il décide
//! quelles **requêtes** atteignent le terminal (qui, lui, répond en écrivant
//! dans l'entrée, donc vers le serveur). Ce qui sort se limite au nécessaire
//! pour une interaction fluide avec bash, zsh, fish 4, vim, neovim et tmux.
//! Chaque famille de requêtes a son propre champ ; le détail de ce que
//! révèle chaque requête et de qui en a besoin est sur [`Requete`].
//!
//! | Requête | `strict` | `standard` |
//! |---|---|---|
//! | DA1, DA2 | bloquée | transmise |
//! | DSR 5, DSR 6 (CPR), DECXCPR | bloquée | transmise |
//! | DECRQM | bloquée | transmise |
//! | `CSI 18 t` (taille en caractères) | bloquée | transmise |
//! | `CSI 14 t`, `CSI 16 t` (taille en pixels) | bloquée | si `sixel` |
//! | `CSI ? u` (clavier kitty) | bloquée | transmise |
//! | DA3, DECID, DECREQTPARM, XTVERSION, DSR privés, `CSI 11/13/14;2/15/19 t`, DECRQPSR, DECRQTSR, XTQMODKEYS, XTSMGRAPHICS, `OSC 4/10…19 ; ?` | bloquée | bloquée |
//!
//! Les requêtes transmises sont en outre soumises à un limiteur de débit
//! ([`Politique::plafond_requetes`] par tranche de [`crate::TRANCHE_DEBIT`]
//! octets) et peuvent être suspendues par l'application
//! ([`crate::Filtre::suspendre_requetes`], saisie d'un mot de passe sudo).
//!
//! # Jamais assouplissable
//!
//! Certaines séquences sont bloquées quelle que soit la politique, car leur
//! réponse réinjecte dans l'entrée des données contrôlées par le serveur, ou
//! divulgue le contenu de l'écran, ou configure l'application à la place de
//! l'utilisateur :
//! titres (OSC 0/1/2, consommés et remontés en événement Info), pile de
//! titres (`CSI 22/23 t`), rapport de titre (`CSI 20 t`, `CSI 21 t`),
//! couleurs (OSC 4, 10…19, 104, 105, 110…119, écriture comme requête),
//! DECRQSS (`DCS $ q`), XTGETTCAP (`DCS + q`), DECRQCRA (`CSI … * y`),
//! ENQ/answerback, lecture du presse-papiers (`OSC 52 ; … ; ?`), OSC 1337
//! (iTerm2), graphismes/transferts kitty (APC `G`, OSC 5113), DECUDK,
//! passthrough tmux, intégration shell (OSC 7/133 remontés en événements,
//! jamais transmis).

use crate::evenement::Requete;

/// Traitement des hyperliens OSC 8.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ModeHyperliens {
    /// Strict : la séquence OSC 8 est retirée, le texte du lien est affiché
    /// comme du texte ordinaire et l'URL réelle est exposée dans un événement.
    #[default]
    Retirer,
    /// L'OSC 8 est transmis au rendu (URL nettoyée) **uniquement** pour les
    /// schémas `http`, `https` et `mailto` ; un événement expose toujours
    /// l'URL réelle et le texte affiché.
    Transmettre,
}

/// Politique de filtrage. [`Politique::default`] est le niveau strict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Politique {
    /// Longueur maximale, en caractères, du titre remonté dans
    /// [`crate::Genre::TitreIgnore`]. Le titre n'est jamais transmis au rendu.
    /// Défaut : 256.
    pub longueur_max_titre: usize,
    /// DA1 (`CSI c`) et DA2 (`CSI > c`) : classe et type du terminal.
    /// Nécessaires à fish ≥ 4 (barrière de requêtes), neovim, vim, tmux.
    /// Défaut : `false` ; `true` en [`Politique::standard`].
    pub attributs_terminal: bool,
    /// DSR 5 (`CSI 5 n`, réponse fixe), DSR 6 / CPR (`CSI 6 n`) et DECXCPR
    /// (`CSI ? 6 n`) : position du curseur. zsh, fish, vim, tmux.
    /// Défaut : `false` ; `true` en standard.
    pub position_curseur: bool,
    /// DECRQM (`CSI Ps $ p`, `CSI ? Ps $ p`) : état d'un mode. neovim, vim,
    /// tmux, fish. Défaut : `false` ; `true` en standard.
    pub requete_modes: bool,
    /// `CSI 18 t` : taille de la zone de texte en caractères (déjà connue du
    /// serveur par SSH). vim, neovim. Défaut : `false` ; `true` en standard.
    pub taille_texte: bool,
    /// `CSI 14 t` et `CSI 16 t` : tailles en pixels (zone de texte, cellule),
    /// utiles seulement pour dimensionner des images. N'a d'effet que si
    /// [`Politique::sixel`] est aussi actif. Défaut : `false` ; `true` en
    /// standard (donc effectif seulement avec `sixel`).
    pub taille_pixels: bool,
    /// Requête du protocole clavier kitty (`CSI ? u`). fish ≥ 4, neovim,
    /// vim ≥ 9.1. Défaut : `false` ; `true` en standard.
    pub requete_clavier: bool,
    /// Changements d'encodage du clavier : protocole kitty (`CSI > u`,
    /// `CSI < u`, `CSI = u`) et XTMODKEYS (`CSI > m`). Rien ne sort vers le
    /// serveur (seul l'encodage des touches change). fish ≥ 4, neovim, vim.
    /// Défaut : `false` ; `true` en standard.
    pub modes_clavier: bool,
    /// Nombre maximal de requêtes transmises au terminal par tranche de
    /// [`crate::TRANCHE_DEBIT`] octets reçus. Au-delà, les requêtes sont
    /// bloquées (événement [`crate::Genre::RequetesLimitees`]). Défaut : 32.
    pub plafond_requetes: usize,
    /// Autoriser l'écriture dans le presse-papiers (OSC 52). Défaut : `false`.
    /// La lecture (`?`) reste toujours bloquée.
    pub presse_papiers_ecriture: bool,
    /// Traitement des hyperliens OSC 8. Défaut : [`ModeHyperliens::Retirer`].
    pub hyperliens: ModeHyperliens,
    /// Remonter les notifications (OSC 9, OSC 777;notify, OSC 99) sous forme
    /// d'événements [`crate::Genre::Notification`] nettoyés, pour affichage
    /// natif par l'UI. Elles ne sont jamais transmises au rendu.
    /// Défaut : `false` (bloquées, avec événement).
    pub notifications: bool,
    /// Transmettre les images sixel (`DCS … q`). Défaut : `false`.
    pub sixel: bool,
    /// Taille maximale d'une image sixel transmise, en octets. Défaut : 4 Mio.
    pub taille_max_sixel: usize,
    /// Détection de flux binaire et suspension de l'affichage. Défaut : `true`.
    pub detection_binaire: bool,
    /// Nombre d'octets « texte propre » consécutifs après lesquels l'affichage
    /// suspendu reprend automatiquement. Défaut : 2048.
    pub seuil_reprise_binaire: usize,
}

impl Default for Politique {
    fn default() -> Self {
        Self::strict()
    }
}

impl Politique {
    /// Niveau strict (valeur par défaut) : aucune requête d'état n'atteint
    /// le terminal, l'encodage du clavier ne peut pas être changé.
    ///
    /// Certains programmes (fish ≥ 4, vim, neovim, tmux) interrogent le
    /// terminal et attendent une réponse : en strict ils subissent un délai
    /// d'attente au démarrage.
    pub fn strict() -> Self {
        Self {
            longueur_max_titre: 256,
            attributs_terminal: false,
            position_curseur: false,
            requete_modes: false,
            taille_texte: false,
            taille_pixels: false,
            requete_clavier: false,
            modes_clavier: false,
            plafond_requetes: 32,
            presse_papiers_ecriture: false,
            hyperliens: ModeHyperliens::Retirer,
            notifications: false,
            sixel: false,
            taille_max_sixel: 4 * 1024 * 1024,
            detection_binaire: true,
            seuil_reprise_binaire: 2048,
        }
    }

    /// Profil « standard » : strict + les seules requêtes nécessaires à
    /// bash, zsh, fish 4, vim, neovim et tmux (DA1, DA2, DSR 5/6, DECXCPR,
    /// DECRQM, `CSI 18 t`, `CSI ? u`, et `CSI 14/16 t` si `sixel`) et les
    /// changements d'encodage du clavier (kitty, XTMODKEYS). Tout le reste
    /// demeure strict.
    pub fn standard() -> Self {
        Self {
            attributs_terminal: true,
            position_curseur: true,
            requete_modes: true,
            taille_texte: true,
            taille_pixels: true,
            requete_clavier: true,
            modes_clavier: true,
            ..Self::strict()
        }
    }

    /// `true` si la politique laisse la requête atteindre le terminal (avant
    /// limiteur de débit et suspension).
    pub fn autorise(&self, r: Requete) -> bool {
        match r {
            Requete::Da1 | Requete::Da2 => self.attributs_terminal,
            Requete::EtatTerminal | Requete::PositionCurseur | Requete::PositionCurseurEtendue => {
                self.position_curseur
            }
            Requete::Decrqm => self.requete_modes,
            Requete::TailleTexte => self.taille_texte,
            Requete::TailleZonePixels | Requete::TailleCellulePixels => {
                self.taille_pixels && self.sixel
            }
            Requete::ClavierKitty => self.requete_clavier,
            _ => false,
        }
    }
}
