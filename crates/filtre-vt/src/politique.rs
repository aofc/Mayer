//! Politique de filtrage : niveau strict par défaut, assouplissements explicites.
//!
//! Chaque champ correspond à UN assouplissement nommé. Rien n'est déduit
//! implicitement : un profil qui veut autoriser les rapports d'état doit écrire
//! `rapports_etat: true`, point.
//!
//! Certaines séquences ne sont **jamais** assouplissables, quelle que soit la
//! politique, car leur réponse réinjecte dans l'entrée des données contrôlées
//! par le serveur ou divulgue le contenu de l'écran :
//! rapport de titre (`CSI 20 t`, `CSI 21 t`), DECRQSS (`DCS $ q`),
//! XTGETTCAP (`DCS + q`), DECRQCRA (`CSI … * y`), ENQ/answerback,
//! lecture du presse-papiers (`OSC 52 ; … ; ?`), OSC 1337 (iTerm2),
//! graphismes/transferts kitty (APC `G`, OSC 5113), DECUDK, passthrough tmux.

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
    /// Transmettre les titres de fenêtre/onglet (OSC 0/1/2) après nettoyage
    /// (C0/C1/bidi retirés, longueur bornée). Défaut : `true`.
    pub titres: bool,
    /// Longueur maximale d'un titre, en caractères. Défaut : 256.
    pub longueur_max_titre: usize,
    /// Autoriser les rapports d'état à contenu numérique/fixe, dont la réponse
    /// est écrite dans l'entrée : DA1/DA2/DA3, DECID, DSR 5/6, DECXCPR,
    /// DECRQM, XTVERSION, DECREQTPARM, DECRQPSR/DECRQTSR, rapports de taille de
    /// fenêtre (`CSI 11/13/14/15/16/18/19 t`), requête clavier kitty,
    /// XTQMODKEYS, XTSMGRAPHICS, autres DSR privés. Défaut : `false`.
    ///
    /// Attention : certains programmes (fish ≥ 4, vim, tmux) interrogent DA1
    /// ou la position du curseur et attendent une réponse ; en mode strict ils
    /// subissent un délai d'attente. Le profil [`Politique::compatible`]
    /// active cette option.
    pub rapports_etat: bool,
    /// Autoriser les requêtes de couleur (`OSC 4/10…19 ; ?`). Défaut : `false`.
    pub requetes_couleurs: bool,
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
    /// Niveau strict (valeur par défaut).
    pub fn strict() -> Self {
        Self {
            titres: true,
            longueur_max_titre: 256,
            rapports_etat: false,
            requetes_couleurs: false,
            presse_papiers_ecriture: false,
            hyperliens: ModeHyperliens::Retirer,
            notifications: false,
            sixel: false,
            taille_max_sixel: 4 * 1024 * 1024,
            detection_binaire: true,
            seuil_reprise_binaire: 2048,
        }
    }

    /// Profil « compatible » : strict + rapports d'état numériques et
    /// requêtes de couleurs autorisés (nécessaires à fish, vim, tmux, etc.).
    /// Tout le reste demeure strict.
    pub fn compatible() -> Self {
        Self {
            rapports_etat: true,
            requetes_couleurs: true,
            ..Self::strict()
        }
    }
}
