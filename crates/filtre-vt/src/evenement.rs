//! Événements structurés produits par le filtre, destinés au bandeau d'alerte
//! de l'UI. Aucun blocage n'est silencieux : chaque séquence retirée produit
//! un événement (éventuellement agrégé, voir [`Genre::ControlesRetires`]).

use core::fmt::Write as _;

/// Nombre maximal d'octets bruts conservés dans un événement.
pub const APERCU_MAX: usize = 64;

/// Gravité d'un événement, pour que l'UI choisisse entre un simple journal et
/// un bandeau d'alerte.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Gravite {
    /// Séquence inoffensive mais non prise en charge (intégration shell,
    /// mode inconnu…), ou information (notification, hyperlien).
    Info,
    /// Tentative potentiellement hostile : réinjection dans l'entrée,
    /// presse-papiers, transfert de fichier, lecture d'écran…
    Alerte,
}

/// Catégorie d'une séquence bloquée.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Categorie {
    /// Rapport de titre/étiquette (`CSI 20 t`, `CSI 21 t`) : la réponse
    /// réinjecte le titre (contrôlé par le serveur) dans l'entrée.
    RapportTitre,
    /// Rapport d'état numérique (DA, DSR, CPR, DECRQM, XTVERSION…).
    RapportEtat,
    /// Requête de couleur (`OSC 4/10…19 ; ?`).
    RequeteCouleur,
    /// DECRQSS (`DCS $ q … ST`) : la réponse réinjecte l'état demandé.
    Decrqss,
    /// XTGETTCAP (`DCS + q … ST`).
    Xtgettcap,
    /// DECRQCRA (`CSI … * y`) : somme de contrôle d'une zone d'écran,
    /// permet de lire l'écran caractère par caractère.
    LectureEcran,
    /// ENQ (0x05) : déclenche l'answerback.
    Enq,
    /// Lecture du presse-papiers (`OSC 52 ; … ; ?`, OSC 5522).
    PressePapiersLecture,
    /// Écriture dans le presse-papiers (OSC 52).
    PressePapiersEcriture {
        /// Taille approximative des données décodées, en octets.
        taille_estimee: usize,
    },
    /// Transfert ou commande propriétaire (OSC 1337 iTerm2, OSC 5113 kitty).
    TransfertProprietaire {
        /// Nom de fichier annoncé (nettoyé), le cas échéant.
        nom_fichier: Option<String>,
        /// Taille annoncée, le cas échéant.
        taille: Option<u64>,
    },
    /// Protocole graphique kitty (APC `G`).
    GraphismeKitty,
    /// Image sixel (bloquée par la politique, ou trop volumineuse).
    Sixel,
    /// Chaîne APC / PM / SOS (non prises en charge).
    ChaineApcPmSos,
    /// DCS non autorisée (DECUDK, passthrough tmux, XTSETTCAP…).
    DcsNonAutorisee,
    /// Manipulation de fenêtre (`CSI t` : déplacement, redimensionnement…).
    ControleFenetre,
    /// Mode (SM/RM/DECSET/DECRST) hors liste blanche ; contient les numéros
    /// de mode retirés (les autres modes de la même séquence sont transmis).
    ModeNonAutorise {
        /// Modes retirés.
        modes: Vec<u16>,
        /// `true` pour les modes privés DEC (`CSI ? … h/l`).
        prive: bool,
    },
    /// Media copy (`CSI … i`) : impression / mode contrôleur d'imprimante.
    ImpressionMedia,
    /// Notification (OSC 9, 777, 99) bloquée par la politique.
    Notification,
    /// Marques d'intégration shell (OSC 7, 133, 633, 697…).
    IntegrationShell,
    /// Police (OSC 50) : vecteur d'attaque connu (CVE-2022-45063).
    Police,
    /// Hyperlien non transmissible (URL tronquée, schéma refusé).
    Hyperlien,
    /// OSC hors liste blanche.
    OscNonAutorisee,
    /// CSI hors liste blanche.
    CsiNonAutorisee,
    /// ESC hors liste blanche.
    EscNonAutorisee,
    /// Séquence malformée, avortée (CAN/SUB) ou ignorée par l'analyseur.
    SequenceMalformee,
}

/// Type de contenu binaire deviné.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypeBinaire {
    /// Signature gzip (`1F 8B 08`).
    Gzip,
    /// Signature ELF (`7F 'E' 'L' 'F'`).
    Elf,
    /// Signature PNG.
    Png,
    /// Signature PDF (`%PDF-`) suivie de contenu binaire.
    Pdf,
    /// Signature ZIP (`PK 03 04`).
    Zip,
    /// Pas de signature reconnue (octets nuls, UTF-8 invalide, contrôles).
    Inconnu,
}

/// Origine d'un texte nettoyé.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContexteTexte {
    /// Titre de fenêtre / d'onglet (OSC 0/1/2).
    Titre,
    /// Notification (OSC 9/777/99).
    Notification,
    /// URL d'hyperlien (OSC 8).
    Url,
}

/// Nature d'un événement.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Genre {
    /// Une séquence a été retirée du flux.
    SequenceBloquee {
        /// Catégorie de la séquence.
        categorie: Categorie,
        /// Premiers octets bruts (au plus [`APERCU_MAX`]).
        octets: Vec<u8>,
        /// Longueur totale de la séquence, en octets.
        longueur: usize,
    },
    /// Caractères de contrôle C0/C1 isolés retirés (agrégés par appel à
    /// [`crate::Filtre::traiter`] ; `position` = premier retrait).
    ControlesRetires {
        /// Nombre de contrôles C0 retirés (hors ENQ, signalé à part).
        c0: usize,
        /// Nombre de contrôles C1 (0x80–0x9F, bruts ou encodés UTF-8) retirés.
        c1: usize,
    },
    /// Hyperlien OSC 8 rencontré : l'URL réelle est exposée ici.
    Hyperlien {
        /// URL réelle (nettoyée, bornée).
        url: String,
        /// Texte affiché à l'utilisateur pour ce lien (borné).
        texte: String,
        /// `true` si l'OSC 8 a été transmis au rendu.
        transmis: bool,
        /// `true` si le texte affiché ressemble à une URL dont l'hôte diffère
        /// de l'URL réelle (lien trompeur).
        trompeur: bool,
    },
    /// Notification nettoyée à afficher par l'UI (politique `notifications`).
    Notification {
        /// Titre (peut être vide).
        titre: String,
        /// Corps.
        corps: String,
    },
    /// Flux binaire détecté : l'affichage est suspendu, le contenu n'est plus
    /// transmis au rendu.
    AffichageSuspendu {
        /// Type deviné.
        type_devine: TypeBinaire,
    },
    /// Octets masqués pendant cet appel (affichage suspendu).
    ContenuMasque {
        /// Octets masqués pendant l'appel.
        octets: u64,
        /// Total masqué depuis la suspension.
        total: u64,
    },
    /// L'affichage reprend.
    AffichageRepris {
        /// Total d'octets masqués pendant la suspension.
        octets_masques: u64,
        /// `true` si la reprise est automatique (texte propre détecté),
        /// `false` si demandée par l'UI.
        automatique: bool,
    },
    /// Texte transmis ou exposé après modification (titre, notification,
    /// URL) : caractères retirés et/ou troncature.
    TexteNettoye {
        /// Origine du texte.
        contexte: ContexteTexte,
        /// Caractères retirés (y compris les contrôles C0 que l'analyseur
        /// écarte à l'intérieur des chaînes OSC).
        retires: usize,
        /// Dont contrôles bidirectionnels (gravité Alerte si > 0).
        bidi: usize,
        /// `true` si le texte a été tronqué.
        tronque: bool,
    },
    /// Trop d'événements dans un seul appel : les suivants sont omis.
    EvenementsOmis {
        /// Nombre d'événements omis.
        nombre: usize,
    },
}

/// Événement structuré.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evenement {
    /// Position (octet, depuis la création du filtre) du début de la séquence.
    pub position: u64,
    /// Gravité.
    pub gravite: Gravite,
    /// Nature.
    pub genre: Genre,
}

impl Evenement {
    /// Aperçu lisible et sûr des octets bruts (pour le bandeau d'alerte),
    /// si l'événement en contient.
    pub fn apercu(&self) -> Option<String> {
        match &self.genre {
            Genre::SequenceBloquee {
                octets, longueur, ..
            } => {
                let mut s = apercu_echappe(octets);
                if *longueur > octets.len() {
                    let _ = write!(s, "… ({longueur} octets)");
                }
                Some(s)
            }
            _ => None,
        }
    }
}

/// Rend des octets lisibles : ASCII imprimable tel quel, `ESC` → `\e`,
/// le reste en `\xHH`. Le résultat ne contient que de l'ASCII imprimable.
pub fn apercu_echappe(octets: &[u8]) -> String {
    let mut s = String::with_capacity(octets.len() * 2);
    for &b in octets {
        match b {
            0x1B => s.push_str("\\e"),
            b'\\' => s.push_str("\\\\"),
            0x20..=0x7E => s.push(b as char),
            _ => {
                let _ = write!(s, "\\x{b:02X}");
            }
        }
    }
    s
}
