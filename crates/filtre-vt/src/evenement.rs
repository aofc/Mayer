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
    /// Séquence inoffensive mais non prise en charge (mode inconnu,
    /// requête refusée…), ou information (titre, notification, hyperlien,
    /// intégration shell).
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
    /// Requête dont la réponse du terminal serait écrite dans l'entrée
    /// (vers le serveur), refusée par la politique ou bloquée dans tous les
    /// profils. Voir [`Requete`] pour ce que chacune révèle.
    Requete(Requete),
    /// Pile de titres (`CSI 22 t`, `CSI 23 t`) : sans objet, le terminal
    /// distant ne fixe jamais le titre.
    PileTitres,
    /// Changement d'encodage du clavier (protocole clavier kitty
    /// `CSI > u`, `CSI < u`, `CSI = u` ; XTMODKEYS `CSI > m`) refusé par la
    /// politique ([`crate::Politique::modes_clavier`]).
    ModeClavier,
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
    /// Intégration shell non prise en charge (OSC 633, 697, 3008) ou
    /// malformée (OSC 7 non décodable, OSC 133 de type inconnu). Les OSC 7
    /// et 133 valides remontent en [`Genre::DossierCourant`] et
    /// [`Genre::MarqueShell`].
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

/// Requête d'état : séquence à laquelle le terminal répond en écrivant dans
/// l'entrée, donc vers le serveur. Le filtre ne répond jamais lui-même ; il
/// décide quelles requêtes atteignent le terminal.
///
/// Pour chacune : ce que la réponse révèle au serveur, et qui en a besoin.
/// La colonne « politique » renvoie au champ de [`crate::Politique`] qui
/// l'autorise ; « jamais » signifie bloquée dans tous les profils.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Requete {
    /// DA1 (`CSI c`) — révèle la classe du terminal et ses options (sixel…).
    /// Sert de « barrière » à fish ≥ 4, neovim et tmux : ils envoient leurs
    /// requêtes puis DA1 et attendent sa réponse. Politique :
    /// `attributs_terminal`.
    Da1,
    /// DA2 (`CSI > c`) — révèle le type de terminal et un numéro de
    /// version grossier. vim (`termresponse`) et tmux s'en servent pour
    /// choisir l'encodage souris/clavier. Politique : `attributs_terminal`.
    Da2,
    /// DA3 (`CSI = c`) — révèle l'identifiant d'unité (identifiant stable
    /// du terminal : traçage). Personne n'en a besoin. Jamais.
    Da3,
    /// DECID (`ESC Z`) — ancienne forme de DA1. Jamais (DA1 suffit).
    Decid,
    /// DECREQTPARM (`CSI x`) — paramètres de ligne série. Jamais.
    Decreqtparm,
    /// XTVERSION (`CSI > q`) — révèle le nom et la version EXACTE du
    /// terminal, de quoi cibler une faille connue. fish et neovim s'en
    /// passent (repli sur DA1/DA2). Jamais.
    Xtversion,
    /// DSR 5 (`CSI 5 n`) — état du terminal ; réponse fixe (`CSI 0 n`).
    /// Politique : `position_curseur`.
    EtatTerminal,
    /// DSR 6 / CPR (`CSI 6 n`) — révèle la position du curseur. Utilisé par
    /// zsh, fish, vim (largeur ambiguë), tmux, les lignes d'invite
    /// multi-lignes. Politique : `position_curseur`.
    PositionCurseur,
    /// DECXCPR (`CSI ? 6 n`) — position du curseur et page. Politique :
    /// `position_curseur`.
    PositionCurseurEtendue,
    /// Autres DSR privés (`CSI ? n` : imprimante, UDK, clavier, schéma de
    /// couleurs, etc.). Jamais.
    DsrPrive,
    /// DECRQM (`CSI Ps $ p`, `CSI ? Ps $ p`) — révèle si un mode est actif
    /// et s'il est connu (sortie synchronisée 2026, graphèmes 2027…).
    /// neovim, vim, tmux, fish. Politique : `requete_modes`.
    Decrqm,
    /// `CSI 18 t` — taille de la zone de texte en caractères (déjà connue
    /// du serveur par le canal SSH). vim, neovim. Politique : `taille_texte`.
    TailleTexte,
    /// `CSI 14 t` — taille de la zone de texte en pixels ; nécessaire aux
    /// programmes qui dimensionnent des images sixel. Politique :
    /// `taille_pixels`, et seulement si `sixel`.
    TailleZonePixels,
    /// `CSI 16 t` — taille d'une cellule en pixels (même usage). Politique :
    /// `taille_pixels`, et seulement si `sixel`.
    TailleCellulePixels,
    /// `CSI 14 ; 2 t` — taille de la fenêtre de l'application en pixels.
    /// Jamais.
    TailleFenetrePixels,
    /// `CSI 11 t` — fenêtre iconifiée ou non (révèle si l'utilisateur
    /// regarde). Jamais.
    EtatFenetre,
    /// `CSI 13 t` — position de la fenêtre à l'écran. Jamais.
    PositionFenetre,
    /// `CSI 15 t`, `CSI 19 t` — taille de l'écran (pixels ou caractères) :
    /// empreinte du poste. Jamais.
    TailleEcran,
    /// DECRQPSR (`CSI Ps $ w`) — état du curseur, des jeux de caractères
    /// et des tabulations. Jamais.
    Decrqpsr,
    /// DECRQTSR (`CSI Ps $ u`) — état complet du terminal. Jamais.
    Decrqtsr,
    /// Requête du protocole clavier kitty (`CSI ? u`) — révèle les options
    /// clavier actives. fish ≥ 4, neovim, vim ≥ 9.1. Politique :
    /// `requete_clavier`.
    ClavierKitty,
    /// XTQMODKEYS (`CSI ? m`) — options modifyOtherKeys. Jamais (vim et
    /// neovim n'en dépendent pas).
    Xtqmodkeys,
    /// XTSMGRAPHICS (`CSI ? Pi ; Pa ; Pv S`) — capacités graphiques. Jamais.
    Xtsmgraphics,
    /// Requête de couleur (`OSC 10…19 ; ?`) : premier plan, fond, curseur…
    /// L'application applique son propre profil de couleurs. Jamais
    /// (vim/neovim perdent la détection automatique clair/sombre).
    Couleur,
    /// Requête de palette (`OSC 4 ; n ; ?`). Jamais.
    Palette,
}

impl Requete {
    /// Toutes les requêtes connues du filtre.
    pub const TOUTES: &'static [Requete] = &[
        Requete::Da1,
        Requete::Da2,
        Requete::Da3,
        Requete::Decid,
        Requete::Decreqtparm,
        Requete::Xtversion,
        Requete::EtatTerminal,
        Requete::PositionCurseur,
        Requete::PositionCurseurEtendue,
        Requete::DsrPrive,
        Requete::Decrqm,
        Requete::TailleTexte,
        Requete::TailleZonePixels,
        Requete::TailleCellulePixels,
        Requete::TailleFenetrePixels,
        Requete::EtatFenetre,
        Requete::PositionFenetre,
        Requete::TailleEcran,
        Requete::Decrqpsr,
        Requete::Decrqtsr,
        Requete::ClavierKitty,
        Requete::Xtqmodkeys,
        Requete::Xtsmgraphics,
        Requete::Couleur,
        Requete::Palette,
    ];

    /// `true` si la requête est bloquée quelle que soit la politique.
    pub fn jamais_transmise(self) -> bool {
        !matches!(
            self,
            Requete::Da1
                | Requete::Da2
                | Requete::EtatTerminal
                | Requete::PositionCurseur
                | Requete::PositionCurseurEtendue
                | Requete::Decrqm
                | Requete::TailleTexte
                | Requete::TailleZonePixels
                | Requete::TailleCellulePixels
                | Requete::ClavierKitty
        )
    }
}

/// Marque d'intégration shell (OSC 133, « FinalTerm »).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Marque {
    /// `OSC 133 ; A` : début de l'invite.
    DebutInvite,
    /// `OSC 133 ; B` : fin de l'invite, début de la saisie de la commande.
    DebutCommande,
    /// `OSC 133 ; C` : commande lancée, début de sa sortie.
    DebutSortie,
    /// `OSC 133 ; D [; code]` : commande terminée.
    FinCommande,
}

/// Origine d'un texte nettoyé.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContexteTexte {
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
    /// Titre de fenêtre/onglet demandé par le serveur (OSC 0/1/2). Il n'est
    /// JAMAIS appliqué : le nom de la fenêtre vient du profil et de la
    /// connexion. Remonté pour information (journal), gravité Info.
    TitreIgnore {
        /// Numéro OSC (0 : titre et icône, 1 : icône, 2 : titre).
        osc: u8,
        /// Texte nettoyé (C0/C1/bidi retirés) et tronqué.
        texte: String,
        /// Caractères retirés au nettoyage.
        retires: usize,
        /// `true` si le texte a été tronqué.
        tronque: bool,
    },
    /// Dossier courant annoncé par le shell (OSC 7, URI `file://` décodée).
    /// Jamais transmis au rendu. L'hôte est fourni tel qu'annoncé : à
    /// l'application de rejeter un hôte qui n'est pas celui de la connexion.
    DossierCourant {
        /// Hôte annoncé (`None` si vide, `file:///chemin`).
        hote: Option<String>,
        /// Chemin absolu décodé (UTF-8 valide, sans contrôle).
        chemin: String,
    },
    /// Marque d'intégration shell (OSC 133). Jamais transmise au rendu.
    MarqueShell {
        /// Type de marque.
        marque: Marque,
        /// Code de sortie (`OSC 133 ; D ; code`), s'il est présent et
        /// numérique.
        code_sortie: Option<i32>,
    },
    /// Écritures de couleurs (OSC 4, 10…19, 104, 105, 110…119) retirées
    /// pendant l'appel (agrégées) : le serveur ne redéfinit pas les
    /// couleurs de l'application. Gravité Info.
    CouleursIgnorees {
        /// Nombre de séquences retirées.
        nombre: usize,
    },
    /// Requêtes autorisées mais bloquées par le limiteur de débit pendant
    /// l'appel (agrégées). Gravité Alerte pour l'appel où le plafond d'une
    /// tranche est franchi pour la première fois, Info ensuite.
    RequetesLimitees {
        /// Nombre de requêtes bloquées pendant l'appel.
        nombre: usize,
        /// Plafond par tranche de [`crate::TRANCHE_DEBIT`] octets.
        plafond: usize,
    },
    /// Requêtes autorisées mais bloquées parce que les requêtes sont
    /// suspendues ([`crate::Filtre::suspendre_requetes`]) ; agrégées par
    /// appel. Gravité Info.
    RequetesSuspendues {
        /// Nombre de requêtes bloquées pendant l'appel.
        nombre: usize,
    },
    /// Texte exposé après modification (notification, URL) : caractères retirés et/ou troncature.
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
