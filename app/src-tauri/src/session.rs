//! Interface minimale d'une session terminal, et session de démonstration.
//!
//! Cette interface est **provisoire** : la crate `flux-terminal` (écrite en
//! parallèle) définira l'interface définitive, branchée sur le moteur SSH.
//! Elle est volontairement petite (écrire, redimensionner, recevoir) pour
//! être remplacée sans toucher au reste de l'application.
//!
//! La [`Demonstration`] n'exécute **aucune commande** et ne lance **aucun
//! shell** : elle renvoie les frappes en écho, comme le ferait un serveur
//! très simple. Ses octets passent ensuite par `filtre-vt` exactement comme
//! ceux d'un vrai serveur (voir [`crate::pont`]).

use std::fmt;
use std::sync::mpsc;

/// Nombre maximal d'octets acceptés par un appel à [`Session::ecrire`].
/// Une frappe fait quelques octets ; un collage volumineux sera découpé par
/// l'interface. Borne la mémoire qu'une page WebView peut faire allouer.
pub const ECRITURE_MAX: usize = 64 * 1024;

/// Bornes acceptées pour la taille du terminal (colonnes et lignes).
pub const DIMENSION_MAX: u16 = 2000;

/// Taille du terminal, en cellules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Taille {
    /// Nombre de colonnes (1 à [`DIMENSION_MAX`]).
    pub colonnes: u16,
    /// Nombre de lignes (1 à [`DIMENSION_MAX`]).
    pub lignes: u16,
}

impl Taille {
    /// Valide une taille venue de l'interface.
    pub fn nouvelle(colonnes: u16, lignes: u16) -> Result<Self, ErreurSession> {
        let valide = |n: u16| (1..=DIMENSION_MAX).contains(&n);
        if valide(colonnes) && valide(lignes) {
            Ok(Taille { colonnes, lignes })
        } else {
            Err(ErreurSession::TailleInvalide { colonnes, lignes })
        }
    }
}

/// Erreur d'une session.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErreurSession {
    /// La session est fermée (plus personne ne lit sa sortie).
    Fermee,
    /// Taille hors des bornes acceptées.
    TailleInvalide {
        /// Colonnes demandées.
        colonnes: u16,
        /// Lignes demandées.
        lignes: u16,
    },
    /// Écriture plus longue que [`ECRITURE_MAX`].
    EcritureTropLongue {
        /// Longueur reçue, en octets.
        longueur: usize,
    },
    /// Le récepteur a déjà été pris par un appel précédent à
    /// [`Session::recevoir`].
    ReceptionDejaPrise,
    /// Fonctionnalité non écrite (jamais de faux succès).
    NonImplemente(&'static str),
}

impl fmt::Display for ErreurSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErreurSession::Fermee => write!(f, "session fermée"),
            ErreurSession::TailleInvalide { colonnes, lignes } => write!(
                f,
                "taille invalide : {colonnes}×{lignes} (bornes 1 à {DIMENSION_MAX})"
            ),
            ErreurSession::EcritureTropLongue { longueur } => write!(
                f,
                "écriture trop longue : {longueur} octets (au plus {ECRITURE_MAX})"
            ),
            ErreurSession::ReceptionDejaPrise => write!(f, "réception déjà prise"),
            ErreurSession::NonImplemente(quoi) => write!(f, "non implémenté : {quoi}"),
        }
    }
}

impl std::error::Error for ErreurSession {}

/// Flux des octets **bruts** reçus du serveur, dans l'ordre. Ils doivent
/// passer par `filtre-vt` avant tout rendu ([`crate::pont::Pont`]).
#[derive(Debug)]
pub struct Reception(mpsc::Receiver<Vec<u8>>);

impl Reception {
    /// Bloque jusqu'au prochain paquet ; `None` quand la session est fermée.
    pub fn suivant(&self) -> Option<Vec<u8>> {
        self.0.recv().ok()
    }
}

/// Session terminal : ce que l'interface attend d'un moteur (SSH ou
/// démonstration).
pub trait Session: Send {
    /// Envoie au serveur les octets saisis par l'utilisateur.
    fn ecrire(&mut self, octets: &[u8]) -> Result<(), ErreurSession>;
    /// Signale au serveur la nouvelle taille du terminal.
    fn redimensionner(&mut self, taille: Taille) -> Result<(), ErreurSession>;
    /// Prend le flux des octets reçus du serveur. Un seul appel réussit.
    fn recevoir(&mut self) -> Result<Reception, ErreurSession>;
}

/// Message d'accueil de la démonstration (passe aussi par le filtre).
pub const ACCUEIL: &str = "Mayer \u{2014} session de démonstration locale.\r\n\
Aucun serveur, aucun shell, aucune commande : vos frappes sont renvoyées en écho,\r\n\
après passage par filtre-vt comme le flux d'un vrai serveur.\r\n\r\n";

/// Session de démonstration : écho local des frappes, sans rien exécuter.
#[derive(Debug)]
pub struct Demonstration {
    emetteur: mpsc::Sender<Vec<u8>>,
    reception: Option<Reception>,
    taille: Taille,
}

impl Demonstration {
    /// Ouvre une session de démonstration ; le message d'accueil est déjà
    /// en attente dans la réception.
    pub fn ouvrir(taille: Taille) -> Self {
        let (emetteur, recepteur) = mpsc::channel();
        // Le récepteur est vivant (gardé ci-dessous) : l'envoi ne peut pas
        // échouer ; on ignore tout de même proprement le résultat.
        let _ = emetteur.send(ACCUEIL.as_bytes().to_vec());
        Demonstration {
            emetteur,
            reception: Some(Reception(recepteur)),
            taille,
        }
    }

    /// Taille actuelle.
    pub fn taille(&self) -> Taille {
        self.taille
    }

    /// Ce que la démonstration renvoie pour des octets saisis : retour
    /// chariot → nouvelle ligne, effacement arrière → recul et effacement,
    /// le reste tel quel (le filtre décide ensuite de ce qui est affiché).
    pub fn echo(octets: &[u8]) -> Vec<u8> {
        let mut sortie = Vec::with_capacity(octets.len());
        for &o in octets {
            match o {
                b'\r' => sortie.extend_from_slice(b"\r\n"),
                0x7F | 0x08 => sortie.extend_from_slice(b"\x08 \x08"),
                _ => sortie.push(o),
            }
        }
        sortie
    }
}

impl Session for Demonstration {
    fn ecrire(&mut self, octets: &[u8]) -> Result<(), ErreurSession> {
        if octets.len() > ECRITURE_MAX {
            return Err(ErreurSession::EcritureTropLongue {
                longueur: octets.len(),
            });
        }
        if octets.is_empty() {
            return Ok(());
        }
        self.emetteur
            .send(Self::echo(octets))
            .map_err(|_| ErreurSession::Fermee)
    }

    fn redimensionner(&mut self, taille: Taille) -> Result<(), ErreurSession> {
        // Rien à transmettre : la démonstration n'a pas de serveur.
        self.taille = taille;
        Ok(())
    }

    fn recevoir(&mut self) -> Result<Reception, ErreurSession> {
        self.reception
            .take()
            .ok_or(ErreurSession::ReceptionDejaPrise)
    }
}
