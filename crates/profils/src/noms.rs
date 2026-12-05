//! Noms et textes validés : nom de profil, libellé, dossier, étiquette,
//! utilisateur, référence d'identité.
//!
//! Chaque type ne se construit que par sa validation (y compris à la
//! désérialisation, via `try_from`) : une valeur de ces types est toujours
//! valide.

use core::fmt;

use serde::{Deserialize, Serialize};

use crate::erreur::{ErreurProfils, invalide};

/// Profondeur maximale d'un chemin de dossiers.
pub const PROFONDEUR_MAX_DOSSIER: usize = 8;

/// Caractères de mise en forme invisibles ou de contrôle bidirectionnel :
/// refusés dans tout texte affiché (usurpation d'un nom à l'écran).
fn est_format_invisible(c: char) -> bool {
    matches!(c,
        '\u{00AD}'
        | '\u{061C}'
        | '\u{180E}'
        | '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{206F}'
        | '\u{FEFF}'
        | '\u{FFF9}'..='\u{FFFB}')
}

/// Texte affichable : non vide, sans blanc en bordure, sans caractère de
/// contrôle ni de mise en forme invisible, au plus `max` caractères.
fn texte_affichable(champ: &'static str, s: &str, max: usize) -> Result<(), ErreurProfils> {
    if s.is_empty() {
        return Err(invalide(champ, "vide"));
    }
    if s.chars().count() > max {
        return Err(invalide(champ, "trop long"));
    }
    if s.trim() != s {
        return Err(invalide(champ, "blanc en début ou en fin"));
    }
    if s.chars().any(|c| c.is_control() || est_format_invisible(c)) {
        return Err(invalide(champ, "caractère de contrôle ou invisible"));
    }
    Ok(())
}

macro_rules! texte_valide {
    ($(#[$m:meta])* $nom:ident, $valider:path) => {
        $(#[$m])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $nom(String);

        impl $nom {
            /// Valide et construit la valeur.
            pub fn new(s: &str) -> Result<Self, ErreurProfils> {
                $valider(s)?;
                Ok(Self(s.to_owned()))
            }

            /// La valeur.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $nom {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl TryFrom<String> for $nom {
            type Error = ErreurProfils;
            fn try_from(s: String) -> Result<Self, ErreurProfils> {
                $valider(&s)?;
                Ok(Self(s))
            }
        }

        impl From<$nom> for String {
            fn from(v: $nom) -> String {
                v.0
            }
        }
    };
}

fn valider_nom_profil(s: &str) -> Result<(), ErreurProfils> {
    const C: &str = "nom de profil";
    if s.is_empty() || s.len() > NomProfil::LONGUEUR_MAX {
        return Err(invalide(C, "longueur hors de 1 à 64"));
    }
    if !s.starts_with(|c: char| c.is_ascii_alphanumeric()) {
        return Err(invalide(C, "doit commencer par une lettre ou un chiffre"));
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(invalide(C, "caractères permis : A-Z a-z 0-9 . _ -"));
    }
    Ok(())
}

texte_valide!(
    /// Identifiant unique d'un profil dans un carnet (`web-1`, `bastion.paris`).
    ///
    /// ASCII alphanumérique et `._-`, commençant par une lettre ou un
    /// chiffre, 64 octets au plus. L'unicité dans un carnet ignore la casse.
    NomProfil,
    valider_nom_profil
);

impl NomProfil {
    /// Longueur maximale en octets.
    pub const LONGUEUR_MAX: usize = 64;

    /// Clé d'unicité (sans casse).
    pub(crate) fn cle(&self) -> String {
        self.0.to_ascii_lowercase()
    }
}

fn valider_libelle(s: &str) -> Result<(), ErreurProfils> {
    texte_affichable("libellé", s, 128)
}

texte_valide!(
    /// Libellé libre affiché à l'utilisateur (Unicode, 128 caractères au plus,
    /// sans contrôle ni caractère invisible).
    Libelle,
    valider_libelle
);

fn valider_nom_dossier(s: &str) -> Result<(), ErreurProfils> {
    texte_affichable("dossier", s, 64)?;
    if s.contains('/') || s.contains('\\') {
        return Err(invalide("dossier", "barre oblique interdite"));
    }
    Ok(())
}

texte_valide!(
    /// Nom d'un dossier (un niveau de [`CheminDossier`]).
    NomDossier,
    valider_nom_dossier
);

fn valider_etiquette(s: &str) -> Result<(), ErreurProfils> {
    const C: &str = "étiquette";
    if s.is_empty() || s.chars().count() > 32 {
        return Err(invalide(C, "longueur hors de 1 à 32"));
    }
    if !s.chars().all(|c| c.is_alphanumeric() || "._-".contains(c)) {
        return Err(invalide(C, "lettres, chiffres et . _ - seulement"));
    }
    Ok(())
}

texte_valide!(
    /// Étiquette libre (lettres et chiffres Unicode, `._-`, 32 caractères au
    /// plus). Un profil en porte plusieurs, sans doublon.
    Etiquette,
    valider_etiquette
);

fn valider_utilisateur(s: &str) -> Result<(), ErreurProfils> {
    const C: &str = "utilisateur";
    if s.is_empty() || s.len() > 64 {
        return Err(invalide(C, "longueur hors de 1 à 64"));
    }
    if s.starts_with(['-', '@']) || s.ends_with('@') {
        return Err(invalide(C, "ne peut commencer par - ou @, ni finir par @"));
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._-@".contains(&b))
    {
        return Err(invalide(C, "caractères permis : A-Z a-z 0-9 . _ - @"));
    }
    Ok(())
}

texte_valide!(
    /// Nom d'utilisateur distant : ASCII alphanumérique et `._-@`, 64 octets
    /// au plus, sans `-` ni `@` initial. Ni espace, ni `%` (jetons ssh), ni
    /// `$`, ni guillemet.
    Utilisateur,
    valider_utilisateur
);

fn valider_groupe(s: &str) -> Result<(), ErreurProfils> {
    // Mêmes règles que `coffre::NomGroupe` (1 à 64 octets, sans contrôle),
    // plus celles d'un texte affichable.
    if s.len() > 64 {
        return Err(invalide("groupe du coffre", "plus de 64 octets"));
    }
    texte_affichable("groupe du coffre", s, 64)
}

texte_valide!(
    /// Nom du (sous-)coffre qui contient l'identité (`coffre::NomGroupe`).
    NomGroupeCoffre,
    valider_groupe
);

fn valider_entree(s: &str) -> Result<(), ErreurProfils> {
    const C: &str = "entrée du coffre";
    // `coffre::IdEntree` accepte 1 à 255 octets ; on est plus strict.
    if s.len() > 255 {
        return Err(invalide(C, "plus de 255 octets"));
    }
    texte_affichable(C, s, 255)?;
    // Une référence n'est jamais un chemin de fichier : on refuse ce qui en
    // a l'air, pour qu'aucun chemin de clé ne se glisse ici par erreur.
    let b = s.as_bytes();
    let lecteur_windows = b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':';
    if s.starts_with(['/', '\\', '~', '.']) || lecteur_windows || s.contains("://") {
        return Err(invalide(C, "ressemble à un chemin de fichier"));
    }
    Ok(())
}

texte_valide!(
    /// Identifiant d'une entrée du coffre (`coffre::IdEntree`). Ce n'est
    /// **jamais** un chemin : tout ce qui ressemble à un chemin est refusé.
    IdEntreeCoffre,
    valider_entree
);

/// Identité d'un profil : **référence** vers une entrée du coffre. Le profil
/// ne contient jamais de clé, ni de chemin de clé privée.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefIdentite {
    /// Sous-coffre (groupe) qui contient l'entrée.
    pub groupe: NomGroupeCoffre,
    /// Entrée dans ce sous-coffre.
    pub entree: IdEntreeCoffre,
}

/// Chemin de dossiers d'un profil, du plus général au plus précis
/// (`["Clients", "ACME"]`). Vide : à la racine. Profondeur bornée par
/// [`PROFONDEUR_MAX_DOSSIER`].
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "Vec<NomDossier>", into = "Vec<NomDossier>")]
pub struct CheminDossier(Vec<NomDossier>);

impl CheminDossier {
    /// La racine (chemin vide).
    pub fn racine() -> Self {
        Self(Vec::new())
    }

    /// Valide et construit un chemin.
    pub fn new(niveaux: Vec<NomDossier>) -> Result<Self, ErreurProfils> {
        if niveaux.len() > PROFONDEUR_MAX_DOSSIER {
            return Err(ErreurProfils::TropDElements {
                champ: "dossier",
                max: PROFONDEUR_MAX_DOSSIER,
            });
        }
        Ok(Self(niveaux))
    }

    /// Les niveaux.
    pub fn niveaux(&self) -> &[NomDossier] {
        &self.0
    }

    /// Chemin à la racine ?
    pub fn est_racine(&self) -> bool {
        self.0.is_empty()
    }

    /// `self` est-il `autre` ou l'un de ses sous-dossiers ?
    pub fn est_dans(&self, autre: &CheminDossier) -> bool {
        self.0.starts_with(&autre.0)
    }
}

impl TryFrom<Vec<NomDossier>> for CheminDossier {
    type Error = ErreurProfils;
    fn try_from(v: Vec<NomDossier>) -> Result<Self, ErreurProfils> {
        Self::new(v)
    }
}

impl From<CheminDossier> for Vec<NomDossier> {
    fn from(c: CheminDossier) -> Self {
        c.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noms_de_profil() {
        for ok in ["web", "web-1", "bastion.paris", "A_b", "0"] {
            assert!(NomProfil::new(ok).is_ok(), "{ok}");
        }
        for ko in [
            "",
            "-x",
            ".x",
            "_x",
            "a b",
            "a%h",
            "a/b",
            "é",
            "a\n",
            &"a".repeat(65),
        ] {
            assert!(NomProfil::new(ko).is_err(), "{ko:?}");
        }
    }

    #[test]
    fn utilisateurs() {
        for ok in ["root", "jean.dupont", "a@corp", "svc_1"] {
            assert!(Utilisateur::new(ok).is_ok(), "{ok}");
        }
        for ko in [
            "",
            "-oProxyCommand",
            "@a",
            "a@",
            "a b",
            "%u",
            "${USER}",
            "a\"b",
            "a\\b",
        ] {
            assert!(Utilisateur::new(ko).is_err(), "{ko:?}");
        }
    }

    #[test]
    fn textes_affichables() {
        assert!(Libelle::new("Serveur de Montréal").is_ok());
        assert!(Libelle::new(" x").is_err());
        assert!(Libelle::new("a\u{202E}b").is_err());
        assert!(Libelle::new("a\u{200B}b").is_err());
        assert!(Libelle::new("a\x1b[31m").is_err());
        assert!(NomDossier::new("a/b").is_err());
        assert!(Etiquette::new("prod").is_ok());
        assert!(Etiquette::new("été-2026").is_ok());
        assert!(Etiquette::new("a b").is_err());
    }

    #[test]
    fn references_d_identite_jamais_des_chemins() {
        for ok in ["ed25519-perso", "ssh/prod/deploiement", "Clé de Robin"] {
            assert!(IdEntreeCoffre::new(ok).is_ok(), "{ok}");
        }
        for ko in [
            "~/.ssh/id_ed25519",
            "/home/a/.ssh/id_rsa",
            "C:\\Users\\a\\.ssh\\id_rsa",
            "c:/x",
            "\\\\serveur\\partage",
            "./id",
            "file:///x",
            "",
        ] {
            assert!(IdEntreeCoffre::new(ko).is_err(), "{ko:?}");
        }
    }

    #[test]
    fn chemin_de_dossier_borne() {
        let n = NomDossier::new("d").unwrap();
        assert!(CheminDossier::new(vec![n.clone(); 8]).is_ok());
        assert!(CheminDossier::new(vec![n.clone(); 9]).is_err());
        let a = CheminDossier::new(vec![n.clone()]).unwrap();
        let ab = CheminDossier::new(vec![n.clone(), n]).unwrap();
        assert!(ab.est_dans(&a));
        assert!(!a.est_dans(&ab));
    }

    /// Une référence valide ici est valide pour le coffre.
    #[test]
    fn compatible_avec_le_coffre() {
        for s in ["a", "ed25519-perso", &"é".repeat(32)] {
            let e = IdEntreeCoffre::new(s).unwrap();
            assert!(coffre::IdEntree::new(e.as_str()).is_ok());
            let g = NomGroupeCoffre::new(s).unwrap();
            assert!(coffre::NomGroupe::new(g.as_str()).is_ok());
        }
    }
}
