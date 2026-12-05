//! Une ligne de known_hosts : analyse et rendu.
//!
//! Format (sshd(8), « SSH_KNOWN_HOSTS FILE FORMAT ») :
//! `[@marqueur] noms type base64 [commentaire]`, champs séparés par des
//! espaces ou des tabulations ; lignes vides et `#…` ignorées.

use core::fmt;

use crate::base64;
use crate::cle::{ClePublique, TAILLE_MAX_CLE};
use crate::erreur::{Erreur, ErreurLigne};
use crate::hote::{Hote, NomHache, liste_correspond};

/// Longueur maximale d'une ligne analysée (128 Kio). Une ligne plus longue
/// est gardée telle quelle mais jamais interprétée.
pub const LONGUEUR_MAX_LIGNE: usize = 128 * 1024;

/// Marqueur de début de ligne.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Marqueur {
    /// `@cert-authority` : la clé est une autorité de certificats d'hôtes
    /// pour les noms de la ligne.
    AutoriteCertification,
    /// `@revoked` : la clé ne doit jamais être acceptée.
    Revoquee,
}

impl Marqueur {
    /// Texte du marqueur.
    pub fn texte(self) -> &'static str {
        match self {
            Self::AutoriteCertification => "@cert-authority",
            Self::Revoquee => "@revoked",
        }
    }
}

/// Champ des noms d'une entrée.
#[derive(Clone, PartialEq, Eq)]
pub enum Noms {
    /// Liste de motifs séparés par des virgules (octets bruts).
    Motifs(Vec<u8>),
    /// Nom haché `|1|sel|hmac`.
    Hache(HacheOpaque),
}

/// Nom haché, opaque hors de la crate.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HacheOpaque(pub(crate) NomHache);

impl fmt::Debug for Noms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Motifs(m) => write!(f, "Motifs({:?})", String::from_utf8_lossy(m)),
            Self::Hache(h) => write!(f, "Hache({})", h.0.texte()),
        }
    }
}

impl Noms {
    /// L'hôte correspond-il à ce champ ?
    pub fn correspond(&self, hote: &Hote) -> bool {
        let nom = hote.nom_recherche();
        match self {
            Self::Motifs(m) => liste_correspond(m, nom.as_bytes()),
            Self::Hache(h) => h.0.correspond(nom.as_bytes()),
        }
    }

    /// Le champ désigne-t-il exactement cet hôte (nom haché correspondant,
    /// ou liste dont **tous** les éléments sont ce nom écrit en clair, sans
    /// motif) ? Utilisé pour retirer une entrée sans toucher aux motifs.
    fn designe_seulement(&self, hote: &Hote) -> bool {
        let nom = hote.nom_recherche();
        match self {
            Self::Hache(h) => h.0.correspond(nom.as_bytes()),
            Self::Motifs(m) => m
                .split(|&c| c == b',')
                .all(|p| p.eq_ignore_ascii_case(nom.as_bytes())),
        }
    }

    /// Retire de la liste les noms littéralement égaux à l'hôte ; renvoie la
    /// nouvelle liste si elle a changé et n'est pas vide.
    fn sans(&self, hote: &Hote) -> Option<Vec<u8>> {
        let Self::Motifs(m) = self else { return None };
        let nom = hote.nom_recherche();
        let restants: Vec<&[u8]> = m
            .split(|&c| c == b',')
            .filter(|p| !p.eq_ignore_ascii_case(nom.as_bytes()))
            .collect();
        if restants.len() == m.split(|&c| c == b',').count() || restants.is_empty() {
            return None;
        }
        Some(restants.join(&b","[..]))
    }

    fn rendre(&self) -> Vec<u8> {
        match self {
            Self::Motifs(m) => m.clone(),
            Self::Hache(h) => h.0.texte().into_bytes(),
        }
    }
}

/// Entrée valide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entree {
    marqueur: Option<Marqueur>,
    noms: Noms,
    nom_type: Vec<u8>,
    cle: ClePublique,
    commentaire: Option<Vec<u8>>,
}

impl Entree {
    /// Marqueur éventuel.
    pub fn marqueur(&self) -> Option<Marqueur> {
        self.marqueur
    }
    /// Champ des noms.
    pub fn noms(&self) -> &Noms {
        &self.noms
    }
    /// Clé (ou certificat, pour `@revoked`).
    pub fn cle(&self) -> &ClePublique {
        &self.cle
    }
    /// Commentaire en fin de ligne, octets bruts.
    pub fn commentaire(&self) -> Option<&[u8]> {
        self.commentaire.as_deref()
    }

    /// Nouvelle entrée simple (sans marqueur) pour un hôte.
    pub(crate) fn nouvelle(
        hote: &Hote,
        cle: &ClePublique,
        hacher: bool,
        commentaire: Option<&str>,
    ) -> Result<Self, Erreur> {
        if cle.est_certificat() {
            return Err(Erreur::CertificatNonAjoutable);
        }
        let commentaire = match commentaire {
            None => None,
            Some(c) if c.chars().any(char::is_control) => {
                return Err(Erreur::CommentaireInvalide);
            }
            Some(c) => Some(c.trim().as_bytes().to_vec()).filter(|c| !c.is_empty()),
        };
        let nom = hote.nom_recherche();
        let noms = if hacher {
            Noms::Hache(HacheOpaque(NomHache::nouveau(nom.as_bytes())?))
        } else {
            Noms::Motifs(nom.into_bytes())
        };
        Ok(Self {
            marqueur: None,
            noms,
            nom_type: cle.nom_type().as_bytes().to_vec(),
            cle: cle.clone(),
            commentaire,
        })
    }

    /// Rendu sur une ligne (sans saut de ligne).
    pub(crate) fn rendre(&self) -> Vec<u8> {
        let mut s = Vec::new();
        if let Some(m) = self.marqueur {
            s.extend_from_slice(m.texte().as_bytes());
            s.push(b' ');
        }
        s.extend_from_slice(&self.noms.rendre());
        s.push(b' ');
        s.extend_from_slice(&self.nom_type);
        s.push(b' ');
        s.extend_from_slice(base64::encoder(self.cle.blob(), true).as_bytes());
        if let Some(c) = &self.commentaire {
            s.push(b' ');
            s.extend_from_slice(c);
        }
        s
    }

    pub(crate) fn designe_seulement(&self, hote: &Hote) -> bool {
        self.noms.designe_seulement(hote)
    }

    /// Copie de l'entrée sans les noms littéralement égaux à l'hôte.
    pub(crate) fn sans(&self, hote: &Hote) -> Option<Self> {
        self.noms.sans(hote).map(|m| Self {
            noms: Noms::Motifs(m),
            ..self.clone()
        })
    }
}

/// Contenu interprété d'une ligne.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Contenu {
    /// Ligne vide ou blanche.
    Vide,
    /// Commentaire `#…`.
    Commentaire,
    /// Entrée valide.
    Entree(Entree),
    /// Ligne ignorée (conservée telle quelle).
    Invalide(ErreurLigne),
}

/// Ligne du fichier : octets bruts (sans `\n`, avec un éventuel `\r`) et
/// interprétation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ligne {
    brut: Vec<u8>,
    contenu: Contenu,
}

impl Ligne {
    /// Analyse une ligne (sans le `\n` final).
    pub fn analyser(brut: &[u8]) -> Self {
        Self {
            brut: brut.to_vec(),
            contenu: analyser_contenu(brut),
        }
    }

    pub(crate) fn depuis_entree(e: Entree) -> Self {
        Self {
            brut: e.rendre(),
            contenu: Contenu::Entree(e),
        }
    }

    /// Octets bruts.
    pub fn brut(&self) -> &[u8] {
        &self.brut
    }

    /// Interprétation.
    pub fn contenu(&self) -> &Contenu {
        &self.contenu
    }

    /// Entrée, si la ligne en est une.
    pub fn entree(&self) -> Option<&Entree> {
        match &self.contenu {
            Contenu::Entree(e) => Some(e),
            _ => None,
        }
    }
}

fn est_blanc(c: u8) -> bool {
    c == b' ' || c == b'\t'
}

/// Découpe le prochain champ ; renvoie (champ, reste sans blancs de tête).
fn champ(s: &[u8]) -> (&[u8], &[u8]) {
    let fin = s.iter().position(|&c| est_blanc(c)).unwrap_or(s.len());
    let (c, r) = s.split_at(fin);
    let debut = r.iter().position(|&c| !est_blanc(c)).unwrap_or(r.len());
    (c, &r[debut..])
}

fn analyser_contenu(brut: &[u8]) -> Contenu {
    if brut.len() > LONGUEUR_MAX_LIGNE {
        return Contenu::Invalide(ErreurLigne::TropLongue);
    }
    let s = brut.strip_suffix(b"\r").unwrap_or(brut);
    let debut = s.iter().position(|&c| !est_blanc(c)).unwrap_or(s.len());
    let s = &s[debut..];
    if s.is_empty() {
        return Contenu::Vide;
    }
    if s[0] == b'#' {
        return Contenu::Commentaire;
    }
    match analyser_entree(s) {
        Ok(e) => Contenu::Entree(e),
        Err(e) => Contenu::Invalide(e),
    }
}

fn analyser_entree(s: &[u8]) -> Result<Entree, ErreurLigne> {
    let (premier, mut reste) = champ(s);
    let mut noms = premier;
    let mut marqueur = None;
    if premier.first() == Some(&b'@') {
        marqueur = Some(match premier {
            b"@cert-authority" => Marqueur::AutoriteCertification,
            b"@revoked" => Marqueur::Revoquee,
            _ => return Err(ErreurLigne::MarqueurInconnu),
        });
        (noms, reste) = champ(reste);
        if noms.first() == Some(&b'@') {
            return Err(ErreurLigne::MarqueurInconnu); // un seul marqueur
        }
    }
    let (nom_type, reste) = champ(reste);
    let (code, reste) = champ(reste);
    if noms.is_empty() || nom_type.is_empty() || code.is_empty() {
        return Err(ErreurLigne::ChampManquant);
    }
    let noms = if noms.starts_with(b"|") {
        Noms::Hache(HacheOpaque(
            NomHache::analyser(noms).ok_or(ErreurLigne::HachageInvalide)?,
        ))
    } else {
        Noms::Motifs(noms.to_vec())
    };
    if code.len() > TAILLE_MAX_CLE.div_ceil(3) * 4 {
        return Err(ErreurLigne::Cle(crate::ErreurCle::TropGrande));
    }
    let blob = base64::decoder(code).ok_or(ErreurLigne::Base64Invalide)?;
    let cle = ClePublique::depuis_blob(&blob).map_err(ErreurLigne::Cle)?;
    if !cle
        .algorithme()
        .accepte_nom_ligne(cle.est_certificat(), nom_type)
    {
        return Err(ErreurLigne::TypeIncoherent);
    }
    if cle.est_certificat() && marqueur != Some(Marqueur::Revoquee) {
        return Err(ErreurLigne::CertificatInattendu);
    }
    // Commentaire : le reste, sans blancs (ni `\r`) de fin.
    let fin = reste
        .iter()
        .rposition(|&c| !est_blanc(c))
        .map_or(0, |i| i + 1);
    let commentaire = Some(reste[..fin].to_vec()).filter(|c| !c.is_empty());
    Ok(Entree {
        marqueur,
        noms,
        nom_type: nom_type.to_vec(),
        cle,
        commentaire,
    })
}
