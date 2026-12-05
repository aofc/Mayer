//! Fichier known_hosts : lecture, modification, écriture atomique.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use crate::cle::ClePublique;
use crate::decision::{Decision, decider};
use crate::erreur::Erreur;
use crate::hote::Hote;
use crate::ligne::{Entree, Ligne};
use crate::primitives::{alea_public, sha256};

/// Taille maximale d'un fichier known_hosts lu ou écrit (32 Mio).
pub const TAILLE_MAX_FICHIER: usize = 32 * 1024 * 1024;

/// État du fichier sur le disque au moment de la lecture, pour détecter
/// une modification concurrente avant d'écrire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Instantane {
    /// Construit depuis des octets : pas de vérification.
    Inconnu,
    /// Le fichier n'existait pas.
    Absent,
    /// SHA-256 du contenu lu.
    Condensat([u8; 32]),
}

/// Options d'ajout d'une entrée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionsAjout {
    /// Hacher le nom (`|1|sel|hmac`). Vrai par défaut : la liste des hôtes
    /// ne se lit pas dans le fichier.
    pub hacher: bool,
    /// Commentaire de fin de ligne (sans caractère de contrôle).
    pub commentaire: Option<String>,
}

impl Default for OptionsAjout {
    fn default() -> Self {
        Self {
            hacher: true,
            commentaire: None,
        }
    }
}

/// Contenu d'un fichier known_hosts. Toutes les lignes (commentaires, lignes
/// vides, lignes invalides, fins de ligne `\r\n`) sont conservées octet pour
/// octet ; seules les lignes modifiées ou ajoutées sont réécrites.
#[derive(Debug, Clone)]
pub struct HotesConnus {
    lignes: Vec<Ligne>,
    saut_final: bool,
    instantane: Instantane,
}

impl Default for HotesConnus {
    fn default() -> Self {
        Self::vide()
    }
}

impl HotesConnus {
    /// Fichier vide.
    pub fn vide() -> Self {
        Self {
            lignes: Vec::new(),
            saut_final: false,
            instantane: Instantane::Inconnu,
        }
    }

    /// Analyse le contenu d'un fichier. Seule la taille peut échouer : une
    /// ligne invalide est gardée et marquée [`crate::Contenu::Invalide`].
    pub fn analyser(octets: &[u8]) -> Result<Self, Erreur> {
        if octets.len() > TAILLE_MAX_FICHIER {
            return Err(Erreur::FichierTropGros);
        }
        let (corps, saut_final) = match octets.strip_suffix(b"\n") {
            Some(c) => (c, true),
            None => (octets, false),
        };
        let lignes = if octets.is_empty() {
            Vec::new()
        } else {
            corps.split(|&c| c == b'\n').map(Ligne::analyser).collect()
        };
        Ok(Self {
            lignes,
            saut_final,
            instantane: Instantane::Inconnu,
        })
    }

    /// Lit un fichier ; un fichier absent donne un ensemble vide. Le contenu
    /// lu est mémorisé (condensat) pour que [`HotesConnus::enregistrer`]
    /// refuse d'écraser une modification faite entre-temps.
    pub fn lire(chemin: &Path) -> Result<Self, Erreur> {
        match lire_borne(chemin)? {
            None => Ok(Self {
                instantane: Instantane::Absent,
                ..Self::vide()
            }),
            Some(octets) => {
                let mut f = Self::analyser(&octets)?;
                f.instantane = Instantane::Condensat(sha256(&octets));
                Ok(f)
            }
        }
    }

    /// Lignes, dans l'ordre du fichier.
    pub fn lignes(&self) -> &[Ligne] {
        &self.lignes
    }

    /// Entrées valides, dans l'ordre du fichier.
    pub fn entrees(&self) -> impl Iterator<Item = &Entree> {
        self.lignes.iter().filter_map(Ligne::entree)
    }

    /// Contenu à écrire.
    pub fn octets(&self) -> Vec<u8> {
        let mut s = Vec::new();
        for (i, l) in self.lignes.iter().enumerate() {
            if i > 0 {
                s.push(b'\n');
            }
            s.extend_from_slice(l.brut());
        }
        if self.saut_final {
            s.push(b'\n');
        }
        s
    }

    /// Décision de confiance sur ce seul fichier ; voir [`crate::decider`].
    pub fn decider(&self, hote: &Hote, presentee: &ClePublique, maintenant: u64) -> Decision {
        decider(&[self], hote, presentee, maintenant)
    }

    /// Ajoute une entrée simple pour `hote`. Ne fait rien (renvoie `false`)
    /// si cette clé figure déjà pour cet hôte dans une entrée simple. Un
    /// certificat est refusé : on ajoute la clé, ou une `@cert-authority`
    /// à la main.
    pub fn ajouter(
        &mut self,
        hote: &Hote,
        cle: &ClePublique,
        options: &OptionsAjout,
    ) -> Result<bool, Erreur> {
        let entree = Entree::nouvelle(hote, cle, options.hacher, options.commentaire.as_deref())?;
        let deja = self
            .entrees()
            .any(|e| e.marqueur().is_none() && e.cle() == cle && e.noms().correspond(hote));
        if deja {
            return Ok(false);
        }
        self.lignes.push(Ligne::depuis_entree(entree));
        self.saut_final = true;
        Ok(true)
    }

    /// Retire les entrées simples qui désignent exactement `hote` (nom en
    /// clair ou haché) ; un nom en clair au milieu d'une liste en est ôté et
    /// la ligne réécrite. Les motifs (`*.exemple.org`…), les lignes
    /// `@cert-authority` et `@revoked` ne sont jamais touchés. Renvoie le
    /// nombre de lignes supprimées ou réécrites.
    pub fn retirer(&mut self, hote: &Hote) -> usize {
        let mut n = 0;
        let mut lignes = Vec::with_capacity(self.lignes.len());
        for l in self.lignes.drain(..) {
            match l.entree().filter(|e| e.marqueur().is_none()) {
                Some(e) if e.designe_seulement(hote) => n += 1,
                Some(e) => match e.sans(hote) {
                    Some(nouvelle) => {
                        n += 1;
                        lignes.push(Ligne::depuis_entree(nouvelle));
                    }
                    None => lignes.push(l),
                },
                None => lignes.push(l),
            }
        }
        self.lignes = lignes;
        n
    }

    /// Remplace les clés connues de `hote` par `cle` : [`Self::retirer`]
    /// puis [`Self::ajouter`]. Renvoie le nombre de lignes retirées ou
    /// réécrites. En cas d'erreur, rien n'est modifié.
    pub fn remplacer(
        &mut self,
        hote: &Hote,
        cle: &ClePublique,
        options: &OptionsAjout,
    ) -> Result<usize, Erreur> {
        // Construire d'abord : une erreur (commentaire, aléa) ne retire rien.
        let entree = Entree::nouvelle(hote, cle, options.hacher, options.commentaire.as_deref())?;
        let n = self.retirer(hote);
        self.lignes.push(Ligne::depuis_entree(entree));
        self.saut_final = true;
        Ok(n)
    }

    /// Écrit atomiquement : fichier temporaire dans le même dossier, droits
    /// du fichier existant recopiés (0600 pour un nouveau fichier sous Unix),
    /// `fsync`, renommage, puis `fsync` du dossier (Unix). Un lien symbolique
    /// est suivi : c'est sa cible qui est remplacée.
    ///
    /// Si le fichier a été lu par [`HotesConnus::lire`] et a changé depuis
    /// (vérifié avant d'écrire et juste avant le renommage), renvoie
    /// [`Erreur::ModifieEntreTemps`] sans rien écrire ; une fenêtre de course
    /// minime subsiste entre la dernière vérification et le renommage.
    ///
    /// Le propriétaire n'est pas recopié. Une erreur de `fsync` du dossier
    /// est renvoyée alors que le fichier est déjà remplacé.
    pub fn enregistrer(&mut self, chemin: &Path) -> Result<(), Erreur> {
        let contenu = self.octets();
        if contenu.len() > TAILLE_MAX_FICHIER {
            return Err(Erreur::FichierTropGros);
        }
        ecrire_atomique(chemin, &contenu, self.instantane)?;
        self.instantane = Instantane::Condensat(sha256(&contenu));
        Ok(())
    }
}

/// Lit au plus `TAILLE_MAX_FICHIER` octets ; `None` si le fichier n'existe pas.
fn lire_borne(chemin: &Path) -> Result<Option<Vec<u8>>, Erreur> {
    let f = match fs::File::open(chemin) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let mut octets = Vec::new();
    f.take(TAILLE_MAX_FICHIER as u64 + 1)
        .read_to_end(&mut octets)?;
    if octets.len() > TAILLE_MAX_FICHIER {
        return Err(Erreur::FichierTropGros);
    }
    Ok(Some(octets))
}

fn verifier_inchange(cible: &Path, attendu: Instantane) -> Result<(), Erreur> {
    let actuel = match lire_borne(cible) {
        Ok(None) => Instantane::Absent,
        Ok(Some(o)) => Instantane::Condensat(sha256(&o)),
        Err(e) => return Err(e),
    };
    match attendu {
        Instantane::Inconnu => Ok(()),
        a if a == actuel => Ok(()),
        _ => Err(Erreur::ModifieEntreTemps),
    }
}

fn cible_reelle(chemin: &Path) -> Result<PathBuf, Erreur> {
    match fs::symlink_metadata(chemin) {
        Ok(m) if m.file_type().is_symlink() => Ok(fs::canonicalize(chemin)?),
        _ => Ok(chemin.to_path_buf()),
    }
}

fn creer_temporaire(dossier: &Path, nom: &str) -> Result<(PathBuf, fs::File), Erreur> {
    for _ in 0..16 {
        let mut alea = [0u8; 8];
        alea_public(&mut alea).map_err(|_| Erreur::Crypto)?;
        let suffixe: String = alea.iter().map(|o| format!("{o:02x}")).collect();
        let chemin = dossier.join(format!(".{nom}.{suffixe}.tmp"));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&chemin) {
            Ok(f) => return Ok((chemin, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(Erreur::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "impossible de créer un fichier temporaire",
    )))
}

fn ecrire_atomique(chemin: &Path, contenu: &[u8], attendu: Instantane) -> Result<(), Erreur> {
    let cible = cible_reelle(chemin)?;
    let nom = cible
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| Erreur::Io(io::Error::from(io::ErrorKind::InvalidInput)))?
        .to_owned();
    let dossier = match cible.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    verifier_inchange(&cible, attendu)?;
    let droits = match fs::metadata(&cible) {
        Ok(m) => Some(m.permissions()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let (temporaire, mut fichier) = creer_temporaire(&dossier, &nom)?;
    let resultat = (|| -> Result<(), Erreur> {
        fichier.write_all(contenu)?;
        if let Some(d) = droits {
            fichier.set_permissions(d)?;
        }
        fichier.sync_all()?;
        drop(fichier); // Windows : pas de renommage d'un fichier ouvert.
        verifier_inchange(&cible, attendu)?;
        fs::rename(&temporaire, &cible)?;
        Ok(())
    })();
    if resultat.is_err() {
        let _ = fs::remove_file(&temporaire);
    }
    resultat?;
    #[cfg(unix)]
    fs::File::open(&dossier)?.sync_all()?;
    Ok(())
}
