//! Protection de la mémoire du processus coffre.
//!
//! | OS | Mécanisme |
//! |---|---|
//! | macOS | mlock, RLIMIT_CORE = 0 |
//! | Windows | VirtualLock (exclusion WER : à faire) |
//! | Linux | mlock + MADV_DONTDUMP, PR_SET_DUMPABLE = 0, RLIMIT_CORE = 0 |

use std::fmt;

use zeroize::Zeroize;

use crate::Erreur;

/// Mesures anti-vidage effectivement appliquées.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MesuresVidage {
    /// Vidage mémoire (core dump) désactivé pour ce processus.
    pub vidage_noyau_desactive: bool,
    /// Processus non traçable / non vidable par un autre processus du même
    /// utilisateur (Linux : PR_SET_DUMPABLE = 0).
    pub non_tracable: bool,
    /// Exclusion du rapport d'erreurs Windows (WER).
    pub exclusion_rapport_erreurs: bool,
}

/// Verrouillage en mémoire vive et interdiction des vidages.
pub trait ProtectionMemoire: Send + Sync {
    /// Taille d'une page mémoire (puissance de deux).
    fn taille_page(&self) -> usize;

    /// Empêche l'écriture sur disque (swap, et vidage si l'OS le permet)
    /// des pages contenant `region`. Le verrouillage n'est pas compté :
    /// déverrouiller une page partagée avec une autre région la déverrouille
    /// aussi ; préférer [`TamponVerrouille`], qui possède ses pages.
    fn verrouiller(&self, region: &[u8]) -> Result<(), Erreur>;

    /// Annule [`ProtectionMemoire::verrouiller`].
    fn deverrouiller(&self, region: &[u8]) -> Result<(), Erreur>;

    /// Interdit les vidages mémoire du processus courant (irréversible).
    fn interdire_vidages(&self) -> Result<MesuresVidage, Erreur>;
}

/// Tampon de taille fixe dont les pages lui appartiennent en propre et sont
/// verrouillées en mémoire ; effacé puis déverrouillé à la destruction.
///
/// L'allocation est agrandie d'une page pour aligner la zone verrouillée :
/// aucune autre donnée ne partage ces pages, et le déverrouillage final ne
/// touche donc rien d'autre.
pub struct TamponVerrouille<'p> {
    brut: Box<[u8]>,
    debut: usize,
    longueur: usize,
    longueur_verrouillee: usize,
    protection: &'p dyn ProtectionMemoire,
}

impl<'p> TamponVerrouille<'p> {
    /// Alloue `longueur` octets à zéro et les verrouille.
    pub fn nouveau(protection: &'p dyn ProtectionMemoire, longueur: usize) -> Result<Self, Erreur> {
        let page = protection.taille_page();
        if !page.is_power_of_two() {
            return Err(Erreur::DonneesInvalides(format!(
                "taille de page invalide : {page}"
            )));
        }
        if longueur == 0 {
            return Err(Erreur::DonneesInvalides("tampon de longueur nulle".into()));
        }
        let trop_grand = || Erreur::DonneesInvalides("tampon trop grand".into());
        let longueur_verrouillee = longueur
            .checked_next_multiple_of(page)
            .ok_or_else(trop_grand)?;
        let total = longueur_verrouillee
            .checked_add(page)
            .ok_or_else(trop_grand)?;
        let brut = vec![0u8; total].into_boxed_slice();
        let debut = brut.as_ptr().align_offset(page);
        if debut >= page {
            return Err(Erreur::DonneesInvalides(
                "alignement de page impossible".into(),
            ));
        }
        let zone = brut
            .get(debut..debut + longueur_verrouillee)
            .ok_or_else(trop_grand)?;
        protection.verrouiller(zone)?;
        Ok(TamponVerrouille {
            brut,
            debut,
            longueur,
            longueur_verrouillee,
            protection,
        })
    }

    /// Longueur utile.
    pub fn len(&self) -> usize {
        self.longueur
    }

    /// Toujours faux (la longueur nulle est refusée à la création).
    pub fn is_empty(&self) -> bool {
        self.longueur == 0
    }

    /// Contenu en lecture.
    pub fn exposer(&self) -> &[u8] {
        &self.brut[self.debut..self.debut + self.longueur]
    }

    /// Contenu en écriture.
    pub fn exposer_mut(&mut self) -> &mut [u8] {
        &mut self.brut[self.debut..self.debut + self.longueur]
    }

    /// Zone effectivement verrouillée (alignée sur les pages).
    pub fn zone_verrouillee(&self) -> &[u8] {
        &self.brut[self.debut..self.debut + self.longueur_verrouillee]
    }
}

impl Drop for TamponVerrouille<'_> {
    fn drop(&mut self) {
        // Effacer d'abord, tant que les pages sont encore verrouillées.
        self.brut.zeroize();
        // Une erreur ici ne peut pas être propagée ; la page reste au pire
        // verrouillée jusqu'à la fin du processus, ce qui est sans danger.
        let _ = self
            .protection
            .deverrouiller(&self.brut[self.debut..self.debut + self.longueur_verrouillee]);
    }
}

impl fmt::Debug for TamponVerrouille<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TamponVerrouille({} octets, [MASQUÉ])", self.longueur)
    }
}
