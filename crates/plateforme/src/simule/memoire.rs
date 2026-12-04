//! Protection mémoire simulée : enregistre les régions, ne verrouille rien.

use std::sync::Mutex;

use super::verrou;
use crate::{Erreur, MesuresVidage, ProtectionMemoire};

#[derive(Debug, Default)]
struct Etat {
    /// (adresse, longueur) : adresses conservées comme entiers, jamais
    /// déréférencées.
    regions: Vec<(usize, usize)>,
    vidages_interdits: bool,
    refuser: bool,
}

/// Protection mémoire simulée, page de 4096 octets.
#[derive(Debug, Default)]
pub struct ProtectionMemoireSimulee {
    etat: Mutex<Etat>,
}

impl ProtectionMemoireSimulee {
    /// Constructeur.
    pub fn nouvelle() -> Self {
        Self::default()
    }

    /// Fait échouer les prochains verrouillages (limite RLIMIT_MEMLOCK
    /// atteinte, par exemple).
    pub fn definir_refus(&self, refuser: bool) {
        verrou(&self.etat).refuser = refuser;
    }

    /// Nombre de régions actuellement verrouillées.
    pub fn regions_verrouillees(&self) -> usize {
        verrou(&self.etat).regions.len()
    }

    /// Les vidages ont-ils été interdits ?
    pub fn vidages_interdits(&self) -> bool {
        verrou(&self.etat).vidages_interdits
    }
}

impl ProtectionMemoire for ProtectionMemoireSimulee {
    fn taille_page(&self) -> usize {
        4096
    }

    fn verrouiller(&self, region: &[u8]) -> Result<(), Erreur> {
        let mut etat = verrou(&self.etat);
        if etat.refuser {
            return Err(Erreur::Indisponible(
                "verrouillage mémoire simulé refusé".into(),
            ));
        }
        etat.regions.push((region.as_ptr() as usize, region.len()));
        Ok(())
    }

    fn deverrouiller(&self, region: &[u8]) -> Result<(), Erreur> {
        let mut etat = verrou(&self.etat);
        let cle = (region.as_ptr() as usize, region.len());
        let i = etat
            .regions
            .iter()
            .position(|r| *r == cle)
            .ok_or_else(|| Erreur::DonneesInvalides("région non verrouillée".into()))?;
        etat.regions.swap_remove(i);
        Ok(())
    }

    fn interdire_vidages(&self) -> Result<MesuresVidage, Erreur> {
        verrou(&self.etat).vidages_interdits = true;
        Ok(MesuresVidage {
            vidage_noyau_desactive: true,
            non_tracable: true,
            exclusion_rapport_erreurs: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TamponVerrouille;

    #[test]
    fn tampon_verrouille_puis_libere() {
        let p = ProtectionMemoireSimulee::nouvelle();
        {
            let mut t = TamponVerrouille::nouveau(&p, 5000).unwrap();
            assert_eq!(p.regions_verrouillees(), 1);
            assert_eq!(t.zone_verrouillee().len(), 8192);
            assert_eq!(t.zone_verrouillee().as_ptr().align_offset(4096), 0);
            assert!(t.exposer().iter().all(|&o| o == 0));
            t.exposer_mut()[4999] = 1;
            assert_eq!(format!("{t:?}"), "TamponVerrouille(5000 octets, [MASQUÉ])");
        }
        assert_eq!(p.regions_verrouillees(), 0);
    }

    #[test]
    fn refus_et_longueur_nulle() {
        let p = ProtectionMemoireSimulee::nouvelle();
        assert!(TamponVerrouille::nouveau(&p, 0).is_err());
        p.definir_refus(true);
        assert!(matches!(
            TamponVerrouille::nouveau(&p, 1),
            Err(Erreur::Indisponible(_))
        ));
        assert!(TamponVerrouille::nouveau(&p, usize::MAX).is_err());
    }

    #[test]
    fn deverrouiller_une_region_inconnue() {
        let p = ProtectionMemoireSimulee::nouvelle();
        assert!(p.deverrouiller(&[1, 2, 3]).is_err());
        assert!(p.interdire_vidages().is_ok());
        assert!(p.vidages_interdits());
    }
}
