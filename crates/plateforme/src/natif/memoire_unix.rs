//! Protection mémoire Unix (Linux, macOS) : mlock, RLIMIT_CORE, et sous
//! Linux MADV_DONTDUMP et PR_SET_DUMPABLE.

// Appels système sans équivalent sûr dans la bibliothèque standard.
#![allow(unsafe_code)]

use crate::{Erreur, MesuresVidage, ProtectionMemoire};

/// Protection mémoire native.
#[derive(Debug)]
pub struct ProtectionMemoireNative {
    page: usize,
}

impl ProtectionMemoireNative {
    /// Interroge la taille de page du système.
    pub fn nouvelle() -> Result<Self, Erreur> {
        // SÉCURITÉ : sysconf ne prend aucun pointeur et n'a pas de précondition.
        let p = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if p <= 0 {
            return Err(Erreur::systeme("sysconf(_SC_PAGESIZE)"));
        }
        let page = usize::try_from(p)
            .ok()
            .filter(|p| p.is_power_of_two())
            .ok_or_else(|| Erreur::DonneesInvalides(format!("taille de page {p}")))?;
        Ok(ProtectionMemoireNative { page })
    }

    /// MADV_DONTDUMP / MADV_DODUMP, seulement si la région commence sur une
    /// frontière de page (exigence de madvise ; la longueur est arrondie par
    /// le noyau). Renvoie vrai si l'appel a été fait.
    #[cfg(target_os = "linux")]
    fn conseiller_vidage(&self, region: &[u8], conseil: libc::c_int) -> Result<bool, Erreur> {
        if region.is_empty() || region.as_ptr().align_offset(self.page) != 0 {
            return Ok(false);
        }
        // SÉCURITÉ : la région est un emprunt valide de region.len() octets ;
        // MADV_DONTDUMP/MADV_DODUMP ne modifient que l'attribut de vidage de
        // la projection, jamais son contenu, d'où la conversion en *mut sans
        // écriture effective.
        let r = unsafe { libc::madvise(region.as_ptr().cast_mut().cast(), region.len(), conseil) };
        if r != 0 {
            return Err(Erreur::systeme("madvise"));
        }
        Ok(true)
    }
}

impl ProtectionMemoire for ProtectionMemoireNative {
    fn taille_page(&self) -> usize {
        self.page
    }

    fn verrouiller(&self, region: &[u8]) -> Result<(), Erreur> {
        if region.is_empty() {
            return Ok(());
        }
        // SÉCURITÉ : mlock ne lit ni n'écrit la mémoire ; le pointeur et la
        // longueur proviennent d'une tranche valide. Le verrouillage survit à
        // l'emprunt : l'appelant doit déverrouiller avant de libérer
        // (TamponVerrouille le fait dans Drop).
        let r = unsafe { libc::mlock(region.as_ptr().cast(), region.len()) };
        if r != 0 {
            return Err(Erreur::systeme("mlock"));
        }
        #[cfg(target_os = "linux")]
        if let Err(e) = self.conseiller_vidage(region, libc::MADV_DONTDUMP) {
            // Ne pas laisser un état à moitié appliqué.
            let _ = self.deverrouiller(region);
            return Err(e);
        }
        Ok(())
    }

    fn deverrouiller(&self, region: &[u8]) -> Result<(), Erreur> {
        if region.is_empty() {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        self.conseiller_vidage(region, libc::MADV_DODUMP)?;
        // SÉCURITÉ : munlock ne lit ni n'écrit la mémoire ; pointeur et
        // longueur issus d'une tranche valide.
        let r = unsafe { libc::munlock(region.as_ptr().cast(), region.len()) };
        if r != 0 {
            return Err(Erreur::systeme("munlock"));
        }
        Ok(())
    }

    fn interdire_vidages(&self) -> Result<MesuresVidage, Erreur> {
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SÉCURITÉ : pointeur vers une structure locale initialisée, lue
        // seulement pendant l'appel.
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) } != 0 {
            return Err(Erreur::systeme("setrlimit(RLIMIT_CORE)"));
        }
        #[cfg(target_os = "linux")]
        {
            let non: libc::c_ulong = 0;
            // SÉCURITÉ : prctl(PR_SET_DUMPABLE) ne prend que des entiers.
            if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, non, non, non, non) } != 0 {
                return Err(Erreur::systeme("prctl(PR_SET_DUMPABLE)"));
            }
        }
        Ok(MesuresVidage {
            vidage_noyau_desactive: true,
            non_tracable: cfg!(target_os = "linux"),
            exclusion_rapport_erreurs: false,
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::TamponVerrouille;

    #[cfg(target_os = "linux")]
    #[allow(clippy::unwrap_used)]
    fn vmlck_kio() -> u64 {
        let s = std::fs::read_to_string("/proc/self/status").unwrap();
        let ligne = s.lines().find(|l| l.starts_with("VmLck:")).unwrap();
        ligne.split_whitespace().nth(1).unwrap().parse().unwrap()
    }

    // Seul test du binaire qui verrouille réellement de la mémoire : la mesure
    // de VmLck n'est donc pas perturbée par les tests parallèles.
    #[cfg(target_os = "linux")]
    #[test]
    fn tampon_verrouille_reellement() {
        let p = ProtectionMemoireNative::nouvelle().unwrap();
        let page = p.taille_page();
        assert!(page.is_power_of_two());
        let avant = vmlck_kio();
        {
            let mut t = TamponVerrouille::nouveau(&p, 100).unwrap();
            assert_eq!(t.len(), 100);
            assert_eq!(t.zone_verrouillee().as_ptr().align_offset(page), 0);
            assert_eq!(t.zone_verrouillee().len(), page);
            t.exposer_mut().copy_from_slice(&[0x5A; 100]);
            assert_eq!(t.exposer(), &[0x5A; 100][..]);
            let pendant = vmlck_kio();
            assert_eq!(pendant - avant, (page / 1024) as u64);
        }
        assert_eq!(vmlck_kio(), avant);
    }

    #[test]
    fn region_vide_acceptee() {
        let p = ProtectionMemoireNative::nouvelle().unwrap();
        p.verrouiller(&[]).unwrap();
        p.deverrouiller(&[]).unwrap();
    }

    /// macOS (CI) : verrouillage réel, sans mesure de VmLck.
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn tampon_verrouille_reellement() {
        let p = ProtectionMemoireNative::nouvelle().unwrap();
        let mut t = TamponVerrouille::nouveau(&p, 100).unwrap();
        t.exposer_mut()[0] = 1;
        assert_eq!(
            t.zone_verrouillee().as_ptr().align_offset(p.taille_page()),
            0
        );
    }

    #[test]
    fn vidages_interdits() {
        let p = ProtectionMemoireNative::nouvelle().unwrap();
        let m = p.interdire_vidages().unwrap();
        assert!(m.vidage_noyau_desactive);
        #[cfg(target_os = "linux")]
        {
            assert!(m.non_tracable);
            // SÉCURITÉ : prctl(PR_GET_DUMPABLE) sans pointeur.
            let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE) };
            assert_eq!(dumpable, 0);
        }
        let mut lim = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        // SÉCURITÉ : pointeur vers une structure locale, écrite par getrlimit.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut lim) }, 0);
        assert_eq!((lim.rlim_cur, lim.rlim_max), (0, 0));
    }
}
