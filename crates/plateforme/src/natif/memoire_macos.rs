//! Protection mémoire macOS : `mlock`, `RLIMIT_CORE` = 0, et constat (sans
//! le simuler) de la non-traçabilité apportée par le hardened runtime.
//!
//! Compilé pour `aarch64-apple-darwin` dans le bac à sable de
//! développement (Linux) ; les tests ne s'exécutent qu'en CI macOS.
//!
//! - **Verrouillage** : `mlock` câble les pages (« wired ») : ni pagination
//!   sur disque, ni compression mémoire. L'image d'hibernation
//!   (`/var/vm/sleepimage`) peut contenir la mémoire câblée ; elle est
//!   chiffrée par le système sur les Mac à puce Apple ou T2. macOS n'a pas
//!   d'équivalent de `MADV_DONTDUMP` : l'exclusion des vidages repose sur
//!   `RLIMIT_CORE`.
//! - **Vidages** : `RLIMIT_CORE` est mis à 0 (limites douce et dure, donc
//!   irréversible sans privilège) puis relu pour vérification. Les rapports
//!   de plantage (ReportCrash, `.ips`) ne contiennent pas la mémoire du
//!   processus, seulement piles et registres.
//! - **Traçabilité** : sous macOS, ce qui empêche un autre processus du même
//!   utilisateur de lire notre mémoire (`task_for_pid`, débogueur), c'est le
//!   hardened runtime sans l'autorisation `get-task-allow`, une propriété de
//!   la signature, pas un appel à faire à l'exécution. On le **constate** par
//!   `csops(CS_OPS_STATUS)` et on le rapporte dans
//!   [`MesuresVidage::non_tracable`]. `ptrace(PT_DENY_ATTACH)` n'est
//!   volontairement pas utilisé : il bloque `ptrace` mais pas
//!   `task_for_pid`, et donnerait une fausse assurance.

// Appels système sans équivalent sûr dans la bibliothèque standard.
#![allow(unsafe_code)]

use crate::{Erreur, MesuresVidage, ProtectionMemoire};

/// `CS_OPS_STATUS` (`<System/sys/codesign.h>`).
const CS_OPS_STATUS: libc::c_uint = 0;
/// Signature dynamiquement valide.
const CS_VALID: u32 = 0x0000_0001;
/// Autorisation `com.apple.security.get-task-allow` (débogage permis).
const CS_GET_TASK_ALLOW: u32 = 0x0000_0004;
/// Hardened runtime.
const CS_RUNTIME: u32 = 0x0001_0000;
/// Processus débogué (ou l'ayant été) avec pages invalides permises.
const CS_DEBUGGED: u32 = 0x1000_0000;

// SÉCURITÉ : déclaration conforme à `<System/sys/codesign.h>` :
// `int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize)`,
// fournie par libSystem (liée par std).
unsafe extern "C" {
    fn csops(
        pid: libc::pid_t,
        ops: libc::c_uint,
        tampon: *mut libc::c_void,
        taille: libc::size_t,
    ) -> libc::c_int;
}

/// Protection mémoire native.
#[derive(Debug)]
pub struct ProtectionMemoireNative {
    page: usize,
}

impl ProtectionMemoireNative {
    /// Interroge la taille de page du système (16 Kio sur puce Apple).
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
}

/// Drapeaux de signature dynamiques du processus courant.
fn statut_signature() -> Result<u32, Erreur> {
    let mut drapeaux: u32 = 0;
    // SÉCURITÉ : `drapeaux` est une variable locale de 4 octets, taille
    // transmise ; CS_OPS_STATUS n'écrit qu'un `uint32_t`. Le PID 0 désigne
    // le processus courant.
    let r = unsafe {
        csops(
            0,
            CS_OPS_STATUS,
            (&raw mut drapeaux).cast(),
            std::mem::size_of::<u32>(),
        )
    };
    if r != 0 {
        return Err(Erreur::systeme("csops(CS_OPS_STATUS)"));
    }
    Ok(drapeaux)
}

/// Vrai si la signature interdit le débogage par un processus du même
/// utilisateur : hardened runtime, signature valide, sans `get-task-allow`
/// et jamais débogué.
fn non_tracable(drapeaux: u32) -> bool {
    drapeaux & (CS_VALID | CS_RUNTIME) == (CS_VALID | CS_RUNTIME)
        && drapeaux & (CS_GET_TASK_ALLOW | CS_DEBUGGED) == 0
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
        // longueur proviennent d'une tranche valide (le noyau arrondit aux
        // pages). Le verrouillage survit à l'emprunt : l'appelant doit
        // déverrouiller avant de libérer (TamponVerrouille le fait dans Drop).
        let r = unsafe { libc::mlock(region.as_ptr().cast(), region.len()) };
        if r != 0 {
            return Err(Erreur::systeme("mlock"));
        }
        Ok(())
    }

    fn deverrouiller(&self, region: &[u8]) -> Result<(), Erreur> {
        if region.is_empty() {
            return Ok(());
        }
        // SÉCURITÉ : munlock ne lit ni n'écrit la mémoire ; pointeur et
        // longueur issus d'une tranche valide.
        let r = unsafe { libc::munlock(region.as_ptr().cast(), region.len()) };
        if r != 0 {
            return Err(Erreur::systeme("munlock"));
        }
        Ok(())
    }

    /// Met `RLIMIT_CORE` à 0 et le vérifie : un échec est une erreur
    /// ([`Erreur::Systeme`] avec l'errno, ou [`Erreur::Indisponible`] si la
    /// relecture ne donne pas 0). La non-traçabilité est constatée, et
    /// rapportée à faux si `csops` échoue ou si la signature ne la garantit
    /// pas. Pas d'exclusion WER sous macOS.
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
        let mut relu = libc::rlimit {
            rlim_cur: libc::RLIM_INFINITY,
            rlim_max: libc::RLIM_INFINITY,
        };
        // SÉCURITÉ : pointeur vers une structure locale, écrite par getrlimit.
        if unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut relu) } != 0 {
            return Err(Erreur::systeme("getrlimit(RLIMIT_CORE)"));
        }
        if relu.rlim_cur != 0 || relu.rlim_max != 0 {
            return Err(Erreur::Indisponible(format!(
                "RLIMIT_CORE vaut encore {}/{} après setrlimit",
                relu.rlim_cur, relu.rlim_max
            )));
        }
        let non_tracable = statut_signature().map(non_tracable).unwrap_or(false);
        Ok(MesuresVidage {
            vidage_noyau_desactive: true,
            non_tracable,
            exclusion_rapport_erreurs: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TamponVerrouille;

    #[test]
    fn region_vide_acceptee() {
        let p = ProtectionMemoireNative::nouvelle().unwrap();
        p.verrouiller(&[]).unwrap();
        p.deverrouiller(&[]).unwrap();
    }

    #[test]
    fn tampon_verrouille_reellement() {
        let p = ProtectionMemoireNative::nouvelle().unwrap();
        let page = p.taille_page();
        assert!(page.is_power_of_two());
        #[cfg(target_arch = "aarch64")]
        assert_eq!(page, 16 * 1024);
        let mut t = TamponVerrouille::nouveau(&p, 100).unwrap();
        t.exposer_mut().copy_from_slice(&[0x5A; 100]);
        assert_eq!(t.exposer(), &[0x5A; 100][..]);
        assert_eq!(t.zone_verrouillee().as_ptr().align_offset(page), 0);
        assert_eq!(t.zone_verrouillee().len(), page);
        // Résidence des pages verrouillées.
        let mut vec = vec![0 as libc::c_char; 1];
        // SÉCURITÉ : zone de une page, alignée, appartenant à `t` ; `vec`
        // reçoit un octet par page.
        let r = unsafe {
            libc::mincore(
                t.zone_verrouillee().as_ptr().cast_mut().cast(),
                page,
                vec.as_mut_ptr(),
            )
        };
        assert_eq!(r, 0);
        assert_ne!(vec[0] & libc::MINCORE_INCORE as libc::c_char, 0);
    }

    #[test]
    fn verrouillage_non_aligne() {
        let p = ProtectionMemoireNative::nouvelle().unwrap();
        let v = [1u8; 3];
        p.verrouiller(&v[1..]).unwrap();
        p.deverrouiller(&v[1..]).unwrap();
    }

    #[test]
    fn vidages_interdits() {
        let p = ProtectionMemoireNative::nouvelle().unwrap();
        let m = p.interdire_vidages().unwrap();
        assert!(m.vidage_noyau_desactive);
        assert!(!m.exclusion_rapport_erreurs);
        let mut lim = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        // SÉCURITÉ : pointeur vers une structure locale, écrite par getrlimit.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut lim) }, 0);
        assert_eq!((lim.rlim_cur, lim.rlim_max), (0, 0));
        // Idempotent.
        assert!(p.interdire_vidages().unwrap().vidage_noyau_desactive);
    }

    /// Un binaire de test (signature ad hoc de l'éditeur de liens, sans
    /// hardened runtime) n'est pas déclaré non traçable.
    #[test]
    fn statut_de_signature_lisible() {
        let d = statut_signature().unwrap();
        assert_eq!(d & CS_RUNTIME, 0, "binaire de test inattendu : {d:#x}");
        assert!(!non_tracable(d));
    }

    #[test]
    fn regle_de_non_tracabilite() {
        assert!(non_tracable(CS_VALID | CS_RUNTIME));
        assert!(!non_tracable(CS_VALID));
        assert!(!non_tracable(CS_RUNTIME));
        assert!(!non_tracable(CS_VALID | CS_RUNTIME | CS_GET_TASK_ALLOW));
        assert!(!non_tracable(CS_VALID | CS_RUNTIME | CS_DEBUGGED));
    }
}
