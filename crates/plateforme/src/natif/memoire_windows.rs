//! Protection mémoire Windows : VirtualLock ; contre les vidages,
//! SetErrorMode(SEM_NOGPFAULTERRORBOX) et WerAddExcludedApplication.
//! Compilé en CI Windows, jamais exécuté dans le bac à sable de
//! développement (Linux).

// Appels Win32 sans équivalent sûr dans la bibliothèque standard.
#![allow(unsafe_code)]

use std::mem::MaybeUninit;
use std::os::windows::ffi::OsStrExt;

use windows_sys::Win32::System::Diagnostics::Debug::{
    GetErrorMode, SEM_NOGPFAULTERRORBOX, SetErrorMode,
};
use windows_sys::Win32::System::ErrorReporting::WerAddExcludedApplication;
use windows_sys::Win32::System::Memory::{VirtualLock, VirtualUnlock};
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

use crate::{Erreur, MesuresVidage, ProtectionMemoire};

/// Protection mémoire native.
#[derive(Debug)]
pub struct ProtectionMemoireNative {
    page: usize,
}

impl ProtectionMemoireNative {
    /// Interroge la taille de page du système.
    pub fn nouvelle() -> Result<Self, Erreur> {
        let mut info = MaybeUninit::<SYSTEM_INFO>::zeroed();
        // SÉCURITÉ : GetSystemInfo remplit entièrement la structure pointée,
        // qui est valide et de la bonne taille ; il ne peut pas échouer.
        // SYSTEM_INFO ne contient que des entiers et pointeurs bruts : l'état
        // tout à zéro est déjà valide, assume_init est donc sûr.
        let info = unsafe {
            GetSystemInfo(info.as_mut_ptr());
            info.assume_init()
        };
        let page = usize::try_from(info.dwPageSize)
            .ok()
            .filter(|p| p.is_power_of_two())
            .ok_or_else(|| Erreur::DonneesInvalides("taille de page invalide".into()))?;
        Ok(ProtectionMemoireNative { page })
    }
}

impl ProtectionMemoire for ProtectionMemoireNative {
    fn taille_page(&self) -> usize {
        self.page
    }

    /// Note : VirtualLock est limité par la taille minimale de l'ensemble de
    /// travail du processus (SetProcessWorkingSetSize pour l'augmenter).
    fn verrouiller(&self, region: &[u8]) -> Result<(), Erreur> {
        if region.is_empty() {
            return Ok(());
        }
        // SÉCURITÉ : VirtualLock ne lit ni n'écrit la mémoire ; pointeur et
        // longueur issus d'une tranche valide.
        if unsafe { VirtualLock(region.as_ptr().cast(), region.len()) } == 0 {
            return Err(Erreur::systeme("VirtualLock"));
        }
        Ok(())
    }

    fn deverrouiller(&self, region: &[u8]) -> Result<(), Erreur> {
        if region.is_empty() {
            return Ok(());
        }
        // SÉCURITÉ : VirtualUnlock ne lit ni n'écrit la mémoire ; pointeur et
        // longueur issus d'une tranche valide.
        if unsafe { VirtualUnlock(region.as_ptr().cast(), region.len()) } == 0 {
            return Err(Erreur::systeme("VirtualUnlock"));
        }
        Ok(())
    }

    /// Deux mesures, rapportées séparément dans [`MesuresVidage`] (un champ
    /// à `false` signale une mesure qui a échoué ; `Err` seulement si aucune
    /// n'a pu être appliquée) :
    /// - `vidage_noyau_desactive` : SetErrorMode(SEM_NOGPFAULTERRORBOX), lu
    ///   en retour par GetErrorMode : en cas de plantage, le système
    ///   n'invoque pas le rapport d'erreurs (WER), donc pas de minidump WER ;
    /// - `exclusion_rapport_erreurs` : WerAddExcludedApplication(exécutable
    ///   courant, utilisateur courant seulement). Attention : écrit dans
    ///   `HKCU\Software\Microsoft\Windows\Windows Error Reporting\ExcludedApplications`
    ///   et PERSISTE après la fin du processus (idempotent).
    ///
    /// `non_tracable` reste `false` : un autre processus du même utilisateur
    /// peut toujours ouvrir le nôtre (PROCESS_VM_READ) et le vider
    /// (MiniDumpWriteDump) ; cela relève de l'isolation (jeton restreint,
    /// AppContainer), pas de cette fonction.
    fn interdire_vidages(&self) -> Result<MesuresVidage, Erreur> {
        // SÉCURITÉ : GetErrorMode et SetErrorMode ne prennent et ne rendent
        // que des entiers ; on ajoute un drapeau au mode existant.
        let vidage_noyau_desactive = unsafe {
            SetErrorMode(GetErrorMode() | SEM_NOGPFAULTERRORBOX);
            GetErrorMode() & SEM_NOGPFAULTERRORBOX != 0
        };
        let exclusion_rapport_erreurs = exclure_du_rapport_d_erreurs();
        if !vidage_noyau_desactive && !exclusion_rapport_erreurs {
            return Err(Erreur::Indisponible(
                "aucune mesure anti-vidage n'a pu être appliquée".into(),
            ));
        }
        Ok(MesuresVidage {
            vidage_noyau_desactive,
            non_tracable: false,
            exclusion_rapport_erreurs,
        })
    }
}

/// WerAddExcludedApplication pour l'exécutable courant, utilisateur courant
/// seulement (pas de droits d'administration requis). Vrai si appliqué.
fn exclure_du_rapport_d_erreurs() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let mut chemin: Vec<u16> = exe.as_os_str().encode_wide().collect();
    if chemin.contains(&0) {
        return false;
    }
    chemin.push(0);
    // SÉCURITÉ : chaîne UTF-16 terminée par un nul, sans nul interne, lue
    // pendant l'appel seulement ; bAllUsers = FALSE (HKCU).
    let hr = unsafe { WerAddExcludedApplication(chemin.as_ptr(), 0) };
    hr >= 0
}

/// Exécuté par la CI Windows seulement (non testable dans le bac à sable Linux).
#[cfg(test)]
mod tests {
    use super::*;
    use crate::TamponVerrouille;

    #[test]
    fn virtual_lock_sur_un_tampon() {
        let p = ProtectionMemoireNative::nouvelle().unwrap();
        assert!(p.taille_page().is_power_of_two());
        let mut t = TamponVerrouille::nouveau(&p, 100).unwrap();
        t.exposer_mut()[99] = 1;
        assert_eq!(t.exposer()[99], 1);
    }

    #[test]
    fn vidages_interdits() {
        let p = ProtectionMemoireNative::nouvelle().unwrap();
        let m = p.interdire_vidages().unwrap();
        assert!(m.vidage_noyau_desactive);
        assert!(m.exclusion_rapport_erreurs);
        assert!(!m.non_tracable);
        // SÉCURITÉ : GetErrorMode sans argument.
        assert_ne!(unsafe { GetErrorMode() } & SEM_NOGPFAULTERRORBOX, 0);
    }
}
