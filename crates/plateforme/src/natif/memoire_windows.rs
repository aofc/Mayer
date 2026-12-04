//! Protection mémoire Windows : VirtualLock. Compilé en CI, non testé dans
//! le bac à sable de développement (Linux).

// Appels Win32 sans équivalent sûr dans la bibliothèque standard.
#![allow(unsafe_code)]

use std::mem::MaybeUninit;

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

    fn interdire_vidages(&self) -> Result<MesuresVidage, Erreur> {
        // TODO : WerAddExcludedApplication écrit dans le registre de façon
        // persistante ; le choix (installation ou exécution) reste à faire.
        Err(Erreur::non_implemente(
            "ProtectionMemoire::interdire_vidages",
            "exclusion WER (WerAddExcludedApplication) et refus des minidumps",
        ))
    }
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
        assert!(p.interdire_vidages().unwrap_err().est_non_implemente());
    }
}
