//! Outils Win32 communs au transport IPC et à l'identification de
//! l'appelant : chaînes UTF-16, SID de l'utilisateur d'un jeton, propriétaire
//! d'un objet noyau. Compilé en CI Windows, jamais exécuté dans le bac à sable
//! de développement (Linux).

// Appels Win32 sans équivalent sûr dans la bibliothèque standard.
#![allow(unsafe_code)]

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetSecurityInfo, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{
    EqualSid, GetTokenInformation, IsValidSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    PSID, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::Erreur;

/// Longueur maximale admise d'une chaîne UTF-16 renvoyée par le système
/// (une chaîne de SID fait moins de 200 caractères).
const LONGUEUR_MAX_CHAINE_SYSTEME: usize = 1024;

/// Chaîne UTF-16 terminée par un nul. Refuse un nul interne (qui tronquerait
/// silencieusement la chaîne vue par Win32).
pub(super) fn large(texte: &str) -> Result<Vec<u16>, Erreur> {
    if texte.contains('\0') {
        return Err(Erreur::DonneesInvalides(
            "caractère nul dans une chaîne destinée à Win32".into(),
        ));
    }
    Ok(texte.encode_utf16().chain(std::iter::once(0)).collect())
}

/// Mémoire allouée par le système (LocalAlloc), libérée par LocalFree.
struct MemoireLocale(HLOCAL);

impl Drop for MemoireLocale {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SÉCURITÉ : le pointeur a été alloué par le système avec
            // LocalAlloc (documenté pour ConvertSidToStringSidW,
            // GetSecurityInfo, ConvertStringSecurityDescriptor…) et n'est
            // libéré qu'ici, une seule fois.
            unsafe { LocalFree(self.0) };
        }
    }
}

/// Utilisateur (SID) d'un jeton d'accès, copié dans un tampon possédé.
pub(super) struct UtilisateurJeton {
    /// Contient une structure TOKEN_USER suivie du SID qu'elle désigne.
    /// `usize` garantit l'alignement de TOKEN_USER (qui contient un pointeur).
    tampon: Vec<usize>,
}

impl UtilisateurJeton {
    /// Utilisateur du processus courant.
    pub(super) fn courant() -> Result<Self, Erreur> {
        // SÉCURITÉ : GetCurrentProcess renvoie un pseudo-handle constant,
        // sans précondition, qui n'a pas à être fermé.
        let processus = unsafe { GetCurrentProcess() };
        Self::du_processus(processus)
    }

    /// Utilisateur du jeton primaire du processus `processus`, ouvert avec
    /// au moins PROCESS_QUERY_LIMITED_INFORMATION.
    pub(super) fn du_processus(processus: HANDLE) -> Result<Self, Erreur> {
        let mut brut: HANDLE = null_mut();
        // SÉCURITÉ : `processus` est un handle de processus valide pendant
        // l'appel (fourni par l'appelant) ; `brut` est une variable locale
        // écrite par OpenProcessToken.
        if unsafe { OpenProcessToken(processus, TOKEN_QUERY, &mut brut) } == 0 {
            return Err(Erreur::systeme("OpenProcessToken"));
        }
        // SÉCURITÉ : OpenProcessToken a réussi : `brut` est un handle valide
        // dont nous devenons l'unique propriétaire (fermé par OwnedHandle).
        let jeton = unsafe { OwnedHandle::from_raw_handle(brut) };

        let mut taille = 0u32;
        // SÉCURITÉ : appel de mesure (tampon nul, longueur 0) : seul `taille`,
        // variable locale, est écrit. L'échec attendu est
        // ERROR_INSUFFICIENT_BUFFER ; seule la taille compte.
        unsafe {
            GetTokenInformation(jeton.as_raw_handle(), TokenUser, null_mut(), 0, &mut taille)
        };
        let taille_octets = usize::try_from(taille).unwrap_or(0);
        if taille_octets < size_of::<TOKEN_USER>() {
            return Err(Erreur::systeme("GetTokenInformation(TokenUser, taille)"));
        }
        let mut tampon = vec![0usize; taille_octets.div_ceil(size_of::<usize>())];
        let capacite = u32::try_from(tampon.len() * size_of::<usize>())
            .map_err(|_| Erreur::DonneesInvalides("TOKEN_USER trop grand".into()))?;
        // SÉCURITÉ : le tampon possédé fait `capacite` octets, aligné pour
        // TOKEN_USER ; le système n'écrit pas au-delà de la capacité indiquée.
        let ok = unsafe {
            GetTokenInformation(
                jeton.as_raw_handle(),
                TokenUser,
                tampon.as_mut_ptr().cast(),
                capacite,
                &mut taille,
            )
        };
        if ok == 0 {
            return Err(Erreur::systeme("GetTokenInformation(TokenUser)"));
        }
        let utilisateur = UtilisateurJeton { tampon };
        // SÉCURITÉ : IsValidSid ne fait que lire le SID, qui se trouve dans
        // notre tampon (TOKEN_USER désigne une zone de ce même tampon).
        if unsafe { IsValidSid(utilisateur.sid()) } == 0 {
            return Err(Erreur::DonneesInvalides("SID de jeton invalide".into()));
        }
        Ok(utilisateur)
    }

    /// Pointeur vers le SID, valide tant que `self` vit.
    fn sid(&self) -> PSID {
        // SÉCURITÉ : le tampon, aligné pour TOKEN_USER et d'au moins
        // size_of::<TOKEN_USER>() octets (vérifié à la construction), a été
        // rempli par GetTokenInformation(TokenUser). Le tas d'un Vec ne
        // bouge pas quand le Vec est déplacé : le pointeur interne reste
        // valide pendant la vie de `self`.
        unsafe { (*self.tampon.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }

    /// Vrai si les deux jetons appartiennent au même utilisateur.
    pub(super) fn meme_utilisateur(&self, autre: &UtilisateurJeton) -> bool {
        // SÉCURITÉ : deux SID valides (vérifiés à la construction) que
        // EqualSid ne fait que lire.
        unsafe { EqualSid(self.sid(), autre.sid()) != 0 }
    }

    /// Forme textuelle du SID (`S-1-5-21-…`).
    pub(super) fn sid_texte(&self) -> Result<String, Erreur> {
        let mut texte: *mut u16 = null_mut();
        // SÉCURITÉ : SID valide en lecture ; `texte` reçoit une chaîne
        // allouée par LocalAlloc, libérée par MemoireLocale.
        if unsafe { ConvertSidToStringSidW(self.sid(), &mut texte) } == 0 {
            return Err(Erreur::systeme("ConvertSidToStringSidW"));
        }
        let _liberation = MemoireLocale(texte.cast());
        // SÉCURITÉ : chaîne terminée par un nul fournie par le système ;
        // la lecture est bornée.
        unsafe { chaine_systeme(texte) }
    }

    /// Vrai si le propriétaire de l'objet noyau `objet` est cet utilisateur.
    /// Le handle doit porter le droit READ_CONTROL.
    pub(super) fn est_proprietaire_de(&self, objet: HANDLE) -> Result<bool, Erreur> {
        let mut proprietaire: PSID = null_mut();
        let mut descripteur: PSECURITY_DESCRIPTOR = null_mut();
        // SÉCURITÉ : `objet` est un handle valide pendant l'appel ; les
        // pointeurs de sortie non demandés sont nuls ; `descripteur` reçoit
        // un bloc LocalAlloc (libéré par MemoireLocale) dans lequel pointe
        // `proprietaire`.
        let code = unsafe {
            GetSecurityInfo(
                objet,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut proprietaire,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descripteur,
            )
        };
        let _liberation = MemoireLocale(descripteur);
        if code != 0 {
            return Err(Erreur::Systeme {
                operation: "GetSecurityInfo(OWNER)",
                source: io::Error::from_raw_os_error(i32::try_from(code).unwrap_or(i32::MAX)),
            });
        }
        if proprietaire.is_null() {
            return Ok(false);
        }
        // SÉCURITÉ : `proprietaire` pointe dans `descripteur`, encore vivant ;
        // notre SID est valide ; EqualSid ne fait que lire.
        Ok(unsafe { EqualSid(self.sid(), proprietaire) } != 0)
    }
}

/// Lit une chaîne UTF-16 terminée par un nul, d'au plus
/// [`LONGUEUR_MAX_CHAINE_SYSTEME`] caractères.
///
/// # Safety
/// `p` doit être non nul et désigner une chaîne terminée par un nul, lisible
/// jusqu'à ce nul.
unsafe fn chaine_systeme(p: *const u16) -> Result<String, Erreur> {
    if p.is_null() {
        return Err(Erreur::DonneesInvalides("chaîne système nulle".into()));
    }
    let mut n = 0;
    // SÉCURITÉ : garanti par l'appelant : chaque caractère jusqu'au nul
    // inclus est lisible ; la boucle s'arrête au nul ou à la borne.
    while n < LONGUEUR_MAX_CHAINE_SYSTEME && unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    if n == LONGUEUR_MAX_CHAINE_SYSTEME {
        return Err(Erreur::DonneesInvalides(
            "chaîne système trop longue".into(),
        ));
    }
    // SÉCURITÉ : les `n` caractères qui précèdent le nul sont lisibles.
    let caracteres = unsafe { std::slice::from_raw_parts(p, n) };
    String::from_utf16(caracteres)
        .map_err(|_| Erreur::DonneesInvalides("chaîne système non UTF-16".into()))
}

/// Exécuté par la CI Windows seulement (non testable dans le bac à sable Linux).
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chaine_large_terminee_et_sans_nul_interne() {
        assert_eq!(large("ab").unwrap(), vec![0x61, 0x62, 0]);
        assert!(large("a\0b").is_err());
    }

    #[test]
    fn utilisateur_courant() {
        let a = UtilisateurJeton::courant().unwrap();
        let b = UtilisateurJeton::courant().unwrap();
        assert!(a.meme_utilisateur(&b));
        let sid = a.sid_texte().unwrap();
        assert!(sid.starts_with("S-1-"), "{sid}");
    }
}
