//! Transport IPC Windows : tube nommé local, réservé à l'utilisateur courant.
//! Compilé en CI Windows, jamais exécuté dans le bac à sable de
//! développement (Linux).
//!
//! Mesures :
//! - nom `\\.\pipe\mayer-<SID>-<point>` : un point par utilisateur ;
//! - descripteur de sécurité `O:<SID>D:P(A;;GA;;;<SID>)` : propriétaire et
//!   seule entrée de la DACL = l'utilisateur courant, DACL protégée (aucun
//!   héritage) ;
//! - `PIPE_REJECT_REMOTE_CLIENTS` : aucun client réseau (SMB) ;
//! - `FILE_FLAG_FIRST_PIPE_INSTANCE` à la création : échoue si le nom existe
//!   déjà, au lieu de rejoindre un tube créé (squatté) par un autre ; tant
//!   que l'écouteur vit, une instance d'attente existe toujours, et la DACL
//!   interdit à tout autre compte d'en créer ;
//! - côté client : `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` (le
//!   serveur ne peut pas emprunter notre identité), puis refus si le
//!   propriétaire du tube n'est pas l'utilisateur courant (squat du nom par
//!   un autre compte avant le démarrage du coffre).
//!
//! E/S synchrones (pas de FILE_FLAG_OVERLAPPED) : `accepter` bloque, et une
//! lecture et une écriture simultanées sur la même connexion sont
//! sérialisées par le système.

// Appels Win32 sans équivalent sûr dans la bibliothèque standard.
#![allow(unsafe_code)]

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_NO_DATA, ERROR_PIPE_BUSY,
    ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    WaitNamedPipeW,
};

use super::securite_windows::{UtilisateurJeton, large};
use crate::{Connexion, Ecouteur, Erreur, NomPoint, TransportIpc};

/// Taille des tampons du tube (indicative pour le système).
const TAILLE_TAMPON: u32 = 64 * 1024;
/// Tentatives de connexion quand toutes les instances sont occupées.
const TENTATIVES_CONNEXION: u32 = 5;
/// Attente maximale d'une instance libre, par tentative (ms).
const ATTENTE_INSTANCE_MS: u32 = 2_000;

/// Chemin Win32 du tube d'un point pour un utilisateur.
fn chemin_tube(sid: &str, nom: &NomPoint) -> String {
    format!(r"\\.\pipe\mayer-{sid}-{}", nom.comme_str())
}

/// Descripteur de sécurité (SDDL) : propriétaire et unique bénéficiaire =
/// l'utilisateur `sid`, DACL protégée contre l'héritage.
fn sddl_utilisateur(sid: &str) -> String {
    format!("O:{sid}D:P(A;;GA;;;{sid})")
}

fn code_erreur(e: &io::Error) -> Option<u32> {
    e.raw_os_error().and_then(|c| u32::try_from(c).ok())
}

/// Transport IPC natif : tube nommé Win32.
#[derive(Debug, Default)]
pub struct TransportIpcNatif;

impl TransportIpcNatif {
    /// Constructeur.
    pub fn nouveau() -> Self {
        TransportIpcNatif
    }
}

impl TransportIpc for TransportIpcNatif {
    fn ecouter(&self, nom: &NomPoint) -> Result<Box<dyn Ecouteur>, Erreur> {
        let sid = UtilisateurJeton::courant()?.sid_texte()?;
        let chemin = large(&chemin_tube(&sid, nom))?;
        let sddl = large(&sddl_utilisateur(&sid))?;
        let premiere = creer_instance(&chemin, &sddl, true).map_err(|e| match e {
            Erreur::Systeme { source, .. } if code_erreur(&source) == Some(ERROR_ACCESS_DENIED) => {
                Erreur::Indisponible(format!(
                    "point IPC déjà en écoute (ou nom occupé) : {}",
                    nom.comme_str()
                ))
            }
            autre => autre,
        })?;
        Ok(Box::new(EcouteurTube {
            chemin,
            sddl,
            attente: Some(premiere),
        }))
    }

    fn connecter(&self, nom: &NomPoint) -> Result<Connexion, Erreur> {
        let utilisateur = UtilisateurJeton::courant()?;
        let chemin = large(&chemin_tube(&utilisateur.sid_texte()?, nom))?;
        let introuvable = || Erreur::PointIpcIntrouvable(nom.comme_str().into());
        for _ in 0..TENTATIVES_CONNEXION {
            // SÉCURITÉ : `chemin` est une chaîne UTF-16 terminée par un nul
            // qui vit pendant l'appel ; pas d'attributs de sécurité (handle
            // non héritable) ; pas de modèle.
            let brut = unsafe {
                CreateFileW(
                    chemin.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    null(),
                    OPEN_EXISTING,
                    SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    null_mut(),
                )
            };
            if brut != INVALID_HANDLE_VALUE {
                // SÉCURITÉ : CreateFileW a réussi : handle valide dont nous
                // sommes l'unique propriétaire.
                let tube = unsafe { OwnedHandle::from_raw_handle(brut) };
                if !utilisateur.est_proprietaire_de(tube.as_raw_handle())? {
                    return Err(Erreur::Indisponible(format!(
                        "le tube du point {} n'appartient pas à l'utilisateur courant : \
                         connexion refusée (nom squatté ?)",
                        nom.comme_str()
                    )));
                }
                return Ok(Connexion::depuis_tube_nomme(tube));
            }
            let e = io::Error::last_os_error();
            match code_erreur(&e) {
                Some(ERROR_FILE_NOT_FOUND) => return Err(introuvable()),
                Some(ERROR_PIPE_BUSY) => {
                    // SÉCURITÉ : chaîne terminée par un nul, lue pendant
                    // l'appel seulement.
                    let libre = unsafe { WaitNamedPipeW(chemin.as_ptr(), ATTENTE_INSTANCE_MS) };
                    if libre == 0 {
                        let e = io::Error::last_os_error();
                        if code_erreur(&e) == Some(ERROR_FILE_NOT_FOUND) {
                            return Err(introuvable());
                        }
                    }
                }
                _ => {
                    return Err(Erreur::Systeme {
                        operation: "CreateFileW(tube nommé)",
                        source: e,
                    });
                }
            }
        }
        Err(Erreur::Indisponible(format!(
            "point IPC {} : toutes les instances restent occupées",
            nom.comme_str()
        )))
    }
}

/// Crée une instance du tube. `premiere` : exige que le nom n'existe pas.
fn creer_instance(chemin: &[u16], sddl: &[u16], premiere: bool) -> Result<OwnedHandle, Erreur> {
    let mut descripteur: PSECURITY_DESCRIPTOR = null_mut();
    // SÉCURITÉ : `sddl` est une chaîne UTF-16 terminée par un nul ;
    // `descripteur` reçoit un bloc LocalAlloc libéré plus bas ; la taille
    // n'est pas demandée (pointeur nul).
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descripteur,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(Erreur::systeme(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        ));
    }
    let attributs = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(u32::MAX),
        lpSecurityDescriptor: descripteur,
        bInheritHandle: 0,
    };
    let mut ouverture = PIPE_ACCESS_DUPLEX;
    if premiere {
        ouverture |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    // SÉCURITÉ : `chemin` est terminé par un nul ; `attributs` et le
    // descripteur qu'il désigne restent valides pendant l'appel.
    let brut = unsafe {
        CreateNamedPipeW(
            chemin.as_ptr(),
            ouverture,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            TAILLE_TAMPON,
            TAILLE_TAMPON,
            0,
            &attributs,
        )
    };
    // Lire l'erreur avant LocalFree, qui peut la modifier.
    let erreur = io::Error::last_os_error();
    // SÉCURITÉ : bloc alloué par ConvertStringSecurityDescriptor… (LocalAlloc),
    // libéré une seule fois ; le système en a copié le contenu.
    unsafe { LocalFree(descripteur) };
    if brut == INVALID_HANDLE_VALUE {
        return Err(Erreur::Systeme {
            operation: "CreateNamedPipeW",
            source: erreur,
        });
    }
    // SÉCURITÉ : CreateNamedPipeW a réussi : handle valide dont nous sommes
    // l'unique propriétaire.
    Ok(unsafe { OwnedHandle::from_raw_handle(brut) })
}

/// Écouteur : garde en permanence une instance en attente, pour que le nom
/// ne disparaisse jamais tant qu'il vit (sinon un autre compte pourrait le
/// recréer à son profit).
struct EcouteurTube {
    chemin: Vec<u16>,
    sddl: Vec<u16>,
    /// Instance en attente de client ; `None` si l'écouteur est hors service
    /// (échec de création d'une instance : le nom n'est plus garanti).
    attente: Option<OwnedHandle>,
}

impl Ecouteur for EcouteurTube {
    fn accepter(&mut self) -> Result<Connexion, Erreur> {
        loop {
            let instance = self.attente.take().ok_or_else(|| {
                Erreur::Indisponible(
                    "écouteur de tube hors service après un échec de création d'instance".into(),
                )
            })?;
            // SÉCURITÉ : handle d'instance valide possédé ; mode synchrone
            // (pas de structure OVERLAPPED).
            let connecte = unsafe { ConnectNamedPipe(instance.as_raw_handle(), null_mut()) };
            if connecte == 0 {
                let e = io::Error::last_os_error();
                match code_erreur(&e) {
                    // Client arrivé entre la création et l'attente : connecté.
                    Some(ERROR_PIPE_CONNECTED) => {}
                    // Client déjà reparti : recycler l'instance.
                    Some(ERROR_NO_DATA) => {
                        // SÉCURITÉ : handle d'instance valide possédé.
                        unsafe { DisconnectNamedPipe(instance.as_raw_handle()) };
                        self.attente = Some(instance);
                        continue;
                    }
                    _ => {
                        self.attente = Some(instance);
                        return Err(Erreur::Systeme {
                            operation: "ConnectNamedPipe",
                            source: e,
                        });
                    }
                }
            }
            // Instance suivante AVANT de rendre celle-ci : le nom reste
            // réservé sans interruption. En cas d'échec, la connexion est
            // fermée et l'écouteur reste hors service.
            self.attente = Some(creer_instance(&self.chemin, &self.sddl, false)?);
            return Ok(Connexion::depuis_tube_nomme(instance));
        }
    }
}

/// Exécuté par la CI Windows seulement (non testable dans le bac à sable Linux).
#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::thread;

    use super::*;

    /// Nom de point propre à chaque test (les tests tournent en parallèle).
    fn nom_unique() -> NomPoint {
        static COMPTEUR: AtomicU32 = AtomicU32::new(0);
        let n = COMPTEUR.fetch_add(1, Ordering::Relaxed);
        NomPoint::nouveau(&format!("test-{}-{n}", std::process::id())).unwrap()
    }

    #[test]
    fn chemin_et_sddl() {
        let nom = NomPoint::nouveau("coffre").unwrap();
        assert_eq!(
            chemin_tube("S-1-5-21-1-2-3-1001", &nom),
            r"\\.\pipe\mayer-S-1-5-21-1-2-3-1001-coffre"
        );
        assert_eq!(
            sddl_utilisateur("S-1-5-21-9"),
            "O:S-1-5-21-9D:P(A;;GA;;;S-1-5-21-9)"
        );
    }

    #[test]
    fn echo_entre_serveur_et_client() {
        let nom = nom_unique();
        let transport = TransportIpcNatif::nouveau();
        let mut ecouteur = transport.ecouter(&nom).unwrap();
        let serveur = thread::spawn(move || {
            for _ in 0..2 {
                let mut c = ecouteur.accepter().unwrap();
                let mut t = [0u8; 5];
                c.read_exact(&mut t).unwrap();
                c.write_all(&t).unwrap();
                c.flush().unwrap();
            }
        });
        // Deux clients successifs : l'instance suivante est bien recréée.
        for message in [b"bonjo", b"salut"] {
            let mut c = transport.connecter(&nom).unwrap();
            c.write_all(message).unwrap();
            let mut t = [0u8; 5];
            c.read_exact(&mut t).unwrap();
            assert_eq!(&t, message);
        }
        serveur.join().unwrap();
    }

    #[test]
    fn nom_deja_en_ecoute_refuse() {
        let nom = nom_unique();
        let transport = TransportIpcNatif::nouveau();
        let _premier = transport.ecouter(&nom).unwrap();
        assert!(matches!(
            transport.ecouter(&nom),
            Err(Erreur::Indisponible(_))
        ));
    }

    #[test]
    fn point_absent_introuvable() {
        let nom = nom_unique();
        assert!(matches!(
            TransportIpcNatif::nouveau().connecter(&nom),
            Err(Erreur::PointIpcIntrouvable(_))
        ));
    }

    #[test]
    fn nom_libere_a_la_destruction_de_l_ecouteur() {
        let nom = nom_unique();
        let transport = TransportIpcNatif::nouveau();
        drop(transport.ecouter(&nom).unwrap());
        assert!(matches!(
            transport.connecter(&nom),
            Err(Erreur::PointIpcIntrouvable(_))
        ));
        let _de_nouveau = transport.ecouter(&nom).unwrap();
    }

    /// Le tube tel que vu par le client : propriétaire et unique entrée de
    /// la DACL = l'utilisateur courant, DACL protégée.
    #[test]
    fn descripteur_de_securite_du_tube() {
        use windows_sys::Win32::Security::Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SE_KERNEL_OBJECT,
        };
        use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION};

        let nom = nom_unique();
        let transport = TransportIpcNatif::nouveau();
        let mut ecouteur = transport.ecouter(&nom).unwrap();
        let serveur = thread::spawn(move || ecouteur.accepter().unwrap());
        let client = transport.connecter(&nom).unwrap();
        let _cote_serveur = serveur.join().unwrap();
        let crate::ipc::GenreConnexion::TubeNomme(fichier) = &client.genre else {
            panic!("connexion qui n'est pas un tube nommé");
        };
        let infos = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let mut descripteur: PSECURITY_DESCRIPTOR = null_mut();
        // SÉCURITÉ : handle valide ; sorties non demandées nulles ;
        // descripteur LocalAlloc libéré plus bas.
        let code = unsafe {
            GetSecurityInfo(
                fichier.as_raw_handle(),
                SE_KERNEL_OBJECT,
                infos,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descripteur,
            )
        };
        assert_eq!(code, 0);
        let mut texte: *mut u16 = null_mut();
        let mut longueur = 0u32;
        // SÉCURITÉ : descripteur valide ; `texte` reçoit une chaîne
        // LocalAlloc de `longueur` caractères.
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descripteur,
                SDDL_REVISION_1,
                infos,
                &mut texte,
                &mut longueur,
            )
        };
        assert_ne!(ok, 0);
        // SÉCURITÉ : `longueur` caractères lisibles (nul final compris).
        let sddl = String::from_utf16_lossy(unsafe {
            std::slice::from_raw_parts(texte, usize::try_from(longueur).unwrap())
        });
        // SÉCURITÉ : blocs LocalAlloc libérés une seule fois.
        unsafe {
            LocalFree(texte.cast());
            LocalFree(descripteur);
        }
        let sddl = sddl.trim_end_matches('\0');
        let sid = UtilisateurJeton::courant().unwrap().sid_texte().unwrap();
        // Windows abrège les SID connus en SDDL (Administrateur intégré :
        // `LA`) : comparer à la forme qu'il donne lui-même à notre SID.
        let sid = forme_sddl_du_sid(&sid);
        assert!(sddl.starts_with(&format!("O:{sid}D:P")), "{sddl}");
        assert_eq!(sddl.matches("(A;").count(), 1, "{sddl}");
        assert!(sddl.contains(&format!(";;;{sid})")), "{sddl}");
    }

    /// Le SID tel que Windows l'écrit en SDDL : aller-retour de `O:<sid>`.
    fn forme_sddl_du_sid(sid: &str) -> String {
        use windows_sys::Win32::Security::Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW;
        use windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION;

        let entree: Vec<u16> = format!("O:{sid}").encode_utf16().chain([0]).collect();
        let mut descripteur: PSECURITY_DESCRIPTOR = null_mut();
        // SÉCURITÉ : chaîne terminée par un nul ; bloc LocalAlloc libéré plus bas.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                entree.as_ptr(),
                SDDL_REVISION_1,
                &mut descripteur,
                null_mut(),
            )
        };
        assert_ne!(ok, 0);
        let mut texte: *mut u16 = null_mut();
        let mut longueur = 0u32;
        // SÉCURITÉ : descripteur valide ; `texte` reçoit une chaîne LocalAlloc.
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descripteur,
                SDDL_REVISION_1,
                OWNER_SECURITY_INFORMATION,
                &mut texte,
                &mut longueur,
            )
        };
        assert_ne!(ok, 0);
        // SÉCURITÉ : `longueur` caractères lisibles (nul final compris).
        let sortie = String::from_utf16_lossy(unsafe {
            std::slice::from_raw_parts(texte, usize::try_from(longueur).unwrap())
        });
        // SÉCURITÉ : blocs LocalAlloc libérés une seule fois.
        unsafe {
            LocalFree(texte.cast());
            LocalFree(descripteur);
        }
        sortie
            .trim_end_matches('\0')
            .strip_prefix("O:")
            .expect("propriétaire en SDDL")
            .to_owned()
    }
}
