//! Identité de l'appelant sous Windows : PID du pair d'un tube nommé
//! (GetNamedPipeClientProcessId côté serveur, GetNamedPipeServerProcessId
//! côté client), image du processus (QueryFullProcessImageNameW) et SID de
//! son jeton, qui doit être celui de l'utilisateur courant. Compilé en CI
//! Windows, jamais exécuté dans le bac à sable de développement (Linux).
//!
//! Limite connue : entre la lecture du PID et l'ouverture du processus, le
//! pair peut se terminer et son PID être réattribué. Le handle de processus
//! ouvert ensuite fige l'objet, mais rien ne prouve que c'est encore le pair.
//! Comme sous Linux, `executable` ne doit pas servir seul de preuve ; la
//! vérification Authenticode relève de [`crate::SignatureLocale`].

// Appels Win32 sans équivalent sûr dans la bibliothèque standard.
#![allow(unsafe_code)]

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, HANDLE};
use windows_sys::Win32::System::Pipes::{
    GetNamedPipeClientProcessId, GetNamedPipeInfo, GetNamedPipeServerProcessId, PIPE_SERVER_END,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

use super::securite_windows::UtilisateurJeton;
use crate::ipc::GenreConnexion;
use crate::{Appelant, Connexion, Erreur, EtatSignature, IdentificationAppelant};

/// Longueur maximale d'un chemin d'image (chemins longs `\\?\` compris).
const LONGUEUR_MAX_CHEMIN: usize = 32_768;

/// Identification native du pair d'une connexion IPC.
#[derive(Debug, Default)]
pub struct IdentificationNative;

impl IdentificationNative {
    /// Constructeur.
    pub fn nouvelle() -> Self {
        IdentificationNative
    }
}

impl IdentificationAppelant for IdentificationNative {
    /// Échoue ([`Erreur::AppelantNonIdentifiable`]) si le processus pair ne
    /// peut pas être ouvert, si son jeton est illisible ou s'il s'exécute
    /// sous un autre compte que le nôtre : une identité incomplète n'est
    /// jamais rendue comme établie. `uid` et `gid` sont toujours `None`
    /// (notions Unix).
    fn identifier(&self, connexion: &Connexion) -> Result<Appelant, Erreur> {
        match &connexion.genre {
            GenreConnexion::TubeNomme(tube) => identifier_tube(tube.as_raw_handle()),
            #[cfg(any(test, feature = "simulation"))]
            GenreConnexion::Simulee(_) => Err(Erreur::AppelantNonIdentifiable(
                "connexion simulée : utiliser IdentificationSimulee".into(),
            )),
        }
    }
}

fn identifier_tube(tube: HANDLE) -> Result<Appelant, Erreur> {
    let pid = pid_du_pair(tube)?;
    // SÉCURITÉ : OpenProcess ne prend que des entiers ; le handle rendu, s'il
    // est valide, est possédé par OwnedHandle ci-dessous.
    let brut = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if brut.is_null() {
        let e = std::io::Error::last_os_error();
        return Err(Erreur::AppelantNonIdentifiable(format!(
            "processus pair {pid} inaccessible (OpenProcess : {e})"
        )));
    }
    // SÉCURITÉ : OpenProcess a réussi : handle valide dont nous sommes
    // l'unique propriétaire.
    let processus = unsafe { OwnedHandle::from_raw_handle(brut) };

    let pair = UtilisateurJeton::du_processus(processus.as_raw_handle()).map_err(|e| {
        Erreur::AppelantNonIdentifiable(format!("jeton du processus pair {pid} illisible ({e})"))
    })?;
    if !UtilisateurJeton::courant()?.meme_utilisateur(&pair) {
        return Err(Erreur::AppelantNonIdentifiable(format!(
            "le processus pair {pid} s'exécute sous un autre compte"
        )));
    }
    let executable = image_du_processus(processus.as_raw_handle())?;
    Ok(Appelant {
        pid: Some(pid),
        uid: None,
        gid: None,
        executable: Some(executable),
        signature: EtatSignature::NonVerifiee,
    })
}

/// PID du processus à l'autre bout du tube, selon l'extrémité tenue.
fn pid_du_pair(tube: HANDLE) -> Result<u32, Erreur> {
    let mut drapeaux = 0u32;
    // SÉCURITÉ : handle de tube valide pendant l'appel ; seul `drapeaux`,
    // variable locale, est demandé, les autres sorties sont nulles.
    let ok = unsafe { GetNamedPipeInfo(tube, &mut drapeaux, null_mut(), null_mut(), null_mut()) };
    if ok == 0 {
        return Err(Erreur::systeme("GetNamedPipeInfo"));
    }
    let mut pid = 0u32;
    let (ok, operation) = if drapeaux & PIPE_SERVER_END != 0 {
        // SÉCURITÉ : handle valide ; `pid` est une variable locale.
        let ok = unsafe { GetNamedPipeClientProcessId(tube, &mut pid) };
        (ok, "GetNamedPipeClientProcessId")
    } else {
        // SÉCURITÉ : handle valide ; `pid` est une variable locale.
        let ok = unsafe { GetNamedPipeServerProcessId(tube, &mut pid) };
        (ok, "GetNamedPipeServerProcessId")
    };
    if ok == 0 {
        return Err(Erreur::systeme(operation));
    }
    if pid == 0 {
        return Err(Erreur::AppelantNonIdentifiable(
            "PID du pair inconnu (0)".into(),
        ));
    }
    Ok(pid)
}

/// Chemin Win32 complet de l'image du processus.
fn image_du_processus(processus: HANDLE) -> Result<PathBuf, Erreur> {
    let mut capacite = 1024usize;
    loop {
        let mut tampon = vec![0u16; capacite];
        let mut longueur = u32::try_from(capacite)
            .map_err(|_| Erreur::DonneesInvalides("chemin d'image trop long".into()))?;
        // SÉCURITÉ : handle de processus valide ; le tampon possédé fait
        // `longueur` caractères, valeur que le système ne dépasse pas et
        // remplace par la longueur écrite (sans le nul).
        let ok = unsafe {
            QueryFullProcessImageNameW(
                processus,
                PROCESS_NAME_WIN32,
                tampon.as_mut_ptr(),
                &mut longueur,
            )
        };
        if ok != 0 {
            let n = usize::try_from(longueur)
                .unwrap_or(usize::MAX)
                .min(capacite);
            tampon.truncate(n);
            return Ok(PathBuf::from(OsString::from_wide(&tampon)));
        }
        let e = std::io::Error::last_os_error();
        let trop_court =
            e.raw_os_error().and_then(|c| u32::try_from(c).ok()) == Some(ERROR_INSUFFICIENT_BUFFER);
        if !trop_court || capacite >= LONGUEUR_MAX_CHEMIN {
            return Err(Erreur::Systeme {
                operation: "QueryFullProcessImageNameW",
                source: e,
            });
        }
        capacite = (capacite * 4).min(LONGUEUR_MAX_CHEMIN);
    }
}

/// Exécuté par la CI Windows seulement (non testable dans le bac à sable Linux).
#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::path::Path;
    use std::thread;

    use super::*;
    use crate::{NomPoint, TransportIpc};

    fn meme_chemin(a: &Path, b: &Path) -> bool {
        let normaliser = |p: &Path| {
            let p = std::fs::canonicalize(p).unwrap();
            p.to_string_lossy()
                .trim_start_matches(r"\\?\")
                .to_lowercase()
        };
        normaliser(a) == normaliser(b)
    }

    #[test]
    fn pair_dans_le_meme_processus_des_deux_cotes() {
        let nom = NomPoint::nouveau(&format!("appelant-{}", std::process::id())).unwrap();
        let transport = super::super::TransportIpcNatif::nouveau();
        let mut ecouteur = transport.ecouter(&nom).unwrap();
        let serveur = thread::spawn(move || ecouteur.accepter().unwrap());
        let mut client = transport.connecter(&nom).unwrap();
        let mut cote_serveur = serveur.join().unwrap();

        let ident = IdentificationNative::nouvelle();
        let exe = std::env::current_exe().unwrap();
        for c in [&client, &cote_serveur] {
            let a = ident.identifier(c).unwrap();
            assert_eq!(a.pid, Some(std::process::id()));
            assert_eq!((a.uid, a.gid), (None, None));
            assert!(meme_chemin(a.executable.as_deref().unwrap(), &exe));
            assert_eq!(a.signature, EtatSignature::NonVerifiee);
        }
        // La connexion reste utilisable après identification.
        client.write_all(b"ok").unwrap();
        let mut t = [0u8; 2];
        cote_serveur.read_exact(&mut t).unwrap();
        assert_eq!(&t, b"ok");
    }

    #[test]
    fn pair_dans_un_autre_processus() {
        let nom = NomPoint::nouveau(&format!("appelant-enfant-{}", std::process::id())).unwrap();
        let transport = super::super::TransportIpcNatif::nouveau();
        let mut ecouteur = transport.ecouter(&nom).unwrap();
        // Le binaire de test se relance lui-même comme client.
        let mut enfant = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "natif::appelant::tests::auxiliaire_client",
                "--ignored",
                "--quiet",
            ])
            .env("PLATEFORME_TEST_TUBE", nom.comme_str())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut c = ecouteur.accepter().unwrap();
        let a = IdentificationNative::nouvelle().identifier(&c).unwrap();
        assert_eq!(a.pid, Some(enfant.id()));
        assert_ne!(a.pid, Some(std::process::id()));
        assert!(meme_chemin(
            a.executable.as_deref().unwrap(),
            &std::env::current_exe().unwrap()
        ));
        c.write_all(b"x").unwrap();
        assert!(enfant.wait().unwrap().success());
    }

    /// Client auxiliaire : ne fait rien hors de `pair_dans_un_autre_processus`.
    #[test]
    #[ignore = "auxiliaire lancé par pair_dans_un_autre_processus"]
    fn auxiliaire_client() {
        let Ok(nom) = std::env::var("PLATEFORME_TEST_TUBE") else {
            return;
        };
        let nom = NomPoint::nouveau(&nom).unwrap();
        let mut c = super::super::TransportIpcNatif::nouveau()
            .connecter(&nom)
            .unwrap();
        let mut t = [0u8; 1];
        c.read_exact(&mut t).unwrap();
    }
}
