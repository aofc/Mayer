//! Identité de l'appelant : SO_PEERCRED (Linux), getpeereid + LOCAL_PEERPID
//! (macOS). Windows et autres : non implémenté.

// getsockopt/getpeereid n'ont pas d'équivalent stable dans std.
#![allow(unsafe_code)]

use crate::ipc::GenreConnexion;
use crate::{Appelant, Connexion, Erreur, IdentificationAppelant};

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
    fn identifier(&self, connexion: &Connexion) -> Result<Appelant, Erreur> {
        match &connexion.genre {
            #[cfg(unix)]
            GenreConnexion::Unix(flux) => identifier_unix(flux),
            #[cfg(windows)]
            GenreConnexion::TubeNomme(_) => Err(Erreur::non_implemente(
                "IdentificationAppelant::identifier",
                "GetNamedPipeClientProcessId + vérification Authenticode de l'image",
            )),
            #[cfg(any(test, feature = "simulation"))]
            GenreConnexion::Simulee(_) => Err(Erreur::AppelantNonIdentifiable(
                "connexion simulée : utiliser IdentificationSimulee".into(),
            )),
        }
    }
}

#[cfg(target_os = "linux")]
fn identifier_unix(flux: &std::os::unix::net::UnixStream) -> Result<Appelant, Erreur> {
    use std::os::fd::AsRawFd;

    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let attendu = std::mem::size_of::<libc::ucred>();
    let mut longueur = libc::socklen_t::try_from(attendu)
        .map_err(|_| Erreur::DonneesInvalides("taille de ucred".into()))?;
    // SÉCURITÉ : le descripteur est valide (emprunté à `flux` pendant
    // l'appel) ; `cred` et `longueur` sont des variables locales valides dont
    // la taille est transmise ; le noyau n'écrit pas au-delà.
    let r = unsafe {
        libc::getsockopt(
            flux.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &mut longueur,
        )
    };
    if r != 0 {
        return Err(Erreur::systeme("getsockopt(SO_PEERCRED)"));
    }
    if usize::try_from(longueur).ok() != Some(attendu) {
        return Err(Erreur::AppelantNonIdentifiable(
            "réponse SO_PEERCRED tronquée".into(),
        ));
    }
    // PID 0 : pair hors de notre espace de noms PID, inconnu.
    let pid = u32::try_from(cred.pid).ok().filter(|&p| p != 0);
    // TODO : SO_PEERPIDFD (Linux ≥ 6.5) pour éliminer la course sur la
    // réutilisation du PID, puis vérification fs-verity de l'exécutable.
    let executable = pid.and_then(|p| std::fs::read_link(format!("/proc/{p}/exe")).ok());
    Ok(Appelant {
        pid,
        uid: Some(cred.uid),
        gid: Some(cred.gid),
        executable,
        signature: crate::EtatSignature::NonVerifiee,
    })
}

/// Compilé en CI macOS, non testé dans le bac à sable de développement.
#[cfg(target_os = "macos")]
fn identifier_unix(flux: &std::os::unix::net::UnixStream) -> Result<Appelant, Erreur> {
    use std::os::fd::AsRawFd;

    let fd = flux.as_raw_fd();
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    // SÉCURITÉ : descripteur valide emprunté à `flux` ; `uid` et `gid` sont
    // des variables locales valides écrites par getpeereid.
    if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
        return Err(Erreur::systeme("getpeereid"));
    }
    let mut pid: libc::pid_t = 0;
    let attendu = std::mem::size_of::<libc::pid_t>();
    let mut longueur = libc::socklen_t::try_from(attendu)
        .map_err(|_| Erreur::DonneesInvalides("taille de pid_t".into()))?;
    // SÉCURITÉ : descripteur valide ; `pid` et `longueur` sont des variables
    // locales valides dont la taille est transmise.
    let r = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&raw mut pid).cast(),
            &mut longueur,
        )
    };
    if r != 0 {
        return Err(Erreur::systeme("getsockopt(LOCAL_PEERPID)"));
    }
    let pid = u32::try_from(pid).ok().filter(|&p| p != 0);
    // TODO : LOCAL_PEERTOKEN (audit token) + SecCodeCopyGuestWithAttributes
    // pour lier la signature au processus sans course sur le PID.
    Ok(Appelant {
        pid,
        uid: Some(uid),
        gid: Some(gid),
        executable: None,
        signature: crate::EtatSignature::NonVerifiee,
    })
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn identifier_unix(_: &std::os::unix::net::UnixStream) -> Result<Appelant, Erreur> {
    Err(Erreur::non_implemente(
        "IdentificationAppelant::identifier",
        "getpeereid / LOCAL_PEERCRED",
    ))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};

    use super::*;

    #[test]
    fn so_peercred_sur_une_paire() {
        let (a, b) = UnixStream::pair().unwrap();
        let (a, mut b) = (Connexion::depuis_unix(a), Connexion::depuis_unix(b));
        let id = IdentificationNative::nouvelle().identifier(&a).unwrap();
        assert_eq!(id.pid, Some(std::process::id()));
        // SÉCURITÉ : getuid/getgid sans argument, ne peuvent échouer.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        assert_eq!(id.uid, Some(uid));
        assert_eq!(id.gid, Some(gid));
        assert_eq!(
            id.executable.unwrap().canonicalize().unwrap(),
            std::env::current_exe().unwrap().canonicalize().unwrap()
        );
        assert_eq!(id.signature, crate::EtatSignature::NonVerifiee);
        // La connexion reste utilisable.
        b.write_all(b"ok").unwrap();
        let mut t = [0u8; 2];
        let mut a = a;
        a.read_exact(&mut t).unwrap();
        assert_eq!(&t, b"ok");
    }

    #[test]
    fn so_peercred_depuis_un_autre_processus() {
        let dir = std::env::temp_dir().join(format!("plateforme-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let chemin = dir.join("s.sock");
        let _ = std::fs::remove_file(&chemin);
        let ecouteur = UnixListener::bind(&chemin).unwrap();
        // Le binaire de test se relance lui-même comme client.
        let mut enfant = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "natif::appelant::tests::auxiliaire_client",
                "--ignored",
                "--quiet",
            ])
            .env("PLATEFORME_TEST_SOCKET", &chemin)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let (flux, _) = ecouteur.accept().unwrap();
        let mut c = Connexion::depuis_unix(flux);
        let id = IdentificationNative::nouvelle().identifier(&c).unwrap();
        assert_eq!(id.pid, Some(enfant.id()));
        assert_ne!(id.pid, Some(std::process::id()));
        c.write_all(b"x").unwrap();
        assert!(enfant.wait().unwrap().success());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Client auxiliaire : ne fait rien hors de
    /// `so_peercred_depuis_un_autre_processus`.
    #[test]
    #[ignore = "auxiliaire lancé par so_peercred_depuis_un_autre_processus"]
    fn auxiliaire_client() {
        let Some(chemin) = std::env::var_os("PLATEFORME_TEST_SOCKET") else {
            return;
        };
        let mut s = UnixStream::connect(chemin).unwrap();
        let mut t = [0u8; 1];
        s.read_exact(&mut t).unwrap();
    }
}

/// Exécuté par la CI macOS seulement (non testable dans le bac à sable Linux).
#[cfg(all(test, target_os = "macos"))]
mod tests_macos {
    use std::os::unix::net::UnixStream;

    use super::*;

    #[test]
    fn getpeereid_et_local_peerpid_sur_une_paire() {
        let (a, _b) = UnixStream::pair().unwrap();
        let id = IdentificationNative::nouvelle()
            .identifier(&Connexion::depuis_unix(a))
            .unwrap();
        assert_eq!(id.pid, Some(std::process::id()));
        // SÉCURITÉ : getuid sans argument, ne peut échouer.
        assert_eq!(id.uid, Some(unsafe { libc::getuid() }));
        assert_eq!(id.signature, crate::EtatSignature::NonVerifiee);
    }
}
