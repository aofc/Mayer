//! Identité de l'appelant sous Linux : SO_PEERCRED, puis exécutable du pair
//! par `/proc/<pid>/exe`, lié au bon processus grâce à un pidfd.
//!
//! # La course sur le PID, et son atténuation
//!
//! SO_PEERCRED donne le PID, l'UID et le GID *du processus qui a appelé
//! `connect`*, figés à ce moment. Lire ensuite `/proc/<pid>/exe` est sujet à
//! une course : si le pair s'est terminé et a été récolté entre-temps, son
//! PID peut avoir été réattribué à un autre processus, dont on lirait
//! l'exécutable.
//!
//! Atténuation :
//! 1. obtenir un pidfd *du pair lui-même* : `SO_PEERPIDFD` (Linux ≥ 6.5),
//!    attribué par le noyau à partir de la socket, sans passer par le PID ;
//!    à défaut (noyau plus ancien), `pidfd_open(pid)` (Linux ≥ 5.3) ;
//! 2. vérifier que ce pidfd désigne bien le PID de SO_PEERCRED
//!    (`/proc/self/fdinfo/<pidfd>`, ligne `Pid:`) ;
//! 3. lire `/proc/<pid>/exe` ;
//! 4. *après* la lecture, vérifier par `pidfd_send_signal(pidfd, 0)` que le
//!    processus n'a pas été récolté. Un PID n'est réattribuable qu'après la
//!    récolte : si le processus du pidfd existe encore (même zombie), le PID
//!    lu à l'étape 3 était bien le sien pendant toute la lecture.
//!
//! Si une étape échoue parce que le pair est terminé, `executable` vaut
//! `None` (identité non établie), jamais un chemin douteux.
//!
//! Limites résiduelles, à connaître par toute politique d'accès :
//! - **noyau < 6.5** : entre `connect` et `pidfd_open`, le pair peut mourir et
//!   son PID être réattribué ; la fenêtre est courte (elle exige le tour
//!   complet de l'espace des PID) mais existe ;
//! - SO_PEERCRED désigne le processus qui a *connecté*, pas celui qui détient
//!   la socket maintenant : elle a pu être transmise (`SCM_RIGHTS`, `fork`),
//!   et le processus a pu faire `execve` depuis. `executable` est l'image
//!   *actuelle* de ce processus ;
//! - le chemin est relatif à l'espace de noms de montage du pair, peut finir
//!   par ` (deleted)`, et ne prouve rien du contenu : la vérification de
//!   l'exécutable (fs-verity) reste à faire, d'où
//!   [`EtatSignature::NonVerifiee`] ;
//! - `executable` vaut `None` si `/proc/<pid>/exe` n'est pas lisible : pair
//!   non vidable (PR_SET_DUMPABLE = 0) d'un autre utilisateur, `hidepid`…

// getsockopt, pidfd_open et pidfd_send_signal n'ont pas d'équivalent dans std.
#![allow(unsafe_code)]

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

use crate::ipc::GenreConnexion;
use crate::{Appelant, Connexion, Erreur, EtatSignature, IdentificationAppelant};

/// `SO_PEERPIDFD` (Linux ≥ 6.5) : 77 dans `asm-generic/socket.h`, valeur
/// reprise par toutes les architectures sauf sparc, alpha et parisc (non
/// prises en charge par Mayer).
const SO_PEERPIDFD: libc::c_int = 77;

/// Identification native du pair d'une connexion IPC (Linux).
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
            GenreConnexion::Unix(flux) => identifier_unix(flux),
            #[cfg(any(test, feature = "simulation"))]
            GenreConnexion::Simulee(_) => Err(Erreur::AppelantNonIdentifiable(
                "connexion simulée : utiliser IdentificationSimulee".into(),
            )),
        }
    }
}

fn identifier_unix(flux: &UnixStream) -> Result<Appelant, Erreur> {
    let fd = flux.as_raw_fd();
    let cred = pair_ucred(fd)?;
    // PID 0 : pair hors de notre espace de noms PID, inconnu.
    let pid = u32::try_from(cred.pid).ok().filter(|&p| p != 0);
    let executable = match pid {
        Some(p) => executable_lie(fd, p)?,
        None => None,
    };
    Ok(Appelant {
        pid,
        uid: Some(cred.uid),
        gid: Some(cred.gid),
        executable,
        signature: EtatSignature::NonVerifiee,
    })
}

/// SO_PEERCRED.
fn pair_ucred(fd: RawFd) -> Result<libc::ucred, Erreur> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let attendu = std::mem::size_of::<libc::ucred>();
    let mut longueur = libc::socklen_t::try_from(attendu)
        .map_err(|_| Erreur::DonneesInvalides("taille de ucred".into()))?;
    // SÉCURITÉ : `fd` est un descripteur valide emprunté à la connexion
    // pendant l'appel ; `cred` et `longueur` sont des variables locales dont
    // la taille est transmise : le noyau n'écrit pas au-delà.
    let r = unsafe {
        libc::getsockopt(
            fd,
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
    Ok(cred)
}

/// Résultat de la demande d'un pidfd du pair.
enum PidfdPair {
    /// pidfd attribué par le noyau à partir de la socket (sans course).
    Obtenu(OwnedFd),
    /// Le pair n'existe plus (ou n'a plus de processus) : identité non établie.
    Termine,
    /// SO_PEERPIDFD inconnu de ce noyau (< 6.5).
    NonPrisEnCharge,
}

/// SO_PEERPIDFD.
fn pidfd_du_pair(fd: RawFd) -> Result<PidfdPair, Erreur> {
    let mut pidfd: libc::c_int = -1;
    let attendu = std::mem::size_of::<libc::c_int>();
    let mut longueur = libc::socklen_t::try_from(attendu)
        .map_err(|_| Erreur::DonneesInvalides("taille de c_int".into()))?;
    // SÉCURITÉ : descripteur valide emprunté ; `pidfd` et `longueur` sont
    // des variables locales dont la taille est transmise.
    let r = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            SO_PEERPIDFD,
            (&raw mut pidfd).cast(),
            &mut longueur,
        )
    };
    if r != 0 {
        let e = io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(libc::ENOPROTOOPT) => Ok(PidfdPair::NonPrisEnCharge),
            // ESRCH / EINVAL : pair récolté ; ENODATA : aucun PID associé.
            Some(libc::ESRCH | libc::EINVAL | libc::ENODATA) => Ok(PidfdPair::Termine),
            _ => Err(Erreur::Systeme {
                operation: "getsockopt(SO_PEERPIDFD)",
                source: e,
            }),
        };
    }
    if pidfd < 0 || usize::try_from(longueur).ok() != Some(attendu) {
        return Err(Erreur::AppelantNonIdentifiable(
            "réponse SO_PEERPIDFD invalide".into(),
        ));
    }
    // SÉCURITÉ : le noyau vient de créer ce descripteur (O_CLOEXEC) pour
    // nous ; personne d'autre ne le possède, OwnedFd le fermera une fois.
    Ok(PidfdPair::Obtenu(unsafe { OwnedFd::from_raw_fd(pidfd) }))
}

/// pidfd_open(pid) : repli pour les noyaux sans SO_PEERPIDFD, sujet à la
/// course décrite en tête de module. `None` si le processus n'existe plus.
fn pidfd_par_pid(pid: u32) -> Result<Option<OwnedFd>, Erreur> {
    let pid =
        libc::pid_t::try_from(pid).map_err(|_| Erreur::DonneesInvalides(format!("PID {pid}")))?;
    let zero: libc::c_uint = 0;
    // SÉCURITÉ : pidfd_open ne prend que des entiers et renvoie un nouveau
    // descripteur (O_CLOEXEC) ou -1.
    let r = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, zero) };
    if r < 0 {
        return match io::Error::last_os_error().raw_os_error() {
            Some(libc::ESRCH) => Ok(None),
            _ => Err(Erreur::systeme("pidfd_open")),
        };
    }
    let brut = RawFd::try_from(r)
        .map_err(|_| Erreur::AppelantNonIdentifiable("pidfd hors bornes".into()))?;
    // SÉCURITÉ : descripteur tout juste créé par le noyau pour nous seuls.
    Ok(Some(unsafe { OwnedFd::from_raw_fd(brut) }))
}

/// PID désigné par un pidfd, d'après `/proc/self/fdinfo` : `Some(pid)`,
/// `None` si le processus a été récolté (`-1`) ou est hors de notre espace
/// de noms PID (`0`).
fn pid_du_pidfd(pidfd: &OwnedFd) -> Result<Option<u32>, Erreur> {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))?;
    let valeur = info
        .lines()
        .find_map(|l| l.strip_prefix("Pid:"))
        .ok_or_else(|| Erreur::AppelantNonIdentifiable("fdinfo du pidfd sans Pid".into()))?;
    let pid: i64 = valeur
        .trim()
        .parse()
        .map_err(|_| Erreur::AppelantNonIdentifiable("Pid illisible dans fdinfo".into()))?;
    Ok(u32::try_from(pid).ok().filter(|&p| p != 0))
}

/// Vrai si le processus du pidfd n'a pas été récolté (il peut être zombie :
/// son PID n'est alors pas réattribuable).
fn processus_present(pidfd: &OwnedFd) -> Result<bool, Erreur> {
    let nul: libc::c_int = 0;
    let sans_info: *const libc::siginfo_t = std::ptr::null();
    let drapeaux: libc::c_uint = 0;
    // SÉCURITÉ : pidfd valide possédé par l'appelant ; le signal 0 n'envoie
    // rien (vérification d'existence et de droits seulement) ; info nulle
    // est explicitement permise.
    let r = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            nul,
            sans_info,
            drapeaux,
        )
    };
    if r == 0 {
        return Ok(true);
    }
    match io::Error::last_os_error().raw_os_error() {
        Some(libc::ESRCH) => Ok(false),
        // Le processus existe mais nous n'avons pas le droit de le signaler.
        Some(libc::EPERM) => Ok(true),
        _ => Err(Erreur::systeme("pidfd_send_signal")),
    }
}

/// Exécutable du pair de PID `pid`, lié à ce processus par un pidfd.
fn executable_lie(fd: RawFd, pid: u32) -> Result<Option<PathBuf>, Erreur> {
    let pidfd = match pidfd_du_pair(fd)? {
        PidfdPair::Obtenu(p) => p,
        PidfdPair::Termine => return Ok(None),
        PidfdPair::NonPrisEnCharge => match pidfd_par_pid(pid)? {
            Some(p) => p,
            None => return Ok(None),
        },
    };
    match pid_du_pidfd(&pidfd)? {
        Some(p) if p == pid => {}
        None => return Ok(None),
        Some(autre) => {
            return Err(Erreur::AppelantNonIdentifiable(format!(
                "pidfd du pair ({autre}) et SO_PEERCRED ({pid}) divergent"
            )));
        }
    }
    let Ok(chemin) = std::fs::read_link(format!("/proc/{pid}/exe")) else {
        return Ok(None);
    };
    // Après la lecture : le PID n'a pas pu changer de propriétaire.
    if !processus_present(&pidfd)? {
        return Ok(None);
    }
    Ok(Some(chemin))
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::path::Path;

    use super::*;
    use crate::natif::linux::TransportIpcNatif;
    use crate::natif::linux::essais::{RepTemp, relancer};
    use crate::{NomPoint, TransportIpc};

    fn canon(p: &Path) -> PathBuf {
        p.canonicalize().unwrap()
    }

    fn nom() -> NomPoint {
        NomPoint::nouveau("coffre").unwrap()
    }

    #[test]
    fn paire_dans_le_meme_processus() {
        let (a, b) = UnixStream::pair().unwrap();
        let (a, mut b) = (Connexion::depuis_unix(a), Connexion::depuis_unix(b));
        let id = IdentificationNative::nouvelle().identifier(&a).unwrap();
        assert_eq!(id.pid, Some(std::process::id()));
        // SÉCURITÉ : getuid/getgid sans argument, ne peuvent échouer.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        assert_eq!((id.uid, id.gid), (Some(uid), Some(gid)));
        assert_eq!(
            canon(&id.executable.unwrap()),
            canon(&std::env::current_exe().unwrap())
        );
        assert_eq!(id.signature, EtatSignature::NonVerifiee);
        // La connexion reste utilisable.
        b.write_all(b"ok").unwrap();
        let mut t = [0u8; 2];
        let mut a = a;
        a.read_exact(&mut t).unwrap();
        assert_eq!(&t, b"ok");
    }

    /// Le client est une *copie* du binaire de test, sous un autre nom :
    /// l'exécutable rapporté est bien celui du pair, pas le nôtre. Le client
    /// identifie aussi le serveur (nous).
    #[test]
    fn autre_processus_autre_executable() {
        let rep = RepTemp::nouveau("appelant");
        let copie = rep.0.join("client-copie");
        std::fs::copy(std::env::current_exe().unwrap(), &copie).unwrap();
        let t = TransportIpcNatif::avec_parent(&rep.0);
        let mut e = t.ecouter(&nom()).unwrap();
        let pid_parent = std::process::id().to_string();
        let mut commande = std::process::Command::new(&copie);
        commande
            .args([
                "--exact",
                "natif::linux::appelant::tests::auxiliaire_client",
                "--ignored",
                "--quiet",
            ])
            .env("PLATEFORME_TEST_PARENT", &rep.0)
            .env("PLATEFORME_TEST_PID_SERVEUR", &pid_parent)
            .stdout(std::process::Stdio::null());
        // ETXTBSY : un enfant lancé par un autre test entre fork et execve
        // peut encore détenir le descripteur d'écriture de la copie.
        let mut enfant = (0..50)
            .find_map(|_| match commande.spawn() {
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    None
                }
                r => Some(r.unwrap()),
            })
            .unwrap();
        let mut c = e.accepter().unwrap();
        let id = IdentificationNative::nouvelle().identifier(&c).unwrap();
        assert_eq!(id.pid, Some(enfant.id()));
        assert_eq!(canon(&id.executable.unwrap()), canon(&copie));
        c.write_all(b"x").unwrap();
        let mut fin = [0u8; 1];
        c.read_exact(&mut fin).unwrap();
        assert_eq!(&fin, b"y");
        assert!(enfant.wait().unwrap().success());
    }

    #[test]
    #[ignore = "auxiliaire lancé par autre_processus_autre_executable"]
    fn auxiliaire_client() {
        let Some(parent) = std::env::var_os("PLATEFORME_TEST_PARENT") else {
            return;
        };
        let pid_serveur: u32 = std::env::var("PLATEFORME_TEST_PID_SERVEUR")
            .unwrap()
            .parse()
            .unwrap();
        let mut c = TransportIpcNatif::avec_parent(PathBuf::from(parent))
            .connecter(&nom())
            .unwrap();
        let mut t = [0u8; 1];
        c.read_exact(&mut t).unwrap();
        let id = IdentificationNative::nouvelle().identifier(&c).unwrap();
        assert_eq!(id.pid, Some(pid_serveur));
        assert!(id.executable.is_some());
        c.write_all(b"y").unwrap();
    }

    /// Pair terminé et récolté avant l'identification : PID et UID restent
    /// ceux de la connexion, mais l'exécutable n'est pas inventé.
    #[test]
    fn pair_recolte_executable_absent() {
        let rep = RepTemp::nouveau("recolte");
        let t = TransportIpcNatif::avec_parent(&rep.0);
        let mut e = t.ecouter(&nom()).unwrap();
        let mut enfant = relancer(
            "natif::linux::appelant::tests::auxiliaire_connecte_et_sort",
            &[("PLATEFORME_TEST_PARENT", rep.0.as_os_str())],
        );
        let pid = enfant.id();
        // Récolte : le PID devient réattribuable.
        assert!(enfant.wait().unwrap().success());
        let c = e.accepter().unwrap();
        let id = IdentificationNative::nouvelle().identifier(&c).unwrap();
        assert_eq!(id.pid, Some(pid));
        assert_eq!(id.executable, None);
    }

    #[test]
    #[ignore = "auxiliaire lancé par pair_recolte_executable_absent"]
    fn auxiliaire_connecte_et_sort() {
        let Some(parent) = std::env::var_os("PLATEFORME_TEST_PARENT") else {
            return;
        };
        // La connexion attend dans la file de l'écouteur ; on sort aussitôt.
        let _c = TransportIpcNatif::avec_parent(PathBuf::from(parent))
            .connecter(&nom())
            .unwrap();
    }

    #[test]
    fn so_peerpidfd_designe_le_pair() {
        let (a, _b) = UnixStream::pair().unwrap();
        match pidfd_du_pair(a.as_raw_fd()).unwrap() {
            PidfdPair::Obtenu(p) => {
                assert_eq!(pid_du_pidfd(&p).unwrap(), Some(std::process::id()));
                assert!(processus_present(&p).unwrap());
            }
            PidfdPair::NonPrisEnCharge => {
                eprintln!("noyau sans SO_PEERPIDFD : repli pidfd_open seul vérifié");
            }
            PidfdPair::Termine => panic!("le pair (nous) est vivant"),
        }
    }

    #[test]
    fn repli_pidfd_open() {
        let p = pidfd_par_pid(std::process::id()).unwrap().unwrap();
        assert_eq!(pid_du_pidfd(&p).unwrap(), Some(std::process::id()));
        assert!(processus_present(&p).unwrap());
        // Processus récolté : pidfd du processus, puis plus aucun.
        let mut enfant = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        let pidfd = pidfd_par_pid(enfant.id()).unwrap().unwrap();
        enfant.wait().unwrap();
        assert!(!processus_present(&pidfd).unwrap());
        assert_eq!(pid_du_pidfd(&pidfd).unwrap(), None);
    }
}
