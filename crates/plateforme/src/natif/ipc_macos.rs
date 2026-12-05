//! Transport IPC macOS : socket Unix dans un répertoire privé (0700).
//!
//! Compilé pour `aarch64-apple-darwin` dans le bac à sable de
//! développement (Linux) ; les tests ne s'exécutent qu'en CI macOS.
//!
//! # Emplacement
//!
//! `<racine>/mayer/<nom>`, où `<racine>` est par défaut le répertoire
//! temporaire propre à l'utilisateur (`confstr(_CS_DARWIN_USER_TEMP_DIR)`,
//! `/var/folders/xx/…/T/`, 0700, créé par le système) et non `$TMPDIR`,
//! modifiable par l'environnement. `/tmp`, partagé, permettrait à un autre
//! utilisateur d'occuper le nom à l'avance (déni de service).
//!
//! Sous macOS, `sun_path` fait **104 octets**, NUL compris : le chemin
//! complet doit tenir en 103 octets, sinon [`Erreur::DonneesInvalides`]
//! explicite (pas de troncature). Avec la racine habituelle (~49 octets) et
//! `mayer/` (6), un [`NomPoint`] de 48 caractères tient tout juste : c'est
//! pourquoi la socket n'a pas de suffixe.
//!
//! Une application sous App Sandbox reçoit de `confstr` le `tmp` de son
//! conteneur : application et coffre devront alors partager un conteneur de
//! groupe ([`TransportIpcNatif::avec_racine`]).
//!
//! # Vérifications
//!
//! - racine : répertoire réel (pas un lien symbolique), propriété de
//!   l'utilisateur effectif ou de root, non inscriptible par groupe/autres
//!   sauf bit collant ;
//! - `mayer/` : créé en 0700 (jamais élargi par l'umask), puis vérifié par
//!   `lstat` : répertoire réel, propriété de l'utilisateur effectif, aucun
//!   droit pour groupe/autres. Un répertoire existant non conforme est
//!   refusé, jamais corrigé en silence ;
//! - exclusivité : verrou `flock` sur `<nom>.verrou` tenu par l'écouteur ;
//!   une socket restante d'un écouteur mort est alors retirée sans risque ;
//! - socket : 0600 après `bind` ; à la connexion, propriétaire vérifié puis
//!   UID du serveur recoupé par `getpeereid` ;
//! - `SO_NOSIGPIPE` sur chaque connexion : écrire vers un pair parti rend
//!   `EPIPE` au lieu de tuer le processus.
//!
//! Le chemin passé à `bind`/`connect` reste résolu par le noyau : la
//! fenêtre entre vérification et usage n'est exploitable que par qui peut
//! écrire dans la racine, c'est-à-dire l'utilisateur lui-même ou root.

// lstat/getpeereid/setsockopt/confstr sans équivalent complet dans std.
#![allow(unsafe_code)]

use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use crate::{Connexion, Ecouteur, Erreur, NomPoint, TransportIpc};

/// Taille de `sockaddr_un.sun_path` sous macOS, NUL compris.
const TAILLE_SUN_PATH: usize = 104;
const _: () = assert!(std::mem::size_of::<libc::sockaddr_un>() == 2 + TAILLE_SUN_PATH);

/// Sous-répertoire privé de Mayer dans la racine.
const REPERTOIRE: &str = "mayer";

/// Transport IPC natif : sockets Unix dans un répertoire privé.
#[derive(Debug, Clone, Default)]
pub struct TransportIpcNatif {
    /// `None` : répertoire temporaire de l'utilisateur, résolu à l'usage.
    racine: Option<PathBuf>,
}

impl TransportIpcNatif {
    /// Racine par défaut : répertoire temporaire propre à l'utilisateur.
    pub fn nouveau() -> Self {
        TransportIpcNatif { racine: None }
    }

    /// Racine explicite (conteneur de groupe d'App Sandbox, tests). Les
    /// mêmes vérifications s'appliquent.
    pub fn avec_racine(racine: impl Into<PathBuf>) -> Self {
        TransportIpcNatif {
            racine: Some(racine.into()),
        }
    }

    fn racine(&self) -> Result<PathBuf, Erreur> {
        match &self.racine {
            Some(r) => Ok(r.clone()),
            None => repertoire_temporaire_utilisateur(),
        }
    }

    /// Répertoire privé, créé au besoin si `creer`.
    fn repertoire(&self, creer: bool) -> Result<PathBuf, Erreur> {
        let racine = self.racine()?;
        verifier_racine(&racine)?;
        let rep = racine.join(REPERTOIRE);
        if creer {
            match DirBuilder::new().mode(0o700).create(&rep) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        verifier_repertoire_prive(&rep)?;
        Ok(rep)
    }
}

/// `confstr(_CS_DARWIN_USER_TEMP_DIR)`.
fn repertoire_temporaire_utilisateur() -> Result<PathBuf, Erreur> {
    let mut tampon = vec![0u8; 1024];
    // SÉCURITÉ : `tampon` est valide pour `tampon.len()` octets, taille
    // transmise ; confstr y écrit au plus autant d'octets, NUL compris, et
    // renvoie la taille nécessaire (NUL compris) ou 0 en cas d'erreur.
    let n = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_TEMP_DIR,
            tampon.as_mut_ptr().cast(),
            tampon.len(),
        )
    };
    if n == 0 {
        return Err(Erreur::systeme("confstr(_CS_DARWIN_USER_TEMP_DIR)"));
    }
    if n > tampon.len() {
        return Err(Erreur::Indisponible(
            "répertoire temporaire de l'utilisateur : chemin trop long".into(),
        ));
    }
    tampon.truncate(n - 1);
    if tampon.is_empty() || tampon.contains(&0) || tampon.first() != Some(&b'/') {
        return Err(Erreur::Indisponible(
            "répertoire temporaire de l'utilisateur invalide".into(),
        ));
    }
    Ok(PathBuf::from(OsStr::from_bytes(&tampon)))
}

fn euid() -> u32 {
    // SÉCURITÉ : geteuid ne prend aucun argument et ne peut échouer.
    unsafe { libc::geteuid() }
}

fn refus(chemin: &Path, raison: &str) -> Erreur {
    Erreur::Indisponible(format!("{} : {raison}", chemin.display()))
}

fn lstat(chemin: &Path) -> Result<fs::Metadata, Erreur> {
    fs::symlink_metadata(chemin).map_err(Erreur::from)
}

fn verifier_racine(racine: &Path) -> Result<(), Erreur> {
    if !racine.is_absolute() {
        return Err(Erreur::DonneesInvalides(format!(
            "racine IPC non absolue : {}",
            racine.display()
        )));
    }
    let m = lstat(racine)?;
    if !m.file_type().is_dir() {
        return Err(refus(racine, "la racine IPC n'est pas un répertoire réel"));
    }
    if m.uid() != euid() && m.uid() != 0 {
        return Err(refus(racine, "racine IPC d'un autre utilisateur"));
    }
    let collant = m.mode() & u32::from(libc::S_ISVTX) != 0;
    if m.mode() & 0o022 != 0 && !collant {
        return Err(refus(
            racine,
            "racine IPC inscriptible par d'autres sans bit collant",
        ));
    }
    Ok(())
}

fn verifier_repertoire_prive(rep: &Path) -> Result<(), Erreur> {
    let m = match lstat(rep) {
        Ok(m) => m,
        Err(Erreur::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
            return Err(Erreur::PointIpcIntrouvable(rep.display().to_string()));
        }
        Err(e) => return Err(e),
    };
    if !m.file_type().is_dir() {
        return Err(refus(rep, "n'est pas un répertoire réel"));
    }
    if m.uid() != euid() {
        return Err(refus(rep, "répertoire IPC d'un autre utilisateur"));
    }
    if m.mode() & 0o077 != 0 {
        return Err(refus(
            rep,
            &format!(
                "droits {:o} : le répertoire IPC doit être 0700",
                m.mode() & 0o7777
            ),
        ));
    }
    Ok(())
}

/// Chemin de la socket, refusé s'il ne tient pas dans `sun_path`.
fn chemin_socket(rep: &Path, nom: &NomPoint) -> Result<PathBuf, Erreur> {
    let chemin = rep.join(nom.comme_str());
    let n = chemin.as_os_str().as_bytes().len();
    if n >= TAILLE_SUN_PATH {
        return Err(Erreur::DonneesInvalides(format!(
            "chemin de socket trop long ({n} octets, au plus {} sous macOS) : {}",
            TAILLE_SUN_PATH - 1,
            chemin.display()
        )));
    }
    Ok(chemin)
}

/// `SO_NOSIGPIPE` : EPIPE au lieu de SIGPIPE.
fn sans_sigpipe(fd: RawFd) -> Result<(), Erreur> {
    let un: libc::c_int = 1;
    let taille = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
        .map_err(|_| Erreur::DonneesInvalides("taille de c_int".into()))?;
    // SÉCURITÉ : `fd` est emprunté à une socket vivante ; `un` est un entier
    // local lu pendant l'appel, de taille transmise.
    let r = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_NOSIGPIPE,
            (&raw const un).cast(),
            taille,
        )
    };
    if r != 0 {
        return Err(Erreur::systeme("setsockopt(SO_NOSIGPIPE)"));
    }
    Ok(())
}

/// UID effectif du pair, figé au connect/listen.
fn uid_pair(fd: RawFd) -> Result<u32, Erreur> {
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    // SÉCURITÉ : `fd` est emprunté à une socket vivante ; `uid` et `gid` sont
    // des variables locales valides écrites par getpeereid.
    if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
        return Err(Erreur::systeme("getpeereid"));
    }
    Ok(uid)
}

struct EcouteurNatif {
    ecouteur: UnixListener,
    chemin: PathBuf,
    /// (périphérique, inœud) de la socket créée, pour ne retirer qu'elle.
    identite: (u64, u64),
    /// Tenu (flock) pendant toute la vie de l'écouteur.
    _verrou: File,
}

impl Ecouteur for EcouteurNatif {
    fn accepter(&mut self) -> Result<Connexion, Erreur> {
        let (flux, _) = self.ecouteur.accept()?;
        sans_sigpipe(flux.as_raw_fd())?;
        Ok(Connexion::depuis_unix(flux))
    }
}

impl Drop for EcouteurNatif {
    fn drop(&mut self) {
        // Retirer la socket seulement si c'est toujours la nôtre. Le fichier
        // de verrou reste : le retirer pendant qu'il est tenu ouvrirait une
        // course avec un nouvel écouteur.
        if let Ok(m) = fs::symlink_metadata(&self.chemin)
            && (m.dev(), m.ino()) == self.identite
        {
            let _ = fs::remove_file(&self.chemin);
        }
    }
}

impl TransportIpc for TransportIpcNatif {
    fn ecouter(&self, nom: &NomPoint) -> Result<Box<dyn Ecouteur>, Erreur> {
        let rep = self.repertoire(true)?;
        let chemin = chemin_socket(&rep, nom)?;

        let verrou = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(rep.join(format!("{}.verrou", nom.comme_str())))?;
        if !verrou.metadata()?.file_type().is_file() {
            return Err(refus(&rep, "fichier de verrou IPC invalide"));
        }
        match verrou.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(Erreur::Indisponible(format!(
                    "point IPC déjà en écoute : {}",
                    nom.comme_str()
                )));
            }
            Err(TryLockError::Error(e)) => return Err(e.into()),
        }

        // Verrou obtenu : une socket restante vient d'un écouteur mort.
        match fs::symlink_metadata(&chemin) {
            Ok(m) if m.file_type().is_socket() && m.uid() == euid() => {
                fs::remove_file(&chemin)?;
            }
            Ok(_) => {
                return Err(refus(
                    &chemin,
                    "occupé par autre chose qu'une socket de l'utilisateur",
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }

        let ecouteur = UnixListener::bind(&chemin)?;
        let m = fs::symlink_metadata(&chemin)?;
        let identite = (m.dev(), m.ino());
        let ecouteur = EcouteurNatif {
            ecouteur,
            chemin,
            identite,
            _verrou: verrou,
        };
        // Défense en profondeur : le répertoire 0700 suffit déjà.
        fs::set_permissions(&ecouteur.chemin, fs::Permissions::from_mode(0o600))?;
        Ok(Box::new(ecouteur))
    }

    fn connecter(&self, nom: &NomPoint) -> Result<Connexion, Erreur> {
        let introuvable = || Erreur::PointIpcIntrouvable(nom.comme_str().into());
        let rep = match self.repertoire(false) {
            Err(Erreur::PointIpcIntrouvable(_)) => return Err(introuvable()),
            autre => autre?,
        };
        let chemin = chemin_socket(&rep, nom)?;
        match fs::symlink_metadata(&chemin) {
            Ok(m) if m.file_type().is_socket() && m.uid() == euid() => {}
            Ok(_) => return Err(refus(&chemin, "n'est pas une socket de l'utilisateur")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(introuvable()),
            Err(e) => return Err(e.into()),
        }
        let flux = match UnixStream::connect(&chemin) {
            Ok(f) => f,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
            {
                return Err(introuvable());
            }
            Err(e) => return Err(e.into()),
        };
        let uid = uid_pair(flux.as_raw_fd())?;
        if uid != euid() {
            return Err(Erreur::AppelantNonIdentifiable(format!(
                "le serveur IPC {} appartient à l'UID {uid}",
                nom.comme_str()
            )));
        }
        sans_sigpipe(flux.as_raw_fd())?;
        Ok(Connexion::depuis_unix(flux))
    }
}

/// Exécutés par la CI macOS seulement (non exécutables dans le bac à sable
/// Linux, où ils sont seulement compilés pour la cible macOS).
#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;
    use crate::IdentificationAppelant;
    use crate::natif::IdentificationNative;

    /// Racine privée et courte, propre à chaque test.
    struct Racine(PathBuf);

    impl Racine {
        fn nouvelle() -> Self {
            static N: AtomicU32 = AtomicU32::new(0);
            let n = N.fetch_add(1, Ordering::Relaxed);
            let d = std::env::temp_dir().join(format!("pfi-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&d);
            DirBuilder::new().mode(0o700).create(&d).unwrap();
            Racine(d)
        }

        fn transport(&self) -> TransportIpcNatif {
            TransportIpcNatif::avec_racine(&self.0)
        }
    }

    impl Drop for Racine {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn nom(n: &str) -> NomPoint {
        NomPoint::nouveau(n).unwrap()
    }

    #[test]
    fn echo_et_identification() {
        let r = Racine::nouvelle();
        let t = r.transport();
        let mut e = t.ecouter(&nom("coffre")).unwrap();
        let serveur = std::thread::spawn(move || {
            let mut c = e.accepter().unwrap();
            let id = IdentificationNative::nouvelle().identifier(&c).unwrap();
            let mut tampon = [0u8; 5];
            c.read_exact(&mut tampon).unwrap();
            c.write_all(&tampon).unwrap();
            id
        });
        let mut c = t.connecter(&nom("coffre")).unwrap();
        c.write_all(b"salut").unwrap();
        let mut retour = [0u8; 5];
        c.read_exact(&mut retour).unwrap();
        assert_eq!(&retour, b"salut");
        let id = serveur.join().unwrap();
        assert_eq!(id.pid, Some(std::process::id()));
        assert_eq!(id.uid, Some(euid()));
        assert_eq!(
            id.executable.unwrap().canonicalize().unwrap(),
            std::env::current_exe().unwrap().canonicalize().unwrap()
        );
    }

    #[test]
    fn droits_du_repertoire_et_de_la_socket() {
        let r = Racine::nouvelle();
        let _e = r.transport().ecouter(&nom("agent")).unwrap();
        let rep = fs::symlink_metadata(r.0.join(REPERTOIRE)).unwrap();
        assert_eq!(rep.mode() & 0o777, 0o700);
        assert_eq!(rep.uid(), euid());
        let s = fs::symlink_metadata(r.0.join(REPERTOIRE).join("agent")).unwrap();
        assert!(s.file_type().is_socket());
        assert_eq!(s.mode() & 0o777, 0o600);
    }

    #[test]
    fn un_seul_ecouteur_puis_reprise() {
        let r = Racine::nouvelle();
        let t = r.transport();
        let e = t.ecouter(&nom("coffre")).unwrap();
        assert!(matches!(
            t.ecouter(&nom("coffre")),
            Err(Erreur::Indisponible(_))
        ));
        drop(e);
        assert!(!r.0.join(REPERTOIRE).join("coffre").exists());
        let _e = t.ecouter(&nom("coffre")).unwrap();
        t.connecter(&nom("coffre")).unwrap();
    }

    /// Socket laissée par un écouteur mort (verrou libre) : remplacée.
    #[test]
    fn socket_orpheline_remplacee() {
        let r = Racine::nouvelle();
        let t = r.transport();
        drop(t.ecouter(&nom("coffre")).unwrap());
        let orpheline = UnixListener::bind(r.0.join(REPERTOIRE).join("coffre")).unwrap();
        drop(orpheline);
        assert!(matches!(
            t.connecter(&nom("coffre")),
            Err(Erreur::PointIpcIntrouvable(_))
        ));
        let _e = t.ecouter(&nom("coffre")).unwrap();
        t.connecter(&nom("coffre")).unwrap();
    }

    #[test]
    fn point_introuvable() {
        let r = Racine::nouvelle();
        let t = r.transport();
        // Répertoire privé absent.
        assert!(matches!(
            t.connecter(&nom("coffre")),
            Err(Erreur::PointIpcIntrouvable(_))
        ));
        // Répertoire présent, socket absente.
        let _e = t.ecouter(&nom("autre")).unwrap();
        assert!(matches!(
            t.connecter(&nom("coffre")),
            Err(Erreur::PointIpcIntrouvable(_))
        ));
    }

    #[test]
    fn repertoire_trop_ouvert_refuse() {
        let r = Racine::nouvelle();
        DirBuilder::new()
            .mode(0o755)
            .create(r.0.join(REPERTOIRE))
            .unwrap();
        fs::set_permissions(r.0.join(REPERTOIRE), fs::Permissions::from_mode(0o755)).unwrap();
        let t = r.transport();
        assert!(matches!(
            t.ecouter(&nom("coffre")),
            Err(Erreur::Indisponible(_))
        ));
        assert!(matches!(
            t.connecter(&nom("coffre")),
            Err(Erreur::Indisponible(_))
        ));
        // Pas de correction silencieuse.
        let m = fs::symlink_metadata(r.0.join(REPERTOIRE)).unwrap();
        assert_eq!(m.mode() & 0o777, 0o755);
    }

    #[test]
    fn lien_symbolique_refuse() {
        let r = Racine::nouvelle();
        let cible = r.0.join("ailleurs");
        DirBuilder::new().mode(0o700).create(&cible).unwrap();
        std::os::unix::fs::symlink(&cible, r.0.join(REPERTOIRE)).unwrap();
        assert!(matches!(
            r.transport().ecouter(&nom("coffre")),
            Err(Erreur::Indisponible(_))
        ));
        // Racine elle-même en lien symbolique.
        let lien = r.0.join("lien");
        std::os::unix::fs::symlink(&cible, &lien).unwrap();
        assert!(matches!(
            TransportIpcNatif::avec_racine(&lien).ecouter(&nom("coffre")),
            Err(Erreur::Indisponible(_))
        ));
    }

    #[test]
    fn racine_inscriptible_refusee() {
        let r = Racine::nouvelle();
        fs::set_permissions(&r.0, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            r.transport().ecouter(&nom("coffre")),
            Err(Erreur::Indisponible(_))
        ));
        // Avec bit collant (comme /tmp) : acceptée.
        fs::set_permissions(&r.0, fs::Permissions::from_mode(0o1777)).unwrap();
        let _e = r.transport().ecouter(&nom("coffre")).unwrap();
    }

    #[test]
    fn autre_chose_qu_une_socket_refuse() {
        let r = Racine::nouvelle();
        let t = r.transport();
        drop(t.ecouter(&nom("x")).unwrap());
        fs::write(r.0.join(REPERTOIRE).join("coffre"), b"").unwrap();
        assert!(matches!(
            t.ecouter(&nom("coffre")),
            Err(Erreur::Indisponible(_))
        ));
        assert!(matches!(
            t.connecter(&nom("coffre")),
            Err(Erreur::Indisponible(_))
        ));
    }

    #[test]
    fn chemin_trop_long_refuse() {
        let r = Racine::nouvelle();
        let profond = r.0.join("a".repeat(60));
        DirBuilder::new().mode(0o700).create(&profond).unwrap();
        let t = TransportIpcNatif::avec_racine(&profond);
        let long = nom(&"n".repeat(48));
        let e = t.ecouter(&long).err().unwrap();
        assert!(matches!(e, Erreur::DonneesInvalides(_)), "{e:?}");
        assert!(e.to_string().contains("104") || e.to_string().contains("103"));
        assert!(matches!(
            t.connecter(&long),
            Err(Erreur::DonneesInvalides(_))
        ));
    }

    #[test]
    fn racine_par_defaut() {
        let racine = repertoire_temporaire_utilisateur().unwrap();
        assert!(racine.is_absolute());
        verifier_racine(&racine).unwrap();
        // Le nom le plus long tient avec la racine habituelle.
        let rep = racine.join(REPERTOIRE);
        assert!(
            chemin_socket(&rep, &nom(&"n".repeat(48))).is_ok(),
            "{racine:?}"
        );
        // Bout à bout avec un nom propre à ce processus.
        let n = nom(&format!("test-{}", std::process::id()));
        let t = TransportIpcNatif::nouveau();
        let e = t.ecouter(&n).unwrap();
        t.connecter(&n).unwrap();
        drop(e);
        assert!(!rep.join(n.comme_str()).exists());
        // Le verrou reste par conception ; le test le retire.
        fs::remove_file(rep.join(format!("{}.verrou", n.comme_str()))).unwrap();
    }

    #[test]
    fn ecrire_vers_un_pair_parti_rend_epipe() {
        let r = Racine::nouvelle();
        let t = r.transport();
        let mut e = t.ecouter(&nom("coffre")).unwrap();
        let mut c = t.connecter(&nom("coffre")).unwrap();
        drop(e.accepter().unwrap());
        // Le premier envoi peut réussir (tampon) ; ensuite EPIPE, sans signal.
        let mut erreur = None;
        for _ in 0..100 {
            if let Err(e) = c.write_all(&[0u8; 4096]) {
                erreur = Some(e);
                break;
            }
        }
        assert_eq!(erreur.unwrap().kind(), io::ErrorKind::BrokenPipe);
    }
}
