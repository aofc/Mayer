//! Identité de l'appelant sous macOS : audit token du pair, recoupé avec
//! `getpeereid` (LOCAL_PEERCRED), LOCAL_PEERPID et LOCAL_PEERUUID ;
//! exécutable lu par `proc_pidpath_audittoken`.
//!
//! Compilé pour `aarch64-apple-darwin` dans le bac à sable de
//! développement (Linux) ; les tests ne s'exécutent qu'en CI macOS.
//!
//! # Ce que le noyau fournit (XNU, `bsd/kern/uipc_usrreq.c`)
//!
//! | Option | Valeur | Figée quand ? |
//! |---|---|---|
//! | `LOCAL_PEERCRED` (`getpeereid`) | UID effectif et groupes du pair | au `connect()` (côté serveur) ou au `listen()` (côté client) |
//! | `LOCAL_PEERPID` | `last_pid` de la socket du pair | à la dernière opération d'un processus **différent** sur cette socket |
//! | `LOCAL_PEERUUID` | UUID Mach-O de l'image de ce même processus | en même temps que `last_pid` |
//! | `LOCAL_PEERTOKEN` | audit token **actuel** du processus qui porte `last_pid` | au moment de la requête |
//!
//! # La course sur le PID
//!
//! Un PID n'est qu'un numéro. Entre le moment où le pair a utilisé la
//! connexion et celui où l'on interroge le système sur « le processus
//! `pid` » (chemin, signature…), deux choses peuvent arriver :
//!
//! 1. **réattribution** : le pair se termine (en laissant la socket ouverte
//!    dans un enfant ou via `SCM_RIGHTS`) et son PID est réattribué à un
//!    autre processus, par exemple une instance légitime de Mayer ;
//! 2. **exec** : le pair, sans changer de PID, se remplace par un binaire
//!    légitime (`execve`, `posix_spawn` avec `POSIX_SPAWN_SETEXEC`) après
//!    avoir parlé. C'est l'attaque classique contre les services XPC qui
//!    vérifient la signature « du PID ».
//!
//! Une vérification par PID constate alors l'identité d'un autre programme
//! que celui qui a parlé.
//!
//! # Ce que l'audit token apporte, et ce qu'il n'apporte pas
//!
//! L'audit token contient, outre PID et UID, la **version de PID**
//! (`p_idversion`) : un compteur global, unique par instance de processus et
//! renouvelé à chaque `exec` (XNU, `kern_exec.c`). Les fonctions qui prennent
//! un token (`proc_pidpath_audittoken`, et plus tard
//! `SecCodeCopyGuestWithAttributes` avec `kSecGuestAttributeAudit`) échouent
//! (`ESRCH`) si le processus qui porte aujourd'hui ce PID n'a plus cette
//! version. Toutes les requêtes faites **après** la lecture du token
//! désignent donc la même instance, ou échouent : plus de course entre nos
//! propres étapes, ni avec la vérification de signature à venir.
//!
//! En revanche `LOCAL_PEERTOKEN` lui-même est résolu par PID au moment de la
//! requête (`proc_find(last_pid)`) : il ne protège pas, seul, contre un exec
//! ou une réattribution survenus **avant** la requête. On ferme cette
//! fenêtre en comparant l'UUID Mach-O de l'image qui a réellement utilisé la
//! socket (`LOCAL_PEERUUID`, figé à l'opération) à celui de l'image
//! désignée par le token (`proc_pidinfo(PROC_PIDUNIQIDENTIFIERINFO)`) : un
//! exec vers un autre binaire, ou un PID réattribué à un autre binaire,
//! donnent deux UUID différents et l'identification est refusée.
//!
//! L'ordre des lectures rend la comparaison sûre : token (t0), UUID de
//! l'image par PID (t1), chemin par token (t2). Si t2 réussit, l'instance du
//! token portait le PID à t0 et à t2, donc aussi à t1 (une instance garde son
//! PID sans interruption et sa version change à l'exec) : l'UUID lu à t1 est
//! bien le sien.
//!
//! # Limites restantes
//!
//! - Une autre instance du **même** binaire (même UUID), sous le même UID
//!   (recoupé avec LOCAL_PEERCRED), n'est pas distinguée : même code, même
//!   utilisateur.
//! - Le flux d'octets n'est pas attribué message par message (contrairement
//!   à XPC) : un descripteur hérité ou transmis permet à un autre processus
//!   d'utiliser la connexion ; l'identité constatée est celle du dernier
//!   utilisateur de la socket. Les sockets Rust sont `O_CLOEXEC` par défaut.
//! - Le chemin désigne l'exécutable de l'instance, pas son contenu : le
//!   fichier peut avoir été remplacé depuis. Seule la signature (SecCode
//!   depuis le token, lot `SignatureLocale`) prouve le code ;
//!   [`Appelant::signature`] reste donc [`crate::EtatSignature::NonVerifiee`].
//! - `PROC_PIDUNIQIDENTIFIERINFO` est déclaré dans `proc_info_private.h`
//!   (structure stable de 56 octets, « This structure is API ») ;
//!   `proc_pidpath_audittoken` exige macOS 11.

// getsockopt, getpeereid, proc_pidinfo et proc_pidpath_audittoken n'ont pas
// d'équivalent dans std.
#![allow(unsafe_code)]

use std::ffi::OsStr;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use crate::ipc::GenreConnexion;
use crate::{Appelant, Connexion, Erreur, EtatSignature, IdentificationAppelant};

/// `audit_token_t` (`<mach/message.h>`) : huit entiers de 32 bits.
type AuditTokenBrut = [u32; 8];

/// `PROC_PIDUNIQIDENTIFIERINFO` (`<sys/proc_info_private.h>`).
const PROC_PIDUNIQIDENTIFIERINFO: libc::c_int = 17;

/// `struct proc_uniqidentifierinfo`, 56 octets (vérifié par `_Static_assert`
/// dans XNU). Seul `p_uuid` est lu.
#[repr(C)]
struct InfoIdentifiantUnique {
    p_uuid: [u8; 16],
    p_uniqueid: u64,
    p_puniqueid: u64,
    p_idversion: i32,
    p_orig_ppidversion: i32,
    p_reserve2: u64,
    p_reserve3: u64,
}

const _: () = assert!(std::mem::size_of::<InfoIdentifiantUnique>() == 56);

// SÉCURITÉ : déclaration conforme à `<libproc.h>` (macOS ≥ 11) :
// `int proc_pidpath_audittoken(audit_token_t *, void *, uint32_t)`.
// `audit_token_t` est `struct { unsigned int val[8]; }`, de même disposition
// que `[u32; 8]`. Le symbole est fourni par libSystem, liée par std.
unsafe extern "C" {
    fn proc_pidpath_audittoken(
        jeton: *mut AuditTokenBrut,
        tampon: *mut libc::c_void,
        taille: u32,
    ) -> libc::c_int;
}

/// Audit token du pair d'une connexion (`LOCAL_PEERTOKEN`).
///
/// Désigne une instance précise de processus (PID + version de PID) : à
/// transmettre tel quel aux API qui acceptent un token (vérification de
/// signature), jamais à remplacer par le PID seul. Ce n'est pas un secret.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct JetonAudit(AuditTokenBrut);

impl JetonAudit {
    /// Valeurs brutes (`audit_token_t.val`), pour les API natives.
    pub fn valeurs(&self) -> [u32; 8] {
        self.0
    }

    /// UID d'audit (`val[0]`).
    pub fn auid(&self) -> u32 {
        self.0[0]
    }

    /// UID effectif (`val[1]`).
    pub fn euid(&self) -> u32 {
        self.0[1]
    }

    /// GID effectif (`val[2]`).
    pub fn egid(&self) -> u32 {
        self.0[2]
    }

    /// PID (`val[5]`).
    pub fn pid(&self) -> u32 {
        self.0[5]
    }

    /// Version de PID (`val[7]`), renouvelée à chaque fork et exec.
    pub fn version_pid(&self) -> u32 {
        self.0[7]
    }
}

impl std::fmt::Debug for JetonAudit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JetonAudit")
            .field("pid", &self.pid())
            .field("version_pid", &self.version_pid())
            .field("euid", &self.euid())
            .field("egid", &self.egid())
            .finish_non_exhaustive()
    }
}

/// Identification native du pair d'une connexion IPC.
#[derive(Debug, Default)]
pub struct IdentificationNative;

impl IdentificationNative {
    /// Constructeur.
    pub fn nouvelle() -> Self {
        IdentificationNative
    }

    /// Comme [`IdentificationAppelant::identifier`], en rendant aussi
    /// l'audit token, pour une vérification de signature liée à l'instance.
    pub fn identifier_avec_jeton(
        &self,
        connexion: &Connexion,
    ) -> Result<(Appelant, JetonAudit), Erreur> {
        match &connexion.genre {
            GenreConnexion::Unix(flux) => identifier_fd(flux.as_raw_fd()),
            #[cfg(any(test, feature = "simulation"))]
            GenreConnexion::Simulee(_) => Err(Erreur::AppelantNonIdentifiable(
                "connexion simulée : utiliser IdentificationSimulee".into(),
            )),
        }
    }
}

impl IdentificationAppelant for IdentificationNative {
    fn identifier(&self, connexion: &Connexion) -> Result<Appelant, Erreur> {
        self.identifier_avec_jeton(connexion).map(|(a, _)| a)
    }
}

fn non_identifiable(raison: impl Into<String>) -> Erreur {
    Erreur::AppelantNonIdentifiable(raison.into())
}

/// Lit une option `SOL_LOCAL` de taille fixe et exige une réponse complète.
///
/// `T` doit être une donnée brute (entiers, tableaux d'entiers) valide pour
/// toute suite d'octets : seuls `pid_t`, `[u8; 16]` et `[u32; 8]` sont
/// utilisés ici.
fn option_locale<T: Copy>(
    fd: RawFd,
    option: libc::c_int,
    initiale: T,
    nom: &'static str,
) -> Result<T, Erreur> {
    let mut valeur = initiale;
    let attendu = std::mem::size_of::<T>();
    let mut longueur = libc::socklen_t::try_from(attendu)
        .map_err(|_| Erreur::DonneesInvalides(format!("taille de {nom}")))?;
    // SÉCURITÉ : `fd` est emprunté à une socket vivante pendant l'appel ;
    // `valeur` est une variable locale de `attendu` octets, taille transmise
    // au noyau qui n'écrit pas au-delà. Les types utilisés n'ont pas de
    // valeur invalide.
    let r = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            option,
            (&raw mut valeur).cast(),
            &mut longueur,
        )
    };
    if r != 0 {
        return Err(Erreur::systeme(nom));
    }
    if usize::try_from(longueur).ok() != Some(attendu) {
        return Err(non_identifiable(format!("réponse {nom} tronquée")));
    }
    Ok(valeur)
}

fn pid_pair(fd: RawFd) -> Result<u32, Erreur> {
    let pid =
        option_locale::<libc::pid_t>(fd, libc::LOCAL_PEERPID, 0, "getsockopt(LOCAL_PEERPID)")?;
    u32::try_from(pid)
        .ok()
        .filter(|&p| p != 0)
        .ok_or_else(|| non_identifiable(format!("PID du pair invalide : {pid}")))
}

/// UUID Mach-O de l'exécutable principal de l'instance `pid`.
fn uuid_image(pid: u32) -> Result<[u8; 16], Erreur> {
    let pid_c = libc::c_int::try_from(pid)
        .map_err(|_| non_identifiable(format!("PID {pid} hors bornes")))?;
    let mut info = InfoIdentifiantUnique {
        p_uuid: [0; 16],
        p_uniqueid: 0,
        p_puniqueid: 0,
        p_idversion: 0,
        p_orig_ppidversion: 0,
        p_reserve2: 0,
        p_reserve3: 0,
    };
    let taille = std::mem::size_of::<InfoIdentifiantUnique>();
    let taille_c = libc::c_int::try_from(taille)
        .map_err(|_| Erreur::DonneesInvalides("taille de proc_uniqidentifierinfo".into()))?;
    // SÉCURITÉ : `info` est une structure locale `repr(C)` de `taille`
    // octets, sans valeur invalide ; le noyau n'écrit pas au-delà de la
    // taille transmise.
    let n = unsafe {
        libc::proc_pidinfo(
            pid_c,
            PROC_PIDUNIQIDENTIFIERINFO,
            0,
            (&raw mut info).cast(),
            taille_c,
        )
    };
    if n <= 0 {
        return Err(Erreur::systeme("proc_pidinfo(PROC_PIDUNIQIDENTIFIERINFO)"));
    }
    if n != taille_c {
        return Err(non_identifiable(
            "réponse PROC_PIDUNIQIDENTIFIERINFO tronquée",
        ));
    }
    Ok(info.p_uuid)
}

/// Chemin de l'exécutable de l'instance désignée par le token ; échoue si le
/// PID n'est plus porté par cette instance.
fn chemin_par_jeton(jeton: &JetonAudit) -> Result<PathBuf, Erreur> {
    let mut brut = jeton.0;
    let mut tampon = vec![0u8; 4 * 1024];
    let taille = u32::try_from(tampon.len())
        .map_err(|_| Erreur::DonneesInvalides("taille du tampon de chemin".into()))?;
    // SÉCURITÉ : `brut` est une copie locale du token (la fonction prend un
    // pointeur non constant mais ne fait que le lire) ; `tampon` est un
    // tampon valide de `taille` octets (PROC_PIDPATHINFO_MAXSIZE), dans
    // lequel la fonction écrit une chaîne terminée par NUL.
    let n = unsafe { proc_pidpath_audittoken(&raw mut brut, tampon.as_mut_ptr().cast(), taille) };
    if n <= 0 {
        return Err(Erreur::systeme("proc_pidpath_audittoken"));
    }
    let n = usize::try_from(n)
        .ok()
        .filter(|&n| n < tampon.len())
        .ok_or_else(|| non_identifiable("longueur de chemin invalide"))?;
    tampon.truncate(n);
    if tampon.contains(&0) {
        return Err(non_identifiable("chemin d'exécutable invalide"));
    }
    Ok(PathBuf::from(OsStr::from_bytes(&tampon)))
}

fn identifier_fd(fd: RawFd) -> Result<(Appelant, JetonAudit), Erreur> {
    // Identité figée au connect().
    let mut uid: libc::uid_t = 0;
    let mut gid: libc::gid_t = 0;
    // SÉCURITÉ : `fd` est emprunté à une socket vivante ; `uid` et `gid` sont
    // des variables locales valides écrites par getpeereid.
    if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } != 0 {
        return Err(Erreur::systeme("getpeereid"));
    }

    // Dernier utilisateur de la socket du pair : PID avant et après la
    // lecture du token et de l'UUID, pour détecter un changement entre-temps.
    let pid_avant = pid_pair(fd)?;
    let jeton = JetonAudit(option_locale::<AuditTokenBrut>(
        fd,
        libc::LOCAL_PEERTOKEN,
        [0; 8],
        "getsockopt(LOCAL_PEERTOKEN)",
    )?);
    let uuid_socket = option_locale::<[u8; 16]>(
        fd,
        libc::LOCAL_PEERUUID,
        [0; 16],
        "getsockopt(LOCAL_PEERUUID)",
    )?;
    let pid_apres = pid_pair(fd)?;
    if pid_avant != jeton.pid() || pid_apres != jeton.pid() {
        return Err(non_identifiable(
            "le pair a changé pendant l'identification (PID différents)",
        ));
    }
    if jeton.euid() != uid {
        return Err(non_identifiable(format!(
            "UID au connect ({uid}) différent de l'UID actuel du pair ({})",
            jeton.euid()
        )));
    }
    if uuid_socket == [0; 16] {
        return Err(non_identifiable(
            "image du pair sans UUID : identité non vérifiable",
        ));
    }

    // t1 : UUID de l'image du PID ; t2 : chemin par token. Le succès de t2
    // garantit que t1 a interrogé l'instance du token (voir l'en-tête).
    let uuid_instance = uuid_image(jeton.pid())?;
    let executable = chemin_par_jeton(&jeton).map_err(|e| match e {
        Erreur::Systeme { source, .. } if source.raw_os_error() == Some(libc::ESRCH) => {
            non_identifiable("le processus du token n'existe plus ou a changé d'image")
        }
        autre => autre,
    })?;
    if uuid_instance != uuid_socket {
        return Err(non_identifiable(
            "l'image du processus désigné n'est pas celle qui a utilisé la socket \
             (exec ou PID réattribué)",
        ));
    }

    Ok((
        Appelant {
            pid: Some(jeton.pid()),
            uid: Some(uid),
            gid: Some(gid),
            executable: Some(executable),
            signature: EtatSignature::NonVerifiee,
        },
        jeton,
    ))
}

/// Exécutés par la CI macOS seulement (non exécutables dans le bac à sable
/// Linux, où ils sont seulement compilés pour la cible macOS).
#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;

    use super::*;

    fn moi_meme() -> PathBuf {
        std::env::current_exe().unwrap().canonicalize().unwrap()
    }

    #[test]
    fn paire_de_sockets() {
        let (a, _b) = UnixStream::pair().unwrap();
        let (id, jeton) = IdentificationNative::nouvelle()
            .identifier_avec_jeton(&Connexion::depuis_unix(a))
            .unwrap();
        assert_eq!(id.pid, Some(std::process::id()));
        assert_eq!(jeton.pid(), std::process::id());
        // SÉCURITÉ : geteuid/getegid sans argument, ne peuvent échouer.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        assert_eq!(id.uid, Some(uid));
        assert_eq!(id.gid, Some(gid));
        assert_eq!(jeton.euid(), uid);
        assert_eq!(id.executable.unwrap().canonicalize().unwrap(), moi_meme());
        assert_eq!(id.signature, EtatSignature::NonVerifiee);
        assert!(format!("{jeton:?}").contains("version_pid"));
    }

    fn racine_test(etiquette: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pfa-{}-{etiquette}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        d
    }

    fn lancer_auxiliaire(nom: &str, socket: &Path) -> std::process::Child {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("natif::appelant::tests::{nom}"),
                "--ignored",
                "--quiet",
                "--test-threads=1",
            ])
            .env("PLATEFORME_TEST_SOCKET", socket)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap()
    }

    #[test]
    fn depuis_un_autre_processus() {
        let d = racine_test("autre");
        let chemin = d.join("s");
        let ecouteur = UnixListener::bind(&chemin).unwrap();
        let mut enfant = lancer_auxiliaire("auxiliaire_client", &chemin);
        let (flux, _) = ecouteur.accept().unwrap();
        let mut c = Connexion::depuis_unix(flux);
        // Attendre que l'enfant ait écrit : il est alors le dernier
        // utilisateur de sa socket.
        let mut t = [0u8; 1];
        c.read_exact(&mut t).unwrap();
        let id = IdentificationNative::nouvelle().identifier(&c).unwrap();
        assert_eq!(id.pid, Some(enfant.id()));
        assert_eq!(id.executable.unwrap().canonicalize().unwrap(), moi_meme());
        c.write_all(b"x").unwrap();
        assert!(enfant.wait().unwrap().success());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// L'attaque « parler puis exec » : l'enfant écrit, puis se remplace par
    /// /bin/sleep en gardant la socket. Une vérification par PID verrait
    /// /bin/sleep ; l'identification doit être refusée.
    #[test]
    fn exec_apres_avoir_parle_refuse() {
        let d = racine_test("exec");
        let chemin = d.join("s");
        let ecouteur = UnixListener::bind(&chemin).unwrap();
        let mut enfant = lancer_auxiliaire("auxiliaire_client_puis_exec", &chemin);
        let (flux, _) = ecouteur.accept().unwrap();
        let mut c = Connexion::depuis_unix(flux);
        let mut t = [0u8; 1];
        c.read_exact(&mut t).unwrap();
        // Attendre l'exec : par PID (course acceptable dans un test).
        let pid = libc::c_int::try_from(enfant.id()).unwrap();
        let mut vu_sleep = false;
        for _ in 0..500 {
            let mut tampon = [0u8; 4096];
            // SÉCURITÉ : tampon local de 4096 octets, taille transmise.
            let n = unsafe { libc::proc_pidpath(pid, tampon.as_mut_ptr().cast(), 4096) };
            if n > 0 && tampon[..usize::try_from(n).unwrap()].ends_with(b"/sleep") {
                vu_sleep = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(vu_sleep, "l'enfant n'a pas fait exec");
        let r = IdentificationNative::nouvelle().identifier(&c);
        assert!(
            matches!(r, Err(Erreur::AppelantNonIdentifiable(_))),
            "{r:?}"
        );
        enfant.kill().unwrap();
        enfant.wait().unwrap();
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Client auxiliaire : ne fait rien hors de `depuis_un_autre_processus`.
    #[test]
    #[ignore = "auxiliaire lancé par depuis_un_autre_processus"]
    fn auxiliaire_client() {
        let Some(chemin) = std::env::var_os("PLATEFORME_TEST_SOCKET") else {
            return;
        };
        let mut s = UnixStream::connect(chemin).unwrap();
        s.write_all(b"?").unwrap();
        let mut t = [0u8; 1];
        s.read_exact(&mut t).unwrap();
    }

    /// Client auxiliaire : ne fait rien hors de `exec_apres_avoir_parle_refuse`.
    #[test]
    #[ignore = "auxiliaire lancé par exec_apres_avoir_parle_refuse"]
    fn auxiliaire_client_puis_exec() {
        use std::os::unix::process::CommandExt;

        let Some(chemin) = std::env::var_os("PLATEFORME_TEST_SOCKET") else {
            return;
        };
        let mut s = UnixStream::connect(chemin).unwrap();
        s.write_all(b"?").unwrap();
        // SÉCURITÉ : fcntl sur un descripteur valide possédé par `s` ; retire
        // FD_CLOEXEC pour que la socket survive à l'exec.
        assert_eq!(unsafe { libc::fcntl(s.as_raw_fd(), libc::F_SETFD, 0) }, 0);
        let e = std::process::Command::new("/bin/sleep").arg("30").exec();
        panic!("exec : {e}");
    }
}
