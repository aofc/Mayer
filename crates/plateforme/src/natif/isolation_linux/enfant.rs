//! Préparation dans le parent et entrée en confinement dans l'enfant.
//!
//! Le lancement passe par `std::process::Command` (pour rendre un
//! [`std::process::Child`]), avec une fermeture `pre_exec` qui, dans
//! l'enfant, entre en confinement puis appelle **elle-même** `execve` avec
//! des pointeurs préparés dans le parent : le filtre seccomp n'autorise
//! `execve` qu'avec l'adresse exacte de ce chemin, et l'`execve` de std n'est
//! jamais atteint.
//!
//! Après `fork`, l'enfant n'alloue rien : uniquement des appels système et
//! des écritures dans des tampons déjà alloués. Tout échec est rapporté au
//! parent par un tube dédié (étape + errno), puis l'enfant appelle `_exit`
//! sans repasser par std : un descripteur transmis peut avoir pris le numéro
//! du tube d'erreur interne de std, qui ne doit plus servir.

// fork/exec, prctl, setrlimit, close_range, dup2 : appels système sans
// équivalent dans std.
#![allow(unsafe_code)]

use std::ffi::{CString, OsStr, OsString};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use super::landlock::JeuRegles;
use super::seccomp::FiltreSeccomp;
use crate::Erreur;

/// Plus grand numéro de descripteur cible accepté pour un descripteur transmis.
pub(super) const CIBLE_MAX: RawFd = 1023;
/// Borne de la fermeture de repli (noyau sans `CLOSE_RANGE_CLOEXEC`).
const REPLI_MAX: libc::rlim_t = 1 << 20;

/// Étapes de l'entrée en confinement, rapportées au parent en cas d'échec.
const ETAPES: [&str; 9] = [
    "setsid",
    "setrlimit(RLIMIT_CORE)",
    "prctl(PR_SET_NO_NEW_PRIVS)",
    "landlock_restrict_self",
    "close_range(CLOSE_RANGE_CLOEXEC)",
    "dup2 (descripteur transmis)",
    "ioctl(TIOCSCTTY)",
    "seccomp(SECCOMP_SET_MODE_FILTER)",
    "execve",
];

fn errno() -> i32 {
    io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

fn cstring(o: &OsStr, quoi: &str) -> Result<CString, Erreur> {
    CString::new(o.as_bytes()).map_err(|_| Erreur::DonneesInvalides(format!("{quoi} : octet nul")))
}

/// Tableau de pointeurs C terminé par NULL, vers des chaînes possédées par
/// la même [`Preparation`].
struct Pointeurs(Vec<*const libc::c_char>);

// SÉCURITÉ : les pointeurs désignent les tampons de `CString` possédées par
// la même `Preparation` (adresses stables : tampons sur le tas, jamais
// modifiés) ; ils ne sont lus que dans l'enfant, après `fork`. Les partager
// entre fils ne crée aucun accès concurrent en écriture.
unsafe impl Send for Pointeurs {}
// SÉCURITÉ : voir ci-dessus ; accès en lecture seule.
unsafe impl Sync for Pointeurs {}

fn pointeurs(v: &[CString]) -> Pointeurs {
    let mut p: Vec<*const libc::c_char> = v.iter().map(|c| c.as_ptr()).collect();
    p.push(std::ptr::null());
    Pointeurs(p)
}

/// Duplique `fd` sur un numéro ≥ `min`, avec fermeture sur exec.
pub(super) fn dupliquer_haut(fd: RawFd, min: RawFd) -> Result<OwnedFd, Erreur> {
    // SÉCURITÉ : fcntl(F_DUPFD_CLOEXEC) sur un descripteur emprunté valide ;
    // crée un nouveau descripteur, sans pointeur.
    let r = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, min) };
    if r < 0 {
        return Err(Erreur::systeme("fcntl(F_DUPFD_CLOEXEC)"));
    }
    // SÉCURITÉ : `r` vient d'être créé et n'appartient qu'à nous.
    Ok(unsafe { OwnedFd::from_raw_fd(r) })
}

/// Tout ce dont l'enfant a besoin, préparé dans le parent.
pub(super) struct Preparation {
    chemin: CString,
    _argv: Vec<CString>,
    argv: Pointeurs,
    _envp: Vec<CString>,
    envp: Pointeurs,
    jeu: JeuRegles,
    filtre: FiltreSeccomp,
    /// (source à fermeture sur exec, numéro cible dans l'enfant).
    transmis: Vec<(OwnedFd, RawFd)>,
    terminal: Option<RawFd>,
    /// Écriture du tube de diagnostic (numéro > toute cible).
    etape: OwnedFd,
}

/// Paramètres de [`Preparation::nouvelle`].
pub(super) struct Demande<'a> {
    pub programme: &'a Path,
    pub arguments: &'a [OsString],
    pub environnement: &'a [(OsString, OsString)],
    pub jeu: JeuRegles,
    /// Construit à partir du pointeur du chemin (voir `nouvelle`).
    pub filtre: &'a dyn Fn(u64) -> Result<FiltreSeccomp, Erreur>,
    pub transmis: Vec<(OwnedFd, RawFd)>,
    pub terminal: Option<RawFd>,
}

impl Preparation {
    /// Prépare l'enfant. Renvoie aussi la lecture du tube de diagnostic.
    pub(super) fn nouvelle(d: Demande<'_>) -> Result<(Preparation, OwnedFd), Erreur> {
        let chemin = cstring(d.programme.as_os_str(), "programme")?;
        let mut argv = vec![chemin.clone()];
        for a in d.arguments {
            argv.push(cstring(a, "argument")?);
        }
        let mut envp = Vec::with_capacity(d.environnement.len());
        for (k, v) in d.environnement {
            let mut kv = k.clone();
            kv.push("=");
            kv.push(v);
            envp.push(cstring(&kv, "variable d'environnement")?);
        }
        // Le pointeur autorisé par seccomp : le tampon de `chemin`, déplacé
        // avec la préparation mais jamais réalloué.
        let filtre = (d.filtre)(chemin.as_ptr() as u64)?;

        // Sources et tube de diagnostic au-dessus de toute cible, pour
        // qu'aucun dup2 de l'enfant ne les écrase.
        let plancher = d
            .transmis
            .iter()
            .map(|(_, c)| *c)
            .max()
            .unwrap_or(2)
            .saturating_add(1)
            .max(3);
        let mut transmis = Vec::with_capacity(d.transmis.len());
        for (fd, cible) in d.transmis {
            transmis.push((dupliquer_haut(fd.as_raw_fd(), plancher)?, cible));
        }
        let (lecture, ecriture) = io::pipe()?;
        let etape = dupliquer_haut(OwnedFd::from(ecriture).as_raw_fd(), plancher)?;

        Ok((
            Preparation {
                argv: pointeurs(&argv),
                envp: pointeurs(&envp),
                chemin,
                _argv: argv,
                _envp: envp,
                jeu: d.jeu,
                filtre,
                transmis,
                terminal: d.terminal,
                etape,
            },
            OwnedFd::from(lecture),
        ))
    }

    /// Rapporte l'échec de l'étape `n` au parent puis termine l'enfant.
    fn echouer(&self, n: u8, e: i32) -> ! {
        let mut m = [0u8; 5];
        m[0] = n;
        m[1..].copy_from_slice(&e.to_ne_bytes());
        // SÉCURITÉ : écriture de 5 octets d'un tampon local valide dans le
        // tube possédé par `self` ; puis sortie immédiate sans exécuter de
        // destructeur ni de code de std (voir l'en-tête du module).
        unsafe {
            libc::write(self.etape.as_raw_fd(), m.as_ptr().cast(), m.len());
            libc::_exit(127)
        }
    }

    /// Dans l'enfant, entre `fork` et `exec` : confinement puis `execve`.
    /// Ne revient jamais. Sans allocation.
    fn entrer(&mut self) -> ! {
        // SÉCURITÉ (tout le bloc) : appels système sans pointeur, ou avec des
        // pointeurs vers des variables locales ou des tampons possédés par
        // `self`, valides jusqu'à `execve`. Nous sommes l'unique fil de
        // l'enfant ; aucune allocation n'est faite.
        unsafe {
            // Nouvelle session : plus de terminal de contrôle hérité.
            if libc::setsid() < 0 {
                self.echouer(0, errno());
            }
            let zero = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_CORE, &zero) != 0 {
                self.echouer(1, errno());
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                self.echouer(2, errno());
            }
        }
        if let Err(e) = self.jeu.restreindre() {
            self.echouer(3, e.raw_os_error().unwrap_or(libc::EIO));
        }
        if let Err(e) = fermer_herites() {
            self.echouer(4, e);
        }
        for i in 0..self.transmis.len() {
            let (src, cible) = (self.transmis[i].0.as_raw_fd(), self.transmis[i].1);
            // SÉCURITÉ : dup2 entre deux numéros de descripteurs ; la cible
            // n'est pas à fermeture sur exec après l'appel.
            if unsafe { libc::dup2(src, cible) } < 0 {
                self.echouer(5, errno());
            }
        }
        if let Some(t) = self.terminal {
            // SÉCURITÉ : ioctl sans argument pointeur sur un descripteur
            // transmis par l'appelant.
            if unsafe { libc::ioctl(t, libc::TIOCSCTTY, 0) } != 0 {
                self.echouer(6, errno());
            }
        }
        // SÉCURITÉ : getpid n'a pas de précondition.
        let pid = unsafe { libc::getpid() };
        self.filtre.renseigner_pid(pid as u32);
        if let Err(e) = self.filtre.installer() {
            self.echouer(7, e.raw_os_error().unwrap_or(libc::EIO));
        }
        // SÉCURITÉ : chemin, argv et envp sont des chaînes C et des tableaux
        // terminés par NULL possédés par `self`. C'est l'unique execve permis
        // par le filtre (même adresse de chemin).
        unsafe {
            libc::execve(
                self.chemin.as_ptr(),
                self.argv.0.as_ptr(),
                self.envp.0.as_ptr(),
            );
        }
        self.echouer(8, errno())
    }
}

/// Marque tous les descripteurs ≥ 3 « fermeture sur exec ». Sans allocation.
fn fermer_herites() -> Result<(), i32> {
    // SÉCURITÉ : close_range ne prend aucun pointeur ; avec
    // CLOSE_RANGE_CLOEXEC il ne ferme rien immédiatement (le tube de std et
    // le nôtre restent utilisables jusqu'à exec).
    let r = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3u32,
            u32::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    };
    if r == 0 {
        return Ok(());
    }
    let e = errno();
    if e != libc::ENOSYS && e != libc::EINVAL {
        return Err(e);
    }
    // Repli (noyau < 5.11) : un à un jusqu'à la limite de descripteurs.
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SÉCURITÉ : getrlimit écrit dans une variable locale valide.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return Err(errno());
    }
    if lim.rlim_cur > REPLI_MAX {
        return Err(libc::EMFILE);
    }
    let max = RawFd::try_from(lim.rlim_cur).map_err(|_| libc::EMFILE)?;
    for fd in 3..max {
        // SÉCURITÉ : fcntl sans pointeur ; EBADF (numéro libre) est ignoré.
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    Ok(())
}

/// Lance l'enfant confiné. Les entrées-sorties standard sont posées par std
/// avant la fermeture `pre_exec`.
pub(super) fn lancer(
    mut preparation: Preparation,
    lecture_etape: OwnedFd,
    entree: Stdio,
    sortie: Stdio,
    erreurs: Stdio,
) -> Result<Child, Erreur> {
    let mut cmd = Command::new(OsStr::from_bytes(preparation.chemin.as_bytes()));
    cmd.env_clear().stdin(entree).stdout(sortie).stderr(erreurs);
    // SÉCURITÉ : la fermeture s'exécute dans l'enfant après `fork`. Elle
    // n'alloue pas, ne prend aucun verrou et ne revient jamais (execve ou
    // _exit) ; voir `Preparation::entrer`.
    unsafe {
        cmd.pre_exec(move || preparation.entrer());
    }
    let mut enfant = cmd.spawn()?;
    // Ferme dans le parent la copie de l'écriture du tube de diagnostic (et
    // des descripteurs transmis) détenue par la fermeture.
    drop(cmd);

    // EOF : l'enfant a exécuté le programme (tube fermé sur exec). Sinon :
    // étape + errno.
    let mut m = [0u8; 5];
    let mut lu = 0;
    let mut f = std::fs::File::from(lecture_etape);
    while lu < m.len() {
        match f.read(&mut m[lu..]) {
            Ok(0) => break,
            Ok(n) => lu += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => {
                let _ = enfant.kill();
                let _ = enfant.wait();
                return Err(e.into());
            }
        }
    }
    if lu == 0 {
        return Ok(enfant);
    }
    let _ = enfant.wait();
    if lu < m.len() {
        return Err(Erreur::DonneesInvalides(
            "rapport d'échec de l'enfant tronqué".into(),
        ));
    }
    let operation = ETAPES.get(usize::from(m[0])).copied().unwrap_or("inconnue");
    let code = i32::from_ne_bytes([m[1], m[2], m[3], m[4]]);
    Err(Erreur::Systeme {
        operation,
        source: io::Error::from_raw_os_error(code),
    })
}

/// Mesures communes appliquées au processus courant (voir
/// `restreindre_processus_courant`) : `no_new_privs`, pas de vidage noyau,
/// non traçable.
pub(super) fn durcir_processus_courant() -> Result<(), Erreur> {
    let zero = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SÉCURITÉ : setrlimit lit une variable locale valide.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) } != 0 {
        return Err(Erreur::systeme("setrlimit(RLIMIT_CORE)"));
    }
    // SÉCURITÉ : prctl sans pointeur.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(Erreur::systeme("prctl(PR_SET_DUMPABLE)"));
    }
    // SÉCURITÉ : prctl sans pointeur.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(Erreur::systeme("prctl(PR_SET_NO_NEW_PRIVS)"));
    }
    Ok(())
}

/// PID du processus courant.
pub(super) fn pid_courant() -> u32 {
    std::process::id()
}
