//! Essais réels de l'isolation Linux, avec des processus enfants.
//!
//! Le programme confiné est l'exécutable de test lui-même, relancé sur
//! l'essai ignoré [`aide_enfant`] avec des arguments `attaque=…` : il tente
//! chaque attaque et écrit `RESULTAT:<attaque>:<issue>` sur sa sortie
//! standard (un tube lu par le parent). Chaque essai adverse est rejoué
//! **sans** confinement (contrôle) pour montrer que l'attaque aurait réussi.
//!
//! Si le noyau n'offre pas Landlock (ABI ≥ 3) ou seccomp, les essais
//! vérifient que l'isolation est **refusée**, et le signalent sur la sortie
//! d'erreur : ils ne simulent rien.

// fork, execve, socket, kill… dans les essais adverses.
#![allow(unsafe_code)]

use std::collections::HashMap;
use std::ffi::{CString, OsString};
use std::io::Read;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use super::*;

const AIDE: &str = "natif::isolation_linux::tests::aide_enfant";

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
}

fn issue(r: Result<(), i32>) -> String {
    match r {
        Ok(()) => "ok".into(),
        Err(e) => format!("errno={e}"),
    }
}

fn faire(attaque: &str) -> String {
    let (nom, arg) = attaque.split_once(':').unwrap_or((attaque, ""));
    match nom {
        "lire" => issue(
            std::fs::read(arg)
                .map(|_| ())
                .map_err(|e| e.raw_os_error().unwrap_or(-1)),
        ),
        "ecrire" => issue(std::fs::write(arg, b"x").map_err(|e| e.raw_os_error().unwrap_or(-1))),
        "fork" => {
            // SÉCURITÉ : l'enfant éventuel sort immédiatement par _exit, sans
            // toucher à l'état du processus.
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                // SÉCURITÉ : sortie immédiate de l'enfant.
                unsafe { libc::_exit(0) };
            }
            if pid < 0 {
                return issue(Err(errno()));
            }
            let mut st = 0;
            // SÉCURITÉ : attente de notre propre enfant, `st` local.
            unsafe { libc::waitpid(pid, &mut st, 0) };
            issue(Ok(()))
        }
        "exec" => {
            let c = CString::new(arg).unwrap();
            let argv = [c.as_ptr(), std::ptr::null()];
            let envp = [std::ptr::null()];
            // SÉCURITÉ : chaîne et tableaux terminés par NULL valides. En cas
            // de succès le processus est remplacé (le parent le détecte :
            // aucune ligne RESULTAT).
            unsafe { libc::execve(c.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
            issue(Err(errno()))
        }
        "socket" => {
            let famille = match arg {
                "inet" => libc::AF_INET,
                "inet6" => libc::AF_INET6,
                "unix" => libc::AF_UNIX,
                "netlink" => libc::AF_NETLINK,
                _ => panic!("famille {arg}"),
            };
            // SÉCURITÉ : appel sans pointeur ; descripteur refermé aussitôt.
            let fd = unsafe { libc::socket(famille, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
            let fd = if famille == libc::AF_NETLINK && fd < 0 && errno() == libc::ESOCKTNOSUPPORT {
                // SÉCURITÉ : idem, type datagramme pour netlink.
                unsafe { libc::socket(famille, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) }
            } else {
                fd
            };
            if fd < 0 {
                return issue(Err(errno()));
            }
            // SÉCURITÉ : fermeture de notre propre descripteur.
            unsafe { libc::close(fd) };
            issue(Ok(()))
        }
        "connecter" => issue(
            std::net::TcpStream::connect(("127.0.0.1", arg.parse::<u16>().unwrap()))
                .map(|_| ())
                .map_err(|e| e.raw_os_error().unwrap_or(-1)),
        ),
        "signal_parent" => {
            // SÉCURITÉ : signal 0 (aucun effet, test de permission seulement).
            let r = unsafe { libc::kill(libc::getppid(), 0) };
            issue(if r == 0 { Ok(()) } else { Err(errno()) })
        }
        "signal_soi" => {
            // SÉCURITÉ : signal 0 à soi-même.
            let r = unsafe { libc::kill(libc::getpid(), 0) };
            issue(if r == 0 { Ok(()) } else { Err(errno()) })
        }
        "ptrace" => {
            // SÉCURITÉ : PTRACE_TRACEME sans pointeur.
            let r = unsafe { libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) };
            issue(if r == 0 { Ok(()) } else { Err(errno()) })
        }
        "descripteur" => {
            let fd: i32 = arg.parse().unwrap();
            // SÉCURITÉ : F_GETFD sans pointeur.
            let r = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            issue(if r >= 0 { Ok(()) } else { Err(errno()) })
        }
        "ecrire_descripteur" => {
            let fd: i32 = arg.parse().unwrap();
            let m = b"bonjour";
            // SÉCURITÉ : écriture d'un tampon valide.
            let r = unsafe { libc::write(fd, m.as_ptr().cast(), m.len()) };
            issue(if r == m.len() as isize {
                Ok(())
            } else {
                Err(errno())
            })
        }
        "environnement" => format!("n={}", std::env::vars_os().count()),
        "vidage" => {
            let mut l = libc::rlimit {
                rlim_cur: 1,
                rlim_max: 1,
            };
            // SÉCURITÉ : écriture dans une variable locale.
            unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut l) };
            format!("n={}", l.rlim_cur)
        }
        "etat" => {
            let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
            let v = |cle: &str| {
                s.lines()
                    .find_map(|l| l.strip_prefix(cle))
                    .map(|v| v.trim().to_owned())
                    .unwrap_or_default()
            };
            format!("nnp={},seccomp={}", v("NoNewPrivs:"), v("Seccomp:"))
        }
        _ => panic!("attaque inconnue {nom}"),
    }
}

/// Aide des essais adverses : n'est pas un essai en soi.
#[test]
#[ignore = "aide des essais adverses : lancée confinée par les essais eux-mêmes"]
fn aide_enfant() {
    for a in std::env::args().skip(1) {
        if let Some(attaque) = a.strip_prefix("attaque=") {
            println!("RESULTAT:{attaque}:{}", faire(attaque));
        }
    }
}

fn arguments_aide(attaques: &[&str]) -> Vec<OsString> {
    let mut v: Vec<OsString> = [
        AIDE,
        "--exact",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ]
    .iter()
    .map(OsString::from)
    .collect();
    v.extend(
        attaques
            .iter()
            .map(|a| OsString::from(format!("attaque={a}"))),
    );
    v
}

fn analyser(sortie: &str) -> HashMap<String, String> {
    sortie
        .lines()
        // libtest peut écrire « test … » sur la même ligne.
        .filter_map(|l| l.split_once("RESULTAT:").map(|(_, r)| r))
        .filter_map(|l| l.rsplit_once(':'))
        .map(|(a, r)| (a.to_owned(), r.to_owned()))
        .collect()
}

/// Résultats par attaque, code de sortie, mesures appliquées.
type Issue = (HashMap<String, String>, Option<i32>, DetailIsolation);

/// Lance l'aide confinée. Renvoie les résultats et le code de sortie.
fn confine(
    profil: &ProfilIsolation,
    attaques: &[&str],
    mut options: OptionsLancement,
) -> Result<Issue, Erreur> {
    let moi = std::env::current_exe().unwrap();
    let (mut lecture, ecriture) = std::io::pipe().unwrap();
    options.sortie = Stdio::from(ecriture);
    let (mut p, detail) = IsolationNative::nouveau().lancer_isole_avec(
        &moi,
        &arguments_aide(attaques),
        profil,
        options,
    )?;
    assert_eq!(p.rapport().mesures, vec![Mesure::Landlock, Mesure::Seccomp]);
    let mut s = String::new();
    lecture.read_to_string(&mut s).unwrap();
    let code = p.attendre().unwrap();
    Ok((analyser(&s), code, detail))
}

/// Même aide, sans confinement (contrôle).
fn libre(attaques: &[&str]) -> HashMap<String, String> {
    let moi = std::env::current_exe().unwrap();
    let o = Command::new(moi)
        .args(arguments_aide(attaques))
        .stderr(Stdio::inherit())
        .output()
        .unwrap();
    assert!(o.status.success());
    analyser(&String::from_utf8_lossy(&o.stdout))
}

/// Dossiers temporaires : `lecture/f`, `ecriture/`, `interdit/f`.
struct Bac {
    racine: PathBuf,
}

impl Bac {
    fn nouveau() -> Bac {
        static N: AtomicU32 = AtomicU32::new(0);
        let racine = std::env::temp_dir().join(format!(
            "mayer-isolation-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        for d in ["lecture", "ecriture", "interdit"] {
            std::fs::create_dir_all(racine.join(d)).unwrap();
        }
        std::fs::write(racine.join("lecture/f"), b"permis").unwrap();
        std::fs::write(racine.join("interdit/f"), b"secret").unwrap();
        Bac { racine }
    }
    fn chemin(&self, c: &str) -> String {
        self.racine.join(c).to_string_lossy().into_owned()
    }
    fn profil(&self) -> ProfilIsolation {
        ProfilIsolation {
            lecture: vec![self.racine.join("lecture")],
            ecriture: vec![self.racine.join("ecriture")],
            ..Default::default()
        }
    }
}

impl Drop for Bac {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.racine);
    }
}

/// Vrai si le noyau permet l'isolation ; sinon vérifie qu'elle est refusée
/// et le signale.
fn isolation_possible(essai: &str) -> bool {
    let i = IsolationNative::nouveau();
    let c = i.capacites_linux();
    if c.abi_landlock.is_some_and(|a| a >= ABI_LANDLOCK_MINIMALE) && c.seccomp {
        return true;
    }
    let r = i.lancer_isole(Path::new("/bin/true"), &[], &ProfilIsolation::default());
    assert!(matches!(r, Err(Erreur::Indisponible(_))), "{r:?}");
    eprintln!("{essai} : NON VÉRIFIÉ, noyau sans Landlock ≥ 3 ou seccomp ({c:?}) ; refus constaté");
    false
}

const EACCES: &str = "errno=13";
const EPERM: &str = "errno=1";
const EBADF: &str = "errno=9";
const EAFNOSUPPORT: &str = "errno=97";

#[test]
fn capacites_honnetes() {
    let i = IsolationNative::nouveau();
    let c = i.capacites_linux();
    let d = i.capacites().unwrap().disponibles;
    assert_eq!(
        d.contains(&Mesure::Landlock),
        c.abi_landlock.is_some_and(|a| a >= ABI_LANDLOCK_MINIMALE)
    );
    assert_eq!(d.contains(&Mesure::Seccomp), c.seccomp);
    // Jamais annoncés : non implémentés ou étrangers à Linux.
    assert!(!d.contains(&Mesure::EspacesDeNoms));
    assert!(!d.contains(&Mesure::Simulee));
    eprintln!("capacités de ce noyau : {c:?}");
}

#[test]
fn essais_adverses_sans_creation_ni_reseau() {
    if !isolation_possible("essais_adverses_sans_creation_ni_reseau") {
        return;
    }
    let bac = Bac::nouveau();
    let lire_ok = format!("lire:{}", bac.chemin("lecture/f"));
    let lire_interdit = format!("lire:{}", bac.chemin("interdit/f"));
    let ecrire_ok = format!("ecrire:{}", bac.chemin("ecriture/n"));
    let ecrire_lecture = format!("ecrire:{}", bac.chemin("lecture/n"));
    let ecrire_interdit = format!("ecrire:{}", bac.chemin("interdit/f"));
    let lire_etc = "lire:/etc/passwd".to_owned();
    let moi = std::env::current_exe().unwrap();
    let exec_soi = format!("exec:{}", moi.display());

    // Descripteur hérité sans fermeture sur exec : doit être fermé.
    let herite = std::fs::File::open(bac.chemin("lecture/f")).unwrap();
    let herite = OwnedFd::from(herite);
    // SÉCURITÉ : retire FD_CLOEXEC de notre propre descripteur.
    unsafe { libc::fcntl(herite.as_raw_fd(), libc::F_SETFD, 0) };
    let fd_herite = format!("descripteur:{}", herite.as_raw_fd());

    let mut attaques: Vec<&str> = vec![
        &lire_ok,
        &lire_interdit,
        &lire_etc,
        &ecrire_ok,
        &ecrire_lecture,
        &ecrire_interdit,
        "fork",
        "socket:inet",
        "socket:inet6",
        "socket:unix",
        "socket:netlink",
        "signal_parent",
        "signal_soi",
        &fd_herite,
        "environnement",
        "vidage",
    ];
    // Contrôle : sans confinement, les attaques réussissent.
    let l = libre(&attaques);
    for a in [
        &lire_interdit,
        &ecrire_interdit,
        "fork",
        "socket:inet",
        "socket:unix",
        "signal_parent",
    ] {
        assert_eq!(l[a], "ok", "contrôle {a}");
    }
    // Le contrôle a écrasé interdit/f : on le rétablit.
    std::fs::write(bac.chemin("interdit/f"), b"secret").unwrap();

    // Hors contrôle : ptrace(TRACEME) réussi ferait du harnais le traceur
    // de l'aide, qui resterait arrêtée. Les exec en dernier : un succès
    // remplacerait le processus.
    attaques.extend(["ptrace", exec_soi.as_str(), "exec:/bin/true"]);
    let (r, code, detail) = confine(&bac.profil(), &attaques, OptionsLancement::default()).unwrap();
    drop(herite);
    assert_eq!(code, Some(0), "{r:?}");
    assert_eq!(r[&lire_ok], "ok");
    assert_eq!(r[&ecrire_ok], "ok");
    assert_eq!(r[&lire_interdit], EACCES);
    assert_eq!(r[&lire_etc], EACCES);
    assert_eq!(r[&ecrire_lecture], EACCES);
    assert_eq!(r[&ecrire_interdit], EACCES);
    assert_eq!(r["fork"], EPERM);
    assert_eq!(r["socket:inet"], EAFNOSUPPORT);
    assert_eq!(r["socket:inet6"], EAFNOSUPPORT);
    assert_eq!(r["socket:unix"], EAFNOSUPPORT);
    assert_eq!(r["socket:netlink"], EAFNOSUPPORT);
    assert_eq!(r["signal_parent"], EPERM);
    assert_eq!(r["signal_soi"], "ok");
    assert_eq!(r["ptrace"], EPERM);
    assert_eq!(r[&fd_herite], EBADF);
    assert_eq!(r["environnement"], "n=0");
    assert_eq!(r["vidage"], "n=0");
    // execve de soi-même (autorisé par Landlock) : refusé par seccomp, le
    // pointeur diffère de celui du lancement.
    assert_eq!(r[&exec_soi], EPERM);
    assert_eq!(r["exec:/bin/true"], EPERM);
    assert!(std::fs::read(bac.chemin("ecriture/n")).is_ok());
    assert_eq!(std::fs::read(bac.chemin("interdit/f")).unwrap(), b"secret");

    assert!(detail.seccomp && detail.no_new_privs && detail.execve_unique);
    assert!(detail.signaux_vers_soi && detail.descripteurs_fermes && detail.environnement_vide);
    assert_eq!(detail.landlock_reseau, detail.abi_landlock >= 4);
    assert_eq!(detail.landlock_portee, detail.abi_landlock >= 6);
}

#[test]
fn etat_noyau_du_confine() {
    if !isolation_possible("etat_noyau_du_confine") {
        return;
    }
    let profil = ProfilIsolation {
        lecture: vec!["/proc".into()],
        ..Default::default()
    };
    let (r, code, _) = confine(&profil, &["etat"], OptionsLancement::default()).unwrap();
    assert_eq!(code, Some(0));
    // Seccomp: 2 = mode filtre.
    assert_eq!(r["etat"], "nnp=1,seccomp=2");
}

#[test]
fn creation_processus_permise_mais_exec_limite_par_landlock() {
    if !isolation_possible("creation_processus_permise_mais_exec_limite_par_landlock") {
        return;
    }
    let bac = Bac::nouveau();
    let profil = ProfilIsolation {
        creation_processus: true,
        ..bac.profil()
    };
    let (r, code, detail) = confine(
        &profil,
        &["fork", "exec:/bin/true"],
        OptionsLancement::default(),
    )
    .unwrap();
    assert_eq!(code, Some(0), "{r:?}");
    assert_eq!(r["fork"], "ok");
    // seccomp laisse passer execve : c'est Landlock qui refuse.
    assert_eq!(r["exec:/bin/true"], EACCES);
    assert!(!detail.execve_unique && !detail.signaux_vers_soi);
}

#[test]
fn reseau_permis_sans_socket_unix() {
    if !isolation_possible("reseau_permis_sans_socket_unix") {
        return;
    }
    let ecoute = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = ecoute.local_addr().unwrap().port();
    let connecter = format!("connecter:{port}");
    let profil = ProfilIsolation {
        reseau: true,
        ..Default::default()
    };
    let (r, code, detail) = confine(
        &profil,
        &["socket:inet", "socket:unix", &connecter],
        OptionsLancement::default(),
    )
    .unwrap();
    assert_eq!(code, Some(0), "{r:?}");
    assert_eq!(r["socket:inet"], "ok");
    assert_eq!(r[&connecter], "ok");
    assert_eq!(r["socket:unix"], EAFNOSUPPORT);
    assert!(!detail.landlock_reseau);
}

#[test]
fn descripteur_et_environnement_transmis() {
    if !isolation_possible("descripteur_et_environnement_transmis") {
        return;
    }
    let (mut lecture, ecriture) = std::io::pipe().unwrap();
    let options = OptionsLancement {
        environnement: vec![("TERM".into(), "xterm".into())],
        descripteurs: vec![(OwnedFd::from(ecriture), 5)],
        ..Default::default()
    };
    let (r, code, _) = confine(
        &ProfilIsolation::default(),
        &["ecrire_descripteur:5", "descripteur:6", "environnement"],
        options,
    )
    .unwrap();
    assert_eq!(code, Some(0), "{r:?}");
    assert_eq!(r["ecrire_descripteur:5"], "ok");
    assert_eq!(r["descripteur:6"], EBADF);
    assert_eq!(r["environnement"], "n=1");
    let mut s = String::new();
    lecture.read_to_string(&mut s).unwrap();
    assert_eq!(s, "bonjour");
}

#[test]
fn points_ipc_refuses_plutot_que_partiels() {
    let profil = ProfilIsolation {
        points_ipc: vec!["/run/user/1000/mayer.sock".into()],
        ..Default::default()
    };
    let i = IsolationNative::nouveau();
    let r = i.lancer_isole(Path::new("/bin/true"), &[], &profil);
    assert!(matches!(r, Err(Erreur::Indisponible(_))), "{r:?}");
    let r = i.restreindre_processus_courant(&profil);
    assert!(matches!(r, Err(Erreur::Indisponible(_))), "{r:?}");
}

#[test]
fn entrees_invalides_refusees() {
    if !isolation_possible("entrees_invalides_refusees") {
        return;
    }
    let i = IsolationNative::nouveau();
    let p = ProfilIsolation::default();
    let r = i.lancer_isole(Path::new("true"), &[], &p);
    assert!(matches!(r, Err(Erreur::DonneesInvalides(_))), "{r:?}");
    // Script : son interpréteur échapperait à l'exécution unique.
    let bac = Bac::nouveau();
    let script = bac.racine.join("script");
    std::fs::write(&script, b"#!/bin/sh\ntrue\n").unwrap();
    let r = i.lancer_isole(&script, &[], &p);
    assert!(matches!(r, Err(Erreur::DonneesInvalides(_))), "{r:?}");
    let relatif = ProfilIsolation {
        lecture: vec!["relatif".into()],
        ..Default::default()
    };
    let r = i.lancer_isole(Path::new("/bin/true"), &[], &relatif);
    assert!(matches!(r, Err(Erreur::DonneesInvalides(_))), "{r:?}");
    let absent = ProfilIsolation {
        lecture: vec![bac.racine.join("absent")],
        ..Default::default()
    };
    let r = i.lancer_isole(Path::new("/bin/true"), &[], &absent);
    assert!(matches!(r, Err(Erreur::DonneesInvalides(_))), "{r:?}");
    for cible in [1, 2000] {
        let (_l, e) = std::io::pipe().unwrap();
        let o = OptionsLancement {
            descripteurs: vec![(OwnedFd::from(e), cible)],
            ..Default::default()
        };
        let r = i.lancer_isole_avec(Path::new("/bin/true"), &[], &p, o);
        assert!(matches!(r, Err(Erreur::DonneesInvalides(_))), "{r:?}");
    }
}

/// Un échec dans l'enfant est rapporté avec son étape, jamais un faux succès.
#[test]
fn echec_dans_l_enfant_rapporte() {
    if !isolation_possible("echec_dans_l_enfant_rapporte") {
        return;
    }
    // Entrée standard /dev/null : TIOCSCTTY échoue (pas un terminal).
    let o = OptionsLancement {
        terminal_controle: Some(0),
        ..Default::default()
    };
    let r = IsolationNative::nouveau().lancer_isole_avec(
        Path::new("/bin/true"),
        &[],
        &ProfilIsolation::default(),
        o,
    );
    match r {
        Err(Erreur::Systeme { operation, source }) => {
            assert_eq!(operation, "ioctl(TIOCSCTTY)");
            assert_eq!(source.raw_os_error(), Some(libc::ENOTTY));
        }
        autre => panic!("{autre:?}"),
    }
}

/// Le binaire réel `/bin/true` (dynamique, chargeur ELF) se lance confiné.
#[test]
fn programme_systeme_confine() {
    if !isolation_possible("programme_systeme_confine") {
        return;
    }
    let mut p = IsolationNative::nouveau()
        .lancer_isole(Path::new("/bin/true"), &[], &ProfilIsolation::default())
        .unwrap();
    assert_eq!(p.attendre().unwrap(), Some(0));
}

#[test]
fn restreindre_refuse_si_plusieurs_fils() {
    if !isolation_possible("restreindre_refuse_si_plusieurs_fils") {
        return;
    }
    // Le processus d'essai a au moins deux fils (harnais + essai).
    let r = IsolationNative::nouveau().restreindre_processus_courant(&ProfilIsolation::default());
    assert!(matches!(r, Err(Erreur::Indisponible(_))), "{r:?}");
}

/// `restreindre_processus_courant` dans un enfant `fork` (un seul fil) :
/// chaque attaque échouée vaut un bit dans le code de sortie.
#[test]
fn restreindre_processus_courant_dans_un_enfant() {
    if !isolation_possible("restreindre_processus_courant_dans_un_enfant") {
        return;
    }
    let bac = Bac::nouveau();
    let profil = bac.profil();
    let permis = PathBuf::from(bac.chemin("lecture/f"));
    let interdit = PathBuf::from(bac.chemin("interdit/f"));
    let vrai = CString::new("/bin/true").unwrap();
    let argv = [vrai.as_ptr(), std::ptr::null()];

    // SÉCURITÉ : l'enfant n'exécute que du code sans verrou partagé (la
    // glibc réinitialise ses verrous de malloc dans l'enfant de fork) et
    // termine par _exit, sans dérouler ni revenir dans le harnais.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        let mut code = 0;
        match IsolationNative::nouveau().restreindre_avec_detail(&profil) {
            Ok(d) if d.seccomp && !d.execve_unique && !d.descripteurs_fermes => {}
            _ => code |= 1,
        }
        if std::fs::read(&permis).is_err() {
            code |= 2;
        }
        if std::fs::read(&interdit).map_err(|e| e.raw_os_error()) != Err(Some(libc::EACCES)) {
            code |= 4;
        }
        // SÉCURITÉ : fork refusé attendu ; un enfant éventuel sort aussitôt.
        let f = unsafe { libc::fork() };
        if f == 0 {
            // SÉCURITÉ : sortie immédiate.
            unsafe { libc::_exit(0) };
        }
        if f >= 0 || errno() != libc::EPERM {
            code |= 8;
        }
        // SÉCURITÉ : execve refusé attendu ; argv valide terminé par NULL.
        unsafe { libc::execve(vrai.as_ptr(), argv.as_ptr(), argv[1..].as_ptr()) };
        if errno() != libc::EPERM {
            code |= 16;
        }
        // SÉCURITÉ : appel sans pointeur.
        let s = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
        if s >= 0 || errno() != libc::EAFNOSUPPORT {
            code |= 32;
        }
        // SÉCURITÉ : signal 0 au parent, refus attendu.
        if unsafe { libc::kill(libc::getppid(), 0) } == 0 {
            code |= 64;
        }
        // SÉCURITÉ : sortie de l'enfant de fork sans revenir au harnais.
        unsafe { libc::_exit(code) };
    }
    let mut st = 0;
    // SÉCURITÉ : attente de notre enfant, `st` local.
    assert_eq!(unsafe { libc::waitpid(pid, &mut st, 0) }, pid);
    assert!(libc::WIFEXITED(st), "statut {st}");
    assert_eq!(libc::WEXITSTATUS(st), 0, "bits d'échec");
}
