//! Isolation native Linux : `no_new_privs` + Landlock (liste blanche) +
//! seccomp-bpf, posés entre `fork` et `execve`, sans shell ni exec
//! intermédiaire. Repris de ce que le spike `spikes/openssh-spike` a éprouvé
//! (RAPPORT.md, section 3, « l'encadrement »).
//!
//! # Ce qui est appliqué
//!
//! Au lancement ([`IsolationNative::lancer_isole_avec`]) :
//! - environnement **vidé** (seules les variables explicitement fournies) ;
//! - descripteurs hérités **fermés** au-delà de 0, 1, 2 et de ceux transmis ;
//! - nouvelle session (`setsid`) : plus de terminal de contrôle hérité ;
//! - `RLIMIT_CORE = 0` (aucun vidage mémoire sur disque) ;
//! - `PR_SET_NO_NEW_PRIVS` ;
//! - Landlock : exécution du seul programme (et de son chargeur ELF) ;
//!   lecture des bibliothèques système (`/lib*`, `/usr/lib*`,
//!   `/etc/ld.so.cache`, seulement pour un exécutable dynamique) et des
//!   chemins `lecture` ; écriture dans les chemins `ecriture` ; rien
//!   d'autre. Sans réseau et ABI ≥ 4 : `bind`/`connect` TCP refusés. ABI ≥ 6 :
//!   sockets abstraites et signaux hors du domaine refusés ;
//! - seccomp (voir [`seccomp`]) : aucun nouveau processus, aucun `execve`
//!   hormis celui du lancement (adresse exacte), signaux vers soi seulement,
//!   familles de sockets du profil, pas de `ptrace`, montage, `bpf`… ;
//!
//! # Refus plutôt qu'isolation partielle
//!
//! Le lancement est **refusé** ([`Erreur::Indisponible`]) si :
//! - Landlock est absent ou d'ABI < 3 (avant la 3, `truncate` échappe à
//!   Landlock : un fichier hors liste pourrait être vidé) ;
//! - seccomp en mode filtre est absent, ou l'architecture n'est pas
//!   x86_64/aarch64 ;
//! - le profil demande des points IPC : Landlock (jusqu'à l'ABI 8 au moins)
//!   ne filtre pas `connect()` vers une socket Unix **nommée**, le spike l'a
//!   démontré (`e09`). Sans points IPC, seccomp refuse toute création de
//!   socket Unix (les descripteurs transmis restent utilisables). La
//!   fermeture par espace de noms de montage (spike `e10`) n'est **pas
//!   implémentée** : [`crate::Mesure::EspacesDeNoms`] n'est jamais annoncée.
//!
//! # Limites connues (spike, « Bac à sable : précisions et limites »)
//!
//! - Un programme compromis **en mémoire** pourrait reproduire l'adresse
//!   autorisée pour `execve` ; il resterait limité par Landlock à
//!   l'exécution du même programme ou du chargeur ELF, et sans `fork`.
//!   Reste `ld.so <ELF lisible>` : les dossiers de bibliothèques lisibles
//!   contiennent quelques exécutables auxiliaires.
//! - Avec `reseau`, aucune restriction de port n'est posée (le profil n'en
//!   exprime pas) : UDP et `AF_NETLINK` (route) sont permis.
//! - `PR_SET_DUMPABLE` revient à 1 après `execve` : c'est au programme de le
//!   remettre à 0 (le client OpenSSH le fait).

mod elf;
mod enfant;
mod landlock;
mod seccomp;

#[cfg(test)]
mod tests;

use std::ffi::OsString;
use std::os::fd::{OwnedFd, RawFd};
use std::path::Path;
use std::process::Stdio;

use crate::{
    CapacitesIsolation, Erreur, Isolation, Mesure, ProcessusIsole, ProfilIsolation,
    RapportIsolation,
};
use landlock::{Gestion, JeuRegles};
use seccomp::ReglesSeccomp;

/// ABI Landlock minimale exigée (contrôle de la troncature).
pub const ABI_LANDLOCK_MINIMALE: u32 = 3;

/// Lecture implicite pour un exécutable dynamique : chargeur et bibliothèques.
const LECTURE_DYNAMIQUE: [&str; 5] = [
    "/etc/ld.so.cache",
    "/lib",
    "/lib64",
    "/usr/lib",
    "/usr/lib64",
];

/// Droits Landlock d'un chemin en lecture.
const DROITS_LECTURE: u64 = landlock::FS_READ_FILE | landlock::FS_READ_DIR;
/// Droits Landlock d'un chemin en lecture et écriture.
const DROITS_ECRITURE: u64 = DROITS_LECTURE
    | landlock::FS_WRITE_FILE
    | landlock::FS_TRUNCATE
    | landlock::FS_IOCTL_DEV
    | landlock::FS_MAKE_REG
    | landlock::FS_MAKE_DIR
    | landlock::FS_REMOVE_FILE
    | landlock::FS_REMOVE_DIR
    | landlock::FS_REFER;
/// Droits Landlock du programme et de son chargeur.
const DROITS_EXECUTION: u64 = landlock::FS_EXECUTE | landlock::FS_READ_FILE;

/// Ce que le noyau permet, en détail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapacitesLinux {
    /// ABI Landlock du noyau (`None` : absent ou désactivé).
    pub abi_landlock: Option<u32>,
    /// seccomp en mode filtre, avec les actions utilisées, sur une
    /// architecture prise en charge.
    pub seccomp: bool,
}

/// Mesures effectivement appliquées, en détail (au-delà de
/// [`RapportIsolation`], dont les variantes sont communes à tous les OS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetailIsolation {
    /// ABI Landlock utilisée.
    pub abi_landlock: u32,
    /// `bind`/`connect` TCP aussi refusés par Landlock (sans réseau, ABI ≥ 4).
    pub landlock_reseau: bool,
    /// Portée Landlock : sockets abstraites et signaux hors du domaine
    /// (ABI ≥ 6).
    pub landlock_portee: bool,
    /// Filtre seccomp installé.
    pub seccomp: bool,
    /// `PR_SET_NO_NEW_PRIVS`.
    pub no_new_privs: bool,
    /// `RLIMIT_CORE = 0`.
    pub vidage_noyau_desactive: bool,
    /// Signaux limités au processus lui-même par seccomp (sans création de
    /// processus).
    pub signaux_vers_soi: bool,
    /// `execve` limité à l'unique lancement (sans création de processus).
    pub execve_unique: bool,
    /// Descripteurs hérités fermés (lancement seulement).
    pub descripteurs_fermes: bool,
    /// Environnement vidé (lancement seulement).
    pub environnement_vide: bool,
}

/// Options de lancement propres à Linux.
///
/// Par défaut : environnement vide, entrée standard `/dev/null`, sorties
/// standard héritées, aucun autre descripteur, pas de terminal de contrôle.
pub struct OptionsLancement {
    /// Variables d'environnement transmises (rien d'autre n'est hérité).
    pub environnement: Vec<(OsString, OsString)>,
    /// Entrée standard.
    pub entree: Stdio,
    /// Sortie standard.
    pub sortie: Stdio,
    /// Sortie d'erreur.
    pub erreurs: Stdio,
    /// Descripteurs transmis : (descripteur, numéro dans l'enfant, de 3 à
    /// 1023). Tous les autres sont fermés.
    pub descripteurs: Vec<(OwnedFd, RawFd)>,
    /// Numéro (dans l'enfant) d'un terminal à prendre comme terminal de
    /// contrôle (`TIOCSCTTY`), par exemple l'esclave d'un pty en 0.
    pub terminal_controle: Option<RawFd>,
}

impl Default for OptionsLancement {
    fn default() -> Self {
        OptionsLancement {
            environnement: Vec::new(),
            entree: Stdio::null(),
            sortie: Stdio::inherit(),
            erreurs: Stdio::inherit(),
            descripteurs: Vec::new(),
            terminal_controle: None,
        }
    }
}

impl std::fmt::Debug for OptionsLancement {
    // Les valeurs d'environnement ne sont pas affichées (seulement les noms).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let noms: Vec<&OsString> = self.environnement.iter().map(|(k, _)| k).collect();
        f.debug_struct("OptionsLancement")
            .field("environnement", &noms)
            .field("descripteurs", &self.descripteurs)
            .field("terminal_controle", &self.terminal_controle)
            .finish_non_exhaustive()
    }
}

/// Isolation native Linux.
#[derive(Debug, Default)]
pub struct IsolationNative;

impl IsolationNative {
    /// Constructeur.
    pub fn nouveau() -> Self {
        IsolationNative
    }

    /// Capacités détaillées du noyau.
    pub fn capacites_linux(&self) -> CapacitesLinux {
        CapacitesLinux {
            abi_landlock: landlock::abi(),
            seccomp: seccomp::disponible(),
        }
    }

    /// Lance `programme` confiné selon `profil`, avec des options Linux.
    pub fn lancer_isole_avec(
        &self,
        programme: &Path,
        arguments: &[OsString],
        profil: &ProfilIsolation,
        options: OptionsLancement,
    ) -> Result<(ProcessusIsole, DetailIsolation), Erreur> {
        let abi = self.exiger(profil)?;
        if !programme.is_absolute() {
            return Err(Erreur::DonneesInvalides(format!(
                "programme {} : chemin absolu exigé",
                programme.display()
            )));
        }
        valider_options(&options)?;
        let interpreteur = elf::interpreteur(programme)?;

        let gestion = Gestion::pour_abi(abi, !profil.reseau);
        let mut jeu = JeuRegles::nouveau(gestion)?;
        jeu.autoriser(programme, DROITS_EXECUTION)?;
        if let Some(i) = &interpreteur {
            jeu.autoriser(i, DROITS_EXECUTION)?;
            for l in LECTURE_DYNAMIQUE
                .iter()
                .map(Path::new)
                .filter(|p| p.exists())
            {
                jeu.autoriser(l, landlock::FS_READ_FILE)?;
            }
        }
        autoriser_profil(&mut jeu, profil)?;

        let regles = |pointeur: u64| {
            seccomp::construire(ReglesSeccomp {
                reseau: profil.reseau,
                creation_processus: profil.creation_processus,
                pointeur_execve: Some(pointeur),
            })
        };
        let (preparation, lecture_etape) = enfant::Preparation::nouvelle(enfant::Demande {
            programme,
            arguments,
            environnement: &options.environnement,
            jeu,
            filtre: &regles,
            transmis: options.descripteurs,
            terminal: options.terminal_controle,
        })?;
        let enfant = enfant::lancer(
            preparation,
            lecture_etape,
            options.entree,
            options.sortie,
            options.erreurs,
        )?;
        let detail = detail(gestion, abi, profil, true);
        Ok((ProcessusIsole::depuis_enfant(enfant, rapport()), detail))
    }

    /// Vérifie que tout ce que le profil exige est applicable ici ; renvoie
    /// l'ABI Landlock.
    fn exiger(&self, profil: &ProfilIsolation) -> Result<u32, Erreur> {
        let c = self.capacites_linux();
        let abi = match c.abi_landlock {
            Some(a) if a >= ABI_LANDLOCK_MINIMALE => a,
            autre => {
                return Err(Erreur::Indisponible(format!(
                    "Landlock d'ABI ≥ {ABI_LANDLOCK_MINIMALE} exigé, noyau : {} ; isolation refusée",
                    autre.map_or_else(|| "absent ou désactivé".to_owned(), |a| format!("ABI {a}"))
                )));
            }
        };
        if !c.seccomp {
            return Err(Erreur::Indisponible(format!(
                "seccomp en mode filtre indisponible (ou architecture {} non prise en charge) ; isolation refusée",
                std::env::consts::ARCH
            )));
        }
        if !profil.points_ipc.is_empty() {
            return Err(Erreur::Indisponible(format!(
                "points IPC demandés : Landlock (ABI {abi}) ne filtre pas connect() vers \
                 les sockets Unix nommées et l'espace de noms de montage qui fermerait ce \
                 trou n'est pas implémenté ; isolation refusée plutôt que partielle"
            )));
        }
        for p in profil.lecture.iter().chain(&profil.ecriture) {
            if !p.is_absolute() {
                return Err(Erreur::DonneesInvalides(format!(
                    "chemin {} : chemin absolu exigé",
                    p.display()
                )));
            }
        }
        Ok(abi)
    }
}

fn rapport() -> RapportIsolation {
    RapportIsolation {
        mesures: vec![Mesure::Landlock, Mesure::Seccomp],
    }
}

fn detail(
    gestion: Gestion,
    abi: u32,
    profil: &ProfilIsolation,
    lancement: bool,
) -> DetailIsolation {
    DetailIsolation {
        abi_landlock: abi,
        landlock_reseau: gestion.reseau,
        landlock_portee: gestion.portee,
        seccomp: true,
        no_new_privs: true,
        vidage_noyau_desactive: true,
        signaux_vers_soi: !profil.creation_processus,
        execve_unique: lancement && !profil.creation_processus,
        descripteurs_fermes: lancement,
        environnement_vide: lancement,
    }
}

fn autoriser_profil(jeu: &mut JeuRegles, profil: &ProfilIsolation) -> Result<(), Erreur> {
    for p in &profil.lecture {
        jeu.autoriser(p, DROITS_LECTURE)?;
    }
    for p in &profil.ecriture {
        jeu.autoriser(p, DROITS_ECRITURE)?;
    }
    Ok(())
}

fn valider_options(o: &OptionsLancement) -> Result<(), Erreur> {
    for (k, _) in &o.environnement {
        let b = std::os::unix::ffi::OsStrExt::as_bytes(k.as_os_str());
        if b.is_empty() || b.contains(&b'=') {
            return Err(Erreur::DonneesInvalides(
                "nom de variable d'environnement vide ou contenant « = »".into(),
            ));
        }
    }
    let mut cibles: Vec<RawFd> = o.descripteurs.iter().map(|(_, c)| *c).collect();
    cibles.sort_unstable();
    if cibles.windows(2).any(|w| w[0] == w[1]) {
        return Err(Erreur::DonneesInvalides(
            "descripteur cible en double".into(),
        ));
    }
    if cibles
        .iter()
        .any(|&c| !(3..=enfant::CIBLE_MAX).contains(&c))
    {
        return Err(Erreur::DonneesInvalides(format!(
            "descripteur cible hors de 3..={} (0 à 2 : entrée et sorties standard)",
            enfant::CIBLE_MAX
        )));
    }
    if let Some(t) = o.terminal_controle
        && !(0..=2).contains(&t)
        && !cibles.contains(&t)
    {
        return Err(Erreur::DonneesInvalides(
            "terminal de contrôle : ni entrée/sortie standard ni descripteur transmis".into(),
        ));
    }
    Ok(())
}

/// Nombre de fils d'exécution du processus courant.
fn nombre_de_fils() -> Result<usize, Erreur> {
    Ok(std::fs::read_dir("/proc/self/task")?.count())
}

impl Isolation for IsolationNative {
    fn capacites(&self) -> Result<CapacitesIsolation, Erreur> {
        let c = self.capacites_linux();
        let mut disponibles = Vec::new();
        if c.abi_landlock.is_some_and(|a| a >= ABI_LANDLOCK_MINIMALE) {
            disponibles.push(Mesure::Landlock);
        }
        if c.seccomp {
            disponibles.push(Mesure::Seccomp);
        }
        Ok(CapacitesIsolation { disponibles })
    }

    /// Restreint le processus courant : `no_new_privs`, `RLIMIT_CORE = 0`,
    /// `PR_SET_DUMPABLE = 0`, Landlock (lecture/écriture du profil, **aucune
    /// exécution**, pas de lecture implicite), seccomp (aucun `execve` ; sans
    /// création de processus : ni `fork` ni signal vers autrui).
    ///
    /// Refusé si le processus a plus d'un fil : Landlock et le filtre ne
    /// s'appliqueraient qu'au fil appelant. En cas d'échec en cours
    /// d'application, une partie des mesures peut être en place : le
    /// processus doit alors s'arrêter.
    fn restreindre_processus_courant(
        &self,
        profil: &ProfilIsolation,
    ) -> Result<RapportIsolation, Erreur> {
        self.restreindre_avec_detail(profil).map(|_| rapport())
    }

    /// Lance `programme` confiné, avec les [`OptionsLancement`] par défaut
    /// (environnement vide, entrée `/dev/null`, sorties héritées).
    fn lancer_isole(
        &self,
        programme: &Path,
        arguments: &[OsString],
        profil: &ProfilIsolation,
    ) -> Result<ProcessusIsole, Erreur> {
        self.lancer_isole_avec(programme, arguments, profil, OptionsLancement::default())
            .map(|(p, _)| p)
    }
}

impl IsolationNative {
    /// [`Isolation::restreindre_processus_courant`], avec le détail des
    /// mesures appliquées.
    pub fn restreindre_avec_detail(
        &self,
        profil: &ProfilIsolation,
    ) -> Result<DetailIsolation, Erreur> {
        let abi = self.exiger(profil)?;
        let fils = nombre_de_fils()?;
        if fils != 1 {
            return Err(Erreur::Indisponible(format!(
                "processus à {fils} fils d'exécution : Landlock et seccomp ne \
                 s'appliqueraient qu'au fil appelant ; isolation refusée"
            )));
        }
        let gestion = Gestion::pour_abi(abi, !profil.reseau);
        let mut jeu = JeuRegles::nouveau(gestion)?;
        autoriser_profil(&mut jeu, profil)?;
        let mut filtre = seccomp::construire(ReglesSeccomp {
            reseau: profil.reseau,
            creation_processus: profil.creation_processus,
            pointeur_execve: None,
        })?;
        filtre.renseigner_pid(enfant::pid_courant());

        enfant::durcir_processus_courant()?;
        jeu.restreindre().map_err(|source| Erreur::Systeme {
            operation: "landlock_restrict_self",
            source,
        })?;
        filtre.installer().map_err(|source| Erreur::Systeme {
            operation: "seccomp(SECCOMP_SET_MODE_FILTER)",
            source,
        })?;
        Ok(detail(gestion, abi, profil, false))
    }
}
