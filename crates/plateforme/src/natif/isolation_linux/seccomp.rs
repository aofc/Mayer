//! Filtre seccomp-bpf du processus confiné (repris du spike openssh, section 3
//! de `spikes/openssh-spike/RAPPORT.md`, et durci).
//!
//! Le filtre est construit dans le parent (allocation permise) ; l'enfant
//! n'y écrit que son propre PID (instructions marquées) avant de l'installer.
//!
//! Politique : liste de refus, action par défaut ALLOW, comme le spike. Le
//! programme confiné (ssh) est trop riche pour une liste blanche d'appels
//! système stable d'une version de glibc à l'autre ; ce sont Landlock (fichiers,
//! exécution) et les règles ci-dessous (processus, sockets, signaux, noyau)
//! qui ferment les portes.
//!
//! Fermé sans condition :
//! - architecture différente de celle du binaire (appels 32 bits, x32) :
//!   processus tué ou `ENOSYS` ;
//! - `execveat`, `ptrace`, `process_vm_*`, `pidfd_getfd`, montages et
//!   espaces de noms, `bpf`, `perf_event_open`, `userfaultfd`, `io_uring`,
//!   trousseau noyau, modules, `kexec`… : `EPERM` ;
//! - `clone`/`clone3` avec drapeaux d'espace de noms ; `clone3` toujours
//!   `ENOSYS` (la glibc se replie sur `clone`, dont on lit les drapeaux) ;
//! - `ioctl(TIOCSTI)` et `ioctl(TIOCLINUX)` (injection dans un terminal) ;
//! - `socket` : seules les familles du profil (aucune sans réseau ; jamais
//!   `AF_UNIX`, voir `mod.rs`), `listen` refusé sans réseau.
//!
//! Selon le profil (`creation_processus` faux) :
//! - aucun nouveau processus : `clone` sans `CLONE_THREAD`, `fork`, `vfork` ;
//! - `execve` permis uniquement avec le pointeur exact du lancement (pour
//!   `restreindre_processus_courant` : jamais) ;
//! - signaux (`kill`, `tgkill`, `rt_*sigqueueinfo`) seulement vers soi-même,
//!   `tkill` et `pidfd_send_signal` refusés.

// Installation du filtre : appel système sans équivalent dans std.
#![allow(unsafe_code)]

use std::io;

use crate::Erreur;

const RET_ALLOW: u32 = 0x7fff_0000;
const RET_ERRNO: u32 = 0x0005_0000;
const RET_KILL_PROCESS: u32 = 0x8000_0000;

const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
const SECCOMP_GET_ACTION_AVAIL: libc::c_ulong = 2;

const TIOCSTI: u32 = 0x5412;
const TIOCLINUX: u32 = 0x541C;

/// Drapeaux de `clone` qui créent un espace de noms.
const CLONE_ESPACES: u32 = (libc::CLONE_NEWNS
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWNET
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWCGROUP) as u32;

#[cfg(target_arch = "x86_64")]
const ARCH_AUDIT: Option<u32> = Some(0xC000_003E);
#[cfg(target_arch = "aarch64")]
const ARCH_AUDIT: Option<u32> = Some(0xC000_00B7);
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const ARCH_AUDIT: Option<u32> = None;

/// Bit des appels système x32 (x86_64 seulement).
#[cfg(target_arch = "x86_64")]
const BIT_X32: u32 = 0x4000_0000;

// Décalages dans `struct seccomp_data` (petit-boutiste : moitié basse d'un
// argument 64 bits à +0, haute à +4).
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
const fn arg_bas(i: u32) -> u32 {
    16 + 8 * i
}
const fn arg_haut(i: u32) -> u32 {
    20 + 8 * i
}

/// Ce que le filtre doit permettre.
#[derive(Debug, Clone, Copy)]
pub(super) struct ReglesSeccomp {
    /// `socket(AF_INET|AF_INET6)`, `socket(AF_NETLINK, NETLINK_ROUTE)`, `listen`.
    pub reseau: bool,
    /// `fork`, `clone` de processus, `execve` quelconque, signaux vers autrui.
    pub creation_processus: bool,
    /// `Some(p)` : seul `execve(p, …)` (adresse exacte) est permis ;
    /// `None` : aucun (sauf si `creation_processus`).
    pub pointeur_execve: Option<u64>,
}

/// Programme BPF prêt à installer, et emplacements du PID à renseigner.
#[derive(Debug)]
pub(super) struct FiltreSeccomp {
    instructions: Vec<libc::sock_filter>,
    emplacements_pid: Vec<usize>,
}

/// Vrai si seccomp en mode filtre, avec les actions utilisées, est
/// disponible, et si l'architecture est prise en charge par ce filtre.
pub(super) fn disponible() -> bool {
    if ARCH_AUDIT.is_none() {
        return false;
    }
    [RET_ALLOW, RET_ERRNO, RET_KILL_PROCESS]
        .iter()
        .all(|action| {
            // SÉCURITÉ : SECCOMP_GET_ACTION_AVAIL lit un u32 à l'adresse
            // fournie (variable locale valide) et ne modifie rien ; il
            // n'installe aucun filtre.
            let r = unsafe {
                libc::syscall(
                    libc::SYS_seccomp,
                    SECCOMP_GET_ACTION_AVAIL,
                    0 as libc::c_ulong,
                    std::ptr::from_ref::<u32>(action),
                )
            };
            r == 0
        })
}

// --- Mini-assembleur BPF : sauts vers l'avant par étiquettes ---------------

#[derive(Clone, Copy)]
enum Cible {
    Suivante,
    Etiquette(usize),
}

struct Instr {
    code: u16,
    k: u32,
    vrai: Cible,
    faux: Cible,
    pid: bool,
}

#[derive(Default)]
struct Assembleur {
    instrs: Vec<Instr>,
    etiquettes: Vec<Option<usize>>,
}

impl Assembleur {
    fn etiquette(&mut self) -> usize {
        self.etiquettes.push(None);
        self.etiquettes.len() - 1
    }
    fn poser(&mut self, e: usize) {
        self.etiquettes[e] = Some(self.instrs.len());
    }
    fn brut(&mut self, code: u32, k: u32, vrai: Cible, faux: Cible, pid: bool) {
        self.instrs.push(Instr {
            code: code as u16,
            k,
            vrai,
            faux,
            pid,
        });
    }
    fn charger(&mut self, decalage: u32) {
        self.brut(
            libc::BPF_LD | libc::BPF_W | libc::BPF_ABS,
            decalage,
            Cible::Suivante,
            Cible::Suivante,
            false,
        );
    }
    fn retour(&mut self, k: u32) {
        self.brut(
            libc::BPF_RET | libc::BPF_K,
            k,
            Cible::Suivante,
            Cible::Suivante,
            false,
        );
    }
    /// Si A == k aller à `vrai`, sinon à `faux`.
    fn si_egal(&mut self, k: u32, vrai: Cible, faux: Cible) {
        self.brut(
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
            k,
            vrai,
            faux,
            false,
        );
    }
    /// Comme `si_egal`, la constante étant le PID (renseigné dans l'enfant).
    fn si_egal_pid(&mut self, vrai: Cible, faux: Cible) {
        self.brut(
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K,
            0,
            vrai,
            faux,
            true,
        );
    }
    /// Si A & k != 0 aller à `vrai`, sinon à `faux`.
    fn si_bits(&mut self, k: u32, vrai: Cible, faux: Cible) {
        self.brut(
            libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K,
            k,
            vrai,
            faux,
            false,
        );
    }
    #[cfg(target_arch = "x86_64")]
    fn si_superieur_ou_egal(&mut self, k: u32, vrai: Cible, faux: Cible) {
        self.brut(
            libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K,
            k,
            vrai,
            faux,
            false,
        );
    }

    fn assembler(self) -> Result<FiltreSeccomp, Erreur> {
        let mut instructions = Vec::with_capacity(self.instrs.len());
        let mut emplacements_pid = Vec::new();
        for (i, ins) in self.instrs.iter().enumerate() {
            let saut = |c: Cible| -> Result<u8, Erreur> {
                match c {
                    Cible::Suivante => Ok(0),
                    Cible::Etiquette(e) => {
                        let cible = self.etiquettes.get(e).copied().flatten().ok_or_else(|| {
                            Erreur::DonneesInvalides("seccomp : étiquette non posée".into())
                        })?;
                        cible
                            .checked_sub(i + 1)
                            .and_then(|d| u8::try_from(d).ok())
                            .ok_or_else(|| {
                                Erreur::DonneesInvalides("seccomp : saut hors portée".into())
                            })
                    }
                }
            };
            if ins.pid {
                emplacements_pid.push(i);
            }
            instructions.push(libc::sock_filter {
                code: ins.code,
                jt: saut(ins.vrai)?,
                jf: saut(ins.faux)?,
                k: ins.k,
            });
        }
        if instructions.len() > usize::from(u16::MAX) {
            return Err(Erreur::DonneesInvalides(
                "seccomp : programme trop long".into(),
            ));
        }
        Ok(FiltreSeccomp {
            instructions,
            emplacements_pid,
        })
    }
}

fn nr(n: libc::c_long) -> u32 {
    // Numéros d'appels système : petits entiers positifs.
    n as u32
}

fn errno(e: i32) -> u32 {
    RET_ERRNO | (e as u32 & 0xffff)
}

/// Bloc « si l'appel est `n` : refuser avec `e` ».
fn refuser(a: &mut Assembleur, n: libc::c_long, e: i32) {
    let suite = a.etiquette();
    a.si_egal(nr(n), Cible::Suivante, Cible::Etiquette(suite));
    a.retour(errno(e));
    a.poser(suite);
}

/// Bloc « si l'appel est `n` : permis seulement si l'argument `i` vaut le
/// PID du processus (64 bits : moitié haute nulle), sinon `EPERM` ».
fn seulement_vers_soi(a: &mut Assembleur, n: libc::c_long, i: u32) {
    let suite = a.etiquette();
    let refus = a.etiquette();
    a.si_egal(nr(n), Cible::Suivante, Cible::Etiquette(suite));
    a.charger(arg_bas(i));
    a.si_egal_pid(Cible::Suivante, Cible::Etiquette(refus));
    a.charger(arg_haut(i));
    a.si_egal(0, Cible::Suivante, Cible::Etiquette(refus));
    a.retour(RET_ALLOW);
    a.poser(refus);
    a.retour(errno(libc::EPERM));
    a.poser(suite);
}

/// Construit le filtre.
pub(super) fn construire(regles: ReglesSeccomp) -> Result<FiltreSeccomp, Erreur> {
    let arch = ARCH_AUDIT.ok_or_else(|| {
        Erreur::Indisponible(format!(
            "seccomp : architecture {} non prise en charge par le filtre",
            std::env::consts::ARCH
        ))
    })?;
    let mut a = Assembleur::default();

    // Architecture : tout autre ABI (32 bits) tue le processus.
    let bonne_arch = a.etiquette();
    a.charger(OFF_ARCH);
    a.si_egal(arch, Cible::Etiquette(bonne_arch), Cible::Suivante);
    a.retour(RET_KILL_PROCESS);
    a.poser(bonne_arch);
    a.charger(OFF_NR);
    #[cfg(target_arch = "x86_64")]
    {
        // Appels x32 : même AUDIT_ARCH, numéros décalés ; ils échapperaient
        // à la liste ci-dessous.
        let suite = a.etiquette();
        a.si_superieur_ou_egal(BIT_X32, Cible::Suivante, Cible::Etiquette(suite));
        a.retour(errno(libc::ENOSYS));
        a.poser(suite);
    }

    // Refus sans condition.
    let mut refuses: Vec<libc::c_long> = vec![
        libc::SYS_execveat,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_pidfd_getfd,
        libc::SYS_kcmp,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_fsopen,
        libc::SYS_fsconfig,
        libc::SYS_fsmount,
        libc::SYS_fspick,
        libc::SYS_move_mount,
        libc::SYS_open_tree,
        libc::SYS_mount_setattr,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_open_by_handle_at,
        libc::SYS_name_to_handle_at,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,
        libc::SYS_process_madvise,
    ];
    if !regles.reseau {
        refuses.push(libc::SYS_listen);
    }
    if !regles.creation_processus {
        #[cfg(target_arch = "x86_64")]
        refuses.extend([libc::SYS_fork, libc::SYS_vfork]);
        refuses.extend([
            libc::SYS_tkill,
            libc::SYS_pidfd_send_signal,
            libc::SYS_pidfd_open,
        ]);
    }
    for n in refuses {
        refuser(&mut a, n, libc::EPERM);
    }

    // clone3 : drapeaux dans une structure en mémoire, illisibles par BPF.
    refuser(&mut a, libc::SYS_clone3, libc::ENOSYS);

    // clone : jamais d'espace de noms ; sans création de processus, seulement
    // des fils d'exécution (CLONE_THREAD).
    {
        let suite = a.etiquette();
        let refus = a.etiquette();
        let permis = a.etiquette();
        a.si_egal(
            nr(libc::SYS_clone),
            Cible::Suivante,
            Cible::Etiquette(suite),
        );
        a.charger(arg_bas(0));
        a.si_bits(CLONE_ESPACES, Cible::Etiquette(refus), Cible::Suivante);
        if regles.creation_processus {
            a.retour(RET_ALLOW);
        } else {
            a.si_bits(
                libc::CLONE_THREAD as u32,
                Cible::Etiquette(permis),
                Cible::Etiquette(refus),
            );
        }
        a.poser(permis);
        a.retour(RET_ALLOW);
        a.poser(refus);
        a.retour(errno(libc::EPERM));
        a.poser(suite);
    }

    // execve.
    if !regles.creation_processus {
        let suite = a.etiquette();
        let refus = a.etiquette();
        a.si_egal(
            nr(libc::SYS_execve),
            Cible::Suivante,
            Cible::Etiquette(suite),
        );
        if let Some(p) = regles.pointeur_execve {
            a.charger(arg_bas(0));
            a.si_egal(p as u32, Cible::Suivante, Cible::Etiquette(refus));
            a.charger(arg_haut(0));
            a.si_egal((p >> 32) as u32, Cible::Suivante, Cible::Etiquette(refus));
            a.retour(RET_ALLOW);
        }
        a.poser(refus);
        a.retour(errno(libc::EPERM));
        a.poser(suite);

        // Signaux : seulement vers soi-même.
        seulement_vers_soi(&mut a, libc::SYS_kill, 0);
        seulement_vers_soi(&mut a, libc::SYS_tgkill, 0);
        seulement_vers_soi(&mut a, libc::SYS_rt_sigqueueinfo, 0);
        seulement_vers_soi(&mut a, libc::SYS_rt_tgsigqueueinfo, 0);
    }

    // socket : familles permises.
    {
        let suite = a.etiquette();
        let permis = a.etiquette();
        let refus = a.etiquette();
        a.si_egal(
            nr(libc::SYS_socket),
            Cible::Suivante,
            Cible::Etiquette(suite),
        );
        if regles.reseau {
            let pas_netlink = a.etiquette();
            a.charger(arg_bas(0));
            a.si_egal(
                libc::AF_INET as u32,
                Cible::Etiquette(permis),
                Cible::Suivante,
            );
            a.si_egal(
                libc::AF_INET6 as u32,
                Cible::Etiquette(permis),
                Cible::Suivante,
            );
            a.si_egal(
                libc::AF_NETLINK as u32,
                Cible::Suivante,
                Cible::Etiquette(pas_netlink),
            );
            a.charger(arg_bas(2));
            a.si_egal(
                libc::NETLINK_ROUTE as u32,
                Cible::Etiquette(permis),
                Cible::Etiquette(refus),
            );
            a.poser(pas_netlink);
        }
        a.poser(refus);
        a.retour(errno(libc::EAFNOSUPPORT));
        a.poser(permis);
        a.retour(RET_ALLOW);
        a.poser(suite);
    }

    // ioctl : pas d'injection dans un terminal.
    {
        let suite = a.etiquette();
        let refus = a.etiquette();
        a.si_egal(
            nr(libc::SYS_ioctl),
            Cible::Suivante,
            Cible::Etiquette(suite),
        );
        a.charger(arg_bas(1));
        a.si_egal(TIOCSTI, Cible::Etiquette(refus), Cible::Suivante);
        a.si_egal(TIOCLINUX, Cible::Etiquette(refus), Cible::Suivante);
        a.retour(RET_ALLOW);
        a.poser(refus);
        a.retour(errno(libc::EPERM));
        a.poser(suite);
    }

    a.retour(RET_ALLOW);
    a.assembler()
}

impl FiltreSeccomp {
    /// Renseigne le PID du processus qui va installer le filtre. Sans
    /// allocation (appelable après `fork`).
    pub(super) fn renseigner_pid(&mut self, pid: u32) {
        for &i in &self.emplacements_pid {
            if let Some(ins) = self.instructions.get_mut(i) {
                ins.k = pid;
            }
        }
    }

    /// Installe le filtre sur le fil courant. Exige `no_new_privs`. Sans
    /// allocation (appelable après `fork`).
    pub(super) fn installer(&self) -> io::Result<()> {
        let prog = libc::sock_fprog {
            // Longueur bornée à u16::MAX dans `assembler`.
            len: self.instructions.len() as u16,
            filter: self.instructions.as_ptr().cast_mut(),
        };
        // SÉCURITÉ : `prog` décrit un tableau valide de `len` instructions
        // qui vit pendant l'appel ; le noyau le copie et ne le modifie pas
        // (d'où le *mut sans écriture). Le programme a été vérifié par
        // construction (sauts vers l'avant, bornés) et le noyau le revérifie.
        let r = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                0 as libc::c_ulong,
                &raw const prog,
            )
        };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn longueur(&self) -> usize {
        self.instructions.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filtres_assembles() {
        for reseau in [false, true] {
            for creation_processus in [false, true] {
                for pointeur_execve in [None, Some(0x1234_5678_9abc_def0)] {
                    let f = construire(ReglesSeccomp {
                        reseau,
                        creation_processus,
                        pointeur_execve,
                    })
                    .unwrap();
                    assert!(f.longueur() > 50);
                    // Les emplacements du PID n'existent que si les signaux
                    // sont limités.
                    assert_eq!(f.emplacements_pid.is_empty(), creation_processus);
                    // Dernière instruction : ALLOW par défaut.
                    let der = f.instructions.last().unwrap();
                    assert_eq!(der.k, RET_ALLOW);
                }
            }
        }
    }

    #[test]
    fn pid_renseigne() {
        let mut f = construire(ReglesSeccomp {
            reseau: false,
            creation_processus: false,
            pointeur_execve: None,
        })
        .unwrap();
        f.renseigner_pid(4242);
        assert_eq!(f.emplacements_pid.len(), 4);
        for &i in &f.emplacements_pid {
            assert_eq!(f.instructions[i].k, 4242);
        }
    }
}
