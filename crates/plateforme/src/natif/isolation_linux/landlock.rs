//! Landlock en liste blanche (repris du spike openssh, `src/sandbox.rs`).
//!
//! Le jeu de règles est construit dans le parent (descripteur à fermeture
//! sur exec) ; l'enfant n'appelle que `landlock_restrict_self`.
//!
//! Droits gérés : tous ceux de l'ABI du noyau (système de fichiers ; réseau
//! TCP si ABI ≥ 4 ; portée « sockets abstraites » et « signaux » si ABI ≥ 6).
//! Un droit géré et non accordé par une règle est refusé.

// Appels système Landlock : aucun équivalent dans std.
#![allow(unsafe_code)]

use std::fs::OpenOptions;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::Erreur;

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

// Droits « système de fichiers » (uapi/linux/landlock.h).
pub(super) const FS_EXECUTE: u64 = 1 << 0;
pub(super) const FS_WRITE_FILE: u64 = 1 << 1;
pub(super) const FS_READ_FILE: u64 = 1 << 2;
pub(super) const FS_READ_DIR: u64 = 1 << 3;
pub(super) const FS_REMOVE_DIR: u64 = 1 << 4;
pub(super) const FS_REMOVE_FILE: u64 = 1 << 5;
pub(super) const FS_MAKE_DIR: u64 = 1 << 7;
pub(super) const FS_MAKE_REG: u64 = 1 << 8;
/// ABI 2.
pub(super) const FS_REFER: u64 = 1 << 13;
/// ABI 3.
pub(super) const FS_TRUNCATE: u64 = 1 << 14;
/// ABI 5.
pub(super) const FS_IOCTL_DEV: u64 = 1 << 15;
/// Droits applicables à un fichier (non répertoire).
const DROITS_FICHIER: u64 = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV;

// Réseau (ABI 4).
const NET_BIND_TCP: u64 = 1 << 0;
const NET_CONNECT_TCP: u64 = 1 << 1;
// Portée (ABI 6).
const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const SCOPE_SIGNAL: u64 = 1 << 1;

#[repr(C)]
struct AttributsJeu {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct AttributsChemin {
    allowed_access: u64,
    parent_fd: i32,
}

/// Version de l'ABI Landlock du noyau, `None` si Landlock est absent ou
/// désactivé.
pub(super) fn abi() -> Option<u32> {
    // SÉCURITÉ : avec l'option VERSION, attr doit être nul et size 0 ; le
    // noyau ne lit ni n'écrit aucune mémoire et renvoie la version.
    let r = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<AttributsJeu>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    u32::try_from(r).ok().filter(|&v| v >= 1)
}

/// Ce que gère un jeu de règles, selon l'ABI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Gestion {
    /// Droits fichiers gérés.
    pub fs: u64,
    /// `bind`/`connect` TCP gérés (ABI ≥ 4) : sans règle, tout est refusé.
    pub reseau: bool,
    /// Portée : sockets abstraites et signaux hors du domaine (ABI ≥ 6).
    pub portee: bool,
}

impl Gestion {
    /// `gerer_reseau` : vrai si le TCP doit être fermé (profil sans réseau).
    pub(super) fn pour_abi(abi: u32, gerer_reseau: bool) -> Gestion {
        let mut fs: u64 = (1 << 13) - 1; // ABI 1 : bits 0 à 12.
        if abi >= 2 {
            fs |= FS_REFER;
        }
        if abi >= 3 {
            fs |= FS_TRUNCATE;
        }
        if abi >= 5 {
            fs |= FS_IOCTL_DEV;
        }
        Gestion {
            fs,
            reseau: gerer_reseau && abi >= 4,
            portee: abi >= 6,
        }
    }
}

/// Jeu de règles en cours de construction ou prêt.
#[derive(Debug)]
pub(super) struct JeuRegles {
    fd: OwnedFd,
    /// Droits fichiers gérés (les règles n'en accordent pas d'autres).
    fs: u64,
}

impl JeuRegles {
    pub(super) fn nouveau(gestion: Gestion) -> Result<JeuRegles, Erreur> {
        let attr = AttributsJeu {
            handled_access_fs: gestion.fs,
            handled_access_net: if gestion.reseau {
                NET_BIND_TCP | NET_CONNECT_TCP
            } else {
                0
            },
            scoped: if gestion.portee {
                SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL
            } else {
                0
            },
        };
        // Taille selon les champs connus du noyau (8, 16 ou 24 octets).
        let taille = if gestion.portee {
            24
        } else if gestion.reseau {
            16
        } else {
            8
        };
        // SÉCURITÉ : `attr` est une structure #[repr(C)] locale valide d'au
        // moins `taille` octets ; le noyau la lit seulement. Le résultat est
        // un nouveau descripteur (fermeture sur exec) ou -1.
        let r = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &raw const attr,
                taille as libc::size_t,
                0u32,
            )
        };
        if r < 0 {
            return Err(Erreur::systeme("landlock_create_ruleset"));
        }
        let brut = i32::try_from(r)
            .map_err(|_| Erreur::DonneesInvalides("descripteur Landlock".into()))?;
        // SÉCURITÉ : `brut` vient d'être créé par le noyau et n'appartient
        // qu'à nous.
        let fd = unsafe { OwnedFd::from_raw_fd(brut) };
        Ok(JeuRegles { fd, fs: gestion.fs })
    }

    /// Accorde `droits` sous `chemin` (restreints aux droits gérés, et aux
    /// droits « fichier » si ce n'est pas un répertoire).
    pub(super) fn autoriser(&mut self, chemin: &Path, droits: u64) -> Result<(), Erreur> {
        // O_PATH : aucun accès au contenu, suit les liens symboliques (la
        // règle porte sur l'inode cible, comme l'accès réel).
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
            .open(chemin)
            .map_err(|e| {
                Erreur::DonneesInvalides(format!(
                    "Landlock : chemin {} inaccessible ({e})",
                    chemin.display()
                ))
            })?;
        let est_rep = f.metadata()?.is_dir();
        let mut droits = droits & self.fs;
        if !est_rep {
            droits &= DROITS_FICHIER;
        }
        if droits == 0 {
            return Ok(());
        }
        let attr = AttributsChemin {
            allowed_access: droits,
            parent_fd: f.as_raw_fd(),
        };
        // SÉCURITÉ : les deux descripteurs sont valides pendant l'appel ;
        // `attr` est une structure locale #[repr(C, packed)] conforme à
        // l'uapi, que le noyau lit seulement.
        let r = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                self.fd.as_raw_fd(),
                LANDLOCK_RULE_PATH_BENEATH,
                &raw const attr,
                0u32,
            )
        };
        if r != 0 {
            return Err(Erreur::Systeme {
                operation: "landlock_add_rule",
                source: io::Error::last_os_error(),
            });
        }
        Ok(())
    }

    /// Applique le jeu au fil courant (irréversible). Exige `no_new_privs`.
    /// Sans allocation (appelable après `fork`).
    pub(super) fn restreindre(&self) -> io::Result<()> {
        // SÉCURITÉ : le descripteur est un jeu de règles Landlock valide,
        // possédé par `self` ; aucun pointeur n'est passé.
        let r =
            unsafe { libc::syscall(libc::SYS_landlock_restrict_self, self.fd.as_raw_fd(), 0u32) };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
