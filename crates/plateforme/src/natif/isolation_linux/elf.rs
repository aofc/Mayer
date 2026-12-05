//! Lecture minimale d'un en-tête ELF : vérifier que le programme est un ELF
//! 64 bits de l'architecture courante et trouver son interpréteur
//! (`PT_INTERP`, le chargeur dynamique), auquel Landlock doit accorder
//! l'exécution.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::Erreur;

const PT_INTERP: u32 = 3;
/// Longueur maximale acceptée pour le chemin de l'interpréteur.
const MAX_INTERP: u64 = 4096;
/// Nombre maximal d'en-têtes de programme examinés.
const MAX_ENTETES: u16 = 512;

#[cfg(target_arch = "x86_64")]
const MACHINE: Option<u16> = Some(62); // EM_X86_64
#[cfg(target_arch = "aarch64")]
const MACHINE: Option<u16> = Some(183); // EM_AARCH64
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const MACHINE: Option<u16> = None;

fn invalide(programme: &Path, raison: &str) -> Erreur {
    Erreur::DonneesInvalides(format!("programme {} : {raison}", programme.display()))
}

fn u16_le(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn u32_le(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn u64_le(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

/// Interpréteur ELF du programme (`None` pour un exécutable statique).
/// Refuse tout ce qui n'est pas un ELF 64 bits petit-boutiste de
/// l'architecture courante (scripts `#!` compris : leur interpréteur
/// échapperait à la règle d'exécution unique).
pub(super) fn interpreteur(programme: &Path) -> Result<Option<PathBuf>, Erreur> {
    let mut f = File::open(programme)?;
    let mut e = [0u8; 64];
    f.read_exact(&mut e)
        .map_err(|_| invalide(programme, "trop court pour un ELF"))?;
    if e[..4] != *b"\x7fELF" {
        return Err(invalide(
            programme,
            "pas un exécutable ELF (les scripts ne sont pas pris en charge)",
        ));
    }
    if e[4] != 2 || e[5] != 1 {
        return Err(invalide(programme, "ELF non 64 bits petit-boutiste"));
    }
    let machine = u16_le(&e, 0x12).ok_or_else(|| invalide(programme, "en-tête ELF"))?;
    if MACHINE != Some(machine) {
        return Err(invalide(
            programme,
            "architecture ELF différente de celle de Mayer",
        ));
    }
    let phoff = u64_le(&e, 0x20).ok_or_else(|| invalide(programme, "en-tête ELF"))?;
    let phentsize = u16_le(&e, 0x36).ok_or_else(|| invalide(programme, "en-tête ELF"))?;
    let phnum = u16_le(&e, 0x38).ok_or_else(|| invalide(programme, "en-tête ELF"))?;
    if phentsize < 0x38 || phnum > MAX_ENTETES {
        return Err(invalide(programme, "en-têtes de programme ELF invalides"));
    }
    let mut tables = vec![0u8; usize::from(phentsize) * usize::from(phnum)];
    f.seek(SeekFrom::Start(phoff))?;
    f.read_exact(&mut tables)
        .map_err(|_| invalide(programme, "en-têtes de programme ELF tronqués"))?;
    for ph in tables.chunks_exact(usize::from(phentsize)) {
        if u32_le(ph, 0) != Some(PT_INTERP) {
            continue;
        }
        let offset = u64_le(ph, 0x08).ok_or_else(|| invalide(programme, "PT_INTERP"))?;
        let taille = u64_le(ph, 0x20).ok_or_else(|| invalide(programme, "PT_INTERP"))?;
        if taille == 0 || taille > MAX_INTERP {
            return Err(invalide(programme, "PT_INTERP de taille invalide"));
        }
        let mut chemin = vec![0u8; usize::try_from(taille).unwrap_or(0)];
        f.seek(SeekFrom::Start(offset))?;
        f.read_exact(&mut chemin)
            .map_err(|_| invalide(programme, "PT_INTERP tronqué"))?;
        while chemin.last() == Some(&0) {
            chemin.pop();
        }
        if chemin.is_empty() || chemin.contains(&0) || chemin.first() != Some(&b'/') {
            return Err(invalide(programme, "PT_INTERP n'est pas un chemin absolu"));
        }
        use std::os::unix::ffi::OsStringExt;
        return Ok(Some(PathBuf::from(std::ffi::OsString::from_vec(chemin))));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interpreteur_de_l_executable_de_test() {
        let moi = std::env::current_exe().unwrap();
        let i = interpreteur(&moi).unwrap();
        // Les binaires de test Rust sous Linux glibc sont dynamiques.
        if let Some(i) = i {
            assert!(i.is_absolute());
            assert!(i.exists(), "{}", i.display());
        }
    }

    #[test]
    fn script_refuse() {
        let d = std::env::temp_dir().join(format!("mayer-elf-{}", std::process::id()));
        std::fs::write(&d, b"#!/bin/sh\necho x\n").unwrap();
        let r = interpreteur(&d);
        std::fs::remove_file(&d).unwrap();
        assert!(matches!(r, Err(Erreur::DonneesInvalides(_))));
    }
}
