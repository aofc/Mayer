//! Protection mémoire Linux : mlock + MADV_DONTDUMP, RLIMIT_CORE = 0 et
//! PR_SET_DUMPABLE = 0.
//!
//! Points d'attention :
//! - `mlock` est plafonné par `RLIMIT_MEMLOCK` (souvent 8 Mio, parfois
//!   64 Kio) sauf avec `CAP_IPC_LOCK`. Un refus est rapporté avec la limite
//!   courante, ce qui est déjà verrouillé (`VmLck`) et le remède, jamais
//!   ignoré.
//! - `RLIMIT_CORE = 0` ne suffit pas quand `core_pattern` est un tube
//!   (systemd-coredump, apport) : le noyau ne l'applique pas aux tubes.
//!   C'est `PR_SET_DUMPABLE = 0` qui interdit alors le vidage (sauf
//!   `fs.suid_dumpable = 2`, où le vidage reste lisible par root seul), et
//!   `MADV_DONTDUMP` qui exclut les pages secrètes de tout vidage restant.
//! - `PR_SET_DUMPABLE = 0` rend aussi le processus non traçable (ptrace) et
//!   ses fichiers `/proc/<pid>` inaccessibles aux autres processus du même
//!   utilisateur, sauf `CAP_SYS_PTRACE`. Il est remis à 1 par `execve` d'un
//!   binaire lisible : à rappeler après tout `exec`.

// Appels système sans équivalent sûr dans la bibliothèque standard.
#![allow(unsafe_code)]

use std::io;

use crate::{Erreur, MesuresVidage, ProtectionMemoire};

/// Bit de `CAP_IPC_LOCK` dans les masques de capacités de `/proc/self/status`.
const CAP_IPC_LOCK: u32 = 14;

/// Protection mémoire native Linux.
#[derive(Debug)]
pub struct ProtectionMemoireNative {
    page: usize,
}

impl ProtectionMemoireNative {
    /// Interroge la taille de page du système.
    pub fn nouvelle() -> Result<Self, Erreur> {
        // SÉCURITÉ : sysconf ne prend aucun pointeur et n'a pas de précondition.
        let p = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if p <= 0 {
            return Err(Erreur::systeme("sysconf(_SC_PAGESIZE)"));
        }
        let page = usize::try_from(p)
            .ok()
            .filter(|p| p.is_power_of_two())
            .ok_or_else(|| Erreur::DonneesInvalides(format!("taille de page {p}")))?;
        Ok(ProtectionMemoireNative { page })
    }

    /// Pages entières couvrant `region` : (début aligné, longueur multiple
    /// de la page). C'est la plage réellement touchée par mlock et madvise.
    fn pages(&self, region: &[u8]) -> Result<(usize, usize), Erreur> {
        let debut = region.as_ptr() as usize;
        let debut_page = debut & !(self.page - 1);
        let fin = debut
            .checked_add(region.len())
            .and_then(|f| f.checked_next_multiple_of(self.page))
            .ok_or_else(|| Erreur::DonneesInvalides("région hors de l'espace d'adresses".into()))?;
        Ok((debut_page, fin - debut_page))
    }

    /// MADV_DONTDUMP / MADV_DODUMP sur les pages entières couvrant `region`
    /// (madvise exige un début aligné). Comme pour mlock, une page partagée
    /// avec une autre donnée est entièrement concernée.
    fn conseiller_vidage(&self, region: &[u8], conseil: libc::c_int) -> Result<(), Erreur> {
        let (debut, longueur) = self.pages(region)?;
        // SÉCURITÉ : la plage couvre les pages d'une tranche valide, donc
        // projetées dans notre espace d'adresses ; MADV_DONTDUMP/MADV_DODUMP
        // ne changent que l'attribut de vidage de la projection, jamais son
        // contenu ni sa validité (aucune écriture via ce pointeur).
        let r = unsafe { libc::madvise(debut as *mut libc::c_void, longueur, conseil) };
        if r != 0 {
            return Err(Erreur::systeme(if conseil == libc::MADV_DONTDUMP {
                "madvise(MADV_DONTDUMP)"
            } else {
                "madvise(MADV_DODUMP)"
            }));
        }
        Ok(())
    }
}

/// Limite `RLIMIT_MEMLOCK` (courante, maximale), en octets ; `None` pour
/// illimitée.
fn limite_memlock() -> Option<(Option<u64>, Option<u64>)> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SÉCURITÉ : pointeur vers une structure locale initialisée, écrite par
    // getrlimit pendant l'appel seulement.
    if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut lim) } != 0 {
        return None;
    }
    let conv = |v: libc::rlim_t| (v != libc::RLIM_INFINITY).then_some(v);
    Some((conv(lim.rlim_cur), conv(lim.rlim_max)))
}

/// Ligne `Cle:` de `/proc/self/status`, sans la clé.
fn statut(cle: &str) -> Option<String> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    s.lines()
        .find_map(|l| l.strip_prefix(cle))
        .map(|v| v.trim().to_owned())
}

/// Vrai si `CAP_IPC_LOCK` est dans les capacités effectives.
fn a_cap_ipc_lock() -> Option<bool> {
    let masque = u64::from_str_radix(&statut("CapEff:")?, 16).ok()?;
    Some(masque & (1 << CAP_IPC_LOCK) != 0)
}

/// Explique un refus de mlock : limite, déjà verrouillé, remède.
fn expliquer_refus_mlock(e: io::Error, longueur: usize) -> Erreur {
    let fmt = |v: Option<u64>| v.map_or_else(|| "illimitée".to_owned(), |o| format!("{o} octets"));
    let limite = match limite_memlock() {
        Some((cur, max)) => format!("RLIMIT_MEMLOCK = {} (max {})", fmt(cur), fmt(max)),
        None => "RLIMIT_MEMLOCK illisible".to_owned(),
    };
    let deja = statut("VmLck:").map_or_else(|| "VmLck inconnu".into(), |v| format!("VmLck {v}"));
    let cap = match a_cap_ipc_lock() {
        Some(true) => "CAP_IPC_LOCK présente",
        Some(false) => "sans CAP_IPC_LOCK",
        None => "CAP_IPC_LOCK inconnue",
    };
    let message = format!(
        "{e} ; verrouillage de {longueur} octets refusé : {limite}, déjà verrouillé : {deja}, \
         {cap} (augmenter la limite : LimitMEMLOCK= de systemd, limits.conf ou ulimit -l)"
    );
    Erreur::Systeme {
        operation: "mlock",
        source: io::Error::new(e.kind(), message),
    }
}

impl ProtectionMemoire for ProtectionMemoireNative {
    fn taille_page(&self) -> usize {
        self.page
    }

    fn verrouiller(&self, region: &[u8]) -> Result<(), Erreur> {
        if region.is_empty() {
            return Ok(());
        }
        // SÉCURITÉ : mlock ne lit ni n'écrit la mémoire ; pointeur et longueur
        // proviennent d'une tranche valide (le noyau arrondit aux pages). Le
        // verrouillage survit à l'emprunt : l'appelant doit déverrouiller
        // avant de libérer (TamponVerrouille le fait dans Drop).
        let r = unsafe { libc::mlock(region.as_ptr().cast(), region.len()) };
        if r != 0 {
            return Err(expliquer_refus_mlock(
                io::Error::last_os_error(),
                region.len(),
            ));
        }
        if let Err(e) = self.conseiller_vidage(region, libc::MADV_DONTDUMP) {
            // Ne pas laisser un état à moitié appliqué.
            // SÉCURITÉ : même tranche valide que pour mlock ci-dessus.
            let _ = unsafe { libc::munlock(region.as_ptr().cast(), region.len()) };
            return Err(e);
        }
        Ok(())
    }

    fn deverrouiller(&self, region: &[u8]) -> Result<(), Erreur> {
        if region.is_empty() {
            return Ok(());
        }
        // Les deux opérations sont tentées même si la première échoue.
        let conseil = self.conseiller_vidage(region, libc::MADV_DODUMP);
        // SÉCURITÉ : munlock ne lit ni n'écrit la mémoire ; pointeur et
        // longueur issus d'une tranche valide.
        let r = unsafe { libc::munlock(region.as_ptr().cast(), region.len()) };
        if r != 0 {
            return Err(Erreur::systeme("munlock"));
        }
        conseil
    }

    /// Applique RLIMIT_CORE = 0 puis PR_SET_DUMPABLE = 0, relit l'état
    /// obtenu, et échoue en nommant chaque mesure manquante si l'une d'elles
    /// n'a pas pris (les autres restent appliquées : c'est irréversible).
    fn interdire_vidages(&self) -> Result<MesuresVidage, Erreur> {
        let mut echecs: Vec<(&'static str, io::Error)> = Vec::new();

        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SÉCURITÉ : pointeur vers une structure locale initialisée, lue
        // seulement pendant l'appel.
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) } != 0 {
            echecs.push(("setrlimit(RLIMIT_CORE)", io::Error::last_os_error()));
        }
        let non: libc::c_ulong = 0;
        // SÉCURITÉ : prctl(PR_SET_DUMPABLE) ne prend que des entiers.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, non, non, non, non) } != 0 {
            echecs.push(("prctl(PR_SET_DUMPABLE)", io::Error::last_os_error()));
        }

        // Relecture : on ne rapporte que ce que le noyau confirme.
        let mut lim = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        // SÉCURITÉ : pointeur vers une structure locale, écrite par getrlimit.
        let core_ok = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut lim) } == 0
            && lim.rlim_cur == 0
            && lim.rlim_max == 0;
        // SÉCURITÉ : prctl(PR_GET_DUMPABLE) sans pointeur.
        let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE) };
        let mesures = MesuresVidage {
            vidage_noyau_desactive: core_ok && dumpable == 0,
            non_tracable: dumpable == 0,
            exclusion_rapport_erreurs: false,
        };
        if !core_ok && echecs.is_empty() {
            echecs.push((
                "getrlimit(RLIMIT_CORE)",
                io::Error::other("RLIMIT_CORE relu non nul après setrlimit"),
            ));
        }
        if dumpable != 0 && echecs.iter().all(|(op, _)| !op.starts_with("prctl")) {
            echecs.push((
                "prctl(PR_GET_DUMPABLE)",
                io::Error::other(format!("PR_GET_DUMPABLE relu à {dumpable}")),
            ));
        }

        match echecs.first() {
            None => Ok(mesures),
            Some((operation, e)) => {
                let detail: Vec<String> =
                    echecs.iter().map(|(o, e)| format!("{o} : {e}")).collect();
                Err(Erreur::Systeme {
                    operation,
                    source: io::Error::new(
                        e.kind(),
                        format!(
                            "{} ; état obtenu : vidage désactivé = {}, non traçable = {}",
                            detail.join(" ; "),
                            mesures.vidage_noyau_desactive,
                            mesures.non_tracable
                        ),
                    ),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TamponVerrouille;
    use crate::natif::linux::essais::relancer;

    fn vmlck_kio() -> u64 {
        statut("VmLck:")
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap()
    }

    /// Attributs de la projection contenant `adresse`, d'après
    /// `/proc/self/smaps` (ligne `VmFlags:`).
    fn drapeaux_vm(adresse: usize) -> Vec<String> {
        let s = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let mut dedans = false;
        for l in s.lines() {
            if let Some((plage, _)) = l.split_once(' ')
                && let Some((a, b)) = plage.split_once('-')
                && let (Ok(a), Ok(b)) = (usize::from_str_radix(a, 16), usize::from_str_radix(b, 16))
            {
                dedans = (a..b).contains(&adresse);
                continue;
            }
            if dedans && let Some(f) = l.strip_prefix("VmFlags:") {
                return f.split_whitespace().map(str::to_owned).collect();
            }
        }
        panic!("projection introuvable pour {adresse:#x}");
    }

    // Seul test du binaire (hors processus relancés) qui verrouille de la
    // mémoire : la mesure de VmLck n'est pas perturbée par les autres tests.
    // Dépend de RLIMIT_MEMLOCK ≥ une page (16 Kio ici) : si la limite est
    // plus basse, le test échoue avec le message explicatif de mlock.
    #[test]
    fn tampon_verrouille_et_exclu_des_vidages() {
        let p = ProtectionMemoireNative::nouvelle().unwrap();
        let page = p.taille_page();
        assert!(page.is_power_of_two());
        let avant = vmlck_kio();
        {
            let mut t = TamponVerrouille::nouveau(&p, 100).unwrap();
            assert_eq!(t.zone_verrouillee().as_ptr().align_offset(page), 0);
            assert_eq!(t.zone_verrouillee().len(), page);
            t.exposer_mut().copy_from_slice(&[0x5A; 100]);
            assert_eq!(t.exposer(), &[0x5A; 100][..]);
            assert_eq!(vmlck_kio() - avant, (page / 1024) as u64);
            // Le noyau découpe la projection : la page porte « lo » (mlock)
            // et « dd » (MADV_DONTDUMP).
            let f = drapeaux_vm(t.zone_verrouillee().as_ptr() as usize);
            assert!(f.iter().any(|x| x == "lo"), "{f:?}");
            assert!(f.iter().any(|x| x == "dd"), "{f:?}");
        }
        assert_eq!(vmlck_kio(), avant);
    }

    #[test]
    fn region_vide_acceptee() {
        let p = ProtectionMemoireNative::nouvelle().unwrap();
        p.verrouiller(&[]).unwrap();
        p.deverrouiller(&[]).unwrap();
    }

    #[test]
    fn pages_couvrantes() {
        let p = ProtectionMemoireNative::nouvelle().unwrap();
        let page = p.taille_page();
        let v = vec![0u8; 3 * page];
        let base = v.as_ptr().align_offset(page);
        let r = &v[base + 1..base + page + 2];
        let (d, l) = p.pages(r).unwrap();
        assert_eq!(d, v.as_ptr() as usize + base);
        assert_eq!(l, 2 * page);
    }

    /// Les deux tests suivants s'exécutent dans un processus relancé : leurs
    /// effets (limite abaissée, vidages interdits) sont irréversibles.
    #[test]
    fn refus_de_mlock_explique_sous_limite_nulle() {
        if a_cap_ipc_lock() == Some(true) {
            // Avec CAP_IPC_LOCK, RLIMIT_MEMLOCK n'est pas appliquée : le refus
            // ne peut pas être provoqué. On le dit au lieu de réussir à vide.
            eprintln!("CAP_IPC_LOCK présente : refus de mlock non vérifiable ici");
            return;
        }
        let mut e = relancer(
            "natif::linux::memoire::tests::auxiliaire_limite_nulle",
            &[("PLATEFORME_TEST_AUXILIAIRE", "1".as_ref())],
        );
        assert!(e.wait().unwrap().success());
    }

    #[test]
    #[ignore = "auxiliaire lancé par refus_de_mlock_explique_sous_limite_nulle"]
    fn auxiliaire_limite_nulle() {
        if std::env::var_os("PLATEFORME_TEST_AUXILIAIRE").is_none() {
            return;
        }
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SÉCURITÉ : structure locale initialisée.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &zero) }, 0);
        let p = ProtectionMemoireNative::nouvelle().unwrap();
        let e = TamponVerrouille::nouveau(&p, 10).unwrap_err();
        let Erreur::Systeme { operation, source } = &e else {
            panic!("{e:?}")
        };
        assert_eq!(*operation, "mlock");
        let m = source.to_string();
        assert!(
            m.contains("RLIMIT_MEMLOCK = 0 octets (max 0 octets)"),
            "{m}"
        );
        assert!(m.contains("sans CAP_IPC_LOCK"), "{m}");
        assert!(m.contains("VmLck"), "{m}");
    }

    #[test]
    fn vidages_interdits_dans_un_autre_processus() {
        let mut e = relancer(
            "natif::linux::memoire::tests::auxiliaire_vidages",
            &[("PLATEFORME_TEST_AUXILIAIRE", "1".as_ref())],
        );
        assert!(e.wait().unwrap().success());
    }

    #[test]
    #[ignore = "auxiliaire lancé par vidages_interdits_dans_un_autre_processus"]
    fn auxiliaire_vidages() {
        if std::env::var_os("PLATEFORME_TEST_AUXILIAIRE").is_none() {
            return;
        }
        let p = ProtectionMemoireNative::nouvelle().unwrap();
        let m = p.interdire_vidages().unwrap();
        assert_eq!(
            m,
            MesuresVidage {
                vidage_noyau_desactive: true,
                non_tracable: true,
                exclusion_rapport_erreurs: false,
            }
        );
        // SÉCURITÉ : prctl(PR_GET_DUMPABLE) sans pointeur.
        assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE) }, 0);
        let mut lim = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        // SÉCURITÉ : structure locale, écrite par getrlimit.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut lim) }, 0);
        assert_eq!((lim.rlim_cur, lim.rlim_max), (0, 0));
        // Idempotent.
        assert_eq!(p.interdire_vidages().unwrap(), m);
    }
}
