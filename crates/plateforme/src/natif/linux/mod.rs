//! Implémentations natives propres à Linux.
//!
//! | Trait | Mécanisme |
//! |---|---|
//! | [`crate::ProtectionMemoire`] | mlock + MADV_DONTDUMP, RLIMIT_CORE = 0, PR_SET_DUMPABLE = 0 |
//! | [`crate::TransportIpc`] | socket Unix (jamais abstraite) dans un répertoire privé 0700 vérifié |
//! | [`crate::IdentificationAppelant`] | SO_PEERCRED, puis SO_PEERPIDFD (ou pidfd_open) et `/proc/<pid>/exe` |
//!
//! Les tests de ce module s'exécutent réellement sous Linux : deux processus
//! (le binaire de test se relance lui-même) ou deux fils.

mod appelant;
mod ipc;
mod memoire;

pub use appelant::IdentificationNative;
pub use ipc::TransportIpcNatif;
pub use memoire::ProtectionMemoireNative;

/// Utilitaires communs aux tests Linux : relance du binaire de test sur un
/// test auxiliaire, dans un processus distinct.
#[cfg(test)]
pub(crate) mod essais {
    use std::process::{Child, Command, Stdio};

    /// Lance `chemin_test` (chemin complet du test, p. ex.
    /// `natif::linux::ipc::tests::auxiliaire`) dans un nouveau processus,
    /// avec les variables d'environnement données.
    pub(crate) fn relancer(chemin_test: &str, env: &[(&str, &std::ffi::OsStr)]) -> Child {
        let mut c = Command::new(std::env::current_exe().unwrap());
        c.args(["--exact", chemin_test, "--ignored", "--quiet"])
            .stdout(Stdio::null());
        for (k, v) in env {
            c.env(k, v);
        }
        c.spawn().unwrap()
    }

    /// Répertoire temporaire 0700 propre au test, détruit avec la valeur.
    pub(crate) struct RepTemp(pub(crate) std::path::PathBuf);

    impl RepTemp {
        pub(crate) fn nouveau(etiquette: &str) -> Self {
            use std::os::unix::fs::DirBuilderExt;
            use std::sync::atomic::{AtomicU32, Ordering};
            static COMPTEUR: AtomicU32 = AtomicU32::new(0);
            let n = COMPTEUR.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "plateforme-linux-{etiquette}-{}-{n}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
            RepTemp(p)
        }
    }

    impl Drop for RepTemp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}
