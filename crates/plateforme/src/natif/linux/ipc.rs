//! Transport IPC Linux : socket Unix nommée dans un répertoire privé.
//!
//! Emplacement : `$XDG_RUNTIME_DIR/mayer/<nom>.sock` ; à défaut de
//! `XDG_RUNTIME_DIR` (session sans logind), `<répertoire temporaire>/mayer-<euid>/`.
//! Jamais de socket abstraite (`\0…`) : celles-ci n'ont aucun contrôle
//! d'accès et tout processus du même espace de noms réseau peut s'y
//! connecter.
//!
//! Sûreté du répertoire :
//! - le parent est ouvert puis vérifié par `fstat` : propriétaire root ou
//!   nous, et non inscriptible par le groupe ou les autres, sauf s'il porte
//!   le bit collant (`/tmp`) ;
//! - le sous-répertoire est créé en 0700 (s'il n'existe pas), puis ouvert
//!   avec `O_NOFOLLOW | O_DIRECTORY` *relativement au descripteur du parent*,
//!   et vérifié par `fstat` : répertoire, propriétaire = UID effectif,
//!   aucun droit pour le groupe ni les autres. Un répertoire aux mauvais
//!   droits est refusé, jamais corrigé en silence ;
//! - toutes les opérations suivantes (verrou, `bind`, `connect`, `unlink`)
//!   passent par `/proc/self/fd/<descripteur>/…`, donc visent exactement le
//!   répertoire vérifié : aucun renommage ou lien symbolique substitué entre
//!   la vérification et l'usage ne peut les détourner. Cela suppose `/proc`
//!   monté (sinon : erreur explicite).
//!
//! Un seul écouteur par nom, garanti par un verrou `flock` sur
//! `<nom>.verrou` tenu pendant toute la vie de l'écouteur : une socket
//! trouvée sous verrou est forcément orpheline (processus mort) et remplacée.
//! Le verrou n'est jamais supprimé (le supprimer rouvrirait une course).
//!
//! Le client vérifie le répertoire de la même façon avant `connect` : il ne
//! parle donc qu'à un serveur ayant pu écrire dans notre répertoire privé
//! (nous-mêmes ou root). L'identité exacte du pair reste à établir par
//! [`crate::IdentificationAppelant`].

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use crate::{Connexion, Ecouteur, Erreur, NomPoint, TransportIpc};

/// Droits du répertoire privé et des fichiers qu'il contient.
const DROITS_REPERTOIRE: u32 = 0o700;
const DROITS_FICHIER: u32 = 0o600;

/// UID effectif du processus.
#[allow(unsafe_code)]
fn euid() -> u32 {
    // SÉCURITÉ : geteuid ne prend aucun argument et ne peut pas échouer.
    unsafe { libc::geteuid() }
}

/// Transport IPC natif Linux.
#[derive(Debug, Clone, Default)]
pub struct TransportIpcNatif {
    /// Répertoire parent imposé (tests, configuration) ; `None` :
    /// `$XDG_RUNTIME_DIR`, sinon le répertoire temporaire.
    parent: Option<PathBuf>,
}

impl TransportIpcNatif {
    /// Emplacement par défaut (`$XDG_RUNTIME_DIR/mayer`).
    pub fn nouveau() -> Self {
        TransportIpcNatif { parent: None }
    }

    /// Sockets dans `parent/mayer`. `parent` doit appartenir à root ou à
    /// l'utilisateur courant et n'être inscriptible par personne d'autre,
    /// sauf s'il porte le bit collant.
    pub fn avec_parent(parent: impl Into<PathBuf>) -> Self {
        TransportIpcNatif {
            parent: Some(parent.into()),
        }
    }

    /// (parent, nom du sous-répertoire privé).
    fn emplacement(&self) -> (PathBuf, String) {
        if let Some(p) = &self.parent {
            return (p.clone(), "mayer".into());
        }
        match std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from) {
            Some(p) if p.is_absolute() => (p, "mayer".into()),
            _ => (std::env::temp_dir(), format!("mayer-{}", euid())),
        }
    }

    /// Ouvre (et crée si `creer`) le répertoire privé, après vérification.
    fn ouvrir_repertoire(&self, creer: bool) -> Result<RepertoirePrive, Erreur> {
        let (parent, sous) = self.emplacement();
        let moi = euid();

        let fd_parent = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(&parent)
            .map_err(|e| {
                Erreur::Indisponible(format!(
                    "répertoire IPC parent {} inutilisable : {e}",
                    parent.display()
                ))
            })?;
        let m = fd_parent.metadata()?;
        let collant = m.mode() & 0o1000 != 0;
        if !(m.uid() == 0 || m.uid() == moi) || (m.mode() & 0o022 != 0 && !collant) {
            return Err(Erreur::Indisponible(format!(
                "répertoire IPC parent {} non sûr : propriétaire {}, droits {:o} \
                 (attendu : root ou {moi}, non inscriptible par autrui sauf bit collant)",
                parent.display(),
                m.uid(),
                m.mode() & 0o7777
            )));
        }

        let via_parent = chemin_fd(&fd_parent, &sous);
        if creer {
            match std::fs::DirBuilder::new()
                .mode(DROITS_REPERTOIRE)
                .create(&via_parent)
            {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(acces_proc(e, "création du répertoire IPC")),
            }
        }
        let affiche = parent.join(&sous);
        let fd = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&via_parent)
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(Erreur::PointIpcIntrouvable(format!(
                    "{} absent",
                    affiche.display()
                )));
            }
            Err(e) => match e.raw_os_error() {
                Some(libc::ELOOP) | Some(libc::ENOTDIR) => {
                    return Err(Erreur::Indisponible(format!(
                        "{} n'est pas un répertoire (lien symbolique ou autre) : refusé",
                        affiche.display()
                    )));
                }
                _ => return Err(acces_proc(e, "ouverture du répertoire IPC")),
            },
        };
        let m = fd.metadata()?;
        if !m.is_dir() || m.uid() != moi || m.mode() & 0o077 != 0 {
            return Err(Erreur::Indisponible(format!(
                "répertoire IPC {} refusé : propriétaire {}, droits {:o} \
                 (attendu : propriétaire {moi}, aucun droit pour le groupe ni les autres)",
                affiche.display(),
                m.uid(),
                m.mode() & 0o7777
            )));
        }
        Ok(RepertoirePrive { fd, affiche })
    }
}

/// `/proc/self/fd/<fd>/<nom>` : chemin qui résout `nom` dans le répertoire
/// ouvert, quel que soit ce qui a pu être renommé depuis.
fn chemin_fd(fd: &File, nom: &str) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}/{nom}", fd.as_raw_fd()))
}

/// Une erreur sur un chemin `/proc/self/fd/…` peut venir de l'absence de
/// `/proc` : le dire.
fn acces_proc(e: io::Error, quoi: &str) -> Erreur {
    if Path::new("/proc/self/fd").is_dir() {
        Erreur::Io(e)
    } else {
        Erreur::Indisponible(format!("{quoi} : /proc n'est pas monté ({e})"))
    }
}

/// Répertoire privé vérifié, tenu ouvert.
#[derive(Debug)]
struct RepertoirePrive {
    fd: File,
    /// Chemin lisible, pour les messages seulement.
    affiche: PathBuf,
}

impl RepertoirePrive {
    fn chemin(&self, nom: &str) -> PathBuf {
        chemin_fd(&self.fd, nom)
    }
}

/// Prend le verrou exclusif du nom, sans attendre un écouteur vivant.
///
/// Un verrou `flock` appartient à la description de fichier ouverte, que
/// `fork` partage : entre le `fork` et l'`execve` d'un processus lancé par
/// un autre fil, l'enfant détient une copie du descripteur (fermée par
/// `O_CLOEXEC` à l'`execve`) et le verrou peut sembler pris un court
/// instant après la fermeture de l'écouteur. D'où quelques nouvelles
/// tentatives rapprochées avant de conclure « déjà en écoute ».
fn prendre_verrou(verrou: &File, nom: &NomPoint) -> Result<(), Erreur> {
    const TENTATIVES: u32 = 20;
    const PAUSE: std::time::Duration = std::time::Duration::from_millis(10);
    for _ in 0..TENTATIVES {
        match verrou.try_lock() {
            Ok(()) => return Ok(()),
            Err(std::fs::TryLockError::WouldBlock) => std::thread::sleep(PAUSE),
            Err(std::fs::TryLockError::Error(e)) => return Err(Erreur::Io(e)),
        }
    }
    Err(Erreur::Indisponible(format!(
        "point IPC déjà en écoute : {}",
        nom.comme_str()
    )))
}

fn nom_socket(nom: &NomPoint) -> String {
    format!("{}.sock", nom.comme_str())
}

fn nom_verrou(nom: &NomPoint) -> String {
    format!("{}.verrou", nom.comme_str())
}

/// Écouteur sur une socket Unix nommée.
#[derive(Debug)]
struct EcouteurUnix {
    ecouteur: UnixListener,
    repertoire: RepertoirePrive,
    socket: String,
    /// Verrou exclusif tenu tant que l'écouteur vit (relâché à la fermeture).
    _verrou: File,
}

impl Ecouteur for EcouteurUnix {
    fn accepter(&mut self) -> Result<Connexion, Erreur> {
        let (flux, _) = self.ecouteur.accept()?;
        Ok(Connexion::depuis_unix(flux))
    }
}

impl Drop for EcouteurUnix {
    fn drop(&mut self) {
        // Encore sous verrou : personne d'autre n'a pu lier ce nom.
        let _ = std::fs::remove_file(self.repertoire.chemin(&self.socket));
    }
}

impl TransportIpc for TransportIpcNatif {
    fn ecouter(&self, nom: &NomPoint) -> Result<Box<dyn Ecouteur>, Erreur> {
        let repertoire = self.ouvrir_repertoire(true)?;

        let verrou = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(DROITS_FICHIER)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(repertoire.chemin(&nom_verrou(nom)))?;
        let m = verrou.metadata()?;
        if !m.is_file() || m.uid() != euid() {
            return Err(Erreur::Indisponible(format!(
                "fichier verrou de {} inattendu : refusé",
                nom.comme_str()
            )));
        }
        prendre_verrou(&verrou, nom)?;

        // Sous verrou, une socket existante est orpheline.
        let socket = nom_socket(nom);
        let chemin = repertoire.chemin(&socket);
        match std::fs::remove_file(&chemin) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(Erreur::Io(e)),
        }
        let ecouteur = UnixListener::bind(&chemin)?;
        // Défense en profondeur : le répertoire 0700 suffit déjà.
        std::fs::set_permissions(&chemin, std::fs::Permissions::from_mode(DROITS_FICHIER))?;
        Ok(Box::new(EcouteurUnix {
            ecouteur,
            repertoire,
            socket,
            _verrou: verrou,
        }))
    }

    fn connecter(&self, nom: &NomPoint) -> Result<Connexion, Erreur> {
        let repertoire = self.ouvrir_repertoire(false)?;
        match UnixStream::connect(repertoire.chemin(&nom_socket(nom))) {
            Ok(flux) => Ok(Connexion::depuis_unix(flux)),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
            {
                Err(Erreur::PointIpcIntrouvable(format!(
                    "{} dans {}",
                    nom.comme_str(),
                    repertoire.affiche.display()
                )))
            }
            Err(e) => Err(Erreur::Io(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::fs::{FileTypeExt, symlink};
    use std::thread;

    use super::*;
    use crate::natif::linux::essais::{RepTemp, relancer};

    fn nom() -> NomPoint {
        NomPoint::nouveau("coffre").unwrap()
    }

    fn droits(p: &Path) -> u32 {
        std::fs::symlink_metadata(p).unwrap().mode() & 0o7777
    }

    #[test]
    fn echo_entre_deux_fils_et_droits() {
        let rep = RepTemp::nouveau("ipc-fils");
        let t = TransportIpcNatif::avec_parent(&rep.0);
        let mut e = t.ecouter(&nom()).unwrap();
        let prive = rep.0.join("mayer");
        assert_eq!(droits(&prive), 0o700);
        let sock = prive.join("coffre.sock");
        assert!(
            std::fs::symlink_metadata(&sock)
                .unwrap()
                .file_type()
                .is_socket()
        );
        assert_eq!(droits(&sock), 0o600);
        assert_eq!(droits(&prive.join("coffre.verrou")), 0o600);

        let fil = thread::spawn(move || {
            let mut c = e.accepter().unwrap();
            let mut tampon = [0u8; 5];
            c.read_exact(&mut tampon).unwrap();
            c.write_all(&tampon).unwrap();
            e
        });
        let mut c = t.connecter(&nom()).unwrap();
        c.write_all(b"salut").unwrap();
        let mut r = [0u8; 5];
        c.read_exact(&mut r).unwrap();
        assert_eq!(&r, b"salut");
        let e = fil.join().unwrap();
        drop(e);
        // La socket disparaît avec l'écouteur.
        assert!(!sock.exists());
        assert!(matches!(
            t.connecter(&nom()),
            Err(Erreur::PointIpcIntrouvable(_))
        ));
    }

    #[test]
    fn echo_avec_un_autre_processus() {
        let rep = RepTemp::nouveau("ipc-proc");
        let t = TransportIpcNatif::avec_parent(&rep.0);
        let mut e = t.ecouter(&nom()).unwrap();
        let mut enfant = relancer(
            "natif::linux::ipc::tests::auxiliaire_client",
            &[("PLATEFORME_TEST_PARENT", rep.0.as_os_str())],
        );
        let mut c = e.accepter().unwrap();
        let mut tampon = [0u8; 6];
        c.read_exact(&mut tampon).unwrap();
        assert_eq!(&tampon, b"bonjou");
        c.write_all(b"r").unwrap();
        assert!(enfant.wait().unwrap().success());
    }

    /// Client lancé dans un autre processus par `echo_avec_un_autre_processus`.
    #[test]
    #[ignore = "auxiliaire lancé par echo_avec_un_autre_processus"]
    fn auxiliaire_client() {
        let Some(parent) = std::env::var_os("PLATEFORME_TEST_PARENT") else {
            return;
        };
        let mut c = TransportIpcNatif::avec_parent(PathBuf::from(parent))
            .connecter(&nom())
            .unwrap();
        c.write_all(b"bonjou").unwrap();
        let mut t = [0u8; 1];
        c.read_exact(&mut t).unwrap();
        assert_eq!(&t, b"r");
    }

    #[test]
    fn un_seul_ecouteur_par_nom() {
        let rep = RepTemp::nouveau("ipc-unique");
        let t = TransportIpcNatif::avec_parent(&rep.0);
        let e = t.ecouter(&nom()).unwrap();
        assert!(matches!(t.ecouter(&nom()), Err(Erreur::Indisponible(m)) if m.contains("déjà")));
        // Un autre nom reste libre.
        let _autre = t.ecouter(&NomPoint::nouveau("agent").unwrap()).unwrap();
        drop(e);
        let _e = t.ecouter(&nom()).unwrap();
    }

    #[test]
    fn socket_orpheline_remplacee() {
        let rep = RepTemp::nouveau("ipc-orph");
        let t = TransportIpcNatif::avec_parent(&rep.0);
        drop(t.ecouter(&nom()).unwrap());
        // Simule un écouteur mort sans nettoyage : socket restée sur disque.
        let sock = rep.0.join("mayer/coffre.sock");
        drop(UnixListener::bind(&sock).unwrap());
        assert!(sock.exists());
        assert!(matches!(
            t.connecter(&nom()),
            Err(Erreur::PointIpcIntrouvable(_))
        ));
        let mut e = t.ecouter(&nom()).unwrap();
        let fil = thread::spawn(move || e.accepter().map(|_| ()));
        t.connecter(&nom()).unwrap();
        fil.join().unwrap().unwrap();
    }

    #[test]
    fn point_et_repertoire_absents() {
        let rep = RepTemp::nouveau("ipc-absent");
        let t = TransportIpcNatif::avec_parent(&rep.0);
        // Se connecter ne crée pas le répertoire.
        assert!(matches!(
            t.connecter(&nom()),
            Err(Erreur::PointIpcIntrouvable(_))
        ));
        assert!(!rep.0.join("mayer").exists());
    }

    #[test]
    fn repertoire_aux_mauvais_droits_refuse() {
        for mode in [0o755, 0o710, 0o701, 0o770] {
            let rep = RepTemp::nouveau("ipc-droits");
            let prive = rep.0.join("mayer");
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&prive)
                .unwrap();
            std::fs::set_permissions(&prive, std::fs::Permissions::from_mode(mode)).unwrap();
            let t = TransportIpcNatif::avec_parent(&rep.0);
            for r in [t.ecouter(&nom()).err(), t.connecter(&nom()).err()] {
                assert!(
                    matches!(&r, Some(Erreur::Indisponible(m)) if m.contains("refusé")),
                    "{mode:o} : {r:?}"
                );
            }
            // Rien n'a été créé ni corrigé.
            assert_eq!(droits(&prive), mode);
            assert!(!prive.join("coffre.sock").exists());
        }
    }

    #[test]
    fn lien_symbolique_refuse() {
        let rep = RepTemp::nouveau("ipc-lien");
        let cible = RepTemp::nouveau("ipc-cible");
        symlink(&cible.0, rep.0.join("mayer")).unwrap();
        let t = TransportIpcNatif::avec_parent(&rep.0);
        let r = t.ecouter(&nom()).err();
        assert!(
            matches!(&r, Some(Erreur::Indisponible(m)) if m.contains("lien symbolique")),
            "{r:?}"
        );
        assert!(std::fs::read_dir(&cible.0).unwrap().next().is_none());
    }

    #[test]
    fn fichier_a_la_place_du_repertoire_refuse() {
        let rep = RepTemp::nouveau("ipc-fichier");
        std::fs::write(rep.0.join("mayer"), b"").unwrap();
        let t = TransportIpcNatif::avec_parent(&rep.0);
        assert!(matches!(t.ecouter(&nom()), Err(Erreur::Indisponible(_))));
    }

    #[test]
    fn parent_inscriptible_par_autrui() {
        let rep = RepTemp::nouveau("ipc-parent");
        std::fs::set_permissions(&rep.0, std::fs::Permissions::from_mode(0o777)).unwrap();
        let t = TransportIpcNatif::avec_parent(&rep.0);
        let r = t.ecouter(&nom()).err();
        assert!(
            matches!(&r, Some(Erreur::Indisponible(m)) if m.contains("non sûr")),
            "{r:?}"
        );
        assert!(!rep.0.join("mayer").exists());
        // Avec le bit collant (comme /tmp), accepté.
        std::fs::set_permissions(&rep.0, std::fs::Permissions::from_mode(0o1777)).unwrap();
        let _e = t.ecouter(&nom()).unwrap();
        assert_eq!(droits(&rep.0.join("mayer")), 0o700);
    }

    /// Le répertoire est retenu par descripteur : le renommer après
    /// l'ouverture de l'écouteur ne détourne ni le nettoyage ni rien d'autre.
    #[test]
    fn renommage_apres_ouverture_sans_effet() {
        let rep = RepTemp::nouveau("ipc-renomme");
        let t = TransportIpcNatif::avec_parent(&rep.0);
        let e = t.ecouter(&nom()).unwrap();
        std::fs::rename(rep.0.join("mayer"), rep.0.join("ailleurs")).unwrap();
        drop(e);
        assert!(!rep.0.join("ailleurs/coffre.sock").exists());
        assert!(rep.0.join("ailleurs/coffre.verrou").exists());
    }

    #[test]
    fn emplacement_par_defaut() {
        let (p, s) = TransportIpcNatif::nouveau().emplacement();
        match std::env::var_os("XDG_RUNTIME_DIR") {
            Some(x) if Path::new(&x).is_absolute() => {
                assert_eq!(p, PathBuf::from(x));
                assert_eq!(s, "mayer");
            }
            _ => {
                assert_eq!(p, std::env::temp_dir());
                assert_eq!(s, format!("mayer-{}", euid()));
            }
        }
    }
}
