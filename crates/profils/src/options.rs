//! Options d'un profil : **liste blanche typée**.
//!
//! Seul ce qui est décrit ici peut figurer dans un profil. Il n'existe aucun
//! champ libre « option ssh = valeur » : les options de sécurité (exécution
//! locale, vérification de la clé d'hôte, agent, X11, multiplexage…) sont
//! imposées par le moteur et ne se règlent pas par profil.
//!
//! Les listes d'algorithmes **restreignent** (et ordonnent) l'ensemble que
//! Mayer autorise ; elles ne peuvent rien y ajouter : chaque nom est une
//! variante d'énumération, tirée de l'ensemble retenu par le spike OpenSSH
//! (`spikes/openssh-spike/src/config.rs`), dont toute la crypto passe par
//! OpenSSL. Le moteur choisi reste libre de restreindre encore.

use core::fmt;
use std::collections::HashSet;
use std::hash::Hash;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::erreur::{ErreurProfils, invalide};
use crate::hote::{Hote, Port};

/// Nombre maximal de redirections déclarées par profil.
pub const MAX_REDIRECTIONS: usize = 64;

macro_rules! algorithmes {
    ($(#[$m:meta])* $nom:ident { $($var:ident => $txt:literal,)+ }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        pub enum $nom {
            $(
                #[doc = concat!("`", $txt, "`")]
                #[serde(rename = $txt)]
                $var,
            )+
        }

        impl $nom {
            /// Toutes les valeurs autorisées, dans l'ordre de préférence de Mayer.
            pub const TOUS: &'static [$nom] = &[$($nom::$var),+];

            /// Nom OpenSSH de l'algorithme.
            pub const fn nom_openssh(self) -> &'static str {
                match self {
                    $($nom::$var => $txt,)+
                }
            }

            /// Algorithme de ce nom OpenSSH, s'il est autorisé.
            pub fn depuis_nom(s: &str) -> Option<Self> {
                match s {
                    $($txt => Some($nom::$var),)+
                    _ => None,
                }
            }
        }

        impl fmt::Display for $nom {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.nom_openssh())
            }
        }
    };
}

algorithmes!(
    /// Échange de clés (`KexAlgorithms`).
    AlgoKex {
        Mlkem768X25519Sha256 => "mlkem768x25519-sha256",
        Mlkem768Nistp256Sha256 => "mlkem768nistp256-sha256",
        Curve25519Sha256 => "curve25519-sha256",
        Curve25519Sha256Libssh => "curve25519-sha256@libssh.org",
        EcdhNistp256 => "ecdh-sha2-nistp256",
        EcdhNistp384 => "ecdh-sha2-nistp384",
        EcdhNistp521 => "ecdh-sha2-nistp521",
        DhGroup16Sha512 => "diffie-hellman-group16-sha512",
        DhGroup18Sha512 => "diffie-hellman-group18-sha512",
        DhGexSha256 => "diffie-hellman-group-exchange-sha256",
    }
);

algorithmes!(
    /// Chiffrement symétrique (`Ciphers`).
    Chiffrement {
        Chacha20Poly1305 => "chacha20-poly1305@openssh.com",
        Aes256Gcm => "aes256-gcm@openssh.com",
        Aes128Gcm => "aes128-gcm@openssh.com",
        Aes256Ctr => "aes256-ctr",
        Aes192Ctr => "aes192-ctr",
        Aes128Ctr => "aes128-ctr",
    }
);

algorithmes!(
    /// Code d'authentification de message (`MACs`).
    Mac {
        HmacSha512Etm => "hmac-sha2-512-etm@openssh.com",
        HmacSha256Etm => "hmac-sha2-256-etm@openssh.com",
        HmacSha512 => "hmac-sha2-512",
        HmacSha256 => "hmac-sha2-256",
    }
);

algorithmes!(
    /// Algorithme de clé d'hôte (`HostKeyAlgorithms`).
    AlgoCleHote {
        Ed25519Cert => "ssh-ed25519-cert-v01@openssh.com",
        EcdsaNistp256Cert => "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        EcdsaNistp384Cert => "ecdsa-sha2-nistp384-cert-v01@openssh.com",
        EcdsaNistp521Cert => "ecdsa-sha2-nistp521-cert-v01@openssh.com",
        RsaSha512Cert => "rsa-sha2-512-cert-v01@openssh.com",
        RsaSha256Cert => "rsa-sha2-256-cert-v01@openssh.com",
        Ed25519 => "ssh-ed25519",
        EcdsaNistp256 => "ecdsa-sha2-nistp256",
        EcdsaNistp384 => "ecdsa-sha2-nistp384",
        EcdsaNistp521 => "ecdsa-sha2-nistp521",
        RsaSha512 => "rsa-sha2-512",
        RsaSha256 => "rsa-sha2-256",
    }
);

algorithmes!(
    /// Algorithme de clé publique d'authentification (`PubkeyAcceptedAlgorithms`).
    AlgoClePublique {
        Ed25519Cert => "ssh-ed25519-cert-v01@openssh.com",
        SkEd25519Cert => "sk-ssh-ed25519-cert-v01@openssh.com",
        SkEcdsaNistp256Cert => "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
        EcdsaNistp256Cert => "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        EcdsaNistp384Cert => "ecdsa-sha2-nistp384-cert-v01@openssh.com",
        EcdsaNistp521Cert => "ecdsa-sha2-nistp521-cert-v01@openssh.com",
        RsaSha512Cert => "rsa-sha2-512-cert-v01@openssh.com",
        RsaSha256Cert => "rsa-sha2-256-cert-v01@openssh.com",
        Ed25519 => "ssh-ed25519",
        SkEd25519 => "sk-ssh-ed25519@openssh.com",
        SkEcdsaNistp256 => "sk-ecdsa-sha2-nistp256@openssh.com",
        EcdsaNistp256 => "ecdsa-sha2-nistp256",
        EcdsaNistp384 => "ecdsa-sha2-nistp384",
        EcdsaNistp521 => "ecdsa-sha2-nistp521",
        RsaSha512 => "rsa-sha2-512",
        RsaSha256 => "rsa-sha2-256",
    }
);

/// Liste d'algorithmes : non vide, sans doublon, dans l'ordre de préférence.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ListeAlgos<T>(Vec<T>);

impl<T: Copy + Eq + Hash> ListeAlgos<T> {
    /// Valide et construit une liste.
    pub fn new(v: Vec<T>) -> Result<Self, ErreurProfils> {
        if v.is_empty() {
            return Err(invalide("algorithmes", "liste vide"));
        }
        let mut vus = HashSet::new();
        if !v.iter().all(|a| vus.insert(*a)) {
            return Err(ErreurProfils::EnDouble {
                champ: "algorithmes",
            });
        }
        Ok(Self(v))
    }

    /// Les algorithmes, par ordre de préférence.
    pub fn algos(&self) -> &[T] {
        &self.0
    }
}

impl<T: Serialize> Serialize for ListeAlgos<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

impl<'de, T: Deserialize<'de> + Copy + Eq + Hash> Deserialize<'de> for ListeAlgos<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = Vec::<T>::deserialize(d)?;
        ListeAlgos::new(v).map_err(D::Error::custom)
    }
}

/// Restrictions d'algorithmes. Un champ absent : l'ensemble par défaut du
/// moteur (lui-même inclus dans la liste blanche).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Algorithmes {
    /// Échange de clés.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kex: Option<ListeAlgos<AlgoKex>>,
    /// Chiffrements.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chiffrements: Option<ListeAlgos<Chiffrement>>,
    /// MAC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macs: Option<ListeAlgos<Mac>>,
    /// Clés d'hôte acceptées.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cles_hote: Option<ListeAlgos<AlgoCleHote>>,
    /// Clés publiques proposées pour l'authentification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cles_publiques: Option<ListeAlgos<AlgoClePublique>>,
}

impl Algorithmes {
    /// Aucune restriction ?
    pub fn est_vide(&self) -> bool {
        *self == Self::default()
    }
}

/// Maintien de connexion (`ServerAliveInterval`, `ServerAliveCountMax`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "KeepaliveBrut", into = "KeepaliveBrut")]
pub struct Keepalive {
    intervalle_s: u16,
    max_sans_reponse: u8,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeepaliveBrut {
    intervalle_s: u16,
    max_sans_reponse: u8,
}

impl Keepalive {
    /// Intervalle par défaut (secondes), celui du spike.
    pub const INTERVALLE_DEFAUT: u16 = 15;
    /// Nombre de messages sans réponse par défaut.
    pub const MAX_DEFAUT: u8 = 3;

    /// Valide : intervalle de 1 à 3600 s, de 1 à 60 messages sans réponse.
    pub fn new(intervalle_s: u16, max_sans_reponse: u8) -> Result<Self, ErreurProfils> {
        if !(1..=3600).contains(&intervalle_s) {
            return Err(invalide("keepalive", "intervalle hors de 1 à 3600 s"));
        }
        if !(1..=60).contains(&max_sans_reponse) {
            return Err(invalide("keepalive", "nombre sans réponse hors de 1 à 60"));
        }
        Ok(Self {
            intervalle_s,
            max_sans_reponse,
        })
    }

    /// Intervalle entre deux messages, en secondes.
    pub fn intervalle_s(self) -> u16 {
        self.intervalle_s
    }

    /// Messages sans réponse tolérés avant de couper.
    pub fn max_sans_reponse(self) -> u8 {
        self.max_sans_reponse
    }
}

impl TryFrom<KeepaliveBrut> for Keepalive {
    type Error = ErreurProfils;
    fn try_from(b: KeepaliveBrut) -> Result<Self, ErreurProfils> {
        Keepalive::new(b.intervalle_s, b.max_sans_reponse)
    }
}

impl From<Keepalive> for KeepaliveBrut {
    fn from(k: Keepalive) -> Self {
        KeepaliveBrut {
            intervalle_s: k.intervalle_s,
            max_sans_reponse: k.max_sans_reponse,
        }
    }
}

/// Délai d'établissement de la connexion (`ConnectTimeout`), 1 à 300 s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "u16", into = "u16")]
pub struct DelaiConnexion(u16);

impl DelaiConnexion {
    /// Valide : de 1 à 300 secondes.
    pub fn new(s: u16) -> Result<Self, ErreurProfils> {
        if !(1..=300).contains(&s) {
            return Err(invalide("délai de connexion", "hors de 1 à 300 s"));
        }
        Ok(Self(s))
    }

    /// Le délai en secondes.
    pub fn secondes(self) -> u16 {
        self.0
    }
}

impl TryFrom<u16> for DelaiConnexion {
    type Error = ErreurProfils;
    fn try_from(s: u16) -> Result<Self, ErreurProfils> {
        Self::new(s)
    }
}

impl From<DelaiConnexion> for u16 {
    fn from(d: DelaiConnexion) -> u16 {
        d.0
    }
}

/// Adresse d'écoute d'une redirection : **bouclage seulement**. Écouter sur
/// toutes les interfaces (`*`, `0.0.0.0`) ou une adresse publique n'est pas
/// exprimable.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum Bouclage {
    /// `127.0.0.1`
    #[default]
    #[serde(rename = "127.0.0.1")]
    Ipv4,
    /// `::1`
    #[serde(rename = "::1")]
    Ipv6,
}

/// Point d'écoute d'une redirection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ecoute {
    /// Adresse de bouclage (par défaut `127.0.0.1`).
    #[serde(default)]
    pub adresse: Bouclage,
    /// Port d'écoute.
    pub port: Port,
}

/// Destination d'une redirection.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    /// Hôte joint.
    pub hote: Hote,
    /// Port joint.
    pub port: Port,
}

/// Redirection **déclarée**. La déclarer ne l'active pas : c'est le moteur
/// (et l'utilisateur, à la connexion) qui décide de l'ouvrir. Les
/// redirections de sockets Unix et le SOCKS côté serveur ne sont pas
/// exprimables.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Redirection {
    /// `LocalForward` : écoute locale vers une destination vue du serveur.
    Locale {
        /// Écoute sur cette machine.
        ecoute: Ecoute,
        /// Destination jointe depuis le serveur.
        destination: Destination,
    },
    /// `RemoteForward` : écoute sur le serveur vers une destination vue d'ici.
    Distante {
        /// Écoute sur le serveur (bouclage du serveur).
        ecoute: Ecoute,
        /// Destination jointe depuis cette machine.
        destination: Destination,
    },
    /// `DynamicForward` : mandataire SOCKS local.
    Dynamique {
        /// Écoute sur cette machine.
        ecoute: Ecoute,
    },
}

impl Redirection {
    /// Côté de l'écoute (vrai : cette machine) et point d'écoute.
    fn cle_ecoute(&self) -> (bool, Ecoute) {
        match self {
            Redirection::Locale { ecoute, .. } | Redirection::Dynamique { ecoute } => {
                (true, *ecoute)
            }
            Redirection::Distante { ecoute, .. } => (false, *ecoute),
        }
    }
}

/// Options d'un profil (toutes facultatives).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Options {
    /// Maintien de connexion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive: Option<Keepalive>,
    /// Délai d'établissement de la connexion, en secondes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delai_connexion_s: Option<DelaiConnexion>,
    /// Restrictions d'algorithmes.
    #[serde(default, skip_serializing_if = "Algorithmes::est_vide")]
    pub algorithmes: Algorithmes,
    /// Redirections déclarées.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirections: Vec<Redirection>,
}

impl Options {
    /// Aucune option ?
    pub fn est_vide(&self) -> bool {
        *self == Self::default()
    }

    /// Contraintes entre champs : au plus [`MAX_REDIRECTIONS`] redirections,
    /// jamais deux écoutes sur le même point du même côté.
    pub fn valider(&self) -> Result<(), ErreurProfils> {
        if self.redirections.len() > MAX_REDIRECTIONS {
            return Err(ErreurProfils::TropDElements {
                champ: "redirections",
                max: MAX_REDIRECTIONS,
            });
        }
        let mut vus = HashSet::new();
        if !self.redirections.iter().all(|r| vus.insert(r.cle_ecoute())) {
            return Err(ErreurProfils::EnDouble {
                champ: "écoutes des redirections",
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noms_d_algorithmes() {
        for a in AlgoKex::TOUS {
            assert_eq!(AlgoKex::depuis_nom(a.nom_openssh()), Some(*a));
        }
        assert_eq!(AlgoKex::depuis_nom("sntrup761x25519-sha512"), None);
        assert_eq!(Chiffrement::depuis_nom("aes128-cbc"), None);
        assert_eq!(Mac::depuis_nom("hmac-sha1"), None);
        assert_eq!(Mac::depuis_nom("umac-128-etm@openssh.com"), None);
        assert_eq!(AlgoCleHote::depuis_nom("ssh-rsa"), None);
        assert_eq!(AlgoClePublique::depuis_nom("ssh-dss"), None);
        assert_eq!(
            AlgoClePublique::depuis_nom("ssh-mldsa44-ed25519@openssh.com"),
            None
        );
    }

    #[test]
    fn listes_d_algorithmes() {
        assert!(ListeAlgos::<Mac>::new(vec![]).is_err());
        assert!(ListeAlgos::new(vec![Mac::HmacSha256, Mac::HmacSha256]).is_err());
        let l = ListeAlgos::new(vec![Mac::HmacSha256Etm, Mac::HmacSha256]).unwrap();
        assert_eq!(
            serde_json::to_string(&l).unwrap(),
            r#"["hmac-sha2-256-etm@openssh.com","hmac-sha2-256"]"#
        );
        assert!(serde_json::from_str::<ListeAlgos<Mac>>(r#"["hmac-sha1"]"#).is_err());
        assert!(serde_json::from_str::<ListeAlgos<Mac>>("[]").is_err());
    }

    #[test]
    fn bornes() {
        assert!(Keepalive::new(0, 3).is_err());
        assert!(Keepalive::new(3601, 3).is_err());
        assert!(Keepalive::new(15, 0).is_err());
        assert!(Keepalive::new(15, 61).is_err());
        assert!(
            serde_json::from_str::<Keepalive>(r#"{"intervalle_s":0,"max_sans_reponse":3}"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<Keepalive>(
                r#"{"intervalle_s":5,"max_sans_reponse":3,"commande":"x"}"#
            )
            .is_err()
        );
        assert!(DelaiConnexion::new(0).is_err());
        assert!(DelaiConnexion::new(301).is_err());
    }

    #[test]
    fn redirections() {
        let r: Redirection = serde_json::from_str(
            r#"{"locale":{"ecoute":{"port":8080},"destination":{"hote":"intranet","port":80}}}"#,
        )
        .unwrap();
        assert!(matches!(
            r,
            Redirection::Locale {
                ecoute: Ecoute {
                    adresse: Bouclage::Ipv4,
                    ..
                },
                ..
            }
        ));
        // Écoute hors bouclage : inexprimable.
        assert!(
            serde_json::from_str::<Redirection>(
                r#"{"dynamique":{"ecoute":{"adresse":"0.0.0.0","port":1080}}}"#
            )
            .is_err()
        );
        // Champ inconnu dans une variante.
        assert!(
            serde_json::from_str::<Redirection>(r#"{"dynamique":{"ecoute":{"port":1080},"x":1}}"#)
                .is_err()
        );
        let e = Ecoute {
            adresse: Bouclage::Ipv4,
            port: Port::new(1080).unwrap(),
        };
        let mut o = Options::default();
        o.redirections.push(Redirection::Dynamique { ecoute: e });
        assert!(o.valider().is_ok());
        o.redirections.push(Redirection::Dynamique { ecoute: e });
        assert!(o.valider().is_err());
    }
}
