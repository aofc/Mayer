//! Hôtes et ports validés.

use core::fmt;
use core::num::NonZeroU16;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::erreur::{ErreurProfils, invalide};

/// Adresse d'un hôte : nom DNS, IPv4 ou IPv6.
///
/// Règles du nom DNS (RFC 1123, plus strictes que ce qu'accepte ssh) :
/// ASCII seulement (un nom international s'écrit en `xn--`), étiquettes de
/// 1 à 63 caractères alphanumériques ou `-` (ni au début ni à la fin),
/// 253 caractères au plus, pas de point final, dernière étiquette non
/// entièrement numérique (`1.2.3` ou `010.0.0.1` seraient lus comme des
/// adresses IPv4 par certains résolveurs). Le nom est mis en minuscules.
///
/// Refusés : `_`, espace, `%` (jetons ssh), `*` et `?` (motifs), crochets,
/// identifiant de zone IPv6 (`fe80::1%eth0`).
///
/// Sérialisé en chaîne (`exemple.org`, `192.0.2.1`, `2001:db8::1`, sans
/// crochets).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum Hote {
    /// Nom DNS, en minuscules.
    Nom(String),
    /// Adresse IPv4.
    Ipv4(Ipv4Addr),
    /// Adresse IPv6.
    Ipv6(Ipv6Addr),
}

impl Hote {
    /// Longueur maximale d'un nom DNS.
    pub const LONGUEUR_MAX: usize = 253;

    /// Valide et construit un hôte.
    pub fn new(s: &str) -> Result<Self, ErreurProfils> {
        const C: &str = "hôte";
        if let Ok(ip) = s.parse::<Ipv4Addr>() {
            return Ok(Hote::Ipv4(ip));
        }
        if s.contains(':') {
            return s
                .parse::<Ipv6Addr>()
                .map(Hote::Ipv6)
                .map_err(|_| invalide(C, "adresse IPv6 invalide (sans crochets ni zone)"));
        }
        if s.is_empty() || s.len() > Self::LONGUEUR_MAX {
            return Err(invalide(C, "longueur hors de 1 à 253"));
        }
        let mut derniere = "";
        for etiquette in s.split('.') {
            if etiquette.is_empty() || etiquette.len() > 63 {
                return Err(invalide(
                    C,
                    "étiquette DNS vide ou de plus de 63 caractères",
                ));
            }
            if !etiquette
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(invalide(C, "caractères permis : A-Z a-z 0-9 - ."));
            }
            if etiquette.starts_with('-') || etiquette.ends_with('-') {
                return Err(invalide(C, "étiquette DNS commençant ou finissant par -"));
            }
            derniere = etiquette;
        }
        if derniere.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalide(C, "dernière étiquette numérique (IPv4 ambiguë)"));
        }
        Ok(Hote::Nom(s.to_ascii_lowercase()))
    }

    /// Hôte de bouclage (`localhost`, `127.0.0.0/8`, `::1`) ?
    pub fn est_bouclage(&self) -> bool {
        match self {
            Hote::Nom(n) => n == "localhost",
            Hote::Ipv4(ip) => ip.is_loopback(),
            Hote::Ipv6(ip) => ip.is_loopback(),
        }
    }
}

impl fmt::Display for Hote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Hote::Nom(n) => f.write_str(n),
            Hote::Ipv4(ip) => write!(f, "{ip}"),
            Hote::Ipv6(ip) => write!(f, "{ip}"),
        }
    }
}

impl TryFrom<String> for Hote {
    type Error = ErreurProfils;
    fn try_from(s: String) -> Result<Self, ErreurProfils> {
        Hote::new(&s)
    }
}

impl From<Hote> for String {
    fn from(h: Hote) -> String {
        h.to_string()
    }
}

/// Port TCP, de 1 à 65535. Sérialisé en nombre.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u16", into = "u16")]
pub struct Port(NonZeroU16);

impl Port {
    /// Port SSH par défaut.
    pub const SSH: Port = Port(NonZeroU16::MIN.saturating_add(21));

    /// Valide et construit un port (0 refusé).
    pub fn new(p: u16) -> Result<Self, ErreurProfils> {
        NonZeroU16::new(p)
            .map(Port)
            .ok_or(invalide("port", "0 interdit"))
    }

    /// Valeur du port.
    pub fn get(self) -> u16 {
        self.0.get()
    }

    /// Port SSH par défaut (pour `serde(default)`).
    pub(crate) fn ssh() -> Self {
        Self::SSH
    }

    pub(crate) fn est_ssh(p: &Port) -> bool {
        *p == Self::SSH
    }
}

impl Default for Port {
    fn default() -> Self {
        Self::SSH
    }
}

impl fmt::Display for Port {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl TryFrom<u16> for Port {
    type Error = ErreurProfils;
    fn try_from(p: u16) -> Result<Self, ErreurProfils> {
        Port::new(p)
    }
}

impl From<Port> for u16 {
    fn from(p: Port) -> u16 {
        p.get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noms_dns() {
        assert_eq!(
            Hote::new("Web-1.Example.ORG").unwrap(),
            Hote::Nom("web-1.example.org".into())
        );
        assert!(Hote::new("bastion").is_ok());
        assert!(Hote::new("xn--montral-fya.ca").is_ok());
        for ko in [
            "",
            ".",
            "a.",
            ".a",
            "a..b",
            "-a",
            "a-",
            "a_b",
            "a b",
            "%h",
            "*.org",
            "h?",
            "montréal.ca",
            "1.2.3",
            "010.0.0.1",
            "256.1.1.1",
            "a.123",
            "-oProxyCommand=x",
            "[::1]",
            "fe80::1%eth0",
            &"a".repeat(64),
            &format!("{}.org", "a.".repeat(130)),
        ] {
            assert!(Hote::new(ko).is_err(), "{ko:?}");
        }
    }

    #[test]
    fn adresses_ip() {
        assert_eq!(
            Hote::new("192.0.2.1").unwrap(),
            Hote::Ipv4(Ipv4Addr::new(192, 0, 2, 1))
        );
        let h = Hote::new("2001:DB8:0::1").unwrap();
        assert_eq!(h.to_string(), "2001:db8::1");
        assert_eq!(Hote::new(&h.to_string()).unwrap(), h);
        assert!(Hote::new("::1").unwrap().est_bouclage());
        assert!(Hote::new("localhost").unwrap().est_bouclage());
        assert!(Hote::new("127.0.0.2").unwrap().est_bouclage());
        assert!(!Hote::new("192.0.2.1").unwrap().est_bouclage());
    }

    #[test]
    fn ports() {
        assert!(Port::new(0).is_err());
        assert_eq!(Port::new(22).unwrap(), Port::SSH);
        assert_eq!(Port::new(65535).unwrap().get(), 65535);
    }
}
