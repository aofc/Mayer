//! Hôte recherché, motifs (`*`, `?`, `!`) et noms hachés `|1|sel|hmac`.

use core::fmt;

use crate::base64;
use crate::erreur::Erreur;
use crate::primitives::{TAILLE_SHA1, alea_public, hmac_sha1};

/// Port SSH par défaut : il n'apparaît pas dans le nom recherché.
pub const PORT_SSH: u16 = 22;

/// Longueur maximale d'un nom d'hôte accepté.
const LONGUEUR_MAX_NOM: usize = 1024;

/// Caractères interdits dans un nom d'hôte : ils ont un sens dans le fichier
/// (séparateurs, motifs, marqueurs, commentaire, crochets du port).
const INTERDITS: &[u8] = b",*?![]#|@";

/// Hôte (nom ou adresse) et port. Le nom est mis en minuscules ASCII, comme
/// le fait `ssh` avant toute recherche.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Hote {
    nom: String,
    port: u16,
}

impl Hote {
    /// Construit un hôte. Refuse les noms vides, trop longs, non ASCII ou
    /// contenant un blanc, un caractère de contrôle ou l'un de `,*?![]#|@`
    /// (une adresse IPv6 s'écrit sans crochets), ainsi que le port 0.
    pub fn nouveau(nom: &str, port: u16) -> Result<Self, Erreur> {
        let valide = !nom.is_empty()
            && nom.len() <= LONGUEUR_MAX_NOM
            && nom
                .bytes()
                .all(|c| c.is_ascii_graphic() && !INTERDITS.contains(&c));
        if !valide || port == 0 {
            return Err(Erreur::HoteInvalide);
        }
        Ok(Self {
            nom: nom.to_ascii_lowercase(),
            port,
        })
    }

    /// Nom (en minuscules).
    pub fn nom(&self) -> &str {
        &self.nom
    }

    /// Port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Nom tel qu'il apparaît dans known_hosts : `nom` sur le port 22,
    /// `[nom]:port` sinon.
    pub fn nom_recherche(&self) -> String {
        if self.port == PORT_SSH {
            self.nom.clone()
        } else {
            format!("[{}]:{}", self.nom, self.port)
        }
    }
}

impl fmt::Debug for Hote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hote({})", self.nom_recherche())
    }
}

/// Correspondance d'un motif `*` / `?` (octets, sensible à la casse), en
/// temps O(n·m) au pire, sans récursion.
pub(crate) fn motif_correspond(motif: &[u8], texte: &[u8]) -> bool {
    let (mut m, mut t) = (0usize, 0usize);
    let mut reprise: Option<(usize, usize)> = None;
    while t < texte.len() {
        match motif.get(m) {
            Some(b'*') => {
                reprise = Some((m, t));
                m += 1;
            }
            Some(&c) if c == b'?' || c == texte[t] => {
                m += 1;
                t += 1;
            }
            _ => match reprise {
                Some((rm, rt)) => {
                    m = rm + 1;
                    t = rt + 1;
                    reprise = Some((rm, rt + 1));
                }
                None => return false,
            },
        }
    }
    motif[m..].iter().all(|&c| c == b'*')
}

/// Liste de motifs séparés par des virgules (`match_hostname` d'OpenSSH) :
/// insensible à la casse ; un motif nié `!motif` qui correspond exclut
/// l'hôte quelle que soit la place du motif ; sinon il faut au moins un
/// motif positif correspondant.
pub(crate) fn liste_correspond(liste: &[u8], nom: &[u8]) -> bool {
    let nom = nom.to_ascii_lowercase();
    let mut positif = false;
    for motif in liste.split(|&c| c == b',') {
        let motif = motif.to_ascii_lowercase();
        if let Some(nie) = motif.strip_prefix(b"!") {
            if motif_correspond(nie, &nom) {
                return false;
            }
        } else if !motif.is_empty() && motif_correspond(&motif, &nom) {
            positif = true;
        }
    }
    positif
}

/// Nom haché `|1|sel|hmac` : HMAC-SHA1(clé = sel, nom recherché).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NomHache {
    pub(crate) sel: [u8; TAILLE_SHA1],
    pub(crate) hmac: [u8; TAILLE_SHA1],
}

const MAGIQUE_HACHAGE: &[u8] = b"|1|";

impl NomHache {
    /// Analyse `|1|sel|hmac`. `None` si la forme est invalide.
    pub(crate) fn analyser(champ: &[u8]) -> Option<Self> {
        let reste = champ.strip_prefix(MAGIQUE_HACHAGE)?;
        let mut morceaux = reste.split(|&c| c == b'|');
        let sel = base64::decoder(morceaux.next()?)?;
        let hmac = base64::decoder(morceaux.next()?)?;
        if morceaux.next().is_some() {
            return None;
        }
        Some(Self {
            sel: sel.try_into().ok()?,
            hmac: hmac.try_into().ok()?,
        })
    }

    /// Hache `nom` avec un sel neuf.
    pub(crate) fn nouveau(nom: &[u8]) -> Result<Self, Erreur> {
        let mut sel = [0u8; TAILLE_SHA1];
        alea_public(&mut sel).map_err(|_| Erreur::Crypto)?;
        let hmac = hmac_sha1(&sel, nom).map_err(|_| Erreur::Crypto)?;
        Ok(Self { sel, hmac })
    }

    /// Le nom correspond-il ? Un échec d'OpenSSL vaut « non » (on ne
    /// reconnaît pas l'hôte : la décision devient au pire « inconnue »).
    pub(crate) fn correspond(&self, nom: &[u8]) -> bool {
        hmac_sha1(&self.sel, nom).is_ok_and(|h| h == self.hmac)
    }

    pub(crate) fn texte(&self) -> String {
        format!(
            "|1|{}|{}",
            base64::encoder(&self.sel, true),
            base64::encoder(&self.hmac, true)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn motifs() {
        assert!(motif_correspond(b"*", b""));
        assert!(motif_correspond(b"*.ex.org", b"a.ex.org"));
        assert!(!motif_correspond(b"*.ex.org", b"ex.org"));
        assert!(motif_correspond(b"a?c", b"abc"));
        assert!(!motif_correspond(b"a?c", b"ac"));
        assert!(motif_correspond(b"*a*b*c*", b"xxaxxbxxcxx"));
        assert!(!motif_correspond(b"*a*b*c*d", b"xxaxxbxxcxx"));
        assert!(motif_correspond(b"[*]:2222", b"[h]:2222"));
        assert!(!motif_correspond(b"[*]:2222", b"[h]:22"));
        // Pas d'explosion combinatoire.
        let texte = vec![b'a'; 4000];
        let motif = [b"*a".repeat(50), b"b".to_vec()].concat();
        assert!(!motif_correspond(&motif, &texte));
    }

    #[test]
    fn listes() {
        let l = b"*.ex.org,!interdit.ex.org";
        assert!(liste_correspond(l, b"a.ex.org"));
        assert!(liste_correspond(l, b"A.EX.ORG"));
        assert!(!liste_correspond(l, b"interdit.ex.org"));
        assert!(!liste_correspond(b"!a", b"a"));
        assert!(!liste_correspond(b"!a", b"b"));
        assert!(!liste_correspond(b"a,,", b""));
        assert!(liste_correspond(b"Majuscule.Org", b"majuscule.org"));
    }

    #[test]
    fn hotes() {
        assert_eq!(Hote::nouveau("A.b", 22).unwrap().nom_recherche(), "a.b");
        assert_eq!(
            Hote::nouveau("2001:db8::1", 2222).unwrap().nom_recherche(),
            "[2001:db8::1]:2222"
        );
        for mauvais in [
            "", "a b", "a,b", "*.a", "a\n", "[a]", "é", "!a", "@a", "#a", "|1|",
        ] {
            assert!(Hote::nouveau(mauvais, 22).is_err(), "{mauvais:?}");
        }
        assert!(Hote::nouveau("a", 0).is_err());
        assert!(Hote::nouveau(&"a".repeat(1025), 22).is_err());
    }

    #[test]
    fn hachage_aller_retour() {
        let h = NomHache::nouveau(b"serveur").unwrap();
        assert!(h.correspond(b"serveur"));
        assert!(!h.correspond(b"serveuR"));
        assert_eq!(NomHache::analyser(h.texte().as_bytes()), Some(h));
        for mauvais in [
            "|1|",
            "|2|AAAA|AAAA",
            "|1|AAAA|AAAA",
            "|1|/xUGAGRfb0vNMBt2VJnxKbIA3N4=|IoqOlF3NcxZEpm5BBgkiIEjtTDk=|",
            "|1|/xUGAGRfb0vNMBt2VJnxKbIA3N4=",
        ] {
            assert!(
                NomHache::analyser(mauvais.as_bytes()).is_none(),
                "{mauvais}"
            );
        }
    }
}
