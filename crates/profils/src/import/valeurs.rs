//! Lecture des valeurs de `ssh_config` : motifs d'hôtes, durées, entiers,
//! `ProxyJump`, redirections, listes d'algorithmes, jeton `%h`.

use core::hash::Hash;

use crate::hote::{Hote, Port};
use crate::options::{Bouclage, Destination, Ecoute, ListeAlgos};

/// Budget de pas de comparaison de motifs (borne le temps d'import d'un
/// fichier construit pour être lent).
pub(crate) struct Budget(pub u64);

/// Le budget est épuisé.
#[derive(Debug)]
pub(crate) struct Epuise;

/// `texte` correspond-il au motif (`*` et `?`, comme `match_pattern`
/// d'OpenSSH) ? Les deux sont déjà en minuscules. Algorithme glouton avec
/// retour au dernier `*` : pas d'explosion combinatoire.
pub(crate) fn correspond(texte: &[u8], motif: &[u8], budget: &mut Budget) -> Result<bool, Epuise> {
    let (mut t, mut p) = (0usize, 0usize);
    let mut etoile: Option<(usize, usize)> = None;
    while t < texte.len() {
        if budget.0 == 0 {
            return Err(Epuise);
        }
        budget.0 -= 1;
        if p < motif.len() && (motif[p] == b'?' || motif[p] == texte[t]) {
            t += 1;
            p += 1;
        } else if p < motif.len() && motif[p] == b'*' {
            etoile = Some((p, t));
            p += 1;
        } else if let Some((pe, te)) = etoile {
            p = pe + 1;
            t = te + 1;
            etoile = Some((pe, te + 1));
        } else {
            return Ok(false);
        }
    }
    while p < motif.len() && motif[p] == b'*' {
        p += 1;
    }
    Ok(p == motif.len())
}

/// Durée au format d'OpenSSH (`convtime`) : `30`, `30s`, `5m`, `1h30m`…
/// en secondes. Chiffres ASCII seulement, au plus `i32::MAX`.
pub(crate) fn duree(s: &str) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let b = s.as_bytes();
    let mut i = 0;
    let mut total: u64 = 0;
    while i < b.len() {
        let debut = i;
        let mut n: u64 = 0;
        while i < b.len() && b[i].is_ascii_digit() {
            n = n.checked_mul(10)?.checked_add(u64::from(b[i] - b'0'))?;
            i += 1;
        }
        if i == debut {
            return None;
        }
        let mult = match b.get(i).map(u8::to_ascii_lowercase) {
            None => 1,
            Some(b's') => 1,
            Some(b'm') => 60,
            Some(b'h') => 3600,
            Some(b'd') => 86_400,
            Some(b'w') => 604_800,
            Some(_) => return None,
        };
        if i < b.len() {
            i += 1;
        }
        total = total.checked_add(n.checked_mul(mult)?)?;
    }
    (total <= i32::MAX as u64).then_some(total)
}

/// Entier décimal positif (chiffres ASCII seulement), au plus `i32::MAX`.
pub(crate) fn entier(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 10 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok().filter(|&n| n <= i32::MAX as u64)
}

/// Port décimal de 1 à 65535.
pub(crate) fn port(s: &str) -> Result<Port, &'static str> {
    entier(s)
        .and_then(|n| u16::try_from(n).ok())
        .and_then(|n| Port::new(n).ok())
        .ok_or("port invalide (1 à 65535, en chiffres)")
}

/// `HostName` : seuls `%h` (l'alias) et `%%` sont développés ; tout autre
/// jeton est refusé.
pub(crate) fn developper_hostname(v: &str, alias: &str) -> Result<String, &'static str> {
    let mut s = String::new();
    let mut it = v.chars();
    while let Some(c) = it.next() {
        if c != '%' {
            s.push(c);
            continue;
        }
        match it.next() {
            Some('h') => s.push_str(alias),
            Some('%') => s.push('%'),
            _ => return Err("jeton % non pris en charge dans HostName"),
        }
    }
    Ok(s)
}

/// Un élément de `ProxyJump`, non encore validé.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SautBrut {
    pub utilisateur: Option<String>,
    pub hote: String,
    pub port: Option<Port>,
}

/// Valeur de `ProxyJump` : `none`, ou liste séparée par des virgules de
/// `[utilisateur@]hôte[:port]` (IPv6 entre crochets) ou
/// `ssh://[utilisateur@]hôte[:port]`.
pub(crate) fn proxy_jump(v: &str) -> Result<Vec<SautBrut>, &'static str> {
    if v.eq_ignore_ascii_case("none") {
        return Ok(Vec::new());
    }
    v.split(',').map(un_saut).collect()
}

fn un_saut(e: &str) -> Result<SautBrut, &'static str> {
    let (uri, e) = match e.strip_prefix("ssh://") {
        Some(r) => (true, r.strip_suffix('/').unwrap_or(r)),
        None => (false, e),
    };
    if uri && (e.contains('/') || e.contains(';') || e.contains('?')) {
        return Err("URI ssh:// avec chemin ou paramètres");
    }
    let (utilisateur, hp) = match e.rfind('@') {
        Some(i) => (Some(e[..i].to_owned()), &e[i + 1..]),
        None => (None, e),
    };
    let (hote, port) = separer_hote_port(hp)?;
    let hote = hote.ok_or("saut sans hôte")?;
    if hote.is_empty() {
        return Err("saut sans hôte");
    }
    Ok(SautBrut {
        utilisateur,
        hote,
        port: port.map(self::port).transpose()?,
    })
}

/// `hôte:port`, `[ipv6]:port`, `hôte`, `port`… : renvoie (hôte, port) sans
/// les interpréter. Un `:` non entre crochets n'est permis qu'une fois.
fn separer_hote_port(s: &str) -> Result<(Option<String>, Option<&str>), &'static str> {
    if s.contains('/') {
        return Err("socket Unix ou syntaxe à barre oblique non prise en charge");
    }
    if let Some(r) = s.strip_prefix('[') {
        let (h, reste) = r.split_once(']').ok_or("crochet non fermé")?;
        return match reste {
            "" => Ok((Some(h.to_owned()), None)),
            _ => match reste.strip_prefix(':') {
                Some(p) => Ok((Some(h.to_owned()), Some(p))),
                None => Err("texte après le crochet fermant"),
            },
        };
    }
    match s.split_once(':') {
        Some((_, p)) if p.contains(':') => Err("IPv6 sans crochets"),
        Some((h, p)) => Ok((Some(h.to_owned()), Some(p))),
        None => Ok((Some(s.to_owned()), None)),
    }
}

/// Point d'écoute `[adresse:]port` : bouclage seulement, port non nul.
pub(crate) fn ecoute(s: &str) -> Result<Ecoute, &'static str> {
    let (hote, p) = if s.bytes().all(|b| b.is_ascii_digit()) {
        (None, s)
    } else {
        let (h, p) = separer_hote_port(s)?;
        (h, p.ok_or("port d'écoute absent")?)
    };
    let adresse = match hote.as_deref() {
        None | Some("localhost") | Some("127.0.0.1") => Bouclage::Ipv4,
        Some("::1") => Bouclage::Ipv6,
        Some(_) => return Err("écoute hors de l'adresse de bouclage"),
    };
    Ok(Ecoute {
        adresse,
        port: port(p)?,
    })
}

/// Destination `hôte:port` ou `[ipv6]:port`.
pub(crate) fn destination(s: &str) -> Result<Destination, &'static str> {
    let (h, p) = separer_hote_port(s)?;
    let h = h.ok_or("hôte de destination absent")?;
    let p = p.ok_or("port de destination absent")?;
    Ok(Destination {
        hote: Hote::new(&h).map_err(|_| "hôte de destination invalide")?,
        port: port(p)?,
    })
}

/// Liste d'algorithmes de `ssh_config`. Les modificateurs `+`, `-`, `^`
/// (relatifs à la liste par défaut d'OpenSSH) ne sont pas pris en charge.
/// Les noms hors de la liste blanche sont retirés et comptés ; la liste ne
/// peut donc que se restreindre.
pub(crate) fn algorithmes<T: Copy + Eq + Hash>(
    v: &str,
    depuis_nom: fn(&str) -> Option<T>,
) -> Result<(ListeAlgos<T>, usize), &'static str> {
    if v.starts_with(['+', '-', '^']) {
        return Err("modificateur +, - ou ^ non pris en charge");
    }
    let mut retenus: Vec<T> = Vec::new();
    let mut retires = 0;
    for nom in v.split(',') {
        match depuis_nom(nom) {
            Some(a) if !retenus.contains(&a) => retenus.push(a),
            Some(_) => {}
            None => retires += 1,
        }
    }
    let l = ListeAlgos::new(retenus).map_err(|_| "aucun algorithme de la liste blanche")?;
    Ok((l, retires))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::Mac;

    fn c(t: &str, m: &str) -> bool {
        correspond(t.as_bytes(), m.as_bytes(), &mut Budget(u64::MAX)).unwrap()
    }

    #[test]
    fn motifs() {
        assert!(c("web1", "web1"));
        assert!(c("web1", "web?"));
        assert!(c("web1.prod", "*.prod"));
        assert!(c("a", "*"));
        assert!(c("", "*"));
        assert!(!c("web1", "web"));
        assert!(!c("web", "web?"));
        assert!(c("aaab", "*a*b"));
        assert!(!c("aaaa", "*a*b"));
        // Le budget compte chaque pas de comparaison.
        let t = "a".repeat(64);
        let m = "*a".repeat(30) + "b";
        assert!(correspond(t.as_bytes(), m.as_bytes(), &mut Budget(10)).is_err());
        assert!(!correspond(t.as_bytes(), m.as_bytes(), &mut Budget(1_000_000)).unwrap());
    }

    #[test]
    fn durees() {
        assert_eq!(duree("30"), Some(30));
        assert_eq!(duree("30s"), Some(30));
        assert_eq!(duree("1h30m"), Some(5400));
        assert_eq!(duree("1W"), Some(604_800));
        for ko in ["", "s", "-1", "1x", "1 h", "99999999999999999999", "4000w"] {
            assert_eq!(duree(ko), None, "{ko}");
        }
    }

    #[test]
    fn sauts() {
        assert_eq!(proxy_jump("none").unwrap(), []);
        let v = proxy_jump("a@b:2222,c,ssh://d@[::1]:22/,[2001:db8::1]").unwrap();
        assert_eq!(v.len(), 4);
        assert_eq!(v[0].utilisateur.as_deref(), Some("a"));
        assert_eq!(v[0].port.map(Port::get), Some(2222));
        assert_eq!(v[2].hote, "::1");
        assert_eq!(v[3].hote, "2001:db8::1");
        assert_eq!(
            proxy_jump("x@y@z").unwrap()[0].utilisateur.as_deref(),
            Some("x@y")
        );
        for ko in [
            "",
            "a,,b",
            "a:0",
            "a:x",
            "::1",
            "ssh://a/chemin",
            "[::1",
            "a:22:33",
            "@:22",
        ] {
            assert!(proxy_jump(ko).is_err(), "{ko}");
        }
    }

    #[test]
    fn redirections() {
        assert_eq!(ecoute("8080").unwrap().adresse, Bouclage::Ipv4);
        assert_eq!(ecoute("[::1]:8080").unwrap().adresse, Bouclage::Ipv6);
        assert_eq!(ecoute("localhost:8080").unwrap().port.get(), 8080);
        for ko in [
            "*:8080",
            ":8080",
            "0.0.0.0:8080",
            "192.0.2.1:80",
            "0",
            "/tmp/s",
            "x",
        ] {
            assert!(ecoute(ko).is_err(), "{ko}");
        }
        assert!(destination("intranet:80").is_ok());
        assert!(destination("[2001:db8::1]:80").is_ok());
        for ko in ["intranet", "/run/x.sock", "a b:80", "%h:22"] {
            assert!(destination(ko).is_err(), "{ko}");
        }
    }

    #[test]
    fn listes() {
        let (l, r) = algorithmes("hmac-sha1,hmac-sha2-256,hmac-sha2-256", Mac::depuis_nom).unwrap();
        assert_eq!(l.algos(), [Mac::HmacSha256]);
        assert_eq!(r, 1);
        assert!(algorithmes("+hmac-sha2-256", Mac::depuis_nom).is_err());
        assert!(algorithmes("hmac-md5", Mac::depuis_nom).is_err());
    }

    #[test]
    fn hostname() {
        assert_eq!(
            developper_hostname("%h.exemple.org", "web").unwrap(),
            "web.exemple.org"
        );
        assert_eq!(developper_hostname("a%%b", "x").unwrap(), "a%b");
        assert!(developper_hostname("%d", "x").is_err());
        assert!(developper_hostname("a%", "x").is_err());
    }
}
