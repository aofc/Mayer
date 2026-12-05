//! Découpage d'une ligne de `ssh_config`, fidèle à OpenSSH (`readconf.c`,
//! `strdelim` et `argv_split` de `misc.c`) :
//!
//! - blancs de fin retirés (espace, tabulation, `\r`, `\n`, `\f`) ;
//! - mot-clé jusqu'au premier blanc ou `=`, puis un seul `=` facultatif
//!   entouré de blancs (`Port=22`, `Port = 22`) ;
//! - arguments séparés par des espaces ou tabulations, guillemets simples ou
//!   doubles, `\` n'échappe que `'`, `"`, `\` et (hors guillemets) l'espace ;
//! - `#` en début de mot termine la ligne (commentaire).
//!
//! Plus strict qu'OpenSSH : tout caractère de contrôle autre que la
//! tabulation (NUL compris, qu'OpenSSH traiterait comme une fin de ligne)
//! rend la ligne invalide.

/// Ligne découpée : mot-clé en minuscules ASCII et arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Ligne {
    pub mot_cle: String,
    pub args: Vec<String>,
}

/// Découpe une ligne. `Ok(None)` : ligne vide ou commentaire.
pub(crate) fn decouper(ligne: &str) -> Result<Option<Ligne>, &'static str> {
    let ligne = ligne.trim_end_matches([' ', '\t', '\r', '\n', '\x0c']);
    if ligne.chars().any(|c| c.is_control() && c != '\t') {
        return Err("caractère de contrôle dans la ligne");
    }
    let ligne = ligne.trim_start_matches([' ', '\t']);
    if ligne.is_empty() || ligne.starts_with('#') {
        return Ok(None);
    }
    let (mot_cle, reste) = strdelim(ligne)?;
    let mot_cle = mot_cle.to_ascii_lowercase();
    if mot_cle.is_empty() {
        return Err("mot-clé absent");
    }
    let args = argv_split(reste)?;
    if args.is_empty() {
        return Err("aucun argument après le mot-clé");
    }
    Ok(Some(Ligne { mot_cle, args }))
}

/// Mot-clé, comme `strdelim` d'OpenSSH : jusqu'au premier blanc, `=` ou
/// `"` ; un `"` ouvre une partie entre guillemets qui termine le mot-clé
/// (`"ProxyCommand" x` et `Proxy"Command" x` donnent `ProxyCommand`). Après
/// un blanc, un seul `=` facultatif est sauté.
fn strdelim(ligne: &str) -> Result<(String, &str), &'static str> {
    const BLANCS: [char; 2] = [' ', '\t'];
    let Some(i) = ligne.find([' ', '\t', '=', '"']) else {
        return Ok((ligne.to_owned(), ""));
    };
    let (avant, apres) = ligne.split_at(i);
    if let Some(r) = apres.strip_prefix('"') {
        let (dedans, reste) = r.split_once('"').ok_or("guillemet non fermé")?;
        return Ok((format!("{avant}{dedans}"), reste.trim_start_matches(BLANCS)));
    }
    let egal = apres.starts_with('=');
    let mut reste = apres[1..].trim_start_matches(BLANCS);
    if !egal && let Some(r) = reste.strip_prefix('=') {
        reste = r.trim_start_matches(BLANCS);
    }
    Ok((avant.to_owned(), reste))
}

/// `argv_split(s, …, terminate_on_comment = 1)` d'OpenSSH.
fn argv_split(s: &str) -> Result<Vec<String>, &'static str> {
    let c: Vec<char> = s.chars().collect();
    let mut args = Vec::new();
    let mut i = 0;
    while i < c.len() {
        if c[i] == ' ' || c[i] == '\t' {
            i += 1;
            continue;
        }
        if c[i] == '#' {
            break;
        }
        let mut arg = String::new();
        let mut guillemet: Option<char> = None;
        while i < c.len() {
            let x = c[i];
            if x == '\\' {
                match c.get(i + 1) {
                    Some(&n)
                        if n == '\''
                            || n == '"'
                            || n == '\\'
                            || (guillemet.is_none() && n == ' ') =>
                    {
                        arg.push(n);
                        i += 2;
                        continue;
                    }
                    _ => arg.push(x),
                }
            } else if guillemet.is_none() && (x == ' ' || x == '\t') {
                break;
            } else if guillemet.is_none() && (x == '"' || x == '\'') {
                guillemet = Some(x);
            } else if guillemet == Some(x) {
                guillemet = None;
            } else {
                arg.push(x);
            }
            i += 1;
        }
        if guillemet.is_some() {
            return Err("guillemet non fermé");
        }
        args.push(arg);
    }
    Ok(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> (String, Vec<String>) {
        let l = decouper(s).unwrap().unwrap();
        (l.mot_cle, l.args)
    }

    #[test]
    fn formes_du_mot_cle() {
        assert_eq!(d("Port 22"), ("port".into(), vec!["22".into()]));
        assert_eq!(d("  Port=22"), ("port".into(), vec!["22".into()]));
        assert_eq!(d("Port = 22\r"), ("port".into(), vec!["22".into()]));
        assert_eq!(
            d("\tHOST a b # c"),
            ("host".into(), vec!["a".into(), "b".into()])
        );
        assert_eq!(decouper("   # rien").unwrap(), None);
        assert_eq!(decouper("").unwrap(), None);
        assert!(decouper("Port").is_err());
        assert!(decouper("Port # x").is_err());
        assert!(decouper("=22").is_err());
        assert_eq!(
            d(r#""ProxyCommand" x"#),
            ("proxycommand".into(), vec!["x".into()])
        );
        assert_eq!(
            d(r#"Proxy"Command"=x"#),
            ("proxycommand".into(), vec!["=x".into()])
        );
        assert_eq!(d("Host=a").1, ["a"]);
        assert!(decouper(r#""Host a"#).is_err());
    }

    #[test]
    fn guillemets_et_echappements() {
        assert_eq!(d(r#"Host "a b" 'c d'"#).1, ["a b", "c d"]);
        assert_eq!(d(r#"X a\ b"#).1, ["a b"]);
        assert_eq!(d(r#"X "a\"b""#).1, ["a\"b"]);
        assert_eq!(d(r#"X a\nb"#).1, ["a\\nb"]);
        assert_eq!(d(r#"X a#b"#).1, ["a#b"]);
        assert_eq!(d(r#"X "a"b"c""#).1, ["abc"]);
        assert!(decouper(r#"X "a"#).is_err());
    }

    #[test]
    fn controles_refuses() {
        assert!(decouper("Host a\0ProxyCommand x").is_err());
        assert!(decouper("Host a\x1b[2J").is_err());
        assert!(decouper("Host a\u{85}").is_err());
    }
}
