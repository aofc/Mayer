//! Collage protégé (côté entrée) : nettoie le texte collé avant de l'envoyer
//! au serveur et **signale** (sans décider) les collages qui méritent une
//! confirmation de l'utilisateur.
//!
//! - Les marqueurs de collage entre crochets (`ESC [ 200 ~`, `ESC [ 201 ~`,
//!   et leurs formes C1 `U+009B 200 ~`) sont retirés : un `ESC[201~` collé
//!   ferait sortir le shell du mode collage et exécuterait la suite.
//! - Tous les contrôles C0 (sauf tabulation, LF, CR), DEL, C1 et les
//!   contrôles bidirectionnels sont retirés.
//! - Signalements : multiligne, élévation de privilèges (`sudo`…),
//!   téléchargement exécuté (`curl … | sh`, `bash <(curl …)`, `iwr … | iex`…).

use crate::nettoyage::est_controle_bidi;

/// Ce qui a été retiré ou repéré dans un collage.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Signalement {
    /// Marqueurs de collage entre crochets retirés (tentative d'évasion).
    MarqueursCollageRetires {
        /// Nombre de marqueurs retirés.
        nombre: usize,
    },
    /// Caractères de contrôle C0/C1/DEL retirés.
    ControlesRetires {
        /// Nombre de caractères retirés.
        nombre: usize,
    },
    /// Contrôles bidirectionnels retirés (Trojan Source).
    ControlesBidiRetires {
        /// Nombre de caractères retirés.
        nombre: usize,
    },
    /// Le collage contient au moins un saut de ligne : il peut exécuter des
    /// commandes sans validation (hors mode collage entre crochets).
    Multiligne {
        /// Nombre de sauts de ligne (CRLF compte pour un).
        sauts_de_ligne: usize,
    },
    /// Élévation de privilèges (`sudo`, `doas`, `su`, `pkexec`, `run0`).
    ElevationPrivileges {
        /// Commande repérée.
        commande: String,
    },
    /// Téléchargement dont le résultat est exécuté par un interpréteur.
    TelechargementExecute {
        /// Outil de téléchargement repéré (`curl`, `wget`…).
        outil: String,
        /// Interpréteur repéré (`sh`, `bash`, `python3`, `iex`…).
        interpreteur: String,
    },
}

/// Résultat du collage protégé.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollageProtege {
    /// Texte nettoyé, prêt à être envoyé (l'UI l'encadre elle-même de
    /// `ESC[200~ … ESC[201~` si le mode 2004 est actif).
    pub texte: String,
    /// Signalements, dans l'ordre : retraits puis motifs repérés.
    pub signalements: Vec<Signalement>,
}

impl CollageProtege {
    /// `true` si un signalement justifie une confirmation explicite.
    /// L'UI reste libre de sa décision.
    pub fn confirmation_conseillee(&self) -> bool {
        self.signalements.iter().any(|s| {
            matches!(
                s,
                Signalement::MarqueursCollageRetires { .. }
                    | Signalement::Multiligne { .. }
                    | Signalement::ElevationPrivileges { .. }
                    | Signalement::TelechargementExecute { .. }
            )
        })
    }
}

const MARQUEURS: &[&str] = &["\x1b[200~", "\x1b[201~", "\u{9b}200~", "\u{9b}201~"];

const ELEVATION: &[&str] = &["sudo", "doas", "su", "pkexec", "run0"];
const TELECHARGEURS: &[&str] = &[
    "curl",
    "wget",
    "fetch",
    "iwr",
    "irm",
    "invoke-webrequest",
    "invoke-restmethod",
];
const INTERPRETEURS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "mksh",
    "ash",
    "fish",
    "csh",
    "tcsh",
    "busybox",
    "python",
    "python2",
    "python3",
    "perl",
    "ruby",
    "node",
    "php",
    "pwsh",
    "powershell",
    "iex",
    "invoke-expression",
    "eval",
    "source",
];

/// Nettoie un texte collé et signale ce qui mérite confirmation.
pub fn proteger_collage(entree: &str) -> CollageProtege {
    let mut signalements = Vec::new();

    // 1. Marqueurs de collage, retirés jusqu'à point fixe (un retrait peut
    //    en reformer un autre : "\e[20\e[201~1~").
    let mut texte = entree.to_owned();
    let mut marqueurs = 0;
    loop {
        let mut change = false;
        for m in MARQUEURS {
            let n = texte.matches(m).count();
            if n > 0 {
                marqueurs += n;
                texte = texte.replace(m, "");
                change = true;
            }
        }
        if !change {
            break;
        }
    }
    if marqueurs > 0 {
        signalements.push(Signalement::MarqueursCollageRetires { nombre: marqueurs });
    }

    // 2. Contrôles et bidi.
    let mut controles = 0;
    let mut bidi = 0;
    let texte: String = texte
        .chars()
        .filter(|&c| {
            if matches!(c, '\t' | '\n' | '\r') {
                true
            } else if c.is_control() {
                controles += 1;
                false
            } else if est_controle_bidi(c) {
                bidi += 1;
                false
            } else {
                true
            }
        })
        .collect();
    if controles > 0 {
        signalements.push(Signalement::ControlesRetires { nombre: controles });
    }
    if bidi > 0 {
        signalements.push(Signalement::ControlesBidiRetires { nombre: bidi });
    }

    // 3. Multiligne.
    let sauts =
        texte.matches('\n').count() + texte.matches('\r').count() - texte.matches("\r\n").count();
    if sauts > 0 {
        signalements.push(Signalement::Multiligne {
            sauts_de_ligne: sauts,
        });
    }

    // 4. Motifs de commandes.
    signalements.extend(analyser_commandes(&texte));

    CollageProtege {
        texte,
        signalements,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Jeton {
    Mot(String),
    /// `|` ou `|&`.
    Tube,
    /// `;`, `&`, `&&`, `||`, saut de ligne, `)`.
    Sep,
    /// `$(`, `<(`, `` ` `` : substitution.
    Ouvrant,
}

/// Normalise un mot de commande : nom de base, minuscules, sans `.exe`.
fn normaliser(mot: &str) -> String {
    let base = mot.rsplit(['/', '\\']).next().unwrap_or(mot);
    let base = base.to_lowercase();
    base.strip_suffix(".exe").map(str::to_owned).unwrap_or(base)
}

fn decouper(texte: &str) -> Vec<Jeton> {
    // Continuations de ligne : `\` + saut de ligne.
    let texte = texte.replace("\\\r\n", " ").replace("\\\n", " ");
    let car: Vec<char> = texte.chars().collect();
    let mut jetons = Vec::new();
    let mut mot = String::new();
    let mut i = 0;
    let pousser = |mot: &mut String, jetons: &mut Vec<Jeton>| {
        if !mot.is_empty() {
            jetons.push(Jeton::Mot(normaliser(mot)));
            mot.clear();
        }
    };
    while i < car.len() {
        let c = car[i];
        let suivant = car.get(i + 1).copied();
        match c {
            '|' => {
                pousser(&mut mot, &mut jetons);
                if suivant == Some('|') {
                    jetons.push(Jeton::Sep);
                    i += 1;
                } else {
                    if suivant == Some('&') {
                        i += 1;
                    }
                    jetons.push(Jeton::Tube);
                }
            }
            ';' | '&' | '\n' | '\r' | ')' | '{' | '}' => {
                pousser(&mut mot, &mut jetons);
                jetons.push(Jeton::Sep);
            }
            '$' | '<' if suivant == Some('(') => {
                pousser(&mut mot, &mut jetons);
                jetons.push(Jeton::Ouvrant);
                i += 1;
            }
            '`' => {
                pousser(&mut mot, &mut jetons);
                jetons.push(Jeton::Ouvrant);
            }
            c if c.is_whitespace() || matches!(c, '"' | '\'' | '(' | '<' | '>') => {
                pousser(&mut mot, &mut jetons);
            }
            _ => mot.push(c),
        }
        i += 1;
    }
    pousser(&mut mot, &mut jetons);
    jetons
}

/// Premier mot « commande » à partir de `debut` : saute `sudo`/`env`,
/// options (`-x`) et affectations (`VAR=val`).
fn commande_a_partir(jetons: &[Jeton], debut: usize) -> Option<&str> {
    for j in &jetons[debut..] {
        match j {
            Jeton::Mot(m)
                if ELEVATION.contains(&m.as_str())
                    || m == "env"
                    || m == "command"
                    || m == "exec"
                    || m.starts_with('-')
                    || m.contains('=') => {}
            Jeton::Mot(m) => return Some(m),
            _ => return None,
        }
    }
    None
}

/// Vrai si le mot d'indice `i` est en position de commande (début de
/// commande, après `sudo`/`env`/options/affectations).
fn en_position_commande(jetons: &[Jeton], i: usize) -> bool {
    for j in jetons[..i].iter().rev() {
        match j {
            Jeton::Mot(m)
                if ELEVATION.contains(&m.as_str())
                    || m == "env"
                    || m == "command"
                    || m == "exec"
                    || m.starts_with('-')
                    || m.contains('=') => {}
            Jeton::Mot(_) => return false,
            _ => return true,
        }
    }
    true
}

fn analyser_commandes(texte: &str) -> Vec<Signalement> {
    let jetons = decouper(texte);
    let mut res = Vec::new();

    let mut elevation_vue = false;
    for j in &jetons {
        if let Jeton::Mot(m) = j
            && !elevation_vue
            && ELEVATION.contains(&m.as_str())
        {
            res.push(Signalement::ElevationPrivileges {
                commande: m.clone(),
            });
            elevation_vue = true;
        }
    }

    let mut telechargement: Option<(String, String)> = None;
    'externe: for (i, j) in jetons.iter().enumerate() {
        let Jeton::Mot(m) = j else { continue };
        if !TELECHARGEURS.contains(&m.as_str()) || !en_position_commande(&jetons, i) {
            continue;
        }
        // (a) téléchargeur … | interpréteur
        for k in i + 1..jetons.len() {
            match &jetons[k] {
                Jeton::Sep => break,
                Jeton::Tube => {
                    if let Some(c) = commande_a_partir(&jetons, k + 1)
                        && INTERPRETEURS.contains(&c)
                    {
                        telechargement = Some((m.clone(), c.to_owned()));
                        break 'externe;
                    }
                }
                _ => {}
            }
        }
        // (b) interpréteur … $( / <( / ` téléchargeur
        let mut k = i;
        let mut ouvrant_vu = false;
        while k > 0 {
            k -= 1;
            match &jetons[k] {
                Jeton::Sep | Jeton::Tube => break,
                Jeton::Ouvrant => ouvrant_vu = true,
                Jeton::Mot(c) if ouvrant_vu && INTERPRETEURS.contains(&c.as_str()) => {
                    telechargement = Some((m.clone(), c.clone()));
                    break 'externe;
                }
                Jeton::Mot(_) => {}
            }
        }
    }
    if let Some((outil, interpreteur)) = telechargement {
        res.push(Signalement::TelechargementExecute {
            outil,
            interpreteur,
        });
    }
    res
}
