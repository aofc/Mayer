//! Import en **lecture seule** d'un `ssh_config` OpenSSH.
//!
//! Garanties :
//! - rien n'est exécuté, aucun fichier n'est lu en dehors de celui fourni :
//!   `Include` est signalé et jamais suivi, `Match` (et `Match exec`) est
//!   signalé et son bloc n'est pas importé ;
//! - seuls les mots-clés de la liste blanche alimentent un profil :
//!   `HostName`, `Port`, `User`, `ProxyJump`, `ServerAliveInterval`,
//!   `ServerAliveCountMax`, `ConnectTimeout`, `KexAlgorithms`, `Ciphers`,
//!   `MACs`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`,
//!   `LocalForward`, `RemoteForward`, `DynamicForward` ;
//! - tout le reste est **rapporté** ([`Constat`]) et jamais conservé :
//!   exécution locale (`ProxyCommand`, `LocalCommand`, `KnownHostsCommand`,
//!   `PKCS11Provider`…), identités à rattacher au coffre (`IdentityFile`…),
//!   portes ouvertes (`ForwardAgent`, `ControlMaster`…), réglages imposés
//!   par Mayer, inconnus ;
//! - le rapport ne recopie **aucune valeur** du fichier (seulement des
//!   numéros de ligne, des noms de mots-clés canoniques et des alias
//!   valides) ;
//! - fidélité : un profil dont le transport ou la destination ne peut pas
//!   être reproduit exactement (`ProxyCommand` effectif, valeur invalide
//!   de `HostName`, `Port`, `User` ou `ProxyJump`, saut irreprésentable) est
//!   **refusé** plutôt qu'importé autrement.
//!
//! Sémantique reprise d'OpenSSH : pour chaque alias concret (motif de `Host`
//! sans `*`, `?` ni `!`), les blocs `Host` qui lui correspondent sont lus
//! dans l'ordre et la **première** valeur obtenue l'emporte (`ProxyJump` et
//! `ProxyCommand` partagent la même place) ; les redirections s'accumulent.
//! Les directives avant le premier `Host` s'appliquent à tous. La
//! correspondance des motifs ignore la casse.

mod lexique;
mod mots_cles;
mod valeurs;

use core::fmt;
use std::collections::{HashMap, HashSet};
use std::io::Read as _;
use std::path::Path;

use crate::carnet::{Carnet, MAX_SAUTS};
use crate::erreur::ErreurProfils;
use crate::hote::{Hote, Port};
use crate::noms::{NomProfil, Utilisateur};
use crate::options::{
    AlgoCleHote, AlgoClePublique, AlgoKex, Chiffrement, DelaiConnexion, Keepalive,
    MAX_REDIRECTIONS, Mac, Options, Redirection,
};
use crate::profil::{AdresseSaut, Profil, Saut};

use mots_cles::{Classe, Cle};
use valeurs::{Budget, Epuise};

/// Taille maximale d'un `ssh_config` importé.
pub const TAILLE_MAX_SSH_CONFIG: usize = 256 * 1024;
/// Nombre maximal d'alias importés ; les suivants sont ignorés (signalé).
pub const MAX_ALIAS: usize = 512;
/// Longueur maximale d'un motif de `Host`.
const LONGUEUR_MAX_MOTIF: usize = 256;
/// Budget de comparaisons de motifs pour un import.
const BUDGET_MOTIFS: u64 = 50_000_000;

/// Nature d'un constat du rapport d'import.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Nature {
    /// Exécuterait une commande ou chargerait du code local : jamais exécuté,
    /// jamais conservé.
    ExecutionLocale,
    /// `Match … exec` : exécuterait une commande. Bloc non importé.
    MatchExec,
    /// Identité ou agent (`IdentityFile`, `CertificateFile`,
    /// `IdentityAgent`) : à importer dans le coffre puis à rattacher au
    /// profil par référence. Aucun chemin n'est conservé.
    IdentiteARattacher,
    /// Ouvrirait une porte (agent, X11, multiplexage, commande distante,
    /// envoi d'environnement…) : non importé.
    Dangereux,
    /// Réglage de sécurité que Mayer fixe lui-même : valeur ignorée.
    ImposeParMayer,
    /// Mot-clé connu, hors liste blanche, sans enjeu de sécurité : ignoré.
    NonPrisEnCharge,
    /// Mot-clé inconnu : ignoré.
    Inconnu,
    /// Bloc `Match` : signalé, non importé.
    MatchNonImporte,
    /// `Include` : jamais suivi.
    IncludeNonSuivi,
    /// Ligne illisible (guillemet non fermé, caractère de contrôle…).
    Syntaxe(&'static str),
    /// Valeur d'un mot-clé de la liste blanche refusée ; la valeur n'est pas
    /// importée (le profil, lui, peut l'être).
    ValeurRefusee(&'static str),
    /// Algorithmes hors liste blanche retirés d'une liste (nombre).
    AlgorithmesRetires(usize),
    /// Profil non importé, avec la raison.
    ProfilRefuse(String),
    /// Alias au-delà de [`MAX_ALIAS`] ignorés (nombre).
    AliasIgnores(usize),
    /// Fichier trop complexe à évaluer (budget de motifs épuisé) : rien
    /// n'est importé.
    ConfigurationTropComplexe,
}

impl Nature {
    /// Ce constat signale-t-il une option dangereuse (exécution ou porte) ?
    pub fn est_dangereux(&self) -> bool {
        matches!(
            self,
            Nature::ExecutionLocale | Nature::MatchExec | Nature::Dangereux
        )
    }
}

impl fmt::Display for Nature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Nature::ExecutionLocale => write!(f, "exécution locale : refusé, jamais exécuté"),
            Nature::MatchExec => write!(f, "Match exec : refusé, jamais exécuté"),
            Nature::IdentiteARattacher => {
                write!(
                    f,
                    "identité : à importer dans le coffre et à rattacher au profil"
                )
            }
            Nature::Dangereux => write!(f, "option dangereuse : non importée"),
            Nature::ImposeParMayer => write!(f, "réglage de sécurité imposé par Mayer : ignoré"),
            Nature::NonPrisEnCharge => write!(f, "non pris en charge : ignoré"),
            Nature::Inconnu => write!(f, "mot-clé inconnu : ignoré"),
            Nature::MatchNonImporte => write!(f, "bloc Match non importé"),
            Nature::IncludeNonSuivi => write!(f, "Include non suivi"),
            Nature::Syntaxe(r) => write!(f, "ligne illisible : {r}"),
            Nature::ValeurRefusee(r) => write!(f, "valeur refusée : {r}"),
            Nature::AlgorithmesRetires(n) => {
                write!(f, "{n} algorithme(s) hors liste blanche retiré(s)")
            }
            Nature::ProfilRefuse(r) => write!(f, "profil non importé : {r}"),
            Nature::AliasIgnores(n) => write!(f, "{n} alias ignoré(s) (au plus {MAX_ALIAS})"),
            Nature::ConfigurationTropComplexe => {
                write!(
                    f,
                    "configuration trop complexe à évaluer : rien n'est importé"
                )
            }
        }
    }
}

/// Un constat du rapport d'import. Ne contient aucune valeur du fichier.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Constat {
    /// Ligne concernée (à partir de 1), s'il y en a une.
    pub ligne: Option<usize>,
    /// Nom canonique du mot-clé (`ProxyCommand`), ou mot-clé inconnu s'il
    /// est fait de 1 à 40 caractères ASCII alphanumériques.
    pub mot_cle: Option<String>,
    /// Alias concerné, s'il est un nom de profil valide.
    pub alias: Option<NomProfil>,
    /// La ligne est dans un bloc `Match` (jamais appliqué).
    pub dans_match: bool,
    /// Nature du constat.
    pub nature: Nature,
}

impl fmt::Display for Constat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(l) = self.ligne {
            write!(f, "ligne {l} : ")?;
        }
        if let Some(m) = &self.mot_cle {
            write!(f, "{m} : ")?;
        }
        if let Some(a) = &self.alias {
            write!(f, "[{a}] ")?;
        }
        write!(f, "{}", self.nature)?;
        if self.dans_match {
            write!(f, " (dans un bloc Match)")?;
        }
        Ok(())
    }
}

/// Résultat d'un import : un carnet valide et le rapport.
#[derive(Debug, Clone)]
pub struct Import {
    /// Profils importés (carnet valide).
    pub carnet: Carnet,
    /// Constats, par ligne croissante (constats sans ligne à la fin).
    pub constats: Vec<Constat>,
}

impl Import {
    /// Constats signalant une option dangereuse.
    pub fn dangers(&self) -> impl Iterator<Item = &Constat> {
        self.constats.iter().filter(|c| c.nature.est_dangereux())
    }
}

/// Importe un `ssh_config` donné en texte. Seule erreur : texte trop
/// volumineux ; tout le reste est rapporté dans [`Import::constats`].
pub fn importer(texte: &str) -> Result<Import, ErreurProfils> {
    if texte.len() > TAILLE_MAX_SSH_CONFIG {
        return Err(ErreurProfils::TropVolumineux {
            max: TAILLE_MAX_SSH_CONFIG,
        });
    }
    Ok(Importeur::default().importer(texte))
}

/// Comme [`importer`], depuis des octets (UTF-8 exigé).
pub fn importer_octets(octets: &[u8]) -> Result<Import, ErreurProfils> {
    if octets.len() > TAILLE_MAX_SSH_CONFIG {
        return Err(ErreurProfils::TropVolumineux {
            max: TAILLE_MAX_SSH_CONFIG,
        });
    }
    importer(core::str::from_utf8(octets).map_err(|_| ErreurProfils::Encodage)?)
}

/// Ouvre le fichier en lecture seule, lit au plus [`TAILLE_MAX_SSH_CONFIG`]
/// octets et l'importe. Aucun autre fichier n'est ouvert.
pub fn importer_fichier(chemin: &Path) -> Result<Import, ErreurProfils> {
    let f = std::fs::File::open(chemin).map_err(|e| ErreurProfils::Lecture(e.to_string()))?;
    let mut octets = Vec::new();
    f.take(TAILLE_MAX_SSH_CONFIG as u64 + 1)
        .read_to_end(&mut octets)
        .map_err(|e| ErreurProfils::Lecture(e.to_string()))?;
    importer_octets(&octets)
}

// ---------------------------------------------------------------------------

struct Directive {
    ligne: usize,
    cle: Cle,
    args: Vec<String>,
}

struct Motif {
    negatif: bool,
    texte: String,
}

enum Genre {
    /// Avant le premier `Host` : s'applique à tous.
    Global,
    Host(Vec<Motif>),
    /// `Match` ou `Host` illisible : jamais appliqué.
    Ignore,
}

struct Bloc {
    genre: Genre,
    directives: Vec<Directive>,
}

/// Valeurs effectives pour un hôte (première valeur gagnante).
#[derive(Default)]
struct Effectif<'a> {
    uniques: HashMap<Cle, &'a Directive>,
    redirections: Vec<&'a Directive>,
}

impl<'a> Effectif<'a> {
    fn get(&self, c: Cle) -> Option<&'a Directive> {
        self.uniques.get(&c).copied()
    }
}

#[derive(Default)]
struct Importeur {
    blocs: Vec<Bloc>,
    /// Alias concrets, dans l'ordre : (texte original, minuscules).
    alias: Vec<(String, String)>,
    /// Minuscules -> original.
    index_alias: HashMap<String, String>,
    /// Minuscules -> ligne du premier `Host` qui nomme l'alias.
    ligne_alias: HashMap<String, usize>,
    alias_ignores: usize,
    constats: Vec<Constat>,
    vus: HashSet<Constat>,
}

/// Mot-clé inconnu recopiable dans le rapport.
fn assainir(mot: &str) -> Option<String> {
    (!mot.is_empty() && mot.len() <= 40 && mot.bytes().all(|b| b.is_ascii_alphanumeric()))
        .then(|| mot.to_owned())
}

fn nom_canonique(c: Cle) -> &'static str {
    match c {
        Cle::HostName => "HostName",
        Cle::Port => "Port",
        Cle::User => "User",
        Cle::ProxyJump => "ProxyJump",
        Cle::ProxyCommand => "ProxyCommand",
        Cle::ServerAliveInterval => "ServerAliveInterval",
        Cle::ServerAliveCountMax => "ServerAliveCountMax",
        Cle::ConnectTimeout => "ConnectTimeout",
        Cle::Kex => "KexAlgorithms",
        Cle::Ciphers => "Ciphers",
        Cle::Macs => "MACs",
        Cle::HostKeyAlgorithms => "HostKeyAlgorithms",
        Cle::PubkeyAlgorithms => "PubkeyAcceptedAlgorithms",
        Cle::LocalForward => "LocalForward",
        Cle::RemoteForward => "RemoteForward",
        Cle::DynamicForward => "DynamicForward",
    }
}

/// `ProxyJump none` ou `ProxyCommand none` : connexion directe. (Pour
/// `ProxyCommand`, `no` n'est pas neutre : ssh l'exécuterait.)
fn proxy_neutre(d: &Directive) -> bool {
    matches!(d.args.as_slice(), [a] if a.eq_ignore_ascii_case("none"))
}

/// Une seule valeur attendue.
fn un_seul(d: &Directive) -> Result<&str, &'static str> {
    match d.args.as_slice() {
        [a] => Ok(a),
        _ => Err("une seule valeur attendue"),
    }
}

impl Importeur {
    fn constater(
        &mut self,
        ligne: Option<usize>,
        mot_cle: Option<String>,
        alias: Option<&str>,
        dans_match: bool,
        nature: Nature,
    ) {
        let c = Constat {
            ligne,
            mot_cle,
            alias: alias.and_then(|a| NomProfil::new(a).ok()),
            dans_match,
            nature,
        };
        if self.vus.insert(c.clone()) {
            self.constats.push(c);
        }
    }

    fn constater_directive(&mut self, d: &Directive, alias: Option<&str>, nature: Nature) {
        self.constater(
            Some(d.ligne),
            Some(nom_canonique(d.cle).to_owned()),
            alias,
            false,
            nature,
        );
    }

    fn importer(mut self, texte: &str) -> Import {
        self.lire(texte);
        let profils = match self.evaluer() {
            Ok(p) => p,
            Err(Epuise) => {
                self.constater(None, None, None, false, Nature::ConfigurationTropComplexe);
                Vec::new()
            }
        };
        let carnet = self.finaliser(profils);
        let mut constats = self.constats;
        constats.sort_by_key(|c| c.ligne.unwrap_or(usize::MAX));
        Import { carnet, constats }
    }

    /// Premier passage : blocs, directives retenues, constats par ligne.
    fn lire(&mut self, texte: &str) {
        self.blocs.push(Bloc {
            genre: Genre::Global,
            directives: Vec::new(),
        });
        for (k, brute) in texte.split('\n').enumerate() {
            let n = k + 1;
            let l = match lexique::decouper(brute) {
                Ok(Some(l)) => l,
                Ok(None) => continue,
                Err(r) => {
                    self.constater(Some(n), None, None, false, Nature::Syntaxe(r));
                    continue;
                }
            };
            let dans_match = self
                .blocs
                .last()
                .is_some_and(|b| matches!(b.genre, Genre::Ignore));
            let (classe, canon) = mots_cles::classer(&l.mot_cle);
            let mot = canon.map(str::to_owned).or_else(|| assainir(&l.mot_cle));
            let neutre = mots_cles::valeur_neutre(canon, &l.args);
            let nature = match classe {
                Classe::Host => {
                    self.ouvrir_host(n, l.args);
                    continue;
                }
                Classe::Match => {
                    self.blocs.push(Bloc {
                        genre: Genre::Ignore,
                        directives: Vec::new(),
                    });
                    if l.args.iter().any(|a| a.eq_ignore_ascii_case("exec")) {
                        self.constater(Some(n), mot.clone(), None, false, Nature::MatchExec);
                    }
                    Nature::MatchNonImporte
                }
                Classe::Include => Nature::IncludeNonSuivi,
                Classe::Importe(cle) => {
                    self.ajouter_directive(n, cle, l.args);
                    continue;
                }
                Classe::Execution => {
                    if mot.as_deref() == Some("ProxyCommand") {
                        self.ajouter_directive(n, Cle::ProxyCommand, l.args);
                    }
                    if neutre {
                        Nature::ImposeParMayer
                    } else {
                        Nature::ExecutionLocale
                    }
                }
                Classe::Identite if neutre => Nature::ImposeParMayer,
                Classe::Identite => Nature::IdentiteARattacher,
                Classe::Dangereux if neutre => Nature::ImposeParMayer,
                Classe::Dangereux => Nature::Dangereux,
                Classe::Impose => Nature::ImposeParMayer,
                Classe::NonPrisEnCharge => Nature::NonPrisEnCharge,
                Classe::Inconnu => Nature::Inconnu,
            };
            self.constater(Some(n), mot, None, dans_match, nature);
        }
    }

    fn ajouter_directive(&mut self, ligne: usize, cle: Cle, args: Vec<String>) {
        if let Some(b) = self.blocs.last_mut() {
            b.directives.push(Directive { ligne, cle, args });
        }
    }

    fn ouvrir_host(&mut self, n: usize, args: Vec<String>) {
        let mut motifs = Vec::new();
        let mut lisible = true;
        for a in args {
            if a.is_empty() || a.len() > LONGUEUR_MAX_MOTIF {
                lisible = false;
                continue;
            }
            let (negatif, texte) = match a.strip_prefix('!') {
                Some(r) => (true, r),
                None => (false, a.as_str()),
            };
            let concret = !negatif && !texte.contains(['*', '?']);
            if concret {
                let lc = texte.to_ascii_lowercase();
                if !self.index_alias.contains_key(&lc) {
                    if self.alias.len() < MAX_ALIAS {
                        self.index_alias.insert(lc.clone(), texte.to_owned());
                        self.ligne_alias.insert(lc.clone(), n);
                        self.alias.push((texte.to_owned(), lc));
                    } else {
                        self.alias_ignores += 1;
                    }
                }
            }
            motifs.push(Motif {
                negatif,
                texte: texte.to_ascii_lowercase(),
            });
        }
        let genre = if lisible {
            Genre::Host(motifs)
        } else {
            self.constater(
                Some(n),
                Some("Host".into()),
                None,
                false,
                Nature::Syntaxe("motif vide ou trop long : bloc ignoré"),
            );
            Genre::Ignore
        };
        self.blocs.push(Bloc {
            genre,
            directives: Vec::new(),
        });
    }

    /// Valeurs effectives pour `nom` (en minuscules).
    fn effectif<'a>(
        blocs: &'a [Bloc],
        nom: &str,
        budget: &mut Budget,
    ) -> Result<Effectif<'a>, Epuise> {
        let mut e = Effectif::default();
        for b in blocs {
            let applique = match &b.genre {
                Genre::Global => true,
                Genre::Ignore => false,
                Genre::Host(motifs) => {
                    let mut oui = false;
                    let mut non = false;
                    for m in motifs {
                        if valeurs::correspond(nom.as_bytes(), m.texte.as_bytes(), budget)? {
                            if m.negatif {
                                non = true;
                                break;
                            }
                            oui = true;
                        }
                    }
                    oui && !non
                }
            };
            if !applique {
                continue;
            }
            for d in &b.directives {
                match d.cle {
                    Cle::LocalForward | Cle::RemoteForward | Cle::DynamicForward => {
                        e.redirections.push(d)
                    }
                    // ProxyJump et ProxyCommand : le premier des deux gagne.
                    Cle::ProxyCommand => {
                        e.uniques.entry(Cle::ProxyJump).or_insert(d);
                    }
                    c => {
                        e.uniques.entry(c).or_insert(d);
                    }
                }
            }
        }
        Ok(e)
    }

    fn evaluer(&mut self) -> Result<Vec<Profil>, Epuise> {
        if self.alias_ignores > 0 {
            let n = self.alias_ignores;
            self.constater(None, None, None, false, Nature::AliasIgnores(n));
        }
        let blocs = std::mem::take(&mut self.blocs);
        let alias = std::mem::take(&mut self.alias);
        let mut budget = Budget(BUDGET_MOTIFS);
        let mut profils = Vec::new();
        for (original, lc) in &alias {
            let eff = Self::effectif(&blocs, lc, &mut budget)?;
            match self.construire(&blocs, original, &eff, &mut budget)? {
                Ok(p) => profils.push(p),
                Err(raison) => {
                    let l = self.ligne_alias.get(lc).copied();
                    self.constater(
                        l,
                        Some("Host".into()),
                        Some(original),
                        false,
                        Nature::ProfilRefuse(raison),
                    )
                }
            }
        }
        self.blocs = blocs;
        Ok(profils)
    }

    /// Destination (hôte, port, utilisateur) d'un nom selon ses valeurs
    /// effectives.
    fn destination(
        eff: &Effectif<'_>,
        nom: &str,
    ) -> Result<(Hote, Port, Option<Utilisateur>), String> {
        let refus = |d: &Directive, r: &str| {
            format!("{} invalide, ligne {} : {r}", nom_canonique(d.cle), d.ligne)
        };
        let hote = match eff.get(Cle::HostName) {
            Some(d) => {
                let v = un_seul(d).map_err(|r| refus(d, r))?;
                let v = valeurs::developper_hostname(v, nom).map_err(|r| refus(d, r))?;
                Hote::new(&v).map_err(|e| refus(d, &e.to_string()))?
            }
            None => Hote::new(nom).map_err(|e| format!("alias inutilisable comme hôte : {e}"))?,
        };
        let port = match eff.get(Cle::Port) {
            Some(d) => {
                valeurs::port(un_seul(d).map_err(|r| refus(d, r))?).map_err(|r| refus(d, r))?
            }
            None => Port::SSH,
        };
        let utilisateur = match eff.get(Cle::User) {
            Some(d) => Some(
                Utilisateur::new(un_seul(d).map_err(|r| refus(d, r))?)
                    .map_err(|e| refus(d, &e.to_string()))?,
            ),
            None => None,
        };
        Ok((hote, port, utilisateur))
    }

    /// Construit le profil d'un alias. `Ok(Err(raison))` : profil refusé.
    fn construire(
        &mut self,
        blocs: &[Bloc],
        alias: &str,
        eff: &Effectif<'_>,
        budget: &mut Budget,
    ) -> Result<Result<Profil, String>, Epuise> {
        let nom = match NomProfil::new(alias) {
            Ok(n) => n,
            Err(e) => return Ok(Err(format!("alias inutilisable comme nom de profil : {e}"))),
        };
        let (hote, port, utilisateur) = match Self::destination(eff, alias) {
            Ok(d) => d,
            Err(r) => return Ok(Err(r)),
        };
        let sauts = match self.sauts(blocs, eff, budget)? {
            Ok(s) => s,
            Err(r) => return Ok(Err(r)),
        };
        let mut p = Profil::new(nom, hote);
        p.port = port;
        p.utilisateur = utilisateur;
        p.sauts = sauts;
        p.options = self.options(eff, alias);
        Ok(Ok(p))
    }

    fn sauts(
        &mut self,
        blocs: &[Bloc],
        eff: &Effectif<'_>,
        budget: &mut Budget,
    ) -> Result<Result<Vec<Saut>, String>, Epuise> {
        let Some(d) = eff.get(Cle::ProxyJump) else {
            return Ok(Ok(Vec::new()));
        };
        let refus = |r: &str| format!("{} ligne {} : {r}", nom_canonique(d.cle), d.ligne);
        if d.cle == Cle::ProxyCommand {
            return Ok(if proxy_neutre(d) {
                Ok(Vec::new())
            } else {
                Err(refus("transport par commande, non importable"))
            });
        }
        let v = match un_seul(d) {
            Ok(v) => v,
            Err(r) => return Ok(Err(refus(r))),
        };
        let bruts = match valeurs::proxy_jump(v) {
            Ok(b) => b,
            Err(r) => return Ok(Err(refus(r))),
        };
        if bruts.len() > MAX_SAUTS {
            return Ok(Err(refus("trop de sauts")));
        }
        let mut sauts = Vec::new();
        for s in bruts {
            let lc = s.hote.to_ascii_lowercase();
            if let Some(original) = self.index_alias.get(&lc) {
                if s.utilisateur.is_some() || s.port.is_some() {
                    return Ok(Err(refus(
                        "saut vers un alias avec utilisateur ou port surchargé",
                    )));
                }
                match NomProfil::new(original) {
                    Ok(n) => sauts.push(Saut::Profil(n)),
                    Err(_) => return Ok(Err(refus("saut vers un alias invalide"))),
                }
                continue;
            }
            // Hôte de rebond sans alias : ssh lui applique les blocs qui lui
            // correspondent ; on fait de même, ou on refuse.
            let eff_s = Self::effectif(blocs, &lc, budget)?;
            if eff_s
                .get(Cle::ProxyJump)
                .is_some_and(|ds| !proxy_neutre(ds))
            {
                return Ok(Err(refus(
                    "un saut a lui-même un ProxyJump ou ProxyCommand",
                )));
            }
            let (hote, port, utilisateur) = match Self::destination(&eff_s, &s.hote) {
                Ok(d) => d,
                Err(r) => return Ok(Err(refus(&r))),
            };
            let utilisateur = match s.utilisateur {
                Some(u) => match Utilisateur::new(&u) {
                    Ok(u) => Some(u),
                    Err(e) => return Ok(Err(refus(&e.to_string()))),
                },
                None => utilisateur,
            };
            sauts.push(Saut::Adresse(AdresseSaut {
                hote,
                port: s.port.unwrap_or(port),
                utilisateur,
            }));
        }
        Ok(Ok(sauts))
    }

    /// Options de la liste blanche ; une valeur refusée est rapportée et
    /// omise.
    fn options(&mut self, eff: &Effectif<'_>, alias: &str) -> Options {
        let mut o = Options::default();
        let a = Some(alias);

        // Keepalive.
        let iv = eff.get(Cle::ServerAliveInterval);
        let cm = eff.get(Cle::ServerAliveCountMax);
        if iv.is_some() || cm.is_some() {
            let intervalle = match iv {
                None => Ok(u64::from(Keepalive::INTERVALLE_DEFAUT)),
                Some(d) => un_seul(d).and_then(|v| valeurs::duree(v).ok_or("durée invalide")),
            };
            let max = match cm {
                None => Ok(u64::from(Keepalive::MAX_DEFAUT)),
                Some(d) => un_seul(d).and_then(|v| valeurs::entier(v).ok_or("entier invalide")),
            };
            match (intervalle, max) {
                (Ok(0), _) => {
                    if let Some(d) = iv {
                        self.constater_directive(
                            d,
                            a,
                            Nature::ValeurRefusee("0 (keepalive désactivé) non importé"),
                        );
                    }
                }
                (Ok(i), Ok(m)) => {
                    let k = u16::try_from(i)
                        .ok()
                        .zip(u8::try_from(m).ok())
                        .and_then(|(i, m)| Keepalive::new(i, m).ok());
                    match k {
                        Some(k) => o.keepalive = Some(k),
                        None => {
                            for d in [iv, cm].into_iter().flatten() {
                                self.constater_directive(
                                    d,
                                    a,
                                    Nature::ValeurRefusee("keepalive hors bornes (1-3600 s, 1-60)"),
                                );
                            }
                        }
                    }
                }
                (Err(r), _) => {
                    if let Some(d) = iv {
                        self.constater_directive(d, a, Nature::ValeurRefusee(r));
                    }
                }
                (_, Err(r)) => {
                    if let Some(d) = cm {
                        self.constater_directive(d, a, Nature::ValeurRefusee(r));
                    }
                }
            }
        }

        // Délai de connexion.
        if let Some(d) = eff.get(Cle::ConnectTimeout) {
            let r = un_seul(d)
                .and_then(|v| valeurs::duree(v).ok_or("durée invalide"))
                .and_then(|s| {
                    u16::try_from(s)
                        .ok()
                        .and_then(|s| DelaiConnexion::new(s).ok())
                        .ok_or("hors de 1 à 300 s")
                });
            match r {
                Ok(t) => o.delai_connexion_s = Some(t),
                Err(r) => self.constater_directive(d, a, Nature::ValeurRefusee(r)),
            }
        }

        // Algorithmes.
        o.algorithmes.kex = self.algos(eff, Cle::Kex, a, AlgoKex::depuis_nom);
        o.algorithmes.chiffrements = self.algos(eff, Cle::Ciphers, a, Chiffrement::depuis_nom);
        o.algorithmes.macs = self.algos(eff, Cle::Macs, a, Mac::depuis_nom);
        o.algorithmes.cles_hote =
            self.algos(eff, Cle::HostKeyAlgorithms, a, AlgoCleHote::depuis_nom);
        o.algorithmes.cles_publiques =
            self.algos(eff, Cle::PubkeyAlgorithms, a, AlgoClePublique::depuis_nom);

        // Redirections.
        for d in &eff.redirections {
            match Self::redirection(d) {
                Ok(r) => {
                    if o.redirections.len() >= MAX_REDIRECTIONS {
                        self.constater_directive(
                            d,
                            a,
                            Nature::ValeurRefusee("trop de redirections"),
                        );
                        continue;
                    }
                    o.redirections.push(r);
                    if o.valider().is_err() {
                        o.redirections.pop();
                        self.constater_directive(d, a, Nature::ValeurRefusee("écoute en double"));
                    }
                }
                Err(r) => self.constater_directive(d, a, Nature::ValeurRefusee(r)),
            }
        }
        o
    }

    fn algos<T: Copy + Eq + core::hash::Hash>(
        &mut self,
        eff: &Effectif<'_>,
        cle: Cle,
        alias: Option<&str>,
        depuis_nom: fn(&str) -> Option<T>,
    ) -> Option<crate::options::ListeAlgos<T>> {
        let d = eff.get(cle)?;
        match un_seul(d).and_then(|v| valeurs::algorithmes(v, depuis_nom)) {
            Ok((l, retires)) => {
                if retires > 0 {
                    self.constater_directive(d, alias, Nature::AlgorithmesRetires(retires));
                }
                Some(l)
            }
            Err(r) => {
                self.constater_directive(d, alias, Nature::ValeurRefusee(r));
                None
            }
        }
    }

    fn redirection(d: &Directive) -> Result<Redirection, &'static str> {
        match (d.cle, d.args.as_slice()) {
            (Cle::LocalForward, [e, dst]) => Ok(Redirection::Locale {
                ecoute: valeurs::ecoute(e)?,
                destination: valeurs::destination(dst)?,
            }),
            (Cle::RemoteForward, [e, dst]) => Ok(Redirection::Distante {
                ecoute: valeurs::ecoute(e)?,
                destination: valeurs::destination(dst)?,
            }),
            (Cle::RemoteForward, [_]) => Err("SOCKS côté serveur non pris en charge"),
            (Cle::DynamicForward, [e]) => Ok(Redirection::Dynamique {
                ecoute: valeurs::ecoute(e)?,
            }),
            _ => Err("nombre d'arguments invalide"),
        }
    }

    /// Retire les profils que le carnet refuserait (boucles, profondeur,
    /// références vers un profil non importé…), jusqu'à stabilité.
    fn finaliser(&mut self, mut profils: Vec<Profil>) -> Carnet {
        loop {
            let diag = Carnet::diagnostiquer(&profils);
            if diag.is_empty() {
                break;
            }
            for (i, e) in diag.into_iter().rev() {
                let p = profils.remove(i);
                let l = self.ligne_alias.get(&p.nom.cle()).copied();
                self.constater(
                    l,
                    Some("Host".into()),
                    Some(p.nom.as_str()),
                    false,
                    Nature::ProfilRefuse(e.to_string()),
                );
            }
        }
        match Carnet::depuis_profils(profils) {
            Ok(c) => c,
            Err(e) => {
                // Impossible après le diagnostic (et MAX_ALIAS < MAX_PROFILS) ;
                // on ne simule pas de succès pour autant.
                self.constater(None, None, None, false, Nature::ProfilRefuse(e.to_string()));
                Carnet::vide()
            }
        }
    }
}

#[cfg(test)]
mod tests;
