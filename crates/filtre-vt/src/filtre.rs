//! Le filtre lui-même : analyse VT (vte), décision par liste blanche,
//! re-sérialisation canonique de ce qui est autorisé.
//!
//! Principe : **rien n'est recopié tel quel**. Le rendu ne reçoit que ce que
//! le filtre ré-émet lui-même (caractères imprimables encodés en UTF-8,
//! contrôles C0 autorisés, séquences autorisées ré-écrites sous forme
//! canonique). La sortie est donc toujours de l'UTF-8 valide, sans C1.
//!
//! L'analyseur est alimenté octet par octet, ce qui permet de connaître la
//! position et les octets bruts de chaque séquence, et de détecter les
//! séquences que vte avale sans rappel (APC/PM/SOS, CSI/DCS ignorées) afin
//! qu'aucun blocage ne soit silencieux.
//!
//! Les requêtes d'état (séquences auxquelles le terminal répond dans
//! l'entrée) passent par une porte unique ([`Interne::admettre_requete`]) :
//! politique, puis suspension, puis limiteur de débit.

use vte::{Params, Parser, Perform};

use crate::binaire::DetecteurBinaire;
use crate::csi::{self, DecisionCsi};
use crate::evenement::{
    APERCU_MAX, Categorie, ContexteTexte, Evenement, Genre, Gravite, Marque, Requete,
};
use crate::nettoyage::{Nettoye, decoder_base64, joindre_nettoyer, nettoyer, nettoyer_detail};
use crate::politique::{ModeHyperliens, Politique};

/// Capacité du tampon OSC de vte : au-delà, le contenu est tronqué
/// (et les OSC 8 / 52 tronqués sont bloqués).
pub const CAPACITE_OSC: usize = 4096;
/// Nombre maximal d'événements détaillés par appel à [`Filtre::traiter`].
pub const MAX_EVENEMENTS: usize = 256;
const MAX_TEXTE_LIEN: usize = 256;
const MAX_URL: usize = 2048;
const MAX_NOTIFICATION: usize = 1024;
const MAX_NOM_FICHIER: usize = 255;
const MAX_HOTE: usize = 255;
const MAX_CHEMIN: usize = 4096;
/// Taille, en octets reçus, d'une tranche du limiteur de débit des requêtes.
///
/// Les tranches sont alignées sur la position absolue dans le flux (et non
/// sur les appels à [`Filtre::traiter`]) : la décision ne dépend pas du
/// découpage en paquets, que le serveur contrôle ; un serveur ne peut donc
/// pas contourner le plafond en envoyant de petits paquets. Avec le plafond
/// par défaut (32), un démarrage de neovim ou de tmux (une dizaine de
/// requêtes) passe largement, alors qu'un flot de requêtes est ramené à au
/// plus 32 réponses par 64 Kio reçus.
pub const TRANCHE_DEBIT: u64 = 64 * 1024;
/// Borne du tampon de rejeu lors de la reprise automatique.
const MAX_TAMPON_REPRISE: usize = 64 * 1024;

const ESC: u8 = 0x1B;
const ST: &[u8] = b"\x1b\\";

/// Résultat d'un appel à [`Filtre::traiter`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Sortie {
    /// Octets sûrs à transmettre au rendu (toujours de l'UTF-8 valide).
    pub octets: Vec<u8>,
    /// Événements à présenter à l'UI.
    pub evenements: Vec<Evenement>,
}

#[derive(Debug)]
enum EtatDcs {
    /// Sixel autorisé : en-tête déjà émis, données transmises.
    Sixel { emis: usize },
    /// DCS bloquée : l'événement est émis à la fin de la chaîne.
    Bloque(Categorie, Gravite),
}

#[derive(Debug)]
struct LienCourant {
    url: String,
    texte: String,
    nb_car: usize,
    transmis: bool,
    position: u64,
}

/// Compteur agrégé par appel (premier événement et nombre).
#[derive(Debug, Default)]
struct Agregat {
    nombre: usize,
    premiere: Option<u64>,
}

impl Agregat {
    fn compter(&mut self, pos: u64) {
        self.nombre += 1;
        self.premiere.get_or_insert(pos);
    }
}

/// État du limiteur de débit des requêtes.
#[derive(Debug, Default)]
struct Debit {
    tranche: u64,
    transmises: usize,
    alerte_emise: bool,
}

#[derive(Debug, Default)]
struct ControlesAgreges {
    c0: usize,
    c1: usize,
    premiere: Option<u64>,
}

/// État de l'exécutant vte (séparé de l'analyseur pour l'emprunt).
#[derive(Debug)]
struct Interne {
    politique: Politique,
    sortie: Vec<u8>,
    evenements: Vec<Evenement>,
    omis: usize,
    /// Position de l'octet en cours de traitement.
    pos: u64,
    seq_en_cours: bool,
    seq_debut: u64,
    seq_brut: Vec<u8>,
    seq_longueur: usize,
    seq_introducteur: Option<u8>,
    dcs: Option<EtatDcs>,
    lien: Option<LienCourant>,
    controles: ControlesAgreges,
    requetes_suspendues: bool,
    debit: Debit,
    /// Requêtes bloquées par le débit pendant l'appel.
    limitees: Agregat,
    /// `true` si le plafond d'une tranche a été franchi pendant l'appel.
    alerte_debit: bool,
    /// Requêtes bloquées par la suspension pendant l'appel.
    suspendues: Agregat,
    /// Écritures de couleurs retirées pendant l'appel.
    couleurs: Agregat,
}

#[derive(Debug)]
struct Suspension {
    total: u64,
    /// Octets propres consécutifs récents, rejoués à la reprise automatique.
    tampon: Vec<u8>,
}

/// Filtre de flux VT. Conserve son état entre appels (séquences coupées).
pub struct Filtre {
    analyseur: Parser<CAPACITE_OSC>,
    interne: Interne,
    detecteur: DetecteurBinaire,
    suspension: Option<Suspension>,
}

impl Default for Filtre {
    fn default() -> Self {
        Self::new(Politique::strict())
    }
}

impl core::fmt::Debug for Filtre {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Filtre")
            .field("politique", &self.interne.politique)
            .field("position", &self.interne.pos)
            .field("suspendu", &self.suspension.is_some())
            .field("requetes_suspendues", &self.interne.requetes_suspendues)
            .finish_non_exhaustive()
    }
}

impl Filtre {
    /// Crée un filtre avec la politique donnée.
    pub fn new(politique: Politique) -> Self {
        Self {
            analyseur: Parser::default(),
            interne: Interne {
                politique,
                sortie: Vec::new(),
                evenements: Vec::new(),
                omis: 0,
                pos: 0,
                seq_en_cours: false,
                seq_debut: 0,
                seq_brut: Vec::with_capacity(APERCU_MAX),
                seq_longueur: 0,
                seq_introducteur: None,
                dcs: None,
                lien: None,
                controles: ControlesAgreges::default(),
                requetes_suspendues: false,
                debit: Debit::default(),
                limitees: Agregat::default(),
                alerte_debit: false,
                suspendues: Agregat::default(),
                couleurs: Agregat::default(),
            },
            detecteur: DetecteurBinaire::default(),
            suspension: None,
        }
    }

    /// Politique en vigueur.
    pub fn politique(&self) -> &Politique {
        &self.interne.politique
    }

    /// Remplace la politique (changement de profil en cours de session).
    pub fn definir_politique(&mut self, politique: Politique) {
        self.interne.politique = politique;
    }

    /// Nombre total d'octets reçus depuis la création.
    pub fn position(&self) -> u64 {
        self.interne.pos
    }

    /// Suspend (`true`) ou rétablit (`false`) la transmission des requêtes
    /// d'état au terminal. Tant que la suspension est active, AUCUNE requête
    /// n'atteint le terminal, quelle que soit la politique : à activer
    /// pendant l'insertion d'un mot de passe (sudo), pour qu'aucune réponse
    /// du terminal ne se mêle à la saisie. Les requêtes bloquées sont
    /// signalées par [`Genre::RequetesSuspendues`] (agrégé par appel).
    pub fn suspendre_requetes(&mut self, actif: bool) {
        self.interne.requetes_suspendues = actif;
    }

    /// `true` si les requêtes sont suspendues
    /// ([`Filtre::suspendre_requetes`]).
    pub fn requetes_suspendues(&self) -> bool {
        self.interne.requetes_suspendues
    }

    /// `true` si l'affichage est suspendu (flux binaire détecté).
    pub fn est_suspendu(&self) -> bool {
        self.suspension.is_some()
    }

    /// Reprend l'affichage à la demande de l'UI (bouton « afficher quand
    /// même », touche Entrée…). Le détecteur reste actif : un flux toujours
    /// binaire sera de nouveau suspendu. Retourne l'événement de reprise, ou
    /// `None` si l'affichage n'était pas suspendu.
    pub fn reprendre_affichage(&mut self) -> Option<Evenement> {
        let s = self.suspension.take()?;
        self.reinitialiser_analyse();
        Some(Evenement {
            position: self.interne.pos,
            gravite: Gravite::Info,
            genre: Genre::AffichageRepris {
                octets_masques: s.total,
                automatique: false,
            },
        })
    }

    fn reinitialiser_analyse(&mut self) {
        self.analyseur = Parser::default();
        self.detecteur.reinitialiser();
        let i = &mut self.interne;
        i.seq_en_cours = false;
        i.seq_brut.clear();
        i.seq_longueur = 0;
        i.seq_introducteur = None;
        i.dcs = None;
        i.lien = None;
    }

    /// Filtre un paquet reçu du serveur. Les séquences coupées entre deux
    /// paquets sont reconstituées grâce à l'état conservé.
    pub fn traiter(&mut self, entree: &[u8]) -> Sortie {
        self.interne.sortie = Vec::with_capacity(entree.len());
        self.interne.evenements = Vec::new();
        self.interne.omis = 0;
        let mut masques_appel = 0u64;

        for &b in entree {
            let pos = self.interne.pos;
            self.interne.pos += 1;

            if let Some(s) = &mut self.suspension {
                self.detecteur.observer(b, pos);
                if self.detecteur.propres_consecutifs == 0 {
                    s.total += s.tampon.len() as u64 + 1;
                    masques_appel += s.tampon.len() as u64 + 1;
                    s.tampon.clear();
                } else if s.tampon.len() < MAX_TAMPON_REPRISE {
                    s.tampon.push(b);
                } else {
                    s.total += 1;
                    masques_appel += 1;
                }
                let seuil = self.interne.politique.seuil_reprise_binaire.max(1);
                if self.detecteur.propres_consecutifs >= seuil {
                    let s = self.suspension.take().unwrap_or_else(|| unreachable!());
                    self.reinitialiser_analyse();
                    self.interne.signaler(Evenement {
                        position: pos,
                        gravite: Gravite::Info,
                        genre: Genre::AffichageRepris {
                            octets_masques: s.total,
                            automatique: true,
                        },
                    });
                    // Rejoue le texte propre mis de côté (sans re-détection :
                    // il vient d'être jugé propre).
                    let debut = pos + 1 - s.tampon.len() as u64;
                    for (k, &o) in s.tampon.iter().enumerate() {
                        self.interne
                            .avancer(&mut self.analyseur, o, debut + k as u64);
                    }
                    self.interne.pos = pos + 1;
                }
                continue;
            }

            if self.interne.politique.detection_binaire
                && let Some(t) = self.detecteur.observer(b, pos)
            {
                self.interne.fermer_etats_ouverts();
                self.interne.signaler(Evenement {
                    position: pos,
                    gravite: Gravite::Alerte,
                    genre: Genre::AffichageSuspendu { type_devine: t },
                });
                self.suspension = Some(Suspension {
                    total: 1,
                    tampon: Vec::new(),
                });
                masques_appel += 1;
                self.detecteur.propres_consecutifs = 0;
                continue;
            }
            self.interne.avancer(&mut self.analyseur, b, pos);
        }

        let i = &mut self.interne;
        let ctl = core::mem::take(&mut i.controles);
        if let Some(p) = ctl.premiere {
            i.signaler(Evenement {
                position: p,
                gravite: Gravite::Info,
                genre: Genre::ControlesRetires {
                    c0: ctl.c0,
                    c1: ctl.c1,
                },
            });
        }
        let couleurs = core::mem::take(&mut i.couleurs);
        if let Some(p) = couleurs.premiere {
            i.signaler(Evenement {
                position: p,
                gravite: Gravite::Info,
                genre: Genre::CouleursIgnorees {
                    nombre: couleurs.nombre,
                },
            });
        }
        let suspendues = core::mem::take(&mut i.suspendues);
        if let Some(p) = suspendues.premiere {
            i.signaler(Evenement {
                position: p,
                gravite: Gravite::Info,
                genre: Genre::RequetesSuspendues {
                    nombre: suspendues.nombre,
                },
            });
        }
        let limitees = core::mem::take(&mut i.limitees);
        let alerte = core::mem::take(&mut i.alerte_debit);
        if let Some(p) = limitees.premiere {
            i.signaler(Evenement {
                position: p,
                gravite: if alerte {
                    Gravite::Alerte
                } else {
                    Gravite::Info
                },
                genre: Genre::RequetesLimitees {
                    nombre: limitees.nombre,
                    plafond: i.politique.plafond_requetes,
                },
            });
        }
        if let Some(s) = &self.suspension
            && masques_appel > 0
        {
            i.signaler(Evenement {
                position: i.pos,
                gravite: Gravite::Info,
                genre: Genre::ContenuMasque {
                    octets: masques_appel,
                    total: s.total,
                },
            });
        }
        let mut evenements = core::mem::take(&mut i.evenements);
        if i.omis > 0 {
            evenements.push(Evenement {
                position: i.pos,
                gravite: Gravite::Alerte,
                genre: Genre::EvenementsOmis { nombre: i.omis },
            });
        }
        Sortie {
            octets: core::mem::take(&mut i.sortie),
            evenements,
        }
    }
}

/// Vrai si le texte affiché ressemble à une URL dont l'hôte diffère de
/// l'URL réelle.
fn lien_trompeur(texte: &str, url: &str) -> bool {
    fn hote(s: &str, exiger_forme_url: bool) -> Option<String> {
        let s = s.trim();
        let reste = if let Some(i) = s.find("://") {
            &s[i + 3..]
        } else if s.to_ascii_lowercase().starts_with("www.") || !exiger_forme_url {
            s
        } else {
            return None;
        };
        let fin = reste.find(['/', '?', '#']).unwrap_or(reste.len());
        let autorite = &reste[..fin];
        let autorite = autorite.rsplit('@').next().unwrap_or(autorite);
        let h = autorite.split(':').next().unwrap_or(autorite);
        Some(h.trim_end_matches('.').to_ascii_lowercase())
    }
    match hote(texte, true) {
        None => false,
        Some(ht) => match hote(url, false) {
            Some(hu) if url.contains("://") => ht != hu,
            _ => true,
        },
    }
}

/// Décode les `%XX` d'une URI. `None` si un `%` est mal formé ou si le
/// résultat n'est pas de l'UTF-8 valide.
fn decoder_pourcent(e: &[u8]) -> Option<String> {
    let mut sortie = Vec::with_capacity(e.len());
    let mut i = 0;
    while i < e.len() {
        if e[i] == b'%' {
            let h = core::str::from_utf8(e.get(i + 1..i + 3)?).ok()?;
            sortie.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            sortie.push(e[i]);
            i += 1;
        }
    }
    String::from_utf8(sortie).ok()
}

/// Le texte s'il est déjà propre et dans la borne, `None` s'il faudrait le
/// modifier.
fn exact(texte: &str, max: usize) -> Option<String> {
    let n = nettoyer_detail(texte.as_bytes(), max);
    (n.retires == 0 && !n.tronque).then_some(n.texte)
}

impl Interne {
    fn signaler(&mut self, e: Evenement) {
        if self.evenements.len() < MAX_EVENEMENTS {
            self.evenements.push(e);
        } else {
            self.omis += 1;
        }
    }

    fn bloquer(&mut self, categorie: Categorie, gravite: Gravite) {
        let e = Evenement {
            position: self.seq_debut,
            gravite,
            genre: Genre::SequenceBloquee {
                categorie,
                octets: self.seq_brut.clone(),
                longueur: self.seq_longueur,
            },
        };
        self.signaler(e);
    }

    /// Porte unique des requêtes d'état : `true` si la requête courante
    /// (débutant en `seq_debut`) doit atteindre le terminal. Sinon le
    /// blocage est signalé (individuellement si la politique la refuse,
    /// agrégé si suspension ou débit).
    fn admettre_requete(&mut self, r: Requete) -> bool {
        if !self.politique.autorise(r) {
            self.bloquer(Categorie::Requete(r), Gravite::Info);
            return false;
        }
        if self.requetes_suspendues {
            self.suspendues.compter(self.seq_debut);
            return false;
        }
        let tranche = self.seq_debut / TRANCHE_DEBIT;
        if tranche != self.debit.tranche {
            self.debit = Debit {
                tranche,
                ..Debit::default()
            };
        }
        if self.debit.transmises >= self.politique.plafond_requetes {
            if !self.debit.alerte_emise {
                self.debit.alerte_emise = true;
                self.alerte_debit = true;
            }
            self.limitees.compter(self.seq_debut);
            return false;
        }
        self.debit.transmises += 1;
        true
    }

    fn retirer_controle(&mut self, b: u8) {
        if b >= 0x80 {
            self.controles.c1 += 1;
        } else {
            self.controles.c0 += 1;
        }
        self.controles.premiere.get_or_insert(self.pos);
    }

    /// Alimente l'analyseur avec un octet, en tenant à jour les informations
    /// de séquence (début, octets bruts, longueur).
    fn avancer(&mut self, analyseur: &mut Parser<CAPACITE_OSC>, b: u8, pos: u64) {
        self.pos = pos;
        if b == ESC {
            // ESC termine un OSC/DCS (rappel émis pendant `advance`) ou
            // interrompt toute séquence en cours.
            analyseur.advance(self, &[b]);
            if self.seq_en_cours {
                self.fin_silencieuse();
            }
            self.seq_en_cours = true;
            self.seq_debut = pos;
            self.seq_brut.clear();
            self.seq_brut.push(ESC);
            self.seq_longueur = 1;
            self.seq_introducteur = None;
        } else {
            if self.seq_en_cours || self.dcs.is_some() {
                if self.seq_brut.len() < APERCU_MAX {
                    self.seq_brut.push(b);
                }
                self.seq_longueur = self.seq_longueur.saturating_add(1);
                if self.seq_introducteur.is_none() && (0x20..=0x7E).contains(&b) {
                    self.seq_introducteur = Some(b);
                }
            }
            analyseur.advance(self, &[b]);
        }
        // Après `advance`, `self.pos` doit refléter l'octet suivant
        // uniquement côté `Filtre` ; ici on le laisse sur l'octet courant.
        self.pos = pos + 1;
    }

    /// Séquence terminée sans aucun rappel de vte (avalée) : on la signale.
    fn fin_silencieuse(&mut self) {
        self.seq_en_cours = false;
        let (cat, grav) = match self.seq_introducteur {
            Some(b'_') if self.seq_brut.get(2) == Some(&b'G') => {
                (Categorie::GraphismeKitty, Gravite::Info)
            }
            Some(b'_' | b'^' | b'X') => (Categorie::ChaineApcPmSos, Gravite::Info),
            _ => (Categorie::SequenceMalformee, Gravite::Info),
        };
        self.bloquer(cat, grav);
    }

    /// Ferme proprement ce qui a été ouvert côté rendu (suspension binaire).
    fn fermer_etats_ouverts(&mut self) {
        if let Some(EtatDcs::Sixel { .. }) = self.dcs {
            self.sortie.extend_from_slice(ST);
        }
        self.dcs = None;
        self.finaliser_lien();
        self.seq_en_cours = false;
    }

    fn finaliser_lien(&mut self) {
        if let Some(l) = self.lien.take() {
            if l.transmis {
                self.sortie.extend_from_slice(b"\x1b]8;;\x1b\\");
            }
            let texte = nettoyer(l.texte.as_bytes(), MAX_TEXTE_LIEN);
            let trompeur = lien_trompeur(&texte, &l.url);
            self.signaler(Evenement {
                position: l.position,
                gravite: if trompeur {
                    Gravite::Alerte
                } else {
                    Gravite::Info
                },
                genre: Genre::Hyperlien {
                    url: l.url,
                    texte,
                    transmis: l.transmis,
                    trompeur,
                },
            });
        }
    }

    fn osc_tronque(&self) -> bool {
        self.seq_longueur >= CAPACITE_OSC
    }

    /// Octets de l'OSC courant écartés par vte lui-même (contrôles C0 à
    /// l'intérieur de la chaîne, troncature du tampon) : différence entre la
    /// longueur brute observée et ce que les paramètres reconstituent.
    fn octets_ecartes_osc(&self, params: &[&[u8]], bell: bool) -> usize {
        let attendu = 2 // ESC ]
            + params.iter().map(|p| p.len()).sum::<usize>()
            + params.len().saturating_sub(1)
            + usize::from(bell);
        self.seq_longueur.saturating_sub(attendu)
    }

    /// Signale qu'un texte transmis ou exposé a été modifié.
    fn signaler_nettoyage(&mut self, contexte: ContexteTexte, n: &Nettoye, ecartes: usize) {
        let retires = n.retires + ecartes;
        if retires == 0 && !n.tronque {
            return;
        }
        self.signaler(Evenement {
            position: self.seq_debut,
            gravite: if n.bidi > 0 {
                Gravite::Alerte
            } else {
                Gravite::Info
            },
            genre: Genre::TexteNettoye {
                contexte,
                retires,
                bidi: n.bidi,
                tronque: n.tronque,
            },
        });
    }

    fn ecrire_osc(&mut self, morceaux: &[&[u8]], bell: bool) {
        self.sortie.extend_from_slice(b"\x1b]");
        for (i, m) in morceaux.iter().enumerate() {
            if i > 0 {
                self.sortie.push(b';');
            }
            self.sortie.extend_from_slice(m);
        }
        if bell {
            self.sortie.push(0x07);
        } else {
            self.sortie.extend_from_slice(ST);
        }
    }

    fn osc_hyperlien(&mut self, params: &[&[u8]], bell: bool) {
        if params.len() < 2 {
            return self.bloquer(Categorie::OscNonAutorisee, Gravite::Info);
        }
        // Toute ouverture ou fermeture termine le lien courant.
        self.finaliser_lien();
        let uri = params.get(2..).unwrap_or(&[]);
        if uri.iter().all(|p| p.is_empty()) {
            return; // fermeture
        }
        if self.osc_tronque() {
            return self.bloquer(Categorie::Hyperlien, Gravite::Alerte);
        }
        let nettoye = joindre_nettoyer(uri, MAX_URL);
        let ecartes = self.octets_ecartes_osc(params, bell);
        self.signaler_nettoyage(ContexteTexte::Url, &nettoye, ecartes);
        let url = nettoye.texte;
        let minuscule = url.to_ascii_lowercase();
        let schema_ok = ["http://", "https://", "mailto:"]
            .iter()
            .any(|s| minuscule.starts_with(s));
        let transmis = self.politique.hyperliens == ModeHyperliens::Transmettre
            && schema_ok
            && url.bytes().all(|b| b.is_ascii_graphic());
        if transmis {
            self.sortie.extend_from_slice(b"\x1b]8;;");
            self.sortie.extend_from_slice(url.as_bytes());
            self.sortie.extend_from_slice(ST);
        }
        self.lien = Some(LienCourant {
            url,
            texte: String::new(),
            nb_car: 0,
            transmis,
            position: self.seq_debut,
        });
    }

    fn osc_presse_papiers(&mut self, params: &[&[u8]], bell: bool) {
        let (Some(sel), Some(donnees)) = (params.get(1), params.get(2)) else {
            return self.bloquer(Categorie::OscNonAutorisee, Gravite::Info);
        };
        if *donnees == b"?" {
            return self.bloquer(Categorie::PressePapiersLecture, Gravite::Alerte);
        }
        let sel_ok = sel.iter().all(|b| b"cpqs01234567".contains(b));
        let donnees_ok = params.len() == 3
            && donnees
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(b));
        if self.politique.presse_papiers_ecriture && sel_ok && donnees_ok && !self.osc_tronque() {
            self.ecrire_osc(&[b"52", sel, donnees], bell);
        } else {
            let base = if self.osc_tronque() {
                self.seq_longueur
            } else {
                donnees.len()
            };
            self.bloquer(
                Categorie::PressePapiersEcriture {
                    taille_estimee: base / 4 * 3,
                },
                Gravite::Alerte,
            );
        }
    }

    /// OSC 4, 10…19, 104, 105, 110…119 : jamais transmis. L'application
    /// applique son propre profil de couleurs ; le serveur ne la configure
    /// pas (et ne peut pas rendre du texte invisible). Les requêtes (`?`)
    /// sont signalées individuellement, les écritures agrégées.
    fn osc_couleurs(&mut self, num: u32, params: &[&[u8]]) {
        if params[1..].iter().any(|p| *p == b"?") {
            let r = if num == 4 {
                Requete::Palette
            } else {
                Requete::Couleur
            };
            self.admettre_requete(r);
        } else {
            self.couleurs.compter(self.seq_debut);
        }
    }

    /// OSC 0/1/2 : jamais appliqué, remonté en événement Info.
    fn osc_titre(&mut self, num: u32, params: &[&[u8]], bell: bool) {
        let titre = joindre_nettoyer(&params[1..], self.politique.longueur_max_titre);
        let ecartes = self.octets_ecartes_osc(params, bell);
        self.signaler(Evenement {
            position: self.seq_debut,
            gravite: Gravite::Info,
            genre: Genre::TitreIgnore {
                osc: num as u8,
                texte: titre.texte,
                retires: titre.retires + ecartes,
                tronque: titre.tronque || self.osc_tronque(),
            },
        });
    }

    /// OSC 7 : `file://hote/chemin` décodé en [`Genre::DossierCourant`].
    /// Toute URI non décodable, ou qu'il faudrait modifier (contrôles,
    /// UTF-8 invalide, troncature), est bloquée : un chemin altéré
    /// désignerait un autre dossier.
    fn osc_dossier(&mut self, params: &[&[u8]], bell: bool) {
        match self.decoder_dossier(params, bell) {
            Some((hote, chemin)) => self.signaler(Evenement {
                position: self.seq_debut,
                gravite: Gravite::Info,
                genre: Genre::DossierCourant { hote, chemin },
            }),
            None => self.bloquer(Categorie::IntegrationShell, Gravite::Info),
        }
    }

    fn decoder_dossier(&self, params: &[&[u8]], bell: bool) -> Option<(Option<String>, String)> {
        if self.osc_tronque() || self.octets_ecartes_osc(params, bell) > 0 {
            return None;
        }
        let mut uri = Vec::new();
        for (i, p) in params[1..].iter().enumerate() {
            if i > 0 {
                uri.push(b';');
            }
            uri.extend_from_slice(p);
        }
        const SCHEMA: &[u8] = b"file://";
        if uri.len() < SCHEMA.len() || !uri[..SCHEMA.len()].eq_ignore_ascii_case(SCHEMA) {
            return None;
        }
        let reste = &uri[SCHEMA.len()..];
        let barre = reste.iter().position(|&b| b == b'/')?;
        let hote = exact(&decoder_pourcent(&reste[..barre])?, MAX_HOTE)?;
        let chemin = exact(&decoder_pourcent(&reste[barre..])?, MAX_CHEMIN)?;
        // Nom d'hôte DNS, IPv4 ou IPv6 entre crochets.
        if !hote
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._:[]".contains(&b))
        {
            return None;
        }
        Some(((!hote.is_empty()).then_some(hote), chemin))
    }

    /// OSC 133 : marques d'invite/commande en [`Genre::MarqueShell`].
    fn osc_marque(&mut self, params: &[&[u8]]) {
        let marque = match params.get(1).copied() {
            Some(b"A") => Marque::DebutInvite,
            Some(b"B") => Marque::DebutCommande,
            Some(b"C") => Marque::DebutSortie,
            Some(b"D") => Marque::FinCommande,
            _ => return self.bloquer(Categorie::IntegrationShell, Gravite::Info),
        };
        let code_sortie = match marque {
            Marque::FinCommande => params
                .get(2)
                .and_then(|p| core::str::from_utf8(p).ok())
                .and_then(|s| s.parse::<i32>().ok()),
            _ => None,
        };
        self.signaler(Evenement {
            position: self.seq_debut,
            gravite: Gravite::Info,
            genre: Genre::MarqueShell {
                marque,
                code_sortie,
            },
        });
    }

    fn osc_notification(&mut self, titre: Nettoye, corps: Nettoye, ecartes: usize) {
        if self.politique.notifications {
            let cumul = Nettoye {
                texte: String::new(),
                retires: titre.retires + corps.retires,
                bidi: titre.bidi + corps.bidi,
                tronque: titre.tronque || corps.tronque,
            };
            self.signaler_nettoyage(ContexteTexte::Notification, &cumul, ecartes);
            let (titre, corps) = (titre.texte, corps.texte);
            self.signaler(Evenement {
                position: self.seq_debut,
                gravite: Gravite::Info,
                genre: Genre::Notification { titre, corps },
            });
        } else {
            self.bloquer(Categorie::Notification, Gravite::Info);
        }
    }

    fn osc_iterm(&mut self, params: &[&[u8]]) {
        let mut nom_fichier = None;
        let mut taille = None;
        if params.get(1).is_some_and(|p| p.starts_with(b"File=")) {
            for (k, p) in params[1..].iter().enumerate() {
                let p = if k == 0 { &p[5..] } else { p };
                let (p, fin) = match p.iter().position(|&b| b == b':') {
                    Some(i) => (&p[..i], true),
                    None => (p, false),
                };
                if let Some(v) = p.strip_prefix(b"name=") {
                    nom_fichier = decoder_base64(v).map(|n| nettoyer(&n, MAX_NOM_FICHIER));
                } else if let Some(v) = p.strip_prefix(b"size=") {
                    taille = core::str::from_utf8(v).ok().and_then(|s| s.parse().ok());
                }
                if fin {
                    break;
                }
            }
        }
        self.bloquer(
            Categorie::TransfertProprietaire {
                nom_fichier,
                taille,
            },
            Gravite::Alerte,
        );
    }
}

impl Perform for Interne {
    fn print(&mut self, c: char) {
        // vte peut livrer un C1 encodé en UTF-8 via `print` lorsque le
        // caractère est coupé entre deux appels, ainsi que DEL (0x7F) :
        // on les traite en contrôles.
        if ('\u{7f}'..='\u{9f}').contains(&c) {
            return self.retirer_controle(c as u8);
        }
        if self.seq_en_cours {
            self.fin_silencieuse();
        }
        if let Some(l) = &mut self.lien
            && l.nb_car < MAX_TEXTE_LIEN
        {
            l.texte.push(c);
            l.nb_car += 1;
        }
        let mut tampon = [0u8; 4];
        self.sortie
            .extend_from_slice(c.encode_utf8(&mut tampon).as_bytes());
    }

    fn execute(&mut self, b: u8) {
        match b {
            // BEL, BS, HT, LF, VT, FF, CR, SO, SI.
            0x07..=0x0F => self.sortie.push(b),
            0x05 => {
                let e = Evenement {
                    position: self.pos,
                    gravite: Gravite::Alerte,
                    genre: Genre::SequenceBloquee {
                        categorie: Categorie::Enq,
                        octets: vec![b],
                        longueur: 1,
                    },
                };
                self.signaler(e);
            }
            0x18 | 0x1A if self.seq_en_cours => self.fin_silencieuse(),
            _ => self.retirer_controle(b),
        }
    }

    fn csi_dispatch(&mut self, params: &Params, inter: &[u8], ignore: bool, action: char) {
        self.seq_en_cours = false;
        let params: Vec<Vec<u16>> = params.iter().map(<[u16]>::to_vec).collect();
        let (prive, inter) = csi::separer_prive(inter);
        match csi::classer(&params, prive, inter, ignore, action, &self.politique) {
            DecisionCsi::Transmettre => {
                csi::ecrire_csi(&mut self.sortie, prive, &params, inter, action);
            }
            DecisionCsi::Modes { gardes, retires } => {
                if !gardes.is_empty() {
                    let g: Vec<Vec<u16>> = gardes.into_iter().map(|m| vec![m]).collect();
                    csi::ecrire_csi(&mut self.sortie, prive, &g, inter, action);
                }
                if !retires.is_empty() {
                    self.bloquer(
                        Categorie::ModeNonAutorise {
                            modes: retires,
                            prive: prive.is_some(),
                        },
                        Gravite::Info,
                    );
                }
            }
            DecisionCsi::Req(r) => {
                if self.admettre_requete(r) {
                    csi::ecrire_csi(&mut self.sortie, prive, &params, inter, action);
                }
            }
            DecisionCsi::Bloquer(c, g) => self.bloquer(c, g),
        }
    }

    fn esc_dispatch(&mut self, inter: &[u8], ignore: bool, b: u8) {
        self.seq_en_cours = false;
        if ignore {
            return self.bloquer(Categorie::SequenceMalformee, Gravite::Info);
        }
        let autorise = match (inter, b) {
            // ST : fin d'une chaîne déjà traitée (OSC/DCS/APC) ; sans effet.
            ([], b'\\') => return,
            // DECSC, DECRC, IND, NEL, HTS, RI, RIS, DECKPAM, DECKPNM,
            // SS2, SS3, LS2, LS3.
            ([], b'7' | b'8' | b'D' | b'E' | b'H' | b'M' | b'c' | b'=' | b'>' | b'N' | b'O')
            | ([], b'n' | b'o') => true,
            // DECID : équivalent de DA1.
            ([], b'Z') => {
                self.admettre_requete(Requete::Decid);
                return;
            }
            // Désignation de jeux de caractères G0–G3.
            ([b'(' | b')' | b'*' | b'+' | b'-' | b'.' | b'/'], _) => true,
            // DECDHL, DECSWL, DECDWL, DECALN.
            ([b'#'], b'3' | b'4' | b'5' | b'6' | b'8') => true,
            _ => false,
        };
        if autorise {
            self.sortie.push(ESC);
            self.sortie.extend_from_slice(inter);
            self.sortie.push(b);
        } else {
            self.bloquer(Categorie::EscNonAutorisee, Gravite::Info);
        }
    }

    fn osc_dispatch(&mut self, params: &[&[u8]], bell: bool) {
        self.seq_en_cours = false;
        let num = params
            .first()
            .and_then(|p| core::str::from_utf8(p).ok())
            .and_then(|s| s.parse::<u32>().ok());
        let Some(num) = num else {
            return self.bloquer(Categorie::OscNonAutorisee, Gravite::Info);
        };
        match num {
            0..=2 => self.osc_titre(num, params, bell),
            4 | 10..=19 | 104 | 105 | 110..=119 => self.osc_couleurs(num, params),
            8 => self.osc_hyperlien(params, bell),
            52 => self.osc_presse_papiers(params, bell),
            9 => {
                // OSC 9 ; <nombre> ; … : commandes ConEmu (progression…).
                if params
                    .get(1)
                    .is_some_and(|p| !p.is_empty() && p.iter().all(u8::is_ascii_digit))
                {
                    return self.bloquer(Categorie::OscNonAutorisee, Gravite::Info);
                }
                let corps = joindre_nettoyer(&params[1..], MAX_NOTIFICATION);
                let ecartes = self.octets_ecartes_osc(params, bell);
                self.osc_notification(nettoyer_detail(b"", 0), corps, ecartes);
            }
            777 if params.get(1) == Some(&&b"notify"[..]) => {
                let titre =
                    nettoyer_detail(params.get(2).copied().unwrap_or(b""), MAX_NOTIFICATION);
                let corps = joindre_nettoyer(params.get(3..).unwrap_or(&[]), MAX_NOTIFICATION);
                let ecartes = self.octets_ecartes_osc(params, bell);
                self.osc_notification(titre, corps, ecartes);
            }
            99 => {
                let corps = joindre_nettoyer(params.get(2..).unwrap_or(&[]), MAX_NOTIFICATION);
                let ecartes = self.octets_ecartes_osc(params, bell);
                self.osc_notification(nettoyer_detail(b"", 0), corps, ecartes);
            }
            1337 => self.osc_iterm(params),
            5113 => self.bloquer(
                Categorie::TransfertProprietaire {
                    nom_fichier: None,
                    taille: None,
                },
                Gravite::Alerte,
            ),
            5522 => self.bloquer(Categorie::PressePapiersLecture, Gravite::Alerte),
            50 => self.bloquer(Categorie::Police, Gravite::Alerte),
            7 => self.osc_dossier(params, bell),
            133 => self.osc_marque(params),
            633 | 697 | 3008 => self.bloquer(Categorie::IntegrationShell, Gravite::Info),
            _ => self.bloquer(Categorie::OscNonAutorisee, Gravite::Info),
        }
    }

    fn hook(&mut self, params: &Params, inter: &[u8], ignore: bool, action: char) {
        self.seq_en_cours = false;
        let (prive, inter) = csi::separer_prive(inter);
        let etat = if ignore {
            EtatDcs::Bloque(Categorie::SequenceMalformee, Gravite::Info)
        } else {
            match (prive, inter, action) {
                (None, [b'$'], 'q') => EtatDcs::Bloque(Categorie::Decrqss, Gravite::Alerte),
                (None, [b'+'], 'q') => EtatDcs::Bloque(Categorie::Xtgettcap, Gravite::Alerte),
                (None, [], 'q') if self.politique.sixel => {
                    let p: Vec<Vec<u16>> = params.iter().map(<[u16]>::to_vec).collect();
                    self.sortie.extend_from_slice(b"\x1bP");
                    csi::ecrire_params(&mut self.sortie, &p);
                    self.sortie.push(b'q');
                    EtatDcs::Sixel { emis: 0 }
                }
                (None, [], 'q') => EtatDcs::Bloque(Categorie::Sixel, Gravite::Info),
                // DECUDK (redéfinition des touches) et passthrough tmux.
                (_, _, '|') | (None, [], 't') => {
                    EtatDcs::Bloque(Categorie::DcsNonAutorisee, Gravite::Alerte)
                }
                _ => EtatDcs::Bloque(Categorie::DcsNonAutorisee, Gravite::Info),
            }
        };
        self.dcs = Some(etat);
    }

    fn put(&mut self, b: u8) {
        let max = self.politique.taille_max_sixel;
        if let Some(EtatDcs::Sixel { emis }) = &mut self.dcs {
            if *emis >= max {
                // Trop volumineux : on clôt l'image et on bloque la suite.
                self.sortie.extend_from_slice(ST);
                self.dcs = Some(EtatDcs::Bloque(Categorie::Sixel, Gravite::Info));
            } else if (0x20..=0x7E).contains(&b) {
                *emis += 1;
                self.sortie.push(b);
            }
        }
    }

    fn unhook(&mut self) {
        match self.dcs.take() {
            Some(EtatDcs::Sixel { .. }) => self.sortie.extend_from_slice(ST),
            Some(EtatDcs::Bloque(c, g)) => self.bloquer(c, g),
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trompeur() {
        assert!(lien_trompeur("https://banque.fr", "https://evil.example/x"));
        assert!(lien_trompeur("www.banque.fr", "https://evil.example"));
        assert!(!lien_trompeur("https://banque.fr/a", "https://BANQUE.fr/b"));
        assert!(!lien_trompeur("cliquez ici", "https://evil.example"));
        assert!(lien_trompeur("https://a.fr", "mailto:x@y"));
        assert!(!lien_trompeur("https://a.fr", "https://user@a.fr:443/"));
    }
}
