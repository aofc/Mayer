//! Coffre ouvert : création, ouverture, chiffrement des entrées.
//!
//! # Dérivation
//!
//! Pour chaque verrou `i` (ordre canonique : code du type, puis identifiant) :
//!
//! ```text
//! m_i = matériau rendu par la source
//! x_i = Argon2id(m_i, sel_i, params_i)   si verrou « ce que tu sais »
//!     = m_i                              sinon (≥ 32 octets)
//! F_i = HKDF-SHA-512(sel = sel_i, ikm = x_i,
//!                    info = "mayer/coffre/v1/facteur\0" ‖ id_coffre ‖ type_i ‖ id_i)
//! KEK = HKDF-SHA-512(sel = sel_kek, ikm = F_1 ‖ … ‖ F_n,
//!                    info = "mayer/coffre/v1/kek\0" ‖ corps de l'en-tête)
//! ```
//!
//! Le corps de l'en-tête contient la version, l'identifiant du coffre, la
//! politique et la liste canonique des verrous (types, identifiants,
//! supports, sels, paramètres) : tout est lié à la KEK.
//!
//! La DEK (aléatoire, 256 bits, `RAND_priv_bytes`) est enveloppée par
//! AES-256-GCM-SIV sous la KEK, avec pour données associées
//! `"mayer/coffre/v1/enveloppe-dek\0" ‖ corps`. Les entrées sont chiffrées par
//! AES-256-GCM-SIV sous la DEK, nonce aléatoire de 96 bits ; GCM-SIV résiste à
//! une éventuelle répétition de nonce (seule l'égalité de deux messages
//! identiques serait alors révélée).
//!
//! # Pas de mode dégradé
//!
//! Il n'existe qu'un chemin d'ouverture : [`Coffre::ouvrir`], qui exige une
//! source pour **chaque** verrou de l'en-tête (et aucune autre) avant même de
//! solliciter la première. Il n'y a pas de KEK partielle, de seuil, ni de clé
//! de secours.

use core::fmt;
use std::collections::BTreeMap;

use zeroize::Zeroizing;

use crate::entete::{
    DescripteurVerrou, EnteteCoffre, IdCoffre, ParametresArgon2, TAILLE_DEK_ENVELOPPEE,
};
use crate::entree::{EntreeChiffree, IdEntree};
use crate::erreur::ErreurCoffre;
use crate::primitives::{self, Cle, TAILLE_CLE, TAILLE_NONCE};
use crate::source::{DefiVerrou, Phase, SourceVerrou, TAILLE_MAX_MATERIAU, TAILLE_MIN_MATERIAU};
use crate::verrou::{self, NomGroupe, Politique};

mod rotation;

pub use rotation::Renouvellement;

const DOMAINE_FACTEUR: &[u8] = b"mayer/coffre/v1/facteur\0";
const DOMAINE_KEK: &[u8] = b"mayer/coffre/v1/kek\0";
const DOMAINE_ENVELOPPE: &[u8] = b"mayer/coffre/v1/enveloppe-dek\0";
const DOMAINE_ENTREE: &[u8] = b"mayer/coffre/v1/entree\0";

/// Taille maximale du clair d'une entrée (16 Mio).
pub const TAILLE_MAX_ENTREE: usize = 16 * 1024 * 1024;

/// Coffre ouvert : en-tête et DEK en mémoire (effacée à la fermeture).
pub struct Coffre {
    entete: EnteteCoffre,
    dek: Cle,
}

impl fmt::Debug for Coffre {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Coffre")
            .field("id", &self.entete.id)
            .field("groupe", &self.entete.groupe)
            .field("dek", &"<masquée>")
            .finish()
    }
}

impl Coffre {
    /// Crée un coffre avec les paramètres Argon2id recommandés.
    ///
    /// Refuse (sans rien créer) si les verrous n'atteignent pas le plancher
    /// ou la politique. Les sources peuvent être passées dans n'importe quel
    /// ordre.
    pub fn creer(
        groupe: NomGroupe,
        politique: Politique,
        sources: &mut [&mut dyn SourceVerrou],
    ) -> Result<Self, ErreurCoffre> {
        Self::creer_avec_argon2(groupe, politique, ParametresArgon2::RECOMMANDES, sources)
    }

    /// Crée un coffre avec des paramètres Argon2id explicites (refusés sous
    /// [`ParametresArgon2::PLANCHER_PRODUCTION`]).
    pub fn creer_avec_argon2(
        groupe: NomGroupe,
        politique: Politique,
        argon2: ParametresArgon2,
        sources: &mut [&mut dyn SourceVerrou],
    ) -> Result<Self, ErreurCoffre> {
        let declarations: Vec<_> = sources.iter().map(|s| s.declaration()).collect();
        verrou::valider(&declarations, politique)?;
        if !argon2.verifier(&ParametresArgon2::PLANCHER_ACTIF) {
            return Err(ErreurCoffre::ParametresArgon2Invalides);
        }

        let mut verrous = Vec::with_capacity(declarations.len());
        for declaration in declarations {
            verrous.push(DescripteurVerrou {
                declaration,
                sel: tableau_aleatoire()?,
                argon2: declaration.type_verrou.est_etire().then_some(argon2),
            });
        }
        verrous.sort_by_key(|v| v.declaration.cle_canonique());

        let mut entete = EnteteCoffre {
            id: IdCoffre(tableau_aleatoire()?),
            groupe,
            politique,
            sel_kek: tableau_aleatoire()?,
            verrous,
            nonce_enveloppe: tableau_aleatoire()?,
            dek_enveloppee: [0u8; TAILLE_DEK_ENVELOPPEE],
        };
        let corps = entete.corps();
        let kek = deriver_kek(&entete, &corps, sources, Phase::Creation)?;
        let dek = primitives::cle_aleatoire().map_err(|_| ErreurCoffre::AleaIndisponible)?;
        entete.dek_enveloppee = envelopper(&kek, &entete, &corps, &dek)?;
        Ok(Self { entete, dek })
    }

    /// Ouvre un coffre. Exige une source pour chaque verrou de l'en-tête,
    /// dans n'importe quel ordre, et aucune source superflue.
    pub fn ouvrir(
        entete: EnteteCoffre,
        sources: &mut [&mut dyn SourceVerrou],
    ) -> Result<Self, ErreurCoffre> {
        let corps = entete.corps();
        let kek = deriver_kek(&entete, &corps, sources, Phase::Ouverture)?;
        let dek = desenvelopper(&kek, &entete, &corps)?;
        Ok(Self { entete, dek })
    }

    /// En-tête du coffre (à persister ; ne contient aucun secret en clair).
    pub fn entete(&self) -> &EnteteCoffre {
        &self.entete
    }

    /// Chiffre une entrée sous la DEK.
    pub fn chiffrer_entree(
        &self,
        id: &IdEntree,
        clair: &[u8],
    ) -> Result<EntreeChiffree, ErreurCoffre> {
        if clair.len() > TAILLE_MAX_ENTREE {
            return Err(ErreurCoffre::Chiffrement);
        }
        let nonce: [u8; TAILLE_NONCE] = tableau_aleatoire()?;
        let prefixe = EntreeChiffree::prefixe(self.entete.id, id);
        let chiffre =
            primitives::aead_chiffrer(&self.dek, &nonce, &concat(DOMAINE_ENTREE, &prefixe), clair)
                .map_err(|_| ErreurCoffre::Chiffrement)?;
        Ok(EntreeChiffree {
            id_coffre: self.entete.id,
            id: id.clone(),
            nonce,
            chiffre,
        })
    }

    /// Déchiffre une entrée ; le clair est rendu dans un tampon effaçable.
    pub fn dechiffrer_entree(
        &self,
        entree: &EntreeChiffree,
    ) -> Result<Zeroizing<Vec<u8>>, ErreurCoffre> {
        if entree.id_coffre != self.entete.id {
            return Err(ErreurCoffre::MauvaisCoffre);
        }
        let prefixe = EntreeChiffree::prefixe(entree.id_coffre, &entree.id);
        primitives::aead_dechiffrer(
            &self.dek,
            &entree.nonce,
            &concat(DOMAINE_ENTREE, &prefixe),
            &entree.chiffre,
        )
        .map_err(|_| ErreurCoffre::EntreeRefusee)
    }

    /// DEK brute, uniquement pour vérifier dans les tests qu'elle ne fuit pas.
    #[cfg(test)]
    pub(crate) fn dek_pour_tests(&self) -> &[u8] {
        self.dek.as_slice()
    }

    /// Ferme le coffre et efface la DEK immédiatement (équivaut à `drop`,
    /// mais rend l'intention explicite au point d'appel).
    pub fn fermer(self) {
        drop(self);
    }
}

/// Dérive la KEK : vérifie d'abord que l'ensemble des sources correspond
/// exactement aux verrous de l'en-tête, puis sollicite chaque source.
fn deriver_kek(
    entete: &EnteteCoffre,
    corps: &[u8],
    sources: &mut [&mut dyn SourceVerrou],
    phase: Phase,
) -> Result<Cle, ErreurCoffre> {
    // 1. Appariement complet avant toute sollicitation.
    let ordre = apparier(&entete.verrous, sources)?;
    // 2. Facteurs, en ordre canonique.
    let facteurs = solliciter(entete.id, &entete.verrous, sources, &ordre, phase)?;
    // 3. KEK.
    kek(entete, corps, facteurs.iter())
}

/// Vérifie que `sources` correspond exactement à `verrous` (une source par
/// verrou, aucune en double ni en trop, déclarations identiques), sans
/// solliciter aucune source. Rend, pour chaque verrou dans l'ordre de
/// `verrous`, l'indice de sa source.
fn apparier(
    verrous: &[DescripteurVerrou],
    sources: &[&mut dyn SourceVerrou],
) -> Result<Vec<usize>, ErreurCoffre> {
    let mut par_id = BTreeMap::new();
    for (indice, s) in sources.iter().enumerate() {
        let d = s.declaration();
        if par_id.insert(d.id, (indice, d)).is_some() {
            return Err(ErreurCoffre::SourceEnDouble(d.id));
        }
    }
    let mut ordre = Vec::with_capacity(verrous.len());
    for v in verrous {
        let attendu = v.declaration;
        let (indice, d) = par_id
            .remove(&attendu.id)
            .ok_or(ErreurCoffre::VerrouManquant(attendu.id))?;
        if d != attendu {
            return Err(ErreurCoffre::VerrouIncoherent(attendu.id));
        }
        ordre.push(indice);
    }
    if let Some((&id, _)) = par_id.iter().next() {
        return Err(ErreurCoffre::VerrouInattendu(id));
    }
    Ok(ordre)
}

/// Sollicite la source de chaque verrou (appariés par [`apparier`]) et rend
/// les facteurs normalisés, dans l'ordre de `verrous`.
fn solliciter(
    id_coffre: IdCoffre,
    verrous: &[DescripteurVerrou],
    sources: &mut [&mut dyn SourceVerrou],
    ordre: &[usize],
    phase: Phase,
) -> Result<Vec<Cle>, ErreurCoffre> {
    let mut facteurs = Vec::with_capacity(verrous.len());
    for (v, &indice) in verrous.iter().zip(ordre) {
        let d = v.declaration;
        let defi = DefiVerrou {
            id: d.id,
            type_verrou: d.type_verrou,
            sel: &v.sel,
            phase,
        };
        let materiau = sources[indice]
            .materiau(&defi)
            .map_err(|erreur| ErreurCoffre::Source { id: d.id, erreur })?;
        facteurs.push(facteur(id_coffre, v, materiau.octets())?);
    }
    Ok(facteurs)
}

/// KEK à partir des facteurs, fournis dans l'ordre canonique des verrous de
/// l'en-tête.
fn kek<'a>(
    entete: &EnteteCoffre,
    corps: &[u8],
    facteurs: impl Iterator<Item = &'a Cle>,
) -> Result<Cle, ErreurCoffre> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(entete.verrous.len() * TAILLE_CLE));
    for f in facteurs {
        ikm.extend_from_slice(f.as_slice());
    }
    primitives::hkdf_sha512(&entete.sel_kek, &ikm, &concat(DOMAINE_KEK, corps))
        .map_err(|_| ErreurCoffre::Chiffrement)
}

/// Enveloppe la DEK sous la KEK (données associées : domaine ‖ corps).
fn envelopper(
    kek: &Cle,
    entete: &EnteteCoffre,
    corps: &[u8],
    dek: &Cle,
) -> Result<[u8; TAILLE_DEK_ENVELOPPEE], ErreurCoffre> {
    let enveloppe = primitives::aead_chiffrer(
        kek,
        &entete.nonce_enveloppe,
        &concat(DOMAINE_ENVELOPPE, corps),
        dek.as_slice(),
    )
    .map_err(|_| ErreurCoffre::Chiffrement)?;
    enveloppe
        .as_slice()
        .try_into()
        .map_err(|_| ErreurCoffre::Chiffrement)
}

/// Désenveloppe la DEK ; tout échec est rendu indistinctement.
fn desenvelopper(kek: &Cle, entete: &EnteteCoffre, corps: &[u8]) -> Result<Cle, ErreurCoffre> {
    let dek = primitives::aead_dechiffrer(
        kek,
        &entete.nonce_enveloppe,
        &concat(DOMAINE_ENVELOPPE, corps),
        &entete.dek_enveloppee,
    )
    .map_err(|_| ErreurCoffre::OuvertureRefusee)?;
    Ok(Zeroizing::new(
        dek.as_slice()
            .try_into()
            .map_err(|_| ErreurCoffre::OuvertureRefusee)?,
    ))
}

/// Normalise le matériau d'un verrou en un facteur de 256 bits.
fn facteur(
    id_coffre: IdCoffre,
    v: &DescripteurVerrou,
    materiau: &[u8],
) -> Result<Cle, ErreurCoffre> {
    let d = v.declaration;
    let etire;
    let ikm: &[u8] = match v.argon2 {
        Some(a) => {
            if materiau.is_empty() || materiau.len() > TAILLE_MAX_MATERIAU {
                return Err(ErreurCoffre::MateriauInvalide(d.id));
            }
            etire = primitives::argon2id(materiau, &v.sel, a.m_kio, a.t, a.p)
                .map_err(|_| ErreurCoffre::ParametresArgon2Invalides)?;
            etire.as_slice()
        }
        None => {
            if materiau.len() < TAILLE_MIN_MATERIAU || materiau.len() > TAILLE_MAX_MATERIAU {
                return Err(ErreurCoffre::MateriauInvalide(d.id));
            }
            materiau
        }
    };
    let mut info = Vec::with_capacity(DOMAINE_FACTEUR.len() + 33);
    info.extend_from_slice(DOMAINE_FACTEUR);
    info.extend_from_slice(&id_coffre.0);
    info.push(d.type_verrou.code());
    info.extend_from_slice(&d.id.0);
    primitives::hkdf_sha512(&v.sel, ikm, &info).map_err(|_| ErreurCoffre::Chiffrement)
}

fn concat(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut o = Vec::with_capacity(a.len() + b.len());
    o.extend_from_slice(a);
    o.extend_from_slice(b);
    o
}

fn tableau_aleatoire<const N: usize>() -> Result<[u8; N], ErreurCoffre> {
    let mut o = [0u8; N];
    primitives::alea_public(&mut o).map_err(|_| ErreurCoffre::AleaIndisponible)?;
    Ok(o)
}
