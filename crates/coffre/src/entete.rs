//! En-tête du coffre et son format sérialisé versionné.
//!
//! L'en-tête ne contient **aucun secret en clair** : identifiants, sels,
//! paramètres Argon2id, politique, et la DEK chiffrée par la KEK.
//!
//! # Format v1 (entiers gros-boutistes)
//!
//! ```text
//! corps :
//!   magique          8   "MAYERCFR"
//!   version          u16 = 1
//!   id_coffre        16
//!   longueur groupe  u8 (1..=64), puis le nom UTF-8
//!   minimum          u8  (≥ 3) verrous indépendants exigés
//!   sel_kek          32
//!   nombre verrous   u8  (1..=16), puis pour chacun, en ordre canonique
//!                        strictement croissant de (type, id) :
//!     type           u8
//!     id             16
//!     a_support      u8 (0|1), puis support 32 si 1
//!     sel            32
//!     a_argon2       u8 (0|1), puis m_kio u32, t u32, p u32 si 1
//! enveloppe :
//!   nonce            12
//!   dek chiffrée     48  (32 + étiquette 16, AES-256-GCM-SIV)
//! ```
//!
//! Le corps entier est lié à la KEK (info HKDF) et sert de données associées
//! à l'enveloppe de la DEK : toute altération fait échouer l'ouverture.

use crate::erreur::ErreurFormat;
use crate::primitives::{TAILLE_CLE, TAILLE_ETIQUETTE, TAILLE_NONCE};
use crate::verrou::{
    self, DeclarationVerrou, IdSupport, IdVerrou, MAXIMUM_VERROUS, NomGroupe, Politique, TypeVerrou,
};

/// Signature de l'en-tête.
pub const MAGIQUE_ENTETE: [u8; 8] = *b"MAYERCFR";
/// Version courante du format d'en-tête.
pub const VERSION_ENTETE: u16 = 1;
/// Taille de la DEK enveloppée.
pub const TAILLE_DEK_ENVELOPPEE: usize = TAILLE_CLE + TAILLE_ETIQUETTE;

/// Identifiant public d'un coffre ou sous-coffre.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdCoffre(pub [u8; 16]);

/// Paramètres Argon2id d'un verrou « ce que tu sais ».
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParametresArgon2 {
    /// Mémoire, en kibioctets.
    pub m_kio: u32,
    /// Nombre de passes.
    pub t: u32,
    /// Degré de parallélisme (voies).
    pub p: u32,
}

impl ParametresArgon2 {
    /// Paramètres par défaut à la création : 256 Mio, 3 passes, 4 voies.
    pub const RECOMMANDES: Self = Self {
        m_kio: 256 * 1024,
        t: 3,
        p: 4,
    };

    /// Plancher de production : 64 Mio, 3 passes (2e recommandation RFC 9106).
    pub const PLANCHER_PRODUCTION: Self = Self {
        m_kio: 64 * 1024,
        t: 3,
        p: 1,
    };

    /// Bornes hautes (protection contre un en-tête qui ferait exploser la
    /// mémoire ou le temps) : 4 Gio, 64 passes, 64 voies.
    pub const MAXIMUM: Self = Self {
        m_kio: 4 * 1024 * 1024,
        t: 64,
        p: 64,
    };

    /// Plancher effectivement appliqué. Seuls les tests unitaires de la
    /// crate l'abaissent, pour rester rapides ; aucun code livré ne le peut.
    #[cfg(not(test))]
    pub(crate) const PLANCHER_ACTIF: Self = Self::PLANCHER_PRODUCTION;
    #[cfg(test)]
    pub(crate) const PLANCHER_ACTIF: Self = Self {
        m_kio: 8,
        t: 1,
        p: 1,
    };

    /// Vérifie `plancher ≤ self ≤ MAXIMUM` composante par composante.
    pub fn verifier(&self, plancher: &Self) -> bool {
        let dans = |v: u32, min: u32, max: u32| v >= min && v <= max;
        dans(self.m_kio, plancher.m_kio, Self::MAXIMUM.m_kio)
            && dans(self.t, plancher.t, Self::MAXIMUM.t)
            && dans(self.p, plancher.p, Self::MAXIMUM.p)
            // Contrainte propre à Argon2 : au moins 8 Kio par voie.
            && self.m_kio >= 8 * self.p
    }
}

/// Description publique d'un verrou dans l'en-tête.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DescripteurVerrou {
    /// Déclaration (identifiant, type, support).
    pub declaration: DeclarationVerrou,
    /// Sel public propre au verrou.
    pub sel: [u8; 32],
    /// Paramètres Argon2id, présents exactement pour les verrous étirés.
    pub argon2: Option<ParametresArgon2>,
}

/// En-tête d'un coffre (ou d'un sous-coffre).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnteteCoffre {
    pub(crate) id: IdCoffre,
    pub(crate) groupe: NomGroupe,
    pub(crate) politique: Politique,
    pub(crate) sel_kek: [u8; 32],
    /// Toujours en ordre canonique.
    pub(crate) verrous: Vec<DescripteurVerrou>,
    pub(crate) nonce_enveloppe: [u8; TAILLE_NONCE],
    pub(crate) dek_enveloppee: [u8; TAILLE_DEK_ENVELOPPEE],
}

impl EnteteCoffre {
    /// Identifiant du coffre.
    pub fn id(&self) -> IdCoffre {
        self.id
    }

    /// Groupe du (sous-)coffre.
    pub fn groupe(&self) -> &NomGroupe {
        &self.groupe
    }

    /// Politique du (sous-)coffre.
    pub fn politique(&self) -> Politique {
        self.politique
    }

    /// Verrous exigés, en ordre canonique. Tous sont requis à l'ouverture.
    pub fn verrous(&self) -> &[DescripteurVerrou] {
        &self.verrous
    }

    /// Corps sérialisé (tout sauf l'enveloppe) : lié à la KEK et
    /// authentifié par l'enveloppe.
    pub(crate) fn corps(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(128 + self.verrous.len() * 96);
        o.extend_from_slice(&MAGIQUE_ENTETE);
        o.extend_from_slice(&VERSION_ENTETE.to_be_bytes());
        o.extend_from_slice(&self.id.0);
        let groupe = self.groupe.as_str().as_bytes();
        // Longueur ≤ 64 garantie par `NomGroupe`.
        o.push(groupe.len() as u8);
        o.extend_from_slice(groupe);
        o.push(self.politique.minimum_independants());
        o.extend_from_slice(&self.sel_kek);
        // Nombre ≤ 16 garanti par la validation.
        o.push(self.verrous.len() as u8);
        for v in &self.verrous {
            let d = &v.declaration;
            o.push(d.type_verrou.code());
            o.extend_from_slice(&d.id.0);
            match d.support {
                Some(s) => {
                    o.push(1);
                    o.extend_from_slice(&s.0);
                }
                None => o.push(0),
            }
            o.extend_from_slice(&v.sel);
            match v.argon2 {
                Some(a) => {
                    o.push(1);
                    o.extend_from_slice(&a.m_kio.to_be_bytes());
                    o.extend_from_slice(&a.t.to_be_bytes());
                    o.extend_from_slice(&a.p.to_be_bytes());
                }
                None => o.push(0),
            }
        }
        o
    }

    /// Sérialise l'en-tête complet.
    pub fn vers_octets(&self) -> Vec<u8> {
        let mut o = self.corps();
        o.extend_from_slice(&self.nonce_enveloppe);
        o.extend_from_slice(&self.dek_enveloppee);
        o
    }

    /// Lit un en-tête. La lecture est stricte : ordre canonique, options
    /// cohérentes avec les types, plancher respecté, aucun octet superflu.
    /// Elle ne prouve pas l'authenticité : seule l'ouverture le fait.
    pub fn depuis_octets(octets: &[u8]) -> Result<Self, ErreurFormat> {
        let mut l = Lecteur(octets);
        if l.tableau::<8>()? != MAGIQUE_ENTETE {
            return Err(ErreurFormat::MagiqueInconnue);
        }
        let version = u16::from_be_bytes(l.tableau()?);
        if version != VERSION_ENTETE {
            return Err(ErreurFormat::VersionNonPriseEnCharge(version));
        }
        let id = IdCoffre(l.tableau()?);
        let n = usize::from(l.octet()?);
        let groupe = core::str::from_utf8(l.tranche(n)?)
            .map_err(|_| ErreurFormat::Politique(verrou::ErreurPolitique::NomGroupeInvalide))?;
        let groupe = NomGroupe::new(groupe).map_err(ErreurFormat::Politique)?;
        let politique = Politique::new(l.octet()?).map_err(ErreurFormat::Politique)?;
        let sel_kek = l.tableau()?;
        let nombre = usize::from(l.octet()?);
        if nombre == 0 || nombre > MAXIMUM_VERROUS {
            return Err(ErreurFormat::Politique(if nombre == 0 {
                verrou::ErreurPolitique::AucunVerrou
            } else {
                verrou::ErreurPolitique::TropDeVerrous {
                    nombre,
                    maximum: MAXIMUM_VERROUS,
                }
            }));
        }
        let mut verrous: Vec<DescripteurVerrou> = Vec::with_capacity(nombre);
        for _ in 0..nombre {
            let code = l.octet()?;
            let type_verrou =
                TypeVerrou::depuis_code(code).ok_or(ErreurFormat::TypeInconnu(code))?;
            let id = IdVerrou(l.tableau()?);
            let support = match l.octet()? {
                0 => None,
                1 => Some(IdSupport(l.tableau()?)),
                _ => return Err(ErreurFormat::OptionInvalide),
            };
            let sel = l.tableau()?;
            let argon2 = match l.octet()? {
                0 => None,
                1 => Some(ParametresArgon2 {
                    m_kio: u32::from_be_bytes(l.tableau()?),
                    t: u32::from_be_bytes(l.tableau()?),
                    p: u32::from_be_bytes(l.tableau()?),
                }),
                _ => return Err(ErreurFormat::OptionInvalide),
            };
            if argon2.is_some() != type_verrou.est_etire() {
                return Err(ErreurFormat::OptionInvalide);
            }
            if let Some(a) = argon2
                && !a.verifier(&ParametresArgon2::PLANCHER_ACTIF)
            {
                return Err(ErreurFormat::ParametresArgon2Invalides);
            }
            let declaration = DeclarationVerrou {
                id,
                type_verrou,
                support,
            };
            if let Some(prec) = verrous.last()
                && prec.declaration.cle_canonique() >= declaration.cle_canonique()
            {
                return Err(ErreurFormat::OrdreNonCanonique);
            }
            verrous.push(DescripteurVerrou {
                declaration,
                sel,
                argon2,
            });
        }
        let nonce_enveloppe = l.tableau()?;
        let dek_enveloppee = l.tableau()?;
        if !l.0.is_empty() {
            return Err(ErreurFormat::OctetsEnTrop);
        }
        let declarations: Vec<_> = verrous.iter().map(|v| v.declaration).collect();
        verrou::valider(&declarations, politique).map_err(ErreurFormat::Politique)?;
        Ok(Self {
            id,
            groupe,
            politique,
            sel_kek,
            verrous,
            nonce_enveloppe,
            dek_enveloppee,
        })
    }
}

/// Lecteur borné sur une tranche.
pub(crate) struct Lecteur<'a>(pub(crate) &'a [u8]);

impl<'a> Lecteur<'a> {
    pub(crate) fn tranche(&mut self, n: usize) -> Result<&'a [u8], ErreurFormat> {
        if self.0.len() < n {
            return Err(ErreurFormat::Tronque);
        }
        let (tete, reste) = self.0.split_at(n);
        self.0 = reste;
        Ok(tete)
    }

    pub(crate) fn tableau<const N: usize>(&mut self) -> Result<[u8; N], ErreurFormat> {
        let t = self.tranche(N)?;
        t.try_into().map_err(|_| ErreurFormat::Tronque)
    }

    pub(crate) fn octet(&mut self) -> Result<u8, ErreurFormat> {
        Ok(self.tableau::<1>()?[0])
    }
}
