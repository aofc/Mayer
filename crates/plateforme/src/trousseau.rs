//! Trousseau de l'appareil (verrou F1, « cet appareil »).
//!
//! Scelle un secret de 32 octets de façon qu'il ne puisse être descellé que
//! sur cet appareil et, si la politique l'exige, uniquement par une
//! application dont l'intégrité (signature) est vérifiée.
//!
//! | OS | Mécanisme prévu |
//! |---|---|
//! | macOS | Keychain + clé Secure Enclave, ACL liée à l'exigence de signature |
//! | Windows | CNG + fournisseur TPM (Platform Crypto Provider) + Windows Hello |
//! | Linux | Secret Service, sinon TPM2 (PolicyAuthorize), sinon systemd-creds |

use std::fmt;

use crate::{Erreur, Secret32};

/// Nom stable d'un secret scellé (par exemple `coffre-principal`).
///
/// Caractères permis : `a-z`, `0-9`, `.`, `_`, `-` ; 1 à 64 caractères.
/// Ces contraintes rendent le nom sûr comme attribut de Keychain, nom de clé
/// CNG ou nom de fichier d'identifiants systemd.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Etiquette(String);

impl Etiquette {
    /// Longueur maximale d'une étiquette.
    pub const LONGUEUR_MAX: usize = 64;

    /// Valide une étiquette.
    pub fn nouvelle(nom: &str) -> Result<Self, Erreur> {
        let valide = !nom.is_empty()
            && nom.len() <= Self::LONGUEUR_MAX
            && nom.bytes().all(|o| {
                o.is_ascii_lowercase() || o.is_ascii_digit() || matches!(o, b'.' | b'_' | b'-')
            });
        if valide {
            Ok(Etiquette(nom.to_owned()))
        } else {
            Err(Erreur::DonneesInvalides(
                "étiquette : 1 à 64 caractères parmi a-z 0-9 . _ -".into(),
            ))
        }
    }

    /// Nom sous forme de chaîne.
    pub fn comme_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Etiquette {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Etiquette({:?})", self.0)
    }
}

impl fmt::Display for Etiquette {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Conditions à réunir pour desceller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolitiqueScellement {
    /// Lier le scellé à l'intégrité de l'application (exigence de signature
    /// macOS, PolicyAuthorize TPM…). Vrai par défaut.
    pub lier_integrite_application: bool,
    /// Exiger une présence de l'utilisateur (Touch ID, Windows Hello) à
    /// chaque descellement. Faux par défaut.
    pub exiger_presence_utilisateur: bool,
}

impl Default for PolitiqueScellement {
    fn default() -> Self {
        PolitiqueScellement {
            lier_integrite_application: true,
            exiger_presence_utilisateur: false,
        }
    }
}

/// Matériel qui protège la clé de scellement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Materiel {
    /// Secure Enclave (macOS).
    SecureEnclave,
    /// TPM 2.0 (Windows, Linux).
    Tpm2,
    /// Stockage logiciel du système (Secret Service, systemd-creds sans TPM) :
    /// lié à la session ou à la machine, sans matériel dédié.
    Logiciel,
    /// Implémentation simulée (tests uniquement).
    Simule,
}

/// Ce que le trousseau de cet appareil sait garantir.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapacitesTrousseau {
    /// Matériel protégeant la clé.
    pub materiel: Materiel,
    /// La liaison à l'intégrité de l'application est-elle disponible ?
    pub liaison_integrite: bool,
    /// La présence de l'utilisateur peut-elle être exigée ?
    pub presence_utilisateur: bool,
}

/// Fournisseur ayant produit un [`Scelle`] (codé sur un octet, stable).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Fournisseur {
    /// Keychain + Secure Enclave (macOS).
    SecureEnclave,
    /// CNG + TPM (Windows).
    CngTpm,
    /// Secret Service (Linux).
    SecretService,
    /// TPM2 direct (Linux).
    Tpm2,
    /// systemd-creds (Linux).
    SystemdCreds,
    /// Implémentation simulée.
    Simule,
}

impl Fournisseur {
    fn code(self) -> u8 {
        match self {
            Fournisseur::SecureEnclave => 1,
            Fournisseur::CngTpm => 2,
            Fournisseur::SecretService => 3,
            Fournisseur::Tpm2 => 4,
            Fournisseur::SystemdCreds => 5,
            Fournisseur::Simule => 0xFF,
        }
    }

    fn depuis_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => Fournisseur::SecureEnclave,
            2 => Fournisseur::CngTpm,
            3 => Fournisseur::SecretService,
            4 => Fournisseur::Tpm2,
            5 => Fournisseur::SystemdCreds,
            0xFF => Fournisseur::Simule,
            _ => return None,
        })
    }
}

/// Secret scellé, opaque, persistable sans précaution particulière (il ne
/// révèle rien sans le trousseau de l'appareil d'origine).
#[derive(Clone, PartialEq, Eq)]
pub struct Scelle {
    fournisseur: Fournisseur,
    etiquette: Etiquette,
    donnees: Vec<u8>,
}

const MAGIE_SCELLE: &[u8; 4] = b"MYSC";
const VERSION_SCELLE: u8 = 1;
/// Taille maximale des données opaques d'un scellé.
const DONNEES_SCELLE_MAX: usize = 64 * 1024;

impl Scelle {
    /// Construit un scellé (réservé aux implémentations de [`Trousseau`]).
    pub fn nouveau(
        fournisseur: Fournisseur,
        etiquette: Etiquette,
        donnees: Vec<u8>,
    ) -> Result<Self, Erreur> {
        if donnees.len() > DONNEES_SCELLE_MAX {
            return Err(Erreur::DonneesInvalides("scellé trop volumineux".into()));
        }
        Ok(Scelle {
            fournisseur,
            etiquette,
            donnees,
        })
    }

    /// Fournisseur d'origine.
    pub fn fournisseur(&self) -> Fournisseur {
        self.fournisseur
    }

    /// Étiquette du secret.
    pub fn etiquette(&self) -> &Etiquette {
        &self.etiquette
    }

    /// Données opaques propres au fournisseur.
    pub fn donnees(&self) -> &[u8] {
        &self.donnees
    }

    /// Sérialise : `MYSC` ‖ version ‖ fournisseur ‖ len(étiquette) ‖
    /// étiquette ‖ len(données) (u32 gros-boutiste) ‖ données.
    pub fn en_octets(&self) -> Vec<u8> {
        let e = self.etiquette.comme_str().as_bytes();
        let mut v = Vec::with_capacity(11 + e.len() + self.donnees.len());
        v.extend_from_slice(MAGIE_SCELLE);
        v.push(VERSION_SCELLE);
        v.push(self.fournisseur.code());
        // Étiquette ≤ 64 et données ≤ 64 Kio : les conversions sont exactes.
        v.push(e.len() as u8);
        v.extend_from_slice(e);
        v.extend_from_slice(&(self.donnees.len() as u32).to_be_bytes());
        v.extend_from_slice(&self.donnees);
        v
    }

    /// Désérialise en validant strictement le format.
    pub fn depuis_octets(octets: &[u8]) -> Result<Self, Erreur> {
        let mut r = Lecteur(octets);
        if r.prendre(4)? != MAGIE_SCELLE || r.prendre(1)? != [VERSION_SCELLE] {
            return Err(Erreur::ScelleInvalide);
        }
        let fournisseur = Fournisseur::depuis_code(r.octet()?).ok_or(Erreur::ScelleInvalide)?;
        let n = usize::from(r.octet()?);
        let etiquette = std::str::from_utf8(r.prendre(n)?)
            .ok()
            .and_then(|s| Etiquette::nouvelle(s).ok())
            .ok_or(Erreur::ScelleInvalide)?;
        let mut l = [0u8; 4];
        l.copy_from_slice(r.prendre(4)?);
        let n = usize::try_from(u32::from_be_bytes(l)).map_err(|_| Erreur::ScelleInvalide)?;
        if n > DONNEES_SCELLE_MAX {
            return Err(Erreur::ScelleInvalide);
        }
        let donnees = r.prendre(n)?.to_vec();
        if !r.0.is_empty() {
            return Err(Erreur::ScelleInvalide);
        }
        Ok(Scelle {
            fournisseur,
            etiquette,
            donnees,
        })
    }
}

impl fmt::Debug for Scelle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scelle")
            .field("fournisseur", &self.fournisseur)
            .field("etiquette", &self.etiquette)
            .field("donnees", &format_args!("{} octets", self.donnees.len()))
            .finish()
    }
}

struct Lecteur<'a>(&'a [u8]);

impl<'a> Lecteur<'a> {
    fn prendre(&mut self, n: usize) -> Result<&'a [u8], Erreur> {
        if self.0.len() < n {
            return Err(Erreur::ScelleInvalide);
        }
        let (tete, reste) = self.0.split_at(n);
        self.0 = reste;
        Ok(tete)
    }

    fn octet(&mut self) -> Result<u8, Erreur> {
        Ok(self.prendre(1)?[0])
    }
}

/// Trousseau lié à l'appareil.
pub trait Trousseau: Send + Sync {
    /// Décrit les garanties disponibles sur cet appareil.
    fn capacites(&self) -> Result<CapacitesTrousseau, Erreur>;

    /// Scelle `secret` sous `etiquette`. Si la politique demande une
    /// garantie indisponible, l'implémentation doit échouer
    /// ([`Erreur::Indisponible`]) plutôt que l'ignorer.
    fn sceller(
        &self,
        etiquette: &Etiquette,
        secret: &Secret32,
        politique: &PolitiqueScellement,
    ) -> Result<Scelle, Erreur>;

    /// Descelle. Erreurs notables : [`Erreur::AutreAppareil`],
    /// [`Erreur::IntegriteApplication`], [`Erreur::Annule`],
    /// [`Erreur::ScelleInvalide`].
    fn desceller(&self, scelle: &Scelle) -> Result<Secret32, Erreur>;

    /// Détruit la ou les clés de l'appareil liées à `etiquette` : tous les
    /// scellés correspondants deviennent définitivement indéchiffrables.
    fn oublier(&self, etiquette: &Etiquette) -> Result<(), Erreur>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scelle() -> Scelle {
        Scelle::nouveau(
            Fournisseur::Tpm2,
            Etiquette::nouvelle("coffre-principal").unwrap(),
            vec![1, 2, 3, 4, 5],
        )
        .unwrap()
    }

    #[test]
    fn etiquettes() {
        assert!(Etiquette::nouvelle("coffre-1.v2_x").is_ok());
        assert!(Etiquette::nouvelle("").is_err());
        assert!(Etiquette::nouvelle("Majuscule").is_err());
        assert!(Etiquette::nouvelle("a/b").is_err());
        assert!(Etiquette::nouvelle(&"a".repeat(64)).is_ok());
        assert!(Etiquette::nouvelle(&"a".repeat(65)).is_err());
    }

    #[test]
    fn aller_retour_serialisation() {
        let s = scelle();
        let o = s.en_octets();
        assert_eq!(Scelle::depuis_octets(&o).unwrap(), s);
    }

    #[test]
    fn serialisation_stricte() {
        let o = scelle().en_octets();
        // Tronqué, rallongé, magie ou version altérée, fournisseur inconnu.
        for n in 0..o.len() {
            assert!(Scelle::depuis_octets(&o[..n]).is_err(), "tronqué à {n}");
        }
        let mut long = o.clone();
        long.push(0);
        assert!(Scelle::depuis_octets(&long).is_err());
        for (i, v) in [(0, b'X'), (4, 9), (5, 42)] {
            let mut m = o.clone();
            m[i] = v;
            assert!(matches!(
                Scelle::depuis_octets(&m),
                Err(Erreur::ScelleInvalide)
            ));
        }
    }

    #[test]
    fn debug_du_scelle_sans_donnees() {
        let d = format!("{:?}", scelle());
        assert!(d.contains("5 octets"));
        assert!(!d.contains("[1, 2"));
    }
}
