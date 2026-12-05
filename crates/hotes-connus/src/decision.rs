//! Décision de confiance pour une clé ou un certificat présenté par un hôte.

use crate::cle::{Certificat, ClePublique, TypeCertificat};
use crate::fichier::HotesConnus;
use crate::hote::{Hote, motif_correspond};
use crate::ligne::Marqueur;

/// Décision de confiance. Seules [`Decision::Connue`] et
/// [`Decision::SigneeParAutorite`] autorisent la connexion sans demander à
/// l'utilisateur ; encore faut-il, pour la seconde, que le moteur SSH vérifie
/// la signature du certificat (voir la variante).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// La clé (ou la clé certifiée par le certificat présenté) figure pour
    /// cet hôte.
    Connue,
    /// Aucune entrée pour cet hôte. Si `autorites_attendues` n'est pas vide,
    /// des autorités de certification sont déclarées pour cet hôte mais le
    /// serveur n'a pas présenté de certificat qu'elles ont émis : situation
    /// suspecte (repli vers une clé nue), à signaler fortement.
    Inconnue {
        /// Autorités `@cert-authority` qui couvrent cet hôte.
        autorites_attendues: Vec<ClePublique>,
    },
    /// L'hôte est connu avec d'autres clés : possible attaque de l'homme du
    /// milieu, ou clé renouvelée.
    ///
    /// Plus strict qu'OpenSSH : une clé d'un **autre type** que celles
    /// connues compte aussi comme changée (OpenSSH la traiterait comme
    /// nouvelle). `attendues` permet à l'interface de distinguer les cas.
    Changee {
        /// Clés connues pour cet hôte (sans doublon).
        attendues: Vec<ClePublique>,
    },
    /// La clé, la clé certifiée ou l'autorité du certificat figure dans une
    /// ligne `@revoked`. L'emporte sur tout le reste.
    Revoquee,
    /// Certificat d'hôte émis (selon ses propres dires) par une autorité
    /// `@cert-authority` déclarée pour cet hôte, de type hôte, avec un
    /// principal correspondant, dans sa période de validité et sans option
    /// critique.
    ///
    /// **La signature du certificat par l'autorité n'est PAS vérifiée par
    /// cette crate.** Le moteur SSH doit la vérifier
    /// ([`ClePublique::donnees_signees_certificat`],
    /// [`Certificat::signature`]) avant de faire confiance ; sinon n'importe
    /// qui peut fabriquer ce certificat.
    SigneeParAutorite {
        /// Autorité déclarée par le certificat.
        autorite: ClePublique,
    },
    /// Certificat émis par une autorité connue pour cet hôte, mais invalide :
    /// la connexion doit être refusée (comme OpenSSH), sans repli sur la clé
    /// nue.
    CertificatRefuse {
        /// Autorité déclarée par le certificat.
        autorite: ClePublique,
        /// Raison du refus.
        raison: RaisonRefus,
    },
}

/// Raison du refus d'un certificat émis par une autorité connue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RaisonRefus {
    /// Ce n'est pas un certificat d'hôte.
    PasUnCertificatHote,
    /// Aucun principal : refusé (plus strict qu'OpenSSH, qui l'accepterait
    /// pour tout hôte).
    SansPrincipal,
    /// Aucun principal ne correspond au nom de l'hôte.
    PrincipalNonCorrespondant,
    /// Pas encore valide.
    PasEncoreValide,
    /// Expiré.
    Expire,
    /// Option critique présente (aucune n'est définie pour un hôte).
    OptionCritique,
}

fn verifier_certificat(c: &Certificat, hote: &Hote, maintenant: u64) -> Result<(), RaisonRefus> {
    if c.type_certificat() != TypeCertificat::Hote {
        return Err(RaisonRefus::PasUnCertificatHote);
    }
    if maintenant < c.valide_apres() {
        return Err(RaisonRefus::PasEncoreValide);
    }
    if maintenant >= c.valide_avant() {
        return Err(RaisonRefus::Expire);
    }
    if !c.options_critiques().is_empty() {
        return Err(RaisonRefus::OptionCritique);
    }
    if c.principaux().is_empty() {
        return Err(RaisonRefus::SansPrincipal);
    }
    // Comme OpenSSH : principaux comparés au nom (sans port), motifs permis.
    if !c
        .principaux()
        .iter()
        .any(|p| motif_correspond(p, hote.nom().as_bytes()))
    {
        return Err(RaisonRefus::PrincipalNonCorrespondant);
    }
    Ok(())
}

fn sans_doublon(cles: impl Iterator<Item = ClePublique>) -> Vec<ClePublique> {
    let mut v: Vec<ClePublique> = Vec::new();
    for c in cles {
        if !v.contains(&c) {
            v.push(c);
        }
    }
    v
}

/// Décide sur l'ensemble de plusieurs fichiers (par exemple celui de
/// l'utilisateur puis le fichier global). `maintenant` : secondes depuis
/// l'époque Unix, pour la validité des certificats.
///
/// Ordre : révocation (toutes lignes `@revoked`, **quel que soit leur champ
/// de noms** : une clé révoquée l'est partout), puis autorités pour un
/// certificat, puis clés simples (un certificat d'autorité inconnue est
/// évalué comme sa clé nue, comme OpenSSH).
pub fn decider(
    fichiers: &[&HotesConnus],
    hote: &Hote,
    presentee: &ClePublique,
    maintenant: u64,
) -> Decision {
    let entrees = || fichiers.iter().flat_map(|f| f.entrees());
    let autorite_presentee = presentee.certificat().map(Certificat::autorite);

    for e in entrees().filter(|e| e.marqueur() == Some(Marqueur::Revoquee)) {
        let r = e.cle();
        let revoquee = if r.est_certificat() {
            r == presentee
        } else {
            r.meme_cle(presentee) || autorite_presentee.is_some_and(|a| a.meme_cle(r))
        };
        if revoquee {
            return Decision::Revoquee;
        }
    }

    let autorites = || {
        entrees()
            .filter(|e| {
                e.marqueur() == Some(Marqueur::AutoriteCertification) && e.noms().correspond(hote)
            })
            .map(|e| e.cle())
    };
    if let Some(c) = presentee.certificat()
        && autorites().any(|a| a.meme_cle(c.autorite()))
    {
        let autorite = c.autorite().clone();
        return match verifier_certificat(c, hote, maintenant) {
            Ok(()) => Decision::SigneeParAutorite { autorite },
            Err(raison) => Decision::CertificatRefuse { autorite, raison },
        };
    }

    let simples = || {
        entrees()
            .filter(|e| e.marqueur().is_none() && e.noms().correspond(hote))
            .map(|e| e.cle())
    };
    if simples().any(|k| k.meme_cle(presentee)) {
        return Decision::Connue;
    }
    let attendues = sans_doublon(simples().cloned());
    if !attendues.is_empty() {
        return Decision::Changee { attendues };
    }
    Decision::Inconnue {
        autorites_attendues: sans_doublon(autorites().cloned()),
    }
}
