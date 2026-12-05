//! Rotation : ajout et retrait de verrous, renouvellement de la DEK.
//!
//! Tout reste au **format v1** : une rotation produit un nouvel en-tête
//! (même identifiant de coffre, même groupe, même politique ; nouveau
//! `sel_kek`, nouveau nonce d'enveloppe) et, si la DEK est renouvelée, les
//! entrées rechiffrées. Aucun octet du format ne change.
//!
//! # Conditions
//!
//! Chaque opération :
//!
//! 1. s'appelle sur un [`Coffre`] **ouvert** ;
//! 2. exige **de nouveau** une source pour chacun des verrous actuels (y
//!    compris ceux qu'on retire), appariées exactement comme à l'ouverture.
//!    Leur matériau recalcule la KEK actuelle, qui doit désenvelopper la DEK
//!    du coffre ouvert (comparée en temps constant). C'est ce qui garantit
//!    que le matériau des verrous conservés est juste : une phrase de passe
//!    mal retapée ferait sinon envelopper la DEK sous une KEK que personne
//!    ne pourrait reconstituer ;
//! 3. refuse tout ensemble de verrous résultant sous le plancher ou sous la
//!    [`Politique`](crate::Politique) du coffre (qui, elle, ne change pas) ;
//! 4. vérifie tout ce qui peut l'être **avant** de solliciter la moindre
//!    source (verrous à retirer présents, verrous ajoutés nouveaux et
//!    uniques, plancher, paramètres Argon2id, entrées déchiffrables et
//!    uniques), puis, une fois le résultat construit, le relit : en-tête
//!    resérialisé et relu strictement, DEK redésenveloppée sous la nouvelle
//!    KEK, chaque entrée rechiffrée redéchiffrée et comparée.
//!
//! Les verrous conservés gardent leur sel et leurs paramètres Argon2id : ils
//! reçoivent le même défi qu'à l'ouverture et ne sont sollicités qu'une fois.
//! Les verrous ajoutés reçoivent un sel neuf et sont sollicités en
//! [`Phase::Creation`] (à la source de faire confirmer une phrase de passe,
//! comme à la création).
//!
//! # Rien n'est écrit ici : ordre de persistance exigé de l'appelant
//!
//! La crate ne fait aucune entrée-sortie. Les opérations prennent `&self` :
//! le coffre d'origine reste ouvert et utilisable, rien n'est modifié tant
//! que l'appelant n'a pas persisté le résultat. Pour qu'aucun instant ne
//! laisse sur disque un coffre illisible :
//!
//! - **Même DEK** ([`Coffre::changer_verrous`], [`Coffre::ajouter_verrous`],
//!   [`Coffre::retirer_verrous`]) : seul l'en-tête change, les entrées sont
//!   intactes. L'ancien et le nouvel en-tête désenveloppent la même DEK ;
//!   remplacer l'en-tête par une écriture atomique (fichier temporaire dans
//!   le même dossier, `fsync`, renommage par-dessus l'ancien, `fsync` du
//!   dossier) suffit : après une coupure, on trouve l'un ou l'autre, et tous
//!   deux ouvrent le coffre.
//! - **Nouvelle DEK** ([`Coffre::renouveler_dek`],
//!   [`Coffre::changer_verrous_et_dek`]) : l'ancien en-tête ne lit pas les
//!   nouvelles entrées, ni le nouveau les anciennes. Il faut donc écrire la
//!   nouvelle génération **entière** (en-tête et toutes les entrées) à côté
//!   de l'ancienne, la rendre durable (`fsync`), puis basculer d'un seul
//!   geste atomique (renommage d'un dossier de génération ou d'un pointeur),
//!   et seulement ensuite effacer l'ancienne. Ne jamais réécrire une entrée
//!   en place avant la bascule.
//! - **Toutes les entrées** doivent être passées au renouvellement : une
//!   entrée oubliée resterait chiffrée sous l'ancienne DEK, illisible après
//!   la bascule. La crate ne peut pas le vérifier (elle ne connaît pas le
//!   stockage) ; elle refuse en revanche une entrée d'un autre coffre, une
//!   entrée altérée ou un identifiant en double.
//!
//! # Retrait et révocation
//!
//! Retirer un verrou sans renouveler la DEK ne le **révoque pas** : toute
//! copie de l'ancien en-tête (sauvegarde, instantané du disque) s'ouvre
//! encore avec les anciens verrous et livre la même DEK, donc les entrées.
//! Pour révoquer un verrou compromis, utiliser
//! [`Coffre::changer_verrous_et_dek`] (retrait et nouvelle DEK en une seule
//! génération) ; les anciennes générations ne protègent alors plus que les
//! anciennes entrées.

use std::collections::{BTreeMap, BTreeSet};

use super::{Coffre, apparier, desenvelopper, envelopper, kek, solliciter, tableau_aleatoire};
use crate::entete::{DescripteurVerrou, EnteteCoffre, ParametresArgon2, TAILLE_DEK_ENVELOPPEE};
use crate::entree::EntreeChiffree;
use crate::erreur::ErreurCoffre;
use crate::primitives::{self, Cle};
use crate::source::{Phase, SourceVerrou};
use crate::verrou::{self, IdVerrou};

/// Nouvelle génération complète produite par un renouvellement de DEK.
///
/// À persister d'un seul geste atomique (voir la documentation du module) ;
/// tant que ce n'est pas fait, le coffre d'origine reste la référence.
#[derive(Debug)]
pub struct Renouvellement {
    /// Coffre ouvert sous le nouvel en-tête et la nouvelle DEK.
    pub coffre: Coffre,
    /// Les entrées fournies, rechiffrées sous la nouvelle DEK, dans le même
    /// ordre.
    pub entrees: Vec<EntreeChiffree>,
}

impl Coffre {
    /// Ajoute des verrous ; la DEK est inchangée, réenveloppée sous un
    /// nouvel en-tête.
    ///
    /// `actuelles` : une source pour chacun des verrous actuels (preuve).
    /// `ajoutees` : les sources des nouveaux verrous, sollicitées en
    /// [`Phase::Creation`]. `argon2` ne sert qu'aux nouveaux verrous étirés
    /// (refusés sous [`ParametresArgon2::PLANCHER_PRODUCTION`]).
    pub fn ajouter_verrous(
        &self,
        actuelles: &mut [&mut dyn SourceVerrou],
        ajoutees: &mut [&mut dyn SourceVerrou],
        argon2: ParametresArgon2,
    ) -> Result<Coffre, ErreurCoffre> {
        self.changer_verrous(actuelles, &[], ajoutees, argon2)
    }

    /// Retire des verrous ; refusé si le reste tombe sous le plancher ou la
    /// politique. La DEK est inchangée : ce retrait **ne révoque pas** (voir
    /// [`Coffre::changer_verrous_et_dek`]).
    ///
    /// `actuelles` doit couvrir tous les verrous actuels, retirés compris.
    pub fn retirer_verrous(
        &self,
        actuelles: &mut [&mut dyn SourceVerrou],
        retires: &[IdVerrou],
    ) -> Result<Coffre, ErreurCoffre> {
        self.changer_verrous(actuelles, retires, &mut [], ParametresArgon2::RECOMMANDES)
    }

    /// Retire et ajoute des verrous en une seule opération (remplacement
    /// d'une clé FIDO2, changement de phrase de passe…) ; la DEK est
    /// inchangée, réenveloppée sous un nouvel en-tête. Avec deux listes
    /// vides, réenveloppe simplement la DEK (nouveaux `sel_kek` et nonce).
    pub fn changer_verrous(
        &self,
        actuelles: &mut [&mut dyn SourceVerrou],
        retires: &[IdVerrou],
        ajoutees: &mut [&mut dyn SourceVerrou],
        argon2: ParametresArgon2,
    ) -> Result<Coffre, ErreurCoffre> {
        self.pivoter(actuelles, retires, ajoutees, argon2, None)
            .map(|r| r.coffre)
    }

    /// Renouvelle la DEK et rechiffre `entrees`, qui doivent être **toutes**
    /// les entrées du coffre. Les verrous ne changent pas.
    pub fn renouveler_dek(
        &self,
        actuelles: &mut [&mut dyn SourceVerrou],
        entrees: &[EntreeChiffree],
    ) -> Result<Renouvellement, ErreurCoffre> {
        self.changer_verrous_et_dek(
            actuelles,
            &[],
            &mut [],
            ParametresArgon2::RECOMMANDES,
            entrees,
        )
    }

    /// Change les verrous **et** renouvelle la DEK en une seule génération :
    /// c'est la révocation d'un verrou compromis.
    pub fn changer_verrous_et_dek(
        &self,
        actuelles: &mut [&mut dyn SourceVerrou],
        retires: &[IdVerrou],
        ajoutees: &mut [&mut dyn SourceVerrou],
        argon2: ParametresArgon2,
        entrees: &[EntreeChiffree],
    ) -> Result<Renouvellement, ErreurCoffre> {
        self.pivoter(actuelles, retires, ajoutees, argon2, Some(entrees))
    }

    /// Mécanique commune. `entrees` : `None` garde la DEK, `Some` la
    /// renouvelle et rechiffre ces entrées.
    fn pivoter(
        &self,
        actuelles: &mut [&mut dyn SourceVerrou],
        retires: &[IdVerrou],
        ajoutees: &mut [&mut dyn SourceVerrou],
        argon2: ParametresArgon2,
        entrees: Option<&[EntreeChiffree]>,
    ) -> Result<Renouvellement, ErreurCoffre> {
        // 1. Plan complet, sans solliciter aucune source.
        let presents: BTreeSet<IdVerrou> = self
            .entete
            .verrous
            .iter()
            .map(|v| v.declaration.id)
            .collect();
        let retires: BTreeSet<IdVerrou> = retires.iter().copied().collect();
        if let Some(&id) = retires.difference(&presents).next() {
            return Err(ErreurCoffre::RetraitInconnu(id));
        }
        let declarations_ajoutees: Vec<_> = ajoutees.iter().map(|s| s.declaration()).collect();
        let mut ids_ajoutes = BTreeSet::new();
        for d in &declarations_ajoutees {
            if presents.contains(&d.id) {
                return Err(ErreurCoffre::VerrouDejaPresent(d.id));
            }
            if !ids_ajoutes.insert(d.id) {
                return Err(ErreurCoffre::SourceEnDouble(d.id));
            }
        }
        let conserves: Vec<DescripteurVerrou> = self
            .entete
            .verrous
            .iter()
            .filter(|v| !retires.contains(&v.declaration.id))
            .copied()
            .collect();
        let resultat: Vec<_> = conserves
            .iter()
            .map(|v| v.declaration)
            .chain(declarations_ajoutees.iter().copied())
            .collect();
        verrou::valider(&resultat, self.entete.politique)?;
        if declarations_ajoutees
            .iter()
            .any(|d| d.type_verrou.est_etire())
            && !argon2.verifier(&ParametresArgon2::PLANCHER_ACTIF)
        {
            return Err(ErreurCoffre::ParametresArgon2Invalides);
        }
        if let Some(entrees) = entrees {
            let mut ids = BTreeSet::new();
            for e in entrees {
                if !ids.insert(&e.id) {
                    return Err(ErreurCoffre::EntreeEnDouble(e.id.clone()));
                }
                // Coffre, étiquette : refusée ici plutôt qu'après les saisies.
                drop(self.dechiffrer_entree(e)?);
            }
        }
        let ordre_actuelles = apparier(&self.entete.verrous, actuelles)?;

        // 2. Preuve par les verrous actuels.
        let corps = self.entete.corps();
        let facteurs_actuels = solliciter(
            self.entete.id,
            &self.entete.verrous,
            actuelles,
            &ordre_actuelles,
            Phase::Ouverture,
        )?;
        let kek_actuelle = kek(&self.entete, &corps, facteurs_actuels.iter())?;
        let dek_prouvee = desenvelopper(&kek_actuelle, &self.entete, &corps)?;
        if !primitives::egal_temps_constant(dek_prouvee.as_slice(), self.dek.as_slice()) {
            return Err(ErreurCoffre::OuvertureRefusee);
        }
        drop(dek_prouvee);
        drop(kek_actuelle);

        // 3. Nouvel en-tête : verrous conservés tels quels, ajoutés avec un
        //    sel neuf ; nouveaux sel de KEK et nonce d'enveloppe.
        let mut descripteurs_ajoutes = Vec::with_capacity(declarations_ajoutees.len());
        for declaration in declarations_ajoutees {
            descripteurs_ajoutes.push(DescripteurVerrou {
                declaration,
                sel: tableau_aleatoire()?,
                argon2: declaration.type_verrou.est_etire().then_some(argon2),
            });
        }
        let mut verrous = conserves;
        verrous.extend_from_slice(&descripteurs_ajoutes);
        verrous.sort_by_key(|v| v.declaration.cle_canonique());
        let mut entete = EnteteCoffre {
            id: self.entete.id,
            groupe: self.entete.groupe.clone(),
            politique: self.entete.politique,
            sel_kek: tableau_aleatoire()?,
            verrous,
            nonce_enveloppe: tableau_aleatoire()?,
            dek_enveloppee: [0u8; TAILLE_DEK_ENVELOPPEE],
        };

        // 4. Facteurs des verrous ajoutés (création), puis KEK nouvelle.
        let ordre_ajoutees: Vec<usize> = (0..ajoutees.len()).collect();
        let facteurs_ajoutes = solliciter(
            entete.id,
            &descripteurs_ajoutes,
            ajoutees,
            &ordre_ajoutees,
            Phase::Creation,
        )?;
        let mut par_id: BTreeMap<IdVerrou, &Cle> = BTreeMap::new();
        for (v, f) in self.entete.verrous.iter().zip(&facteurs_actuels) {
            par_id.insert(v.declaration.id, f);
        }
        for (v, f) in descripteurs_ajoutes.iter().zip(&facteurs_ajoutes) {
            par_id.insert(v.declaration.id, f);
        }
        let mut facteurs = Vec::with_capacity(entete.verrous.len());
        for v in &entete.verrous {
            facteurs.push(
                *par_id
                    .get(&v.declaration.id)
                    .ok_or(ErreurCoffre::Chiffrement)?,
            );
        }
        let corps_nouveau = entete.corps();
        let kek_nouvelle = kek(&entete, &corps_nouveau, facteurs.into_iter())?;

        // 5. DEK : la même, ou une nouvelle.
        let dek: Cle = match entrees {
            None => self.dek.clone(),
            Some(_) => primitives::cle_aleatoire().map_err(|_| ErreurCoffre::AleaIndisponible)?,
        };
        entete.dek_enveloppee = envelopper(&kek_nouvelle, &entete, &corps_nouveau, &dek)?;

        // 6. Relecture : l'en-tête tel qu'il sera persisté se relit
        //    strictement, et sa KEK rend bien la DEK.
        let relu = EnteteCoffre::depuis_octets(&entete.vers_octets())?;
        if relu != entete {
            return Err(ErreurCoffre::Chiffrement);
        }
        let dek_relue = desenvelopper(&kek_nouvelle, &relu, &relu.corps())
            .map_err(|_| ErreurCoffre::Chiffrement)?;
        if !primitives::egal_temps_constant(dek_relue.as_slice(), dek.as_slice()) {
            return Err(ErreurCoffre::Chiffrement);
        }
        let coffre = Coffre { entete, dek };

        // 7. Entrées rechiffrées sous la nouvelle DEK, chacune relue.
        let mut rechiffrees = Vec::new();
        if let Some(entrees) = entrees {
            rechiffrees.reserve_exact(entrees.len());
            for e in entrees {
                let clair = self.dechiffrer_entree(e)?;
                let nouvelle = coffre.chiffrer_entree(&e.id, &clair)?;
                let relue = coffre
                    .dechiffrer_entree(&nouvelle)
                    .map_err(|_| ErreurCoffre::Chiffrement)?;
                if !primitives::egal_temps_constant(&relue, &clair) {
                    return Err(ErreurCoffre::Chiffrement);
                }
                rechiffrees.push(nouvelle);
            }
        }
        Ok(Renouvellement {
            coffre,
            entrees: rechiffrees,
        })
    }
}
