//! Tokens FIDO2 simulés : PIN avec compteur d'essais, toucher pilotable,
//! hmac-secret déterministe, compteur de signatures.

use std::collections::HashMap;
use std::sync::Mutex;

use zeroize::Zeroizing;

use super::{deriver, verrou};
use crate::{
    Algorithme, Application, DRAPEAU_PRESENCE, DRAPEAU_VERIFICATION, DemandeCreation, Erreur,
    IdToken, Identifiant, InfoToken, Secret32, SignatureSk, TokenFido2, Verification,
};

/// Réaction simulée à une demande de toucher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReponseToucher {
    /// L'utilisateur touche le token.
    #[default]
    Accepte,
    /// L'utilisateur refuse ou annule ([`Erreur::Annule`]).
    Refuse,
    /// Personne ne touche ([`Erreur::ToucherExpire`]).
    Expire,
}

/// Configuration d'un token simulé.
#[derive(Debug, Clone)]
pub struct ConfigJetonSimule {
    /// Nom affiché.
    pub nom: String,
    /// PIN configuré (en clair : simulation uniquement).
    pub pin: Option<String>,
    /// Nombre d'essais de PIN avant blocage.
    pub essais_pin: u8,
    /// hmac-secret pris en charge.
    pub hmac_secret: bool,
    /// Réaction au toucher.
    pub toucher: ReponseToucher,
}

impl Default for ConfigJetonSimule {
    fn default() -> Self {
        ConfigJetonSimule {
            nom: "Token simulé".into(),
            pin: None,
            essais_pin: 8,
            hmac_secret: true,
            toucher: ReponseToucher::Accepte,
        }
    }
}

struct IdentifiantSimule {
    application: Application,
    graine: Zeroizing<[u8; 32]>,
    hmac_secret: bool,
    verification_requise: bool,
}

struct JetonSimule {
    id: IdToken,
    nom: String,
    pin: Option<Zeroizing<String>>,
    essais_max: u8,
    essais: u8,
    hmac_secret: bool,
    toucher: ReponseToucher,
    branche: bool,
    compteur: u32,
    identifiants: HashMap<Vec<u8>, IdentifiantSimule>,
}

impl JetonSimule {
    /// Vérifie PIN puis toucher ; renvoie les drapeaux obtenus.
    fn verifier(
        &mut self,
        v: &Verification,
        pin_exige: bool,
        presence_exigee: bool,
    ) -> Result<u8, Erreur> {
        let mut drapeaux = 0;
        match (&self.pin, &v.pin) {
            (None, Some(_)) => return Err(Erreur::PinNonConfigure),
            (None, None) if pin_exige => return Err(Erreur::PinNonConfigure),
            (Some(_), None) if pin_exige => return Err(Erreur::PinRequis),
            (Some(attendu), Some(donne)) => {
                if self.essais == 0 {
                    return Err(Erreur::PinBloque);
                }
                if attendu.as_str() != donne.exposer() {
                    self.essais -= 1;
                    return Err(if self.essais == 0 {
                        Erreur::PinBloque
                    } else {
                        Erreur::PinIncorrect {
                            essais_restants: Some(self.essais),
                        }
                    });
                }
                self.essais = self.essais_max;
                drapeaux |= DRAPEAU_VERIFICATION;
            }
            _ => {}
        }
        if v.presence || presence_exigee {
            match self.toucher {
                ReponseToucher::Accepte => drapeaux |= DRAPEAU_PRESENCE,
                ReponseToucher::Refuse => return Err(Erreur::Annule),
                ReponseToucher::Expire => return Err(Erreur::ToucherExpire),
            }
        }
        Ok(drapeaux)
    }
}

/// Ensemble de tokens FIDO2 simulés, branchables et débranchables.
pub struct TokenFido2Simule {
    jetons: Mutex<Vec<JetonSimule>>,
}

impl TokenFido2Simule {
    /// Aucun token branché.
    pub fn nouveau() -> Self {
        TokenFido2Simule {
            jetons: Mutex::new(Vec::new()),
        }
    }

    /// Branche un nouveau token et renvoie son identifiant.
    pub fn brancher(&self, config: ConfigJetonSimule) -> IdToken {
        let mut jetons = verrou(&self.jetons);
        let id = IdToken(format!("simule-{}", jetons.len()));
        jetons.push(JetonSimule {
            id: id.clone(),
            nom: config.nom,
            pin: config.pin.map(Zeroizing::new),
            essais_max: config.essais_pin,
            essais: config.essais_pin,
            hmac_secret: config.hmac_secret,
            toucher: config.toucher,
            branche: true,
            compteur: 0,
            identifiants: HashMap::new(),
        });
        id
    }

    /// Débranche ou rebranche un token (ses identifiants sont conservés).
    pub fn definir_branche(&self, token: &IdToken, branche: bool) {
        if let Some(j) = verrou(&self.jetons).iter_mut().find(|j| j.id == *token) {
            j.branche = branche;
        }
    }

    /// Change la réaction au toucher.
    pub fn definir_toucher(&self, token: &IdToken, reponse: ReponseToucher) {
        if let Some(j) = verrou(&self.jetons).iter_mut().find(|j| j.id == *token) {
            j.toucher = reponse;
        }
    }

    /// Essais de PIN restants.
    pub fn essais_pin_restants(&self, token: &IdToken) -> Option<u8> {
        verrou(&self.jetons)
            .iter()
            .find(|j| j.id == *token)
            .map(|j| j.essais)
    }

    fn avec_jeton<R>(
        &self,
        token: &IdToken,
        f: impl FnOnce(&mut JetonSimule) -> Result<R, Erreur>,
    ) -> Result<R, Erreur> {
        let mut jetons = verrou(&self.jetons);
        let j = jetons
            .iter_mut()
            .find(|j| j.id == *token && j.branche)
            .ok_or(Erreur::TokenAbsent)?;
        f(j)
    }
}

impl Default for TokenFido2Simule {
    fn default() -> Self {
        Self::nouveau()
    }
}

impl std::fmt::Debug for TokenFido2Simule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenFido2Simule").finish_non_exhaustive()
    }
}

/// Recherche l'identifiant et contrôle l'application (comme un vrai token,
/// qui ne déchiffre l'identifiant que pour la bonne application).
fn trouver<'j>(
    j: &'j JetonSimule,
    identifiant: &Identifiant,
) -> Result<&'j IdentifiantSimule, Erreur> {
    j.identifiants
        .get(&identifiant.id)
        .filter(|c| c.application == identifiant.application)
        .ok_or(Erreur::IdentifiantInconnu)
}

impl TokenFido2 for TokenFido2Simule {
    fn lister(&self) -> Result<Vec<InfoToken>, Erreur> {
        Ok(verrou(&self.jetons)
            .iter()
            .filter(|j| j.branche)
            .map(|j| InfoToken {
                id: j.id.clone(),
                nom: j.nom.clone(),
                hmac_secret: j.hmac_secret,
                pin_configure: j.pin.is_some(),
                algorithmes: vec![Algorithme::Es256, Algorithme::Ed25519],
            })
            .collect())
    }

    fn creer_identifiant(
        &self,
        token: &IdToken,
        demande: &DemandeCreation,
        verification: &Verification,
    ) -> Result<Identifiant, Erreur> {
        self.avec_jeton(token, |j| {
            if demande.hmac_secret && !j.hmac_secret {
                return Err(Erreur::ExtensionNonPriseEnCharge("hmac-secret"));
            }
            // CTAP2 : PIN obligatoire à la création s'il est configuré, ou si
            // la vérification sera exigée ensuite.
            let pin_exige = j.pin.is_some() || demande.verification_requise;
            j.verifier(verification, pin_exige, true)?;
            j.compteur = j.compteur.wrapping_add(1);
            let id = deriver(&[
                b"id",
                j.id.0.as_bytes(),
                &j.compteur.to_be_bytes(),
                demande.application.comme_str().as_bytes(),
            ])
            .to_vec();
            let graine = Zeroizing::new(deriver(&[b"graine", &id]));
            let cle_publique = match demande.algorithme {
                Algorithme::Ed25519 => deriver(&[b"pub", &id]).to_vec(),
                Algorithme::Es256 => {
                    let mut p = vec![0x04];
                    p.extend_from_slice(&deriver(&[b"pub-x", &id]));
                    p.extend_from_slice(&deriver(&[b"pub-y", &id]));
                    p
                }
            };
            j.identifiants.insert(
                id.clone(),
                IdentifiantSimule {
                    application: demande.application.clone(),
                    graine,
                    hmac_secret: demande.hmac_secret,
                    verification_requise: demande.verification_requise,
                },
            );
            Ok(Identifiant {
                token: token.clone(),
                id,
                application: demande.application.clone(),
                algorithme: demande.algorithme,
                cle_publique,
                hmac_secret: demande.hmac_secret,
                verification_requise: demande.verification_requise,
            })
        })
    }

    fn hmac_secret(
        &self,
        identifiant: &Identifiant,
        sel: &[u8; 32],
        verification: &Verification,
    ) -> Result<Secret32, Erreur> {
        self.avec_jeton(&identifiant.token, |j| {
            let (graine, requise) = {
                let c = trouver(j, identifiant)?;
                if !c.hmac_secret {
                    return Err(Erreur::ExtensionNonPriseEnCharge("hmac-secret"));
                }
                (c.graine.clone(), c.verification_requise)
            };
            let drapeaux = j.verifier(verification, requise, false)?;
            // CTAP 2.1 : CredRandom distinct avec et sans vérification.
            let uv = [drapeaux & DRAPEAU_VERIFICATION];
            let mut sortie = deriver(&[b"hmac-secret", graine.as_slice(), sel, &uv]);
            Secret32::depuis_tranche_effacee(&mut sortie)
        })
    }

    fn signer_sk_ssh(
        &self,
        identifiant: &Identifiant,
        message: &[u8],
        verification: &Verification,
    ) -> Result<SignatureSk, Erreur> {
        if !identifiant.application.est_ssh() {
            return Err(Erreur::DonneesInvalides(
                "sk-ssh exige une application « ssh: »".into(),
            ));
        }
        self.avec_jeton(&identifiant.token, |j| {
            let (graine, requise) = {
                let c = trouver(j, identifiant)?;
                (c.graine.clone(), c.verification_requise)
            };
            let drapeaux = j.verifier(verification, requise, false)?;
            j.compteur = j.compteur.wrapping_add(1);
            let compteur = j.compteur;
            let ctx: [&[u8]; 5] = [
                b"sig",
                graine.as_slice(),
                message,
                &[drapeaux],
                &compteur.to_be_bytes(),
            ];
            let mut signature = deriver(&ctx).to_vec();
            signature.extend_from_slice(&deriver(&[b"sig-2", &signature]));
            Ok(SignatureSk {
                signature,
                drapeaux,
                compteur,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Pin;

    fn demande(hmac: bool) -> DemandeCreation {
        DemandeCreation {
            application: Application::ssh(),
            algorithme: Algorithme::Ed25519,
            hmac_secret: hmac,
            residente: false,
            verification_requise: false,
            utilisateur: "robin".into(),
        }
    }

    fn pin(p: &str) -> Pin {
        Pin::nouveau(p.into()).unwrap()
    }

    #[test]
    fn hmac_secret_deterministe_et_dependant_du_sel() {
        let f = TokenFido2Simule::nouveau();
        let t = f.brancher(ConfigJetonSimule::default());
        let id = f
            .creer_identifiant(&t, &demande(true), &Verification::toucher())
            .unwrap();
        let v = Verification::toucher();
        let a = f.hmac_secret(&id, &[1; 32], &v).unwrap();
        let b = f.hmac_secret(&id, &[1; 32], &v).unwrap();
        let c = f.hmac_secret(&id, &[2; 32], &v).unwrap();
        assert_eq!(a.exposer(), b.exposer());
        assert_ne!(a.exposer(), c.exposer());
        // Un autre identifiant donne un autre secret.
        let id2 = f
            .creer_identifiant(&t, &demande(true), &Verification::toucher())
            .unwrap();
        assert_ne!(id.id, id2.id);
        let d = f.hmac_secret(&id2, &[1; 32], &v).unwrap();
        assert_ne!(a.exposer(), d.exposer());
    }

    #[test]
    fn extension_absente() {
        let f = TokenFido2Simule::nouveau();
        let t = f.brancher(ConfigJetonSimule {
            hmac_secret: false,
            ..Default::default()
        });
        let r = f.creer_identifiant(&t, &demande(true), &Verification::toucher());
        assert!(matches!(r, Err(Erreur::ExtensionNonPriseEnCharge(_))));
        let id = f
            .creer_identifiant(&t, &demande(false), &Verification::toucher())
            .unwrap();
        let r = f.hmac_secret(&id, &[0; 32], &Verification::toucher());
        assert!(matches!(r, Err(Erreur::ExtensionNonPriseEnCharge(_))));
    }

    #[test]
    fn pin_requis_incorrect_puis_bloque() {
        let f = TokenFido2Simule::nouveau();
        let t = f.brancher(ConfigJetonSimule {
            pin: Some("123456".into()),
            essais_pin: 3,
            ..Default::default()
        });
        let r = f.creer_identifiant(&t, &demande(true), &Verification::toucher());
        assert!(matches!(r, Err(Erreur::PinRequis)));
        let id = f
            .creer_identifiant(
                &t,
                &demande(true),
                &Verification::pin_et_toucher(pin("123456")),
            )
            .unwrap();
        let faux = Verification::pin_et_toucher(pin("000000"));
        assert!(matches!(
            f.hmac_secret(&id, &[0; 32], &faux),
            Err(Erreur::PinIncorrect {
                essais_restants: Some(2)
            })
        ));
        // Un bon PIN remet le compteur à zéro.
        let bon = Verification::pin_et_toucher(pin("123456"));
        f.hmac_secret(&id, &[0; 32], &bon).unwrap();
        assert_eq!(f.essais_pin_restants(&t), Some(3));
        for restants in [2, 1] {
            assert!(matches!(
                f.hmac_secret(&id, &[0; 32], &faux),
                Err(Erreur::PinIncorrect { essais_restants: Some(n) }) if n == restants
            ));
        }
        assert!(matches!(
            f.hmac_secret(&id, &[0; 32], &faux),
            Err(Erreur::PinBloque)
        ));
        assert!(matches!(
            f.hmac_secret(&id, &[0; 32], &bon),
            Err(Erreur::PinBloque)
        ));
    }

    #[test]
    fn verification_requise_et_sortie_distincte_avec_uv() {
        let f = TokenFido2Simule::nouveau();
        let t = f.brancher(ConfigJetonSimule {
            pin: Some("1234".into()),
            ..Default::default()
        });
        let mut d = demande(true);
        let avec_pin = || Verification::pin_et_toucher(pin("1234"));
        let id_libre = f.creer_identifiant(&t, &d, &avec_pin()).unwrap();
        d.verification_requise = true;
        let id_strict = f.creer_identifiant(&t, &d, &avec_pin()).unwrap();
        let r = f.hmac_secret(&id_strict, &[0; 32], &Verification::toucher());
        assert!(matches!(r, Err(Erreur::PinRequis)));
        let sans = f
            .hmac_secret(&id_libre, &[0; 32], &Verification::toucher())
            .unwrap();
        let avec = f.hmac_secret(&id_libre, &[0; 32], &avec_pin()).unwrap();
        assert_ne!(sans.exposer(), avec.exposer());
    }

    #[test]
    fn pin_fourni_sans_pin_configure() {
        let f = TokenFido2Simule::nouveau();
        let t = f.brancher(ConfigJetonSimule::default());
        let r = f.creer_identifiant(
            &t,
            &demande(true),
            &Verification::pin_et_toucher(pin("1234")),
        );
        assert!(matches!(r, Err(Erreur::PinNonConfigure)));
    }

    #[test]
    fn toucher_refuse_ou_expire() {
        let f = TokenFido2Simule::nouveau();
        let t = f.brancher(ConfigJetonSimule::default());
        let id = f
            .creer_identifiant(&t, &demande(true), &Verification::toucher())
            .unwrap();
        f.definir_toucher(&t, ReponseToucher::Refuse);
        let r = f.signer_sk_ssh(&id, b"m", &Verification::toucher());
        assert!(matches!(r, Err(Erreur::Annule)));
        f.definir_toucher(&t, ReponseToucher::Expire);
        let r = f.signer_sk_ssh(&id, b"m", &Verification::toucher());
        assert!(matches!(r, Err(Erreur::ToucherExpire)));
        // Création : toucher toujours exigé, même si non demandé.
        let r = f.creer_identifiant(&t, &demande(true), &Verification::default());
        assert!(matches!(r, Err(Erreur::ToucherExpire)));
        // hmac-secret sans présence demandée : pas de toucher.
        assert!(
            f.hmac_secret(&id, &[0; 32], &Verification::default())
                .is_ok()
        );
    }

    #[test]
    fn signature_sk_ssh() {
        let f = TokenFido2Simule::nouveau();
        let t = f.brancher(ConfigJetonSimule::default());
        let id = f
            .creer_identifiant(&t, &demande(false), &Verification::toucher())
            .unwrap();
        let s1 = f
            .signer_sk_ssh(&id, b"m", &Verification::toucher())
            .unwrap();
        let s2 = f
            .signer_sk_ssh(&id, b"m", &Verification::toucher())
            .unwrap();
        assert_eq!(s1.drapeaux, DRAPEAU_PRESENCE);
        assert_eq!(s2.compteur, s1.compteur + 1);
        assert_eq!(s1.signature.len(), 64);
        assert_ne!(s1.signature, s2.signature);

        let mut web = demande(false);
        web.application = Application::nouvelle("exemple.fr").unwrap();
        let id_web = f
            .creer_identifiant(&t, &web, &Verification::toucher())
            .unwrap();
        let r = f.signer_sk_ssh(&id_web, b"m", &Verification::toucher());
        assert!(matches!(r, Err(Erreur::DonneesInvalides(_))));
    }

    #[test]
    fn token_absent_et_identifiant_inconnu() {
        let f = TokenFido2Simule::nouveau();
        let t = f.brancher(ConfigJetonSimule::default());
        let mut id = f
            .creer_identifiant(&t, &demande(true), &Verification::toucher())
            .unwrap();
        assert_eq!(f.lister().unwrap().len(), 1);
        f.definir_branche(&t, false);
        assert!(f.lister().unwrap().is_empty());
        let r = f.hmac_secret(&id, &[0; 32], &Verification::toucher());
        assert!(matches!(r, Err(Erreur::TokenAbsent)));
        f.definir_branche(&t, true);
        id.application = Application::nouvelle("ssh:autre").unwrap();
        let r = f.hmac_secret(&id, &[0; 32], &Verification::toucher());
        assert!(matches!(r, Err(Erreur::IdentifiantInconnu)));
    }
}
