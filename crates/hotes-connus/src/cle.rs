//! Clés publiques et certificats OpenSSH au format fil SSH, analysés juste
//! assez pour l'empreinte et la comparaison. **Aucune signature n'est
//! vérifiée** : ni celle d'un certificat par son autorité, ni la validité
//! d'un point ECDSA sur sa courbe. C'est au moteur SSH de le faire.

use core::fmt;

use crate::base64;
use crate::empreinte::{Empreinte, art_visuel};
use crate::erreur::ErreurCle;
use crate::fil::{Lecteur, ecrire_chaine};

/// Taille maximale d'une clé ou d'un certificat au format fil (64 Kio).
pub const TAILLE_MAX_CLE: usize = 64 * 1024;

/// Bornes du module RSA acceptées, comme OpenSSH (`SSH_RSA_MINIMUM_MODULUS_SIZE`
/// et `SSHBUF_MAX_BIGNUM`).
const BITS_RSA_MIN: u32 = 1024;
const BITS_RSA_MAX: u32 = 16384;

/// Algorithme de clé publique.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithme {
    /// `ssh-ed25519`.
    Ed25519,
    /// `ecdsa-sha2-nistp256`.
    EcdsaNistp256,
    /// `ecdsa-sha2-nistp384`.
    EcdsaNistp384,
    /// `ecdsa-sha2-nistp521`.
    EcdsaNistp521,
    /// `ssh-rsa` (signatures `rsa-sha2-256` / `rsa-sha2-512`).
    Rsa,
    /// `sk-ssh-ed25519@openssh.com` (FIDO).
    SkEd25519,
    /// `sk-ecdsa-sha2-nistp256@openssh.com` (FIDO).
    SkEcdsaNistp256,
}

const TOUS: [Algorithme; 7] = [
    Algorithme::Ed25519,
    Algorithme::EcdsaNistp256,
    Algorithme::EcdsaNistp384,
    Algorithme::EcdsaNistp521,
    Algorithme::Rsa,
    Algorithme::SkEd25519,
    Algorithme::SkEcdsaNistp256,
];

impl Algorithme {
    /// Nom de la clé simple au format fil.
    pub fn nom(self) -> &'static str {
        match self {
            Self::Ed25519 => "ssh-ed25519",
            Self::EcdsaNistp256 => "ecdsa-sha2-nistp256",
            Self::EcdsaNistp384 => "ecdsa-sha2-nistp384",
            Self::EcdsaNistp521 => "ecdsa-sha2-nistp521",
            Self::Rsa => "ssh-rsa",
            Self::SkEd25519 => "sk-ssh-ed25519@openssh.com",
            Self::SkEcdsaNistp256 => "sk-ecdsa-sha2-nistp256@openssh.com",
        }
    }

    /// Nom du certificat correspondant (`…-cert-v01@openssh.com`).
    pub fn nom_certificat(self) -> &'static str {
        match self {
            Self::Ed25519 => "ssh-ed25519-cert-v01@openssh.com",
            Self::EcdsaNistp256 => "ecdsa-sha2-nistp256-cert-v01@openssh.com",
            Self::EcdsaNistp384 => "ecdsa-sha2-nistp384-cert-v01@openssh.com",
            Self::EcdsaNistp521 => "ecdsa-sha2-nistp521-cert-v01@openssh.com",
            Self::Rsa => "ssh-rsa-cert-v01@openssh.com",
            Self::SkEd25519 => "sk-ssh-ed25519-cert-v01@openssh.com",
            Self::SkEcdsaNistp256 => "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
        }
    }

    /// Nom court affiché par `ssh-keygen -l` (`ED25519`, `ECDSA-SK`…).
    pub fn nom_court(self) -> &'static str {
        match self {
            Self::Ed25519 => "ED25519",
            Self::EcdsaNistp256 | Self::EcdsaNistp384 | Self::EcdsaNistp521 => "ECDSA",
            Self::Rsa => "RSA",
            Self::SkEd25519 => "ED25519-SK",
            Self::SkEcdsaNistp256 => "ECDSA-SK",
        }
    }

    /// Reconnaît un nom de clé ou de certificat au format fil. Le booléen
    /// indique un certificat.
    fn depuis_nom(nom: &[u8]) -> Option<(Self, bool)> {
        TOUS.iter().find_map(|&a| {
            if nom == a.nom().as_bytes() {
                Some((a, false))
            } else if nom == a.nom_certificat().as_bytes() {
                Some((a, true))
            } else {
                None
            }
        })
    }

    /// Le nom écrit dans le deuxième champ d'une ligne known_hosts est-il
    /// compatible avec cette clé ? OpenSSH y accepte aussi les noms
    /// d'algorithme de signature RSA (`rsa-sha2-256`, `rsa-sha2-512`).
    pub(crate) fn accepte_nom_ligne(self, certificat: bool, nom: &[u8]) -> bool {
        let attendu = if certificat {
            self.nom_certificat()
        } else {
            self.nom()
        };
        if nom == attendu.as_bytes() {
            return true;
        }
        if self != Self::Rsa {
            return false;
        }
        let variantes: &[&str] = if certificat {
            &[
                "rsa-sha2-256-cert-v01@openssh.com",
                "rsa-sha2-512-cert-v01@openssh.com",
            ]
        } else {
            &["rsa-sha2-256", "rsa-sha2-512"]
        };
        variantes.iter().any(|v| nom == v.as_bytes())
    }

    fn courbe(self) -> Option<(&'static [u8], usize, u32)> {
        // (identifiant de courbe, taille d'une coordonnée, bits)
        match self {
            Self::EcdsaNistp256 | Self::SkEcdsaNistp256 => Some((b"nistp256", 32, 256)),
            Self::EcdsaNistp384 => Some((b"nistp384", 48, 384)),
            Self::EcdsaNistp521 => Some((b"nistp521", 66, 521)),
            _ => None,
        }
    }

    /// Lit les champs propres à la clé ; renvoie sa taille en bits.
    fn lire_champs(self, l: &mut Lecteur<'_>) -> Result<u32, ErreurCle> {
        if let Some((courbe, coord, bits)) = self.courbe() {
            if l.chaine()? != courbe {
                return Err(ErreurCle::CourbeIncoherente);
            }
            let point = l.chaine()?;
            if point.len() != 1 + 2 * coord || point[0] != 0x04 {
                return Err(ErreurCle::PointInvalide);
            }
            if self == Self::SkEcdsaNistp256 {
                l.chaine()?; // application FIDO
            }
            return Ok(bits);
        }
        match self {
            Self::Ed25519 | Self::SkEd25519 => {
                if l.chaine()?.len() != 32 {
                    return Err(ErreurCle::LongueurEd25519);
                }
                if self == Self::SkEd25519 {
                    l.chaine()?; // application FIDO
                }
                Ok(256)
            }
            Self::Rsa => {
                l.mpint_positif()?; // e
                let bits = l.mpint_positif()?; // n
                if !(BITS_RSA_MIN..=BITS_RSA_MAX).contains(&bits) {
                    return Err(ErreurCle::TailleRsa);
                }
                Ok(bits)
            }
            // Les courbes sont traitées plus haut.
            _ => Err(ErreurCle::TypeNonPrisEnCharge),
        }
    }
}

/// Type d'un certificat OpenSSH.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeCertificat {
    /// `SSH2_CERT_TYPE_USER` (1).
    Usager,
    /// `SSH2_CERT_TYPE_HOST` (2).
    Hote,
    /// Valeur inconnue.
    Inconnu(u32),
}

/// Contenu d'un certificat `*-cert-v01@openssh.com` (PROTOCOL.certkeys).
/// La signature est conservée mais **jamais vérifiée** ici.
#[derive(Clone, PartialEq, Eq)]
pub struct Certificat {
    numero_serie: u64,
    type_certificat: TypeCertificat,
    identifiant: Vec<u8>,
    principaux: Vec<Vec<u8>>,
    valide_apres: u64,
    valide_avant: u64,
    options_critiques: Vec<OptionCertificat>,
    extensions: Vec<OptionCertificat>,
    autorite: ClePublique,
    fin_donnees_signees: usize,
    signature: Vec<u8>,
}

impl Certificat {
    /// Numéro de série.
    pub fn numero_serie(&self) -> u64 {
        self.numero_serie
    }
    /// Type (usager ou hôte).
    pub fn type_certificat(&self) -> TypeCertificat {
        self.type_certificat
    }
    /// Identifiant (« key id »), octets bruts.
    pub fn identifiant(&self) -> &[u8] {
        &self.identifiant
    }
    /// Principaux (noms d'hôtes pour un certificat d'hôte), octets bruts.
    pub fn principaux(&self) -> &[Vec<u8>] {
        &self.principaux
    }
    /// Début de validité (secondes depuis l'époque Unix, inclus).
    pub fn valide_apres(&self) -> u64 {
        self.valide_apres
    }
    /// Fin de validité (secondes depuis l'époque Unix, exclue).
    pub fn valide_avant(&self) -> u64 {
        self.valide_avant
    }
    /// Options critiques (nom, données).
    pub fn options_critiques(&self) -> &[OptionCertificat] {
        &self.options_critiques
    }
    /// Extensions (nom, données).
    pub fn extensions(&self) -> &[OptionCertificat] {
        &self.extensions
    }
    /// Clé de l'autorité qui déclare avoir signé (jamais un certificat).
    pub fn autorite(&self) -> &ClePublique {
        &self.autorite
    }
    /// Signature brute (format fil), **non vérifiée**.
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
}

impl fmt::Debug for Certificat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Certificat")
            .field("numero_serie", &self.numero_serie)
            .field("type_certificat", &self.type_certificat)
            .field("identifiant", &String::from_utf8_lossy(&self.identifiant))
            .field(
                "principaux",
                &self
                    .principaux
                    .iter()
                    .map(|p| String::from_utf8_lossy(p))
                    .collect::<Vec<_>>(),
            )
            .field("valide_apres", &self.valide_apres)
            .field("valide_avant", &self.valide_avant)
            .field("autorite", &self.autorite)
            .finish_non_exhaustive()
    }
}

/// Clé publique SSH ou certificat. L'égalité porte sur le blob complet ;
/// [`ClePublique::meme_cle`] compare les clés simples (un certificat et la
/// clé qu'il certifie sont « la même clé »).
#[derive(Clone)]
pub struct ClePublique {
    blob: Vec<u8>,
    algorithme: Algorithme,
    bits: u32,
    /// Blob de la clé simple (égal à `blob` hors certificat).
    simple: Vec<u8>,
    certificat: Option<Box<Certificat>>,
}

// Le blob détermine tout le reste : égalité et hachage ne portent que sur lui.
impl PartialEq for ClePublique {
    fn eq(&self, autre: &Self) -> bool {
        self.blob == autre.blob
    }
}

impl Eq for ClePublique {}

impl core::hash::Hash for ClePublique {
    fn hash<H: core::hash::Hasher>(&self, h: &mut H) {
        self.blob.hash(h);
    }
}

impl ClePublique {
    /// Analyse un blob au format fil (tel que reçu dans l'échange de clés,
    /// ou décodé du base64 d'un fichier).
    pub fn depuis_blob(blob: &[u8]) -> Result<Self, ErreurCle> {
        Self::analyser(blob, true)
    }

    fn analyser(blob: &[u8], certificat_permis: bool) -> Result<Self, ErreurCle> {
        if blob.len() > TAILLE_MAX_CLE {
            return Err(ErreurCle::TropGrande);
        }
        let mut l = Lecteur::nouveau(blob);
        let (algorithme, est_cert) =
            Algorithme::depuis_nom(l.chaine()?).ok_or(ErreurCle::TypeNonPrisEnCharge)?;
        if !est_cert {
            let bits = algorithme.lire_champs(&mut l)?;
            l.exiger_fin()?;
            return Ok(Self {
                blob: blob.to_vec(),
                algorithme,
                bits,
                simple: blob.to_vec(),
                certificat: None,
            });
        }
        if !certificat_permis {
            // Vérifié avant toute récursion : pas d'imbrication possible.
            return Err(ErreurCle::AutoriteCertificat);
        }
        l.chaine()?; // nonce
        let debut = l.position();
        let bits = algorithme.lire_champs(&mut l)?;
        let mut simple = Vec::new();
        ecrire_chaine(&mut simple, algorithme.nom().as_bytes());
        simple.extend_from_slice(&blob[debut..l.position()]);
        let numero_serie = l.u64()?;
        let type_certificat = match l.u32()? {
            1 => TypeCertificat::Usager,
            2 => TypeCertificat::Hote,
            n => TypeCertificat::Inconnu(n),
        };
        let identifiant = l.chaine()?.to_vec();
        let principaux = liste_chaines(l.chaine()?)?;
        let valide_apres = l.u64()?;
        let valide_avant = l.u64()?;
        let options_critiques = liste_options(l.chaine()?)?;
        let extensions = liste_options(l.chaine()?)?;
        l.chaine()?; // réservé
        let autorite = Self::analyser(l.chaine()?, false)?;
        let fin_donnees_signees = l.position();
        let signature = l.chaine()?.to_vec();
        l.exiger_fin()?;
        Ok(Self {
            blob: blob.to_vec(),
            algorithme,
            bits,
            simple,
            certificat: Some(Box::new(Certificat {
                numero_serie,
                type_certificat,
                identifiant,
                principaux,
                valide_apres,
                valide_avant,
                options_critiques,
                extensions,
                autorite,
                fin_donnees_signees,
                signature,
            })),
        })
    }

    /// Analyse le texte d'un fichier `.pub` : `type base64 [commentaire]`.
    /// Le type écrit doit correspondre à la clé.
    pub fn depuis_texte_openssh(texte: &str) -> Result<Self, ErreurCle> {
        let mut champs = texte.split_ascii_whitespace();
        let nom = champs.next().ok_or(ErreurCle::Tronque)?;
        let code = champs.next().ok_or(ErreurCle::Tronque)?;
        if code.len() > TAILLE_MAX_CLE.div_ceil(3) * 4 {
            return Err(ErreurCle::TropGrande);
        }
        let blob = base64::decoder(code.as_bytes()).ok_or(ErreurCle::Base64Invalide)?;
        let cle = Self::depuis_blob(&blob)?;
        if !cle
            .algorithme
            .accepte_nom_ligne(cle.est_certificat(), nom.as_bytes())
        {
            return Err(ErreurCle::TypeIncoherent);
        }
        Ok(cle)
    }

    /// Blob au format fil, tel quel.
    pub fn blob(&self) -> &[u8] {
        &self.blob
    }

    /// Blob de la clé simple (sans certificat).
    pub fn blob_simple(&self) -> &[u8] {
        &self.simple
    }

    /// Clé simple : elle-même, ou la clé certifiée par un certificat.
    pub fn cle_simple(&self) -> ClePublique {
        Self {
            blob: self.simple.clone(),
            algorithme: self.algorithme,
            bits: self.bits,
            simple: self.simple.clone(),
            certificat: None,
        }
    }

    /// Algorithme.
    pub fn algorithme(&self) -> Algorithme {
        self.algorithme
    }

    /// Taille en bits, comme `ssh-keygen -l`.
    pub fn bits(&self) -> u32 {
        self.bits
    }

    /// Est-ce un certificat ?
    pub fn est_certificat(&self) -> bool {
        self.certificat.is_some()
    }

    /// Certificat, le cas échéant.
    pub fn certificat(&self) -> Option<&Certificat> {
        self.certificat.as_deref()
    }

    /// Octets couverts par la signature du certificat (tout sauf le dernier
    /// champ), pour que le moteur SSH la vérifie.
    pub fn donnees_signees_certificat(&self) -> Option<&[u8]> {
        self.certificat
            .as_ref()
            .map(|c| &self.blob[..c.fin_donnees_signees])
    }

    /// Nom au format fil (`ssh-ed25519`, `ssh-ed25519-cert-v01@openssh.com`…).
    pub fn nom_type(&self) -> &'static str {
        if self.est_certificat() {
            self.algorithme.nom_certificat()
        } else {
            self.algorithme.nom()
        }
    }

    /// Nom court de `ssh-keygen -l` (`ED25519`, `RSA-CERT`…).
    pub fn nom_court(&self) -> String {
        if self.est_certificat() {
            format!("{}-CERT", self.algorithme.nom_court())
        } else {
            self.algorithme.nom_court().to_owned()
        }
    }

    /// Même clé simple ? (un certificat et sa clé certifiée le sont).
    pub fn meme_cle(&self, autre: &ClePublique) -> bool {
        self.simple == autre.simple
    }

    /// Empreinte SHA-256 d'OpenSSH. Pour un certificat, c'est celle de la
    /// clé certifiée, comme `ssh-keygen -l`.
    pub fn empreinte(&self) -> Empreinte {
        Empreinte::de_blob(&self.simple)
    }

    /// Art visuel (« randomart ») de `ssh-keygen -lv`, sur l'empreinte SHA-256.
    pub fn art_visuel(&self) -> String {
        art_visuel(&self.nom_court(), self.bits, &self.empreinte())
    }

    /// `type base64`, comme dans un fichier `.pub` (sans commentaire).
    pub fn vers_texte_openssh(&self) -> String {
        format!("{} {}", self.nom_type(), base64::encoder(&self.blob, true))
    }
}

impl fmt::Debug for ClePublique {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClePublique")
            .field("type", &self.nom_type())
            .field("bits", &self.bits)
            .field("empreinte", &self.empreinte().to_string())
            .field("certificat", &self.certificat)
            .finish()
    }
}

/// Suite de `string` (principaux).
fn liste_chaines(donnees: &[u8]) -> Result<Vec<Vec<u8>>, ErreurCle> {
    let mut l = Lecteur::nouveau(donnees);
    let mut v = Vec::new();
    while !l.fini() {
        v.push(l.chaine()?.to_vec());
    }
    Ok(v)
}

/// Option critique ou extension d'un certificat : (nom, données).
pub type OptionCertificat = (Vec<u8>, Vec<u8>);

/// Suite de paires (`string` nom, `string` données).
fn liste_options(donnees: &[u8]) -> Result<Vec<OptionCertificat>, ErreurCle> {
    let mut l = Lecteur::nouveau(donnees);
    let mut v = Vec::new();
    while !l.fini() {
        let nom = l.chaine()?.to_vec();
        let valeur = l.chaine()?.to_vec();
        v.push((nom, valeur));
    }
    Ok(v)
}
