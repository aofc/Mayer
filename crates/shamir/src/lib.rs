//! Partage de secret de Shamir sur GF(2^8) pour le coffre de Mayer.
//!
//! Un secret de L octets est partagé en `nombre` parts dont `seuil`
//! quelconques suffisent à le reconstruire (2 ≤ seuil ≤ nombre ≤ 255).
//! Chaque octet du secret est le terme constant d'un polynôme aléatoire de
//! degré `seuil - 1` sur GF(2^8) ; la part d'index x porte p(x).
//!
//! - Multiplication dans GF(2^8) en temps constant, sans table indexée par
//!   une donnée secrète (module privé `gf256`).
//! - Coefficients tirés par OpenSSL `RAND_priv_bytes` (OpenSSL 3.5 LTS lié
//!   statiquement, comme `coffre`) ; identifiant public du partage par
//!   `RAND_bytes`.
//! - Secret, coefficients et parts dans des tampons effacés (`Zeroizing`).
//! - Parts au format versionné et strict ([`Part::vers_octets`],
//!   [`Part::depuis_octets`]).
//!
//! # Ce que Shamir ne garantit pas
//!
//! **Aucune intégrité.** Une part falsifiée (ou corrompue) donne, sans
//! erreur, un faux secret. Avec exactement `seuil` parts, rien ne permet de
//! le détecter. Avec des parts surnuméraires, [`reconstruire`] vérifie
//! qu'elles sont sur le même polynôme ([`ErreurShamir::PartsIncoherentes`]),
//! ce qui détecte une part corrompue isolée mais pas un adversaire qui
//! contrôle assez de parts. Le secret reconstruit doit donc toujours être
//! **vérifié par son usage** : dans `coffre`, il sert de facteur de la KEK,
//! et une KEK fausse échoue à l'ouverture (voir `NOTES.md`).

// Dépendance d'épinglage seulement (OpenSSL 3.5 LTS, voir Cargo.toml) :
// cette ligne la déclare utilisée.
use openssl_src as _;

mod erreur;
mod gf256;
mod part;

#[cfg(test)]
mod tests;

use openssl::rand::{rand_bytes, rand_priv_bytes};

pub use erreur::{ErreurFormat, ErreurShamir};
pub use part::{
    IdPartage, MAGIQUE_PART, Part, TAILLE_ENTETE_PART, TAILLE_MAX_SECRET, VERSION_PART,
};
pub use zeroize::Zeroizing;

/// Partage `secret` en `nombre` parts, dont `seuil` quelconques suffisent à
/// le reconstruire.
///
/// Exige 2 ≤ `seuil` ≤ `nombre` ≤ 255 et 1 ≤ `secret.len()` ≤
/// [`TAILLE_MAX_SECRET`]. Les parts reçoivent les index 1 à `nombre`.
pub fn partager(secret: &[u8], seuil: u8, nombre: u8) -> Result<Vec<Part>, ErreurShamir> {
    verifier_parametres(secret, seuil, nombre)?;
    let mut id = [0u8; 16];
    rand_bytes(&mut id).map_err(|_| ErreurShamir::AleaIndisponible)?;
    // (seuil - 1) coefficients aléatoires par octet du secret. Uniformes, zéro
    // compris : c'est ce qui donne le secret parfait (k - 1 parts sont
    // compatibles avec chaque secret possible, avec la même probabilité).
    let mut coefficients = Zeroizing::new(vec![0u8; secret.len() * usize::from(seuil - 1)]);
    rand_priv_bytes(&mut coefficients).map_err(|_| ErreurShamir::AleaIndisponible)?;
    partager_avec(secret, seuil, nombre, IdPartage(id), &coefficients)
}

/// Cœur déterministe de [`partager`] : les coefficients sont fournis
/// (`secret.len() × (seuil - 1)` octets, ceux de l'octet `b` du secret
/// rangés à `b × (seuil - 1)`, par degré croissant). Séparé pour les tests.
pub(crate) fn partager_avec(
    secret: &[u8],
    seuil: u8,
    nombre: u8,
    id: IdPartage,
    coefficients: &[u8],
) -> Result<Vec<Part>, ErreurShamir> {
    verifier_parametres(secret, seuil, nombre)?;
    let degre = usize::from(seuil - 1);
    if coefficients.len() != secret.len() * degre {
        return Err(ErreurShamir::ParametresInvalides { seuil, nombre });
    }
    let mut parts: Vec<Part> = (1..=nombre)
        .map(|index| Part {
            id_partage: id,
            seuil,
            index,
            donnees: Zeroizing::new(Vec::with_capacity(secret.len())),
        })
        .collect();
    // Polynôme de l'octet courant, réutilisé et effacé à la fin.
    let mut polynome = Zeroizing::new(vec![0u8; usize::from(seuil)]);
    for (b, &octet) in secret.iter().enumerate() {
        polynome[0] = octet;
        polynome[1..].copy_from_slice(&coefficients[b * degre..(b + 1) * degre]);
        for part in parts.iter_mut() {
            let y = gf256::evaluer(&polynome, part.index);
            part.donnees.push(y);
        }
    }
    Ok(parts)
}

fn verifier_parametres(secret: &[u8], seuil: u8, nombre: u8) -> Result<(), ErreurShamir> {
    if seuil < 2 || seuil > nombre {
        return Err(ErreurShamir::ParametresInvalides { seuil, nombre });
    }
    if secret.is_empty() {
        return Err(ErreurShamir::SecretVide);
    }
    if secret.len() > TAILLE_MAX_SECRET {
        return Err(ErreurShamir::SecretTropLong(secret.len()));
    }
    Ok(())
}

/// Reconstruit le secret à partir d'au moins `seuil` parts d'un même partage.
///
/// Refuse : aucune part, parts de partages différents, seuils ou longueurs
/// incohérents, index en double, parts insuffisantes. Le secret est
/// interpolé à partir des `seuil` premières parts fournies ; les parts
/// surnuméraires doivent se trouver sur le même polynôme, sinon
/// [`ErreurShamir::PartsIncoherentes`].
///
/// **Attention** : avec exactement `seuil` parts, une part fausse donne un
/// faux secret sans erreur. Le résultat doit être vérifié par son usage.
pub fn reconstruire<'a, I>(parts: I) -> Result<Zeroizing<Vec<u8>>, ErreurShamir>
where
    I: IntoIterator<Item = &'a Part>,
{
    let parts: Vec<&Part> = parts.into_iter().collect();
    let premiere = parts.first().ok_or(ErreurShamir::AucunePart)?;
    let (id, seuil, longueur) = (premiere.id_partage, premiere.seuil, premiere.longueur());
    let mut vus = [false; 256];
    for p in &parts {
        if p.id_partage != id {
            return Err(ErreurShamir::PartagesMelanges);
        }
        if p.seuil != seuil {
            return Err(ErreurShamir::SeuilsIncoherents);
        }
        if p.longueur() != longueur {
            return Err(ErreurShamir::LongueursIncoherentes);
        }
        let vu = &mut vus[usize::from(p.index)];
        if *vu {
            return Err(ErreurShamir::IndexEnDouble(p.index));
        }
        *vu = true;
    }
    let k = usize::from(seuil);
    if parts.len() < k {
        return Err(ErreurShamir::PartsInsuffisantes {
            fournies: parts.len(),
            seuil,
        });
    }
    let (base, surnumeraires) = parts.split_at(k);
    let abscisses: Vec<u8> = base.iter().map(|p| p.index).collect();

    let secret = interpoler(base, &coefficients_lagrange(&abscisses, 0), longueur);

    // Les index sont publics ; seules les données sont secrètes. La
    // comparaison accumule les différences sans sortie anticipée.
    let mut difference = 0u8;
    for extra in surnumeraires {
        let attendu = interpoler(
            base,
            &coefficients_lagrange(&abscisses, extra.index),
            longueur,
        );
        for (a, b) in attendu.iter().zip(extra.donnees.iter()) {
            difference |= a ^ b;
        }
    }
    if difference != 0 {
        return Err(ErreurShamir::PartsIncoherentes);
    }
    Ok(secret)
}

/// Coefficients de Lagrange en `x` pour les abscisses (distinctes) données :
/// `λ_i(x) = Π_{j≠i} (x - x_j) / (x_i - x_j)`, la soustraction étant le OU
/// exclusif. Ne dépend que des index, publics.
fn coefficients_lagrange(abscisses: &[u8], x: u8) -> Vec<u8> {
    abscisses
        .iter()
        .enumerate()
        .map(|(i, &xi)| {
            let mut numerateur = 1u8;
            let mut denominateur = 1u8;
            for (j, &xj) in abscisses.iter().enumerate() {
                if i != j {
                    numerateur = gf256::mul(numerateur, x ^ xj);
                    denominateur = gf256::mul(denominateur, xi ^ xj);
                }
            }
            gf256::mul(numerateur, gf256::inv(denominateur))
        })
        .collect()
}

/// `Σ_i λ_i · y_i`, octet par octet, dans un tampon effaçable.
fn interpoler(parts: &[&Part], lambdas: &[u8], longueur: usize) -> Zeroizing<Vec<u8>> {
    let mut sortie = Zeroizing::new(vec![0u8; longueur]);
    for (part, &lambda) in parts.iter().zip(lambdas) {
        for (s, &y) in sortie.iter_mut().zip(part.donnees.iter()) {
            *s ^= gf256::mul(lambda, y);
        }
    }
    sortie
}
