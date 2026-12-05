//! Arithmétique dans GF(2^8) = GF(2)[X] / (X^8 + X^4 + X^3 + X + 1),
//! le corps d'AES (polynôme réducteur 0x11B).
//!
//! Addition et soustraction sont le OU exclusif. La multiplication est écrite
//! **sans branchement ni table** dépendant des opérandes : huit tours fixes,
//! où chaque décision est un masque (`0x00` ou `0xFF`) obtenu par
//! arithmétique. Aucune table logarithme/exponentielle (dont les accès
//! mémoire indexés par un secret fuiraient par le cache).
//!
//! Limite assumée : Rust ne garantit pas le temps constant ; rien n'empêche
//! en principe le compilateur de réintroduire un branchement. Le code
//! machine n'a pas été inspecté (voir `NOTES.md`).

/// Masque `0xFF` si le bit de poids faible de `b` vaut 1, `0x00` sinon,
/// sans branchement.
#[inline(always)]
fn masque_bit0(b: u8) -> u8 {
    (b & 1).wrapping_neg()
}

/// Produit `a · b` dans GF(2^8), en temps constant.
#[inline]
pub(crate) fn mul(a: u8, b: u8) -> u8 {
    let mut a = a;
    let mut b = b;
    let mut produit = 0u8;
    // Huit tours exactement, quels que soient `a` et `b`.
    for _ in 0..8 {
        produit ^= a & masque_bit0(b);
        // a ← a · X mod 0x11B : on réduit par 0x1B si le bit 7 sortait.
        let reduction = masque_bit0(a >> 7) & 0x1B;
        a = (a << 1) ^ reduction;
        b >>= 1;
    }
    produit
}

/// Inverse de `a` dans GF(2^8), en temps constant : `a^254` (petit théorème
/// de Fermat, l'ordre du groupe multiplicatif étant 255). Par convention,
/// `inv(0) = 0` ; les appelants ne l'utilisent jamais sur 0.
pub(crate) fn inv(a: u8) -> u8 {
    // 254 = 0b1111_1110 : chaîne fixe de carrés et de produits.
    let a2 = mul(a, a); // a^2
    let a3 = mul(a2, a); // a^3
    let a6 = mul(a3, a3); // a^6
    let a12 = mul(a6, a6); // a^12
    let a15 = mul(a12, a3); // a^15
    let a30 = mul(a15, a15); // a^30
    let a60 = mul(a30, a30); // a^60
    let a63 = mul(a60, a3); // a^63
    let a126 = mul(a63, a63); // a^126
    let a127 = mul(a126, a); // a^127
    mul(a127, a127) // a^254
}

/// Évalue en `x` le polynôme de coefficients `coefficients` (degré croissant :
/// `coefficients[0]` est le terme constant), par la méthode de Horner.
pub(crate) fn evaluer(coefficients: &[u8], x: u8) -> u8 {
    let mut resultat = 0u8;
    for &c in coefficients.iter().rev() {
        resultat = mul(resultat, x) ^ c;
    }
    resultat
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vecteurs_fips_197() {
        // FIPS-197, §4.2 : {57} • {83} = {c1} et {57} • {13} = {fe}.
        assert_eq!(mul(0x57, 0x83), 0xC1);
        assert_eq!(mul(0x57, 0x13), 0xFE);
        // §4.2.1 : {57} • {02} = {ae}, • {04} = {47}, • {08} = {8e}, • {10} = {07}.
        assert_eq!(mul(0x57, 0x02), 0xAE);
        assert_eq!(mul(0x57, 0x04), 0x47);
        assert_eq!(mul(0x57, 0x08), 0x8E);
        assert_eq!(mul(0x57, 0x10), 0x07);
        // Inverse classique utilisé par la boîte S d'AES : {53}^-1 = {ca}.
        assert_eq!(inv(0x53), 0xCA);
        assert_eq!(inv(0x01), 0x01);
    }

    #[test]
    fn inverse_exhaustif() {
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv(a)), 1, "a = {a:#04x}");
        }
        assert_eq!(inv(0), 0);
    }

    #[test]
    fn mul_commutative_et_distributive_exhaustif() {
        for a in 0..=255u8 {
            assert_eq!(mul(a, 0), 0);
            assert_eq!(mul(a, 1), a);
            for b in 0..=255u8 {
                assert_eq!(mul(a, b), mul(b, a));
            }
        }
        // Distributivité sur un échantillon (l'exhaustif ferait 2^24 tours).
        for a in (0..=255u8).step_by(7) {
            for b in (0..=255u8).step_by(5) {
                for c in (0..=255u8).step_by(3) {
                    assert_eq!(mul(a, b ^ c), mul(a, b) ^ mul(a, c));
                }
            }
        }
    }

    #[test]
    fn horner() {
        // p(X) = 0x42 + 0x57·X : p(0x83) = 0x42 ^ 0xC1.
        assert_eq!(evaluer(&[0x42, 0x57], 0x83), 0x42 ^ 0xC1);
        assert_eq!(evaluer(&[0x42, 0x57], 0), 0x42);
        assert_eq!(evaluer(&[], 7), 0);
    }
}
