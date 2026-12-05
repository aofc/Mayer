#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(dead_code)]

pub mod vecteurs;

use hotes_connus::{ClePublique, Hote};

/// 2027-01-15 : dans la validité des certificats de test.
pub const MAINTENANT: u64 = 1_800_000_000;

pub fn cle(texte: &str) -> ClePublique {
    ClePublique::depuis_texte_openssh(texte).unwrap()
}

pub fn hote(nom: &str, port: u16) -> Hote {
    Hote::nouveau(nom, port).unwrap()
}

/// `type base64` sans le commentaire.
pub fn sans_commentaire(texte: &str) -> String {
    texte.split(' ').take(2).collect::<Vec<_>>().join(" ")
}
