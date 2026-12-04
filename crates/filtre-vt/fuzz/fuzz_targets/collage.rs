//! Cible de fuzzing du collage protégé.
#![no_main]

use filtre_vt::{est_controle_bidi, proteger_collage};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|texte: &str| {
    let c = proteger_collage(texte);
    assert!(!c.texte.contains('\x1b'));
    assert!(!c.texte.contains('\u{9b}'));
    assert!(
        c.texte
            .chars()
            .all(|ch| (!ch.is_control() || matches!(ch, '\t' | '\n' | '\r'))
                && !est_controle_bidi(ch))
    );
    // Idempotence du nettoyage.
    assert_eq!(proteger_collage(&c.texte).texte, c.texte);
});
