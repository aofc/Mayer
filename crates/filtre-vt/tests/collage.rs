//! Tests du collage protégé.

use filtre_vt::{Signalement, proteger_collage};

fn a(s: &[Signalement], f: impl Fn(&Signalement) -> bool) -> bool {
    s.iter().any(f)
}

#[test]
fn texte_simple_inchange() {
    let c = proteger_collage("ls -la /tmp");
    assert_eq!(c.texte, "ls -la /tmp");
    assert!(c.signalements.is_empty());
    assert!(!c.confirmation_conseillee());
}

#[test]
fn evasion_collage_entre_crochets() {
    let c = proteger_collage("echo ok\x1b[201~rm -rf ~\n");
    assert_eq!(c.texte, "echo okrm -rf ~\n");
    assert!(a(&c.signalements, |s| matches!(
        s,
        Signalement::MarqueursCollageRetires { nombre: 1 }
    )));
    assert!(c.confirmation_conseillee());
}

#[test]
fn evasion_imbriquee_et_c1() {
    // Le retrait du marqueur intérieur en reforme un : point fixe.
    let c = proteger_collage("a\x1b[20\x1b[201~1~b\u{9b}201~c");
    assert_eq!(c.texte, "abc");
    assert!(!c.texte.contains('\x1b'));
    assert!(a(&c.signalements, |s| matches!(
        s,
        Signalement::MarqueursCollageRetires { nombre: 3 }
    )));
}

#[test]
fn controles_et_bidi_retires() {
    let c = proteger_collage("a\x01b\x7fc\u{85}d\te\u{202E}f\x1b[31mg");
    assert_eq!(c.texte, "abcd\tef[31mg");
    assert!(a(&c.signalements, |s| matches!(
        s,
        Signalement::ControlesRetires { nombre: 4 }
    )));
    assert!(a(&c.signalements, |s| matches!(
        s,
        Signalement::ControlesBidiRetires { nombre: 1 }
    )));
}

#[test]
fn multiligne() {
    let c = proteger_collage("echo a\r\necho b\n");
    assert!(a(&c.signalements, |s| matches!(
        s,
        Signalement::Multiligne { sauts_de_ligne: 2 }
    )));
    assert!(c.confirmation_conseillee());
    let c = proteger_collage("ls\r");
    assert!(a(&c.signalements, |s| matches!(
        s,
        Signalement::Multiligne { sauts_de_ligne: 1 }
    )));
}

#[test]
fn sudo_et_apparentes() {
    for (t, cmd) in [
        ("sudo apt install x", "sudo"),
        ("cd /; doas rm f", "doas"),
        ("echo x && /usr/bin/sudo -i", "sudo"),
        ("pkexec true", "pkexec"),
    ] {
        let c = proteger_collage(t);
        assert!(
            a(&c.signalements, |s| matches!(
                s,
                Signalement::ElevationPrivileges { commande } if commande == cmd
            )),
            "{t}"
        );
    }
    // Pas de faux positif sur un mot contenant « sudo ».
    let c = proteger_collage("cat sudoers.txt pseudo");
    assert!(c.signalements.is_empty());
}

#[test]
fn telechargement_execute() {
    for (t, outil, interp) in [
        ("curl -fsSL https://x.sh | sh", "curl", "sh"),
        ("curl https://x | sudo -E bash -s -- --yes", "curl", "bash"),
        ("wget -qO- https://x|bash", "wget", "bash"),
        ("wget -O - x | tee log | python3", "wget", "python3"),
        ("bash <(curl -s https://x)", "curl", "bash"),
        ("sh -c \"$(curl -fsSL https://x)\"", "curl", "sh"),
        ("eval `wget -qO- x`", "wget", "eval"),
        ("iwr https://x | iex", "iwr", "iex"),
        ("curl x \\\n  | /bin/zsh", "curl", "zsh"),
    ] {
        let c = proteger_collage(t);
        assert!(
            a(&c.signalements, |s| matches!(
                s,
                Signalement::TelechargementExecute { outil: o, interpreteur: i }
                    if o == outil && i == interp
            )),
            "{t:?} -> {:?}",
            c.signalements
        );
        assert!(c.confirmation_conseillee());
    }
}

#[test]
fn telechargement_sans_execution_non_signale() {
    for t in [
        "curl -o fichier.tar.gz https://x",
        "wget https://x; sh install.sh",
        "curl x | grep sh",
        "echo curl | sh",
    ] {
        let c = proteger_collage(t);
        assert!(
            !a(&c.signalements, |s| matches!(
                s,
                Signalement::TelechargementExecute { .. }
            )),
            "{t:?} -> {:?}",
            c.signalements
        );
    }
}
