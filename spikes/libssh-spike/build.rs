//! Lie libssh (statique, backend OpenSSL) et vérifie à la compilation que les
//! constantes recopiées à la main dans `src/ffi.rs` correspondent aux en-têtes
//! C (src/ffi_check.c : `_Static_assert`). Si libssh change une valeur d'enum,
//! la build casse au lieu de produire un comportement indéfini.
use std::path::PathBuf;

fn main() {
    let prefix = PathBuf::from(
        std::env::var("LIBSSH_PREFIX").expect("LIBSSH_PREFIX (cf. .cargo/config.toml)"),
    );
    let prefix = std::fs::canonicalize(&prefix)
        .unwrap_or_else(|_| panic!("{} absent : lancer scripts/build-deps.sh", prefix.display()));
    let lib = prefix.join("lib");
    let inc = prefix.join("include");

    cc::Build::new()
        .file("src/ffi_check.c")
        .include(&inc)
        .define("LIBSSH_STATIC", "1")
        .compile("ffi_check");

    println!("cargo:rustc-link-search=native={}", lib.display());
    // libcrypto : celui d'OPENSSL_DIR (identique à celui utilisé par openssl-sys).
    if let Ok(o) = std::env::var("OPENSSL_DIR") {
        let o = std::fs::canonicalize(o).unwrap().join("lib");
        if o != lib {
            println!("cargo:rustc-link-search=native={}", o.display());
        }
    }
    println!("cargo:rerun-if-env-changed=LIBSSH_PREFIX");
    // Ordre : libssh dépend de libcrypto. libssl n'est PAS nécessaire.
    println!("cargo:rustc-link-lib=static=ssh");
    println!("cargo:rustc-link-lib=static=crypto");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap();
    match target_os.as_str() {
        "linux" => {
            println!("cargo:rustc-link-lib=dylib=pthread");
            println!("cargo:rustc-link-lib=dylib=dl");
            println!("cargo:rustc-link-lib=dylib=util"); // forkpty (détecté par libssh)
        }
        "windows" => {
            for l in ["ws2_32", "iphlpapi", "crypt32", "user32", "advapi32", "bcrypt"] {
                println!("cargo:rustc-link-lib=dylib={l}");
            }
        }
        _ => {}
    }
    println!("cargo:rerun-if-changed=src/ffi_check.c");
    println!("cargo:rerun-if-changed={}", lib.join("libssh.a").display());
}
