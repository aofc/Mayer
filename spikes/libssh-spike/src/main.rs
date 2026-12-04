//! `libssh-spike info` : versions et backend effectivement liés.
fn main() {
    let v = libssh_spike::ssh::version();
    println!("libssh       : {v}");
    println!("OpenSSL      : {}", libssh_spike::openssl_version());
    println!("backend      : {}", if v.contains("/openssl") { "OpenSSL (libcrypto statique)" } else { "AUTRE" });
}
