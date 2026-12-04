#!/usr/bin/env bash
# Point 1 : prouve (nm) quelles primitives libssh implémente LUI-MÊME et
# lesquelles il délègue à OpenSSL, dans la build statique du spike.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
P="$ROOT/build/prefix"; A="$P/lib/libssh.a"
BIN="$ROOT/target/release/libssh-spike"
echo "--- versions"
"$P/bin/openssl" version
"$BIN"
echo "--- options CMake effectives (config.h)"
grep -E "HAVE_(LIBCRYPTO|OPENSSL_EVP_CHACHA20|OPENSSL_MLKEM|MLKEM1024|OPENSSL_ECC|OPENSSL_EVP_KDF_CTX|SNTRUP761|CURVE25519|NACL|LIBFIDO2)|WITH_(SERVER|FIDO2|GEX|ZLIB|GSSAPI|EXEC)" \
  "$ROOT/build/libssh/config.h" | sed 's/^/  /'
echo "--- objets de libssh.a issus de src/external (code crypto embarqué)"
ar t "$A" | grep -E '^(sntrup761|bcrypt_pbkdf|blowfish|chacha|poly1305|ed25519|fe25519|ge25519|sc25519|curve25519_ref|libcrux)' | sort | uniq -c | sed 's/^/  /'
echo "--- symboles DÉFINIS par libssh.a qui sont des primitives internes"
nm -g --defined-only "$A" 2>/dev/null | awk '{print $3}' | \
  grep -iE 'sntrup|crypto_kem|bcrypt|blf_|Blowfish|chacha|poly1305|ge25519|sc25519|fe25519|crypto_sign_ed25519|libcrux|mlkem768_|crypto_scalarmult' | sort -u | sed 's/^/  /'
echo "--- absents (doivent être vides) : chacha/poly1305/ed25519/curve25519/ML-KEM internes"
nm "$A" 2>/dev/null | grep -iE ' T .*(chacha_|poly1305_auth|crypto_sign_ed25519|ge25519|crypto_scalarmult_curve25519|libcrux)' | sed 's/^/  !! /' || true
echo "--- primitives OpenSSL appelées par libssh (symboles non définis, extraits)"
nm -u "$A" 2>/dev/null | awk '{print $2}' | grep -E '^(EVP_|RAND_|OSSL_|BN_|ECDSA_|EC_|CRYPTO_|HMAC|PEM_|OPENSSL_)' | sort -u > "$ROOT/evidence/p01-openssl-imports.txt"
wc -l < "$ROOT/evidence/p01-openssl-imports.txt" | sed 's/^/  nombre de symboles OpenSSL importés : /'
grep -E 'EVP_chacha20|EVP_MAC_fetch|EVP_PKEY_new_raw|EVP_DigestSign|EVP_PKEY_encapsulate|EVP_PKEY_decapsulate|EVP_PKEY_derive|EVP_KDF_fetch|RAND_bytes|RAND_priv_bytes|EVP_aes_256_gcm|EVP_aes_256_ctr' \
  "$ROOT/evidence/p01-openssl-imports.txt" | sed 's/^/  /'
echo "--- binaire final : dépendances dynamiques (pas de libcrypto.so)"
(ldd "$BIN" 2>/dev/null || otool -L "$BIN") | sed 's/^/  /'
echo "--- une seule copie d'OpenSSL dans le binaire (libssh + crate openssl)"
nm "$BIN" | grep -cE ' T OPENSSL_init_crypto$' | sed 's/^/  définitions de OPENSSL_init_crypto : /'
echo "  taille : $(du -h "$BIN" | cut -f1) (release, non strippé)"
