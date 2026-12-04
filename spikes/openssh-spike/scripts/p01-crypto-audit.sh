#!/usr/bin/env bash
# Point 1 : audit (nm) de la crypto INTERNE qui reste dans le binaire ssh,
# pour la variante publiée (vanilla) et la variante patchée Mayer.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
B="$ROOT/build"

fam() { # famille motif-de-symbole (nm du binaire final)
  printf '  %-58s' "$1"
  local n; n=$(nm "$bin" | awk '$2 ~ /[TtRrDd]/ {print $3}' | grep -cE "$2" || true)
  if [ "$n" -gt 0 ]; then echo "PRÉSENT ($n symboles)"; else echo "absent"; fi
}
for v in openssh-vanilla openssh; do
  bin="$B/$v/ssh"
  echo "=== $v : $("$bin" -V 2>&1)"
  fam "X25519 de référence (smult_curve25519_ref : squeeze/mult)" '^(squeeze|mult|recip|mainloop)$'
  fam "ML-KEM-768 libcrux (libcrux_ml_kem_*)" '^libcrux_ml_kem'
  fam "ML-DSA libcrux (libcrux_ml_dsa_*, ssh-mldsa44-ed25519)" '^libcrux_ml_dsa'
  fam "sntrup761 (crypto_kem_sntrup761_*)" '^crypto_kem_sntrup761'
  fam "UMAC (umac_new, umac128_new ; AES via OpenSSL)" '^umac(128)?_new$'
  fam "bcrypt_pbkdf + Blowfish (clés privées chiffrées)" '^(bcrypt_pbkdf|Blowfish_encipher)$'
  fam "ChaCha20 interne (chacha_encrypt_bytes)" '^chacha_encrypt_bytes$'
  fam "AES interne (rijndaelEncrypt)" '^rijndaelEncrypt$'
  fam "SHA-2 interne (SHA256Init/SHA512Init compat)" '^(SHA256Init|SHA512Init)$'
  fam "Ed25519 de référence (ed25519.c : crypto_sign_ed25519_ref*)" '^(sc25519_|ge25519_|fe25519_)'
  # Qui fournit les fonctions de crypto_api.h / poly1305 / aléa ?
  for s in crypto_scalarmult_curve25519 crypto_kem_mlkem768_enc poly1305_auth crypto_sign_ed25519_detached arc4random_buf; do
    printf '  %-34s ' "$s"
    if nm "$bin" | grep -E " U $s@" >/dev/null; then echo "importé de la glibc ($(nm "$bin" | grep -E " U $s@" | awk '{print $2}'))"; continue; fi
    obj=""
    for o in "$B/$v"/*.o "$B/$v"/openbsd-compat/*.o; do
      nm --defined-only "$o" 2>/dev/null | awk '$2=="T"{print $3}' | grep -qx "$s" && obj=$(basename "$o") && break
    done
    evp=$(nm -u "$B/$v/$obj" 2>/dev/null | grep -cE ' (EVP_|RAND_bytes)' || true)
    echo "défini dans $obj (références EVP_/RAND_ de l'objet : $evp)"
  done
done

echo "=== Fonctions OpenSSL appelées par le code OpenSSH (variante Mayer)"
objs=$(ls "$B/openssh"/*.o "$B/openssh"/openbsd-compat/*.o | grep -v -E '/(sshd|ssh-keygen|ssh-agent|sftp|scp|ssh-keyscan|ssh-sk-helper|ssh-pkcs11-helper|sshd-session|sshd-auth)[^/]*\.o$')
nm -u $objs 2>/dev/null | awk '{print $2}' | sort -u > /tmp/.ossh-undef.$$
nm --defined-only "$B/prefix/lib/libcrypto.a" 2>/dev/null | awk '$2 ~ /[TD]/ {print $3}' | sort -u > /tmp/.ossl-def.$$
comm -12 /tmp/.ossh-undef.$$ /tmp/.ossl-def.$$ > "$ROOT/evidence/p01-openssl-imports.txt"
rm -f /tmp/.ossh-undef.$$ /tmp/.ossl-def.$$
echo "  $(wc -l < "$ROOT/evidence/p01-openssl-imports.txt") symboles OpenSSL importés (liste : evidence/p01-openssl-imports.txt)"
echo "  dont nouveaux via le patch : $(nm -u "$B/openssh/mayer-openssl-crypto.o" | grep -E ' (EVP|RAND)_' | awk '{print $2}' | tr '\n' ' ')"
echo "=== Une seule libcrypto, liée statiquement"
for v in openssh-vanilla openssh; do
  echo "  $v : définitions de OPENSSL_init_crypto = $(nm "$B/$v/ssh" | grep -c ' T OPENSSL_init_crypto$') ; ldd : $(ldd "$B/$v/ssh" | awk '{print $1}' | tr '\n' ' ')"
done
echo "=== Algorithmes connus du client (variante Mayer)"
for q in kex cipher mac key; do echo "  -Q $q : $("$B/openssh/ssh" -Q $q | tr '\n' ' ')"; done
