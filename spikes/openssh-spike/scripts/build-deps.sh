#!/usr/bin/env bash
# Construit OpenSSL 3.5 LTS (statique) puis le CLIENT ssh d'OpenSSH portable,
# lié statiquement à cette libcrypto, avec le minimum d'options.
# Sortie : build/prefix (OpenSSL), build/openssh/ssh (binaire client).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OSSL_VER=${OSSL_VER:-3.5.10}
OPENSSH_TAG=${OPENSSH_TAG:-V_10_6_P2}
SRC="$ROOT/third_party/src"
B="$ROOT/build"; P="$B/prefix"
mkdir -p "$B" "$P"
JOBS=$(nproc 2>/dev/null || sysctl -n hw.ncpu)

if [ ! -f "$P/lib/libcrypto.a" ]; then
  rm -rf "$B/openssl"; cp -a "$SRC/openssl-$OSSL_VER" "$B/openssl"
  cd "$B/openssl"
  # no-shared : .a seulement ; no-module : providers intégrés, rien de chargeable
  # dynamiquement ; no-legacy ; no-engine : pas de moteurs (dlopen) ;
  # no-dso : aucun dlopen du tout.
  ./Configure --prefix="$P" --libdir=lib --openssldir="$P/ssl" \
      no-shared no-module no-legacy no-engine no-dso no-tests no-docs
  make -s -j"$JOBS" build_sw >/dev/null
  make -s install_sw >/dev/null
fi
"$P/bin/openssl" version -a | head -2

# --- OpenSSH : client seulement ---------------------------------------------
# Deux variantes :
#   build/openssh-vanilla : OpenSSH tel que publié (référence pour l'audit nm)
#   build/openssh         : + patches/0001-mayer-openssl-crypto.patch
#                           (-DMAYER_OPENSSL_CRYPTO : X25519, ML-KEM-768,
#                           Poly1305 et l'aléa via OpenSSL)
#                           + patches/0002-mayer-transport-fd.patch
#                           (-DMAYER_TRANSPORT_FD : connexion héritée sur fd 3).
build_openssh() {
  local dir=$1 patched=$2 cppflags="" acvars=()
  rm -rf "$dir"; cp -a "$SRC/openssh-portable-$OPENSSH_TAG" "$dir"; rm -rf "$dir/.git"
  cd "$dir"
  if [ "$patched" = yes ]; then
    for pf in "$ROOT"/patches/000*.patch; do patch -s -p1 < "$pf"; done
    cppflags="-DMAYER_OPENSSL_CRYPTO -DMAYER_TRANSPORT_FD"
    # arc4random de la glibc (>= 2.36) ignoré : on fournit le nôtre (RAND_bytes)
    acvars=(ac_cv_func_arc4random=no ac_cv_func_arc4random_buf=no ac_cv_func_arc4random_uniform=no)
  fi
  autoreconf -i >/dev/null 2>&1
  # Options : tout ce qui n'est pas nécessaire au client encadré est retiré.
  #  --disable-pkcs11 : pas de PKCS11Provider (dlopen d'une bibliothèque)
  #  (PAS --disable-security-key : cette option retire aussi les TYPES de clé
  #      sk-* du client, donc l'auth sk via l'agent. On garde ENABLE_SK sans
  #      --with-security-key-builtin : le seul chemin d'exécution restant est
  #      ssh-sk-helper pour une clé sk lue dans un FICHIER, ce que la config
  #      interdit (IdentityFile none) et que le bac à sable bloque.)
  #  --without-zlib : pas de compression
  #  --without-libedit, --without-pam, --without-selinux, --without-kerberos5,
  #  --without-ldns, --without-audit : dépendances inutiles au client.
  #  --sysconfdir inexistant : même sans -F, aucun /etc/ssh/ssh_config lu.
  env "${acvars[@]}" ./configure --with-ssl-dir="$P" --with-ldflags="-L$P/lib" \
    --with-cppflags="$cppflags" \
    --disable-pkcs11 --without-zlib \
    --without-libedit --without-pam --without-selinux --without-kerberos5 \
    --without-ldns --without-audit --without-shadow \
    --sysconfdir=/nonexistent/mayer-etc \
    ${OPENSSH_EXTRA_CONF:-} > "$dir.configure.log" 2>&1 \
    || { tail -30 "$dir.configure.log"; exit 1; }
  sed -n '/OpenSSH has been configured/,$p' "$dir.configure.log" | grep -E 'Random|PKCS|U2F|Preprocessor|Libraries|channels'
  make -s -j"$JOBS" ssh ssh-keygen >/dev/null 2>"$dir.make.log" || { tail -30 "$dir.make.log"; exit 1; }
  ls -la ssh
  ./ssh -V
  ldd ./ssh || true
}
echo "### variante vanilla"; build_openssh "$B/openssh-vanilla" no
echo "### variante Mayer (patch crypto OpenSSL)"; build_openssh "$B/openssh" yes
