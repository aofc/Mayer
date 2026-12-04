#!/usr/bin/env bash
# Télécharge et vérifie les sources tierces dans third_party/ (ignoré par git).
#  - OpenSSL 3.5.x LTS : archive de release GitHub + empreinte SHA-256 officielle.
#  - libssh 0.12.2 : archive du tag sur le miroir GitLab officiel
#    (www.libssh.org était bloqué par le pare-feu du bac à sable ; en production,
#    prendre libssh-X.tar.xz + .asc sur libssh.org et vérifier la signature GPG).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OSSL_VER=${OSSL_VER:-3.5.10}
LIBSSH_VER=${LIBSSH_VER:-0.12.2}
T="$ROOT/third_party"; mkdir -p "$T/src"; cd "$T"
[ -f "openssl-$OSSL_VER.tar.gz" ] || {
  curl -fsSLO "https://github.com/openssl/openssl/releases/download/openssl-$OSSL_VER/openssl-$OSSL_VER.tar.gz"
  curl -fsSLO "https://github.com/openssl/openssl/releases/download/openssl-$OSSL_VER/openssl-$OSSL_VER.tar.gz.sha256"
}
echo "$(cut -d' ' -f1 "openssl-$OSSL_VER.tar.gz.sha256")  openssl-$OSSL_VER.tar.gz" | sha256sum -c -
[ -f "libssh-$LIBSSH_VER.tar.gz" ] || curl -fsSL -o "libssh-$LIBSSH_VER.tar.gz" \
  "https://gitlab.com/libssh/libssh-mirror/-/archive/libssh-$LIBSSH_VER/libssh-mirror-libssh-$LIBSSH_VER.tar.gz"
sha256sum "libssh-$LIBSSH_VER.tar.gz"
[ -d "src/openssl-$OSSL_VER" ] || tar xzf "openssl-$OSSL_VER.tar.gz" -C src
[ -d "src/libssh-mirror-libssh-$LIBSSH_VER" ] || tar xzf "libssh-$LIBSSH_VER.tar.gz" -C src
