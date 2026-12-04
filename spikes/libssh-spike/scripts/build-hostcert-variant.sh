#!/usr/bin/env bash
# Variante EXPÉRIMENTALE de libssh avec patches/0001 (certificats d'hôte côté
# client), installée dans build/prefix-hostcert. Sert uniquement au point 6.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
V=${LIBSSH_VER:-0.12.2}
S="$ROOT/third_party/src/libssh-hostcert"; B="$ROOT/build/libssh-hostcert"; P="$ROOT/build/prefix-hostcert"
rm -rf "$S" "$B"; cp -a "$ROOT/third_party/src/libssh-mirror-libssh-$V" "$S"
(cd "$S" && patch -p1 < "$ROOT/patches/0001-experimental-client-host-certificates.patch")
cmake -S "$S" -B "$B" -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_INSTALL_PREFIX="$P" \
  -DCMAKE_PREFIX_PATH="$ROOT/build/prefix" -DOPENSSL_ROOT_DIR="$ROOT/build/prefix" -DOPENSSL_USE_STATIC_LIBS=ON \
  -DBUILD_SHARED_LIBS=OFF -DWITH_NACL=OFF -DWITH_GCRYPT=OFF -DWITH_MBEDTLS=OFF -DWITH_ZLIB=OFF \
  -DWITH_GSSAPI=OFF -DWITH_SERVER=OFF -DWITH_PCAP=OFF -DWITH_EXAMPLES=OFF -DUNIT_TESTING=OFF >/dev/null
ninja -C "$B" >/dev/null && ninja -C "$B" install >/dev/null
echo "libssh patché installé dans $P"
