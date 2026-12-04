#!/usr/bin/env bash
# Construit OpenSSL 3.5 LTS (statique, sans libs partagées) puis libssh
# (statique, backend OpenSSL, sans zlib/gssapi/serveur) dans ./build/prefix.
# Sources attendues dans third_party/src (cf. scripts/fetch-deps.sh).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OSSL_VER=${OSSL_VER:-3.5.10}
LIBSSH_VER=${LIBSSH_VER:-0.12.2}
SRC="$ROOT/third_party/src"
B="$ROOT/build"; P="$B/prefix"
mkdir -p "$B" "$P"
JOBS=$(nproc 2>/dev/null || sysctl -n hw.ncpu)

if [ ! -f "$P/lib/libcrypto.a" ]; then
  rm -rf "$B/openssl"; cp -a "$SRC/openssl-$OSSL_VER" "$B/openssl"
  cd "$B/openssl"
  # no-shared : uniquement .a ; no-module : pas de providers chargeables
  # (le provider default est intégré) ; no-legacy : pas de MD4/DES… en module.
  ./Configure --prefix="$P" --libdir=lib --openssldir="$P/ssl" \
      no-shared no-module no-legacy no-tests no-docs no-apps-install 2>/dev/null \
    || ./Configure --prefix="$P" --libdir=lib --openssldir="$P/ssl" \
      no-shared no-module no-legacy no-tests no-docs
  make -s -j"$JOBS" build_sw
  make -s install_sw
fi
"$P/bin/openssl" version -a | head -3

rm -rf "$B/libssh"; mkdir -p "$B/libssh"; cd "$B/libssh"
cmake -S "$SRC/libssh-mirror-libssh-$LIBSSH_VER" -B . -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_INSTALL_PREFIX="$P" \
  -DCMAKE_PREFIX_PATH="$P" -DOPENSSL_ROOT_DIR="$P" -DOPENSSL_USE_STATIC_LIBS=ON \
  -DBUILD_SHARED_LIBS=OFF -DWITH_NACL=OFF \
  -DWITH_GCRYPT=OFF -DWITH_MBEDTLS=OFF -DWITH_ZLIB=OFF -DWITH_GSSAPI=OFF \
  -DWITH_SERVER=OFF -DWITH_PCAP=OFF -DWITH_EXAMPLES=OFF -DUNIT_TESTING=OFF \
  -DWITH_SFTP=ON -DWITH_FIDO2=OFF 2>&1 | tee "$B/libssh-cmake.log" | grep -iE 'openssl|found|mlkem|sntrup|ed25519|chacha|curve|fido|warn|error' || true
ninja 2>&1 | tail -3
ninja install >/dev/null
ls -la "$P/lib"/*.a
