#!/usr/bin/env bash
# Rejoue tout le spike libssh et range les preuves dans ./evidence.
#   scripts/run-all.sh              # tout (téléchargement/compilation si absents)
#   KEEP_SSHD=1 scripts/run-all.sh  # laisse les conteneurs tourner
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
EV="$ROOT/evidence"; mkdir -p "$EV"; cd "$ROOT"
status=0
S="$ROOT/scripts"

"$S/fetch-deps.sh" > "$EV/fetch-deps.txt" 2>&1 || { cat "$EV/fetch-deps.txt"; exit 1; }
if [ ! -f build/prefix/lib/libssh.a ]; then
  "$S/build-deps.sh" > "$EV/build-deps.txt" 2>&1 || { tail -30 "$EV/build-deps.txt"; exit 1; }
fi
[ -f build/prefix-hostcert/lib/libssh.a ] || "$S/build-hostcert-variant.sh" > "$EV/build-hostcert.txt" 2>&1

echo "== Point 1 : build + audit crypto ==" | tee "$EV/p01-build.txt"
cargo build --release 2>&1 | tail -1 | tee -a "$EV/p01-build.txt"
"$S/p01-crypto-audit.sh" > "$EV/p01-crypto-audit.txt" 2>&1; cat "$EV/p01-crypto-audit.txt"

echo "== Fixtures + sshd ==" | tee "$EV/env.txt"
"$S/gen-fixtures.sh" > "$EV/fixtures.txt" 2>&1 || { cat "$EV/fixtures.txt"; exit 1; }
"$S/sshd-up.sh" 2>&1 | tee -a "$EV/env.txt"
{ rustc --version; cargo --version; uname -sm; cmake --version | head -1; } | tee -a "$EV/env.txt"

echo "== Tests live (libssh 0.12.2 non patché) ==" | tee "$EV/tests.txt"
SPIKE_LIVE=1 cargo test --test m1 -- --nocapture --test-threads=1 2>&1 \
  | sed -E 's/\[20[0-9]{2}\/[^]]*\] ssh_connect: +libssh [0-9.]+ \(c\).*threads_pthread//' \
  | grep -vE '^(\[20[0-9]{2}/|warning|\s+-->|\s*\|$)' | tee -a "$EV/tests.txt"
[ "${PIPESTATUS[0]}" -eq 0 ] || status=1

echo "== Point 6 avec patches/0001 (certificats d'hôte) ==" | tee "$EV/p06-hostcert-patch.txt"
LIBSSH_HOSTCERT_PATCH=1 LIBSSH_PREFIX="$ROOT/build/prefix-hostcert" CARGO_TARGET_DIR=target/hostcert \
  SPIKE_LIVE=1 cargo test --test m1 p06 -- --nocapture 2>&1 \
  | sed -E 's/\[20[0-9]{2}\/[^]]*\] ssh_connect: +libssh [0-9.]+ \(c\).*threads_pthread//' \
  | grep -vE '^(\[20[0-9]{2}/|warning|\s+-->)' | tee -a "$EV/p06-hostcert-patch.txt"
[ "${PIPESTATUS[0]}" -eq 0 ] || status=1

for p in 22 2222 2223 2224 2225 2226; do
  docker exec libssh-spike-sshd cat "/var/log/sshd-$p.log" > "$EV/sshd-$p.log" 2>/dev/null
done
docker exec libssh-spike-sshd-ka cat /var/log/sshd-22.log > "$EV/sshd-ka-22.log" 2>/dev/null
[ "${KEEP_SSHD:-0}" = 1 ] || "$S/sshd-down.sh"
echo "== Terminé (status=$status) ; preuves dans $EV =="
exit $status
