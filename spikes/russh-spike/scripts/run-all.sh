#!/usr/bin/env bash
# Rejoue toutes les vérifications M1 et range les preuves dans ./evidence.
#   scripts/run-all.sh            # tout
#   KEEP_SSHD=1 scripts/run-all.sh  # laisse les conteneurs tourner à la fin
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
EV="$ROOT/evidence"
mkdir -p "$EV"
cd "$ROOT"
status=0

echo "== Point 1 : backend crypto / OpenSSL ==" | tee "$EV/p01-build.txt"
{
  echo "--- features russh 0.65.4 (Cargo.toml publié) ---"
  sed -n '/^\[features\]/,/^\[lib\]/p' .src/russh-0.65.4/Cargo.toml 2>/dev/null || cargo info russh@0.65.4
  echo "--- build SANS backend (ni ring ni aws-lc-rs) ---"
  cargo build --no-default-features 2>&1 | grep -E 'error|requires' | head -5
  for be in backend-aws-lc backend-ring; do
    echo "--- build $be + openssl-static ---"
    cargo build --release --no-default-features --features "$be,openssl-static" 2>&1 | tail -1
    ./target/release/russh-spike info
    echo "taille binaire : $(du -h target/release/russh-spike | cut -f1)"
    echo "dépendances dynamiques :"; (ldd target/release/russh-spike 2>/dev/null || otool -L target/release/russh-spike 2>/dev/null) | sed 's/^/  /'
    echo "russh dépend-il d'openssl-sys ? :"
    cargo tree --no-default-features --features "$be,openssl-static" -i openssl-sys -e normal 2>&1 | head -4 | sed 's/^/  /'
    echo "crates crypto effectivement utilisées par russh :"
    cargo tree --no-default-features --features "$be" -e normal --depth 2 2>/dev/null | sed -n '/── russh v0.65.4/,/^├── sha2/p' \
      | grep -E 'aws-lc|ring|dalek|ml-kem|p256|p384|p521|rsa |sha1|sha2|aes |chacha|hmac|curve|ecdsa|ssh-key' | grep '^│' | sed 's/^/  /'
  done
} 2>&1 | tee -a "$EV/p01-build.txt"

echo "== Fixtures + sshd ==" | tee "$EV/env.txt"
"$ROOT/scripts/gen-fixtures.sh" >"$EV/fixtures.txt" 2>&1 || { cat "$EV/fixtures.txt"; exit 1; }
"$ROOT/scripts/sshd-up.sh" 2>&1 | tee -a "$EV/env.txt"
{ rustc --version; cargo --version; uname -sm; } | tee -a "$EV/env.txt"

for be in backend-aws-lc backend-ring; do
  echo "== Tests live (russh + $be) ==" | tee "$EV/tests-$be.txt"
  SPIKE_LIVE=1 cargo test --no-default-features --features "$be,openssl-static" \
      --test m1 -- --nocapture --test-threads=1 2>&1 \
    | grep -vE '^(warning|\s+-->|\s*\|)' | tee -a "$EV/tests-$be.txt"
  [ "${PIPESTATUS[0]}" -eq 0 ] || status=1
done
cargo test --lib -q 2>&1 | tail -2

for p in 22 2222 2223 2224 2225 2226; do
  docker exec russh-spike-sshd cat "/var/log/sshd-$p.log" > "$EV/sshd-$p.log" 2>/dev/null
done
[ "${KEEP_SSHD:-0}" = 1 ] || "$ROOT/scripts/sshd-down.sh"
echo "== Terminé (status=$status) ; preuves dans $EV =="
exit $status
