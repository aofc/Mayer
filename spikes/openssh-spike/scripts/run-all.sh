#!/usr/bin/env bash
# Rejoue tout le spike et range les sorties dans evidence/.
#   1. sources vérifiées (OpenSSL 3.5.10, OpenSSH portable tag signé)
#   2. build : OpenSSL statique, ssh vanilla + ssh patché
#   3. audit nm (point 1)
#   4. binaires Rust (coffre, serveur malveillant, démonstrateur)
#   5. fixtures, sshd Docker (OpenSSH 10.2)
#   6. tests : partie 1 (11 points), partie 2 (encadrement), partie 3 (pilotage)
#   7. journaux sshd copiés, conteneurs arrêtés
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
E="$ROOT/evidence"; mkdir -p "$E"; cd "$ROOT"
{ uname -a; cargo --version; docker --version; echo "Landlock ABI : $(python3 -c 'import ctypes;print(ctypes.CDLL(None).syscall(444,None,0,1))')"; echo "LSM : $(cat /sys/kernel/security/lsm 2>/dev/null)"; bwrap --version; } > "$E/env.txt"
scripts/fetch-deps.sh > "$E/fetch-deps.txt" 2>&1
scripts/build-deps.sh > "$E/build-deps.txt" 2>&1
scripts/p01-crypto-audit.sh > "$E/p01-crypto-audit.txt" 2>&1
cargo build -q 2>&1 | tee "$E/cargo-build.txt"
scripts/gen-fixtures.sh > "$E/fixtures.txt" 2>&1
scripts/sshd-up.sh > "$E/sshd-up.txt" 2>&1
trap 'scripts/sshd-down.sh' EXIT
rc=0
for t in p1_points p2_encadrement p3_pilotage; do
  cargo test -q --test "$t" -- --test-threads=1 --nocapture > "$E/tests-$t.txt" 2>&1 || rc=1
  grep -E '^test |test result' "$E/tests-$t.txt" || true
done
for p in 22 2222 2223 2224 2225 2226; do
  docker exec openssh-spike-sshd cat "/var/log/sshd-$p.log" > "$E/sshd-$p.log" 2>/dev/null || true
done
cp target/spike-tmp/p02/ssh_config "$E/ssh_config.exemple" 2>/dev/null || true
docker exec openssh-spike-sshd-ka cat /var/log/sshd-22.log > "$E/sshd-ka-22.log" 2>/dev/null || true
exit $rc
