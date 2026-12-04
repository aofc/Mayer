#!/usr/bin/env bash
# Construit l'image et démarre les conteneurs sshd du spike.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
IMG=russh-spike-sshd:openssh10
docker build -q -t "$IMG" "$ROOT/docker" >/dev/null
for c in russh-spike-sshd russh-spike-sshd-ka; do docker rm -f "$c" >/dev/null 2>&1 || true; done
docker run -d --name russh-spike-sshd --hostname sshd.spike.test \
  -v "$ROOT/fixtures:/fixtures:ro" \
  -p 127.0.0.1:22022:22 -p 127.0.0.1:22222:2222 -p 127.0.0.1:22223:2223 \
  -p 127.0.0.1:22224:2224 -p 127.0.0.1:22225:2225 -p 127.0.0.1:22226:2226 \
  "$IMG" >/dev/null
# Conteneur séparé pour le test « pair mort » (docker pause).
docker run -d --name russh-spike-sshd-ka --hostname sshd.spike.test \
  -v "$ROOT/fixtures:/fixtures:ro" -p 127.0.0.1:22122:22 "$IMG" >/dev/null
for p in 22022 22222 22223 22224 22225 22226 22122; do
  for i in $(seq 1 50); do
    (exec 3<>/dev/tcp/127.0.0.1/$p) 2>/dev/null && break; sleep 0.2
  done
done
docker exec russh-spike-sshd cat /var/log/sshd-version.txt
