#!/usr/bin/env bash
# Démarre les sshd OpenSSH 10.2 du spike en RÉUTILISANT l'image du spike russh
# (russh-spike-sshd:openssh10, construite depuis spikes/russh-spike/docker si absente).
# Ports hôte : 230xx (le spike russh utilise 220xx, les deux peuvent coexister).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
IMG=russh-spike-sshd:openssh10
docker image inspect "$IMG" >/dev/null 2>&1 || docker build -q -t "$IMG" "$ROOT/../russh-spike/docker" >/dev/null
for c in libssh-spike-sshd libssh-spike-sshd-ka; do docker rm -f "$c" >/dev/null 2>&1 || true; done
docker run -d --name libssh-spike-sshd --hostname sshd.spike.test \
  -v "$ROOT/fixtures:/fixtures:ro" \
  -p 127.0.0.1:23022:22 -p 127.0.0.1:23222:2222 -p 127.0.0.1:23223:2223 \
  -p 127.0.0.1:23224:2224 -p 127.0.0.1:23225:2225 -p 127.0.0.1:23226:2226 \
  "$IMG" >/dev/null
docker run -d --name libssh-spike-sshd-ka --hostname sshd.spike.test \
  -v "$ROOT/fixtures:/fixtures:ro" -p 127.0.0.1:23122:22 "$IMG" >/dev/null
for p in 23022 23222 23223 23224 23225 23226 23122; do
  for i in $(seq 1 50); do
    (exec 3<>/dev/tcp/127.0.0.1/$p) 2>/dev/null && break; sleep 0.2
  done
done
docker exec libssh-spike-sshd cat /var/log/sshd-version.txt
