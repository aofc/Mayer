#!/usr/bin/env bash
# Démarre les sshd OpenSSH 10.2 avec la configuration de test du spike russh
# (copiée dans docker/, + Subsystem sftp ; image openssh-spike-sshd:openssh10,
# même base Alpine 3.23) et ses 6 configurations. Ports hôte 240xx (russh : 220xx, libssh : 230xx).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
IMG=openssh-spike-sshd:openssh10
docker image inspect "$IMG" >/dev/null 2>&1 || docker build -q -t "$IMG" "$ROOT/docker" >/dev/null
"$ROOT/scripts/sshd-down.sh"
docker run -d --name openssh-spike-sshd --hostname sshd.spike.test \
  -v "$ROOT/fixtures:/fixtures:ro" \
  -p 127.0.0.1:24022:22 -p 127.0.0.1:24222:2222 -p 127.0.0.1:24223:2223 \
  -p 127.0.0.1:24224:2224 -p 127.0.0.1:24225:2225 -p 127.0.0.1:24226:2226 \
  "$IMG" >/dev/null
# Second conteneur (pair mort : docker pause) et hôte de rebond (ProxyJump).
docker run -d --name openssh-spike-sshd-ka --hostname sshd.spike.test \
  -v "$ROOT/fixtures:/fixtures:ro" -p 127.0.0.1:24122:22 "$IMG" >/dev/null
for p in 24022 24222 24223 24224 24225 24226 24122; do
  for i in $(seq 1 50); do (exec 3<>/dev/tcp/127.0.0.1/$p) 2>/dev/null && break; sleep 0.2; done
done
docker exec openssh-spike-sshd cat /var/log/sshd-version.txt
echo "IP interne du sshd principal : $(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' openssh-spike-sshd)"
