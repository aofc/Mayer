#!/usr/bin/env bash
# Génère toutes les clés, AC et certificats du spike dans ./fixtures.
# Requiert ssh-keygen (OpenSSH >= 8.x) et cargo.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
F="$ROOT/fixtures"
rm -rf "$F"; mkdir -p "$F"; cd "$F"
kg() { ssh-keygen -q -N '' "$@"; }
sign() { ssh-keygen -q "$@"; }

# --- Clés utilisateur ------------------------------------------------------
kg -t ed25519 -C user-ed25519       -f user_ed25519     # installée dans authorized_keys
kg -t ed25519 -C user-not-installed -f user_unknown     # jamais installée
kg -t ed25519 -C user-cert-only     -f user_certkey     # pas dans authorized_keys : cert seulement

# --- AC utilisateur + certificats -----------------------------------------
kg -t ed25519 -C user-ca  -f user_ca
kg -t ed25519 -C rogue-ca -f rogue_ca
for v in short expired wrongprinc rogue; do
  cp user_certkey "user_cert_$v"; cp user_certkey.pub "user_cert_$v.pub"
done
sign -s user_ca  -I spike-short-lived -n spike -V -1m:+10m user_cert_short.pub      # 11 minutes
sign -s user_ca  -I spike-expired     -n spike -V -2h:-1h  user_cert_expired.pub
sign -s user_ca  -I spike-wrong-princ -n root  -V -1m:+10m user_cert_wrongprinc.pub
sign -s rogue_ca -I spike-rogue       -n spike -V -1m:+10m user_cert_rogue.pub

# --- Clés d'hôte, AC d'hôte, certificat d'hôte ----------------------------
kg -t ed25519        -f ssh_host_ed25519_key
kg -t ecdsa -b 256   -f ssh_host_ecdsa_key
kg -t rsa   -b 2048  -f ssh_host_rsa2048_key
kg -t rsa   -b 3072  -f ssh_host_rsa3072_key
kg -t ed25519 -C host-ca       -f host_ca
kg -t ed25519 -C rogue-host-ca -f rogue_host_ca
sign -s host_ca -h -I sshd-spike-host -n sshd.spike.test -V -5m:+1h ssh_host_ed25519_key.pub

# --- authorized_keys (clé ed25519 + 2 clés FIDO2 virtuelles) ---------------
cat user_ed25519.pub > authorized_keys
(cd "$ROOT" && cargo run -q --bin russh-spike -- sk-pubkeys) >> authorized_keys

# --- known_hosts côté client ----------------------------------------------
P='sshd.spike.test,[sshd.spike.test]:*'
echo "@cert-authority $P $(cat host_ca.pub)"       > known_hosts_ca
echo "@cert-authority $P $(cat rogue_host_ca.pub)" > known_hosts_rogue_ca
echo "$P $(cut -d' ' -f1,2 ssh_host_ed25519_key.pub)" > known_hosts_plain

ssh-keygen -L -f user_cert_short-cert.pub
ssh-keygen -L -f ssh_host_ed25519_key-cert.pub
echo "fixtures OK dans $F"
