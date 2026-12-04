#!/usr/bin/env bash
# Génère clés, AC et certificats de TEST dans ./fixtures (ignoré par git).
# Repris de spikes/libssh-spike/scripts/gen-fixtures.sh (mêmes noms de fichiers,
# donc mêmes configurations sshd), plus la clé d'hôte du serveur malveillant.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
F="$ROOT/fixtures"
KG="$ROOT/build/openssh/ssh-keygen"
rm -rf "$F"; mkdir -p "$F"; cd "$F"
kg() { "$KG" -q -N '' "$@"; }
sign() { "$KG" -q "$@"; }

# Clés utilisateur : détenues par le COFFRE, jamais lues par ssh.
kg -t ed25519 -C user-ed25519       -f user_ed25519
kg -t ed25519 -C user-not-installed -f user_unknown
kg -t ed25519 -C user-cert-only     -f user_certkey
# AC utilisateur + certificats
kg -t ed25519 -C user-ca  -f user_ca
kg -t ed25519 -C rogue-ca -f rogue_ca
for v in short expired wrongprinc rogue; do
  cp user_certkey "user_cert_$v"; cp user_certkey.pub "user_cert_$v.pub"
done
sign -s user_ca  -I spike-short-lived -n spike -V -1m:+10m user_cert_short.pub
sign -s user_ca  -I spike-expired     -n spike -V -2h:-1h  user_cert_expired.pub
sign -s user_ca  -I spike-wrong-princ -n root  -V -1m:+10m user_cert_wrongprinc.pub
sign -s rogue_ca -I spike-rogue       -n spike -V -1m:+10m user_cert_rogue.pub
# Clés d'hôte, AC d'hôte, certificat d'hôte
kg -t ed25519        -f ssh_host_ed25519_key
kg -t ecdsa -b 256   -f ssh_host_ecdsa_key
kg -t rsa   -b 2048  -f ssh_host_rsa2048_key
kg -t rsa   -b 3072  -f ssh_host_rsa3072_key
kg -t ed25519 -C host-ca       -f host_ca
kg -t ed25519 -C rogue-host-ca -f rogue_host_ca
sign -s host_ca -h -I sshd-spike-host -n sshd.spike.test -V -5m:+1h ssh_host_ed25519_key.pub
# Serveur malveillant (russh)
kg -t ed25519 -C evil-server -f evil_host_ed25519_key
# Clés FIDO2 virtuelles du coffre + authorized_keys
"$ROOT/target/debug/vault" sk-pubkeys > sk_pubkeys
sed -n 1p sk_pubkeys > sk_ed25519.pub
sed -n 2p sk_pubkeys > sk_ecdsa.pub
cat user_ed25519.pub sk_pubkeys > authorized_keys
# known_hosts (Mayer donne à chaque hôte un alias logique : HostKeyAlias)
A='sshd.spike.test'
echo "@cert-authority $A $(cat host_ca.pub)"         > known_hosts_ca
echo "@cert-authority $A $(cat rogue_host_ca.pub)"   > known_hosts_rogue_ca
echo "$A $(cut -d' ' -f1,2 ssh_host_ed25519_key.pub)"  > known_hosts_plain
{ echo "$A $(cut -d' ' -f1,2 ssh_host_ed25519_key.pub)"
  echo "$A $(cut -d' ' -f1,2 ssh_host_rsa2048_key.pub)"
  echo "$A $(cut -d' ' -f1,2 ssh_host_rsa3072_key.pub)"; } > known_hosts_all
echo "evil.spike.test $(cut -d' ' -f1,2 evil_host_ed25519_key.pub)" > known_hosts_evil
"$KG" -L -f ssh_host_ed25519_key-cert.pub | head -8
echo "fixtures OK dans $F"
