#!/usr/bin/env bash
# Télécharge et VÉRIFIE les sources tierces dans third_party/ (ignoré par git).
#
# OpenSSH portable : les sites openbsd.org (archive + .asc) sont bloqués par le
# pare-feu du bac à sable. On prend donc le TAG git signé sur GitHub et on
# vérifie une chaîne de confiance complète :
#   1. InRelease d'Ubuntu (clé d'archive Ubuntu, déjà de confiance sur la machine)
#      -> Sources.xz (SHA-256) -> openssh_*.debian.tar.xz (SHA-256)
#      -> debian/upstream/signing-key.asc = clé PGP de release de Damien Miller
#   2. .git_allowed_signers.asc (PGP, clé de release) signe .git_allowed_signers
#   3. .git_allowed_signers authentifie la signature SSH du tag V_X_Y_PZ
#
# OpenSSL 3.5.x : archive de release GitHub + SHA-256 publiée à côté. La
# signature PGP (.asc) est téléchargée mais la clé de signature courante
# (C46ED3F2…) n'est disponible par aucun canal autorisé ici : non vérifiée.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OSSL_VER=${OSSL_VER:-3.5.10}
OPENSSH_TAG=${OPENSSH_TAG:-V_10_6_P2}
UBU=${UBU:-http://ports.ubuntu.com/ubuntu-ports}
UBU_SUITE=${UBU_SUITE:-resolute}
T="$ROOT/third_party"; mkdir -p "$T/src" "$T/verify"; cd "$T"

# --- OpenSSL --------------------------------------------------------------
for f in openssl-$OSSL_VER.tar.gz openssl-$OSSL_VER.tar.gz.sha256 openssl-$OSSL_VER.tar.gz.asc; do
  [ -f "$f" ] || curl -fsSLO "https://github.com/openssl/openssl/releases/download/openssl-$OSSL_VER/$f"
done
echo "$(cut -d' ' -f1 "openssl-$OSSL_VER.tar.gz.sha256")  openssl-$OSSL_VER.tar.gz" | sha256sum -c -
[ -d "src/openssl-$OSSL_VER" ] || tar xzf "openssl-$OSSL_VER.tar.gz" -C src

# --- Clé de release OpenSSH, via l'archive Ubuntu signée -------------------
V="$T/verify"; cd "$V"
curl -fsSO "$UBU/dists/$UBU_SUITE/InRelease"
gpgv --keyring /usr/share/keyrings/ubuntu-archive-keyring.gpg InRelease
want=$(grep -E ' main/source/Sources.xz$' InRelease | tail -1 | awk '{print $1}')
curl -fsS -o Sources.xz "$UBU/dists/$UBU_SUITE/main/source/Sources.xz"
echo "$want  Sources.xz" | sha256sum -c -
xz -dc Sources.xz > Sources
line=$(awk '/^Package: openssh$/{p=1} p&&/^$/{exit} p' Sources | grep -E '^ [0-9a-f]{64} .*\.debian\.tar\.xz$' | sed -n 1p)
deb_sha=$(echo "$line" | awk '{print $1}'); deb_tar=$(echo "$line" | awk '{print $3}')
curl -fsSO "$UBU/pool/main/o/openssh/$deb_tar"
echo "$deb_sha  $deb_tar" | sha256sum -c -
tar xJf "$deb_tar" debian/upstream/signing-key.asc
gpg --dearmor < debian/upstream/signing-key.asc > openssh-release.gpg
cp debian/upstream/signing-key.asc "$T/openssh-release-keys-from-ubuntu.asc"

# --- OpenSSH portable : tag signé --------------------------------------------
cd "$T/src"
D="openssh-portable-$OPENSSH_TAG"
[ -d "$D" ] || git clone -q --depth 1 --branch "$OPENSSH_TAG" https://github.com/openssh/openssh-portable.git "$D"
cd "$D"
gpgv --keyring "$V/openssh-release.gpg" .git_allowed_signers.asc .git_allowed_signers
git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile="$PWD/.git_allowed_signers" verify-tag "$OPENSSH_TAG"
git rev-parse HEAD
echo "sources vérifiées"
