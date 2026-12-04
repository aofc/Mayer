#!/bin/bash
# Copie les fixtures (montées en lecture seule sur /fixtures) avec les bons
# droits, puis lance une instance sshd par configuration.
set -euo pipefail
install -m 600 /fixtures/ssh_host_* /etc/ssh/keys/
chmod 644 /etc/ssh/keys/*.pub
install -m 644 /fixtures/user_ca.pub /etc/ssh/keys/user_ca.pub
install -m 644 /fixtures/authorized_keys /etc/ssh/authorized_keys/spike
/usr/sbin/sshd -V 2>&1 | tee /var/log/sshd-version.txt
for conf in /etc/ssh/spike/sshd_[0-9]*.conf; do
  port=$(basename "$conf" .conf); port=${port#sshd_}; port=${port%%_*}
  /usr/sbin/sshd -t -f "$conf"
  /usr/sbin/sshd -D -f "$conf" -E "/var/log/sshd-$port.log" &
done
wait -n
