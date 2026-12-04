#!/usr/bin/env bash
for c in libssh-spike-sshd libssh-spike-sshd-ka; do docker rm -f "$c" >/dev/null 2>&1 || true; done
