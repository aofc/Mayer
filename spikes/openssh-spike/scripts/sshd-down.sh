#!/usr/bin/env bash
for c in openssh-spike-sshd openssh-spike-sshd-ka; do docker rm -f "$c" >/dev/null 2>&1 || true; done
