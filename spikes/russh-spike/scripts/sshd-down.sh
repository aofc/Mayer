#!/usr/bin/env bash
for c in russh-spike-sshd russh-spike-sshd-ka; do docker rm -f "$c" >/dev/null 2>&1 || true; done
