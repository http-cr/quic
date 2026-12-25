#!/usr/bin/env bash
# Regenerates the certificates used by the specs and tools. The keys are test
# data only.
set -euo pipefail
cd "$(dirname "$0")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$1"; }
issue() { # file subject subject-alternative-name
  key "$1.key"
  openssl req -new -key "$1.key" -subj "/CN=$2" -out "$tmp/$1.csr"
  printf 'subjectAltName=%s\n' "$3" > "$tmp/$1.ext"
  openssl x509 -req -in "$tmp/$1.csr" -CA ca.crt -CAkey "$tmp/ca.key" -set_serial "0x$(openssl rand -hex 8)" \
    -days 36500 -extfile "$tmp/$1.ext" -out "$1.crt"
}

key "$tmp/ca.key"
openssl req -x509 -key "$tmp/ca.key" -subj "/CN=quic spec CA" -days 36500 -out ca.crt
issue server localhost "DNS:localhost,DNS:server.example,IP:127.0.0.1,IP:::1"
issue other other.example "DNS:other.example,DNS:*.wild.example"
issue client client.example "DNS:client.example"
