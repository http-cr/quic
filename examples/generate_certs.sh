#!/bin/bash
# Generate self-signed certificates for testing QUIC server

set -e

CERT_DIR="$(cd "$(dirname "$0")" && pwd)/certs"
mkdir -p "$CERT_DIR"

echo "Generating self-signed certificate for localhost..."

# Generate private key
openssl genrsa -out "$CERT_DIR/server.key" 2048

# Generate certificate
openssl req -new -x509 -key "$CERT_DIR/server.key" -out "$CERT_DIR/server.crt" -days 365 \
  -subj "/C=US/ST=Test/L=Test/O=Test/CN=localhost"

echo "Certificates generated:"
echo "  Key: $CERT_DIR/server.key"
echo "  Cert: $CERT_DIR/server.crt"