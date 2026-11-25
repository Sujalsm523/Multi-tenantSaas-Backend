#!/usr/bin/env sh
# Self-signed certificate for LOCAL development only.
# In production, use real certificates (Let's Encrypt / your cloud load balancer).
set -eu
mkdir -p certs
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout certs/server.key -out certs/server.crt \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
chmod 600 certs/server.key
echo "Wrote certs/server.crt and certs/server.key"
