#!/usr/bin/env bash
# Writes the e2e suite's test certificates into DIR, made fresh on each run so
# no key is ever committed (RC-611's external MCP server cases):
#
#   agent-ca.crt              the CA only the external-server agents trust, by
#                             their NODE_EXTRA_CA_CERTS: in no system bundle,
#                             not in probeCa
#   mcp.crt, mcp.key          mock_mcp.py's https port, for every EXTERNAL_HOSTS name
#   registry-ca.crt           the mock registry's CA, which only gke-scan trusts
#                             (up.sh points its SSL_CERT_FILE at it)
#   registry.crt, registry.key
#
#   tests/e2e/kind/certs.sh DIR
set -euo pipefail

dir="$1"
here="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$dir"
cd "$dir"

hosts="$(python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); import mock_mcp; print(" ".join(mock_mcp.EXTERNAL_HOSTS.values()))' "$here")"
registry="$(python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); import mock_image; print(mock_image.REGISTRY)' "$here")"
# A year: up.sh keeps these for as long as the cluster runs, and a kept local
# cluster outliving its certificates would report every external case BLIND.
days=365

ca() {  # name, subject
  openssl req -x509 -newkey rsa:2048 -nodes -days "$days" -subj "/CN=$2" \
    -keyout "$1.key" -out "$1.crt" -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" -addext "subjectKeyIdentifier=hash" 2>/dev/null
}

leaf() {  # name, ca, names...
  local name="$1" issuer="$2"
  shift 2
  local san
  san="$(printf 'DNS:%s,' "$@")"
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$1" -keyout "$name.key" -out "$name.csr" 2>/dev/null
  # Key identifiers named rather than left to the CLI's defaults: Python 3.13's
  # default context verifies with VERIFY_X509_STRICT, which refuses a leaf with
  # no Authority Key Identifier, and LibreSSL and OpenSSL 4 add none unasked.
  printf 'subjectAltName=%s\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n' \
    "${san%,}" > "$name.ext"
  openssl x509 -req -in "$name.csr" -CA "$issuer.crt" -CAkey "$issuer.key" -CAcreateserial \
    -days "$days" -extfile "$name.ext" -out "$name.crt" 2>/dev/null
  rm -f "$name.csr" "$name.ext"
}

ca agent-ca "railmon e2e agent CA"
ca registry-ca "railmon e2e registry CA"
# shellcheck disable=SC2086
leaf mcp agent-ca $hosts
leaf registry registry-ca "$registry"
rm -f agent-ca.key registry-ca.key ./*.srl
chmod 0644 ./*.key
