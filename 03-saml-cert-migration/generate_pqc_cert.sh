#!/usr/bin/env bash
# Generate an ML-DSA SAML IdP signing certificate for a dual-key rollover.
# Requires OpenSSL 3.3+ with the OQS provider (same prerequisite as 01-hybrid-tls).
#
# Usage: ./generate_pqc_cert.sh "SAML IdP PQC Signing" Corp US

set -euo pipefail

CN="${1:?Usage: $0 <common-name> <org> <country-code>}"
ORG="${2:?Missing org}"
COUNTRY="${3:?Missing 2-letter country code}"
OUT_DIR="${OUT_DIR:-./output}"

mkdir -p "${OUT_DIR}"

openssl req -x509 -newkey ml-dsa-44 \
  -keyout "${OUT_DIR}/saml-signing-key-pqc.pem" \
  -out "${OUT_DIR}/saml-signing-cert-pqc.pem" \
  -days 1095 \
  -subj "/CN=${CN}/O=${ORG}/C=${COUNTRY}" \
  -nodes

echo "==> Generated:"
echo "    ${OUT_DIR}/saml-signing-key-pqc.pem"
echo "    ${OUT_DIR}/saml-signing-cert-pqc.pem"
echo
echo "==> Verifying signature algorithm:"
openssl x509 -in "${OUT_DIR}/saml-signing-cert-pqc.pem" -text -noout | grep "Signature Algorithm"
echo
echo "Next: run ./rollover_checklist.sh to track the dual-key migration across SPs."
