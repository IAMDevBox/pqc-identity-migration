#!/usr/bin/env bash
# Decode a Keycloak client-credentials JWT header and print the signing algorithm,
# to confirm ML-DSA keys are actually being selected after setup.sh.
#
# Usage: ./verify_token_alg.sh https://keycloak.example.com master test-client secret

set -euo pipefail

KC_BASE_URL="${1:?Usage: $0 <keycloak-base-url> <realm> <client-id> <client-secret>}"
REALM="${2:?Missing realm}"
CLIENT_ID="${3:?Missing client id}"
CLIENT_SECRET="${4:?Missing client secret}"

TOKEN=$(curl -sf -X POST \
  "${KC_BASE_URL}/realms/${REALM}/protocol/openid-connect/token" \
  -d "client_id=${CLIENT_ID}" \
  -d "client_secret=${CLIENT_SECRET}" \
  -d "grant_type=client_credentials" \
  | jq -r '.access_token')

if [ -z "${TOKEN}" ] || [ "${TOKEN}" = "null" ]; then
  echo "ERROR: failed to obtain a token — check credentials and realm" >&2
  exit 1
fi

HEADER=$(echo "${TOKEN}" | cut -d. -f1 | base64 -d 2>/dev/null || echo "${TOKEN}" | cut -d. -f1 | base64 --decode)
echo "${HEADER}" | jq .

ALG=$(echo "${HEADER}" | jq -r '.alg')
if [[ "${ALG}" == ML-* ]]; then
  echo "✓ Token signed with post-quantum algorithm: ${ALG}"
else
  echo "✗ Token signed with classical algorithm: ${ALG} (ML-DSA key not yet prioritized)"
fi
