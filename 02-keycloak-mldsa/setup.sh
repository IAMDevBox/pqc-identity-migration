#!/usr/bin/env bash
# Set up ML-DSA (FIPS 204) JWT signing in Keycloak 26+ via Bouncy Castle FIPS.
#
# This adds an ML-DSA-44 signing key ALONGSIDE your existing RSA key —
# it does not remove or disable RSA signing. Keycloak selects keys by
# priority and clients validate using the `kid` header, so this is safe
# to run in production during a migration window.
#
# Usage: KEYCLOAK_HOME=/opt/keycloak ./setup.sh

set -euo pipefail

KEYCLOAK_HOME="${KEYCLOAK_HOME:?Set KEYCLOAK_HOME to your Keycloak install dir}"
BC_FIPS_VERSION="2.0.0"
BCTLS_FIPS_VERSION="2.0.19"
KEYSTORE_DIR="${KEYCLOAK_HOME}/pqc-keys"
KEYSTORE_PATH="${KEYSTORE_DIR}/ml-dsa-keystore.bcfks"
KEY_ALIAS="ml-dsa-signing-key"

echo "==> Checking for Bouncy Castle FIPS provider jars"
if [ ! -f "${KEYCLOAK_HOME}/providers/bc-fips-${BC_FIPS_VERSION}.jar" ]; then
  echo "ERROR: bc-fips-${BC_FIPS_VERSION}.jar not found in ${KEYCLOAK_HOME}/providers/"
  echo "Download from https://www.bouncycastle.org/fips-java/ and place it there, then re-run."
  exit 1
fi

echo "==> Creating keystore directory"
mkdir -p "${KEYSTORE_DIR}"

if [ -f "${KEYSTORE_PATH}" ]; then
  echo "==> Keystore already exists at ${KEYSTORE_PATH}, skipping generation"
else
  echo "==> Generating ML-DSA-44 BCFKS keystore"
  read -rsp "Keystore password: " KEYSTORE_PASS
  echo
  keytool -genkeypair \
    -alias "${KEY_ALIAS}" \
    -keyalg ML-DSA-44 \
    -keystore "${KEYSTORE_PATH}" \
    -storepass "${KEYSTORE_PASS}" \
    -storetype BCFKS \
    -provider org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider \
    -providerpath "${KEYCLOAK_HOME}/providers/bc-fips-${BC_FIPS_VERSION}.jar" \
    -dname "CN=Keycloak PQC Signing Key, O=Corp, C=US" \
    -validity 1095
fi

cat <<EOF

==> Keystore ready at ${KEYSTORE_PATH}

Next: register it in the Admin Console
  Realm Settings -> Keys -> Providers -> Add provider -> java-keystore

  Keystore:       ${KEYSTORE_PATH}
  Key Alias:      ${KEY_ALIAS}
  Algorithm:      ML-DSA-44
  Priority:       200   (higher than your existing RSA key's priority
                         makes ML-DSA the default for NEW tokens;
                         RSA remains valid for tokens already issued)

Verify with verify_token_alg.sh once configured.
EOF
