# 02. Keycloak ML-DSA JWT Signing

Add an ML-DSA-44 (FIPS 204) signing key to Keycloak 26+ using the Bouncy Castle
FIPS provider, running alongside your existing RSA key.

## Files

- `setup.sh` — generates a BCFKS keystore with an ML-DSA-44 key pair
- `verify_token_alg.sh` — fetches a client-credentials token and confirms the `alg`
  header

## Prerequisites

1. Keycloak 26+
2. `bc-fips-2.0.0.jar` and `bctls-fips-2.0.19.jar` downloaded from
   [bouncycastle.org/fips-java](https://www.bouncycastle.org/fips-java/) and
   copied into `$KEYCLOAK_HOME/providers/`
3. `keytool` (bundled with your JDK) and `jq` on the machine running `setup.sh`

## Usage

```bash
KEYCLOAK_HOME=/opt/keycloak ./setup.sh
```

Then register the generated keystore in **Admin Console → Realm Settings → Keys →
Providers → Add provider → java-keystore** (exact fields printed at the end of
`setup.sh`).

Confirm it's live:

```bash
./verify_token_alg.sh https://keycloak.example.com master test-client secret
```

Expected output: `alg: ML-DSA-44` for newly issued tokens. Existing RSA-signed
tokens remain valid — Keycloak looks up the verification key by the token's `kid`
header, so both algorithms coexist without breaking already-issued sessions.

## Next

For SAML-based relying parties, see
[`03-saml-cert-migration`](../03-saml-cert-migration/). For token validation
middleware that handles both algorithms, see
[`04-dual-key-validation`](../04-dual-key-validation/).
