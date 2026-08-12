# 01. Hybrid Post-Quantum TLS

Deploy hybrid TLS key exchange (classical ECDH + ML-KEM/Kyber768) in front of your
identity provider. This is phase 1 of the migration because it protects against
"harvest now, decrypt later" immediately, with no changes to your IdP's signing
keys or client libraries.

## Files

- `nginx.conf` — hybrid `ssl_ecdh_curve` config for Nginx + OQS provider
- `haproxy.cfg` — hybrid `ssl-default-bind-curves` config for HAProxy 2.9+

## Prerequisites

OpenSSL 3.3+ built with the [Open Quantum Safe](https://github.com/open-quantum-safe/liboqs)
provider:

```bash
apt-get install liboqs-dev
```

## Verify

```bash
openssl s_client -connect your-idp.example.com:443 \
  -groups X25519Kyber768Draft00:X25519 2>&1 | grep "Server Temp Key"
# Expected: Server Temp Key: X25519Kyber768, 1184 bits
```

If the server key exchange group falls back to `X25519` alone, the OQS provider
isn't loaded correctly — check `openssl list -providers` includes `oqsprovider`.

## Next

Once hybrid TLS is confirmed live, move to
[`02-keycloak-mldsa`](../02-keycloak-mldsa/) to migrate JWT signing.
