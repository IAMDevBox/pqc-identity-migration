# 05. PQC Compliance Scanner

A standalone CLI — not covered in the source article — that scans a live identity
provider endpoint and reports readiness against the 2030 PQC compliance checklist:

1. **Hybrid TLS**: does the TLS handshake offer `X25519Kyber768Draft00`?
2. **JWKS**: does the JWKS document advertise any ML-DSA signing keys?
3. **Certificate**: what signature algorithm does the leaf TLS certificate use?

## Usage

```bash
python3 pqc_scan.py https://keycloak.example.com
```

```
PQC Compliance Scan: keycloak.example.com
========================================
[✓] TLS 1.3 hybrid PQC group offered   : Server Temp Key: X25519Kyber768, 1184 bits
[✗] JWKS contains ML-DSA key           : algorithms advertised: ['RS256']
[✗] Signature algorithm                : Signature Algorithm: sha256WithRSAEncryption

Readiness: 1/3 checkable items passed
```

Custom JWKS path (defaults to Keycloak's `/realms/master/protocol/openid-connect/certs`):

```bash
python3 pqc_scan.py auth.example.com --jwks-path /.well-known/jwks.json
```

## Requirements

- Python 3.9+, standard library only (no pip install needed)
- `openssl` on `PATH`. For check #1 to actually detect PQC support (rather than
  reporting "not supported by local openssl"), your local `openssl` needs the
  [OQS provider](https://github.com/open-quantum-safe/liboqs) — same requirement
  as the server side in [`01-hybrid-tls`](../01-hybrid-tls/).

## Reading the output

- `✓` — check passed
- `✗` — check failed / not PQC-ready
- `!` — inconclusive (couldn't determine, e.g. local `openssl` lacks OQS support,
  or JWKS endpoint unreachable) — never treated as a pass or fail

Run this against your own IdP before and after each migration phase
(`01` through `04` in this repo) to track concrete progress instead of just
following the checklist by hand.
