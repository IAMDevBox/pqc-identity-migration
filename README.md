# Post-Quantum Cryptography Migration for Identity Infrastructure

Runnable reference implementation for migrating OAuth/OIDC, SAML, and TLS identity
infrastructure to NIST post-quantum cryptography (ML-KEM / FIPS 203, ML-DSA / FIPS 204)
ahead of the U.S. federal government's December 31, 2030 PQC migration deadline
(Executive Order, June 2026).

This repo follows the 5-phase migration sequence — **TLS first, signatures second** —
with working configs and scripts for each phase, plus a standalone PQC compliance
scanner that isn't in the source article.

> **Full tutorial**: [Post-Quantum Cryptography Migration for Identity Infrastructure: 2026 Developer Guide](https://iamdevbox.com/posts/post-quantum-cryptography-migration-identity-infrastructure-2026/) on [IAMDevBox.com](https://iamdevbox.com)

## Why identity infrastructure first

TLS certificates, SAML signing certs, and OAuth client secrets have multi-year
lifetimes. Traffic encrypted with RSA/ECDH today can be harvested now and decrypted
retroactively once cryptographically relevant quantum computers exist
("harvest now, decrypt later" — HNDL). Identity systems are the highest-value HNDL
target because compromising an IdP or authorization server yields persistent
downstream access.

## Repo structure

```
01-hybrid-tls/            Nginx + HAProxy configs for hybrid X25519+ML-KEM TLS
02-keycloak-mldsa/        Keycloak 26+ ML-DSA JWT signing via Bouncy Castle FIPS
03-saml-cert-migration/   Dual-key SAML IdP certificate rollover scripts
04-dual-key-validation/   Python JWT validator supporting both RSA and ML-DSA kids
05-compliance-scanner/    Scan any IdP endpoint's TLS + JWKS for PQC readiness
```

Each phase directory is runnable independently — you don't need to complete phase 1
before trying phase 5.

### 01. Hybrid post-quantum TLS

Nginx (OpenSSL 3.3+ / liboqs) and HAProxy 2.9+ configs enabling hybrid
`X25519Kyber768` key exchange with classical fallback. See
[`01-hybrid-tls/README.md`](01-hybrid-tls/README.md).

### 02. Keycloak ML-DSA JWT signing

Scripted setup for a Bouncy Castle FIPS `KeyProvider` in Keycloak 26+, generating
an ML-DSA-44 BCFKS keystore and registering it as a realm signing key alongside
your existing RSA key. See [`02-keycloak-mldsa/README.md`](02-keycloak-mldsa/README.md).

### 03. SAML IdP certificate migration

Dual-key rollover script: generate an ML-DSA SAML signing certificate, publish it
in IdP metadata alongside the existing RSA cert, and track SP validation before
retiring the classical key. See [`03-saml-cert-migration/README.md`](03-saml-cert-migration/README.md).

### 04. Dual-key token validation

Drop-in Python middleware that validates JWTs signed with either RSA-256 or
ML-DSA-44 based on the `kid` header, and emits a metric per algorithm so you can
track PQC adoption ratio across your client fleet. See
[`04-dual-key-validation/README.md`](04-dual-key-validation/README.md).

### 05. PQC compliance scanner

A standalone CLI (not covered in the article) that scans a live IdP endpoint and
reports against the 2030 compliance checklist: hybrid TLS group support, JWKS
algorithm inventory, and certificate signature algorithm. See
[`05-compliance-scanner/README.md`](05-compliance-scanner/README.md).

```bash
python3 05-compliance-scanner/pqc_scan.py https://keycloak.example.com
```

```
PQC Compliance Scan: keycloak.example.com
========================================
[✓] TLS 1.3 hybrid PQC group offered   : X25519Kyber768Draft00
[✗] JWKS contains ML-DSA key           : only RS256 found
[✓] Certificate chain reachable        : 2 certs
[!] Signature algorithm                : sha256WithRSAEncryption (classical)

Readiness: 1/3 checks passed — TLS ready, signing migration not started.
```

## Standards referenced

| Standard | Algorithm | Use case |
|---|---|---|
| FIPS 203 | ML-KEM (CRYSTALS-Kyber) | TLS key exchange |
| FIPS 204 | ML-DSA (CRYSTALS-Dilithium) | JWT / SAML / certificate signing |
| FIPS 205 | SLH-DSA (SPHINCS+) | Low-frequency signing (CA roots) — avoid for JWT/SAML due to 8-49KB signature size |

## Related reading on IAMDevBox.com

- [Post-Quantum Cryptography Migration for Identity Infrastructure](https://iamdevbox.com/posts/post-quantum-cryptography-migration-identity-infrastructure-2026/) — the full tutorial this repo implements
- [Post-Quantum IAM for AI Agents](https://iamdevbox.com/posts/post-quantum-identity-and-access-management-for-ai-agents/) — PQC in the context of agentic identity
- [mTLS Certificate Authentication for Microservices in Kubernetes](https://iamdevbox.com/posts/mtls-certificate-authentication-microservices-kubernetes/) — where PQC mTLS matters most for service-to-service auth
- [OAuth 2.0 Security Best Practices](https://iamdevbox.com/posts/oauth-21-security-best-practices-mandatory-pkce-and-token-binding/) — token lifecycle management during the migration window
- [Keycloak Complete Guide](https://iamdevbox.com/posts/keycloak-complete-guide-open-source-iam-platform/) — general Keycloak reference

## License

MIT
