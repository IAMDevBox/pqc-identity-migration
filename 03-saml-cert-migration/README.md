# 03. SAML IdP Certificate Migration

Dual-key rollover for SAML signing certificates: generate an ML-DSA certificate,
publish it alongside your existing RSA/EC certificate in IdP metadata, and track
which relying parties (SPs) have confirmed they validate the new algorithm before
retiring the classical key.

## Files

- `generate_pqc_cert.sh` — generates an ML-DSA-44 self-signed SAML signing cert
  (swap for your CA's issuance flow in production)
- `rollover_checklist.sh` — a small stateful tracker for which SPs have confirmed
  PQC assertion validation, so you know when it's safe to remove the RSA cert

## Usage

```bash
./generate_pqc_cert.sh "SAML IdP PQC Signing" Corp US

./rollover_checklist.sh add sp1.example.com
./rollover_checklist.sh add sp2.example.com
./rollover_checklist.sh confirm sp1.example.com
./rollover_checklist.sh status
```

```
SAML PQC cert rollover: 1/2 SPs confirmed

sp1.example.com  confirmed
sp2.example.com  pending
```

## Migration steps this maps to

1. Generate the ML-DSA certificate (`generate_pqc_cert.sh`)
2. Add it to IdP metadata **alongside** the existing RSA cert — do not remove RSA yet
3. Update each SP's trusted-certificates config to accept both
4. Track confirmation per-SP (`rollover_checklist.sh add` / `confirm`)
5. Once `status` shows all SPs confirmed, remove the RSA certificate

For ForgeRock AM specifically, add the new certificate under:
`Admin Console → Realms → Federation → SAML 2.0 → Signing and Encryption → Add New Signing Certificate`

## Next

See [`04-dual-key-validation`](../04-dual-key-validation/) for the OAuth/JWT-side
equivalent of this dual-key approach.
