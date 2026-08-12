# 04. Dual-Key Token Validation

Python middleware that validates JWTs signed with either a classical algorithm
(RS256/ES256) or a post-quantum algorithm (ML-DSA-44/65/87), resolving the
verification key from JWKS by the token's `kid` header. Tracks the ratio of
PQC-signed tokens seen over time so you can measure client-side migration
progress without guessing.

This goes beyond the article's `metrics.increment()` sketch: real JWKS caching
with TTL, explicit rejection of unsupported/`none` algorithms, and expired-claim
handling — the parts that actually matter in production.

## Files

- `validator.py` — `DualKeyValidator` class
- `test_validator.py` — unit tests (RS256 path; see below for the ML-DSA note)
- `requirements.txt`

## Install

```bash
pip install -r requirements.txt
```

## Usage

```python
from validator import DualKeyValidator, TokenValidationError

validator = DualKeyValidator(
    jwks_url="https://keycloak.example.com/realms/master/protocol/openid-connect/certs"
)

try:
    claims = validator.validate(token, audience="my-api")
except TokenValidationError as exc:
    # log and reject — never fail open on a validation error
    raise

print(validator.algorithm_counts)       # Counter({'RS256': 41, 'ML-DSA-44': 9})
print(validator.pqc_adoption_ratio())   # 0.18
```

## Run tests

```bash
pytest test_validator.py -v
```

## Note on ML-DSA test coverage

The unit tests exercise the classical (RS256) path directly since it's broadly
available via `cryptography`. ML-DSA signing requires `cryptography>=43.0`'s PQC
module (see the main article's Python example) — to test the PQC path end-to-end,
point `DualKeyValidator` at a live Keycloak instance configured per
[`02-keycloak-mldsa`](../02-keycloak-mldsa/) and validate a real token from it.

## Next

See [`05-compliance-scanner`](../05-compliance-scanner/) to check whether a given
IdP endpoint is even offering PQC algorithms in its JWKS before you build against it.
