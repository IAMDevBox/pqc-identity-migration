"""
Dual-key JWT validator for a post-quantum migration window.

Validates tokens signed with either a classical algorithm (RS256, ES256) or a
post-quantum algorithm (ML-DSA-44, ML-DSA-65), selecting the verification key by
the token's `kid` header against a cached JWKS document. Emits a per-algorithm
counter so you can track PQC adoption across your client fleet over time — this
is the "downgrade detection" idea from the source article, implemented as
something you can actually run rather than a metrics.increment() sketch.

Usage:
    from validator import DualKeyValidator

    validator = DualKeyValidator(jwks_url="https://keycloak.example.com/realms/master/protocol/openid-connect/certs")
    claims = validator.validate(token)
    print(validator.algorithm_counts)  # {'RS256': 41, 'ML-DSA-44': 9}
"""

from __future__ import annotations

import time
from collections import Counter
from dataclasses import dataclass, field

import jwt
from jwt import PyJWKClient
from jwt.exceptions import InvalidTokenError

CLASSICAL_ALGORITHMS = {"RS256", "RS384", "RS512", "ES256", "ES384"}
PQC_ALGORITHMS = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
SUPPORTED_ALGORITHMS = CLASSICAL_ALGORITHMS | PQC_ALGORITHMS


class TokenValidationError(Exception):
    """Raised when a token fails validation, wrapping the underlying PyJWT error."""


@dataclass
class DualKeyValidator:
    jwks_url: str
    jwks_cache_ttl_seconds: int = 300
    algorithm_counts: Counter = field(default_factory=Counter)
    _jwk_client: PyJWKClient | None = field(default=None, init=False, repr=False)
    _jwk_client_created_at: float = field(default=0.0, init=False, repr=False)

    def _client(self) -> PyJWKClient:
        now = time.monotonic()
        if self._jwk_client is None or (now - self._jwk_client_created_at) > self.jwks_cache_ttl_seconds:
            self._jwk_client = PyJWKClient(self.jwks_url, cache_keys=True)
            self._jwk_client_created_at = now
        return self._jwk_client

    def validate(self, token: str, *, audience: str | None = None) -> dict:
        """Validate a JWT and return its claims. Raises TokenValidationError on failure."""
        try:
            header = jwt.get_unverified_header(token)
        except InvalidTokenError as exc:
            raise TokenValidationError(f"malformed token header: {exc}") from exc

        alg = header.get("alg", "unknown")
        if alg not in SUPPORTED_ALGORITHMS:
            raise TokenValidationError(
                f"unsupported algorithm {alg!r} — expected one of {sorted(SUPPORTED_ALGORITHMS)}"
            )

        try:
            signing_key = self._client().get_signing_key_from_jwt(token)
        except Exception as exc:  # PyJWKClient raises several distinct exception types
            raise TokenValidationError(f"could not resolve signing key for kid={header.get('kid')}: {exc}") from exc

        try:
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=[alg],
                audience=audience,
                options={"require": ["exp", "iat"]},
            )
        except InvalidTokenError as exc:
            raise TokenValidationError(f"signature/claims validation failed: {exc}") from exc

        self.algorithm_counts[alg] += 1
        return claims

    def pqc_adoption_ratio(self) -> float:
        """Fraction of validated tokens so far that used a post-quantum algorithm."""
        total = sum(self.algorithm_counts.values())
        if total == 0:
            return 0.0
        pqc_count = sum(count for alg, count in self.algorithm_counts.items() if alg in PQC_ALGORITHMS)
        return pqc_count / total
