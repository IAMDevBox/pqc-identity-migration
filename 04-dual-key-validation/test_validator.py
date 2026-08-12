"""
Unit tests for DualKeyValidator using RS256 (widely available) as the classical
algorithm and a stubbed JWKS client. ML-DSA test vectors require `cryptography`
43+ with PQC support and are omitted here — see the README for a live-Keycloak
integration test instead.
"""

from __future__ import annotations

import time
from unittest.mock import MagicMock, patch

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from validator import DualKeyValidator, TokenValidationError


@pytest.fixture
def rsa_keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key, private_key.public_key()


def _make_token(private_key, alg="RS256", kid="test-key", **claims):
    payload = {"iat": int(time.time()), "exp": int(time.time()) + 300, **claims}
    return jwt.encode(payload, private_key, algorithm=alg, headers={"kid": kid})


def test_validates_classical_rs256_token(rsa_keypair):
    private_key, public_key = rsa_keypair
    token = _make_token(private_key, sub="user-1")

    validator = DualKeyValidator(jwks_url="https://example.invalid/jwks")
    signing_key = MagicMock(key=public_key)
    with patch.object(validator, "_client") as mock_client:
        mock_client.return_value.get_signing_key_from_jwt.return_value = signing_key
        claims = validator.validate(token)

    assert claims["sub"] == "user-1"
    assert validator.algorithm_counts["RS256"] == 1
    assert validator.pqc_adoption_ratio() == 0.0


def test_rejects_unsupported_algorithm():
    validator = DualKeyValidator(jwks_url="https://example.invalid/jwks")
    # 'none' alg tokens must never be accepted regardless of JWKS lookup.
    token = jwt.encode({"sub": "attacker"}, key="", algorithm="none")

    with pytest.raises(TokenValidationError, match="unsupported algorithm"):
        validator.validate(token)


def test_rejects_expired_token(rsa_keypair):
    private_key, public_key = rsa_keypair
    payload = {"iat": int(time.time()) - 600, "exp": int(time.time()) - 300, "sub": "user-1"}
    token = jwt.encode(payload, private_key, algorithm="RS256", headers={"kid": "test-key"})

    validator = DualKeyValidator(jwks_url="https://example.invalid/jwks")
    signing_key = MagicMock(key=public_key)
    with patch.object(validator, "_client") as mock_client:
        mock_client.return_value.get_signing_key_from_jwt.return_value = signing_key
        with pytest.raises(TokenValidationError, match="validation failed"):
            validator.validate(token)


def test_adoption_ratio_tracks_mixed_algorithms(rsa_keypair):
    private_key, public_key = rsa_keypair
    validator = DualKeyValidator(jwks_url="https://example.invalid/jwks")
    signing_key = MagicMock(key=public_key)

    with patch.object(validator, "_client") as mock_client:
        mock_client.return_value.get_signing_key_from_jwt.return_value = signing_key
        for _ in range(3):
            validator.validate(_make_token(private_key, sub="u"))

    # Simulate PQC tokens having been counted (real ML-DSA tokens require
    # PQC-capable cryptography; here we just exercise the ratio math).
    validator.algorithm_counts["ML-DSA-44"] = 1

    assert validator.algorithm_counts["RS256"] == 3
    assert validator.pqc_adoption_ratio() == pytest.approx(0.25)
