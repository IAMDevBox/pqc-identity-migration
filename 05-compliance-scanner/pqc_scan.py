#!/usr/bin/env python3
"""
PQC compliance scanner for identity provider endpoints.

Not covered in the source article — this is a standalone tool that checks a live
IdP's TLS and JWKS endpoint against the 2030 post-quantum compliance checklist:

  1. Does the TLS handshake offer a hybrid post-quantum key-exchange group
     (X25519Kyber768Draft00)?
  2. Does the JWKS document (if reachable) advertise any ML-DSA keys?
  3. What signature algorithm does the leaf TLS certificate use?

Requires an OpenSSL binary built with the OQS provider for check #1 to be
meaningful — see ../01-hybrid-tls/README.md. Without it, check #1 will report
"not supported by local openssl" rather than a false negative.

Usage:
    python3 pqc_scan.py https://keycloak.example.com
    python3 pqc_scan.py keycloak.example.com:443 --jwks-path /realms/master/protocol/openid-connect/certs
"""

from __future__ import annotations

import argparse
import json
import shutil
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlparse

PQC_TLS_GROUP = "X25519Kyber768Draft00"
DEFAULT_JWKS_PATH = "/realms/master/protocol/openid-connect/certs"
PQC_JWT_ALGS = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}


@dataclass
class CheckResult:
    name: str
    passed: bool | None  # None = inconclusive / not checkable
    detail: str


def parse_host(target: str) -> tuple[str, int]:
    if "://" not in target:
        target = f"https://{target}"
    parsed = urlparse(target)
    host = parsed.hostname
    if not host:
        raise ValueError(f"could not parse host from {target!r}")
    port = parsed.port or 443
    return host, port


def check_hybrid_tls(host: str, port: int) -> CheckResult:
    openssl = shutil.which("openssl")
    if not openssl:
        return CheckResult("TLS 1.3 hybrid PQC group offered", None, "openssl binary not found on PATH")

    try:
        proc = subprocess.run(
            [openssl, "s_client", "-connect", f"{host}:{port}", "-groups", f"{PQC_TLS_GROUP}:X25519"],
            input=b"",
            capture_output=True,
            timeout=15,
        )
    except subprocess.TimeoutExpired:
        return CheckResult("TLS 1.3 hybrid PQC group offered", False, "connection timed out")

    output = proc.stdout.decode(errors="replace") + proc.stderr.decode(errors="replace")
    if "unknown option" in output.lower() or "groups" in output.lower() and "usage" in output.lower():
        return CheckResult(
            "TLS 1.3 hybrid PQC group offered", None, "local openssl lacks OQS provider / -groups support"
        )

    for line in output.splitlines():
        if "Server Temp Key" in line:
            if PQC_TLS_GROUP in line:
                return CheckResult("TLS 1.3 hybrid PQC group offered", True, line.strip())
            return CheckResult("TLS 1.3 hybrid PQC group offered", False, f"fell back to: {line.strip()}")

    return CheckResult("TLS 1.3 hybrid PQC group offered", False, "no key exchange group reported by server")


def check_jwks_pqc_keys(host: str, port: int, jwks_path: str) -> CheckResult:
    scheme = "https"
    url = f"{scheme}://{host}:{port}{jwks_path}" if port != 443 else f"{scheme}://{host}{jwks_path}"
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            data = json.loads(resp.read())
    except (urllib.error.URLError, json.JSONDecodeError, TimeoutError) as exc:
        return CheckResult("JWKS contains ML-DSA key", None, f"could not fetch/parse JWKS: {exc}")

    keys = data.get("keys", [])
    if not keys:
        return CheckResult("JWKS contains ML-DSA key", None, "JWKS reachable but contains no keys")

    algs_seen = {k.get("alg") for k in keys if k.get("alg")}
    pqc_present = bool(algs_seen & PQC_JWT_ALGS)
    detail = f"algorithms advertised: {sorted(a for a in algs_seen if a)}" if algs_seen else "no 'alg' field on keys"
    return CheckResult("JWKS contains ML-DSA key", pqc_present, detail)


def check_cert_signature_algorithm(host: str, port: int) -> CheckResult:
    # This inspects the leaf certificate's *signature algorithm* for PQC-readiness
    # reporting — it is not a trust decision, so we still go through a normally
    # verified TLS connection (ssl.create_default_context() default settings,
    # CERT_REQUIRED) rather than disabling certificate verification.
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(
            __import__("socket").create_connection((host, port), timeout=10), server_hostname=host
        ) as s:
            der = s.getpeercert(binary_form=True)
    except ssl.SSLCertVerificationError as exc:
        return CheckResult(
            "Certificate chain reachable",
            False,
            f"TLS certificate failed verification (not trusted): {exc}",
        )
    except OSError as exc:
        return CheckResult("Certificate chain reachable", False, str(exc))

    if not der:
        return CheckResult("Certificate chain reachable", False, "no certificate returned")

    openssl = shutil.which("openssl")
    if not openssl:
        return CheckResult("Signature algorithm", None, "openssl binary not found on PATH")

    proc = subprocess.run(
        [openssl, "x509", "-inform", "DER", "-noout", "-text"],
        input=der,
        capture_output=True,
        timeout=10,
    )
    text = proc.stdout.decode(errors="replace")
    for line in text.splitlines():
        if "Signature Algorithm" in line:
            alg_line = line.strip()
            is_pqc = "dilithium" in alg_line.lower() or "ml-dsa" in alg_line.lower()
            return CheckResult("Signature algorithm", is_pqc, alg_line)

    return CheckResult("Signature algorithm", None, "could not parse signature algorithm from certificate")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("target", help="IdP hostname or URL, e.g. https://keycloak.example.com")
    parser.add_argument("--jwks-path", default=DEFAULT_JWKS_PATH, help=f"JWKS path (default: {DEFAULT_JWKS_PATH})")
    args = parser.parse_args()

    try:
        host, port = parse_host(args.target)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(f"PQC Compliance Scan: {host}")
    print("=" * 40)

    results = [
        check_hybrid_tls(host, port),
        check_jwks_pqc_keys(host, port, args.jwks_path),
        check_cert_signature_algorithm(host, port),
    ]

    passed = 0
    checkable = 0
    for r in results:
        symbol = "✓" if r.passed else ("!" if r.passed is None else "✗")
        print(f"[{symbol}] {r.name:<38}: {r.detail}")
        if r.passed is not None:
            checkable += 1
            if r.passed:
                passed += 1

    print()
    print(f"Readiness: {passed}/{checkable} checkable items passed"
          + (f" ({len(results) - checkable} inconclusive)" if checkable < len(results) else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
