"""SYSWATCH cryptographic services (optional component).

This package is the ONLY part of the SYSWATCH runtime allowed to import a
third-party library: pyca/cryptography (pinned with hashes in
``requirements-crypto.txt``). The monitoring service itself stays
standard-library only and keeps working when this package is unavailable;
features that *require* encryption fail closed instead of writing plaintext.

What is implemented (see docs/security/ENCRYPTION_ARCHITECTURE.md and
docs/security/POST_QUANTUM_CRYPTOGRAPHY.md):

* AES-256-GCM (default) / ChaCha20-Poly1305 authenticated encryption with a
  versioned envelope and key identifiers (``aead``).
* A key ring with rotation, retirement, revocation, password-wrapped backup
  and OS-specific key protection: file (Linux), DPAPI (Windows), Keychain
  Services (macOS) (``keystore``, ``backup``).
* X-Wing hybrid KEM (ML-KEM-768 + X25519, FIPS 203) for post-quantum key
  establishment, ML-DSA-65 (FIPS 204) and a composite Ed25519+ML-DSA-65
  signature, and a sealed-export format built from them (``pq``).

Nothing here claims FIPS 140 validation, and nothing here is quantum-proof.
"""
from __future__ import annotations

SECURITY_PACKAGE_VERSION = "1.0.0"


def provider_status() -> dict:
    """Describe the cryptographic provider without touching any key."""
    try:
        import cryptography
        from cryptography.hazmat.backends.openssl import backend
    except Exception as exc:  # pragma: no cover - exercised when dependency is absent
        return {"available": False, "reason": f"cryptography not importable: {type(exc).__name__}",
                "install": "python3 -m pip install --require-hashes -r requirements-crypto.txt"}
    mlkem = bool(getattr(backend, "mlkem_supported", lambda: False)())
    mldsa = bool(getattr(backend, "mldsa_supported", lambda: False)())
    return {
        "available": True,
        "library": "pyca/cryptography",
        "library_version": cryptography.__version__,
        "backend": backend.openssl_version_text(),
        "aead": ["AES-256-GCM", "ChaCha20-Poly1305"],
        "ml_kem_768": mlkem,
        "ml_dsa_65": mldsa,
        "post_quantum_ready": mlkem and mldsa,
        "fips_validated": False,
    }
