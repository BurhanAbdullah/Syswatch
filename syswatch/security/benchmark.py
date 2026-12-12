"""Micro-benchmarks for syswatch.security. Reports medians from real runs only."""
from __future__ import annotations

import os
import platform
import statistics
import time


def _median_seconds(fn, iterations: int) -> float:
    fn()  # warm-up
    samples = []
    for _ in range(iterations):
        start = time.perf_counter()
        fn()
        samples.append(time.perf_counter() - start)
    return statistics.median(samples)


def run(quick: bool = False) -> dict:
    import cryptography
    from cryptography.hazmat.backends.openssl import backend
    from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

    from . import pq

    n = 20 if quick else 200
    results: dict = {
        "environment": {"python": platform.python_version(), "platform": platform.platform(),
                        "machine": platform.machine(), "processor": platform.processor() or "unknown",
                        "cpu_count": os.cpu_count(), "library": f"pyca/cryptography {cryptography.__version__}",
                        "backend": backend.openssl_version_text()},
        "iterations": n, "unit_note": "throughput in MiB/s; latency in microseconds (median)",
    }
    key, nonce = os.urandom(32), os.urandom(12)
    for size_mib in (1, 16):
        data = os.urandom(size_mib * 1024 * 1024)
        for name, cls in (("AES-256-GCM", AESGCM), ("ChaCha20-Poly1305", ChaCha20Poly1305)):
            c = cls(key)
            ct = c.encrypt(nonce, data, None)
            iters = max(3, n // (10 * size_mib))
            enc = _median_seconds(lambda: c.encrypt(nonce, data, None), iters)
            dec = _median_seconds(lambda: c.decrypt(nonce, ct, None), iters)
            results[f"{name} encrypt {size_mib} MiB MiB/s"] = round(size_mib / enc, 1)
            results[f"{name} decrypt {size_mib} MiB MiB/s"] = round(size_mib / dec, 1)

    us = lambda s: round(s * 1e6, 1)
    sk_m = mlkem.MLKEM768PrivateKey.generate()
    pk_m = sk_m.public_key()
    _, ct_m = pk_m.encapsulate()
    results["ML-KEM-768 keygen us"] = us(_median_seconds(mlkem.MLKEM768PrivateKey.generate, n))
    results["ML-KEM-768 encapsulate us"] = us(_median_seconds(pk_m.encapsulate, n))
    results["ML-KEM-768 decapsulate us"] = us(_median_seconds(lambda: sk_m.decapsulate(ct_m), n))
    xsk, xpk = pq.xwing_generate()
    _, xct = pq.xwing_encapsulate(xpk)
    results["X-Wing keygen us"] = us(_median_seconds(pq.xwing_generate, n))
    results["X-Wing encapsulate us"] = us(_median_seconds(lambda: pq.xwing_encapsulate(xpk), n))
    results["X-Wing decapsulate us"] = us(_median_seconds(lambda: pq.xwing_decapsulate(xsk, xct), n))
    msg = os.urandom(1024)
    sk_d = mldsa.MLDSA65PrivateKey.generate()
    sig = sk_d.sign(msg)
    pk_d = sk_d.public_key()
    results["ML-DSA-65 keygen us"] = us(_median_seconds(mldsa.MLDSA65PrivateKey.generate, n))
    results["ML-DSA-65 sign 1 KiB us"] = us(_median_seconds(lambda: sk_d.sign(msg), n))
    results["ML-DSA-65 verify 1 KiB us"] = us(_median_seconds(lambda: pk_d.verify(sig, msg), n))
    sk_e = ed25519.Ed25519PrivateKey.generate()
    esig = sk_e.sign(msg)
    results["Ed25519 sign 1 KiB us"] = us(_median_seconds(lambda: sk_e.sign(msg), n))
    results["Ed25519 verify 1 KiB us"] = us(_median_seconds(lambda: sk_e.public_key().verify(esig, msg), n))
    signer = pq.CompositeSigner(os.urandom(32), os.urandom(32))
    cpk = signer.public_key()
    csig = signer.sign(msg)
    results["Composite Ed25519+ML-DSA-65 sign us"] = us(_median_seconds(lambda: signer.sign(msg), n))
    results["Composite Ed25519+ML-DSA-65 verify us"] = us(_median_seconds(lambda: pq.composite_verify(cpk, csig, msg), n))
    results["sizes_bytes"] = {"ML-KEM-768 public key": 1184, "ML-KEM-768 ciphertext": 1088,
                              "X-Wing public key": len(xpk), "X-Wing ciphertext": len(xct), "X-Wing secret key (seed)": 32,
                              "ML-DSA-65 public key": len(pk_d.public_bytes_raw()), "ML-DSA-65 signature": len(sig),
                              "Composite public key": len(cpk), "Composite signature": len(csig)}
    return results
