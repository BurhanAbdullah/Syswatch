"""Vendored public-domain Ed25519 (RFC 8032) reference implementation.

Pure Python, standard library only. Kept inside the SYSWATCH runtime so
license and integrity signatures can be verified without any external
dependency, preserving the stdlib-only runtime boundary.

Source: the public-domain Ed25519 reference by D. J. Bernstein et al.
(https://ed25519.cr.yp.to/python/ed25519.py), ported to Python 3.
Verification is correct but slow. SYSWATCH only verifies a handful of
signatures at startup, so the cost is a one-time fraction of a second.
"""
from __future__ import annotations

import hashlib

b = 256
q = 2 ** 255 - 19
l = 2 ** 252 + 27742317777372353535851937790883648493


def _h(m: bytes) -> bytes:
    return hashlib.sha512(m).digest()


def _expmod(base: int, e: int, m: int) -> int:
    return pow(base, e, m)


def _inv(x: int) -> int:
    return _expmod(x, q - 2, q)


_d = -121665 * _inv(121666) % q
_I = _expmod(2, (q - 1) // 4, q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_d * y * y + 1)
    x = _expmod(xx, (q + 3) // 8, q)
    if (x * x - xx) % q != 0:
        x = (x * _I) % q
    if x % 2 != 0:
        x = q - x
    return x


_By = 4 * _inv(5) % q
_Bx = _xrecover(_By)
_B = [_Bx % q, _By % q]


def _edwards(P, Q):
    x1, y1 = P
    x2, y2 = Q
    x3 = (x1 * y2 + x2 * y1) * _inv(1 + _d * x1 * x2 * y1 * y2)
    y3 = (y1 * y2 + x1 * x2) * _inv(1 - _d * x1 * x2 * y1 * y2)
    return [x3 % q, y3 % q]


def _scalarmult(P, e: int):
    if e == 0:
        return [0, 1]
    Q = _scalarmult(P, e // 2)
    Q = _edwards(Q, Q)
    if e & 1:
        Q = _edwards(Q, P)
    return Q


def _encodeint(y: int) -> bytes:
    return y.to_bytes(b // 8, "little")


def _encodepoint(P) -> bytes:
    x, y = P
    val = y | ((x & 1) << (b - 1))
    return val.to_bytes(b // 8, "little")


def _bit(h: bytes, i: int) -> int:
    return (h[i // 8] >> (i % 8)) & 1


def _publickey(sk: bytes) -> bytes:
    h = _h(sk)
    a = 2 ** (b - 2) + sum(2 ** i * _bit(h, i) for i in range(3, b - 2))
    A = _scalarmult(_B, a)
    return _encodepoint(A)


def _hint(m: bytes) -> int:
    h = _h(m)
    return sum(2 ** i * _bit(h, i) for i in range(2 * b))


def _signature(m: bytes, sk: bytes, pk: bytes) -> bytes:
    h = _h(sk)
    a = 2 ** (b - 2) + sum(2 ** i * _bit(h, i) for i in range(3, b - 2))
    r = _hint(h[b // 8:b // 4] + m)
    R = _scalarmult(_B, r)
    S = (r + _hint(_encodepoint(R) + pk + m) * a) % l
    return _encodepoint(R) + _encodeint(S)


def _isoncurve(P) -> bool:
    x, y = P
    return (-x * x + y * y - 1 - _d * x * x * y * y) % q == 0


def _decodeint(s: bytes) -> int:
    return int.from_bytes(s, "little")


def _decodepoint(s: bytes):
    y = int.from_bytes(s, "little") & ((1 << (b - 1)) - 1)
    x = _xrecover(y)
    if x & 1 != _bit(s, b - 1):
        x = q - x
    P = [x, y]
    if not _isoncurve(P):
        raise ValueError("point is not on curve")
    return P


# Public API ----------------------------------------------------------------

def generate_keypair(seed: bytes) -> tuple[bytes, bytes]:
    """Return (private_seed, public_key). seed must be exactly 32 bytes."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    return seed, _publickey(seed)


def sign(message: bytes, seed: bytes) -> bytes:
    """Sign message with a 32-byte seed. Returns a 64-byte signature."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    pk = _publickey(seed)
    return _signature(message, seed, pk)


def verify(message: bytes, signature: bytes, public_key: bytes) -> bool:
    """Return True if signature over message is valid for public_key."""
    if len(signature) != 64 or len(public_key) != 32:
        return False
    try:
        R = _decodepoint(signature[:32])
        A = _decodepoint(public_key)
        S = _decodeint(signature[32:])
        h = _hint(_encodepoint(R) + public_key + message)
        return _scalarmult(_B, S) == _edwards(R, _scalarmult(A, h))
    except Exception:
        return False
