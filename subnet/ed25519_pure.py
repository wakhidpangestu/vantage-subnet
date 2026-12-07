"""Self-contained pure-Python RFC 8032 Ed25519 signing and strict verification.

Uses only Python stdlib (`hashlib.sha512`, `os.urandom`, `hmac`) so environments
without external crypto packages work identically, and optionally accelerates
operations via `cryptography` when installed.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from typing import Optional, Tuple

try:
    from cryptography.exceptions import InvalidSignature as _CryptoInvalidSig  # type: ignore[import-not-found]
    from cryptography.hazmat.primitives.asymmetric import ed25519 as _crypto_ed25519  # type: ignore[import-not-found]

    _HAS_CRYPTOGRAPHY = True
except ImportError:
    _crypto_ed25519 = None  # type: ignore[assignment]
    _CryptoInvalidSig = Exception  # type: ignore[assignment,misc]
    _HAS_CRYPTOGRAPHY = False

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_D2 = (2 * _D) % _P
_I = pow(2, (_P - 1) // 4, _P)

_ExtPoint = Tuple[int, int, int, int]


def _xrecover(y: int) -> int:
    xx = ((y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x & 1:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _xrecover(_BY)
_B: _ExtPoint = (_BX, _BY, 1, (_BX * _BY) % _P)
_IDENTITY: _ExtPoint = (0, 1, 1, 0)


def _edwards_add(p: _ExtPoint, q: _ExtPoint) -> _ExtPoint:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * _D2 * t2) % _P
    d = (z1 * 2 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _edwards_double(p: _ExtPoint) -> _ExtPoint:
    x1, y1, z1, _ = p
    a = (x1 * x1) % _P
    b = (y1 * y1) % _P
    c = (2 * z1 * z1) % _P
    h = (a + b) % _P
    s = (x1 + y1) % _P
    e = (h - s * s) % _P
    g = (a - b) % _P
    f = (c + g) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalar_mult(e: int, p: _ExtPoint) -> _ExtPoint:
    acc = _IDENTITY
    addend = p
    k = e
    while k > 0:
        if k & 1:
            acc = _edwards_add(acc, addend)
        addend = _edwards_double(addend)
        k >>= 1
    return acc


def _encode_point(p: _ExtPoint) -> bytes:
    x, y, z, _ = p
    zi = pow(z, _P - 2, _P)
    rx = (x * zi) % _P
    ry = (y * zi) % _P
    encoded = ry | ((rx & 1) << 255)
    return encoded.to_bytes(32, "little")


def _decode_point(raw: bytes) -> Optional[_ExtPoint]:
    if len(raw) != 32:
        return None
    val = int.from_bytes(raw, "little")
    sign = (val >> 255) & 1
    y = val & ((1 << 255) - 1)
    if y >= _P:
        return None
    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    xx = (u * pow(v, _P - 2, _P)) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if (x * x - xx) % _P != 0:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _P - x
    return (x, y, 1, (x * y) % _P)


def _is_identity(p: _ExtPoint) -> bool:
    x, y, z, _ = p
    return (x % _P == 0) and ((y - z) % _P == 0)


def _is_small_order(p: _ExtPoint) -> bool:
    q = _edwards_double(_edwards_double(_edwards_double(p)))
    return _is_identity(q)


def _clamp_scalar(digest_low: bytes) -> int:
    a_bytes = bytearray(digest_low[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 127
    a_bytes[31] |= 64
    return int.from_bytes(a_bytes, "little")


def _pure_public_key_from_seed(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    digest = hashlib.sha512(seed).digest()
    a = _clamp_scalar(digest[:32])
    return _encode_point(_scalar_mult(a, _B))


def _pure_sign(seed: bytes, msg: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    digest = hashlib.sha512(seed).digest()
    a = _clamp_scalar(digest[:32])
    prefix = digest[32:]
    pk_bytes = _encode_point(_scalar_mult(a, _B))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _L
    r_point_bytes = _encode_point(_scalar_mult(r, _B))
    k = int.from_bytes(hashlib.sha512(r_point_bytes + pk_bytes + msg).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_point_bytes + s.to_bytes(32, "little")


def _pure_verify(pk_bytes: bytes, msg: bytes, sig_bytes: bytes) -> bool:
    if len(pk_bytes) != 32 or len(sig_bytes) != 64:
        return False
    a_point = _decode_point(pk_bytes)
    if a_point is None or _is_small_order(a_point):
        return False
    r_bytes = sig_bytes[:32]
    s = int.from_bytes(sig_bytes[32:], "little")
    if s >= _L:
        return False
    r_point = _decode_point(r_bytes)
    if r_point is None or _is_small_order(r_point):
        return False
    k = int.from_bytes(hashlib.sha512(r_bytes + pk_bytes + msg).digest(), "little") % _L
    lhs = _encode_point(_scalar_mult(s, _B))
    rhs = _encode_point(_edwards_add(r_point, _scalar_mult(k, a_point)))
    return hmac.compare_digest(lhs, rhs)


def parse_ed25519_hotkey(hotkey: str) -> Optional[bytes]:
    """Parse `ed25519:<64-hex>` (case-insensitive) or raw 64-hex into 32 public key bytes."""
    if not isinstance(hotkey, str):
        return None
    cleaned = hotkey.strip()
    if cleaned[:8].lower() == "ed25519:":
        hex_part = cleaned[8:]
    else:
        hex_part = cleaned
    if len(hex_part) != 64:
        return None
    try:
        raw = bytes.fromhex(hex_part)
    except ValueError:
        return None
    return raw if len(raw) == 32 else None


def verify_ed25519_pk_hex(pk_hex: str, msg: bytes, sig_hex: str) -> bool:
    """Strictly verify an Ed25519 signature given hex-encoded public key and signature."""
    if not isinstance(pk_hex, str) or not isinstance(sig_hex, str):
        return False
    pk_bytes = parse_ed25519_hotkey(pk_hex)
    if pk_bytes is None:
        return False
    cleaned_sig = sig_hex.strip()
    if cleaned_sig.startswith(("0x", "0X")):
        cleaned_sig = cleaned_sig[2:]
    if len(cleaned_sig) != 128:
        return False
    try:
        sig_bytes = bytes.fromhex(cleaned_sig)
    except ValueError:
        return False
    if len(sig_bytes) != 64:
        return False
    return _pure_verify(pk_bytes, msg, sig_bytes)


class Ed25519Keypair:
    """RFC 8032 Ed25519 keypair compatible with Bittensor-style hotkey signing."""

    def __init__(self, seed: bytes, public_key_bytes: Optional[bytes] = None) -> None:
        if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
            raise ValueError("Ed25519 seed must be 32 bytes")
        self._seed = bytes(seed)
        if public_key_bytes is not None:
            if len(public_key_bytes) != 32:
                raise ValueError("Ed25519 public key must be 32 bytes")
            self._pk_bytes = bytes(public_key_bytes)
        elif _HAS_CRYPTOGRAPHY and _crypto_ed25519 is not None:
            priv = _crypto_ed25519.Ed25519PrivateKey.from_private_bytes(self._seed)
            self._pk_bytes = priv.public_key().public_bytes_raw()
        else:
            self._pk_bytes = _pure_public_key_from_seed(self._seed)

    @classmethod
    def generate(cls) -> "Ed25519Keypair":
        return cls.from_seed(os.urandom(32))

    @classmethod
    def from_seed(cls, seed_bytes: bytes) -> "Ed25519Keypair":
        return cls(bytes(seed_bytes))

    @property
    def seed(self) -> bytes:
        return self._seed

    @property
    def public_key_bytes(self) -> bytes:
        return self._pk_bytes

    @property
    def public_key_hex(self) -> str:
        return self._pk_bytes.hex()

    @property
    def hotkey(self) -> str:
        return f"ed25519:{self.public_key_hex}"

    @property
    def ss58_address(self) -> str:
        return self.hotkey

    def sign(self, msg: bytes) -> bytes:
        if _HAS_CRYPTOGRAPHY and _crypto_ed25519 is not None:
            priv = _crypto_ed25519.Ed25519PrivateKey.from_private_bytes(self._seed)
            return priv.sign(msg)
        return _pure_sign(self._seed, msg)

    def verify(self, msg: bytes, sig: bytes) -> bool:
        if not isinstance(sig, (bytes, bytearray)) or len(sig) != 64:
            return False
        # Always enforce strict canonical Ed25519 verification matching ed25519_dalek::verify_strict.
        return _pure_verify(self._pk_bytes, msg, bytes(sig))
