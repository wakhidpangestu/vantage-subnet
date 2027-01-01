"""Strict hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 verification bridge for Python validators.

Matches ``vantage_core::pqc`` byte-for-byte:
- Ed25519 public key: 32 bytes (64 hex chars), signature: 64 bytes (128 hex chars)
- ML-DSA-65 public key: 1952 bytes (3904 hex chars), signature: 3309 bytes (6618 hex chars)
- ``key_id``: first 16 hex chars of ``sha256(ed25519_pk_bytes || mldsa65_pk_bytes)``
- Ed25519 message binding: ``sha256(len(ctx)_u64_be || ctx || msg)``
- Native cryptographic ML-DSA-65 verification delegates to ``vantage verify-hybrid`` (``vantage-cli``)
  and fails closed whenever strict mode is enabled and the bridge binary is missing or rejects.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import subprocess
from typing import Any, Dict, Optional

from subnet.ed25519_pure import verify_ed25519_pk_hex

CTX_WITNESS_V1 = b"vantage.egress_witness.v1"
HYBRID_SIG_SCHEME = "hybrid-ed25519-mldsa65"

ED25519_PK_BYTES = 32
ED25519_SIG_BYTES = 64
MLDSA65_PK_BYTES = 1952
MLDSA65_SIG_BYTES = 3309

_REPO_ROOT = Path(__file__).resolve().parents[1]


def domain_bind_ed25519_msg(msg: bytes, ctx: bytes = CTX_WITNESS_V1) -> bytes:
    """Domain-bind an Ed25519 payload matching Rust ``vantage_core::pqc::domain_bind_ed25519_msg``."""
    return hashlib.sha256(len(ctx).to_bytes(8, "big") + ctx + msg).digest()


def _decode_fixed_hex(value: Any, expected_bytes: int) -> Optional[bytes]:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != expected_bytes * 2:
        return None
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError:
        return None
    return raw if len(raw) == expected_bytes else None


def compute_hybrid_key_id(ed25519_pk_bytes: bytes, mldsa65_pk_bytes: bytes) -> str:
    """Deterministic 16-hex key_id matching ``vantage_core::pqc::compute_key_id``."""
    return hashlib.sha256(ed25519_pk_bytes + mldsa65_pk_bytes).hexdigest()[:16]


def resolve_vantage_rust_bin(rust_bin: Optional[str] = None) -> Optional[Path]:
    """Locate the compiled ``vantage`` CLI binary if present on disk."""
    candidates: list[Path] = []
    if rust_bin and str(rust_bin).strip():
        candidates.append(Path(str(rust_bin).strip()))
    env_bin = os.environ.get("VANTAGE_RUST_BIN", "").strip()
    if env_bin:
        candidates.append(Path(env_bin))
    which_bin = shutil.which("vantage")
    if which_bin:
        candidates.append(Path(which_bin))
    candidates.extend(
        [
            _REPO_ROOT / "rust" / "target" / "release" / "vantage.exe",
            _REPO_ROOT / "rust" / "target" / "release" / "vantage",
            _REPO_ROOT / "rust" / "target" / "debug" / "vantage.exe",
            _REPO_ROOT / "rust" / "target" / "debug" / "vantage",
        ]
    )
    for path in candidates:
        if path.is_file():
            return path
    return None


def is_valid_hybrid_pubkey_structure(pubkey: Any) -> bool:
    """Validate structural lengths and key_id binding of a HybridPublicKey dict."""
    if not isinstance(pubkey, dict):
        return False
    ed_pk = _decode_fixed_hex(pubkey.get("ed25519_pk_hex"), ED25519_PK_BYTES)
    ml_pk = _decode_fixed_hex(pubkey.get("mldsa65_pk_hex"), MLDSA65_PK_BYTES)
    if ed_pk is None or ml_pk is None:
        return False
    key_id = str(pubkey.get("key_id") or "").strip()
    if key_id and not hmac.compare_digest(key_id.lower(), compute_hybrid_key_id(ed_pk, ml_pk)):
        return False
    return True


def verify_hybrid_signature(
    pubkey: Dict[str, Any],
    msg: bytes,
    hybrid_signature: Any,
    *,
    ctx: bytes = CTX_WITNESS_V1,
    require_full_mldsa65: bool = True,
    rust_bin: Optional[str] = None,
    timeout_s: float = 5.0,
) -> bool:
    """Verify a ``hybrid-ed25519-mldsa65`` signature fail-closed.

    1. Validates exact FIPS 204 ML-DSA-65 + Ed25519 key/signature sizes and ``key_id``.
    2. Verifies the domain-bound Ed25519 signature strictly in Python.
    3. Invokes ``vantage verify-hybrid`` (``vantage_core::pqc::verify_hybrid``) to verify BOTH
       Ed25519 and NIST FIPS 204 ML-DSA-65. When ``require_full_mldsa65`` is True (strict mode),
       missing/unavailable bridge binary fails closed (returns ``False``).
    """
    if len(ctx) > 255 or not isinstance(hybrid_signature, dict):
        return False
    if not is_valid_hybrid_pubkey_structure(pubkey):
        return False

    ed_pk_hex = str(pubkey["ed25519_pk_hex"]).strip()
    ed_sig = _decode_fixed_hex(hybrid_signature.get("ed25519_sig_hex"), ED25519_SIG_BYTES)
    ml_sig = _decode_fixed_hex(hybrid_signature.get("mldsa65_sig_hex"), MLDSA65_SIG_BYTES)
    if ed_sig is None or ml_sig is None:
        return False

    bound_msg = domain_bind_ed25519_msg(msg, ctx)
    if not verify_ed25519_pk_hex(ed_pk_hex, bound_msg, ed_sig.hex()):
        return False

    binary = resolve_vantage_rust_bin(rust_bin)
    if binary is None:
        return not require_full_mldsa65

    payload = json.dumps(
        {
            "pubkey": {
                "key_id": str(pubkey.get("key_id") or ""),
                "ed25519_pk_hex": ed_pk_hex,
                "mldsa65_pk_hex": str(pubkey["mldsa65_pk_hex"]).strip(),
            },
            "msg_hex": msg.hex(),
            "ctx": ctx.decode("utf-8"),
            "signature": {
                "ed25519_sig_hex": ed_sig.hex(),
                "mldsa65_sig_hex": ml_sig.hex(),
            },
        },
        separators=(",", ":"),
        ensure_ascii=True,
    )
    try:
        proc = subprocess.run(
            [str(binary), "verify-hybrid"],
            input=payload,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    if proc.returncode != 0:
        return False
    try:
        parsed = json.loads(proc.stdout)
    except ValueError:
        return False
    return parsed.get("valid") is True
