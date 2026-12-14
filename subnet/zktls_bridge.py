"""Physics-bound 2PC-TLS / TLSNotary redacted presentation bridge (`.presentation.tlsn`).

Mirrors `rust/crates/vantage-core/src/zktls.rs`:
- Enforces redacted presentation wire size strictly `< 32 KB` (`32768` bytes max exclusive).
- Selectively redacts sensitive HTTP headers (Cookie, Authorization, session tokens) into
  salted SHA-256 commitments while opening server X.509 identity, safe headers, malicious
  JS payload slice, and Drand `challenge_nonce`.
- Binds PBQC RTT fiber light-speed physics (`c_fiber = 200.0 km/ms`,
  `d_max = (delta_t_rtt_ms * 200.0) / 2.0`, regional anchor ceiling `<= 25.0 ms`).
- Emits an EVM-compatible `presentation_commitment` (`0x`-prefixed keccak256 bytes32)
  directly usable with `api/threat_merkle.py` and `VantageThreatRegistry` v3.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
from typing import Any, Dict, List, Optional, Sequence, Tuple

from api.registry_bridge import compute_domain_hash, keccak256_hex, normalize_domain
from subnet.ed25519_pure import Ed25519Keypair, verify_ed25519_pk_hex

MAX_TLSN_PRESENTATION_BYTES = 32_768
PBQC_C_FIBER_KM_PER_MS = 200.0
PBQC_MAX_REGIONAL_RTT_MS = 25.0
TLSN_PRESENTATION_FORMAT_V1 = "vantage.tlsn.presentation.v1"
CTX_TLSN_PRESENTATION_V1 = b"vantage.tlsn.presentation.v1"

SENSITIVE_HEADER_KEYS = frozenset(
    {
        "cookie",
        "set-cookie",
        "authorization",
        "proxy-authorization",
        "x-session-token",
        "x-api-key",
    }
)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _is_sensitive_header(name: str) -> bool:
    low = str(name or "").strip().lower()
    if low in SENSITIVE_HEADER_KEYS:
        return True
    return any(tok in low for tok in ("cookie", "token", "secret", "auth"))


def compute_pbqc_d_max_km(delta_t_rtt_ms: float) -> float:
    """Compute PBQC fiber light-speed maximum radius: `(delta_t_rtt_ms * 200.0) / 2.0`."""
    if not isinstance(delta_t_rtt_ms, (int, float)) or isinstance(delta_t_rtt_ms, bool):
        return 0.0
    if not math.isfinite(delta_t_rtt_ms) or delta_t_rtt_ms < 0.0:
        return 0.0
    return round((float(delta_t_rtt_ms) * PBQC_C_FIBER_KM_PER_MS) / 2.0, 3)


def _commit_redacted_value(salt_hex: str, field_name: str, plaintext: str) -> str:
    preimage = f"vantage.tlsn.redact.v1|{salt_hex}|{field_name}|{plaintext}".encode("utf-8")
    return _sha256_hex(preimage)


def compute_transcript_merkle_root(
    opened_slices: Sequence[Dict[str, Any]],
    redacted_commitments: Sequence[Dict[str, Any]],
) -> str:
    """Deterministically fold opened transcript slices and redacted commitments into a SHA-256 root."""
    leaves: List[str] = []
    for item in opened_slices:
        leaf_obj = {
            "byte_offset": int(item["byte_offset"]),
            "content_sha256": _sha256_hex(str(item["content"]).encode("utf-8")),
            "field_name": str(item["field_name"]),
            "kind": "opened",
        }
        leaves.append(_sha256_hex(_canonical_json_bytes(leaf_obj)))
    for red in redacted_commitments:
        leaf_obj = {
            "byte_len": int(red["byte_len"]),
            "byte_offset": int(red["byte_offset"]),
            "commitment_sha256": str(red["commitment_sha256"]),
            "field_name": str(red["field_name"]),
            "kind": "redacted",
        }
        leaves.append(_sha256_hex(_canonical_json_bytes(leaf_obj)))

    leaves.sort()
    if not leaves:
        return _sha256_hex(b"vantage.tlsn.empty_transcript.v1")
    layer = leaves
    while len(layer) > 1:
        next_layer: List[str] = []
        for idx in range(0, len(layer), 2):
            left = layer[idx]
            right = layer[idx + 1] if idx + 1 < len(layer) else left
            next_layer.append(_sha256_hex(f"{left}|{right}".encode("utf-8")))
        layer = next_layer
    return layer[0]


def compute_presentation_commitment(
    server_name: str,
    transcript_merkle_root: str,
    challenge_nonce: str,
    notary_key_id: str,
) -> str:
    """Return `0x`-prefixed keccak256 bytes32 matching `VantageThreatRegistry` v3 leaf layout."""
    preimage = (
        f"vantage.tlsn.commitment.v1|{server_name.strip().lower()}|"
        f"{transcript_merkle_root}|{challenge_nonce.strip()}|{notary_key_id.strip()}"
    ).encode("utf-8")
    return "0x" + keccak256_hex(preimage)


def _notary_signing_digest(
    format_version: str,
    server_identity: Dict[str, Any],
    transcript_merkle_root: str,
    pbqc_rtt: Dict[str, Any],
) -> bytes:
    payload = {
        "format_version": format_version,
        "server_identity": server_identity,
        "transcript_merkle_root": transcript_merkle_root,
        "pbqc_rtt": {
            "anchor_id": str(pbqc_rtt["anchor_id"]),
            "region": str(pbqc_rtt["region"]),
            "challenge_nonce": str(pbqc_rtt["challenge_nonce"]),
            "mpc_round_start_ms": int(pbqc_rtt["mpc_round_start_ms"]),
            "mpc_round_end_ms": int(pbqc_rtt["mpc_round_end_ms"]),
            "delta_t_rtt_ms": round(float(pbqc_rtt["delta_t_rtt_ms"]), 3),
            "d_max_km": round(float(pbqc_rtt["d_max_km"]), 3),
        },
    }
    raw = _canonical_json_bytes(payload)
    ctx = CTX_TLSN_PRESENTATION_V1
    return hashlib.sha256(len(ctx).to_bytes(8, "big") + ctx + raw).digest()


@dataclass(frozen=True)
class TlsnVerificationResult:
    valid: bool
    reason: str
    size_bytes: int
    domain: str
    region: str
    delta_t_rtt_ms: float
    d_max_km: float
    redacted_count: int
    opened_count: int
    presentation_commitment: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "reason": self.reason,
            "size_bytes": self.size_bytes,
            "domain": self.domain,
            "region": self.region,
            "delta_t_rtt_ms": self.delta_t_rtt_ms,
            "d_max_km": self.d_max_km,
            "redacted_count": self.redacted_count,
            "opened_count": self.opened_count,
            "presentation_commitment": self.presentation_commitment,
        }


def build_redacted_presentation(
    *,
    server_name: str,
    cert_chain_sha256: str,
    leaf_cert_subject: str,
    issuer_cn: str,
    http_headers: Sequence[Tuple[str, str]],
    js_payload_slice: str,
    anchor_id: str,
    region: str,
    challenge_nonce: str,
    mpc_round_start_ms: int,
    delta_t_rtt_ms: float,
    redaction_salt_hex: str,
    notary_keypair: Ed25519Keypair,
) -> Tuple[Dict[str, Any], bytes]:
    """Build and Ed25519-sign a compact (`< 32 KB`) `.presentation.tlsn` proof artifact."""
    norm_domain = normalize_domain(server_name)
    if not challenge_nonce.strip():
        raise ValueError("challenge_nonce must not be empty")
    if not math.isfinite(delta_t_rtt_ms) or delta_t_rtt_ms <= 0.0:
        raise ValueError("delta_t_rtt_ms must be finite and > 0")

    opened_slices: List[Dict[str, Any]] = []
    redacted_commitments: List[Dict[str, Any]] = []
    offset = 0

    for k, v in http_headers:
        line = f"{k}: {v}\r\n"
        line_len = len(line.encode("utf-8"))
        if _is_sensitive_header(k):
            redacted_commitments.append(
                {
                    "field_name": f"header:{k.strip().lower()}",
                    "byte_offset": offset,
                    "byte_len": line_len,
                    "commitment_sha256": _commit_redacted_value(redaction_salt_hex, k, v),
                }
            )
        else:
            opened_slices.append(
                {
                    "field_name": f"header:{k.strip().lower()}",
                    "byte_offset": offset,
                    "content": f"{k}: {v}",
                }
            )
        offset += line_len

    if js_payload_slice:
        opened_slices.append(
            {
                "field_name": "body:js_drainer_slice",
                "byte_offset": offset,
                "content": js_payload_slice,
            }
        )

    server_identity = {
        "server_name": norm_domain,
        "cert_chain_sha256": cert_chain_sha256.strip().lower(),
        "leaf_cert_subject": leaf_cert_subject.strip(),
        "issuer_cn": issuer_cn.strip(),
        "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
    }
    delta_rounded = round(float(delta_t_rtt_ms), 3)
    d_max_km = compute_pbqc_d_max_km(delta_rounded)
    pbqc_rtt = {
        "anchor_id": anchor_id.strip(),
        "region": region.strip().upper(),
        "challenge_nonce": challenge_nonce.strip(),
        "mpc_round_start_ms": int(mpc_round_start_ms),
        "mpc_round_end_ms": int(mpc_round_start_ms) + int(round(delta_rounded)),
        "delta_t_rtt_ms": delta_rounded,
        "d_max_km": d_max_km,
    }

    transcript_root = compute_transcript_merkle_root(opened_slices, redacted_commitments)
    notary_pk_hex = notary_keypair.public_key_hex
    notary_key_id = _sha256_hex(notary_keypair.public_key_bytes)[:16]
    digest = _notary_signing_digest(
        TLSN_PRESENTATION_FORMAT_V1, server_identity, transcript_root, pbqc_rtt
    )
    sig_hex = notary_keypair.sign(digest).hex()
    commitment = compute_presentation_commitment(
        norm_domain, transcript_root, pbqc_rtt["challenge_nonce"], notary_key_id
    )

    presentation: Dict[str, Any] = {
        "format_version": TLSN_PRESENTATION_FORMAT_V1,
        "server_identity": server_identity,
        "opened_slices": opened_slices,
        "redacted_commitments": redacted_commitments,
        "transcript_merkle_root": transcript_root,
        "pbqc_rtt": pbqc_rtt,
        "notary_key_id": notary_key_id,
        "notary_public_key_hex": notary_pk_hex,
        "notary_signature_hex": sig_hex,
        "presentation_commitment": commitment,
    }
    raw_bytes = json.dumps(presentation, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    if len(raw_bytes) >= MAX_TLSN_PRESENTATION_BYTES:
        raise ValueError(
            f"presentation size {len(raw_bytes)} bytes exceeds strict < {MAX_TLSN_PRESENTATION_BYTES} limit"
        )
    return presentation, raw_bytes


def verify_redacted_presentation(
    raw_bytes: bytes,
    *,
    expected_domain: str,
    expected_challenge_nonce: str,
    trusted_notary_pk_hex: str,
) -> TlsnVerificationResult:
    """Fail-closed verifier for `.presentation.tlsn` artifacts."""
    size_bytes = len(raw_bytes)

    def _reject(reason: str) -> TlsnVerificationResult:
        return TlsnVerificationResult(
            valid=False,
            reason=reason,
            size_bytes=size_bytes,
            domain="",
            region="",
            delta_t_rtt_ms=0.0,
            d_max_km=0.0,
            redacted_count=0,
            opened_count=0,
            presentation_commitment="",
        )

    if size_bytes == 0:
        return _reject("empty_presentation")
    if size_bytes >= MAX_TLSN_PRESENTATION_BYTES:
        return _reject("presentation_exceeds_32kb")

    try:
        pres = json.loads(raw_bytes.decode("utf-8"))
    except Exception:
        return _reject("malformed_tlsn_presentation")
    if not isinstance(pres, dict):
        return _reject("malformed_tlsn_presentation")
    if pres.get("format_version") != TLSN_PRESENTATION_FORMAT_V1:
        return _reject("unsupported_format_version")

    try:
        norm_expected = normalize_domain(expected_domain)
    except ValueError:
        return _reject("invalid_expected_domain")

    server_identity = pres.get("server_identity")
    pbqc_rtt = pres.get("pbqc_rtt")
    opened_slices = pres.get("opened_slices")
    redacted_commitments = pres.get("redacted_commitments")
    if (
        not isinstance(server_identity, dict)
        or not isinstance(pbqc_rtt, dict)
        or not isinstance(opened_slices, list)
        or not isinstance(redacted_commitments, list)
    ):
        return _reject("malformed_tlsn_presentation")

    try:
        norm_actual = normalize_domain(str(server_identity.get("server_name", "")))
    except ValueError:
        return _reject("invalid_server_name")
    if norm_actual != norm_expected:
        return _reject("server_domain_mismatch")

    nonce = str(pbqc_rtt.get("challenge_nonce", "")).strip()
    if not expected_challenge_nonce.strip() or nonce != expected_challenge_nonce.strip():
        return _reject("challenge_nonce_mismatch")

    for opened in opened_slices:
        if not isinstance(opened, dict):
            return _reject("malformed_tlsn_presentation")
        fname = str(opened.get("field_name", ""))
        if fname.startswith("header:") and _is_sensitive_header(fname[7:]):
            return _reject("sensitive_header_not_redacted")

    try:
        recomputed_root = compute_transcript_merkle_root(opened_slices, redacted_commitments)
    except Exception:
        return _reject("malformed_tlsn_presentation")
    if recomputed_root != pres.get("transcript_merkle_root"):
        return _reject("transcript_commitment_mismatch")

    try:
        rtt = float(pbqc_rtt["delta_t_rtt_ms"])
        d_max = float(pbqc_rtt["d_max_km"])
        start_ms = int(pbqc_rtt["mpc_round_start_ms"])
        end_ms = int(pbqc_rtt["mpc_round_end_ms"])
    except Exception:
        return _reject("invalid_pbqc_rtt")

    if not math.isfinite(rtt) or rtt <= 0.0:
        return _reject("invalid_pbqc_rtt")
    if rtt > PBQC_MAX_REGIONAL_RTT_MS:
        return _reject("pbqc_rtt_exceeds_25ms_limit")
    expected_d_max = compute_pbqc_d_max_km(rtt)
    if not math.isfinite(d_max) or abs(d_max - expected_d_max) > 0.01:
        return _reject("pbqc_d_max_formula_mismatch")
    if end_ms < start_ms or abs((end_ms - start_ms) - rtt) > 2.0:
        return _reject("mpc_round_timestamp_rtt_mismatch")

    trusted_clean = trusted_notary_pk_hex.strip().lower()
    if trusted_clean.startswith("ed25519:"):
        trusted_clean = trusted_clean[8:]
    actual_pk_hex = str(pres.get("notary_public_key_hex", "")).strip().lower()
    if actual_pk_hex != trusted_clean:
        return _reject("untrusted_notary_public_key")

    expected_key_id = _sha256_hex(bytes.fromhex(trusted_clean))[:16]
    if str(pres.get("notary_key_id", "")) != expected_key_id:
        return _reject("untrusted_notary_public_key")

    digest = _notary_signing_digest(
        TLSN_PRESENTATION_FORMAT_V1, server_identity, recomputed_root, pbqc_rtt
    )
    sig_hex = str(pres.get("notary_signature_hex", ""))
    if not verify_ed25519_pk_hex(trusted_clean, digest, sig_hex):
        return _reject("invalid_notary_signature")

    expected_commitment = compute_presentation_commitment(
        norm_actual, recomputed_root, nonce, expected_key_id
    )
    if pres.get("presentation_commitment") != expected_commitment:
        return _reject("presentation_commitment_mismatch")

    return TlsnVerificationResult(
        valid=True,
        reason="zktls_pbqc_verified",
        size_bytes=size_bytes,
        domain=norm_actual,
        region=str(pbqc_rtt.get("region", "")).upper(),
        delta_t_rtt_ms=rtt,
        d_max_km=expected_d_max,
        redacted_count=len(redacted_commitments),
        opened_count=len(opened_slices),
        presentation_commitment=expected_commitment,
    )


def to_merkle_threat_record(
    verification: TlsnVerificationResult,
    *,
    verdict: int = 3,
) -> Dict[str, Any]:
    """Convert a verified 2PC-TLS presentation into a record consumable by `api.threat_merkle.build_epoch_batch`."""
    if not verification.valid:
        raise ValueError(f"cannot build Merkle threat record from invalid presentation: {verification.reason}")
    return {
        "domain_hash": "0x" + compute_domain_hash(verification.domain).hex(),
        "presentation_commitment": verification.presentation_commitment,
        "region": verification.region,
        "verdict": int(verdict),
    }
