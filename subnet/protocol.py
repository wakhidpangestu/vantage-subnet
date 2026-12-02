"""Protocol definitions (Synapse schemas) and canonical signing for Vantage."""

from dataclasses import asdict, dataclass, field, fields
import hashlib
import hmac
import json
from typing import Any, ClassVar, Dict, List, Optional, Tuple

try:
    import bittensor as bt  # type: ignore[import-not-found]
    from pydantic import Field

    HAS_BITTENSOR = hasattr(bt, "Synapse")
except ImportError:
    bt = None  # type: ignore[assignment]
    HAS_BITTENSOR = False


REQUIRED_HASH_FIELDS: Tuple[str, ...] = (
    "task_id",
    "task_type",
    "target_url",
    "target_region",
    "probe_tier",
    "nonce",
    "deadline_ms",
)


if HAS_BITTENSOR:

    class VantageProbeSynapse(bt.Synapse):  # type: ignore[misc]
        """Bittensor Synapse payload exchanged between Validator and Geo-Miner."""

        required_hash_fields: List[str] = Field(default_factory=lambda: list(REQUIRED_HASH_FIELDS))

        task_id: str
        task_type: str
        target_url: str
        target_region: str = "APAC-ID"
        probe_tier: str = "tier2_browser"
        payload: Dict[str, Any] = Field(default_factory=dict)
        nonce: str = ""
        deadline_ms: int = 12000

        # Populated by Miner
        miner_uid: Optional[int] = None
        claimed_region: Optional[str] = None
        asn: Optional[str] = None
        asn_tier: str = "residential"
        ip_prefix_hash: Optional[str] = None
        status_class: str = "clean"
        dom_hash: Optional[str] = None
        drainer_signals: List[str] = Field(default_factory=list)
        cloaking_delta: float = 0.0
        result: Dict[str, Any] = Field(default_factory=dict)
        evidence_hash: Optional[str] = None
        latency_ms: Optional[float] = None
        logs: List[str] = Field(default_factory=list)
        signature: Optional[str] = None
        signer_hotkey: Optional[str] = None

        def deserialize(self) -> "VantageProbeSynapse":
            return self

        def to_dict(self) -> Dict[str, Any]:
            return self.model_dump()

        @classmethod
        def from_dict(cls, data: Dict[str, Any]) -> "VantageProbeSynapse":
            if not isinstance(data, dict):
                raise TypeError("synapse payload must be a dict")
            return cls.model_validate(data)

else:

    @dataclass
    class VantageProbeSynapse:  # type: ignore[no-redef]
        """Fallback Synapse dataclass when bittensor SDK is not installed."""

        required_hash_fields: ClassVar[Tuple[str, ...]] = REQUIRED_HASH_FIELDS

        task_id: str
        task_type: str  # "canary" | "live_probe" | "discovery"
        target_url: str
        target_region: str = "APAC-ID"
        probe_tier: str = "tier2_browser"  # "tier1_fast" | "tier2_browser"
        payload: Dict[str, Any] = field(default_factory=dict)
        nonce: str = ""
        deadline_ms: int = 12000

        # Populated by Miner
        miner_uid: Optional[int] = None
        claimed_region: Optional[str] = None
        asn: Optional[str] = None
        asn_tier: str = "residential"  # "residential" | "mobile" | "datacenter"
        ip_prefix_hash: Optional[str] = None
        status_class: str = "clean"  # "clean" | "cloaked_malicious" | "waf_blocked" | "error"
        dom_hash: Optional[str] = None
        drainer_signals: List[str] = field(default_factory=list)
        cloaking_delta: float = 0.0
        result: Dict[str, Any] = field(default_factory=dict)
        evidence_hash: Optional[str] = None
        latency_ms: Optional[float] = None
        logs: List[str] = field(default_factory=list)
        signature: Optional[str] = None
        signer_hotkey: Optional[str] = None

        def to_dict(self) -> Dict[str, Any]:
            return asdict(self)

        @classmethod
        def from_dict(cls, data: Dict[str, Any]) -> "VantageProbeSynapse":
            if not isinstance(data, dict):
                raise TypeError("synapse payload must be a dict")
            for req in ("task_id", "task_type", "target_url"):
                val = data.get(req)
                if not isinstance(val, str) or not val.strip():
                    raise ValueError(f"missing or invalid required field: {req}")
            valid_names = {f.name for f in fields(cls)}
            filtered = {k: v for k, v in data.items() if k in valid_names}
            return cls(**filtered)


# Backward-compatible alias
ChallengeSynapse = VantageProbeSynapse


def canonical_evidence_payload(synapse: VantageProbeSynapse) -> bytes:
    """Serialize miner response evidence fields into canonical JSON bytes."""
    body = {
        "task_id": synapse.task_id,
        "task_type": synapse.task_type,
        "nonce": synapse.nonce,
        "target_url": synapse.target_url,
        "target_region": synapse.target_region,
        "miner_uid": synapse.miner_uid,
        "claimed_region": synapse.claimed_region,
        "asn": synapse.asn,
        "asn_tier": synapse.asn_tier,
        "ip_prefix_hash": synapse.ip_prefix_hash,
        "status_class": synapse.status_class,
        "dom_hash": synapse.dom_hash,
        "drainer_signals": list(synapse.drainer_signals),
        "cloaking_delta": round(float(synapse.cloaking_delta), 6),
        "result": synapse.result,
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def compute_evidence_hash(synapse: VantageProbeSynapse) -> str:
    """Compute SHA-256 hex digest of canonical evidence payload."""
    return hashlib.sha256(canonical_evidence_payload(synapse)).hexdigest()


def _coerce_secret(secret: bytes | str) -> bytes:
    raw = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    if not raw:
        raise ValueError("HMAC secret must not be empty")
    return raw


def sign_synapse(
    synapse: VantageProbeSynapse,
    secret: Optional[bytes | str] = None,
    keypair: Any = None,
) -> str:
    """Sign synapse canonical evidence using HMAC-SHA256 or a Bittensor keypair."""
    payload = canonical_evidence_payload(synapse)
    if keypair is not None:
        raw_sig = keypair.sign(payload)
        sig = raw_sig.hex() if isinstance(raw_sig, (bytes, bytearray)) else str(raw_sig)
        ss58 = getattr(keypair, "ss58_address", None)
        if ss58 and not synapse.signer_hotkey:
            synapse.signer_hotkey = str(ss58)
    elif secret is not None:
        sig = hmac.new(_coerce_secret(secret), payload, hashlib.sha256).hexdigest()
    else:
        raise ValueError("Either secret or keypair is required to sign synapse")

    synapse.signature = sig
    return sig


def verify_synapse_signature(
    synapse: VantageProbeSynapse,
    secret: Optional[bytes | str] = None,
    keypair: Any = None,
    expected_hotkey: Optional[str] = None,
) -> bool:
    """Verify evidence hash integrity and HMAC or keypair signature."""
    if not synapse.evidence_hash or not synapse.signature:
        return False

    expected_hash = compute_evidence_hash(synapse)
    if not hmac.compare_digest(synapse.evidence_hash, expected_hash):
        return False

    if expected_hotkey is not None and synapse.signer_hotkey != expected_hotkey:
        return False

    payload = canonical_evidence_payload(synapse)
    if keypair is not None:
        try:
            sig_bytes = bytes.fromhex(synapse.signature)
        except ValueError:
            return False
        return bool(keypair.verify(payload, sig_bytes))

    if secret is not None:
        try:
            expected_sig = hmac.new(_coerce_secret(secret), payload, hashlib.sha256).hexdigest()
        except ValueError:
            return False
        return hmac.compare_digest(expected_sig, synapse.signature)

    if HAS_BITTENSOR and synapse.signer_hotkey and hasattr(bt, "Keypair"):
        try:
            sig_bytes = bytes.fromhex(synapse.signature)
            kp = bt.Keypair(ss58_address=synapse.signer_hotkey)
            return bool(kp.verify(payload, sig_bytes))
        except Exception:
            return False

    return False
