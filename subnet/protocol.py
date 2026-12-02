"""Protocol definitions (Synapse schemas) for Vantage miner-validator communication."""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class VantageProbeSynapse:
    """Challenge and response payload exchanged between Validator and Geo-Miner.

    When integrating with bittensor SDK, wrap/subclass `bt.Synapse` with these fields.
    Raw miner residential IPs are never stored or broadcast; only anonymized prefix hashes.
    """

    task_id: str
    task_type: str  # "canary" | "live_probe" | "discovery"
    target_url: str
    target_region: str = "APAC-ID"
    probe_tier: str = "tier2_browser"  # "tier1_fast" (5000ms) | "tier2_browser" (12000ms)
    payload: Dict[str, Any] = field(default_factory=dict)
    nonce: str = ""
    deadline_ms: int = 12000

    # Populated by Miner
    miner_uid: Optional[int] = None
    claimed_region: Optional[str] = None
    asn: Optional[str] = None
    asn_tier: str = "residential"  # "residential" | "mobile" | "datacenter"
    ip_prefix_hash: Optional[str] = None  # SHA-256(/24 or /48 + epoch salt)
    status_class: str = "clean"  # "clean" | "cloaked_malicious" | "waf_blocked" | "error"
    dom_hash: Optional[str] = None
    drainer_signals: List[str] = field(default_factory=list)
    cloaking_delta: float = 0.0
    result: Dict[str, Any] = field(default_factory=dict)
    evidence_hash: Optional[str] = None
    latency_ms: Optional[float] = None
    logs: List[str] = field(default_factory=list)


# Backward-compatible alias
ChallengeSynapse = VantageProbeSynapse
