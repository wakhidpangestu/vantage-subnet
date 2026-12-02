"""Offline simulator for testing Vantage Hard Gate, `/24` Sybil clustering, and tier incentives."""

from dataclasses import dataclass
from typing import Dict, List, Optional

from subnet.reward import MinerObservation, compute_epoch_weights


@dataclass
class SimulatedMiner:
    """Represents a miner profile in offline adversarial simulations."""

    uid: int
    label: str
    correctness: float
    geo_score: float = 1.0
    consensus_score: float = 1.0
    discovery_novelty: float = 0.5
    evidence_quality: float = 1.0
    latency_ms: float = 1500.0
    evidence_valid: bool = True
    canary_passed: bool = True
    asn_tier: str = "residential"
    ip_prefix_hash: Optional[str] = None
    dom_hash: Optional[str] = None
    status_class: str = "ok"


def run_epoch_simulation(
    miners: List[SimulatedMiner],
    previous_ema: Optional[Dict[int, float]] = None,
) -> Dict[int, float]:
    """Run one simulated epoch and return normalized emission weights per UID."""
    observations = [
        MinerObservation(
            uid=m.uid,
            correctness=m.correctness,
            geo_score=m.geo_score,
            consensus_score=m.consensus_score,
            discovery_novelty=m.discovery_novelty,
            evidence_quality=m.evidence_quality,
            latency_ms=m.latency_ms,
            evidence_valid=m.evidence_valid,
            canary_passed=m.canary_passed,
            asn_tier=m.asn_tier,
            ip_prefix_hash=m.ip_prefix_hash,
            dom_hash=m.dom_hash,
            status_class=m.status_class,
        )
        for m in miners
    ]
    return compute_epoch_weights(observations, previous_ema=previous_ema)
