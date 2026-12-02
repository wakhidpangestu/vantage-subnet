"""Offline simulator for testing Vantage Hard Gate, `/24` Sybil clustering, and tier incentives."""

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from subnet.reward import (
    DEFAULT_MAX_LATENCY_MS,
    MinerObservation,
    compute_epoch_ema,
    compute_epoch_weights,
    normalize_weights,
)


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
    max_latency_ms: float = DEFAULT_MAX_LATENCY_MS
    region: Optional[str] = None


def to_observations(miners: List[SimulatedMiner]) -> List[MinerObservation]:
    """Convert simulated miner profiles into reward engine observations."""
    return [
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
            max_latency_ms=m.max_latency_ms,
            region=m.region,
        )
        for m in miners
    ]


def run_epoch_simulation(
    miners: List[SimulatedMiner],
    previous_ema: Optional[Dict[int, float]] = None,
    alpha: float = 0.20,
) -> Dict[int, float]:
    """Run one simulated epoch and return normalized emission weights per UID."""
    return compute_epoch_weights(to_observations(miners), previous_ema=previous_ema, alpha=alpha)


def run_multi_epoch_simulation(
    epochs: List[List[SimulatedMiner]],
    previous_ema: Optional[Dict[int, float]] = None,
    alpha: float = 0.20,
) -> Tuple[List[Dict[int, float]], Dict[int, float]]:
    """Run multiple epochs while persisting EMA state across epochs."""
    ema = dict(previous_ema) if previous_ema else None
    weights_history: List[Dict[int, float]] = []

    for miners in epochs:
        ema = compute_epoch_ema(to_observations(miners), previous_ema=ema, alpha=alpha)
        weights_history.append(normalize_weights(ema))

    return weights_history, (ema or {})
