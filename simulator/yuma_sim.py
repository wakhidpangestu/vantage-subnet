"""Offline simulator for testing incentive robustness and Sybil resistance."""

from dataclasses import dataclass
from typing import Dict, List

from subnet.reward import MinerObservation, compute_epoch_weights


@dataclass
class SimulatedMiner:
    """Represents a miner profile in offline simulations."""

    uid: int
    label: str
    correctness: float
    novelty: float
    latency_ms: float
    evidence_valid: bool = True


def run_epoch_simulation(miners: List[SimulatedMiner]) -> Dict[int, float]:
    """Run one simulated epoch and return normalized emission weights per UID."""
    observations = [
        MinerObservation(
            uid=m.uid,
            correctness=m.correctness,
            novelty=m.novelty,
            latency_ms=m.latency_ms,
            evidence_valid=m.evidence_valid,
        )
        for m in miners
    ]
    return compute_epoch_weights(observations)
