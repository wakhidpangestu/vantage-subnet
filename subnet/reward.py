"""Incentive mechanism and anti-gaming reward calculation."""

from dataclasses import dataclass
from typing import Dict, List


@dataclass
class MinerObservation:
    """Normalized observation of a miner response for a single challenge."""

    uid: int
    correctness: float  # 0.0 to 1.0
    novelty: float  # 0.0 to 1.0 (uniqueness / non-copied signal)
    latency_ms: float
    evidence_valid: bool


def score_response(obs: MinerObservation, max_latency_ms: float = 5000.0) -> float:
    """Compute bounded reward in [0.0, 1.0] for one miner observation.

    Penalizes invalid evidence to 0.0 immediately and applies a latency decay
    factor so slow or replayed responses cannot farm full emissions.
    """
    if not obs.evidence_valid:
        return 0.0

    correctness = max(0.0, min(1.0, obs.correctness))
    novelty = max(0.0, min(1.0, obs.novelty))

    clamped_latency = max(0.0, min(obs.latency_ms, max_latency_ms))
    speed_score = 1.0 - (clamped_latency / max_latency_ms) * 0.5

    raw = (0.60 * correctness) + (0.25 * novelty) + (0.15 * speed_score)
    return round(max(0.0, min(1.0, raw)), 6)


def normalize_weights(scores: Dict[int, float]) -> Dict[int, float]:
    """Normalize positive miner scores into weight distribution summing to 1.0."""
    cleaned = {uid: max(0.0, val) for uid, val in scores.items()}
    total = sum(cleaned.values())
    if total <= 0.0:
        n = len(cleaned)
        return {uid: (1.0 / n if n > 0 else 0.0) for uid in cleaned}
    return {uid: round(val / total, 6) for uid, val in cleaned.items()}


def compute_epoch_weights(observations: List[MinerObservation]) -> Dict[int, float]:
    """Aggregate observations into normalized epoch weights per miner UID."""
    scores = {obs.uid: score_response(obs) for obs in observations}
    return normalize_weights(scores)
