"""Incentive mechanism, Hard Gate, Sybil clustering, and anti-gaming reward engine."""

from collections import Counter
from dataclasses import dataclass
from typing import Dict, List, Optional


VANTAGE_TIER_MULTIPLIERS: Dict[str, float] = {
    "residential": 1.0,
    "mobile": 1.0,
    "datacenter": 0.25,
}

LATENCY_FLOOR_MS = 800.0
DEFAULT_MAX_LATENCY_MS = 12000.0
GEO_GATE_THRESHOLD = 0.70
WAF_PARTIAL_SCORE = 0.30


@dataclass
class MinerObservation:
    """Normalized observation of a miner response for scoring."""

    uid: int
    correctness: float  # C_detect in [0, 1]
    geo_score: float = 1.0  # S_geo in [0, 1]
    consensus_score: float = 1.0  # Cross-/24 consensus agreement in [0, 1]
    discovery_novelty: float = 0.5  # First-discovery / unique signal bonus in [0, 1]
    evidence_quality: float = 1.0  # Q_evid completeness in [0, 1]
    latency_ms: float = 1000.0
    evidence_valid: bool = True
    canary_passed: bool = True
    asn_tier: str = "residential"  # "residential" | "mobile" | "datacenter"
    ip_prefix_hash: Optional[str] = None
    dom_hash: Optional[str] = None
    status_class: str = "ok"  # "ok" | "waf_blocked"
    max_latency_ms: float = DEFAULT_MAX_LATENCY_MS


def _clamp01(value: float) -> float:
    return max(0.0, min(1.0, value))


def passes_hard_gate(obs: MinerObservation) -> bool:
    """Verify mandatory cryptographic, geo, canary, and latency bounds."""
    if not obs.evidence_valid or not obs.canary_passed:
        return False
    if obs.geo_score < GEO_GATE_THRESHOLD:
        return False
    if obs.latency_ms < 0.0 or obs.latency_ms > obs.max_latency_ms:
        return False
    return True


def compute_speed_score(
    latency_ms: float,
    floor_ms: float = LATENCY_FLOOR_MS,
    max_latency_ms: float = DEFAULT_MAX_LATENCY_MS,
) -> float:
    """Compute bounded latency score with floor so datacenter speed cannot dominate."""
    if latency_ms <= floor_ms:
        return 1.0
    span = max(1.0, max_latency_ms - floor_ms)
    decay = (latency_ms - floor_ms) / span
    return _clamp01(1.0 - decay)


def compute_sybil_factors(observations: List[MinerObservation]) -> Dict[int, float]:
    """Penalize duplicate responses coming from the same IP prefix cluster.

    Distinct /24 prefixes reaching identical consensus do not incur penalties;
    only shared (ip_prefix_hash, dom_hash) clones inside the same /24 cluster decay by 1/k.
    """
    cluster_keys: Dict[int, Optional[tuple]] = {}
    counts: Counter = Counter()

    for obs in observations:
        if obs.ip_prefix_hash and obs.dom_hash:
            key = (obs.ip_prefix_hash, obs.dom_hash)
            cluster_keys[obs.uid] = key
            counts[key] += 1
        else:
            cluster_keys[obs.uid] = None

    factors: Dict[int, float] = {}
    for obs in observations:
        key = cluster_keys[obs.uid]
        factors[obs.uid] = 1.0 / counts[key] if key is not None else 1.0
    return factors


def score_response(obs: MinerObservation, sybil_factor: float = 1.0) -> float:
    """Compute bounded reward in [0.0, 1.0] using Hard Gate + 5-factor formula."""
    if not passes_hard_gate(obs):
        return 0.0

    tier_mult = VANTAGE_TIER_MULTIPLIERS.get(obs.asn_tier, 0.25)

    if obs.status_class == "waf_blocked":
        return round(_clamp01(WAF_PARTIAL_SCORE * tier_mult * sybil_factor), 6)

    c_detect = _clamp01(obs.correctness)
    s_geo = _clamp01(obs.geo_score)
    n_component = _clamp01(
        (0.60 * _clamp01(obs.consensus_score)) + (0.40 * _clamp01(obs.discovery_novelty))
    )
    q_evid = _clamp01(obs.evidence_quality)
    l_speed = compute_speed_score(obs.latency_ms, max_latency_ms=obs.max_latency_ms)

    weighted = (
        (0.35 * c_detect)
        + (0.25 * s_geo)
        + (0.20 * n_component)
        + (0.10 * q_evid)
        + (0.10 * l_speed)
    )
    final_score = weighted * tier_mult * _clamp01(sybil_factor)
    return round(_clamp01(final_score), 6)


def normalize_weights(scores: Dict[int, float], sharpen_power: float = 1.5) -> Dict[int, float]:
    """Normalize positive scores with sharpening. Returns all 0.0 if every miner fails."""
    sharpened = {uid: (max(0.0, val) ** sharpen_power) for uid, val in scores.items()}
    total = sum(sharpened.values())
    if total <= 0.0:
        return {uid: 0.0 for uid in sharpened}
    return {uid: round(val / total, 6) for uid, val in sharpened.items()}


def compute_epoch_weights(
    observations: List[MinerObservation],
    previous_ema: Optional[Dict[int, float]] = None,
    alpha: float = 0.20,
) -> Dict[int, float]:
    """Aggregate epoch observations with Sybil clustering, EMA, and canary reset."""
    sybil_factors = compute_sybil_factors(observations)
    prev = previous_ema or {}
    ema_scores: Dict[int, float] = {}

    for obs in observations:
        if not obs.canary_passed:
            ema_scores[obs.uid] = 0.0
            continue
        raw = score_response(obs, sybil_factor=sybil_factors[obs.uid])
        prior = prev.get(obs.uid, raw)
        ema_scores[obs.uid] = (alpha * raw) + ((1.0 - alpha) * prior)

    return normalize_weights(ema_scores)
