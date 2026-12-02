"""Incentive mechanism, Hard Gate, Sybil clustering, and anti-gaming reward engine."""

from collections import Counter
from dataclasses import dataclass, replace
import math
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
WEIGHT_UNITS = 1_000_000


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
    region: Optional[str] = None


def _finite01(value: float, default: float = 0.0) -> float:
    """Clamp finite numeric value to [0.0, 1.0]; non-finite values fail closed."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    num = float(value)
    if not math.isfinite(num):
        return default
    return max(0.0, min(1.0, num))


def _clamp01(value: float) -> float:
    """Clamp value to [0.0, 1.0] without the Python min(1.0, NaN) == 1.0 trap."""
    return _finite01(value, default=0.0)


def _is_finite_number(value: float) -> bool:
    return not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(value)


def passes_hard_gate(obs: MinerObservation) -> bool:
    """Verify mandatory cryptographic, geo, canary, and latency bounds."""
    if not obs.evidence_valid or not obs.canary_passed:
        return False
    if not _is_finite_number(obs.geo_score) or obs.geo_score < GEO_GATE_THRESHOLD:
        return False
    if (
        not _is_finite_number(obs.latency_ms)
        or not _is_finite_number(obs.max_latency_ms)
        or obs.max_latency_ms <= 0.0
        or obs.latency_ms < 0.0
        or obs.latency_ms > obs.max_latency_ms
    ):
        return False
    return True


def compute_speed_score(
    latency_ms: float,
    floor_ms: float = LATENCY_FLOOR_MS,
    max_latency_ms: float = DEFAULT_MAX_LATENCY_MS,
) -> float:
    """Compute bounded latency score with floor so datacenter speed cannot dominate."""
    if (
        not _is_finite_number(latency_ms)
        or not _is_finite_number(floor_ms)
        or not _is_finite_number(max_latency_ms)
        or latency_ms < 0.0
        or floor_ms < 0.0
        or max_latency_ms <= 0.0
    ):
        return 0.0
    if latency_ms <= floor_ms:
        return 1.0
    span = max(1.0, max_latency_ms - floor_ms)
    decay = (latency_ms - floor_ms) / span
    return _finite01(1.0 - decay)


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


def compute_consensus_scores(observations: List[MinerObservation]) -> Dict[int, float]:
    """Compute cross-/24 DOM consensus within each region.

    Grouping by region preserves valid regional minorities (e.g. 1 APAC miner
    seeing a geo-cloaked drainer vs 15 US miners seeing a clean page) while
    still counting distinct /24 prefixes per region against regional outliers.
    """
    region_prefixes: Dict[str, set] = {}
    dom_prefixes: Dict[tuple, set] = {}

    for obs in observations:
        if not passes_hard_gate(obs) or obs.status_class != "ok" or not obs.dom_hash:
            continue
        region_key = obs.region.strip() if isinstance(obs.region, str) and obs.region.strip() else "__global__"
        prefix_key = obs.ip_prefix_hash or f"uid:{obs.uid}"
        region_prefixes.setdefault(region_key, set()).add(prefix_key)
        dom_prefixes.setdefault((region_key, obs.dom_hash), set()).add(prefix_key)

    scores: Dict[int, float] = {}
    for obs in observations:
        if not passes_hard_gate(obs):
            scores[obs.uid] = 0.0
            continue
        if obs.status_class == "waf_blocked" or not obs.dom_hash:
            scores[obs.uid] = _finite01(obs.consensus_score)
            continue
        if obs.status_class != "ok":
            scores[obs.uid] = 0.0
            continue
        region_key = obs.region.strip() if isinstance(obs.region, str) and obs.region.strip() else "__global__"
        total_prefixes = len(region_prefixes.get(region_key, ()))
        if total_prefixes == 0:
            scores[obs.uid] = 0.0
            continue
        agreed = len(dom_prefixes.get((region_key, obs.dom_hash), ()))
        scores[obs.uid] = _finite01(agreed / total_prefixes)
    return scores


def score_response(obs: MinerObservation, sybil_factor: float = 1.0) -> float:
    """Compute bounded reward in [0.0, 1.0] using Hard Gate + 5-factor formula."""
    if not passes_hard_gate(obs):
        return 0.0

    # Fail closed on unknown ASN tiers instead of granting datacenter credit.
    tier_mult = VANTAGE_TIER_MULTIPLIERS.get(obs.asn_tier, 0.0) if isinstance(obs.asn_tier, str) else 0.0
    if tier_mult <= 0.0:
        return 0.0

    sf = _finite01(sybil_factor)
    if obs.status_class == "waf_blocked":
        return round(_finite01(WAF_PARTIAL_SCORE * tier_mult * sf), 6)

    c_detect = _finite01(obs.correctness)
    s_geo = _finite01(obs.geo_score)
    n_component = _finite01(
        (0.60 * _finite01(obs.consensus_score)) + (0.40 * _finite01(obs.discovery_novelty))
    )
    q_evid = _finite01(obs.evidence_quality)
    l_speed = compute_speed_score(obs.latency_ms, max_latency_ms=obs.max_latency_ms)

    weighted = (
        (0.35 * c_detect)
        + (0.25 * s_geo)
        + (0.20 * n_component)
        + (0.10 * q_evid)
        + (0.10 * l_speed)
    )
    final_score = weighted * tier_mult * sf
    return round(_finite01(final_score), 6)


def _safe_sharpen(value: float, power: float) -> float:
    if not _is_finite_number(value) or value <= 0.0:
        return 0.0
    try:
        out = float(value) ** power
    except OverflowError:
        return 0.0
    return out if math.isfinite(out) else 0.0


def normalize_weights(scores: Dict[int, float], sharpen_power: float = 1.5) -> Dict[int, float]:
    """Normalize positive scores with sharpening to exact 1.0 via 1_000_000 integer units."""
    if not _is_finite_number(sharpen_power) or sharpen_power <= 0.0:
        raise ValueError("sharpen_power must be finite and > 0.0")
    if not scores:
        return {}

    sharpened = {uid: _safe_sharpen(val, sharpen_power) for uid, val in scores.items()}
    total = sum(sharpened.values())
    if total <= 0.0 or not math.isfinite(total):
        return {uid: 0.0 for uid in sharpened}

    units = {uid: int((val / total) * WEIGHT_UNITS) for uid, val in sharpened.items()}
    remainder = WEIGHT_UNITS - sum(units.values())
    if remainder != 0:
        max_val = max(sharpened.values())
        top_uids = sorted(uid for uid, val in sharpened.items() if val == max_val)
        step = 1 if remainder > 0 else -1
        for idx in range(abs(remainder)):
            units[top_uids[idx % len(top_uids)]] += step

    return {uid: count / WEIGHT_UNITS for uid, count in units.items()}


def compute_epoch_ema(
    observations: List[MinerObservation],
    previous_ema: Optional[Dict[int, float]] = None,
    alpha: float = 0.20,
) -> Dict[int, float]:
    """Compute bounded EMA scores with internal regional consensus, Sybil decay, and canary reset."""
    if not _is_finite_number(alpha) or alpha < 0.0 or alpha > 1.0:
        raise ValueError("alpha must be finite in [0.0, 1.0]")

    sybil_factors = compute_sybil_factors(observations)
    consensus_scores = compute_consensus_scores(observations)
    prev = previous_ema or {}
    ema_scores: Dict[int, float] = {}

    for obs in observations:
        if not obs.canary_passed:
            ema_scores[obs.uid] = 0.0
            continue
        effective_obs = replace(obs, consensus_score=consensus_scores[obs.uid])
        raw = score_response(effective_obs, sybil_factor=sybil_factors[obs.uid])
        prior = _finite01(prev[obs.uid], default=0.0) if obs.uid in prev else raw
        ema_scores[obs.uid] = _finite01((alpha * raw) + ((1.0 - alpha) * prior))

    return ema_scores


def compute_epoch_weights(
    observations: List[MinerObservation],
    previous_ema: Optional[Dict[int, float]] = None,
    alpha: float = 0.20,
) -> Dict[int, float]:
    """Aggregate epoch observations with Sybil clustering, EMA, and canary reset."""
    ema_scores = compute_epoch_ema(observations, previous_ema=previous_ema, alpha=alpha)
    return normalize_weights(ema_scores)
