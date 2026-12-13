"""Incentive mechanism, Hard Gate, Sybil clustering, and anti-gaming reward engine."""

from collections import Counter
from dataclasses import dataclass, replace
import math
from typing import Any, Dict, List, Optional, Tuple


VANTAGE_TIER_MULTIPLIERS: Dict[str, float] = {
    "residential": 1.0,
    "mobile": 1.0,
    "datacenter": 0.25,
}

LATENCY_FLOOR_MS = 800.0
DEFAULT_MAX_LATENCY_MS = 12000.0
GEO_GATE_THRESHOLD = 0.70
WAF_PARTIAL_SCORE = 0.30
UNCORROBORATED_MINORITY_CONSENSUS = 0.50
UNVERIFIED_CLAIM_MULTIPLIER = 0.50
WEIGHT_UNITS = 1_000_000
# Sharpening exponent applied to EMA scores before normalization. A Sybil operator that splits
# one honest score s across N same-prefix hotkeys gets s/N per hotkey (1/k prefix decay), so its
# combined weight is N * (s/N)^p = s^p * N^(1-p): strictly less than one honest miner for p > 1.
# p = 2.0 makes that penalty N^-1 (halved at N = 2). Mirrored in Rust as WEIGHTS_POWER.
WEIGHTS_POWER = 2.0
_UNVERIFIED_PREFIX_BUCKET = "__unverified_prefix__"


def effective_tier_multiplier(asn_tier: str, asn_verified: bool = True) -> float:
    """Return tier multiplier, capping unverified residential/mobile claims at 0.50x."""
    base = VANTAGE_TIER_MULTIPLIERS.get(asn_tier, 0.0) if isinstance(asn_tier, str) else 0.0
    if base <= 0.0:
        return 0.0
    return base if asn_verified else min(base, UNVERIFIED_CLAIM_MULTIPLIER)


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
    asn_verified: bool = True
    ip_prefix_hash: Optional[str] = None
    dom_hash: Optional[str] = None
    structural_dom_hash: Optional[str] = None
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
    """Verify mandatory cryptographic, geo, canary, status, and latency bounds."""
    if not obs.evidence_valid or not obs.canary_passed:
        return False
    if obs.status_class not in ("ok", "waf_blocked"):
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
    """Penalize duplicate or equivocating responses coming from the same IP prefix cluster.

    Distinct prefixes reaching identical consensus do not incur penalties;
    all submissions sharing an ip_prefix_hash (or missing ip_prefix_hash under
    '__unverified_prefix__') decay by 1/k even if they vary dom_hash.
    """
    prefix_by_uid: Dict[int, str] = {}
    counts: Counter = Counter()

    for obs in observations:
        raw_pref = obs.ip_prefix_hash.strip() if isinstance(obs.ip_prefix_hash, str) else ""
        bucket = raw_pref if raw_pref else _UNVERIFIED_PREFIX_BUCKET
        prefix_by_uid[obs.uid] = bucket
        counts[bucket] += 1

    return {obs.uid: 1.0 / counts[prefix_by_uid[obs.uid]] for obs in observations}


def _region_key(region: Optional[str]) -> str:
    return region.strip() if isinstance(region, str) and region.strip() else "__global__"


def _obs_consensus_dom(obs: MinerObservation) -> Optional[str]:
    if isinstance(obs.structural_dom_hash, str) and obs.structural_dom_hash:
        return obs.structural_dom_hash
    if isinstance(obs.dom_hash, str) and obs.dom_hash:
        return obs.dom_hash
    return None


def _collect_regional_consensus(
    observations: List[MinerObservation],
) -> Tuple[Dict[str, set], Dict[tuple, set], set, Dict[str, int]]:
    """Collect unambiguous per-(region, prefix) DOM votes and detect prefix equivocation."""
    prefix_doms: Dict[tuple, set] = {}
    for obs in observations:
        dom = _obs_consensus_dom(obs)
        if not passes_hard_gate(obs) or obs.status_class != "ok" or not dom:
            continue
        region_key = _region_key(obs.region)
        prefix_key = obs.ip_prefix_hash or "__unverified__"
        prefix_doms.setdefault((region_key, prefix_key), set()).add(dom)

    region_prefixes: Dict[str, set] = {}
    dom_prefixes: Dict[tuple, set] = {}
    conflicted: set = set()
    conflicted_counts: Dict[str, int] = {}

    for (region_key, prefix_key), dom_set in prefix_doms.items():
        if len(dom_set) > 1:
            conflicted.add((region_key, prefix_key))
            conflicted_counts[region_key] = conflicted_counts.get(region_key, 0) + 1
            continue
        only_dom = next(iter(dom_set))
        region_prefixes.setdefault(region_key, set()).add(prefix_key)
        dom_prefixes.setdefault((region_key, only_dom), set()).add(prefix_key)

    return region_prefixes, dom_prefixes, conflicted, conflicted_counts


def summarize_regional_consensus(observations: List[MinerObservation]) -> Dict[str, Dict[str, Any]]:
    """Summarize distinct non-conflicted prefixes, corroboration, and equivocations per region."""
    region_prefixes, _, _, conflicted_counts = _collect_regional_consensus(observations)
    summary: Dict[str, Dict[str, Any]] = {}
    for region_key in dict.fromkeys([*region_prefixes.keys(), *conflicted_counts.keys()]):
        distinct_prefixes = len(region_prefixes.get(region_key, ()))
        summary[region_key] = {
            "distinct_prefixes": distinct_prefixes,
            "corroborated": distinct_prefixes >= 2,
            "conflicted_prefixes": conflicted_counts.get(region_key, 0),
        }
    return summary


def compute_consensus_scores(observations: List[MinerObservation]) -> Dict[int, float]:
    """Compute cross-/24 DOM consensus within each region with equivocation rejection.

    Single non-conflicted prefix in a region receives UNCORROBORATED_MINORITY_CONSENSUS (0.50);
    corroborated regions (>= 2 distinct non-conflicted /24 prefixes) score agreed / total_prefixes.
    Equivocating prefixes submitting multiple DOM hashes in a challenge receive 0.0.
    """
    region_prefixes, dom_prefixes, conflicted, _ = _collect_regional_consensus(observations)

    scores: Dict[int, float] = {}
    for obs in observations:
        if not passes_hard_gate(obs):
            scores[obs.uid] = 0.0
            continue
        dom = _obs_consensus_dom(obs)
        if obs.status_class == "waf_blocked" or not dom:
            scores[obs.uid] = _finite01(obs.consensus_score)
            continue
        if obs.status_class != "ok":
            scores[obs.uid] = 0.0
            continue
        region_key = _region_key(obs.region)
        prefix_key = obs.ip_prefix_hash or "__unverified__"
        if (region_key, prefix_key) in conflicted:
            scores[obs.uid] = 0.0
            continue
        total_prefixes = len(region_prefixes.get(region_key, ()))
        if total_prefixes == 0:
            scores[obs.uid] = 0.0
            continue
        if total_prefixes == 1:
            scores[obs.uid] = UNCORROBORATED_MINORITY_CONSENSUS
            continue
        agreed = len(dom_prefixes.get((region_key, dom), ()))
        scores[obs.uid] = _finite01(agreed / total_prefixes)
    return scores


def score_response(obs: MinerObservation, sybil_factor: float = 1.0) -> float:
    """Compute bounded reward in [0.0, 1.0] using Hard Gate + 5-factor formula."""
    if not passes_hard_gate(obs):
        return 0.0

    # Fail closed on unknown ASN tiers and cap unverified claims at 0.50x.
    tier_mult = effective_tier_multiplier(obs.asn_tier, obs.asn_verified)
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


def normalize_weights(scores: Dict[int, float], sharpen_power: float = WEIGHTS_POWER) -> Dict[int, float]:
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
    has_prev = bool(prev)
    ema_scores: Dict[int, float] = {}

    for obs in observations:
        if not obs.canary_passed:
            ema_scores[obs.uid] = 0.0
            continue
        effective_obs = replace(obs, consensus_score=consensus_scores[obs.uid])
        raw = score_response(effective_obs, sybil_factor=sybil_factors[obs.uid])
        if obs.uid in prev:
            prior = _finite01(prev[obs.uid], default=0.0)
        elif has_prev:
            # On ongoing epochs (epoch 2+), newly arrived/rotated UIDs ramp up from 0.0.
            prior = 0.0
        else:
            prior = raw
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
