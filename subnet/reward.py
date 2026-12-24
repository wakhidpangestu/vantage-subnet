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

# Quality-floored reserve burn. When the strongest miner's EMA stays below this target, the miner
# pool is capped at miner_share = clamp(top_score / QUALITY_EMISSION_TARGET, 0, 1) and the rest of
# the epoch's weight goes to RESERVE_BURN_UID (UID 0, the subnet owner hotkey), so normalization can
# never inflate a cohort of mediocre or unverified miners back up to 100% of miner emissions.
# A verified residential miner with full correctness scores ~0.90, an unverified claim caps at 0.45
# and a datacenter node at 0.225, so only the last two trigger the burn.
# Mirrored in Rust (vantage_core::reward) and TypeScript (web/src/lib/yuma-mirror.ts).
QUALITY_EMISSION_TARGET = 0.60
RESERVE_BURN_UID = 0

# Asymmetric false-positive penalty: a miner that flags a verified benign or decoy target as
# cloaked_malicious or phishing_risk gets C_detect = 0.0 on that target AND its whole round score
# multiplied by (1 - FALSE_POSITIVE_TRUST_PENALTY). Spam-flagging can never beat honest "clean".
FALSE_POSITIVE_TRUST_PENALTY = 0.50


# Detection skill, measured on blind canaries where the validator knows the answer. Skill is recall on
# threats plus specificity on clean pages, minus one, and it multiplies a miner's pay. An answer
# that does not depend on the page (always "clean", always "malicious", or a coin flip) is worth zero.
# Mirrored in Rust (vantage_core::reward) and TypeScript (web/src/lib/yuma-mirror.ts).
SKILL_WINDOW = 20
SKILL_MIN_THREATS = 3
SKILL_MIN_CLEAN = 1
UNPROVEN_SKILL = 0.50


def detection_skill(threats_caught: int, threats: int, clean_passed: int, clean: int) -> float:
    """Pay multiplier in [0, 1] from graded canaries; at most ``UNPROVEN_SKILL`` on a short record."""
    recall = _finite01(threats_caught / threats) if threats > 0 else 1.0
    specificity = _finite01(clean_passed / clean) if clean > 0 else 1.0
    skill = _finite01(recall + specificity - 1.0)
    if threats < SKILL_MIN_THREATS or clean < SKILL_MIN_CLEAN:
        return min(UNPROVEN_SKILL, skill)
    return skill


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
    # Set by the validator when the miner flagged a verified benign or decoy target as malicious.
    false_positive: bool = False
    # Anti-collusion evidence. baseline_dom_hash is the SHA-256 of the validator's own baseline
    # fetch for this target, volatile_markup says the returned HTML carries per-request tokens
    # (CSP nonce, Ray-ID, CSRF token, ts/nonce/cb query) and witness_digest is a digest of the
    # miner's unique witness artifact (TLSNotary presentation or signed RTT attestation).
    baseline_dom_hash: Optional[str] = None
    volatile_markup: bool = False
    witness_digest: Optional[str] = None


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


def _prefix_bucket(obs: MinerObservation) -> str:
    raw_pref = obs.ip_prefix_hash.strip() if isinstance(obs.ip_prefix_hash, str) else ""
    return raw_pref if raw_pref else _UNVERIFIED_PREFIX_BUCKET


def _nonempty(value: Optional[str]) -> Optional[str]:
    return value.strip() if isinstance(value, str) and value.strip() else None


def compute_collusion_clusters(observations: List[MinerObservation]) -> List[List[int]]:
    """Find cross-prefix mirror / proxy-relay clusters (size >= 2), deterministic order.

    Two miners on DIFFERENT ``/24`` prefixes are linked when either:

    a) both return byte-identical raw HTML (``dom_hash``) for a page
       that carries per-request volatile markup (``volatile_markup``), while the validator's own
       baseline fetch of the same target produced different bytes (``baseline_dom_hash`` present
       and not equal). Independent fetches of a volatile page can never collide byte-for-byte;
       a genuinely static or edge-cached page matches the baseline and is exempt, and honest
       miners that only agree on ``structural_dom_hash`` are never linked; or
    b) both present the same non-empty ``witness_digest``: TLSNotary presentations and signed
       RTT attestations are nonce-bound per miner, so a duplicate is a shared, replayed artifact.

    Same-prefix duplicates are left to ``compute_sybil_factors`` (``1/k``) so they are not
    penalized twice. Clusters are connected components of these links.
    """
    candidates = [
        obs for obs in observations if isinstance(obs.uid, int) and obs.uid >= 0 and obs.evidence_valid
    ]
    parent: Dict[int, int] = {obs.uid: obs.uid for obs in candidates}

    def _find(uid: int) -> int:
        while parent[uid] != uid:
            parent[uid] = parent[parent[uid]]
            uid = parent[uid]
        return uid

    def _union(a: int, b: int) -> None:
        ra, rb = _find(a), _find(b)
        if ra != rb:
            lo, hi = (ra, rb) if ra < rb else (rb, ra)
            parent[hi] = lo

    ordered = sorted(candidates, key=lambda o: o.uid)
    for i, left in enumerate(ordered):
        for right in ordered[i + 1 :]:
            if left.uid == right.uid or _prefix_bucket(left) == _prefix_bucket(right):
                continue
            l_wit, r_wit = _nonempty(left.witness_digest), _nonempty(right.witness_digest)
            if l_wit is not None and l_wit == r_wit:
                _union(left.uid, right.uid)
                continue
            if left.status_class != "ok" or right.status_class != "ok":
                continue
            l_dom, r_dom = _nonempty(left.dom_hash), _nonempty(right.dom_hash)
            if l_dom is None or l_dom != r_dom:
                continue
            if not (left.volatile_markup and right.volatile_markup):
                continue
            l_base, r_base = _nonempty(left.baseline_dom_hash), _nonempty(right.baseline_dom_hash)
            if l_base is None or r_base is None or l_base == l_dom or r_base == r_dom:
                continue
            _union(left.uid, right.uid)

    groups: Dict[int, List[int]] = {}
    for obs in ordered:
        groups.setdefault(_find(obs.uid), [])
        if obs.uid not in groups[_find(obs.uid)]:
            groups[_find(obs.uid)].append(obs.uid)
    clusters = [sorted(members) for members in groups.values() if len(members) >= 2]
    return sorted(clusters, key=lambda members: members[0])


def compute_collusion_factors(observations: List[MinerObservation]) -> Dict[int, float]:
    """``collusion_factor = 1 / cluster_size`` (``1.0`` outside any cluster).

    Applied multiplicatively with the ``/24`` Sybil factor BEFORE ``WEIGHTS_POWER = 2.0``, so a
    relay ring of ``N`` miners earns ``N * (s/N)^2 = s^2 / N``: the same ``N^-1`` penalty as a
    same-prefix Sybil, now across distinct ``/24`` prefixes.
    """
    factors: Dict[int, float] = {obs.uid: 1.0 for obs in observations}
    for members in compute_collusion_clusters(observations):
        for uid in members:
            factors[uid] = 1.0 / len(members)
    return factors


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

    false_positive = obs.false_positive is True
    c_detect = 0.0 if false_positive else _finite01(obs.correctness)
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
    if false_positive:
        final_score *= 1.0 - FALSE_POSITIVE_TRUST_PENALTY
    return round(_finite01(final_score), 6)


def _safe_sharpen(value: float, power: float) -> float:
    if not _is_finite_number(value) or value <= 0.0:
        return 0.0
    try:
        out = float(value) ** power
    except OverflowError:
        return 0.0
    return out if math.isfinite(out) else 0.0


def normalize_weight_units(scores: Dict[int, float], sharpen_power: float = WEIGHTS_POWER) -> Dict[int, int]:
    """Fixed-point core of ``normalize_weights``: integer units summing to exactly ``WEIGHT_UNITS``.

    Each UID gets ``trunc(sharpened / total * WEIGHT_UNITS)``; the integer remainder goes one unit
    at a time to the top-scoring UIDs in ascending UID order. All zero when nothing is positive.
    Mirrored bit-for-bit by Rust ``normalize_weight_units`` and TypeScript ``normalizeWeightUnits``.
    """
    if not _is_finite_number(sharpen_power) or sharpen_power <= 0.0:
        raise ValueError("sharpen_power must be finite and > 0.0")
    if not scores:
        return {}

    sharpened = {uid: _safe_sharpen(val, sharpen_power) for uid, val in scores.items()}
    total = sum(sharpened[uid] for uid in sorted(sharpened))
    if total <= 0.0 or not math.isfinite(total):
        return {uid: 0 for uid in sharpened}

    units = {uid: int((val / total) * WEIGHT_UNITS) for uid, val in sharpened.items()}
    remainder = WEIGHT_UNITS - sum(units.values())
    if remainder != 0:
        max_val = max(sharpened.values())
        top_uids = sorted(uid for uid, val in sharpened.items() if val == max_val)
        step = 1 if remainder > 0 else -1
        for idx in range(abs(remainder)):
            units[top_uids[idx % len(top_uids)]] += step
    return units


def normalize_weights(scores: Dict[int, float], sharpen_power: float = WEIGHTS_POWER) -> Dict[int, float]:
    """Normalize positive scores with sharpening to exact 1.0 via 1_000_000 integer units."""
    units = normalize_weight_units(scores, sharpen_power)
    return {uid: count / WEIGHT_UNITS for uid, count in units.items()}


def miner_share_units(
    top_score: float,
    target: float = QUALITY_EMISSION_TARGET,
    any_hard_gate_pass: bool = True,
) -> int:
    """Miner-pool share in fixed-point units: ``trunc(clamp(top / target, 0, 1) * WEIGHT_UNITS)``.

    ``0`` when no miner passed the Hard Gate this round, so the whole epoch weight is burned.
    """
    if not _is_finite_number(target) or target <= 0.0:
        raise ValueError("target must be finite and > 0.0")
    if not any_hard_gate_pass:
        return 0
    top = _finite01(top_score)
    if top >= target:
        return WEIGHT_UNITS
    return max(0, min(WEIGHT_UNITS, int((top / target) * WEIGHT_UNITS)))


@dataclass(frozen=True)
class ReserveBurnOutcome:
    """Result of ``apply_reserve_burn``: weights (miners + burn UID) and the burn telemetry."""

    weights: Dict[int, float]
    units: Dict[int, int]
    reserve_burn_share: float
    miner_share: float
    top_miner_score: float
    burn_uid: Optional[int]
    triggered: bool


def apply_reserve_burn(
    ema_scores: Dict[int, float],
    *,
    burn_uid: Optional[int] = RESERVE_BURN_UID,
    target: float = QUALITY_EMISSION_TARGET,
    any_hard_gate_pass: bool = True,
    sharpen_power: float = WEIGHTS_POWER,
) -> ReserveBurnOutcome:
    """Quality-floored reserve burn over an epoch's EMA scores (fixed-point, deterministic).

    Without ``burn_uid`` in the cohort this is exactly ``normalize_weights``. With it, the burn UID
    is a sink, never a miner: miners split ``miner_share_units`` in proportion to their
    ``normalize_weight_units`` (integer ``floor`` scaling, remainder one unit at a time by
    descending units then ascending UID) and ``burn_uid`` receives ``WEIGHT_UNITS - miner units``.
    """
    if burn_uid is None or burn_uid not in ema_scores:
        units = normalize_weight_units(ema_scores, sharpen_power)
        return ReserveBurnOutcome(
            weights={uid: c / WEIGHT_UNITS for uid, c in units.items()},
            units=units,
            reserve_burn_share=0.0,
            miner_share=1.0 if any(units.values()) else 0.0,
            top_miner_score=max((_finite01(v) for v in ema_scores.values()), default=0.0),
            burn_uid=None,
            triggered=False,
        )

    miner_scores = {uid: val for uid, val in ema_scores.items() if uid != burn_uid}
    top = max((_finite01(v) for v in miner_scores.values()), default=0.0)
    base_units = normalize_weight_units(miner_scores, sharpen_power)
    share = miner_share_units(top, target, any_hard_gate_pass) if any(base_units.values()) else 0

    units: Dict[int, int] = {uid: (count * share) // WEIGHT_UNITS for uid, count in base_units.items()}
    remainder = share - sum(units.values())
    order = sorted((uid for uid, count in base_units.items() if count > 0), key=lambda u: (-base_units[u], u))
    for idx in range(remainder):
        units[order[idx % len(order)]] += 1
    burn_units = WEIGHT_UNITS - share
    units[burn_uid] = burn_units
    return ReserveBurnOutcome(
        weights={uid: c / WEIGHT_UNITS for uid, c in units.items()},
        units=units,
        reserve_burn_share=burn_units / WEIGHT_UNITS,
        miner_share=share / WEIGHT_UNITS,
        top_miner_score=round(top, 6),
        burn_uid=burn_uid,
        triggered=burn_units > 0,
    )


def compute_epoch_ema(
    observations: List[MinerObservation],
    previous_ema: Optional[Dict[int, float]] = None,
    alpha: float = 0.20,
) -> Dict[int, float]:
    """Compute bounded EMA scores with internal regional consensus, Sybil decay, and canary reset."""
    if not _is_finite_number(alpha) or alpha < 0.0 or alpha > 1.0:
        raise ValueError("alpha must be finite in [0.0, 1.0]")

    sybil_factors = compute_sybil_factors(observations)
    collusion_factors = compute_collusion_factors(observations)
    consensus_scores = compute_consensus_scores(observations)
    prev = previous_ema or {}
    has_prev = bool(prev)
    ema_scores: Dict[int, float] = {}

    for obs in observations:
        if not obs.canary_passed:
            ema_scores[obs.uid] = 0.0
            continue
        effective_obs = replace(obs, consensus_score=consensus_scores[obs.uid])
        raw = score_response(
            effective_obs,
            sybil_factor=sybil_factors[obs.uid] * collusion_factors.get(obs.uid, 1.0),
        )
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
