"""Offline simulator for testing Vantage Hard Gate, `/24` Sybil clustering, and tier incentives."""

from dataclasses import dataclass
import hashlib
import json
import random
from typing import Any, Dict, List, Optional, Tuple

from subnet.reward import (
    DEFAULT_MAX_LATENCY_MS,
    MinerObservation,
    compute_consensus_scores,
    compute_epoch_ema,
    compute_epoch_weights,
    compute_sybil_factors,
    normalize_weights,
    summarize_regional_consensus,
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


def _sha256_canonical(payload: Any) -> str:
    """Return deterministic SHA-256 hex digest over canonical JSON."""
    serialized = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()


def _build_seeded_epoch_cohort(rng: random.Random) -> List[SimulatedMiner]:
    """Construct a deterministic cohort spanning residential, APAC minority, datacenter, and Sybil peers."""

    def _jitter_corr(base: float) -> float:
        return round(max(0.0, min(1.0, base + rng.uniform(-0.02, 0.02))), 6)

    def _jitter_lat(base: float, low: float = 100.0) -> float:
        return round(max(low, base + rng.uniform(-75.0, 75.0)), 3)

    return [
        SimulatedMiner(
            uid=1,
            label="res_us_alpha",
            correctness=_jitter_corr(0.95),
            geo_score=0.96,
            discovery_novelty=0.80,
            latency_ms=_jitter_lat(1300.0),
            asn_tier="residential",
            ip_prefix_hash="res_us_24_a",
            dom_hash="truth_us_dom",
            region="US",
        ),
        SimulatedMiner(
            uid=2,
            label="res_us_beta",
            correctness=_jitter_corr(0.94),
            geo_score=0.95,
            discovery_novelty=0.78,
            latency_ms=_jitter_lat(1350.0),
            asn_tier="residential",
            ip_prefix_hash="res_us_24_b",
            dom_hash="truth_us_dom",
            region="US",
        ),
        SimulatedMiner(
            uid=3,
            label="res_apac_minority",
            correctness=_jitter_corr(0.96),
            geo_score=0.97,
            discovery_novelty=0.92,
            latency_ms=_jitter_lat(1400.0),
            asn_tier="residential",
            ip_prefix_hash="res_apac_24_a",
            dom_hash="cloaked_apac_dom",
            region="APAC",
        ),
        SimulatedMiner(
            uid=4,
            label="dc_vps_east",
            correctness=_jitter_corr(0.95),
            geo_score=0.95,
            discovery_novelty=0.70,
            latency_ms=_jitter_lat(180.0, low=50.0),
            asn_tier="datacenter",
            ip_prefix_hash="dc_us_24_a",
            dom_hash="truth_us_dom",
            region="US",
        ),
        SimulatedMiner(
            uid=5,
            label="dc_vps_west",
            correctness=_jitter_corr(0.95),
            geo_score=0.95,
            discovery_novelty=0.70,
            latency_ms=_jitter_lat(210.0, low=50.0),
            asn_tier="datacenter",
            ip_prefix_hash="dc_us_24_b",
            dom_hash="truth_us_dom",
            region="US",
        ),
        # Three Sybil clones with distinct claimed labels but identical /24 prefix + DOM.
        SimulatedMiner(
            uid=6,
            label="indie_fiber_node_1",
            correctness=_jitter_corr(0.95),
            geo_score=0.95,
            discovery_novelty=0.80,
            latency_ms=_jitter_lat(1250.0),
            asn_tier="residential",
            ip_prefix_hash="sybil_us_24_shared",
            dom_hash="truth_us_dom",
            region="US",
        ),
        SimulatedMiner(
            uid=7,
            label="coastal_home_isp_2",
            correctness=_jitter_corr(0.95),
            geo_score=0.95,
            discovery_novelty=0.80,
            latency_ms=_jitter_lat(1260.0),
            asn_tier="residential",
            ip_prefix_hash="sybil_us_24_shared",
            dom_hash="truth_us_dom",
            region="US",
        ),
        SimulatedMiner(
            uid=8,
            label="metro_residential_3",
            correctness=_jitter_corr(0.95),
            geo_score=0.95,
            discovery_novelty=0.80,
            latency_ms=_jitter_lat(1270.0),
            asn_tier="residential",
            ip_prefix_hash="sybil_us_24_shared",
            dom_hash="truth_us_dom",
            region="US",
        ),
        SimulatedMiner(
            uid=9,
            label="us_outlier_node",
            correctness=_jitter_corr(0.90),
            geo_score=0.92,
            discovery_novelty=0.50,
            latency_ms=_jitter_lat(1450.0),
            asn_tier="residential",
            ip_prefix_hash="outlier_us_24_a",
            dom_hash="outlier_us_dom",
            region="US",
        ),
    ]


def generate_reproducibility_report(
    seed: int = 42,
    num_epochs: int = 4,
    alpha: float = 0.20,
) -> Dict[str, Any]:
    """Generate a seed-locked epoch-by-epoch scoring reproducibility report with SHA-256 digests."""
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise TypeError("seed must be an int")
    if isinstance(num_epochs, bool) or not isinstance(num_epochs, int) or num_epochs < 1:
        raise ValueError("num_epochs must be an int >= 1")

    rng = random.Random(seed)
    ema: Optional[Dict[int, float]] = None
    epoch_reports: List[Dict[str, Any]] = []

    for epoch_idx in range(1, num_epochs + 1):
        cohort = _build_seeded_epoch_cohort(rng)
        observations = to_observations(cohort)
        consensus_scores = compute_consensus_scores(observations)
        regional_consensus = summarize_regional_consensus(observations)
        sybil_factors = compute_sybil_factors(observations)
        ema = compute_epoch_ema(observations, previous_ema=ema, alpha=alpha)
        weights = normalize_weights(ema)

        tier_by_uid = {m.uid: m.asn_tier for m in cohort}
        res_share = round(
            sum(w for uid, w in weights.items() if tier_by_uid.get(uid) == "residential"),
            6,
        )
        mob_share = round(
            sum(w for uid, w in weights.items() if tier_by_uid.get(uid) == "mobile"),
            6,
        )
        dc_share = round(
            sum(w for uid, w in weights.items() if tier_by_uid.get(uid) == "datacenter"),
            6,
        )
        sybil_uids = {uid for uid, factor in sybil_factors.items() if factor < 1.0}
        sybil_cluster_share = round(sum(weights.get(uid, 0.0) for uid in sybil_uids), 6)

        sorted_weights = {uid: weights[uid] for uid in sorted(weights)}
        epoch_weight_digest = _sha256_canonical({str(uid): w for uid, w in sorted_weights.items()})

        epoch_reports.append(
            {
                "epoch": epoch_idx,
                "weights": sorted_weights,
                "ema_scores": {uid: round(ema[uid], 6) for uid in sorted(ema)},
                "consensus_scores": {
                    uid: round(consensus_scores[uid], 6) for uid in sorted(consensus_scores)
                },
                "sybil_factors": {
                    uid: round(sybil_factors[uid], 6) for uid in sorted(sybil_factors)
                },
                "tier_shares": {
                    "residential": res_share,
                    "mobile": mob_share,
                    "datacenter": dc_share,
                },
                "regional_consensus": regional_consensus,
                "sybil_cluster_share": sybil_cluster_share,
                "epoch_weight_digest": epoch_weight_digest,
            }
        )

    weight_digest = _sha256_canonical(
        [{str(uid): w for uid, w in ep["weights"].items()} for ep in epoch_reports]
    )
    report_body: Dict[str, Any] = {
        "seed": seed,
        "alpha": alpha,
        "num_epochs": num_epochs,
        "epochs": [
            {
                "epoch": ep["epoch"],
                "weights": {str(uid): w for uid, w in ep["weights"].items()},
                "ema_scores": {str(uid): s for uid, s in ep["ema_scores"].items()},
                "consensus_scores": {str(uid): s for uid, s in ep["consensus_scores"].items()},
                "sybil_factors": {str(uid): f for uid, f in ep["sybil_factors"].items()},
                "tier_shares": ep["tier_shares"],
                "regional_consensus": ep["regional_consensus"],
                "sybil_cluster_share": ep["sybil_cluster_share"],
                "epoch_weight_digest": ep["epoch_weight_digest"],
            }
            for ep in epoch_reports
        ],
        "final_weights": {str(uid): w for uid, w in epoch_reports[-1]["weights"].items()},
        "final_tier_shares": epoch_reports[-1]["tier_shares"],
        "weight_digest": weight_digest,
    }
    report_digest = _sha256_canonical(report_body)

    return {
        "seed": seed,
        "alpha": alpha,
        "num_epochs": num_epochs,
        "epochs": epoch_reports,
        "final_weights": epoch_reports[-1]["weights"],
        "final_tier_shares": epoch_reports[-1]["tier_shares"],
        "weight_digest": weight_digest,
        "report_digest": report_digest,
    }
