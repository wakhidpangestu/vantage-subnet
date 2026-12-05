"""Offline simulator for testing Vantage Hard Gate, `/24` Sybil clustering, and tier incentives."""

from dataclasses import dataclass, replace
import hashlib
import json
import math
import random
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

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


@dataclass
class ValidatorProfile:
    """Represents a subnet validator participating in stake-weighted Yuma Consensus."""

    uid: int
    label: str
    stake: float
    strategy: str = "honest"  # "honest" | "weight_copier" | "noisy" | "colluding"
    noise_scale: float = 0.0
    copy_lag_epochs: int = 1
    collude_target_uid: Optional[int] = None
    custom_weights: Optional[Dict[int, float]] = None


def _coerce_epoch_observations(
    miner_observations: Union[
        Sequence[Union[MinerObservation, SimulatedMiner]],
        Sequence[Sequence[Union[MinerObservation, SimulatedMiner]]],
    ],
    epochs: int,
) -> List[List[MinerObservation]]:
    """Normalize flat or per-epoch miner observations into per-epoch MinerObservation lists."""
    if not miner_observations:
        raise ValueError("miner_observations must not be empty")

    def _to_obs_item(item: Union[MinerObservation, SimulatedMiner]) -> MinerObservation:
        if isinstance(item, MinerObservation):
            return item
        if isinstance(item, SimulatedMiner):
            return to_observations([item])[0]
        raise TypeError(f"Unsupported miner observation type: {type(item)!r}")

    first = miner_observations[0]
    if isinstance(first, (list, tuple)):
        epoch_lists: List[List[MinerObservation]] = []
        for idx in range(epochs):
            raw_ep = miner_observations[idx % len(miner_observations)]
            if not isinstance(raw_ep, (list, tuple)) or not raw_ep:
                raise ValueError("Each epoch observation entry must be a non-empty sequence")
            epoch_lists.append([_to_obs_item(m) for m in raw_ep])
        return epoch_lists

    base_obs = [_to_obs_item(m) for m in miner_observations]  # type: ignore[arg-type]
    if epochs == 1:
        return [base_obs]

    # When a single cohort is passed for multi-epoch simulation, deterministically rotate
    # regional discovery novelty across active miners so live threat shifts occur each epoch.
    out_epochs: List[List[MinerObservation]] = [base_obs]
    n_miners = len(base_obs)
    for ep_idx in range(1, epochs):
        shifted: List[MinerObservation] = []
        for pos, obs in enumerate(base_obs):
            if not obs.evidence_valid or not obs.canary_passed or obs.status_class != "ok":
                shifted.append(obs)
                continue
            scout_slot = (pos + ep_idx) % n_miners
            novelty = 0.95 if scout_slot == 0 else (0.20 if scout_slot == 1 else round(0.45 + 0.05 * (scout_slot % 4), 4))
            corr_delta = 0.04 if scout_slot == 0 else (-0.08 if scout_slot == 1 else 0.0)
            new_corr = round(max(0.05, min(1.0, obs.correctness + corr_delta)), 6)
            shifted.append(replace(obs, correctness=new_corr, discovery_novelty=novelty))
        out_epochs.append(shifted)
    return out_epochs


def _normalize_stakes(validators: Sequence[ValidatorProfile]) -> Dict[int, float]:
    if not validators:
        raise ValueError("validators must not be empty")
    seen: set[int] = set()
    cleaned: Dict[int, float] = {}
    for val in validators:
        if val.uid in seen:
            raise ValueError(f"Duplicate validator uid: {val.uid}")
        seen.add(val.uid)
        if isinstance(val.stake, bool) or not isinstance(val.stake, (int, float)) or not math.isfinite(val.stake) or val.stake <= 0.0:
            raise ValueError(f"Validator {val.uid} stake must be finite and > 0")
        cleaned[val.uid] = float(val.stake)
    total = sum(cleaned.values())
    return {uid: stake / total for uid, stake in cleaned.items()}


def _normalize_simple_vector(vec: Dict[int, float], miner_uids: List[int]) -> Dict[int, float]:
    pos = {uid: max(0.0, float(vec.get(uid, 0.0))) for uid in miner_uids}
    tot = sum(pos.values())
    if tot <= 0.0 or not math.isfinite(tot):
        return {uid: 0.0 for uid in miner_uids}
    return {uid: pos[uid] / tot for uid in miner_uids}


def _compute_stake_weighted_consensus(
    validator_weights: Dict[int, Dict[int, float]],
    normalized_stakes: Dict[int, float],
    miner_uids: List[int],
    kappa: float,
) -> Dict[int, float]:
    """Compute stake-weighted consensus weight W_c_j per miner using clipping threshold kappa."""
    consensus: Dict[int, float] = {}
    threshold = max(1e-9, min(1.0, float(kappa)))
    for m_uid in miner_uids:
        pairs = sorted(
            ((validator_weights[v_uid].get(m_uid, 0.0), normalized_stakes[v_uid]) for v_uid in normalized_stakes),
            key=lambda item: item[0],
            reverse=True,
        )
        cum_stake = 0.0
        w_c = 0.0
        for weight_val, stake_share in pairs:
            cum_stake += stake_share
            if cum_stake >= threshold - 1e-12:
                w_c = weight_val
                break
        consensus[m_uid] = round(max(0.0, w_c), 6)
    return consensus


def run_yuma_consensus_simulation(
    validators: Sequence[ValidatorProfile],
    miner_observations: Union[
        Sequence[Union[MinerObservation, SimulatedMiner]],
        Sequence[Sequence[Union[MinerObservation, SimulatedMiner]]],
    ],
    *,
    kappa: float = 0.50,
    bond_alpha: float = 0.10,
    commit_reveal_enabled: bool = True,
    epochs: int = 4,
    _include_counterfactual: bool = True,
) -> Dict[str, Any]:
    """Simulate multi-validator stake-weighted Yuma Consensus and Commit-Reveal v3 (CRv3).

    Implements:
      1. Validator stake normalization S_i
      2. Stake-weighted median/clipping consensus weights W_c_j with kappa
      3. Consensus-clipped validator weights W_bar_ij = min(W_ij, W_c_j)
      4. Miner incentives I_j proportional to sum_i(S_i * W_bar_ij)
      5. EMA validator bond updates B_ij and validator dividends D_i = sum_j(B_ij * I_j)
      6. CRv3 timelock lag on 'weight_copier' validators vs live copying when CRv3 is disabled
    """
    if isinstance(epochs, bool) or not isinstance(epochs, int) or epochs < 1:
        raise ValueError("epochs must be an int >= 1")
    if isinstance(kappa, bool) or not isinstance(kappa, (int, float)) or not math.isfinite(kappa) or not (0.0 < kappa < 1.0):
        raise ValueError("kappa must be finite in (0.0, 1.0)")
    if isinstance(bond_alpha, bool) or not isinstance(bond_alpha, (int, float)) or not math.isfinite(bond_alpha) or not (0.0 < bond_alpha <= 1.0):
        raise ValueError("bond_alpha must be finite in (0.0, 1.0]")

    normalized_stakes = _normalize_stakes(validators)
    epoch_obs_list = _coerce_epoch_observations(miner_observations, epochs)
    miner_uids = sorted({obs.uid for ep in epoch_obs_list for obs in ep})
    if not miner_uids:
        raise ValueError("No miner UIDs present in miner_observations")

    uniform_weights = {uid: 1.0 / len(miner_uids) for uid in miner_uids}
    validator_emas: Dict[int, Optional[Dict[int, float]]] = {v.uid: None for v in validators}
    bonds: Dict[int, Dict[int, float]] = {
        v.uid: {m_uid: 0.0 for m_uid in miner_uids} for v in validators
    }
    consensus_history: List[Dict[int, float]] = []
    epoch_records: List[Dict[str, Any]] = []

    for ep_idx, obs_batch in enumerate(epoch_obs_list):
        non_copier_weights: Dict[int, Dict[int, float]] = {}
        for val in validators:
            if val.strategy == "weight_copier":
                continue
            if val.custom_weights is not None:
                non_copier_weights[val.uid] = _normalize_simple_vector(val.custom_weights, miner_uids)
                continue
            if val.strategy == "colluding":
                target = val.collude_target_uid if val.collude_target_uid in miner_uids else miner_uids[-1]
                non_copier_weights[val.uid] = {
                    uid: (1.0 if uid == target else 0.0) for uid in miner_uids
                }
                continue

            # Honest or noisy independent probing
            if val.strategy == "noisy" or val.noise_scale > 0.0:
                scale = val.noise_scale if val.noise_scale > 0.0 else 0.08
                rng = random.Random((val.uid * 1009) + (ep_idx * 97) + 42)
                perturbed = [
                    replace(
                        o,
                        correctness=max(0.0, min(1.0, o.correctness + rng.uniform(-scale, scale))),
                    )
                    for o in obs_batch
                ]
            else:
                perturbed = obs_batch

            next_ema = compute_epoch_ema(perturbed, previous_ema=validator_emas[val.uid], alpha=0.50)
            validator_emas[val.uid] = next_ema
            raw_w = normalize_weights(next_ema)
            non_copier_weights[val.uid] = _normalize_simple_vector(raw_w, miner_uids)

        # Compute live public consensus from non-copier validators for CRv3=False copying.
        if non_copier_weights:
            nc_stake_sum = sum(normalized_stakes[u] for u in non_copier_weights)
            nc_stakes = {u: normalized_stakes[u] / nc_stake_sum for u in non_copier_weights}
            live_target = _compute_stake_weighted_consensus(
                non_copier_weights, nc_stakes, miner_uids, kappa=float(kappa)
            )
            live_copy_vec = _normalize_simple_vector(live_target, miner_uids)
        else:
            live_copy_vec = dict(uniform_weights)

        validator_weights: Dict[int, Dict[int, float]] = dict(non_copier_weights)
        for val in validators:
            if val.strategy != "weight_copier":
                continue
            if not commit_reveal_enabled:
                # Without CRv3, weight copiers read plaintext on-chain weights in the same epoch.
                validator_weights[val.uid] = dict(live_copy_vec)
            else:
                lag = max(1, int(val.copy_lag_epochs))
                src_idx = ep_idx - lag
                if src_idx >= 0 and src_idx < len(consensus_history):
                    stale_vec = _normalize_simple_vector(consensus_history[src_idx], miner_uids)
                    validator_weights[val.uid] = stale_vec
                else:
                    # No revealed epoch exists yet under CRv3 timelock; copier guesses uniform.
                    validator_weights[val.uid] = dict(uniform_weights)

        consensus_w = _compute_stake_weighted_consensus(
            validator_weights,
            normalized_stakes,
            miner_uids,
            kappa=float(kappa),
        )
        consensus_history.append(consensus_w)

        clipped_weights: Dict[int, Dict[int, float]] = {
            v.uid: {
                m_uid: min(validator_weights[v.uid].get(m_uid, 0.0), consensus_w[m_uid])
                for m_uid in miner_uids
            }
            for v in validators
        }
        validator_alignment: Dict[int, float] = {
            v.uid: round(sum(clipped_weights[v.uid].values()), 6) for v in validators
        }

        raw_ranks: Dict[int, float] = {
            m_uid: sum(normalized_stakes[v.uid] * clipped_weights[v.uid][m_uid] for v in validators)
            for m_uid in miner_uids
        }
        rank_sum = sum(raw_ranks.values())
        miner_incentives: Dict[int, float] = (
            {m_uid: round(raw_ranks[m_uid] / rank_sum, 6) for m_uid in miner_uids}
            if rank_sum > 0.0
            else {m_uid: 0.0 for m_uid in miner_uids}
        )

        # Update validator EMA bonds B_ij using stake-weighted clipped consensus support.
        for m_uid in miner_uids:
            denom = raw_ranks[m_uid]
            for val in validators:
                delta_b = (
                    (normalized_stakes[val.uid] * clipped_weights[val.uid][m_uid]) / denom
                    if denom > 0.0
                    else 0.0
                )
                prior_b = bonds[val.uid][m_uid]
                bonds[val.uid][m_uid] = (float(bond_alpha) * delta_b) + ((1.0 - float(bond_alpha)) * prior_b)

        raw_dividends: Dict[int, float] = {
            val.uid: sum(bonds[val.uid][m_uid] * miner_incentives[m_uid] for m_uid in miner_uids)
            for val in validators
        }
        div_sum = sum(raw_dividends.values())
        validator_dividends: Dict[int, float] = (
            {val.uid: round(raw_dividends[val.uid] / div_sum, 6) for val in validators}
            if div_sum > 0.0
            else {val.uid: 0.0 for val in validators}
        )

        epoch_records.append(
            {
                "epoch": ep_idx + 1,
                "validator_weights": {
                    v_uid: {m_uid: round(w, 6) for m_uid, w in sorted(w_map.items())}
                    for v_uid, w_map in sorted(validator_weights.items())
                },
                "consensus_weights": dict(sorted(consensus_w.items())),
                "clipped_weights": {
                    v_uid: {m_uid: round(w, 6) for m_uid, w in sorted(w_map.items())}
                    for v_uid, w_map in sorted(clipped_weights.items())
                },
                "validator_alignment": dict(sorted(validator_alignment.items())),
                "miner_incentives": dict(sorted(miner_incentives.items())),
                "validator_bonds": {
                    v_uid: {m_uid: round(b, 6) for m_uid, b in sorted(b_map.items())}
                    for v_uid, b_map in sorted(bonds.items())
                },
                "validator_dividends": dict(sorted(validator_dividends.items())),
            }
        )

    mean_dividends: Dict[int, float] = {
        val.uid: round(
            sum(ep["validator_dividends"][val.uid] for ep in epoch_records) / len(epoch_records),
            6,
        )
        for val in validators
    }

    result: Dict[str, Any] = {
        "commit_reveal_enabled": bool(commit_reveal_enabled),
        "kappa": float(kappa),
        "bond_alpha": float(bond_alpha),
        "num_epochs": epochs,
        "normalized_stakes": {uid: round(s, 6) for uid, s in sorted(normalized_stakes.items())},
        "epochs": epoch_records,
        "final_consensus_weights": epoch_records[-1]["consensus_weights"],
        "final_miner_incentives": epoch_records[-1]["miner_incentives"],
        "final_validator_bonds": epoch_records[-1]["validator_bonds"],
        "final_validator_dividends": epoch_records[-1]["validator_dividends"],
        "mean_validator_dividends": dict(sorted(mean_dividends.items())),
    }

    has_copier = any(v.strategy == "weight_copier" for v in validators)
    if _include_counterfactual and has_copier:
        counter = run_yuma_consensus_simulation(
            validators,
            miner_observations,
            kappa=kappa,
            bond_alpha=bond_alpha,
            commit_reveal_enabled=not commit_reveal_enabled,
            epochs=epochs,
            _include_counterfactual=False,
        )
        cr_on = result if commit_reveal_enabled else counter
        cr_off = counter if commit_reveal_enabled else result
        copier_uids = [v.uid for v in validators if v.strategy == "weight_copier"]
        result["crv3_comparison"] = {
            "copier_uids": copier_uids,
            "crv3_enabled_final_dividends": cr_on["final_validator_dividends"],
            "crv3_disabled_final_dividends": cr_off["final_validator_dividends"],
            "crv3_enabled_mean_dividends": cr_on["mean_validator_dividends"],
            "crv3_disabled_mean_dividends": cr_off["mean_validator_dividends"],
            "copier_dividend_reduction": {
                uid: round(
                    cr_off["final_validator_dividends"][uid] - cr_on["final_validator_dividends"][uid],
                    6,
                )
                for uid in copier_uids
            },
            "copier_penalized_under_crv3": all(
                cr_on["final_validator_dividends"][uid] < cr_off["final_validator_dividends"][uid]
                for uid in copier_uids
            ),
        }

    return result


def compare_crv3_weight_copying(
    validators: Optional[Sequence[ValidatorProfile]] = None,
    miner_observations: Optional[
        Union[
            Sequence[Union[MinerObservation, SimulatedMiner]],
            Sequence[Sequence[Union[MinerObservation, SimulatedMiner]]],
        ]
    ] = None,
    *,
    kappa: float = 0.50,
    bond_alpha: float = 0.10,
    epochs: int = 4,
    seed: int = 42,
) -> Dict[str, Any]:
    """Run an explicit side-by-side comparison of CRv3 enabled vs disabled against a weight copier."""
    eff_validators: Sequence[ValidatorProfile] = validators or [
        ValidatorProfile(uid=101, label="honest_validator_a", stake=4000.0, strategy="honest"),
        ValidatorProfile(uid=102, label="honest_validator_b", stake=4000.0, strategy="honest"),
        ValidatorProfile(uid=103, label="lazy_weight_copier", stake=2000.0, strategy="weight_copier"),
    ]
    if miner_observations is None:
        rng = random.Random(seed)
        eff_obs: Any = [_build_seeded_epoch_cohort(rng) for _ in range(epochs)]
    else:
        eff_obs = miner_observations

    cr_on = run_yuma_consensus_simulation(
        eff_validators,
        eff_obs,
        kappa=kappa,
        bond_alpha=bond_alpha,
        commit_reveal_enabled=True,
        epochs=epochs,
        _include_counterfactual=False,
    )
    cr_off = run_yuma_consensus_simulation(
        eff_validators,
        eff_obs,
        kappa=kappa,
        bond_alpha=bond_alpha,
        commit_reveal_enabled=False,
        epochs=epochs,
        _include_counterfactual=False,
    )
    copier_uids = [v.uid for v in eff_validators if v.strategy == "weight_copier"]
    return {
        "commit_reveal_on": cr_on,
        "commit_reveal_off": cr_off,
        "copier_uids": copier_uids,
        "copier_final_dividend_crv3_on": {
            uid: cr_on["final_validator_dividends"][uid] for uid in copier_uids
        },
        "copier_final_dividend_crv3_off": {
            uid: cr_off["final_validator_dividends"][uid] for uid in copier_uids
        },
        "copier_penalized": all(
            cr_on["final_validator_dividends"][uid] < cr_off["final_validator_dividends"][uid]
            for uid in copier_uids
        ),
    }
