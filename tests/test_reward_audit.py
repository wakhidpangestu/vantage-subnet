"""Audit tests for reward numeric safety, fail-closed tiers, EMA persistence, and regional consensus."""

import math
import pytest

from simulator.yuma_sim import (
    SimulatedMiner,
    run_epoch_simulation,
    run_multi_epoch_simulation,
)
from subnet.reward import (
    MinerObservation,
    _clamp01,
    _finite01,
    compute_consensus_scores,
    compute_epoch_ema,
    compute_speed_score,
    normalize_weights,
    passes_hard_gate,
    score_response,
)


def test_nan_and_inf_fail_closed_no_nan_to_one_trap() -> None:
    assert _clamp01(float("nan")) == 0.0
    assert _clamp01(float("inf")) == 0.0
    assert _clamp01(float("-inf")) == 0.0
    assert _finite01(float("nan")) == 0.0
    assert _finite01(True) == 0.0  # type: ignore[arg-type]

    assert not passes_hard_gate(MinerObservation(uid=1, correctness=1.0, geo_score=float("nan")))
    assert not passes_hard_gate(MinerObservation(uid=2, correctness=1.0, latency_ms=float("nan")))
    assert not passes_hard_gate(MinerObservation(uid=3, correctness=1.0, latency_ms=float("inf")))
    assert compute_speed_score(float("nan")) == 0.0
    assert compute_speed_score(float("inf")) == 0.0

    # NaN/Inf in non-gate scoring fields must fail closed to 0.0 contribution, never 1.0.
    nan_correct = score_response(MinerObservation(uid=4, correctness=float("nan")))
    zero_correct = score_response(MinerObservation(uid=5, correctness=0.0))
    assert nan_correct == zero_correct
    assert score_response(MinerObservation(uid=6, correctness=1.0, geo_score=float("nan"))) == 0.0
    assert score_response(MinerObservation(uid=7, correctness=1.0), sybil_factor=float("nan")) == 0.0

    weights = normalize_weights({1: float("nan"), 2: float("inf"), 3: -1.0, 4: 0.5})
    assert weights == {1: 0.0, 2: 0.0, 3: 0.0, 4: 1.0}


def test_unknown_asn_tier_fails_closed_to_zero() -> None:
    for bad_tier in ("unknown", "satellite", "", "RESIDENTIAL"):
        ok_obs = MinerObservation(uid=1, correctness=0.95, asn_tier=bad_tier)
        waf_obs = MinerObservation(uid=2, correctness=0.0, asn_tier=bad_tier, status_class="waf_blocked")
        assert score_response(ok_obs) == 0.0
        assert score_response(waf_obs) == 0.0

    dc_score = score_response(MinerObservation(uid=3, correctness=0.95, asn_tier="datacenter"))
    res_score = score_response(MinerObservation(uid=4, correctness=0.95, asn_tier="residential"))
    assert 0.0 < dc_score < res_score


def test_normalize_weights_exact_sum_one_with_integer_units() -> None:
    equal_three = normalize_weights({1: 0.6, 2: 0.6, 3: 0.6})
    assert sum(equal_three.values()) == 1.0
    assert equal_three == {1: 0.333334, 2: 0.333333, 3: 0.333333}

    # Unique top UID receives integer-unit remainder when fractions do not terminate.
    seven = normalize_weights({1: 0.9, 2: 0.7, 3: 0.6, 4: 0.5, 5: 0.4, 6: 0.3, 7: 0.2})
    assert sum(seven.values()) == 1.0
    assert seven[1] > seven[2] > seven[7] > 0.0

    assert normalize_weights({}) == {}
    assert normalize_weights({1: 0.0, 2: float("nan")}) == {1: 0.0, 2: 0.0}

    with pytest.raises(ValueError):
        normalize_weights({1: 0.5}, sharpen_power=float("nan"))


def test_ema_multi_epoch_persistence_and_canary_reset() -> None:
    epoch1 = [
        SimulatedMiner(uid=1, label="steady", correctness=0.90, ip_prefix_hash="p1", dom_hash="d1"),
        SimulatedMiner(uid=2, label="canary_trap", correctness=0.90, ip_prefix_hash="p2", dom_hash="d1"),
    ]
    epoch2 = [
        SimulatedMiner(uid=1, label="steady", correctness=0.90, ip_prefix_hash="p1", dom_hash="d1"),
        SimulatedMiner(uid=2, label="canary_trap", correctness=0.40, ip_prefix_hash="p2", dom_hash="d1"),
    ]
    epoch3 = [
        SimulatedMiner(uid=1, label="steady", correctness=0.90, ip_prefix_hash="p1", dom_hash="d1"),
        SimulatedMiner(
            uid=2,
            label="canary_trap",
            correctness=0.90,
            canary_passed=False,
            ip_prefix_hash="p2",
            dom_hash="d1",
        ),
    ]
    epoch4 = [
        SimulatedMiner(uid=1, label="steady", correctness=0.90, ip_prefix_hash="p1", dom_hash="d1"),
        SimulatedMiner(uid=2, label="canary_trap", correctness=0.90, ip_prefix_hash="p2", dom_hash="d1"),
    ]

    weights_history, final_ema = run_multi_epoch_simulation([epoch1, epoch2, epoch3, epoch4], alpha=0.20)
    assert len(weights_history) == 4
    assert all(math.isclose(sum(w.values()), 1.0, rel_tol=0.0, abs_tol=1e-9) for w in weights_history)

    # Epoch 1: identical miners start equal.
    assert weights_history[0][1] == weights_history[0][2] == 0.5
    # Epoch 2: UID 2 drops slightly via EMA blend, still close to UID 1.
    assert weights_history[1][1] > weights_history[1][2] > 0.3
    # Epoch 3: canary failure hard-resets UID 2 EMA and weight to 0.0.
    assert weights_history[2] == {1: 1.0, 2: 0.0}
    # Epoch 4: recovery starts from 0.0 prior (0.20 * raw), so UID 1 retains strong lead.
    assert math.isclose(final_ema[2], 0.20 * final_ema[1], rel_tol=1e-6)
    assert weights_history[3][1] > weights_history[3][2]

    # Corrupted prior NaN fails closed to 0.0 prior.
    ema_after_nan = compute_epoch_ema(
        [MinerObservation(uid=1, correctness=0.90, ip_prefix_hash="p1", dom_hash="d1")],
        previous_ema={1: float("nan")},
        alpha=0.20,
    )
    raw = score_response(MinerObservation(uid=1, correctness=0.90, ip_prefix_hash="p1", dom_hash="d1"))
    assert math.isclose(ema_after_nan[1], 0.20 * raw, rel_tol=1e-6)


def test_consensus_one_apac_minority_valid_vs_fifteen_us_clean_baseline() -> None:
    apac_miner = SimulatedMiner(
        uid=1,
        label="apac_valid_minority",
        correctness=0.95,
        geo_score=0.95,
        discovery_novelty=0.95,
        latency_ms=1300.0,
        asn_tier="residential",
        ip_prefix_hash="apac_prefix_1",
        dom_hash="cloaked_drainer_dom",
        region="APAC",
    )
    us_miners = [
        SimulatedMiner(
            uid=10 + i,
            label=f"us_clean_{i}",
            correctness=0.10,
            geo_score=0.95,
            discovery_novelty=0.20,
            latency_ms=1300.0,
            asn_tier="residential",
            ip_prefix_hash=f"us_prefix_{i}",
            dom_hash="clean_landing_dom",
            region="US",
        )
        for i in range(15)
    ]

    all_miners = [apac_miner] + us_miners
    observations = [
        MinerObservation(
            uid=m.uid,
            correctness=m.correctness,
            geo_score=m.geo_score,
            discovery_novelty=m.discovery_novelty,
            latency_ms=m.latency_ms,
            asn_tier=m.asn_tier,
            ip_prefix_hash=m.ip_prefix_hash,
            dom_hash=m.dom_hash,
            region=m.region,
        )
        for m in all_miners
    ]

    consensus = compute_consensus_scores(observations)
    assert consensus[1] == 1.0
    assert all(consensus[m.uid] == 1.0 for m in us_miners)

    weights = run_epoch_simulation(all_miners)
    assert sum(weights.values()) == 1.0
    assert weights[1] > weights[10] > 0.0


def test_consensus_penalizes_same_region_outlier_and_dedups_sybil_prefixes() -> None:
    obs = [
        MinerObservation(
            uid=1,
            correctness=0.9,
            ip_prefix_hash="us_1",
            dom_hash="truth_dom",
            region="US",
        ),
        MinerObservation(
            uid=2,
            correctness=0.9,
            ip_prefix_hash="us_2",
            dom_hash="truth_dom",
            region="US",
        ),
        # Five Sybil clones sharing one /24 prefix only count as 1 prefix vote.
        *[
            MinerObservation(
                uid=10 + i,
                correctness=0.9,
                ip_prefix_hash="sybil_24",
                dom_hash="fake_dom",
                region="US",
            )
            for i in range(5)
        ],
    ]
    consensus = compute_consensus_scores(obs)
    assert math.isclose(consensus[1], 2.0 / 3.0, rel_tol=1e-9)
    assert math.isclose(consensus[10], 1.0 / 3.0, rel_tol=1e-9)
