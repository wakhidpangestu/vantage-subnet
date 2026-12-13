"""Audit tests for reward numeric safety, fail-closed tiers, EMA persistence, and regional consensus."""

import math
import pytest

from simulator.yuma_sim import (
    SimulatedMiner,
    generate_reproducibility_report,
    run_epoch_simulation,
    run_multi_epoch_simulation,
    to_observations,
)
from subnet.detector.drainer_parser import analyze_html
from subnet.miner import BaseMiner
from subnet.protocol import VantageProbeSynapse
from subnet.reward import (
    UNCORROBORATED_MINORITY_CONSENSUS,
    MinerObservation,
    _clamp01,
    _finite01,
    compute_consensus_scores,
    compute_epoch_ema,
    compute_speed_score,
    compute_sybil_factors,
    normalize_weights,
    passes_hard_gate,
    score_response,
    summarize_regional_consensus,
)
from subnet.validator import BaseValidator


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
    raw_recovered = score_response(to_observations([epoch4[1]])[0])
    assert math.isclose(final_ema[2], 0.20 * raw_recovered, rel_tol=1e-6)
    assert weights_history[3][1] > weights_history[3][2]

    # Corrupted prior NaN fails closed to 0.0 prior.
    ema_after_nan = compute_epoch_ema(
        [MinerObservation(uid=1, correctness=0.90, ip_prefix_hash="p1", dom_hash="d1")],
        previous_ema={1: float("nan")},
        alpha=0.20,
    )
    raw = score_response(
        MinerObservation(
            uid=1,
            correctness=0.90,
            consensus_score=UNCORROBORATED_MINORITY_CONSENSUS,
            ip_prefix_hash="p1",
            dom_hash="d1",
        )
    )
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
    assert consensus[1] == UNCORROBORATED_MINORITY_CONSENSUS
    assert 0.0 < consensus[1] < 1.0
    assert all(consensus[m.uid] == 1.0 for m in us_miners)

    summary_uncorroborated = summarize_regional_consensus(observations)
    assert summary_uncorroborated["APAC"] == {
        "distinct_prefixes": 1,
        "corroborated": False,
        "conflicted_prefixes": 0,
    }
    assert summary_uncorroborated["US"] == {
        "distinct_prefixes": 15,
        "corroborated": True,
        "conflicted_prefixes": 0,
    }

    weights = run_epoch_simulation(all_miners)
    assert sum(weights.values()) == 1.0
    assert weights[1] > weights[10] > 0.0

    # Adding a 2nd distinct APAC /24 agreeing on the drainer DOM corroborates both to 1.0.
    second_apac = MinerObservation(
        uid=2,
        correctness=0.95,
        geo_score=0.95,
        discovery_novelty=0.90,
        latency_ms=1320.0,
        asn_tier="residential",
        ip_prefix_hash="apac_prefix_2",
        dom_hash="cloaked_drainer_dom",
        region="APAC",
    )
    corroborated_obs = [*observations, second_apac]
    corroborated_consensus = compute_consensus_scores(corroborated_obs)
    assert corroborated_consensus[1] == 1.0
    assert corroborated_consensus[2] == 1.0
    assert all(corroborated_consensus[m.uid] == 1.0 for m in us_miners)
    assert summarize_regional_consensus(corroborated_obs)["APAC"] == {
        "distinct_prefixes": 2,
        "corroborated": True,
        "conflicted_prefixes": 0,
    }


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


def test_sybil_factors_exact_decay_and_prefix_dom_exemptions() -> None:
    obs = [
        *[
            MinerObservation(
                uid=1 + i,
                correctness=0.9,
                ip_prefix_hash="sybil_24",
                dom_hash="dom_a",
            )
            for i in range(4)
        ],
        # Same /24 with a conflicting DOM does NOT evade the prefix Sybil penalty (5 total).
        MinerObservation(uid=10, correctness=0.9, ip_prefix_hash="sybil_24", dom_hash="dom_b"),
        # Pure 4-clone same-DOM cluster decays by 1/4 = 0.25.
        *[
            MinerObservation(
                uid=20 + i,
                correctness=0.9,
                ip_prefix_hash="pure_sybil_24",
                dom_hash="dom_c",
            )
            for i in range(4)
        ],
        # Distinct /24 with identical DOM is not penalized.
        MinerObservation(uid=11, correctness=0.9, ip_prefix_hash="honest_24", dom_hash="dom_a"),
        # Missing prefix or DOM hash gets neutral 1.0 sybil factor.
        MinerObservation(uid=12, correctness=0.9, ip_prefix_hash=None, dom_hash="dom_a"),
        MinerObservation(uid=13, correctness=0.9, ip_prefix_hash="honest_24_b", dom_hash=None),
    ]
    factors = compute_sybil_factors(obs)
    for uid in (1, 2, 3, 4, 10):
        assert math.isclose(factors[uid], 0.20, rel_tol=1e-9)
    for uid in range(20, 24):
        assert math.isclose(factors[uid], 0.25, rel_tol=1e-9)
    assert factors[11] == 1.0
    assert factors[12] == 1.0
    assert factors[13] == 1.0


def test_validator_minority_consensus_rejects_error_unverified_and_failed_gate() -> None:
    secret = "audit-hmac-secret"
    validator = BaseValidator(hmac_secret=secret, allow_unverified_geo=False, ema_alpha=0.20)
    apac_challenge = validator.build_challenge(
        target_url="https://cloaked-drainer.example/claim",
        target_region="APAC",
    )
    us_challenge = validator.build_challenge(
        target_url="https://cloaked-drainer.example/claim",
        target_region="US",
    )

    def _respond(ch: VantageProbeSynapse, uid: int, region: str, result: dict) -> VantageProbeSynapse:
        miner = BaseMiner(
            uid=uid,
            region=region,
            asn="AS7713",
            asn_tier="residential",
            ip_prefix_hash=f"pref_{uid}",
            hmac_secret=secret,
        )
        return miner.handle(VantageProbeSynapse.from_dict(ch.to_dict()), lambda _syn: result)

    drainer_html = "<html><body><script>const permit = 'Permit2';</script></body></html>"
    drainer_dom_hash = analyze_html(drainer_html).dom_hash
    clean_html = "<html><body><h1>Clean Portal</h1></body></html>"
    clean_dom_hash = analyze_html(clean_html).dom_hash
    hijack_html = "<html><body><script>const p = 'Permit2';</script><p>Hijack</p></body></html>"
    hijack_dom_hash = analyze_html(hijack_html).dom_hash
    low_conf_html = "<html><body><p>Benign unverified text</p></body></html>"
    low_conf_dom_hash = analyze_html(low_conf_html).dom_hash

    # 1 valid verified APAC minority + 15 verified US clean peers.
    validator.mark_geo_verified(1, "APAC")
    valid_apac = _respond(
        apac_challenge,
        1,
        "APAC",
        {
            "dom_hash": drainer_dom_hash,
            "evidence_html": drainer_html,
            "status_class": "cloaked_malicious",
            "drainer_signals": ["Permit2"],
            "cloaking_delta": 0.92,
            "status_code": 200,
        },
    )
    us_clean = []
    for i in range(15):
        uid = 20 + i
        validator.mark_geo_verified(uid, "US")
        us_clean.append(
            _respond(
                us_challenge,
                uid,
                "US",
                {
                    "dom_hash": clean_dom_hash,
                    "evidence_html": clean_html,
                    "status_class": "clean",
                    "drainer_signals": [],
                    "cloaking_delta": 0.0,
                    "status_code": 200,
                },
            )
        )

    # Fake / unverified / tampered APAC miners must be rejected by hard gate.
    validator.mark_geo_verified(2, "APAC")
    error_apac = _respond(
        apac_challenge,
        2,
        "APAC",
        {
            "dom_hash": hijack_dom_hash,
            "evidence_html": hijack_html,
            "status_class": "error",
            "drainer_signals": [],
            "cloaking_delta": 0.0,
            "status_code": 0,
        },
    )
    # UID 3 is not geo-verified, so default_scorer assigns geo_score=0.50 (< 0.70 gate).
    unverified_apac = _respond(
        apac_challenge,
        3,
        "APAC",
        {
            "dom_hash": hijack_dom_hash,
            "evidence_html": hijack_html,
            "status_class": "cloaked_malicious",
            "drainer_signals": ["Permit2"],
            "cloaking_delta": 0.99,
            "status_code": 200,
        },
    )
    validator.mark_geo_verified(4, "APAC")
    tampered_apac = _respond(
        apac_challenge,
        4,
        "APAC",
        {
            "dom_hash": hijack_dom_hash,
            "evidence_html": hijack_html,
            "status_class": "cloaked_malicious",
            "drainer_signals": ["Permit2"],
            "cloaking_delta": 0.99,
            "status_code": 200,
        },
    )
    tampered_apac.evidence_hash = "0" * 64

    # Low-confidence cloaked claim without drainer_signals must yield 0.0 correctness.
    validator.mark_geo_verified(5, "APAC")
    low_conf_apac = _respond(
        apac_challenge,
        5,
        "APAC",
        {
            "dom_hash": low_conf_dom_hash,
            "evidence_html": low_conf_html,
            "status_class": "cloaked_malicious",
            "drainer_signals": [],
            "cloaking_delta": 0.95,
            "status_code": 200,
        },
    )
    low_conf_obs = validator.default_scorer(low_conf_apac)
    assert low_conf_obs.correctness == 0.0
    assert score_response(low_conf_obs) < score_response(validator.default_scorer(valid_apac))

    # Verify APAC consensus stays at 0.50 uncorroborated when error/unverified/tampered peers are present.
    batch = [valid_apac, error_apac, unverified_apac, tampered_apac, *us_clean]
    obs_list = [validator.default_scorer(resp) for resp in batch]
    consensus = compute_consensus_scores(obs_list)
    assert consensus[1] == UNCORROBORATED_MINORITY_CONSENSUS
    assert consensus[2] == 0.0
    assert consensus[3] == 0.0
    assert consensus[4] == 0.0
    assert all(consensus[20 + i] == 1.0 for i in range(15))

    # Verify reward-level hard-gate failures and waf_blocked also never dilute valid APAC consensus.
    gate_noise = [
        MinerObservation(uid=100, correctness=0.95, geo_score=0.95, canary_passed=False, ip_prefix_hash="p_c", dom_hash="fake", region="APAC"),
        MinerObservation(uid=101, correctness=0.95, geo_score=0.95, evidence_valid=False, ip_prefix_hash="p_e", dom_hash="fake", region="APAC"),
        MinerObservation(uid=102, correctness=0.95, geo_score=0.50, ip_prefix_hash="p_g", dom_hash="fake", region="APAC"),
        MinerObservation(uid=103, correctness=0.95, geo_score=0.95, latency_ms=15000.0, ip_prefix_hash="p_l", dom_hash="fake", region="APAC"),
        MinerObservation(uid=104, correctness=0.0, geo_score=0.95, status_class="waf_blocked", ip_prefix_hash="p_w", dom_hash="fake", region="APAC"),
    ]
    obs_with_noise = [validator.default_scorer(valid_apac), *gate_noise]
    noisy_consensus = compute_consensus_scores(obs_with_noise)
    assert noisy_consensus[1] == UNCORROBORATED_MINORITY_CONSENSUS
    assert all(noisy_consensus[u] == 0.0 for u in (100, 101, 102, 103))

    weights = validator.evaluate_step(batch)
    assert sum(weights.values()) == pytest.approx(1.0, abs=1e-9)
    assert weights[1] > 0.0
    assert weights[2] == 0.0
    assert weights[3] == 0.0
    assert weights[4] == 0.0


def test_nan_inf_scoring_fields_and_tier_bounds() -> None:
    nan = float("nan")
    inf = float("inf")
    assert not passes_hard_gate(MinerObservation(uid=1, correctness=1.0, max_latency_ms=nan))
    assert not passes_hard_gate(MinerObservation(uid=2, correctness=1.0, max_latency_ms=inf))
    assert not passes_hard_gate(MinerObservation(uid=3, correctness=1.0, max_latency_ms=0.0))
    assert not passes_hard_gate(MinerObservation(uid=4, correctness=1.0, latency_ms=-1.0))
    assert not passes_hard_gate(MinerObservation(uid=5, correctness=1.0, geo_score=float("-inf")))

    baseline = score_response(
        MinerObservation(
            uid=10,
            correctness=0.8,
            consensus_score=0.0,
            discovery_novelty=0.0,
            evidence_quality=0.0,
        )
    )
    non_finite = score_response(
        MinerObservation(
            uid=11,
            correctness=0.8,
            consensus_score=nan,
            discovery_novelty=inf,
            evidence_quality=float("-inf"),
        )
    )
    assert non_finite == baseline

    # Mobile tier receives 1.0x (equal to residential); non-string asn_tier fails closed.
    res = score_response(MinerObservation(uid=12, correctness=0.9, asn_tier="residential"))
    mob = score_response(MinerObservation(uid=13, correctness=0.9, asn_tier="mobile"))
    bad = score_response(MinerObservation(uid=14, correctness=0.9, asn_tier=None))  # type: ignore[arg-type]
    assert mob == res > 0.0
    assert bad == 0.0

    for bad_alpha in (nan, -0.01, 1.01):
        with pytest.raises(ValueError):
            compute_epoch_ema([MinerObservation(uid=1, correctness=0.8)], alpha=bad_alpha)

    for bad_power in (0.0, -1.0, inf):
        with pytest.raises(ValueError):
            normalize_weights({1: 0.5}, sharpen_power=bad_power)


def test_ema_alpha_020_hard_gate_decay_recovery_and_validator_pruning() -> None:
    # Epoch 1: new UID initializes EMA at raw score (single prefix receives 0.50 uncorroborated consensus).
    obs_ok = MinerObservation(uid=1, correctness=0.90, ip_prefix_hash="p1", dom_hash="d1")
    ema1 = compute_epoch_ema([obs_ok], alpha=0.20)
    raw_ok = score_response(
        MinerObservation(
            uid=1,
            correctness=0.90,
            consensus_score=UNCORROBORATED_MINORITY_CONSENSUS,
            ip_prefix_hash="p1",
            dom_hash="d1",
        )
    )
    assert math.isclose(ema1[1], raw_ok, rel_tol=1e-9)

    # Epoch 2: non-canary hard-gate failure (timeout) decays EMA by (1 - alpha) = 0.80.
    obs_timeout = MinerObservation(
        uid=1,
        correctness=0.90,
        canary_passed=True,
        latency_ms=15000.0,
        ip_prefix_hash="p1",
        dom_hash="d1",
    )
    ema2 = compute_epoch_ema([obs_timeout], previous_ema=ema1, alpha=0.20)
    assert math.isclose(ema2[1], 0.80 * ema1[1], rel_tol=1e-9)

    # Epoch 3: valid recovery blends 0.20 * raw + 0.80 * prior.
    ema3 = compute_epoch_ema([obs_ok], previous_ema=ema2, alpha=0.20)
    assert math.isclose(ema3[1], (0.20 * raw_ok) + (0.80 * ema2[1]), rel_tol=1e-9)

    # Validator evaluate_step: missed active UID decays and gets 0.0 weight; departed UID is pruned.
    secret = "prune-secret"
    validator = BaseValidator(hmac_secret=secret, ema_alpha=0.20)
    for uid in (1, 2, 3):
        validator.mark_geo_verified(uid, "APAC")
    clean_html_1 = "<html><body><h1>Site 1</h1></body></html>"
    clean_hash_1 = analyze_html(clean_html_1).dom_hash
    clean_html_2 = "<html><body><h1>Site 2</h1></body></html>"
    clean_hash_2 = analyze_html(clean_html_2).dom_hash

    ch1 = validator.build_challenge(target_url="https://example.com", target_region="APAC")
    r1 = BaseMiner(uid=1, region="APAC", ip_prefix_hash="p1", hmac_secret=secret).handle(
        VantageProbeSynapse.from_dict(ch1.to_dict()),
        lambda _s: {"dom_hash": clean_hash_1, "evidence_html": clean_html_1, "status_class": "clean", "status_code": 200},
    )
    r2 = BaseMiner(uid=2, region="APAC", ip_prefix_hash="p2", hmac_secret=secret).handle(
        VantageProbeSynapse.from_dict(ch1.to_dict()),
        lambda _s: {"dom_hash": clean_hash_1, "evidence_html": clean_html_1, "status_class": "clean", "status_code": 200},
    )
    r3 = BaseMiner(uid=3, region="APAC", ip_prefix_hash="p3", hmac_secret=secret).handle(
        VantageProbeSynapse.from_dict(ch1.to_dict()),
        lambda _s: {"dom_hash": clean_hash_1, "evidence_html": clean_html_1, "status_class": "clean", "status_code": 200},
    )
    w1 = validator.evaluate_step([r1, r2, r3], active_uids=[1, 2, 3])
    assert sum(w1.values()) == 1.0
    prior_uid2 = validator.ema_scores[2]

    # Epoch 2: UID 2 is offline (missed active), UID 3 is deregistered (not in active_uids).
    ch2 = validator.build_challenge(target_url="https://example.org", target_region="APAC")
    r1_b = BaseMiner(uid=1, region="APAC", ip_prefix_hash="p1", hmac_secret=secret).handle(
        VantageProbeSynapse.from_dict(ch2.to_dict()),
        lambda _s: {"dom_hash": clean_hash_2, "evidence_html": clean_html_2, "status_class": "clean", "status_code": 200},
    )
    w2 = validator.evaluate_step([r1_b], active_uids=[1, 2])
    assert w2 == {1: 1.0, 2: 0.0}
    assert math.isclose(validator.ema_scores[2], 0.80 * prior_uid2, rel_tol=1e-9)
    assert 3 not in validator.ema_scores
    assert 3 not in validator._verified_regions


def test_deterministic_reproducibility_report_and_sha256_weight_digest() -> None:
    report_a = generate_reproducibility_report(seed=42)
    report_b = generate_reproducibility_report(seed=42)
    report_other = generate_reproducibility_report(seed=99)

    assert report_a == report_b
    assert len(report_a["weight_digest"]) == 64
    assert len(report_a["report_digest"]) == 64
    assert int(report_a["weight_digest"], 16) >= 0
    assert int(report_a["report_digest"], 16) >= 0

    assert report_a["weight_digest"] != report_other["weight_digest"]
    assert report_a["report_digest"] != report_other["report_digest"]
    assert report_a["num_epochs"] == 4
    assert len(report_a["epochs"]) == 4

    for epoch in report_a["epochs"]:
        assert sum(epoch["weights"].values()) == 1.0
        assert len(epoch["epoch_weight_digest"]) == 64
        # Residential share must dominate datacenter share despite low datacenter latency.
        assert epoch["tier_shares"]["residential"] > epoch["tier_shares"]["datacenter"] > 0.0
        # Sybil cluster (UIDs 6, 7, 8) receives exact 1/3 decay despite distinct labels.
        for uid in (6, 7, 8):
            assert epoch["sybil_factors"][uid] == round(1.0 / 3.0, 6)
        # Lone APAC scout receives 0.50 uncorroborated consensus; US corroborates Sybil /24 to 5/6 vs 1/6 outlier.
        assert epoch["consensus_scores"][3] == UNCORROBORATED_MINORITY_CONSENSUS
        assert epoch["consensus_scores"][1] == round(5.0 / 6.0, 6)
        assert epoch["consensus_scores"][9] == round(1.0 / 6.0, 6)
        assert epoch["regional_consensus"]["APAC"] == {
            "distinct_prefixes": 1,
            "corroborated": False,
            "conflicted_prefixes": 0,
        }
        assert epoch["regional_consensus"]["US"] == {
            "distinct_prefixes": 6,
            "corroborated": True,
            "conflicted_prefixes": 0,
        }


def test_anti_sybil_prefix_collision_ignores_distinct_miner_labels() -> None:
    honest = SimulatedMiner(
        uid=1,
        label="honest_distinct_peer",
        correctness=0.95,
        geo_score=0.95,
        discovery_novelty=0.80,
        latency_ms=1300.0,
        asn_tier="residential",
        ip_prefix_hash="distinct_slash24_prefix",
        dom_hash="target_dom_v1",
        region="US",
    )
    clones_different_labels = [
        SimulatedMiner(
            uid=10 + idx,
            label=claimed_label,
            correctness=0.95,
            geo_score=0.95,
            discovery_novelty=0.80,
            latency_ms=1300.0,
            asn_tier="residential",
            ip_prefix_hash="collided_slash24_prefix",
            dom_hash="target_dom_v1",
            region="US",
        )
        for idx, claimed_label in enumerate(
            [
                "tokyo_home_fiber",
                "osaka_isp_node",
                "seoul_residential_gw",
                "singapore_edge_probe",
            ]
        )
    ]
    outlier = SimulatedMiner(
        uid=20,
        label="distinct_outlier_peer",
        correctness=0.95,
        geo_score=0.95,
        discovery_novelty=0.80,
        latency_ms=1300.0,
        asn_tier="residential",
        ip_prefix_hash="outlier_slash24_prefix",
        dom_hash="outlier_dom_v1",
        region="US",
    )

    cohort = [honest, *clones_different_labels, outlier]
    observations = to_observations(cohort)

    sybil_factors = compute_sybil_factors(observations)
    assert sybil_factors[1] == 1.0
    assert sybil_factors[20] == 1.0
    for clone in clones_different_labels:
        assert math.isclose(sybil_factors[clone.uid], 0.25, rel_tol=1e-9)

    # All 4 differently labeled clones collapse into 1 /24 prefix vote for consensus (2/3, not 5/6).
    consensus = compute_consensus_scores(observations)
    assert math.isclose(consensus[1], 2.0 / 3.0, rel_tol=1e-9)
    assert math.isclose(consensus[10], 2.0 / 3.0, rel_tol=1e-9)
    assert math.isclose(consensus[20], 1.0 / 3.0, rel_tol=1e-9)

    weights = run_epoch_simulation(cohort)
    assert sum(weights.values()) == 1.0
    clone_weights = [weights[c.uid] for c in clones_different_labels]
    assert len(set(clone_weights)) == 1
    assert weights[1] > clone_weights[0] > 0.0


def test_same_prefix_conflicting_doms_equivocation_rejected() -> None:
    equiv_a = MinerObservation(
        uid=1,
        correctness=0.95,
        geo_score=0.95,
        ip_prefix_hash="equiv_24",
        dom_hash="dom_x",
        region="APAC",
    )
    equiv_b = MinerObservation(
        uid=2,
        correctness=0.95,
        geo_score=0.95,
        ip_prefix_hash="equiv_24",
        dom_hash="dom_y",
        region="APAC",
    )
    honest_1 = MinerObservation(
        uid=10,
        correctness=0.95,
        geo_score=0.95,
        ip_prefix_hash="honest_24_a",
        dom_hash="truth_dom",
        region="APAC",
    )
    honest_2 = MinerObservation(
        uid=11,
        correctness=0.95,
        geo_score=0.95,
        ip_prefix_hash="honest_24_b",
        dom_hash="truth_dom",
        region="APAC",
    )

    # Single honest prefix + equivocating prefix: equivocating gets 0.0, honest keeps 0.50 uncorroborated.
    single_honest_obs = [equiv_a, equiv_b, honest_1]
    single_consensus = compute_consensus_scores(single_honest_obs)
    assert single_consensus[1] == 0.0
    assert single_consensus[2] == 0.0
    assert single_consensus[10] == UNCORROBORATED_MINORITY_CONSENSUS

    # Two distinct honest prefixes + equivocating prefix: honest pair scores 1.0 (2/2), unaffected by equivocation.
    corroborated_obs = [equiv_a, equiv_b, honest_1, honest_2]
    corroborated_consensus = compute_consensus_scores(corroborated_obs)
    assert corroborated_consensus[1] == 0.0
    assert corroborated_consensus[2] == 0.0
    assert corroborated_consensus[10] == 1.0
    assert corroborated_consensus[11] == 1.0

    # Changing dom_hash does not evade Sybil prefix penalty (1/2 = 0.50 each).
    sybil = compute_sybil_factors(corroborated_obs)
    assert sybil[1] == 0.5
    assert sybil[2] == 0.5
    assert sybil[10] == 1.0
    assert sybil[11] == 1.0

    # Summary reports conflicted prefix separately and excludes it from distinct_prefixes.
    assert summarize_regional_consensus(corroborated_obs) == {
        "APAC": {
            "distinct_prefixes": 2,
            "corroborated": True,
            "conflicted_prefixes": 1,
        }
    }
    # Region with only an equivocating prefix reports 0 distinct non-conflicted prefixes.
    only_equiv = [equiv_a, equiv_b]
    assert compute_consensus_scores(only_equiv) == {1: 0.0, 2: 0.0}
    assert summarize_regional_consensus(only_equiv) == {
        "APAC": {
            "distinct_prefixes": 0,
            "corroborated": False,
            "conflicted_prefixes": 1,
        }
    }


def test_web3_doc_prose_is_not_flagged_malicious_while_canary_and_js_are() -> None:
    """Web3 documentation links and prose must not trigger drainer verdicts without JS/canary."""
    doc_html = """
    <html>
      <head><title>Permit2 & Transaction Reference</title></head>
      <body>
        <h1>Security Guide</h1>
        <a href="https://docs.uniswap.org/contracts/permit2">Permit2 Contract Reference</a>
        <p>How eth_sendTransaction, eth_signTypedData_v4, and setApprovalForAll (0xa22cb465) work.</p>
      </body>
    </html>
    """
    doc_res = analyze_html(doc_html)
    assert doc_res.is_malicious is False
    assert doc_res.signals == []
    assert doc_res.selectors == []
    assert doc_res.risk_score == 0.0
    assert doc_res.classification_basis == "benign_or_prose_only"

    benign_script_with_docs = """
    <html><body>
      <script>window.__pageLoaded = true;</script>
      <a href="https://docs.uniswap.org/contracts/permit2">Permit2 Guide</a>
      <p>How eth_sendTransaction and 0x095ea7b3 work in EIP-20.</p>
    </body></html>
    """
    mixed_res = analyze_html(benign_script_with_docs)
    assert mixed_res.is_malicious is False
    assert mixed_res.signals == []
    assert mixed_res.classification_basis == "benign_or_prose_only"

    canary_html = """
    <html><body>
      <main data-vantage-canary="drainer-sim">
        <pre><code>Permit2 setApprovalForAll(0xa22cb465) eth_signTypedData_v4</code></pre>
      </main>
    </body></html>
    """
    canary_res = analyze_html(canary_html)
    assert canary_res.is_malicious is True
    assert canary_res.classification_basis == "executable_js_or_canary"
    assert "Permit2" in canary_res.signals

    js_drainer_html = """
    <html><body>
      <button onclick="ethereum.request({method: 'eth_sendTransaction'})">Claim</button>
    </body></html>
    """
    js_res = analyze_html(js_drainer_html)
    assert js_res.is_malicious is True
    assert js_res.classification_basis == "executable_js_or_canary"
    assert "eth_sendTransaction" in js_res.signals


def test_anti_gaming_unverified_asn_missing_prefix_and_cold_start_ema() -> None:
    from subnet.reward import UNVERIFIED_CLAIM_MULTIPLIER, effective_tier_multiplier

    # Unverified residential claim is penalized to 0.50x while verified stays 1.0x
    assert effective_tier_multiplier("residential", True) == 1.0
    assert effective_tier_multiplier("residential", False) == UNVERIFIED_CLAIM_MULTIPLIER == 0.50
    verified_obs = MinerObservation(uid=1, correctness=0.90, asn_tier="residential", asn_verified=True)
    unverified_obs = MinerObservation(uid=2, correctness=0.90, asn_tier="residential", asn_verified=False)
    assert math.isclose(score_response(unverified_obs), 0.5 * score_response(verified_obs), rel_tol=1e-5)

    # Multi-UID missing ip_prefix_hash collapses into shared __unverified_prefix__ bucket
    sf = compute_sybil_factors(
        [
            MinerObservation(uid=10, correctness=0.9, ip_prefix_hash=None),
            MinerObservation(uid=11, correctness=0.9, ip_prefix_hash=""),
            MinerObservation(uid=12, correctness=0.9, ip_prefix_hash="   "),
            MinerObservation(uid=13, correctness=0.9, ip_prefix_hash="distinct_24"),
        ]
    )
    assert math.isclose(sf[10], 1.0 / 3.0, rel_tol=1e-9)
    assert math.isclose(sf[11], 1.0 / 3.0, rel_tol=1e-9)
    assert math.isclose(sf[12], 1.0 / 3.0, rel_tol=1e-9)
    assert sf[13] == 1.0

    # Cold-start EMA on epoch 2+ forces rotated/new UIDs to ramp up from prior = 0.0
    obs_epoch2 = [
        MinerObservation(uid=1, correctness=0.95, ip_prefix_hash="p1", dom_hash="d1", region="APAC-ID"),
        MinerObservation(uid=99, correctness=0.95, ip_prefix_hash="p2", dom_hash="d1", region="APAC-ID"),
    ]
    ema2 = compute_epoch_ema(obs_epoch2, previous_ema={1: 0.85}, alpha=0.20)
    raw_99 = score_response(obs_epoch2[1])
    assert math.isclose(ema2[99], 0.20 * raw_99, rel_tol=1e-9)
