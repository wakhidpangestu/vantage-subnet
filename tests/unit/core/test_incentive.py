"""Unit and adversarial incentive tests for Vantage Subnet."""

from api.server import get_health_status
from simulator.yuma_sim import SimulatedMiner, run_epoch_simulation
from subnet.miner import BaseMiner
from subnet.reward import MinerObservation, normalize_weights, score_response
from subnet.validator import BaseValidator


def test_hard_gate_rejects_invalid_canary_and_low_geo() -> None:
    invalid_ev = MinerObservation(uid=1, correctness=1.0, evidence_valid=False)
    failed_canary = MinerObservation(uid=2, correctness=1.0, canary_passed=False)
    low_geo = MinerObservation(uid=3, correctness=1.0, geo_score=0.45)
    timed_out = MinerObservation(uid=4, correctness=1.0, latency_ms=15000.0)

    assert score_response(invalid_ev) == 0.0
    assert score_response(failed_canary) == 0.0
    assert score_response(low_geo) == 0.0
    assert score_response(timed_out) == 0.0


def test_all_cheaters_get_zero_weights_not_equal_split() -> None:
    weights = normalize_weights({1: 0.0, 2: 0.0, 3: 0.0})
    assert weights == {1: 0.0, 2: 0.0, 3: 0.0}


def test_cross_slash24_consensus_beats_same_slash24_sybil_and_vps() -> None:
    miners = [
        SimulatedMiner(
            uid=1,
            label="honest_res_1",
            correctness=0.95,
            geo_score=0.95,
            consensus_score=1.0,
            discovery_novelty=0.80,
            latency_ms=1400.0,
            asn_tier="residential",
            ip_prefix_hash="prefix_a",
            dom_hash="same_drainer_dom",
        ),
        SimulatedMiner(
            uid=2,
            label="honest_res_2_distinct_prefix",
            correctness=0.95,
            geo_score=0.95,
            consensus_score=1.0,
            discovery_novelty=0.80,
            latency_ms=1400.0,
            asn_tier="residential",
            ip_prefix_hash="prefix_b",
            dom_hash="same_drainer_dom",
        ),
        SimulatedMiner(
            uid=3,
            label="sybil_1",
            correctness=0.95,
            geo_score=0.95,
            consensus_score=1.0,
            discovery_novelty=0.80,
            latency_ms=1400.0,
            asn_tier="residential",
            ip_prefix_hash="prefix_sybil",
            dom_hash="same_drainer_dom",
        ),
        SimulatedMiner(
            uid=4,
            label="sybil_2",
            correctness=0.95,
            geo_score=0.95,
            consensus_score=1.0,
            discovery_novelty=0.80,
            latency_ms=1400.0,
            asn_tier="residential",
            ip_prefix_hash="prefix_sybil",
            dom_hash="same_drainer_dom",
        ),
        SimulatedMiner(
            uid=5,
            label="vps_miner",
            correctness=0.95,
            geo_score=0.95,
            consensus_score=1.0,
            discovery_novelty=0.80,
            latency_ms=200.0,
            asn_tier="datacenter",
            ip_prefix_hash="prefix_vps",
            dom_hash="same_drainer_dom",
        ),
    ]
    weights = run_epoch_simulation(miners)
    # Distinct honest residential peers earn equal full top weight (up to the single 1e-6
    # integer unit that normalize_weights hands to one of the tied top UIDs as remainder)
    assert abs(weights[1] - weights[2]) <= 1e-6
    # Honest distinct /24 beats same-/24 Sybil clones
    assert weights[1] > weights[3]
    # Residential node (1.0x) strongly beats datacenter VPS (0.25x) despite VPS lower ping
    assert weights[1] > weights[5] > 0.0
    assert abs(sum(weights.values()) - 1.0) < 1e-4


def test_waf_blocked_gets_partial_credit_and_latency_floor_holds() -> None:
    fast_dc_speed = score_response(MinerObservation(uid=1, correctness=0.9, latency_ms=100.0))
    floor_speed = score_response(MinerObservation(uid=2, correctness=0.9, latency_ms=800.0))
    waf_obs = score_response(MinerObservation(uid=3, correctness=0.0, status_class="waf_blocked"))

    assert fast_dc_speed == floor_speed
    assert 0.0 < waf_obs < floor_speed


def test_validator_cooldown_and_miner_roundtrip() -> None:
    validator = BaseValidator(task_type="live_probe", domain_cooldown_s=600.0, hmac_secret="test-secret")
    validator.mark_geo_verified(7, "APAC-ID")
    assert validator.can_probe_target("https://evil-airdrop.example/claim", now=1000.0) is True
    assert validator.can_probe_target("https://evil-airdrop.example/other", now=1100.0) is False
    assert validator.can_probe_target("https://evil-airdrop.example/claim", now=1700.0) is True

    challenge = validator.build_challenge(target_url="https://evil-airdrop.example/claim")
    miner = BaseMiner(
        uid=7,
        region="APAC-ID",
        asn="AS7713",
        asn_tier="residential",
        ip_prefix_hash="pref_7",
        hmac_secret="test-secret",
    )

    response = miner.handle(
        challenge,
        lambda syn: {
            "dom_hash": "abc123",
            "status_class": "cloaked_malicious",
            "drainer_signals": ["Permit2"],
            "cloaking_delta": 0.85,
        },
    )
    assert response.miner_uid == 7
    assert response.asn_tier == "residential"
    assert response.evidence_hash is not None

    weights = validator.evaluate_step(
        [response],
        lambda resp: MinerObservation(
            uid=resp.miner_uid or 0,
            correctness=resp.cloaking_delta,
            geo_score=0.95,
            latency_ms=resp.latency_ms or 0.0,
            evidence_valid=resp.evidence_hash is not None,
            asn_tier=resp.asn_tier,
            ip_prefix_hash=resp.ip_prefix_hash,
            dom_hash=resp.dom_hash,
        ),
    )
    assert weights[7] == 1.0


def test_api_health_stub() -> None:
    health = get_health_status(netuid=12, mode="vantage")
    assert health == {"status": "ok", "netuid": 12, "mode": "vantage"}
