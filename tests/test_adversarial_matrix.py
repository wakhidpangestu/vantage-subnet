"""Adversarial security matrix tests (P1/P2/P5) for BaseValidator, protocol, and canary gates."""

import hashlib
import hmac
from pathlib import Path
import sys
import types

from fastapi.testclient import TestClient
import pytest

from subnet.miner import BaseMiner, create_miner_app
from subnet.protocol import (
    VantageProbeSynapse,
    compute_evidence_hash,
    sign_synapse,
    verify_synapse_signature,
)
from subnet.reward import passes_hard_gate, score_response
from subnet.validator import BaseValidator, run_validator_step


class _Keypair:
    """Minimal asymmetric-style keypair mock matching Bittensor sign/verify."""

    def __init__(self, secret: bytes, ss58_address: str = "5AdversarialKeypair111") -> None:
        self._secret = secret
        self.ss58_address = ss58_address

    def sign(self, data: bytes) -> bytes:
        return hmac.new(self._secret, data, hashlib.sha256).digest()

    def verify(self, data: bytes, signature: bytes) -> bool:
        return hmac.compare_digest(self.sign(data), signature)


def _signed_response(
    validator: BaseValidator,
    *,
    uid: int = 1,
    region: str = "APAC-ID",
    status_class: str = "cloaked_malicious",
    drainer_signals: list[str] | None = None,
    cloaking_delta: float = 0.9,
    result: dict | None = None,
    hmac_secret: str | None = "sec",
    keypair: _Keypair | None = None,
    challenge: VantageProbeSynapse | None = None,
) -> VantageProbeSynapse:
    chal = challenge or validator.build_challenge("https://target.example/claim", target_region=region)
    miner = BaseMiner(uid=uid, region=region, hmac_secret=hmac_secret, keypair=keypair)
    return miner.handle(
        chal,
        lambda s: {
            "dom_hash": "dom_hash_1",
            "status_class": status_class,
            "drainer_signals": ["Permit2"] if drainer_signals is None else drainer_signals,
            "cloaking_delta": cloaking_delta,
            **(result or {}),
        },
    )


@pytest.mark.parametrize("bad_status", ["error", "ok", "unknown", "", "CLEAN"])
def test_error_and_invalid_status_class_fail_closed(bad_status: str) -> None:
    validator = BaseValidator(hmac_secret="sec")
    validator.mark_geo_verified(1, "APAC-ID")
    validator.mark_geo_verified(2, "APAC-ID")

    bad_resp = _signed_response(
        validator,
        uid=1,
        status_class=bad_status,
        drainer_signals=["Permit2"],
        cloaking_delta=0.95,
        result={"status_code": 200},
    )
    honest_resp = _signed_response(validator, uid=2, status_class="cloaked_malicious")

    obs = validator.default_scorer(bad_resp, expected_uid=1)
    assert obs.evidence_valid is False
    assert obs.correctness == 0.0
    assert obs.geo_score == 0.0
    assert passes_hard_gate(obs) is False
    assert score_response(obs) == 0.0

    weights = validator.evaluate_step([bad_resp, honest_resp], expected_bindings=[(1, None), (2, None)])
    assert weights[1] == 0.0
    assert validator.ema_scores[1] == 0.0
    assert weights[2] == 1.0


@pytest.mark.parametrize("bad_http_status", [None, 0, 500, 404])
def test_clean_without_valid_http_status_fails_closed(bad_http_status: int | None) -> None:
    validator = BaseValidator(hmac_secret="sec")
    validator.mark_geo_verified(1, "APAC-ID")

    result = {"status_code": bad_http_status} if bad_http_status is not None else {}
    bad_clean = _signed_response(
        validator,
        uid=1,
        status_class="clean",
        drainer_signals=[],
        cloaking_delta=0.0,
        result=result,
    )
    obs_bad = validator.default_scorer(bad_clean, expected_uid=1)
    assert obs_bad.correctness == 0.0

    # Clean response claiming drainer signals must also yield zero correctness.
    contradictory = _signed_response(
        validator,
        uid=1,
        status_class="clean",
        drainer_signals=["Permit2"],
        cloaking_delta=0.0,
        result={"status_code": 200},
    )
    assert validator.default_scorer(contradictory, expected_uid=1).correctness == 0.0

    valid_clean = _signed_response(
        validator,
        uid=1,
        status_class="clean",
        drainer_signals=[],
        cloaking_delta=0.0,
        result={"status_code": 200},
    )
    assert validator.default_scorer(valid_clean, expected_uid=1).correctness == 0.80


@pytest.mark.parametrize(
    "mutations",
    [
        {"deadline_ms": 99999},
        {"probe_tier": "tier1_fast"},
        {"target_url": "https://attacker-swap.example/"},
        {"target_region": "US-DC"},
        {"nonce": "forged_nonce"},
    ],
)
def test_miner_mutated_challenge_constraints_rejected(mutations: dict) -> None:
    kp = _Keypair(b"miner-1-secret", ss58_address="5MinerOneHotkey")
    validator = BaseValidator()
    validator.mark_geo_verified(1, "APAC-ID")

    challenge = validator.build_challenge(
        "https://target.example/claim",
        target_region="APAC-ID",
        probe_tier="tier2_browser",
    )
    resp = _signed_response(validator, uid=1, keypair=kp, hmac_secret=None, challenge=challenge)

    # Attacker mutates challenge bounds and re-signs with its own valid keypair.
    for field_name, val in mutations.items():
        setattr(resp, field_name, val)
    resp.evidence_hash = compute_evidence_hash(resp)
    sign_synapse(resp, keypair=kp)

    assert validator.verify_response(resp, expected_uid=1, keypair=kp, expected_hotkey=kp.ss58_address) is False
    obs = validator.default_scorer(resp, expected_uid=1, expected_hotkey=kp.ss58_address, keypair=kp)
    assert obs.evidence_valid is False
    assert obs.correctness == 0.0
    assert score_response(obs) == 0.0

    weights = validator.evaluate_step([resp], expected_bindings=[(1, kp.ss58_address)])
    assert weights[1] == 0.0
    assert validator.ema_scores[1] == 0.0


def test_shared_hmac_rejected_when_allow_hmac_false() -> None:
    validator = BaseValidator(hmac_secret="shared-secret")
    validator.mark_geo_verified(1, "APAC-ID")
    hmac_resp = _signed_response(validator, uid=1, hmac_secret="shared-secret")

    assert verify_synapse_signature(hmac_resp, secret="shared-secret", allow_hmac=True) is True
    assert verify_synapse_signature(hmac_resp, secret="shared-secret", allow_hmac=False) is False
    assert verify_synapse_signature(hmac_resp, secret="shared-secret", expected_hotkey="5ExpectedHotkey") is False

    strict_validator = BaseValidator(hmac_secret="shared-secret", allow_hmac=False)
    strict_validator.mark_geo_verified(1, "APAC-ID")
    assert strict_validator.verify_response(hmac_resp, expected_uid=1) is False
    assert validator.verify_response(hmac_resp, expected_uid=1, allow_hmac=False) is False

    weights = validator.evaluate_step([hmac_resp], expected_bindings=[(1, None)], allow_hmac=False)
    assert weights == {1: 0.0}
    assert validator.ema_scores == {1: 0.0}

    kp = _Keypair(b"kp-bytes", ss58_address="5BittensorHotkey")
    kp_resp = _signed_response(validator, uid=1, hmac_secret=None, keypair=kp)
    assert validator.verify_response(
        kp_resp,
        expected_uid=1,
        keypair=kp,
        expected_hotkey=kp.ss58_address,
        allow_hmac=False,
    ) is True


def test_verify_canary_witness_automatically_enables_geo_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    kp = _Keypair(b"canary-miner-secret", ss58_address="5CanaryMinerHotkey")
    validator = BaseValidator()

    # Before canary verification, miner geo_score is 0.50 (< 0.70) and fails Hard Gate.
    pre_resp = _signed_response(validator, uid=7, region="APAC-ID", hmac_secret=None, keypair=kp)
    pre_obs = validator.default_scorer(pre_resp, expected_uid=7, expected_hotkey=kp.ss58_address, keypair=kp)
    assert pre_obs.geo_score == 0.50
    assert passes_hard_gate(pre_obs) is False

    # Bad beacon secret must fail without enabling geo gate.
    canary_chal = validator.build_challenge(
        "https://canary.example/",
        target_region="APAC-ID",
        task_type="canary",
        payload={"canary_beacon_secret": "real-beacon-secret", "html": "<html><body>Canary</body></html>"},
    )
    miner = BaseMiner(uid=7, region="APAC-ID", keypair=kp)
    canary_resp = miner.handle(canary_chal)
    assert validator.verify_canary_witness(
        7,
        canary_resp,
        beacon_secret="wrong-beacon-secret",
        expected_hotkey=kp.ss58_address,
        keypair=kp,
    ) is False
    assert 7 not in validator._verified_regions

    # Valid canary witness enables geo gate automatically via mark_geo_verified.
    assert validator.verify_canary_witness(
        7,
        canary_resp,
        expected_dom_hash=canary_resp.dom_hash,
        beacon_secret="real-beacon-secret",
        expected_hotkey=kp.ss58_address,
        keypair=kp,
    ) is True
    assert validator._verified_regions[7] == "APAC-ID"

    post_resp = _signed_response(validator, uid=7, region="APAC-ID", hmac_secret=None, keypair=kp)
    post_obs = validator.default_scorer(post_resp, expected_uid=7, expected_hotkey=kp.ss58_address, keypair=kp)
    assert post_obs.geo_score == 1.0
    assert passes_hard_gate(post_obs) is True
    assert score_response(post_obs) > 0.0

    # End-to-end run_validator_step(task_type="canary") unlocks geo gate for subsequent live_probe.
    fake_prober = types.ModuleType("subnet.prober.http_prober")
    fake_prober.safe_fetch = lambda url, headers=None, timeout_s=5.0: types.SimpleNamespace(
        status_code=200,
        body_text="<html><body><script>const p='Permit2';</script></body></html>",
        dom_hash="live_dom_1",
        redirect_chain=[],
        error=None,
    )
    monkeypatch.setitem(sys.modules, "subnet.prober.http_prober", fake_prober)

    step_validator = BaseValidator(hmac_secret="step-sec")
    http_miner = BaseMiner(uid=12, region="APAC-ID", hmac_secret="step-sec")
    with TestClient(create_miner_app(http_miner)) as client:
        _, canary_weights = run_validator_step(
            step_validator,
            "https://canary.example/",
            target_region="APAC-ID",
            endpoints=["http://miner-12"],
            endpoint_bindings=[(12, None)],
            mode="http",
            client=client,
            task_type="canary",
            canary_beacon_secret="e2e-beacon",
            force_probe=True,
        )
        assert step_validator._verified_regions[12] == "APAC-ID"
        assert canary_weights == {12: 1.0}


def test_departed_uid_pruned_and_offline_uid_zeroed(tmp_path: Path) -> None:
    state_file = tmp_path / "validator_prune_state.json"
    validator = BaseValidator(state_path=state_file, hmac_secret="sec")
    for uid in (1, 2, 3):
        validator.mark_geo_verified(uid, "APAC-ID")

    r1 = _signed_response(validator, uid=1)
    r2 = _signed_response(validator, uid=2)
    r3 = _signed_response(validator, uid=3)
    w1 = validator.evaluate_step(
        [r1, r2, r3],
        expected_bindings=[(1, None), (2, None), (3, None)],
        active_uids=[1, 2, 3],
    )
    assert all(w1[u] > 0.0 for u in (1, 2, 3))
    prior_ema_2 = validator.ema_scores[2]

    # Epoch 2: UID 3 departed (not in active_uids); UID 2 active but offline (no response).
    r1_next = _signed_response(validator, uid=1)
    w2 = validator.evaluate_step(
        [r1_next],
        expected_bindings=[(1, None)],
        active_uids=[1, 2],
    )
    assert 3 not in validator.ema_scores
    assert 3 not in validator._verified_regions
    assert 3 not in w2
    assert w2[2] == 0.0
    assert validator.ema_scores[2] == pytest.approx((1.0 - validator.ema_alpha) * prior_ema_2)
    assert w2[1] == 1.0

    reloaded = BaseValidator(state_path=state_file, hmac_secret="sec")
    assert 3 not in reloaded.ema_scores
    assert 3 not in reloaded._verified_regions
    assert reloaded.weights[2] == 0.0
