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
from subnet.auth import CallerPolicy
from subnet.canary import CanaryBeaconRegistry, canary_beacon_token, slug_from_path


class _Keypair:
    """Minimal asymmetric-style keypair mock matching Bittensor sign/verify."""

    def __init__(self, secret: bytes, ss58_address: str = "5AdversarialKeypair111") -> None:
        self._secret = secret
        self.ss58_address = ss58_address

    def sign(self, data: bytes) -> bytes:
        return hmac.new(self._secret, data, hashlib.sha256).digest()

    def verify(self, data: bytes, signature: bytes) -> bool:
        return hmac.compare_digest(self.sign(data), signature)


_CLEAN_EVIDENCE_HTML = (
    "<html><head><title>Overview</title></head>"
    "<body><h1>Project Overview</h1><p>Official technical documentation.</p></body></html>"
)
_DRAINER_EVIDENCE_HTML = (
    "<html><head><title>Airdrop</title></head>"
    "<body><script>const p = 'Permit2';</script></body></html>"
)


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
    extra = dict(result or {})
    evidence_html = str(
        extra.get(
            "evidence_html",
            _CLEAN_EVIDENCE_HTML if status_class == "clean" else _DRAINER_EVIDENCE_HTML,
        )
    )
    computed_dom_hash = hashlib.sha256(evidence_html.encode("utf-8", errors="replace")).hexdigest()
    return miner.handle(
        chal,
        lambda s: {
            "dom_hash": extra.get("dom_hash", computed_dom_hash),
            "evidence_html": evidence_html,
            "status_class": status_class,
            "drainer_signals": ["Permit2"] if drainer_signals is None else drainer_signals,
            "cloaking_delta": cloaking_delta,
            **extra,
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

    # Server-embedded <meta name="vantage-beacon"> supplies the token without leaking secret to miner.
    canary_chal = validator.build_challenge(
        "https://canary.example/",
        target_region="APAC-ID",
        task_type="canary",
    )
    expected_tok = canary_beacon_token(canary_chal.nonce, "APAC-ID", kp.ss58_address, "real-beacon-secret")
    canary_chal.payload = {
        "canary_beacon_secret": "real-beacon-secret",
        "html": f'<html><head><meta name="vantage-beacon" content="{expected_tok}"></head><body>Canary</body></html>',
    }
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

    # End-to-end run_validator_step(task_type="canary") unlocks geo gate without leaking beacon secret in challenge.
    # Header-less canary: the beacon is registered per miner under an opaque URL slug.
    e2e_registry = CanaryBeaconRegistry("e2e-beacon")

    def _canary_fake_fetch(url, headers=None, timeout_s=5.0):
        assert not any(str(k).lower().startswith("x-vantage") for k in (headers or {}))
        found = e2e_registry.lookup(slug_from_path(url.split("?", 1)[0]))
        meta = ""
        if found:
            meta = f'<head><meta name="vantage-beacon" content="{found[0]}"></head>'
        return types.SimpleNamespace(
            status_code=200,
            body_text=f"<html>{meta}<body><script>const p='Permit2';</script></body></html>",
            dom_hash="live_dom_1",
            redirect_chain=[],
            error=None,
        )

    monkeypatch.delenv("VANTAGE_CANARY_TEST_HOOK", raising=False)
    fake_prober = types.ModuleType("subnet.prober.http_prober")
    fake_prober.safe_fetch = _canary_fake_fetch
    monkeypatch.setitem(sys.modules, "subnet.prober.http_prober", fake_prober)

    step_validator = BaseValidator(hmac_secret="step-sec")
    http_miner = BaseMiner(uid=12, region="APAC-ID", hmac_secret="step-sec")
    with TestClient(create_miner_app(http_miner, caller_policy=CallerPolicy(allow_open=True))) as client:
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
            canary_registry=e2e_registry,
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


def test_verify_canary_witness_rejects_signature_only_without_expected_proof() -> None:
    kp = _Keypair(b"sig-only-miner", ss58_address="5SigOnlyCanaryMiner")
    validator = BaseValidator()
    canary_chal = validator.build_challenge(
        "https://canary.example/",
        target_region="APAC-ID",
        task_type="canary",
        payload={"html": "<html><body>Canary</body></html>"},
    )
    miner = BaseMiner(uid=9, region="APAC-ID", keypair=kp)
    canary_resp = miner.handle(canary_chal)

    assert validator.verify_canary_witness(
        9,
        canary_resp,
        expected_dom_hash=None,
        beacon_secret=None,
        expected_hotkey=kp.ss58_address,
        keypair=kp,
    ) is False
    assert 9 not in validator._verified_regions


def test_fabricated_drainer_signals_on_benign_html_fails_closed() -> None:
    validator = BaseValidator(hmac_secret="sec")
    validator.mark_geo_verified(5, "APAC-ID")

    benign_html = "<html><head><title>Safe</title></head><body><p>Benign page.</p></body></html>"
    benign_hash = hashlib.sha256(benign_html.encode("utf-8")).hexdigest()
    forged_resp = _signed_response(
        validator,
        uid=5,
        status_class="cloaked_malicious",
        drainer_signals=["Permit2", "eth_sendTransaction"],
        cloaking_delta=0.95,
        result={"status_code": 200, "evidence_html": benign_html, "dom_hash": benign_hash},
    )
    obs = validator.default_scorer(forged_resp, expected_uid=5)
    assert obs.correctness == 0.0
    assert obs.evidence_valid is False
    assert passes_hard_gate(obs) is False
    assert score_response(obs) == 0.0

    weights = validator.evaluate_step([forged_resp], expected_bindings=[(5, None)])
    assert weights[5] == 0.0
    assert validator.ema_scores[5] == 0.0


def test_waf_spoofing_and_oversized_or_deeply_nested_payloads_fail_closed() -> None:
    from subnet.validator import MAX_EVIDENCE_HTML_CHARS

    validator = BaseValidator(hmac_secret="sec")
    validator.mark_geo_verified(6, "APAC-ID")

    clean_200_html = "<html><body><p>Normal 200 OK</p></body></html>"
    clean_hash = hashlib.sha256(clean_200_html.encode("utf-8")).hexdigest()
    spoof_200_waf = _signed_response(
        validator,
        uid=6,
        status_class="waf_blocked",
        drainer_signals=[],
        cloaking_delta=0.0,
        result={"status_code": 200, "evidence_html": clean_200_html, "dom_hash": clean_hash},
    )
    obs_200 = validator.default_scorer(spoof_200_waf, expected_uid=6)
    assert obs_200.evidence_valid is False
    assert obs_200.correctness == 0.0
    assert score_response(obs_200) == 0.0

    waf_html = "<html><head><title>403 Forbidden</title></head><body>Blocked by WAF.</body></html>"
    waf_hash = hashlib.sha256(waf_html.encode("utf-8")).hexdigest()
    real_waf = _signed_response(
        validator,
        uid=6,
        status_class="waf_blocked",
        drainer_signals=[],
        cloaking_delta=0.0,
        result={"status_code": 403, "evidence_html": waf_html, "dom_hash": waf_hash},
    )
    obs_waf = validator.default_scorer(real_waf, expected_uid=6)
    assert obs_waf.evidence_valid is True
    assert obs_waf.status_class == "waf_blocked"

    huge_html = "<html><body><script>const p='Permit2';</script>" + ("a" * (MAX_EVIDENCE_HTML_CHARS + 100)) + "</body></html>"
    huge_hash = hashlib.sha256(huge_html.encode("utf-8")).hexdigest()
    huge_resp = _signed_response(
        validator,
        uid=6,
        status_class="cloaked_malicious",
        drainer_signals=["Permit2"],
        result={"status_code": 200, "evidence_html": huge_html, "dom_hash": huge_hash},
    )
    assert validator.default_scorer(huge_resp, expected_uid=6).evidence_valid is False

    nested: dict = {"leaf": 1}
    for _ in range(12):
        nested = {"child": nested}
    deep_resp = _signed_response(
        validator,
        uid=6,
        status_class="clean",
        drainer_signals=[],
        cloaking_delta=0.0,
        result={"status_code": 200, "extra": nested},
    )
    assert validator.default_scorer(deep_resp, expected_uid=6).evidence_valid is False


def test_canary_failure_revokes_verified_region_and_resets_ema_to_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    beacon_ok = {"valid": True}

    registry = CanaryBeaconRegistry("real-secret")

    def _canary_fetch(url: str, headers=None, timeout_s: float = 5.0):
        found = registry.lookup(slug_from_path(url.split("?", 1)[0]))
        meta = ""
        if found:
            tok = found[0] if beacon_ok["valid"] else hashlib.sha256(b"wrong-secret").hexdigest()
            meta = f'<head><meta name="vantage-beacon" content="{tok}"></head>'
        return types.SimpleNamespace(
            status_code=200,
            body_text=f"<html>{meta}<body><script>const p='Permit2';</script></body></html>",
            dom_hash="dom",
            redirect_chain=[],
            error=None,
        )

    monkeypatch.delenv("VANTAGE_CANARY_TEST_HOOK", raising=False)
    fake_prober = types.ModuleType("subnet.prober.http_prober")
    fake_prober.safe_fetch = _canary_fetch  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "subnet.prober.http_prober", fake_prober)

    validator = BaseValidator(hmac_secret="canary-reset-sec")
    miner = BaseMiner(uid=14, region="APAC-ID", hmac_secret="canary-reset-sec")
    with TestClient(create_miner_app(miner, caller_policy=CallerPolicy(allow_open=True))) as client:
        _, w1 = run_validator_step(
            validator,
            "https://canary-reset.example/",
            target_region="APAC-ID",
            endpoints=["http://miner-14"],
            endpoint_bindings=[(14, None)],
            mode="http",
            client=client,
            task_type="canary",
            canary_beacon_secret="real-secret",
            force_probe=True,
            canary_registry=registry,
        )
        assert validator._verified_regions[14] == "APAC-ID"
        assert validator.ema_scores[14] > 0.0
        assert w1 == {14: 1.0}

        # Step 2: canary fails -> region revoked AND EMA reset to 0.0 (not gradual decay).
        beacon_ok["valid"] = False
        _, w2 = run_validator_step(
            validator,
            "https://canary-reset.example/",
            target_region="APAC-ID",
            endpoints=["http://miner-14"],
            endpoint_bindings=[(14, None)],
            mode="http",
            client=client,
            task_type="canary",
            canary_beacon_secret="real-secret",
            force_probe=True,
            canary_registry=registry,
        )
        assert 14 not in validator._verified_regions
        assert validator.region_claim_status[14] == "canary_failed"
        assert validator.ema_scores[14] == 0.0
        assert w2 == {14: 0.0}


def test_require_verifiable_evidence_false_clean_branch_penalizes_cloaking_delta() -> None:
    validator = BaseValidator(hmac_secret="sec", require_verifiable_evidence=False)
    validator.mark_geo_verified(1, "APAC-ID")

    chal = validator.build_challenge("https://clean-delta.example/", target_region="APAC-ID")
    miner = BaseMiner(uid=1, region="APAC-ID", hmac_secret="sec")
    resp = miner.handle(
        chal,
        lambda _s: {
            "dom_hash": "a" * 64,
            "status_class": "clean",
            "status_code": 200,
            "drainer_signals": [],
            "cloaking_delta": 0.60,
        },
    )
    obs = validator.default_scorer(resp, expected_uid=1)
    assert obs.evidence_valid is True
    assert obs.correctness == pytest.approx(0.20)

    chal2 = validator.build_challenge("https://clean-delta2.example/", target_region="APAC-ID")
    resp2 = miner.handle(
        chal2,
        lambda _s: {
            "dom_hash": "b" * 64,
            "status_class": "clean",
            "status_code": 200,
            "drainer_signals": [],
            "cloaking_delta": 0.90,
        },
    )
    obs2 = validator.default_scorer(resp2, expected_uid=1)
    assert obs2.evidence_valid is False
    assert obs2.correctness == 0.0


def test_query_http_miners_streaming_body_cap_and_none_uid_binding_alignment(monkeypatch: pytest.MonkeyPatch) -> None:
    import httpx
    from subnet.validator import MAX_MINER_HTTP_BODY_BYTES, query_http_miners

    class _OversizedStreamTransport(httpx.BaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            body = b'{"pad":"' + (b"z" * (MAX_MINER_HTTP_BODY_BYTES + 1024)) + b'"}'
            return httpx.Response(200, content=body)

    validator = BaseValidator(hmac_secret="sec")
    chal = validator.build_challenge("https://stream-cap.example/")
    with httpx.Client(transport=_OversizedStreamTransport()) as client:
        resps, lats = query_http_miners(chal, ["http://oversized-miner"], client=client)
    assert resps == [] and lats == []

    # Verify HTTP run_validator_step aligns bindings 1:1 even if a response has miner_uid=None.
    none_uid_resp = VantageProbeSynapse(
        task_id=chal.task_id,
        task_type=chal.task_type,
        target_url=chal.target_url,
        target_region=chal.target_region,
        probe_tier=chal.probe_tier,
        nonce=chal.nonce,
        deadline_ms=chal.deadline_ms,
        miner_uid=None,
    )
    monkeypatch.setattr("subnet.validator.query_http_miners", lambda *a, **kw: ([none_uid_resp], [10.0]))
    monkeypatch.setattr("subnet.validator.fetch_url_compat", lambda *a, **kw: (200, "<html></html>", "h", [], None))
    resps_aligned, _ = run_validator_step(
        validator,
        "https://align-check.example/",
        endpoints=["http://miner-x"],
        mode="http",
        force_probe=True,
    )
    assert len(resps_aligned) == 1
