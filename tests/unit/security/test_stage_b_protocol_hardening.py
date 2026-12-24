"""Stage B protocol hardening: relay, answer copying, UID recycling, fake latency, Sybil power.

Each test attacks the live protocol path the way a dishonest miner would and asserts the
validator or miner rejects it.
"""

from __future__ import annotations

import json

from fastapi.testclient import TestClient
import httpx
import pytest

from subnet.auth import (
    HDR_RECEIVER,
    CallerGuard,
    CallerPolicy,
    canonical_request_payload,
    payload_digest,
    sign_request,
)
from subnet.canary import CanaryBeaconRegistry, canary_beacon_token
from subnet.detector.drainer_parser import analyze_html
from subnet.ed25519_pure import Ed25519Keypair
from subnet.miner import BaseMiner, create_miner_app
from subnet.protocol import HAS_BITTENSOR, VantageProbeSynapse, bt, compute_evidence_hash, sign_synapse
from subnet.reward import WEIGHTS_POWER, MinerObservation, compute_epoch_weights, normalize_weights
from subnet.validator import MAX_LAST_PROBED, BaseValidator, query_http_miners

CLEAN_HTML = "<html><head><title>Docs</title></head><body><p>Official documentation.</p></body></html>"


class _AppTransport(httpx.BaseTransport):
    """Route validator HTTP calls to in-process miner apps by host."""

    def __init__(self, routes: dict[str, TestClient]) -> None:
        self.routes = routes

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        tc = self.routes[request.url.host]
        resp = tc.request(
            request.method, request.url.path, headers=dict(request.headers), content=request.read()
        )
        return httpx.Response(resp.status_code, headers=dict(resp.headers), content=resp.content)


def _clean_worker(_syn: VantageProbeSynapse) -> dict:
    return {
        "dom_hash": analyze_html(CLEAN_HTML).dom_hash,
        "evidence_html": CLEAN_HTML,
        "status_code": 200,
        "status_class": "clean",
        "drainer_signals": [],
        "cloaking_delta": 0.0,
    }


# --------------------------------------------------------------------------- relay (receiver)
def test_wrong_receiver_rejected() -> None:
    """A validator request signed for Miner A is rejected when Miner A relays it to Miner B."""
    val_kp = Ed25519Keypair.from_seed(bytes([0x31] * 32))
    kp_a = Ed25519Keypair.from_seed(bytes([0x41] * 32))
    kp_b = Ed25519Keypair.from_seed(bytes([0x42] * 32))
    policy = CallerPolicy(allowed_hotkeys=frozenset({val_kp.hotkey}))
    miner_a = BaseMiner(uid=1, region="APAC-ID", keypair=kp_a)
    miner_b = BaseMiner(uid=2, region="APAC-ID", keypair=kp_b)
    app_a = TestClient(create_miner_app(miner_a, worker_fn=_clean_worker, caller_guard=CallerGuard(policy)))
    app_b = TestClient(create_miner_app(miner_b, worker_fn=_clean_worker, caller_guard=CallerGuard(policy)))

    validator = BaseValidator(hmac_secret=None)
    chal = validator.build_challenge(
        "https://docs.example/claim", target_region="APAC-ID", miner_uid=1, receiver_hotkey=kp_a.hotkey
    )
    headers = sign_request(
        keypair=val_kp,
        task_id=chal.task_id,
        task_type=chal.task_type,
        target_url=chal.target_url,
        target_region=chal.target_region,
        probe_tier=chal.probe_tier,
        nonce=chal.nonce,
        deadline_ms=chal.deadline_ms,
        payload=chal.payload,
        receiver_hotkey=kp_a.hotkey,
    )
    assert headers[HDR_RECEIVER] == kp_a.hotkey

    # Miner A relays the validator's exact signed request to honest Miner B: rejected.
    relayed = app_b.post("/probe", json=chal.to_dict(), headers=headers)
    assert relayed.status_code == 401
    assert "different receiver" in relayed.json()["detail"]

    # Rewriting the receiver header to B's hotkey breaks the signature (receiver is signed).
    forged = dict(headers)
    forged[HDR_RECEIVER] = kp_b.hotkey
    assert app_b.post("/probe", json=chal.to_dict(), headers=forged).status_code == 401

    # Stripping the receiver header is rejected outright by a miner with a hotkey.
    stripped = {k: v for k, v in headers.items() if k != HDR_RECEIVER}
    assert app_b.post("/probe", json=chal.to_dict(), headers=stripped).status_code == 401

    # The genuine addressee accepts it exactly once.
    ok = app_a.post("/probe", json=chal.to_dict(), headers=headers)
    assert ok.status_code == 200
    assert ok.json()["miner_uid"] == 1
    assert app_a.post("/probe", json=chal.to_dict(), headers=headers).status_code == 401  # replay

    # The receiver is part of the canonical signed payload.
    base = dict(
        task_id="t", task_type="live_probe", target_url="https://x.example/", target_region="APAC-ID",
        probe_tier="tier2_browser", nonce="n", deadline_ms=12000, caller_hotkey="v", timestamp_ms=1,
        payload_digest=payload_digest({}),
    )
    assert canonical_request_payload(**base, receiver_hotkey="A") != canonical_request_payload(
        **base, receiver_hotkey="B"
    )
    assert json.loads(canonical_request_payload(**base, receiver_hotkey="A"))["receiver_hotkey"] == "A"


def test_validator_fanout_signs_each_request_for_its_own_miner() -> None:
    """query_http_miners binds every request to its miner; both honest miners accept theirs."""
    val_kp = Ed25519Keypair.from_seed(bytes([0x33] * 32))
    kps = [Ed25519Keypair.from_seed(bytes([0x50 + i] * 32)) for i in range(2)]
    policy = CallerPolicy(allowed_hotkeys=frozenset({val_kp.hotkey}))
    routes = {
        f"miner-{i}": TestClient(
            create_miner_app(
                BaseMiner(uid=i, region="APAC-ID", keypair=kps[i]),
                worker_fn=_clean_worker,
                caller_guard=CallerGuard(policy),
            )
        )
        for i in range(2)
    }
    validator = BaseValidator()
    syns = [
        validator.build_challenge(
            "https://docs.example/claim", target_region="APAC-ID", miner_uid=i, receiver_hotkey=kps[i].hotkey
        )
        for i in range(2)
    ]
    assert len({s.nonce for s in syns}) == 2 and len({s.task_id for s in syns}) == 2
    assert all(len(s.nonce) == 32 for s in syns)  # 128-bit nonces

    with httpx.Client(transport=_AppTransport(routes)) as client:
        resps, lats = query_http_miners(
            None,
            ["http://miner-0", "http://miner-1"],
            endpoint_uids=[0, 1],
            client=client,
            signer_keypair=val_kp,
            synapses=syns,
            receiver_hotkeys=[kps[0].hotkey, kps[1].hotkey],
        )
        assert [r.miner_uid for r in resps] == [0, 1]
        assert [r.nonce for r in resps] == [s.nonce for s in syns]
        assert all(isinstance(lat, float) for lat in lats)

        # Swap the receivers: each miner now gets a request addressed to the other. Both refuse.
        fresh = [
            validator.build_challenge("https://docs.example/claim", target_region="APAC-ID", miner_uid=i)
            for i in range(2)
        ]
        swapped, _ = query_http_miners(
            None,
            ["http://miner-0", "http://miner-1"],
            endpoint_uids=[0, 1],
            client=client,
            signer_keypair=val_kp,
            synapses=fresh,
            receiver_hotkeys=[kps[1].hotkey, kps[0].hotkey],
        )
        assert swapped == []


@pytest.mark.skipif(not HAS_BITTENSOR, reason="bittensor v11+ not installed")
def test_bittensor_v11_btauth_receiver_binding_and_sr25519_pinning() -> None:
    """btauth/1 (bt.http_auth): receiver-bound, body-bound, sr25519 only."""
    assert bt is not None
    val_kp = bt.sp_core.Keypair.create_from_uri("//VantageValidator")
    kp_a = bt.sp_core.Keypair.create_from_uri("//VantageMinerA")
    kp_b = bt.sp_core.Keypair.create_from_uri("//VantageMinerB")
    policy = CallerPolicy(allowed_hotkeys=frozenset({val_kp.ss58_address}), require_btauth=True)
    app_a = TestClient(
        create_miner_app(BaseMiner(uid=1, keypair=kp_a), worker_fn=_clean_worker, caller_guard=CallerGuard(policy))
    )
    app_b = TestClient(
        create_miner_app(BaseMiner(uid=2, keypair=kp_b), worker_fn=_clean_worker, caller_guard=CallerGuard(policy))
    )
    syn = BaseValidator().build_challenge("https://docs.example/claim", miner_uid=1, receiver_hotkey=kp_a.ss58_address)
    body = json.dumps(syn.to_dict(), separators=(",", ":")).encode("utf-8")
    headers = bt.http_auth.sign(val_kp, method="POST", path="/probe", body=body, receiver_ss58=kp_a.ss58_address)
    headers["Content-Type"] = "application/json"

    # Relayed to B: WrongReceiver.
    assert app_b.post("/probe", content=body, headers=headers).status_code == 401
    # Body tampering breaks the body hash.
    tampered = body.replace(b"docs.example", b"evil.example")
    assert app_a.post("/probe", content=tampered, headers=headers).status_code == 401
    # Bittensor mode refuses the legacy Vantage header scheme entirely.
    legacy = sign_request(
        keypair=val_kp, task_id=syn.task_id, task_type=syn.task_type, target_url=syn.target_url,
        target_region=syn.target_region, probe_tier=syn.probe_tier, nonce=syn.nonce,
        deadline_ms=syn.deadline_ms, payload=syn.payload, receiver_hotkey=kp_a.ss58_address,
    )
    assert app_a.post("/probe", json=syn.to_dict(), headers=legacy).status_code == 401
    # The genuine request is accepted once.
    ok = app_a.post("/probe", content=body, headers=headers)
    assert ok.status_code == 200 and ok.json()["miner_uid"] == 1
    assert app_a.post("/probe", content=body, headers=headers).status_code == 401  # replay


# --------------------------------------------------------------------------- answer copying
def test_answer_from_other_miner_nonce_rejected() -> None:
    """Miner B submitting Miner A's evidence_html / dom_hash / beacon_token / evidence_hash fails."""
    secret = "copy-beacon-secret"
    kp_a = Ed25519Keypair.from_seed(bytes([0x61] * 32))
    kp_b = Ed25519Keypair.from_seed(bytes([0x62] * 32))
    validator = BaseValidator()
    registry = CanaryBeaconRegistry(secret)

    chal_a = validator.build_challenge(
        "https://canary.example/x", target_region="APAC-ID", task_type="canary", miner_uid=1, receiver_hotkey=kp_a.hotkey
    )
    chal_b = validator.build_challenge(
        "https://canary.example/y", target_region="APAC-ID", task_type="canary", miner_uid=2, receiver_hotkey=kp_b.hotkey
    )
    assert chal_a.nonce != chal_b.nonce and chal_a.task_id != chal_b.task_id
    tok_a = registry.register("slug-a", nonce=chal_a.nonce, region="APAC-ID", hotkey=kp_a.hotkey)
    html_a = f'<html><head><meta name="vantage-beacon" content="{tok_a}"></head><body>Canary</body></html>'

    def _honest_a(_syn: VantageProbeSynapse) -> dict:
        return {
            "dom_hash": analyze_html(html_a).dom_hash, "evidence_html": html_a, "status_code": 200,
            "status_class": "clean", "beacon_token": tok_a,
        }

    miner_a = BaseMiner(uid=1, region="APAC-ID", keypair=kp_a)
    miner_b = BaseMiner(uid=2, region="APAC-ID", keypair=kp_b)
    resp_a = miner_a.handle(VantageProbeSynapse.from_dict(chal_a.to_dict()), _honest_a)
    assert validator.verify_canary_witness(1, resp_a, beacon_secret=secret, expected_hotkey=kp_a.hotkey) is True

    # (1) B forwards A's response verbatim as its own answer.
    assert validator.verify_response(resp_a, expected_uid=2, expected_hotkey=kp_b.hotkey) is False
    assert validator.default_scorer(resp_a, expected_uid=2, expected_hotkey=kp_b.hotkey).evidence_valid is False

    # (2) B re-stamps A's (task_id, nonce) answer with its own UID and signature.
    restamped = VantageProbeSynapse.from_dict(resp_a.to_dict())
    restamped.miner_uid = 2
    restamped.signer_hotkey = kp_b.hotkey
    restamped.evidence_hash = compute_evidence_hash(restamped)
    restamped.signature = None
    sign_synapse(restamped, keypair=kp_b)
    assert validator.verify_response(restamped, expected_uid=2, expected_hotkey=kp_b.hotkey) is False
    assert validator.verify_canary_witness(2, restamped, beacon_secret=secret, expected_hotkey=kp_b.hotkey) is False

    # (3) B answers its OWN challenge but pastes A's evidence_html, dom_hash and beacon_token.
    copied = miner_b.handle(
        VantageProbeSynapse.from_dict(chal_b.to_dict()),
        lambda _s: {
            "dom_hash": resp_a.dom_hash, "evidence_html": html_a, "status_code": 200,
            "status_class": "clean", "beacon_token": tok_a,
        },
    )
    assert validator.verify_response(copied, expected_uid=2, expected_hotkey=kp_b.hotkey) is True  # well-formed
    assert validator.verify_canary_witness(2, copied, beacon_secret=secret, expected_hotkey=kp_b.hotkey) is False
    assert copied.result["beacon_token"] != canary_beacon_token(chal_b.nonce, "APAC-ID", kp_b.hotkey, secret)

    # (4) B pastes A's evidence_hash onto its own answer: hash no longer matches its content.
    pasted_hash = VantageProbeSynapse.from_dict(copied.to_dict())
    pasted_hash.evidence_hash = resp_a.evidence_hash
    assert validator.verify_response(pasted_hash, expected_uid=2, expected_hotkey=kp_b.hotkey) is False

    # The fabricated canary claim latches B's (uid, hotkey) at the canary reset.
    assert validator.record_canary_failure(2, copied, expected_hotkey=kp_b.hotkey) is True
    assert 2 in validator.fabrication_penalized_uids()


# --------------------------------------------------------------------------- UID recycling
def test_new_hotkey_on_uid_resets_score(tmp_path) -> None:
    state = tmp_path / "validator_state.json"
    kp_old = Ed25519Keypair.from_seed(bytes([0x71] * 32))
    kp_new = Ed25519Keypair.from_seed(bytes([0x72] * 32))
    kp_two = Ed25519Keypair.from_seed(bytes([0x73] * 32))
    validator = BaseValidator(state_path=state)
    for uid in (1, 2):
        validator.mark_geo_verified(uid, "APAC-ID")

    def _resp(uid: int, kp: Ed25519Keypair) -> VantageProbeSynapse:
        chal = validator.build_challenge(
            "https://docs.example/claim", target_region="APAC-ID", miner_uid=uid, receiver_hotkey=kp.hotkey
        )
        return BaseMiner(uid=uid, region="APAC-ID", keypair=kp).handle(chal, _clean_worker)

    w1 = validator.evaluate_step(
        [_resp(1, kp_old), _resp(2, kp_two)],
        expected_bindings=[(1, kp_old.hotkey), (2, kp_two.hotkey)],
        active_uids=[1, 2],
        observed_latencies_ms=[900.0, 900.0],
    )
    assert w1[1] > 0.0 and validator.ema_scores[1] > 0.0
    assert validator._verified_regions[1] == "APAC-ID"
    old_ema = validator.ema_scores[1]
    two_ema = validator.ema_scores[2]

    # Persisted and reloaded: the UID -> hotkey binding survives a restart.
    reloaded = BaseValidator(state_path=state)
    assert reloaded.uid_hotkeys == {1: kp_old.hotkey, 2: kp_two.hotkey}

    # A new hotkey takes UID 1 (seen on the metagraph): EMA AND verified region reset at once.
    assert validator.sync_uid_hotkeys({1: kp_new.hotkey, 2: kp_two.hotkey}) == [1]
    assert 1 not in validator.ema_scores
    assert 1 not in validator._verified_regions
    assert 1 not in validator.region_claim_status
    assert 1 not in validator._observed_prefixes
    assert validator.uid_hotkeys[1] == kp_new.hotkey
    assert validator.ema_scores[2] == two_ema  # other UIDs untouched

    # The same hotkey comes back on another UID: its old entry goes, so the relay roster built
    # from this map cannot bind the hotkey to the UID it left.
    validator.observe_uid_hotkey(9, kp_new.hotkey)
    validator.ema_scores[9] = 0.5
    assert validator.sync_uid_hotkeys({1: kp_new.hotkey, 2: kp_two.hotkey}) == [9]
    assert validator.uid_hotkeys == {1: kp_new.hotkey, 2: kp_two.hotkey}
    assert 9 not in validator.ema_scores

    # Through evaluate_step: restore the old binding and trust, then rotate inside the step.
    validator.observe_uid_hotkey(1, kp_old.hotkey)
    validator.mark_geo_verified(1, "APAC-ID")
    validator.ema_scores[1] = old_ema
    validator.evaluate_step(
        [_resp(1, kp_new), _resp(2, kp_two)],
        expected_bindings=[(1, kp_new.hotkey), (2, kp_two.hotkey)],
        active_uids=[1, 2],
        observed_latencies_ms=[900.0, 900.0],
    )
    assert 1 not in validator._verified_regions  # geo trust was not inherited
    assert validator.ema_scores[1] == 0.0  # no inherited EMA; unverified geo fails the hard gate
    assert validator.ema_scores[1] < old_ema
    assert validator.uid_hotkeys[1] == kp_new.hotkey
    assert validator.ema_scores[2] > 0.0

    # Same hotkey again is a no-op.
    assert validator.observe_uid_hotkey(2, kp_two.hotkey) is False


# --------------------------------------------------------------------------- latency
def test_fake_latency_ignored() -> None:
    validator = BaseValidator(hmac_secret="sec")
    validator.mark_geo_verified(1, "APAC-ID")

    def _resp() -> VantageProbeSynapse:
        chal = validator.build_challenge("https://docs.example/claim", target_region="APAC-ID", miner_uid=1)
        resp = BaseMiner(uid=1, region="APAC-ID", hmac_secret="sec").handle(chal, _clean_worker)
        resp.latency_ms = 1.0  # self-reported, unsigned field: the miner claims 1 ms
        return resp

    observed = validator.default_scorer(_resp(), expected_uid=1, observed_latency_ms=4500.0)
    assert observed.latency_ms == 4500.0

    missing = validator.default_scorer(_resp(), expected_uid=1, observed_latency_ms=None)
    assert missing.latency_ms == float(missing.max_latency_ms)  # pinned to the deadline: zero speed credit
    assert missing.latency_ms != 1.0

    honest_fast = validator.default_scorer(_resp(), expected_uid=1, observed_latency_ms=500.0)
    from subnet.reward import compute_speed_score, score_response

    assert compute_speed_score(missing.latency_ms, max_latency_ms=missing.max_latency_ms) == 0.0
    assert score_response(missing) < score_response(honest_fast)
    assert score_response(observed) < score_response(honest_fast)

    # evaluate_step without bindings also uses only validator-measured latency.
    validator.evaluate_step([_resp()], observed_latencies_ms=[4500.0])
    assert validator.last_step_observations[0].latency_ms == 4500.0
    validator.evaluate_step([_resp()])
    assert validator.last_step_observations[0].latency_ms == validator.last_step_observations[0].max_latency_ms


# --------------------------------------------------------------------------- Sybil power
def test_power_sharpens_against_sybils() -> None:
    assert WEIGHTS_POWER == 2.0
    honest = MinerObservation(uid=1, correctness=0.95, geo_score=0.95, ip_prefix_hash="p_honest", dom_hash="d")
    for n in (2, 3, 5, 8):
        sybils = [
            MinerObservation(uid=100 + i, correctness=0.95, geo_score=0.95, ip_prefix_hash="p_sybil", dom_hash="d")
            for i in range(n)
        ]
        weights = compute_epoch_weights([honest, *sybils], previous_ema=None)
        combined_sybil = sum(weights[100 + i] for i in range(n))
        assert combined_sybil < weights[1], (n, combined_sybil, weights[1])
        # Closed form: N * (s/N)^p vs s^p -> ratio N^(1-p) = 1/N at p = 2.
        assert combined_sybil / weights[1] == pytest.approx(n ** (1.0 - WEIGHTS_POWER), rel=1e-3)

    # Stronger than the previous 1.5 exponent for the same split.
    scores = {1: 0.8, **{100 + i: 0.8 / 4 for i in range(4)}}
    w2 = normalize_weights(scores, sharpen_power=2.0)
    w15 = normalize_weights(scores, sharpen_power=1.5)
    assert sum(w2[100 + i] for i in range(4)) < sum(w15[100 + i] for i in range(4))


# --------------------------------------------------------------------------- bounded memory
def test_last_probed_is_lru_bounded(tmp_path) -> None:
    validator = BaseValidator(domain_cooldown_s=0.0)
    for i in range(MAX_LAST_PROBED + 25):
        validator._last_probed[f"host-{i}.example"] = float(i)
    assert validator.can_probe_target("https://fresh.example/", now=10.0**9)
    assert len(validator._last_probed) == MAX_LAST_PROBED
    assert "fresh.example" in validator._last_probed
    assert "host-0.example" not in validator._last_probed  # oldest evicted first
