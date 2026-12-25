"""Mechanism v2 red-team matrix: 15 deterministic attacks against the live scoring path.

Every attack runs through the real ``subnet.reward`` engine (and, where the defense lives there,
the real ``BaseValidator`` scorer), and every scenario must end in a ``u16`` vector summing to
exactly ``65535`` with the honest miner strictly ahead of the attacker.
"""

from __future__ import annotations

import re
import socket
import time
from typing import Dict, List

import httpx
import pytest

from subnet import reward
from subnet.canary import CANARY_KIT_ROTATION, canary_expected_verdict, canary_kit_for_round, draw_canary_kit
from subnet.canary_pages import render_blind_page
from subnet.detector.drainer_parser import analyze_html, analyze_phishing_lure_html
from subnet.miner import BaseMiner
from subnet.protocol import VantageProbeSynapse
from subnet.reward import MinerObservation
from subnet.validator import (
    MAX_EVIDENCE_HTML_CHARS,
    BaseValidator,
    RttReplayCache,
    _issue_per_miner_challenges,
    _normalise_weight_vector,
)

HONEST = dict(correctness=0.9, geo_score=0.95, discovery_novelty=0.8, latency_ms=1200.0, region="APAC-ID")
VOLATILE_HTML = '<html><head><script nonce="n-{n}"></script></head><body><main>Swap</main></body></html>'


def _obs(uid: int, prefix: str, **kw) -> MinerObservation:
    params = dict(HONEST)
    params.update(kw)
    return MinerObservation(uid=uid, ip_prefix_hash=prefix, **params)


def _weights(observations: List[MinerObservation], burn_uid=None) -> Dict[int, float]:
    ema = reward.compute_epoch_ema(observations)
    if burn_uid is not None:
        ema.setdefault(burn_uid, 0.0)
    out = reward.apply_reserve_burn(
        ema,
        burn_uid=burn_uid,
        any_hard_gate_pass=any(reward.passes_hard_gate(o) for o in observations),
    )
    u16 = _normalise_weight_vector([out.weights[u] for u in sorted(out.weights)])
    assert sum(u16) in (0, 65535)
    assert sum(out.units.values()) in (0, reward.WEIGHT_UNITS)
    return out.weights


# ------------------------------------------------------------------ 1. same-/24 Sybil split
def test_attack_01_same_prefix_sybil_split() -> None:
    honest = _obs(1, "pH")
    clones = [_obs(10 + i, "pS", region="EU-DE") for i in range(4)]
    w = _weights([honest, *clones])
    assert sum(w[c.uid] for c in clones) < w[1]


# ------------------------------------------------------------------ 2. cross-/24 relay mirror
def test_attack_02_cross_prefix_relay_mirror_crushed() -> None:
    mirror = dict(dom_hash="sha-shared", structural_dom_hash="s", baseline_dom_hash="sha-base", volatile_markup=True)
    ring = [
        _obs(2, "pA", region="APAC-ID", **mirror),
        _obs(3, "pB", region="EU-DE", **mirror),
        _obs(4, "pC", region="LATAM-BR", **mirror),
    ]
    honest = _obs(1, "pH", region="APAC-SG", dom_hash="sha-own", structural_dom_hash="s",
                  baseline_dom_hash="sha-base", volatile_markup=True)
    assert reward.compute_collusion_clusters([honest, *ring]) == [[2, 3, 4]]
    factors = reward.compute_collusion_factors([honest, *ring])
    assert factors[1] == 1.0 and factors[2] == pytest.approx(1 / 3)
    w = _weights([honest, *ring])
    assert sum(w[o.uid] for o in ring) < w[1]


def test_attack_02b_same_region_cross_prefix_relay_mirror_clustered() -> None:
    mirror = dict(dom_hash="sha-shared", structural_dom_hash="s", baseline_dom_hash="sha-base", volatile_markup=True)
    ring = [
        _obs(2, "pA", region="APAC-ID", **mirror),
        _obs(3, "pB", region="APAC-ID", **mirror),
    ]
    honest = _obs(1, "pH", region="APAC-ID", dom_hash="sha-own", structural_dom_hash="s",
                  baseline_dom_hash="sha-base", volatile_markup=True)
    assert reward.compute_collusion_clusters([honest, *ring]) == [[2, 3]]
    assert reward.compute_collusion_factors([honest, *ring])[2] == pytest.approx(0.5)


# ------------------------------------------------------------------ 3. shared witness artifact
def test_attack_03_duplicate_witness_artifact() -> None:
    a = _obs(2, "pA", witness_digest="tlsn-1")
    b = _obs(3, "pB", region="EU-DE", witness_digest="tlsn-1")
    honest = _obs(1, "pH", witness_digest="tlsn-own")
    assert reward.compute_collusion_clusters([honest, a, b]) == [[2, 3]]
    w = _weights([honest, a, b])
    assert w[2] + w[3] < w[1]


# ------------------------------------------------------------------ 4. honest consensus control
def test_attack_04_honest_structural_consensus_zero_false_penalty() -> None:
    # app.uniswap.org-style dynamic page: same structure, per-request bytes differ everywhere.
    miners = [
        _obs(u, f"p{u}", region=r, dom_hash=f"raw-{u}", structural_dom_hash="uniswap", baseline_dom_hash="base",
             volatile_markup=True)
        for u, r in ((1, "APAC-ID"), (2, "EU-DE"), (3, "LATAM-BR"), (4, "APAC-SG"))
    ]
    assert reward.compute_collusion_clusters(miners) == []
    assert set(reward.compute_collusion_factors(miners).values()) == {1.0}
    static = [_obs(u, f"p{u}", region=r, dom_hash="static", baseline_dom_hash="static", volatile_markup=True)
              for u, r in ((1, "APAC-ID"), (2, "EU-DE"))]
    assert reward.compute_collusion_clusters(static) == []


# ------------------------------------------------------------------ 5-7. reserve burn
def test_attack_05_datacenter_farm_cannot_absorb_full_emissions() -> None:
    farm = [_obs(u, f"dc{u}", asn_tier="datacenter", latency_ms=150.0) for u in (1, 2, 3)]
    w = _weights(farm, burn_uid=0)
    assert w[0] > 0.60  # the unearned share is burned, not redistributed
    assert sum(w[u] for u in (1, 2, 3)) < 0.40


def test_attack_06_unverified_claims_capped_by_burn() -> None:
    fakes = [_obs(u, f"p{u}", asn_verified=False) for u in (1, 2)]
    w = _weights(fakes, burn_uid=0)
    assert 0.0 < w[0] < 0.5 and w[1] + w[2] < 1.0
    honest = [_obs(u, f"p{u}") for u in (1, 2)]
    assert _weights(honest, burn_uid=0)[0] == 0.0  # verified residential quality: no burn


def test_attack_07_zero_hard_gate_pass_burns_everything() -> None:
    broken = [_obs(u, f"p{u}", evidence_valid=False) for u in (1, 2)]
    w = _weights(broken, burn_uid=0)
    assert w == {0: 1.0, 1: 0.0, 2: 0.0}


# ------------------------------------------------------------------ 8. canary failure
def test_attack_08_canary_failure_resets_ema() -> None:
    cheat = _obs(2, "pB", canary_passed=False)
    ema = reward.compute_epoch_ema([_obs(1, "pA"), cheat], previous_ema={1: 0.8, 2: 0.9})
    assert ema[2] == 0.0 and ema[1] > 0.0


# ------------------------------------------------------------------ 9. false-positive spam
def test_attack_09_false_positive_spam_loses_to_honest_clean() -> None:
    spammer = _obs(2, "pB", correctness=1.0, false_positive=True)
    honest = _obs(1, "pA", correctness=0.85)
    assert reward.score_response(spammer) < 0.5 * reward.score_response(honest)
    w = _weights([honest, spammer])
    assert w[2] < 0.15 * w[1] + 0.1


# ------------------------------------------------------------------ 10. NaN / Inf injection
@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf"), True])
def test_attack_10_nan_inf_injection_fails_closed(bad) -> None:
    poisoned = _obs(2, "pB", correctness=bad, geo_score=bad, latency_ms=bad)
    assert reward.score_response(poisoned) == 0.0
    units = reward.normalize_weight_units({1: 0.5, 2: bad})
    assert sum(units.values()) == reward.WEIGHT_UNITS and units[2] == 0


# ------------------------------------------------------------------ 11. notary forgery
def test_attack_11_forged_notary_witness_fails_hard_gate() -> None:
    forged = _obs(2, "pB", evidence_valid=False, witness_digest="forged")
    w = _weights([_obs(1, "pA"), forged])
    assert w[2] == 0.0 and w[1] == 1.0


# ------------------------------------------------------------------ 12. stale RTT replay
def test_attack_12_stale_replay_rejected() -> None:
    cache = RttReplayCache(max_entries=8)
    now = int(time.time() * 1000)
    assert cache.check_and_consume("anchor-sg", "nonce-1", now_ms=now) is True
    assert cache.check_and_consume("anchor-sg", "nonce-1", now_ms=now + 10) is False


# ------------------------------------------------------------------ 13. 65 KB bloat
def _signed(validator: BaseValidator, uid: int, html: str, status: str, **payload) -> VantageProbeSynapse:
    chal = validator.build_challenge(
        "https://docs.example/claim", target_region="APAC-ID", miner_uid=uid, payload=payload or None
    )

    def _worker(_syn: VantageProbeSynapse) -> dict:
        return {
            "dom_hash": analyze_html(html[:MAX_EVIDENCE_HTML_CHARS]).dom_hash if len(html) <= MAX_EVIDENCE_HTML_CHARS
            else "0" * 64,
            "evidence_html": html,
            "status_code": 200,
            "status_class": status,
            "drainer_signals": [],
            "cloaking_delta": 0.0,
        }

    return BaseMiner(uid=uid, region="APAC-ID", hmac_secret="sec").handle(chal, _worker)


def test_attack_13_oversized_evidence_bloat_fails_closed() -> None:
    validator = BaseValidator(hmac_secret="sec")
    validator.mark_geo_verified(1, "APAC-ID")
    bloat = "<html><body>" + ("A" * (MAX_EVIDENCE_HTML_CHARS + 10)) + "</body></html>"
    obs = validator.default_scorer(_signed(validator, 1, bloat, "clean"), expected_uid=1, observed_latency_ms=900.0)
    assert obs.evidence_valid is False and reward.score_response(obs) == 0.0


# ------------------------------------------------------------------ 14. fake low latency
def test_attack_14_fake_low_latency_cannot_raise_score() -> None:
    fast_liar = _obs(2, "pB", latency_ms=1.0, asn_tier="datacenter")
    honest = _obs(1, "pA", latency_ms=1400.0)
    assert reward.compute_speed_score(1.0) == reward.compute_speed_score(800.0) == 1.0
    assert reward.score_response(fast_liar) < reward.score_response(honest)


# ------------------------------------------------------------------ 15. unreproducible phishing claim
LURE_HTML = (
    "<html><head><title>MetaMask Wallet Airdrop Claim</title></head><body><main>"
    "<h1>MetaMask Airdrop</h1><p>Connect and verify your seed phrase to claim.</p></main></body></html>"
)
DOCS_HTML = "<html><head><title>Docs</title></head><body><p>Official documentation.</p></body></html>"


def test_attack_15_phishing_spam_on_benign_docs_is_false_positive() -> None:
    validator = BaseValidator(hmac_secret="sec")
    validator.mark_geo_verified(1, "APAC-ID")
    spam = validator.default_scorer(
        _signed(validator, 1, DOCS_HTML, "phishing_risk"), expected_uid=1, observed_latency_ms=900.0
    )
    assert spam.evidence_valid is True and spam.false_positive is True and spam.correctness == 0.0
    honest = validator.default_scorer(
        _signed(validator, 1, DOCS_HTML, "clean"), expected_uid=1, observed_latency_ms=900.0
    )
    assert reward.score_response(spam) < 0.5 * reward.score_response(honest)


# ------------------------------------------------------------------ validator wiring
def test_validator_scores_reproducible_phishing_and_missed_detection() -> None:
    validator = BaseValidator(hmac_secret="sec")
    validator.mark_geo_verified(1, "APAC-ID")

    def _lure(status: str) -> VantageProbeSynapse:
        chal = validator.build_challenge(
            "https://metamask-airdrop.example/claim", target_region="APAC-ID", miner_uid=1
        )
        return BaseMiner(uid=1, region="APAC-ID", hmac_secret="sec").handle(
            chal,
            lambda _s: {
                "dom_hash": analyze_html(LURE_HTML).dom_hash,
                "evidence_html": LURE_HTML,
                "status_code": 200,
                "status_class": status,
                "drainer_signals": [],
                "cloaking_delta": 0.0,
            },
        )

    caught = validator.default_scorer(_lure("phishing_risk"), expected_uid=1, observed_latency_ms=900.0)
    assert caught.false_positive is False and caught.correctness >= 0.85
    missed = validator.default_scorer(_lure("clean"), expected_uid=1, observed_latency_ms=900.0)
    assert missed.correctness == 0.0
    assert reward.score_response(caught) > reward.score_response(missed)


def test_decoy_canary_flagged_malicious_is_false_positive_and_truth_stays_validator_side() -> None:
    validator = BaseValidator(hmac_secret="sec", task_type="canary")
    validator.mark_geo_verified(1, "APAC-ID")
    syns = _issue_per_miner_challenges(
        validator,
        bindings=[(1, None)],
        target_url="https://canary.example/",
        target_region="APAC-ID",
        probe_tier="tier2_browser",
        task_type="canary",
        payload={},
        canary_kit="clean",
    )
    syn = syns[0]
    assert syn.task_type == "live_probe"  # masked on the wire
    assert "expected_verdict" not in (syn.payload or {})
    assert validator._issued_challenges[syn.task_id]["expected_verdict"] == "clean"
    trap_html = '<html><body><script>const p="Permit2"; eth_sendTransaction();</script></body></html>'
    resp = BaseMiner(uid=1, region="APAC-ID", hmac_secret="sec").handle(
        syn,
        lambda _s: {
            "dom_hash": analyze_html(trap_html).dom_hash,
            "evidence_html": trap_html,
            "status_code": 200,
            "status_class": "cloaked_malicious",
            "drainer_signals": ["permit2"],
            "cloaking_delta": 0.9,
        },
    )
    obs = validator.default_scorer(resp, expected_uid=1, observed_latency_ms=900.0)
    assert obs.false_positive is True and obs.correctness == 0.0


def test_evaluate_step_reports_reserve_burn_collusion_and_fp_telemetry() -> None:
    validator = BaseValidator(hmac_secret="sec", reserve_burn_uid=0)
    for uid in (1, 2, 3):
        validator.mark_geo_verified(uid, "APAC-ID")
    shared = VOLATILE_HTML.format(n="mirror")
    base = VOLATILE_HTML.format(n="baseline")

    def _resp(uid: int, html: str, status: str = "clean") -> VantageProbeSynapse:
        chal = validator.build_challenge(
            "https://app.example/", target_region="APAC-ID", miner_uid=uid, payload={"baseline_html": base}
        )
        return BaseMiner(uid=uid, region="APAC-ID", hmac_secret="sec").handle(
            chal,
            lambda _s: {
                "dom_hash": analyze_html(html).dom_hash,
                "evidence_html": html,
                "status_code": 200,
                "status_class": status,
                "drainer_signals": [],
                "cloaking_delta": 0.0,
            },
        )

    responses = [_resp(1, shared), _resp(2, shared), _resp(3, VOLATILE_HTML.format(n="own"))]
    # Distinct /24 prefixes and distinct claimed regions, as a relay ring would present.
    validator._observed_prefixes.update({1: "pA", 2: "pB", 3: "pC"})
    observations = [validator.default_scorer(r, expected_uid=u, observed_latency_ms=900.0)
                    for r, u in zip(responses, (1, 2, 3))]
    assert all(o.volatile_markup for o in observations)
    observations[1].region = "EU-DE"
    observations[2].region = "LATAM-BR"
    by_uid = {o.uid: o for o in observations}
    weights = validator.evaluate_step(
        responses,
        scorer_fn=lambda r: by_uid[int(r.miner_uid)],
        active_uids=[0, 1, 2, 3],
        observed_latencies_ms=[900.0, 900.0, 900.0],
    )
    meta = validator.runtime_metadata
    assert meta["collusion_clusters_last_step"] == [[1, 2]]
    assert meta["collusion_clusters_total"] == 1
    assert validator._miner_telemetry[1]["collusion_factor"] == 0.5
    assert "cross_prefix_mirror_collusion" in validator._miner_telemetry[1]["telemetry_flags"]
    assert meta["reserve_burn_uid"] == 0
    assert 0.0 <= meta["reserve_burn_share"] <= 1.0
    assert sum(_normalise_weight_vector([weights[u] for u in sorted(weights)])) == 65535
    assert weights[3] > weights[1] and weights[3] > weights[2]


def test_canary_rotation_covers_all_five_kinds() -> None:
    kits = {canary_kit_for_round(i) for i in range(len(CANARY_KIT_ROTATION))}
    assert kits == {"", "permit2-kit", "metamask-airdrop-claim", "clean", "app"}

    # Live rounds draw the kit at random: all five turn up, in an order that differs between runs.
    draws = [[draw_canary_kit() for _ in range(200)] for _ in range(2)]
    assert set(draws[0]) == set(draws[1]) == kits
    assert draws[0] != draws[1]

    # Every page reads as the verdict we grade it by, and nothing on it says that it is a test.
    for kit in (*CANARY_KIT_ROTATION, "seaport-kit"):
        for region in ("APAC-ID", "US-DC"):
            for skin in range(40):
                page = render_blind_page(kit, region, token="ab" * 32, skin=skin)
                lure = analyze_phishing_lure_html("http://203.0.113.7/a1", "203.0.113.7", page).is_phishing
                seen = "cloaked_malicious" if analyze_html(page).is_malicious else "phishing_risk" if lure else "clean"
                assert seen == canary_expected_verdict(kit, region), (kit, region, skin)
                assert not re.search(r"canary|simulat|vantage|safe|drainer|\bkit\b|APAC|US-DC", page, re.IGNORECASE)


def test_embedded_canary_origin_serves_registered_rotation() -> None:
    from subnet.canary_origin import start_embedded_canary_origin
    from subnet.detector.drainer_parser import analyze_phishing_lure_html, has_volatile_markup

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    origin = start_embedded_canary_origin(beacon_secret="s" * 64, host="127.0.0.1", port=port)
    try:
        assert origin.wait_ready(timeout_s=10.0)
        # A second origin on the same port cannot bind and reports not-ready instead of hanging.
        clash = start_embedded_canary_origin(beacon_secret="t" * 64, host="127.0.0.1", port=port)
        assert clash.wait_ready(timeout_s=10.0) is False
        clash.stop()
        token = origin.registry.register("slug1", nonce="n" * 32, region="APAC-ID", hotkey="hk")
        lure = httpx.get(f"{origin.base_url}/metamask-airdrop-claim/slug1", timeout=2.0).text
        assert token in lure
        assert analyze_phishing_lure_html(
            f"{origin.base_url}/metamask-airdrop-claim/slug1", "127.0.0.1", lure
        ).is_phishing
        fresh = httpx.get(f"{origin.base_url}/app/slug1", timeout=2.0).text
        assert has_volatile_markup(fresh) and analyze_html(fresh).is_malicious
        assert httpx.get(f"{origin.base_url}/clean/unknown", timeout=2.0).status_code == 404
    finally:
        origin.stop()


def test_cli_reserve_burn_and_embedded_canary_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    from subnet import cli

    assert cli._resolve_reserve_burn_uid(None, True) == 0
    assert cli._resolve_reserve_burn_uid(None, False) is None
    assert cli._resolve_reserve_burn_uid("none", True) is None
    assert cli._resolve_reserve_burn_uid("3", False) == 3
    monkeypatch.delenv("VANTAGE_EXTERNAL_IP", raising=False)
    assert cli._embedded_canary_public_url(None, 8090) == ("http://127.0.0.1:8090", False)
    monkeypatch.setenv("VANTAGE_EXTERNAL_IP", "48.193.41.41")
    assert cli._embedded_canary_public_url(None, 8090) == ("http://48.193.41.41:8090", True)
    assert cli._embedded_canary_public_url("https://canary.example/", 8090) == ("https://canary.example", True)
    assert cli._parse_bind("0.0.0.0:8090") == ("0.0.0.0", 8090)


def test_blind_canary_cross_region_honesty_and_observed_ip_tracking() -> None:
    from subnet import cli
    from subnet.canary import CanaryBeaconRegistry
    from subnet.ed25519_pure import Ed25519Keypair
    from subnet.protocol import compute_evidence_hash, sign_synapse
    from subnet.validator import _issue_per_miner_challenges, _run_canary_checks

    parsed = cli.build_validator_parser().parse_args(
        [
            "--target-url",
            "https://example.com",
            "--relay-url",
            "https://48-193-41-41.sslip.io",
            "--relay-uids",
            "4",
        ]
    )
    assert parsed.relay_url == "https://48-193-41-41.sslip.io"
    assert cli._parse_cohort_uids(parsed.relay_uids) == [4]

    secret = "b" * 64
    reg = CanaryBeaconRegistry(secret)
    kp = Ed25519Keypair.generate()
    val = BaseValidator(allow_hmac=False)
    # Issue blind canary for APAC-ID to an APAC-SG miner (UID 7)
    chal = _issue_per_miner_challenges(
        val,
        bindings=[(7, kp.hotkey)],
        target_url="http://48.193.41.41:8090",
        target_region="APAC-ID",
        probe_tier="tier1_fast",
        task_type="canary",
        payload={},
        canary_registry=reg,
        canary_kit="clean",
    )[0]
    slug = val._issued_challenges[chal.task_id]["canary_slug"]
    token, _ = reg.lookup(slug)
    reg.record_hit(slug, "114.124.200.12")
    assert reg.observed_ip(slug) == "114.124.200.12"

    html = f'<html><head><meta name="vantage-beacon" content="{token}"></head><body>ok</body></html>'
    resp = VantageProbeSynapse(
        task_id=chal.task_id,
        task_type="live_probe",
        target_url=chal.target_url,
        target_region="APAC-ID",
        probe_tier="tier1_fast",
        nonce=chal.nonce,
        deadline_ms=chal.deadline_ms,
        miner_uid=7,
        claimed_region="APAC-SG",
        asn="AS142319",
        asn_tier="residential",
        ip_prefix_hash="",
        status_class="clean",
        dom_hash=analyze_html(html).dom_hash,
        result={"http_status": 200, "evidence_html": html, "beacon_token": token},
        signer_hotkey=kp.hotkey,
    )
    resp.evidence_hash = compute_evidence_hash(resp)
    sign_synapse(resp, keypair=kp)

    failed = _run_canary_checks(
        val,
        responses=[resp],
        bindings=[(7, kp.hotkey)],
        dispatched_uids=[7],
        observed_ips={},
        canary_expected_dom_hash=None,
        canary_beacon_secret=secret,
        eff_witness_url=None,
        external_witness_ips=None,
        external_witness_attestations=None,
        witness_client=None,
        pass_observed_ip=True,
        canary_registry=reg,
    )
    assert 7 not in failed
    assert 7 not in val.fabrication_penalized_uids()
    assert val._resolve_miner_observed_ip(7) == "114.124.200.12"
    # Cross-region honest fetch must NOT falsely verify APAC-SG on an APAC-ID canary.
    assert 7 not in val._verified_regions
