"""Regression tests for Batch 1 (Hydrogen High) audit fixes."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
import time
import types

from fastapi.testclient import TestClient
import httpx
import pytest

from api.server import create_app
from subnet import cli as cli_mod
from subnet.asn_verifier import classify_miner_asn_tier, is_datacenter_ip
from subnet.auth import CallerPolicy
from subnet.canary import CanaryBeaconRegistry, slug_from_path
from subnet.detector.drainer_parser import analyze_html, compute_cloaking_delta
from subnet.ed25519_pure import Ed25519Keypair
from subnet.miner import BaseMiner, create_miner_app
from subnet.protocol import HAS_BITTENSOR, VantageProbeSynapse, bt
from subnet.validator import (
    BaseValidator,
    canonical_rtt_attestation_bytes,
    compute_ip_prefix_hash,
    run_validator_step,
    sign_egress_witness,
    sign_runtime_witness,
)


def test_run_validator_step_external_egress_witness_url_and_embedded_attestation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    beacon_secret = "batch1-beacon-sec"
    witness_secret = "batch1-witness-sec"
    observed_ip = "203.0.113.44"
    mismatched_ip = "198.51.100.99"

    kp_miner = Ed25519Keypair.generate()
    miner = BaseMiner(
        uid=11,
        region="APAC-ID",
        ip_prefix_hash=compute_ip_prefix_hash(observed_ip),
        keypair=kp_miner,
    )

    # Header-less canary: the validator registers each miner's beacon under an opaque URL slug;
    # the canary origin serves it for that slug. The miner sends no canary-specific headers.
    registry = CanaryBeaconRegistry(beacon_secret)
    seen_headers: list = []

    def _canary_fetch(url: str, headers=None, timeout_s: float = 5.0):
        seen_headers.append(dict(headers or {}))
        found = registry.lookup(slug_from_path(httpx.URL(url).path))
        tok = found[0] if found else ""
        html = f'<html><head><meta name="vantage-beacon" content="{tok}"></head><body>Canary</body></html>'
        return types.SimpleNamespace(
            status_code=200,
            body_text=html,
            dom_hash=analyze_html(html).dom_hash,
            redirect_chain=[],
            error=None,
        )

    fake_prober = types.ModuleType("subnet.prober.http_prober")
    fake_prober.safe_fetch = _canary_fetch  # type: ignore[attr-defined]
    monkeypatch.setitem(__import__("sys").modules, "subnet.prober.http_prober", fake_prober)
    monkeypatch.delenv("VANTAGE_CANARY_HOSTS", raising=False)
    monkeypatch.delenv("VANTAGE_CANARY_TEST_HOOK", raising=False)

    # 1. External egress witness URL returns signed attestation matching observed IP -> egress_verified
    class _WitnessOkTransport(httpx.BaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            req_body = json.loads(request.content.decode("utf-8"))
            att = sign_egress_witness(
                uid=req_body["uid"],
                hotkey=req_body["hotkey"],
                nonce=req_body["nonce"],
                egress_ip=observed_ip,
                witness_secret=witness_secret,
            )
            return httpx.Response(200, json={"external_witness_ip": observed_ip, "attestation": att})

    val = BaseValidator(witness_secret=witness_secret, egress_witness_url="http://witness.local/resolve")
    app = create_miner_app(miner, caller_policy=CallerPolicy(allow_open=True))
    with TestClient(app) as m_client, httpx.Client(transport=_WitnessOkTransport()) as w_client:
        resps, weights = run_validator_step(
            validator=val,
            target_url="https://canary-ext-witness.example/",
            target_region="APAC-ID",
            endpoints=["http://miner-11"],
            endpoint_bindings=[(11, kp_miner.hotkey)],
            mode="http",
            client=m_client,
            task_type="canary",
            canary_beacon_secret=beacon_secret,
            force_probe=True,
            witness_client=w_client,
            canary_registry=registry,
        )
    assert len(resps) == 1
    assert val.region_claim_status[11] == "egress_verified"
    # The canary URL carried a per-miner slug and the miner sent no canary-only headers.
    assert resps[0].target_url.startswith("https://canary-ext-witness.example/")
    assert resps[0].target_url != "https://canary-ext-witness.example/"
    assert seen_headers and all(
        not str(k).lower().startswith("x-vantage") for h in seen_headers for k in h
    )
    assert val._network_witnesses[11]["external_witness_egress_ip"] == observed_ip
    assert val._network_witnesses[11]["egress_verified_signed"] is True
    assert weights[11] > 0.0

    # 2. Miner-embedded signed egress witness attestation in resp.result (no URL configured) -> egress_verified
    val_embedded = BaseValidator(witness_secret=witness_secret)

    def _embedded_worker(syn: VantageProbeSynapse) -> dict:
        out = miner.default_probe(syn)
        out["external_witness_attestation"] = sign_egress_witness(
            uid=11,
            hotkey=kp_miner.hotkey,
            nonce=syn.nonce,
            egress_ip=observed_ip,
            witness_secret=witness_secret,
        )
        return out

    app_emb = create_miner_app(miner, worker_fn=_embedded_worker, caller_policy=CallerPolicy(allow_open=True))
    with TestClient(app_emb) as m_client:
        run_validator_step(
            validator=val_embedded,
            target_url="https://canary-embedded-witness.example/",
            target_region="APAC-ID",
            endpoints=["http://miner-11"],
            endpoint_bindings=[(11, kp_miner.hotkey)],
            mode="http",
            client=m_client,
            task_type="canary",
            canary_beacon_secret=beacon_secret,
            force_probe=True,
            canary_registry=registry,
        )
    assert val_embedded.region_claim_status[11] == "egress_verified"
    assert val_embedded._network_witnesses[11]["egress_verified_signed"] is True

    # 3. Bittensor mode: VANTAGE_EGRESS_WITNESS_URL returning mismatched egress IP vs axon IP fails closed
    if HAS_BITTENSOR and bt is not None:
        class _WitnessMismatchTransport(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                return httpx.Response(200, json={"external_witness_ip": mismatched_ip})

        val_bt = BaseValidator(witness_secret=witness_secret)
        monkeypatch.setenv("VANTAGE_EGRESS_WITNESS_URL", "http://witness-mismatch.local/lookup")
        fake_mg = types.SimpleNamespace(
            block=900001,
            neurons=[types.SimpleNamespace(uid=11, hotkey=kp_miner.hotkey, axon=f"{observed_ip}:8091")],
        )
        monkeypatch.setattr(bt.metagraph, "fetch", lambda _s, _n: fake_mg)
        fake_val_wallet = types.SimpleNamespace(
            hotkey=types.SimpleNamespace(ss58_address="5FakeVal", sign=lambda m: b"\x00" * 64)
        )
        with TestClient(app) as m_client, httpx.Client(transport=_WitnessMismatchTransport()) as w_client:
            _, bt_weights = run_validator_step(
                validator=val_bt,
                target_url="https://canary-bt-mismatch.example/",
                target_region="APAC-ID",
                mode="bittensor",
                wallet=fake_val_wallet,
                subtensor=types.SimpleNamespace(network="test"),
                netuid=682,
                network="test",
                client=m_client,
                task_type="canary",
                canary_beacon_secret=beacon_secret,
                force_probe=True,
                witness_client=w_client,
                canary_registry=registry,
            )
        assert val_bt.region_claim_status[11] == "canary_failed"
        assert val_bt._network_witnesses[11]["axon_matches_egress"] is False
        assert bt_weights.get(11, 0.0) == 0.0


def test_cli_require_rtt_and_fail_closed_enforcement(monkeypatch: pytest.MonkeyPatch) -> None:
    parser = cli_mod.build_validator_parser()
    args_off = parser.parse_args(["--target-url", "https://example.com/"])
    assert args_off.require_rtt is False

    args_flag = parser.parse_args(["--target-url", "https://example.com/", "--require-rtt"])
    assert args_flag.require_rtt is True

    monkeypatch.setenv("VANTAGE_REQUIRE_RTT", "1")
    monkeypatch.setenv("VANTAGE_EGRESS_WITNESS_URL", "http://witness.example/resolve")
    args_env = cli_mod.build_validator_parser().parse_args(["--target-url", "https://example.com/"])
    assert args_env.require_rtt is True
    assert args_env.egress_witness_url == "http://witness.example/resolve"

    captured: dict = {}

    def _fake_step(**kw):
        captured["validator"] = kw["validator"]
        captured["egress_witness_url"] = kw.get("egress_witness_url")
        return [], {}

    monkeypatch.setattr(cli_mod, "run_validator_step", _fake_step)
    rc = cli_mod.validator_main(
        [
            "--target-url",
            "https://example.com/",
            "--mode",
            "http",
            "--require-rtt",
            "--witness-secret",
            "cli-wit-sec",
            "--once",
        ]
    )
    assert rc == 0
    assert captured["validator"].require_rtt_attestation is True
    assert captured["validator"].strict_rtt_required() is True
    assert captured["validator"].witness_secret == "cli-wit-sec"
    assert captured["egress_witness_url"] == "http://witness.example/resolve"

    # Fail-closed verify_canary_witness & default_scorer when require_rtt_attestation=True
    kp_miner = Ed25519Keypair.generate()
    kp_anchor = Ed25519Keypair.generate()
    val = BaseValidator(
        require_rtt_attestation=True,
        witness_rtt_pubkeys={"anchor-apac-sg": kp_anchor.public_key_hex},
    )
    miner = BaseMiner(uid=9, region="APAC-ID", keypair=kp_miner)
    clean_html = "<html><head><title>Canary</title></head><body>OK</body></html>"
    dom_h = analyze_html(clean_html).dom_hash

    chal_missing = val.build_challenge("https://rtt-req.example/", target_region="APAC-ID", task_type="canary")
    resp_missing = miner.handle(
        VantageProbeSynapse.from_dict(chal_missing.to_dict()),
        worker_fn=lambda _s: {
            "dom_hash": dom_h,
            "evidence_html": clean_html,
            "status_code": 200,
            "status_class": "clean",
            "drainer_signals": [],
            "cloaking_delta": 0.0,
        },
    )
    assert val.verify_canary_witness(9, resp_missing, expected_dom_hash=dom_h, expected_hotkey=kp_miner.hotkey) is False
    obs_missing = val.default_scorer(resp_missing, expected_uid=9, expected_hotkey=kp_miner.hotkey)
    assert obs_missing.geo_score == 0.0

    # Valid signed RTT passes verify_canary_witness AND evaluate_step on the same task_id without self-replay rejection
    now_ms = int(time.time() * 1000)
    att = {
        "anchor_id": "anchor-apac-sg",
        "miner_uid": 9,
        "hotkey": kp_miner.hotkey,
        "nonce": "rtt-uniq-1",
        "observed_rtt_ms": 22.0,
        "measured_at_ms": now_ms,
    }
    sig = kp_anchor.sign(canonical_rtt_attestation_bytes(att)).hex()
    chal_ok = val.build_challenge("https://rtt-req.example/", target_region="APAC-ID", task_type="canary")
    resp_ok = miner.handle(
        VantageProbeSynapse.from_dict(chal_ok.to_dict()),
        worker_fn=lambda _s: {
            "dom_hash": dom_h,
            "evidence_html": clean_html,
            "status_code": 200,
            "status_class": "clean",
            "drainer_signals": [],
            "cloaking_delta": 0.0,
            "rtt_attestation": att,
            "rtt_ed25519_signature": sig,
        },
    )
    assert val.verify_canary_witness(9, resp_ok, expected_dom_hash=dom_h, expected_hotkey=kp_miner.hotkey) is True
    assert val.region_claim_status[9] == "egress_verified"
    weights_ok = val.evaluate_step([resp_ok], expected_bindings=[(9, kp_miner.hotkey)], active_uids=[9])
    assert weights_ok[9] == 1.0
    assert val.last_step_observations[0].geo_score == pytest.approx(1.0)


def test_bundled_datacenter_asn_fallback_and_override_precedence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("VANTAGE_ASN_DB_PATH", raising=False)

    for asn in ("AS45090", "AS132203", "AS54113", "AS40509", "AS54825", "AS202053", "AS36351", "AS199524"):
        tier, src = classify_miner_asn_tier(None, asn, "residential")
        assert (tier, src) == ("datacenter", "datacenter_asn_override"), asn

    for dc_ip in ("101.32.10.5", "151.101.1.1", "94.237.10.5", "133.242.10.5"):
        assert is_datacenter_ip(dc_ip) is True
        tier, src = classify_miner_asn_tier(dc_ip, "AS7713", "residential")
        assert (tier, src) == ("datacenter", "ip_cidr_override"), dc_ip

    # VANTAGE_ASN_DB_PATH overrides bundled ASN/CIDR classification when explicitly set
    override_file = tmp_path / "override.json"
    override_file.write_text(
        json.dumps(
            {
                "asns": {"AS45090": "residential"},
                "cidrs": {"101.32.10.0/24": "residential"},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("VANTAGE_ASN_DB_PATH", str(override_file))
    assert classify_miner_asn_tier("101.32.10.5", "AS45090", "datacenter") == (
        "residential",
        "asn_db_ip_verified",
    )


def test_clean_dynamic_page_not_inverted_below_cloaked_malicious() -> None:
    val = BaseValidator(hmac_secret="dyn-sec")
    val.mark_geo_verified(1, "APAC-ID")
    val.mark_geo_verified(2, "APAC-ID")

    base_html = (
        '<!doctype html><html><head><title>App</title>'
        '<meta name="csrf-token" content="aaa111"></head>'
        '<body><main><h1>Dashboard</h1><p>US price feed 100.00</p></main></body></html>'
    )
    dyn_clean_same_struct = (
        '<!doctype html><html><head><title>App</title>'
        '<meta name="csrf-token" content="bbb222"></head>'
        '<body><main><h1>Dashboard</h1><p>ID localized price feed 1,620,000 IDR live market</p></main></body></html>'
    )
    dyn_clean_diff_struct = (
        '<!doctype html><html><head><title>App</title></head>'
        '<body><main><section><h1>Portal</h1><p>Regional greeting & localized FAQ content</p></section></main></body></html>'
    )
    assert compute_cloaking_delta(base_html, dyn_clean_same_struct, 200, 200) > 0.10
    assert compute_cloaking_delta(base_html, dyn_clean_diff_struct, 200, 200) > 0.25

    m1 = BaseMiner(uid=1, region="APAC-ID", hmac_secret="dyn-sec")
    m2 = BaseMiner(uid=2, region="APAC-ID", hmac_secret="dyn-sec")

    c1 = val.build_challenge(
        "https://dyn-portal.example/",
        target_region="APAC-ID",
        payload={"baseline_html": base_html, "baseline_status": 200},
    )
    r1 = m1.handle(
        c1,
        lambda _s: {
            "dom_hash": analyze_html(dyn_clean_same_struct).dom_hash,
            "evidence_html": dyn_clean_same_struct,
            "status_code": 200,
            "status_class": "clean",
            "drainer_signals": [],
        },
    )
    obs1 = val.default_scorer(r1, expected_uid=1)
    assert obs1.evidence_valid is True
    assert obs1.correctness >= 0.85

    c2 = val.build_challenge(
        "https://dyn-portal2.example/",
        target_region="APAC-ID",
        payload={"baseline_html": base_html, "baseline_status": 200},
    )
    r2 = m2.handle(
        c2,
        lambda _s: {
            "dom_hash": analyze_html(dyn_clean_diff_struct).dom_hash,
            "evidence_html": dyn_clean_diff_struct,
            "status_code": 200,
            "status_class": "clean",
            "drainer_signals": [],
        },
    )
    obs2 = val.default_scorer(r2, expected_uid=2)
    assert obs2.evidence_valid is True
    assert obs2.correctness >= 0.85


def test_small_cohort_outlier_cap_and_uncorroborated_sqlite_sync_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "batch1_sync.db"
    monkeypatch.setenv("VANTAGE_DB_PATH", str(db_path))
    app = create_app(db_path=db_path)
    client = TestClient(app)
    assert client.get("/health").status_code == 200
    assert client.get("/v1/feed").status_code == 200

    clean_html = "<!doctype html><html><head><title>Portal</title></head><body><main>Safe</main></body></html>"
    rogue_html = (
        "<!doctype html><html><head><title>Claim</title></head><body>"
        "<script>const p='Permit2'; window.ethereum.request({method:'eth_sendTransaction'});</script>"
        "</body></html>"
    )

    # 1. Small cohort (total_prefs == 2): 1 clean vs 1 unattested cloaked_malicious -> rogue capped at 0.15
    val = BaseValidator(hmac_secret="small-cohort-sec", witness_secret="rt-sec")
    p1 = compute_ip_prefix_hash("1.1.1.10")
    p2 = compute_ip_prefix_hash("8.8.8.20")
    val.mark_geo_verified(1, "APAC-ID")
    val.mark_geo_verified(2, "APAC-ID")
    val._observed_prefixes[1] = p1
    val._observed_prefixes[2] = p2

    chal = val.build_challenge(
        "https://small-cohort-site.example/",
        target_region="APAC-ID",
        payload={"baseline_html": clean_html, "baseline_status": 200},
    )
    m_clean = BaseMiner(uid=1, region="APAC-ID", ip_prefix_hash=p1, hmac_secret="small-cohort-sec")
    m_rogue = BaseMiner(uid=2, region="APAC-ID", ip_prefix_hash=p2, hmac_secret="small-cohort-sec")
    r_clean = m_clean.handle(
        VantageProbeSynapse.from_dict(chal.to_dict()),
        lambda _s: {
            "dom_hash": analyze_html(clean_html).dom_hash,
            "evidence_html": clean_html,
            "status_code": 200,
            "status_class": "clean",
            "drainer_signals": [],
        },
    )
    r_rogue = m_rogue.handle(
        VantageProbeSynapse.from_dict(chal.to_dict()),
        lambda _s: {
            "dom_hash": analyze_html(rogue_html).dom_hash,
            "evidence_html": rogue_html,
            "status_code": 200,
            "status_class": "cloaked_malicious",
            "drainer_signals": ["Permit2", "eth_sendTransaction"],
        },
    )
    weights = val.evaluate_step([r_clean, r_rogue], expected_bindings=[(1, None), (2, None)], active_uids=[1, 2])
    tel = val.get_miner_telemetry_snapshot()
    assert tel["1"]["correctness"] >= 0.85
    assert tel["2"]["correctness"] == pytest.approx(0.15)
    assert "consensus_outlier_unattested_malicious" in tel["2"].get("telemetry_flags", [])
    assert weights[1] > weights[2]

    # 2. Single-miner uncorroborated non-allowlisted cloaked_malicious MUST NOT enter verified SQLite feed by default
    chal_lone = val.build_challenge(
        "https://uncorroborated-domain.example/",
        target_region="APAC-ID",
        payload={"baseline_html": clean_html, "baseline_status": 200},
    )
    r_lone = m_rogue.handle(
        VantageProbeSynapse.from_dict(chal_lone.to_dict()),
        lambda _s: {
            "dom_hash": analyze_html(rogue_html).dom_hash,
            "evidence_html": rogue_html,
            "status_code": 200,
            "status_class": "cloaked_malicious",
            "drainer_signals": ["Permit2", "eth_sendTransaction"],
        },
    )
    val.evaluate_step([r_lone], expected_bindings=[(2, None)], active_uids=[2])

    conn = sqlite3.connect(str(db_path))
    try:
        cnt_uncorr = conn.execute(
            "SELECT COUNT(*) FROM scans WHERE domain = 'uncorroborated-domain.example'"
        ).fetchone()[0]
    finally:
        conn.close()
    assert cnt_uncorr == 0
    assert client.get("/v1/feed").json()["count"] == 0

    # 3. Runtime-attested finding OR >= 2 distinct /24 prefixes DOES sync as validator_consensus
    rpc_calls = [{"method": "eth_sendTransaction", "blocked": True}]
    chal_att = val.build_challenge(
        "https://attested-drainer.example/",
        target_region="APAC-ID",
        payload={"baseline_html": clean_html, "baseline_status": 200},
    )
    rogue_dom = analyze_html(rogue_html).dom_hash
    rt_att = sign_runtime_witness(
        task_id=chal_att.task_id,
        nonce=chal_att.nonce,
        uid=2,
        dom_hash=rogue_dom,
        rpc_calls=rpc_calls,
        witness_secret="rt-sec",
    )
    r_att = m_rogue.handle(
        VantageProbeSynapse.from_dict(chal_att.to_dict()),
        lambda _s: {
            "dom_hash": rogue_dom,
            "evidence_html": rogue_html,
            "status_code": 200,
            "status_class": "cloaked_malicious",
            "drainer_signals": ["Permit2", "eth_sendTransaction"],
            "rpc_calls": rpc_calls,
            "runtime_witness_attestation": rt_att,
        },
    )
    val.evaluate_step([r_att], expected_bindings=[(2, None)], active_uids=[2])
    feed_after = client.get("/v1/feed").json()
    assert feed_after["count"] == 1
    assert feed_after["items"][0]["domain"] == "attested-drainer.example"
    assert feed_after["items"][0]["execution_mode"] == "validator_consensus"
    assert feed_after["items"][0]["is_simulated"] is False
