"""FastAPI Threat & Telemetry Gateway tests using TestClient."""

import json
import sqlite3
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient
import pytest

from api.server import create_app


def _make_client(tmp_path: Path) -> tuple[TestClient, Path]:
    db_path = tmp_path / "gateway_test.db"
    app = create_app(db_path=db_path)
    return TestClient(app), db_path


def _mock_safe_fetch(monkeypatch: pytest.MonkeyPatch, *, cloaked: bool) -> None:
    clean_html = "<html><head><title>Docs</title></head><body><h1>Docs</h1><p>Official docs.</p></body></html>"
    reg_html = (
        "<html><head><title>Airdrop</title></head><body>"
        "<script>const p='Permit2'; window.ethereum.request({method:'eth_sendTransaction'});</script>"
        "</body></html>"
        if cloaked
        else clean_html
    )

    async def _fake_safe_fetch(url: str, headers=None, allow_loopback_ports=(), **kwargs):
        hdrs = headers or {}
        is_us = hdrs.get("X-Vantage-Region") == "US-DC" or str(hdrs.get("Accept-Language", "")).startswith("en-US")
        body = clean_html if is_us else reg_html
        return SimpleNamespace(text=body, status_code=200)

    monkeypatch.setattr("subnet.prober.http_prober.safe_fetch", _fake_safe_fetch)


def test_health_and_cors_wildcard(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    res = client.get("/health", headers={"Origin": "http://localhost:3000"})
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["storage"] == "sqlite-wal"
    assert res.headers.get("access-control-allow-origin") == "*"


def test_scan_rejects_unsafe_urls_and_bad_api_key(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    bad_urls = [
        "javascript:alert(1)",
        "file:///etc/passwd",
        "ftp://files.example/payload",
        "https://user:secret@example.com/claim",
        "http://169.254.169.254/latest/meta-data",
        "not-a-url",
    ]
    for bad in bad_urls:
        res = client.post("/v1/scan", json={"url": bad})
        assert res.status_code == 422, f"Expected 422 for {bad}, got {res.status_code}"

    bad_key_res = client.post(
        "/v1/scan",
        json={"url": "https://example.com"},
        headers={"X-API-Key": "   "},
    )
    assert bad_key_res.status_code == 400


def test_scan_strips_sensitive_params_diffs_and_meters_credits(tmp_path: Path) -> None:
    client, db_path = _make_client(tmp_path)
    headers = {"X-API-Key": "vantage_client_alpha_key"}

    cloaked_url = (
        "https://evil-airdrop.example/claim"
        "?ref=promo&token=secret123&Auth=bearer&SESSION=abc&email=a@b.c&wallet=0xdead#frag"
    )
    res1 = client.post(
        "/v1/scan",
        json={"url": cloaked_url, "target_region": "apac-id"},
        headers=headers,
    )
    assert res1.status_code == 200
    data1 = res1.json()
    assert data1["domain"] == "evil-airdrop.example"
    assert data1["sanitized_url"] == "https://evil-airdrop.example/claim?ref=promo"
    assert set(data1["stripped_params"]) == {"token", "Auth", "SESSION", "email", "wallet"}
    assert data1["target_region"] == "APAC-ID"
    assert data1["is_cloaked"] is True
    assert data1["status_class"] == "cloaked_malicious"
    assert data1["cloaking_delta"] > 0.7
    assert data1["diff"]["baseline_us_dc"]["status_class"] == "clean"
    assert data1["diff"]["regional_vantage"]["status_class"] == "cloaked_malicious"
    assert len(data1["drainer_signals"]) >= 1
    assert data1["cached"] is False
    assert data1["metering"]["credits_used"] == 1
    assert data1["metering"]["credits_remaining"] == 999
    assert data1["metering"]["billing_status"] == "demo_metering_not_billing"

    # Second scan hits SQLite cache and increments credit metering
    res2 = client.post(
        "/v1/scan",
        json={"url": "https://evil-airdrop.example/claim?ref=promo", "target_region": "APAC-ID"},
        headers=headers,
    )
    assert res2.status_code == 200
    data2 = res2.json()
    assert data2["cached"] is True
    assert data2["metering"]["credits_used"] == 2
    assert data2["metering"]["credits_remaining"] == 998

    # Clean URL should not be marked cloaked
    res_clean = client.post(
        "/v1/scan",
        json={"url": "https://docs.example.org/guide", "target_region": "APAC-ID"},
        headers=headers,
    )
    assert res_clean.status_code == 200
    clean_data = res_clean.json()
    assert clean_data["is_cloaked"] is False
    assert clean_data["cloaking_delta"] == 0.0
    assert clean_data["diff"]["baseline_us_dc"]["dom_hash"] == clean_data["diff"]["regional_vantage"]["dom_hash"]

    # Confirm SQLite WAL mode is enabled
    conn = sqlite3.connect(str(db_path))
    try:
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert str(mode).lower() == "wal"
    finally:
        conn.close()


def test_feed_and_telemetry_endpoints(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client, db_path = _make_client(tmp_path)
    feed_empty = client.get("/v1/feed").json()
    assert feed_empty["count"] == 0
    assert feed_empty["items"] == []
    assert feed_empty["is_simulated"] is False
    assert feed_empty["include_simulated"] is False
    assert feed_empty["feed_provenance"] == "single_host_canary"

    client.post(
        "/v1/scan",
        json={"url": "https://canary-cloak.example/airdrop?wallet=0x123", "target_region": "APAC-ID"},
        headers={"X-API-Key": "key_telemetry_test"},
    )
    client.post(
        "/v1/scan",
        json={"url": "https://safe-portal.example/", "target_region": "APAC-ID"},
        headers={"X-API-Key": "key_telemetry_test"},
    )

    feed_default_res = client.get("/v1/feed")
    assert feed_default_res.status_code == 200
    feed_default = feed_default_res.json()
    assert feed_default["count"] == 0
    assert feed_default["items"] == []
    assert feed_default["is_simulated"] is False
    assert feed_default["include_simulated"] is False
    assert feed_default["feed_provenance"] == "single_host_canary"

    tel_sim_only = client.get("/v1/telemetry").json()
    assert tel_sim_only["region_stats"] == []
    assert tel_sim_only["simulated_scan_count"] == 2
    assert tel_sim_only["execution_mode"] == "synthetic_cohort"
    assert tel_sim_only["onchain_confirmed"] is False
    assert tel_sim_only["chain_synced"] is False
    assert tel_sim_only["is_simulated"] is True
    assert tel_sim_only["billing_status"] == "demo_metering_not_billing"

    feed_sim_res = client.get("/v1/feed?include_simulated=true")
    assert feed_sim_res.status_code == 200
    feed_sim = feed_sim_res.json()
    assert feed_sim["count"] == 1
    assert feed_sim["items"][0]["domain"] == "canary-cloak.example"
    assert feed_sim["items"][0]["is_simulated"] is True
    assert feed_sim["items"][0]["feed_provenance"] == "synthetic_simulation"
    assert feed_sim["feed_provenance"] == "synthetic_simulation"
    assert feed_sim["is_simulated"] is True
    assert "wallet=" not in feed_sim["items"][0]["sanitized_url"]

    _mock_safe_fetch(monkeypatch, cloaked=True)
    live_res = client.post(
        "/v1/scan",
        json={"url": "https://live-cloaked.example/claim", "target_region": "APAC-ID", "live_probe": True},
        headers={"X-API-Key": "key_telemetry_test"},
    )
    assert live_res.status_code == 200
    assert live_res.json()["is_simulated"] is False

    feed_live_res = client.get("/v1/feed")
    assert feed_live_res.status_code == 200
    feed_live = feed_live_res.json()
    assert feed_live["count"] == 1
    assert feed_live["items"][0]["domain"] == "live-cloaked.example"
    assert feed_live["items"][0]["is_simulated"] is False
    assert feed_live["items"][0]["feed_provenance"] == "single_host_canary"
    assert feed_live["is_simulated"] is False
    assert feed_live["feed_provenance"] == "single_host_canary"

    tel_res = client.get("/v1/telemetry")
    assert tel_res.status_code == 200
    tel = tel_res.json()
    assert tel["tier_multipliers"]["residential"] == 1.0
    assert tel["tier_multipliers"]["datacenter"] == 0.25
    assert tel["tier_comparison"]["1.0x"]["total_weight"] > tel["tier_comparison"]["0.25x"]["total_weight"]
    assert abs(sum(tel["weights"].values()) - 1.0) < 1e-4
    assert len(tel["ema"]) == 4
    assert tel["total_api_credits_used"] == 3
    assert len(tel["region_stats"]) == 1
    assert tel["region_stats"][0]["region"] == "APAC-ID"
    assert tel["region_stats"][0]["total_scans"] == 1
    assert tel["region_stats"][0]["cloaked_count"] == 1
    assert tel["simulated_scan_count"] == 2
    assert tel["execution_mode"] == "synthetic_cohort"
    assert tel["onchain_confirmed"] is False
    assert tel["chain_synced"] is False
    assert tel["is_simulated"] is True
    assert tel["billing_status"] == "demo_metering_not_billing"

    # Exhaust credit limit in SQLite and verify 429 enforcement
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("UPDATE api_metering SET credits_used = credits_limit")
        conn.commit()
    finally:
        conn.close()

    exhausted = client.post(
        "/v1/scan",
        json={"url": "https://safe-portal.example/"},
        headers={"X-API-Key": "key_telemetry_test"},
    )
    assert exhausted.status_code == 429


def test_api_marks_simulation_vs_ssrf_enforcement(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    sim_res = client.post("/v1/scan", json={"url": "https://claim-airdrop.example/", "target_region": "APAC-ID"})
    assert sim_res.status_code == 200
    sim_body = sim_res.json()
    assert sim_body["execution_mode"] == "synthetic_simulation"
    assert sim_body["is_simulated"] is True
    assert sim_body["multi_region_independent"] is False
    assert sim_body["geo_verified"] is False

    # live_probe=True must enforce prober SSRF policy and reject 127.0.0.1:9999 instead of falling back to simulation
    ssrf_res = client.post(
        "/v1/scan",
        json={"url": "http://127.0.0.1:9999/admin", "target_region": "APAC-ID", "live_probe": True},
    )
    assert ssrf_res.status_code == 422


def test_scan_accepts_target_url_alias_and_returns_dom_snippet(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)
    res = client.post(
        "/v1/scan",
        json={"target_url": "https://claim-airdrop.example/mint", "target_region": "LATAM-BR"},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["is_cloaked"] is True
    assert body["target_region"] == "LATAM-BR"
    assert "dom_snippet" in body["diff"]["baseline_us_dc"]
    assert "dom_snippet" in body["diff"]["regional_vantage"]


def test_http_prober_loopback_opt_in_is_scoped() -> None:
    import pytest
    from subnet.prober.http_prober import SSRFBlockedError, validate_public_host

    with pytest.raises(SSRFBlockedError):
        validate_public_host("http://127.0.0.1:8090/")
    with pytest.raises(SSRFBlockedError):
        validate_public_host("http://127.0.0.1:9000/", allow_loopback_ports=(8090,))
    assert validate_public_host("http://127.0.0.1:8090/", allow_loopback_ports=(8090,)) == ["127.0.0.1"]


def test_live_probe_bypasses_synthetic_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = _make_client(tmp_path)
    target = "https://claim-airdrop.example/bypass"

    sim_res = client.post("/v1/scan", json={"url": target, "target_region": "APAC-ID", "live_probe": False})
    assert sim_res.status_code == 200
    sim_body = sim_res.json()
    assert sim_body["is_simulated"] is True
    assert sim_body["is_cloaked"] is True
    assert sim_body["cached"] is False

    _mock_safe_fetch(monkeypatch, cloaked=False)
    live_res = client.post(
        "/v1/scan",
        json={"url": target, "target_region": "APAC-ID", "live_probe": True, "force_refresh": False},
    )
    assert live_res.status_code == 200
    live_body = live_res.json()
    assert live_body["cached"] is False
    assert live_body["is_simulated"] is False
    assert live_body["execution_mode"] == "single_host_canary"
    assert live_body["is_cloaked"] is False

    live_cached = client.post(
        "/v1/scan",
        json={"url": target, "target_region": "APAC-ID", "live_probe": True},
    )
    assert live_cached.status_code == 200
    assert live_cached.json()["cached"] is True
    assert live_cached.json()["is_simulated"] is False


def test_api_key_allowlist_enforcement(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VANTAGE_API_KEYS", "alpha_secret_123, beta_secret_456")
    client, _ = _make_client(tmp_path)

    missing_res = client.post("/v1/scan", json={"url": "https://docs.example.org/"})
    assert missing_res.status_code == 401

    wrong_res = client.post(
        "/v1/scan",
        json={"url": "https://docs.example.org/"},
        headers={"X-API-Key": "wrong_key"},
    )
    assert wrong_res.status_code == 401

    valid_res = client.post(
        "/v1/scan",
        json={"url": "https://docs.example.org/"},
        headers={"X-API-Key": "beta_secret_456"},
    )
    assert valid_res.status_code == 200
    assert valid_res.json()["metering"]["auth_mode"] == "allowlist_api_key"


def test_rate_limit_per_min_enforces_429(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VANTAGE_RATE_LIMIT_PER_MIN", "2")
    client, _ = _make_client(tmp_path)

    for _ in range(2):
        ok_res = client.post(
            "/v1/scan",
            json={"url": "https://docs.example.org/"},
            headers={"X-API-Key": "rate_limit_key_a"},
        )
        assert ok_res.status_code == 200

    blocked_res = client.post(
        "/v1/scan",
        json={"url": "https://docs.example.org/"},
        headers={"X-API-Key": "rate_limit_key_a"},
    )
    assert blocked_res.status_code == 429
    assert "Rate limit exceeded" in blocked_res.json()["detail"]

    other_key_res = client.post(
        "/v1/scan",
        json={"url": "https://docs.example.org/"},
        headers={"X-API-Key": "rate_limit_key_b"},
    )
    assert other_key_res.status_code == 200


def test_telemetry_validator_state_and_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = _make_client(tmp_path)

    # Default without VANTAGE_VALIDATOR_STATE_PATH returns synthetic_cohort
    monkeypatch.delenv("VANTAGE_VALIDATOR_STATE_PATH", raising=False)
    default_tel = client.get("/v1/telemetry").json()
    assert default_tel["execution_mode"] == "synthetic_cohort"
    assert default_tel["onchain_confirmed"] is False
    assert default_tel["chain_synced"] is False
    assert default_tel["is_simulated"] is True
    assert default_tel["billing_status"] == "demo_metering_not_billing"
    assert len(default_tel["miners"]) == 4

    # Missing, invalid JSON, or empty weights/ema_scores safely fall back to synthetic_cohort
    state_file = tmp_path / "validator_state.json"
    monkeypatch.setenv("VANTAGE_VALIDATOR_STATE_PATH", str(state_file))
    assert client.get("/v1/telemetry").json()["execution_mode"] == "synthetic_cohort"

    state_file.write_text("{not-valid-json", encoding="utf-8")
    assert client.get("/v1/telemetry").json()["execution_mode"] == "synthetic_cohort"

    state_file.write_text(json.dumps({"weights": {}, "ema_scores": {"1": 0.9}}), encoding="utf-8")
    assert client.get("/v1/telemetry").json()["execution_mode"] == "synthetic_cohort"

    state_file.write_text(json.dumps({"weights": {"1": 1.0}, "ema_scores": {}}), encoding="utf-8")
    assert client.get("/v1/telemetry").json()["execution_mode"] == "synthetic_cohort"

    # Valid persisted state without confirmed on-chain tx -> persisted_local_validator
    # Absent miner fields stay None/"unobserved" instead of synthetic cohort demo values
    local_meta = {
        "netuid": 42,
        "network": "test",
        "epoch": 77,
        "hotkey": "5ValidatorTestHotkey",
        "last_weight_tx_status": "submitted:",
    }
    local_payload = {
        "weights": {"11": 0.75, "22": 0.25, "33": 0.0},
        "ema_scores": {"11": 0.91, "22": 0.44, "33": 0.0},
        "verified_regions": {"11": "APAC-ID", "22": "LATAM-BR"},
        "asn_tiers": {"11": "residential", "22": "datacenter"},
        "runtime_metadata": local_meta,
    }
    state_file.write_text(json.dumps(local_payload), encoding="utf-8")

    local_res = client.get("/v1/telemetry")
    assert local_res.status_code == 200
    local_tel = local_res.json()
    assert local_tel["execution_mode"] == "persisted_local_validator"
    assert local_tel["onchain_confirmed"] is False
    assert local_tel["chain_synced"] is False
    assert local_tel["is_simulated"] is False
    assert local_tel["billing_status"] == "demo_metering_not_billing"
    assert local_tel["validator_runtime"] == local_meta
    assert local_tel["weights"] == {"11": 0.75, "22": 0.25, "33": 0.0}
    assert local_tel["ema"] == {"11": 0.91, "22": 0.44, "33": 0.0}
    assert [m["uid"] for m in local_tel["miners"]] == [11, 22, 33]
    assert local_tel["miners"][0]["region"] == "APAC-ID"
    assert local_tel["miners"][0]["asn_tier"] == "residential"
    assert local_tel["miners"][0]["latency_ms"] is None
    assert local_tel["miners"][0]["correctness"] is None
    assert local_tel["miners"][0]["geo_score"] is None
    assert local_tel["miners"][1]["region"] == "LATAM-BR"
    assert local_tel["miners"][1]["asn_tier"] == "datacenter"
    unobserved_miner = local_tel["miners"][2]
    assert unobserved_miner["region"] == "unobserved"
    assert unobserved_miner["region_claim_status"] == "unobserved"
    assert unobserved_miner["asn_tier"] == "unobserved"
    assert unobserved_miner["tier_multiplier"] is None
    assert unobserved_miner["latency_ms"] is None
    assert unobserved_miner["correctness"] is None
    assert unobserved_miner["geo_score"] is None
    assert unobserved_miner["sybil_factor"] is None
    assert unobserved_miner["hard_gate_passed"] is None
    assert unobserved_miner["canary_passed"] is None
    assert unobserved_miner["ip_prefix_hash"] is None
    assert unobserved_miner["status_class"] == "unobserved"
    assert local_tel["tier_comparison"]["1.0x"]["total_weight"] == 0.75
    assert local_tel["tier_comparison"]["0.25x"]["total_weight"] == 0.25

    # Non-int block_number or bare "submitted" remains persisted_local_validator
    local_payload["runtime_metadata"] = {
        "netuid": 42,
        "network": "test",
        "block_number": "12345",
        "last_weight_tx_status": "submitted:0xabc123",
    }
    state_file.write_text(json.dumps(local_payload), encoding="utf-8")
    assert client.get("/v1/telemetry").json()["execution_mode"] == "persisted_local_validator"

    # Full on-chain metadata + submitted:<tx_hash> upgrades to onchain_verified
    # On-chain means the chain included the extrinsic. A bare "submitted:<hash>" string is not
    # evidence of inclusion, so the fixture carries the structured record the validator writes.
    onchain_meta = {
        "netuid": 42,
        "network": "test",
        "block_number": 987654,
        "last_weight_tx_status": "included",
        "last_weight_extrinsic_hash": "0xdeadbeef123456",
        "last_weight_block_hash": "0xfeedface654321",
        "last_weight_inclusion": {
            "status": "included",
            "submitted": True,
            "included": True,
            "finalized": False,
            "detail": "block hash present",
        },
    }
    onchain_payload = {
        "weights": {"11": 0.75, "22": 0.25},
        "ema_scores": {"11": 0.91, "22": 0.44},
        "verified_regions": {"11": "APAC-ID"},
        "region_claim_status": {"22": "unverified"},
        "asn_tiers": {"11": "residential", "22": "datacenter"},
        "miners_snapshot": {
            "11": {
                "region": "APAC-ID",
                "asn_tier": "residential",
                "latency_ms": 412.5,
                "correctness": 0.97,
                "geo_score": 1.0,
                "sybil_factor": 1.0,
                "hard_gate_passed": True,
                "canary_passed": True,
                "status_class": "ok",
            }
        },
        "runtime_metadata": onchain_meta,
    }
    state_file.write_text(json.dumps(onchain_payload), encoding="utf-8")
    chain_tel = client.get("/v1/telemetry").json()
    assert chain_tel["execution_mode"] == "onchain_verified"
    assert chain_tel["onchain_confirmed"] is True
    assert chain_tel["chain_synced"] is True
    assert chain_tel["is_simulated"] is False
    assert chain_tel["billing_status"] == "demo_metering_not_billing"
    assert chain_tel["miners"][0]["latency_ms"] == 412.5
    assert chain_tel["miners"][0]["correctness"] == 0.97
    assert chain_tel["miners"][0]["geo_score"] == 1.0
    assert chain_tel["miners"][1]["region"] == "unobserved"
    assert chain_tel["miners"][1]["region_claim_status"] == "unverified"
    assert chain_tel["miners"][1]["latency_ms"] is None
    assert chain_tel["miners"][1]["correctness"] is None
    assert chain_tel["miners"][1]["geo_score"] is None

    # Submitted-only metadata must NOT be reported as on-chain verified. This is the distinction
    # the audit required: submitted != included != finalized.
    submitted_only = dict(onchain_payload)
    submitted_only["runtime_metadata"] = {
        "netuid": 42,
        "network": "test",
        "block_number": 987654,
        "last_weight_tx_status": "submitted",
        "last_weight_extrinsic_hash": "0xdeadbeef123456",
        "last_weight_inclusion": {
            "status": "submitted",
            "submitted": True,
            "included": False,
            "finalized": False,
            "detail": "no block hash returned",
        },
    }
    state_file.write_text(json.dumps(submitted_only), encoding="utf-8")
    submitted_tel = client.get("/v1/telemetry").json()
    assert submitted_tel["execution_mode"] == "persisted_local_validator", (
        "a submitted-but-not-included weight tx must not be reported as on-chain verified")
    assert submitted_tel["onchain_confirmed"] is False


def test_require_api_key_fail_closed_and_rate_bucket_bound(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import time
    from collections import deque
    import api.server as server_mod

    assert server_mod.MAX_RATE_BUCKETS == 4096

    # VANTAGE_REQUIRE_API_KEY=1 without VANTAGE_API_KEYS must fail closed with 503
    monkeypatch.setenv("VANTAGE_REQUIRE_API_KEY", "1")
    monkeypatch.delenv("VANTAGE_API_KEYS", raising=False)
    client, _ = _make_client(tmp_path)

    no_cfg = client.post("/v1/scan", json={"url": "https://docs.example.org/"})
    assert no_cfg.status_code == 503
    with_hdr = client.post(
        "/v1/scan",
        json={"url": "https://docs.example.org/"},
        headers={"X-API-Key": "any_key"},
    )
    assert with_hdr.status_code == 503

    # VANTAGE_REQUIRE_API_KEY=true with allowlist rejects missing/wrong with 401
    monkeypatch.setenv("VANTAGE_REQUIRE_API_KEY", "true")
    monkeypatch.setenv("VANTAGE_API_KEYS", "strict_key_alpha")
    assert client.post("/v1/scan", json={"url": "https://docs.example.org/"}).status_code == 401
    assert (
        client.post(
            "/v1/scan",
            json={"url": "https://docs.example.org/"},
            headers={"X-API-Key": "wrong_key"},
        ).status_code
        == 401
    )
    ok_strict = client.post(
        "/v1/scan",
        json={"url": "https://docs.example.org/"},
        headers={"X-API-Key": "strict_key_alpha"},
    )
    assert ok_strict.status_code == 200
    assert ok_strict.json()["metering"]["auth_mode"] == "allowlist_api_key"
    assert ok_strict.json()["metering"]["billing_status"] == "demo_metering_not_billing"

    # Rate-limit bucket bound: expired buckets pruned first and active buckets capped at MAX_RATE_BUCKETS
    monkeypatch.delenv("VANTAGE_REQUIRE_API_KEY", raising=False)
    monkeypatch.delenv("VANTAGE_API_KEYS", raising=False)
    monkeypatch.setenv("VANTAGE_RATE_LIMIT_PER_MIN", "5")
    monkeypatch.setattr(server_mod, "MAX_RATE_BUCKETS", 4)
    bounded_client, _ = _make_client(tmp_path / "bounded")

    stale_ts = time.monotonic() - 120.0
    for i in range(4):
        bounded_client.app.state.rate_buckets[f"stale_{i}"] = deque([stale_ts])

    fresh = bounded_client.post(
        "/v1/scan",
        json={"url": "https://docs.example.org/"},
        headers={"X-API-Key": "fresh_key"},
    )
    assert fresh.status_code == 200
    assert len(bounded_client.app.state.rate_buckets) == 1

    for i in range(10):
        res = bounded_client.post(
            "/v1/scan",
            json={"url": "https://docs.example.org/"},
            headers={"X-API-Key": f"flood_key_{i}"},
        )
        assert res.status_code == 200
        assert len(bounded_client.app.state.rate_buckets) <= 4


def test_disable_synthetic_fallback_and_verdict_disclaimers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import types
    import api.server as server_mod

    client, _ = _make_client(tmp_path)

    # Simulated scan carries explicit SYNTHETIC_DEMO_VERDICT_NOT_SECURITY_AUDIT disclaimer
    sim_body = client.post(
        "/v1/scan",
        json={"url": "https://claim-airdrop.example/", "target_region": "APAC-ID"},
    ).json()
    assert sim_body["is_simulated"] is True
    assert sim_body["verdict_disclaimer"] == "SYNTHETIC_DEMO_VERDICT_NOT_SECURITY_AUDIT"

    # Strict mode rejects live_probe=False with 400 and fails closed with 503 on unavailable prober or fetch error
    for flag_val in ("1", "TRUE"):
        monkeypatch.setenv("VANTAGE_DISABLE_SYNTHETIC_FALLBACK", flag_val)
        no_sim_res = client.post(
            "/v1/scan",
            json={"url": "https://claim-airdrop.example/", "target_region": "APAC-ID", "live_probe": False},
        )
        assert no_sim_res.status_code == 400
        assert "Synthetic simulation disabled" in no_sim_res.json()["detail"]

    monkeypatch.setenv("VANTAGE_DISABLE_SYNTHETIC_FALLBACK", "1")
    monkeypatch.setattr(server_mod, "_import_optional", lambda names: None)
    unavailable_live = client.post(
        "/v1/scan",
        json={"url": "https://docs.example.org/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert unavailable_live.status_code == 503

    async def _failing_fetch(*args, **kwargs):
        raise RuntimeError("upstream_unreachable")

    fake_prober = types.SimpleNamespace(
        safe_fetch=_failing_fetch,
        SSRFBlockedError=ValueError,
        TooManyRedirectsError=ValueError,
    )
    monkeypatch.setattr(server_mod, "_import_optional", lambda names: fake_prober if "http_prober" in names[0] else None)

    fail_live = client.post(
        "/v1/scan",
        json={"url": "https://docs.example.org/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert fail_live.status_code == 503

    async def _witness_fetch(*args, **kwargs):
        return types.SimpleNamespace(
            status_code=200,
            text="<html><head><title>Safe Docs</title></head><body><p>Hello</p></body></html>",
            probe_timestamp_utc="2026-12-03T06:00:00+00:00",
            resolved_target_ip="93.184.216.34",
            dns_answers=("93.184.216.34",),
            tls_cert_sha256="abc123cert",
        )

    fake_prober.safe_fetch = _witness_fetch
    live_ok = client.post(
        "/v1/scan",
        json={"url": "https://docs.example.org/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert live_ok.status_code == 200
    live_body = live_ok.json()
    assert live_body["is_simulated"] is False
    assert live_body["verdict_disclaimer"] == "HEURISTIC_SINGLE_HOST_SIGNAL_NOT_CONSENSUS"
    for side in ("baseline_us_dc", "regional_vantage"):
        assert live_body["diff"][side]["probe_timestamp_utc"] == "2026-12-03T06:00:00+00:00"
        assert live_body["diff"][side]["resolved_target_ip"] == "93.184.216.34"
        assert live_body["diff"][side]["dns_answers"] == ["93.184.216.34"]
        assert live_body["diff"][side]["tls_cert_sha256"] == "abc123cert"

    # Also verify witness propagation and disclaimer with real drainer_parser enabled and on cached hit
    monkeypatch.undo()
    monkeypatch.setenv("VANTAGE_DISABLE_SYNTHETIC_FALLBACK", "1")
    monkeypatch.setattr("subnet.prober.http_prober.safe_fetch", _witness_fetch)
    live_parsed = client.post(
        "/v1/scan",
        json={"url": "https://docs.example.org/parsed", "target_region": "APAC-ID", "live_probe": True},
    )
    assert live_parsed.status_code == 200
    parsed_body = live_parsed.json()
    assert parsed_body["is_simulated"] is False
    assert parsed_body["probe_source"] == "http_prober+drainer_parser"
    assert parsed_body["verdict_disclaimer"] == "HEURISTIC_SINGLE_HOST_SIGNAL_NOT_CONSENSUS"
    for side in ("baseline_us_dc", "regional_vantage"):
        assert parsed_body["diff"][side]["probe_timestamp_utc"] == "2026-12-03T06:00:00+00:00"
        assert parsed_body["diff"][side]["resolved_target_ip"] == "93.184.216.34"
        assert parsed_body["diff"][side]["dns_answers"] == ["93.184.216.34"]
        assert parsed_body["diff"][side]["tls_cert_sha256"] == "abc123cert"

    cached_parsed = client.post(
        "/v1/scan",
        json={"url": "https://docs.example.org/parsed", "target_region": "APAC-ID", "live_probe": True},
    )
    assert cached_parsed.status_code == 200
    assert cached_parsed.json()["cached"] is True
    assert cached_parsed.json()["verdict_disclaimer"] == "HEURISTIC_SINGLE_HOST_SIGNAL_NOT_CONSENSUS"


def test_telemetry_distinguishes_submitted_only_weights_from_onchain(monkeypatch, tmp_path: Path) -> None:
    state_file = tmp_path / "val_submitted_state.json"
    state_file.write_text(
        json.dumps(
            {
                "weights": {"1": 1.0},
                "ema_scores": {"1": 0.9},
                "verified_regions": {"1": "APAC-ID"},
                "region_claim_status": {"1": "canary_beacon_passed"},
                "miners_snapshot": {
                    "1": {"uid": 1, "region": "APAC-ID", "asn_tier": "residential", "tier_multiplier": 1.0}
                },
                "runtime_metadata": {
                    "network": "local",
                    "netuid": 2,
                    "block_number": 42,
                    "last_weight_tx_status": "submitted",
                    "last_weight_inclusion": {"submitted": True, "included": False, "finalized": False},
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("VANTAGE_VALIDATOR_STATE_PATH", str(state_file))
    client = TestClient(create_app(db_path=tmp_path / "sub_api.db"))
    tel = client.get("/v1/telemetry").json()
    assert tel["execution_mode"] == "persisted_local_validator"
    assert tel["chain_synced"] is False
    assert tel["onchain_confirmed"] is False
    assert tel["chain_verification_status"] == "unverified_local_metadata"
    assert tel["netuid"] == 2
    assert tel["block_number"] == 42


def test_fail_closed_synthetic_disabled_on_telemetry_and_feed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("VANTAGE_VALIDATOR_STATE_PATH", raising=False)
    client, _ = _make_client(tmp_path)

    for flag_val in ("1", "true", "yes"):
        monkeypatch.setenv("VANTAGE_DISABLE_SYNTHETIC_FALLBACK", flag_val)
        tel_res = client.get("/v1/telemetry")
        assert tel_res.status_code == 503
        assert "Synthetic cohort fallback disabled" in tel_res.json()["detail"]

        feed_sim_res = client.get("/v1/feed?include_simulated=true")
        assert feed_sim_res.status_code == 400
        assert "Simulated feed items disabled" in feed_sim_res.json()["detail"]

        # Live-only feed still works with empty items and is_simulated=False
        feed_live_res = client.get("/v1/feed")
        assert feed_live_res.status_code == 200
        assert feed_live_res.json()["is_simulated"] is False


def test_telemetry_forwards_network_witness_and_top_level_netuid_block(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("VANTAGE_VALIDATOR_STATE_PATH", raising=False)
    client, _ = _make_client(tmp_path)

    # Synthetic cohort has None netuid/block_number (never hardcoded 42) and None network_witness
    syn_tel = client.get("/v1/telemetry").json()
    assert syn_tel["netuid"] is None
    assert syn_tel["block_number"] is None
    assert all(m["network_witness"] is None for m in syn_tel["miners"])

    state_file = tmp_path / "witness_state.json"
    witness_in = {
        "egress_verified_signed": True,
        "egress_binding_basis": "signed_egress_attestation",
        "axon_matches_egress": True,
        "axon_observed_ip": "198.51.100.12",
        "external_witness_egress_ip": "198.51.100.12",
        "probe_timestamp_utc": "2026-12-04T12:00:00+00:00",
        "resolved_target_ip": "93.184.216.34",
        "dns_answers": ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"],
        "tls_cert_sha256": "deadbeefcafe0123",
        "sandbox_mode": "playwright_readonly",
    }
    state_file.write_text(
        json.dumps(
            {
                "weights": {"7": 1.0},
                "ema_scores": {"7": 0.92},
                "verified_regions": {"7": "APAC-ID"},
                "miners_snapshot": {
                    "7": {
                        "uid": 7,
                        "region": "APAC-ID",
                        "asn_tier": "residential",
                        "network_witness": witness_in,
                    }
                },
                "runtime_metadata": {
                    "network": "test",
                    "netuid": 19,
                    "block_number": 55123,
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("VANTAGE_VALIDATOR_STATE_PATH", str(state_file))
    tel = client.get("/v1/telemetry").json()
    assert tel["netuid"] == 19
    assert tel["block_number"] == 55123
    # The address a miner browses from can be a home, so the public route leaves it out.
    witness_in.pop("external_witness_egress_ip")
    assert tel["miners"][0]["network_witness"] == witness_in


def test_health_derives_netuid_from_validator_or_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("VANTAGE_VALIDATOR_STATE_PATH", raising=False)
    monkeypatch.delenv("VANTAGE_NETUID", raising=False)
    client, _ = _make_client(tmp_path)

    assert client.get("/health").json()["netuid"] is None

    monkeypatch.setenv("VANTAGE_NETUID", "14")
    assert client.get("/health").json()["netuid"] == 14

    state_file = tmp_path / "health_state.json"
    state_file.write_text(
        json.dumps(
            {
                "weights": {"1": 1.0},
                "ema_scores": {"1": 0.8},
                "runtime_metadata": {"netuid": 27, "network": "finney"},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("VANTAGE_VALIDATOR_STATE_PATH", str(state_file))
    assert client.get("/health").json()["netuid"] == 27


def test_open_demo_rotating_keys_rate_limited_and_single_metering_bucket(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("VANTAGE_API_KEYS", raising=False)
    monkeypatch.setenv("VANTAGE_RATE_LIMIT_PER_MIN", "2")
    client, db_path = _make_client(tmp_path)

    # Default host limit is 3x per-key limit (= 6). Rotating random keys must hit 429 on 7th.
    for i in range(6):
        res = client.post(
            "/v1/scan",
            json={"url": "https://docs.example.org/"},
            headers={"X-API-Key": f"rotating_key_{i}"},
        )
        assert res.status_code == 200
        assert res.json()["metering"]["credits_used"] == i + 1

    blocked = client.post(
        "/v1/scan",
        json={"url": "https://docs.example.org/"},
        headers={"X-API-Key": "rotating_key_6"},
    )
    assert blocked.status_code == 429

    # Confirm rotating keys did not flood api_metering rows
    conn = sqlite3.connect(str(db_path))
    try:
        row_count = conn.execute("SELECT COUNT(*) FROM api_metering").fetchone()[0]
        assert row_count == 1
    finally:
        conn.close()


def test_credit_not_charged_on_ssrf_or_probe_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import types
    import api.server as server_mod

    client, db_path = _make_client(tmp_path)

    ssrf_res = client.post(
        "/v1/scan",
        json={"url": "http://127.0.0.1:9999/admin", "target_region": "APAC-ID", "live_probe": True},
    )
    assert ssrf_res.status_code == 422

    monkeypatch.setenv("VANTAGE_DISABLE_SYNTHETIC_FALLBACK", "1")
    async def _fail_fetch(*args, **kwargs):
        raise RuntimeError("boom")

    fake_prober = types.SimpleNamespace(
        safe_fetch=_fail_fetch,
        SSRFBlockedError=ValueError,
        TooManyRedirectsError=ValueError,
    )
    monkeypatch.setattr(server_mod, "_import_optional", lambda names: fake_prober if "http_prober" in names[0] else None)
    err_res = client.post(
        "/v1/scan",
        json={"url": "https://docs.example.org/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert err_res.status_code == 503

    conn = sqlite3.connect(str(db_path))
    try:
        total = conn.execute("SELECT COALESCE(SUM(credits_used), 0) FROM api_metering").fetchone()[0]
        assert total == 0
    finally:
        conn.close()


def test_cors_origins_env_cache_ttl_accept_language_and_ipv6_sanitization(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from datetime import datetime, timedelta, timezone
    from api.server import sanitize_target_url

    # IPv6 literal bracketing
    sanitized, domain, stripped = sanitize_target_url("http://[2001:db8::1]:8080/claim?token=secret&ok=1")
    assert sanitized == "http://[2001:db8::1]:8080/claim?ok=1"
    assert domain == "2001:db8::1"
    assert stripped == ["token"]

    # Configurable CORS allowlist
    monkeypatch.setenv("VANTAGE_CORS_ORIGINS", "https://app.vantage.example,http://localhost:3000")
    client, db_path = _make_client(tmp_path)
    ok_cors = client.get("/health", headers={"Origin": "https://app.vantage.example"})
    assert ok_cors.headers.get("access-control-allow-origin") == "https://app.vantage.example"
    blocked_cors = client.get("/health", headers={"Origin": "https://evil.example"})
    assert blocked_cors.headers.get("access-control-allow-origin") is None

    # Accept-Language per target_region and 600s cache TTL
    seen_headers: list[dict] = []

    async def _capturing_fetch(url: str, headers=None, allow_loopback_ports=(), **kwargs):
        seen_headers.append(dict(headers or {}))
        return SimpleNamespace(
            text="<html><head><title>Safe</title></head><body><p>OK</p></body></html>",
            status_code=200,
        )

    monkeypatch.setattr("subnet.prober.http_prober.safe_fetch", _capturing_fetch)
    res_br = client.post(
        "/v1/scan",
        json={"url": "https://docs.example.org/lang", "target_region": "LATAM-BR", "live_probe": True},
    )
    assert res_br.status_code == 200
    assert res_br.json()["cached"] is False
    assert seen_headers[-1]["Accept-Language"] == "pt-BR,pt;q=0.9"

    # Immediate repeat hits cache
    res_br_cached = client.post(
        "/v1/scan",
        json={"url": "https://docs.example.org/lang", "target_region": "LATAM-BR", "live_probe": True},
    )
    assert res_br_cached.status_code == 200
    assert res_br_cached.json()["cached"] is True

    # Age last_seen_at past 600s TTL -> must re-probe
    stale_iso = (datetime.now(timezone.utc) - timedelta(seconds=650)).isoformat()
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("UPDATE scans SET last_seen_at = ?", (stale_iso,))
        conn.commit()
    finally:
        conn.close()

    res_br_expired = client.post(
        "/v1/scan",
        json={"url": "https://docs.example.org/lang", "target_region": "LATAM-BR", "live_probe": True},
    )
    assert res_br_expired.status_code == 200
    assert res_br_expired.json()["cached"] is False

    # EU-DE Accept-Language check
    res_de = client.post(
        "/v1/scan",
        json={"url": "https://docs.example.org/de", "target_region": "EU-DE", "live_probe": True},
    )
    assert res_de.status_code == 200
    assert seen_headers[-1]["Accept-Language"] == "de-DE,de;q=0.9"


def test_stage1_credit_toctou_reverse_proxy_rpc_sendcalls_and_sensitive_params(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    import hashlib
    from api.server import sanitize_target_url

    # Expanded sensitive query parameter stripping
    san, _, stripped = sanitize_target_url(
        "https://app.example.org./cb?api_key=1&apikey=2&code=3&id_token=4&refresh_token=5&secret=6&jwt=7&signature=8&keep=yes"
    )
    assert san == "https://app.example.org/cb?keep=yes"
    assert set(stripped) == {
        "api_key",
        "apikey",
        "code",
        "id_token",
        "refresh_token",
        "secret",
        "jwt",
        "signature",
    }

    # Atomic credit reservation under concurrent burst (only 1 of 6 passes with 1 credit)
    monkeypatch.setenv("VANTAGE_API_KEYS", "burst-key-1")
    client, db_path = _make_client(tmp_path)
    assert client.get("/v1/feed").status_code == 200
    key_hash = hashlib.sha256(b"burst-key-1").hexdigest()
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "INSERT INTO api_metering (api_key_hash, key_label, credits_limit, credits_used, last_used_at) VALUES (?, 'burs...ey-1', 1, 0, '2026-01-01T00:00:00Z')",
            (key_hash,),
        )
        conn.commit()
    finally:
        conn.close()

    def _fire_scan(idx: int) -> int:
        return client.post(
            "/v1/scan",
            headers={"X-API-Key": "burst-key-1"},
            json={"url": f"https://burst-{idx}.example.org/p", "target_region": "APAC-ID"},
        ).status_code

    with ThreadPoolExecutor(max_workers=6) as pool:
        statuses = list(pool.map(_fire_scan, range(6)))
    assert statuses.count(200) == 1
    assert statuses.count(429) == 5

    # wallet_sendCalls + 0xb3a34c4c (fulfillOrder) blocked on /v1/rpc + non-ASCII safety
    rpc_sc = client.post(
        "/v1/rpc",
        json={
            "method": "wallet_sendCalls",
            "params": [{"calls": [{"to": "0x1111111111111111111111111111111111111111", "data": "0xb3a34c4c0000"}]}],
        },
    )
    assert rpc_sc.status_code == 200
    assert rpc_sc.json()["blocked"] is True
    assert "0xb3a34c4c" in str(rpc_sc.json()["reasons"])

    rpc_utf8 = client.post(
        "/v1/rpc",
        json={"method": "eth_sendTransaction", "params": [{"to": "0x1111", "data": "0x\u20ac\u20ac\u20ac"}]},
    )
    assert rpc_utf8.status_code == 200

    # VANTAGE_TRUST_REVERSE_PROXY honors X-Real-IP for rate buckets
    monkeypatch.delenv("VANTAGE_API_KEYS", raising=False)
    monkeypatch.setenv("VANTAGE_TRUST_REVERSE_PROXY", "1")
    monkeypatch.setenv("VANTAGE_RATE_LIMIT_PER_MIN", "2")
    (tmp_path / "proxy").mkdir(exist_ok=True)
    p_client, _ = _make_client(tmp_path / "proxy")
    assert (
        p_client.post(
            "/v1/scan",
            headers={"X-Real-IP": "198.51.100.20"},
            json={"url": "https://a.example.org/", "target_region": "APAC-ID"},
        ).status_code
        == 200
    )
    assert (
        p_client.post(
            "/v1/scan",
            headers={"X-Real-IP": "198.51.100.20"},
            json={"url": "https://a.example.org/", "target_region": "APAC-ID"},
        ).status_code
        == 200
    )
    assert (
        p_client.post(
            "/v1/scan",
            headers={"X-Real-IP": "198.51.100.20"},
            json={"url": "https://a.example.org/", "target_region": "APAC-ID"},
        ).status_code
        == 429
    )
    assert (
        p_client.post(
            "/v1/scan",
            headers={"X-Real-IP": "198.51.100.21"},
            json={"url": "https://b.example.org/", "target_region": "APAC-ID"},
        ).status_code
        == 200
    )


def test_self_service_demo_key_issuance_and_strict_auth(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import hashlib
    import re
    import sqlite3

    monkeypatch.delenv("VANTAGE_API_KEYS", raising=False)
    monkeypatch.delenv("VANTAGE_ADMIN_API_KEY", raising=False)
    monkeypatch.setenv("VANTAGE_REQUIRE_API_KEY", "1")
    monkeypatch.setenv("VANTAGE_KEY_ISSUE_RATE_LIMIT_PER_MIN", "3")
    client, db_path = _make_client(tmp_path / "keys")

    # 1. Fail closed with 503 on /v1/scan and 403 on POST /v1/keys when no admin/allowlist keys exist
    assert client.post("/v1/scan", json={"url": "https://docs.example.org/"}).status_code == 503
    assert client.post("/v1/keys", json={"label": "Unauth"}).status_code == 403

    # 2. Configure admin key: unauth/invalid calls fail with 401; valid admin key issues a demo key
    monkeypatch.setenv("VANTAGE_ADMIN_API_KEY", "vtk_admin_test_secret_0001")
    assert client.post("/v1/keys", json={"label": "Unauth"}).status_code == 401
    assert (
        client.post(
            "/v1/keys",
            json={"label": "BadAdmin"},
            headers={"X-API-Key": "wrong-admin-key"},
        ).status_code
        == 401
    )
    issue_res = client.post(
        "/v1/keys",
        json={"label": "  Uniswap\nRouter  v4  "},
        headers={"X-API-Key": "vtk_admin_test_secret_0001"},
    )
    assert issue_res.status_code == 200
    issued = issue_res.json()
    raw_key = issued["api_key"]
    assert re.match(r"^vtk_demo_[0-9a-f]{24}$", raw_key)
    assert issued["key_label"] == "Uniswap Router v4"
    assert issued["credits"] == 1000
    assert issued["credits_remaining"] == 1000
    assert issued["auth_mode"] == "issued_demo_key"
    assert issued["billing_note"] == "demo_metering_not_billing"

    # 3. Raw key must never be stored in SQLite; only its SHA-256 hash
    expected_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    conn = sqlite3.connect(str(db_path))
    row = conn.execute(
        "SELECT api_key_hash, key_label, credits_limit, credits_used, is_issued FROM api_metering WHERE api_key_hash = ?",
        (expected_hash,),
    ).fetchone()
    all_rows = conn.execute("SELECT api_key_hash, key_label FROM api_metering").fetchall()
    conn.close()
    assert row is not None
    assert row == (expected_hash, "Uniswap Router v4", 1000, 0, 1)
    assert all(raw_key not in str(r) for r in all_rows)

    # 4. With an issued key in SQLite and VANTAGE_REQUIRE_API_KEY=1:
    # unknown/missing keys fail closed with 401; issued key authenticates on /v1/scan & /v1/keys/me
    assert client.post("/v1/scan", json={"url": "https://docs.example.org/"}).status_code == 401
    assert (
        client.post(
            "/v1/scan",
            json={"url": "https://docs.example.org/"},
            headers={"X-API-Key": "vtk_demo_invalid_000000000000"},
        ).status_code
        == 401
    )
    assert client.get("/v1/keys/me", headers={"X-API-Key": "vtk_demo_invalid"}).status_code == 401

    scan_res = client.post(
        "/v1/scan",
        json={"url": "https://docs.example.org/", "target_region": "APAC-ID"},
        headers={"X-API-Key": raw_key},
    )
    assert scan_res.status_code == 200
    metering = scan_res.json()["metering"]
    assert metering["auth_mode"] == "issued_demo_key"
    assert metering["key_label"] == "Uniswap Router v4"
    assert metering["credits_used"] == 1
    assert metering["credits_remaining"] == 999

    me_res = client.get("/v1/keys/me", headers={"X-API-Key": raw_key})
    assert me_res.status_code == 200
    me_body = me_res.json()
    assert me_body["authenticated"] is True
    assert me_body["auth_mode"] == "issued_demo_key"
    assert me_body["credits_used"] == 1
    assert me_body["credits_remaining"] == 999

    # 5. Abuse guard rate-limits POST /v1/keys creation after limit=3
    admin_hdrs = {"X-API-Key": "vtk_admin_test_secret_0001"}
    assert client.post("/v1/keys", json={}, headers=admin_hdrs).status_code == 200
    assert client.post("/v1/keys", json={}, headers=admin_hdrs).status_code == 200
    assert client.post("/v1/keys", json={}, headers=admin_hdrs).status_code == 429

