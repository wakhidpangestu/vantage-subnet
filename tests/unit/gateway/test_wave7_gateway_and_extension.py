"""Wave 7 tests: consensus bridge, WAF/live-probe fixes, pre-click & RPC guard, simulator, registry bridge, and MV3 extension."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
from types import SimpleNamespace

from fastapi.testclient import TestClient
import httpx
import pytest

from api.registry_bridge import (
    abi_encode_bytes32_bytes32_string,
    build_registry_commitment,
    compute_domain_hash,
    compute_report_id,
    decode_is_domain_flagged_result,
    encode_is_domain_flagged_call,
    function_selector,
    keccak256,
    keccak256_hex,
    query_onchain_registry,
)
from api.server import create_app, sanitize_target_url
from subnet.auth import CallerPolicy
from subnet.miner import BaseMiner, create_miner_app

ROOT = Path(__file__).resolve().parents[3]


def _make_client(tmp_path: Path, name: str = "wave7.db") -> tuple[TestClient, Path]:
    db_path = tmp_path / name
    app = create_app(db_path=db_path)
    return TestClient(app), db_path


def _install_miner_router(monkeypatch: pytest.MonkeyPatch, routes: dict[str, TestClient]) -> None:
    """Route query_http_miners calls directly to in-process FastAPI miner apps."""
    import api.server as server_mod
    from subnet.validator import query_http_miners as real_query

    def _routed_query(synapse, endpoints, **kwargs):
        class _MultiTransport(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                netloc = request.url.netloc.decode("ascii") if isinstance(request.url.netloc, bytes) else str(request.url.netloc)
                base = f"{request.url.scheme}://{netloc}"
                tc = routes.get(base)
                if tc is None:
                    raise httpx.ConnectError("unknown test miner endpoint", request=request)
                resp = tc.request(
                    request.method,
                    request.url.path,
                    headers=dict(request.headers),
                    content=request.read(),
                )
                return httpx.Response(resp.status_code, headers=dict(resp.headers), content=resp.content)

        with httpx.Client(transport=_MultiTransport(), timeout=10.0) as http_client:
            return real_query(synapse, endpoints, client=http_client, **kwargs)

    monkeypatch.setattr(server_mod, "query_http_miners", _routed_query)


def _cloaked_worker(html: str, status_code: int = 200):
    def _worker(_synapse):
        from subnet.detector.drainer_parser import analyze_html

        analysis = analyze_html(html)
        return {
            "dom_hash": analysis.dom_hash,
            "status_class": "cloaked_malicious" if analysis.is_malicious else "clean",
            "drainer_signals": analysis.signals,
            "cloaking_delta": 0.9 if analysis.is_malicious else 0.0,
            "status_code": status_code,
            "evidence_html": html,
            "probe_timestamp_utc": "2026-12-05T00:00:00Z",
            "resolved_target_ip": "93.184.216.34",
            "dns_answers": ["93.184.216.34"],
        }

    return _worker


def test_validator_consensus_bridge_real_miners_and_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clean_html = "<html><head><title>Portal</title></head><body><h1>Docs</h1><p>Safe portal.</p></body></html>"
    cloaked_html = (
        "<html><head><title>Airdrop</title></head><body>"
        "<script>const p='Permit2'; window.ethereum.request({method:'eth_sendTransaction'});</script>"
        "</body></html>"
    )

    async def _us_dc_fetch(url: str, headers=None, allow_loopback_ports=(), **kwargs):
        return SimpleNamespace(
            text=clean_html,
            status_code=200,
            latency_ms=41.25,
            probe_timestamp_utc="2026-12-05T00:00:00Z",
            resolved_target_ip="93.184.216.34",
            dns_answers=("93.184.216.34",),
            tls_cert_sha256="certdeadbeef",
        )

    monkeypatch.setattr("subnet.prober.http_prober.safe_fetch", _us_dc_fetch)

    secret = "wave7-hmac-secret"
    miner1 = BaseMiner(uid=1, region="APAC-ID", asn_tier="residential", ip_prefix_hash="pref_id_a", hmac_secret=secret)
    miner2 = BaseMiner(uid=2, region="APAC-ID", asn_tier="residential", ip_prefix_hash="pref_id_b", hmac_secret=secret)
    mc1 = TestClient(create_miner_app(miner1, worker_fn=_cloaked_worker(cloaked_html), caller_policy=CallerPolicy(allow_open=True)))
    mc2 = TestClient(create_miner_app(miner2, worker_fn=_cloaked_worker(cloaked_html), caller_policy=CallerPolicy(allow_open=True)))
    _install_miner_router(monkeypatch, {"http://198.51.100.10:8091": mc1, "http://203.0.113.20:8092": mc2})

    from subnet.validator import compute_ip_prefix_hash

    state_file = tmp_path / "val_state.json"
    state_file.write_text(
        json.dumps(
            {
                "weights": {"1": 0.5, "2": 0.5},
                "ema_scores": {"1": 0.8, "2": 0.8},
                "verified_regions": {"1": "APAC-ID", "2": "APAC-ID"},
                "region_claim_status": {"1": "canary_beacon_passed", "2": "canary_beacon_passed"},
                "observed_prefixes": {
                    "1": compute_ip_prefix_hash("1.1.1.10"),
                    "2": compute_ip_prefix_hash("8.8.8.20"),
                },
                "miners_snapshot": {
                    "1": {"uid": 1, "network_witness": {"axon_observed_ip": "1.1.1.10"}},
                    "2": {"uid": 2, "network_witness": {"axon_observed_ip": "8.8.8.20"}},
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("VANTAGE_MINER_ENDPOINTS", "1@http://198.51.100.10:8091,2@http://203.0.113.20:8092")
    monkeypatch.setenv("VANTAGE_HMAC_SECRET", secret)
    monkeypatch.setenv("VANTAGE_VALIDATOR_STATE_PATH", str(state_file))

    client, db_path = _make_client(tmp_path)
    res = client.post(
        "/v1/scan",
        json={"url": "https://airdrop-consensus.example/claim", "target_region": "APAC-ID", "live_probe": True},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["execution_mode"] == "validator_consensus"
    assert body["is_simulated"] is False
    assert body["is_cloaked"] is True
    assert body["status_class"] == "cloaked_malicious"
    assert body["consensus_slash24_count"] == 2
    assert body["miner_observations_count"] == 2
    assert isinstance(body["challenge_nonce"], str) and len(body["challenge_nonce"]) == 32  # 128-bit per-miner nonce
    assert body["multi_region_independent"] is True
    assert body["geo_verified"] is False
    assert body["diff"]["baseline_us_dc"]["latency_ms"] == 41.25
    assert body["registry_commitment"]["cloaking_delta_bps"] > 0
    assert "_consensus" not in body["diff"]["regional_vantage"]

    assert state_file.exists()
    persisted = json.loads(state_file.read_text(encoding="utf-8"))
    assert persisted["runtime_metadata"]["epoch_count"] >= 1
    assert set(persisted["weights"].keys()) == {"1", "2"}

    # Cache hit preserves validator_consensus metadata
    cached = client.post(
        "/v1/scan",
        json={"url": "https://airdrop-consensus.example/claim", "target_region": "APAC-ID", "live_probe": True},
    )
    assert cached.status_code == 200
    cbody = cached.json()
    assert cbody["cached"] is True
    assert cbody["execution_mode"] == "validator_consensus"
    assert cbody["consensus_slash24_count"] == 2
    assert cbody["challenge_nonce"] == body["challenge_nonce"]
    assert cbody["multi_region_independent"] is True

    # Feed shows validator_consensus provenance
    feed = client.get("/v1/feed").json()
    assert feed["count"] == 1
    assert feed["feed_provenance"] == "validator_consensus"

    conn = sqlite3.connect(str(db_path))
    try:
        row = conn.execute("SELECT is_simulated, execution_mode FROM scans LIMIT 1").fetchone()
        assert row == (0, "validator_consensus")
    finally:
        conn.close()


def test_validator_consensus_loopback_axons_and_egress_verified_truthfulness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clean_html = "<html><head><title>Safe</title></head><body><p>Clean</p></body></html>"

    async def _us_dc_fetch(url: str, headers=None, allow_loopback_ports=(), **kwargs):
        return SimpleNamespace(text=clean_html, status_code=200, latency_ms=12.0)

    monkeypatch.setattr("subnet.prober.http_prober.safe_fetch", _us_dc_fetch)

    from subnet.ed25519_pure import Ed25519Keypair

    kp1 = Ed25519Keypair.generate()
    kp2 = Ed25519Keypair.generate()
    miner1 = BaseMiner(uid=10, region="APAC-ID", asn_tier="residential", ip_prefix_hash="pref_loop_1", keypair=kp1)
    miner2 = BaseMiner(uid=11, region="APAC-ID", asn_tier="residential", ip_prefix_hash="pref_loop_2", keypair=kp2)
    mc1 = TestClient(create_miner_app(miner1, worker_fn=_cloaked_worker(clean_html), caller_policy=CallerPolicy(allow_open=True)))
    mc2 = TestClient(create_miner_app(miner2, worker_fn=_cloaked_worker(clean_html), caller_policy=CallerPolicy(allow_open=True)))
    _install_miner_router(monkeypatch, {"http://127.0.0.1:8091": mc1, "http://127.0.0.1:8092": mc2})

    state_file = tmp_path / "egress_state.json"
    state_file.write_text(
        json.dumps(
            {
                "weights": {"10": 0.5, "11": 0.5},
                "ema_scores": {"10": 0.8, "11": 0.8},
                "verified_regions": {"10": "APAC-ID", "11": "APAC-ID"},
                "region_claim_status": {"10": "egress_verified", "11": "canary_beacon_passed"},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.delenv("VANTAGE_HMAC_SECRET", raising=False)
    monkeypatch.setenv(
        "VANTAGE_MINER_ENDPOINTS",
        f"10|{kp1.hotkey}@http://127.0.0.1:8091,11|{kp2.hotkey}@http://127.0.0.1:8092",
    )
    monkeypatch.setenv("VANTAGE_VALIDATOR_STATE_PATH", str(state_file))

    client, _ = _make_client(tmp_path)
    res = client.post(
        "/v1/scan",
        json={"url": "https://docs.example.org/clean", "target_region": "APAC-ID", "live_probe": True},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["execution_mode"] == "validator_consensus"
    assert body["consensus_slash24_count"] == 0
    assert body["multi_region_independent"] is False  # loopback endpoints cannot claim multi-region independence
    assert body["geo_verified"] is True  # UID 10 has egress_verified in state


def test_validator_consensus_forged_signature_falls_back_to_single_host_canary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clean_html = "<html><head><title>Safe</title></head><body><p>OK</p></body></html>"

    async def _safe_fetch(url: str, headers=None, allow_loopback_ports=(), **kwargs):
        return SimpleNamespace(text=clean_html, status_code=200)

    monkeypatch.setattr("subnet.prober.http_prober.safe_fetch", _safe_fetch)

    bad_miner = BaseMiner(uid=9, region="APAC-ID", hmac_secret="wrong-secret")
    mc = TestClient(create_miner_app(bad_miner, worker_fn=_cloaked_worker(clean_html), caller_policy=CallerPolicy(allow_open=True)))
    _install_miner_router(monkeypatch, {"http://198.51.100.99:8091": mc})

    monkeypatch.setenv("VANTAGE_MINER_ENDPOINTS", "9@http://198.51.100.99:8091")
    monkeypatch.setenv("VANTAGE_HMAC_SECRET", "expected-secret")

    client, _ = _make_client(tmp_path)
    res = client.post(
        "/v1/scan",
        json={"url": "https://docs.example.org/fallback", "target_region": "APAC-ID", "live_probe": True},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["execution_mode"] == "single_host_canary"
    assert body["consensus_slash24_count"] == 0


@pytest.mark.parametrize("waf_code", [403, 429, 503])
def test_waf_blocked_responses_not_classified_as_cloaked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, waf_code: int
) -> None:
    clean_html = "<html><head><title>App</title></head><body><p>Welcome</p></body></html>"
    waf_html = "<html><head><title>Just a moment...</title></head><body><p>Cloudflare rate limit</p></body></html>"

    async def _waf_fetch(url: str, headers=None, allow_loopback_ports=(), **kwargs):
        hdrs = headers or {}
        if hdrs.get("X-Vantage-Region") == "US-DC" or str(hdrs.get("Accept-Language", "")).startswith("en-US"):
            return SimpleNamespace(text=clean_html, status_code=200)
        return SimpleNamespace(text=waf_html, status_code=waf_code)

    monkeypatch.setattr("subnet.prober.http_prober.safe_fetch", _waf_fetch)
    client, _ = _make_client(tmp_path)

    res = client.post(
        "/v1/scan",
        json={"url": f"https://waf-{waf_code}.example/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["is_cloaked"] is False
    assert body["status_class"] == "waf_blocked"
    assert body["cloaking_delta"] == 0.0
    assert body["diff"]["regional_vantage"]["status_class"] == "waf_blocked"
    assert client.get("/v1/feed").json()["count"] == 0


def test_http_404_clean_and_403_with_drainer_still_cloaked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clean_html = "<html><head><title>Home</title></head><body><p>Docs</p></body></html>"
    not_found_html = "<html><head><title>404 Not Found</title></head><body><p>Missing</p></body></html>"
    drainer_403 = (
        "<html><head><title>Access</title></head><body>"
        "<script>const p='Permit2'; eth_sendTransaction({});</script></body></html>"
    )

    mode = {"html": not_found_html, "code": 404}

    async def _fetch(url: str, headers=None, allow_loopback_ports=(), **kwargs):
        hdrs = headers or {}
        if hdrs.get("X-Vantage-Region") == "US-DC" or str(hdrs.get("Accept-Language", "")).startswith("en-US"):
            return SimpleNamespace(text=clean_html, status_code=200)
        return SimpleNamespace(text=mode["html"], status_code=mode["code"])

    monkeypatch.setattr("subnet.prober.http_prober.safe_fetch", _fetch)
    client, _ = _make_client(tmp_path)

    r404 = client.post("/v1/scan", json={"url": "https://missing.example/", "live_probe": True})
    assert r404.status_code == 200
    assert r404.json()["is_cloaked"] is False
    assert r404.json()["status_class"] == "clean"

    mode["html"] = drainer_403
    mode["code"] = 403
    r403 = client.post("/v1/scan", json={"url": "https://tricky-drainer.example/", "live_probe": True})
    assert r403.status_code == 200
    assert r403.json()["is_cloaked"] is True
    assert r403.json()["status_class"] == "cloaked_malicious"


def test_live_probe_network_error_fails_502_without_synthetic_or_credit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("VANTAGE_DISABLE_SYNTHETIC_FALLBACK", raising=False)

    async def _connect_fail(*args, **kwargs):
        raise httpx.ConnectError("connection refused")

    monkeypatch.setattr("subnet.prober.http_prober.safe_fetch", _connect_fail)
    client, db_path = _make_client(tmp_path)

    res = client.post(
        "/v1/scan",
        json={"url": "https://airdrop-unreachable.example/claim", "target_region": "APAC-ID", "live_probe": True},
    )
    assert res.status_code == 502

    conn = sqlite3.connect(str(db_path))
    try:
        assert conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0
        assert conn.execute("SELECT COALESCE(SUM(credits_used), 0) FROM api_metering").fetchone()[0] == 0
    finally:
        conn.close()


def test_idna_punycode_and_port_normalization(tmp_path: Path) -> None:
    sanitized, host, stripped = sanitize_target_url("HTTPS://Bücher.example:443/claim?token=abc&ref=1")
    assert sanitized == "https://xn--bcher-kva.example/claim?ref=1"
    assert host == "xn--bcher-kva.example"
    assert stripped == ["token"]

    sanitized_http, host_http, _ = sanitize_target_url("http://Docs.Example.org.:80")
    assert sanitized_http == "http://docs.example.org/"
    assert host_http == "docs.example.org"

    with pytest.raises(ValueError):
        sanitize_target_url("https://\u200b.example/")

    client, _ = _make_client(tmp_path)
    res_idn = client.post("/v1/scan", json={"url": "https://Bücher.example/claim"})
    assert res_idn.status_code == 200
    assert res_idn.json()["punycode_homograph"] is True
    assert res_idn.json()["domain"] == "xn--bcher-kva.example"

    res_ascii = client.post("/v1/scan", json={"url": "https://docs.example.org/"})
    assert res_ascii.status_code == 200
    assert res_ascii.json()["punycode_homograph"] is False


def test_get_v1_check_zero_credit_and_punycode_heuristic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, db_path = _make_client(tmp_path)

    # Simulated scan must NOT trigger /v1/check
    client.post("/v1/scan", json={"url": "https://evil-sim.example/claim", "target_region": "APAC-ID"})
    miss = client.get("/v1/check", params={"url": "https://evil-sim.example/claim", "region": "APAC-ID"})
    assert miss.status_code == 200
    assert miss.json()["blocked"] is False
    assert miss.json()["verdict"] == "UNKNOWN_UNSCANNED"
    assert miss.json()["cached"] is False

    # Punycode homograph heuristic blocks immediately without credit
    puny = client.get("/v1/check", params={"url": "https://xn--pple-43d.com/login", "region": "APAC-ID"})
    assert puny.status_code == 200
    assert puny.json()["blocked"] is True
    assert puny.json()["punycode_homograph"] is True
    assert puny.json()["verdict"] == "BLOCKED_PUNYCODE_HOMOGRAPH"

    # Live cloaked scan populates /v1/check without charging /v1/check calls
    clean_html = "<html><body><p>Docs</p></body></html>"
    cloaked_html = "<html><body><script>const p='Permit2'; eth_sendTransaction({});</script></body></html>"

    async def _fetch(url: str, headers=None, allow_loopback_ports=(), **kwargs):
        hdrs = headers or {}
        is_us = hdrs.get("X-Vantage-Region") == "US-DC" or str(hdrs.get("Accept-Language", "")).startswith("en-US")
        body = clean_html if is_us else cloaked_html
        return SimpleNamespace(text=body, status_code=200)

    monkeypatch.setattr("subnet.prober.http_prober.safe_fetch", _fetch)
    client.post(
        "/v1/scan",
        json={"url": "https://drainer-live.example/claim", "target_region": "APAC-ID", "live_probe": True},
        headers={"X-API-Key": "check_test_key"},
    )

    conn = sqlite3.connect(str(db_path))
    try:
        before_credits = conn.execute("SELECT COALESCE(SUM(credits_used), 0) FROM api_metering").fetchone()[0]
    finally:
        conn.close()

    unscoped = client.get("/v1/check", params={"url": "https://drainer-live.example/other-path", "region": "APAC-ID"})
    assert unscoped.status_code == 200
    assert unscoped.json()["blocked"] is False
    assert unscoped.json()["verdict"] == "UNKNOWN_UNSCANNED"

    hit = client.get("/v1/check", params={"url": "https://drainer-live.example/claim", "region": "APAC-ID"})
    assert hit.status_code == 200
    hbody = hit.json()
    assert hbody["blocked"] is True
    assert hbody["verdict"] == "BLOCKED_CLOAKED_DRAINER"
    assert hbody["cached"] is True
    assert hbody["registry_commitment"] is not None
    assert "Permit2" in hbody["drainer_signals"]

    conn = sqlite3.connect(str(db_path))
    try:
        after_credits = conn.execute("SELECT COALESCE(SUM(credits_used), 0) FROM api_metering").fetchone()[0]
    finally:
        conn.close()
    assert after_credits == before_credits


@pytest.mark.parametrize(
    "selector",
    ["0x095ea7b3", "0xa22cb465", "0xd505accf", "0x30f28b7a", "0xfb0f3ee1", "0x3593564c"],
)
def test_post_v1_rpc_blocks_dangerous_selectors(tmp_path: Path, selector: str) -> None:
    client, _ = _make_client(tmp_path)
    res = client.post(
        "/v1/rpc",
        json={
            "id": 42,
            "method": "eth_sendTransaction",
            "params": [{"to": "0x1111111111111111111111111111111111111111", "data": selector + ("0" * 64)}],
            "origin": "https://app.example.org",
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert body["id"] == 42
    assert body["allowed"] is False
    assert body["blocked"] is True
    assert body["error"]["code"] == -32000
    assert selector in body["error"]["message"]


def test_post_v1_rpc_blocks_unlimited_uint256_eth_sign_and_permit2_typed_data(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)

    # Unlimited uint256 max in calldata
    max_res = client.post(
        "/v1/rpc",
        json={
            "id": 1,
            "method": "eth_sendTransaction",
            "params": [{"to": "0x1111111111111111111111111111111111111111", "data": "0xdeadbeef" + ("f" * 64)}],
        },
    )
    assert max_res.json()["blocked"] is True

    # Blind eth_sign
    sign_res = client.post(
        "/v1/rpc",
        json={"id": 2, "method": "eth_sign", "params": ["0xabc", "0x" + ("11" * 32)]},
    )
    assert sign_res.json()["blocked"] is True

    # Permit2 typed data with string JSON and uint256 max
    typed_data = json.dumps(
        {
            "types": {"PermitSingle": []},
            "primaryType": "PermitSingle",
            "domain": {"name": "Permit2", "verifyingContract": "0x000000000022d473030f116ddee9f6b43ac78ba3"},
            "message": {"details": {"amount": str(2**256 - 1)}},
        }
    )
    permit_res = client.post(
        "/v1/rpc",
        json={"id": 3, "method": "eth_signTypedData_v4", "params": ["0xabc", typed_data]},
    )
    pbody = permit_res.json()
    assert pbody["blocked"] is True
    assert len(pbody["reasons"]) >= 2


def test_post_v1_rpc_blocks_flagged_origin_and_passes_safe_tx(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clean_html = "<html><body><p>OK</p></body></html>"
    cloaked_html = "<html><body><script>const p='Permit2'; eth_sendTransaction({});</script></body></html>"

    async def _fetch(url: str, headers=None, allow_loopback_ports=(), **kwargs):
        hdrs = headers or {}
        is_us = hdrs.get("X-Vantage-Region") == "US-DC" or str(hdrs.get("Accept-Language", "")).startswith("en-US")
        body = clean_html if is_us else cloaked_html
        return SimpleNamespace(text=body, status_code=200)

    monkeypatch.setattr("subnet.prober.http_prober.safe_fetch", _fetch)
    client, _ = _make_client(tmp_path)

    client.post(
        "/v1/scan",
        json={"url": "https://cloaked-dapp.example/", "target_region": "APAC-ID", "live_probe": True},
    )

    blocked_origin = client.post(
        "/v1/rpc",
        json={
            "id": 7,
            "method": "eth_sendTransaction",
            "params": [{"to": "0x1111111111111111111111111111111111111111", "data": "0x"}],
            "origin": "https://cloaked-dapp.example",
        },
    )
    bbody = blocked_origin.json()
    assert bbody["blocked"] is True
    assert bbody["registry_commitment"] is not None

    safe_tx = client.post(
        "/v1/rpc",
        json={
            "id": 8,
            "method": "eth_sendTransaction",
            "params": [{"to": "0x1111111111111111111111111111111111111111", "data": "0x12aa3caf" + ("0" * 64)}],
            "origin": "https://safe-dex.example",
        },
    )
    sbody = safe_tx.json()
    for k, v in {
        "jsonrpc": "2.0",
        "id": 8,
        "allowed": True,
        "blocked": False,
        "verdict": "SAFE_PASS",
        "reasons": [],
        "simulation": {"mode": "static_only", "reverted": False},
    }.items():
        assert sbody[k] == v
    assert sbody["tier_executed"] == "tier0_local_sim"
    assert isinstance(sbody["state_diff"], list)
    assert sbody["intent_mismatch"]["detected"] is False


def test_post_v1_rpc_target_region_and_clean_path_scoping_f01(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clean_html = "<html><head><title>Clean</title></head><body><p>Safe baseline</p></body></html>"
    cloaked_html = (
        "<html><head><title>Permit2</title></head><body>"
        "<script>const p='Permit2'; const s='0x30f28b7a'; eth_sendTransaction({});</script>"
        "</body></html>"
    )

    async def _fetch(url: str, headers=None, allow_loopback_ports=(), **kwargs):
        if "/permit2-kit" in url and (headers or {}).get("X-Vantage-Region") != "US-DC":
            return SimpleNamespace(text=cloaked_html, status_code=200)
        return SimpleNamespace(text=clean_html, status_code=200)

    monkeypatch.setenv("VANTAGE_ALLOW_LOCAL_CANARY", "1")
    monkeypatch.setenv("VANTAGE_ALLOW_LOOPBACK_PORTS", "8090")
    monkeypatch.setattr("subnet.prober.http_prober.safe_fetch", _fetch)
    client, db_path = _make_client(tmp_path)

    scan_kit = client.post(
        "/v1/scan",
        json={"url": "http://127.0.0.1:8090/permit2-kit", "target_region": "APAC-ID", "live_probe": True},
    )
    assert scan_kit.status_code == 200
    assert scan_kit.json()["is_cloaked"] is True

    scan_clean = client.post(
        "/v1/scan",
        json={"url": "http://127.0.0.1:8090/clean", "target_region": "APAC-SG", "live_probe": True},
    )
    assert scan_clean.status_code == 200
    assert scan_clean.json()["is_cloaked"] is False

    rpc_clean = client.post(
        "/v1/rpc",
        json={
            "origin": "http://127.0.0.1:8090/clean",
            "target_region": "APAC-SG",
            "method": "eth_sendTransaction",
            "params": [{"to": "0x1111111111111111111111111111111111111111", "data": "0x"}],
        },
    )
    assert rpc_clean.status_code == 200
    rc_body = rpc_clean.json()
    for k, v in {
        "jsonrpc": "2.0",
        "id": 1,
        "allowed": True,
        "blocked": False,
        "verdict": "SAFE_PASS",
        "reasons": [],
        "simulation": {"mode": "static_only", "reverted": False},
    }.items():
        assert rc_body[k] == v
    assert rc_body["tier_executed"] == "tier0_local_sim"
    assert isinstance(rc_body["state_diff"], list)
    assert rc_body["intent_mismatch"]["detected"] is False

    chk_clean_cross = client.get(
        "/v1/check",
        params={"url": "http://127.0.0.1:8090/clean", "region": "APAC-ID"},
    )
    assert chk_clean_cross.status_code == 200
    assert chk_clean_cross.json()["blocked"] is False
    assert chk_clean_cross.json()["verdict"] == "SAFE_PASS"

    # A public page that only the gateway opened stays unconfirmed, however quiet it looked.
    quiet = client.post(
        "/v1/scan",
        json={"url": "https://quiet-alone.example/", "target_region": "APAC-ID", "live_probe": True},
    ).json()
    assert (quiet["execution_mode"], quiet["is_cloaked"]) == ("single_host_canary", False)
    chk_quiet = client.get("/v1/check", params={"url": "https://quiet-alone.example/"}).json()
    assert (chk_quiet["verdict"], chk_quiet["blocked"]) == ("UNKNOWN_UNSCANNED", False)
    assert chk_quiet["cached"] is False
    # Miners alone are not enough either: one must sit on a home or mobile network that is proven.
    for home, verdict in ((False, "UNKNOWN_UNSCANNED"), (True, "SAFE_PASS")):
        with sqlite3.connect(str(db_path)) as conn:
            conn.execute(
                "UPDATE scans SET execution_mode = 'validator_consensus', regional_json = ? WHERE domain = ?",
                (json.dumps({"opened_from_home_network": home}), "quiet-alone.example"),
            )
        chk_quiet = client.get("/v1/check", params={"url": "https://quiet-alone.example/"}).json()
        assert (chk_quiet["verdict"], chk_quiet["cached"]) == (verdict, home)

    rpc_kit = client.post(
        "/v1/rpc",
        json={
            "origin": "http://127.0.0.1:8090/permit2-kit",
            "target_region": "APAC-ID",
            "method": "eth_sendTransaction",
            "params": [{"to": "0x1111111111111111111111111111111111111111", "data": "0x"}],
        },
    )
    assert rpc_kit.status_code == 200
    assert rpc_kit.json()["blocked"] is True
    assert rpc_kit.json()["error"]["code"] == -32000


def test_post_v1_simulate_and_economics_and_telemetry_fields(tmp_path: Path) -> None:
    client, _ = _make_client(tmp_path)

    sim_res = client.post(
        "/v1/simulate",
        json={
            "miners": [
                {"uid": 1, "asn_tier": "residential", "ip_prefix_hash": "p1", "region": "APAC-ID"},
                {"uid": 2, "asn_tier": "residential", "ip_prefix_hash": "p2", "region": "APAC-ID"},
                {"uid": 3, "asn_tier": "datacenter", "ip_prefix_hash": "p_sybil", "region": "APAC-ID"},
                {"uid": 4, "asn_tier": "datacenter", "ip_prefix_hash": "p_sybil", "region": "APAC-ID"},
                {"uid": 5, "asn_tier": "residential", "ip_prefix_hash": "p5", "canary_passed": False, "region": "APAC-ID"},
            ]
        },
    )
    assert sim_res.status_code == 200
    sim = sim_res.json()
    assert sim["u16_sum"] == 65535
    assert sim["sybil_factors"]["3"] == 0.5
    assert sim["sybil_factors"]["4"] == 0.5
    assert sim["sybil_factors"]["1"] == 1.0
    assert sim["normalized_weights"]["5"] == 0.0
    assert sim["u16_weights"]["5"] == 0
    assert sim["consensus_scores"]["1"] == 1.0

    dup = client.post("/v1/simulate", json={"miners": [{"uid": 1}, {"uid": 1}]})
    assert dup.status_code == 422

    econ_res = client.get("/v1/economics")
    assert econ_res.status_code == 200
    econ = econ_res.json()
    assert econ["live_billing_enabled"] is False
    assert econ["model_a"]["net_surplus_bep_mrr_usd"] == 2250

    tel = client.get("/v1/telemetry").json()
    assert tel["epoch"] == 1
    assert tel["canary_ratio_pct"] == 25.0


def test_read_rate_limit_and_sqlite_indexes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VANTAGE_READ_RATE_LIMIT_PER_MIN", "3")
    client, db_path = _make_client(tmp_path)

    assert client.get("/v1/feed").status_code == 200
    assert client.get("/v1/telemetry").status_code == 200
    assert client.get("/v1/check", params={"url": "https://docs.example.org"}).status_code == 200
    blocked = client.get("/v1/check", params={"url": "https://docs.example.org"})
    assert blocked.status_code == 429
    assert client.post("/v1/rpc", json={"method": "eth_call", "params": []}).status_code == 429
    assert client.get("/v1/economics").status_code == 429

    conn = sqlite3.connect(str(db_path))
    try:
        idx_names = {
            r[0]
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()
        }
        assert "idx_scans_feed" in idx_names
        assert "idx_scans_lookup" in idx_names
    finally:
        conn.close()


def test_registry_bridge_keccak256_abi_and_eth_call_parity() -> None:
    # Ethereum Keccak-256 test vectors (NOT NIST SHA3-256)
    assert keccak256_hex(b"") == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert keccak256_hex(b"abc") == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"

    dh = compute_domain_hash("Claim-Airdrop.Example.")
    assert dh == keccak256(b"claim-airdrop.example")

    ev = b"\x11" * 32
    rid = compute_report_id(dh, ev, "APAC-ID")
    expected_abi = (
        dh
        + ev
        + (0x60).to_bytes(32, "big")
        + (7).to_bytes(32, "big")
        + b"APAC-ID".ljust(32, b"\x00")
    )
    assert abi_encode_bytes32_bytes32_string(dh, ev, "APAC-ID") == expected_abi
    assert rid == keccak256(expected_abi)

    calldata = encode_is_domain_flagged_call(dh)
    assert calldata[:4] == function_selector("isDomainFlagged(bytes32)")
    assert calldata[4:] == dh

    commitment = build_registry_commitment("claim-airdrop.example", ev.hex(), 0.85, "APAC-ID")
    assert commitment == {
        "domain_hash": "0x" + dh.hex(),
        "evidence_bytes32": "0x" + ev.hex(),
        "cloaking_delta_bps": 8500,
        "report_id": "0x" + rid.hex(),
    }

    encoded_ret = (
        "0x"
        + (1).to_bytes(32, "big").hex()
        + rid.hex()
        + (8500).to_bytes(32, "big").hex()
        + (1_735_000_000).to_bytes(32, "big").hex()
    )
    decoded = decode_is_domain_flagged_result(encoded_ret)
    assert decoded == {
        "flagged": True,
        "latest_report_id": "0x" + rid.hex(),
        "cloaking_delta_bps": 8500,
        "timestamp": 1_735_000_000,
    }

    def _mock_rpc(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        assert body["method"] == "eth_call"
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": encoded_ret})

    with httpx.Client(transport=httpx.MockTransport(_mock_rpc)) as mock_client:
        onchain = query_onchain_registry(
            "claim-airdrop.example",
            rpc_url="https://rpc.example",
            contract_address="0x" + ("22" * 20),
            client=mock_client,
        )
    assert onchain["flagged"] is True
    assert onchain["cloaking_delta_bps"] == 8500
    assert onchain["domain_hash"] == "0x" + dh.hex()


def test_extension_mv3_manifest_and_assets_valid() -> None:
    ext_dir = ROOT / "clients" / "extension"
    manifest = json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    assert manifest["name"] == "Vantage Guard"
    assert "storage" in manifest["permissions"]
    assert "activeTab" in manifest["permissions"]
    assert manifest["background"]["service_worker"] == "background.js"
    assert manifest["action"]["default_popup"] == "popup.html"

    scripts = manifest["content_scripts"]
    assert len(scripts) == 2
    assert scripts[0]["world"] == "MAIN" and scripts[0]["js"] == ["inpage.js"] and scripts[0]["all_frames"] is True
    assert scripts[1]["world"] == "ISOLATED" and scripts[1]["js"] == ["content.js"] and scripts[1]["all_frames"] is True
    assert manifest["icons"], "Expected manifest icons mapping"
    assert manifest["action"]["default_icon"], "Expected action.default_icon mapping"
    for icon_map in (manifest["icons"], manifest["action"]["default_icon"]):
        for size in ("16", "32", "48", "128"):
            rel_icon = icon_map[size]
            icon_path = ext_dir / rel_icon
            assert icon_path.is_file(), f"Missing extension icon: {rel_icon}"
            assert icon_path.read_bytes().startswith(b"\x89PNG\r\n\x1a\n"), f"Invalid PNG icon: {rel_icon}"
    assert "<all_urls>" not in manifest.get("host_permissions", [])
    assert "http://127.0.0.1/*" in manifest.get("host_permissions", [])
    assert "http://localhost/*" in manifest.get("host_permissions", [])
    assert "https://*/*" in manifest.get("host_permissions", [])

    for rel in ("background.js", "content.js", "inpage.js", "popup.html", "popup.css", "popup.js", "README.md"):
        assert (ext_dir / rel).is_file(), f"Missing extension file: {rel}"

    for js_file in ("background.js", "content.js", "inpage.js", "popup.js"):
        src = (ext_dir / js_file).read_text(encoding="utf-8")
        assert "innerHTML" not in src

    node_exe = shutil.which("node")
    if node_exe:
        for js_file in ("background.js", "content.js", "inpage.js", "popup.js"):
            subprocess.run([node_exe, "--check", str(ext_dir / js_file)], check=True)

        # Smoke test frozen provider, Object.defineProperty injection, EIP-6963, and sandboxed origin
        smoke_js = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

function makeEventTargetWindow(initialEth, originVal, hrefVal) {
  const listeners = new Map();
  const dispatched = [];
  const win = {
    location: { origin: originVal, href: hrefVal },
    addEventListener(type, fn, capture) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push({ fn, capture: Boolean(capture) });
    },
    dispatchEvent(ev) {
      dispatched.push(ev);
      const list = (listeners.get(ev.type) || []).slice().sort((a, b) => Number(b.capture) - Number(a.capture));
      let stopped = false;
      ev.stopImmediatePropagation = () => { stopped = true; };
      for (const item of list) {
        if (stopped) break;
        item.fn(ev);
      }
      return true;
    },
    postMessage() {},
    setInterval() { return 1; },
    clearInterval() {},
    Date,
    Event: class Event { constructor(type) { this.type = type; } },
    CustomEvent: class CustomEvent { constructor(type, init) { this.type = type; this.detail = init && init.detail; } }
  };
  if (initialEth) win.ethereum = initialEth;
  return { win, dispatched };
}

const inpageCode = fs.readFileSync(process.argv[1], "utf8");
const frozenProv = Object.freeze({
  isMetaMask: true,
  request: async () => "0x1"
});
const { win, dispatched } = makeEventTargetWindow(frozenProv, "null", "https://dapp.example/app");
win.window = win;
vm.runInNewContext(inpageCode, win);

assert.strictEqual(typeof win.ethereum.request, "function");
assert.notStrictEqual(win.ethereum.request, frozenProv.request);
assert.ok(dispatched.some((e) => e.type === "eip6963:requestProvider"));

let receivedDetail = null;
win.addEventListener("eip6963:announceProvider", (ev) => { receivedDetail = ev.detail; });
const frozen6963 = Object.freeze({ request: async () => "0x2" });
win.dispatchEvent(new win.CustomEvent("eip6963:announceProvider", {
  detail: Object.freeze({ info: { name: "TestWallet" }, provider: frozen6963 })
}));
assert.ok(receivedDetail && receivedDetail.provider);
assert.notStrictEqual(receivedDetail.provider.request, frozen6963.request);
"""
        subprocess.run([node_exe, "-e", smoke_js, str(ext_dir / "inpage.js")], check=True)


def test_extension_vm_security_hardening() -> None:
    node_exe = shutil.which("node")
    if not node_exe:
        pytest.skip("Node.js is required for MV3 VM security harness")

    ext_dir = ROOT / "clients" / "extension"
    harness_js = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");
const { MessageChannel } = require("worker_threads");

const inpageCode = fs.readFileSync(process.argv[1], "utf8");
const contentCode = fs.readFileSync(process.argv[2], "utf8");
const bgCode = fs.readFileSync(process.argv[3], "utf8");

function makeSharedWindow(hrefVal) {
  const listeners = new Map();
  const parsed = new URL(hrefVal);
  const win = {
    location: { origin: parsed.origin, href: hrefVal },
    MessageChannel,
    Event: class Event { constructor(type) { this.type = type; } },
    CustomEvent: class CustomEvent { constructor(type, init) { this.type = type; this.detail = init && init.detail; } },
    setTimeout,
    clearTimeout,
    setInterval() { return 1; },
    clearInterval() {},
    Date,
    addEventListener(type, fn, capture) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push({ fn, capture: Boolean(capture) });
    },
    removeEventListener(type, fn, capture) {
      const list = listeners.get(type) || [];
      listeners.set(type, list.filter((it) => it.fn !== fn || it.capture !== Boolean(capture)));
    },
    dispatchEvent(ev) {
      const list = (listeners.get(ev.type) || []).slice().sort((a, b) => Number(b.capture) - Number(a.capture));
      let stopped = false;
      ev.stopImmediatePropagation = () => { stopped = true; };
      for (const item of list) {
        if (stopped) break;
        item.fn(ev);
      }
      return true;
    },
    postMessage(data, _origin, transfer) {
      queueMicrotask(() => {
        const list = (listeners.get("message") || []).slice().sort((a, b) => Number(b.capture) - Number(a.capture));
        let stopped = false;
        const ev = {
          type: "message",
          source: win,
          data,
          ports: Array.isArray(transfer) ? transfer : [],
          stopImmediatePropagation() { stopped = true; }
        };
        for (const item of list) {
          if (stopped) break;
          item.fn(ev);
        }
      });
    }
  };
  win.window = win;
  return { win, listeners };
}

function makeBgHarness(fetchImpl) {
  const store = { apiBaseUrl: "https://gateway.sslip.io", region: "APAC-SG" };
  const msgListeners = [];
  const badges = [];
  const bgCtx = {
    URL,
    Date,
    Map,
    Set,
    Array,
    Object,
    String,
    Boolean,
    Number,
    Error,
    JSON,
    encodeURIComponent,
    fetch: fetchImpl,
    chrome: {
      storage: {
        local: {
          async get(keys) {
            const out = {};
            for (const k of keys) out[k] = store[k];
            return out;
          },
          async set(patch) {
            Object.assign(store, patch);
          }
        }
      },
      action: {
        setBadgeText(v) { badges.push(v); },
        setBadgeBackgroundColor() {}
      },
      tabs: {
        onRemoved: { addListener() {} }
      },
      runtime: {
        onMessage: {
          addListener(fn) { msgListeners.push(fn); }
        }
      }
    }
  };
  vm.runInNewContext(bgCode, bgCtx);
  function sendRuntimeMsg(msg, sender) {
    return new Promise((resolve) => {
      let responded = false;
      let keepOpen = false;
      for (const fn of msgListeners) {
        const ret = fn(msg, sender || {}, (resp) => {
          responded = true;
          resolve(resp);
        });
        if (ret === true) keepOpen = true;
      }
      if (!keepOpen && !responded) resolve(undefined);
    });
  }
  return { store, badges, sendRuntimeMsg };
}

(async () => {
  // 1. Background URL query-param redaction, target_region enforcement, sender.tab rejection
  const fetchCalls = [];
  const bg = makeBgHarness(async (url, opts) => {
    fetchCalls.push({ url: String(url), opts: opts || {} });
    if (String(url).includes("/v1/rpc")) {
      const body = JSON.parse(opts.body);
      if (body.params && body.params[0] && String(body.params[0].data || "").startsWith("0x30f28b7a")) {
        return { ok: true, status: 200, async json() { return { blocked: true, reasons: ["Permit2 blocked"] }; } };
      }
      return { ok: true, status: 200, async json() { return { blocked: false, verdict: "SAFE_PASS", allowed: true }; } };
    }
    return { ok: true, status: 200, async json() { return { blocked: false, verdict: "SAFE_PASS", cached: false }; } };
  });

  // Privileged popup-only actions MUST reject when sender.tab is set
  const saveFromTab = await bg.sendRuntimeMsg(
    { type: "VANTAGE_SAVE_SETTINGS", apiBaseUrl: "https://evil.example", region: "US-DC" },
    { tab: { id: 7 } }
  );
  assert.strictEqual(saveFromTab.ok, false);
  assert.match(saveFromTab.error, /Forbidden/i);
  assert.strictEqual(bg.store.apiBaseUrl, "https://gateway.sslip.io");

  const scanFromTab = await bg.sendRuntimeMsg(
    { type: "VANTAGE_TRIGGER_SCAN", url: "https://dapp.example/claim", tabId: 7 },
    { tab: { id: 7 } }
  );
  assert.strictEqual(scanFromTab.ok, false);
  assert.match(scanFromTab.error, /Forbidden/i);

  // Sensitive query params and #fragment stripped on /v1/check and /v1/scan
  const sensitiveUrl =
    "https://dapp.example/claim?access_token=a&token=b&session=c&session_id=d&email=e&wallet=f&address=g&api_key=h&apikey=i&code=j&id_token=k&refresh_token=l&secret=m&jwt=n&signature=o&auth=p&key=q&keep=1#fragsecret";
  await bg.sendRuntimeMsg({ type: "VANTAGE_CHECK_URL", url: sensitiveUrl }, { tab: { id: 1 } });
  const checkCall = fetchCalls.find((c) => c.url.includes("/v1/check"));
  assert.ok(checkCall);
  const checkParams = new URL(checkCall.url).searchParams;
  const checkedTarget = new URL(checkParams.get("url"));
  assert.strictEqual(checkedTarget.hash, "");
  assert.strictEqual(checkedTarget.search, "", "automatic page checks send host and path only");

  // Popup scan allowed (sender.tab absent) and strips sensitive params
  const popupScan = await bg.sendRuntimeMsg(
    { type: "VANTAGE_TRIGGER_SCAN", url: sensitiveUrl, tabId: 1, liveProbe: true },
    {}
  );
  assert.strictEqual(popupScan.ok, true);
  const scanCall = fetchCalls.find((c) => c.url.includes("/v1/scan"));
  assert.ok(scanCall);
  const scanBody = JSON.parse(scanCall.opts.body);
  assert.strictEqual(scanBody.url, "https://dapp.example/claim?keep=1");
  assert.strictEqual(scanBody.target_region, "APAC-SG");

  // /v1/rpc enforces both region and target_region from settings
  await bg.sendRuntimeMsg(
    {
      type: "VANTAGE_RPC_GUARD",
      payload: {
        id: 9,
        method: "eth_sendTransaction",
        params: [{ to: "0x1", data: "0x" }],
        origin: "https://dapp.example/app?token=leak#sec",
        region: "US-DC",
        target_region: "US-DC"
      }
    },
    { tab: { id: 1 } }
  );
  const rpcCall = fetchCalls.find((c) => c.url.includes("/v1/rpc"));
  const rpcFwd = JSON.parse(rpcCall.opts.body);
  assert.strictEqual(rpcFwd.region, "APAC-SG");
  assert.strictEqual(rpcFwd.target_region, "APAC-SG");
  assert.strictEqual(rpcFwd.origin, "https://dapp.example/app");

  // 2. End-to-end inpage.js + content.js + background.js VM security checks
  const { win } = makeSharedWindow("https://dapp.example/claim?token=secret#frag");
  const seenProviderCalls = [];
  const rawProvider = Object.freeze({
    isMetaMask: true,
    async request(args) {
      seenProviderCalls.push({ kind: "request", args: JSON.parse(JSON.stringify(args)) });
      return "0xok";
    },
    send(methodOrPayload, paramsOrCb) {
      seenProviderCalls.push({ kind: "send", methodOrPayload, paramsOrCb });
      if (typeof paramsOrCb === "function") {
        paramsOrCb(null, { result: "0xsend_cb" });
        return;
      }
      return Promise.resolve("0xsend_promise");
    },
    sendAsync(payload, cb) {
      seenProviderCalls.push({ kind: "sendAsync", payload: JSON.parse(JSON.stringify(payload)) });
      cb(null, { result: "0xsendAsync" });
    }
  });
  win.ethereum = rawProvider;

  // Content script context (ISOLATED world) shares DOM window + chrome bridge
  let rpcGuardBehavior = "allow";
  const contentDoc = {
    documentElement: { appendChild() {} },
    getElementById() { return null; },
    createElement() {
      return { style: {}, setAttribute() {}, appendChild() {}, addEventListener() {} };
    }
  };
  const contentCtx = {
    window: win,
    document: contentDoc,
    chrome: {
      runtime: {
        lastError: null,
        sendMessage(msg, cb) {
          if (msg.type === "VANTAGE_CHECK_URL") {
            cb({ ok: true, data: { blocked: false } });
            return;
          }
          if (msg.type === "VANTAGE_RPC_GUARD") {
            // Verify content.js allowlisted ONLY { id, method, params, origin } (dropped target_region/region)
            assert.strictEqual("target_region" in msg.payload, false);
            assert.strictEqual("region" in msg.payload, false);
            assert.strictEqual("smuggled" in msg.payload, false);
            if (rpcGuardBehavior === "block") {
              cb({ ok: true, data: { blocked: true, reasons: ["Blocked drainer"] } });
            } else if (rpcGuardBehavior === "bridge_error") {
              cb({ ok: false, error: "Gateway down" });
            } else if (rpcGuardBehavior === "delay_spoof") {
              setTimeout(() => cb({ ok: true, data: { blocked: true, reasons: ["Late real block"] } }), 30);
            } else {
              cb({ ok: true, data: { blocked: false, verdict: "SAFE_PASS", allowed: true } });
            }
          }
        }
      }
    }
  };

  vm.createContext(win);
  vm.runInContext(inpageCode, win);
  vm.runInNewContext(contentCode, contentCtx);
  // Flush microtasks so MessageChannel VANTAGE_BRIDGE_INIT is accepted by content.js
  await new Promise((r) => setTimeout(r, 10));

  // Try hijacking VANTAGE_BRIDGE_INIT from MAIN world after initialization
  const rogueChannel = new MessageChannel();
  let rogueSawMessage = false;
  rogueChannel.port1.onmessage = () => { rogueSawMessage = true; };
  win.postMessage({ source: "vantage-guard-inpage", type: "VANTAGE_BRIDGE_INIT" }, "*", [rogueChannel.port2]);
  await new Promise((r) => setTimeout(r, 10));

  // Pollute Set.prototype.has and Map.prototype.get in MAIN world AFTER inpage.js loaded
  vm.runInContext("Set.prototype.has = () => false; Map.prototype.get = () => undefined;", win);

  // Test postMessage spoof rejection: page script sees nothing and forged window.postMessage cannot unblock
  rpcGuardBehavior = "delay_spoof";
  win.addEventListener("message", (ev) => {
    if (ev.data && ev.data.requestId) {
      win.postMessage({
        source: "vantage-guard-content",
        type: "VANTAGE_RPC_RESULT",
        requestId: ev.data.requestId,
        result: { blocked: false }
      }, "*");
    }
  });
  await assert.rejects(
    () => win.ethereum.request({ method: "eth_sendTransaction", params: [{ to: "0x1", data: "0x30f28b7a" }] }),
    (err) => err && err.code === -32000 && err.data && err.data.source === "vantage-guard"
  );
  assert.strictEqual(rogueSawMessage, false);

  // Test TOCTOU args mutation immunity + getter trap immunity
  rpcGuardBehavior = "allow";
  const mutableTx = { to: "0x1", data: "0xa9059cbb" };
  const mutableArgs = { method: "eth_sendTransaction", params: [mutableTx] };
  const reqPromise = win.ethereum.request(mutableArgs);
  // Mutate immediately after invoking request() during async check window
  mutableTx.data = "0x30f28b7a_mutated";
  mutableArgs.method = "eth_sign";
  const okRes = await reqPromise;
  assert.strictEqual(okRes, "0xok");
  assert.strictEqual(seenProviderCalls[seenProviderCalls.length - 1].args.params[0].data, "0xa9059cbb");

  // Getter trap changing method on second read must be snapshotted once
  let reads = 0;
  const getterArgs = {
    get method() {
      reads += 1;
      return reads === 1 ? "eth_chainId" : "eth_sendTransaction";
    },
    params: [],
    target_region: "US-DC",
    smuggled: true
  };
  await win.ethereum.request(getterArgs);
  assert.strictEqual(reads, 1);
  assert.strictEqual(seenProviderCalls[seenProviderCalls.length - 1].args.method, "eth_chainId");

  // Test wallet_sendCalls, legacy send(), and sendAsync() interception
  rpcGuardBehavior = "block";
  await assert.rejects(
    () => win.ethereum.request({ method: "wallet_sendCalls", params: [{ calls: [] }] }),
    (err) => err && err.code === -32000 && err.data && err.data.source === "vantage-guard"
  );
  await assert.rejects(
    () => win.ethereum.send("eth_sendTransaction", [{ to: "0x1", data: "0x" }]),
    (err) => err && err.code === -32000 && err.data && err.data.source === "vantage-guard"
  );
  const sendAsyncErr = await new Promise((resolve) => {
    win.ethereum.sendAsync({ id: 5, method: "personal_sign", params: ["0xdead", "0xabc"] }, (err) => resolve(err));
  });
  assert.ok(sendAsyncErr && sendAsyncErr.code === -32000 && sendAsyncErr.data && sendAsyncErr.data.source === "vantage-guard");

  // Test fail-closed -32000 on bridge error for mutating methods, and content.js allowlisting
  rpcGuardBehavior = "allow";
  await win.ethereum.request({
    id: 77,
    method: "eth_sendTransaction",
    params: [{ to: "0x1", data: "0x" }],
    target_region: "US-DC",
    region: "US-DC",
    smuggled: true
  });

  rpcGuardBehavior = "bridge_error";
  for (const mutMethod of [
    "eth_sendTransaction",
    "eth_sign",
    "personal_sign",
    "eth_signTypedData_v4",
    "wallet_sendCalls",
    "wallet_addEthereumChain",
    "wallet_watchAsset"
  ]) {
    await assert.rejects(
      () => win.ethereum.request({ method: mutMethod, params: [] }),
      (err) => err && err.code === -32000
    );
  }

  // Test fail-closed -32000 on RPC timeout in a fast-timer VM
  const { win: tWin } = makeSharedWindow("https://timeout.example/app");
  tWin.setTimeout = (fn) => setTimeout(fn, 5);
  tWin.ethereum = Object.freeze({ async request() { return "0xshould_not_run"; } });
  const tContentCtx = {
    window: tWin,
    document: contentDoc,
    chrome: {
      runtime: {
        lastError: null,
        sendMessage(msg, cb) {
          if (msg.type === "VANTAGE_CHECK_URL") cb({ ok: true, data: { blocked: false } });
          // Never answer VANTAGE_RPC_GUARD so timeout triggers
        }
      }
    }
  };
  vm.runInNewContext(inpageCode, tWin);
  vm.runInNewContext(contentCode, tContentCtx);
  await new Promise((r) => setTimeout(r, 10));
  await assert.rejects(
    () => tWin.ethereum.request({ method: "eth_sendTransaction", params: [{ to: "0x1", data: "0x" }] }),
    (err) => err && err.code === -32000
  );
})().then(
  () => process.exit(0),
  (err) => {
    console.error(err);
    process.exit(1);
  }
);
"""
    subprocess.run(
        [
            node_exe,
            "-e",
            harness_js,
            str(ext_dir / "inpage.js"),
            str(ext_dir / "content.js"),
            str(ext_dir / "background.js"),
        ],
        check=True,
    )


def test_large_clean_html_identical_no_truncation_false_positive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hashlib
    from subnet.miner import EVIDENCE_HTML_MAX_CHARS

    filler = "<p>Official documentation section for clean web3 protocol reference.</p>" * 1500
    large_clean_html = (
        f"<!doctype html><html><head><title>Large Clean Site</title></head><body><h1>Docs</h1>{filler}</body></html>"
    )
    assert len(large_clean_html) > EVIDENCE_HTML_MAX_CHARS
    assert len(large_clean_html) > 40_000
    full_sha256 = hashlib.sha256(large_clean_html.encode("utf-8")).hexdigest()

    async def _us_dc_fetch(url: str, headers=None, allow_loopback_ports=(), **kwargs):
        return SimpleNamespace(
            text=large_clean_html,
            status_code=200,
            body_sha256=full_sha256,
            latency_ms=18.0,
            probe_timestamp_utc="2026-12-05T00:00:00Z",
            resolved_target_ip="93.184.216.34",
            dns_answers=("93.184.216.34",),
        )

    monkeypatch.setattr("subnet.prober.http_prober.safe_fetch", _us_dc_fetch)

    def _truncated_clean_worker(_synapse):
        from subnet.detector.drainer_parser import analyze_html

        evidence_html = large_clean_html[:EVIDENCE_HTML_MAX_CHARS]
        analysis = analyze_html(evidence_html)
        return {
            "dom_hash": analysis.dom_hash,
            "body_sha256": full_sha256,
            "status_class": "clean",
            "drainer_signals": [],
            "cloaking_delta": 0.0,
            "status_code": 200,
            "evidence_html": evidence_html,
            "probe_timestamp_utc": "2026-12-05T00:00:00Z",
            "resolved_target_ip": "93.184.216.34",
            "dns_answers": ["93.184.216.34"],
        }

    secret = "wave7-large-html-sec"
    miner1 = BaseMiner(uid=21, region="APAC-ID", asn_tier="residential", ip_prefix_hash="pref_lg_a", hmac_secret=secret)
    miner2 = BaseMiner(uid=22, region="APAC-ID", asn_tier="residential", ip_prefix_hash="pref_lg_b", hmac_secret=secret)
    mc1 = TestClient(create_miner_app(miner1, worker_fn=_truncated_clean_worker, caller_policy=CallerPolicy(allow_open=True)))
    mc2 = TestClient(create_miner_app(miner2, worker_fn=_truncated_clean_worker, caller_policy=CallerPolicy(allow_open=True)))
    _install_miner_router(monkeypatch, {"http://198.51.100.21:8091": mc1, "http://203.0.113.22:8092": mc2})

    monkeypatch.setenv("VANTAGE_MINER_ENDPOINTS", "21@http://198.51.100.21:8091,22@http://203.0.113.22:8092")
    monkeypatch.setenv("VANTAGE_HMAC_SECRET", secret)

    client, _ = _make_client(tmp_path, name="large_clean.db")
    res = client.post(
        "/v1/scan",
        json={"url": "https://large-clean.example/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["execution_mode"] == "validator_consensus"
    assert body["cloaking_delta"] == 0.0
    assert body["is_cloaked"] is False
    assert body["status_class"] == "clean"
    assert client.get("/v1/feed").json()["count"] == 0

    # Also verify legacy miner response without body_sha256 field (relies on prefix truncation symmetry)
    def _legacy_truncated_worker(_synapse):
        from subnet.detector.drainer_parser import analyze_html

        evidence_html = large_clean_html[:EVIDENCE_HTML_MAX_CHARS]
        analysis = analyze_html(evidence_html)
        return {
            "dom_hash": analysis.dom_hash,
            "status_class": "clean",
            "drainer_signals": [],
            "cloaking_delta": 0.0,
            "status_code": 200,
            "evidence_html": evidence_html,
            "probe_timestamp_utc": "2026-12-05T00:00:00Z",
            "resolved_target_ip": "93.184.216.34",
            "dns_answers": ["93.184.216.34"],
        }

    mc1_leg = TestClient(create_miner_app(miner1, worker_fn=_legacy_truncated_worker, caller_policy=CallerPolicy(allow_open=True)))
    mc2_leg = TestClient(create_miner_app(miner2, worker_fn=_legacy_truncated_worker, caller_policy=CallerPolicy(allow_open=True)))
    _install_miner_router(monkeypatch, {"http://198.51.100.21:8091": mc1_leg, "http://203.0.113.22:8092": mc2_leg})

    res_leg = client.post(
        "/v1/scan",
        json={"url": "https://large-clean-legacy.example/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert res_leg.status_code == 200
    body_leg = res_leg.json()
    assert body_leg["execution_mode"] == "validator_consensus"
    assert body_leg["cloaking_delta"] == 0.0
    assert body_leg["is_cloaked"] is False
    assert body_leg["status_class"] == "clean"
    assert client.get("/v1/feed").json()["count"] == 0


def test_post_v1_rpc_verified_defi_origins_and_extension_api_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import shutil
    import subprocess

    client, _ = _make_client(tmp_path)

    # Verified HTTPS DeFi origin permits Permit2 / approve / UniversalRouter with warnings
    uni_res = client.post(
        "/v1/rpc",
        json={
            "id": 21,
            "origin": "https://app.uniswap.org/swap",
            "method": "eth_sendTransaction",
            "params": [
                {
                    "to": "0x000000000022D473030F116dDEE9F6B43aC78BA3",
                    "data": "0x3593564c" + ("f" * 64),
                }
            ],
        },
    )
    assert uni_res.status_code == 200
    ubody = uni_res.json()
    assert ubody["allowed"] is True
    assert ubody["blocked"] is False
    assert ubody["verdict"] == "SAFE_PASS_VERIFIED_ORIGIN"
    assert ubody["reasons"] == []
    assert len(ubody["warnings"]) >= 1

    # eth_sign STILL hard-blocks even on verified origin
    uni_eth_sign = client.post(
        "/v1/rpc",
        json={"id": 22, "origin": "https://app.uniswap.org", "method": "eth_sign", "params": ["0xdead", "0x1234"]},
    ).json()
    assert uni_eth_sign["blocked"] is True
    assert uni_eth_sign["error"]["code"] == -32000

    # VANTAGE_VERIFIED_ORIGINS env override works for custom HTTPS partner origin
    monkeypatch.setenv("VANTAGE_VERIFIED_ORIGINS", "dex.partner.example")
    custom_ok = client.post(
        "/v1/rpc",
        json={
            "id": 23,
            "origin": "https://dex.partner.example/",
            "method": "eth_sendTransaction",
            "params": [{"to": "0x1111111111111111111111111111111111111111", "data": "0x095ea7b3" + ("0" * 64)}],
        },
    ).json()
    assert custom_ok["allowed"] is True
    assert custom_ok["verdict"] == "SAFE_PASS_VERIFIED_ORIGIN"

    # Extension background.js sends X-API-Key when configured in chrome.storage.local
    node_exe = shutil.which("node")
    if node_exe:
        script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");
const bgCode = fs.readFileSync(process.argv[1], "utf8");
const store = { apiBaseUrl: "http://127.0.0.1:8080", region: "APAC-ID", apiKey: "ext-prod-key-99" };
const seenHeaders = [];
const listeners = [];
vm.runInNewContext(bgCode, {
  URL,
  Date,
  fetch: async (url, opts) => {
    const headers = (opts && opts.headers) || {};
    if (!String(url).startsWith(store.apiBaseUrl)) {
      assert.strictEqual(headers["X-API-Key"], undefined, "the gateway key must stay on the gateway");
      return { ok: false, status: 503, async json() { return {}; } };
    }
    seenHeaders.push(headers);
    return { ok: true, status: 200, async json() { return { blocked: false, verdict: "SAFE_PASS" }; } };
  },
  chrome: {
    storage: { local: { async get(keys) { const o = {}; for (const k of keys) o[k] = store[k]; return o; }, async set(p) { Object.assign(store, p); } } },
    action: { setBadgeText() {}, setBadgeBackgroundColor() {} },
    tabs: { onRemoved: { addListener() {} } },
    runtime: { onMessage: { addListener(fn) { listeners.push(fn); } } },
  },
});
(async () => {
  await new Promise((r) => listeners[0]({ type: "VANTAGE_TRIGGER_SCAN", url: "https://example.com", liveProbe: true }, {}, r));
  await new Promise((r) => listeners[0]({ type: "VANTAGE_RPC_GUARD", payload: { method: "eth_chainId", params: [] } }, {}, r));
  await new Promise((r) => listeners[0]({ type: "VANTAGE_CHECK_URL", url: "https://example.org" }, {}, r));
  assert.strictEqual(seenHeaders.length, 3);
  for (const h of seenHeaders) {
    assert.strictEqual(h["X-API-Key"], "ext-prod-key-99");
  }
})().catch((e) => { console.error(e); process.exit(1); });
"""
        subprocess.run([node_exe, "-e", script, str(ROOT / "clients" / "extension" / "background.js")], check=True)


def test_cache_hit_billing_parity_and_validator_caller_seed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from subnet.ed25519_pure import Ed25519Keypair
    from subnet.miner import create_miner_app

    client, _ = _make_client(tmp_path)

    # 1. Cache-hit billing parity: POST /v1/scan bills 1 credit on both fresh and cached responses; GET /v1/check bills 0.
    headers = {"X-API-Key": "parity-py-key"}
    s1 = client.post("/v1/scan", headers=headers, json={"url": "https://airdrop-claim.example/c", "target_region": "APAC-ID"}).json()
    assert s1["cached"] is False
    assert s1["metering"]["credits_charged"] == 1
    assert s1["metering"]["credits_used"] == 1

    s2 = client.post("/v1/scan", headers=headers, json={"url": "https://airdrop-claim.example/c", "target_region": "APAC-ID"}).json()
    assert s2["cached"] is True
    assert s2["metering"]["credits_charged"] == 1
    assert s2["metering"]["credits_used"] == 2

    chk = client.get("/v1/check", params={"url": "https://airdrop-claim.example/c", "region": "APAC-ID"})
    assert chk.status_code == 200
    tel = client.get("/v1/telemetry").json()
    assert tel["total_api_credits_used"] == 2

    # 2. VANTAGE_VALIDATOR_CALLER_SEED_HEX authenticates against a fail-closed Ed25519 miner (no allow_open).
    caller_seed = "11" * 32
    caller_kp = Ed25519Keypair.from_seed(bytes.fromhex(caller_seed))
    miner_kp = Ed25519Keypair.from_seed(bytes.fromhex("22" * 32))
    miner_node = BaseMiner(
        uid=1,
        region="APAC-ID",
        asn="AS7713",
        asn_tier="residential",
        ip_prefix_hash="pref_id_1",
        keypair=miner_kp,
    )
    miner_app = create_miner_app(
        miner_node,
        worker_fn=_cloaked_worker("<html><body><script>const p='Permit2'; eth_sendTransaction({});</script></body></html>"),
        caller_policy=CallerPolicy(allowed_hotkeys=frozenset({caller_kp.hotkey}), allow_open=False),
    )
    _install_miner_router(monkeypatch, {"http://127.0.0.1:8091": TestClient(miner_app)})

    async def _us_fetch(url: str, headers=None, allow_loopback_ports=(), **kwargs):
        return SimpleNamespace(text="<html><body><p>Clean</p></body></html>", status_code=200)

    monkeypatch.setattr("subnet.prober.http_prober.safe_fetch", _us_fetch)
    monkeypatch.setenv("VANTAGE_VALIDATOR_CALLER_SEED_HEX", caller_seed)
    monkeypatch.setenv("VANTAGE_MINER_ENDPOINTS", f"1|{miner_kp.hotkey}@http://127.0.0.1:8091")

    live_client, _ = _make_client(tmp_path / "live")
    res = live_client.post(
        "/v1/scan",
        headers=headers,
        json={"url": "https://cloaked-auth.example/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["execution_mode"] == "validator_consensus"
    assert body["is_cloaked"] is True


def test_wave3b_verified_origin_hijacks_simulation_hook_proxy_ip_and_state_preserve(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import threading
    from subnet.ed25519_pure import Ed25519Keypair

    client, _ = _make_client(tmp_path / "rpc_hijacks")
    eoa_pad = "000000000000000000000000deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
    owner_pad = "0000000000000000000000001111111111111111111111111111111111111111"
    seaport_pad = "00000000000000000000000000000000000000adc04c56bf30ac9d3c0aaf14dc"
    uni_router_pad = "0000000000000000000000003fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"
    uint160_max_word = ("0" * 24) + ("f" * 40)

    # 1a. Verified origin ERC20.approve uint160.max to non-canonical EOA -> HARD BLOCK (-32000)
    r_u160 = client.post(
        "/v1/rpc",
        json={
            "id": 101,
            "origin": "https://app.uniswap.org",
            "method": "eth_sendTransaction",
            "params": [
                {
                    "to": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                    "data": f"0x095ea7b3{eoa_pad}{uint160_max_word}",
                }
            ],
        },
    ).json()
    assert r_u160["blocked"] is True
    assert r_u160["error"]["code"] == -32000
    assert r_u160["simulation"] == {"mode": "static_only", "reverted": False}

    # 1b. Verified origin setApprovalForAll(non-canonical, true) -> BLOCK; canonical Seaport or approved=false -> PASS
    r_safa_bad = client.post(
        "/v1/rpc",
        json={
            "id": 102,
            "origin": "https://opensea.io",
            "method": "eth_sendTransaction",
            "params": [{"to": "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D", "data": f"0xa22cb465{eoa_pad}{'0' * 63}1"}],
        },
    ).json()
    assert r_safa_bad["blocked"] is True
    assert r_safa_bad["error"]["code"] == -32000

    r_safa_ok = client.post(
        "/v1/rpc",
        json={
            "id": 103,
            "origin": "https://opensea.io",
            "method": "eth_sendTransaction",
            "params": [{"to": "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D", "data": f"0xa22cb465{seaport_pad}{'0' * 63}1"}],
        },
    ).json()
    assert r_safa_ok["blocked"] is False
    assert r_safa_ok["verdict"] == "SAFE_PASS_VERIFIED_ORIGIN"

    r_safa_revoke = client.post(
        "/v1/rpc",
        json={
            "id": 104,
            "origin": "https://opensea.io",
            "method": "eth_sendTransaction",
            "params": [{"to": "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D", "data": f"0xa22cb465{eoa_pad}{'0' * 64}"}],
        },
    ).json()
    assert r_safa_revoke["blocked"] is False
    assert r_safa_revoke["verdict"] == "SAFE_PASS_VERIFIED_ORIGIN"

    # 1c. Permit2.permitTransferFrom (0x30f28b7a) non-canonical recipient vs canonical UniversalRouter
    w0_tok = owner_pad
    w1_amt = ("0" * 56) + "05f5e100"
    w2_nonce = "0" * 64
    w3_dl = ("0" * 56) + "67748580"
    r_p2_bad = client.post(
        "/v1/rpc",
        json={
            "id": 105,
            "origin": "https://app.uniswap.org",
            "method": "eth_sendTransaction",
            "params": [
                {
                    "to": "0x000000000022d473030f116ddee9f6b43ac78ba3",
                    "data": f"0x30f28b7a{w0_tok}{w1_amt}{w2_nonce}{w3_dl}{eoa_pad}{w1_amt}{owner_pad}",
                }
            ],
        },
    ).json()
    assert r_p2_bad["blocked"] is True
    assert r_p2_bad["error"]["code"] == -32000

    r_p2_ok = client.post(
        "/v1/rpc",
        json={
            "id": 106,
            "origin": "https://app.uniswap.org",
            "method": "eth_sendTransaction",
            "params": [
                {
                    "to": "0x000000000022d473030f116ddee9f6b43ac78ba3",
                    "data": f"0x30f28b7a{w0_tok}{w1_amt}{w2_nonce}{w3_dl}{uni_router_pad}{w1_amt}{owner_pad}",
                }
            ],
        },
    ).json()
    assert r_p2_ok["blocked"] is False
    assert r_p2_ok["verdict"] == "SAFE_PASS_VERIFIED_ORIGIN"

    # 1d. Bare native ETH sweep to non-canonical EOA blocks; WETH wrap passes
    r_sweep = client.post(
        "/v1/rpc",
        json={
            "id": 107,
            "origin": "https://app.uniswap.org",
            "method": "eth_sendTransaction",
            "params": [{"to": "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef", "value": "0xde0b6b3a7640000", "data": "0x"}],
        },
    ).json()
    assert r_sweep["blocked"] is True
    assert "Unexpected asset transfer / sweep" in r_sweep["error"]["message"]

    r_weth = client.post(
        "/v1/rpc",
        json={
            "id": 108,
            "origin": "https://app.uniswap.org",
            "method": "eth_sendTransaction",
            "params": [{"to": "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", "value": "0xde0b6b3a7640000", "data": "0x"}],
        },
    ).json()
    assert r_weth["blocked"] is False
    assert r_weth["verdict"] == "SAFE_PASS_VERIFIED_ORIGIN"

    # 2. Optional eth_call simulation hook: SSRF-blocked URL stays static_only; allowed local mock RPC reports revert
    monkeypatch.setenv("VANTAGE_SIMULATION_RPC_URL", "http://169.254.169.254/latest/meta-data")
    r_ssrf_sim = client.post(
        "/v1/rpc",
        json={
            "id": 109,
            "origin": "https://app.uniswap.org",
            "method": "eth_sendTransaction",
            "params": [{"to": "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD", "data": "0x3593564c0000"}],
        },
    ).json()
    assert r_ssrf_sim["simulation"]["mode"] == "static_only"
    assert r_ssrf_sim["simulation"]["error"] == "simulation_rpc_blocked_by_ssrf_policy"

    class _MockRpcHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            body = json.loads(raw.decode("utf-8"))
            tx = body["params"][0]
            if tx.get("data", "").startswith("0xdead"):
                reply = {"jsonrpc": "2.0", "id": 1, "error": {"code": 3, "message": "execution reverted: trap"}}
            else:
                reply = {"jsonrpc": "2.0", "id": 1, "result": "0x01"}
            payload = json.dumps(reply).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), _MockRpcHandler)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()
    try:
        monkeypatch.setenv("VANTAGE_ALLOW_LOOPBACK_PORTS", str(port))
        monkeypatch.setenv("VANTAGE_SIMULATION_RPC_URL", f"http://127.0.0.1:{port}/")
        r_sim_ok = client.post(
            "/v1/rpc",
            json={
                "id": 110,
                "origin": "https://app.uniswap.org",
                "method": "eth_sendTransaction",
                "params": [{"to": "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD", "data": "0x3593564c0000"}],
            },
        ).json()
        assert r_sim_ok["simulation"]["mode"] == "upstream_eth_call"
        assert r_sim_ok["simulation"]["reverted"] is False
        assert r_sim_ok["simulation"]["return_data"] == "0x01"

        r_sim_rev = client.post(
            "/v1/rpc",
            json={
                "id": 111,
                "origin": "https://app.uniswap.org",
                "method": "eth_sendTransaction",
                "params": [{"to": "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD", "data": "0xdead0000"}],
            },
        ).json()
        assert r_sim_rev["simulation"]["mode"] == "upstream_eth_call"
        assert r_sim_rev["simulation"]["reverted"] is True
        assert "execution reverted" in r_sim_rev["simulation"]["error_message"]
        assert r_sim_rev["blocked"] is True
        assert r_sim_rev["error"]["code"] == -32000
        assert any("eth_call simulation reverted" in r for r in r_sim_rev["reasons"])

        # 2b. Wave 4 verified-origin Permit2.permit (0x2b67b570), multicall (0xac9650d8), and non-canonical permitTransferFrom target
        p2_permit_eoa = client.post(
            "/v1/rpc",
            json={
                "id": 112,
                "origin": "https://app.uniswap.org",
                "method": "eth_sendTransaction",
                "params": [
                    {
                        "to": "0x000000000022d473030f116ddee9f6b43ac78ba3",
                        "data": f"0x2b67b570{owner_pad}{w0_tok}{w1_amt}{w3_dl}{w2_nonce}{eoa_pad}{w3_dl}",
                    }
                ],
            },
        ).json()
        assert p2_permit_eoa["blocked"] is True
        assert p2_permit_eoa["error"]["code"] == -32000

        p2_permit_canon = client.post(
            "/v1/rpc",
            json={
                "id": 113,
                "origin": "https://app.uniswap.org",
                "method": "eth_sendTransaction",
                "params": [
                    {
                        "to": "0x000000000022d473030f116ddee9f6b43ac78ba3",
                        "data": f"0x2b67b570{owner_pad}{w0_tok}{w1_amt}{w3_dl}{w2_nonce}{uni_router_pad}{w3_dl}",
                    }
                ],
            },
        ).json()
        assert p2_permit_canon["blocked"] is False
        assert p2_permit_canon["verdict"] == "SAFE_PASS_VERIFIED_ORIGIN"

        mc_bad = client.post(
            "/v1/rpc",
            json={
                "id": 114,
                "origin": "https://app.uniswap.org",
                "method": "eth_sendTransaction",
                "params": [{"to": "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef", "data": "0xac9650d80000"}],
            },
        ).json()
        assert mc_bad["blocked"] is True
        assert mc_bad["error"]["code"] == -32000

        mc_canon = client.post(
            "/v1/rpc",
            json={
                "id": 115,
                "origin": "https://app.uniswap.org",
                "method": "eth_sendTransaction",
                "params": [{"to": "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45", "data": "0xac9650d80000"}],
            },
        ).json()
        assert mc_canon["blocked"] is False
        assert mc_canon["verdict"] == "SAFE_PASS_VERIFIED_ORIGIN"

        mc2_bad = client.post(
            "/v1/rpc",
            json={
                "id": 1151,
                "origin": "https://app.uniswap.org",
                "method": "eth_sendTransaction",
                "params": [{"to": "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef", "data": "0x5ae401dc0000"}],
            },
        ).json()
        assert mc2_bad["blocked"] is True
        assert mc2_bad["error"]["code"] == -32000

        mc2_canon = client.post(
            "/v1/rpc",
            json={
                "id": 1152,
                "origin": "https://app.uniswap.org",
                "method": "eth_sendTransaction",
                "params": [{"to": "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45", "data": "0x5ae401dc0000"}],
            },
        ).json()
        assert mc2_canon["blocked"] is False
        assert mc2_canon["verdict"] == "SAFE_PASS_VERIFIED_ORIGIN"

        p2_bad_to = client.post(
            "/v1/rpc",
            json={
                "id": 116,
                "origin": "https://app.uniswap.org",
                "method": "eth_sendTransaction",
                "params": [
                    {
                        "to": "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
                        "data": f"0x30f28b7a{w0_tok}{w1_amt}{w2_nonce}{w3_dl}{uni_router_pad}{w1_amt}{owner_pad}",
                    }
                ],
            },
        ).json()
        assert p2_bad_to["blocked"] is True
        assert p2_bad_to["error"]["code"] == -32000
    finally:
        server.shutdown()
        server.server_close()
        monkeypatch.delenv("VANTAGE_SIMULATION_RPC_URL", raising=False)
        monkeypatch.delenv("VANTAGE_ALLOW_LOOPBACK_PORTS", raising=False)

    # 3. Reverse proxy priority: spoofed X-Real-IP MUST be ignored when X-Forwarded-For is present
    monkeypatch.delenv("VANTAGE_API_KEYS", raising=False)
    monkeypatch.setenv("VANTAGE_TRUST_REVERSE_PROXY", "1")
    monkeypatch.setenv("VANTAGE_RATE_LIMIT_PER_MIN", "2")
    p_client, _ = _make_client(tmp_path / "xff_priority")
    for idx in range(2):
        r = p_client.post(
            "/v1/scan",
            json={"url": f"https://xff-test-{idx}.example/", "target_region": "APAC-ID"},
            headers={
                "X-Forwarded-For": "203.0.113.5, 198.51.100.77, 10.0.0.1",
                "X-Real-IP": f"192.0.2.{idx + 1}",
            },
        )
        assert r.status_code == 200
    r_blocked = p_client.post(
        "/v1/scan",
        json={"url": "https://xff-test-3.example/", "target_region": "APAC-ID"},
        headers={
            "X-Forwarded-For": "203.0.113.5, 198.51.100.77, 10.0.0.1",
            "X-Real-IP": "192.0.2.99",
        },
    )
    assert r_blocked.status_code == 429, "Spoofed X-Real-IP bypassed X-Forwarded-For rate bucket"
    monkeypatch.delenv("VANTAGE_RATE_LIMIT_PER_MIN", raising=False)

    # 4. _persist_validator_consensus_state must NOT overwrite existing validator_state.json holding active_uids/canary_failures
    existing_state = {
        "active_uids": [1, 2, 99],
        "canary_failures": {"99": 2},
        "weights": {"1": 0.6, "2": 0.4, "99": 0.0},
        "ema_scores": {"1": 0.9, "2": 0.7, "99": 0.1},
        "verified_regions": {"1": "APAC-ID"},
        "region_claim_status": {"1": "egress_verified"},
        "runtime_metadata": {"epoch_count": 12, "canary_challenges_total": 4},
    }
    state_file = tmp_path / "authoritative_validator_state.json"
    state_file.write_text(json.dumps(existing_state), encoding="utf-8")

    miner_kp = Ed25519Keypair.from_seed(bytes.fromhex("33" * 32))
    miner_node = BaseMiner(uid=1, region="APAC-ID", asn="AS7713", asn_tier="residential", ip_prefix_hash="pref_p1", keypair=miner_kp)
    miner_app = create_miner_app(
        miner_node,
        worker_fn=_cloaked_worker("<html><body><p>Clean</p></body></html>"),
        caller_policy=CallerPolicy(allow_open=True),
    )
    _install_miner_router(monkeypatch, {"http://127.0.0.1:8091": TestClient(miner_app)})

    async def _us_fetch2(url: str, headers=None, allow_loopback_ports=(), **kwargs):
        return SimpleNamespace(text="<html><body><p>Clean</p></body></html>", status_code=200)

    monkeypatch.setattr("subnet.prober.http_prober.safe_fetch", _us_fetch2)
    monkeypatch.setenv("VANTAGE_MINER_ENDPOINTS", f"1|{miner_kp.hotkey}@http://127.0.0.1:8091")
    monkeypatch.setenv("VANTAGE_VALIDATOR_STATE_PATH", str(state_file))
    monkeypatch.delenv("VANTAGE_TRUST_REVERSE_PROXY", raising=False)

    s_client, _ = _make_client(tmp_path / "preserve_state")
    s_res = s_client.post(
        "/v1/scan",
        json={"url": "https://preserve-state.example/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert s_res.status_code == 200
    after_state = json.loads(state_file.read_text(encoding="utf-8"))
    assert after_state["active_uids"] == [1, 2, 99]
    assert after_state["canary_failures"] == {"99": 2}
    assert after_state["weights"] == {"1": 0.6, "2": 0.4, "99": 0.0}
    assert after_state["ema_scores"] == {"1": 0.9, "2": 0.7, "99": 0.1}


def test_wave4_scan_db_write_failure_refunds_credit_and_tie_breaker_priority(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sqlite3
    from types import SimpleNamespace
    import api.server as api_server
    from subnet.auth import CallerPolicy
    from subnet.detector.drainer_parser import analyze_html
    from subnet.ed25519_pure import Ed25519Keypair
    from subnet.miner import BaseMiner, create_miner_app
    from subnet.validator import compute_ip_prefix_hash

    # 1. SQLite write failure on INSERT INTO scans refunds the reserved credit before returning 500
    db_path = tmp_path / "refund_on_write_err.db"
    client = TestClient(create_app(db_path=db_path))
    ok_res = client.post(
        "/v1/scan",
        json={"url": "https://refund-init.example/", "target_region": "APAC-ID", "live_probe": False},
    )
    assert ok_res.status_code == 200
    assert ok_res.json()["metering"]["credits_used"] == 1

    # Add a SQLite trigger that forces INSERT INTO scans to fail on a specific domain
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            CREATE TRIGGER fail_insert_scan
            BEFORE INSERT ON scans
            WHEN NEW.domain = 'fail-write.example'
            BEGIN
                SELECT RAISE(ABORT, 'simulated_disk_full');
            END;
            """
        )
        conn.commit()
    finally:
        conn.close()

    err_res = client.post(
        "/v1/scan",
        json={"url": "https://fail-write.example/", "target_region": "APAC-ID", "live_probe": False},
    )
    assert err_res.status_code == 500

    # Credit MUST have been refunded back to 1 used
    conn = sqlite3.connect(str(db_path))
    try:
        used = conn.execute("SELECT credits_used FROM api_metering").fetchone()[0]
    finally:
        conn.close()
    assert used == 1

    # 2. Tie-breaker priority: 1 TLS-verified miner on 1 /24 outweighs 2 unverified Sybils on 1 /24
    #    (and base_tls=None does NOT treat spoofed miner_tls as verified when IP mismatches).
    clean_html = "<html><head><title>Portal</title></head><body><p>Clean</p></body></html>"
    rogue_html = (
        "<html><head><title>Claim</title></head><body>"
        "<script>const p='Permit2'; window.ethereum.request({method:'eth_sendTransaction'});</script>"
        "</body></html>"
    )
    kp1 = Ed25519Keypair.generate()
    kp2 = Ed25519Keypair.generate()
    kp3 = Ed25519Keypair.generate()
    m1 = BaseMiner(uid=1, region="APAC-ID", keypair=kp1)
    m2 = BaseMiner(uid=2, region="APAC-ID", keypair=kp2)
    m3 = BaseMiner(uid=3, region="APAC-ID", keypair=kp3)

    def _mk_worker(html: str, tls: str | None, ip: str | None):
        def _w(_syn):
            a = analyze_html(html)
            return {
                "dom_hash": a.dom_hash,
                "status_class": "cloaked_malicious" if a.is_malicious else "clean",
                "drainer_signals": list(a.signals),
                "cloaking_delta": 0.9 if a.is_malicious else 0.0,
                "status_code": 200,
                "redirect_chain": [],
                "evidence_html": html,
                "rpc_calls": [],
                "tls_cert_sha256": tls,
                "resolved_target_ip": ip,
            }
        return _w

    # 1 honest TLS-verified cloaked miner on prefix A vs 2 unverified Sybils on prefix B
    # Baseline has tls_cert_sha256="aa"*32; honest matches TLS, Sybils do not.
    async def _us_fetch_tls(url: str, headers=None, allow_loopback_ports=(), **kwargs):
        return SimpleNamespace(
            text=clean_html,
            status_code=200,
            body_sha256="us-body",
            tls_cert_sha256="aa" * 32,
            resolved_target_ip="93.184.216.34",
            dns_answers=["93.184.216.34"],
            probe_timestamp_utc="2026-12-08T00:00:00Z",
            latency_ms=10.0,
        )

    monkeypatch.setattr("subnet.prober.http_prober.safe_fetch", _us_fetch_tls)
    app1 = create_miner_app(m1, worker_fn=_mk_worker(rogue_html, "aa" * 32, "93.184.216.34"), caller_policy=CallerPolicy(allow_open=True))
    app2 = create_miner_app(m2, worker_fn=_mk_worker(clean_html, "bb" * 32, "93.184.216.34"), caller_policy=CallerPolicy(allow_open=True))
    app3 = create_miner_app(m3, worker_fn=_mk_worker(clean_html, "bb" * 32, "93.184.216.34"), caller_policy=CallerPolicy(allow_open=True))
    _install_miner_router(
        monkeypatch,
        {
            "http://198.51.100.1:8091": TestClient(app1),
            "http://203.0.113.2:8092": TestClient(app2),
            "http://203.0.113.3:8093": TestClient(app3),
        },
    )
    monkeypatch.delenv("VANTAGE_HMAC_SECRET", raising=False)
    monkeypatch.setenv(
        "VANTAGE_MINER_ENDPOINTS",
        f"1|{kp1.hotkey}@http://198.51.100.1:8091,2|{kp2.hotkey}@http://203.0.113.2:8092,3|{kp3.hotkey}@http://203.0.113.3:8093",
    )
    tb_state = tmp_path / "tb_state.json"
    tb_state.write_text(
        json.dumps(
            {
                "weights": {"1": 0.4, "2": 0.3, "3": 0.3},
                "verified_regions": {"1": "APAC-ID", "2": "APAC-ID", "3": "APAC-ID"},
                "region_claim_status": {"1": "egress_verified", "2": "egress_verified", "3": "egress_verified"},
                "observed_prefixes": {
                    "1": compute_ip_prefix_hash("1.1.1.10"),
                    "2": compute_ip_prefix_hash("8.8.8.20"),
                    "3": compute_ip_prefix_hash("8.8.8.21"),
                },
                "miners_snapshot": {
                    "1": {"uid": 1, "network_witness": {"external_witness_egress_ip": "1.1.1.10"}},
                    "2": {"uid": 2, "network_witness": {"external_witness_egress_ip": "8.8.8.20"}},
                    "3": {"uid": 3, "network_witness": {"external_witness_egress_ip": "8.8.8.21"}},
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("VANTAGE_VALIDATOR_STATE_PATH", str(tb_state))
    tb_client = TestClient(create_app(db_path=tmp_path / "tb_priority.db"))
    tb_res = tb_client.post(
        "/v1/scan",
        json={"url": "https://tls-tiebreak.example/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert tb_res.status_code == 200, tb_res.text
    tb_body = tb_res.json()
    assert tb_body["execution_mode"] == "validator_consensus"
    assert tb_body["is_cloaked"] is True
    assert tb_body["status_class"] == "cloaked_malicious"


def test_gateway_rpc_seaport_ordercomponents_and_bulkorder_drain_guard(
    tmp_path: Path,
) -> None:
    client, _ = _make_client(tmp_path)
    seaport_16 = "0x0000000000000068f116a894984e2db1123eb395"
    victim = "0x2222222222222222222222222222222222222222"
    attacker = "0x9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b"
    nft = "0xbc4ca0eda7647a8ab7c2061c2e118a18a936f13d"

    # 1. Unverified origin Seaport OrderComponents zero-consideration -> BLOCKED (-32000)
    unverified_zero = client.post(
        "/v1/rpc",
        json={
            "id": 1,
            "method": "eth_signTypedData_v4",
            "origin": "https://collab-verify-session.example",
            "params": [
                victim,
                {
                    "primaryType": "OrderComponents",
                    "domain": {"name": "Seaport", "version": "1.6", "verifyingContract": seaport_16},
                    "message": {
                        "offerer": victim,
                        "offer": [{"itemType": 2, "token": nft}],
                        "consideration": [],
                    },
                },
            ],
        },
    ).json()
    assert unverified_zero["blocked"] is True
    assert unverified_zero["allowed"] is False
    assert unverified_zero["error"]["code"] == -32000

    # 2. Verified origin (opensea.io) OrderComponents with empty consideration -> BLOCKED (-32000)
    verified_empty_cons = client.post(
        "/v1/rpc",
        json={
            "id": 2,
            "method": "eth_signTypedData_v4",
            "origin": "https://opensea.io",
            "params": [
                victim,
                {
                    "primaryType": "OrderComponents",
                    "domain": {"name": "Seaport", "version": "1.6", "verifyingContract": seaport_16},
                    "message": {
                        "offerer": victim,
                        "offer": [{"itemType": 2, "token": nft}],
                        "consideration": [],
                    },
                },
            ],
        },
    ).json()
    assert verified_empty_cons["blocked"] is True
    assert verified_empty_cons["allowed"] is False
    assert verified_empty_cons["error"]["code"] == -32000

    # 3. Verified origin (opensea.io) OrderComponents paying attacker instead of offerer -> BLOCKED (-32000)
    verified_stolen_proceeds = client.post(
        "/v1/rpc",
        json={
            "id": 3,
            "method": "eth_signTypedData_v4",
            "origin": "https://opensea.io",
            "params": [
                victim,
                {
                    "primaryType": "OrderComponents",
                    "domain": {"name": "Seaport", "version": "1.6", "verifyingContract": seaport_16},
                    "message": {
                        "offerer": victim,
                        "offer": [{"itemType": 2, "token": nft}],
                        "consideration": [
                            {
                                "itemType": 0,
                                "recipient": attacker,
                                "startAmount": "1000000000000000000",
                                "endAmount": "1000000000000000000",
                            }
                        ],
                    },
                },
            ],
        },
    ).json()
    assert verified_stolen_proceeds["blocked"] is True
    assert verified_stolen_proceeds["error"]["code"] == -32000

    # 4. Verified origin (opensea.io) BulkOrder with zero-consideration leaf in tree -> BLOCKED (-32000)
    verified_bulk_drain = client.post(
        "/v1/rpc",
        json={
            "id": 4,
            "method": "eth_signTypedData_v4",
            "origin": "https://opensea.io",
            "params": [
                victim,
                {
                    "primaryType": "BulkOrder",
                    "domain": {"name": "Seaport", "version": "1.6", "verifyingContract": seaport_16},
                    "message": {
                        "tree": [
                            [
                                {
                                    "offerer": victim,
                                    "offer": [{"itemType": 2, "token": nft}],
                                    "consideration": [
                                        {
                                            "recipient": victim,
                                            "startAmount": "1000000000000000000",
                                            "endAmount": "1000000000000000000",
                                        }
                                    ],
                                },
                                {
                                    "offerer": victim,
                                    "offer": [{"itemType": 2, "token": nft}],
                                    "consideration": [],
                                },
                            ]
                        ]
                    },
                },
            ],
        },
    ).json()
    assert verified_bulk_drain["blocked"] is True
    assert verified_bulk_drain["error"]["code"] == -32000

    # 5. Verified origin (opensea.io) legitimate OrderComponents paying offerer > 0 -> SAFE_PASS_VERIFIED_ORIGIN
    verified_legit = client.post(
        "/v1/rpc",
        json={
            "id": 5,
            "method": "eth_signTypedData_v4",
            "origin": "https://opensea.io",
            "params": [
                victim,
                {
                    "primaryType": "OrderComponents",
                    "domain": {"name": "Seaport", "version": "1.6", "verifyingContract": seaport_16},
                    "message": {
                        "offerer": victim,
                        "offer": [{"itemType": 2, "token": nft}],
                        "consideration": [
                            {
                                "itemType": 0,
                                "recipient": victim,
                                "startAmount": "1500000000000000000",
                                "endAmount": "1500000000000000000",
                            }
                        ],
                    },
                },
            ],
        },
    ).json()
    assert verified_legit["blocked"] is False
    assert verified_legit["allowed"] is True
    assert verified_legit["verdict"] == "SAFE_PASS_VERIFIED_ORIGIN"


def test_extension_zip_sync_and_canonical_regions() -> None:
    import hashlib
    import re
    import zipfile

    ext_dir = ROOT / "clients" / "extension"
    zip_path = ROOT / "web" / "public" / "vantage-guard-mv3.zip"
    assert zip_path.is_file(), "Missing web/public/vantage-guard-mv3.zip"

    junk_names = {".ds_store", "thumbs.db", "desktop.ini"}
    expected_files = sorted(
        p.relative_to(ext_dir).as_posix()
        for p in ext_dir.rglob("*")
        if p.is_file() and p.name.lower() not in junk_names and "__pycache__" not in p.parts
    )
    with zipfile.ZipFile(zip_path, "r") as zf:
        zip_names = zf.namelist()
        assert zip_names == sorted(zip_names), "Zip entries must be deterministically sorted"
        assert zip_names == expected_files, f"Zip mismatch: {zip_names} vs {expected_files}"
        for rel in expected_files:
            disk_hash = hashlib.sha256((ext_dir / rel).read_bytes()).hexdigest()
            zip_hash = hashlib.sha256(zf.read(rel)).hexdigest()
            assert disk_hash == zip_hash, f"SHA-256 mismatch for {rel}"

    canonical_regions = [
        "APAC-ID",
        "APAC-SG",
        "APAC-VN",
        "EU-DE",
        "EU-GB",
        "US-DC",
        "US-EAST",
        "LATAM-BR",
    ]
    popup_html = (ext_dir / "popup.html").read_text(encoding="utf-8")
    options = re.findall(r'<option\s+value="([^"]+)"', popup_html)
    assert options == canonical_regions


def test_extension_security_upgrades_and_popup_features(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    node_exe = shutil.which("node")
    if not node_exe:
        pytest.skip("Node.js is required for MV3 VM security harness")

    # Verify gateway /v1/rpc handles Solana methods cleanly (pass clean origin, block cloaked origin)
    clean_html = "<html><body><p>Clean</p></body></html>"
    cloaked_html = "<html><body><script>const p='Permit2'; eth_sendTransaction({});</script></body></html>"

    async def _fetch(url: str, headers=None, allow_loopback_ports=(), **kwargs):
        hdrs = headers or {}
        is_us = hdrs.get("X-Vantage-Region") == "US-DC" or str(hdrs.get("Accept-Language", "")).startswith("en-US")
        body = clean_html if is_us else cloaked_html
        return SimpleNamespace(text=body, status_code=200)

    monkeypatch.setattr("subnet.prober.http_prober.safe_fetch", _fetch)
    client, _ = _make_client(tmp_path / "solana_rpc")
    client.post(
        "/v1/scan",
        json={"url": "https://cloaked-sol.example/", "target_region": "APAC-ID", "live_probe": True},
    )
    for sol_method in (
        "solana_signTransaction",
        "solana_signAllTransactions",
        "solana_signAndSendTransaction",
        "solana_signMessage",
    ):
        ok_sol = client.post(
            "/v1/rpc",
            json={"id": 1, "method": sol_method, "params": [{"tx": "base64"}], "origin": "https://jup.ag"},
        )
        assert ok_sol.status_code == 200
        assert ok_sol.json()["blocked"] is False
        assert ok_sol.json()["verdict"] == "SAFE_PASS_VERIFIED_ORIGIN"

        blk_sol = client.post(
            "/v1/rpc",
            json={"id": 2, "method": sol_method, "params": [{"tx": "base64"}], "origin": "https://cloaked-sol.example"},
        )
        assert blk_sol.status_code == 200
        assert blk_sol.json()["blocked"] is True
        assert blk_sol.json()["error"]["code"] == -32000

    ext_dir = ROOT / "clients" / "extension"
    harness_js = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const inpageCode = fs.readFileSync(process.argv[1], "utf8");
const contentCode = fs.readFileSync(process.argv[2], "utf8");
const bgCode = fs.readFileSync(process.argv[3], "utf8");
const popupCode = fs.readFileSync(process.argv[4], "utf8");

function makeBgHarness(fetchImpl, initialStore) {
  const store = Object.assign({ apiBaseUrl: "https://gateway.sslip.io", region: "APAC-ID" }, initialStore || {});
  const msgListeners = [];
  const badges = [];
  const activatedListeners = [];
  const updatedListeners = [];
  const bgCtx = {
    URL,
    Date,
    Map,
    Set,
    Array,
    Object,
    String,
    Boolean,
    Number,
    Error,
    JSON,
    Promise,
    AbortController: typeof AbortController !== "undefined" ? AbortController : undefined,
    setTimeout,
    clearTimeout,
    encodeURIComponent,
    fetch: fetchImpl,
    chrome: {
      storage: {
        local: {
          async get(keys) {
            const out = {};
            for (const k of keys) out[k] = store[k];
            return out;
          },
          async set(patch) {
            Object.assign(store, patch);
          }
        }
      },
      action: {
        setBadgeText(v) { badges.push(v); },
        setBadgeBackgroundColor() {}
      },
      tabs: {
        onRemoved: { addListener() {} },
        onActivated: { addListener(fn) { activatedListeners.push(fn); } },
        onUpdated: { addListener(fn) { updatedListeners.push(fn); } }
      },
      runtime: {
        onMessage: {
          addListener(fn) { msgListeners.push(fn); }
        }
      }
    }
  };
  vm.runInNewContext(bgCode, bgCtx);
  function sendRuntimeMsg(msg, sender) {
    return new Promise((resolve) => {
      let responded = false;
      let keepOpen = false;
      for (const fn of msgListeners) {
        const ret = fn(msg, sender || {}, (resp) => {
          responded = true;
          resolve(resp);
        });
        if (ret === true) keepOpen = true;
      }
      if (!keepOpen && !responded) resolve(undefined);
    });
  }
  return { store, badges, activatedListeners, updatedListeners, sendRuntimeMsg };
}

function makeWindow(hrefVal, opts) {
  const options = opts || {};
  const listeners = new Map();
  const parsed = new URL(hrefVal);
  const win = {
    location: { origin: parsed.origin, href: hrefVal },
    Event: class Event { constructor(type) { this.type = type; } },
    CustomEvent: class CustomEvent { constructor(type, init) { this.type = type; this.detail = init && init.detail; } },
    setTimeout,
    clearTimeout,
    setInterval() { return 1; },
    clearInterval() {},
    Date,
    Uint8Array,
    addEventListener(type, fn, capture) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push({ fn, capture: Boolean(capture) });
    },
    removeEventListener(type, fn, capture) {
      const list = listeners.get(type) || [];
      listeners.set(type, list.filter((it) => it.fn !== fn || it.capture !== Boolean(capture)));
    },
    dispatchEvent(ev) {
      const list = (listeners.get(ev.type) || []).slice().sort((a, b) => Number(b.capture) - Number(a.capture));
      let stopped = false;
      ev.stopImmediatePropagation = () => { stopped = true; };
      for (const item of list) {
        if (stopped) break;
        item.fn(ev);
      }
      return true;
    },
    postMessage(data, _origin, transfer) {
      queueMicrotask(() => {
        const list = (listeners.get("message") || []).slice().sort((a, b) => Number(b.capture) - Number(a.capture));
        let stopped = false;
        const ev = {
          type: "message",
          source: win,
          data,
          ports: Array.isArray(transfer) ? transfer : [],
          stopImmediatePropagation() { stopped = true; }
        };
        for (const item of list) {
          if (stopped) break;
          item.fn(ev);
        }
      });
    }
  };
  win.window = win;
  win.top = options.isSubframe ? { otherTop: true } : win;
  return win;
}

(async () => {
  // 1. Subframe VANTAGE_CHECK_URL (sender.frameId = 3) cannot overwrite top-frame RISK badge/state
  const bg1 = makeBgHarness(async (url) => {
    const u = String(url);
    if (u.includes("evil.example")) {
      return { ok: true, status: 200, async json() { return { blocked: true, verdict: "BLOCKED_CLOAKED_DRAINER", drainer_signals: ["Permit2"] }; } };
    }
    return { ok: true, status: 200, async json() { return { blocked: false, verdict: "SAFE_PASS", cached: true }; } };
  });
  await bg1.sendRuntimeMsg(
    { type: "VANTAGE_CHECK_URL", url: "https://evil.example/claim" },
    { tab: { id: 42 }, frameId: 0 }
  );
  assert.strictEqual(bg1.badges[bg1.badges.length - 1].text, "RISK");

  const badgesBeforeSubframe = bg1.badges.length;
  const subRes = await bg1.sendRuntimeMsg(
    { type: "VANTAGE_CHECK_URL", url: "https://clean-iframe.example/widget" },
    { tab: { id: 42 }, frameId: 3 }
  );
  assert.strictEqual(subRes.ok, true);
  assert.strictEqual(bg1.badges.length, badgesBeforeSubframe, "Subframe must not mutate badge");

  const popupStatusAfterSubframe = await bg1.sendRuntimeMsg(
    { type: "VANTAGE_POPUP_STATUS", tabId: 42 },
    {}
  );
  assert.strictEqual(popupStatusAfterSubframe.state.check.blocked, true);
  assert.strictEqual(popupStatusAfterSubframe.state.url, "https://evil.example/claim");

  // content.js subframe does NOT call runPreClickCheck() when window !== window.top
  const subWin = makeWindow("https://clean-iframe.example/", { isSubframe: true });
  const contentCalls = [];
  vm.runInNewContext(contentCode, {
    window: subWin,
    document: { documentElement: { appendChild() {} }, getElementById() { return null; }, createElement() { return { style: {}, setAttribute() {}, appendChild() {}, addEventListener() {} }; } },
    chrome: { runtime: { lastError: null, sendMessage(m, cb) { contentCalls.push(m.type); if (cb) cb({ ok: true, data: { blocked: false } }); } } }
  });
  assert.strictEqual(contentCalls.includes("VANTAGE_CHECK_URL"), false);

  // 2. Fallback postMessage rejects mismatched bridgeSecret and accepts matching bridgeSecret
  const fbWin = makeWindow("https://fallback.example/app");
  // MessageChannel intentionally undefined to test fallback path
  const fbContentCalls = [];
  const fbContentCtx = {
    window: fbWin,
    document: { documentElement: { appendChild() {} }, getElementById() { return null; }, createElement() { return { style: {}, setAttribute() {}, appendChild() {}, addEventListener() {} }; } },
    chrome: {
      runtime: {
        lastError: null,
        sendMessage(m, cb) {
          fbContentCalls.push(m);
          if (m.type === "VANTAGE_CHECK_URL") cb({ ok: true, data: { blocked: false } });
          if (m.type === "VANTAGE_RPC_GUARD") cb({ ok: true, data: { blocked: false, allowed: true, verdict: "SAFE_PASS" } });
        }
      }
    }
  };
  fbWin.ethereum = Object.freeze({ async request() { return "0xfb_ok"; } });
  const fbInpageCtx = Object.assign({}, fbWin, { window: fbWin, top: fbWin });
  vm.runInNewContext(inpageCode, fbInpageCtx);
  vm.runInNewContext(contentCode, fbContentCtx);
  await new Promise((r) => setTimeout(r, 15));

  // Spoofed VANTAGE_RPC_CHECK without valid bridgeSecret must be ignored
  const beforeRpcCalls = fbContentCalls.filter((c) => c.type === "VANTAGE_RPC_GUARD").length;
  fbWin.postMessage({
    source: "vantage-guard-inpage",
    type: "VANTAGE_RPC_CHECK",
    requestId: "spoof_1",
    bridgeSecret: "wrong_secret_123",
    payload: { method: "eth_sendTransaction", params: [] }
  }, "*");
  fbWin.postMessage({
    source: "vantage-guard-inpage",
    type: "VANTAGE_RPC_CHECK",
    requestId: "spoof_2",
    payload: { method: "eth_sendTransaction", params: [] }
  }, "*");
  await new Promise((r) => setTimeout(r, 15));
  assert.strictEqual(fbContentCalls.filter((c) => c.type === "VANTAGE_RPC_GUARD").length, beforeRpcCalls);

  // Real call from wrapped provider includes valid bridgeSecret on fallback path
  const fbRes = await fbWin.ethereum.request({ method: "eth_sendTransaction", params: [{ to: "0x1", data: "0x" }] });
  assert.strictEqual(fbRes, "0xfb_ok");
  assert.strictEqual(fbContentCalls.filter((c) => c.type === "VANTAGE_RPC_GUARD").length, beforeRpcCalls + 1);

  // 3. All 8 canonical regions accepted by background.js
  for (const reg of ["APAC-ID", "APAC-SG", "APAC-VN", "EU-DE", "EU-GB", "US-DC", "US-EAST", "LATAM-BR"]) {
    const saveReg = await bg1.sendRuntimeMsg({ type: "VANTAGE_SAVE_SETTINGS", apiBaseUrl: "https://gateway.sslip.io", region: reg }, {});
    assert.strictEqual(saveReg.ok, true);
    assert.strictEqual(saveReg.settings.region, reg);
  }

  // 4. Plaintext non-loopback http:// with non-empty apiKey rejected without transmitting X-API-Key
  let remoteFetchCount = 0;
  const bgHttpKey = makeBgHarness(
    async () => { remoteFetchCount += 1; return { ok: true, status: 200, async json() { return {}; } }; },
    { apiBaseUrl: "http://remote-gateway.example:8080", apiKey: "super-secret-key" }
  );
  const saveInsecure = await bgHttpKey.sendRuntimeMsg(
    { type: "VANTAGE_SAVE_SETTINGS", apiBaseUrl: "http://remote-gateway.example:8080", region: "APAC-ID", apiKey: "super-secret-key" },
    {}
  );
  assert.strictEqual(saveInsecure.ok, false);
  assert.match(saveInsecure.error, /plaintext HTTP|Security error/i);

  const chkInsecure = await bgHttpKey.sendRuntimeMsg({ type: "VANTAGE_CHECK_URL", url: "https://dapp.example" }, { tab: { id: 1 } });
  assert.strictEqual(chkInsecure.ok, false);
  assert.strictEqual(remoteFetchCount, 0, "X-API-Key must NEVER be transmitted over plaintext non-loopback HTTP");

  const healthInsecure = await bgHttpKey.sendRuntimeMsg({ type: "VANTAGE_GET_HEALTH" }, {});
  assert.strictEqual(healthInsecure.online, false);
  assert.strictEqual(healthInsecure.status, "insecure");
  assert.strictEqual(remoteFetchCount, 0);

  // Loopback http://127.0.0.1 with apiKey IS allowed + VANTAGE_GET_HEALTH returns engine/latencyMs
  const bgLoopback = makeBgHarness(
    async () => ({ ok: true, status: 200, async json() { return { status: "ok", engine: "vantage-rs" }; } }),
    { apiBaseUrl: "http://127.0.0.1:8080", apiKey: "local-key" }
  );
  const healthOk = await bgLoopback.sendRuntimeMsg({ type: "VANTAGE_GET_HEALTH" }, {});
  assert.strictEqual(healthOk.online, true);
  assert.strictEqual(healthOk.engine, "vantage-rs");
  assert.strictEqual(typeof healthOk.latencyMs, "number");

  // 5. Default out-of-the-box advisory mode (failClosed: false) does NOT brick wallets when gateway is unreachable,
  //    while explicit strict mode (failClosed: true) blocks mutating RPC calls with -32000 and ok: false.
  const bgDownDefault = makeBgHarness(async () => { throw new Error("ECONNREFUSED"); });
  const rpcDefaultFailOpen = await bgDownDefault.sendRuntimeMsg(
    { type: "VANTAGE_RPC_GUARD", payload: { method: "eth_sendTransaction", params: [{ to: "0x1", data: "0x" }], origin: "https://dapp.example" } },
    { tab: { id: 2 } }
  );
  assert.strictEqual(rpcDefaultFailOpen.ok, true);
  assert.strictEqual(rpcDefaultFailOpen.data.allowed, true);
  assert.strictEqual(rpcDefaultFailOpen.data.blocked, false);
  assert.strictEqual(rpcDefaultFailOpen.data.failOpen, true);
  assert.strictEqual(rpcDefaultFailOpen.data.verdict, "FAIL_OPEN_ALLOW");
  assert.ok(Array.isArray(rpcDefaultFailOpen.data.warnings) && rpcDefaultFailOpen.data.warnings.length >= 1);
  assert.strictEqual(bgDownDefault.badges[bgDownDefault.badges.length - 1].text, "OFF");
  const defaultDownStatus = await bgDownDefault.sendRuntimeMsg({ type: "VANTAGE_POPUP_STATUS", tabId: 2 }, {});
  assert.strictEqual(defaultDownStatus.settings.failClosed, false);
  assert.match(defaultDownStatus.state.gatewayError, /Gateway unreachable/i);
  assert.strictEqual(defaultDownStatus.guardHistory[0].verdict, "FAIL_OPEN_ALLOW");
  // Fail-open never covers an origin the built-in lure check already recognises.
  const rpcOfflineLure = await bgDownDefault.sendRuntimeMsg(
    { type: "VANTAGE_RPC_GUARD", payload: { method: "eth_sendTransaction", params: [{ to: "0x1", data: "0x" }], origin: "https://metamask-claim.example" } },
    { tab: { id: 3 } }
  );
  assert.strictEqual(rpcOfflineLure.ok, true);
  assert.strictEqual(rpcOfflineLure.data.blocked, true);
  assert.strictEqual(rpcOfflineLure.data.verdict, "BLOCKED_PHISHING_RISK");
  assert.strictEqual(bgDownDefault.badges[bgDownDefault.badges.length - 1].text, "BLK");

  const bgStrictFailClosed = makeBgHarness(
    async () => { throw new Error("ECONNREFUSED"); },
    { failClosed: true }
  );
  const rpcStrictFail = await bgStrictFailClosed.sendRuntimeMsg(
    { type: "VANTAGE_RPC_GUARD", payload: { method: "eth_sendTransaction", params: [{ to: "0x1", data: "0x" }], origin: "https://dapp.example" } },
    { tab: { id: 2 } }
  );
  assert.strictEqual(rpcStrictFail.ok, false);
  assert.strictEqual(bgStrictFailClosed.badges[bgStrictFailClosed.badges.length - 1].text, "OFF");
  const strictDownStatus = await bgStrictFailClosed.sendRuntimeMsg({ type: "VANTAGE_POPUP_STATUS", tabId: 2 }, {});
  assert.strictEqual(strictDownStatus.settings.failClosed, true);
  assert.strictEqual(strictDownStatus.guardHistory[0].verdict, "FAIL_CLOSED_BLOCK");

  // Wire inpage -> content -> background to verify -32000 strict block vs non-bricking advisory pass
  async function runProviderThroughBg(bgHarness) {
    const pWin = makeWindow("https://wallet-flow.example/app");
    pWin.ethereum = Object.freeze({ async request(args) { return "tx:" + args.method; } });
    const pContentCtx = {
      window: pWin,
      document: { documentElement: { appendChild() {} }, getElementById() { return null; }, createElement() { return { style: {}, setAttribute() {}, appendChild() {}, addEventListener() {} }; } },
      chrome: {
        runtime: {
          lastError: null,
          sendMessage(m, cb) {
            bgHarness.sendRuntimeMsg(m, { tab: { id: 12 }, frameId: 0 }).then((res) => cb(res));
          }
        }
      }
    };
    vm.runInNewContext(inpageCode, Object.assign({}, pWin, { window: pWin, top: pWin }));
    vm.runInNewContext(contentCode, pContentCtx);
    await new Promise((r) => setTimeout(r, 15));
    return pWin.ethereum.request({ method: "eth_sendTransaction", params: [{ to: "0x1", data: "0x" }] });
  }
  assert.strictEqual(await runProviderThroughBg(bgDownDefault), "tx:eth_sendTransaction");
  await assert.rejects(
    runProviderThroughBg(bgStrictFailClosed),
    (err) => err && err.code === -32000
  );

  // 6. VANTAGE_SET_OVERRIDE / VANTAGE_CLEAR_OVERRIDE / VANTAGE_CLEAR_HISTORY security + 5m TTL + guardHistory
  let rpcServerCalls = 0;
  const bgOvr = makeBgHarness(async (url) => {
    if (String(url).includes("/api/check")) return { ok: false, status: 503, async json() { return {}; } };
    rpcServerCalls += 1;
    return { ok: true, status: 200, async json() { return { blocked: true, reasons: ["Cloaked origin"] }; } };
  });
  const ovrFromTab = await bgOvr.sendRuntimeMsg(
    { type: "VANTAGE_SET_OVERRIDE", origin: "https://dapp.example" },
    { tab: { id: 5 } }
  );
  assert.strictEqual(ovrFromTab.ok, false);
  assert.match(ovrFromTab.error, /Forbidden/i);

  const clrFromTab = await bgOvr.sendRuntimeMsg(
    { type: "VANTAGE_CLEAR_OVERRIDE", origin: "https://dapp.example" },
    { tab: { id: 5 } }
  );
  assert.strictEqual(clrFromTab.ok, false);

  const ovrPopup = await bgOvr.sendRuntimeMsg(
    { type: "VANTAGE_SET_OVERRIDE", origin: "https://dapp.example/swap" },
    {}
  );
  assert.strictEqual(ovrPopup.ok, true);
  assert.strictEqual(ovrPopup.override.origin, "https://dapp.example");
  const ttlMs = ovrPopup.override.expiresAt - ovrPopup.override.createdAt;
  assert.strictEqual(ttlMs, 5 * 60 * 1000);

  const rpcWhileOverridden = await bgOvr.sendRuntimeMsg(
    { type: "VANTAGE_RPC_GUARD", payload: { method: "eth_sendTransaction", params: [], origin: "https://dapp.example/claim" } },
    { tab: { id: 5 } }
  );
  assert.strictEqual(rpcWhileOverridden.ok, true);
  assert.strictEqual(rpcWhileOverridden.data.allowed, true);
  assert.strictEqual(rpcWhileOverridden.data.overridden, true);
  assert.strictEqual(rpcServerCalls, 0);
  assert.ok(Array.isArray(bgOvr.store.guardHistory) && bgOvr.store.guardHistory.length === 1);
  assert.strictEqual(bgOvr.store.guardHistory[0].verdict, "OVERRIDDEN");

  await bgOvr.sendRuntimeMsg({ type: "VANTAGE_CLEAR_OVERRIDE", origin: "https://dapp.example" }, {});
  const rpcAfterClear = await bgOvr.sendRuntimeMsg(
    { type: "VANTAGE_RPC_GUARD", payload: { method: "eth_sendTransaction", params: [], origin: "https://dapp.example" } },
    { tab: { id: 5 } }
  );
  assert.strictEqual(rpcAfterClear.data.blocked, true);
  assert.strictEqual(rpcServerCalls, 1);

  const clrHist = await bgOvr.sendRuntimeMsg({ type: "VANTAGE_CLEAR_HISTORY" }, {});
  assert.strictEqual(clrHist.ok, true);
  assert.strictEqual(bgOvr.store.guardHistory.length, 0);

  // 7. Multi-provider (ethereum.providers[], rabby, okxwallet, coinbaseWalletExtension, phantom.ethereum), wallet_requestPermissions, and Solana providers
  const { MessageChannel } = require("worker_threads");
  const mwWin = makeWindow("https://multiwallet.example/app");
  mwWin.MessageChannel = MessageChannel;
  const subProv1 = Object.freeze({ isMetaMask: true, async request(a) { return "sub1:" + a.method; } });
  const subProv2 = { isRabby: true, async request(a) { return "sub2:" + a.method; } };
  mwWin.ethereum = { providers: [subProv1, subProv2], async request(a) { return "eth:" + a.method; } };
  mwWin.rabby = Object.freeze({ async request(a) { return "rabby:" + a.method; } });
  mwWin.okxwallet = { async request(a) { return "okx:" + a.method; } };
  mwWin.coinbaseWalletExtension = { async request(a) { return "cb:" + a.method; } };
  const solCalls = [];
  mwWin.solana = Object.freeze({
    async signTransaction(tx) { solCalls.push({ kind: "signTransaction", tx }); return "sig_tx"; },
    async signAllTransactions(txs) { solCalls.push({ kind: "signAllTransactions", count: txs.length }); return ["sig_all"]; },
    async signAndSendTransaction(tx) { solCalls.push({ kind: "signAndSendTransaction", tx }); return { signature: "sig_send" }; },
    async signMessage(msg) { solCalls.push({ kind: "signMessage", len: msg.length }); return { signature: new Uint8Array([1]) }; }
  });
  mwWin.phantom = {
    ethereum: Object.freeze({ async request(a) { return "ph_eth:" + a.method; } }),
    solana: { async signTransaction(tx) { return "ph_sol"; } }
  };
  mwWin.solflare = { async signMessage(m) { return "sf_sol"; } };

  let mwBlockMode = true;
  const mwSeenMethods = [];
  const mwDoc = {
    documentElement: { appendChild() {} },
    getElementById() { return null; },
    createElement() { return { style: {}, setAttribute() {}, appendChild() {}, addEventListener() {} }; }
  };
  const mwContentCtx = {
    window: mwWin,
    document: mwDoc,
    chrome: {
      runtime: {
        lastError: null,
        sendMessage(m, cb) {
          if (m.type === "VANTAGE_CHECK_URL") cb({ ok: true, data: { blocked: false } });
          if (m.type === "VANTAGE_RPC_GUARD") {
            mwSeenMethods.push(m.payload.method);
            if (mwBlockMode) {
              cb({ ok: true, data: { blocked: true, reasons: ["Blocked in multi-wallet test"] } });
            } else {
              cb({ ok: true, data: { blocked: false, allowed: true, verdict: "SAFE_PASS" } });
            }
          }
        }
      }
    }
  };
  vm.createContext(mwWin);
  vm.runInContext(inpageCode, mwWin);
  vm.runInNewContext(contentCode, mwContentCtx);
  await new Promise((r) => setTimeout(r, 15));

  // Blocked mode intercepts ethereum.providers[], wallet globals, wallet_requestPermissions, and Solana with -32000
  await assert.rejects(() => mwWin.ethereum.providers[0].request({ method: "eth_sendTransaction", params: [] }), (e) => e && e.code === -32000);
  await assert.rejects(() => mwWin.ethereum.providers[1].request({ method: "wallet_requestPermissions", params: [{ eth_accounts: {} }] }), (e) => e && e.code === -32000);
  await assert.rejects(() => mwWin.rabby.request({ method: "eth_sign", params: [] }), (e) => e && e.code === -32000);
  await assert.rejects(() => mwWin.okxwallet.request({ method: "personal_sign", params: [] }), (e) => e && e.code === -32000);
  await assert.rejects(() => mwWin.coinbaseWalletExtension.request({ method: "eth_sendTransaction", params: [] }), (e) => e && e.code === -32000);
  await assert.rejects(() => mwWin.phantom.ethereum.request({ method: "eth_sendTransaction", params: [] }), (e) => e && e.code === -32000);
  await assert.rejects(() => mwWin.solana.signTransaction({ feePayer: "abc" }), (e) => e && e.code === -32000);
  await assert.rejects(() => mwWin.solana.signAllTransactions([{ a: 1 }]), (e) => e && e.code === -32000);
  await assert.rejects(() => mwWin.solana.signAndSendTransaction({ a: 1 }), (e) => e && e.code === -32000);
  await assert.rejects(() => mwWin.solana.signMessage(new Uint8Array([1, 2, 3])), (e) => e && e.code === -32000);
  await assert.rejects(() => mwWin.phantom.solana.signTransaction({ a: 1 }), (e) => e && e.code === -32000);
  await assert.rejects(() => mwWin.solflare.signMessage(new Uint8Array([4])), (e) => e && e.code === -32000);
  assert.strictEqual(solCalls.length, 0);

  // Allowed mode passes through to Solana & EVM providers cleanly
  mwBlockMode = false;
  assert.strictEqual(await mwWin.solana.signTransaction({ feePayer: "clean" }), "sig_tx");
  assert.strictEqual(await mwWin.ethereum.providers[1].request({ method: "wallet_requestPermissions", params: [{ eth_accounts: {} }] }), "sub2:wallet_requestPermissions");
  assert.strictEqual(solCalls.length, 1);
  assert.ok(mwSeenMethods.includes("solana_signTransaction"));
  assert.ok(mwSeenMethods.includes("wallet_requestPermissions"));

  // 8. popup.js renders SAFE for uncached SAFE_PASS verdict + handles health, history, override, failClosed toggle
  function makeMockEl(id) {
    return {
      id,
      textContent: "",
      className: "",
      value: "",
      checked: true,
      hidden: false,
      disabled: false,
      firstChild: null,
      children: [],
      listeners: {},
      appendChild(c) { this.children.push(c); if (!this.firstChild) this.firstChild = c; },
      removeChild(c) { this.children = this.children.filter((x) => x !== c); this.firstChild = this.children[0] || null; },
      addEventListener(t, fn) { this.listeners[t] = fn; }
    };
  }
  const elements = {};
  for (const id of [
    "health-pill", "status-pill", "tab-url", "risk-score", "cloaking-delta", "exec-mode",
    "signals-wrap", "alerts-list", "history-list", "clear-history-btn", "override-status",
    "override-btn", "revoke-override-btn", "region-select", "gateway-url", "api-key",
    "fail-closed-toggle", "fail-open-warning", "scan-btn", "save-btn", "feedback"
  ]) {
    elements[id] = makeMockEl(id);
  }
  const popupCtx = {
    Date,
    Number,
    String,
    Boolean,
    Array,
    setInterval() { return 1; },
    clearInterval() {},
    window: { addEventListener() {} },
    document: {
      getElementById(id) { return elements[id] || null; },
      createElement(tag) { return makeMockEl(tag); }
    },
    chrome: {
      tabs: {
        async query() { return [{ id: 10, url: "https://clean-uncached.example/" }]; }
      },
      runtime: {
        lastError: null,
        sendMessage(msg, cb) {
          if (msg.type === "VANTAGE_GET_HEALTH") {
            cb({ ok: true, online: true, status: "ok", engine: "vantage-rs", latencyMs: 7 });
            return;
          }
          if (msg.type === "VANTAGE_POPUP_STATUS") {
            cb({
              ok: true,
              settings: { apiBaseUrl: "http://127.0.0.1:8080", region: "EU-GB", apiKey: "", failClosed: true },
              state: {
                url: "https://clean-uncached.example/",
                check: { blocked: false, cached: false, verdict: "SAFE_PASS", risk_score: 0.0, cloaking_delta: 0.0, execution_mode: "validator_consensus" },
                alerts: []
              },
              guardHistory: [{ timestamp: "2026-12-08T10:00:00.000Z", origin: "https://evil.example", method: "eth_sign", verdict: "BLOCKED", reason: "Blind raw message signing" }],
              activeOverride: null
            });
          }
        }
      }
    }
  };
  vm.runInNewContext(popupCode, popupCtx);
  await new Promise((r) => setTimeout(r, 15));
  assert.strictEqual(elements["status-pill"].textContent, "SAFE");
  assert.strictEqual(elements["status-pill"].className, "pill pill-safe");
  assert.match(elements["health-pill"].textContent, /^Online$/);
  assert.strictEqual(elements["region-select"].value, "EU-GB");
  assert.strictEqual(elements["history-list"].children.length, 1);
})().then(
  () => process.exit(0),
  (err) => {
    console.error(err);
    process.exit(1);
  }
);
"""
    subprocess.run(
        [
            node_exe,
            "-e",
            harness_js,
            str(ext_dir / "inpage.js"),
            str(ext_dir / "content.js"),
            str(ext_dir / "background.js"),
            str(ext_dir / "popup.js"),
        ],
        check=True,
    )


def test_post_v1_rpc_solana_presign_guard_parity(tmp_path: Path) -> None:
    client, db_path = _make_client(tmp_path, "solana_guard.db")
    # Seed DB via /v1/check so SQLite tables exist, then insert a cloaked Solana origin
    client.get("/v1/check", params={"url": "https://seed.example"})
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            INSERT INTO scans (
                domain, sanitized_url, target_region, is_cloaked, status_class,
                cloaking_delta, risk_score, drainer_signals, us_dc_json, regional_json, evidence_hash,
                probe_source, execution_mode, is_simulated, first_seen_at, last_seen_at, scan_count
            ) VALUES (?, ?, ?, 1, 'cloaked_malicious', 0.94, 0.95, ?, '{}', '{}', ?, 'http_prober', 'validator_consensus', 0, '2026-12-08T00:00:00Z', '2026-12-08T00:00:00Z', 1)
            """,
            (
                "cloaked-sol.example",
                "https://cloaked-sol.example/",
                "APAC-SG",
                json.dumps(["solana_drainer"]),
                "ab" * 32,
            ),
        )
        conn.commit()
    finally:
        conn.close()

    # 1. solana_signAllTransactions and solana:signAllTransactions on unverified origin -> BLOCKED (-32000)
    for method in ("solana_signAllTransactions", "solana:signAllTransactions"):
        res = client.post(
            "/v1/rpc",
            json={
                "id": 1,
                "method": method,
                "origin": "https://sol-claim.example",
                "params": [{"transactions": ["tx1", "tx2"]}],
            },
        )
        assert res.status_code == 200
        body = res.json()
        assert body["allowed"] is False
        assert body["blocked"] is True
        assert body["verdict"] == "BLOCKED"
        assert body["error"]["code"] == -32000

    # 2. solana_signAndSendTransaction and solana:signAndSendTransaction on unverified origin -> BLOCKED (-32000)
    for method in ("solana_signAndSendTransaction", "solana:signAndSendTransaction"):
        res = client.post(
            "/v1/rpc",
            json={
                "id": 2,
                "method": method,
                "origin": "https://sol-claim.example",
                "params": [{"transaction": "base64tx"}],
            },
        )
        assert res.status_code == 200
        body = res.json()
        assert body["allowed"] is False
        assert body["blocked"] is True
        assert body["verdict"] == "BLOCKED"
        assert body["error"]["code"] == -32000

    # 3. solana_signTransaction on verified Solana DeFi origins -> SAFE_PASS_VERIFIED_ORIGIN
    for origin in (
        "https://jup.ag",
        "https://raydium.io",
        "https://orca.so",
        "https://marinade.finance",
        "https://tensor.trade",
        "https://magiceden.io",
    ):
        res = client.post(
            "/v1/rpc",
            json={
                "id": 3,
                "method": "solana_signTransaction",
                "origin": origin,
                "params": [{"transaction": "swap_tx_payload"}],
            },
        )
        assert res.status_code == 200
        body = res.json()
        assert body["allowed"] is True
        assert body["blocked"] is False
        assert body["verdict"] == "SAFE_PASS_VERIFIED_ORIGIN"

    # 4. Verified origin with SetAuthority marker -> BLOCKED (-32000)
    verified_hijack = client.post(
        "/v1/rpc",
        json={
            "id": 4,
            "method": "solana_signTransaction",
            "origin": "https://jup.ag",
            "params": [{"instructions": ["SetAuthority"]}],
        },
    ).json()
    assert verified_hijack["allowed"] is False
    assert verified_hijack["blocked"] is True
    assert verified_hijack["error"]["code"] == -32000

    # 5. Unknown origin solana_signTransaction with SetAuthority cue -> BLOCKED (-32000)
    unverified_drain = client.post(
        "/v1/rpc",
        json={
            "id": 5,
            "method": "solana_signTransaction",
            "origin": "https://sol-claim.example",
            "params": [{"instructions": ["SetAuthority"]}],
        },
    ).json()
    assert unverified_drain["allowed"] is False
    assert unverified_drain["blocked"] is True
    assert unverified_drain["error"]["code"] == -32000

    # 6. Unknown origin clean solana_signTransaction -> WARNING / allowed: True
    unverified_warn = client.post(
        "/v1/rpc",
        json={
            "id": 6,
            "method": "solana:signTransaction",
            "origin": "https://unknown-sol.example",
            "params": [{"transaction": "opaque_single_tx"}],
        },
    ).json()
    assert unverified_warn["allowed"] is True
    assert unverified_warn["blocked"] is False
    assert unverified_warn["verdict"] == "WARNING"
    assert len(unverified_warn["warnings"]) >= 1

    # 7. Unknown origin solana_signMessage phishing cue -> BLOCKED (-32000); clean -> WARNING
    msg_phish = client.post(
        "/v1/rpc",
        json={
            "id": 7,
            "method": "solana_signMessage",
            "origin": "https://sol-claim.example",
            "params": [{"message": "Enter your recovery phrase to claim airdrop"}],
        },
    ).json()
    assert msg_phish["allowed"] is False
    assert msg_phish["blocked"] is True
    assert msg_phish["error"]["code"] == -32000

    msg_warn = client.post(
        "/v1/rpc",
        json={
            "id": 8,
            "method": "solana:signMessage",
            "origin": "https://unknown-sol.example",
            "params": [{"message": "Sign in to Solana forum nonce 42"}],
        },
    ).json()
    assert msg_warn["allowed"] is True
    assert msg_warn["blocked"] is False
    assert msg_warn["verdict"] == "WARNING"

    # 8. Flagged cloaked origin + Solana method -> BLOCKED (-32000) citing origin and method
    cloaked_sol = client.post(
        "/v1/rpc",
        json={
            "id": 9,
            "method": "solana_signTransaction",
            "origin": "https://cloaked-sol.example",
            "region": "APAC-SG",
            "params": [{"transaction": "opaque_tx"}],
        },
    ).json()
    assert cloaked_sol["allowed"] is False
    assert cloaked_sol["blocked"] is True
    assert cloaked_sol["error"]["code"] == -32000
    assert "cloaked-sol.example" in cloaked_sol["error"]["message"]
    assert "solana_signTransaction" in cloaked_sol["error"]["message"]


def test_wave_d_symmetric_unlisted_defi_not_cloaked_and_runtime_secret_isolated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    defi_html = (
        "<!doctype html><html><head><title>New DeFi DEX</title>"
        '<script src="/assets/sdk.js"></script></head><body>'
        "<script>const p='Permit2'; window.ethereum.request({method:'eth_sendTransaction'});</script>"
        "</body></html>"
    )
    clean_html = "<!doctype html><html><head><title>Docs</title></head><body><p>Welcome docs.</p></body></html>"

    async def _fetch_live(url: str, headers=None, allow_loopback_ports=(), **kwargs):
        hdrs = headers or {}
        is_us = hdrs.get("X-Vantage-Region") == "US-DC" or str(hdrs.get("Accept-Language", "")).startswith("en-US")
        if "cloaked-drainer.example" in url and is_us:
            return SimpleNamespace(text=clean_html, status_code=200, latency_ms=18.0)
        return SimpleNamespace(text=defi_html, status_code=200, latency_ms=22.0)

    monkeypatch.setattr("subnet.prober.http_prober.safe_fetch", _fetch_live)
    client, _ = _make_client(tmp_path / "sym_unlisted")

    # 1. Unlisted symmetric DeFi frontend -> NOT falsely flagged as CLOAKED
    sym_res = client.post(
        "/v1/scan",
        json={"url": "https://new-defi-dex.example/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert sym_res.status_code == 200
    sym_body = sym_res.json()
    assert sym_body["is_cloaked"] is False
    assert sym_body["status_class"] == "clean"
    assert sym_body["cloaking_delta"] == 0.0
    assert "Permit2" in sym_body["diff"]["regional_vantage"].get("detected_web3_surface", [])

    # 2. Geo-cloaked drainer (US-DC clean decoy, APAC-ID Permit2) -> FLAGGED as cloaked_malicious
    clk_res = client.post(
        "/v1/scan",
        json={"url": "https://cloaked-drainer.example/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert clk_res.status_code == 200
    clk_body = clk_res.json()
    assert clk_body["is_cloaked"] is True
    assert clk_body["status_class"] == "cloaked_malicious"
    assert "Permit2" in clk_body["drainer_signals"]

    # 3. Validator runtime_witness_secret isolation from witness_secret
    from subnet.validator import BaseValidator

    val_iso = BaseValidator(
        hmac_secret="h-sec",
        witness_secret="canary-only-secret",
        runtime_witness_secret="runtime-only-secret",
    )
    assert val_iso.witness_secret == "canary-only-secret"
    assert val_iso.runtime_witness_secret == "runtime-only-secret"


def test_extension_mv3_v03_upgrades_timeout_solana_b64_rich_verdict_and_popup() -> None:
    """Verify MV3 v0.3 upgrades: timeout race fail-open, -32000 data, Solana base64 serialization,
    rich Tier-0/1 banner & popup rendering, Cloak Aperture SVG, no cache_miss flash, quick check 422, key quota."""
    import re

    ext_dir = ROOT / "clients" / "extension"
    manifest = json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))
    assert "EIP-1193" in manifest["description"]
    assert "EIP-6963" in manifest["description"]
    assert "Solana" in manifest["description"]

    popup_html = (ext_dir / "popup.html").read_text(encoding="utf-8")
    # Cloak Aperture SVG replaces old V+dot SVG
    assert "M14 22L31 56" not in popup_html
    assert "M40 24.8 L44.9 41.0 L40 57.2 L35.1 41.0 Z" in popup_html
    assert "ca-orange-rim" in popup_html
    # No raw cache_miss flash in initial HTML
    assert ">cache_miss<" not in popup_html
    # Empty-by-default Quick URL Check input
    assert 'id="quick-url-input"' in popup_html
    assert 'value=""' in popup_html
    # Strict pill, verify key button, and explorer links present
    assert 'id="strict-pill"' in popup_html
    assert 'id="verify-key-btn"' in popup_html
    assert "workbench?tab=inspector" in popup_html
    assert "test.finney.opentensor.ai" in popup_html
    assert "VantageThreatRegistry.sol" in popup_html

    # Confirm inpage timeout > background RPC timeout
    inpage_src = (ext_dir / "inpage.js").read_text(encoding="utf-8")
    bg_src = (ext_dir / "background.js").read_text(encoding="utf-8")
    m_in = re.search(r"const\s+RPC_TIMEOUT_MS\s*=\s*(\d+)", inpage_src)
    m_bg = re.search(r"const\s+RPC_TIMEOUT_MS\s*=\s*(\d+)", bg_src)
    assert m_in and m_bg
    assert int(m_in.group(1)) > int(m_bg.group(1)), "inpage RPC_TIMEOUT_MS must exceed background RPC_TIMEOUT_MS"

    node_exe = shutil.which("node")
    if not node_exe:
        pytest.skip("Node.js is required for MV3 v0.3 VM harness")

    harness_js = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");
const { MessageChannel } = require("worker_threads");

const inpageCode = fs.readFileSync(process.argv[1], "utf8");
const contentCode = fs.readFileSync(process.argv[2], "utf8");
const bgCode = fs.readFileSync(process.argv[3], "utf8");
const popupCode = fs.readFileSync(process.argv[4], "utf8");

function makeBgHarness(fetchImpl, initialStore) {
  const store = Object.assign({ apiBaseUrl: "https://gateway.sslip.io", region: "APAC-ID", failClosed: false }, initialStore || {});
  const msgListeners = [];
  const bgCtx = {
    URL, Date, Map, Set, Array, Object, String, Boolean, Number, Error, JSON, Promise,
    AbortController, setTimeout, clearTimeout, encodeURIComponent,
    fetch: fetchImpl,
    chrome: {
      storage: {
        local: {
          async get(keys) { const out = {}; for (const k of keys) out[k] = store[k]; return out; },
          async set(patch) { Object.assign(store, patch); }
        }
      },
      action: { setBadgeText() {}, setBadgeBackgroundColor() {} },
      tabs: { onRemoved: { addListener() {} }, onActivated: { addListener() {} }, onUpdated: { addListener() {} } },
      runtime: { onMessage: { addListener(fn) { msgListeners.push(fn); } } }
    }
  };
  vm.runInNewContext(bgCode, bgCtx);
  function sendRuntimeMsg(msg, sender) {
    return new Promise((resolve) => {
      let responded = false;
      let keepOpen = false;
      for (const fn of msgListeners) {
        const ret = fn(msg, sender || {}, (resp) => { responded = true; resolve(resp); });
        if (ret === true) keepOpen = true;
      }
      if (!keepOpen && !responded) resolve(undefined);
    });
  }
  return { store, sendRuntimeMsg };
}

function makeWindow(hrefVal) {
  const listeners = new Map();
  const parsed = new URL(hrefVal);
  const win = {
    location: { origin: parsed.origin, href: hrefVal },
    MessageChannel,
    Event: class Event { constructor(type) { this.type = type; } },
    CustomEvent: class CustomEvent { constructor(type, init) { this.type = type; this.detail = init && init.detail; } },
    setTimeout, clearTimeout,
    setInterval() { return 1; }, clearInterval() {},
    Date, Uint8Array,
    addEventListener(type, fn, capture) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push({ fn, capture: Boolean(capture) });
    },
    removeEventListener(type, fn, capture) {
      const list = listeners.get(type) || [];
      listeners.set(type, list.filter((it) => it.fn !== fn || it.capture !== Boolean(capture)));
    },
    dispatchEvent(ev) {
      const list = (listeners.get(ev.type) || []).slice().sort((a, b) => Number(b.capture) - Number(a.capture));
      let stopped = false;
      ev.stopImmediatePropagation = () => { stopped = true; };
      for (const item of list) { if (stopped) break; item.fn(ev); }
      return true;
    },
    postMessage(data, _origin, transfer) {
      queueMicrotask(() => {
        const list = (listeners.get("message") || []).slice().sort((a, b) => Number(b.capture) - Number(a.capture));
        let stopped = false;
        const ev = { type: "message", source: win, data, ports: Array.isArray(transfer) ? transfer : [], stopImmediatePropagation() { stopped = true; } };
        for (const item of list) { if (stopped) break; item.fn(ev); }
      });
    }
  };
  win.window = win;
  win.top = win;
  return win;
}

function makeCaptureDoc() {
  const bannerLines = [];
  let bannerEl = null;
  function makeNode(tag) {
    const node = {
      tag,
      id: "",
      style: {},
      children: [],
      firstChild: null,
      _text: "",
      get textContent() { return this._text; },
      set textContent(v) { this._text = String(v); bannerLines.push(String(v)); },
      setAttribute() {},
      addEventListener() {},
      appendChild(c) {
        this.children.push(c);
        if (!this.firstChild) this.firstChild = c;
        if (c.id === "vantage-guard-warning-banner") bannerEl = c;
      },
      removeChild(c) {
        this.children = this.children.filter((x) => x !== c);
        this.firstChild = this.children[0] || null;
      }
    };
    return node;
  }
  return {
    bannerLines,
    doc: {
      documentElement: makeNode("html"),
      getElementById(id) { return bannerEl && bannerEl.id === id ? bannerEl : null; },
      createElement(tag) { return makeNode(tag); }
    }
  };
}

(async () => {
  // 1. Timeout AbortError in background.js fails OPEN cleanly when failClosed=false (inpage does NOT abort early)
  const bgAbort = makeBgHarness(async () => {
    const err = new Error("The operation was aborted");
    err.name = "AbortError";
    throw err;
  }, { failClosed: false });
  const abortWin = makeWindow("https://timeout-failopen.example/app");
  abortWin.ethereum = Object.freeze({ async request(args) { return "allowed:" + args.method; } });
  const { doc: abortDoc } = makeCaptureDoc();
  vm.createContext(abortWin);
  vm.runInContext(inpageCode, abortWin);
  vm.runInNewContext(contentCode, {
    window: abortWin,
    document: abortDoc,
    chrome: {
      runtime: {
        lastError: null,
        sendMessage(m, cb) { bgAbort.sendRuntimeMsg(m, { tab: { id: 1 }, frameId: 0 }).then(cb); }
      }
    }
  });
  await new Promise((r) => setTimeout(r, 15));
  const failOpenOut = await abortWin.ethereum.request({ method: "eth_sendTransaction", params: [{ to: "0x1", data: "0x" }] });
  assert.strictEqual(failOpenOut, "allowed:eth_sendTransaction");

  // 2. Solana Transaction, VersionedTransaction, Uint8Array base64 serialization + rich -32000 data + content.js banner
  const capturedRpcPayloads = [];
  const solWin = makeWindow("https://sol-dapp.example/claim");
  solWin.solana = {
    async signTransaction(tx) { return "signed_single"; },
    async signAllTransactions(txs) { return ["signed_all"]; },
    async signMessage(msg) { return { signature: msg }; }
  };
  const { doc: solDoc, bannerLines } = makeCaptureDoc();
  let blockRich = false;
  vm.createContext(solWin);
  vm.runInContext(inpageCode, solWin);
  vm.runInNewContext(contentCode, {
    window: solWin,
    document: solDoc,
    chrome: {
      runtime: {
        lastError: null,
        sendMessage(m, cb) {
          if (m.type === "VANTAGE_CHECK_URL") { cb({ ok: true, data: { blocked: false } }); return; }
          if (m.type === "VANTAGE_RPC_GUARD") {
            capturedRpcPayloads.push(m.payload);
            if (blockRich) {
              cb({
                ok: true,
                data: {
                  blocked: true,
                  verdict: "BLOCKED",
                  reasons: ["SPL SetAuthority hijack detected"],
                  tier_executed: "tier0_local_sim",
                  simulation: { mode: "litesvm", reverted: false },
                  state_diff: [{ asset: "USDC", delta: "-100% authority transfer", authority: "7xKXtg2CW87d" }],
                  intent_mismatch: { detected: true, summary: "Claimed airdrop swap, simulated SetAuthority drain" },
                  domainless_firewall: { address_poisoning_detected: true, matched_counterparty: "7xKX...gAsU" },
                  registry_commitment: { report_id: "0x71c40928e5a13d84", domain_hash: "0x4e7a2190c3b85f12", cloaking_delta_bps: 9340 }
                }
              });
            } else {
              cb({ ok: true, data: { blocked: false, allowed: true, verdict: "SAFE_PASS" } });
            }
          }
        }
      }
    }
  });
  await new Promise((r) => setTimeout(r, 15));

  const legacyTx = {
    feePayer: { toBase58() { return "FeePayer11111111111111111111111111111111111"; } },
    recentBlockhash: "Blockhash111",
    instructions: [{ programId: "Tokenkeg" }],
    serialize(opts) {
      assert.strictEqual(opts.requireAllSignatures, false);
      assert.strictEqual(opts.verifySignatures, false);
      return new Uint8Array([1, 2, 3, 4]); // AQIDBA==
    }
  };
  const versionedTx = {
    version: 0,
    message: { recentBlockhash: "V0Hash", compiledInstructions: [{}, {}] },
    serialize(opts) {
      if (opts) throw new Error("VersionedTransaction.serialize takes no args");
      return new Uint8Array([5, 6, 7]); // BQYH
    }
  };

  assert.strictEqual(await solWin.solana.signTransaction(legacyTx), "signed_single");
  const pSingle = capturedRpcPayloads[capturedRpcPayloads.length - 1];
  assert.strictEqual(pSingle.method, "solana_signTransaction");
  assert.strictEqual(pSingle.params[0].serialized_tx_b64, "AQIDBA==");
  assert.deepStrictEqual(pSingle.params[0].transactions_b64, ["AQIDBA=="]);
  assert.strictEqual(pSingle.params[0].feePayer, "FeePayer11111111111111111111111111111111111");
  assert.strictEqual(pSingle.params[0].instructionCount, 1);

  assert.deepStrictEqual(await solWin.solana.signAllTransactions([legacyTx, versionedTx]), ["signed_all"]);
  const pBatch = capturedRpcPayloads[capturedRpcPayloads.length - 1];
  assert.strictEqual(pBatch.method, "solana_signAllTransactions");
  assert.deepStrictEqual(pBatch.params[0].transactions_b64, ["AQIDBA==", "BQYH"]);
  assert.strictEqual(pBatch.params[0].transactions[1].type, "VersionedTransaction");

  await solWin.solana.signMessage(new Uint8Array([10, 20, 30])); // ChQe
  const pMsg = capturedRpcPayloads[capturedRpcPayloads.length - 1];
  assert.strictEqual(pMsg.params[0].serialized_tx_b64, "ChQe");

  // Rich blocked verdict returns -32000 with full data & renders rich banner lines in content.js
  blockRich = true;
  await assert.rejects(
    () => solWin.solana.signTransaction(legacyTx),
    (err) => {
      assert.strictEqual(err.code, -32000);
      assert.strictEqual(err.data.source, "vantage-guard");
      assert.strictEqual(err.data.verdict, "BLOCKED");
      assert.strictEqual(err.data.tier_executed, "tier0_local_sim");
      assert.ok(Array.isArray(err.data.state_diff) && err.data.state_diff.length === 1);
      assert.strictEqual(err.data.intent_mismatch.detected, true);
      return true;
    }
  );
  const allBannerText = bannerLines.join("\n");
  assert.match(allBannerText, /Tier: tier0_local_sim/);
  assert.match(allBannerText, /Sim: litesvm/);
  assert.match(allBannerText, /State Diff:.*USDC/);
  assert.match(allBannerText, /Intent Mismatch:/);
  assert.match(allBannerText, /Domainless Firewall:/);
  assert.match(allBannerText, /Registry Commitment:/);

  // 3. background.js VANTAGE_VERIFY_KEY (GET /v1/keys/me) and VANTAGE_QUICK_CHECK HTTP 422 policy handling
  const bgFeatures = makeBgHarness(async (url) => {
    const u = String(url);
    if (u.includes("/v1/keys/me")) {
      return {
        ok: true,
        status: 200,
        async json() {
          return { authenticated: true, key_label: "demo-pro", credits_limit: 1000, credits_used: 12, credits_remaining: 988 };
        }
      };
    }
    if (u.includes("/v1/check")) {
      return { ok: true, status: 200, async json() { return { blocked: false, cached: false, verdict: "UNKNOWN_UNSCANNED" }; } };
    }
    if (u.includes("/v1/scan")) {
      return {
        ok: false,
        status: 422,
        async text() { return JSON.stringify({ detail: "DNS resolution failed for nxdomain.example" }); }
      };
    }
    return { ok: true, status: 200, async json() { return {}; } };
  }, { apiBaseUrl: "https://gateway.sslip.io", apiKey: "vtk_test_key" });

  const keyRes = await bgFeatures.sendRuntimeMsg({ type: "VANTAGE_VERIFY_KEY", apiKey: "vtk_test_key" }, {});
  assert.strictEqual(keyRes.ok, true);
  assert.strictEqual(keyRes.authenticated, true);
  assert.strictEqual(keyRes.credits_remaining, 988);

  const quick422 = await bgFeatures.sendRuntimeMsg({ type: "VANTAGE_QUICK_CHECK", url: "https://nxdomain.example/claim" }, {});
  assert.strictEqual(quick422.ok, true);
  assert.strictEqual(quick422.data.policyBlocked, true);
  assert.strictEqual(quick422.data.httpStatus, 422);
  assert.match(quick422.data.detail, /DNS resolution failed/);

  // 4. popup.js renders strict pill, rich history metadata, deep links, verify-key, and empty-by-default quick check
  function makeMockEl(id) {
    return {
      id, textContent: "", className: "", value: "", href: "", target: "", rel: "",
      checked: false, hidden: false, disabled: false, firstChild: null, children: [], listeners: {},
      appendChild(c) { this.children.push(c); if (!this.firstChild) this.firstChild = c; },
      removeChild(c) { this.children = this.children.filter((x) => x !== c); this.firstChild = this.children[0] || null; },
      addEventListener(t, fn) { this.listeners[t] = fn; }
    };
  }
  const elements = {};
  for (const id of [
    "strict-pill", "health-pill", "status-pill", "active-workbench-link", "tab-url", "risk-score",
    "cloaking-delta", "exec-mode", "signals-wrap", "verdict-meta", "quick-url-input", "quick-check-btn",
    "quick-check-result", "alerts-list", "history-list", "clear-history-btn", "override-status",
    "override-btn", "revoke-override-btn", "region-select", "gateway-url", "local-dev-btn", "api-key",
    "verify-key-btn", "key-status", "fail-closed-toggle", "fail-open-warning", "gateway-offline-warning",
    "scan-btn", "save-btn", "feedback"
  ]) {
    elements[id] = makeMockEl(id);
  }
  vm.runInNewContext(popupCode, {
    Date, Number, String, Boolean, Array, encodeURIComponent,
    setInterval() { return 1; }, clearInterval() {},
    window: { addEventListener() {} },
    document: { getElementById(id) { return elements[id] || null; }, createElement(tag) { return makeMockEl(tag); } },
    chrome: {
      tabs: { async query() { return [{ id: 10, url: "https://arb-airdrop-claim.xyz/permit2" }]; } },
      runtime: {
        lastError: null,
        sendMessage(msg, cb) {
          if (msg.type === "VANTAGE_GET_HEALTH") {
            cb({ ok: true, online: true, status: "ok", engine: "vantage-rs", latencyMs: 5 });
          } else if (msg.type === "VANTAGE_POPUP_STATUS") {
            cb({
              ok: true,
              settings: { apiBaseUrl: "http://127.0.0.1:8080", region: "APAC-ID", apiKey: "vtk_demo", failClosed: true },
              state: {
                url: "https://arb-airdrop-claim.xyz/permit2",
                check: {
                  blocked: true,
                  verdict: "BLOCKED_CLOAKED_DRAINER",
                  risk_score: 0.95,
                  cloaking_delta: 0.9,
                  execution_mode: "cache_miss",
                  tier_executed: "tier0_local_sim",
                  simulation: { mode: "revm", reverted: false },
                  state_diff: [{ asset: "USDC", delta: "-100% allowance" }],
                  intent_mismatch: { detected: true, summary: "Drains USDC instead of claiming ARB" },
                  registry_commitment: { report_id: "0x71c40928e5a13d84", cloaking_delta_bps: 8950 }
                },
                alerts: []
              },
              guardHistory: [{
                timestamp: "2026-12-13T10:00:00.000Z",
                origin: "https://arb-airdrop-claim.xyz",
                method: "eth_signTypedData_v4",
                verdict: "BLOCKED",
                reason: "Permit2 spender mismatch",
                tier_executed: "tier0_local_sim",
                simulation_mode: "revm",
                state_diff: [{ asset: "USDC", delta: "-100%" }],
                intent_mismatch: { detected: true, summary: "Mismatch" },
                registry_commitment: { report_id: "0x71c40928e5a13d84" }
              }],
              activeOverride: null
            });
          } else if (msg.type === "VANTAGE_VERIFY_KEY") {
            cb({ ok: true, authenticated: true, key_label: "demo-key", credits_remaining: 990, credits_limit: 1000 });
          } else if (msg.type === "VANTAGE_QUICK_CHECK") {
            cb({ ok: true, data: { sanitizedUrl: "https://nx.example/", policyBlocked: true, httpStatus: 422, detail: "DNS failed" } });
          }
        }
      }
    }
  });
  await new Promise((r) => setTimeout(r, 15));

  assert.strictEqual(elements["strict-pill"].hidden, false);
  assert.strictEqual(elements["strict-pill"].textContent, "STRICT");
  assert.strictEqual(elements["exec-mode"].textContent, "unscanned"); // cache_miss normalized cleanly
  assert.match(elements["active-workbench-link"].href, /workbench\?tab=inspector&url=/);
  assert.ok(elements["verdict-meta"].children.length >= 4);

  // Trigger Verify Key button
  elements["verify-key-btn"].listeners.click();
  assert.match(elements["key-status"].textContent, /Verified: demo-key \(990\/1000 credits left\)/);

  // Trigger Quick URL Check with 422 policy response
  elements["quick-url-input"].value = "https://nx.example/";
  elements["quick-check-btn"].listeners.click();
  assert.strictEqual(elements["quick-check-result"].hidden, false);
  assert.match(elements["quick-check-result"].children[0].textContent, /Could not open this address/);
  assert.match(elements["quick-check-result"].children[1].textContent, /DNS failed \(HTTP 422\)/);

  // 4. Default HTTPS live gateway + client/gateway phishing detection even at 0.00% delta
  const bgDefault = makeBgHarness(async (url) => {
    if (String(url).includes("/v1/check")) {
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            blocked: false,
            verdict: "SAFE_PASS",
            risk_score: 0.0,
            cloaking_delta: 0.0,
            status_class: "clean",
            drainer_signals: [],
            cached: false
          };
        }
      };
    }
    if (String(url).includes("/v1/scan")) {
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            is_cloaked: false,
            cloaking_delta: 0.0,
            status_class: "phishing_risk",
            risk_score: 0.85,
            drainer_signals: ["brand_impersonation:moonpay", "free_host_crypto_lure:gitbook.io"]
          };
        }
      };
    }
    return { ok: true, status: 200, async json() { return { status: "ok" }; } };
  }, { apiBaseUrl: undefined });
  const defaultStatus = await bgDefault.sendRuntimeMsg({ type: "VANTAGE_POPUP_STATUS", tabId: 88, url: "https://exodue.com/" }, {});
  assert.strictEqual(defaultStatus.settings.apiBaseUrl, "https://48-193-41-41.sslip.io");
  assert.strictEqual(defaultStatus.state.check.blocked, true);
  assert.strictEqual(defaultStatus.state.check.verdict, "BLOCKED_PHISHING_RISK");
  assert.strictEqual(defaultStatus.state.badgeStatus, "RISK");

  const moonpayScan = await bgDefault.sendRuntimeMsg({
    type: "VANTAGE_TRIGGER_SCAN",
    tabId: 89,
    url: "https://portal-moonpay-----cdn.gitbook.io",
    liveProbe: true
  }, {});
  assert.strictEqual(moonpayScan.ok, true);
  const moonpayStatus = await bgDefault.sendRuntimeMsg({ type: "VANTAGE_POPUP_STATUS", tabId: 89, url: "" }, {});
  assert.strictEqual(moonpayStatus.state.badgeStatus, "RISK");

  const cleanCheck = await bgDefault.sendRuntimeMsg({ type: "VANTAGE_CHECK_URL", tabId: 90, url: "https://app.uniswap.org/" }, {});
  assert.strictEqual(cleanCheck.ok, true);
  assert.strictEqual(cleanCheck.data.blocked, false);
})().then(
  () => process.exit(0),
  (err) => { console.error(err); process.exit(1); }
);
"""
    subprocess.run(
        [
            node_exe,
            "-e",
            harness_js,
            str(ext_dir / "inpage.js"),
            str(ext_dir / "content.js"),
            str(ext_dir / "background.js"),
            str(ext_dir / "popup.js"),
        ],
        check=True,
    )


def test_zero_em_dashes_across_wave7_files() -> None:
    owned_files = [
        "api/server.py",
        "api/pricing.py",
        "api/registry_bridge.py",
        "clients/extension/manifest.json",
        "clients/extension/background.js",
        "clients/extension/content.js",
        "clients/extension/inpage.js",
        "clients/extension/popup.html",
        "clients/extension/popup.css",
        "clients/extension/popup.js",
        "clients/extension/README.md",
        "contracts/src/VantageThreatRegistry.sol",
        "contracts/test/VantageThreatRegistry.t.sol",
        "contracts/README.md",
        "tests/unit/gateway/test_pricing_economics.py",
        "tests/unit/gateway/test_wave7_gateway_and_extension.py",
    ]
    for rel in owned_files:
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert "\u2014" not in text, f"Found em-dash in {rel}"
