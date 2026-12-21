"""Full merged Wave 7 E2E integration tests across canary, miners, validator, ASN verifier, SQLite feed, and API gateway."""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import socket
import sqlite3
import threading
import time
from types import SimpleNamespace
from typing import Iterator

from fastapi.testclient import TestClient
import pytest
import uvicorn

from api.server import create_app
from scripts.servers.canary_server import create_canary_app
from subnet.canary import RemoteCanaryRegistry, new_slug, per_miner_canary_url
from subnet.auth import CallerPolicy
from subnet.miner import BaseMiner, create_miner_app, fetch_url_compat
from subnet.validator import BaseValidator, query_http_miners


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@contextmanager
def _run_uvicorn_server(app: object, host: str = "127.0.0.1") -> Iterator[str]:
    port = _free_port()
    config = uvicorn.Config(app, host=host, port=port, log_level="error", access_log=False)
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10.0
    while not server.started:
        if time.monotonic() >= deadline or not thread.is_alive():
            server.should_exit = True
            raise RuntimeError(f"Uvicorn test server failed to start on {host}:{port}")
        time.sleep(0.05)
    try:
        yield f"http://{host}:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


def test_validator_sqlite_sync_never_fails_when_unset_missing_or_uninitialized(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    val = BaseValidator(hmac_secret="sync-sec")
    val.mark_geo_verified(1, "APAC-ID")
    html = "<html><body><script>const p='Permit2';</script></body></html>"
    chal = val.build_challenge("https://sync-test.example/claim", target_region="APAC-ID")
    miner = BaseMiner(uid=1, region="APAC-ID", hmac_secret="sync-sec")
    from subnet.detector.drainer_parser import analyze_html

    dom_hash = analyze_html(html).dom_hash
    resp = miner.handle(
        chal,
        lambda _s: {
            "dom_hash": dom_hash,
            "evidence_html": html,
            "status_code": 200,
            "status_class": "cloaked_malicious",
            "drainer_signals": ["Permit2"],
            "cloaking_delta": 0.9,
        },
    )

    # 1. Unset VANTAGE_DB_PATH
    monkeypatch.delenv("VANTAGE_DB_PATH", raising=False)
    weights = val.evaluate_step([resp], expected_bindings=[(1, None)], active_uids=[1])
    assert weights[1] == 1.0

    # 2. Missing file path
    missing_db = tmp_path / "does_not_exist.db"
    monkeypatch.setenv("VANTAGE_DB_PATH", str(missing_db))
    val.evaluate_step([resp], expected_bindings=[(1, None)], active_uids=[1])
    assert not missing_db.exists()

    # 3. Uninitialized SQLite DB (no scans table)
    empty_db = tmp_path / "empty.db"
    sqlite3.connect(str(empty_db)).close()
    monkeypatch.setenv("VANTAGE_DB_PATH", str(empty_db))
    val.evaluate_step([resp], expected_bindings=[(1, None)], active_uids=[1])


def test_full_merged_wave7_cluster_e2e(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    hmac_secret = "wave7-e2e-hmac"
    beacon_secret = "wave7-e2e-beacon"
    state_path = tmp_path / "validator_state.json"
    db_path = tmp_path / "vantage_e2e.db"

    canary_app = create_canary_app(beacon_secret=beacon_secret, allow_legacy_header_mode=True)

    with _run_uvicorn_server(canary_app) as canary_base:
        canary_port = int(canary_base.rsplit(":", 1)[-1])

        # UID 4 intentionally claims asn_tier="residential" while presenting Hetzner AS24940
        # so subnet/asn_verifier.py overrides it to datacenter (0.25x).
        # UID 3 and UID 5 share ip_prefix_hash="pref_sybil_sg_shared" for /24 Sybil decay.
        miner_defs = [
            (1, "APAC-ID", "AS7713", "residential", "pref_apac_id_1"),
            (2, "LATAM-BR", "AS28573", "mobile", "pref_latam_br_2"),
            (3, "APAC-SG", "AS9506", "residential", "pref_sybil_sg_shared"),
            (4, "EU-DE", "AS24940", "residential", "pref_eu_hetzner_4"),
            (5, "APAC-SG", "AS9506", "residential", "pref_sybil_sg_shared"),
        ]
        miner_apps = [
            create_miner_app(
                BaseMiner(
                    uid=uid,
                    region=region,
                    asn=asn,
                    asn_tier=tier,
                    ip_prefix_hash=prefix,
                    hmac_secret=hmac_secret,
                    allow_loopback_ports=(canary_port,),
                ),
                caller_policy=CallerPolicy(allow_open=True),
            )
            for uid, region, asn, tier, prefix in miner_defs
        ]

        with (
            _run_uvicorn_server(miner_apps[0]) as m1,
            _run_uvicorn_server(miner_apps[1]) as m2,
            _run_uvicorn_server(miner_apps[2]) as m3,
            _run_uvicorn_server(miner_apps[3]) as m4,
            _run_uvicorn_server(miner_apps[4]) as m5,
        ):
            miner_endpoints = [m1, m2, m3, m4, m5]

            monkeypatch.setenv("VANTAGE_HMAC_SECRET", hmac_secret)
            monkeypatch.setenv("VANTAGE_CANARY_BEACON_SECRET", beacon_secret)
            monkeypatch.setenv("VANTAGE_ALLOW_LOCAL_CANARY", "1")
            # Local lab only: geo-cloaking is simulated by region headers to the loopback canary,
            # which needs the explicit test hook. Production miners never send these headers.
            monkeypatch.setenv("VANTAGE_CANARY_TEST_HOOK", "1")
            monkeypatch.setenv("VANTAGE_ALLOW_LOOPBACK_PORTS", str(canary_port))
            monkeypatch.setenv(
                "VANTAGE_MINER_ENDPOINTS",
                ",".join(f"{d[0]}@{ep}" for d, ep in zip(miner_defs, miner_endpoints)),
            )
            monkeypatch.setenv("VANTAGE_VALIDATOR_STATE_PATH", str(state_path))
            monkeypatch.setenv("VANTAGE_DB_PATH", str(db_path))

            # Initialize FastAPI gateway and SQLite schema first so BaseValidator SQLite sync works too.
            app = create_app(db_path=db_path)
            client = TestClient(app)
            assert client.get("/health").status_code == 200
            assert client.get("/v1/feed").json()["count"] == 0

            # Run BaseValidator canary pass + live probe batch against canary_server
            val = BaseValidator(
                task_type="live_probe",
                domain_cooldown_s=1.0,
                state_path=state_path,
                hmac_secret=hmac_secret,
                require_signature=True,
                allow_hmac=True,
                allow_unverified_geo=False,
            )
            failed_canary: set[int] = set()
            # Header-less canaries: each miner gets its own opaque canary URL and the validator
            # registers that miner's beacon with the canary origin (HMAC-signed registration).
            remote_registry = RemoteCanaryRegistry(canary_base, beacon_secret)
            for (uid, region, *_), ep in zip(miner_defs, miner_endpoints):
                slug = new_slug()
                c_syn = val.build_challenge(
                    target_url=per_miner_canary_url(f"{canary_base}/", slug),
                    target_region=region,
                    probe_tier="tier1_fast",
                    task_type="canary",
                    miner_uid=uid,
                )
                remote_registry.register(slug, nonce=c_syn.nonce, region=region, hotkey=None)
                c_resps, _ = query_http_miners(c_syn, [ep], endpoint_uids=[uid])
                assert len(c_resps) == 1
                assert val.verify_canary_witness(uid, c_resps[0], beacon_secret=beacon_secret) is True

            # Verify BaseValidator live probe + ASN datacenter override + VANTAGE_DB_PATH sync
            b_status, b_html, _, _, b_err = fetch_url_compat(
                f"{canary_base}/permit2-kit",
                headers={"X-Vantage-Region": "US-DC"},
                allow_loopback_ports=(canary_port,),
            )
            assert b_err is None and b_status == 200
            live_resps = []
            live_bindings = []
            live_lats = []
            for (uid, region, *_), ep in zip(miner_defs, miner_endpoints):
                l_syn = val.build_challenge(
                    target_url=f"{canary_base}/permit2-kit",
                    target_region=region,
                    probe_tier="tier1_fast",
                    task_type="live_probe",
                    payload={"baseline_html": b_html, "baseline_status": b_status},
                )
                l_resps, l_lats = query_http_miners(l_syn, [ep], endpoint_uids=[uid])
                assert len(l_resps) == 1
                live_resps.append(l_resps[0])
                live_bindings.append((uid, None))
                live_lats.append(l_lats[0])

            weights = val.evaluate_step(
                live_resps,
                expected_bindings=live_bindings,
                active_uids=[d[0] for d in miner_defs],
                observed_latencies_ms=live_lats,
                failed_canary_uids=failed_canary,
            )
            assert weights[4] > 0.0
            assert weights[1] > weights[4]
            snap = val.get_miner_telemetry_snapshot()
            assert snap["4"]["asn_tier"] == "datacenter"
            assert snap["4"]["asn_verified_source"] == "datacenter_asn_override"
            assert snap["4"]["tier_multiplier"] == 0.25
            assert snap["3"]["sybil_factor"] == 0.5
            assert snap["5"]["sybil_factor"] == 0.5

            # Standalone BaseValidator sync must NOT write uncorroborated 1-prefix findings
            # into /v1/feed by default (prevents single-miner feed poisoning).
            feed_after_val = client.get("/v1/feed").json()
            assert feed_after_val["count"] == 0

            # Verify /v1/telemetry reads persisted state cleanly
            tel = client.get("/v1/telemetry").json()
            assert tel["execution_mode"] == "persisted_local_validator"
            assert tel["is_simulated"] is False
            assert tel["tier_comparison"]["0.25x"]["miner_count"] == 1
            assert tel["tier_comparison"]["1.0x"]["miner_count"] == 4

            # Verify POST /v1/scan across /, /permit2-kit, /seaport-kit, /clean via validator_consensus
            for route, region, expect_cloaked in (
                ("/", "APAC-ID", True),
                ("/permit2-kit", "LATAM-BR", True),
                ("/seaport-kit", "EU-DE", True),
                ("/clean", "APAC-SG", False),
            ):
                scan_res = client.post(
                    "/v1/scan",
                    json={
                        "url": f"{canary_base}{route}",
                        "target_region": region,
                        "live_probe": True,
                        "force_refresh": True,
                    },
                    headers={"X-API-Key": "e2e_test_key"},
                )
                assert scan_res.status_code == 200
                sbody = scan_res.json()
                assert sbody["execution_mode"] == "validator_consensus"
                assert sbody["is_simulated"] is False
                assert sbody["is_cloaked"] is expect_cloaked
                # Loopback endpoints without validator-verified public egress IPs never inflate /24 counts
                assert sbody["consensus_slash24_count"] == 0
                assert sbody["multi_region_independent"] is False  # loopback endpoints
                assert isinstance(sbody["challenge_nonce"], str) and len(sbody["challenge_nonce"]) == 32
                assert isinstance(sbody["registry_commitment"], dict)
                assert sbody["registry_commitment"]["domain_hash"].startswith("0x")
                if region == "EU-DE":
                    assert sbody["diff"]["regional_vantage"]["asn_tier"] == "datacenter"

            # Verify GET /v1/check cached verdict + punycode check with ZERO credit deduction
            conn = sqlite3.connect(str(db_path))
            try:
                credits_before = conn.execute(
                    "SELECT COALESCE(SUM(credits_used), 0) FROM api_metering"
                ).fetchone()[0]
            finally:
                conn.close()

            chk_hit = client.get(
                "/v1/check",
                params={"url": f"{canary_base}/permit2-kit", "region": "LATAM-BR"},
            ).json()
            assert chk_hit["blocked"] is True
            assert chk_hit["verdict"] == "BLOCKED_CLOAKED_DRAINER"
            assert chk_hit["cached"] is True

            chk_puny = client.get(
                "/v1/check",
                params={"url": "https://xn--pple-43d.com/claim", "region": "APAC-ID"},
            ).json()
            assert chk_puny["blocked"] is True
            assert chk_puny["punycode_homograph"] is True
            assert chk_puny["verdict"] == "BLOCKED_PUNYCODE_HOMOGRAPH"

            conn = sqlite3.connect(str(db_path))
            try:
                credits_after = conn.execute(
                    "SELECT COALESCE(SUM(credits_used), 0) FROM api_metering"
                ).fetchone()[0]
            finally:
                conn.close()
            assert credits_after == credits_before

            # Verify POST /v1/rpc blocks Permit2, Seaport, max-approve (-32000) and allows clean swap
            for selector in ("0x30f28b7a", "0xfb0f3ee1", "0x095ea7b3"):
                rpc_bad = client.post(
                    "/v1/rpc",
                    json={
                        "id": 101,
                        "method": "eth_sendTransaction",
                        "params": [
                            {
                                "to": "0x1111111111111111111111111111111111111111",
                                "data": selector + ("f" * 64),
                            }
                        ],
                        "origin": "https://safe-dex.example",
                    },
                ).json()
                assert rpc_bad["blocked"] is True
                assert rpc_bad["allowed"] is False
                assert rpc_bad["error"]["code"] == -32000

            rpc_clean = client.post(
                "/v1/rpc",
                json={
                    "id": 102,
                    "method": "eth_sendTransaction",
                    "params": [
                        {
                            "to": "0x1111111111111111111111111111111111111111",
                            "data": "0x12aa3caf" + ("0" * 64),
                        }
                    ],
                    "origin": "https://safe-dex.example",
                },
            ).json()
            assert rpc_clean["blocked"] is False
            assert rpc_clean["allowed"] is True
            assert rpc_clean["verdict"] == "SAFE_PASS"

            # Clean canary path with target_region="APAC-SG" must return SAFE_PASS even when /permit2-kit is cloaked
            rpc_canary_clean = client.post(
                "/v1/rpc",
                json={
                    "id": 103,
                    "method": "eth_sendTransaction",
                    "params": [{"to": "0x1111111111111111111111111111111111111111", "data": "0x"}],
                    "origin": f"{canary_base}/clean",
                    "target_region": "APAC-SG",
                },
            ).json()
            assert rpc_canary_clean["blocked"] is False
            assert rpc_canary_clean["allowed"] is True
            assert rpc_canary_clean["verdict"] == "SAFE_PASS"

            # Verify POST /v1/simulate returns u16 weights summing to 65535
            sim = client.post(
                "/v1/simulate",
                json={
                    "miners": [
                        {"uid": 1, "asn_tier": "residential", "ip_prefix_hash": "p1", "region": "APAC-ID"},
                        {"uid": 2, "asn_tier": "mobile", "ip_prefix_hash": "p2", "region": "LATAM-BR"},
                        {"uid": 3, "asn_tier": "datacenter", "ip_prefix_hash": "p3", "region": "EU-DE"},
                    ]
                },
            ).json()
            assert sim["u16_sum"] == 65535

            # Verify GET /v1/economics exposes reconciled Model A metrics
            econ = client.get("/v1/economics").json()
            assert econ["live_billing_enabled"] is False
            assert econ["model_a"]["net_surplus_bep_mrr_usd"] == 2250

            # Verify WAF 403/429 responses never enter /v1/feed and /clean is excluded from /v1/feed
            async def _waf_fetch(url: str, headers=None, allow_loopback_ports=(), **kwargs):
                hdrs = headers or {}
                if hdrs.get("X-Vantage-Region") == "US-DC" or str(hdrs.get("Accept-Language", "")).startswith("en-US"):
                    return SimpleNamespace(text="<html><body><p>Clean</p></body></html>", status_code=200)
                return SimpleNamespace(text="<html><body><p>Rate limit</p></body></html>", status_code=429)

            monkeypatch.delenv("VANTAGE_MINER_ENDPOINTS", raising=False)
            monkeypatch.setattr("subnet.prober.http_prober.safe_fetch", _waf_fetch)
            waf_scan = client.post(
                "/v1/scan",
                json={"url": "https://waf-blocked-e2e.example/", "target_region": "APAC-ID", "live_probe": True},
            )
            assert waf_scan.status_code == 200
            assert waf_scan.json()["status_class"] == "waf_blocked"

            feed_final = client.get("/v1/feed").json()
            assert feed_final["count"] >= 3
            assert feed_final["feed_provenance"] in ("validator_consensus", "mixed")
            assert any(
                item["execution_mode"] == "validator_consensus"
                for item in feed_final["items"]
            )
            feed_urls = {item["sanitized_url"] for item in feed_final["items"]}
            assert f"{canary_base}/permit2-kit" in feed_urls
            assert f"{canary_base}/seaport-kit" in feed_urls
            assert f"{canary_base}/clean" not in feed_urls
            assert "https://waf-blocked-e2e.example/" not in feed_urls
