"""Regression tests for Gateway API, MCP, Telegram SSRF pinning, and CORS audit hardening."""

from __future__ import annotations

import asyncio
import io
import json
import logging
from pathlib import Path
import sqlite3
from typing import Any, Dict, List

from fastapi.testclient import TestClient
import httpx
import pytest

from api.mcp_server import (
    MAX_MCP_BATCH_RECORDS,
    MAX_MCP_BODY_BYTES,
    MAX_MCP_STDIO_LINE_BYTES,
    handle_mcp_request,
    serve_stdio,
)
from api.server import _get_cors_origins, create_app
from clients.telegram.bot import (
    DEFAULT_GATEWAY_URL,
    _resolve_gateway_url,
    inspect_url_static,
)
from subnet.prober.http_prober import SSRFBlockedError


def _make_client(tmp_path: Path, name: str = "hardening.db") -> tuple[TestClient, Path]:
    db_path = tmp_path / name
    app = create_app(db_path=db_path)
    return TestClient(app), db_path


def test_h6_post_v1_keys_fail_closed_in_production_and_require_key_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Production mode: unauthenticated and wrong-key calls are rejected; operator/admin key succeeds
    monkeypatch.setenv("VANTAGE_PRODUCTION_MODE", "1")
    monkeypatch.setenv("VANTAGE_REQUIRE_API_KEY", "1")
    monkeypatch.setenv("VANTAGE_API_KEYS", "vtk_operator_key_prod_01")
    monkeypatch.setenv("VANTAGE_CORS_ORIGINS", "https://vantage-subnet.vercel.app")
    monkeypatch.setenv("VANTAGE_DISABLE_SYNTHETIC_FALLBACK", "1")
    monkeypatch.delenv("VANTAGE_ALLOW_LOCAL_CANARY", raising=False)
    monkeypatch.delenv("VANTAGE_ADMIN_API_KEY", raising=False)

    client, _ = _make_client(tmp_path / "prod")

    # Unauthenticated POST /v1/keys fails closed with 401
    assert client.post("/v1/keys", json={"label": "anon"}).status_code == 401
    # Wrong key fails closed with 401
    assert (
        client.post("/v1/keys", json={"label": "wrong"}, headers={"X-API-Key": "wrong-key"}).status_code
        == 401
    )

    # Configured operator key in VANTAGE_API_KEYS can mint a demo key
    ok_res = client.post(
        "/v1/keys",
        json={"label": "Partner A"},
        headers={"X-API-Key": "vtk_operator_key_prod_01"},
    )
    assert ok_res.status_code == 200
    issued_key = ok_res.json()["api_key"]

    # An issued demo key cannot mint additional keys
    assert (
        client.post("/v1/keys", json={"label": "escalation"}, headers={"X-API-Key": issued_key}).status_code
        == 401
    )

    # When VANTAGE_ADMIN_API_KEY is explicitly configured, regular VANTAGE_API_KEYS cannot mint keys
    monkeypatch.setenv("VANTAGE_ADMIN_API_KEY", "vtk_super_admin_only_99")
    assert (
        client.post(
            "/v1/keys",
            json={"label": "operator-blocked"},
            headers={"X-API-Key": "vtk_operator_key_prod_01"},
        ).status_code
        == 401
    )
    admin_ok = client.post(
        "/v1/keys",
        json={"label": "Admin Minted"},
        headers={"X-Admin-API-Key": "vtk_super_admin_only_99"},
    )
    assert admin_ok.status_code == 200


def test_h6_post_v1_keys_403_without_admin_key_and_dev_mode_preserved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("VANTAGE_PRODUCTION_MODE", raising=False)
    monkeypatch.delenv("VANTAGE_API_KEYS", raising=False)
    monkeypatch.delenv("VANTAGE_ADMIN_API_KEY", raising=False)
    monkeypatch.setenv("VANTAGE_REQUIRE_API_KEY", "1")

    client, _ = _make_client(tmp_path / "req_no_admin")
    # Fail closed with 403 when require_api_key is set and no admin/operator key exists
    resp = client.post("/v1/keys", json={"label": "blocked"})
    assert resp.status_code == 403

    # Non-production dev mode (neither production nor require_api_key nor keys configured) stays open
    monkeypatch.delenv("VANTAGE_REQUIRE_API_KEY", raising=False)
    dev_res = client.post("/v1/keys", json={"label": "Dev Local"})
    assert dev_res.status_code == 200
    assert dev_res.json()["auth_mode"] == "issued_demo_key"


def test_m7_mcp_caller_witness_reports_untrusted_and_sqlite_verified_and_logged(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    # 1. Caller-supplied witness_reports with zktls_verified=True must NOT convict or BLOCK
    spoof_resp = handle_mcp_request(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "vantage_check_origin",
                "arguments": {
                    "origin": "https://legit-target.example",
                    "region": "APAC-ID",
                    "witness_reports": [
                        {
                            "region": "APAC-ID",
                            "reported_malicious": True,
                            "is_cloaked": True,
                            "zktls_verified": True,
                            "cloaking_delta": 0.99,
                            "risk_score": 0.99,
                        }
                    ],
                },
            },
        }
    )
    assert spoof_resp is not None
    sc = spoof_resp["result"]["structuredContent"]
    assert sc["verdict"] != "BLOCK"
    assert sc["verdict"] == "WARN"
    assert sc["geo_cloaked"] is False
    assert sc["convicted_regions"] == []
    assert sc["quorum_regions_observed"] == 0
    apac = next(r for r in sc["regional_telemetry"] if r["region"] == "APAC-ID")
    assert apac["zktls_verified"] is False
    assert apac["status"] == "UNVERIFIED_CALLER_SUPPLIED"
    assert apac["source"] == "unverified_caller_supplied"

    # 2. Verified SQLite scan row DOES convict as MALICIOUS_CLOAKED / BLOCK
    db_path = tmp_path / "mcp_verified.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT,
            target_region TEXT,
            is_cloaked INTEGER,
            cloaking_delta REAL,
            risk_score REAL,
            drainer_signals TEXT,
            evidence_hash TEXT,
            is_simulated INTEGER,
            last_seen_at TEXT
        )
        """
    )
    conn.execute(
        """
        INSERT INTO scans (
            domain, target_region, is_cloaked, cloaking_delta, risk_score,
            drainer_signals, evidence_hash, is_simulated, last_seen_at
        )
        VALUES (?, ?, 1, 0.92, 0.96, ?, ?, 0, '2026-12-20T00:00:00Z')
        """,
        ("real-drainer.example", "APAC-ID", '["Permit2"]', "a" * 64),
    )
    conn.commit()
    conn.close()

    verified_resp = handle_mcp_request(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "vantage_check_origin",
                "arguments": {
                    "origin": "https://real-drainer.example",
                    "region": "APAC-ID",
                    "witness_reports": [
                        {"region": "APAC-ID", "reported_malicious": False, "zktls_verified": True}
                    ],
                },
            },
        },
        db_path=db_path,
    )
    assert verified_resp is not None
    vsc = verified_resp["result"]["structuredContent"]
    assert vsc["verdict"] == "BLOCK"
    assert vsc["geo_cloaked"] is True
    assert vsc["convicted_regions"] == ["APAC-ID"]

    # 3. Corrupted SQLite DB logs a warning instead of silently swallowing errors
    bad_db = tmp_path / "corrupt.db"
    bad_db.write_bytes(b"not a valid sqlite database file")
    with caplog.at_level(logging.WARNING, logger="api.mcp_server"):
        err_resp = handle_mcp_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "vantage_check_origin",
                    "arguments": {"origin": "https://example.org"},
                },
            },
            db_path=bad_db,
        )
    assert err_resp is not None
    assert any("MCP SQLite lookup failed" in rec.message for rec in caplog.records)


def test_m7_mcp_batch_cap_stdio_line_cap_and_http_body_cap(tmp_path: Path) -> None:
    # 1. batch_records > MAX_MCP_BATCH_RECORDS rejected
    too_many = [
        {
            "domain": f"d{i}.example",
            "presentation_commitment": "0x" + ("11" * 32),
            "region": "APAC-ID",
            "verdict": 3,
        }
        for i in range(MAX_MCP_BATCH_RECORDS + 1)
    ]
    batch_resp = handle_mcp_request(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "vantage_verify_merkle_threat",
                "arguments": {"epoch": 1, "batch_records": too_many},
            },
        }
    )
    assert batch_resp is not None
    assert batch_resp["error"]["code"] == -32602
    assert "exceeds maximum allowed size" in batch_resp["error"]["message"]

    # 2. serve_stdio caps line length and recovers cleanly for the next request
    oversized_line = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping", "pad": "A" * (MAX_MCP_STDIO_LINE_BYTES + 128)})
    valid_line = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping", "params": {}})
    in_buf = io.StringIO(f"{oversized_line}\n{valid_line}\n")
    out_buf = io.StringIO()
    assert serve_stdio(in_stream=in_buf, out_stream=out_buf) == 0
    out_lines = [json.loads(line) for line in out_buf.getvalue().splitlines() if line.strip()]
    assert len(out_lines) == 2
    assert out_lines[0]["error"]["code"] == -32600
    assert "exceeds" in out_lines[0]["error"]["message"]
    assert out_lines[1]["id"] == 2
    assert out_lines[1]["result"] == {}

    # 3. HTTP POST /mcp caps request body size with 413
    client, _ = _make_client(tmp_path / "mcp_http")
    oversized_body = json.dumps(
        {"jsonrpc": "2.0", "id": 99, "method": "ping", "pad": "B" * (MAX_MCP_BODY_BYTES + 256)}
    ).encode("utf-8")
    res_413 = client.post(
        "/mcp",
        content=oversized_body,
        headers={"content-type": "application/json"},
    )
    assert res_413.status_code == 413


def test_l1_telegram_inspect_url_static_uses_safe_fetch_and_pins_resolved_ip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Production path (client=None, lookup_fn=None) routes through safe_fetch and blocks SSRF/rebinding
    seen_safe_fetch_urls: List[str] = []

    async def _blocking_safe_fetch(url: str, **kwargs: Any) -> Any:
        seen_safe_fetch_urls.append(url)
        raise SSRFBlockedError("Non-public IP blocked: 169.254.169.254")

    monkeypatch.setattr("clients.telegram.bot.safe_fetch", _blocking_safe_fetch)
    blocked = asyncio.run(inspect_url_static("https://rebind-metadata.example/latest"))
    assert blocked["verdict"] == "BLOCKED"
    assert "anti-SSRF" in blocked["reason"]
    assert seen_safe_fetch_urls == ["https://rebind-metadata.example/latest"]

    # 2. Even with custom lookup_fn + MockTransport, outgoing request URL is pinned to resolved IP
    seen_requests: List[Dict[str, str]] = []

    def _capture_handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(
            {
                "url": str(request.url),
                "host_header": request.headers.get("host", ""),
            }
        )
        return httpx.Response(200, text="<html><body>Safe Page</body></html>")

    async def _run_pinned() -> Dict[str, Any]:
        async with httpx.AsyncClient(transport=httpx.MockTransport(_capture_handler)) as mock_client:
            return await inspect_url_static(
                "https://pinned-check.example/path?ok=1",
                client=mock_client,
                lookup_fn=lambda _host: ["93.184.216.34"],
            )

    pinned_res = asyncio.run(_run_pinned())
    assert pinned_res["verdict"] == "SAFE"
    assert len(seen_requests) == 1
    assert seen_requests[0]["url"].startswith("https://93.184.216.34/path")
    assert seen_requests[0]["host_header"] == "pinned-check.example"


def test_m14_telegram_gateway_url_env_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VANTAGE_GATEWAY_URL", raising=False)
    monkeypatch.delenv("VANTAGE_API_BASE", raising=False)
    assert _resolve_gateway_url(None, None) == DEFAULT_GATEWAY_URL

    monkeypatch.setenv("VANTAGE_API_BASE", "https://custom-api.example/")
    assert _resolve_gateway_url(None, None) == "https://custom-api.example"

    monkeypatch.setenv("VANTAGE_GATEWAY_URL", "https://custom-gw.example/")
    assert _resolve_gateway_url(None, None) == "https://custom-gw.example"


def test_l4_cors_defaults_never_wildcard_in_production_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VANTAGE_PRODUCTION_MODE", "1")
    monkeypatch.delenv("VANTAGE_CORS_ORIGINS", raising=False)
    assert _get_cors_origins() == []

    monkeypatch.setenv("VANTAGE_CORS_ORIGINS", "*")
    assert _get_cors_origins() == []

    monkeypatch.setenv("VANTAGE_CORS_ORIGINS", "https://vantage-subnet.vercel.app, *")
    assert _get_cors_origins() == ["https://vantage-subnet.vercel.app"]

    # Non-production dev convenience preserved
    monkeypatch.delenv("VANTAGE_PRODUCTION_MODE", raising=False)
    monkeypatch.delenv("VANTAGE_CORS_ORIGINS", raising=False)
    assert _get_cors_origins() == ["*"]
