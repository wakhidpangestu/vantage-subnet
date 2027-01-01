"""Tests for /v1/sandbox, opt-in residential relay comparison, miner-check, and miner.sh parity."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from api.server import create_app
from scripts.ops.recompute_round import main as recompute_main
from subnet import cli as subnet_cli


def test_v1_sandbox_evaluates_custom_js_and_calldata(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "vantage.db")
    client = TestClient(app)

    res = client.post(
        "/v1/sandbox",
        json={
            "url": "https://arb-airdrop-claim.xyz/permit2",
            "target_region": "LATAM-BR",
            "html_or_js": "<script>window.ethereum.request({method:'eth_signTypedData_v4', permit2: true})</script>",
            "method": "eth_signTypedData_v4",
            "params": [
                "0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",
                {
                    "primaryType": "PermitSingle",
                    "domain": {"name": "Permit2", "verifyingContract": "0x000000000022d473030f116ddee9f6b43ac78ba3"},
                    "message": {
                        "details": {
                            "token": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
                            "amount": "1461501637330902918203684832716283019655932542975",
                        },
                        "spender": "0x9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b",
                    },
                },
            ],
            "claimed_intent": "Claim ARB Airdrop",
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert body["ok"] is True
    assert body["is_cloaked"] is True
    assert body["verdict"] == "CLOAKED_DRAINER"
    assert body["deterministic_simulation"]["blocked"] is True


def test_v1_scan_and_v1_check_support_opt_in_residential_relay(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "vantage.db")
    client = TestClient(app)

    scan_res = client.post(
        "/v1/scan",
        json={
            "url": "https://airdrop-claim-demo.example/",
            "target_region": "APAC-ID",
            "live_probe": False,
            "residential_relay": True,
        },
    )
    assert scan_res.status_code == 200
    scan_body = scan_res.json()
    assert scan_body["residential_comparison"]["requested"] is True
    assert scan_body["residential_comparison"]["compared_from_home_network"] is False
    assert scan_body["residential_comparison"]["status"] in (
        "relay_not_configured",
        "relay_no_residential_miner_online",
    )

    chk_res = client.get("/v1/check?url=https://clean-demo.example/&region=APAC-ID&residential=1")
    assert chk_res.status_code == 200
    chk_body = chk_res.json()
    assert chk_body["residential_comparison"]["requested"] is True
    assert chk_body["residential_comparison"]["region"] == "APAC-ID"


def test_miner_sh_matches_web_public_miner_sh() -> None:
    root = Path(__file__).resolve().parents[3]
    src = (root / "scripts" / "miner.sh").read_text(encoding="utf-8")
    pub = (root / "web" / "public" / "miner.sh").read_text(encoding="utf-8")
    assert src == pub
    assert "miner-check" in src
    assert "\u2014" not in src


def test_recompute_round_accepts_latest_flag() -> None:
    fixture = Path(__file__).resolve().parents[2] / "fixtures" / "public_round_logs.json"
    import json

    logs = json.loads(fixture.read_text(encoding="utf-8"))
    assert len(logs) > 0
    tmp_log = fixture.parent / "tmp_latest_check.json"
    try:
        tmp_log.write_text(json.dumps(logs[0]), encoding="utf-8")
        assert recompute_main([str(tmp_log)]) == 0
    finally:
        tmp_log.unlink(missing_ok=True)


def test_miner_check_entrypoint_reports_json_failure_cleanly(monkeypatch, capsys) -> None:
    from subnet import join as join_mod

    monkeypatch.setattr(join_mod, "load_hotkey", lambda _args: (_ for _ in ()).throw(join_mod.SetupError("no wallet")))
    monkeypatch.setattr(
        join_mod,
        "lookup_network",
        lambda: {"ip": "203.0.113.5", "country": "ID", "asn": "AS7713"},
    )
    monkeypatch.setattr(join_mod, "_has_chromium", lambda: False)
    rc = subnet_cli.miner_check_main(["--json", "--relay-url", "http://127.0.0.1:1"])
    assert rc == 1
    out = capsys.readouterr().out
    assert '"ready": false' in out
    assert '"region": "APAC-ID"' in out
