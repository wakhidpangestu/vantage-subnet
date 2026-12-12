"""Tests for Wave A core hardening, NetUID 682 defaults, RPC guard, and EVM registry client."""

from __future__ import annotations

import inspect
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict

from fastapi.testclient import TestClient

from api.registry_bridge import compute_domain_hash, keccak256
from api.server import create_app, get_health_status
from subnet import cli, miner, validator
from subnet.detector.drainer_parser import analyze_html
from subnet.prober.browser_prober import (
    MUTATING_RPC_METHODS,
    build_readonly_wallet_init_script,
)
from subnet.registry_client import (
    AnchorQuorumParams,
    EvmRegistryClient,
    encode_anchor_quorum_report_call,
    encode_anchor_report_call,
    query_is_domain_flagged_safe,
)


def _abi_word_u64(val: int) -> bytes:
    return int(val).to_bytes(32, "big")


def _abi_word_addr(addr: str) -> bytes:
    clean = addr.lower().removeprefix("0x")
    return b"\x00" * 12 + bytes.fromhex(clean)


def _build_universal_router_sweep_calldata(token: str, recipient: str, amount_min: int) -> str:
    payload = (
        bytes.fromhex("3593564c")
        + _abi_word_u64(96)
        + _abi_word_u64(160)
        + _abi_word_u64(1_800_000_000)
        + _abi_word_u64(1)
        + (b"\x04" + b"\x00" * 31)
        + _abi_word_u64(1)
        + _abi_word_u64(32)
        + _abi_word_u64(96)
        + _abi_word_addr(token)
        + _abi_word_addr(recipient)
        + _abi_word_u64(amount_min)
    )
    return "0x" + payload.hex()


def _build_seaport_basic_order_zero_offer(recipient: str) -> str:
    words = [b"\x00" * 32 for _ in range(18)]
    words[2] = _abi_word_u64(1_000_000)
    words[3] = _abi_word_addr(recipient)
    words[16] = _abi_word_u64(17 * 32)
    words[17] = _abi_word_u64(0)
    return "0x" + (bytes.fromhex("fb0f3ee1") + _abi_word_u64(32) + b"".join(words)).hex()


def _build_seaport_fulfill_order(offerer: str, third_party: str) -> str:
    body = (
        _abi_word_u64(64)
        + b"\x00" * 32
        + _abi_word_u64(64)
        + _abi_word_u64(0)
        + _abi_word_addr(offerer)
        + b"\x00" * 32
        + _abi_word_u64(128)
        + _abi_word_u64(128)
        + _abi_word_u64(1)
        + _abi_word_u64(1)
        + _abi_word_addr("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48")
        + _abi_word_u64(0)
        + _abi_word_u64(500)
        + _abi_word_u64(500)
        + _abi_word_addr(third_party)
    )
    return "0x" + (bytes.fromhex("b3a34c4c") + body).hex()


def test_netuid_682_defaults_and_browser_prober_timezone_parity(monkeypatch) -> None:
    monkeypatch.delenv("VANTAGE_NETUID", raising=False)
    assert cli._default_netuid() == 682
    assert inspect.signature(miner.run_miner_server).parameters["netuid"].default == 682
    assert inspect.signature(validator.run_validator_step).parameters["netuid"].default == 682
    assert get_health_status()["netuid"] == 682

    assert "wallet_sendCalls" in MUTATING_RPC_METHODS
    init_js = build_readonly_wallet_init_script(
        "0x1111111111111111111111111111111111111111",
        "__vantageRpc",
    )
    assert "eth_getBalance" in init_js
    assert "eth_call" in init_js
    assert "0x1bc16d674ec80000" in init_js

    # Benign timezone/locale check must not trigger hard cloaking:geo
    benign_html = """
    <html><head><title>Pendle Swap</title></head><body>
    <script>
      const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
      const cc = navigator.language || "country_code";
      console.log(tz, cc);
    </script>
    </body></html>
    """
    res = analyze_html(benign_html)
    assert "cloaking:geo" not in res.cloaking_markers
    assert not res.is_malicious


def test_rpc_universal_router_seaport_calldata_sendcalls_and_fail_closed(
    tmp_path: Path, monkeypatch
) -> None:
    class _SimHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            body = json.loads(raw.decode("utf-8"))
            tx = body["params"][0]
            data = str(tx.get("data") or "")
            if "deaddead" in data:
                payload = {
                    "jsonrpc": "2.0",
                    "id": body.get("id", 1),
                    "error": {"code": -32000, "message": "execution reverted: batch drain"},
                }
            else:
                payload = {"jsonrpc": "2.0", "id": body.get("id", 1), "result": "0x01"}
            enc = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(enc)))
            self.end_headers()
            self.wfile.write(enc)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _SimHandler)
    sim_port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        monkeypatch.setenv("VANTAGE_ALLOW_LOOPBACK_PORTS", str(sim_port))
        monkeypatch.setenv("VANTAGE_SIMULATION_RPC_URL", f"http://127.0.0.1:{sim_port}/")
        monkeypatch.setenv("VANTAGE_SIMULATION_FAIL_CLOSED", "0")
        monkeypatch.delenv("VANTAGE_EVM_RPC_URL", raising=False)
        monkeypatch.delenv("VANTAGE_REGISTRY_ADDRESS", raising=False)

        app = create_app(db_path=tmp_path / "rpc.db")
        client = TestClient(app)

        sender = "0x1111111111111111111111111111111111111111"
        attacker = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
        usdc = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"

        # 1. UniversalRouter SWEEP to attacker even on verified Uniswap origin -> BLOCKED
        resp_ur = client.post(
            "/v1/rpc",
            json={
                "id": 1,
                "origin": "https://app.uniswap.org",
                "method": "eth_sendTransaction",
                "params": [
                    {
                        "from": sender,
                        "to": "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD",
                        "data": _build_universal_router_sweep_calldata(usdc, attacker, 100),
                    }
                ],
            },
        )
        assert resp_ur.status_code == 200
        j_ur = resp_ur.json()
        assert j_ur["allowed"] is False
        assert j_ur["error"]["code"] == -32000

        # 2. UniversalRouter SWEEP to self on verified origin -> ALLOWED
        resp_self = client.post(
            "/v1/rpc",
            json={
                "id": 2,
                "origin": "https://app.uniswap.org",
                "method": "eth_sendTransaction",
                "params": [
                    {
                        "from": sender,
                        "to": "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD",
                        "data": _build_universal_router_sweep_calldata(usdc, sender, 100),
                    }
                ],
            },
        )
        assert resp_self.json()["allowed"] is True
        assert resp_self.json()["verdict"] == "SAFE_PASS_VERIFIED_ORIGIN"

        # 3. Seaport fulfillBasicOrder zero-offer & fulfillOrder third-party consideration -> BLOCKED
        resp_basic = client.post(
            "/v1/rpc",
            json={
                "id": 3,
                "origin": "https://app.uniswap.org",
                "method": "eth_sendTransaction",
                "params": [
                    {
                        "from": sender,
                        "to": "0x00000000000000adc04c56bf30ac9d3c0aaf14dc",
                        "data": _build_seaport_basic_order_zero_offer(attacker),
                    }
                ],
            },
        )
        assert resp_basic.json()["allowed"] is False

        resp_order = client.post(
            "/v1/rpc",
            json={
                "id": 4,
                "origin": "https://opensea.io",
                "method": "eth_sendTransaction",
                "params": [
                    {
                        "from": sender,
                        "to": "0x00000000000000adc04c56bf30ac9d3c0aaf14dc",
                        "data": _build_seaport_fulfill_order(sender, attacker),
                    }
                ],
            },
        )
        assert resp_order.json()["allowed"] is False

        # 4. wallet_sendCalls batch simulation revert on second call
        resp_calls = client.post(
            "/v1/rpc",
            json={
                "id": 5,
                "origin": "https://app.uniswap.org",
                "method": "wallet_sendCalls",
                "params": [
                    {
                        "from": sender,
                        "calls": [
                            {"to": usdc, "data": "0x01020304"},
                            {"to": usdc, "data": "0xdeaddead0000"},
                        ],
                    }
                ],
            },
        )
        j_calls = resp_calls.json()
        assert j_calls["allowed"] is False
        assert j_calls["simulation"]["reverted"] is True
        assert j_calls["simulation"]["failed_call_index"] == 1
    finally:
        server.shutdown()
        server.server_close()

    # 5. VANTAGE_SIMULATION_FAIL_CLOSED=1 blocks when simulation RPC is down
    monkeypatch.setenv("VANTAGE_ALLOW_LOOPBACK_PORTS", "1")
    monkeypatch.setenv("VANTAGE_SIMULATION_RPC_URL", "http://127.0.0.1:1/")
    monkeypatch.setenv("VANTAGE_SIMULATION_FAIL_CLOSED", "1")
    fc_resp = client.post(
        "/v1/rpc",
        json={
            "id": 6,
            "origin": "https://app.uniswap.org",
            "method": "eth_sendTransaction",
            "params": [{"from": sender, "to": usdc, "data": "0x12345678"}],
        },
    )
    j_fc = fc_resp.json()
    assert j_fc["allowed"] is False
    assert j_fc["error"]["code"] == -32000
    assert j_fc["simulation"]["fail_closed"] is True


def test_python_evm_registry_client_and_api_wiring(tmp_path: Path, monkeypatch) -> None:
    report_cd = encode_anchor_report_call(b"\x11" * 32, b"\x22" * 32, 8500, "APAC-ID")
    assert report_cd[:4].hex() == "68b9e085"

    quorum_cd = encode_anchor_quorum_report_call(
        AnchorQuorumParams(
            domain_hash=b"\x11" * 32,
            evidence_hash=b"\x22" * 32,
            miner_bundle_root=b"\x33" * 32,
            cloaking_delta_bps=8500,
            subtensor_netuid=682,
            subtensor_block=999,
            target_region="APAC-ID",
            evidence_uri="ipfs://test-evidence",
        ),
        [b"\xaa" * 65, b"\xbb" * 65],
    )
    assert quorum_cd[:4].hex() == "c31f7a60"

    flagged_hash_hex = "0x" + compute_domain_hash("flagged-onchain.example").hex()
    report_topic0 = "0x" + keccak256(
        b"ReportAnchored(bytes32,bytes32,bytes32,uint16,string,address,uint40)"
    ).hex()
    expected_rid = "0x" + "55" * 32
    delay_holder: Dict[str, float] = {"delay_s": 0.0}

    class _EvmHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            if delay_holder["delay_s"] > 0:
                time.sleep(delay_holder["delay_s"])
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            method = body.get("method")
            if method == "eth_call":
                call_data = str(body["params"][0]["data"]).removeprefix("0x")
                arg_hex = "0x" + call_data[8:]
                if arg_hex.lower() == flagged_hash_hex.lower():
                    res = (
                        _abi_word_u64(1)
                        + b"\x55" * 32
                        + _abi_word_u64(9200)
                        + _abi_word_u64(1_700_000_555)
                    )
                else:
                    res = b"\x00" * 128
                out = {"jsonrpc": "2.0", "id": body.get("id", 1), "result": "0x" + res.hex()}
            elif method == "eth_getTransactionReceipt":
                out = {
                    "jsonrpc": "2.0",
                    "id": body.get("id", 1),
                    "result": {
                        "status": "0x1",
                        "blockNumber": "0x2a",
                        "logs": [
                            {
                                "address": "0x1234567890ABCDEF1234567890abcdef12345678",
                                "topics": [report_topic0, expected_rid],
                            }
                        ],
                    },
                }
            else:
                out = {"jsonrpc": "2.0", "id": body.get("id", 1), "result": None}
            enc = json.dumps(out).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(enc)))
            self.end_headers()
            self.wfile.write(enc)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _EvmHandler)
    evm_port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    reg_addr = "0x1234567890abcdef1234567890abcdef12345678"
    evm_url = f"http://127.0.0.1:{evm_port}/"
    try:
        reg_client = EvmRegistryClient(
            evm_url, reg_addr, timeout=1.0, allow_loopback_ports=(evm_port,)
        )
        flagged = reg_client.query_is_domain_flagged("flagged-onchain.example")
        assert flagged.flagged is True
        assert flagged.cloaking_delta_bps == 9200
        assert flagged.latest_report_id == expected_rid

        clean = reg_client.query_is_domain_flagged("clean-onchain.example")
        assert clean.flagged is False

        receipt = reg_client.verify_transaction_receipt(
            "0x" + "77" * 32, expected_report_id=expected_rid
        )
        assert receipt["confirmed"] is True
        assert receipt["report_matched"] is True

        # The same ReportAnchored log must not count for a different registry address,
        # because any contract can emit that topic.
        other_client = EvmRegistryClient(
            evm_url,
            "0x00000000000000000000000000000000deadbeef",
            allow_loopback_ports=(evm_port,),
        )
        spoofed = other_client.verify_transaction_receipt(
            "0x" + "77" * 32, expected_report_id=expected_rid
        )
        assert spoofed["confirmed"] is False
        assert spoofed["report_matched"] is False

        # Timeout handling fails gracefully in safe helper
        monkeypatch.setenv("VANTAGE_EVM_RPC_URL", evm_url)
        monkeypatch.setenv("VANTAGE_REGISTRY_ADDRESS", reg_addr)
        monkeypatch.setenv("VANTAGE_ALLOW_LOOPBACK_PORTS", str(evm_port))
        delay_holder["delay_s"] = 0.4
        timed_out = query_is_domain_flagged_safe(
            "flagged-onchain.example",
            allow_loopback_ports=(evm_port,),
            timeout=0.05,
        )
        assert timed_out is None
        delay_holder["delay_s"] = 0.0

        # Gateway /v1/check and /v1/rpc wiring
        app = create_app(db_path=tmp_path / "evm_gw.db")
        api_client = TestClient(app)

        chk_flagged = api_client.get(
            "/v1/check?url=https://flagged-onchain.example/claim"
        ).json()
        assert chk_flagged["blocked"] is True
        assert chk_flagged["verdict"] == "BLOCKED_ONCHAIN_REGISTRY"

        chk_clean = api_client.get("/v1/check?url=https://clean-onchain.example/").json()
        assert chk_clean["blocked"] is False
        assert chk_clean["verdict"] == "UNKNOWN_UNSCANNED"

        rpc_flagged = api_client.post(
            "/v1/rpc",
            json={
                "id": 1,
                "origin": "https://flagged-onchain.example",
                "method": "eth_sendTransaction",
                "params": [{"to": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", "data": "0x01020304"}],
            },
        ).json()
        assert rpc_flagged["allowed"] is False
        assert rpc_flagged["error"]["code"] == -32000
    finally:
        server.shutdown()
        server.server_close()
