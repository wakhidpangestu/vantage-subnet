"""Tests for Vantage MCP JSON-RPC 2.0 server and Gateway Merkle + Tier-0 wiring."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

from fastapi.testclient import TestClient

from api.mcp_server import handle_mcp_request
from api.registry_bridge import compute_domain_hash
from api.server import create_app
from api.threat_merkle import VERDICT_MALICIOUS, build_epoch_batch, verify_threat_proof


def test_mcp_initialize_and_tools_list() -> None:
    init_resp = handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp is not None
    assert init_resp["result"]["serverInfo"]["name"] == "vantage-mcp-guard"

    list_resp = handle_mcp_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    assert list_resp is not None
    names = {t["name"] for t in list_resp["result"]["tools"]}
    assert names == {
        "vantage_verify_tx",
        "vantage_check_origin",
        "vantage_verify_merkle_threat",
    }


def test_mcp_tools_call_permit2_solana_poisoning_clean_and_merkle() -> None:
    # 1. Malicious Permit2 drainer -> BLOCK + JSON-RPC -32000 + intent_mismatch
    r_permit2 = handle_mcp_request(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "vantage_verify_tx",
                "arguments": {
                    "method": "eth_signTypedData_v4",
                    "origin": "https://airdrop-claim.example",
                    "claimed_intent": "Claim Airdrop",
                    "params": [
                        "0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",
                        {
                            "primaryType": "PermitSingle",
                            "domain": {
                                "name": "Permit2",
                                "verifyingContract": "0x000000000022d473030f116ddee9f6b43ac78ba3",
                            },
                            "message": {
                                "details": {
                                    "token": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
                                    "amount": "1461501637330902918203684832716283019655932542975",
                                },
                                "spender": "0xbad0000000000000000000000000000000000bad",
                            },
                        },
                    ],
                },
            },
        }
    )
    assert r_permit2 is not None
    sc = r_permit2["result"]["structuredContent"]
    assert sc["verdict"] == "BLOCK"
    assert sc["blocked"] is True
    assert sc["jsonrpc_error"]["code"] == -32000
    assert sc["intent_mismatch"]["detected"] is True
    assert any(d["asset"] == "USDC" and d["is_unlimited"] for d in sc["state_diff"])

    # 2. Malicious Solana SetAuthority -> BLOCK
    r_sol = handle_mcp_request(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "vantage_verify_tx",
                "arguments": {
                    "method": "solana_signAllTransactions",
                    "origin": "https://sol-rewards.example",
                    "claimed_intent": "Claim Rewards",
                    "params": {
                        "transactions": [
                            {
                                "program": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
                                "instruction": "SetAuthority",
                                "newAuthority": "DrA1nErAuTh0r1ty111111111111111111111111111",
                            }
                        ]
                    },
                },
            },
        }
    )
    assert r_sol is not None
    sc_sol = r_sol["result"]["structuredContent"]
    assert sc_sol["verdict"] == "BLOCK"
    assert sc_sol["chain"] == "solana"
    assert sc_sol["jsonrpc_error"]["code"] == -32000

    # 3. Domain-less address poisoning -> BLOCK
    lookalike = "0xab1200000000000000000000000000000000ef99"
    legit = "0xab1299998888777766665555444433332222ef99"
    calldata = "0xa9059cbb" + ("0" * 24) + lookalike[2:] + ("0" * 56) + "3b9aca00"
    r_poison = handle_mcp_request(
        {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "vantage_verify_tx",
                "arguments": {
                    "method": "eth_sendTransaction",
                    "params": [
                        {
                            "from": "0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",
                            "to": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
                            "data": calldata,
                        }
                    ],
                    "known_counterparties": [legit],
                },
            },
        }
    )
    assert r_poison is not None
    sc_poison = r_poison["result"]["structuredContent"]
    assert sc_poison["verdict"] == "BLOCK"
    assert sc_poison["domainless_firewall"]["triggered"] is True
    assert sc_poison["domainless_firewall"]["address_poisoning_detected"] is True
    assert sc_poison["domainless_firewall"]["matched_counterparty"] == legit

    # 4. Clean Uniswap v4 swap -> ALLOW
    r_clean = handle_mcp_request(
        {
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "vantage_verify_tx",
                "arguments": {
                    "method": "eth_sendTransaction",
                    "origin": "https://app.uniswap.org",
                    "claimed_intent": "Swap USDC to ETH",
                    "params": [
                        {
                            "from": "0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",
                            "to": "0x66a9893cc07d91d95644aedd05d03f95e1dba8af",
                            "data": "0x3593564c0000000000000000000000000000000000000000000000000000000000000060",
                        }
                    ],
                },
            },
        }
    )
    assert r_clean is not None
    sc_clean = r_clean["result"]["structuredContent"]
    assert sc_clean["verdict"] == "ALLOW"
    assert sc_clean["blocked"] is False

    # 5. Origin quorum check across 8 regions: caller-supplied witness_reports are untrusted
    r_origin = handle_mcp_request(
        {
            "jsonrpc": "2.0",
            "id": 14,
            "method": "tools/call",
            "params": {
                "name": "vantage_check_origin",
                "arguments": {
                    "origin": "https://cloaked-claim.example",
                    "region": "APAC-ID",
                    "witness_reports": [
                        {"region": "APAC-ID", "reported_malicious": True, "zktls_verified": True},
                        {"region": "US-DC", "reported_malicious": False, "zktls_verified": True},
                    ],
                },
            },
        }
    )
    assert r_origin is not None
    sc_origin = r_origin["result"]["structuredContent"]
    assert sc_origin["verdict"] == "WARN"
    assert sc_origin["geo_cloaked"] is False
    assert sc_origin["convicted_regions"] == []
    assert sc_origin["canonical_region_count"] == 8
    assert all(r["zktls_verified"] is False for r in sc_origin["unverified_caller_reports"])

    # 6. Merkle threat proof verification matching api/threat_merkle.py
    commitment = "0x" + ("22" * 32)
    r_merkle = handle_mcp_request(
        {
            "jsonrpc": "2.0",
            "id": 15,
            "method": "tools/call",
            "params": {
                "name": "vantage_verify_merkle_threat",
                "arguments": {
                    "epoch": 9,
                    "domain": "cloaked-claim.example",
                    "batch_records": [
                        {
                            "domain": "cloaked-claim.example",
                            "presentation_commitment": commitment,
                            "region": "APAC-ID",
                            "verdict": VERDICT_MALICIOUS,
                        },
                        {
                            "domain": "safe-app.example",
                            "presentation_commitment": "0x" + ("33" * 32),
                            "region": "US-DC",
                            "verdict": 1,
                        },
                    ],
                },
            },
        }
    )
    assert r_merkle is not None
    sc_m = r_merkle["result"]["structuredContent"]
    assert sc_m["verified"] is True
    assert sc_m["leaf_count"] == 2
    assert sc_m["verify_threat_calldata"].startswith("0x")
    assert verify_threat_proof(sc_m["root"], sc_m["leaf"], sc_m["proof"]) is True


def test_mcp_stdio_transport_roundtrip() -> None:
    req_lines = "\n".join(
        [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
        ]
    ) + "\n"
    proc = subprocess.run(
        [sys.executable, "-m", "api.mcp_server"],
        input=req_lines,
        text=True,
        capture_output=True,
        check=True,
        timeout=15,
    )
    lines = [json.loads(ln) for ln in proc.stdout.strip().splitlines() if ln.strip()]
    assert len(lines) == 2
    assert lines[0]["id"] == 1
    assert lines[1]["id"] == 2
    assert len(lines[1]["result"]["tools"]) == 3


def test_gateway_merkle_endpoints_and_enriched_guard_rpc_scan(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "merkle_test.db")
    client = TestClient(app)

    # 1. Enriched POST /v1/scan includes state_diff, intent_mismatch, tier_executed, zktls_attestation
    scan_res = client.post(
        "/v1/scan",
        json={"url": "https://claim-airdrop.example", "target_region": "APAC-ID", "live_probe": False},
    )
    assert scan_res.status_code == 200
    scan_body = scan_res.json()
    assert "state_diff" in scan_body
    assert "intent_mismatch" in scan_body
    assert "tier_executed" in scan_body
    assert "zktls_attestation" in scan_body

    # 2. Enriched POST /v1/guard and POST /v1/rpc
    rpc_payload = {
        "id": 77,
        "method": "eth_signTypedData_v4",
        "origin": "https://airdrop-claim.example",
        "claimed_intent": "Claim Airdrop",
        "params": [
            "0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",
            {
                "primaryType": "PermitSingle",
                "domain": {
                    "name": "Permit2",
                    "verifyingContract": "0x000000000022d473030f116ddee9f6b43ac78ba3",
                },
                "message": {
                    "details": {
                        "token": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
                        "amount": "1461501637330902918203684832716283019655932542975",
                    },
                    "spender": "0xbad0000000000000000000000000000000000bad",
                },
            },
        ],
    }
    for path in ("/v1/rpc", "/v1/guard"):
        resp = client.post(path, json=rpc_payload)
        assert resp.status_code == 200
        body = resp.json()
        assert body["blocked"] is True
        assert body["error"]["code"] == -32000
        assert body["tier_executed"] == "tier0_local_sim"
        assert body["intent_mismatch"]["detected"] is True
        assert len(body["state_diff"]) >= 1

    # 3. Read-only Merkle endpoints wired to api/threat_merkle.py
    latest_empty = client.get("/v1/merkle/latest?epoch=5")
    assert latest_empty.status_code == 200
    assert latest_empty.json()["leaf_count"] == 0

    rec_a = {
        "domain_hash": "0x" + compute_domain_hash("drainer.example").hex(),
        "presentation_commitment": "0x" + ("aa" * 32),
        "region": "APAC-ID",
        "verdict": 3,
    }
    rec_b = {
        "domain_hash": "0x" + compute_domain_hash("safe.example").hex(),
        "presentation_commitment": "0x" + ("bb" * 32),
        "region": "EU-DE",
        "verdict": 1,
    }
    expected_batch = build_epoch_batch([rec_a, rec_b], epoch=5)

    proof_resp = client.post(
        "/v1/merkle/proof",
        json={"epoch": 5, "domain": "drainer.example", "records": [rec_a, rec_b]},
    )
    assert proof_resp.status_code == 200
    proof_body = proof_resp.json()
    assert proof_body["verified"] is True
    assert proof_body["root"] == expected_batch["root"]
    assert proof_body["verify_threat_calldata"].startswith("0x")

    # Verify supplied root + proof round-trip
    verify_resp = client.post(
        "/v1/merkle/proof",
        json={
            "epoch": 5,
            "domain": "drainer.example",
            "presentation_commitment": rec_a["presentation_commitment"],
            "region": "APAC-ID",
            "verdict": 3,
            "root": proof_body["root"],
            "proof": proof_body["proof"],
        },
    )
    assert verify_resp.status_code == 200
    assert verify_resp.json()["verified"] is True

    # 4. HTTP MCP endpoint
    mcp_resp = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 99, "method": "tools/list", "params": {}},
    )
    assert mcp_resp.status_code == 200
    assert len(mcp_resp.json()["result"]["tools"]) == 3
