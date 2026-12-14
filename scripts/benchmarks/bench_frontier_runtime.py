"""Measure real end-to-end latencies for Vantage frontier runtime components.

Runs the compiled Rust release binary (`vantage bench`) plus Python Tier-0,
2PC-TLS/PBQC, and MCP verification loops, emitting exact measured timings.
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import time
from typing import Any, Dict

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from api.mcp_server import handle_mcp_request
from api.tier0_guard import simulate_tier0_local
from subnet.ed25519_pure import Ed25519Keypair
from subnet.zktls_bridge import build_redacted_presentation, verify_redacted_presentation


def _find_rust_binary() -> Path:
    candidates = [
        ROOT / "rust" / "target" / "release" / "vantage.exe",
        ROOT / "rust" / "target" / "release" / "vantage",
        ROOT / "rust" / "target" / "debug" / "vantage.exe",
        ROOT / "rust" / "target" / "debug" / "vantage",
    ]
    for path in candidates:
        if path.is_file():
            return path
    found = shutil.which("vantage")
    if found:
        return Path(found)
    raise FileNotFoundError("Compiled vantage Rust binary not found")


def run_benchmark(iterations: int = 2000) -> Dict[str, Any]:
    rust_bin = _find_rust_binary()
    proc = subprocess.run(
        [str(rust_bin), "bench", "--iterations", str(iterations)],
        check=True,
        capture_output=True,
        text=True,
    )
    rust_bench = json.loads(proc.stdout)

    # Python Tier-0 local simulation benchmark
    py_iters = min(iterations, 1000)
    permit2_params = [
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
    ]
    t0 = time.perf_counter()
    for _ in range(py_iters):
        res = simulate_tier0_local(
            method="eth_signTypedData_v4",
            params=permit2_params,
            origin="https://claim-airdrop.example",
            claimed_intent="Claim Airdrop",
        )
        assert res["blocked"] is True
    py_tier0_ms = (time.perf_counter() - t0) * 1000.0

    # Python 2PC-TLS verify benchmark
    notary = Ed25519Keypair.from_seed(bytes([0x42] * 32))
    _, raw_tlsn = build_redacted_presentation(
        server_name="claim-airdrop.example",
        cert_chain_sha256="ab" * 32,
        leaf_cert_subject="CN=claim-airdrop.example",
        issuer_cn="Let's Encrypt R10",
        http_headers=[("Host", "claim-airdrop.example"), ("Cookie", "sid=secret")],
        js_payload_slice="const p='Permit2'; eth_signTypedData_v4();",
        anchor_id="anchor-apac-id",
        region="APAC-ID",
        challenge_nonce="drand-round-9941820",
        mpc_round_start_ms=1_765_000_000_000,
        delta_t_rtt_ms=14.5,
        redaction_salt_hex="0123456789abcdef",
        notary_keypair=notary,
    )
    zktls_iters = 100
    t1 = time.perf_counter()
    for _ in range(zktls_iters):
        v = verify_redacted_presentation(
            raw_tlsn,
            expected_domain="claim-airdrop.example",
            expected_challenge_nonce="drand-round-9941820",
            trusted_notary_pk_hex=notary.public_key_hex,
        )
        assert v.valid is True
    py_zktls_ms = (time.perf_counter() - t1) * 1000.0

    # MCP vantage_verify_tx dispatch benchmark
    mcp_req = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "vantage_verify_tx",
            "arguments": {
                "method": "eth_signTypedData_v4",
                "origin": "https://claim-airdrop.example",
                "claimed_intent": "Claim Airdrop",
                "params": permit2_params,
            },
        },
    }
    t2 = time.perf_counter()
    for _ in range(py_iters):
        resp = handle_mcp_request(mcp_req)
        assert resp is not None and resp["result"]["structuredContent"]["blocked"] is True
    py_mcp_ms = (time.perf_counter() - t2) * 1000.0

    return {
        "rust_binary": str(rust_bin),
        "rust_bench": rust_bench,
        "python_bench": {
            "tier0_evm_sim": {
                "iterations": py_iters,
                "total_ms": round(py_tier0_ms, 2),
                "avg_us": round((py_tier0_ms * 1000.0) / py_iters, 2),
            },
            "zktls_pbqc_verify": {
                "iterations": zktls_iters,
                "presentation_bytes": len(raw_tlsn),
                "total_ms": round(py_zktls_ms, 2),
                "avg_us": round((py_zktls_ms * 1000.0) / zktls_iters, 2),
            },
            "mcp_verify_tx": {
                "iterations": py_iters,
                "total_ms": round(py_mcp_ms, 2),
                "avg_us": round((py_mcp_ms * 1000.0) / py_iters, 2),
            },
        },
    }


if __name__ == "__main__":
    print(json.dumps(run_benchmark(), indent=2))
