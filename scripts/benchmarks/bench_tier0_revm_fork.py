"""Tier-0 revm fork benchmark on a live chain.

Runs real wallet transactions through `vantage simulate` (revm over a lazily forked RPC state),
three times each, and cross-checks every result against the RPC node's own `eth_call`.
Nothing is broadcast. Writes artifacts/phase3/tier0_revm_mainnet_fork.json.

  python scripts/benchmarks/bench_tier0_revm_fork.py [--rpc-url URL] [--runs 3]
"""

from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import httpx

ROOT = Path(__file__).resolve().parents[2]
BIN = ROOT / "rust" / "target" / "release" / ("vantage.exe" if sys.platform == "win32" else "vantage")

USDC = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
PERMIT2 = "0x000000000022D473030F116dDEE9F6B43aC78BA3"
BAYC = "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D"
UNKNOWN_SPENDER = "0x7a3e1d2f9c0b8a6e5d4c3b2a1f0e9d8c7b6a5f40"
FRIEND = "0x1111111111111111111111111111111111111111"
BLACKLISTED_HOLDER = "0x28C6c06298d514Db089934071355E5743bf21d60"  # USDC-blacklisted per isBlacklisted()
# Candidate large USDC holders; the first one that is not blacklisted and holds >= 1,000 USDC is used.
HOLDER_CANDIDATES = [
    "0x37305B1cD40574E4C5Ce33f8e8306Be057fD7341",
    "0x5041ed759Dd4aFc3a72b8192C143F72f4724081A",
    "0x4B16c5dE96EB2117bBE5fd171E4d203624B014aa",
    "0xD6153F5af5679a75cC85D8974463545181f48772",
    "0xF977814e90dA44bFA03b6295A0616a897441aceC",
]
MAX256 = "f" * 64


def pad(hexstr: str) -> str:
    return hexstr.lower().removeprefix("0x").rjust(64, "0")


def rpc(url: str, method: str, params: list) -> Any:
    r = httpx.post(url, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, timeout=30)
    r.raise_for_status()
    return r.json()


def pick_holder(url: str) -> str:
    for cand in HOLDER_CANDIDATES:
        bl = rpc(url, "eth_call", [{"to": USDC, "data": "0xfe575a87" + pad(cand)}, "latest"]).get("result", "0x")
        bal = rpc(url, "eth_call", [{"to": USDC, "data": "0x70a08231" + pad(cand)}, "latest"]).get("result", "0x0")
        if int(bl or "0x0", 16) == 0 and int(bal or "0x0", 16) >= 1_000 * 10**6:
            return cand
    raise SystemExit("no non-blacklisted USDC holder with >= 1,000 USDC among the candidates")


def scenarios(holder: str) -> List[Dict[str, Any]]:
    return [
        {"name": "USDC approve(max) to an unknown spender", "from": holder, "to": USDC,
         "data": "0x095ea7b3" + pad(UNKNOWN_SPENDER) + MAX256, "expect_block": True},
        {"name": "USDC transfer 1,000 USDC to a friend", "from": holder, "to": USDC,
         "data": "0xa9059cbb" + pad(FRIEND) + pad(hex(1_000 * 10**6)), "expect_block": False},
        {"name": "USDC transfer from a USDC-blacklisted sender", "from": BLACKLISTED_HOLDER, "to": USDC,
         "data": "0xa9059cbb" + pad(FRIEND) + pad(hex(1_000 * 10**6)), "expect_block": True},
        {"name": "Permit2 approve(uint160 max) to an unknown spender", "from": holder, "to": PERMIT2,
         "data": "0x87517c45" + pad(USDC) + pad(UNKNOWN_SPENDER) + pad("f" * 40) + pad("f" * 12),
         "expect_block": True},
        {"name": "BAYC setApprovalForAll(unknown, true)", "from": holder, "to": BAYC,
         "data": "0xa22cb465" + pad(UNKNOWN_SPENDER) + pad("1"), "expect_block": True},
        {"name": "USDC approve(max) to Permit2 (trusted)", "from": holder, "to": USDC,
         "data": "0x095ea7b3" + pad(PERMIT2) + MAX256, "trusted": [PERMIT2], "expect_block": False},
    ]


def run_sim(url: str, sc: Dict[str, Any], prefetch: bool = True) -> Dict[str, Any]:
    cmd = [str(BIN), "simulate", "--rpc-url", url, "--from", sc["from"], "--to", sc["to"], "--data", sc["data"]]
    if not prefetch:
        cmd.append("--no-prefetch")
    if sc.get("trusted"):
        cmd += ["--trusted", ",".join(sc["trusted"])]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    if p.returncode != 0:
        raise RuntimeError(f"{sc['name']}: {p.stderr.strip()[:300]}")
    return json.loads(p.stdout)


def node_eth_call(url: str, sc: Dict[str, Any], block: str) -> Dict[str, Any]:
    body = rpc(url, "eth_call", [{"from": sc["from"], "to": sc["to"], "data": sc["data"]}, block])
    if "error" in body:
        return {"status": "revert", "message": str(body["error"].get("message", ""))[:160]}
    return {"status": "success", "output": body.get("result")}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpc-url", default="https://ethereum-rpc.publicnode.com")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--out", type=Path, default=ROOT / "artifacts" / "phase3" / "tier0_revm_mainnet_fork.json")
    args = ap.parse_args()
    if not BIN.exists():
        raise SystemExit(f"build the CLI first: cargo build --release -p vantage-cli ({BIN})")

    holder = pick_holder(args.rpc_url)
    results = []
    for sc in scenarios(holder):
        runs = [run_sim(args.rpc_url, sc) for _ in range(args.runs)]
        lazy = run_sim(args.rpc_url, sc, prefetch=False)
        last = runs[-1]
        out = last["outcome"]
        node = node_eth_call(args.rpc_url, sc, last["fork_block"])
        sim_status = "success" if out["status"] == "success" else "revert"
        agrees = node["status"] == sim_status and (
            sim_status == "success" or (out.get("revert_reason") or "") in node.get("message", "")
        )
        results.append({
            "scenario": sc["name"],
            "from": sc["from"], "to": sc["to"], "calldata": sc["data"],
            "fork_block": int(last["fork_block"], 16),
            "status": out["status"],
            "revert_reason": out.get("revert_reason"),
            "gas_used": out["gas_used"],
            "asset_changes": out["asset_changes"],
            "warnings": out["warnings"],
            "block_recommended": out["block_recommended"],
            "expected_block": sc["expect_block"],
            "verdict_as_expected": out["block_recommended"] == sc["expect_block"],
            "node_eth_call": node,
            "matches_node_eth_call": agrees,
            "cold_ms": [round(r["timing"]["cold_us"] / 1000, 1) for r in runs],
            "cold_rpc_requests": [r["timing"]["cold_rpc_calls"] for r in runs],
            "warm_us": [r["timing"]["warm_us"] for r in runs],
            "prefetched_accounts": last["timing"]["prefetched_accounts"],
            "prefetched_slots": last["timing"]["prefetched_slots"],
            "lazy_no_prefetch": {
                "cold_ms": round(lazy["timing"]["cold_us"] / 1000, 1),
                "cold_rpc_requests": lazy["timing"]["cold_rpc_calls"],
                "same_verdict": lazy["outcome"]["block_recommended"] == out["block_recommended"]
                and lazy["outcome"]["status"] == out["status"],
            },
        })
        print(f"{sc['name']}: {out['status']} block={out['block_recommended']} node_match={agrees} "
              f"cold~{statistics.median(results[-1]['cold_ms'])} ms warm~{statistics.median(results[-1]['warm_us'])} us")

    all_cold = [v for r in results for v in r["cold_ms"]]
    all_warm = [v for r in results for v in r["warm_us"]]
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "engine": "revm 43.0.3 via `vantage simulate` (rust/crates/vantage-sim)",
        "chain": "Ethereum mainnet (chain id 1), forked lazily over JSON-RPC, nothing broadcast",
        "rpc_url": args.rpc_url,
        "runs_per_scenario": args.runs,
        "holder_used": holder,
        "scenarios": results,
        "summary": {
            "scenarios": len(results),
            "verdicts_as_expected": sum(r["verdict_as_expected"] for r in results),
            "match_node_eth_call": sum(r["matches_node_eth_call"] for r in results),
            "warm_us_median": statistics.median(all_warm),
            "warm_us_max": max(all_warm),
            "cold_ms_median": statistics.median(all_cold),
            "cold_ms_max": max(all_cold),
            "lazy_cold_ms_median": statistics.median(r["lazy_no_prefetch"]["cold_ms"] for r in results),
            "prefetch_and_lazy_agree": all(r["lazy_no_prefetch"]["same_verdict"] for r in results),
        },
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
