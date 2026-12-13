"""Tier-2 TLSNotary benchmark against real public HTTPS servers.

Starts a `vantage-tlsn notary` (the validator's role, its own secp256k1 key in a temporary
directory), then for each target runs `prove` (MPC-TLS with the notary, the miner's role),
`present` (request without User-Agent value, response without Set-Cookie values) and
`verify --expect-notary`. Adds two negative checks on a real presentation: one flipped byte,
and a wrong expected notary key; both must be rejected.

Writes artifacts/phase3/tier2_tlsnotary_witness.json. Presentations stay in the temp directory.

  cargo build --release --manifest-path rust/tlsn-witness/Cargo.toml
  python scripts/benchmarks/bench_tier2_tlsnotary.py
"""

from __future__ import annotations

import json
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[2]
EXE = "vantage-tlsn.exe" if sys.platform == "win32" else "vantage-tlsn"
BIN = ROOT / "rust" / "tlsn-witness" / "target" / "release" / EXE
NOTARY = "127.0.0.1:7047"

RPC = '{"jsonrpc":"2.0","id":1,"method":"%s","params":[]}'
TARGETS: List[Dict[str, Any]] = [
    {"name": "subtensor_evm_testnet_chain_id", "url": "https://test.chain.opentensor.ai", "method": "POST", "body": RPC % "eth_chainId",
     "why": "chain 945 RPC answer behind the Vantage registry"},
    {"name": "ethereum_block_number", "url": "https://ethereum-rpc.publicnode.com", "method": "POST", "body": RPC % "eth_blockNumber",
     "why": "Ethereum state a Tier-0 fork is pinned to"},
    {"name": "solana_slot", "url": "https://solana-rpc.publicnode.com", "method": "POST", "body": RPC % "getSlot",
     "why": "Solana slot a LiteSVM fork reads"},
    {"name": "coinbase_eth_usd", "url": "https://api.coinbase.com/v2/prices/ETH-USD/spot", "method": "GET",
     "why": "public price feed"},
    {"name": "uniswap_robots", "url": "https://app.uniswap.org/robots.txt", "method": "GET",
     "why": "content served by a top DeFi frontend"},
    {"name": "lido_robots", "url": "https://stake.lido.fi/robots.txt", "method": "GET",
     "why": "content served by a top DeFi frontend"},
    {"name": "lido_robots_160k", "url": "https://stake.lido.fi/robots.txt", "method": "GET", "max_recv": 160 * 1024,
     "why": "same URL with max_recv raised: the server answers with a ~107 KB 404 page"},
    {"name": "aave_robots", "url": "https://app.aave.com/robots.txt", "method": "GET",
     "why": "content served by a top DeFi frontend"},
]


def run(args: List[str], timeout: int = 240) -> Dict[str, Any]:
    t = time.perf_counter()
    r = subprocess.run([str(BIN), *args], capture_output=True, text=True, encoding="utf-8", timeout=timeout)
    ms = round((time.perf_counter() - t) * 1000)
    if r.returncode != 0:
        return {"ok": False, "error": (r.stderr.strip() or r.stdout.strip())[-400:], "wall_ms": ms}
    out = json.loads(r.stdout)
    out["ok"] = True
    out["wall_ms"] = ms
    return out


def wait_port(addr: str, timeout: float = 10) -> None:
    host, port = addr.split(":")
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection((host, int(port)), timeout=1).close()
            return
        except OSError:
            time.sleep(0.2)
    raise SystemExit("notary did not start")


def main() -> int:
    if not BIN.exists():
        raise SystemExit(f"build first: cargo build --release --manifest-path rust/tlsn-witness/Cargo.toml ({BIN})")
    tmp = Path(tempfile.mkdtemp(prefix="vantage-tlsn-"))
    notary = subprocess.Popen([str(BIN), "notary", "--listen", NOTARY, "--key-file", str(tmp / "notary.key")],
                              stdout=subprocess.PIPE, text=True, encoding="utf-8")
    try:
        first = json.loads(notary.stdout.readline())
        key = first["public_key"]
        wait_port(NOTARY)
        rows = []
        for t in TARGETS:
            prefix = str(tmp / t["name"])
            args = ["prove", "--notary", NOTARY, "--url", t["url"], "--method", t["method"], "--out-prefix", prefix]
            if t.get("body"):
                args += ["--body", t["body"]]
            if t.get("max_recv"):
                args += ["--max-recv", str(t["max_recv"]), "--timeout-s", "200"]
            row: Dict[str, Any] = {"target": t["name"], "url": t["url"], "method": t["method"], "why": t["why"],
                                   "max_recv": t.get("max_recv", 16384)}
            row["prove"] = run(args, timeout=300)
            if row["prove"]["ok"]:
                row["present"] = run(["present", "--out-prefix", prefix])
                v = run(["verify", "--presentation", prefix + ".presentation.tlsn", "--expect-notary", key])
                if v.get("ok"):
                    v["response_head"] = v["response_head"].split("\r\n")[0]
                row["verify"] = v
            rows.append(row)
            p, v = row["prove"], row.get("verify", {})
            print(f"{t['name']:32s} prove={p['ok']} {p.get('total_ms', '-')}ms verify={v.get('ok')} "
                  f"server={v.get('server_name')} tls={v.get('tls_version')} body={v.get('response_body_preview', p.get('error', ''))[:70]!r}")

        # Negative checks on the first verified presentation.
        negative: Dict[str, Any] = {}
        good = next((r for r in rows if r.get("verify", {}).get("ok")), None)
        if good:
            src = Path(str(tmp / good["target"]) + ".presentation.tlsn")
            data = bytearray(src.read_bytes())
            data[len(data) // 2] ^= 0x01
            bad = tmp / "tampered.presentation.tlsn"
            bad.write_bytes(bytes(data))
            negative["flipped_byte_rejected"] = not run(["verify", "--presentation", str(bad), "--expect-notary", key]).get("ok")
            negative["wrong_notary_key_rejected"] = not run(["verify", "--presentation", str(src), "--expect-notary", "02" + "ab" * 32]).get("ok")
            negative["on"] = good["target"]
        print("negative checks:", negative)

        ok = [r for r in rows if r.get("verify", {}).get("ok")]
        report = {
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "engine": "TLSNotary tlsn v0.1.0-beta.1 (MPC-TLS), rust/tlsn-witness `vantage-tlsn`",
            "setup": "notary and prover as separate processes on one machine over TCP localhost; servers are the real public hosts below",
            "notary_public_key": key,
            "notary_key_note": "fresh key per run, generated in a temp directory and never written to the repo",
            "targets": rows,
            "negative_checks": negative,
            "summary": {
                "verified": f"{len(ok)}/{len(rows)}",
                "prove_total_ms_median": statistics.median(r["prove"]["total_ms"] for r in ok) if ok else None,
                "verify_ms_median": statistics.median(r["verify"]["verify_ms"] for r in ok) if ok else None,
                "presentation_bytes_median": statistics.median(r["present"]["bytes"] for r in ok) if ok else None,
            },
            "limits": "TLSNotary supports TLS 1.2 only, and max_recv (16 KiB here) must cover the whole response; "
            "the notary and prover share a machine in this run, so network latency between them is not measured.",
        }
        out = ROOT / "artifacts" / "phase3" / "tier2_tlsnotary_witness.json"
        out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report["summary"], indent=2))
    finally:
        notary.terminate()
        notary.wait(timeout=10)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
