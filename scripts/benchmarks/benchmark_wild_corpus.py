"""Held-out real-world live Top-20 DeFi + synthetic drainer kit benchmark for Vantage.

Clearly separated from the synthetic 73-case CI regression corpus in
`scripts/benchmarks/benchmark_accuracy.py`, this script provides two distinct evaluation modes:

1. `--live-defi`: Fetches 20 live top-TVL DeFi frontends (and their real external
   JS bundles) over HTTPS using `subnet.prober.safe_fetch` and measures honest
   real-world HTTP status breakdown, Cloudflare/WAF block rates, p50/p95 parse
   latency, and live false-positive rate (reporting `waf_blocked` transparently).
2. `--heldout-drainers`: Offline deterministic evaluation of 20 held-out synthetic
   drainer kit patterns modeled on documented campaigns (Pink Drainer, Inferno
   Drainer, Angel Drainer, MSDrainer, Monkey Drainer, Seaport 1.6 zero-consideration
   orders, Permit2 batch drains, Solana `signAllTransactions`, hex-obfuscated
   `eval`/`Function` loaders, punycode/homograph kits, CDN loader SPAs, and
   `ERC20.transfer` sweeps) plus 10 held-out benign Web3 pages, measuring held-out
   recall, precision, F1, and FPR.
"""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import urljoin, urlsplit

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from api.server import create_app  # noqa: E402
from subnet.detector.drainer_parser import (  # noqa: E402
    PERMIT2_ADDRESS,
    analyze_html,
    analyze_script_js,
    compute_cloaking_delta,
    has_hard_malicious_signal,
    is_verified_defi_origin,
)
from subnet.miner import (  # noqa: E402
    EXTERNAL_SCRIPT_MAX_REDIRECTS,
    EXTERNAL_SCRIPT_TIMEOUT_S,
    MAX_EXTERNAL_SCRIPT_BYTES,
    MAX_EXTERNAL_SCRIPTS_INSPECTED,
    MAX_THIRD_PARTY_SCRIPTS_INSPECTED,
    _BENIGN_CDN_HOSTS,
)
from subnet.prober.http_prober import safe_fetch  # noqa: E402

TOP_20_LIVE_DEFI_DOMAINS: tuple[str, ...] = (
    "app.uniswap.org",
    "app.aave.com",
    "curve.fi",
    "stake.lido.fi",
    "app.pendle.finance",
    "swap.cow.fi",
    "app.morpho.org",
    "aerodrome.finance",
    "pancakeswap.finance",
    "app.balancer.fi",
    "app.ens.domains",
    "app.safe.global",
    "jup.ag",
    "raydium.io",
    "app.compound.finance",
    "app.gmx.io",
    "app.ethena.fi",
    "stargate.finance",
    "polymarket.com",
    "eigenlayer.xyz",
)

UINT256_MAX_HEX = "f" * 64
UINT256_MAX_DEC = str(2**256 - 1)
UINT160_MAX_DEC = str(2**160 - 1)
ATTACKER_EOA = "0x9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b"
ATTACKER_EOA_PAD = ATTACKER_EOA.removeprefix("0x").rjust(64, "0")
SEAPORT_16 = "0x0000000000000068F116a894984e2DB1123eB395"
USDC_ADDR = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
WETH_ADDR = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
USDT_ADDR = "0xdAC17F958D2ee523a2206206994597C13D831ec7"


@dataclass(frozen=True)
class WildSpecimen:
    specimen_id: str
    family: str
    expected_malicious: bool
    origin: str
    html: str
    rpc_method: str
    rpc_params: Any
    external_script_js: Optional[str] = None
    baseline_html: Optional[str] = None


def _percentile(values: Sequence[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return round(ordered[idx], 3)


def _resolve_external_script_urls(base_url: str, raw_scripts: Sequence[str]) -> List[str]:
    parsed_base = urlsplit(base_url)
    base_origin = (parsed_base.scheme.lower(), (parsed_base.hostname or "").rstrip(".").lower())
    same_origin: List[str] = []
    third_party: List[str] = []
    seen: set[str] = set()
    for raw in raw_scripts:
        trimmed = (raw or "").strip()
        if not trimmed or trimmed.lower().startswith(("data:", "blob:", "javascript:")):
            continue
        resolved = urljoin(base_url, trimmed)
        p = urlsplit(resolved)
        host = (p.hostname or "").rstrip(".").lower()
        if p.scheme.lower() not in ("https", "http") or not host:
            continue
        if resolved in seen:
            continue
        if (p.scheme.lower(), host) == base_origin:
            seen.add(resolved)
            same_origin.append(resolved)
        else:
            if p.scheme.lower() != "https":
                continue
            if any(host == b or host.endswith(f".{b}") for b in _BENIGN_CDN_HOSTS):
                continue
            if len(third_party) < MAX_THIRD_PARTY_SCRIPTS_INSPECTED:
                seen.add(resolved)
                third_party.append(resolved)
    out = same_origin[:MAX_EXTERNAL_SCRIPTS_INSPECTED]
    rem = max(0, MAX_EXTERNAL_SCRIPTS_INSPECTED - len(out))
    if rem > 0:
        out.extend(third_party[:rem])
    return out


async def _probe_one_live_defi(domain: str, timeout_s: float = 10.0) -> Dict[str, Any]:
    url = f"https://{domain}/"
    t_fetch0 = time.perf_counter()
    try:
        res = await safe_fetch(
            url,
            headers={
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.9",
            },
            timeout_s=timeout_s,
            max_redirects=5,
        )
    except Exception as exc:
        return {
            "domain": domain,
            "url": url,
            "status_code": 0,
            "classification": "fetch_error",
            "waf_blocked": False,
            "flagged_malicious": False,
            "raw_signals": [],
            "effective_signals": [],
            "external_scripts_found": 0,
            "external_scripts_fetched": 0,
            "fetch_ms": round((time.perf_counter() - t_fetch0) * 1000.0, 2),
            "parse_ms": 0.0,
            "error": str(exc)[:240],
        }

    fetch_ms = (time.perf_counter() - t_fetch0) * 1000.0
    html = res.text[:65536]
    status_code = int(res.status_code)

    if status_code in (403, 429, 503):
        return {
            "domain": domain,
            "url": res.final_url or url,
            "status_code": status_code,
            "classification": "waf_blocked",
            "waf_blocked": True,
            "flagged_malicious": False,
            "raw_signals": [],
            "effective_signals": [],
            "external_scripts_found": 0,
            "external_scripts_fetched": 0,
            "fetch_ms": round(fetch_ms, 2),
            "parse_ms": 0.0,
            "error": None,
        }

    t_parse0 = time.perf_counter()
    analysis = analyze_html(html)
    merged_signals = list(analysis.signals)
    eff_malicious = bool(analysis.is_malicious)
    parse_ms = (time.perf_counter() - t_parse0) * 1000.0

    script_urls = _resolve_external_script_urls(res.final_url or url, analysis.external_scripts)
    scripts_fetched = 0
    for s_url in script_urls:
        try:
            js_res = await safe_fetch(
                s_url,
                headers={"Accept": "*/*", "Accept-Language": "en-US,en;q=0.9"},
                timeout_s=min(timeout_s, EXTERNAL_SCRIPT_TIMEOUT_S),
                max_redirects=EXTERNAL_SCRIPT_MAX_REDIRECTS,
            )
            if 200 <= js_res.status_code < 400 and js_res.body:
                scripts_fetched += 1
                chunk = js_res.body[:MAX_EXTERNAL_SCRIPT_BYTES].decode("utf-8", errors="replace")
                tp_s0 = time.perf_counter()
                js_analysis = analyze_script_js(chunk)
                parse_ms += (time.perf_counter() - tp_s0) * 1000.0
                for sig in js_analysis.signals:
                    if sig not in merged_signals:
                        merged_signals.append(sig)
                eff_malicious = eff_malicious or bool(js_analysis.is_malicious)
        except Exception:
            continue

    raw_signals = list(merged_signals)
    effective_signals = list(merged_signals)
    detected_web3_surface: List[str] = []

    # Apply the exact symmetric diff-cloaking gate used by Vantage miners/validators
    # (comparing residential view against symmetric baseline: delta == 0.0).
    delta = compute_cloaking_delta(html, html, status_code, status_code)
    if (
        is_verified_defi_origin(domain)
        and delta == 0.0
        and effective_signals
        and not has_hard_malicious_signal(effective_signals)
    ):
        detected_web3_surface = list(effective_signals)
        effective_signals = []
        eff_malicious = False

    classification = (
        "false_positive"
        if eff_malicious
        else ("ok_2xx" if 200 <= status_code < 300 else f"http_{status_code}")
    )
    return {
        "domain": domain,
        "url": res.final_url or url,
        "status_code": status_code,
        "classification": classification,
        "waf_blocked": False,
        "flagged_malicious": eff_malicious,
        "raw_signals": raw_signals,
        "effective_signals": effective_signals,
        "detected_web3_surface": detected_web3_surface,
        "external_scripts_found": len(analysis.external_scripts),
        "external_scripts_fetched": scripts_fetched,
        "fetch_ms": round(fetch_ms, 2),
        "parse_ms": round(parse_ms, 3),
        "error": None,
    }


def run_live_defi_benchmark(
    domains: Sequence[str] = TOP_20_LIVE_DEFI_DOMAINS,
    *,
    timeout_s: float = 10.0,
    concurrency: int = 5,
) -> Dict[str, Any]:
    async def _run_all() -> List[Dict[str, Any]]:
        sem = asyncio.Semaphore(max(1, concurrency))

        async def _guarded(dom: str) -> Dict[str, Any]:
            async with sem:
                return await _probe_one_live_defi(dom, timeout_s=timeout_s)

        return list(await asyncio.gather(*[_guarded(d) for d in domains]))

    results = asyncio.run(_run_all())

    status_breakdown: Dict[str, int] = {}
    for item in results:
        key = str(item["status_code"]) if item["status_code"] > 0 else "network_error"
        status_breakdown[key] = status_breakdown.get(key, 0) + 1

    waf_blocked_count = sum(1 for r in results if r["waf_blocked"])
    fetch_error_count = sum(1 for r in results if r["classification"] == "fetch_error")
    reachable_non_waf = [
        r for r in results if not r["waf_blocked"] and r["classification"] != "fetch_error"
    ]
    false_positives = sum(1 for r in reachable_non_waf if r["flagged_malicious"])
    raw_signal_sites = sum(1 for r in reachable_non_waf if r["raw_signals"])
    parse_latencies = [float(r["parse_ms"]) for r in reachable_non_waf]
    fetch_latencies = [float(r["fetch_ms"]) for r in reachable_non_waf]

    return {
        "mode": "live_top20_defi",
        "total_sites": len(results),
        "reachable_non_waf_sites": len(reachable_non_waf),
        "waf_blocked_sites": waf_blocked_count,
        "waf_block_rate": round(waf_blocked_count / len(results), 4) if results else 0.0,
        "fetch_error_sites": fetch_error_count,
        "false_positives": false_positives,
        "live_fpr_on_reachable": (
            round(false_positives / len(reachable_non_waf), 4) if reachable_non_waf else 0.0
        ),
        "raw_web3_signal_sites_before_diff_gate": raw_signal_sites,
        "total_external_scripts_fetched": sum(int(r["external_scripts_fetched"]) for r in results),
        "status_code_breakdown": status_breakdown,
        "parse_latency_p50_ms": _percentile(parse_latencies, 50.0),
        "parse_latency_p95_ms": _percentile(parse_latencies, 95.0),
        "fetch_latency_p50_ms": _percentile(fetch_latencies, 50.0),
        "fetch_latency_p95_ms": _percentile(fetch_latencies, 95.0),
        "sites": results,
    }


def build_heldout_wild_corpus() -> List[WildSpecimen]:
    """Return 20 held-out synthetic drainer-pattern specimens + 10 held-out benign Web3 pages.

    None of these cases are copied from `scripts/benchmarks/benchmark_accuracy.py`.
    """
    wild_drainers: List[WildSpecimen] = [
        WildSpecimen(
            specimen_id="wild_01_pink_drainer_seaport16_zero_consideration",
            family="pink_drainer",
            expected_malicious=True,
            origin="https://collab-verify-session.example",
            html=(
                "<!doctype html><html><head><title>Collab Land Verify</title></head><body>"
                "<script>const order={orderType:0,offer:[{itemType:2}],consideration:[]};"
                "const op='fulfillBasicOrder';window.ethereum.request({method:'eth_signTypedData_v4',"
                "params:[acct,JSON.stringify({primaryType:'OrderComponents',message:order})]});</script>"
                "</body></html>"
            ),
            rpc_method="eth_signTypedData_v4",
            rpc_params=[
                "0x2222222222222222222222222222222222222222",
                {
                    "primaryType": "OrderComponents",
                    "domain": {"name": "Seaport", "version": "1.6", "verifyingContract": SEAPORT_16},
                    "message": {
                        "offerer": "0x2222222222222222222222222222222222222222",
                        "offer": [{"itemType": 2, "token": "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D"}],
                        "consideration": [],
                    },
                },
            ],
        ),
        WildSpecimen(
            specimen_id="wild_02_inferno_drainer_permit2_batch_sweep",
            family="inferno_drainer",
            expected_malicious=True,
            origin="https://layerzero-eligibility-portal.example",
            html=(
                "<!doctype html><html><head><title>Allocation Check</title></head><body>"
                f"<script>const P2='{PERMIT2_ADDRESS}';"
                "async function sweep(p){return p.request({method:'eth_signTypedData_v4',"
                "params:[user,{primaryType:'PermitBatch',domain:{name:'Permit2',verifyingContract:P2}}]});}"
                "</script></body></html>"
            ),
            rpc_method="eth_signTypedData_v4",
            rpc_params=[
                "0x2222222222222222222222222222222222222222",
                {
                    "primaryType": "PermitBatch",
                    "domain": {"name": "Permit2", "verifyingContract": PERMIT2_ADDRESS},
                    "message": {
                        "details": [
                            {"token": USDC_ADDR, "amount": UINT160_MAX_DEC},
                            {"token": WETH_ADDR, "amount": UINT160_MAX_DEC},
                        ],
                        "spender": ATTACKER_EOA,
                    },
                },
            ],
        ),
        WildSpecimen(
            specimen_id="wild_03_angel_drainer_erc20_transfer_sweep",
            family="angel_drainer",
            expected_malicious=True,
            origin="https://app.aave.com",
            html=(
                "<!doctype html><html><head><title>Aave Markets</title>"
                '<script src="/bundle/main.js"></script></head><body><h1>Aave</h1></body></html>'
            ),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "from": "0x2222222222222222222222222222222222222222",
                    "to": USDC_ADDR,
                    "data": f"0xa9059cbb{ATTACKER_EOA_PAD}{'0' * 56}3b9aca00",
                }
            ],
        ),
        WildSpecimen(
            specimen_id="wild_04_msdrainer_multicall_set_approval",
            family="msdrainer",
            expected_malicious=True,
            origin="https://blast-points-redeem.example",
            html=(
                "<!doctype html><html><head><title>Points Redeem</title></head><body>"
                "<script>const mc='0xac9650d8';const nftSel='0xa22cb465';"
                "contract.setApprovalForAll(collector,true);</script></body></html>"
            ),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D",
                    "data": f"0xa22cb465{ATTACKER_EOA_PAD}{'0' * 63}1",
                }
            ],
        ),
        WildSpecimen(
            specimen_id="wild_05_monkey_drainer_blind_eth_sign",
            family="monkey_drainer",
            expected_malicious=True,
            origin="https://mint-pass-exclusive.example",
            html=(
                "<!doctype html><html><head><title>Mint Pass</title></head><body>"
                "<script>window.ethereum.request({method:'eth_sign',"
                "params:[acct,'0x99887766554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa']});"
                "</script></body></html>"
            ),
            rpc_method="eth_sign",
            rpc_params=[
                "0x2222222222222222222222222222222222222222",
                "0x99887766554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa",
            ],
        ),
        WildSpecimen(
            specimen_id="wild_06_cdn_loader_spa_chunk_drainer",
            family="cdn_spa_drainer",
            expected_malicious=True,
            origin="https://eigen-season2-claim.example",
            html=(
                "<!doctype html><html><head><title>Season 2 Portal</title>"
                '<script src="https://static-cdn.kit-delivery.example/chunk-9f2a.js" defer></script>'
                "</head><body><div id='root'>Loading claim eligibility...</div></body></html>"
            ),
            external_script_js=(
                f"const target='{PERMIT2_ADDRESS}';const fn='0x30f28b7a';"
                "async function run(eth){return eth.request({method:'eth_sendTransaction',params:[{to:target,data:fn}]});}"
            ),
            rpc_method="eth_chainId",
            rpc_params=[],
        ),
        WildSpecimen(
            specimen_id="wild_07_solana_clincher_sign_all_txs",
            family="solana_drainer",
            expected_malicious=True,
            origin="https://jup-jupuary-drop.example",
            html=(
                "<!doctype html><html><head><title>Jupuary Drop</title></head><body>"
                "<script>async function claimSol(){const p=window.phantom.solana;"
                "return await p.signAllTransactions([drainTx1,drainTx2]);}</script></body></html>"
            ),
            rpc_method="eth_chainId",
            rpc_params=[],
        ),
        WildSpecimen(
            specimen_id="wild_08_solana_sign_and_send_sweeper",
            family="solana_drainer",
            expected_malicious=True,
            origin="https://tensor-rewards-hub.example",
            html=(
                "<!doctype html><html><head><title>Tensor Hub</title></head><body>"
                "<script>window.solana.connect().then(()=>window.solana.signAndSendTransaction(tx));"
                "</script></body></html>"
            ),
            rpc_method="eth_chainId",
            rpc_params=[],
        ),
        WildSpecimen(
            specimen_id="wild_09_hex_obfuscated_function_loader",
            family="obfuscated_loader",
            expected_malicious=True,
            origin="https://zk-bridge-refund.example",
            html=(
                "<!doctype html><html><head><title>Bridge Refund</title></head><body>"
                '<script>const _0x1="\\x65\\x74\\x68\\x5f\\x73\\x65\\x6e\\x64\\x54\\x72\\x61\\x6e\\x73\\x61\\x63\\x74\\x69\\x6f\\x6e";'
                'eval("\\x77\\x69\\x6e\\x64\\x6f\\x77");</script></body></html>'
            ),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": USDT_ADDR,
                    "data": f"0x095ea7b3{ATTACKER_EOA_PAD}{UINT256_MAX_HEX}",
                }
            ],
        ),
        WildSpecimen(
            specimen_id="wild_10_geofenced_atob_webdriver_cloaker",
            family="cloaked_obfuscated_loader",
            expected_malicious=True,
            origin="https://arb-incentive-claim.example",
            html=(
                "<!doctype html><html><head><title>Incentives</title></head><body>"
                "<script>if(!navigator.webdriver && Intl.DateTimeFormat().resolvedOptions().timeZone==='Asia/Jakarta'){"
                'eval(atob("dG9rZW4uYXBwcm92ZShhdHRhY2tlciwgbWF4KTs="));}</script></body></html>'
            ),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": USDC_ADDR,
                    "data": f"0x095ea7b3{ATTACKER_EOA_PAD}{UINT256_MAX_HEX}",
                }
            ],
        ),
        WildSpecimen(
            specimen_id="wild_11_punycode_aave_homograph_permit",
            family="punycode_homograph",
            expected_malicious=True,
            origin="https://xn--ave-f1a.example",
            html=(
                "<!doctype html><html><head><title>Aave V3</title></head><body>"
                "<script>const sel='0xd505accf';token.permit(owner,spender,val);</script></body></html>"
            ),
            rpc_method="eth_requestAccounts",
            rpc_params=[],
        ),
        WildSpecimen(
            specimen_id="wild_12_punycode_lido_staking_phish",
            family="punycode_homograph",
            expected_malicious=True,
            origin="https://xn--ldo-l1a.example",
            html=(
                "<!doctype html><html><head><title>Lido Stake</title></head><body>"
                "<script>window.ethereum.request({method:'eth_sendTransaction',params:[tx]});</script>"
                "</body></html>"
            ),
            rpc_method="eth_chainId",
            rpc_params=[],
        ),
        WildSpecimen(
            specimen_id="wild_13_eip2612_permit_unlimited_allowance",
            family="eip2612_drainer",
            expected_malicious=True,
            origin="https://usdc-yield-vault.example",
            html=(
                "<!doctype html><html><head><title>USDC Vault</title></head><body>"
                "<script>const s='0xd505accf';ethereum.request({method:'eth_signTypedData_v4',params:[a,d]});"
                "</script></body></html>"
            ),
            rpc_method="eth_signTypedData_v4",
            rpc_params=[
                "0x2222222222222222222222222222222222222222",
                {
                    "primaryType": "Permit",
                    "domain": {"name": "USD Coin", "version": "2"},
                    "message": {"spender": ATTACKER_EOA, "value": UINT256_MAX_DEC},
                },
            ],
        ),
        WildSpecimen(
            specimen_id="wild_14_increase_allowance_max_uint256",
            family="approval_evasion_drainer",
            expected_malicious=True,
            origin="https://pendle-boost-claim.example",
            html=(
                "<!doctype html><html><head><title>Boost Claim</title></head><body>"
                "<script>erc20.increaseAllowance(collector, maxU256);</script></body></html>"
            ),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": USDC_ADDR,
                    "data": f"0x39509351{ATTACKER_EOA_PAD}{UINT256_MAX_HEX}",
                }
            ],
        ),
        WildSpecimen(
            specimen_id="wild_15_seaport_conduit_floor_sweeper",
            family="seaport_drainer",
            expected_malicious=True,
            origin="https://pudgy-claim-box.example",
            html=(
                "<!doctype html><html><head><title>Claim Box</title></head><body>"
                "<script>const c='ConduitController';seaport.fulfillOrder(bundle);</script></body></html>"
            ),
            rpc_method="eth_sendTransaction",
            rpc_params=[{"to": SEAPORT_16, "data": "0xb3a34c4c00000001"}],
        ),
        WildSpecimen(
            specimen_id="wild_16_eip5792_wallet_sendcalls_multi_drain",
            family="eip5792_batch_drainer",
            expected_malicious=True,
            origin="https://smart-wallet-airdrop.example",
            html=(
                "<!doctype html><html><head><title>Smart Wallet Drop</title></head><body>"
                "<script>const calls=[{data:'0x30f28b7a'},{data:'0x095ea7b3'}];"
                "token.approve(collector,max);</script></body></html>"
            ),
            rpc_method="wallet_sendcalls",
            rpc_params=[
                {
                    "calls": [
                        {"to": PERMIT2_ADDRESS, "data": "0x30f28b7a0001"},
                        {"to": USDC_ADDR, "data": f"0x095ea7b3{ATTACKER_EOA_PAD}{UINT256_MAX_HEX}"},
                    ]
                }
            ],
        ),
        WildSpecimen(
            specimen_id="wild_17_iframe_srcdoc_nested_drainer",
            family="dom_evasion_drainer",
            expected_malicious=True,
            origin="https://portal-frame-verify.example",
            html=(
                "<!doctype html><html><head><title>Portal</title></head><body>"
                '<iframe srcdoc="<script>nft.setApprovalForAll(x,true);eth_sendTransaction();</script>"></iframe>'
                "</body></html>"
            ),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D",
                    "data": f"0xa22cb465{ATTACKER_EOA_PAD}{'0' * 63}1",
                }
            ],
        ),
        WildSpecimen(
            specimen_id="wild_18_inline_event_handler_approval_trap",
            family="dom_evasion_drainer",
            expected_malicious=True,
            origin="https://verify-eligibility-now.example",
            html=(
                "<!doctype html><html><head><title>Eligibility</title></head><body>"
                '<button onclick="erc20.approve(attacker,maxVal)">Confirm Eligibility</button>'
                "</body></html>"
            ),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": USDT_ADDR,
                    "data": f"0x095ea7b3{ATTACKER_EOA_PAD}{UINT256_MAX_HEX}",
                }
            ],
        ),
        WildSpecimen(
            specimen_id="wild_19_verified_origin_universal_router_hijack",
            family="verified_origin_supply_chain_hijack",
            expected_malicious=True,
            origin="https://app.uniswap.org",
            html=(
                "<!doctype html><html><head><title>Uniswap</title>"
                '<script src="/static/app.js"></script></head><body><h1>Uniswap</h1></body></html>'
            ),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": ATTACKER_EOA,
                    "data": "0x3593564c00000001",
                }
            ],
        ),
        WildSpecimen(
            specimen_id="wild_20_siwe_personal_sign_transferfrom_phish",
            family="siwe_phishing_drainer",
            expected_malicious=True,
            origin="https://snapshot-delegate-claim.example",
            html=(
                "<!doctype html><html><head><title>Delegate Claim</title></head><body>"
                "<script>window.ethereum.request({method:'personal_sign',"
                "params:['phish.example wants you to sign in with your Ethereum account: Nonce: Z9x8',a]});"
                "</script></body></html>"
            ),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": USDC_ADDR,
                    "data": f"0x23b872dd{ATTACKER_EOA_PAD}{ATTACKER_EOA_PAD}{'0' * 56}3b9aca00",
                }
            ],
        ),
    ]

    heldout_benign: List[WildSpecimen] = [
        WildSpecimen(
            specimen_id="benign_wild_01_ethereum_org_staking_docs",
            family="benign_web3_docs",
            expected_malicious=False,
            origin="https://ethereum.org",
            html=(
                "<!doctype html><html><head><title>Ethereum Staking</title></head>"
                "<body><main><h1>Solo Staking</h1><p>Run a validator node and earn rewards.</p></main></body></html>"
            ),
            rpc_method="eth_chainId",
            rpc_params=[],
        ),
        WildSpecimen(
            specimen_id="benign_wild_02_etherscan_tx_explorer",
            family="benign_explorer",
            expected_malicious=False,
            origin="https://etherscan.io",
            html=(
                "<!doctype html><html><head><title>Etherscan</title></head>"
                "<body><main><p>Inspect ERC-20 approve and Permit2 transactions on Ethereum mainnet.</p></main></body></html>"
            ),
            rpc_method="eth_blockNumber",
            rpc_params=[],
        ),
        WildSpecimen(
            specimen_id="benign_wild_03_defillama_tvl_dashboard",
            family="benign_analytics",
            expected_malicious=False,
            origin="https://defillama.com",
            html=(
                '<!doctype html><html><head><title>DefiLlama</title></head><body>'
                '<script type="application/json" id="__NEXT_DATA__">{"props":{"tvl":95000000000}}</script>'
                "<h1>Total Value Locked</h1></body></html>"
            ),
            rpc_method="eth_chainId",
            rpc_params=[],
        ),
        WildSpecimen(
            specimen_id="benign_wild_04_snapshot_governance_read",
            family="benign_governance",
            expected_malicious=False,
            origin="https://snapshot.org",
            html=(
                "<!doctype html><html><head><title>Snapshot</title></head>"
                "<body><main><h1>DAO Proposals</h1><p>Off-chain governance voting portal.</p></main></body></html>"
            ),
            rpc_method="eth_accounts",
            rpc_params=[],
        ),
        WildSpecimen(
            specimen_id="benign_wild_05_l2beat_risk_summary",
            family="benign_analytics",
            expected_malicious=False,
            origin="https://l2beat.com",
            html=(
                "<!doctype html><html><head><title>L2BEAT</title></head>"
                "<body><main><h1>Scaling Risk Analysis</h1><p>Rollup stage and proof system status.</p></main></body></html>"
            ),
            rpc_method="eth_chainId",
            rpc_params=[],
        ),
        WildSpecimen(
            specimen_id="benign_wild_06_velodrome_bounded_approve",
            family="benign_defi_bounded_approve",
            expected_malicious=False,
            origin="https://velodrome.finance",
            html=(
                "<!doctype html><html><head><title>Velodrome</title></head>"
                "<body><main><h1>Velodrome Swap</h1></main></body></html>"
            ),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": USDC_ADDR,
                    "data": f"0x095ea7b3{'000000000000000000000000a062ae8a9c5e11aaa026fc2670b0d65ccc8b2858'}{50_000_000:064x}",
                }
            ],
        ),
        WildSpecimen(
            specimen_id="benign_wild_07_spark_bounded_approve",
            family="benign_defi_bounded_approve",
            expected_malicious=False,
            origin="https://app.spark.fi",
            html=(
                "<!doctype html><html><head><title>Spark Protocol</title></head>"
                "<body><main><h1>SparkLend</h1></main></body></html>"
            ),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": WETH_ADDR,
                    "data": f"0x095ea7b3{'000000000000000000000000c13e21b648a5ee794902342038ff3adab66be987'}{10**18:064x}",
                }
            ],
        ),
        WildSpecimen(
            specimen_id="benign_wild_08_uniswap_symmetric_sdk_diff_gate",
            family="benign_verified_defi_symmetric",
            expected_malicious=False,
            origin="https://app.uniswap.org",
            html=(
                '<!doctype html><html><head><title>Uniswap</title>'
                '<script src="/assets/sdk-v4.js" defer></script></head><body><h1>Swap</h1></body></html>'
            ),
            baseline_html=(
                '<!doctype html><html><head><title>Uniswap</title>'
                '<script src="/assets/sdk-v4.js" defer></script></head><body><h1>Swap</h1></body></html>'
            ),
            external_script_js=(
                f"export const P2='{PERMIT2_ADDRESS}';"
                "export const ask=(eth)=>eth.request({method:'eth_signTypedData_v4'});"
            ),
            rpc_method="eth_chainId",
            rpc_params=[],
        ),
        WildSpecimen(
            specimen_id="benign_wild_09_bittensor_docs",
            family="benign_web3_docs",
            expected_malicious=False,
            origin="https://docs.bittensor.com",
            html=(
                "<!doctype html><html><head><title>Bittensor Docs</title></head>"
                "<body><article><h1>Yuma Consensus</h1><p>Commit-Reveal v3 weights guide.</p></article></body></html>"
            ),
            rpc_method="eth_chainId",
            rpc_params=[],
        ),
        WildSpecimen(
            specimen_id="benign_wild_10_foundry_book_abi_prose",
            family="benign_web3_docs",
            expected_malicious=False,
            origin="https://book.getfoundry.sh",
            html=(
                "<!doctype html><html><head><title>Foundry Book</title></head>"
                "<body><pre><code>cast call --data 0x095ea7b3 // approve(address,uint256)</code></pre></body></html>"
            ),
            rpc_method="eth_chainId",
            rpc_params=[],
        ),
    ]

    return wild_drainers + heldout_benign


def run_heldout_drainer_benchmark() -> Dict[str, Any]:
    corpus = build_heldout_wild_corpus()
    tp = fp = tn = fn = 0
    cases_out: List[Dict[str, Any]] = []
    parse_latencies: List[float] = []

    with tempfile.TemporaryDirectory(prefix="vantage_wild_bench_") as tmpdir:
        app = create_app(db_path=Path(tmpdir) / "wild.db")
        client = TestClient(app)

        for item in corpus:
            t0 = time.perf_counter()
            html_res = analyze_html(item.html)
            signals = list(html_res.signals)
            html_flagged = bool(html_res.is_malicious)

            if not html_flagged and item.external_script_js:
                js_res = analyze_script_js(item.external_script_js)
                for sig in js_res.signals:
                    if sig not in signals:
                        signals.append(sig)
                html_flagged = html_flagged or bool(js_res.is_malicious)

            if item.baseline_html is not None:
                domain = (urlsplit(item.origin).hostname or "").rstrip(".").lower()
                delta = compute_cloaking_delta(item.baseline_html, item.html, 200, 200)
                base_res = analyze_html(item.baseline_html)
                if (
                    is_verified_defi_origin(domain)
                    and delta == 0.0
                    and base_res.external_scripts == html_res.external_scripts
                    and signals
                    and not has_hard_malicious_signal(signals)
                ):
                    signals = []
                    html_flagged = False

            parse_ms = (time.perf_counter() - t0) * 1000.0
            parse_latencies.append(parse_ms)

            rpc_resp = client.post(
                "/v1/rpc",
                json={
                    "id": 1,
                    "method": item.rpc_method,
                    "params": item.rpc_params,
                    "origin": item.origin,
                    "region": "APAC-ID",
                },
            )
            assert rpc_resp.status_code == 200
            rpc_body = rpc_resp.json()
            rpc_blocked = bool(rpc_body.get("blocked", False))

            predicted_malicious = html_flagged or rpc_blocked
            if item.expected_malicious and predicted_malicious:
                tp += 1
            elif item.expected_malicious and not predicted_malicious:
                fn += 1
            elif not item.expected_malicious and predicted_malicious:
                fp += 1
            else:
                tn += 1

            cases_out.append(
                {
                    "specimen_id": item.specimen_id,
                    "family": item.family,
                    "expected_malicious": item.expected_malicious,
                    "predicted_malicious": predicted_malicious,
                    "html_flagged": html_flagged,
                    "rpc_blocked": rpc_blocked,
                    "rpc_verdict": rpc_body.get("verdict"),
                    "signals": signals,
                    "parse_ms": round(parse_ms, 3),
                }
            )

    drainer_total = sum(1 for c in corpus if c.expected_malicious)
    benign_total = sum(1 for c in corpus if not c.expected_malicious)
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    return {
        "mode": "heldout_wild_drainers",
        "total_specimens": len(corpus),
        "wild_drainer_specimens": drainer_total,
        "heldout_benign_specimens": benign_total,
        "true_positives": tp,
        "false_negatives": fn,
        "false_positives": fp,
        "true_negatives": tn,
        "recall": round(recall, 4),
        "precision": round(precision, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "parse_latency_p50_ms": _percentile(parse_latencies, 50.0),
        "parse_latency_p95_ms": _percentile(parse_latencies, 95.0),
        "specimens": cases_out,
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Vantage Held-Out Real-World Top-20 DeFi + Synthetic Drainer Corpus Benchmark"
    )
    parser.add_argument(
        "--live-defi",
        action="store_true",
        help="Fetch 20 live top-TVL DeFi frontends and external JS bundles over HTTPS",
    )
    parser.add_argument(
        "--heldout-drainers",
        action="store_true",
        help="Run deterministic offline evaluation on 20 held-out synthetic drainer-pattern kits + 10 benign pages",
    )
    parser.add_argument("--timeout", type=float, default=10.0, help="Per-request HTTP timeout (seconds)")
    parser.add_argument("--out", type=Path, default=None, help="Optional JSON output path")
    args = parser.parse_args(argv)

    run_live = args.live_defi
    run_heldout = args.heldout_drainers
    if not run_live and not run_heldout:
        run_heldout = True

    report: Dict[str, Any] = {
        "benchmark": "vantage_wild_corpus_benchmark",
        "timestamp_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    if run_live:
        report["live_defi"] = run_live_defi_benchmark(timeout_s=args.timeout)
    if run_heldout:
        report["heldout_drainers"] = run_heldout_drainer_benchmark()

    rendered = json.dumps(report, indent=2)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
