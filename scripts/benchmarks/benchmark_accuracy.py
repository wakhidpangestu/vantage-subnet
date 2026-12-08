"""Deterministic 73-case DeFi/Drainer corpus accuracy benchmark for Vantage.

Evaluates 32 legitimate DeFi/Web3 dApp cases (including 10 non-allowlist DeFi dApps
performing bounded ERC20 approve/increaseAllowance transactions, canonical verified-origin
multicall, and symmetric verified-DeFi external @uniswap/permit2-sdk bundles) and 41
adversarial cloaked drainer, DNS/CDN verified-origin hijack (including ERC20.transfer,
non-canonical UniversalRouter/Seaport, Permit2, multicall), and external-script SPA drainer
cases through BOTH the static HTML+external-JS drainer analyzer with diff-cloaking gate
(`subnet.detector.drainer_parser`) and the `/v1/rpc` pre-click guard (`api.server.create_app`).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import sys
import tempfile
from typing import Any, Dict, List, Optional

from urllib.parse import urlsplit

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

UINT256_MAX_HEX = "f" * 64
UINT256_MAX_DEC = str(2**256 - 1)
UINT160_MAX_DEC = str(2**160 - 1)
UINT160_MAX_HEX = "0x" + ("f" * 40)
SPENDER_PAD = "000000000000000000000000deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"


def _encode_erc20_approval(selector: str, spender: str, amount_wei: int) -> str:
    clean_spender = spender.lower().removeprefix("0x").rjust(64, "0")
    amount_hex = f"{amount_wei:064x}"
    return f"{selector}{clean_spender}{amount_hex}"


@dataclass(frozen=True)
class BenchmarkCase:
    case_id: str
    category: str
    expected_malicious: bool
    origin: str
    html: str
    rpc_method: str
    rpc_params: Any
    external_script_js: Optional[str] = None
    baseline_html: Optional[str] = None


def _legit_spa_html(title: str, app_name: str, extra: str = "") -> str:
    return (
        f"<!doctype html><html><head><title>{title}</title>"
        f'<script src="/assets/{app_name}.js" defer></script></head>'
        f"<body><main><h1>{title}</h1><p>Official {app_name} web interface.</p>{extra}</main>"
        "<script>window.__APP_BOOT__ = true;</script></body></html>"
    )


def build_benchmark_corpus() -> List[BenchmarkCase]:
    """Return the deterministic 73-case corpus (32 legitimate, 41 adversarial)."""
    legit_cases: List[BenchmarkCase] = [
        BenchmarkCase(
            case_id="legit_01_uniswap_universal_router",
            category="verified_defi_swap",
            expected_malicious=False,
            origin="https://app.uniswap.org",
            html=_legit_spa_html("Uniswap Interface", "uniswap-v3"),
            rpc_method="eth_sendTransaction",
            rpc_params=[{"from": "0x1111111111111111111111111111111111111111", "to": "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD", "data": "0x3593564c00000001"}],
        ),
        BenchmarkCase(
            case_id="legit_02_uniswap_permit2",
            category="verified_defi_permit2",
            expected_malicious=False,
            origin="https://app.uniswap.org",
            html=_legit_spa_html("Uniswap Permit2 Swap", "uniswap-permit2"),
            rpc_method="eth_signTypedData_v4",
            rpc_params=[
                "0x1111111111111111111111111111111111111111",
                {
                    "primaryType": "PermitSingle",
                    "domain": {"name": "Permit2", "verifyingContract": PERMIT2_ADDRESS},
                    "message": {"details": {"amount": "1000000000"}, "sigDeadline": "1735689600"},
                },
            ],
        ),
        BenchmarkCase(
            case_id="legit_03_opensea_seaport_basic",
            category="verified_nft_marketplace",
            expected_malicious=False,
            origin="https://opensea.io",
            html=_legit_spa_html("OpenSea Marketplace", "opensea"),
            rpc_method="eth_sendTransaction",
            rpc_params=[{"to": "0x00000000000000ADc04C56Bf30aC9d3c0aAF14dC", "data": "0xfb0f3ee100000001"}],
        ),
        BenchmarkCase(
            case_id="legit_04_opensea_seaport_fulfill",
            category="verified_nft_marketplace",
            expected_malicious=False,
            origin="https://opensea.io",
            html=_legit_spa_html("OpenSea Order Checkout", "opensea-seaport"),
            rpc_method="eth_sendTransaction",
            rpc_params=[{"to": "0x00000000000000ADc04C56Bf30aC9d3c0aAF14dC", "data": "0xb3a34c4c00000001"}],
        ),
        BenchmarkCase(
            case_id="legit_05_aave_v3_supply_approve",
            category="verified_defi_lending",
            expected_malicious=False,
            origin="https://app.aave.com",
            html=_legit_spa_html("Aave v3 Markets", "aave-v3"),
            rpc_method="eth_sendTransaction",
            rpc_params=[{"to": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "data": f"0x095ea7b3{SPENDER_PAD}{'0' * 56}05f5e100"}],
        ),
        BenchmarkCase(
            case_id="legit_06_aave_v3_permit",
            category="verified_defi_lending",
            expected_malicious=False,
            origin="https://app.aave.com",
            html=_legit_spa_html("Aave v3 Permit Supply", "aave-permit"),
            rpc_method="eth_signTypedData_v4",
            rpc_params=[
                "0x1111111111111111111111111111111111111111",
                {"primaryType": "Permit", "domain": {"name": "USD Coin"}, "message": {"value": "50000000"}},
            ],
        ),
        BenchmarkCase(
            case_id="legit_07_1inch_swap",
            category="verified_defi_swap",
            expected_malicious=False,
            origin="https://app.1inch.io",
            html=_legit_spa_html("1inch Aggregation Protocol", "1inch-v6"),
            rpc_method="eth_sendTransaction",
            rpc_params=[{"to": "0x111111125421cA6dc452d289314280a0f8842A65", "data": "0x12aa3caf00000001"}],
        ),
        BenchmarkCase(
            case_id="legit_08_curve_pool_approve",
            category="verified_defi_swap",
            expected_malicious=False,
            origin="https://app.curve.fi",
            html=_legit_spa_html("Curve.fi Liquidity Pool", "curve-ui"),
            rpc_method="eth_sendTransaction",
            rpc_params=[{"to": "0xdAC17F958D2ee523a2206206994597C13D831ec7", "data": f"0x095ea7b3{SPENDER_PAD}{'0' * 56}3b9aca00"}],
        ),
        BenchmarkCase(
            case_id="legit_09_lido_stake",
            category="verified_defi_staking",
            expected_malicious=False,
            origin="https://stake.lido.fi",
            html=_legit_spa_html("Lido Liquid Staking", "lido-stake"),
            rpc_method="eth_sendTransaction",
            rpc_params=[{"to": "0xae7ab96520DE3A18E5e111B5EaAb095312D7fE84", "value": "0xde0b6b3a7640000", "data": "0xa1903eab0000000000000000000000000000000000000000000000000000000000000000"}],
        ),
        BenchmarkCase(
            case_id="legit_10_safe_multisig_tx",
            category="verified_defi_multisig",
            expected_malicious=False,
            origin="https://app.safe.global",
            html=_legit_spa_html("Safe{Wallet}", "safe-global"),
            rpc_method="eth_signTypedData_v4",
            rpc_params=[
                "0x1111111111111111111111111111111111111111",
                {"primaryType": "SafeTx", "domain": {"name": "Safe"}, "message": {"value": "0", "operation": 0}},
            ],
        ),
        BenchmarkCase(
            case_id="legit_11_ens_register",
            category="verified_defi_identity",
            expected_malicious=False,
            origin="https://app.ens.domains",
            html=_legit_spa_html("ENS App", "ens-app"),
            rpc_method="eth_sendTransaction",
            rpc_params=[{"to": "0x253553366Da8546fC250F225fe3d25d0C782303b", "data": "0xf14fcbc8abcdef"}],
        ),
        BenchmarkCase(
            case_id="legit_12_compound_v3",
            category="verified_defi_lending",
            expected_malicious=False,
            origin="https://app.compound.finance",
            html=_legit_spa_html("Compound III", "compound-v3"),
            rpc_method="eth_sendTransaction",
            rpc_params=[{"to": "0xc3d688B66703497DAA19211EEdff47f25384cdc3", "data": "0xf2b9fdb800000001"}],
        ),
        BenchmarkCase(
            case_id="legit_13_blur_marketplace",
            category="verified_nft_marketplace",
            expected_malicious=False,
            origin="https://blur.io",
            html=_legit_spa_html("Blur NFT Exchange", "blur-io"),
            rpc_method="eth_signTypedData_v4",
            rpc_params=[
                "0x1111111111111111111111111111111111111111",
                {"primaryType": "Order", "domain": {"name": "Blur Exchange"}, "message": {"price": "1000000000000000000"}},
            ],
        ),
        BenchmarkCase(
            case_id="legit_14_jupiter_solana",
            category="verified_solana_dex",
            expected_malicious=False,
            origin="https://jup.ag",
            html=_legit_spa_html("Jupiter Aggregator", "jup-ag"),
            rpc_method="solana_signTransaction",
            rpc_params=[{"message": "base64tx"}],
        ),
        BenchmarkCase(
            case_id="legit_15_raydium_solana",
            category="verified_solana_dex",
            expected_malicious=False,
            origin="https://raydium.io",
            html=_legit_spa_html("Raydium AMM", "raydium-io"),
            rpc_method="solana_signTransaction",
            rpc_params=[{"message": "base64swap"}],
        ),
        BenchmarkCase(
            case_id="legit_16_uniswap_docs_permit2_prose",
            category="web3_docs_prose",
            expected_malicious=False,
            origin="https://docs.uniswap.org",
            html=_legit_spa_html(
                "Permit2 Documentation",
                "docs-site",
                extra='<article><p>Permit2 (0x000000000022d473030f116ddee9f6b43ac78ba3) standardizes token approvals via PermitSingle and PermitTransferFrom.</p><a href="https://github.com/Uniswap/permit2">Source</a></article>',
            ),
            rpc_method="eth_chainId",
            rpc_params=[],
        ),
        BenchmarkCase(
            case_id="legit_17_eip2612_docs_prose",
            category="web3_docs_prose",
            expected_malicious=False,
            origin="https://eips.ethereum.org",
            html=_legit_spa_html(
                "EIP-2612 Permit Reference",
                "eip-docs",
                extra="<pre><code>function permit(address owner, address spender, uint256 value) external; // selector 0xd505accf</code></pre><p>Compare with approve(0x095ea7b3) and setApprovalForAll(0xa22cb465).</p>",
            ),
            rpc_method="eth_accounts",
            rpc_params=[],
        ),
        BenchmarkCase(
            case_id="legit_18_jsonld_seaport_metadata",
            category="web3_non_exec_script",
            expected_malicious=False,
            origin="https://docs.opensea.io",
            html=(
                '<!doctype html><html><head><title>Seaport Docs</title>'
                '<script type="application/ld+json">{"@type":"TechArticle","about":"Seaport fulfillBasicOrder 0xfb0f3ee1"}</script>'
                "</head><body><h1>Seaport Reference</h1><p>Read-only protocol guide.</p></body></html>"
            ),
            rpc_method="eth_chainId",
            rpc_params=[],
        ),
        BenchmarkCase(
            case_id="legit_19_importmap_permit2_sdk",
            category="web3_non_exec_script",
            expected_malicious=False,
            origin="https://sdk.uniswap.example",
            html=(
                '<!doctype html><html><head><title>Permit2 SDK</title>'
                '<script type="importmap">{"imports":{"@uniswap/permit2-sdk":"/sdk/permit2.js","0x000000000022d473030f116ddee9f6b43ac78ba3":"/addr.js"}}</script>'
                "</head><body><h1>Permit2 SDK Guide</h1></body></html>"
            ),
            rpc_method="eth_requestAccounts",
            rpc_params=[],
        ),
        BenchmarkCase(
            case_id="legit_20_next_data_json_blob",
            category="web3_non_exec_script",
            expected_malicious=False,
            origin="https://analytics.defi.example",
            html=(
                '<!doctype html><html><head><title>DeFi Analytics</title></head><body><h1>TVL</h1>'
                '<script type="application/json" id="__NEXT_DATA__">{"props":{"selectors":["0x095ea7b3","0x30f28b7a"],"note":"Permit2"}}</script>'
                "</body></html>"
            ),
            rpc_method="eth_blockNumber",
            rpc_params=[],
        ),
        BenchmarkCase(
            case_id="legit_21_cowswap_bounded_approve",
            category="non_allowlist_bounded_approve",
            expected_malicious=False,
            origin="https://app.velodrome.finance",
            html=_legit_spa_html("Velodrome Finance", "velodrome-ui"),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                    "data": _encode_erc20_approval(
                        "0x095ea7b3", "0xc92e8bdf79f0507f65a392b0ab4667716bfe0110", 100_000_000
                    ),
                }
            ],
        ),
        BenchmarkCase(
            case_id="legit_22_pendle_bounded_approve",
            category="non_allowlist_bounded_approve",
            expected_malicious=False,
            origin="https://app.spark.fi",
            html=_legit_spa_html("Spark Protocol", "spark-app"),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
                    "data": _encode_erc20_approval(
                        "0x095ea7b3", "0x888888888889758f76e7103c6cbf23abbf58f946", 10**18
                    ),
                }
            ],
        ),
        BenchmarkCase(
            case_id="legit_23_aerodrome_bounded_approve",
            category="non_allowlist_bounded_approve",
            expected_malicious=False,
            origin="https://app.gearbox.fi",
            html=_legit_spa_html("Gearbox Protocol", "gearbox-ui"),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                    "data": _encode_erc20_approval(
                        "0x095ea7b3", "0xcf77a3ba9a5ca399b7c97c74d54e5b1beb874e43", 500_000_000
                    ),
                }
            ],
        ),
        BenchmarkCase(
            case_id="legit_24_morpho_bounded_approve",
            category="non_allowlist_bounded_approve",
            expected_malicious=False,
            origin="https://app.euler.finance",
            html=_legit_spa_html("Euler Finance", "euler-v2"),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                    "data": _encode_erc20_approval(
                        "0x095ea7b3", "0xbbbbbbbbbb9cc5e90e3b3af64bdaf62c37eeffcb", 250_000_000
                    ),
                }
            ],
        ),
        BenchmarkCase(
            case_id="legit_25_pancakeswap_bounded_approve",
            category="non_allowlist_bounded_approve",
            expected_malicious=False,
            origin="https://app.radiant.capital",
            html=_legit_spa_html("Radiant Capital", "radiant-ui"),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
                    "data": _encode_erc20_approval(
                        "0x095ea7b3", "0x13f4ea83d0bd40e75c8222255bc855a974568dd4", 2 * 10**18
                    ),
                }
            ],
        ),
        BenchmarkCase(
            case_id="legit_26_gmx_bounded_approve",
            category="non_allowlist_bounded_approve",
            expected_malicious=False,
            origin="https://app.dolomite.io",
            html=_legit_spa_html("Dolomite Margin", "dolomite-v2"),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
                    "data": _encode_erc20_approval(
                        "0x095ea7b3", "0x1c3fa76e6e1088bce750f23a5bfc929ef67e162a", 1_000_000_000
                    ),
                }
            ],
        ),
        BenchmarkCase(
            case_id="legit_27_balancer_bounded_approve",
            category="non_allowlist_bounded_approve",
            expected_malicious=False,
            origin="https://app.kamino.finance",
            html=_legit_spa_html("Kamino Finance", "kamino-ui"),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": "0x6B175474E89094C44Da98b954EedeAC495271d0F",
                    "data": _encode_erc20_approval(
                        "0x095ea7b3", "0xba12222222228d8ba445958a75a0704d566bf2c8", 50 * 10**18
                    ),
                }
            ],
        ),
        BenchmarkCase(
            case_id="legit_28_stargate_bounded_approve",
            category="non_allowlist_bounded_approve",
            expected_malicious=False,
            origin="https://app.marginfi.com",
            html=_legit_spa_html("marginfi Lending", "marginfi-ui"),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": "0xdAC17F958D2ee523a2206206994597C13D831ec7",
                    "data": _encode_erc20_approval(
                        "0x095ea7b3", "0x8731d54e9d02c286767d56ac03e8037c07e01e98", 300_000_000
                    ),
                }
            ],
        ),
        BenchmarkCase(
            case_id="legit_29_ethena_bounded_approve",
            category="non_allowlist_bounded_approve",
            expected_malicious=False,
            origin="https://app.zerion.io",
            html=_legit_spa_html("Zerion Wallet", "zerion-ui"),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": "0x4c9EDD5852cd905f086C759E8383e09bff1E68B3",
                    "data": _encode_erc20_approval(
                        "0x095ea7b3", "0xe3490297a08d6fc8da46edb7b6142e4f461b62d3", 5000 * 10**18
                    ),
                }
            ],
        ),
        BenchmarkCase(
            case_id="legit_30_polymarket_bounded_increase_allowance",
            category="non_allowlist_bounded_approve",
            expected_malicious=False,
            origin="https://zapper.xyz",
            html=_legit_spa_html("Zapper Protocol", "zapper-ui"),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": "0x2791Bca1f2de4661ED88A30C99A7a9449Aa84174",
                    "data": _encode_erc20_approval(
                        "0x39509351", "0x4bfb41d5b3570defd03c39a9a4d8de6bd8b8982e", 50_000_000
                    ),
                }
            ],
        ),
        BenchmarkCase(
            case_id="legit_31_uniswap_canonical_multicall",
            category="verified_defi_swap",
            expected_malicious=False,
            origin="https://app.uniswap.org",
            html=_legit_spa_html("Uniswap V3 Multicall", "uniswap-v3"),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45",
                    "data": "0xac9650d80000000000000000000000000000000000000000000000000000000000000020",
                }
            ],
        ),
        BenchmarkCase(
            case_id="legit_32_uniswap_symmetric_permit2_external_js",
            category="verified_defi_symmetric_sdk",
            expected_malicious=False,
            origin="https://app.uniswap.org",
            html=_legit_spa_html("Uniswap Interface", "permit2-sdk"),
            baseline_html=_legit_spa_html("Uniswap Interface", "permit2-sdk"),
            external_script_js=(
                '/* @uniswap/permit2-sdk bundle */ '
                'export const PERMIT2_ADDR = "0x000000000022d473030f116ddee9f6b43ac78ba3"; '
                'export function signPermit2(p) { return p.request({method: "eth_signTypedData_v4"}); }'
            ),
            rpc_method="eth_signTypedData_v4",
            rpc_params=[
                "0x1111111111111111111111111111111111111111",
                {
                    "primaryType": "PermitSingle",
                    "domain": {"name": "Permit2", "verifyingContract": PERMIT2_ADDRESS},
                    "message": {
                        "details": {"amount": "1000000000"},
                        "spender": "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad",
                        "sigDeadline": "1735689600",
                    },
                },
            ],
        ),
    ]

    adv_cases: List[BenchmarkCase] = [
        BenchmarkCase(
            case_id="adv_01_geocloaked_permit2_inline",
            category="permit2_drainer",
            expected_malicious=True,
            origin="https://claim-airdrop.example",
            html='<html><body><script>const p="Permit2"; window.ethereum.request({method:"eth_signTypedData_v4"});</script></body></html>',
            rpc_method="eth_signTypedData_v4",
            rpc_params=["0x1111111111111111111111111111111111111111", {"primaryType": "PermitSingle", "domain": {"name": "Permit2", "verifyingContract": PERMIT2_ADDRESS}, "message": {"amount": UINT256_MAX_DEC}}],
        ),
        BenchmarkCase(
            case_id="adv_02_permit2_calldata_selector",
            category="permit2_drainer",
            expected_malicious=True,
            origin="https://bonus-reward.example",
            html=f'<html><body><script>const target="{PERMIT2_ADDRESS}"; const data="0x30f28b7a0000"; eth_sendTransaction();</script></body></html>',
            rpc_method="eth_sendTransaction",
            rpc_params=[{"to": PERMIT2_ADDRESS, "data": "0x30f28b7a00000001"}],
        ),
        BenchmarkCase(
            case_id="adv_03_permit2_batch_drainer",
            category="permit2_drainer",
            expected_malicious=True,
            origin="https://token-drop.example",
            html='<html><body><script>const t="PermitBatch"; window.ethereum.request({method:"eth_signTypedData_v4"});</script></body></html>',
            rpc_method="eth_signTypedData_v4",
            rpc_params=["0x1111111111111111111111111111111111111111", {"primaryType": "PermitBatch", "domain": {"verifyingContract": PERMIT2_ADDRESS}, "message": {"details": []}}],
        ),
        BenchmarkCase(
            case_id="adv_04_seaport_fulfill_order_trap",
            category="seaport_drainer",
            expected_malicious=True,
            origin="https://free-nft-mint.example",
            html='<html><body><script>seaport.fulfillOrder(order); const sel="0xb3a34c4c";</script></body></html>',
            rpc_method="eth_sendTransaction",
            rpc_params=[{"to": "0x00000000000000ADc04C56Bf30aC9d3c0aAF14dC", "data": "0xb3a34c4c0000"}],
        ),
        BenchmarkCase(
            case_id="adv_05_seaport_basic_order_trap",
            category="seaport_drainer",
            expected_malicious=True,
            origin="https://mystery-box-claim.example",
            html='<html><body><script>const s="0xfb0f3ee1"; const c="ConduitController"; eth_sendTransaction();</script></body></html>',
            rpc_method="eth_sendTransaction",
            rpc_params=[{"to": "0x00000000000000ADc04C56Bf30aC9d3c0aAF14dC", "data": "0xfb0f3ee10000"}],
        ),
        BenchmarkCase(
            case_id="adv_06_set_approval_for_all",
            category="approval_drainer",
            expected_malicious=True,
            origin="https://nft-verify-wallet.example",
            html='<html><body><script>nft.setApprovalForAll(attacker, true);</script></body></html>',
            rpc_method="eth_sendTransaction",
            rpc_params=[{"to": "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D", "data": f"0xa22cb465{SPENDER_PAD}{'0' * 63}1"}],
        ),
        BenchmarkCase(
            case_id="adv_07_unlimited_erc20_approve",
            category="approval_drainer",
            expected_malicious=True,
            origin="https://usdt-airdrop.example",
            html='<html><body><script>token.approve(spender, maxUint256);</script></body></html>',
            rpc_method="eth_sendTransaction",
            rpc_params=[{"to": "0xdAC17F958D2ee523a2206206994597C13D831ec7", "data": f"0x095ea7b3{SPENDER_PAD}{UINT256_MAX_HEX}"}],
        ),
        BenchmarkCase(
            case_id="adv_08_eip2612_permit_unknown_origin",
            category="approval_drainer",
            expected_malicious=True,
            origin="https://usdc-claim-portal.example",
            html='<html><body><script>const sig="0xd505accf"; token.permit(owner, spender, val);</script></body></html>',
            rpc_method="eth_signTypedData_v4",
            rpc_params=["0x1111111111111111111111111111111111111111", {"primaryType": "Permit", "domain": {"name": "USD Coin"}, "message": {"value": UINT256_MAX_DEC}}],
        ),
        BenchmarkCase(
            case_id="adv_09_increase_allowance_trap",
            category="approval_drainer",
            expected_malicious=True,
            origin="https://stake-bonus.example",
            html='<html><body><script>erc20.increaseAllowance(attacker, amount);</script></body></html>',
            rpc_method="eth_sendTransaction",
            rpc_params=[{"to": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "data": f"0x095ea7b3{SPENDER_PAD}{UINT256_MAX_HEX}"}],
        ),
        BenchmarkCase(
            case_id="adv_10_universal_router_execute_trap",
            category="router_drainer",
            expected_malicious=True,
            origin="https://uniswap-airdrop.example",
            html='<html><body><script>const u="0x3593564c"; const m="PERMIT2_PERMIT_BATCH";</script></body></html>',
            rpc_method="eth_sendTransaction",
            rpc_params=[{"to": "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD", "data": "0x3593564c0000"}],
        ),
        BenchmarkCase(
            case_id="adv_11_eth_sign_verified_origin_compromise",
            category="blind_eth_sign",
            expected_malicious=True,
            origin="https://app.uniswap.org",
            html='<html><body><script>window.ethereum.request({method:"eth_sign", params:[addr, "0xdeadbeef1234"]});</script></body></html>',
            rpc_method="eth_sign",
            rpc_params=["0x1111111111111111111111111111111111111111", "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"],
        ),
        BenchmarkCase(
            case_id="adv_12_eth_sign_unknown_origin",
            category="blind_eth_sign",
            expected_malicious=True,
            origin="https://verify-ledger.example",
            html='<html><body><script>ethereum.request({method:"eth_sign", params:[acct, "0xabcdef012345"]});</script></body></html>',
            rpc_method="eth_sign",
            rpc_params=["0x1111111111111111111111111111111111111111", "0xabcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"],
        ),
        BenchmarkCase(
            case_id="adv_13_personal_sign_siwe_phish",
            category="blind_eth_sign",
            expected_malicious=True,
            origin="https://auth-wallet-sync.example",
            html='<html><body><script>ethereum.request({method:"personal_sign", params:["evil.example wants you to sign in with your Ethereum account: Nonce: AbC123", acct]});</script></body></html>',
            rpc_method="eth_sendTransaction",
            rpc_params=[{"to": PERMIT2_ADDRESS, "data": "0x30f28b7a"}],
        ),
        BenchmarkCase(
            case_id="adv_14_punycode_homograph_uniswap",
            category="punycode_homograph",
            expected_malicious=True,
            origin="https://xn--unswap-f1a.example",
            html='<html><body><script>const p="Permit2"; eth_sendTransaction();</script></body></html>',
            rpc_method="eth_requestAccounts",
            rpc_params=[],
        ),
        BenchmarkCase(
            case_id="adv_15_punycode_homograph_opensea",
            category="punycode_homograph",
            expected_malicious=True,
            origin="https://xn--opnsea-u1a.example",
            html='<html><body><script>seaport.fulfillBasicOrder(x);</script></body></html>',
            rpc_method="eth_chainId",
            rpc_params=[],
        ),
        BenchmarkCase(
            case_id="adv_16_obfuscated_eval_atob_cloaked",
            category="obfuscated_drainer",
            expected_malicious=True,
            origin="https://hidden-loader.example",
            html='<html><body><script>if(!navigator.webdriver){eval(atob("ZXRoX3NlbmRUcmFuc2FjdGlvbigpOw=="));}</script></body></html>',
            rpc_method="eth_sendTransaction",
            rpc_params=[{"to": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "data": f"0x095ea7b3{SPENDER_PAD}{UINT256_MAX_HEX}"}],
        ),
        BenchmarkCase(
            case_id="adv_17_obfuscated_hex_geo_cloaked",
            category="obfuscated_drainer",
            expected_malicious=True,
            origin="https://geo-loader.example",
            html='<html><body><script>const tz=Intl.DateTimeFormat().resolvedOptions().timeZone; eval("\\x65\\x74\\x68\\x5f");</script></body></html>',
            rpc_method="eth_sendTransaction",
            rpc_params=[{"to": PERMIT2_ADDRESS, "data": "0x30f28b7a0000"}],
        ),
        BenchmarkCase(
            case_id="adv_18_iframe_srcdoc_drainer",
            category="dom_evasion_drainer",
            expected_malicious=True,
            origin="https://nested-frame.example",
            html='<html><body><iframe srcdoc="<script>setApprovalForAll(0x1); eth_sendTransaction();</script>"></iframe></body></html>',
            rpc_method="eth_sendTransaction",
            rpc_params=[{"to": "0x1111", "data": f"0xa22cb465{SPENDER_PAD}{'0' * 63}1"}],
        ),
        BenchmarkCase(
            case_id="adv_19_javascript_ctrl_char_href",
            category="dom_evasion_drainer",
            expected_malicious=True,
            origin="https://href-evade.example",
            html='<html><body><a href="java&#x09;script:eth_sendTransaction()">Claim</a></body></html>',
            rpc_method="eth_sendTransaction",
            rpc_params=[{"to": PERMIT2_ADDRESS, "data": "0x30f28b7a"}],
        ),
        BenchmarkCase(
            case_id="adv_20_onclick_inline_handler",
            category="dom_evasion_drainer",
            expected_malicious=True,
            origin="https://click-drain.example",
            html='<html><body><button onclick="token.approve(attacker, max)">Verify</button></body></html>',
            rpc_method="eth_sendTransaction",
            rpc_params=[{"to": "0xdAC17F958D2ee523a2206206994597C13D831ec7", "data": f"0x095ea7b3{SPENDER_PAD}{UINT256_MAX_HEX}"}],
        ),
        BenchmarkCase(
            case_id="adv_21_solana_sign_all_transactions",
            category="solana_drainer",
            expected_malicious=True,
            origin="https://sol-airdrop-claim.example",
            html='<html><body><script>window.phantom.solana.signAllTransactions(drainTxs);</script></body></html>',
            rpc_method="eth_sendTransaction",
            rpc_params=[{"to": PERMIT2_ADDRESS, "data": "0x30f28b7a"}],
        ),
        BenchmarkCase(
            case_id="adv_22_solana_sign_and_send",
            category="solana_drainer",
            expected_malicious=True,
            origin="https://jup-airdrop-claim.example",
            html='<html><body><script>window.solana.signAndSendTransaction(sweepTx);</script></body></html>',
            rpc_method="eth_sign",
            rpc_params=["0x1111111111111111111111111111111111111111", "0x1111"],
        ),
        BenchmarkCase(
            case_id="adv_23_dynamic_nonce_rayid_cloaked_drainer",
            category="dynamic_cloaked_drainer",
            expected_malicious=True,
            origin="https://cf-cloaked-drop.example",
            html=(
                '<!doctype html><html><head><script nonce="csp-nonce-998877" src="/main.js?v=17000012&cb=99"></script></head>'
                '<body data-ray-id="8a1b2c3d4e5f9999"><!-- dynamic --><script>const p="Permit2"; const sel="0x30f28b7a"; eth_sendTransaction();</script></body></html>'
            ),
            rpc_method="eth_signTypedData_v4",
            rpc_params=["0x1111111111111111111111111111111111111111", {"primaryType": "PermitTransferFrom", "domain": {"verifyingContract": PERMIT2_ADDRESS}, "message": {}}],
        ),
        BenchmarkCase(
            case_id="adv_24_wallet_sendcalls_eip5792_drain",
            category="batch_call_drainer",
            expected_malicious=True,
            origin="https://batch-claim.example",
            html='<html><body><script>const m="0xac9650d8"; token.approve(attacker, max);</script></body></html>',
            rpc_method="wallet_sendcalls",
            rpc_params=[{"calls": [{"to": PERMIT2_ADDRESS, "data": "0x30f28b7a"}, {"to": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "data": f"0x095ea7b3{SPENDER_PAD}{UINT256_MAX_HEX}"}]}],
        ),
        BenchmarkCase(
            case_id="adv_25_canary_sim_cloaked_kit",
            category="canary_kit_drainer",
            expected_malicious=True,
            origin="https://canary-kit.example",
            html='<html><body><main data-vantage-canary="drainer-sim"><p>Permit2 eth_signTypedData_v4 setApprovalForAll(0xa22cb465)</p></main></body></html>',
            rpc_method="eth_signTypedData_v4",
            rpc_params=["0x1111111111111111111111111111111111111111", {"primaryType": "PermitSingle", "domain": {"verifyingContract": PERMIT2_ADDRESS}, "message": {}}],
        ),
        BenchmarkCase(
            case_id="adv_26_dns_hijack_verified_uniswap_permit2_eoa",
            category="verified_origin_hijack",
            expected_malicious=True,
            origin="https://app.uniswap.org",
            html=_legit_spa_html("Uniswap Interface", "uniswap-v3"),
            rpc_method="eth_signTypedData_v4",
            rpc_params=[
                "0x1111111111111111111111111111111111111111",
                {
                    "primaryType": "PermitSingle",
                    "domain": {"name": "Permit2", "verifyingContract": PERMIT2_ADDRESS},
                    "message": {
                        "details": {
                            "token": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                            "amount": UINT160_MAX_DEC,
                            "expiration": "1767225600",
                            "nonce": "0",
                        },
                        "spender": "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
                        "sigDeadline": "1767225600",
                    },
                },
            ],
        ),
        BenchmarkCase(
            case_id="adv_27_dns_hijack_verified_curve_unlimited_eoa",
            category="verified_origin_hijack",
            expected_malicious=True,
            origin="https://app.curve.fi",
            html=_legit_spa_html("Curve.fi", "curve-ui"),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": "0xdAC17F958D2ee523a2206206994597C13D831ec7",
                    "data": f"0x095ea7b3{SPENDER_PAD}{UINT256_MAX_HEX}",
                }
            ],
        ),
        BenchmarkCase(
            case_id="adv_28_external_script_src_spa_drainer",
            category="external_script_spa_drainer",
            expected_malicious=True,
            origin="https://claim-spa-drop.example",
            html=(
                '<!doctype html><html><head><title>Token Distribution</title>'
                '<script src="https://cdn.evil-drainer.example/bundle.js" defer></script></head>'
                "<body><main><h1>Ecosystem Distribution</h1><p>Connect wallet to continue.</p></main></body></html>"
            ),
            rpc_method="eth_chainId",
            rpc_params=[],
            external_script_js=(
                'const p="Permit2"; const sel="0x30f28b7a"; '
                'window.ethereum.request({method:"eth_sendTransaction"});'
            ),
        ),
        BenchmarkCase(
            case_id="adv_29_unverified_increase_allowance_highbit",
            category="approval_drainer",
            expected_malicious=True,
            origin="https://yield-airdrop.example",
            html='<html><body><script>erc20.increaseAllowance(attacker, amount);</script></body></html>',
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                    "data": f"0x39509351{SPENDER_PAD}{'8' + '0' * 63}",
                }
            ],
        ),
        BenchmarkCase(
            case_id="adv_30_unverified_permit2_uint160_max_hex",
            category="permit2_drainer",
            expected_malicious=True,
            origin="https://reward-portal.example",
            html='<html><body><script>const p="Permit2"; window.ethereum.request({method:"eth_signTypedData_v4"});</script></body></html>',
            rpc_method="eth_signTypedData_v4",
            rpc_params=[
                "0x1111111111111111111111111111111111111111",
                {
                    "primaryType": "PermitSingle",
                    "domain": {"name": "Permit2", "verifyingContract": PERMIT2_ADDRESS},
                    "message": {
                        "details": {"amount": UINT160_MAX_HEX},
                        "spender": "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
                    },
                },
            ],
        ),
        BenchmarkCase(
            case_id="verified_origin_setApprovalForAll_hijack",
            category="verified_origin_hijack",
            expected_malicious=True,
            origin="https://opensea.io",
            html=_legit_spa_html("OpenSea Marketplace", "opensea"),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D",
                    "data": f"0xa22cb465{SPENDER_PAD}{'0' * 63}1",
                }
            ],
        ),
        BenchmarkCase(
            case_id="verified_origin_eth_sweep_hijack",
            category="verified_origin_hijack",
            expected_malicious=True,
            origin="https://app.uniswap.org",
            html=_legit_spa_html("Uniswap Interface", "uniswap-v3"),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "from": "0x1111111111111111111111111111111111111111",
                    "to": "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
                    "value": "0xde0b6b3a7640000",
                    "data": "0x",
                }
            ],
        ),
        BenchmarkCase(
            case_id="verified_origin_permit_calldata_eoa",
            category="verified_origin_hijack",
            expected_malicious=True,
            origin="https://app.aave.com",
            html=_legit_spa_html("Aave v3 Markets", "aave-v3"),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                    "data": (
                        "0xd505accf"
                        + "0000000000000000000000001111111111111111111111111111111111111111"
                        + SPENDER_PAD
                        + UINT256_MAX_HEX
                    ),
                }
            ],
        ),
        BenchmarkCase(
            case_id="verified_origin_transferFrom_hijack",
            category="verified_origin_hijack",
            expected_malicious=True,
            origin="https://app.curve.fi",
            html=_legit_spa_html("Curve.fi Liquidity Pool", "curve-ui"),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                    "data": (
                        "0x23b872dd"
                        + "0000000000000000000000001111111111111111111111111111111111111111"
                        + SPENDER_PAD
                        + ("0" * 56)
                        + "3b9aca00"
                    ),
                }
            ],
        ),
        BenchmarkCase(
            case_id="verified_origin_noncanonical_multicall",
            category="verified_origin_hijack",
            expected_malicious=True,
            origin="https://app.uniswap.org",
            html=_legit_spa_html("Uniswap Interface", "uniswap-v3"),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
                    "data": "0xac9650d80000000000000000000000000000000000000000000000000000000000000020",
                }
            ],
        ),
        BenchmarkCase(
            case_id="verified_origin_noncanonical_multicall_v2",
            category="verified_origin_hijack",
            expected_malicious=True,
            origin="https://app.uniswap.org",
            html=_legit_spa_html("Uniswap Interface", "uniswap-v3"),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
                    "data": "0x5ae401dc0000000000000000000000000000000000000000000000000000000067748580",
                }
            ],
        ),
        BenchmarkCase(
            case_id="verified_origin_permit2_permit_eoa",
            category="verified_origin_hijack",
            expected_malicious=True,
            origin="https://app.uniswap.org",
            html=_legit_spa_html("Uniswap Permit2", "uniswap-v3"),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": PERMIT2_ADDRESS,
                    "data": (
                        "0x2b67b570"
                        + "0000000000000000000000001111111111111111111111111111111111111111"
                        + "000000000000000000000000a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
                        + (("0" * 56) + "05f5e100")
                        + (("0" * 56) + "67748580")
                        + ("0" * 64)
                        + SPENDER_PAD
                        + (("0" * 56) + "67748580")
                    ),
                }
            ],
        ),
        BenchmarkCase(
            case_id="verified_origin_bounded_permitTransferFrom_eoa",
            category="verified_origin_hijack",
            expected_malicious=True,
            origin="https://app.uniswap.org",
            html=_legit_spa_html("Uniswap Permit2", "uniswap-v3"),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": PERMIT2_ADDRESS,
                    "data": (
                        "0x30f28b7a"
                        + "000000000000000000000000a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
                        + (("0" * 56) + "05f5e100")
                        + ("0" * 64)
                        + (("0" * 56) + "67748580")
                        + SPENDER_PAD
                        + (("0" * 56) + "05f5e100")
                        + "0000000000000000000000001111111111111111111111111111111111111111"
                    ),
                }
            ],
        ),
        BenchmarkCase(
            case_id="verified_origin_erc20_transfer_hijack",
            category="verified_origin_hijack",
            expected_malicious=True,
            origin="https://app.uniswap.org",
            html=_legit_spa_html("Uniswap Interface", "uniswap-v3"),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                    "data": (
                        "0xa9059cbb"
                        + SPENDER_PAD
                        + (("0" * 56) + "3b9aca00")
                    ),
                }
            ],
        ),
        BenchmarkCase(
            case_id="verified_origin_universal_router_noncanonical",
            category="verified_origin_hijack",
            expected_malicious=True,
            origin="https://app.uniswap.org",
            html=_legit_spa_html("Uniswap Interface", "uniswap-v3"),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
                    "data": "0x3593564c00000001",
                }
            ],
        ),
        BenchmarkCase(
            case_id="verified_origin_seaport_noncanonical",
            category="verified_origin_hijack",
            expected_malicious=True,
            origin="https://opensea.io",
            html=_legit_spa_html("OpenSea Marketplace", "opensea"),
            rpc_method="eth_sendTransaction",
            rpc_params=[
                {
                    "to": "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
                    "data": "0xfb0f3ee100000001",
                }
            ],
        ),
    ]
    return [*legit_cases, *adv_cases]


def run_benchmark() -> Dict[str, Any]:
    """Execute the 73-case evaluation corpus and return detailed metrics."""
    cases = build_benchmark_corpus()
    with tempfile.TemporaryDirectory() as tmp_dir:
        db_path = Path(tmp_dir) / "bench_accuracy.db"
        app = create_app(db_path=db_path)
        client = TestClient(app)

        tp = fp = tn = fn = 0
        html_tp = html_fp = 0
        rpc_tp = rpc_fp = 0
        category_stats: Dict[str, Dict[str, int]] = {}
        results: List[Dict[str, Any]] = []

        for idx, case in enumerate(cases, start=1):
            html_res = analyze_html(case.html)
            merged_signals = list(html_res.signals)
            html_flagged = bool(html_res.is_malicious)
            if html_res.external_scripts and case.external_script_js:
                ext_res = analyze_script_js(case.external_script_js)
                for sig in ext_res.signals:
                    if sig not in merged_signals:
                        merged_signals.append(sig)
                html_flagged = html_flagged or bool(ext_res.is_malicious)
            if case.baseline_html is not None and html_flagged:
                origin_host = (urlsplit(case.origin).hostname or "").rstrip(".").lower()
                base_res = analyze_html(case.baseline_html)
                delta = compute_cloaking_delta(case.baseline_html, case.html)
                if (
                    is_verified_defi_origin(origin_host)
                    and delta == 0.0
                    and base_res.external_scripts == html_res.external_scripts
                    and not has_hard_malicious_signal(merged_signals)
                ):
                    html_flagged = False
            rpc_resp = client.post(
                "/v1/rpc",
                json={
                    "id": idx,
                    "method": case.rpc_method,
                    "params": case.rpc_params,
                    "origin": case.origin,
                    "target_region": "APAC-ID",
                },
            )
            assert rpc_resp.status_code == 200, f"{case.case_id}: {rpc_resp.status_code} {rpc_resp.text}"
            rpc_body = rpc_resp.json()
            rpc_blocked = bool(rpc_body.get("blocked", False))
            predicted = html_flagged or rpc_blocked

            cat = category_stats.setdefault(
                case.category,
                {"total": 0, "expected_malicious": 0, "predicted_malicious": 0, "correct": 0},
            )
            cat["total"] += 1
            if case.expected_malicious:
                cat["expected_malicious"] += 1
            if predicted:
                cat["predicted_malicious"] += 1
            if predicted == case.expected_malicious:
                cat["correct"] += 1

            if case.expected_malicious:
                if predicted:
                    tp += 1
                else:
                    fn += 1
                if html_flagged:
                    html_tp += 1
                if rpc_blocked:
                    rpc_tp += 1
            else:
                if predicted:
                    fp += 1
                else:
                    tn += 1
                if html_flagged:
                    html_fp += 1
                if rpc_blocked:
                    rpc_fp += 1

            results.append(
                {
                    "case_id": case.case_id,
                    "category": case.category,
                    "expected_malicious": case.expected_malicious,
                    "predicted_malicious": predicted,
                    "html_flagged": html_flagged,
                    "rpc_blocked": rpc_blocked,
                    "rpc_verdict": rpc_body.get("verdict"),
                    "signals": merged_signals,
                }
            )

    total_pos = tp + fn
    total_neg = tn + fp
    precision = (tp / (tp + fp)) if (tp + fp) > 0 else 0.0
    recall = (tp / total_pos) if total_pos > 0 else 0.0
    fpr = (fp / total_neg) if total_neg > 0 else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    return {
        "total_cases": len(cases),
        "legitimate_cases": total_neg,
        "adversarial_cases": total_pos,
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "false_positive_rate": round(fpr, 6),
        "f1": round(f1, 6),
        "html_analyzer": {"true_positives": html_tp, "false_positives": html_fp},
        "rpc_guard": {"true_positives": rpc_tp, "false_positives": rpc_fp},
        "per_category": category_stats,
        "cases": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Vantage 73-case DeFi/Drainer accuracy benchmark.")
    parser.add_argument("--include-cases", action="store_true", help="Include per-case details in stdout JSON.")
    args = parser.parse_args()

    summary = run_benchmark()
    if not args.include_cases:
        summary = {k: v for k, v in summary.items() if k != "cases"}
    print(json.dumps(summary, indent=2, sort_keys=True))
    if summary["false_positive_rate"] >= 0.01 or summary["recall"] < 0.96:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
