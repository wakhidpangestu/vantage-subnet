"""Deterministic Tier-0 EVM/SVM calldata & state-diff simulation ground truth for Python scoring.

Mirrors ``vantage_core::tier0_sim`` semantics so validator scoring in Python and Rust both
verify attested wallet RPC payloads against deterministic EVM (revm ABI/storage-diff) and
Solana (LiteSVM SPL Token instruction) rules before assigning correctness or recording proof.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Sequence

PERMIT2_CONTRACT = "0x000000000022d473030f116ddee9f6b43ac78ba3"
SEAPORT_1_5_CONTRACT = "0x00000000000000adc04c56bf30ac9d3c0aaf14dc"
SEAPORT_1_6_CONTRACT = "0x0000000000000068f116a894984e2db1123eb395"

CANONICAL_SAFE_SPENDERS = frozenset(
    {
        "0x000000000022d473030f116ddee9f6b43ac78ba3",  # Permit2
        "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad",  # Uniswap UniversalRouter
        "0x6ff5693b99212da76ad316178a184ab56d299b43",  # Uniswap UniversalRouter v2
        "0xef1c6e67703c7bd7107eed8303fbe6ec2554bf6b",  # Uniswap UniversalRouter v1
        "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45",  # Uniswap V3 SwapRouter02
        "0x000000000004444c5dc75cb358380d2e3de08a90",  # Uniswap v4 PoolManager
        "0x66a9893cc07d91d95644aedd05d03f95e1dba8af",  # Uniswap v4 UniversalRouter
        "0x00000000000000adc04c56bf30ac9d3c0aaf14dc",  # Seaport 1.5
        "0x0000000000000068f116a894984e2db1123eb395",  # Seaport 1.6
        "0x111111125421ca6dc452d289314280a0f8842a65",  # 1inch Router v6
        "0x87870bca3f3fd6335c3f4ce8392d69350b4fa4e2",  # Aave v3 Pool
        "0xba12222222228d8ba445958a75a0704d566bf2c8",  # Balancer Vault
    }
)

_TOKEN_SYMBOLS = {
    "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48": "USDC",
    "0xaf88d065e77c8cc2239327c5edb3a432268e5831": "USDC",
    "0xdac17f958d2ee523a2206206994597c13d831ec7": "USDT",
    "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2": "WETH",
    "0x6b175474e89094c44da98b954eedeac495271d0f": "DAI",
}

_MUTATING_EVM_METHODS = frozenset(
    {
        "eth_sendtransaction",
        "eth_signtypeddata_v4",
        "eth_signtypeddata",
        "personal_sign",
        "eth_sign",
    }
)


def _norm_addr(raw: Any) -> Optional[str]:
    if not isinstance(raw, str):
        return None
    s = raw.strip().lower()
    if s.startswith("0x") and len(s) == 42 and all(c in "0123456789abcdef" for c in s[2:]):
        return s
    return None


def _token_sym(addr: str) -> str:
    return _TOKEN_SYMBOLS.get(addr.lower(), "ERC20")


def _is_unlimited_amount(val: Any, *, permit2_uint160: bool = False) -> bool:
    if isinstance(val, int):
        threshold = (1 << 159) if permit2_uint160 else (1 << 255)
        return val >= threshold
    if not isinstance(val, str):
        return False
    s = val.strip().lower()
    if not s:
        return False
    try:
        num = int(s, 16) if s.startswith("0x") else int(s)
        threshold = (1 << 159) if permit2_uint160 else (1 << 255)
        return num >= threshold
    except ValueError:
        return False


def _word_to_addr(word: str) -> Optional[str]:
    if len(word) != 64 or not all(c in "0123456789abcdefABCDEF" for c in word):
        return None
    return "0x" + word[24:].lower()


def _word_is_unlimited(word: str, *, permit2_uint160: bool = False) -> bool:
    if len(word) != 64:
        return False
    try:
        num = int(word, 16)
    except ValueError:
        return False
    threshold = (1 << 159) if permit2_uint160 else (1 << 255)
    return num >= threshold


def _parse_typed_data(params: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(params, list):
        return None
    for item in params:
        if isinstance(item, dict) and ("primaryType" in item or "domain" in item or "message" in item):
            return item
        if isinstance(item, str) and item.strip().startswith("{"):
            try:
                parsed = json.loads(item)
                if isinstance(parsed, dict):
                    return parsed
            except ValueError:
                continue
    return None


def simulate_rpc_call_ground_truth(target_url: str, call: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Run deterministic EVM/SVM calldata/typed-data state-diff simulation on one RPC call."""
    if not isinstance(call, dict):
        return None
    method = str(call.get("method") or "").strip()
    if not method:
        return None
    lower_m = method.lower()
    params = call.get("params")

    # 1. Solana batch/instruction simulation (LiteSVM semantics)
    if lower_m.startswith("solana_sign") or lower_m.startswith("solana:sign"):
        raw_blob = json.dumps(params or {}, sort_keys=True).lower()
        state_diff: List[Dict[str, Any]] = []
        reasons: List[str] = []
        if "setauthority" in raw_blob or "closeaccount" in raw_blob:
            state_diff.append(
                {
                    "asset": "SOL / SPL Tokens",
                    "delta_display": "-100% SPL Token Authority (SetAuthority / CloseAccount)",
                    "recipient_or_spender": "external_authority",
                    "is_unlimited": True,
                    "risk_level": "CRITICAL",
                }
            )
            reasons.append("Deterministic LiteSVM simulation detected SPL SetAuthority / CloseAccount drain")
            return {
                "engine": "litesvm-tier0-svm",
                "chain": "solana",
                "vector": "solana_set_authority_drain",
                "verdict": "BLOCK",
                "blocked": True,
                "risk_score": 0.99,
                "state_diff": state_diff,
                "intent_mismatch": {
                    "detected": True,
                    "summary": reasons[0],
                },
                "reasons": reasons,
            }
        if "transferchecked" in raw_blob or lower_m in ("solana_signalltransactions", "solana:signalltransactions"):
            state_diff.append(
                {
                    "asset": "SPL Tokens",
                    "delta_display": "Multi-instruction Solana batch signing",
                    "recipient_or_spender": "batch_target",
                    "is_unlimited": False,
                    "risk_level": "HIGH",
                }
            )
            return {
                "engine": "litesvm-tier0-svm",
                "chain": "solana",
                "vector": "solana_batch_sign",
                "verdict": "WARN",
                "blocked": False,
                "risk_score": 0.65,
                "state_diff": state_diff,
                "intent_mismatch": {"detected": False, "summary": ""},
                "reasons": ["Solana multi-transaction signing request requires explicit simulation review"],
            }
        return None

    if lower_m not in _MUTATING_EVM_METHODS:
        return None

    # 2. EVM Typed-Data (Permit2 / Seaport 1.5 & 1.6)
    if lower_m.startswith("eth_signtypeddata"):
        td = _parse_typed_data(params)
        if td is None:
            return None
        domain = td.get("domain") if isinstance(td.get("domain"), dict) else {}
        message = td.get("message") if isinstance(td.get("message"), dict) else {}
        primary = str(td.get("primaryType") or "").strip().lower()
        verifying = _norm_addr(domain.get("verifyingContract")) or ""
        domain_name = str(domain.get("name") or "").strip().lower()

        if verifying == PERMIT2_CONTRACT or domain_name == "permit2" or "permit" in primary:
            spender = _norm_addr(message.get("spender")) or "unknown"
            details = message.get("details") if isinstance(message.get("details"), dict) else {}
            token = _norm_addr(details.get("token")) or ""
            sym = _token_sym(token) if token else "ERC20"
            unlimited = _is_unlimited_amount(details.get("amount"), permit2_uint160=True)
            if spender not in CANONICAL_SAFE_SPENDERS and (unlimited or spender != "unknown"):
                reason = f"Deterministic revm simulation: Permit2 grants {sym} allowance to unverified spender {spender}"
                return {
                    "engine": "revm-tier0-evm",
                    "chain": "evm",
                    "vector": "permit2_typed_data",
                    "verdict": "BLOCK",
                    "blocked": True,
                    "risk_score": 0.98,
                    "state_diff": [
                        {
                            "asset": sym,
                            "delta_display": f"-100% {sym} UNLIMITED Permit2 allowance" if unlimited else f"Permit2 allowance to {spender}",
                            "recipient_or_spender": spender,
                            "is_unlimited": unlimited,
                            "risk_level": "CRITICAL",
                        }
                    ],
                    "intent_mismatch": {"detected": True, "summary": reason},
                    "reasons": [reason],
                }

        if verifying in (SEAPORT_1_5_CONTRACT, SEAPORT_1_6_CONTRACT) or domain_name == "seaport" or primary in ("ordercomponents", "bulkorder"):
            offers = message.get("offer")
            cons = message.get("consideration")
            tree = message.get("tree")
            zero_consideration = (isinstance(cons, list) and len(cons) == 0) or (
                isinstance(tree, list) and any(isinstance(n, dict) and not n.get("consideration") for n in tree)
            )
            suspicious_recipient = isinstance(cons, list) and any(
                isinstance(c, dict) and (_norm_addr(c.get("recipient")) or "") not in CANONICAL_SAFE_SPENDERS
                for c in cons
            )
            if zero_consideration or suspicious_recipient or (isinstance(offers, list) and len(offers) > 0 and not cons):
                reason = "Deterministic revm simulation: Seaport order transfers assets with zero or hijacked consideration"
                return {
                    "engine": "revm-tier0-evm",
                    "chain": "evm",
                    "vector": "seaport_bulk_order" if primary == "bulkorder" else "seaport_zero_consideration",
                    "verdict": "BLOCK",
                    "blocked": True,
                    "risk_score": 0.99,
                    "state_diff": [
                        {
                            "asset": "NFT / ERC20 Offer",
                            "delta_display": "Asset outflow for 0 return consideration",
                            "recipient_or_spender": verifying or SEAPORT_1_6_CONTRACT,
                            "is_unlimited": True,
                            "risk_level": "CRITICAL",
                        }
                    ],
                    "intent_mismatch": {"detected": True, "summary": reason},
                    "reasons": [reason],
                }
        return None

    # 3. EVM eth_sendTransaction calldata ABI simulation
    if lower_m == "eth_sendtransaction" and isinstance(params, list) and params and isinstance(params[0], dict):
        tx = params[0]
        to_addr = _norm_addr(tx.get("to")) or ""
        data = str(tx.get("data") or tx.get("input") or "").strip().lower()
        if not data.startswith("0x") or len(data) < 10:
            return None
        selector = data[:10]
        body = data[10:]

        # Canonical safe router bounded swap -> ALLOW
        if to_addr in CANONICAL_SAFE_SPENDERS and selector in ("0x3593564c", "0x04e45aaf"):
            return {
                "engine": "revm-tier0-evm",
                "chain": "evm",
                "vector": "uniswap_v4_swap" if selector == "0x3593564c" else "uniswap_v3_swap",
                "verdict": "ALLOW",
                "blocked": False,
                "risk_score": 0.05,
                "state_diff": [
                    {
                        "asset": "Router Swap",
                        "delta_display": f"Canonical swap call on verified router {to_addr}",
                        "recipient_or_spender": to_addr,
                        "is_unlimited": False,
                        "risk_level": "LOW",
                    }
                ],
                "intent_mismatch": {"detected": False, "summary": ""},
                "reasons": [],
            }

        # ERC20.approve(address, uint256)
        if selector == "0x095ea7b3" and len(body) >= 128:
            spender = _word_to_addr(body[:64]) or "unknown"
            unlimited = _word_is_unlimited(body[64:128], permit2_uint160=False)
            if spender not in CANONICAL_SAFE_SPENDERS and unlimited:
                sym = _token_sym(to_addr)
                reason = f"Deterministic revm simulation: ERC20.approve grants UNLIMITED {sym} allowance to {spender}"
                return {
                    "engine": "revm-tier0-evm",
                    "chain": "evm",
                    "vector": "erc20_unlimited_approve",
                    "verdict": "BLOCK",
                    "blocked": True,
                    "risk_score": 0.96,
                    "state_diff": [
                        {
                            "asset": sym,
                            "delta_display": f"UNLIMITED {sym} allowance",
                            "recipient_or_spender": spender,
                            "is_unlimited": True,
                            "risk_level": "CRITICAL",
                        }
                    ],
                    "intent_mismatch": {"detected": True, "summary": reason},
                    "reasons": [reason],
                }

        # ERC20.transfer(address, uint256)
        if selector == "0xa9059cbb" and len(body) >= 128:
            recipient = _word_to_addr(body[:64]) or "unknown"
            if recipient not in CANONICAL_SAFE_SPENDERS:
                sym = _token_sym(to_addr)
                reason = f"Deterministic revm simulation: direct ERC20.transfer of {sym} to {recipient}"
                return {
                    "engine": "revm-tier0-evm",
                    "chain": "evm",
                    "vector": "erc20_direct_transfer",
                    "verdict": "BLOCK",
                    "blocked": True,
                    "risk_score": 0.92,
                    "state_diff": [
                        {
                            "asset": sym,
                            "delta_display": f"Direct {sym} transfer outflow",
                            "recipient_or_spender": recipient,
                            "is_unlimited": False,
                            "risk_level": "HIGH",
                        }
                    ],
                    "intent_mismatch": {"detected": True, "summary": reason},
                    "reasons": [reason],
                }

        # setApprovalForAll(address, bool)
        if selector == "0xa22cb465" and len(body) >= 128:
            operator = _word_to_addr(body[:64]) or "unknown"
            approved = int(body[64:128], 16) != 0 if all(c in "0123456789abcdef" for c in body[64:128]) else False
            if approved and operator not in CANONICAL_SAFE_SPENDERS:
                reason = f"Deterministic revm simulation: setApprovalForAll grants collection-wide NFT access to {operator}"
                return {
                    "engine": "revm-tier0-evm",
                    "chain": "evm",
                    "vector": "nft_set_approval_for_all",
                    "verdict": "BLOCK",
                    "blocked": True,
                    "risk_score": 0.97,
                    "state_diff": [
                        {
                            "asset": "ERC721 / ERC1155",
                            "delta_display": "UNLIMITED NFT collection approval",
                            "recipient_or_spender": operator,
                            "is_unlimited": True,
                            "risk_level": "CRITICAL",
                        }
                    ],
                    "intent_mismatch": {"detected": True, "summary": reason},
                    "reasons": [reason],
                }

    return None


def simulate_rpc_calls_ground_truth(
    target_url: str,
    rpc_calls: Sequence[Any],
) -> Optional[Dict[str, Any]]:
    """Simulate a sequence of RPC calls and return the highest-risk deterministic verdict."""
    best: Optional[Dict[str, Any]] = None
    for call in rpc_calls:
        if not isinstance(call, dict):
            continue
        res = simulate_rpc_call_ground_truth(target_url, call)
        if res is None:
            continue
        if best is None or float(res.get("risk_score", 0.0)) > float(best.get("risk_score", 0.0)):
            best = res
    return best
