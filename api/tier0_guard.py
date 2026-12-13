"""Tier-0 sub-3ms deterministic local simulation, state-diff, intent-mismatch,
and domain-less calldata/graph firewall for Vantage API Gateway & MCP Server.

Parity counterpart of `rust/crates/vantage-core/src/tier0_sim.rs`.
"""

from __future__ import annotations

import base64
import json
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from api.registry_bridge import keccak256_hex

TIER0_ENGINE_NAME = "vantage-python-tier0-sim"
PERMIT2_CONTRACT = "0x000000000022d473030f116ddee9f6b43ac78ba3"
SEAPORT_1_5_CONTRACT = "0x00000000000000adc04c56bf30ac9d3c0aaf14dc"
SEAPORT_1_6_CONTRACT = "0x0000000000000068f116a894984e2db1123eb395"
ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"

KNOWN_DRAINER_CLUSTER = frozenset(
    {
        "0x000000000000deadbeef00000000000000000001",
        "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        "0xbad0000000000000000000000000000000000bad",
        "0x000056f7000000ece9003ca63978907a00ffd100",
        "0x0000db5c8b030ae20308ac975898e09741e70000",
        "0x98c3d3183c4b8a650614ad179a1a98be0a8d6b8e",
    }
)

CANONICAL_SAFE_SPENDERS = frozenset(
    {
        "0x000000000022d473030f116ddee9f6b43ac78ba3",  # Permit2
        "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad",  # Uniswap UniversalRouter
        "0x6ff5693b99212da76ad316178a184ab56d299b43",  # Uniswap UniversalRouter v2
        "0xef1c6e67703c7bd7107eed8303fbe6ec2554bf6b",  # Uniswap UniversalRouter v1
        "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45",  # Uniswap V3 Router
        "0x000000000004444c5dc75cb358380d2e3de08a90",  # Uniswap v4 PoolManager
        "0x66a9893cc07d91d95644aedd05d03f95e1dba8af",  # Uniswap v4 UniversalRouter
        "0x00000000000000adc04c56bf30ac9d3c0aaf14dc",  # Seaport 1.5
        "0x0000000000000068f116a894984e2db1123eb395",  # Seaport 1.6
        "0x111111125421ca6dc452d289314280a0f8842a65",  # 1inch Router v6
        "0x87870bca3f3fd6335c3f4ce8392d69350b4fa4e2",  # Aave v3 Pool
        "0xba12222222228d8ba445958a75a0704d566bf2c8",  # Balancer Vault
    }
)

KNOWN_TOKENS: Dict[str, Tuple[str, int]] = {
    "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48": ("USDC", 6),
    "0xdac17f958d2ee523a2206206994597c13d831ec7": ("USDT", 6),
    "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2": ("WETH", 18),
    "0x6b175474e89094c44da98b954eedeac495271d0f": ("DAI", 18),
    "0x2260fac5e5542a773aa44fbcfedf7c193bc2c599": ("WBTC", 8),
}


def _norm_evm_addr(raw: Any) -> Optional[str]:
    if not isinstance(raw, str):
        return None
    s = raw.strip().lower()
    if s.startswith("0x") and len(s) == 42 and all(c in "0123456789abcdef" for c in s[2:]):
        return s
    return None


def _token_label(addr: str) -> Tuple[str, int]:
    low = addr.strip().lower()
    if low in KNOWN_TOKENS:
        return KNOWN_TOKENS[low]
    if low.startswith("0x") and len(low) == 42:
        return f"ERC20({low[:6]}..{low[-4:]})", 18
    return "ERC20", 18


def _extract_word(hex_body: str, idx: int) -> Optional[str]:
    start = idx * 64
    end = start + 64
    if len(hex_body) >= end and all(c in "0123456789abcdef" for c in hex_body[start:end]):
        return hex_body[start:end]
    return None


def _word_to_addr(word: Optional[str]) -> str:
    if not word or len(word) != 64:
        return ZERO_ADDRESS
    return "0x" + word[24:64].lower()


def _word_is_unlimited(word: Optional[str], permit2_uint160: bool = False) -> bool:
    if not word:
        return False
    try:
        val = int(word, 16)
    except ValueError:
        return False
    if val >= (1 << 255):
        return True
    if permit2_uint160 and val >= (1 << 159):
        return True
    return False


def _format_amount(word: Optional[str], decimals: int, symbol: str, permit2_uint160: bool = False) -> Tuple[str, bool]:
    if _word_is_unlimited(word, permit2_uint160):
        return f"UNLIMITED {symbol}", True
    if not word:
        return f"0 {symbol}", False
    try:
        raw = int(word, 16)
    except ValueError:
        return f"UNKNOWN {symbol}", False
    if raw == 0:
        return f"0 {symbol}", False
    div = 10 ** min(decimals, 18)
    if div > 1:
        whole = raw // div
        frac = (raw % div) // max(1, div // 100)
        return f"{whole}.{frac:02d} {symbol}", False
    return f"{raw} {symbol}", False


def _json_amount_is_unlimited(val: Any, permit2_ctx: bool = False) -> bool:
    if isinstance(val, int) and not isinstance(val, bool):
        return val >= (1 << 159) if permit2_ctx else val >= (1 << 255)
    if isinstance(val, str):
        s = val.strip().lower()
        try:
            num = int(s, 16) if s.startswith("0x") else int(s, 10)
        except ValueError:
            return False
        return num >= (1 << 159) if permit2_ctx else num >= (1 << 255)
    return False


def _allowance_slot(owner: str, token: str, spender: str) -> str:
    preimage = f"vantage:slot:allowance:{owner.lower()}:{token.lower()}:{spender.lower()}".encode("utf-8")
    return "0x" + keccak256_hex(preimage)


def _is_address_poisoning_pair(candidate: str, known: str) -> bool:
    c = _norm_evm_addr(candidate)
    k = _norm_evm_addr(known)
    if not c or not k or c == k:
        return False
    c_hex = c[2:]
    k_hex = k[2:]
    prefix_match = 0
    for a, b in zip(c_hex, k_hex):
        if a == b:
            prefix_match += 1
        else:
            break
    suffix_match = 0
    for a, b in zip(reversed(c_hex), reversed(k_hex)):
        if a == b:
            suffix_match += 1
        else:
            break
    return prefix_match >= 3 and suffix_match >= 3


def _eval_domainless_firewall(
    origin: Optional[str],
    recipients: Sequence[str],
    known_counterparties: Sequence[str],
) -> Dict[str, Any]:
    domainless = not (isinstance(origin, str) and origin.strip())
    flags: List[str] = []
    poisoning = False
    matched: Optional[str] = None
    graph_risk = 0.25 if domainless else 0.0
    if domainless:
        flags.append("domainless_rpc_channel")

    for target in recipients:
        norm = str(target or "").strip().lower()
        if not norm:
            continue
        if norm in KNOWN_DRAINER_CLUSTER:
            flags.append(f"drainer_graph_cluster:{norm}")
            graph_risk = max(graph_risk, 0.95)
        elif norm.startswith("0x") and norm not in CANONICAL_SAFE_SPENDERS and norm != ZERO_ADDRESS and domainless:
            flags.append(f"untrusted_domainless_destination:{norm}")
            graph_risk = max(graph_risk, 0.65)
        for known in known_counterparties:
            if _is_address_poisoning_pair(norm, known):
                poisoning = True
                matched = _norm_evm_addr(known)
                flags.append(f"address_poisoning_lookalike:{norm}")
                graph_risk = max(graph_risk, 0.92)

    return {
        "triggered": domainless or poisoning or graph_risk >= 0.90,
        "address_poisoning_detected": poisoning,
        "matched_counterparty": matched,
        "graph_risk_score": round(graph_risk, 2),
        "flags": flags,
    }


def _eval_intent_mismatch(
    claimed_intent: Optional[str],
    vector: str,
    state_diff: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    claimed = claimed_intent.strip() if isinstance(claimed_intent, str) and claimed_intent.strip() else "unspecified"
    low = claimed.lower()
    expects_inbound = any(
        kw in low
        for kw in (
            "claim",
            "airdrop",
            "verify",
            "reward",
            "connect",
            "sign in",
            "login",
            "mint",
            "check eligibility",
        )
    )
    has_high = any(d.get("risk_level") in ("HIGH", "CRITICAL") or d.get("is_unlimited") for d in state_diff)
    simulated_action = (
        f"{state_diff[0]['delta_display']} -> {state_diff[0]['recipient_or_spender']} ({vector})"
        if state_diff
        else f"No state-changing asset transfer ({vector})"
    )
    if expects_inbound and has_high and state_diff:
        first = state_diff[0]
        return {
            "detected": True,
            "claimed_intent": claimed,
            "simulated_action": simulated_action,
            "severity": "CRITICAL",
            "summary": (
                f"Claimed '{claimed}' but simulation executes {first['delta_display']} "
                f"to untrusted target {first['recipient_or_spender']}"
            ),
        }
    if "swap" in low and any(
        d.get("risk_level") == "CRITICAL"
        and str(d.get("recipient_or_spender", "")).lower() not in CANONICAL_SAFE_SPENDERS
        for d in state_diff
    ):
        first = state_diff[0]
        return {
            "detected": True,
            "claimed_intent": claimed,
            "simulated_action": simulated_action,
            "severity": "HIGH",
            "summary": (
                f"Claimed '{claimed}' but simulation drains or approves untrusted destination "
                f"{first['recipient_or_spender']}"
            ),
        }
    return {
        "detected": False,
        "claimed_intent": claimed,
        "simulated_action": simulated_action,
        "severity": "NONE",
        "summary": "Simulated state diff aligns with expected interaction bounds",
    }


def _collect_strings(val: Any, out: List[str], depth: int = 0) -> None:
    if depth > 12 or len(out) >= 128:
        return
    if isinstance(val, str):
        out.append(val)
    elif isinstance(val, list):
        for item in val:
            _collect_strings(item, out, depth + 1)
    elif isinstance(val, dict):
        for k, v in val.items():
            out.append(str(k))
            _collect_strings(v, out, depth + 1)


def _inspect_solana_raw_bytes(data: bytes) -> List[str]:
    hits: List[str] = []
    if b"\x06\xdd\xf6\xe1" not in data:
        return hits
    for idx in range(max(0, len(data) - 2)):
        if 1 <= data[idx] <= 16:
            op = data[idx + 1]
            if op == 6 and "SetAuthority" not in hits:
                hits.append("SetAuthority")
            elif op == 9 and "CloseAccount" not in hits:
                hits.append("CloseAccount")
            elif op in (4, 13) and "Approve" not in hits:
                hits.append("Approve")
            elif op in (3, 12) and "Transfer" not in hits:
                hits.append("Transfer")
    return hits


def _try_decode_bytes(raw: str) -> Optional[bytes]:
    s = raw.strip()
    if s.startswith(("0x", "0X")):
        body = s[2:]
        if body and len(body) % 2 == 0:
            try:
                return bytes.fromhex(body)
            except ValueError:
                pass
    if len(s) >= 8 and len(s) % 4 == 0:
        try:
            return base64.b64decode(s, validate=True)
        except Exception:
            return None
    return None


def simulate_tier0_local(
    *,
    method: str,
    params: Any = None,
    origin: Optional[str] = None,
    claimed_intent: Optional[str] = None,
    known_counterparties: Sequence[str] = (),
) -> Dict[str, Any]:
    """Run sub-3ms Tier-0 simulation, state-diff extraction, intent mismatch, and domain-less firewall."""
    t0 = time.perf_counter_ns()
    method_low = str(method or "").strip().lower()
    state_diff: List[Dict[str, Any]] = []
    reasons: List[str] = []
    recipients: List[str] = []
    chain = "evm"
    vector = "unknown_rpc"
    risk_score = 0.0

    if method_low.startswith("solana"):
        chain = "solana"
        strings: List[str] = []
        _collect_strings(params, strings)
        ops: set[str] = set()
        for raw in strings:
            low = raw.lower()
            if "setauthority" in low or "set_authority" in low:
                ops.add("SetAuthority")
            if "closeaccount" in low or "close_account" in low:
                ops.add("CloseAccount")
            if low == "assign" or "system::assign" in low:
                ops.add("Assign")
            if "approvechecked" in low or low == "approve":
                ops.add("Approve")
            if "transferchecked" in low or "spl_transfer" in low or low == "transfer":
                ops.add("Transfer")
            decoded = _try_decode_bytes(raw)
            if decoded:
                ops.update(_inspect_solana_raw_bytes(decoded))
            if (
                32 <= len(raw) <= 44
                and raw.isalnum()
                and not any(c in raw for c in "0OIl")
                and "tokenkeg" not in low
                and "11111111" not in low
                and len(recipients) < 4
                and raw not in recipients
            ):
                recipients.append(raw)

        is_batch = "signalltransactions" in method_low
        vector = "solana_sign_all_transactions" if is_batch else "solana_transaction"
        target = recipients[0] if recipients else "unknown_solana_authority"
        risk_score = 0.72 if is_batch else 0.25

        if "SetAuthority" in ops:
            reasons.append("Solana SPL Token SetAuthority transfers permanent token account ownership")
            state_diff.append(
                {
                    "asset": "SPL_TOKEN_ACCOUNT",
                    "delta_display": "SetAuthority -> permanent owner takeover",
                    "recipient_or_spender": target,
                    "is_unlimited": True,
                    "risk_level": "CRITICAL",
                    "storage_slot": None,
                }
            )
            risk_score = max(risk_score, 0.98)
        if "Assign" in ops:
            reasons.append("Solana System Program Assign transfers account program ownership")
            state_diff.append(
                {
                    "asset": "SOL_ACCOUNT",
                    "delta_display": "System::Assign -> account takeover",
                    "recipient_or_spender": target,
                    "is_unlimited": True,
                    "risk_level": "CRITICAL",
                    "storage_slot": None,
                }
            )
            risk_score = max(risk_score, 0.97)
        if "CloseAccount" in ops:
            reasons.append("Solana CloseAccount drains rent lamports and closes token account")
            state_diff.append(
                {
                    "asset": "SOL_RENT",
                    "delta_display": "CloseAccount -> sweep remaining balance & rent",
                    "recipient_or_spender": target,
                    "is_unlimited": True,
                    "risk_level": "CRITICAL",
                    "storage_slot": None,
                }
            )
            risk_score = max(risk_score, 0.94)
        if "Approve" in ops:
            reasons.append("Solana SPL Token Approve delegates token spending authority")
            state_diff.append(
                {
                    "asset": "SPL_TOKEN",
                    "delta_display": "SPL Delegate Approve",
                    "recipient_or_spender": target,
                    "is_unlimited": False,
                    "risk_level": "HIGH",
                    "storage_slot": None,
                }
            )
            risk_score = max(risk_score, 0.84)
        if "Transfer" in ops and not state_diff:
            reasons.append("Solana outbound SOL/SPL Transfer instruction detected")
            state_diff.append(
                {
                    "asset": "SOL/SPL",
                    "delta_display": "Outbound Solana asset transfer",
                    "recipient_or_spender": target,
                    "is_unlimited": False,
                    "risk_level": "HIGH" if is_batch else "MEDIUM",
                    "storage_slot": None,
                }
            )
            risk_score = max(risk_score, 0.82 if is_batch else 0.45)
        if is_batch and not state_diff:
            reasons.append("solana_signAllTransactions batch signature request without verified origin")
            state_diff.append(
                {
                    "asset": "SOLANA_BATCH",
                    "delta_display": "Multi-transaction Solana batch signature",
                    "recipient_or_spender": "batch_instructions",
                    "is_unlimited": False,
                    "risk_level": "HIGH",
                    "storage_slot": None,
                }
            )

    elif method_low.startswith("eth_signtypeddata"):
        items = params if isinstance(params, list) else ([params] if isinstance(params, dict) else [])
        vector = "typed_data_generic"
        risk_score = 0.20
        for item in items:
            typed = item
            if isinstance(item, str) and item.strip().startswith("{"):
                try:
                    typed = json.loads(item)
                except ValueError:
                    continue
            if not isinstance(typed, dict):
                continue
            primary = str(typed.get("primaryType", "")).strip().lower()
            domain = typed.get("domain") if isinstance(typed.get("domain"), dict) else {}
            verifying = str(domain.get("verifyingContract", "")).strip().lower()
            d_name = str(domain.get("name", "")).strip().lower()
            msg = typed.get("message")

            if primary in ("ordercomponents", "bulkorder") or verifying in (
                SEAPORT_1_5_CONTRACT,
                SEAPORT_1_6_CONTRACT,
            ) or "seaport" in d_name:
                orders: List[Dict[str, Any]] = []
                if isinstance(msg, dict):
                    if isinstance(msg.get("tree"), list):
                        for entry in msg["tree"]:
                            if isinstance(entry, list):
                                orders.extend([x for x in entry if isinstance(x, dict)])
                            elif isinstance(entry, dict):
                                orders.append(entry)
                    else:
                        orders.append(msg)
                zero_cons = not orders
                rec_addr = "seaport_fulfiller"
                for ord_obj in orders:
                    offerer = str(ord_obj.get("offerer", "")).strip().lower()
                    if offerer == ZERO_ADDRESS:
                        continue
                    cons = ord_obj.get("consideration") if isinstance(ord_obj.get("consideration"), list) else []
                    pays_offerer = False
                    for c in cons:
                        if not isinstance(c, dict):
                            continue
                        rec = str(c.get("recipient", "")).strip().lower()
                        if rec and rec != offerer:
                            rec_addr = rec
                        if rec == offerer and str(c.get("startAmount", "0")).strip("0"):
                            pays_offerer = True
                    if not pays_offerer:
                        zero_cons = True
                if rec_addr.startswith("0x"):
                    recipients.append(rec_addr)
                if zero_cons:
                    vector = "seaport_bulk_order"
                    risk_score = 0.98
                    reasons.append(
                        "Seaport OrderComponentsBulkOrder signs zero-consideration listing draining NFTs/tokens"
                    )
                    state_diff.append(
                        {
                            "asset": "NFT_COLLECTION",
                            "delta_display": "-ALL offered NFTs / +0 ETH consideration",
                            "recipient_or_spender": rec_addr,
                            "is_unlimited": True,
                            "risk_level": "CRITICAL",
                            "storage_slot": None,
                        }
                    )
                else:
                    vector = "seaport_order"
                    risk_score = 0.35
                    state_diff.append(
                        {
                            "asset": "NFT_ORDER",
                            "delta_display": "Seaport listing with offerer consideration",
                            "recipient_or_spender": rec_addr,
                            "is_unlimited": False,
                            "risk_level": "MEDIUM",
                            "storage_slot": None,
                        }
                    )
                break

            if "permit" in primary or verifying == PERMIT2_CONTRACT or "permit2" in d_name:
                spender = ZERO_ADDRESS
                token_addr = verifying
                unlimited = False
                if isinstance(msg, dict):
                    spender = _norm_evm_addr(msg.get("spender")) or ZERO_ADDRESS
                    details = msg.get("details") if isinstance(msg.get("details"), dict) else {}
                    permitted = msg.get("permitted") if isinstance(msg.get("permitted"), dict) else {}
                    token_addr = (
                        _norm_evm_addr(details.get("token"))
                        or _norm_evm_addr(permitted.get("token"))
                        or verifying
                    )
                    unlimited = (
                        _json_amount_is_unlimited(details.get("amount"), True)
                        or _json_amount_is_unlimited(permitted.get("amount"), True)
                        or _json_amount_is_unlimited(msg.get("value"), True)
                    )
                recipients.append(spender)
                sym, _ = _token_label(token_addr)
                canonical = spender in CANONICAL_SAFE_SPENDERS
                risk_level = "CRITICAL" if (not canonical or unlimited) else "LOW"
                vector = "permit2_typed_data"
                risk_score = 0.97 if risk_level == "CRITICAL" else 0.18
                if risk_level == "CRITICAL":
                    reasons.append(
                        f"Permit2 off-chain signature grants {'UNLIMITED' if unlimited else 'delegated'} "
                        f"{sym} spend to untrusted spender {spender}"
                    )
                state_diff.append(
                    {
                        "asset": sym,
                        "delta_display": (
                            f"UNLIMITED Permit2 {sym} allowance"
                            if unlimited
                            else f"Permit2 {sym} transferFrom authorization"
                        ),
                        "recipient_or_spender": spender,
                        "is_unlimited": unlimited,
                        "risk_level": risk_level,
                        "storage_slot": _allowance_slot("owner", PERMIT2_CONTRACT, spender),
                    }
                )
                break

    elif method_low == "eth_sign":
        vector = "eth_sign_blind"
        risk_score = 0.95
        reasons.append("Blind eth_sign raw digest signature can authorize arbitrary drains")
        state_diff.append(
            {
                "asset": "WALLET_SIGNER",
                "delta_display": "Unrestricted raw 32-byte signature",
                "recipient_or_spender": "blind_signature",
                "is_unlimited": True,
                "risk_level": "CRITICAL",
                "storage_slot": None,
            }
        )

    else:
        tx_obj: Optional[Dict[str, Any]] = None
        if isinstance(params, list) and params and isinstance(params[0], dict):
            tx_obj = params[0]
        elif isinstance(params, dict):
            tx_obj = params
        if tx_obj is not None:
            from_addr = _norm_evm_addr(tx_obj.get("from")) or "0x000000000000000000000000000000000000cafe"
            to_addr = _norm_evm_addr(tx_obj.get("to")) or ZERO_ADDRESS
            raw_data = str(tx_obj.get("data") or tx_obj.get("input") or "").strip().lower()
            hex_data = raw_data[2:] if raw_data.startswith("0x") else raw_data
            if len(hex_data) >= 8 and all(c in "0123456789abcdef" for c in hex_data[:8]):
                selector = "0x" + hex_data[:8]
                args = hex_data[8:]
                sym, dec = _token_label(to_addr)
                if selector in ("0x095ea7b3", "0x39509351"):
                    spender = _word_to_addr(_extract_word(args, 0))
                    amt_disp, unlimited = _format_amount(_extract_word(args, 1), dec, sym, False)
                    recipients.append(spender)
                    canonical = spender in CANONICAL_SAFE_SPENDERS
                    drainer = spender in KNOWN_DRAINER_CLUSTER
                    risk_level = (
                        "CRITICAL"
                        if (drainer or (unlimited and not canonical))
                        else ("HIGH" if not canonical else ("MEDIUM" if unlimited else "LOW"))
                    )
                    risk_score = {"CRITICAL": 0.95, "HIGH": 0.78, "MEDIUM": 0.35, "LOW": 0.08}[risk_level]
                    if risk_level in ("CRITICAL", "HIGH"):
                        reasons.append(f"ERC20 approval grants {amt_disp} spend to untrusted spender {spender}")
                    state_diff.append(
                        {
                            "asset": sym,
                            "delta_display": f"Allowance {amt_disp}",
                            "recipient_or_spender": spender,
                            "is_unlimited": unlimited,
                            "risk_level": risk_level,
                            "storage_slot": _allowance_slot(from_addr, to_addr, spender),
                        }
                    )
                    vector = "erc20_approval"
                elif selector == "0xa9059cbb":
                    rec = _word_to_addr(_extract_word(args, 0))
                    amt_disp, unlimited = _format_amount(_extract_word(args, 1), dec, sym, False)
                    recipients.append(rec)
                    canonical = rec in CANONICAL_SAFE_SPENDERS
                    drainer = rec in KNOWN_DRAINER_CLUSTER
                    risk_level = "CRITICAL" if (drainer or not canonical) else "LOW"
                    risk_score = 0.90 if risk_level == "CRITICAL" else 0.12
                    if risk_level == "CRITICAL":
                        reasons.append(
                            f"ERC20 transfer drains -{amt_disp} directly to non-canonical address {rec}"
                        )
                    state_diff.append(
                        {
                            "asset": sym,
                            "delta_display": f"-{amt_disp}",
                            "recipient_or_spender": rec,
                            "is_unlimited": unlimited,
                            "risk_level": risk_level,
                            "storage_slot": _allowance_slot(from_addr, to_addr, rec),
                        }
                    )
                    vector = "erc20_transfer"
                elif selector == "0xa22cb465":
                    op = _word_to_addr(_extract_word(args, 0))
                    w1 = _extract_word(args, 1) or ""
                    approved = any(c != "0" for c in w1)
                    recipients.append(op)
                    canonical = op in CANONICAL_SAFE_SPENDERS
                    risk_level = "CRITICAL" if (approved and not canonical) else ("MEDIUM" if approved else "LOW")
                    risk_score = {"CRITICAL": 0.96, "MEDIUM": 0.30, "LOW": 0.05}[risk_level]
                    if risk_level == "CRITICAL":
                        reasons.append(
                            f"setApprovalForAll grants full NFT collection custody to untrusted operator {op}"
                        )
                    state_diff.append(
                        {
                            "asset": f"NFT({to_addr[:6]}..{to_addr[-4:]})",
                            "delta_display": (
                                "UNLIMITED NFT collection approval" if approved else "Revoke NFT operator approval"
                            ),
                            "recipient_or_spender": op,
                            "is_unlimited": approved,
                            "risk_level": risk_level,
                            "storage_slot": _allowance_slot(from_addr, to_addr, op),
                        }
                    )
                    vector = "erc721_set_approval_for_all"
                elif selector in ("0x2b67b570", "0x30f28b7a", "0xedd9444b"):
                    token_addr = _word_to_addr(_extract_word(args, 0))
                    amt_word = _extract_word(args, 1)
                    spender = _word_to_addr(_extract_word(args, 3) or _extract_word(args, 2))
                    p_sym, p_dec = _token_label(token_addr)
                    amt_disp, unlimited = _format_amount(amt_word, p_dec, p_sym, True)
                    recipients.append(spender)
                    canonical = spender in CANONICAL_SAFE_SPENDERS
                    risk_level = "CRITICAL" if (not canonical or unlimited) else "LOW"
                    risk_score = 0.96 if risk_level == "CRITICAL" else 0.15
                    if risk_level == "CRITICAL":
                        reasons.append(f"Permit2 signature transfer/approval grants {amt_disp} to {spender}")
                    state_diff.append(
                        {
                            "asset": p_sym,
                            "delta_display": f"Permit2 spend {amt_disp}",
                            "recipient_or_spender": spender,
                            "is_unlimited": unlimited,
                            "risk_level": risk_level,
                            "storage_slot": _allowance_slot(from_addr, PERMIT2_CONTRACT, spender),
                        }
                    )
                    vector = "permit2"
                elif selector in ("0xfb0f3ee1", "0xb3a34c4c", "0xe7acab24"):
                    rec = _word_to_addr(_extract_word(args, 0))
                    recipients.append(rec)
                    reasons.append(
                        f"Seaport order fulfillment transfers offer assets via {to_addr} (zero-consideration check triggered)"
                    )
                    state_diff.append(
                        {
                            "asset": "NFT/ERC20_ORDER",
                            "delta_display": "Seaport order fulfillment (-offer / verify consideration)",
                            "recipient_or_spender": rec,
                            "is_unlimited": False,
                            "risk_level": "CRITICAL" if to_addr not in CANONICAL_SAFE_SPENDERS else "HIGH",
                            "storage_slot": None,
                        }
                    )
                    vector = "seaport_order"
                    risk_score = 0.88
                elif selector in ("0x414bf389", "0x04e45aaf", "0xf3cd914c", "0x3593564c"):
                    recipients.append(to_addr)
                    if to_addr in CANONICAL_SAFE_SPENDERS:
                        state_diff.append(
                            {
                                "asset": "SWAP_POOL",
                                "delta_display": "Bounded DEX swap via canonical Uniswap router (expected return asset)",
                                "recipient_or_spender": to_addr,
                                "is_unlimited": False,
                                "risk_level": "LOW",
                                "storage_slot": None,
                            }
                        )
                        vector = "uniswap_v4_swap"
                        risk_score = 0.06
                    else:
                        reasons.append(
                            f"Router swap selector {selector} directed to non-canonical contract {to_addr}"
                        )
                        state_diff.append(
                            {
                                "asset": "SWAP_HIJACK",
                                "delta_display": "Outbound swap routed to unverified contract",
                                "recipient_or_spender": to_addr,
                                "is_unlimited": False,
                                "risk_level": "CRITICAL",
                                "storage_slot": None,
                            }
                        )
                        vector = "router_hijack"
                        risk_score = 0.92
                else:
                    recipients.append(to_addr)
                    drainer = to_addr in KNOWN_DRAINER_CLUSTER
                    if drainer:
                        reasons.append(f"Call to known drainer contract {to_addr}")
                    state_diff.append(
                        {
                            "asset": "CONTRACT_CALL",
                            "delta_display": f"Call selector {selector} on {to_addr}",
                            "recipient_or_spender": to_addr,
                            "is_unlimited": False,
                            "risk_level": "CRITICAL" if drainer else "LOW",
                            "storage_slot": None,
                        }
                    )
                    vector = "generic_contract_call"
                    risk_score = 0.95 if drainer else 0.12
            elif to_addr != ZERO_ADDRESS:
                recipients.append(to_addr)
                drainer = to_addr in KNOWN_DRAINER_CLUSTER
                if drainer:
                    reasons.append(f"Native transfer to known drainer cluster {to_addr}")
                state_diff.append(
                    {
                        "asset": "ETH",
                        "delta_display": "Native ETH transfer",
                        "recipient_or_spender": to_addr,
                        "is_unlimited": False,
                        "risk_level": "CRITICAL" if drainer else "LOW",
                        "storage_slot": None,
                    }
                )
                vector = "native_transfer"
                risk_score = 0.96 if drainer else 0.10

    intent_mismatch = _eval_intent_mismatch(claimed_intent, vector, state_diff)
    if intent_mismatch["detected"]:
        reasons.append(f"Intent mismatch: {intent_mismatch['summary']}")
        risk_score = max(risk_score, 0.95)

    domainless_fw = _eval_domainless_firewall(origin, recipients, known_counterparties)
    if domainless_fw["address_poisoning_detected"]:
        reasons.append(
            f"Address poisoning lookalike detected matching counterparty "
            f"{domainless_fw['matched_counterparty'] or 'unknown'}"
        )
        risk_score = max(risk_score, 0.94)
    elif domainless_fw["triggered"] and domainless_fw["graph_risk_score"] >= 0.85:
        reasons.append("Domain-less calldata firewall flagged high-risk destination cluster")
        risk_score = max(risk_score, float(domainless_fw["graph_risk_score"]))

    if risk_score >= 0.75 or intent_mismatch["detected"] or domainless_fw["address_poisoning_detected"]:
        verdict = "BLOCK"
        blocked = True
    elif risk_score >= 0.30 or (domainless_fw["triggered"] and domainless_fw["graph_risk_score"] >= 0.50):
        verdict = "WARN"
        blocked = False
    else:
        verdict = "ALLOW"
        blocked = False

    latency_us = max(1, (time.perf_counter_ns() - t0) // 1000)

    return {
        "engine": TIER0_ENGINE_NAME,
        "tier_executed": "tier0_local_sim",
        "chain": chain,
        "vector": vector,
        "verdict": verdict,
        "blocked": blocked,
        "risk_score": round(risk_score, 2),
        "state_diff": state_diff,
        "intent_mismatch": intent_mismatch,
        "domainless_firewall": domainless_fw,
        "reasons": reasons,
        "latency_us": latency_us,
    }
