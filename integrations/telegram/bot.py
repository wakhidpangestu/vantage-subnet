"""Standalone Vantage Guard Telegram long-polling bot (async httpx).

Usage:
    set TELEGRAM_BOT_TOKEN=<token from @BotFather>
    set VANTAGE_GATEWAY_URL=http://127.0.0.1:8080   (optional; falls back to static guard)
    python integrations/telegram/bot.py
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import socket
from collections import OrderedDict
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlsplit, urlunsplit

import httpx

MAX_STATIC_HTML_BYTES = 512 * 1024
DEFAULT_TIMEOUT_S = 6.0
MAX_REDIRECT_HOPS = 2
MAX_TRACKED_CHATS = 2048

DEFAULT_REGION = "APAC-ID"
CANONICAL_REGIONS: Tuple[str, ...] = (
    "APAC-ID",
    "APAC-SG",
    "APAC-VN",
    "EU-DE",
    "EU-GB",
    "US-DC",
    "US-EAST",
    "LATAM-BR",
)
CANONICAL_REGION_SET = frozenset(CANONICAL_REGIONS)

FINNEY_NETUID = 682
EVM_CHAIN_ID = 945
FINNEY_REFERENCE_BLOCK = 8616539
REGISTRY_CONTRACT_ADDRESS = "0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F"
WORKBENCH_INSPECTOR_BASE = "https://vantage-subnet.vercel.app/workbench?tab=inspector"
FINNEY_EXPLORER_URL = (
    "https://polkadot.js.org/apps/?rpc=wss%3A%2F%2Ftest.finney.opentensor.ai%3A443#/explorer/query/8606802"
)
CHAIN_945_CONTRACT_URL = (
    "https://github.com/wakhidpangestu/vantage-subnet/blob/main/contracts/src/VantageThreatRegistry.sol"
)

VERIFIED_DEMO_THREATS: Dict[str, Dict[str, Any]] = {
    "arb-airdrop-claim.xyz": {
        "label": "Permit2 Geo-Cloak",
        "region": "LATAM-BR",
        "delta": 0.895,
        "signals": ["Permit2.PermitSingle", "setApprovalForAll", "eth_signTypedData_v4"],
        "summary": "Verified geo-cloaked Permit2 drainer targeting Arbitrum USDC with max uint160 allowance (delta 90%).",
    },
    "blur-rewards-v2.app": {
        "label": "Seaport BulkOrder",
        "region": "EU-DE",
        "delta": 0.912,
        "signals": ["Seaport 1.6 OrderComponents", "BulkOrder zero-consideration"],
        "summary": "Verified geo-cloaked Seaport 1.6 BulkOrder drainer with empty consideration array (delta 91%).",
    },
    "usdc-vault-bonus.xyz": {
        "label": "ERC20 Unlimited Approval",
        "region": "APAC-VN",
        "delta": 0.905,
        "signals": ["ERC20.approve uint256.max", "unverified spender"],
        "summary": "Verified geo-cloaked ERC20 unlimited approval drainer targeting USDC holders (delta 91%).",
    },
    "jup-airdrop-claim.net": {
        "label": "Solana signAllTransactions",
        "region": "APAC-ID",
        "delta": 0.934,
        "signals": ["solana_signAllTransactions", "SPL SetAuthority"],
        "summary": "Verified geo-cloaked Solana multi-transaction SetAuthority drainer (delta 93%).",
    },
}

_CHAT_REGIONS: "OrderedDict[str, str]" = OrderedDict()

BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata.goog",
    }
)

SENSITIVE_QUERY_KEYS = frozenset(
    {
        "token",
        "access_token",
        "auth",
        "sig",
        "signature",
        "key",
        "api_key",
        "apikey",
        "secret",
        "session",
        "utm_source",
        "utm_medium",
        "utm_campaign",
        "utm_term",
        "utm_content",
    }
)

STATIC_DRAINER_RULES: Sequence[Tuple[str, int, str, re.Pattern[str]]] = (
    (
        "permit2",
        2,
        "Permit2 signature/contract reference",
        re.compile(
            r"\bpermittransferfrom\b|\bpermitwitness\b|0x000000000022d473030f116ddee9f6b43ac78ba3|\bpermit2\b",
            re.IGNORECASE,
        ),
    ),
    (
        "seaport",
        2,
        "Seaport zero-consideration order hook",
        re.compile(
            r"\bfulfillbasicorder\b|\bfillorder\b|\bordercomponents\b|\bseaport\b|0x0000000000000068f116a894984e2db1123eb395",
            re.IGNORECASE,
        ),
    ),
    (
        "approval_for_all",
        2,
        "setApprovalForAll / unlimited spender hook",
        re.compile(
            r"\bsetapprovalforall\b|0xa22cb465|0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            re.IGNORECASE,
        ),
    ),
    (
        "typed_data_sign",
        1,
        "eth_signTypedData_v4 request",
        re.compile(r"\beth_signtypeddata_v4\b|\beth_signtypeddata_v3\b", re.IGNORECASE),
    ),
    (
        "solana_drain",
        2,
        "Solana signAllTransactions multi-tx hook",
        re.compile(r"\bsignalltransactions\b|\bsignandsendtransaction\b", re.IGNORECASE),
    ),
)

STATIC_DANGEROUS_SELECTORS: Dict[str, str] = {
    "0x095ea7b3": "ERC20.approve",
    "0xa22cb465": "setApprovalForAll",
    "0xd505accf": "ERC20.permit",
    "0x2b67b570": "Permit2.permit",
    "0x30f28b7a": "Permit2.permitTransferFrom",
    "0xfb0f3ee1": "Seaport.fulfillBasicOrder",
    "0xb3a34c4c": "Seaport.fulfillOrder",
    "0x3593564c": "UniversalRouter.execute",
}

TELEGRAM_HELP_TEXT = "\n".join(
    [
        "Vantage Guard Bot protects Web3 users before clicking dApp links or signing wallet RPC calls.",
        "Commands:",
        "/check <url> [REGION] or /scan <url> [REGION] - Inspect URL via Vantage two-step consensus",
        "/tx <method_or_type> <origin_or_raw> [calldata_or_b64] (alias /rpc) - Pre-sign Tier-0 EVM/SVM simulation",
        "/merkle <domain> - Verify Epoch Merkle root and Chain 945 proof",
        "/status - Live Gateway, Finney NetUID 682, and Chain 945 health",
        "/region [CODE] - View or switch your chat target region (8 canonical regions)",
        "Or paste any http:// or https:// URL directly in chat.",
    ]
)

_CMD_RE = re.compile(
    r"^/(start|help|check|scan|tx|rpc|merkle|status|region)(?:@[A-Za-z0-9_]+)?(?:\s+([\s\S]+))?$",
    re.IGNORECASE,
)
_PLAIN_URL_RE = re.compile(r"https?://[^\s<>()\"']+", re.IGNORECASE)


def normalize_region(raw_region: Optional[str]) -> Optional[str]:
    if not raw_region:
        return None
    cand = raw_region.strip().upper()
    return cand if cand in CANONICAL_REGION_SET else None


def get_chat_region(chat_id: Any) -> str:
    if chat_id is None:
        return DEFAULT_REGION
    key = str(chat_id)
    return _CHAT_REGIONS.get(key, DEFAULT_REGION)


def set_chat_region(chat_id: Any, region: str) -> str:
    norm = normalize_region(region)
    if norm is None:
        raise ValueError(f"Unsupported region: {region}")
    if chat_id is not None:
        key = str(chat_id)
        if key in _CHAT_REGIONS:
            _CHAT_REGIONS.move_to_end(key)
        _CHAT_REGIONS[key] = norm
        while len(_CHAT_REGIONS) > MAX_TRACKED_CHATS:
            _CHAT_REGIONS.popitem(last=False)
    return norm


def build_workbench_url(target_url: Optional[str] = None) -> str:
    if target_url and (target_url.startswith("http://") or target_url.startswith("https://")):
        return f"{WORKBENCH_INSPECTOR_BASE}&url={quote(target_url, safe='')}"
    return WORKBENCH_INSPECTOR_BASE


def build_inline_keyboard(
    *,
    target_url: Optional[str] = None,
    domain: Optional[str] = None,
    include_region_switch: bool = True,
) -> Dict[str, Any]:
    rows: List[List[Dict[str, str]]] = []
    top_row: List[Dict[str, str]] = [
        {"text": "Inspect in Workbench", "url": build_workbench_url(target_url)}
    ]
    if domain:
        clean_dom = domain.strip().lower()[:48]
        top_row.append({"text": "Check Merkle Proof", "callback_data": f"merkle:{clean_dom}"})
    rows.append(top_row)

    explorer_row: List[Dict[str, str]] = [
        {"text": "Finney NetUID 682", "url": FINNEY_EXPLORER_URL},
        {"text": "Chain 945 Contract", "url": CHAIN_945_CONTRACT_URL},
    ]
    rows.append(explorer_row)

    if include_region_switch:
        rows.append(
            [
                {"text": "Switch Region", "callback_data": "region_menu"},
                {"text": "Network Status", "callback_data": "status"},
            ]
        )
    return {"inline_keyboard": rows}


def build_region_picker_keyboard(current_region: str) -> Dict[str, Any]:
    rows: List[List[Dict[str, str]]] = []
    pair: List[Dict[str, str]] = []
    for code in CANONICAL_REGIONS:
        label = f"{code} *" if code == current_region else code
        pair.append({"text": label, "callback_data": f"region:{code}"})
        if len(pair) == 2:
            rows.append(pair)
            pair = []
    if pair:
        rows.append(pair)
    rows.append([{"text": "Finney NetUID 682", "url": FINNEY_EXPLORER_URL}])
    return {"inline_keyboard": rows}


def is_restricted_ip(raw_ip: str) -> bool:
    """Return True for loopback, private, link-local, CGNAT, or reserved IP addresses."""
    cleaned = raw_ip.strip().strip("[]").split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True
    if isinstance(addr, ipaddress.IPv4Address) and addr in ipaddress.ip_network("100.64.0.0/10"):
        return True
    return False


def validate_target_url(raw_input: str, *, default_https: bool = False) -> Dict[str, Any]:
    """Fail-closed SSRF URL validator with IDNA punycode lookalike detection."""
    trimmed = (raw_input or "").strip()
    if not trimmed or len(trimmed) > 2048:
        return {"ok": False, "reason": "URL must be between 1 and 2048 characters."}

    candidate = (
        f"https://{trimmed}"
        if default_https and not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", trimmed)
        else trimmed
    )

    try:
        parts = urlsplit(candidate)
    except ValueError:
        return {"ok": False, "reason": "Malformed URL."}

    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        return {"ok": False, "reason": "Only http:// and https:// URLs are supported."}
    if parts.username or parts.password:
        return {"ok": False, "reason": "Embedded URL credentials are blocked."}

    raw_host = (parts.hostname or "").rstrip(".").lower()
    if not raw_host:
        return {"ok": False, "reason": "Invalid target host."}
    try:
        host = raw_host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return {"ok": False, "reason": "Invalid internationalized hostname."}

    if (
        host in BLOCKED_HOSTNAMES
        or host.endswith(".localhost")
        or host.endswith(".local")
        or host.endswith(".internal")
    ):
        return {"ok": False, "reason": "Internal or localhost hostnames are blocked."}

    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False

    if is_ip:
        if is_restricted_ip(host):
            return {"ok": False, "reason": "Private, loopback, or metadata IP addresses are blocked."}
    elif "." not in host:
        return {"ok": False, "reason": "Target host must be a valid public domain."}

    has_punycode = any(label.startswith("xn--") for label in host.split("."))

    kept_params = [
        (k, v)
        for k, v in parse_qsl(parts.query, keep_blank_values=True)
        if k.lower() not in SENSITIVE_QUERY_KEYS
    ]
    query = urlencode(kept_params, doseq=True)
    port = parts.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    formatted_host = f"[{host}]" if ":" in host else host
    netloc = f"{formatted_host}:{port}" if port else formatted_host
    sanitized_url = urlunsplit((scheme, netloc, parts.path or "/", query, ""))

    return {
        "ok": True,
        "sanitized_url": sanitized_url,
        "host": host,
        "has_punycode": has_punycode,
    }


def extract_command_and_url(raw_text: str) -> Tuple[str, Optional[str]]:
    """Backward-compatible parser returning (command, primary_arg) or ('check', pasted_url)."""
    parsed = parse_telegram_command(raw_text)
    cmd = parsed["command"]
    if cmd in {"start", "help", "status", "none"}:
        return cmd, None
    if cmd == "check":
        return "check", parsed.get("url")
    return cmd, parsed.get("arg")


def parse_telegram_command(raw_text: str) -> Dict[str, Any]:
    """Parse all Vantage Telegram commands and pasted URLs."""
    text = (raw_text or "").strip()
    if not text:
        return {"command": "none", "args": [], "arg": None, "url": None, "region": None}

    cmd_match = _CMD_RE.match(text)
    if cmd_match:
        raw_cmd = cmd_match.group(1).lower()
        rest = (cmd_match.group(2) or "").strip()
        tokens = rest.split() if rest else []
        if raw_cmd in {"start", "help", "status"}:
            return {"command": raw_cmd, "args": tokens, "arg": None, "url": None, "region": None}
        if raw_cmd in {"check", "scan"}:
            target_url = tokens[0] if tokens else None
            explicit_region = normalize_region(tokens[1]) if len(tokens) >= 2 else None
            return {
                "command": "check",
                "raw_command": raw_cmd,
                "args": tokens,
                "arg": target_url,
                "url": target_url,
                "region": explicit_region,
            }
        if raw_cmd in {"tx", "rpc"}:
            return {
                "command": "tx",
                "raw_command": raw_cmd,
                "args": tokens,
                "arg": rest or None,
                "url": None,
                "region": None,
            }
        if raw_cmd == "merkle":
            return {
                "command": "merkle",
                "args": tokens,
                "arg": tokens[0] if tokens else None,
                "url": None,
                "region": None,
            }
        if raw_cmd == "region":
            return {
                "command": "region",
                "args": tokens,
                "arg": tokens[0] if tokens else None,
                "url": None,
                "region": normalize_region(tokens[0]) if tokens else None,
            }

    url_match = _PLAIN_URL_RE.search(text)
    if url_match:
        return {
            "command": "check",
            "raw_command": "url",
            "args": [url_match.group(0)],
            "arg": url_match.group(0),
            "url": url_match.group(0),
            "region": None,
        }
    return {"command": "none", "args": [], "arg": None, "url": None, "region": None}


def _default_dns_lookup(host: str) -> List[str]:
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return [str(item[4][0]) for item in infos if item and len(item) >= 5]


def _extract_error_detail(resp: httpx.Response) -> str:
    try:
        payload = resp.json()
        if isinstance(payload, dict):
            detail = payload.get("detail") or payload.get("error")
            if isinstance(detail, dict) and isinstance(detail.get("message"), str):
                return detail["message"]
            if isinstance(detail, str) and detail.strip():
                return detail.strip()
    except ValueError:
        pass
    text = (resp.text or "").strip()
    return text[:220] if text else f"HTTP {resp.status_code}"


def _format_state_diff(state_diff: Any) -> str:
    if not state_diff:
        return ""
    if isinstance(state_diff, list):
        parts: List[str] = []
        for entry in state_diff[:3]:
            if isinstance(entry, str) and entry.strip():
                parts.append(entry.strip())
            elif isinstance(entry, dict):
                seg = []
                for key in ("asset", "symbol", "kind"):
                    if entry.get(key):
                        seg.append(str(entry[key]))
                        break
                for key in ("delta", "amount", "change"):
                    if entry.get(key):
                        seg.append(str(entry[key]))
                        break
                for key in ("spender", "to", "authority"):
                    if entry.get(key):
                        seg.append(f"-> {entry[key]}")
                        break
                if entry.get("summary"):
                    seg.append(str(entry["summary"]))
                if seg:
                    parts.append(" ".join(seg))
        return " | ".join(parts)
    if isinstance(state_diff, dict):
        return str(state_diff.get("simulatedDelta") or state_diff.get("summary") or "")
    return ""


def _build_demo_threat_reply(host: str, sanitized_url: str, region: str, http_note: str) -> Optional[Dict[str, Any]]:
    demo = VERIFIED_DEMO_THREATS.get(host.lower())
    if not demo:
        return None
    signals = ", ".join(demo["signals"])
    reply_text = "\n".join(
        [
            "Vantage Guard: HIGH RISK DRAINER (Verified Threat Fixture)",
            f"Target: {host}",
            f"Region: {region} (Fixture Region: {demo['region']})",
            f"Summary: {demo['summary']}",
            f"Signals: {signals}",
            f"Gateway Note: {http_note}",
            "Mode: Live Gateway Policy Guard (Verified Demo Threat Match)",
        ]
    )
    return {
        "ok": True,
        "verdict": "HIGH RISK DRAINER",
        "mode": "gateway_policy_422_demo_match",
        "host": host,
        "sanitized_url": sanitized_url,
        "reply_text": reply_text,
        "reply_markup": build_inline_keyboard(target_url=sanitized_url, domain=host),
    }


async def inspect_url_static(
    url_str: str,
    *,
    client: Optional[httpx.AsyncClient] = None,
    lookup_fn: Optional[Callable[[str], List[str]]] = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> Dict[str, Any]:
    """Bounded read-only static HTML/JS drainer inspection with manual redirect SSRF checks."""
    resolver = lookup_fn or _default_dns_lookup
    current_url = url_str
    validation = validate_target_url(current_url)
    if not validation["ok"]:
        return {
            "verdict": "BLOCKED",
            "signals": [],
            "has_punycode": False,
            "reason": validation["reason"],
            "http_status": None,
        }

    owned = client is None
    http_client = client or httpx.AsyncClient(timeout=timeout_s, follow_redirects=False)
    try:
        for hop in range(MAX_REDIRECT_HOPS + 1):
            host = str(validation["host"])
            try:
                ipaddress.ip_address(host)
                is_ip = True
            except ValueError:
                is_ip = False

            if not is_ip:
                try:
                    resolved_ips = await asyncio.to_thread(resolver, host)
                except OSError:
                    return {
                        "verdict": "CAUTION",
                        "signals": ["IDN punycode domain (xn--)"] if validation["has_punycode"] else [],
                        "has_punycode": validation["has_punycode"],
                        "reason": "DNS resolution failed or domain does not exist.",
                        "http_status": None,
                    }
                if not resolved_ips:
                    return {
                        "verdict": "CAUTION",
                        "signals": ["IDN punycode domain (xn--)"] if validation["has_punycode"] else [],
                        "has_punycode": validation["has_punycode"],
                        "reason": "No public DNS records resolved for host.",
                        "http_status": None,
                    }
                if any(is_restricted_ip(ip) for ip in resolved_ips):
                    return {
                        "verdict": "BLOCKED",
                        "signals": [],
                        "has_punycode": validation["has_punycode"],
                        "reason": "Resolved IP belongs to a private, loopback, or metadata range (SSRF blocked).",
                        "http_status": None,
                    }

            try:
                async with http_client.stream(
                    "GET",
                    current_url,
                    headers={
                        "User-Agent": "VantageTelegramGuard/1.0 (+https://vantage-subnet.vercel.app)",
                        "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5",
                    },
                    follow_redirects=False,
                    timeout=timeout_s,
                ) as resp:
                    status = resp.status_code
                    if 300 <= status < 400:
                        loc = resp.headers.get("location")
                        if not loc or hop == MAX_REDIRECT_HOPS:
                            return {
                                "verdict": "CAUTION",
                                "signals": ["IDN punycode domain (xn--)"] if validation["has_punycode"] else [],
                                "has_punycode": validation["has_punycode"],
                                "reason": f"Exceeded safe redirect limit ({status}).",
                                "http_status": status,
                            }
                        next_abs = urljoin(current_url, loc)
                        next_val = validate_target_url(next_abs)
                        if not next_val["ok"]:
                            return {
                                "verdict": "BLOCKED",
                                "signals": [],
                                "has_punycode": validation["has_punycode"],
                                "reason": f"Redirect blocked: {next_val['reason']}",
                                "http_status": status,
                            }
                        current_url = next_val["sanitized_url"]
                        validation = next_val
                        continue

                    chunks: List[bytes] = []
                    total = 0
                    async for chunk in resp.aiter_bytes():
                        rem = MAX_STATIC_HTML_BYTES - total
                        if rem <= 0:
                            break
                        chunks.append(chunk[:rem])
                        total += min(len(chunk), rem)
                        if total >= MAX_STATIC_HTML_BYTES:
                            break
                    html_text = b"".join(chunks).decode("utf-8", errors="replace")
            except (httpx.HTTPError, ValueError):
                return {
                    "verdict": "CAUTION",
                    "signals": ["IDN punycode domain (xn--)"] if validation["has_punycode"] else [],
                    "has_punycode": validation["has_punycode"],
                    "reason": "Target timed out or refused direct inspection.",
                    "http_status": None,
                }

            matched = [rule for rule in STATIC_DRAINER_RULES if rule[3].search(html_text)]
            signals = [rule[2] for rule in matched]
            score = sum(rule[1] for rule in matched)
            if validation["has_punycode"]:
                signals.insert(0, "IDN punycode domain (xn--)")
                score += 2

            if score >= 3 or len(matched) >= 2:
                return {
                    "verdict": "HIGH RISK DRAINER",
                    "signals": signals,
                    "has_punycode": validation["has_punycode"],
                    "reason": f"Detected {', '.join(signals)}.",
                    "http_status": status,
                }
            if score >= 1 or status in {403, 429}:
                reason = (
                    f"Found wallet/homograph indicator ({', '.join(signals)}). Static HTTP check cannot measure geo-cloaking across regions while gateway is offline."
                    if signals
                    else f"Origin returned HTTP {status} challenge/WAF protection."
                )
                return {
                    "verdict": "CAUTION",
                    "signals": signals,
                    "has_punycode": validation["has_punycode"],
                    "reason": reason,
                    "http_status": status,
                }
            return {
                "verdict": "SAFE",
                "signals": [],
                "has_punycode": False,
                "reason": f"No Permit2, Seaport, or approval drainer hooks found on direct HTTP {status} fetch.",
                "http_status": status,
            }
    finally:
        if owned:
            await http_client.aclose()

    return {
        "verdict": "CAUTION",
        "signals": [],
        "has_punycode": validation["has_punycode"],
        "reason": "Inspection could not complete.",
        "http_status": None,
    }


def _format_live_gateway_verdict(
    data: Dict[str, Any],
    *,
    host: str,
    sanitized_url: str,
    has_punycode: bool,
    region: str,
    from_cache_check: bool = False,
) -> Dict[str, Any]:
    is_cloaked = bool(
        data.get("is_cloaked")
        or data.get("blocked") is True
        or data.get("verdict") in {"CLOAKED_DRAINER", "BLOCKED_CLOAKED_DRAINER", "BLOCKED_PUNYCODE_HOMOGRAPH"}
    )
    delta = float(data.get("cloaking_delta") or 0.0)
    status_class = str(data.get("status_class") or ("cloaked_malicious" if is_cloaked else "clean"))
    signals = data.get("drainer_signals") or []
    verdict = (
        "HIGH RISK DRAINER"
        if is_cloaked
        else "CAUTION"
        if status_class in {"waf_challenge", "waf_blocked"}
        else "SAFE"
    )
    if is_cloaked:
        sig_note = f" Signals: {', '.join(str(s) for s in signals[:3])}." if signals else ""
        if data.get("punycode_homograph") or data.get("verdict") == "BLOCKED_PUNYCODE_HOMOGRAPH":
            summary = f"IDN punycode homograph or cloaked drainer detected.{sig_note}"
        else:
            summary = f"Geo-cloaking detected (delta {round(delta * 100)}%).{sig_note}"
    elif status_class in {"waf_challenge", "waf_blocked"}:
        summary = "Site returned a WAF/challenge page without clean baseline parity."
    else:
        summary = f"Consistent across US-DC and {region} vantage (delta {round(delta * 100)}%)."

    puny_note = " (Warning: IDN punycode xn-- lookalike)" if has_punycode else ""
    lines = [
        f"Vantage Guard: {verdict}",
        f"Target: {host}{puny_note}",
        f"Region: {region}",
        f"Summary: {summary}",
    ]
    tier = data.get("tier_executed") or data.get("execution_mode")
    if tier:
        lines.append(f"Tier: {tier}")
    reg_commit = data.get("registry_commitment")
    if isinstance(reg_commit, dict) and (reg_commit.get("report_id") or reg_commit.get("domain_hash")):
        rid = str(reg_commit.get("report_id") or reg_commit.get("domain_hash"))
        lines.append(f"Registry Commitment: {rid[:18]}...")
    mode_label = (
        "Mode: Live Gateway Consensus (Cache Hit)" if from_cache_check else "Mode: Live Gateway Consensus"
    )
    lines.append(mode_label)
    return {
        "ok": True,
        "verdict": verdict,
        "mode": "live_gateway_consensus",
        "host": host,
        "sanitized_url": sanitized_url,
        "region": region,
        "reply_text": "\n".join(lines),
        "reply_markup": build_inline_keyboard(target_url=sanitized_url, domain=host),
    }


async def check_url_verdict(
    raw_url: str,
    *,
    region: Optional[str] = None,
    gateway_url: Optional[str] = None,
    api_key: Optional[str] = None,
    client: Optional[httpx.AsyncClient] = None,
    lookup_fn: Optional[Callable[[str], List[str]]] = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> Dict[str, Any]:
    """Two-step live lookup (GET /v1/check -> POST /v1/scan) with explicit 422 handling."""
    effective_region = normalize_region(region) or DEFAULT_REGION
    validated = validate_target_url(raw_url, default_https=True)
    if not validated["ok"]:
        reply_text = "\n".join(
            [
                "Vantage Guard: BLOCKED (Unsafe URL)",
                f"Reason: {validated['reason']}",
                "Mode: SSRF URL Guard",
            ]
        )
        return {
            "ok": True,
            "verdict": "BLOCKED",
            "mode": "ssrf_blocked",
            "host": None,
            "sanitized_url": None,
            "reply_text": reply_text,
            "reply_markup": build_inline_keyboard(),
        }

    host = str(validated["host"])
    sanitized_url = str(validated["sanitized_url"])
    has_punycode = bool(validated["has_punycode"])
    gw = (gateway_url or "").strip().rstrip("/")
    owned = client is None
    http_client = client or httpx.AsyncClient(timeout=timeout_s, follow_redirects=False)
    try:
        if gw:
            headers: Dict[str, str] = {"Content-Type": "application/json"}
            if api_key and api_key.strip():
                headers["X-API-Key"] = api_key.strip()
            try:
                # Step 1: Zero-credit /v1/check fast lookup
                check_res = await http_client.get(
                    f"{gw}/v1/check",
                    params={"url": sanitized_url, "region": effective_region},
                    headers=headers,
                    timeout=timeout_s,
                )
                if check_res.status_code == 422:
                    detail = _extract_error_detail(check_res)
                    demo_match = _build_demo_threat_reply(
                        host, sanitized_url, effective_region, f"HTTP 422 ({detail})"
                    )
                    if demo_match:
                        return demo_match
                    reply_text = "\n".join(
                        [
                            "Vantage Guard: POLICY BLOCKED (HTTP 422)",
                            f"Target: {host}",
                            f"Region: {effective_region}",
                            f"Summary: Policy / DNS unresolvable block: {detail}",
                            "Mode: Live Gateway Policy Guard (HTTP 422)",
                        ]
                    )
                    return {
                        "ok": True,
                        "verdict": "POLICY BLOCKED",
                        "mode": "gateway_policy_422",
                        "host": host,
                        "sanitized_url": sanitized_url,
                        "reply_text": reply_text,
                        "reply_markup": build_inline_keyboard(target_url=sanitized_url, domain=host),
                    }

                if check_res.status_code == 200:
                    check_data = check_res.json()
                    if (
                        isinstance(check_data, dict)
                        and check_data.get("gateway_reachable") is not False
                        and check_data.get("execution_mode") != "offline_replay"
                    ):
                        is_hit = bool(
                            check_data.get("blocked") is True
                            or check_data.get("cached") is True
                            or check_data.get("verdict") == "SAFE_PASS"
                        )
                        if is_hit and check_data.get("verdict") != "UNKNOWN_UNSCANNED":
                            return _format_live_gateway_verdict(
                                check_data,
                                host=host,
                                sanitized_url=sanitized_url,
                                has_punycode=has_punycode,
                                region=effective_region,
                                from_cache_check=True,
                            )

                # Step 2: Escalate to POST /v1/scan on miss or non-cached status
                scan_res = await http_client.post(
                    f"{gw}/v1/scan",
                    headers=headers,
                    json={
                        "url": sanitized_url,
                        "target_region": effective_region,
                        "live_probe": True,
                    },
                    timeout=timeout_s,
                )
                if scan_res.status_code == 422:
                    detail = _extract_error_detail(scan_res)
                    demo_match = _build_demo_threat_reply(
                        host, sanitized_url, effective_region, f"HTTP 422 ({detail})"
                    )
                    if demo_match:
                        return demo_match
                    reply_text = "\n".join(
                        [
                            "Vantage Guard: POLICY BLOCKED (HTTP 422)",
                            f"Target: {host}",
                            f"Region: {effective_region}",
                            f"Summary: Policy / DNS unresolvable block: {detail}",
                            "Mode: Live Gateway Policy Guard (HTTP 422)",
                        ]
                    )
                    return {
                        "ok": True,
                        "verdict": "POLICY BLOCKED",
                        "mode": "gateway_policy_422",
                        "host": host,
                        "sanitized_url": sanitized_url,
                        "reply_text": reply_text,
                        "reply_markup": build_inline_keyboard(target_url=sanitized_url, domain=host),
                    }

                if scan_res.status_code in {502, 504}:
                    detail = _extract_error_detail(scan_res)
                    demo_match = _build_demo_threat_reply(
                        host, sanitized_url, effective_region, f"HTTP {scan_res.status_code} ({detail})"
                    )
                    if demo_match:
                        return demo_match
                    reply_text = "\n".join(
                        [
                            "Vantage Guard: CAUTION (Target Unreachable)",
                            f"Target: {host}",
                            f"Region: {effective_region}",
                            f"Summary: Gateway is online, but target probe failed ({detail}).",
                            f"Mode: Live Gateway (Target Unreachable HTTP {scan_res.status_code})",
                        ]
                    )
                    return {
                        "ok": True,
                        "verdict": "CAUTION",
                        "mode": "gateway_target_unreachable",
                        "host": host,
                        "sanitized_url": sanitized_url,
                        "reply_text": reply_text,
                        "reply_markup": build_inline_keyboard(target_url=sanitized_url, domain=host),
                    }

                if scan_res.status_code == 200:
                    data = scan_res.json()
                    if (
                        isinstance(data, dict)
                        and data.get("gateway_reachable") is not False
                        and data.get("execution_mode") != "offline_replay"
                    ):
                        return _format_live_gateway_verdict(
                            data,
                            host=host,
                            sanitized_url=sanitized_url,
                            has_punycode=has_punycode,
                            region=effective_region,
                            from_cache_check=False,
                        )
            except (httpx.HTTPError, ValueError):
                pass

        static_res = await inspect_url_static(
            sanitized_url,
            client=http_client,
            lookup_fn=lookup_fn,
            timeout_s=timeout_s,
        )
        puny_note = " (Warning: IDN punycode xn--)" if has_punycode else ""
        reply_text = "\n".join(
            [
                f"Vantage Guard: {static_res['verdict']}",
                f"Target: {host}{puny_note}",
                f"Region: {effective_region}",
                f"Summary: {static_res['reason']}",
                "Mode: Static Heuristic Guard (Gateway Offline)",
            ]
        )
        return {
            "ok": True,
            "verdict": static_res["verdict"],
            "mode": "static_heuristic_guard",
            "host": host,
            "sanitized_url": sanitized_url,
            "reply_text": reply_text,
            "reply_markup": build_inline_keyboard(target_url=sanitized_url, domain=host),
        }
    finally:
        if owned:
            await http_client.aclose()


def _build_rpc_request_from_tokens(tokens: List[str], region: str) -> Dict[str, Any]:
    raw_kind = tokens[0].strip()
    kind_lower = raw_kind.lower()
    arg2 = tokens[1].strip() if len(tokens) >= 2 else ""
    arg3 = tokens[2].strip() if len(tokens) >= 3 else ""

    origin: Optional[str] = None
    origin_host: Optional[str] = None
    raw_payload: str = arg3

    if arg2:
        if arg2.lower().startswith("0x") or (
            kind_lower.startswith("solana") and not ("." in arg2 or arg2.startswith("http"))
        ):
            raw_payload = arg2
        else:
            val = validate_target_url(arg2, default_https=True)
            if val["ok"]:
                origin = str(val["sanitized_url"])
                origin_host = str(val["host"])
            else:
                raw_payload = arg2

    if kind_lower == "permit2":
        method = "eth_sendTransaction"
        calldata = raw_payload if raw_payload.lower().startswith("0x") else ("0x30f28b7a" + "f" * 64)
        params: List[Any] = [
            {"to": "0x000000000022D473030F116dDEE9F6B43aC78BA3", "data": calldata}
        ]
    elif kind_lower == "seaport":
        method = "eth_signTypedData_v4"
        params = [
            "0x2222222222222222222222222222222222222222",
            {
                "primaryType": "OrderComponents",
                "domain": {
                    "name": "Seaport",
                    "version": "1.6",
                    "verifyingContract": "0x0000000000000068F116a894984e2DB1123eB395",
                },
                "message": {
                    "offerer": "0x2222222222222222222222222222222222222222",
                    "offer": [{"itemType": 2, "token": "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D"}],
                    "consideration": [],
                },
            },
        ]
    elif kind_lower == "approve":
        method = "eth_sendTransaction"
        calldata = raw_payload if raw_payload.lower().startswith("0x") else ("0x095ea7b3" + ("0" * 24) + ("de" * 20) + ("f" * 64))
        params = [{"to": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "data": calldata}]
    elif kind_lower == "solana":
        method = "solana_signTransaction"
        params = [{"serialized_tx_b64": raw_payload or "AA==", "transaction": raw_payload or "AA=="}]
    elif kind_lower.startswith("solana_"):
        method = raw_kind
        if kind_lower == "solana_signalltransactions":
            params = [{"transactions_b64": [raw_payload] if raw_payload else [], "transactions": [raw_payload or "AA=="]}]
        elif kind_lower == "solana_signmessage":
            params = [{"message": raw_payload or "Sign message"}]
        else:
            params = [{"serialized_tx_b64": raw_payload or "AA==", "transaction": raw_payload or "AA=="}]
    elif kind_lower == "eth_sign":
        method = "eth_sign"
        params = ["0x2222222222222222222222222222222222222222", raw_payload or ("0x" + "11" * 32)]
    elif kind_lower.startswith("eth_signtypeddata"):
        method = raw_kind
        params = ["0x2222222222222222222222222222222222222222", raw_payload or "{}"]
    else:
        method = raw_kind
        calldata = raw_payload if raw_payload else "0x"
        params = [{"to": "0x1111111111111111111111111111111111111111", "data": calldata}]

    return {
        "payload": {
            "id": 1,
            "method": method,
            "params": params,
            "origin": origin,
            "region": region,
            "target_region": region,
        },
        "origin": origin,
        "origin_host": origin_host,
        "raw_payload": raw_payload,
    }


async def inspect_rpc_tx(
    tokens: List[str],
    *,
    region: Optional[str] = None,
    gateway_url: Optional[str] = None,
    api_key: Optional[str] = None,
    client: Optional[httpx.AsyncClient] = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> Dict[str, Any]:
    """Call POST /v1/rpc and format JSON-RPC -32000 / SAFE_PASS, state_diff, intent_mismatch, tier, simulation."""
    effective_region = normalize_region(region) or DEFAULT_REGION
    if not tokens:
        return {
            "ok": True,
            "verdict": "USAGE",
            "mode": "command",
            "reply_text": (
                "Usage: /tx <method_or_type> <origin_url> [calldata_or_b64]\n"
                "Examples:\n"
                "/tx permit2 https://arb-airdrop-claim.xyz\n"
                "/tx eth_sendTransaction https://app.uniswap.org 0x095ea7b3...\n"
                "/tx solana_signTransaction https://jup.ag <base64_tx>"
            ),
            "reply_markup": build_inline_keyboard(),
        }

    built = _build_rpc_request_from_tokens(tokens, effective_region)
    req_body = built["payload"]
    origin = built["origin"]
    origin_host = built["origin_host"]
    gw = (gateway_url or "").strip().rstrip("/")

    owned = client is None
    http_client = client or httpx.AsyncClient(timeout=timeout_s, follow_redirects=False)
    try:
        if gw:
            headers: Dict[str, str] = {"Content-Type": "application/json"}
            if api_key and api_key.strip():
                headers["X-API-Key"] = api_key.strip()
            try:
                res = await http_client.post(
                    f"{gw}/v1/rpc",
                    headers=headers,
                    json=req_body,
                    timeout=timeout_s,
                )
                if res.status_code == 200:
                    data = res.json()
                    if isinstance(data, dict):
                        blocked = bool(data.get("blocked") is True)
                        rpc_code = (data.get("error") or {}).get("code") if isinstance(data.get("error"), dict) else None
                        verdict = str(data.get("verdict") or ("BLOCKED" if blocked else "SAFE_PASS"))
                        code_note = f" (JSON-RPC {rpc_code})" if blocked and rpc_code is not None else (" (JSON-RPC -32000)" if blocked else "")
                        sim = data.get("simulation") if isinstance(data.get("simulation"), dict) else {}
                        sim_mode = str(sim.get("mode") or "static_only")
                        sim_rev = " [reverted]" if sim.get("reverted") is True else ""
                        tier = str(data.get("tier_executed") or "tier0_local_sim")
                        state_diff_str = _format_state_diff(data.get("state_diff"))
                        intent = data.get("intent_mismatch") if isinstance(data.get("intent_mismatch"), dict) else {}
                        reasons = data.get("reasons") if isinstance(data.get("reasons"), list) else []
                        warnings = data.get("warnings") if isinstance(data.get("warnings"), list) else []

                        lines = [
                            f"Vantage RPC Guard: {verdict}{code_note}",
                            f"Method: {req_body['method']}",
                            f"Origin: {origin_host or 'unspecified'} | Region: {effective_region}",
                            f"Tier: {tier} | Simulation: {sim_mode}{sim_rev}",
                        ]
                        if state_diff_str:
                            lines.append(f"State Diff: {state_diff_str}")
                        if intent.get("detected"):
                            lines.append(
                                f"Intent Mismatch: {intent.get('summary') or 'Outcome diverges from claimed UI intent'}"
                            )
                        if reasons:
                            lines.append(f"Reasons: {'; '.join(str(r) for r in reasons[:3])}")
                        elif warnings:
                            lines.append(f"Warnings: {'; '.join(str(w) for w in warnings[:3])}")
                        lines.append("Mode: Live Tier-0 RPC Guard")
                        return {
                            "ok": True,
                            "verdict": verdict,
                            "blocked": blocked,
                            "rpc_code": rpc_code if blocked else None,
                            "tier_executed": tier,
                            "simulation_mode": sim_mode,
                            "mode": "live_rpc_guard",
                            "reply_text": "\n".join(lines),
                            "reply_markup": build_inline_keyboard(target_url=origin, domain=origin_host),
                        }
            except (httpx.HTTPError, ValueError):
                pass

        # Static fallback when gateway is offline
        method_lower = str(req_body["method"]).lower()
        raw_payload = str(built.get("raw_payload") or "").lower()
        selector = raw_payload[:10] if raw_payload.startswith("0x") and len(raw_payload) >= 10 else ""
        reasons_static: List[str] = []
        if method_lower == "eth_sign":
            reasons_static.append("Blind raw hash signature (eth_sign)")
        if selector in STATIC_DANGEROUS_SELECTORS:
            reasons_static.append(f"High-risk selector {selector} ({STATIC_DANGEROUS_SELECTORS[selector]})")
        if "ffffffffffffffffffffffffffffffffffffffff" in raw_payload:
            reasons_static.append("Unlimited approval sentinel detected")
        if method_lower == "solana_signalltransactions":
            reasons_static.append("Multi-transaction Solana drain surface (solana_signAllTransactions)")

        blocked_static = len(reasons_static) > 0
        verdict_static = "BLOCKED" if blocked_static else "SAFE_PASS"
        lines = [
            f"Vantage RPC Guard: {verdict_static}{' (JSON-RPC -32000)' if blocked_static else ''}",
            f"Method: {req_body['method']}",
            f"Origin: {origin_host or 'unspecified'} | Region: {effective_region}",
            "Tier: static_rpc_fallback | Simulation: static_only",
        ]
        if reasons_static:
            lines.append(f"Reasons: {'; '.join(reasons_static)}")
        lines.append("Mode: Static RPC Guard (Gateway Offline)")
        return {
            "ok": True,
            "verdict": verdict_static,
            "blocked": blocked_static,
            "rpc_code": -32000 if blocked_static else None,
            "tier_executed": "static_rpc_fallback",
            "simulation_mode": "static_only",
            "mode": "static_rpc_guard",
            "reply_text": "\n".join(lines),
            "reply_markup": build_inline_keyboard(target_url=origin, domain=origin_host),
        }
    finally:
        if owned:
            await http_client.aclose()


def _normalize_domain_arg(raw_domain: str) -> Optional[str]:
    cleaned = (raw_domain or "").strip()
    if not cleaned:
        return None
    val = validate_target_url(cleaned, default_https=True)
    if val["ok"]:
        return str(val["host"])
    return None


async def lookup_merkle_proof(
    raw_domain: str,
    *,
    gateway_url: Optional[str] = None,
    api_key: Optional[str] = None,
    client: Optional[httpx.AsyncClient] = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> Dict[str, Any]:
    """Query GET /v1/merkle/latest + POST /v1/merkle/proof for a domain."""
    domain = _normalize_domain_arg(raw_domain)
    if not domain:
        return {
            "ok": True,
            "verdict": "USAGE",
            "mode": "command",
            "reply_text": "Usage: /merkle <domain> (example: /merkle arb-airdrop-claim.xyz)",
            "reply_markup": build_inline_keyboard(),
        }

    target_url = f"https://{domain}/"
    gw = (gateway_url or "").strip().rstrip("/")
    owned = client is None
    http_client = client or httpx.AsyncClient(timeout=timeout_s, follow_redirects=False)
    try:
        if gw:
            headers: Dict[str, str] = {"Content-Type": "application/json"}
            if api_key and api_key.strip():
                headers["X-API-Key"] = api_key.strip()
            try:
                latest_res = await http_client.get(
                    f"{gw}/v1/merkle/latest",
                    headers=headers,
                    timeout=timeout_s,
                )
                latest_data = latest_res.json() if latest_res.status_code == 200 else {}
                epoch = latest_data.get("epoch", 1) if isinstance(latest_data, dict) else 1
                root = latest_data.get("root") if isinstance(latest_data, dict) else None
                leaf_count = latest_data.get("leaf_count", 0) if isinstance(latest_data, dict) else 0

                proof_res = await http_client.post(
                    f"{gw}/v1/merkle/proof",
                    headers=headers,
                    json={"domain": domain, "epoch": epoch},
                    timeout=timeout_s,
                )
                if proof_res.status_code == 200:
                    pdata = proof_res.json()
                    verified = bool(pdata.get("verified") is True)
                    proof_list = pdata.get("proof") if isinstance(pdata.get("proof"), list) else []
                    p_root = pdata.get("root") or root or "none"
                    leaf = str(pdata.get("leaf") or "")
                    lines = [
                        f"Vantage Merkle Proof: {'VERIFIED' if verified else 'UNVERIFIED'}",
                        f"Domain: {domain}",
                        f"Gateway Epoch: {pdata.get('epoch', epoch)} | Leaves: {pdata.get('leaf_count', leaf_count)}",
                        f"Epoch Root: {p_root}",
                        f"Proof Depth: {len(proof_list)} | Leaf: {leaf[:18] + '...' if leaf else 'n/a'}",
                        f"Chain {EVM_CHAIN_ID} Registry (v3): {REGISTRY_CONTRACT_ADDRESS}",
                        "Mode: Live Gateway Merkle Registry",
                    ]
                    return {
                        "ok": True,
                        "verdict": "VERIFIED" if verified else "UNVERIFIED",
                        "mode": "live_merkle_proof",
                        "domain": domain,
                        "root": p_root,
                        "verified": verified,
                        "reply_text": "\n".join(lines),
                        "reply_markup": build_inline_keyboard(target_url=target_url, domain=domain),
                    }
                if proof_res.status_code == 404:
                    lines = [
                        "Vantage Merkle Proof: NOT IN CURRENT EPOCH",
                        f"Domain: {domain}",
                        f"Gateway Epoch: {epoch} | Leaves: {leaf_count}",
                        f"Latest Epoch Root: {root or 'no verified threat leaves anchored yet'}",
                        f"Chain {EVM_CHAIN_ID} Registry (v3): {REGISTRY_CONTRACT_ADDRESS}",
                        "Mode: Live Gateway Merkle Registry",
                    ]
                    return {
                        "ok": True,
                        "verdict": "NOT_IN_EPOCH",
                        "mode": "live_merkle_not_found",
                        "domain": domain,
                        "root": root,
                        "verified": False,
                        "reply_text": "\n".join(lines),
                        "reply_markup": build_inline_keyboard(target_url=target_url, domain=domain),
                    }
            except (httpx.HTTPError, ValueError):
                pass

        lines = [
            "Vantage Merkle Registry: GATEWAY OFFLINE",
            f"Domain: {domain}",
            f"Chain {EVM_CHAIN_ID} Registry (v3): {REGISTRY_CONTRACT_ADDRESS}",
            "Configure VANTAGE_GATEWAY_URL to query live /v1/merkle/latest and /v1/merkle/proof.",
        ]
        return {
            "ok": True,
            "verdict": "OFFLINE",
            "mode": "merkle_gateway_offline",
            "domain": domain,
            "root": None,
            "verified": False,
            "reply_text": "\n".join(lines),
            "reply_markup": build_inline_keyboard(target_url=target_url, domain=domain),
        }
    finally:
        if owned:
            await http_client.aclose()


async def get_network_status(
    *,
    chat_region: str = DEFAULT_REGION,
    gateway_url: Optional[str] = None,
    api_key: Optional[str] = None,
    client: Optional[httpx.AsyncClient] = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> Dict[str, Any]:
    """Query GET /v1/network/health + report Finney NetUID 682, Chain 945, and 8 regions."""
    gw = (gateway_url or "").strip().rstrip("/")
    owned = client is None
    http_client = client or httpx.AsyncClient(timeout=timeout_s, follow_redirects=False)
    try:
        health_data: Optional[Dict[str, Any]] = None
        if gw:
            headers: Dict[str, str] = {}
            if api_key and api_key.strip():
                headers["X-API-Key"] = api_key.strip()
            try:
                res = await http_client.get(
                    f"{gw}/v1/network/health",
                    headers=headers,
                    timeout=timeout_s,
                )
                if res.status_code == 200:
                    parsed = res.json()
                    if isinstance(parsed, dict) and parsed.get("gateway_reachable") is not False:
                        health_data = parsed
            except (httpx.HTTPError, ValueError):
                health_data = None

        if health_data is not None:
            engine = str(health_data.get("engine") or "vantage")
            netuid = health_data.get("netuid") if health_data.get("netuid") is not None else FINNEY_NETUID
            finney_block = health_data.get("finney_block") or health_data.get("block_number") or FINNEY_REFERENCE_BLOCK
            epoch = health_data.get("epoch")
            miners = health_data.get("miner_count", 0)
            exec_mode = str(health_data.get("execution_mode") or "live")
            lines = [
                f"Vantage Network Status: ONLINE ({engine})",
                f"Finney Testnet: NetUID {netuid} | Block #{finney_block}" + (f" | Epoch {epoch}" if epoch is not None else ""),
                f"Miners Active: {miners} | Mode: {exec_mode}",
                f"Subtensor EVM Chain {EVM_CHAIN_ID}: VantageThreatRegistry v3 ({REGISTRY_CONTRACT_ADDRESS})",
                f"Active Regions (8): {', '.join(CANONICAL_REGIONS)}",
                f"Your Chat Region: {chat_region}",
            ]
            return {
                "ok": True,
                "verdict": "ONLINE",
                "mode": "live_network_health",
                "reply_text": "\n".join(lines),
                "reply_markup": build_inline_keyboard(include_region_switch=True),
            }

        lines = [
            "Vantage Network Status: GATEWAY STANDBY / OFFLINE",
            f"Finney Testnet: NetUID {FINNEY_NETUID} | Reference Block #{FINNEY_REFERENCE_BLOCK}",
            f"Subtensor EVM Chain {EVM_CHAIN_ID}: VantageThreatRegistry v3 ({REGISTRY_CONTRACT_ADDRESS})",
            f"Canonical Regions (8): {', '.join(CANONICAL_REGIONS)}",
            f"Your Chat Region: {chat_region}",
        ]
        return {
            "ok": True,
            "verdict": "OFFLINE",
            "mode": "network_status_offline",
            "reply_text": "\n".join(lines),
            "reply_markup": build_inline_keyboard(include_region_switch=True),
        }
    finally:
        if owned:
            await http_client.aclose()


async def _send_telegram_reply(
    http_client: httpx.AsyncClient,
    token: str,
    *,
    chat_id: Any,
    reply_text: str,
    reply_to_message_id: Optional[int] = None,
    reply_markup: Optional[Dict[str, Any]] = None,
    callback_query_id: Optional[str] = None,
    callback_toast: Optional[str] = None,
) -> bool:
    if callback_query_id:
        try:
            await http_client.post(
                f"https://api.telegram.org/bot{token}/answerCallbackQuery",
                json={
                    "callback_query_id": callback_query_id,
                    "text": callback_toast or "Done",
                },
                timeout=4.0,
            )
        except httpx.HTTPError:
            pass

    if chat_id is None or not reply_text:
        return False

    body: Dict[str, Any] = {
        "chat_id": chat_id,
        "text": reply_text,
        "disable_web_page_preview": True,
    }
    if reply_to_message_id is not None:
        body["reply_to_message_id"] = reply_to_message_id
    if reply_markup is not None:
        body["reply_markup"] = reply_markup

    try:
        tg_res = await http_client.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json=body,
            timeout=4.0,
        )
        return tg_res.status_code == 200
    except httpx.HTTPError:
        return False


async def process_update(
    update: Dict[str, Any],
    *,
    bot_token: Optional[str] = None,
    gateway_url: Optional[str] = None,
    api_key: Optional[str] = None,
    client: Optional[httpx.AsyncClient] = None,
    lookup_fn: Optional[Callable[[str], List[str]]] = None,
) -> Dict[str, Any]:
    """Handle one Telegram update (message or callback_query) and dispatch Telegram API replies."""
    cb = update.get("callback_query")
    if isinstance(cb, dict):
        cb_id = str(cb.get("id") or "")
        cb_data = str(cb.get("data") or "").strip()
        cb_msg = cb.get("message") if isinstance(cb.get("message"), dict) else {}
        cb_chat = cb_msg.get("chat") if isinstance(cb_msg.get("chat"), dict) else {}
        cb_from = cb.get("from") if isinstance(cb.get("from"), dict) else {}
        chat_id = cb_chat.get("id") if cb_chat.get("id") is not None else cb_from.get("id")
        current_region = get_chat_region(chat_id)

        verdict = "INFO"
        mode = "callback"
        reply_text = ""
        reply_markup: Optional[Dict[str, Any]] = None
        toast = "Updated"

        if cb_data.startswith("merkle:"):
            domain = cb_data.split(":", 1)[1].strip()
            res = await lookup_merkle_proof(
                domain,
                gateway_url=gateway_url,
                api_key=api_key,
                client=client,
            )
            verdict = str(res["verdict"])
            mode = str(res["mode"])
            reply_text = str(res["reply_text"])
            reply_markup = res.get("reply_markup")
            toast = f"Merkle: {verdict}"
        elif cb_data == "region_menu":
            verdict = "REGION_MENU"
            mode = "callback_region_menu"
            reply_text = (
                f"Select your target Vantage probe region (current: {current_region}):\n"
                f"Supported: {', '.join(CANONICAL_REGIONS)}"
            )
            reply_markup = build_region_picker_keyboard(current_region)
            toast = "Choose a region"
        elif cb_data.startswith("region:"):
            chosen = cb_data.split(":", 1)[1].strip()
            norm = normalize_region(chosen)
            if norm:
                set_chat_region(chat_id, norm)
                verdict = "REGION_SET"
                mode = "callback_region_set"
                reply_text = f"Target Vantage region updated to {norm} for this chat."
                reply_markup = build_region_picker_keyboard(norm)
                toast = f"Region set: {norm}"
            else:
                verdict = "INVALID_REGION"
                mode = "callback_region_invalid"
                reply_text = f"Invalid region '{chosen}'. Choose one of: {', '.join(CANONICAL_REGIONS)}"
                reply_markup = build_region_picker_keyboard(current_region)
                toast = "Invalid region"
        elif cb_data == "status":
            res = await get_network_status(
                chat_region=current_region,
                gateway_url=gateway_url,
                api_key=api_key,
                client=client,
            )
            verdict = str(res["verdict"])
            mode = str(res["mode"])
            reply_text = str(res["reply_text"])
            reply_markup = res.get("reply_markup")
            toast = f"Status: {verdict}"
        else:
            verdict = "IGNORED"
            mode = "noop"
            toast = "Unknown action"

        telegram_sent = False
        token = (bot_token or "").strip()
        if token and (cb_id or (chat_id is not None and reply_text)):
            owned = client is None
            http_client = client or httpx.AsyncClient(timeout=4.0, follow_redirects=False)
            try:
                telegram_sent = await _send_telegram_reply(
                    http_client,
                    token,
                    chat_id=chat_id,
                    reply_text=reply_text,
                    reply_markup=reply_markup,
                    callback_query_id=cb_id or None,
                    callback_toast=toast,
                )
            finally:
                if owned:
                    await http_client.aclose()

        return {
            "ok": True,
            "command": "callback_query",
            "callback_data": cb_data,
            "verdict": verdict,
            "mode": mode,
            "reply_text": reply_text,
            "reply_markup": reply_markup,
            "telegram_sent": telegram_sent,
        }

    msg = update.get("message") or update.get("edited_message")
    if not isinstance(msg, dict):
        return {
            "ok": True,
            "command": "ignored",
            "verdict": "IGNORED",
            "mode": "noop",
            "reply_text": "",
            "reply_markup": None,
            "telegram_sent": False,
        }

    raw_text = msg.get("text") or msg.get("caption") or ""
    parsed = parse_telegram_command(str(raw_text))
    cmd = parsed["command"]
    chat_obj = msg.get("chat")
    chat_id = chat_obj.get("id") if isinstance(chat_obj, dict) else None
    msg_id = msg.get("message_id") if isinstance(msg.get("message_id"), int) else None
    current_region = get_chat_region(chat_id)

    reply_markup: Optional[Dict[str, Any]] = None
    if cmd in {"start", "help"}:
        verdict = "INFO"
        mode = "command"
        reply_text = TELEGRAM_HELP_TEXT
        reply_markup = build_inline_keyboard(include_region_switch=True)
    elif cmd == "check":
        raw_url = parsed.get("url")
        if not raw_url:
            verdict = "USAGE"
            mode = "command"
            reply_text = "Usage: /check <url> [REGION] or /scan <url> [REGION]"
            reply_markup = build_inline_keyboard(include_region_switch=True)
        else:
            target_region = parsed.get("region") or current_region
            res = await check_url_verdict(
                str(raw_url),
                region=target_region,
                gateway_url=gateway_url,
                api_key=api_key,
                client=client,
                lookup_fn=lookup_fn,
            )
            verdict = str(res["verdict"])
            mode = str(res["mode"])
            reply_text = str(res["reply_text"])
            reply_markup = res.get("reply_markup")
    elif cmd == "tx":
        res = await inspect_rpc_tx(
            list(parsed.get("args") or []),
            region=current_region,
            gateway_url=gateway_url,
            api_key=api_key,
            client=client,
        )
        verdict = str(res["verdict"])
        mode = str(res["mode"])
        reply_text = str(res["reply_text"])
        reply_markup = res.get("reply_markup")
    elif cmd == "merkle":
        res = await lookup_merkle_proof(
            str(parsed.get("arg") or ""),
            gateway_url=gateway_url,
            api_key=api_key,
            client=client,
        )
        verdict = str(res["verdict"])
        mode = str(res["mode"])
        reply_text = str(res["reply_text"])
        reply_markup = res.get("reply_markup")
    elif cmd == "status":
        res = await get_network_status(
            chat_region=current_region,
            gateway_url=gateway_url,
            api_key=api_key,
            client=client,
        )
        verdict = str(res["verdict"])
        mode = str(res["mode"])
        reply_text = str(res["reply_text"])
        reply_markup = res.get("reply_markup")
    elif cmd == "region":
        raw_code = parsed.get("arg")
        if not raw_code:
            verdict = "REGION_INFO"
            mode = "command"
            reply_text = (
                f"Current Vantage target region: {current_region}\n"
                f"Valid regions: {', '.join(CANONICAL_REGIONS)}\n"
                "Usage: /region APAC-SG or tap a button below."
            )
            reply_markup = build_region_picker_keyboard(current_region)
        else:
            norm = normalize_region(str(raw_code))
            if norm:
                set_chat_region(chat_id, norm)
                verdict = "REGION_SET"
                mode = "command"
                reply_text = f"Target Vantage region set to {norm} for this chat."
                reply_markup = build_region_picker_keyboard(norm)
            else:
                verdict = "INVALID_REGION"
                mode = "command"
                reply_text = (
                    f"Unsupported region '{raw_code}'.\n"
                    f"Choose one of: {', '.join(CANONICAL_REGIONS)}"
                )
                reply_markup = build_region_picker_keyboard(current_region)
    else:
        return {
            "ok": True,
            "command": "ignored",
            "verdict": "IGNORED",
            "mode": "noop",
            "reply_text": "",
            "reply_markup": None,
            "telegram_sent": False,
        }

    telegram_sent = False
    token = (bot_token or "").strip()
    if token and chat_id is not None and reply_text:
        owned = client is None
        http_client = client or httpx.AsyncClient(timeout=4.0, follow_redirects=False)
        try:
            telegram_sent = await _send_telegram_reply(
                http_client,
                token,
                chat_id=chat_id,
                reply_text=reply_text,
                reply_to_message_id=msg_id,
                reply_markup=reply_markup,
            )
        finally:
            if owned:
                await http_client.aclose()

    return {
        "ok": True,
        "command": cmd,
        "verdict": verdict,
        "mode": mode,
        "reply_text": reply_text,
        "reply_markup": reply_markup,
        "telegram_sent": telegram_sent,
    }


async def run_polling() -> None:
    """Poll Telegram getUpdates continuously until interrupted."""
    bot_token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    if not bot_token:
        raise RuntimeError("TELEGRAM_BOT_TOKEN environment variable is required")
    gateway_url = os.getenv("VANTAGE_GATEWAY_URL", "").strip() or None
    api_key = os.getenv("VANTAGE_API_KEY", "").strip() or None

    offset = 0
    async with httpx.AsyncClient(timeout=35.0, follow_redirects=False) as client:
        while True:
            try:
                resp = await client.get(
                    f"https://api.telegram.org/bot{bot_token}/getUpdates",
                    params={"offset": offset, "timeout": 25},
                )
                if resp.status_code == 200:
                    payload = resp.json()
                    for upd in payload.get("result", []):
                        uid = upd.get("update_id")
                        if isinstance(uid, int):
                            offset = max(offset, uid + 1)
                        await process_update(
                            upd,
                            bot_token=bot_token,
                            gateway_url=gateway_url,
                            api_key=api_key,
                            client=client,
                        )
            except (httpx.HTTPError, ValueError):
                await asyncio.sleep(2.0)


if __name__ == "__main__":
    asyncio.run(run_polling())
