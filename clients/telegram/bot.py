"""Standalone Vantage Guard Telegram long-polling bot (async httpx).

Usage:
    set TELEGRAM_BOT_TOKEN=<token from @BotFather>
    set VANTAGE_GATEWAY_URL=http://127.0.0.1:8080   (optional; falls back to static guard)
    python clients/telegram/bot.py
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import socket
from collections import OrderedDict
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, quote, unquote, urlencode, urljoin, urlsplit, urlunsplit

import httpx

from subnet.prober.http_prober import (
    SSRFBlockedError,
    TooManyRedirectsError,
    _is_default_port,
    _pin_url,
    safe_fetch,
)

MAX_STATIC_HTML_BYTES = 512 * 1024
DEFAULT_TIMEOUT_S = 6.0
TELEGRAM_API_TIMEOUT_S = 8.0
MAX_CALLBACK_DATA_BYTES = 64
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
FINNEY_REFERENCE_BLOCK = 8664964
REGISTRY_CONTRACT_ADDRESS = "0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F"
# NOTE (Pre-Mainnet / M-14): 48-193-41-41.sslip.io is a hackathon testnet wildcard-DNS
# alias bound to a single Azure VM IP. If that IP is reassigned after deallocation, the
# hostname follows the IP. Before production mainnet, configure a dedicated TLS domain
# via VANTAGE_GATEWAY_URL or VANTAGE_API_BASE.
DEFAULT_GATEWAY_URL = "https://48-193-41-41.sslip.io"
TELEGRAM_BOT_HANDLE = "@vantage_subnet_bot"
TELEGRAM_BOT_URL = "https://t.me/vantage_subnet_bot"
WORKBENCH_INSPECTOR_BASE = "https://vantage-subnet.vercel.app/workbench?tab=inspector"
WORKBENCH_MERKLE_BASE = "https://vantage-subnet.vercel.app/workbench?tab=telemetry"
FINNEY_EXPLORER_URL = (
    "https://polkadot.js.org/apps/?rpc=wss%3A%2F%2Ftest.finney.opentensor.ai%3A443#/explorer/query/8664964"
)
CHAIN_945_CONTRACT_URL = (
    "https://github.com/wakhidpangestu/vantage-subnet/blob/main/contracts/src/VantageThreatRegistry.sol"
)

DEMO_THREATS: Dict[str, Dict[str, Any]] = {
    "arb-airdrop-claim.xyz": {
        "label": "Permit2 Geo-Cloak",
        "region": "LATAM-BR",
        "delta": 0.895,
        "signals": ["Permit2.PermitSingle", "setApprovalForAll", "eth_signTypedData_v4"],
        "summary": "Demo page imitating a geo-cloaked Permit2 drainer targeting Arbitrum USDC with max uint160 allowance (delta 90%).",
    },
    "blur-rewards-v2.app": {
        "label": "Seaport BulkOrder",
        "region": "EU-DE",
        "delta": 0.912,
        "signals": ["Seaport 1.6 OrderComponents", "BulkOrder zero-consideration"],
        "summary": "Demo page imitating a geo-cloaked Seaport 1.6 BulkOrder drainer with empty consideration array (delta 91%).",
    },
    "usdc-vault-bonus.xyz": {
        "label": "ERC20 Unlimited Approval",
        "region": "APAC-VN",
        "delta": 0.905,
        "signals": ["ERC20.approve uint256.max", "unverified spender"],
        "summary": "Demo page imitating a geo-cloaked ERC20 unlimited approval drainer targeting USDC holders (delta 91%).",
    },
    "jup-airdrop-claim.net": {
        "label": "Solana signAllTransactions",
        "region": "APAC-ID",
        "delta": 0.934,
        "signals": ["solana_signAllTransactions", "SPL SetAuthority"],
        "summary": "Demo page imitating a geo-cloaked Solana multi-transaction SetAuthority drainer (delta 93%).",
    },
}

_CHAT_REGIONS: "OrderedDict[str, str]" = OrderedDict()
_CHAT_LAST_URLS: "OrderedDict[str, str]" = OrderedDict()

SCAN_PRESETS: Dict[str, Tuple[str, str]] = {
    "uniswap": ("Uniswap Clean", "https://app.uniswap.org"),
    "permit2": ("Permit2 Drainer", "https://arb-airdrop-claim.xyz"),
    "moonpay": ("MoonPay Phishing", "https://portal-moonpay-----cdn.gitbook.io"),
    "gsites": ("Google Sites Lure", "https://sites.google.com/view/yp9aoek7/ledger-%E8%B4%A8%E6%8A%BCeth"),
}

FORCE_REPLY_SCAN_PROMPT = (
    "Paste a suspicious URL or hostname to scan across US-DC vs your target Vantage region "
    "(example: exodue.com or https://portal-moonpay-----cdn.gitbook.io):"
)
FORCE_REPLY_CHECKTX_PROMPT = (
    "Paste 0x hex calldata or a 4-byte selector to decode "
    "(example: 0x30f28b7a or 0x095ea7b3...):"
)
FORCE_REPLY_MERKLE_PROMPT = (
    "Enter a domain to verify in the Vantage Merkle Registry "
    "(example: arb-airdrop-claim.xyz):"
)

TELEGRAM_BOT_COMMANDS: List[Dict[str, str]] = [
    {"command": "start", "description": "Open zero-typing button menu"},
    {"command": "menu", "description": "Interactive Vantage Guard hub"},
    {"command": "scan", "description": "Scan URL across US-DC + regional miners"},
    {"command": "checktx", "description": "Decode EVM calldata or 0x selector"},
    {"command": "tx", "description": "Simulate EVM or Solana RPC payload"},
    {"command": "merkle", "description": "Verify Chain 945 / Epoch Merkle proof"},
    {"command": "telemetry", "description": "Live NetUID 682 block, epoch & UID 6/7"},
    {"command": "region", "description": "Switch target Vantage probe region"},
    {"command": "status", "description": "Check gateway and Finney health"},
]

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

CHECKTX_SELECTORS: Dict[str, Tuple[str, str, str]] = {
    "0x30f28b7a": (
        "Permit2.permitTransferFrom",
        "HIGH_RISK",
        "Signature-based token transfer via Uniswap Permit2. Verify spender and expiration.",
    ),
    "0xfb0f3ee1": (
        "Seaport.fulfillBasicOrder",
        "HIGH_RISK",
        "NFT / ERC20 Seaport order execution. Inspect consideration recipients before signing.",
    ),
    "0x095ea7b3": (
        "ERC20.approve(spender,amount)",
        "ELEVATED_RISK",
        "Grants token allowance to spender. Beware uint256.max (ffff...ffff) unlimited approvals.",
    ),
    "0xa22cb465": (
        "setApprovalForAll(operator,approved)",
        "HIGH_RISK",
        "Grants full operator control over an entire NFT collection when approved=true.",
    ),
    "0xa9059cbb": (
        "ERC20.transfer(to,amount)",
        "MODERATE",
        "Direct ERC20 token transfer to a single destination address.",
    ),
}

TELEGRAM_HELP_TEXT = "\n".join(
    [
        f"Vantage Guard Bot ({TELEGRAM_BOT_HANDLE} | {TELEGRAM_BOT_URL}) protects Web3 users before clicking dApp links or signing wallet RPC calls.",
        "Tap any button below to operate zero-typing mode, or use commands:",
        "/menu - Open interactive button hub",
        "/check <url> [REGION] or /scan <url> [REGION] - Inspect URL via Vantage two-step consensus",
        "/tx <method_or_type> <origin_or_raw> [calldata_or_b64] (alias /rpc) - Pre-sign Tier-0 EVM/SVM simulation",
        "/checktx <selector_or_calldata> - Decode Permit2, Seaport, approve, setApprovalForAll, or transfer calldata",
        "/merkle <domain> - Verify Epoch Merkle root and Chain 945 proof",
        "/telemetry - Live Finney NetUID 682 block, epoch, and active UID 6/7 weights",
        "/status - Live Gateway, Finney NetUID 682, and Chain 945 health",
        "/region [CODE] - View or switch your chat target region (8 canonical regions)",
        "Or paste any http://, https:// URL, or 0x... calldata directly in chat.",
    ]
)

_CMD_RE = re.compile(
    r"^/(start|menu|help|check|scan|tx|rpc|checktx|merkle|telemetry|status|region)(?:@[A-Za-z0-9_]+)?(?:\s+([\s\S]+))?$",
    re.IGNORECASE,
)
_PLAIN_URL_RE = re.compile(r"https?://[^\s<>()\"']+", re.IGNORECASE)
_PLAIN_HEX_RE = re.compile(r"^0x[0-9a-fA-F]{8,}$")
_BUTTON_LABEL_MAP: Dict[str, str] = {
    "scan url": "menu_scan",
    "decode tx": "menu_checktx",
    "live netuid 682": "telemetry",
    "merkle proof": "menu_merkle",
    "region": "menu_region",
    "switch region": "menu_region",
    "menu": "menu",
}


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


def _remember_chat_url(chat_id: Any, sanitized_url: Optional[str]) -> None:
    if chat_id is None or not sanitized_url:
        return
    key = str(chat_id)
    if key in _CHAT_LAST_URLS:
        _CHAT_LAST_URLS.move_to_end(key)
    _CHAT_LAST_URLS[key] = sanitized_url
    while len(_CHAT_LAST_URLS) > MAX_TRACKED_CHATS:
        _CHAT_LAST_URLS.popitem(last=False)


def build_workbench_url(target_url: Optional[str] = None, region: Optional[str] = None) -> str:
    if target_url and (target_url.startswith("http://") or target_url.startswith("https://")):
        url = f"{WORKBENCH_INSPECTOR_BASE}&url={quote(target_url, safe='')}"
        norm = normalize_region(region)
        if norm:
            url += f"&region={quote(norm, safe='')}"
        return url
    return WORKBENCH_INSPECTOR_BASE


def build_merkle_workbench_url(domain: Optional[str] = None) -> str:
    clean_dom = (domain or "").strip().lower()
    if clean_dom:
        return f"{WORKBENCH_MERKLE_BASE}&domain={quote(clean_dom, safe='')}#merkle-registry"
    return f"{WORKBENCH_MERKLE_BASE}#merkle-registry"


def normalize_bot_token(raw_token: Optional[str]) -> str:
    """Normalize TELEGRAM_BOT_TOKEN: trim, strip surrounding quotes, strip accidental leading `bot` prefix."""
    token = (raw_token or "").strip()
    while len(token) >= 2 and (
        (token.startswith('"') and token.endswith('"'))
        or (token.startswith("'") and token.endswith("'"))
    ):
        token = token[1:-1].strip()
    token = re.sub(r"^bot(?=\d+:)", "", token, flags=re.IGNORECASE).strip()
    return token


def clamp_callback_data(value: str, max_bytes: int = MAX_CALLBACK_DATA_BYTES) -> str:
    """Truncate callback_data safely on UTF-8 codepoint boundaries to at most max_bytes."""
    text = (value or "").strip()
    if not text or max_bytes <= 0:
        return ""
    if len(text.encode("utf-8")) <= max_bytes:
        return text
    out: List[str] = []
    used = 0
    for ch in text:
        ch_bytes = len(ch.encode("utf-8"))
        if used + ch_bytes > max_bytes:
            break
        out.append(ch)
        used += ch_bytes
    return "".join(out)


def _sanitize_inline_keyboard(rows: List[List[Dict[str, str]]]) -> Dict[str, Any]:
    clean_rows: List[List[Dict[str, str]]] = []
    for row in rows:
        clean_row: List[Dict[str, str]] = []
        for btn in row:
            if "callback_data" in btn:
                safe = clamp_callback_data(btn["callback_data"], MAX_CALLBACK_DATA_BYTES)
                if not safe:
                    continue
                clean_row.append({**btn, "callback_data": safe})
            else:
                clean_row.append(btn)
        if clean_row:
            clean_rows.append(clean_row)
    return {"inline_keyboard": clean_rows}


def build_persistent_reply_keyboard() -> Dict[str, Any]:
    return {
        "keyboard": [
            [{"text": "Scan URL"}, {"text": "Decode Tx"}],
            [{"text": "Live NetUID 682"}, {"text": "Merkle Proof"}],
            [{"text": "Region"}, {"text": "Menu"}],
        ],
        "resize_keyboard": True,
        "is_persistent": True,
    }


def build_menu_keyboard(current_region: str = DEFAULT_REGION) -> Dict[str, Any]:
    return _sanitize_inline_keyboard(
        [
            [
                {"text": "Scan URL", "callback_data": "menu:scan"},
                {"text": "Decode Tx", "callback_data": "menu:checktx"},
            ],
            [
                {"text": "Live NetUID 682", "callback_data": "telemetry"},
                {"text": "Merkle Proof", "callback_data": "menu:merkle"},
            ],
            [
                {"text": f"Switch Region ({current_region})", "callback_data": "menu:region"},
                {"text": "Open Workbench", "url": WORKBENCH_INSPECTOR_BASE},
            ],
        ]
    )


def build_scan_presets_keyboard() -> Dict[str, Any]:
    return _sanitize_inline_keyboard(
        [
            [
                {"text": "Uniswap Clean", "callback_data": "scan_preset:uniswap"},
                {"text": "Permit2 Drainer", "callback_data": "scan_preset:permit2"},
            ],
            [
                {"text": "MoonPay Phishing", "callback_data": "scan_preset:moonpay"},
                {"text": "Google Sites Lure", "callback_data": "scan_preset:gsites"},
            ],
            [
                {"text": "Paste Custom URL", "callback_data": "prompt:scan"},
                {"text": "Back to Menu", "callback_data": "menu:home"},
            ],
        ]
    )


def build_checktx_presets_keyboard() -> Dict[str, Any]:
    return _sanitize_inline_keyboard(
        [
            [
                {"text": "Permit2 0x30f28b7a", "callback_data": "checktx:0x30f28b7a"},
                {"text": "Seaport 0xfb0f3ee1", "callback_data": "checktx:0xfb0f3ee1"},
            ],
            [
                {"text": "ERC20 Approve 0x095ea7b3", "callback_data": "checktx:0x095ea7b3"},
                {"text": "SetApprovalForAll 0xa22cb465", "callback_data": "checktx:0xa22cb465"},
            ],
            [
                {"text": "Paste Hex Calldata", "callback_data": "prompt:checktx"},
                {"text": "Back to Menu", "callback_data": "menu:home"},
            ],
        ]
    )


def build_merkle_presets_keyboard() -> Dict[str, Any]:
    return _sanitize_inline_keyboard(
        [
            [
                {"text": "arb-airdrop-claim.xyz", "callback_data": "merkle:arb-airdrop-claim.xyz"},
                {"text": "portal-moonpay-----cdn.gitbook.io", "callback_data": "merkle:portal-moonpay-----cdn.gitbook.io"},
            ],
            [
                {"text": "sites.google.com", "callback_data": "merkle:sites.google.com"},
                {"text": "Enter Domain", "callback_data": "prompt:merkle"},
            ],
            [
                {"text": "Open Merkle Registry", "url": build_merkle_workbench_url()},
                {"text": "Back to Menu", "callback_data": "menu:home"},
            ],
        ]
    )


def build_inline_keyboard(
    *,
    target_url: Optional[str] = None,
    domain: Optional[str] = None,
    region: Optional[str] = None,
    include_region_switch: bool = True,
) -> Dict[str, Any]:
    rows: List[List[Dict[str, str]]] = []
    top_row: List[Dict[str, str]] = [
        {"text": "Open in Workbench", "url": build_workbench_url(target_url, region=region)}
    ]
    if domain:
        clean_dom = domain.strip().lower()
        if clean_dom:
            merkle_cb = f"merkle:{clean_dom}"
            if len(merkle_cb.encode("utf-8")) <= MAX_CALLBACK_DATA_BYTES:
                top_row.append({"text": "Check Merkle Proof", "callback_data": merkle_cb})
            else:
                top_row.append({"text": "Check Merkle Proof", "url": build_merkle_workbench_url(clean_dom)})
    rows.append(top_row)

    if target_url or domain:
        rows.append(
            [
                {"text": "Re-scan APAC-SG", "callback_data": "rescan:APAC-SG"},
                {"text": "Re-scan EU-DE", "callback_data": "rescan:EU-DE"},
            ]
        )

    explorer_row: List[Dict[str, str]] = [
        {"text": "Live NetUID 682", "callback_data": "telemetry"},
        {"text": "Finney Explorer", "url": FINNEY_EXPLORER_URL},
    ]
    rows.append(explorer_row)

    if include_region_switch:
        rows.append(
            [
                {"text": "Switch Region", "callback_data": "menu:region"},
                {"text": "Back to Menu", "callback_data": "menu:home"},
            ]
        )
    return _sanitize_inline_keyboard(rows)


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
    rows.append(
        [
            {"text": "Live NetUID 682", "callback_data": "telemetry"},
            {"text": "Back to Menu", "callback_data": "menu:home"},
        ]
    )
    return _sanitize_inline_keyboard(rows)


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
    """Parse all Vantage Telegram commands, reply-keyboard labels, hex calldata, and pasted URLs."""
    text = (raw_text or "").strip()
    if not text:
        return {"command": "none", "args": [], "arg": None, "url": None, "region": None}

    cmd_match = _CMD_RE.match(text)
    if cmd_match:
        raw_cmd = cmd_match.group(1).lower()
        rest = (cmd_match.group(2) or "").strip()
        tokens = rest.split() if rest else []
        if raw_cmd in {"start", "help", "menu", "status", "telemetry"}:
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
        if raw_cmd == "checktx":
            return {
                "command": "checktx",
                "raw_command": "checktx",
                "args": tokens,
                "arg": tokens[0] if tokens else (rest or None),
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

    button_cmd = _BUTTON_LABEL_MAP.get(text.lower())
    if button_cmd:
        return {"command": button_cmd, "args": [], "arg": None, "url": None, "region": None}

    first_tok = text.split()[0] if text.split() else ""
    if _PLAIN_HEX_RE.match(first_tok):
        return {
            "command": "checktx",
            "raw_command": "hex",
            "args": [first_tok],
            "arg": first_tok,
            "url": None,
            "region": None,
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
    demo = DEMO_THREATS.get(host.lower())
    if not demo:
        return None
    signals = ", ".join(demo["signals"])
    reply_text = "\n".join(
        [
            "Vantage Guard: HIGH RISK DRAINER (demo page, not a live site)",
            f"Target: {host}",
            f"Region: {region} (Demo Region: {demo['region']})",
            f"Summary: {demo['summary']}",
            f"Signals: {signals}",
            f"Gateway Note: {http_note}",
            "Mode: Built-in demo case. No live site was scanned.",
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


_PHISHING_BRAND_DOMAINS: Dict[str, Tuple[str, ...]] = {
    "metamask": ("metamask.io", "consensys.io", "consensys.net"),
    "moonpay": ("moonpay.com", "moonpay.io"),
    "ledger": ("ledger.com", "ledger.fr"),
    "exodus": ("exodus.com", "exodus.io"),
    "uniswap": ("uniswap.org", "uniswap.io"),
    "opensea": ("opensea.io",),
    "phantom": ("phantom.app", "phantom.com"),
    "jupiter": ("jup.ag", "jupiterapi.com"),
    "trezor": ("trezor.io",),
    "blur": ("blur.io",),
    "arbitrum": ("arbitrum.io", "arbitrum.foundation", "offchainlabs.com"),
    "coinbase": ("coinbase.com", "base.org"),
    "trustwallet": ("trustwallet.com",),
    "raydium": ("raydium.io",),
    "aave": ("aave.com",),
    "lido": ("lido.fi",),
    "pancakeswap": ("pancakeswap.finance",),
    "eigenlayer": ("eigenlayer.xyz", "eigenfoundation.org"),
}
_TYPOSQUAT_BRANDS: Tuple[str, ...] = (
    "metamask",
    "moonpay",
    "ledger",
    "exodus",
    "uniswap",
    "opensea",
    "phantom",
    "jupiter",
    "trezor",
    "arbitrum",
    "coinbase",
    "trustwallet",
    "raydium",
    "pancakeswap",
    "eigenlayer",
)
_FREE_HOST_SUFFIXES: Tuple[str, ...] = (
    "sites.google.com",
    "gitbook.io",
    "webflow.io",
    "wixsite.com",
    "blogspot.com",
    "pages.dev",
    "netlify.app",
    "vercel.app",
)
_VANTAGE_ALLOWLIST_HOSTS = frozenset({"vantage-subnet.vercel.app"})
_CRYPTO_LURE_TERMS: Tuple[str, ...] = (
    "wallet",
    "login",
    "connect",
    "claim",
    "airdrop",
    "staking",
    "stake",
    "yield",
    "seed",
    "phrase",
    "verify",
    "sync",
    "eth",
    "sol",
    "btc",
    "\u8d28\u62bc",
    "\u5e74\u5316\u6536\u76ca",
    "\u6536\u76ca",
    "\u94b1\u5305",
    "\u7a7a\u6295",
    "\u767b\u5f55",
)
_TITLE_RE = re.compile(r"<title[^>]*>([\s\S]*?)</title>", re.IGNORECASE)


def _host_matches_domain(host: str, domain: str) -> bool:
    return host == domain or host.endswith(f".{domain}")


def _damerau_levenshtein(a: str, b: str) -> int:
    m, n = len(a), len(b)
    dp = [[0] * (n + 1) for _ in range(m + 1)]
    for i in range(m + 1):
        dp[i][0] = i
    for j in range(n + 1):
        dp[0][j] = j
    for i in range(1, m + 1):
        for j in range(1, n + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + cost)
    return dp[m][n]


def analyze_phishing_lure_static(url_str: str, html_text: str = "") -> List[str]:
    """Mirror brand-impersonation, free-host crypto lure, multi-hyphen, typosquat, and punycode checks."""
    parts = urlsplit(url_str)
    host = (parts.hostname or "").rstrip(".").lower()
    if not host or host in BLOCKED_HOSTNAMES or host in _VANTAGE_ALLOWLIST_HOSTS:
        return []

    signals: List[str] = []
    if any(lbl.startswith("xn--") for lbl in host.split(".")):
        signals.append("punycode_homograph")
    if "---" in host:
        signals.append("suspicious_multi_hyphen_host")

    decoded_url = unquote(url_str)
    title_match = _TITLE_RE.search(html_text or "")
    title_text = title_match.group(1) if title_match else ""
    combined_lower = f"{host} {decoded_url} {title_text}".lower()

    free_host = next((suffix for suffix in _FREE_HOST_SUFFIXES if _host_matches_domain(host, suffix)), None)
    is_official = any(
        _host_matches_domain(host, dom)
        for domains in _PHISHING_BRAND_DOMAINS.values()
        for dom in domains
    )
    if not is_official:
        for brand, domains in _PHISHING_BRAND_DOMAINS.items():
            if any(_host_matches_domain(host, dom) for dom in domains):
                continue
            if brand in host or ((free_host or title_text) and brand in combined_lower):
                signals.append(f"brand_impersonation:{brand}")

        if free_host:
            has_brand = any(s.startswith("brand_impersonation:") for s in signals)
            has_lure = any(term in combined_lower for term in _CRYPTO_LURE_TERMS)
            if has_brand or has_lure:
                signals.append(f"free_host_crypto_lure:{free_host}")

        labels = [lbl for lbl in host.split(".") if lbl]
        primary_label = labels[-2] if len(labels) >= 2 else (labels[0] if labels else "")
        if not free_host and 4 <= len(primary_label) <= 24:
            for brand in _TYPOSQUAT_BRANDS:
                if primary_label == brand or brand in host:
                    continue
                if 1 <= _damerau_levenshtein(primary_label, brand) <= 2:
                    signals.append(f"typosquat:{brand}")
                    break

    return list(dict.fromkeys(signals))


def _resolve_gateway_url(
    gateway_url: Optional[str],
    client: Optional[httpx.AsyncClient],
    *,
    has_lookup_mock: bool = False,
) -> str:
    if gateway_url is not None:
        return gateway_url.strip().rstrip("/")
    env_gw = (
        os.getenv("VANTAGE_GATEWAY_URL", "").strip()
        or os.getenv("VANTAGE_API_BASE", "").strip()
    ).rstrip("/")
    if env_gw:
        return env_gw
    if client is not None or has_lookup_mock:
        # Preserve offline MockTransport / lookup_fn fallback tests that intentionally omit gateway_url.
        return ""
    return DEFAULT_GATEWAY_URL


async def inspect_url_static(
    url_str: str,
    *,
    client: Optional[httpx.AsyncClient] = None,
    lookup_fn: Optional[Callable[[str], List[str]]] = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> Dict[str, Any]:
    """Bounded read-only static HTML/JS drainer inspection with IP-pinned SSRF protection."""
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

    static_headers = {
        "User-Agent": "VantageTelegramGuard/1.0 (+https://vantage-subnet.vercel.app)",
        "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5",
    }
    status: int
    html_text: str

    if client is None and lookup_fn is None:
        # Production path: reuse subnet.prober.http_prober.safe_fetch for DNS pre-resolution,
        # strict IP pinning (no DNS rebinding TOCTOU), SNI/Host binding, and safe redirects.
        try:
            probe_res = await safe_fetch(
                validation["sanitized_url"],
                headers=static_headers,
                timeout_s=timeout_s,
                max_redirects=MAX_REDIRECT_HOPS,
                follow_redirects=True,
            )
            status = probe_res.status_code
            current_url = probe_res.final_url
            html_text = probe_res.body[:MAX_STATIC_HTML_BYTES].decode("utf-8", errors="replace")
        except SSRFBlockedError as exc:
            msg_lower = str(exc).lower()
            if "dns resolution failed" in msg_lower or "no public ips resolved" in msg_lower:
                return {
                    "verdict": "CAUTION",
                    "signals": ["IDN punycode domain (xn--)"] if validation["has_punycode"] else [],
                    "has_punycode": validation["has_punycode"],
                    "reason": "DNS resolution failed or domain does not exist.",
                    "http_status": None,
                }
            return {
                "verdict": "BLOCKED",
                "signals": [],
                "has_punycode": validation["has_punycode"],
                "reason": f"Resolved IP or target violated anti-SSRF policy ({exc}).",
                "http_status": None,
            }
        except TooManyRedirectsError:
            return {
                "verdict": "CAUTION",
                "signals": ["IDN punycode domain (xn--)"] if validation["has_punycode"] else [],
                "has_punycode": validation["has_punycode"],
                "reason": "Exceeded safe redirect limit.",
                "http_status": None,
            }
        except (httpx.HTTPError, ValueError):
            phish_url_signals = analyze_phishing_lure_static(current_url, "")
            if phish_url_signals:
                return {
                    "verdict": "HIGH RISK PHISHING",
                    "signals": phish_url_signals,
                    "has_punycode": validation["has_punycode"],
                    "reason": f"Phishing / brand-impersonation indicators: {', '.join(phish_url_signals)}.",
                    "http_status": None,
                }
            return {
                "verdict": "CAUTION",
                "signals": ["IDN punycode domain (xn--)"] if validation["has_punycode"] else [],
                "has_punycode": validation["has_punycode"],
                "reason": "Target timed out or refused direct inspection.",
                "http_status": None,
            }
    else:
        resolver = lookup_fn or _default_dns_lookup
        owned = client is None
        http_client = client or httpx.AsyncClient(timeout=timeout_s, follow_redirects=False)
        status = 0
        html_text = ""
        try:
            for hop in range(MAX_REDIRECT_HOPS + 1):
                host = str(validation["host"])
                try:
                    ipaddress.ip_address(host)
                    is_ip = True
                except ValueError:
                    is_ip = False

                if is_ip:
                    if is_restricted_ip(host):
                        return {
                            "verdict": "BLOCKED",
                            "signals": [],
                            "has_punycode": validation["has_punycode"],
                            "reason": "Target IP belongs to a private, loopback, or metadata range (SSRF blocked).",
                            "http_status": None,
                        }
                    pinned_ip = host
                else:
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
                    pinned_ip = resolved_ips[0]

                parsed = urlsplit(validation["sanitized_url"])
                pinned_url = _pin_url(parsed, pinned_ip)
                host_header = f"[{host}]" if ":" in host else host
                if parsed.port is not None and not _is_default_port(parsed.scheme, parsed.port):
                    host_header = f"{host_header}:{parsed.port}"
                req_headers = {**static_headers, "Host": host_header}
                extensions = {"sni_hostname": host} if parsed.scheme == "https" else {}

                try:
                    async with http_client.stream(
                        "GET",
                        pinned_url,
                        headers=req_headers,
                        extensions=extensions,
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
                        break
                except (httpx.HTTPError, ValueError):
                    phish_url_signals = analyze_phishing_lure_static(current_url, "")
                    if phish_url_signals:
                        return {
                            "verdict": "HIGH RISK PHISHING",
                            "signals": phish_url_signals,
                            "has_punycode": validation["has_punycode"],
                            "reason": f"Phishing / brand-impersonation indicators: {', '.join(phish_url_signals)}.",
                            "http_status": None,
                        }
                    return {
                        "verdict": "CAUTION",
                        "signals": ["IDN punycode domain (xn--)"] if validation["has_punycode"] else [],
                        "has_punycode": validation["has_punycode"],
                        "reason": "Target timed out or refused direct inspection.",
                        "http_status": None,
                    }
        finally:
            if owned:
                await http_client.aclose()

    matched = [rule for rule in STATIC_DRAINER_RULES if rule[3].search(html_text)]
    signals = [rule[2] for rule in matched]
    phish_signals = analyze_phishing_lure_static(current_url, html_text)
    for ps in phish_signals:
        if ps not in signals:
            signals.append(ps)
    score = sum(rule[1] for rule in matched)
    if validation["has_punycode"] and "IDN punycode domain (xn--)" not in signals:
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
    if phish_signals:
        return {
            "verdict": "HIGH RISK PHISHING",
            "signals": signals,
            "has_punycode": validation["has_punycode"],
            "reason": f"Phishing / brand-impersonation indicators detected: {', '.join(signals)}.",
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


def _miners_opened_page(data: Dict[str, Any]) -> bool:
    """Whether miners on a proven network opened the page, a home or mobile one among them.

    Cloud servers alone cannot tell a clean site from one that hides from clouds. ``/v1/check`` does
    not report the networks.
    """
    if data.get("execution_mode") not in {"validator_consensus", "onchain_verified"}:
        return False
    regional = (data.get("diff") or {}).get("regional_vantage")
    if isinstance(regional, dict) and regional.get("opened_from_home_network") is False:
        return False
    networks = data.get("consensus_slash24_count")
    return networks is None or int(networks) >= 1


def _format_live_gateway_verdict(
    data: Dict[str, Any],
    *,
    host: str,
    sanitized_url: str,
    has_punycode: bool,
    region: str,
    from_cache_check: bool = False,
) -> Dict[str, Any]:
    delta = float(data.get("cloaking_delta") or 0.0)
    risk_score = float(data.get("risk_score") or 0.0)
    status_class = str(data.get("status_class") or ("cloaked_malicious" if data.get("is_cloaked") else "clean"))
    signals = list(data.get("drainer_signals") or [])
    raw_verdict = str(data.get("verdict") or "")

    is_cloaked = bool(
        data.get("is_cloaked")
        or raw_verdict in {"CLOAKED_DRAINER", "BLOCKED_CLOAKED_DRAINER", "BLOCKED_PUNYCODE_HOMOGRAPH"}
        or data.get("punycode_homograph") is True
    )
    is_phishing = bool(
        not is_cloaked
        and (
            status_class in {"phishing_risk", "brand_impersonation"}
            or raw_verdict in {"BLOCKED_PHISHING_RISK", "PHISHING_RISK"}
            or risk_score >= 0.5
            or (data.get("blocked") is True and status_class != "cloaked_malicious")
        )
    )
    is_threat = is_cloaked or is_phishing
    consensus = _miners_opened_page(data)

    verdict = (
        "HIGH RISK DRAINER"
        if is_cloaked
        else "HIGH RISK PHISHING"
        if is_phishing
        else "CAUTION"
        if status_class in {"waf_challenge", "waf_blocked"}
        else "SAFE"
        if consensus
        else "UNVERIFIED"
    )
    if is_cloaked:
        sig_note = f" Signals: {', '.join(str(s) for s in signals[:4])}." if signals else ""
        if data.get("punycode_homograph") or raw_verdict == "BLOCKED_PUNYCODE_HOMOGRAPH":
            summary = f"IDN punycode homograph or cloaked drainer detected.{sig_note}"
        else:
            summary = f"Geo-cloaking detected (delta {delta * 100:.2f}%, risk {risk_score:.2f}).{sig_note}"
    elif is_phishing:
        sig_note = f" Signals: {', '.join(str(s) for s in signals[:4])}." if signals else ""
        summary = (
            f"Brand-impersonation or phishing lure detected even at {delta * 100:.2f}% geo-cloaking "
            f"(risk {risk_score:.2f}).{sig_note}"
        )
    elif status_class in {"waf_challenge", "waf_blocked"}:
        summary = "Site returned a WAF/challenge page without clean baseline parity."
    elif consensus:
        summary = f"Consistent across US-DC and {region} vantage (delta {delta * 100:.2f}%)."
    else:
        summary = (
            "Nothing suspicious found from cloud servers. No miner on a home or mobile network has "
            "opened this page, so it is not confirmed safe."
        )

    puny_note = " (Warning: IDN punycode xn-- lookalike)" if has_punycode else ""
    lines = [
        f"Vantage Guard: {verdict}",
        f"Target: {host}{puny_note}",
        f"Region: {region} | Risk: {risk_score:.2f} | Delta: {delta * 100:.2f}%",
        f"Summary: {summary}",
    ]
    if signals:
        lines.append(f"Signals: {', '.join(str(s) for s in signals[:6])}")
    tier = data.get("tier_executed") or data.get("execution_mode")
    if tier:
        lines.append(f"Tier: {tier}")
    reg_commit = data.get("registry_commitment")
    if isinstance(reg_commit, dict) and (reg_commit.get("report_id") or reg_commit.get("domain_hash")):
        rid = str(reg_commit.get("report_id") or reg_commit.get("domain_hash"))
        lines.append(f"Registry Commitment: {rid[:18]}...")
    source = "Live Gateway Consensus" if consensus else "Live Gateway"
    lines.append(f"Mode: {source} (Cache Hit)" if from_cache_check else f"Mode: {source}")
    return {
        "ok": True,
        "verdict": verdict,
        "blocked": is_threat,
        "status_class": status_class,
        "risk_score": risk_score,
        "cloaking_delta": delta,
        "mode": "live_gateway_consensus" if consensus else "live_gateway_single_host",
        "host": host,
        "sanitized_url": sanitized_url,
        "region": region,
        "reply_text": "\n".join(lines),
        "reply_markup": build_inline_keyboard(target_url=sanitized_url, domain=host, region=region),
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
    gw = _resolve_gateway_url(gateway_url, client, has_lookup_mock=(lookup_fn is not None))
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
        # Without the gateway there is no cross-region comparison, so a quiet page is unverified.
        offline_verdict = "UNVERIFIED" if static_res["verdict"] == "SAFE" else static_res["verdict"]
        reply_text = "\n".join(
            [
                f"Vantage Guard: {offline_verdict}",
                f"Target: {host}{puny_note}",
                f"Region: {effective_region}",
                f"Summary: {static_res['reason']}",
                "Mode: Static Heuristic Guard (Gateway Offline)",
            ]
        )
        return {
            "ok": True,
            "verdict": offline_verdict,
            "mode": "static_heuristic_guard",
            "host": host,
            "sanitized_url": sanitized_url,
            "reply_text": reply_text,
            "reply_markup": build_inline_keyboard(target_url=sanitized_url, domain=host, region=effective_region),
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
    gw = _resolve_gateway_url(gateway_url, client)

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
        # Offline, "nothing matched" is not a safety verdict: no simulation or cloaking check ran.
        verdict_static = "BLOCKED" if blocked_static else "UNVERIFIED"
        lines = [
            f"Vantage RPC Guard: {verdict_static}{' (JSON-RPC -32000)' if blocked_static else ''}",
            f"Method: {req_body['method']}",
            f"Origin: {origin_host or 'unspecified'} | Region: {effective_region}",
            "Tier: static_rpc_fallback | Simulation: static_only",
        ]
        if reasons_static:
            lines.append(f"Reasons: {'; '.join(reasons_static)}")
        else:
            lines.append("No static red flag, but this transaction was not simulated. Do not treat it as safe.")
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
    gw = _resolve_gateway_url(gateway_url, client)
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
    gw = _resolve_gateway_url(gateway_url, client)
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


def decode_calldata(raw_input: str) -> Dict[str, Any]:
    """Decode EVM calldata / 4-byte selectors for /checktx."""
    cleaned = (raw_input or "").strip().lower()
    if not cleaned:
        return {
            "ok": True,
            "verdict": "USAGE",
            "mode": "command",
            "reply_text": (
                "Usage: /checktx <selector_or_calldata>\n"
                "Supported selectors: 0x30f28b7a (Permit2), 0xfb0f3ee1 (Seaport), "
                "0x095ea7b3 (ERC20 approve), 0xa22cb465 (setApprovalForAll), 0xa9059cbb (ERC20 transfer)."
            ),
            "reply_markup": build_checktx_presets_keyboard(),
        }
    hex_str = cleaned if cleaned.startswith("0x") else f"0x{cleaned}"
    if not re.match(r"^0x[0-9a-f]{8,}$", hex_str):
        return {
            "ok": True,
            "verdict": "INVALID_CALLDATA",
            "mode": "command",
            "reply_text": "Invalid selector or calldata. Provide at least a 4-byte hex selector (e.g. 0x30f28b7a).",
            "reply_markup": build_checktx_presets_keyboard(),
        }
    selector = hex_str[:10]
    spec = CHECKTX_SELECTORS.get(selector)
    args_hex = hex_str[10:]
    lines = [
        f"Vantage Calldata Decoder: {spec[0] if spec else f'Unknown selector ({selector})'}",
        f"Selector: {selector} | Risk: {spec[1] if spec else 'UNKNOWN'}",
    ]
    if spec:
        lines.append(f"Summary: {spec[2]}")
    if len(args_hex) >= 64:
        word0_addr = f"0x{args_hex[24:64]}"
        lines.append(f"Word[0] Address: {word0_addr}")
    if len(args_hex) >= 128:
        word1 = args_hex[64:128]
        if word1 == "f" * 64:
            lines.append("Word[1] Value: UNLIMITED (uint256.max)")
        elif selector == "0xa22cb465":
            lines.append(f"Word[1] Approved: {int(word1, 16) != 0}")
        else:
            lines.append(f"Word[1] Value Hex: 0x{word1.lstrip('0') or '0'}")
    return {
        "ok": True,
        "verdict": spec[1] if spec else "UNKNOWN",
        "selector": selector,
        "mode": "static_calldata_decode",
        "reply_text": "\n".join(lines),
        "reply_markup": build_inline_keyboard(include_region_switch=True),
    }


async def get_live_telemetry(
    *,
    chat_region: str = DEFAULT_REGION,
    gateway_url: Optional[str] = None,
    api_key: Optional[str] = None,
    client: Optional[httpx.AsyncClient] = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> Dict[str, Any]:
    """Query GET /v1/telemetry + GET /health for live NetUID 682 block, epoch, and UID 6/7 weights."""
    gw = _resolve_gateway_url(gateway_url, client)
    owned = client is None
    http_client = client or httpx.AsyncClient(timeout=timeout_s, follow_redirects=False)
    try:
        if gw:
            headers: Dict[str, str] = {}
            if api_key and api_key.strip():
                headers["X-API-Key"] = api_key.strip()
            try:
                tel_res, health_res = await asyncio.gather(
                    http_client.get(f"{gw}/v1/telemetry", headers=headers, timeout=timeout_s),
                    http_client.get(f"{gw}/health", headers=headers, timeout=timeout_s),
                )
                if tel_res.status_code == 200:
                    tel = tel_res.json()
                    health = health_res.json() if health_res.status_code == 200 else {}
                    if (
                        isinstance(tel, dict)
                        and tel.get("gateway_reachable") is not False
                        and tel.get("execution_mode") != "offline_replay"
                    ):
                        miners = tel.get("miners") if isinstance(tel.get("miners"), list) else []
                        uid_lines: List[str] = []
                        for m in miners:
                            if not isinstance(m, dict):
                                continue
                            uid = m.get("uid")
                            weight = float(m.get("yuma_weight") or m.get("yumaWeight") or 0.0)
                            if uid in {6, 7} or weight > 0.0:
                                reg = m.get("region") or "unknown"
                                lat = m.get("latency_ms") if m.get("latency_ms") is not None else m.get("latencyMs")
                                lat_str = f", latency={round(float(lat))}ms" if lat is not None else ""
                                uid_lines.append(f"UID {uid} ({reg}): weight={weight:.4f}{lat_str}")
                                if len(uid_lines) >= 6:
                                    break
                        block = tel.get("block_number") or tel.get("finney_block") or FINNEY_REFERENCE_BLOCK
                        epoch = tel.get("epoch") if tel.get("epoch") is not None else "--"
                        netuid = (health.get("netuid") if isinstance(health, dict) else None) or tel.get("netuid") or FINNEY_NETUID
                        engine = (health.get("engine") if isinstance(health, dict) else None) or tel.get("engine") or "vantage-rs"
                        lines = [
                            f"Vantage Live Telemetry: NetUID {netuid}",
                            f"Block: #{block} | Epoch: {epoch} | Engine: {engine}",
                            f"Active Miners: {len(miners)} | Mode: {tel.get('execution_mode') or 'live'}",
                        ]
                        if uid_lines:
                            lines.append("Active UID Weights:\n" + "\n".join(uid_lines))
                        lines.append(f"Chat Region: {chat_region}")
                        return {
                            "ok": True,
                            "verdict": "ONLINE",
                            "mode": "live_telemetry",
                            "reply_text": "\n".join(lines),
                            "reply_markup": build_inline_keyboard(include_region_switch=True),
                        }
            except (httpx.HTTPError, ValueError):
                pass

        return {
            "ok": True,
            "verdict": "OFFLINE",
            "mode": "telemetry_offline",
            "reply_text": "\n".join(
                [
                    f"Vantage Telemetry Snapshot: NetUID {FINNEY_NETUID}",
                    f"Reference Block: #{FINNEY_REFERENCE_BLOCK} | Chain {EVM_CHAIN_ID}: {REGISTRY_CONTRACT_ADDRESS}",
                    "Gateway unreachable; verify VANTAGE_GATEWAY_URL for live UID 6/7 weights.",
                ]
            ),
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
                timeout=TELEGRAM_API_TIMEOUT_S,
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
            timeout=TELEGRAM_API_TIMEOUT_S,
        )
        if tg_res.status_code == 200:
            return True
        if tg_res.status_code == 400 and "reply_to_message_id" in body:
            desc = ""
            try:
                err_payload = tg_res.json()
                if isinstance(err_payload, dict):
                    desc = str(err_payload.get("description") or "")
            except ValueError:
                desc = tg_res.text or ""
            if re.search(r"reply|message to be replied", desc, re.IGNORECASE):
                retry_body = {k: v for k, v in body.items() if k != "reply_to_message_id"}
                retry_res = await http_client.post(
                    f"https://api.telegram.org/bot{token}/sendMessage",
                    json=retry_body,
                    timeout=TELEGRAM_API_TIMEOUT_S,
                )
                return retry_res.status_code == 200
        return False
    except httpx.HTTPError:
        return False


async def _register_bot_commands(http_client: httpx.AsyncClient, token: str) -> None:
    try:
        await http_client.post(
            f"https://api.telegram.org/bot{token}/setMyCommands",
            json={"commands": TELEGRAM_BOT_COMMANDS},
            timeout=4.0,
        )
    except httpx.HTTPError:
        pass


async def process_update(
    update: Dict[str, Any],
    *,
    bot_token: Optional[str] = None,
    gateway_url: Optional[str] = None,
    api_key: Optional[str] = None,
    client: Optional[httpx.AsyncClient] = None,
    lookup_fn: Optional[Callable[[str], List[str]]] = None,
    send_reply_keyboard: bool = False,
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

        if cb_data == "menu:home":
            verdict = "MENU"
            mode = "callback_menu"
            reply_text = (
                f"Vantage Guard ({TELEGRAM_BOT_HANDLE})\n"
                f"Active target region: {current_region}\n"
                "Choose an action below, or paste any URL / 0x calldata directly:"
            )
            reply_markup = build_menu_keyboard(current_region)
            toast = "Vantage Guard Menu"
        elif cb_data == "menu:scan":
            verdict = "MENU_SCAN"
            mode = "callback_menu_scan"
            reply_text = (
                f"Quick URL Scan (Region: {current_region})\n"
                "Tap a preset target below for 1-tap testing or choose Paste Custom URL:"
            )
            reply_markup = build_scan_presets_keyboard()
            toast = "Select URL target"
        elif cb_data == "menu:checktx":
            verdict = "MENU_CHECKTX"
            mode = "callback_menu_checktx"
            reply_text = (
                "Decode & Inspect EVM Calldata\n"
                "Tap a sample selector below or choose Paste Hex Calldata:"
            )
            reply_markup = build_checktx_presets_keyboard()
            toast = "Select tx calldata"
        elif cb_data == "menu:merkle":
            verdict = "MENU_MERKLE"
            mode = "callback_menu_merkle"
            reply_text = (
                f"Verify Merkle Proof (Chain {EVM_CHAIN_ID} / Gateway Epoch)\n"
                "Tap a domain below or choose Enter Domain:"
            )
            reply_markup = build_merkle_presets_keyboard()
            toast = "Select Merkle domain"
        elif cb_data.startswith("scan_preset:"):
            preset_key = cb_data.split(":", 1)[1].strip().lower()
            preset = SCAN_PRESETS.get(preset_key)
            if not preset:
                verdict = "USAGE"
                mode = "callback_scan_preset_unknown"
                reply_text = "Unknown scan preset. Choose a target from the menu."
                reply_markup = build_scan_presets_keyboard()
                toast = "Unknown preset"
            else:
                label, target_url = preset
                res = await check_url_verdict(
                    target_url,
                    region=current_region,
                    gateway_url=gateway_url,
                    api_key=api_key,
                    client=client,
                    lookup_fn=lookup_fn,
                )
                _remember_chat_url(chat_id, res.get("sanitized_url") or target_url)
                verdict = str(res["verdict"])
                mode = str(res["mode"])
                reply_text = str(res["reply_text"])
                reply_markup = res.get("reply_markup")
                toast = f"{label}: {verdict}"
        elif cb_data.startswith("checktx:"):
            raw_hex = cb_data.split(":", 1)[1].strip()
            res = decode_calldata(raw_hex)
            verdict = str(res["verdict"])
            mode = str(res["mode"])
            reply_text = str(res["reply_text"])
            reply_markup = res.get("reply_markup")
            toast = f"Decoded: {verdict}"
        elif cb_data == "prompt:scan":
            verdict = "PROMPT_SCAN"
            mode = "callback_prompt_scan"
            reply_text = FORCE_REPLY_SCAN_PROMPT
            reply_markup = {
                "force_reply": True,
                "selective": True,
                "input_field_placeholder": "https://... or domain.com",
            }
            toast = "Paste URL in reply"
        elif cb_data == "prompt:checktx":
            verdict = "PROMPT_CHECKTX"
            mode = "callback_prompt_checktx"
            reply_text = FORCE_REPLY_CHECKTX_PROMPT
            reply_markup = {
                "force_reply": True,
                "selective": True,
                "input_field_placeholder": "0x30f28b7a...",
            }
            toast = "Paste 0x calldata"
        elif cb_data == "prompt:merkle":
            verdict = "PROMPT_MERKLE"
            mode = "callback_prompt_merkle"
            reply_text = FORCE_REPLY_MERKLE_PROMPT
            reply_markup = {
                "force_reply": True,
                "selective": True,
                "input_field_placeholder": "arb-airdrop-claim.xyz",
            }
            toast = "Enter domain in reply"
        elif cb_data.startswith("merkle:"):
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
        elif cb_data in {"region_menu", "menu:region"}:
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
        elif cb_data == "telemetry":
            res = await get_live_telemetry(
                chat_region=current_region,
                gateway_url=gateway_url,
                api_key=api_key,
                client=client,
            )
            verdict = str(res["verdict"])
            mode = str(res["mode"])
            reply_text = str(res["reply_text"])
            reply_markup = res.get("reply_markup")
            toast = f"Telemetry: {verdict}"
        elif cb_data.startswith("rescan:"):
            target_region = normalize_region(cb_data.split(":", 1)[1].strip()) or current_region
            msg_text = str(cb_msg.get("text") or "")
            target_match = re.search(r"^Target:\s*([^\s(]+)", msg_text, re.MULTILINE)
            cached_url = _CHAT_LAST_URLS.get(str(chat_id)) if chat_id is not None else None
            target_url = cached_url or (f"https://{target_match.group(1)}/" if target_match else None)
            if not target_url:
                verdict = "USAGE"
                mode = "callback_rescan_missing"
                reply_text = "Tap Scan URL or send a link first before re-scanning."
                reply_markup = build_scan_presets_keyboard()
                toast = "No target URL"
            else:
                res = await check_url_verdict(
                    target_url,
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
                toast = f"Re-scan {target_region}: {verdict}"
        else:
            verdict = "IGNORED"
            mode = "noop"
            toast = "Unknown action"

        telegram_sent = False
        token = normalize_bot_token(bot_token)
        if token and (cb_id or (chat_id is not None and reply_text)):
            owned = client is None
            http_client = client or httpx.AsyncClient(timeout=TELEGRAM_API_TIMEOUT_S, follow_redirects=False)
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

    raw_text = str(msg.get("text") or msg.get("caption") or "").strip()
    parsed = parse_telegram_command(raw_text)
    reply_parent = msg.get("reply_to_message") if isinstance(msg.get("reply_to_message"), dict) else None
    reply_parent_text = str(reply_parent.get("text") or "").lower() if reply_parent else ""
    if parsed["command"] == "none" and raw_text and reply_parent_text:
        if "paste a suspicious url" in reply_parent_text or "scan across us-dc" in reply_parent_text:
            first_tok = raw_text.split()[0]
            explicit_region = normalize_region(raw_text.split()[1]) if len(raw_text.split()) >= 2 else None
            parsed = {
                "command": "check",
                "raw_command": "reply_scan",
                "args": raw_text.split(),
                "arg": first_tok,
                "url": first_tok,
                "region": explicit_region,
            }
        elif "paste 0x hex calldata" in reply_parent_text or "4-byte selector" in reply_parent_text:
            first_tok = raw_text.split()[0]
            parsed = {
                "command": "checktx",
                "raw_command": "reply_checktx",
                "args": [first_tok],
                "arg": first_tok,
                "url": None,
                "region": None,
            }
        elif "enter a domain" in reply_parent_text or "merkle registry" in reply_parent_text:
            first_tok = raw_text.split()[0]
            parsed = {
                "command": "merkle",
                "raw_command": "reply_merkle",
                "args": [first_tok],
                "arg": first_tok,
                "url": None,
                "region": None,
            }

    cmd = parsed["command"]
    chat_obj = msg.get("chat")
    chat_id = chat_obj.get("id") if isinstance(chat_obj, dict) else None
    msg_id = msg.get("message_id") if isinstance(msg.get("message_id"), int) else None
    current_region = get_chat_region(chat_id)

    reply_markup: Optional[Dict[str, Any]] = None
    if cmd in {"start", "help", "menu"}:
        verdict = "INFO"
        mode = "command"
        reply_text = TELEGRAM_HELP_TEXT
        reply_markup = build_menu_keyboard(current_region)
    elif cmd == "menu_scan":
        verdict = "MENU_SCAN"
        mode = "button_menu"
        reply_text = (
            f"Quick URL Scan (Region: {current_region})\n"
            "Tap a preset target below for 1-tap testing or choose Paste Custom URL:"
        )
        reply_markup = build_scan_presets_keyboard()
    elif cmd == "menu_checktx":
        verdict = "MENU_CHECKTX"
        mode = "button_menu"
        reply_text = (
            "Decode & Inspect EVM Calldata\n"
            "Tap a sample selector below or choose Paste Hex Calldata:"
        )
        reply_markup = build_checktx_presets_keyboard()
    elif cmd == "menu_merkle":
        verdict = "MENU_MERKLE"
        mode = "button_menu"
        reply_text = (
            f"Verify Merkle Proof (Chain {EVM_CHAIN_ID} / Gateway Epoch)\n"
            "Tap a domain below or choose Enter Domain:"
        )
        reply_markup = build_merkle_presets_keyboard()
    elif cmd == "menu_region":
        verdict = "REGION_MENU"
        mode = "button_menu"
        reply_text = (
            f"Select your target Vantage probe region (current: {current_region}):\n"
            f"Supported: {', '.join(CANONICAL_REGIONS)}"
        )
        reply_markup = build_region_picker_keyboard(current_region)
    elif cmd == "check":
        raw_url = parsed.get("url")
        if not raw_url:
            verdict = "USAGE"
            mode = "command"
            reply_text = "Usage: /check <url> [REGION] or /scan <url> [REGION], or tap a preset below."
            reply_markup = build_scan_presets_keyboard()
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
            _remember_chat_url(chat_id, res.get("sanitized_url"))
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
    elif cmd == "checktx":
        res = decode_calldata(str(parsed.get("arg") or ""))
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
    elif cmd == "telemetry":
        res = await get_live_telemetry(
            chat_region=current_region,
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
    token = normalize_bot_token(bot_token)
    if token and chat_id is not None and reply_text:
        owned = client is None
        http_client = client or httpx.AsyncClient(timeout=TELEGRAM_API_TIMEOUT_S, follow_redirects=False)
        try:
            telegram_sent = await _send_telegram_reply(
                http_client,
                token,
                chat_id=chat_id,
                reply_text=reply_text,
                reply_to_message_id=msg_id,
                reply_markup=reply_markup,
            )
            if send_reply_keyboard and cmd == "start":
                await _send_telegram_reply(
                    http_client,
                    token,
                    chat_id=chat_id,
                    reply_text="Zero-typing shortcut bar enabled below.",
                    reply_markup=build_persistent_reply_keyboard(),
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
    bot_token = normalize_bot_token(os.getenv("TELEGRAM_BOT_TOKEN", ""))
    if not bot_token:
        raise RuntimeError("TELEGRAM_BOT_TOKEN environment variable is required")
    gateway_url = (
        os.getenv("VANTAGE_GATEWAY_URL", "").strip()
        or os.getenv("VANTAGE_API_BASE", "").strip()
        or DEFAULT_GATEWAY_URL
    )
    api_key = os.getenv("VANTAGE_API_KEY", "").strip() or None

    offset = 0
    async with httpx.AsyncClient(timeout=35.0, follow_redirects=False) as client:
        await _register_bot_commands(client, bot_token)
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
                            send_reply_keyboard=True,
                        )
            except (httpx.HTTPError, ValueError):
                await asyncio.sleep(2.0)


if __name__ == "__main__":
    asyncio.run(run_polling())
