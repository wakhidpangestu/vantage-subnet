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
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

import httpx

MAX_STATIC_HTML_BYTES = 512 * 1024
DEFAULT_TIMEOUT_S = 4.0
MAX_REDIRECT_HOPS = 2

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

TELEGRAM_HELP_TEXT = (
    "Vantage Guard Bot checks Web3 dApp and airdrop links before you open your wallet.\n"
    "Send /check https://app.uniswap.org or paste any URL directly in chat.\n"
    "Built for Bittensor NetUID 682."
)

_CMD_RE = re.compile(
    r"^/(start|help|check|scan)(?:@[A-Za-z0-9_]+)?(?:\s+([\s\S]+))?$",
    re.IGNORECASE,
)
_PLAIN_URL_RE = re.compile(r"https?://[^\s<>()\"']+", re.IGNORECASE)


def is_restricted_ip(raw_ip: str) -> bool:
    """Return True for loopback, private, link-local, CGNAT, or reserved IP addresses."""
    cleaned = raw_ip.strip().strip("[]").split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved or addr.is_unspecified:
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
        (k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k.lower() not in SENSITIVE_QUERY_KEYS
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
    """Extract (/start | /help | /check <url>) or a plain pasted URL."""
    text = (raw_text or "").strip()
    if not text:
        return "none", None

    cmd_match = _CMD_RE.match(text)
    if cmd_match:
        cmd = cmd_match.group(1).lower()
        rest = (cmd_match.group(2) or "").strip()
        if cmd in {"start", "help"}:
            return cmd, None
        first_tok = rest.split()[0] if rest else ""
        return "check", first_tok or None

    url_match = _PLAIN_URL_RE.search(text)
    if url_match:
        return "check", url_match.group(0)
    return "none", None


def _default_dns_lookup(host: str) -> List[str]:
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return [str(item[4][0]) for item in infos if item and len(item) >= 5]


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


async def check_url_verdict(
    raw_url: str,
    *,
    gateway_url: Optional[str] = None,
    api_key: Optional[str] = None,
    client: Optional[httpx.AsyncClient] = None,
    lookup_fn: Optional[Callable[[str], List[str]]] = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> Dict[str, Any]:
    """Run live /v1/scan when gateway_url is configured & healthy, else fallback to static guard."""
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
            "reply_text": reply_text,
        }

    gw = (gateway_url or "").strip().rstrip("/")
    owned = client is None
    http_client = client or httpx.AsyncClient(timeout=timeout_s, follow_redirects=False)
    try:
        if gw:
            headers = {"Content-Type": "application/json"}
            if api_key and api_key.strip():
                headers["X-API-Key"] = api_key.strip()
            try:
                scan_res = await http_client.post(
                    f"{gw}/v1/scan",
                    headers=headers,
                    json={
                        "url": validated["sanitized_url"],
                        "target_region": "APAC-ID",
                        "live_probe": True,
                    },
                    timeout=timeout_s,
                )
                if scan_res.status_code == 200:
                    data = scan_res.json()
                    if (
                        isinstance(data, dict)
                        and data.get("gateway_reachable") is not False
                        and data.get("execution_mode") != "offline_replay"
                    ):
                        is_cloaked = bool(
                            data.get("is_cloaked") or data.get("verdict") == "CLOAKED_DRAINER"
                        )
                        delta = float(data.get("cloaking_delta") or 0.0)
                        status_class = str(
                            data.get("status_class")
                            or ("cloaked_malicious" if is_cloaked else "clean")
                        )
                        signals = data.get("drainer_signals") or []
                        verdict = (
                            "HIGH RISK DRAINER"
                            if is_cloaked
                            else "CAUTION"
                            if status_class == "waf_challenge"
                            else "SAFE"
                        )
                        if is_cloaked:
                            sig_note = (
                                f" Signals: {', '.join(str(s) for s in signals[:3])}."
                                if signals
                                else ""
                            )
                            summary = f"Geo-cloaking detected (delta {round(delta * 100)}%).{sig_note}"
                        elif status_class == "waf_challenge":
                            summary = "Site returned a WAF/challenge page without clean baseline parity."
                        else:
                            summary = f"Consistent across US-DC and residential vantage (delta {round(delta * 100)}%)."

                        puny_note = (
                            " (Warning: IDN punycode xn-- lookalike)"
                            if validated["has_punycode"]
                            else ""
                        )
                        reply_text = "\n".join(
                            [
                                f"Vantage Guard: {verdict}",
                                f"Target: {validated['host']}{puny_note}",
                                f"Summary: {summary}",
                                "Mode: Live Gateway Consensus",
                            ]
                        )
                        return {
                            "ok": True,
                            "verdict": verdict,
                            "mode": "live_gateway_consensus",
                            "reply_text": reply_text,
                        }
            except (httpx.HTTPError, ValueError):
                pass

        static_res = await inspect_url_static(
            str(validated["sanitized_url"]),
            client=http_client,
            lookup_fn=lookup_fn,
            timeout_s=timeout_s,
        )
        puny_note = " (Warning: IDN punycode xn--)" if validated["has_punycode"] else ""
        reply_text = "\n".join(
            [
                f"Vantage Guard: {static_res['verdict']}",
                f"Target: {validated['host']}{puny_note}",
                f"Summary: {static_res['reason']}",
                "Mode: Static Heuristic Guard (Gateway Offline)",
            ]
        )
        return {
            "ok": True,
            "verdict": static_res["verdict"],
            "mode": "static_heuristic_guard",
            "reply_text": reply_text,
        }
    finally:
        if owned:
            await http_client.aclose()


async def process_update(
    update: Dict[str, Any],
    *,
    bot_token: Optional[str] = None,
    gateway_url: Optional[str] = None,
    api_key: Optional[str] = None,
    client: Optional[httpx.AsyncClient] = None,
    lookup_fn: Optional[Callable[[str], List[str]]] = None,
) -> Dict[str, Any]:
    """Handle one Telegram update dict and post sendMessage if bot_token is configured."""
    msg = update.get("message") or update.get("edited_message")
    if not isinstance(msg, dict):
        return {
            "ok": True,
            "command": "ignored",
            "verdict": "IGNORED",
            "mode": "noop",
            "reply_text": "",
            "telegram_sent": False,
        }

    raw_text = msg.get("text") or msg.get("caption") or ""
    cmd, raw_url = extract_command_and_url(str(raw_text))
    chat_obj = msg.get("chat")
    chat_id = chat_obj.get("id") if isinstance(chat_obj, dict) else None
    msg_id = msg.get("message_id") if isinstance(msg.get("message_id"), int) else None

    if cmd in {"start", "help"}:
        verdict = "INFO"
        mode = "command"
        reply_text = TELEGRAM_HELP_TEXT
    elif cmd == "check":
        if not raw_url:
            verdict = "USAGE"
            mode = "command"
            reply_text = "Usage: /check https://example.com"
        else:
            res = await check_url_verdict(
                raw_url,
                gateway_url=gateway_url,
                api_key=api_key,
                client=client,
                lookup_fn=lookup_fn,
            )
            verdict = str(res["verdict"])
            mode = str(res["mode"])
            reply_text = str(res["reply_text"])
    else:
        return {
            "ok": True,
            "command": "ignored",
            "verdict": "IGNORED",
            "mode": "noop",
            "reply_text": "",
            "telegram_sent": False,
        }

    telegram_sent = False
    token = (bot_token or "").strip()
    if token and chat_id is not None and reply_text:
        owned = client is None
        http_client = client or httpx.AsyncClient(timeout=4.0, follow_redirects=False)
        try:
            tg_res = await http_client.post(
                f"https://api.telegram.org/bot{token}/sendMessage",
                json={
                    "chat_id": chat_id,
                    "text": reply_text,
                    "reply_to_message_id": msg_id,
                    "disable_web_page_preview": True,
                },
                timeout=4.0,
            )
            telegram_sent = tg_res.status_code == 200
        except httpx.HTTPError:
            telegram_sent = False
        finally:
            if owned:
                await http_client.aclose()

    return {
        "ok": True,
        "command": cmd,
        "verdict": verdict,
        "mode": mode,
        "reply_text": reply_text,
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
