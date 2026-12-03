"""Isolated Playwright Chromium runtime with anti-SSRF routing and read-only EVM wallet."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import re
from typing import Any, Dict, List
import urllib.parse

from subnet.detector.drainer_parser import analyze_html
from subnet.prober.http_prober import SSRFBlockedError, validate_public_host

READONLY_WALLET_ADDRESS = "0x000000000000000000000000000000000000dEaD"
DEFAULT_BROWSER_TIMEOUT_S = 10.0
DEFAULT_SETTLE_MS = 350

MONITORED_RPC_METHODS = frozenset({
    "eth_requestAccounts",
    "eth_accounts",
    "eth_sendTransaction",
    "eth_signTypedData_v4",
    "eth_sign",
    "personal_sign",
    "wallet_switchEthereumChain",
    "wallet_addEthereumChain",
})
MUTATING_RPC_METHODS = frozenset({
    "eth_sendTransaction",
    "eth_signTypedData_v4",
    "eth_sign",
    "personal_sign",
})

_HOOK_TEXT_RE = re.compile(r"\b(?:connect|claim|verify|airdrop|mint|wallet|approve)\b", re.IGNORECASE)

_READONLY_WALLET_INIT_SCRIPT = f"""
(() => {{
  if (window.__vantageWalletInstalled) return;
  window.__vantageWalletInstalled = true;
  window.__vantageRpcCalls = [];

  const ADDRESS = {json.dumps(READONLY_WALLET_ADDRESS)};
  const RECORDED = new Set({json.dumps(sorted(MONITORED_RPC_METHODS))});
  const MUTATING = new Set({json.dumps(sorted(MUTATING_RPC_METHODS))});

  const safeClone = (val) => {{
    try {{
      const seen = new WeakSet();
      return JSON.parse(JSON.stringify(val, (_, v) => {{
        if (typeof v === "bigint") return v.toString();
        if (v && typeof v === "object") {{
          if (seen.has(v)) return "[Circular]";
          seen.add(v);
        }}
        return v;
      }}));
    }} catch (_) {{
      return String(val);
    }}
  }};

  const listeners = new Map();
  const provider = {{
    isVantageReadOnly: true,
    isMetaMask: false,
    chainId: "0x1",
    selectedAddress: ADDRESS,
    isConnected: () => true,
    on: (event, fn) => {{
      if (typeof fn !== "function") return provider;
      if (!listeners.has(event)) listeners.set(event, new Set());
      listeners.get(event).add(fn);
      return provider;
    }},
    removeListener: (event, fn) => {{
      if (listeners.has(event)) listeners.get(event).delete(fn);
      return provider;
    }},
    request: async (payload) => {{
      const method = payload && payload.method ? String(payload.method) : "";
      const params = payload && payload.params !== undefined ? payload.params : [];
      const isMutating = MUTATING.has(method) || method.startsWith("eth_signTypedData");

      if (RECORDED.has(method) || isMutating) {{
        window.__vantageRpcCalls.push({{
          method,
          params: safeClone(params),
          blocked: isMutating,
        }});
      }}

      if (isMutating) {{
        throw Object.assign(
          new Error("Vantage Read-Only Guard: mutating RPC method " + method + " is disabled"),
          {{ code: 4001 }}
        );
      }}
      if (method === "eth_requestAccounts" || method === "eth_accounts") {{
        return [ADDRESS];
      }}
      if (method === "eth_chainId") return "0x1";
      if (method === "net_version") return "1";
      if (method === "wallet_switchEthereumChain" || method === "wallet_addEthereumChain") {{
        return null;
      }}
      throw Object.assign(
        new Error("Vantage Read-Only Guard: unsupported RPC method " + method),
        {{ code: 4200 }}
      );
    }},
  }};

  try {{
    Object.defineProperty(window, "ethereum", {{
      value: provider,
      writable: false,
      configurable: true,
    }});
  }} catch (_) {{
    window.ethereum = provider;
  }}

  const info = Object.freeze({{
    uuid: "00000000-0000-4000-8000-00000000dead",
    name: "Vantage Read-Only Guard",
    icon: "",
    rdns: "network.vantage.guard",
  }});

  const announce = () => {{
    window.dispatchEvent(
      new CustomEvent("eip6963:announceProvider", {{
        detail: Object.freeze({{ info, provider }}),
      }})
    );
  }};

  window.addEventListener("eip6963:requestProvider", announce);
  window.addEventListener("DOMContentLoaded", announce, {{ once: true }});
  announce();
}})();
"""


class BrowserProberUnavailableError(RuntimeError):
    """Raised when Playwright or its Chromium runtime is not installed."""


def _import_async_playwright() -> Any:
    try:
        from playwright.async_api import async_playwright
    except ImportError as exc:
        raise BrowserProberUnavailableError("playwright is not installed") from exc
    return async_playwright


def _validate_url_or_about_blank(url: str, allow_loopback_ports: tuple[int, ...]) -> None:
    if url == "about:blank":
        return
    validate_public_host(url, allow_loopback_ports=allow_loopback_ports)


async def _trigger_wallet_hooks(page: Any) -> None:
    locator = page.locator("button, a, [role='button'], input[type='button'], input[type='submit']")
    count = min(await locator.count(), 12)
    clicked = 0
    for idx in range(count):
        if clicked >= 3:
            break
        el = locator.nth(idx)
        try:
            if not await el.is_visible():
                continue
            label = (await el.inner_text(timeout=500)) or (await el.get_attribute("value")) or ""
            if _HOOK_TEXT_RE.search(label):
                await el.click(timeout=1000)
                clicked += 1
        except Exception:
            continue
    if clicked:
        await page.wait_for_timeout(200)


def _extract_signals_with_rpc(html: str, rpc_calls: List[Dict[str, Any]]) -> tuple[str, str, List[str]]:
    base_analysis = analyze_html(html)
    mutating_calls = [
        call
        for call in rpc_calls
        if isinstance(call, dict)
        and (
            str(call.get("method", "")) in MUTATING_RPC_METHODS
            or str(call.get("method", "")).startswith("eth_signTypedData")
            or bool(call.get("blocked"))
        )
    ]
    if not mutating_calls:
        return base_analysis.dom_hash, base_analysis.title, list(base_analysis.signals)

    serialized = json.dumps(mutating_calls, ensure_ascii=True).replace("</", "<\\/")
    synthetic_html = f'{html}\n<script data-vantage-rpc="1">{serialized}</script>'
    augmented = analyze_html(synthetic_html)
    signals = list(augmented.signals)

    # Ensure mutating RPC methods without dedicated regexes in drainer_parser still surface as signals.
    for call in mutating_calls:
        method = str(call.get("method", "")).strip()
        if method and method not in signals:
            tag = f"rpc:{method}"
            if tag not in signals:
                signals.append(tag)

    return base_analysis.dom_hash, base_analysis.title, signals


async def probe_with_browser(
    url: str,
    timeout_s: float = DEFAULT_BROWSER_TIMEOUT_S,
    settle_ms: int = DEFAULT_SETTLE_MS,
    *,
    allow_loopback_ports: tuple[int, ...] = (),
    trigger_wallet_prompt: bool = False,
) -> Dict[str, Any]:
    """Render URL in an isolated headless Chromium context with SSRF routing and read-only EVM wallet."""
    if timeout_s <= 0:
        raise ValueError("timeout_s must be positive")
    if settle_ms < 0:
        raise ValueError("settle_ms must be >= 0")

    validate_public_host(url, allow_loopback_ports=allow_loopback_ports)
    async_playwright = _import_async_playwright()

    bounded_settle_ms = min(settle_ms, 2000)
    timeout_ms = int(timeout_s * 1000)
    blocked_subrequests: List[str] = []

    pw = None
    browser = None
    context = None
    page = None
    try:
        pw = await async_playwright().start()
        try:
            browser = await pw.chromium.launch(headless=True)
        except Exception as exc:
            msg = str(exc)
            if "Executable doesn't exist" in msg or "playwright install" in msg:
                raise BrowserProberUnavailableError(msg) from exc
            raise

        context = await browser.new_context(ignore_https_errors=False)
        page = await context.new_page()
        await page.add_init_script(_READONLY_WALLET_INIT_SCRIPT)

        async def _handle_route(route: Any) -> None:
            req_url = route.request.url
            try:
                validate_public_host(req_url, allow_loopback_ports=allow_loopback_ports)
            except SSRFBlockedError:
                blocked_subrequests.append(req_url)
                await route.abort()
                return
            await route.continue_()

        await page.route("**/*", _handle_route)
        response = await page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)

        parsed_page_url = urllib.parse.urlsplit(page.url or "")
        if parsed_page_url.scheme:
            _validate_url_or_about_blank(page.url, allow_loopback_ports)

        if bounded_settle_ms > 0:
            await page.wait_for_timeout(bounded_settle_ms)
        if trigger_wallet_prompt:
            await _trigger_wallet_hooks(page)

        html = await page.content()
        raw_calls = await page.evaluate(
            "() => Array.isArray(window.__vantageRpcCalls) ? window.__vantageRpcCalls : []"
        )
        rpc_calls: List[Dict[str, Any]] = [c for c in raw_calls if isinstance(c, dict)]
        status_code = int(response.status) if response is not None else 0
    finally:
        for obj, method in ((page, "close"), (context, "close"), (browser, "close"), (pw, "stop")):
            if obj is not None:
                try:
                    await getattr(obj, method)()
                except Exception:
                    pass

    dom_hash, title, drainer_signals = _extract_signals_with_rpc(html, rpc_calls)
    return {
        "status_code": status_code,
        "html": html,
        "dom_hash": dom_hash,
        "title": title,
        "drainer_signals": drainer_signals,
        "rpc_calls": rpc_calls,
        "blocked_subrequests": blocked_subrequests,
        "probe_backend": "playwright_chromium",
    }


def probe_with_browser_sync(
    url: str,
    timeout_s: float = DEFAULT_BROWSER_TIMEOUT_S,
    settle_ms: int = DEFAULT_SETTLE_MS,
    *,
    allow_loopback_ports: tuple[int, ...] = (),
    trigger_wallet_prompt: bool = False,
) -> Dict[str, Any]:
    """Synchronous wrapper around probe_with_browser safe inside or outside an event loop."""
    coro = probe_with_browser(
        url,
        timeout_s=timeout_s,
        settle_ms=settle_ms,
        allow_loopback_ports=allow_loopback_ports,
        trigger_wallet_prompt=trigger_wallet_prompt,
    )
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()
