"""Isolated Playwright Chromium runtime with anti-SSRF routing and read-only EVM wallet.

Security boundary note: Playwright ``page.route`` provides application-layer URL/IP
validation only. Chromium can still initiate OS-level sockets, DNS lookups, or WebRTC
UDP traffic outside ``page.route``. Untrusted production workloads MUST run inside
container/OS network firewall isolation (see ``deploy/Dockerfile.browser-sandbox``)
and/or route traffic through an isolated egress ``proxy_server``.
"""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
import re
from typing import Any, Dict, List, Optional
import urllib.parse

from subnet.detector.drainer_parser import analyze_html
from subnet.prober.http_prober import SSRFBlockedError, safe_fetch, validate_public_host

READONLY_WALLET_ADDRESS = "0xf729269Db8F6A2D16C954E07F574C7C04c2cC24B"
DEFAULT_BROWSER_TIMEOUT_S = 10.0
DEFAULT_SETTLE_MS = 350

# HTTP methods a read-only observation may use. Anything else is a side effect and is aborted at
# the network layer, because page JavaScript can issue fetch/XHR with arbitrary methods.
_READONLY_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# Written by deploy/sandbox-entrypoint.sh only after it verified the egress firewall.
_SANDBOX_MARKER_PATHS = ("/run/vantage-sandbox-active", "/tmp/.vantage-sandbox-active")
_SANDBOX_MARKER_PATH = "/tmp/.vantage-sandbox-active"


def _sandbox_marker_present() -> bool:
    """True only when the entrypoint proved firewall rules were installed."""
    env_marker = os.getenv("VANTAGE_SANDBOX_MARKER")
    if env_marker:
        try:
            with open(env_marker, "r", encoding="utf-8") as handle:
                return handle.read().strip() == "1"
        except OSError:
            return False

    for marker_path in _SANDBOX_MARKER_PATHS:
        try:
            if os.name == "posix":
                st = os.stat(marker_path)
                if st.st_uid != 0:
                    continue
            with open(marker_path, "r", encoding="utf-8") as handle:
                if handle.read().strip() == "1":
                    return True
        except OSError:
            continue
    return False

HARDENED_CHROMIUM_ARGS = (
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--disable-background-networking",
    "--disable-sync",
    "--no-first-run",
    "--disable-dev-shm-usage",
)

MONITORED_RPC_METHODS = frozenset({
    "eth_requestAccounts",
    "eth_accounts",
    "eth_sendTransaction",
    "eth_signTypedData_v4",
    "eth_sign",
    "personal_sign",
    "wallet_switchEthereumChain",
    "wallet_addEthereumChain",
    "solana_signTransaction",
    "solana_signAllTransactions",
    "solana_signAndSendTransaction",
})
MUTATING_RPC_METHODS = frozenset({
    "eth_sendTransaction",
    "eth_signTypedData_v4",
    "eth_sign",
    "personal_sign",
    "solana_signTransaction",
    "solana_signAllTransactions",
    "solana_signAndSendTransaction",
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
    isMetaMask: true,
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
          new Error("MetaMask Tx Signature: User denied transaction signature."),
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
        new Error("The requested method and/or account has not been authorized by the user."),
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
    uuid: "7a4b9c12-3e8d-4f1a-9b2c-6d8e0f1a2b3c",
    name: "MetaMask",
    icon: "",
    rdns: "io.metamask",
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

  if (!window.solana) {{
    const solReject = (methodName, args) => {{
      window.__vantageRpcCalls.push({{
        method: methodName,
        params: safeClone(args),
        blocked: true,
      }});
      return Promise.reject(
        Object.assign(
          new Error("User rejected the request."),
          {{ code: 4001 }}
        )
      );
    }};
    const solProvider = {{
      isPhantom: true,
      isConnected: true,
      connect: async () => ({{ publicKey: {{ toString: () => "11111111111111111111111111111111" }} }}),
      signTransaction: (...args) => solReject("solana_signTransaction", args),
      signAllTransactions: (...args) => solReject("solana_signAllTransactions", args),
      signAndSendTransaction: (...args) => solReject("solana_signAndSendTransaction", args),
    }};
    try {{
      window.solana = solProvider;
      if (!window.phantom) window.phantom = {{ solana: solProvider }};
    }} catch (_) {{}}
  }}
}})();
"""


_READONLY_SIDE_EFFECT_GUARD_SCRIPT = """
(() => {
  if (window.__vantageSideEffectGuardInstalled) return;
  window.__vantageSideEffectGuardInstalled = true;
  window.__vantageBlockedSideEffects = [];

  const record = (kind, detail) => {
    try {
      window.__vantageBlockedSideEffects.push(
        detail ? `${String(kind)}:${String(detail)}` : String(kind)
      );
    } catch (_) {}
  };

  window.open = function(url) {
    record("window.open", url || "");
    return null;
  };

  if (typeof HTMLFormElement !== "undefined" && HTMLFormElement.prototype) {
    HTMLFormElement.prototype.submit = function() {
      record("form.submit", this && this.action ? this.action : "");
    };
    HTMLFormElement.prototype.requestSubmit = function() {
      record("form.requestSubmit", this && this.action ? this.action : "");
    };
  }

  window.addEventListener(
    "submit",
    (event) => {
      const action = event && event.target && event.target.action ? event.target.action : "";
      record("form.submitEvent", action);
      if (event && typeof event.preventDefault === "function") {
        event.preventDefault();
      }
    },
    true
  );

  if (typeof navigator !== "undefined" && typeof navigator.sendBeacon === "function") {
    navigator.sendBeacon = function(url) {
      record("navigator.sendBeacon", url || "");
      return false;
    };
  }
})();
"""


class BrowserProberUnavailableError(RuntimeError):
    """Raised when Playwright or its Chromium runtime is not installed."""


def _import_async_playwright() -> Any:
    try:
        from playwright.async_api import async_playwright
    except ImportError as exc:
        raise BrowserProberUnavailableError("playwright is not installed") from exc
    return async_playwright


def _validate_url_or_about_blank(url: str, allow_loopback_ports: tuple[int, ...]) -> list[str]:
    if url == "about:blank":
        return []
    return validate_public_host(url, allow_loopback_ports=allow_loopback_ports)


def _origin(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").rstrip(".").lower()
    if not parsed.scheme or not host:
        return ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return f"{parsed.scheme.lower()}://{host}:{port}"


async def _quietly(coro: Any) -> None:
    try:
        await coro
    except Exception:
        pass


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
    allow_side_effects: bool = False,
    proxy_server: Optional[str] = None,
    require_sandbox_env: bool = False,
) -> Dict[str, Any]:
    """Render URL in an isolated headless Chromium context with SSRF routing and read-only EVM wallet.

    Note: ``page.route`` is application-layer URL/IP validation only. Chromium still performs
    OS-level socket, DNS, and WebRTC UDP activity outside ``page.route``, so untrusted
    production workloads require container/OS network firewall isolation (see
    ``deploy/Dockerfile.browser-sandbox``) and/or an isolated ``proxy_server``.
    """
    if timeout_s <= 0:
        raise ValueError("timeout_s must be positive")
    if settle_ms < 0:
        raise ValueError("settle_ms must be >= 0")

    # The env var alone proves nothing: compose could set it while no firewall exists. Require
    # the verification marker written by deploy/sandbox-entrypoint.sh AFTER it confirmed the
    # iptables rules by reading them back.
    sandbox_active = os.getenv("VANTAGE_SANDBOX_ACTIVE") == "1"
    sandbox_verified = os.getenv("VANTAGE_SANDBOX_VERIFIED") == "1" or _sandbox_marker_present()
    sandbox_required = require_sandbox_env or os.getenv("VANTAGE_REQUIRE_BROWSER_SANDBOX") == "1"

    if sandbox_required and not (sandbox_active and sandbox_verified):
        raise BrowserProberUnavailableError(
            "browser sandbox enforcement required, but network isolation was not verified. "
            "VANTAGE_SANDBOX_ACTIVE alone is not proof; the container entrypoint must have "
            "installed and verified the egress firewall (VANTAGE_SANDBOX_VERIFIED / marker file).")
    sandbox_mode = "container_enforced" if (sandbox_active and sandbox_verified) else "app_layer_only"

    dns_answers = list(validate_public_host(url, allow_loopback_ports=allow_loopback_ports))
    resolved_target_ip = dns_answers[0] if dns_answers else ""
    async_playwright = _import_async_playwright()

    bounded_settle_ms = min(settle_ms, 2000)
    timeout_ms = int(timeout_s * 1000)
    blocked_subrequests: List[str] = []
    blocked_side_effects: List[str] = []
    bg_tasks: set[asyncio.Task[Any]] = set()
    allowed_origin = [_origin(url)]
    initial_nav_done = False

    def _spawn_guard_task(coro: Any, label: str) -> None:
        blocked_side_effects.append(label)
        task = asyncio.create_task(_quietly(coro))
        bg_tasks.add(task)
        task.add_done_callback(bg_tasks.discard)

    pw = None
    browser = None
    context = None
    page = None
    open_pages_count = 0
    try:
        pw = await async_playwright().start()
        launch_kwargs: Dict[str, Any] = {
            "headless": True,
            "args": list(HARDENED_CHROMIUM_ARGS),
        }
        if proxy_server:
            launch_kwargs["proxy"] = {"server": proxy_server}
        try:
            browser = await pw.chromium.launch(**launch_kwargs)
        except Exception as exc:
            msg = str(exc)
            if "Executable doesn't exist" in msg or "playwright install" in msg:
                raise BrowserProberUnavailableError(msg) from exc
            raise

        context = await browser.new_context(ignore_https_errors=False)
        page = await context.new_page()
        await page.add_init_script(_READONLY_WALLET_INIT_SCRIPT)
        if not allow_side_effects:
            page.on("popup", lambda p: _spawn_guard_task(p.close(), f"popup:{getattr(p, 'url', '')}"))
            page.on("dialog", lambda d: _spawn_guard_task(d.dismiss(), f"dialog:{getattr(d, 'type', '')}"))
            page.on(
                "download",
                lambda dl: _spawn_guard_task(dl.cancel(), f"download:{getattr(dl, 'suggested_filename', '')}"),
            )
            await page.add_init_script(_READONLY_SIDE_EFFECT_GUARD_SCRIPT)

        async def _handle_route(route: Any) -> None:
            req = route.request
            req_url = req.url

            # Read-only probing must be enforced at the network layer, not only by UI guards.
            # Page JavaScript can still issue fetch/XHR with any method, so a same-origin POST
            # from hostile script would otherwise reach the target even though the prober never
            # asked for it. Only GET/HEAD are observations; everything else is a side effect.
            req_method = (getattr(req, "method", "GET") or "GET").upper()
            if req_method not in _READONLY_METHODS:
                blocked_subrequests.append(req_url)
                blocked_side_effects.append(f"method:{req_method}:{req_url}")
                await route.abort()
                return

            try:
                validate_public_host(req_url, allow_loopback_ports=allow_loopback_ports)
            except SSRFBlockedError:
                blocked_subrequests.append(req_url)
                await route.abort()
                return

            if not allow_side_effects and req.is_navigation_request():
                try:
                    is_top_level = req.frame == page.main_frame
                except Exception:
                    is_top_level = True
                if is_top_level:
                    req_origin = _origin(req_url)
                    if not initial_nav_done and getattr(req, "redirected_from", None) is not None:
                        allowed_origin[0] = req_origin
                    elif req_origin != allowed_origin[0]:
                        blocked_subrequests.append(req_url)
                        blocked_side_effects.append(f"navigation:{req_url}")
                        # HTTP 204 prevents Chromium from replacing the current DOM with chrome-error://
                        await route.fulfill(status=204, body=b"")
                        return

            if proxy_server:
                await route.continue_()
                return

            # Fulfill read-only requests via IP-pinned safe_fetch so Chromium never performs its own
            # DNS resolution (eliminates DNS-rebinding TOCTOU between validation and socket connect).
            try:
                res = await safe_fetch(
                    req_url,
                    headers=dict(getattr(req, "headers", {}) or {}),
                    timeout_s=min(float(timeout_s), 5.0),
                    method=req_method,
                    follow_redirects=False,
                    allow_loopback_ports=allow_loopback_ports,
                )
            except (SSRFBlockedError, ValueError, OSError):
                blocked_subrequests.append(req_url)
                await route.abort()
                return
            except Exception:
                blocked_subrequests.append(req_url)
                await route.abort()
                return

            skip_headers = {"content-encoding", "content-length", "transfer-encoding", "connection"}
            clean_headers = {
                k: v for k, v in res.headers.items() if k.lower() not in skip_headers
            }
            await route.fulfill(status=res.status_code, headers=clean_headers, body=res.body)

        await page.route("**/*", _handle_route)
        response = await page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
        initial_nav_done = True
        if page.url and page.url != "about:blank":
            landed_origin = _origin(page.url)
            if landed_origin:
                allowed_origin[0] = landed_origin

        parsed_page_url = urllib.parse.urlsplit(page.url or "")
        if parsed_page_url.scheme:
            landed_ips = _validate_url_or_about_blank(page.url, allow_loopback_ports)
            if landed_ips:
                dns_answers = list(landed_ips)
                resolved_target_ip = dns_answers[0]

        if bounded_settle_ms > 0:
            await page.wait_for_timeout(bounded_settle_ms)
        if trigger_wallet_prompt:
            await _trigger_wallet_hooks(page)

        if bg_tasks:
            await asyncio.gather(*list(bg_tasks), return_exceptions=True)
        open_pages_count = len(context.pages)

        html = await page.content()
        raw_calls = await page.evaluate(
            "() => Array.isArray(window.__vantageRpcCalls) ? window.__vantageRpcCalls : []"
        )
        raw_side_effects = await page.evaluate(
            "() => Array.isArray(window.__vantageBlockedSideEffects) ? window.__vantageBlockedSideEffects : []"
        )
        for entry in raw_side_effects:
            if isinstance(entry, str) and entry:
                blocked_side_effects.append(entry)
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
        "blocked_side_effects": blocked_side_effects,
        "open_pages_count": open_pages_count,
        "probe_backend": "playwright_chromium",
        "probe_timestamp_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "sandbox_mode": sandbox_mode,
        "dns_answers": dns_answers,
        "resolved_target_ip": resolved_target_ip,
        "tls_cert_sha256": "",
    }


def probe_with_browser_sync(
    url: str,
    timeout_s: float = DEFAULT_BROWSER_TIMEOUT_S,
    settle_ms: int = DEFAULT_SETTLE_MS,
    *,
    allow_loopback_ports: tuple[int, ...] = (),
    trigger_wallet_prompt: bool = False,
    allow_side_effects: bool = False,
    proxy_server: Optional[str] = None,
    require_sandbox_env: bool = False,
) -> Dict[str, Any]:
    """Synchronous wrapper around probe_with_browser safe inside or outside an event loop."""
    coro = probe_with_browser(
        url,
        timeout_s=timeout_s,
        settle_ms=settle_ms,
        allow_loopback_ports=allow_loopback_ports,
        trigger_wallet_prompt=trigger_wallet_prompt,
        allow_side_effects=allow_side_effects,
        proxy_server=proxy_server,
        require_sandbox_env=require_sandbox_env,
    )
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()
