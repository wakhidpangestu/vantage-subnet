"""Isolated Playwright Chromium runtime with anti-SSRF routing and read-only EVM wallet.

Security boundary note: Playwright ``page.route`` provides application-layer URL/IP
validation only. Chromium can still initiate OS-level sockets, DNS lookups, or WebRTC
UDP traffic outside ``page.route``. Untrusted production workloads MUST run inside
container/OS network firewall isolation (see ``scripts/deploy/Dockerfile.browser-sandbox``)
and/or route traffic through an isolated egress ``proxy_server``.
"""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import stat
from typing import Any, AsyncIterator, Dict, List, Optional
import urllib.parse
import uuid
import weakref

from subnet.detector.drainer_parser import analyze_html
from subnet.prober.http_prober import (
    DEFAULT_USER_AGENT,
    SSRFBlockedError,
    _check_ip,
    _is_loopback_allowed,
    _parse_http_url_raw,
    safe_fetch,
    validate_public_host,
)

READONLY_WALLET_ADDRESS = "0xf729269Db8F6A2D16C954E07F574C7C04c2cC24B"
DEFAULT_BROWSER_TIMEOUT_S = 10.0
DEFAULT_SETTLE_MS = 350
DEFAULT_BROWSER_MAX_CONCURRENCY = 4
DEFAULT_BROWSER_RECYCLE_AFTER = 32

# HTTP methods a read-only observation may use. Anything else is a side effect and is aborted at
# the network layer, because page JavaScript can issue fetch/XHR with arbitrary methods.
_READONLY_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# Written by scripts/deploy/sandbox-entrypoint.sh only after it verified the egress firewall.
_SANDBOX_MARKER_PATHS = ("/run/vantage-sandbox-active", "/tmp/.vantage-sandbox-active")
_SANDBOX_MARKER_PATH = "/tmp/.vantage-sandbox-active"


def _is_valid_marker_file(marker_path: str) -> bool:
    path = Path(marker_path)
    try:
        if path.is_symlink() or not path.is_file():
            return False
        if os.name == "posix":
            st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode):
                return False
            if st.st_uid != 0 and os.getenv("VANTAGE_SANDBOX_TEST_MODE") != "1":
                return False
        return path.read_text(encoding="utf-8").strip() == "1"
    except OSError:
        return False


def _sandbox_marker_present() -> bool:
    """True only when the entrypoint proved firewall rules were installed."""
    env_marker = os.getenv("VANTAGE_SANDBOX_MARKER")
    if env_marker:
        return _is_valid_marker_file(env_marker)
    return any(_is_valid_marker_file(marker_path) for marker_path in _SANDBOX_MARKER_PATHS)


HARDENED_CHROMIUM_ARGS = (
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--disable-background-networking",
    "--disable-sync",
    "--no-first-run",
    "--disable-dev-shm-usage",
    "--disable-blink-features=AutomationControlled",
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
    "wallet_sendCalls",
    "eth_signTypedData_v4",
    "eth_sign",
    "personal_sign",
    "solana_signTransaction",
    "solana_signAllTransactions",
    "solana_signAndSendTransaction",
})

_HOOK_TEXT_RE = re.compile(r"\b(?:connect|claim|verify|airdrop|mint|wallet|approve)\b", re.IGNORECASE)

_EIP6963_METAMASK_SVG_ICON = (
    "data:image/svg+xml;utf8,"
    "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'>"
    "<rect width='32' height='32' rx='6' fill='%23f6851b'/>"
    "</svg>"
)


def build_readonly_wallet_init_script(
    wallet_address: str,
    rpc_callback_name: str,
    *,
    provider_uuid: Optional[str] = None,
) -> str:
    """Build stealth read-only wallet + navigator.webdriver init script without page-visible globals."""
    eff_uuid = provider_uuid or str(uuid.uuid4())
    return f"""
(() => {{
  const _Promise = Promise;
  const _JSONStringify = JSON.stringify;
  const _JSONParse = JSON.parse;
  const _Set = Set;
  const _Map = Map;
  const _WeakSet = WeakSet;
  const _CustomEvent = CustomEvent;
  const _Error = Error;
  const _ObjectAssign = Object.assign;
  const _ObjectFreeze = Object.freeze;
  const _ObjectDefineProperty = Object.defineProperty;

  const CB_NAME = {json.dumps(rpc_callback_name)};
  const rpcBridge = typeof window[CB_NAME] === "function" ? window[CB_NAME] : null;
  try {{
    delete window[CB_NAME];
  }} catch (_) {{
    try {{
      _ObjectDefineProperty(window, CB_NAME, {{ value: undefined, configurable: true }});
    }} catch (__) {{}}
  }}

  try {{
    if (typeof Navigator !== "undefined" && Navigator.prototype) {{
      _ObjectDefineProperty(Navigator.prototype, "webdriver", {{
        get: () => undefined,
        configurable: true,
      }});
    }}
  }} catch (_) {{}}

  try {{
    const desc = Object.getOwnPropertyDescriptor(window, "ethereum");
    if (desc && desc.writable === false && desc.value && desc.value.isMetaMask) return;
  }} catch (_) {{}}

  const ADDRESS = {json.dumps(wallet_address)};
  const RECORDED = new _Set({json.dumps(sorted(MONITORED_RPC_METHODS))});
  const MUTATING = new _Set({json.dumps(sorted(MUTATING_RPC_METHODS))});

  const safeClone = (val) => {{
    try {{
      const seen = new _WeakSet();
      return _JSONParse(_JSONStringify(val, (_, v) => {{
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

  const recordRpc = async (method, params, blocked) => {{
    if (typeof rpcBridge !== "function") return;
    try {{
      await _Promise.resolve(rpcBridge(_JSONStringify({{
        method,
        params: safeClone(params),
        blocked,
      }})));
    }} catch (_) {{}}
  }};

  const listeners = new _Map();
  const provider = {{
    isMetaMask: true,
    chainId: "0x1",
    selectedAddress: ADDRESS,
    isConnected: () => true,
    on: (event, fn) => {{
      if (typeof fn !== "function") return provider;
      if (!listeners.has(event)) listeners.set(event, new _Set());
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
        await recordRpc(method, params, isMutating);
      }}

      if (isMutating) {{
        throw _ObjectAssign(
          new _Error("MetaMask Tx Signature: User denied transaction signature."),
          {{ code: 4001 }}
        );
      }}
      if (method === "eth_requestAccounts" || method === "eth_accounts") {{
        return [ADDRESS];
      }}
      if (method === "eth_chainId") return "0x1";
      if (method === "net_version") return "1";
      if (method === "eth_getBalance") return "0x1bc16d674ec80000";
      if (method === "eth_blockNumber") return "0x1312d00";
      if (method === "eth_gasPrice") return "0x3b9aca00";
      if (method === "eth_estimateGas") return "0x5208";
      if (method === "eth_call") {{
        const callObj = Array.isArray(params) && params.length > 0 && params[0] ? params[0] : {{}};
        const callData = String(callObj.data || callObj.input || "").toLowerCase();
        if (callData.startsWith("0x70a08231")) {{
          return "0x0000000000000000000000000000000000000000000000000de0b6b3a7640000";
        }}
        return "0x0000000000000000000000000000000000000000000000000000000000000000";
      }}
      if (method === "wallet_switchEthereumChain" || method === "wallet_addEthereumChain") {{
        return null;
      }}
      throw _ObjectAssign(
        new _Error("The requested method and/or account has not been authorized by the user."),
        {{ code: 4200 }}
      );
    }},
  }};

  try {{
    _ObjectDefineProperty(window, "ethereum", {{
      value: provider,
      writable: false,
      configurable: true,
    }});
  }} catch (_) {{
    window.ethereum = provider;
  }}

  const info = _ObjectFreeze({{
    uuid: {json.dumps(eff_uuid)},
    name: "MetaMask",
    icon: {json.dumps(_EIP6963_METAMASK_SVG_ICON)},
    rdns: "io.metamask",
  }});

  const announce = () => {{
    window.dispatchEvent(
      new _CustomEvent("eip6963:announceProvider", {{
        detail: _ObjectFreeze({{ info, provider }}),
      }})
    );
  }};

  window.addEventListener("eip6963:requestProvider", announce);
  window.addEventListener("DOMContentLoaded", announce, {{ once: true }});
  announce();

  if (!window.solana) {{
    const solReject = async (methodName, args) => {{
      await recordRpc(methodName, args, true);
      throw _ObjectAssign(
        new _Error("User rejected the request."),
        {{ code: 4001 }}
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


def build_side_effect_guard_script(guard_callback_name: str) -> str:
    """Build stealth side-effect guard init script forwarding events via Python binding."""
    return f"""
(() => {{
  const _Promise = Promise;
  const _ObjectDefineProperty = Object.defineProperty;
  const CB_NAME = {json.dumps(guard_callback_name)};
  const guardBridge = typeof window[CB_NAME] === "function" ? window[CB_NAME] : null;
  try {{
    delete window[CB_NAME];
  }} catch (_) {{
    try {{
      _ObjectDefineProperty(window, CB_NAME, {{ value: undefined, configurable: true }});
    }} catch (__) {{}}
  }}

  const record = (kind, detail) => {{
    if (typeof guardBridge !== "function") return;
    try {{
      const entry = detail ? `${{String(kind)}}:${{String(detail)}}` : String(kind);
      _Promise.resolve(guardBridge(entry)).catch(() => {{}});
    }} catch (_) {{}}
  }};

  window.open = function(url) {{
    record("window.open", url || "");
    return null;
  }};

  if (typeof HTMLFormElement !== "undefined" && HTMLFormElement.prototype) {{
    HTMLFormElement.prototype.submit = function() {{
      record("form.submit", this && this.action ? this.action : "");
    }};
    HTMLFormElement.prototype.requestSubmit = function() {{
      record("form.requestSubmit", this && this.action ? this.action : "");
    }};
  }}

  window.addEventListener(
    "submit",
    (event) => {{
      const action = event && event.target && event.target.action ? event.target.action : "";
      record("form.submitEvent", action);
      if (event && typeof event.preventDefault === "function") {{
        event.preventDefault();
      }}
    }},
    true
  );

  if (typeof navigator !== "undefined" && typeof navigator.sendBeacon === "function") {{
    navigator.sendBeacon = function(url) {{
      record("navigator.sendBeacon", url || "");
      return false;
    }};
  }}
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


_ORIGINAL_IMPORT_ASYNC_PLAYWRIGHT = _import_async_playwright


def _env_positive_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        val = int(raw.strip())
    except ValueError:
        return default
    return val if val > 0 else default


@dataclass
class _ManagedBrowser:
    browser: Any
    contexts_issued: int = 0
    active_contexts: int = 0
    retired: bool = False


class BrowserPool:
    """Reusable Playwright Chromium context pool with bounded concurrency and recycling.

    Reuses a single Chromium browser process across probes via isolated
    ``browser.new_context(...)`` calls (closed in ``finally``), enforcing a bounded
    ``asyncio.Semaphore(max_concurrency)`` and recycling the Chromium process after
    ``recycle_after`` issued contexts to keep memory bounded.
    """

    def __init__(
        self,
        *,
        max_concurrency: Optional[int] = None,
        recycle_after: Optional[int] = None,
        proxy_server: Optional[str] = None,
        auto_close_when_idle: bool = False,
    ) -> None:
        eff_conc = (
            int(max_concurrency)
            if max_concurrency is not None
            else _env_positive_int("VANTAGE_BROWSER_MAX_CONCURRENCY", DEFAULT_BROWSER_MAX_CONCURRENCY)
        )
        eff_recycle = (
            int(recycle_after)
            if recycle_after is not None
            else _env_positive_int("VANTAGE_BROWSER_RECYCLE_AFTER", DEFAULT_BROWSER_RECYCLE_AFTER)
        )
        if eff_conc <= 0:
            raise ValueError("max_concurrency must be positive")
        if eff_recycle <= 0:
            raise ValueError("recycle_after must be positive")

        self.max_concurrency = eff_conc
        self.recycle_after = eff_recycle
        self.proxy_server = proxy_server
        self.auto_close_when_idle = auto_close_when_idle

        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._sem: Optional[asyncio.Semaphore] = None
        self._lock: Optional[asyncio.Lock] = None
        self._pw: Any = None
        self._current: Optional[_ManagedBrowser] = None
        self._retired: List[_ManagedBrowser] = []
        self._pending_waiters: int = 0
        self._launch_count: int = 0
        self._recycle_count: int = 0
        self._total_contexts_issued: int = 0
        self._active_contexts_total: int = 0

    def _ensure_loop_primitives(self) -> None:
        loop = asyncio.get_running_loop()
        if self._loop is not loop:
            self._loop = loop
            self._sem = asyncio.Semaphore(self.max_concurrency)
            self._lock = asyncio.Lock()

    async def _launch_browser_unlocked(self) -> _ManagedBrowser:
        async_playwright = _import_async_playwright()
        if self._pw is None:
            self._pw = await async_playwright().start()
        launch_kwargs: Dict[str, Any] = {
            "headless": True,
            "args": list(HARDENED_CHROMIUM_ARGS),
        }
        if self.proxy_server:
            launch_kwargs["proxy"] = {"server": self.proxy_server}
        try:
            browser = await self._pw.chromium.launch(**launch_kwargs)
        except Exception as exc:
            msg = str(exc)
            if "Executable doesn't exist" in msg or "playwright install" in msg:
                raise BrowserProberUnavailableError(msg) from exc
            raise
        self._launch_count += 1
        return _ManagedBrowser(browser=browser)

    def _is_browser_alive(self, managed: _ManagedBrowser) -> bool:
        fn = getattr(managed.browser, "is_connected", None)
        if callable(fn):
            try:
                return bool(fn())
            except Exception:
                return False
        return True

    @asynccontextmanager
    async def acquire_context(self) -> AsyncIterator[Any]:
        """Acquire a fresh isolated BrowserContext from the pooled Chromium process."""
        self._ensure_loop_primitives()
        assert self._sem is not None and self._lock is not None

        self._pending_waiters += 1
        try:
            await self._sem.acquire()
        finally:
            self._pending_waiters -= 1
        managed: Optional[_ManagedBrowser] = None
        context: Any = None
        try:
            async with self._lock:
                to_close: List[Any] = []
                need_launch = self._current is None
                if self._current is not None:
                    if (
                        self._current.contexts_issued >= self.recycle_after
                        or not self._is_browser_alive(self._current)
                    ):
                        old = self._current
                        old.retired = True
                        self._current = None
                        self._recycle_count += 1
                        if old.active_contexts == 0:
                            to_close.append(old.browser)
                        else:
                            self._retired.append(old)
                        need_launch = True

                for old_browser in to_close:
                    await _quietly(old_browser.close())

                if need_launch:
                    self._current = await self._launch_browser_unlocked()

                assert self._current is not None
                managed = self._current
                context = await managed.browser.new_context(
                    ignore_https_errors=False,
                    user_agent=DEFAULT_USER_AGENT,
                )
                managed.contexts_issued += 1
                managed.active_contexts += 1
                self._total_contexts_issued += 1
                self._active_contexts_total += 1

            yield context
        finally:
            if context is not None:
                await _quietly(context.close())
            try:
                async with self._lock:
                    if managed is not None:
                        managed.active_contexts = max(0, managed.active_contexts - 1)
                        self._active_contexts_total = max(0, self._active_contexts_total - 1)
                        if managed.retired and managed.active_contexts == 0:
                            if managed in self._retired:
                                self._retired.remove(managed)
                            await _quietly(managed.browser.close())
                    if (
                        self.auto_close_when_idle
                        and self._active_contexts_total == 0
                        and self._pending_waiters == 0
                    ):
                        await self._close_unlocked()
            finally:
                self._sem.release()

    async def _close_unlocked(self) -> None:
        browsers: List[Any] = []
        if self._current is not None:
            browsers.append(self._current.browser)
            self._current = None
        for entry in self._retired:
            browsers.append(entry.browser)
        self._retired.clear()
        for browser in browsers:
            await _quietly(browser.close())
        if self._pw is not None:
            pw = self._pw
            self._pw = None
            await _quietly(pw.stop())

    async def close(self) -> None:
        """Close all pooled Chromium browsers and stop the Playwright driver."""
        if self._lock is None:
            await self._close_unlocked()
            return
        async with self._lock:
            await self._close_unlocked()

    @property
    def stats(self) -> Dict[str, Any]:
        return {
            "max_concurrency": self.max_concurrency,
            "recycle_after": self.recycle_after,
            "launch_count": self._launch_count,
            "recycle_count": self._recycle_count,
            "total_contexts_issued": self._total_contexts_issued,
            "active_contexts": self._active_contexts_total,
            "retired_browsers_pending": len(self._retired),
        }

    async def __aenter__(self) -> "BrowserPool":
        self._ensure_loop_primitives()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()


_LOOP_POOLS: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, BrowserPool]" = (
    weakref.WeakKeyDictionary()
)


def get_default_browser_pool() -> BrowserPool:
    """Return the event-loop-scoped default BrowserPool (auto-closes when idle)."""
    loop = asyncio.get_running_loop()
    pool = _LOOP_POOLS.get(loop)
    if pool is None:
        pool = BrowserPool(auto_close_when_idle=True)
        _LOOP_POOLS[loop] = pool
    return pool


async def close_default_browser_pool() -> None:
    """Close and remove the current event loop's default BrowserPool, if any."""
    loop = asyncio.get_running_loop()
    pool = _LOOP_POOLS.pop(loop, None)
    if pool is not None:
        await pool.close()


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
        await page.wait_for_timeout(600)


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
    wallet_address: Optional[str] = None,
    extra_headers: Optional[Dict[str, str]] = None,
    use_pool: bool = True,
    pool: Optional[BrowserPool] = None,
) -> Dict[str, Any]:
    """Render URL in an isolated headless Chromium context with SSRF routing and read-only EVM wallet.

    Note: ``page.route`` is application-layer URL/IP validation only. Chromium still performs
    OS-level socket, DNS, and WebRTC UDP activity outside ``page.route``, so untrusted
    production workloads require container/OS network firewall isolation (see
    ``scripts/deploy/Dockerfile.browser-sandbox``) and/or an isolated ``proxy_server``.
    """
    if timeout_s <= 0:
        raise ValueError("timeout_s must be positive")
    if settle_ms < 0:
        raise ValueError("settle_ms must be >= 0")

    # The env var alone proves nothing: compose could set it while no firewall exists. Require
    # the verification marker written by scripts/deploy/sandbox-entrypoint.sh AFTER it confirmed the
    # iptables rules by reading them back.
    sandbox_active = os.getenv("VANTAGE_SANDBOX_ACTIVE") == "1"
    sandbox_verified = _sandbox_marker_present()
    sandbox_required = require_sandbox_env or os.getenv("VANTAGE_REQUIRE_BROWSER_SANDBOX") == "1"

    if sandbox_required and not (sandbox_active and sandbox_verified):
        raise BrowserProberUnavailableError(
            "browser sandbox enforcement required, but network isolation was not verified. "
            "VANTAGE_SANDBOX_ACTIVE alone is not proof; the container entrypoint must have "
            "installed and verified the egress firewall (sandbox marker file).")
    sandbox_mode = "container_enforced" if (sandbox_active and sandbox_verified) else "app_layer_only"

    dns_answers = list(validate_public_host(url, allow_loopback_ports=allow_loopback_ports))
    resolved_target_ip = dns_answers[0] if dns_answers else ""

    is_monkeypatched = _import_async_playwright is not _ORIGINAL_IMPORT_ASYNC_PLAYWRIGHT
    should_use_pool = pool is not None or (
        use_pool and proxy_server is None and not is_monkeypatched
    )
    if not should_use_pool:
        async_playwright = _import_async_playwright()
    else:
        async_playwright = None

    bounded_settle_ms = min(settle_ms, 2000)
    timeout_ms = int(timeout_s * 1000)
    blocked_subrequests: List[str] = []
    blocked_side_effects: List[str] = []
    captured_rpc_calls: List[Dict[str, Any]] = []
    bg_tasks: set[asyncio.Task[Any]] = set()
    allowed_origin = [_origin(url)]
    initial_nav_done = False

    session_wallet = (
        wallet_address.strip()
        if isinstance(wallet_address, str) and wallet_address.strip()
        else f"0x{secrets.token_hex(20)}"
    )
    session_uuid = str(uuid.uuid4())
    rpc_cb_name = f"__v_cb_{secrets.token_hex(8)}"
    guard_cb_name = f"__v_cb_{secrets.token_hex(8)}"

    def _record_rpc_call(entry: Any) -> None:
        if isinstance(entry, str):
            try:
                entry = json.loads(entry)
            except ValueError:
                return
        if isinstance(entry, dict):
            method = str(entry.get("method", "")).strip()
            if method:
                captured_rpc_calls.append(
                    {
                        "method": method,
                        "params": entry.get("params", []),
                        "blocked": bool(entry.get("blocked", False)),
                    }
                )

    def _record_side_effect(entry: Any) -> None:
        if isinstance(entry, str) and entry:
            blocked_side_effects.append(entry)

    def _spawn_guard_task(coro: Any, label: str) -> None:
        blocked_side_effects.append(label)
        task = asyncio.create_task(_quietly(coro))
        bg_tasks.add(task)
        task.add_done_callback(bg_tasks.discard)

    @asynccontextmanager
    async def _standalone_context() -> AsyncIterator[Any]:
        pw = None
        browser = None
        ctx = None
        try:
            assert async_playwright is not None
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
            ctx = await browser.new_context(
                ignore_https_errors=False,
                user_agent=DEFAULT_USER_AGENT,
            )
            yield ctx
        finally:
            for obj, method in ((ctx, "close"), (browser, "close"), (pw, "stop")):
                if obj is not None:
                    await _quietly(getattr(obj, method)())

    active_pool = pool if pool is not None else (get_default_browser_pool() if should_use_pool else None)
    context_cm = active_pool.acquire_context() if active_pool is not None else _standalone_context()

    page = None
    open_pages_count = 0
    async with context_cm as context:
        try:
            page = await context.new_page()
            expose_fn = getattr(page, "expose_function", None)
            if expose_fn is not None:
                await expose_fn(rpc_cb_name, _record_rpc_call)
                if not allow_side_effects:
                    await expose_fn(guard_cb_name, _record_side_effect)
            await page.add_init_script(
                build_readonly_wallet_init_script(
                    session_wallet,
                    rpc_cb_name,
                    provider_uuid=session_uuid,
                )
            )
            if not allow_side_effects:
                page.on("popup", lambda p: _spawn_guard_task(p.close(), f"popup:{getattr(p, 'url', '')}"))
                page.on("dialog", lambda d: _spawn_guard_task(d.dismiss(), f"dialog:{getattr(d, 'type', '')}"))
                page.on(
                    "download",
                    lambda dl: _spawn_guard_task(dl.cancel(), f"download:{getattr(dl, 'suggested_filename', '')}"),
                )
                await page.add_init_script(build_side_effect_guard_script(guard_cb_name))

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
                    try:
                        _, parsed_host, parsed_port = _parse_http_url_raw(
                            req_url, allow_loopback_ports=allow_loopback_ports
                        )
                        try:
                            ipaddress.ip_address(parsed_host)
                        except ValueError:
                            pass
                        else:
                            if not _is_loopback_allowed(parsed_host, parsed_port, allow_loopback_ports):
                                _check_ip(parsed_host)
                    except SSRFBlockedError:
                        blocked_subrequests.append(req_url)
                        await route.abort()
                        return
                    if not allow_side_effects and req.is_navigation_request():
                        req_origin = _origin(req_url)
                        if req_origin != allowed_origin[0]:
                            blocked_subrequests.append(req_url)
                            blocked_side_effects.append(f"navigation:{req_url}")
                            await route.fulfill(status=204, body=b"")
                            return
                    if extra_headers and _origin(req_url) == allowed_origin[0]:
                        merged_headers = dict(getattr(req, "headers", {}) or {})
                        for hk, hv in extra_headers.items():
                            merged_headers.setdefault(hk, hv)
                        await route.continue_(headers=merged_headers)
                    else:
                        await route.continue_()
                    return

                # Fulfill read-only requests via IP-pinned safe_fetch so Chromium never performs its own
                # DNS resolution (eliminates DNS-rebinding TOCTOU between validation and socket connect).
                req_headers = dict(getattr(req, "headers", {}) or {})
                if extra_headers and _origin(req_url) == allowed_origin[0]:
                    for hk, hv in extra_headers.items():
                        req_headers.setdefault(hk, hv)
                try:
                    res = await safe_fetch(
                        req_url,
                        headers=req_headers,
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
            await _quietly(page.evaluate("() => null"))
            open_pages_count = len(context.pages)

            html = await page.content()
            final_url = page.url or ""
            rpc_calls: List[Dict[str, Any]] = list(captured_rpc_calls)
            status_code = int(response.status) if response is not None else 0
        finally:
            if page is not None:
                await _quietly(page.close())

    dom_hash, title, drainer_signals = _extract_signals_with_rpc(html, rpc_calls)
    return {
        "status_code": status_code,
        "final_url": final_url,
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
    wallet_address: Optional[str] = None,
    extra_headers: Optional[Dict[str, str]] = None,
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
        wallet_address=wallet_address,
        extra_headers=extra_headers,
    )
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()
