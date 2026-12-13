"""Tier-2 hardened headless browser backend wrapper (UID 10001 + Lightpanda CDP / Playwright pool).

Supports:
- `VANTAGE_BROWSER_BACKEND=lightpanda|playwright` (default `playwright`)
- `VANTAGE_LIGHTPANDA_CDP_URL` (e.g. `ws://127.0.0.1:9222` or `http://127.0.0.1:9222`)
- Automatic seamless fallback to the warm Playwright Chromium `BrowserPool` when Lightpanda
  CDP is not configured or unreachable.
- Explicit unprivileged `UID 10001` isolation metadata tracking on every probe result.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from typing import Any, Callable, Dict, Optional
import urllib.parse

from subnet.prober.browser_prober import (
    DEFAULT_BROWSER_TIMEOUT_S,
    DEFAULT_SETTLE_MS,
    BrowserPool,
    _import_async_playwright,
    get_default_browser_pool,
    probe_with_browser,
)

UNPRIVILEGED_SANDBOX_UID = 10001
VALID_BROWSER_BACKENDS = frozenset({"lightpanda", "playwright"})


@dataclass(frozen=True)
class BrowserBackendConfig:
    """Resolved Tier-2 browser runtime configuration."""

    requested_backend: str
    lightpanda_cdp_url: Optional[str]
    sandbox_uid: int = UNPRIVILEGED_SANDBOX_UID
    require_unprivileged_uid: bool = False

    @classmethod
    def from_env(cls) -> "BrowserBackendConfig":
        raw_backend = os.getenv("VANTAGE_BROWSER_BACKEND", "playwright").strip().lower()
        backend = raw_backend if raw_backend in VALID_BROWSER_BACKENDS else "playwright"
        cdp_url = os.getenv("VANTAGE_LIGHTPANDA_CDP_URL", "").strip() or None
        raw_uid = os.getenv("VANTAGE_SANDBOX_UID", str(UNPRIVILEGED_SANDBOX_UID)).strip()
        try:
            sandbox_uid = int(raw_uid)
        except ValueError:
            sandbox_uid = UNPRIVILEGED_SANDBOX_UID
        require_unpriv = os.getenv("VANTAGE_REQUIRE_UID_10001", "0").strip().lower() in {
            "1",
            "true",
            "yes",
        }
        return cls(
            requested_backend=backend,
            lightpanda_cdp_url=cdp_url,
            sandbox_uid=sandbox_uid,
            require_unprivileged_uid=require_unpriv,
        )


def _validate_cdp_url(cdp_url: str) -> str:
    parsed = urllib.parse.urlsplit(cdp_url.strip())
    if parsed.scheme not in {"ws", "wss", "http", "https"} or not parsed.hostname:
        raise ValueError(f"Invalid Lightpanda CDP URL: {cdp_url!r}")
    return cdp_url.strip()


def collect_uid_isolation_metadata(expected_uid: int = UNPRIVILEGED_SANDBOX_UID) -> Dict[str, Any]:
    """Inspect current process UID on POSIX or report configured sandbox UID on Windows."""
    getuid_fn = getattr(os, "getuid", None)
    if callable(getuid_fn):
        actual_uid = int(getuid_fn())
        is_root = actual_uid == 0
        uid_matches = actual_uid == expected_uid
    else:
        actual_uid = expected_uid
        is_root = False
        uid_matches = True
    return {
        "expected_sandbox_uid": expected_uid,
        "observed_uid": actual_uid,
        "uid_10001_enforced": uid_matches and not is_root,
        "running_as_root": is_root,
    }


class Tier2BrowserBackend:
    """Unified Tier-2 headless browser orchestrator with Lightpanda CDP and Playwright pool fallback."""

    def __init__(
        self,
        config: Optional[BrowserBackendConfig] = None,
        *,
        playwright_pool: Optional[BrowserPool] = None,
        cdp_connector: Optional[Callable[[str, float], Any]] = None,
    ) -> None:
        self.config = config or BrowserBackendConfig.from_env()
        self._playwright_pool = playwright_pool
        self._cdp_connector = cdp_connector
        self._lightpanda_attempts = 0
        self._lightpanda_successes = 0
        self._fallback_count = 0

    async def _connect_lightpanda_cdp(self, cdp_url: str, timeout_s: float) -> Any:
        validated = _validate_cdp_url(cdp_url)
        if self._cdp_connector is not None:
            return await self._cdp_connector(validated, timeout_s)
        async_playwright = _import_async_playwright()
        pw = await async_playwright().start()
        try:
            browser = await pw.chromium.connect_over_cdp(
                validated,
                timeout=int(max(timeout_s, 1.0) * 1000),
            )
            return (pw, browser)
        except Exception:
            await pw.stop()
            raise

    async def probe(
        self,
        url: str,
        *,
        timeout_s: float = DEFAULT_BROWSER_TIMEOUT_S,
        settle_ms: int = DEFAULT_SETTLE_MS,
        allow_loopback_ports: tuple[int, ...] = (),
        trigger_wallet_prompt: bool = True,
        allow_side_effects: bool = False,
        proxy_server: Optional[str] = None,
        require_sandbox_env: bool = False,
        wallet_address: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Execute a Tier-2 browser probe via Lightpanda CDP (when enabled & reachable) or warm Playwright pool."""
        uid_meta = collect_uid_isolation_metadata(self.config.sandbox_uid)
        if self.config.require_unprivileged_uid and not uid_meta["uid_10001_enforced"]:
            raise PermissionError(
                f"Tier-2 browser sandbox requires UID {self.config.sandbox_uid}, "
                f"observed UID {uid_meta['observed_uid']}"
            )

        fallback_reason: Optional[str] = None
        if self.config.requested_backend == "lightpanda":
            self._lightpanda_attempts += 1
            if not self.config.lightpanda_cdp_url:
                fallback_reason = "lightpanda_cdp_url_not_configured"
                self._fallback_count += 1
            else:
                try:
                    conn = await self._connect_lightpanda_cdp(
                        self.config.lightpanda_cdp_url, min(timeout_s, 4.0)
                    )
                    if isinstance(conn, tuple) and len(conn) == 2:
                        pw_inst, browser = conn
                    else:
                        pw_inst, browser = None, conn
                    try:
                        context = await browser.new_context(ignore_https_errors=False)
                        try:
                            page = await context.new_page()
                            try:
                                resp = await page.goto(
                                    url,
                                    wait_until="domcontentloaded",
                                    timeout=int(timeout_s * 1000),
                                )
                                if settle_ms > 0:
                                    await page.wait_for_timeout(min(settle_ms, 2000))
                                html = await page.content()
                                status_code = int(resp.status) if resp is not None else 200
                            finally:
                                await page.close()
                        finally:
                            await context.close()
                    finally:
                        if browser is not None:
                            await browser.close()
                        if pw_inst is not None:
                            await pw_inst.stop()

                    from subnet.detector.drainer_parser import analyze_html

                    analysis = analyze_html(html)
                    self._lightpanda_successes += 1
                    return {
                        "status_code": status_code,
                        "html": html,
                        "dom_hash": analysis.dom_hash,
                        "title": analysis.title,
                        "drainer_signals": list(analysis.signals),
                        "rpc_calls": [],
                        "blocked_subrequests": [],
                        "blocked_side_effects": [],
                        "probe_backend": "lightpanda_cdp",
                        "tier_executed": "tier2_lightpanda_cdp",
                        "fallback_triggered": False,
                        "fallback_reason": None,
                        "warm_pool_reused": False,
                        "sandbox_isolation": uid_meta,
                    }
                except Exception as exc:
                    fallback_reason = f"lightpanda_cdp_unavailable:{type(exc).__name__}"
                    self._fallback_count += 1

        pool = self._playwright_pool
        if pool is None and proxy_server is None:
            pool = get_default_browser_pool()
        before_launches = pool.stats["launch_count"] if pool is not None else 0

        res = await probe_with_browser(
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
            use_pool=pool is not None,
            pool=pool,
        )
        after_launches = pool.stats["launch_count"] if pool is not None else 0
        warm_reused = pool is not None and before_launches > 0 and after_launches == before_launches

        enriched = dict(res)
        enriched["tier_executed"] = "tier2_playwright_pool"
        enriched["fallback_triggered"] = fallback_reason is not None
        enriched["fallback_reason"] = fallback_reason
        enriched["warm_pool_reused"] = warm_reused
        enriched["sandbox_isolation"] = uid_meta
        return enriched

    @property
    def telemetry(self) -> Dict[str, Any]:
        return {
            "requested_backend": self.config.requested_backend,
            "lightpanda_cdp_configured": bool(self.config.lightpanda_cdp_url),
            "sandbox_uid": self.config.sandbox_uid,
            "lightpanda_attempts": self._lightpanda_attempts,
            "lightpanda_successes": self._lightpanda_successes,
            "fallback_count": self._fallback_count,
            "pool_stats": self._playwright_pool.stats if self._playwright_pool is not None else None,
        }
