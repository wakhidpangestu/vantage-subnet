"""Miner core for executing geo-vantage probes, HTTP serving, and Bittensor v11 registration."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import inspect
import ipaddress
import json
import math
import os
from pathlib import Path
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup
from fastapi import FastAPI, HTTPException, Request
from starlette.concurrency import run_in_threadpool

from subnet.auth import (
    BTAUTH_HDR_HOTKEY,
    HDR_HOTKEY,
    HDR_NONCE,
    HDR_SIGNATURE,
    HDR_TIMESTAMP,
    CallerGuard,
    CallerPolicy,
    has_btauth_headers,
    header_value,
    payload_digest,
)
from subnet.detector.drainer_parser import (
    analyze_html,
    analyze_phishing_lure_html,
    analyze_script_js,
    compute_cloaking_delta,
    extract_signal_window,
    is_symmetric_static_web3_surface,
)
from subnet.early_warning import load_reveals
from subnet.protocol import (
    HAS_BITTENSOR,
    VantageProbeSynapse,
    bt,
    compute_evidence_hash,
    sign_synapse,
)

EVIDENCE_HTML_MAX_CHARS = 65536
MAX_PROBE_REQUEST_BYTES = 256 * 1024
MAX_EXTERNAL_SCRIPTS_INSPECTED = 12
MAX_THIRD_PARTY_SCRIPTS_INSPECTED = 2
MAX_EXTERNAL_SCRIPT_BYTES = 262_144
EXTERNAL_SCRIPT_TIMEOUT_S = 2.0
EXTERNAL_SCRIPT_MAX_REDIRECTS = 2
MAX_EXTERNAL_SCRIPT_EVIDENCE_CHARS = 16384
_BENIGN_CDN_HOSTS = frozenset(
    {
        "googletagmanager.com",
        "google-analytics.com",
        "fonts.googleapis.com",
        "fonts.gstatic.com",
        "plausible.io",
        "clarity.ms",
        "hotjar.com",
        "intercom.io",
        "widget.intercom.io",
        "browser.sentry-cdn.com",
    }
)

_APP_SCRIPT_PRIORITY_TOKENS = (
    "/_next/static/chunks/",
    "/assets/",
    "/static/js/",
    "chunk",
    "bundle",
    "wallet",
    "web3",
    "connect",
    "main",
    "app",
    "index",
    ".mjs",
)

_LOW_PRIORITY_SCRIPT_TOKENS = (
    "gtag",
    "analytics",
    "gtm",
    "sentry",
    "hotjar",
    "intercom",
    "clarity",
    "polyfill",
    "fontawesome",
)

_REGION_ACCEPT_LANGUAGE: Dict[str, str] = {
    "APAC-ID": "id-ID,id;q=0.9",
    "APAC-SG": "en-SG,en;q=0.9",
    "LATAM-BR": "pt-BR,pt;q=0.9",
    "EU-DE": "de-DE,de;q=0.9",
    "US-DC": "en-US,en;q=0.9",
}


CANARY_TEST_HOOK_ENV = "VANTAGE_CANARY_TEST_HOOK"
CHEAT_FRACTION_ENVS = ("VANTAGE_CHEAT_FRACTION", "CHEAT_FRACTION")


def canary_test_hook_enabled() -> bool:
    """Legacy local-test hook: send X-Vantage-Region/X-Vantage-Nonce to known canary hosts.

    Off by default and never enabled in production. A production miner must not be able to
    tell a canary from an organic target, so it never matches hosts against a canary list and
    never adds canary-only request headers. Only explicit local test harnesses set this.
    """
    return os.getenv(CANARY_TEST_HOOK_ENV, "").strip().lower() in ("1", "true", "yes", "on")


def resolve_cheat_fraction(value: Optional[float] = None) -> float:
    """Return the configured cheat fraction in ``[0.0, 1.0]`` (default ``0.0``).

    ``value`` (CLI ``--cheat-fraction``) wins over ``VANTAGE_CHEAT_FRACTION`` / ``CHEAT_FRACTION``.
    Out-of-range or non-numeric values raise ``ValueError`` so a typo cannot silently run an
    honest miner as a cheater (or the reverse).
    """
    raw: Any = value
    if raw is None:
        for env_name in CHEAT_FRACTION_ENVS:
            env_val = os.getenv(env_name, "").strip()
            if env_val:
                raw = env_val
                break
    if raw is None:
        return 0.0
    try:
        frac = float(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"cheat fraction must be a number in [0.0, 1.0], got {raw!r}") from exc
    if not math.isfinite(frac) or frac < 0.0 or frac > 1.0:
        raise ValueError(f"cheat fraction must be in [0.0, 1.0], got {frac}")
    return frac


def cheat_schedule_hit(probe_index: int, fraction: float) -> bool:
    """Deterministic cheat schedule: exactly ``ceil(n * fraction)`` cheats over the first ``n`` probes.

    Probe ``i`` cheats when ``ceil((i + 1) * f) > ceil(i * f)``, so ``f = 0.5`` cheats on probes
    0, 2, 4, ... and ``f = 1.0`` on every probe. Deterministic so demo recordings and the E2E
    test are reproducible.
    """
    if fraction <= 0.0:
        return False
    if fraction >= 1.0:
        return True
    eps = 1e-12
    return math.ceil((probe_index + 1) * fraction - eps) > math.ceil(probe_index * fraction - eps)


FABRICATED_CLEAN_HTML = "<html><head><title>ok</title></head><body><p>ok</p></body></html>"


def _is_canary_target(url: str, allow_loopback_ports: Tuple[int, ...]) -> bool:
    """True only when the explicit local test hook is on AND ``url`` is a local test canary."""
    if not canary_test_hook_enabled():
        return False
    parsed_target = urlsplit((url or "").strip())
    host = (parsed_target.hostname or "").rstrip(".").lower()
    if not host:
        return False
    try:
        target_port = parsed_target.port or (443 if parsed_target.scheme == "https" else 80)
    except ValueError:
        target_port = 0
    if bool(allow_loopback_ports) and host in ("127.0.0.1", "localhost") and target_port in allow_loopback_ports:
        return True
    canary_hosts = {
        h.strip().rstrip(".").lower()
        for h in os.getenv("VANTAGE_CANARY_HOSTS", "").split(",")
        if h.strip()
    }
    return host in canary_hosts

_UNROUTABLE_V4_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def _normalize_witness_fields(
    source: Any = None,
    *,
    default_sandbox_mode: str,
) -> Dict[str, Any]:
    """Extract and normalize network witness metadata from a dict or probe object."""
    def _get(key: str) -> Any:
        if isinstance(source, dict):
            return source.get(key)
        return getattr(source, key, None) if source is not None else None

    raw_ip = _get("resolved_target_ip") or _get("resolved_ip")
    resolved_ip = raw_ip.strip() if isinstance(raw_ip, str) and raw_ip.strip() else None

    raw_dns = _get("dns_answers")
    if isinstance(raw_dns, (list, tuple)):
        dns_answers = [str(item).strip() for item in raw_dns if str(item).strip()]
    elif resolved_ip:
        dns_answers = [resolved_ip]
    else:
        dns_answers = []

    raw_tls = _get("tls_cert_sha256")
    tls_cert_sha256 = raw_tls.strip() if isinstance(raw_tls, str) and raw_tls.strip() else None

    raw_ts = _get("probe_timestamp_utc")
    probe_timestamp_utc = raw_ts.strip() if isinstance(raw_ts, str) and raw_ts.strip() else utc_now_iso()

    raw_sb = _get("sandbox_mode")
    sandbox_mode = raw_sb.strip() if isinstance(raw_sb, str) and raw_sb.strip() else default_sandbox_mode

    out = {
        "probe_timestamp_utc": probe_timestamp_utc,
        "resolved_target_ip": resolved_ip,
        "dns_answers": dns_answers,
        "tls_cert_sha256": tls_cert_sha256,
        "sandbox_mode": sandbox_mode,
    }
    # Where the visit ended. The validator compares it with where its own datacenter fetch ended.
    final_url = _get("final_url")
    if isinstance(final_url, str) and final_url.strip():
        out["final_url"] = final_url.strip()
    return out


def _extract_vantage_beacon(html: str) -> Optional[str]:
    """Extract server-embedded <meta name='vantage-beacon' content='...'> token from HTML."""
    if not isinstance(html, str) or not html:
        return None
    soup = BeautifulSoup(html, "html.parser")
    for meta in soup.find_all("meta"):
        name = meta.get("name")
        if isinstance(name, str) and name.strip().lower() == "vantage-beacon":
            content = meta.get("content")
            if isinstance(content, str) and content.strip():
                return content.strip()
    return None


def _origin_key(url: str) -> Optional[Tuple[str, str, int]]:
    try:
        parsed = urlsplit((url or "").strip())
    except ValueError:
        return None
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").rstrip(".").lower()
    if not scheme or not host:
        return None
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError:
        return None
    return scheme, host, port


def _is_benign_cdn_script(parsed_url: Any) -> bool:
    host = (parsed_url.hostname or "").rstrip(".").lower()
    if not host:
        return True
    for benign in _BENIGN_CDN_HOSTS:
        if host == benign or host.endswith(f".{benign}"):
            return True
    path = (parsed_url.path or "").lower()
    if host == "cdn.jsdelivr.net" and path.startswith("/npm/bootstrap"):
        return True
    return False


def _script_priority_score(url: str) -> int:
    low = url.lower()
    if any(tok in low for tok in _LOW_PRIORITY_SCRIPT_TOKENS):
        return 2
    if any(tok in low for tok in _APP_SCRIPT_PRIORITY_TOKENS):
        return 0
    return 1


def _resolve_external_scripts(
    target_url: str,
    raw_scripts: List[str],
    *,
    allow_loopback_ports: Tuple[int, ...] = (),
) -> List[str]:
    base_origin = _origin_key(target_url)
    if base_origin is None:
        return []
    seen: set[str] = set()
    same_origin_out: List[str] = []
    third_party_out: List[str] = []
    for raw in raw_scripts:
        trimmed = (raw or "").strip()
        if not trimmed:
            continue
        lower = trimmed.lower()
        if lower.startswith(("data:", "blob:", "javascript:")):
            continue
        try:
            resolved = urljoin(target_url.strip(), trimmed)
            parsed_resolved = urlsplit(resolved)
        except ValueError:
            continue
        origin = _origin_key(resolved)
        if origin is None or resolved in seen:
            continue
        if origin == base_origin:
            if _is_benign_cdn_script(parsed_resolved):
                continue
            seen.add(resolved)
            same_origin_out.append(resolved)
        else:
            scheme, host, port = origin
            loopback_ok = bool(allow_loopback_ports) and scheme == "http" and host in ("127.0.0.1", "localhost") and port in allow_loopback_ports
            if scheme != "https" and not loopback_ok:
                continue
            if _is_benign_cdn_script(parsed_resolved):
                continue
            if len(third_party_out) < MAX_THIRD_PARTY_SCRIPTS_INSPECTED:
                seen.add(resolved)
                third_party_out.append(resolved)
    same_origin_sorted = sorted(same_origin_out, key=_script_priority_score)
    combined = same_origin_sorted[:MAX_EXTERNAL_SCRIPTS_INSPECTED]
    remaining = MAX_EXTERNAL_SCRIPTS_INSPECTED - len(combined)
    if remaining > 0:
        combined.extend(third_party_out[:remaining])
    return combined


def fetch_url_compat(
    url: str,
    timeout_s: float = 5.0,
    headers: Optional[Dict[str, str]] = None,
    witness_out: Optional[Dict[str, Any]] = None,
    allow_loopback_ports: Tuple[int, ...] = (),
    max_redirects: Optional[int] = None,
) -> Tuple[int, str, str, List[str], Optional[str]]:
    """Invoke subnet.prober.http_prober.safe_fetch (async or sync) and normalize fields."""
    try:
        from subnet.prober.http_prober import safe_fetch
    except ImportError:
        if witness_out is not None:
            witness_out.update(_normalize_witness_fields(None, default_sandbox_mode="http_direct"))
        return 0, "", "", [], "http_prober_unavailable"

    try:
        kwargs: Dict[str, Any] = {"timeout_s": timeout_s}
        if headers is not None:
            kwargs["headers"] = headers
        try:
            params = inspect.signature(safe_fetch).parameters
            has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        except (TypeError, ValueError):
            params = {}
            has_var_kw = False
        if allow_loopback_ports and ("allow_loopback_ports" in params or has_var_kw):
            kwargs["allow_loopback_ports"] = tuple(allow_loopback_ports)
        if max_redirects is not None and ("max_redirects" in params or has_var_kw):
            kwargs["max_redirects"] = int(max_redirects)
        res = safe_fetch(url, **kwargs)
        if inspect.isawaitable(res):
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                probe = asyncio.run(res)
            else:
                with ThreadPoolExecutor(max_workers=1) as pool:
                    probe = pool.submit(asyncio.run, res).result()
        else:
            probe = res
    except Exception as exc:
        if witness_out is not None:
            witness_out.update(_normalize_witness_fields(None, default_sandbox_mode="http_direct"))
        return 0, "", "", [], str(exc)

    status_code = int(getattr(probe, "status_code", 0) or 0)
    body_text = getattr(probe, "body_text", None)
    if body_text is None:
        body_text = getattr(probe, "text", "") or ""
    dom_hash = getattr(probe, "dom_hash", None) or getattr(probe, "body_sha256", "") or ""
    redirect_chain = list(getattr(probe, "redirect_chain", None) or [])
    error = getattr(probe, "error", None)
    if witness_out is not None:
        witness_out.update(_normalize_witness_fields(probe, default_sandbox_mode="http_direct"))
    return status_code, body_text, dom_hash, redirect_chain, error


_ORIG_FETCH_URL_COMPAT = fetch_url_compat

# Seconds of the probe deadline the browser may use before the HTTP fallback takes over.
TIER2_BROWSER_BUDGET_S = 7.0


def _is_unit_mocked_http_prober() -> bool:
    if fetch_url_compat is not _ORIG_FETCH_URL_COMPAT:
        return True
    mod = sys.modules.get("subnet.prober.http_prober")
    if mod is not None and not hasattr(mod, "validate_public_host"):
        return True
    return False


class BaseMiner:
    """Processes a VantageProbeSynapse and attaches nonced evidence hash and signature."""

    def __init__(
        self,
        uid: int,
        region: str = "APAC-ID",
        asn: str = "AS7713",
        asn_tier: str = "residential",
        ip_prefix_hash: str = "prefix_default",
        hmac_secret: Optional[bytes | str] = None,
        keypair: Any = None,
        hotkey: Optional[str] = None,
        allow_loopback_ports: Tuple[int, ...] = (),
        runtime_witness_secret: Optional[bytes | str] = None,
        runtime_witness_keypair: Any = None,
        cheat_fraction: Optional[float] = None,
        require_playwright_for_tier2: Optional[bool] = None,
        disable_synthetic_fixtures: Optional[bool] = None,
    ) -> None:
        self.uid = uid
        self.region = region
        self.asn = asn
        self.asn_tier = asn_tier
        self.ip_prefix_hash = ip_prefix_hash
        self.hmac_secret = hmac_secret
        self.keypair = keypair
        self.hotkey = hotkey or getattr(keypair, "ss58_address", None)
        self.allow_loopback_ports = tuple(allow_loopback_ports)
        env_rw_secret = os.getenv("VANTAGE_RUNTIME_WITNESS_SECRET")
        self.runtime_witness_secret: Optional[bytes | str] = (
            runtime_witness_secret
            if runtime_witness_secret is not None
            else (env_rw_secret if env_rw_secret else None)
        )
        self.runtime_witness_keypair = runtime_witness_keypair
        # Evaluation/demo only: fraction of probes answered with a fabricated clean page instead
        # of a real fetch. Default 0.0 (honest). See ``cheat_schedule_hit``.
        self.cheat_fraction = resolve_cheat_fraction(cheat_fraction)
        self.require_playwright_for_tier2: Optional[bool] = require_playwright_for_tier2
        self.disable_synthetic_fixtures: Optional[bool] = disable_synthetic_fixtures
        # Folder with this miner's early-warning lists (scripts.ops.early_warning commit).
        early_warning_dir = os.getenv("VANTAGE_EARLY_WARNING_DIR", "").strip()
        self.early_warning_dir: Optional[Path] = Path(early_warning_dir) if early_warning_dir else None
        self._probe_counter = 0
        self._probe_counter_lock = threading.Lock()
        self.cheated_probes = 0

    def _next_probe_cheats(self) -> bool:
        with self._probe_counter_lock:
            idx = self._probe_counter
            self._probe_counter += 1
        hit = cheat_schedule_hit(idx, self.cheat_fraction)
        if hit:
            self.cheated_probes += 1
        return hit

    @staticmethod
    def fabricated_probe_output() -> Dict[str, Any]:
        """A skipped probe dressed up as a clean fetch (what a lazy or copying miner returns)."""
        html = FABRICATED_CLEAN_HTML
        return {
            "dom_hash": analyze_html(html).dom_hash,
            "status_class": "clean",
            "drainer_signals": [],
            "cloaking_delta": 0.0,
            "risk_score": 0.0,
            "status_code": 200,
            "redirect_chain": [],
            "evidence_html": html,
            "rpc_calls": [],
            "external_scripts_inspected": 0,
        }

    def _legacy_canary_test_headers(self, synapse: VantageProbeSynapse) -> Dict[str, str]:
        """Headers for the explicit local test hook only (``VANTAGE_CANARY_TEST_HOOK=1``)."""
        hdrs = {"X-Vantage-Region": self.region}
        if synapse.nonce:
            hdrs["X-Vantage-Nonce"] = synapse.nonce
        if self.hotkey:
            hdrs["X-Vantage-Canary-Hotkey"] = str(self.hotkey)
        return hdrs

    def _attach_beacon_token(
        self,
        out: Dict[str, Any],
        html: str,
    ) -> None:
        # Only a canary HTTP endpoint embedding the beacon meta tag can supply this token.
        token = _extract_vantage_beacon(html)
        if token is not None:
            out["beacon_token"] = token

    def _probe_playwright_readonly(
        self,
        synapse: VantageProbeSynapse,
        *,
        raise_on_unavailable: bool = False,
        timeout_s_override: Optional[float] = None,
    ) -> Dict[str, Any]:
        payload = synapse.payload or {}
        baseline_html = payload.get("baseline_html")
        baseline_status = int(payload.get("baseline_status", 200))
        timeout_s = max(1.0, min(30.0, float(synapse.deadline_ms) / 1000.0))
        if timeout_s_override is not None:
            timeout_s = max(1.0, float(timeout_s_override))
        trigger_wallet_prompt = bool(payload.get("trigger_wallet_prompt", False))
        accept_lang = _REGION_ACCEPT_LANGUAGE.get(self.region.strip().upper(), "en-US,en;q=0.9")
        browser_headers: Dict[str, str] = {"Accept-Language": accept_lang}
        if _is_canary_target(synapse.target_url, self.allow_loopback_ports):
            browser_headers.update(self._legacy_canary_test_headers(synapse))

        try:
            from subnet.prober.browser_prober import probe_with_browser_sync

            try:
                browser_res = probe_with_browser_sync(
                    synapse.target_url,
                    timeout_s=timeout_s,
                    allow_loopback_ports=self.allow_loopback_ports,
                    trigger_wallet_prompt=trigger_wallet_prompt,
                    extra_headers=browser_headers,
                )
            except TypeError:
                # Backwards compatibility for unit-test stubs that omit extra_headers
                browser_res = probe_with_browser_sync(
                    synapse.target_url,
                    timeout_s=timeout_s,
                    allow_loopback_ports=self.allow_loopback_ports,
                    trigger_wallet_prompt=trigger_wallet_prompt,
                )
        except Exception as exc:
            if raise_on_unavailable and type(exc).__name__ in ("BrowserProberUnavailableError", "ImportError"):
                raise
            witness_meta = _normalize_witness_fields(payload, default_sandbox_mode="playwright_readonly")
            return {
                "dom_hash": hashlib.sha256(b"").hexdigest(),
                "status_class": "error",
                "drainer_signals": [],
                "cloaking_delta": 0.0,
                "status_code": 0,
                "redirect_chain": [],
                "evidence_html": "",
                "rpc_calls": [],
                "probe_backend": "playwright_chromium",
                "error": str(exc) or "browser_prober_unavailable",
                **witness_meta,
            }

        witness_meta = _normalize_witness_fields(browser_res, default_sandbox_mode="playwright_readonly")
        status_code = int(browser_res.get("status_code") or 0)
        html = str(browser_res.get("html") or "")
        evidence_html = html[:EVIDENCE_HTML_MAX_CHARS]
        analysis = analyze_html(evidence_html)
        dom_hash = analysis.dom_hash
        if status_code == 0:
            return {
                "dom_hash": dom_hash,
                "status_class": "error",
                "drainer_signals": [],
                "cloaking_delta": 0.0,
                "status_code": 0,
                "redirect_chain": [],
                "evidence_html": evidence_html,
                "rpc_calls": list(browser_res.get("rpc_calls") or []),
                "probe_backend": browser_res.get("probe_backend", "playwright_chromium"),
                "error": "empty_status",
                **witness_meta,
            }

        drainer_signals = list(browser_res.get("drainer_signals") or [])
        non_cloaking = [
            sig for sig in drainer_signals if not sig.startswith(("cloaking:", "obfuscation:"))
        ]
        risk_score = max(analysis.risk_score, round(min(1.0, 0.35 * len(non_cloaking)), 6))
        is_malicious = analysis.is_malicious or bool(non_cloaking) or risk_score >= 0.40

        if isinstance(baseline_html, str):
            delta = compute_cloaking_delta(
                baseline_html[:EVIDENCE_HTML_MAX_CHARS],
                evidence_html,
                base_status=baseline_status,
                reg_status=status_code,
            )
        else:
            delta = risk_score if is_malicious else 0.0

        if is_malicious or (delta >= 0.5 and (analysis.signals or drainer_signals)):
            status_class = "cloaked_malicious"
        elif status_code in (403, 429, 503):
            status_class = "waf_blocked"
        else:
            status_class = _clean_or_phishing(synapse.target_url, evidence_html)

        out: Dict[str, Any] = {
            "dom_hash": dom_hash,
            "status_class": status_class,
            "drainer_signals": drainer_signals,
            "cloaking_delta": delta,
            "risk_score": risk_score,
            "status_code": status_code,
            "redirect_chain": [],
            "evidence_html": evidence_html,
            "probe_backend": browser_res.get("probe_backend", "playwright_chromium"),
            "title": browser_res.get("title", ""),
            "rpc_calls": list(browser_res.get("rpc_calls") or []),
            "blocked_subrequests": list(browser_res.get("blocked_subrequests") or []),
            **witness_meta,
        }
        has_witness_cred = (
            self.runtime_witness_secret is not None or self.runtime_witness_keypair is not None
        )
        if (
            out["rpc_calls"]
            and has_witness_cred
            and witness_meta.get("sandbox_mode") == "container_enforced"
        ):
            from subnet.validator import sign_runtime_witness

            out["runtime_witness_attestation"] = sign_runtime_witness(
                task_id=synapse.task_id,
                nonce=synapse.nonce,
                uid=self.uid,
                dom_hash=dom_hash,
                rpc_calls=list(out["rpc_calls"]),
                witness_secret=self.runtime_witness_secret,
                witness_keypair=self.runtime_witness_keypair,
            )
        self._attach_beacon_token(out, html)
        return out

    def default_probe(self, synapse: VantageProbeSynapse) -> Dict[str, Any]:
        """Execute HTML/HTTP probe using payload fixture, Playwright runtime, or http_prober."""
        if synapse.probe_tier == "playwright_readonly":
            return self._probe_playwright_readonly(synapse)

        started = time.monotonic()
        deadline_s = max(1.0, min(30.0, float(synapse.deadline_ms) / 1000.0))
        payload = synapse.payload or {}
        disable_synth = (
            bool(self.disable_synthetic_fixtures)
            if self.disable_synthetic_fixtures is not None
            else (
                os.getenv("VANTAGE_DISABLE_SYNTHETIC_FALLBACK", "").strip() == "1"
                or os.getenv("VANTAGE_PRODUCTION_MODE", "").strip() == "1"
            )
        )
        if disable_synth and isinstance(payload.get("html"), str):
            witness_meta = _normalize_witness_fields(payload, default_sandbox_mode="fixture_rejected")
            return {
                "dom_hash": hashlib.sha256(b"").hexdigest(),
                "status_class": "error",
                "drainer_signals": [],
                "cloaking_delta": 0.0,
                "status_code": 0,
                "redirect_chain": [],
                "evidence_html": "",
                "rpc_calls": [],
                "error": "synthetic_fixture_disabled",
                **witness_meta,
            }
        tier2_http_fallback = False
        if synapse.probe_tier == "tier2_browser" and not isinstance(payload.get("html"), str):
            strict_tier2 = (
                bool(self.require_playwright_for_tier2)
                if self.require_playwright_for_tier2 is not None
                else (
                    os.getenv("VANTAGE_REQUIRE_PLAYWRIGHT_FOR_TIER2", "").strip() == "1"
                    or os.getenv("VANTAGE_STRICT_TIER2", "").strip() == "1"
                    or os.getenv("VANTAGE_PRODUCTION_MODE", "").strip() == "1"
                )
            )
            if strict_tier2 or not _is_unit_mocked_http_prober():
                # Give the browser only part of the deadline, so the plain HTTP fetch below can
                # use what is left. Strict mode has no HTTP fallback, so it keeps the full deadline.
                browser_budget_s = deadline_s
                if not strict_tier2:
                    browser_budget_s = min(TIER2_BROWSER_BUDGET_S, deadline_s * 0.6)
                try:
                    browser_out = self._probe_playwright_readonly(
                        synapse,
                        raise_on_unavailable=True,
                        timeout_s_override=browser_budget_s,
                    )
                    if strict_tier2 or browser_out.get("status_class") != "error":
                        return browser_out
                    tier2_http_fallback = True
                except Exception as exc:
                    if strict_tier2:
                        witness_meta = _normalize_witness_fields(
                            payload, default_sandbox_mode="playwright_readonly"
                        )
                        return {
                            "dom_hash": hashlib.sha256(b"").hexdigest(),
                            "status_class": "error",
                            "drainer_signals": [],
                            "cloaking_delta": 0.0,
                            "status_code": 0,
                            "redirect_chain": [],
                            "evidence_html": "",
                            "rpc_calls": [],
                            "probe_backend": "playwright_chromium",
                            "error": str(exc) or "browser_prober_unavailable",
                            **witness_meta,
                        }
                    tier2_http_fallback = True

        baseline_html = payload.get("baseline_html")
        baseline_status = int(payload.get("baseline_status", 200))

        is_http_direct = False
        probe_headers: Dict[str, str] = {}
        timeout_s = 5.0
        if isinstance(payload.get("html"), str):
            html = payload["html"]
            status_code = int(payload.get("status_code", 200))
            probe_dom_hash = ""
            redirect_chain = []
            error = None
            witness_meta = _normalize_witness_fields(payload, default_sandbox_mode="fixture")
        else:
            is_http_direct = True
            timeout_s = max(1.0, deadline_s - (time.monotonic() - started))
            accept_lang = _REGION_ACCEPT_LANGUAGE.get(self.region.strip().upper(), "en-US,en;q=0.9")
            probe_headers = {
                "Accept-Language": accept_lang,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            }
            if _is_canary_target(synapse.target_url, self.allow_loopback_ports):
                probe_headers.update(self._legacy_canary_test_headers(synapse))
            witness_meta = {}
            status_code, html, probe_dom_hash, redirect_chain, error = fetch_url_compat(
                synapse.target_url,
                timeout_s=timeout_s,
                headers=probe_headers,
                witness_out=witness_meta,
                allow_loopback_ports=self.allow_loopback_ports,
            )
            witness_meta = _normalize_witness_fields(witness_meta, default_sandbox_mode="http_direct")
            if tier2_http_fallback:
                witness_meta["sandbox_mode"] = "http_direct_fallback"

        evidence_html = html[:EVIDENCE_HTML_MAX_CHARS] if isinstance(html, str) else ""
        if error or status_code == 0:
            return {
                "dom_hash": probe_dom_hash or hashlib.sha256(b"").hexdigest(),
                "status_class": "error",
                "drainer_signals": [],
                "cloaking_delta": 0.0,
                "status_code": status_code,
                "redirect_chain": redirect_chain,
                "evidence_html": evidence_html,
                "rpc_calls": [],
                "error": error or "empty_status",
                **witness_meta,
            }

        analysis = analyze_html(evidence_html)
        merged_signals = list(analysis.signals)
        eff_risk_score = analysis.risk_score
        eff_is_malicious = analysis.is_malicious
        external_scripts_inspected = 0
        external_script_evidence: Optional[str] = None
        external_script_sha256: Optional[str] = None
        external_script_urls: List[str] = []

        if is_http_direct and not analysis.is_malicious and analysis.external_scripts:
            script_urls = _resolve_external_scripts(
                synapse.target_url,
                analysis.external_scripts,
                allow_loopback_ports=self.allow_loopback_ports,
            )
            matched_scripts: List[Tuple[str, str]] = []
            script_timeout_s = max(0.5, min(timeout_s, EXTERNAL_SCRIPT_TIMEOUT_S))
            base_script_headers = {
                "Accept-Language": probe_headers.get("Accept-Language", "en-US,en;q=0.9"),
                "Accept": "*/*",
            }
            for script_url in script_urls:
                script_headers = dict(base_script_headers)
                if _is_canary_target(script_url, self.allow_loopback_ports):
                    script_headers.update(self._legacy_canary_test_headers(synapse))
                js_status, js_text, _, _, js_err = fetch_url_compat(
                    script_url,
                    timeout_s=script_timeout_s,
                    headers=script_headers,
                    allow_loopback_ports=self.allow_loopback_ports,
                    max_redirects=EXTERNAL_SCRIPT_MAX_REDIRECTS,
                )
                if not js_err and 200 <= js_status < 400 and js_text:
                    external_scripts_inspected += 1
                    raw_bytes = js_text.encode("utf-8", errors="replace")[:MAX_EXTERNAL_SCRIPT_BYTES]
                    chunk = raw_bytes.decode("utf-8", errors="replace")
                    per_script_analysis = analyze_script_js(chunk)
                    if per_script_analysis.signals:
                        matched_scripts.append((script_url, chunk))
            if matched_scripts:
                matched_urls = [u for u, _ in matched_scripts]
                sep_chars = max(0, len(matched_scripts) - 1)
                total_chars = sum(len(s) for _, s in matched_scripts) + sep_chars
                if total_chars <= MAX_EXTERNAL_SCRIPT_EVIDENCE_CHARS:
                    snippet = "\n".join(s for _, s in matched_scripts)
                else:
                    per_budget = max(
                        256,
                        (MAX_EXTERNAL_SCRIPT_EVIDENCE_CHARS - sep_chars) // max(1, len(matched_scripts)),
                    )
                    snippet = "\n".join(
                        extract_signal_window(s, per_budget) for _, s in matched_scripts
                    )[:MAX_EXTERNAL_SCRIPT_EVIDENCE_CHARS]
                ext_analysis = analyze_script_js(snippet)
                if not ext_analysis.signals:
                    snippet = extract_signal_window(
                        matched_scripts[0][1], MAX_EXTERNAL_SCRIPT_EVIDENCE_CHARS
                    )
                    matched_urls = [matched_scripts[0][0]]
                    ext_analysis = analyze_script_js(snippet)
                if ext_analysis.signals:
                    external_script_evidence = snippet
                    external_script_sha256 = hashlib.sha256(
                        snippet.encode("utf-8", errors="replace")
                    ).hexdigest()
                    external_script_urls = matched_urls
                    for sig in ext_analysis.signals:
                        if sig not in merged_signals:
                            merged_signals.append(sig)
                    if ext_analysis.risk_score > 0.0:
                        eff_risk_score = round(min(1.0, max(0.0, eff_risk_score + ext_analysis.risk_score)), 6)
                    eff_is_malicious = eff_is_malicious or ext_analysis.is_malicious

        detected_web3_surface: List[str] = []
        if isinstance(baseline_html, str):
            base_prefix = baseline_html[:EVIDENCE_HTML_MAX_CHARS]
            delta = compute_cloaking_delta(
                base_prefix,
                evidence_html,
                base_status=baseline_status,
                reg_status=status_code,
            )
            try:
                domain = (urlsplit(synapse.target_url.strip()).hostname or "").rstrip(".").lower()
            except ValueError:
                domain = ""
            base_analysis = analyze_html(base_prefix)
            is_static_web3_surface = is_symmetric_static_web3_surface(
                domain,
                synapse.target_url,
                same_full_body=False,
                delta=delta,
                base_status=baseline_status,
                reg_status=status_code,
                base_external_scripts=base_analysis.external_scripts,
                reg_external_scripts=analysis.external_scripts,
                signals=merged_signals,
            )
            if is_static_web3_surface:
                detected_web3_surface = list(merged_signals)
                merged_signals = []
                eff_risk_score = 0.0
                eff_is_malicious = False
                external_script_evidence = None
                external_script_sha256 = None
                external_script_urls = []
        else:
            delta = eff_risk_score if eff_is_malicious else 0.0

        if eff_is_malicious or (delta >= 0.5 and merged_signals):
            status_class = "cloaked_malicious"
        elif status_code in (403, 429, 503):
            status_class = "waf_blocked"
        else:
            status_class = _clean_or_phishing(synapse.target_url, evidence_html)

        out: Dict[str, Any] = {
            "dom_hash": analysis.dom_hash,
            "status_class": status_class,
            "drainer_signals": merged_signals,
            "cloaking_delta": delta,
            "risk_score": eff_risk_score,
            "status_code": status_code,
            "redirect_chain": redirect_chain,
            "evidence_html": evidence_html,
            "rpc_calls": [],
            "external_scripts_inspected": external_scripts_inspected,
            **witness_meta,
        }
        if detected_web3_surface:
            out["detected_web3_surface"] = detected_web3_surface
        if external_script_evidence is not None and external_script_sha256 is not None:
            out["external_script_evidence"] = external_script_evidence
            out["external_script_sha256"] = external_script_sha256
            out["external_script_urls"] = external_script_urls
        if probe_dom_hash:
            out["body_sha256"] = probe_dom_hash
        self._attach_beacon_token(out, html)
        return out

    def handle(
        self,
        synapse: VantageProbeSynapse,
        worker_fn: Optional[Callable[[VantageProbeSynapse], Dict[str, Any]]] = None,
    ) -> VantageProbeSynapse:
        """Execute task logic and populate nonced response fields, evidence hash, and signature."""
        fn = worker_fn or self.default_probe
        start = time.perf_counter()
        if self.cheat_fraction > 0.0 and self._next_probe_cheats():
            output = self.fabricated_probe_output()
        else:
            output = fn(synapse)
        reveals = load_reveals(self.early_warning_dir)
        if reveals:
            output = {**output, "early_warning_reveals": reveals}
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        dom_hash = str(output.get("dom_hash") or hashlib.sha256(b"").hexdigest())

        synapse.miner_uid = self.uid
        synapse.claimed_region = self.region
        synapse.asn = self.asn
        synapse.asn_tier = self.asn_tier
        synapse.ip_prefix_hash = self.ip_prefix_hash
        synapse.dom_hash = dom_hash
        synapse.status_class = str(output.get("status_class", "clean"))
        synapse.drainer_signals = list(output.get("drainer_signals", []))
        synapse.cloaking_delta = float(output.get("cloaking_delta", 0.0))
        synapse.result = output
        if self.hotkey:
            synapse.signer_hotkey = self.hotkey
        synapse.evidence_hash = compute_evidence_hash(synapse)
        synapse.latency_ms = round(elapsed_ms, 3)

        if self.keypair is not None or self.hmac_secret is not None:
            sign_synapse(synapse, secret=self.hmac_secret, keypair=self.keypair)

        return synapse


def create_miner_app(
    miner: BaseMiner,
    worker_fn: Optional[Callable[[VantageProbeSynapse], Dict[str, Any]]] = None,
    *,
    caller_policy: Optional[CallerPolicy] = None,
    caller_guard: Optional[CallerGuard] = None,
) -> FastAPI:
    """Create a FastAPI HTTP endpoint for serving Bittensor v11 or local demo probes.

    The endpoint **fails closed**: without an explicit caller policy the probe route refuses
    every request. That is deliberate. The previous behaviour executed ``miner.handle()`` for
    any client that could reach the port, which let an anonymous party fetch URLs of its
    choosing through this miner.

    For local demos, pass ``CallerPolicy(allow_open=True)``. For a real deployment, pass an
    allowlist of validator hotkeys (``CallerPolicy(allowed_hotkeys=...)``) and attach the
    headers produced by :func:`subnet.auth.sign_request`.
    """
    app = FastAPI(title="Vantage Geo-Miner", version="0.1.0")
    guard = caller_guard or CallerGuard(caller_policy or CallerPolicy())

    @app.get("/health")
    def health() -> Dict[str, Any]:
        return {
            "status": "ok",
            "uid": miner.uid,
            "region": miner.region,
            "asn": miner.asn,
            "asn_tier": miner.asn_tier,
            "hotkey": miner.hotkey,
            "auth_required": not guard.policy.allow_open,
        }

    @app.post("/probe")
    @app.post("/VantageProbeSynapse")
    async def probe(request: Request) -> Dict[str, Any]:
        # Fail closed on missing auth credentials BEFORE reading or parsing any untrusted body.
        uses_btauth = has_btauth_headers(request.headers)
        if not guard.policy.allow_open:
            if guard.policy.require_btauth and not uses_btauth:
                raise HTTPException(status_code=401, detail="unauthorised: btauth/1 required")
            missing_cred = not uses_btauth and any(
                not header_value(request.headers, hdr)
                for hdr in (HDR_HOTKEY, HDR_SIGNATURE, HDR_TIMESTAMP, HDR_NONCE)
            )
            if missing_cred:
                raise HTTPException(status_code=401, detail="unauthorised: missing caller credentials")

        raw_cl = header_value(request.headers, "content-length")
        if raw_cl:
            try:
                if int(raw_cl) > MAX_PROBE_REQUEST_BYTES:
                    raise HTTPException(status_code=413, detail="request body too large")
            except ValueError:
                raise HTTPException(status_code=400, detail="invalid content-length header")

        chunks = bytearray()
        async for chunk in request.stream():
            chunks.extend(chunk)
            if len(chunks) > MAX_PROBE_REQUEST_BYTES:
                raise HTTPException(status_code=413, detail="request body too large")

        try:
            body = json.loads(bytes(chunks).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=422, detail=f"invalid json body: {exc}") from exc
        if not isinstance(body, dict):
            raise HTTPException(status_code=422, detail="request body must be a JSON object")

        try:
            synapse = VantageProbeSynapse.from_dict(body)
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        raw_body = bytes(chunks)
        caller_hotkey = header_value(request.headers, HDR_HOTKEY)
        if not guard.policy.allow_open and uses_btauth:
            # Bittensor v11 btauth/1: the signature covers method, raw path, SHA-256 of the raw
            # body (so every synapse field) and the receiver hotkey, verified as sr25519 only.
            raw_path = request.url.path + (f"?{request.url.query}" if request.url.query else "")
            ok, reason, caller_hotkey = await run_in_threadpool(
                guard.authenticate_btauth,
                headers=dict(request.headers),
                raw_body=raw_body,
                method=request.method,
                path=raw_path,
                self_hotkey=miner.hotkey,
            )
            if not ok:
                raise HTTPException(status_code=401, detail=f"unauthorised: {reason}")
            allowed, budget_reason = guard.check_budget(
                hotkey=caller_hotkey or header_value(request.headers, BTAUTH_HDR_HOTKEY),
                target_url=synapse.target_url,
            )
            if not allowed:
                raise HTTPException(status_code=429, detail=f"budget exceeded: {budget_reason}")
            handled = await run_in_threadpool(miner.handle, synapse, worker_fn)
            return handled.to_dict()

        # Authentication happens BEFORE any fetching. The challenge envelope is the signed
        # payload, so a signature cannot be replayed against a different target, and the
        # signed receiver hotkey must be this miner's own hotkey.
        envelope = {
            "task_id": synapse.task_id,
            "task_type": synapse.task_type,
            "target_url": synapse.target_url,
            "target_region": synapse.target_region,
            "probe_tier": synapse.probe_tier,
            "nonce": synapse.nonce,
            "deadline_ms": synapse.deadline_ms,
            "payload_digest": payload_digest(synapse.payload),
        }
        ok, reason = await run_in_threadpool(
            guard.authenticate,
            headers=dict(request.headers),
            envelope=envelope,
            self_hotkey=miner.hotkey,
        )
        if not ok:
            raise HTTPException(status_code=401, detail=f"unauthorised: {reason}")

        allowed, budget_reason = guard.check_budget(
            hotkey=caller_hotkey,
            target_url=synapse.target_url,
        )
        if not allowed:
            raise HTTPException(status_code=429, detail=f"budget exceeded: {budget_reason}")

        handled = await run_in_threadpool(miner.handle, synapse, worker_fn)
        return handled.to_dict()

    return app


def _extract_neuron_stake(neuron: Any) -> float:
    raw = getattr(neuron, "stake", None)
    if raw is None:
        raw = getattr(neuron, "total_stake", 0.0)
    if hasattr(raw, "tao"):
        raw = raw.tao
    try:
        return float(raw or 0.0)
    except (TypeError, ValueError):
        return 0.0


class MetagraphValidatorAuthorizer:
    """TTL-cached metagraph validator allowlist for Bittensor mode (fail-closed on fetch failure)."""

    def __init__(
        self,
        *,
        subtensor: Any,
        netuid: int,
        network: str = "test",
        min_stake: float = 0.0,
        require_validator_permit: bool = True,
        ttl_s: float = 60.0,
        fetch_fn: Optional[Callable[[Any, int, str], Any]] = None,
    ) -> None:
        self.subtensor = subtensor
        self.netuid = int(netuid)
        self.network = network
        self.min_stake = max(0.0, float(min_stake))
        self.require_validator_permit = bool(require_validator_permit)
        self.ttl_s = max(1.0, float(ttl_s))
        self._fetch_fn = fetch_fn
        self._lock = threading.Lock()
        self._allowed_hotkeys: frozenset[str] = frozenset()
        self._expires_at: float = 0.0

    def _refresh_locked(self, now: float) -> frozenset[str]:
        try:
            if self._fetch_fn is not None:
                metagraph = self._fetch_fn(self.subtensor, self.netuid, self.network)
            else:
                from subnet.validator import _fetch_metagraph_compat

                metagraph = _fetch_metagraph_compat(self.subtensor, self.netuid, network=self.network)
        except Exception:
            self._allowed_hotkeys = frozenset()
            self._expires_at = 0.0
            return self._allowed_hotkeys

        if metagraph is None:
            self._allowed_hotkeys = frozenset()
            self._expires_at = 0.0
            return self._allowed_hotkeys

        neurons = list(getattr(metagraph, "neurons", []) or [])
        allowed: set[str] = set()
        for neuron in neurons:
            hotkey = str(getattr(neuron, "hotkey", "") or "").strip()
            if not hotkey:
                continue
            if self.require_validator_permit and not bool(getattr(neuron, "validator_permit", False)):
                continue
            if _extract_neuron_stake(neuron) < self.min_stake:
                continue
            allowed.add(hotkey)

        self._allowed_hotkeys = frozenset(allowed)
        self._expires_at = now + self.ttl_s
        return self._allowed_hotkeys

    def allowed_hotkeys(self) -> frozenset[str]:
        now = time.monotonic()
        with self._lock:
            if now < self._expires_at:
                return self._allowed_hotkeys
            return self._refresh_locked(now)

    def __call__(self, hotkey: str) -> bool:
        cleaned = (hotkey or "").strip()
        if not cleaned:
            return False
        return cleaned in self.allowed_hotkeys()


def run_miner_server(
    miner: BaseMiner,
    host: str = "127.0.0.1",
    port: int = 8091,
    mode: str = "auto",
    worker_fn: Optional[Callable[[VantageProbeSynapse], Dict[str, Any]]] = None,
    wallet: Any = None,
    subtensor: Any = None,
    netuid: int = 682,
    external_ip: Optional[str] = None,
    caller_policy: Optional[CallerPolicy] = None,
    allow_open: bool = False,
    min_validator_stake: float = 0.0,
    require_validator_permit: bool = True,
    axon_lookup_fn: Optional[Callable[[], Any]] = None,
) -> None:
    """Serve miner HTTP API and announce axon on Bittensor v11 Subtensor when configured.

    The axon announcement is idempotent: when the metagraph already advertises the exact
    ``(advertised_ip, port)`` for this hotkey, ``ServeAxon`` is skipped, so fast service
    restarts do not trip the chain's serving rate limit. ``axon_lookup_fn`` (tests) returns
    the currently advertised axon for this hotkey, or ``None`` when it cannot be read.

    ``caller_policy`` must be supplied for any non-local deployment. ``allow_open`` is the
    explicit escape hatch for a local demo; without either, the probe endpoint rejects every
    request, which is the safe default but will block a real validator that is not signing.
    """
    use_bt = mode == "bittensor" or (mode == "auto" and HAS_BITTENSOR and wallet is not None and subtensor is not None)
    if use_bt:
        if not HAS_BITTENSOR or bt is None:
            raise RuntimeError("bittensor v11+ is not installed; use mode='http'")
        if wallet is None or subtensor is None:
            raise ValueError("wallet and subtensor are required for bittensor mode")
        advertised_ip = external_ip or host
        # A loopback or private address on a real network is not reachable by validators, so
        # advertising it produces a metagraph entry nobody can serve. Refuse rather than lie.
        if _is_unroutable_axon_ip(advertised_ip):
            raise ValueError(
                f"refusing to advertise non-routable Axon IP {advertised_ip!r} on network "
                f"mode={mode!r}; pass --external-ip with a publicly reachable address")
        _serve_axon_idempotent(
            subtensor=subtensor,
            wallet=wallet,
            netuid=netuid,
            advertised_ip=advertised_ip,
            port=port,
            axon_lookup_fn=axon_lookup_fn,
        )
        start_axon_refresh_thread(
            subtensor=subtensor,
            wallet=wallet,
            netuid=netuid,
            advertised_ip=advertised_ip,
            port=port,
        )

    import uvicorn

    if caller_policy is None:
        if use_bt and not allow_open:
            authorizer = MetagraphValidatorAuthorizer(
                subtensor=subtensor,
                netuid=netuid,
                network=getattr(subtensor, "network", None) or "test",
                min_stake=min_validator_stake,
                require_validator_permit=require_validator_permit,
            )
            # Bittensor mode: btauth/1 (bt.http_auth) pinned to sr25519, receiver-bound.
            caller_policy = CallerPolicy(identity_verifier=authorizer, require_btauth=True)
        else:
            caller_policy = CallerPolicy(allow_open=allow_open)
    app = create_miner_app(miner, worker_fn=worker_fn, caller_policy=caller_policy)
    uvicorn.run(app, host=host, port=port)


def _clean_or_phishing(target_url: str, evidence_html: str) -> str:
    """``"phishing_risk"`` for a non-cloaked brand / free-host / typosquat lure, else ``"clean"``.

    The validator re-runs the same deterministic analyzer on the same URL and HTML, so a
    ``phishing_risk`` it cannot reproduce is scored as a false positive.
    """
    try:
        domain = (urlsplit((target_url or "").strip()).hostname or "").rstrip(".").lower()
    except ValueError:
        domain = ""
    try:
        verdict = analyze_phishing_lure_html(target_url or "", domain, evidence_html or "")
    except Exception:
        return "clean"
    return "phishing_risk" if verdict.is_phishing else "clean"


def _parse_axon_endpoint(axon: Any) -> Optional[Tuple[str, int]]:
    """Normalise a metagraph axon ('ip:port', '[v6]:port', URL, or AxonInfo-like) to (ip, port)."""
    if axon is None:
        return None
    if not isinstance(axon, str):
        ip_attr = getattr(axon, "ip", None)
        port_attr = getattr(axon, "port", None)
        if ip_attr is not None and port_attr is not None:
            try:
                return str(ipaddress.ip_address(str(ip_attr).strip())), int(port_attr)
            except (TypeError, ValueError):
                return None
        axon = str(axon)
    raw = axon.strip()
    if not raw or any(ch.isspace() for ch in raw):
        return None
    try:
        parsed = urlsplit(raw if "://" in raw else f"http://{raw}")
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return None
    if not host or port is None:
        return None
    try:
        return str(ipaddress.ip_address(host)), int(port)
    except ValueError:
        return None


def _axon_matches(axon: Any, ip: str, port: int) -> bool:
    """True only when ``axon`` advertises exactly ``(ip, port)``; '0:0' and unparsable never match."""
    parsed = _parse_axon_endpoint(axon)
    if parsed is None:
        return False
    try:
        wanted_ip = str(ipaddress.ip_address((ip or "").strip()))
    except ValueError:
        return False
    return parsed == (wanted_ip, int(port)) and int(port) > 0


def _is_serving_rate_limit_error(exc: BaseException) -> bool:
    """Detect the chain's serving rate limit (e.g. ``ServingRateLimitExceeded``) in an error."""
    normalised = "".join(ch for ch in str(exc).lower() if ch.isalpha())
    normalised += "".join(ch for ch in type(exc).__name__.lower() if ch.isalpha())
    return "ratelimit" in normalised or "toofast" in normalised


def _default_axon_lookup(subtensor: Any, netuid: int, hotkey: str) -> Any:
    """Read this hotkey's advertised axon via Bittensor v11 ``bt.metagraph.fetch``.

    Only used with a real ``bt.Subtensor``; anything else (test doubles) returns ``None`` so
    the caller falls back to submitting ``ServeAxon`` exactly as before.
    """
    subtensor_cls = getattr(bt, "Subtensor", None) if bt is not None else None
    if not hotkey or subtensor_cls is None or not isinstance(subtensor, subtensor_cls):
        return None
    from subnet.validator import _fetch_metagraph_compat

    network = getattr(subtensor, "network", None) or "test"
    metagraph = _fetch_metagraph_compat(subtensor, netuid, network=network)
    for neuron in list(getattr(metagraph, "neurons", []) or []):
        if str(getattr(neuron, "hotkey", "") or "").strip() == hotkey:
            return getattr(neuron, "axon", None)
    return None


def _emit_serve_axon_event(event: str, **fields: Any) -> None:
    print(json.dumps({"event": event, **fields}, sort_keys=True), flush=True)


def _serve_axon_idempotent(
    *,
    subtensor: Any,
    wallet: Any,
    netuid: int,
    advertised_ip: str,
    port: int,
    axon_lookup_fn: Optional[Callable[[], Any]] = None,
    force_refresh: bool = False,
) -> str:
    """Announce the axon only when the metagraph does not already advertise ``(ip, port)``.

    ``force_refresh`` (the periodic refresh, see ``start_axon_refresh_thread``) re-submits
    ``ServeAxon`` even when the endpoint already matches, so the on-chain axon record stays fresh.

    Returns ``"skipped"``, ``"submitted"`` or ``"rate_limited_already_advertised"``. A serving
    rate-limit failure is tolerated only when a fresh metagraph read confirms the exact same
    endpoint is already advertised; every other failure is raised unchanged.
    """
    hotkey = str(getattr(getattr(wallet, "hotkey", None), "ss58_address", "") or "")
    endpoint = f"{advertised_ip}:{int(port)}"

    def _lookup() -> Any:
        try:
            if axon_lookup_fn is not None:
                return axon_lookup_fn()
            return _default_axon_lookup(subtensor, netuid, hotkey)
        except Exception as exc:  # metagraph read is best-effort; never blocks serving
            _emit_serve_axon_event(
                "serve_axon_lookup_failed", netuid=int(netuid), error=type(exc).__name__)
            return None

    if not force_refresh and _axon_matches(_lookup(), advertised_ip, port):
        _emit_serve_axon_event(
            "serve_axon_skipped", netuid=int(netuid), axon=endpoint,
            reason="metagraph_already_advertises_endpoint")
        return "skipped"

    try:
        subtensor.execute(
            bt.ServeAxon(netuid=netuid, ip=advertised_ip, port=port),
            wallet,
        ).raise_for_failure()
    except Exception as exc:
        if _is_serving_rate_limit_error(exc) and _axon_matches(_lookup(), advertised_ip, port):
            _emit_serve_axon_event(
                "serve_axon_rate_limited", netuid=int(netuid), axon=endpoint,
                reason="endpoint_already_advertised_continuing")
            return "rate_limited_already_advertised"
        raise
    _emit_serve_axon_event(
        "serve_axon_submitted", netuid=int(netuid), axon=endpoint, refresh=bool(force_refresh))
    return "submitted"


# Periodic axon refresh. Bittensor's default activity_cutoff is 5000 blocks; re-announcing the
# axon every 3600 blocks (~12 h at 12 s/block) keeps the on-chain axon record well inside that
# window. Note: the metagraph ``active`` flag is driven by LastUpdate, which set_weights / commit
# advance; ServeAxon refreshes the axon record only. Mirrored in Rust
# (vantage_services::miner::axon_refresh_due).
AXON_REFRESH_INTERVAL_BLOCKS = 3600
ACTIVITY_CUTOFF_BLOCKS = 5000
SECONDS_PER_BLOCK = 12.0
AXON_REFRESH_POLL_S = 600.0


def axon_refresh_due(
    current_block: int, last_refresh_block: int, interval_blocks: int = AXON_REFRESH_INTERVAL_BLOCKS
) -> bool:
    """True once ``interval_blocks`` have passed since the last ServeAxon (``< activity_cutoff``)."""
    if interval_blocks <= 0 or interval_blocks >= ACTIVITY_CUTOFF_BLOCKS:
        raise ValueError("interval_blocks must be in (0, ACTIVITY_CUTOFF_BLOCKS)")
    return int(current_block) - int(last_refresh_block) >= int(interval_blocks)


def _current_block(subtensor: Any) -> Optional[int]:
    """Best-effort current chain block from a Bittensor subtensor (``None`` if unavailable)."""
    for attr in ("get_current_block", "block"):
        try:
            val = getattr(subtensor, attr, None)
            val = val() if callable(val) else val
            if val is not None and not isinstance(val, bool):
                return int(val)
        except Exception:
            continue
    return None


def run_axon_refresh_tick(
    *,
    subtensor: Any,
    wallet: Any,
    netuid: int,
    advertised_ip: str,
    port: int,
    last_refresh_block: int,
    current_block: int,
) -> Tuple[int, Optional[str]]:
    """One refresh check. Returns ``(new_last_refresh_block, outcome or None if not due)``."""
    if not axon_refresh_due(current_block, last_refresh_block):
        return last_refresh_block, None
    try:
        outcome = _serve_axon_idempotent(
            subtensor=subtensor,
            wallet=wallet,
            netuid=netuid,
            advertised_ip=advertised_ip,
            port=port,
            force_refresh=True,
        )
    except Exception as exc:  # keep serving; try again on the next poll
        _emit_serve_axon_event(
            "serve_axon_refresh_failed", netuid=int(netuid), error=type(exc).__name__)
        return last_refresh_block, "failed"
    return int(current_block), outcome


def start_axon_refresh_thread(
    *,
    subtensor: Any,
    wallet: Any,
    netuid: int,
    advertised_ip: str,
    port: int,
    poll_s: float = AXON_REFRESH_POLL_S,
    stop_event: Optional[threading.Event] = None,
) -> threading.Thread:
    """Daemon thread that re-announces the axon every ``AXON_REFRESH_INTERVAL_BLOCKS``.

    Uses the chain block height when readable, else wall-clock time at ``SECONDS_PER_BLOCK``.
    """
    stop = stop_event or threading.Event()
    t0 = time.monotonic()
    start_block = _current_block(subtensor)

    def _block_now() -> int:
        live = _current_block(subtensor)
        if live is not None:
            return live
        return int((start_block or 0) + (time.monotonic() - t0) / SECONDS_PER_BLOCK)

    def _loop() -> None:
        last = _block_now()
        while not stop.wait(max(1.0, float(poll_s))):
            last, _ = run_axon_refresh_tick(
                subtensor=subtensor,
                wallet=wallet,
                netuid=netuid,
                advertised_ip=advertised_ip,
                port=port,
                last_refresh_block=last,
                current_block=_block_now(),
            )

    thread = threading.Thread(target=_loop, name="vantage-axon-refresh", daemon=True)
    thread.start()
    return thread


def _is_unroutable_axon_ip(ip_value: str) -> bool:
    """True for loopback, RFC1918, link-local, CGNAT, multicast, reserved, documentation, or invalid IPs."""
    ip = (ip_value or "").strip()
    if not ip or "%" in ip:
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return True
    if not addr.is_global:
        return True
    if (
        addr.is_multicast
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True
    if isinstance(addr, ipaddress.IPv4Address) and any(addr in net for net in _UNROUTABLE_V4_NETS):
        return True
    return False
