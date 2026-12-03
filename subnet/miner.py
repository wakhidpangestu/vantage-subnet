"""Miner core for executing geo-vantage probes, HTTP serving, and Bittensor v11 registration."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import inspect
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from bs4 import BeautifulSoup
from fastapi import FastAPI, HTTPException, Request

from subnet.auth import (
    HDR_HOTKEY,
    CallerGuard,
    CallerPolicy,
    header_value,
    payload_digest,
)
from subnet.detector.drainer_parser import analyze_html, compute_cloaking_delta
from subnet.protocol import (
    HAS_BITTENSOR,
    VantageProbeSynapse,
    bt,
    compute_evidence_hash,
    sign_synapse,
)

EVIDENCE_HTML_MAX_CHARS = 65536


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

    return {
        "probe_timestamp_utc": probe_timestamp_utc,
        "resolved_target_ip": resolved_ip,
        "dns_answers": dns_answers,
        "tls_cert_sha256": tls_cert_sha256,
        "sandbox_mode": sandbox_mode,
    }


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


def fetch_url_compat(
    url: str,
    timeout_s: float = 5.0,
    headers: Optional[Dict[str, str]] = None,
    witness_out: Optional[Dict[str, Any]] = None,
) -> Tuple[int, str, str, List[str], Optional[str]]:
    """Invoke subnet.prober.http_prober.safe_fetch (async or sync) and normalize fields."""
    try:
        from subnet.prober.http_prober import safe_fetch
    except ImportError:
        if witness_out is not None:
            witness_out.update(_normalize_witness_fields(None, default_sandbox_mode="http_direct"))
        return 0, "", "", [], "http_prober_unavailable"

    try:
        res = safe_fetch(url, headers=headers, timeout_s=timeout_s) if headers is not None else safe_fetch(url, timeout_s=timeout_s)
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

    def _attach_beacon_token(
        self,
        out: Dict[str, Any],
        html: str,
    ) -> None:
        # Only a canary HTTP endpoint embedding the beacon meta tag can supply this token.
        token = _extract_vantage_beacon(html)
        if token is not None:
            out["beacon_token"] = token

    def _probe_playwright_readonly(self, synapse: VantageProbeSynapse) -> Dict[str, Any]:
        payload = synapse.payload or {}
        baseline_html = payload.get("baseline_html")
        baseline_status = int(payload.get("baseline_status", 200))
        timeout_s = max(1.0, min(30.0, float(synapse.deadline_ms) / 1000.0))
        trigger_wallet_prompt = bool(payload.get("trigger_wallet_prompt", False))

        try:
            from subnet.prober.browser_prober import probe_with_browser_sync

            browser_res = probe_with_browser_sync(
                synapse.target_url,
                timeout_s=timeout_s,
                allow_loopback_ports=self.allow_loopback_ports,
                trigger_wallet_prompt=trigger_wallet_prompt,
            )
        except Exception as exc:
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
        non_cloaking = [sig for sig in drainer_signals if not sig.startswith("cloaking:")]
        risk_score = max(analysis.risk_score, round(min(1.0, 0.35 * len(non_cloaking)), 6))
        is_malicious = analysis.is_malicious or bool(non_cloaking) or risk_score >= 0.40

        if isinstance(baseline_html, str):
            delta = compute_cloaking_delta(
                baseline_html,
                evidence_html,
                base_status=baseline_status,
                reg_status=status_code,
            )
        else:
            delta = risk_score if is_malicious else 0.0

        if is_malicious or delta >= 0.5:
            status_class = "cloaked_malicious"
        elif status_code in (403, 429, 503):
            status_class = "waf_blocked"
        else:
            status_class = "clean"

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
        self._attach_beacon_token(out, html)
        return out

    def default_probe(self, synapse: VantageProbeSynapse) -> Dict[str, Any]:
        """Execute HTML/HTTP probe using payload fixture, Playwright runtime, or http_prober."""
        if synapse.probe_tier == "playwright_readonly":
            return self._probe_playwright_readonly(synapse)

        payload = synapse.payload or {}
        baseline_html = payload.get("baseline_html")
        baseline_status = int(payload.get("baseline_status", 200))

        if isinstance(payload.get("html"), str):
            html = payload["html"]
            status_code = int(payload.get("status_code", 200))
            probe_dom_hash = ""
            redirect_chain = []
            error = None
            witness_meta = _normalize_witness_fields(payload, default_sandbox_mode="fixture")
        else:
            timeout_s = max(1.0, min(30.0, float(synapse.deadline_ms) / 1000.0))
            probe_headers = (
                {"X-Vantage-Nonce": synapse.nonce, "X-Vantage-Region": self.region}
                if synapse.task_type == "canary" and synapse.nonce
                else None
            )
            witness_meta = {}
            status_code, html, probe_dom_hash, redirect_chain, error = fetch_url_compat(
                synapse.target_url, timeout_s=timeout_s, headers=probe_headers, witness_out=witness_meta
            )
            witness_meta = _normalize_witness_fields(witness_meta, default_sandbox_mode="http_direct")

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
        if isinstance(baseline_html, str):
            delta = compute_cloaking_delta(
                baseline_html,
                evidence_html,
                base_status=baseline_status,
                reg_status=status_code,
            )
        else:
            delta = analysis.risk_score if analysis.is_malicious else 0.0

        if analysis.is_malicious or delta >= 0.5:
            status_class = "cloaked_malicious"
        elif status_code in (403, 429, 503):
            status_class = "waf_blocked"
        else:
            status_class = "clean"

        out: Dict[str, Any] = {
            "dom_hash": analysis.dom_hash,
            "status_class": status_class,
            "drainer_signals": analysis.signals,
            "cloaking_delta": delta,
            "risk_score": analysis.risk_score,
            "status_code": status_code,
            "redirect_chain": redirect_chain,
            "evidence_html": evidence_html,
            "rpc_calls": [],
            **witness_meta,
        }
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
        output = fn(synapse)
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
    def probe(body: Dict[str, Any], request: Request) -> Dict[str, Any]:
        try:
            synapse = VantageProbeSynapse.from_dict(body)
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        # Authentication happens BEFORE any fetching. The challenge envelope is the signed
        # payload, so a signature cannot be replayed against a different target.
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
        ok, reason = guard.authenticate(headers=dict(request.headers), envelope=envelope)
        if not ok:
            raise HTTPException(status_code=401, detail=f"unauthorised: {reason}")

        allowed, budget_reason = guard.check_budget(
            hotkey=header_value(request.headers, HDR_HOTKEY),
            target_url=synapse.target_url,
        )
        if not allowed:
            raise HTTPException(status_code=429, detail=f"budget exceeded: {budget_reason}")

        handled = miner.handle(synapse, worker_fn=worker_fn)
        return handled.to_dict()

    return app


def run_miner_server(
    miner: BaseMiner,
    host: str = "127.0.0.1",
    port: int = 8091,
    mode: str = "auto",
    worker_fn: Optional[Callable[[VantageProbeSynapse], Dict[str, Any]]] = None,
    wallet: Any = None,
    subtensor: Any = None,
    netuid: int = 1,
    external_ip: Optional[str] = None,
    caller_policy: Optional[CallerPolicy] = None,
    allow_open: bool = False,
) -> None:
    """Serve miner HTTP API and announce axon on Bittensor v11 Subtensor when configured.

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
        subtensor.execute(
            bt.ServeAxon(netuid=netuid, ip=advertised_ip, port=port),
            wallet,
        ).raise_for_failure()

    import uvicorn

    if caller_policy is None:
        caller_policy = CallerPolicy(allow_open=allow_open)
    app = create_miner_app(miner, worker_fn=worker_fn, caller_policy=caller_policy)
    uvicorn.run(app, host=host, port=port)


def _is_unroutable_axon_ip(ip_value: str) -> bool:
    """True for loopback, RFC1918, link-local, CGNAT and documentation addresses."""
    ip = (ip_value or "").strip()
    if not ip:
        return True
    non_routable_prefixes = (
        "127.", "0.", "10.", "192.168.", "169.254.", "255.",
        "203.0.113.", "198.51.100.", "192.0.2.",   # TEST-NET 1/2/3
        "100.64.", "100.65.", "100.66.", "100.67.", "100.68.", "100.69.",
    )
    if ip.startswith(non_routable_prefixes):
        return True
    if ip.startswith("172."):
        try:
            second = int(ip.split(".")[1])
        except (IndexError, ValueError):
            return True
        if 16 <= second <= 31:
            return True
    return False
