"""Validator core for Bittensor v11 / HTTP probing, challenge binding, canary verification, and EMA pruning."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import inspect
import ipaddress
import json
import os
from pathlib import Path
import tempfile
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlparse
import uuid

import httpx

from subnet import reward as reward_mod
from subnet.miner import fetch_url_compat
from subnet.protocol import (
    HAS_BITTENSOR,
    VantageProbeSynapse,
    bt,
    compute_evidence_hash,
    verify_synapse_signature,
)
from subnet.reward import MinerObservation

VALID_STATUS_CLASSES = frozenset({"clean", "cloaked_malicious", "waf_blocked"})
VALID_CLEAN_HTTP_STATUS = frozenset({200, 301, 302, 304})


def normalize_target_host(target_url: str) -> str:
    """Normalize target URL host via IDNA punycode, lowercase, port strip, and trailing-dot strip."""
    if not isinstance(target_url, str):
        raise TypeError("target_url must be a str")
    raw = target_url.strip()
    if not raw:
        raise ValueError("target_url must not be empty")

    parsed = urlparse(raw if "://" in raw else f"http://{raw}")
    host = (parsed.hostname or "").strip().rstrip(".").lower()
    if not host:
        raise ValueError(f"Invalid target_url host: {target_url!r}")

    try:
        return host.encode("idna").decode("ascii").rstrip(".").lower()
    except UnicodeError as exc:
        raise ValueError(f"Invalid IDNA host in target_url: {target_url!r}") from exc


def compute_ip_prefix_hash(ip_addr: str) -> str:
    """Compute truncated SHA-256 hash of a /24 (IPv4) or /64 (IPv6) egress prefix."""
    addr = ipaddress.ip_address(ip_addr.strip())
    prefix_len = 24 if addr.version == 4 else 64
    network = ipaddress.ip_network(f"{addr}/{prefix_len}", strict=False)
    return hashlib.sha256(str(network).encode("utf-8")).hexdigest()[:16]


def _extract_axon_host(axon: Any) -> Optional[str]:
    """Extract host/IP from a Bittensor axon string ('ip:port', '[ipv6]:port', or host)."""
    if not isinstance(axon, str):
        return None
    raw = axon.strip()
    if not raw or any(ch.isspace() for ch in raw):
        return None
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        pass
    parsed = urlparse(raw if "://" in raw else f"http://{raw}")
    return parsed.hostname or None


def _extract_axon_ip(axon: Any) -> Optional[str]:
    """Extract normalized IPv4/IPv6 address from axon string, or None for non-IP hostnames."""
    host = _extract_axon_host(axon)
    if not host:
        return None
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return None


def _format_axon_endpoint(axon: str) -> str:
    """Format an axon string into an HTTP URL."""
    raw = axon.strip()
    if raw.startswith("http://") or raw.startswith("https://"):
        return raw
    try:
        addr = ipaddress.ip_address(raw)
        if addr.version == 6:
            return f"http://[{addr}]"
    except ValueError:
        pass
    return f"http://{raw}"


def _run_coro_sync(coro_fn: Callable[[], Any]) -> Any:
    """Run an async callable from sync code, safely bridging a running event loop if present."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro_fn())
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro_fn()).result()


def _fetch_metagraph_compat(subtensor: Any, netuid: int, network: str = "test") -> Any:
    """Fetch Bittensor metagraph supporting both sync/async test mocks and v11 async Subtensor."""
    if bt is None:
        raise RuntimeError("bittensor v11+ is not installed")

    eff_network = getattr(subtensor, "network", None) or network
    fetch_fn = bt.metagraph.fetch
    subtensor_cls = getattr(bt, "Subtensor", None)

    async def _fetch_with_async_client() -> Any:
        async with bt.Subtensor(network=eff_network) as client:
            return await bt.metagraph.fetch(client, netuid)

    # Avoid opening a blocking SyncClient loop when using the real v11 async bt.metagraph.fetch.
    is_real_async_fetch = (
        inspect.iscoroutinefunction(fetch_fn)
        and getattr(fetch_fn, "__module__", "").startswith("bittensor")
    )
    if is_real_async_fetch and (
        subtensor is None or (subtensor_cls is not None and isinstance(subtensor, subtensor_cls))
    ):
        return _run_coro_sync(_fetch_with_async_client)

    res = fetch_fn(subtensor, netuid)
    if not inspect.isawaitable(res):
        return res

    async def _await_or_reconnect() -> Any:
        try:
            return await res
        except TypeError:
            return await _fetch_with_async_client()

    return _run_coro_sync(_await_or_reconnect)


def _compute_ema_scores(
    observations: List[MinerObservation],
    previous_ema: Dict[int, float],
    alpha: float = 0.20,
) -> Dict[int, float]:
    """Use subnet.reward.compute_epoch_ema when present, else mirror its EMA logic."""
    if hasattr(reward_mod, "compute_epoch_ema"):
        return reward_mod.compute_epoch_ema(observations, previous_ema=previous_ema, alpha=alpha)

    sybil_factors = reward_mod.compute_sybil_factors(observations)
    updated: Dict[int, float] = {}
    for obs in observations:
        if not obs.canary_passed:
            updated[obs.uid] = 0.0
            continue
        raw = reward_mod.score_response(obs, sybil_factor=sybil_factors[obs.uid])
        prior = previous_ema.get(obs.uid, raw)
        updated[obs.uid] = (alpha * raw) + ((1.0 - alpha) * prior)
    return updated


class BaseValidator:
    """Issues challenge-bound probes with strict identity/geo checks, canary witness, and EMA pruning."""

    def __init__(
        self,
        task_type: str = "live_probe",
        domain_cooldown_s: float = 600.0,
        state_path: Optional[str | Path] = None,
        hmac_secret: Optional[bytes | str] = None,
        require_signature: bool = True,
        allow_hmac: Optional[bool] = None,
        allow_unverified_geo: bool = False,
        verified_regions: Optional[Dict[int, str]] = None,
        ema_alpha: float = 0.20,
    ) -> None:
        self.task_type = task_type
        self.domain_cooldown_s = domain_cooldown_s
        self.state_path = Path(state_path) if state_path is not None else None
        self.hmac_secret = hmac_secret
        self.require_signature = require_signature
        # Shared HMAC allowed only for local/demo mode when explicitly configured and not in strict keypair mode
        self.allow_hmac = (hmac_secret is not None) if allow_hmac is None else allow_hmac
        self.allow_unverified_geo = allow_unverified_geo
        self._verified_regions: Dict[int, str] = dict(verified_regions or {})
        self._observed_prefixes: Dict[int, str] = {}
        self._last_probed: Dict[str, float] = {}
        self._issued_challenges: Dict[str, Dict[str, Any]] = {}
        self.ema_alpha = ema_alpha
        self.ema_scores: Dict[int, float] = {}
        self.weights: Dict[int, float] = {}
        self.runtime_metadata: Dict[str, Any] = {
            "sdk_version": getattr(bt, "__version__", None) if bt is not None else None,
            "network": None,
            "netuid": None,
            "block_number": None,
            "last_weight_tx_status": None,
        }
        self._load_state()

    def mark_geo_verified(self, uid: int, region: str) -> None:
        """Record that miner UID passed a validator canary/witness check for region."""
        self._verified_regions[int(uid)] = region.strip()
        self._save_state()

    def verify_canary_witness(
        self,
        uid: int,
        resp: VantageProbeSynapse,
        *,
        expected_dom_hash: Optional[str] = None,
        beacon_secret: Optional[str] = None,
        expected_hotkey: Optional[str] = None,
        keypair: Any = None,
        observed_ip: Optional[str] = None,
    ) -> bool:
        """Verify miner completed a validator canary probe for its claimed region and mark geo verified."""
        if not self.verify_response(resp, expected_uid=uid, expected_hotkey=expected_hotkey, keypair=keypair):
            return False
        claimed = (resp.claimed_region or "").strip()
        if not claimed or resp.status_class not in VALID_STATUS_CLASSES:
            return False
        if expected_dom_hash is not None and resp.dom_hash != expected_dom_hash:
            return False
        if beacon_secret is not None:
            token = (resp.result or {}).get("beacon_token")
            expected_tok = hashlib.sha256(f"{resp.nonce}:{claimed}:{beacon_secret}".encode("utf-8")).hexdigest()
            if not isinstance(token, str) or not hmac.compare_digest(token, expected_tok):
                return False

        if observed_ip is not None:
            try:
                obs_addr = ipaddress.ip_address(observed_ip.strip())
            except ValueError:
                return False
            result_map = resp.result or {}
            for ip_key in ("public_ip", "egress_ip", "observed_ip"):
                claimed_ip = result_map.get(ip_key)
                if isinstance(claimed_ip, str) and claimed_ip.strip():
                    try:
                        if ipaddress.ip_address(claimed_ip.strip()) != obs_addr:
                            return False
                    except ValueError:
                        return False
            validator_observed_prefix = compute_ip_prefix_hash(str(obs_addr))
            claimed_prefix = (resp.ip_prefix_hash or "").strip()
            if claimed_prefix and not hmac.compare_digest(claimed_prefix, validator_observed_prefix):
                return False
            self._observed_prefixes[int(uid)] = validator_observed_prefix

        self.mark_geo_verified(uid, claimed)
        return True

    def _load_state(self) -> None:
        if self.state_path is None or not self.state_path.exists():
            return
        raw = json.loads(self.state_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError(f"Validator state file must contain a JSON object: {self.state_path}")
        self._last_probed = {str(k): float(v) for k, v in raw.get("last_probed", {}).items()}
        self.ema_scores = {int(k): float(v) for k, v in raw.get("ema_scores", {}).items()}
        self.weights = {int(k): float(v) for k, v in raw.get("weights", {}).items()}
        saved_regions = {int(k): str(v) for k, v in raw.get("verified_regions", {}).items()}
        for uid, reg in saved_regions.items():
            self._verified_regions.setdefault(uid, reg)
        saved_prefixes = {int(k): str(v) for k, v in raw.get("observed_prefixes", {}).items()}
        for uid, pref in saved_prefixes.items():
            self._observed_prefixes.setdefault(uid, pref)
        saved_meta = raw.get("runtime_metadata")
        if isinstance(saved_meta, dict):
            self.runtime_metadata.update(saved_meta)

    def save_state(self) -> None:
        """Persist validator cooldown, EMA, weights, geo, and runtime metadata atomically."""
        self._save_state()

    def _save_state(self) -> None:
        if self.state_path is None:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "last_probed": self._last_probed,
            "ema_scores": {str(k): v for k, v in self.ema_scores.items()},
            "weights": {str(k): v for k, v in self.weights.items()},
            "verified_regions": {str(k): v for k, v in self._verified_regions.items()},
            "observed_prefixes": {str(k): v for k, v in self._observed_prefixes.items()},
            "runtime_metadata": dict(self.runtime_metadata),
        }
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.state_path.parent),
            prefix=".vantage_state_",
            suffix=".tmp",
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, sort_keys=True, indent=2)
            os.replace(tmp_name, self.state_path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def can_probe_target(self, target_url: str, now: float | None = None) -> bool:
        """Enforce global per-domain cooldown using canonical normalized hosts."""
        host = normalize_target_host(target_url)
        ts = time.time() if now is None else now
        last = self._last_probed.get(host)
        if last is not None and (ts - last) < self.domain_cooldown_s:
            return False
        self._last_probed[host] = ts
        self._save_state()
        return True

    def build_challenge(
        self,
        target_url: str,
        target_region: str = "APAC-ID",
        probe_tier: str = "tier2_browser",
        task_type: str | None = None,
        payload: dict | None = None,
    ) -> VantageProbeSynapse:
        """Create a fresh challenge and record immutable challenge bounds."""
        normalize_target_host(target_url)
        nonce = hashlib.sha256(uuid.uuid4().bytes).hexdigest()[:16]
        deadline_ms = 5000 if probe_tier == "tier1_fast" else 12000
        eff_type = task_type or self.task_type
        task_id = str(uuid.uuid4())
        self._issued_challenges[task_id] = {
            "target_url": target_url,
            "target_region": target_region,
            "probe_tier": probe_tier,
            "deadline_ms": deadline_ms,
            "task_type": eff_type,
            "nonce": nonce,
        }
        return VantageProbeSynapse(
            task_id=task_id,
            task_type=eff_type,
            target_url=target_url,
            target_region=target_region,
            probe_tier=probe_tier,
            payload=payload or {},
            nonce=nonce,
            deadline_ms=deadline_ms,
        )

    def _challenge_constraints_match(
        self,
        response: VantageProbeSynapse,
        expected_challenge: Optional[VantageProbeSynapse] = None,
    ) -> Optional[int]:
        """Return authoritative validator deadline_ms if challenge fields match, else None."""
        issued = self._issued_challenges.get(response.task_id)
        if expected_challenge is not None:
            issued = {
                "target_url": expected_challenge.target_url,
                "target_region": expected_challenge.target_region,
                "probe_tier": expected_challenge.probe_tier,
                "deadline_ms": expected_challenge.deadline_ms,
                "task_type": expected_challenge.task_type,
                "nonce": expected_challenge.nonce,
            }
        if issued is None:
            return int(response.deadline_ms)
        if (
            response.nonce != issued["nonce"]
            or response.target_url != issued["target_url"]
            or response.target_region != issued["target_region"]
            or response.probe_tier != issued["probe_tier"]
            or response.task_type != issued["task_type"]
            or int(response.deadline_ms) != int(issued["deadline_ms"])
        ):
            return None
        return int(issued["deadline_ms"])

    def verify_response(
        self,
        response: VantageProbeSynapse,
        secret: Optional[bytes | str] = None,
        keypair: Any = None,
        expected_hotkey: Optional[str] = None,
        expected_uid: Optional[int] = None,
        require_signature: Optional[bool] = None,
        expected_challenge: Optional[VantageProbeSynapse] = None,
        allow_hmac: Optional[bool] = None,
    ) -> bool:
        """Verify challenge bounds, UID binding, evidence hash, and cryptographic signature."""
        if expected_uid is not None and response.miner_uid != expected_uid:
            return False
        if self._challenge_constraints_match(response, expected_challenge=expected_challenge) is None:
            return False
        if not response.evidence_hash:
            return False
        if not hmac.compare_digest(response.evidence_hash, compute_evidence_hash(response)):
            return False

        eff_hmac_allowed = self.allow_hmac if allow_hmac is None else allow_hmac
        eff_secret = (secret if secret is not None else self.hmac_secret) if eff_hmac_allowed else None
        must_sign = self.require_signature if require_signature is None else require_signature
        if must_sign or response.signature or eff_secret is not None or keypair is not None or expected_hotkey is not None:
            return verify_synapse_signature(
                response,
                secret=eff_secret,
                keypair=keypair,
                expected_hotkey=expected_hotkey,
                allow_hmac=eff_hmac_allowed,
            )
        return True

    def default_scorer(
        self,
        resp: VantageProbeSynapse,
        *,
        expected_uid: Optional[int] = None,
        expected_hotkey: Optional[str] = None,
        observed_latency_ms: Optional[float] = None,
        keypair: Any = None,
        allow_hmac: Optional[bool] = None,
    ) -> MinerObservation:
        """Convert a verified miner VantageProbeSynapse into a MinerObservation (fail-closed on errors)."""
        bound_uid = expected_uid if expected_uid is not None else int(resp.miner_uid if resp.miner_uid is not None else -1)
        effective_prefix = self._observed_prefixes.get(bound_uid) or resp.ip_prefix_hash
        auth_deadline = self._challenge_constraints_match(resp)
        evidence_valid = (
            bound_uid >= 0
            and auth_deadline is not None
            and resp.status_class in VALID_STATUS_CLASSES
            and self.verify_response(
                resp,
                expected_uid=expected_uid,
                expected_hotkey=expected_hotkey,
                keypair=keypair,
                allow_hmac=allow_hmac,
            )
        )

        if not evidence_valid:
            return MinerObservation(
                uid=bound_uid,
                correctness=0.0,
                geo_score=0.0,
                latency_ms=float(observed_latency_ms if observed_latency_ms is not None else (resp.latency_ms or 0.0)),
                evidence_valid=False,
                asn_tier=resp.asn_tier,
                ip_prefix_hash=effective_prefix,
                dom_hash=resp.dom_hash,
                status_class="ok",
                max_latency_ms=float(auth_deadline if auth_deadline is not None else resp.deadline_ms),
                region=(resp.claimed_region or resp.target_region),
            )

        claimed = (resp.claimed_region or "").strip()
        target = resp.target_region.strip()
        if claimed and claimed == target and self._verified_regions.get(bound_uid) == claimed:
            geo_score = 1.0
        elif self.allow_unverified_geo and claimed and claimed == target:
            geo_score = 0.75
        else:
            geo_score = 0.50

        status_class = "waf_blocked" if resp.status_class == "waf_blocked" else "ok"
        correctness = 0.0
        if resp.status_class == "cloaked_malicious" and resp.drainer_signals:
            correctness = max(0.0, min(1.0, max(float(resp.cloaking_delta), 0.85)))
        elif resp.status_class == "clean" and not resp.drainer_signals:
            http_status = int((resp.result or {}).get("status_code", 0) or 0)
            if http_status in VALID_CLEAN_HTTP_STATUS:
                correctness = 0.80 if float(resp.cloaking_delta) == 0.0 else max(0.0, min(1.0, float(resp.cloaking_delta)))

        latency_val = float(observed_latency_ms) if observed_latency_ms is not None else float(resp.latency_ms or 0.0)
        evidence_ok = (status_class == "waf_blocked") or (correctness > 0.0)
        return MinerObservation(
            uid=bound_uid,
            correctness=correctness,
            geo_score=geo_score,
            latency_ms=latency_val,
            evidence_valid=evidence_ok,
            asn_tier=resp.asn_tier,
            ip_prefix_hash=effective_prefix,
            dom_hash=resp.dom_hash,
            status_class=status_class,
            max_latency_ms=float(auth_deadline),
            region=claimed or target,
        )

    def evaluate_step(
        self,
        responses: List[VantageProbeSynapse],
        scorer_fn: Optional[Callable[[VantageProbeSynapse], MinerObservation]] = None,
        expected_bindings: Optional[List[Tuple[int, Optional[str]]]] = None,
        active_uids: Optional[Iterable[int]] = None,
        observed_latencies_ms: Optional[List[Optional[float]]] = None,
        allow_hmac: Optional[bool] = None,
    ) -> Dict[int, float]:
        """Score responses, prune off-metagraph UIDs, zero offline weights, and persist state."""
        if expected_bindings is not None:
            if len(expected_bindings) != len(responses):
                raise ValueError("expected_bindings length must match responses length")
            latencies = observed_latencies_ms or [None] * len(responses)
            observations = [
                self.default_scorer(
                    resp,
                    expected_uid=exp_uid,
                    expected_hotkey=exp_hk,
                    observed_latency_ms=obs_lat,
                    allow_hmac=allow_hmac,
                )
                if scorer_fn is None
                else scorer_fn(resp)
                for resp, (exp_uid, exp_hk), obs_lat in zip(responses, expected_bindings, latencies)
            ]
        else:
            fn = scorer_fn or self.default_scorer
            observations = [fn(resp) for resp in responses]

        responded_uids = {obs.uid for obs in observations if obs.uid >= 0}
        step_ema = _compute_ema_scores(observations, previous_ema=self.ema_scores, alpha=self.ema_alpha)

        if active_uids is not None:
            active_set = set(int(u) for u in active_uids)
            # Prune departed/deregistered UIDs from persisted state
            for stale_uid in [u for u in list(self.ema_scores.keys()) if u not in active_set]:
                self.ema_scores.pop(stale_uid, None)
                self._verified_regions.pop(stale_uid, None)
                self._observed_prefixes.pop(stale_uid, None)
            # Decay missed active UIDs and ensure offline UIDs receive 0.0 weight for this epoch
            for missed_uid in active_set - responded_uids:
                prior = self.ema_scores.get(missed_uid, 0.0)
                self.ema_scores[missed_uid] = (1.0 - self.ema_alpha) * prior
        self.ema_scores.update(step_ema)

        # Normalize strictly over eligible responded UIDs in this batch (offline miners earn 0.0)
        eligible_scores = {uid: self.ema_scores.get(uid, 0.0) for uid in responded_uids}
        if active_uids is not None:
            for missed_uid in set(int(u) for u in active_uids) - responded_uids:
                eligible_scores[missed_uid] = 0.0
        self.weights = reward_mod.normalize_weights(eligible_scores)
        self._save_state()
        return self.weights


def query_http_miners(
    synapse: VantageProbeSynapse,
    endpoints: Sequence[str],
    timeout_s: Optional[float] = None,
    client: Optional[httpx.Client] = None,
    endpoint_uids: Optional[Sequence[int]] = None,
) -> Tuple[List[VantageProbeSynapse], List[Optional[float]]]:
    """Dispatch challenge to HTTP miner endpoints and measure validator-side latencies."""
    if endpoint_uids is not None and len(endpoint_uids) != len(endpoints):
        raise ValueError("endpoint_uids length must match endpoints length")

    eff_timeout = timeout_s if timeout_s is not None else max(2.0, synapse.deadline_ms / 1000.0 + 1.0)
    responses: List[VantageProbeSynapse] = []
    latencies_ms: List[Optional[float]] = []

    def _send(http_client: httpx.Client) -> None:
        for idx, endpoint in enumerate(endpoints):
            clean_url = endpoint.strip().rstrip("/")
            if not (clean_url.startswith("http://") or clean_url.startswith("https://")):
                raise ValueError(f"Invalid miner endpoint URL: {endpoint!r}")
            start = time.perf_counter()
            try:
                resp = http_client.post(f"{clean_url}/probe", json=synapse.to_dict())
                resp.raise_for_status()
                parsed = VantageProbeSynapse.from_dict(resp.json())
            except Exception:
                continue
            elapsed = round((time.perf_counter() - start) * 1000.0, 3)
            if parsed.task_id != synapse.task_id or parsed.nonce != synapse.nonce:
                continue
            if endpoint_uids is not None and parsed.miner_uid != endpoint_uids[idx]:
                continue
            responses.append(parsed)
            latencies_ms.append(elapsed)

    if client is not None:
        _send(client)
    else:
        with httpx.Client(timeout=eff_timeout) as owned_client:
            _send(owned_client)

    return responses, latencies_ms


def run_validator_step(
    validator: BaseValidator,
    target_url: str,
    target_region: str = "APAC-ID",
    probe_tier: str = "tier2_browser",
    endpoints: Optional[Sequence[str]] = None,
    endpoint_bindings: Optional[List[Tuple[int, Optional[str]]]] = None,
    mode: str = "auto",
    wallet: Any = None,
    subtensor: Any = None,
    netuid: int = 1,
    network: str = "test",
    client: Optional[httpx.Client] = None,
    force_probe: bool = False,
    task_type: Optional[str] = None,
    canary_expected_dom_hash: Optional[str] = None,
    canary_beacon_secret: Optional[str] = None,
) -> Tuple[List[VantageProbeSynapse], Dict[int, float]]:
    """Run one validation cycle over Bittensor v11 Subtensor metagraph or HTTP endpoints."""
    if not force_probe and not validator.can_probe_target(target_url):
        return [], dict(validator.weights)

    payload: Dict[str, Any] = {}
    base_status, base_body, _, _, base_err = fetch_url_compat(target_url, timeout_s=5.0)
    if not base_err and base_status > 0 and base_body:
        payload["baseline_html"] = base_body
        payload["baseline_status"] = base_status
    if canary_beacon_secret:
        payload["canary_beacon_secret"] = canary_beacon_secret

    challenge = validator.build_challenge(
        target_url=target_url,
        target_region=target_region,
        probe_tier=probe_tier,
        task_type=task_type or validator.task_type,
        payload=payload,
    )

    use_bt = mode == "bittensor" or (mode == "auto" and HAS_BITTENSOR and wallet is not None and subtensor is not None)
    if use_bt:
        if not HAS_BITTENSOR or bt is None:
            raise RuntimeError("bittensor v11+ is not installed; use mode='http'")
        if wallet is None or subtensor is None:
            raise ValueError("wallet and subtensor are required for bittensor mode")

        metagraph = _fetch_metagraph_compat(subtensor, netuid, network=network)
        block_raw = getattr(metagraph, "block", None) if metagraph is not None else None
        validator.runtime_metadata.update(
            {
                "sdk_version": getattr(bt, "__version__", None),
                "network": network,
                "netuid": int(netuid),
                "block_number": int(block_raw) if block_raw is not None else None,
            }
        )
        if metagraph is None or not getattr(metagraph, "neurons", None):
            validator.runtime_metadata["last_weight_tx_status"] = "empty_metagraph"
            validator._save_state()
            return [], {}

        active_uids = [int(n.uid) for n in metagraph.neurons]
        served = [n for n in metagraph.neurons if _extract_axon_host(getattr(n, "axon", None))]
        bt_endpoints = [_format_axon_endpoint(str(n.axon)) for n in served]
        bt_uids = [int(n.uid) for n in served]
        bt_hotkeys = {int(n.uid): str(n.hotkey) for n in served}
        bt_observed_ips = {int(n.uid): _extract_axon_ip(n.axon) for n in served}
        for uid, obs_ip in bt_observed_ips.items():
            if obs_ip is not None:
                validator._observed_prefixes[uid] = compute_ip_prefix_hash(obs_ip)

        responses, obs_latencies = query_http_miners(
            challenge,
            bt_endpoints,
            endpoint_uids=bt_uids,
            client=client,
        )
        bindings = [(int(r.miner_uid), bt_hotkeys.get(int(r.miner_uid))) for r in responses if r.miner_uid is not None]
        if (task_type or validator.task_type) == "canary":
            for resp, (uid, hk) in zip(responses, bindings):
                validator.verify_canary_witness(
                    uid,
                    resp,
                    expected_dom_hash=canary_expected_dom_hash,
                    beacon_secret=canary_beacon_secret,
                    expected_hotkey=hk,
                    observed_ip=bt_observed_ips.get(uid),
                )

        weights = validator.evaluate_step(
            responses,
            expected_bindings=bindings,
            active_uids=active_uids,
            observed_latencies_ms=obs_latencies,
            allow_hmac=False,  # Strict hotkey signatures only on Bittensor chain
        )
        nonzero = {uid: w for uid, w in weights.items() if w > 0.0}
        if nonzero:
            try:
                tx_res = bt.set_weights(
                    netuid,
                    weights,
                    wallet=wallet,
                    network=network,
                )
            except Exception as exc:
                validator.runtime_metadata["last_weight_tx_status"] = f"error:{type(exc).__name__}"
                validator._save_state()
                raise
            tx_hash = getattr(tx_res, "extrinsic_hash", None)
            validator.runtime_metadata["last_weight_tx_status"] = f"submitted:{tx_hash}" if tx_hash else "submitted"
        else:
            validator.runtime_metadata["last_weight_tx_status"] = "skipped_zero_weights"
        validator._save_state()
        return responses, weights

    target_endpoints = list(endpoints or [])
    req_uids = [b[0] for b in endpoint_bindings] if endpoint_bindings is not None else None
    responses, obs_latencies = query_http_miners(
        challenge,
        target_endpoints,
        endpoint_uids=req_uids,
        client=client,
    )
    if endpoint_bindings is not None:
        hk_map = dict(endpoint_bindings)
        bindings = [(int(r.miner_uid), hk_map.get(int(r.miner_uid))) for r in responses if r.miner_uid is not None]
        active = [b[0] for b in endpoint_bindings]
    else:
        bindings = [(int(r.miner_uid), None) for r in responses if r.miner_uid is not None]
        active = None

    if (task_type or validator.task_type) == "canary":
        for resp, (uid, hk) in zip(responses, bindings):
            validator.verify_canary_witness(
                uid,
                resp,
                expected_dom_hash=canary_expected_dom_hash,
                beacon_secret=canary_beacon_secret,
                expected_hotkey=hk,
            )

    weights = (
        validator.evaluate_step(
            responses,
            expected_bindings=bindings if bindings else None,
            active_uids=active,
            observed_latencies_ms=obs_latencies,
        )
        if responses
        else dict(validator.weights)
    )
    return responses, weights
