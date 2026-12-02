"""Validator core for dispatching challenges, cooldown dedup, signature checks, and EMA scoring."""

import hashlib
import hmac
import json
import os
from pathlib import Path
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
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
    """Issues nonced probes with per-domain cooldown, signature verification, and EMA state."""

    def __init__(
        self,
        task_type: str = "live_probe",
        domain_cooldown_s: float = 600.0,
        state_path: Optional[str | Path] = None,
        hmac_secret: Optional[bytes | str] = None,
        require_signature: bool = True,
        allow_unverified_geo: bool = False,
        verified_regions: Optional[Dict[int, str]] = None,
        ema_alpha: float = 0.20,
    ) -> None:
        self.task_type = task_type
        self.domain_cooldown_s = domain_cooldown_s
        self.state_path = Path(state_path) if state_path is not None else None
        self.hmac_secret = hmac_secret
        self.require_signature = require_signature
        self.allow_unverified_geo = allow_unverified_geo
        self._verified_regions: Dict[int, str] = dict(verified_regions or {})
        self.ema_alpha = ema_alpha
        self._last_probed: Dict[str, float] = {}
        self.ema_scores: Dict[int, float] = {}
        self.weights: Dict[int, float] = {}
        self._load_state()

    def mark_geo_verified(self, uid: int, region: str) -> None:
        """Record that miner UID passed a validator canary/witness check for region."""
        self._verified_regions[int(uid)] = region.strip()
        self._save_state()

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

    def _save_state(self) -> None:
        if self.state_path is None:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "last_probed": self._last_probed,
            "ema_scores": {str(k): v for k, v in self.ema_scores.items()},
            "weights": {str(k): v for k, v in self.weights.items()},
            "verified_regions": {str(k): v for k, v in self._verified_regions.items()},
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
        """Create a fresh challenge with cryptographic nonce and tier-appropriate deadline."""
        normalize_target_host(target_url)
        nonce = hashlib.sha256(uuid.uuid4().bytes).hexdigest()[:16]
        deadline_ms = 5000 if probe_tier == "tier1_fast" else 12000
        return VantageProbeSynapse(
            task_id=str(uuid.uuid4()),
            task_type=task_type or self.task_type,
            target_url=target_url,
            target_region=target_region,
            probe_tier=probe_tier,
            payload=payload or {},
            nonce=nonce,
            deadline_ms=deadline_ms,
        )

    def verify_response(
        self,
        response: VantageProbeSynapse,
        secret: Optional[bytes | str] = None,
        keypair: Any = None,
        expected_hotkey: Optional[str] = None,
        expected_uid: Optional[int] = None,
        require_signature: Optional[bool] = None,
    ) -> bool:
        """Verify UID binding, evidence hash integrity, and cryptographic hotkey signature."""
        if expected_uid is not None and response.miner_uid != expected_uid:
            return False
        if not response.evidence_hash:
            return False
        if not hmac.compare_digest(response.evidence_hash, compute_evidence_hash(response)):
            return False

        eff_secret = secret if secret is not None else self.hmac_secret
        must_sign = self.require_signature if require_signature is None else require_signature
        if must_sign or response.signature or eff_secret is not None or keypair is not None or expected_hotkey is not None:
            return verify_synapse_signature(
                response,
                secret=eff_secret,
                keypair=keypair,
                expected_hotkey=expected_hotkey,
            )
        return True

    def default_scorer(
        self,
        resp: VantageProbeSynapse,
        *,
        expected_uid: Optional[int] = None,
        expected_hotkey: Optional[str] = None,
    ) -> MinerObservation:
        """Convert a verified miner VantageProbeSynapse into a MinerObservation."""
        bound_uid = expected_uid if expected_uid is not None else int(resp.miner_uid if resp.miner_uid is not None else -1)
        evidence_valid = bound_uid >= 0 and self.verify_response(
            resp,
            expected_uid=expected_uid,
            expected_hotkey=expected_hotkey,
        )

        claimed = (resp.claimed_region or "").strip()
        target = resp.target_region.strip()
        if claimed and claimed == target and self._verified_regions.get(bound_uid) == claimed:
            geo_score = 1.0
        elif self.allow_unverified_geo and claimed and claimed == target:
            geo_score = 0.75
        else:
            # Fail closed below GEO_GATE_THRESHOLD (0.70) for unverified or mismatched region claims.
            geo_score = 0.50

        status_class = "waf_blocked" if resp.status_class == "waf_blocked" else "ok"
        correctness = max(0.0, min(1.0, float(resp.cloaking_delta)))
        if resp.status_class == "cloaked_malicious" and resp.drainer_signals:
            correctness = max(correctness, 0.85)
        elif resp.status_class == "clean" and not resp.drainer_signals:
            correctness = max(correctness, 0.80) if resp.cloaking_delta == 0.0 else correctness

        return MinerObservation(
            uid=bound_uid,
            correctness=correctness,
            geo_score=geo_score,
            latency_ms=float(resp.latency_ms or 0.0),
            evidence_valid=evidence_valid,
            asn_tier=resp.asn_tier,
            ip_prefix_hash=resp.ip_prefix_hash,
            dom_hash=resp.dom_hash,
            status_class=status_class,
            max_latency_ms=float(resp.deadline_ms),
            region=claimed or target,
        )

    def evaluate_step(
        self,
        responses: List[VantageProbeSynapse],
        scorer_fn: Optional[Callable[[VantageProbeSynapse], MinerObservation]] = None,
        expected_bindings: Optional[List[Tuple[int, Optional[str]]]] = None,
    ) -> Dict[int, float]:
        """Score a batch of miner responses, persist EMA scores, and update normalized weights."""
        if expected_bindings is not None:
            if len(expected_bindings) != len(responses):
                raise ValueError("expected_bindings length must match responses length")
            observations = [
                self.default_scorer(resp, expected_uid=exp_uid, expected_hotkey=exp_hk)
                if scorer_fn is None
                else scorer_fn(resp)
                for resp, (exp_uid, exp_hk) in zip(responses, expected_bindings)
            ]
        else:
            fn = scorer_fn or self.default_scorer
            observations = [fn(resp) for resp in responses]

        step_ema = _compute_ema_scores(observations, previous_ema=self.ema_scores, alpha=self.ema_alpha)
        self.ema_scores.update(step_ema)
        self.weights = reward_mod.normalize_weights(self.ema_scores)
        self._save_state()
        return self.weights


def query_http_miners(
    synapse: VantageProbeSynapse,
    endpoints: List[str],
    timeout_s: Optional[float] = None,
    client: Optional[httpx.Client] = None,
) -> List[VantageProbeSynapse]:
    """Dispatch a challenge synapse to HTTP Axon endpoints and validate task_id/nonce echo."""
    eff_timeout = timeout_s if timeout_s is not None else max(2.0, synapse.deadline_ms / 1000.0 + 1.0)
    responses: List[VantageProbeSynapse] = []

    def _send(http_client: httpx.Client) -> None:
        for endpoint in endpoints:
            clean_url = endpoint.strip().rstrip("/")
            if not (clean_url.startswith("http://") or clean_url.startswith("https://")):
                raise ValueError(f"Invalid miner endpoint URL: {endpoint!r}")
            try:
                resp = http_client.post(f"{clean_url}/probe", json=synapse.to_dict())
                resp.raise_for_status()
                parsed = VantageProbeSynapse.from_dict(resp.json())
            except Exception:
                continue
            if parsed.task_id != synapse.task_id or parsed.nonce != synapse.nonce:
                continue
            responses.append(parsed)

    if client is not None:
        _send(client)
    else:
        with httpx.Client(timeout=eff_timeout) as owned_client:
            _send(owned_client)

    return responses


def run_validator_step(
    validator: BaseValidator,
    target_url: str,
    target_region: str = "APAC-ID",
    probe_tier: str = "tier2_browser",
    endpoints: Optional[List[str]] = None,
    mode: str = "auto",
    wallet: Any = None,
    subtensor: Any = None,
    metagraph: Any = None,
    netuid: int = 1,
    client: Optional[httpx.Client] = None,
    force_probe: bool = False,
) -> Tuple[List[VantageProbeSynapse], Dict[int, float]]:
    """Run one validation cycle over Bittensor Dendrite or HTTP miners and update weights."""
    if not force_probe and not validator.can_probe_target(target_url):
        return [], dict(validator.weights)

    payload: Dict[str, Any] = {}
    base_status, base_body, _, _, base_err = fetch_url_compat(target_url, timeout_s=5.0)
    if not base_err and base_status > 0 and base_body:
        payload["baseline_html"] = base_body
        payload["baseline_status"] = base_status

    challenge = validator.build_challenge(
        target_url=target_url,
        target_region=target_region,
        probe_tier=probe_tier,
        payload=payload,
    )

    use_bt = mode == "bittensor" or (
        mode == "auto" and HAS_BITTENSOR and wallet is not None and metagraph is not None
    )

    if use_bt:
        if not HAS_BITTENSOR or bt is None:
            raise RuntimeError("bittensor is not installed; use mode='http'")
        if wallet is None or metagraph is None:
            raise ValueError("wallet and metagraph are required for bittensor mode")

        dendrite = bt.dendrite(wallet=wallet)
        responses = dendrite.query(
            axons=metagraph.axons,
            synapse=challenge,
            deserialize=False,
            timeout=max(5.0, challenge.deadline_ms / 1000.0),
        )
        hotkeys = list(getattr(metagraph, "hotkeys", []))
        bound_responses: List[VantageProbeSynapse] = []
        expected_bindings: List[Tuple[int, Optional[str]]] = []
        for uid, resp in enumerate(responses):
            if not isinstance(resp, VantageProbeSynapse) or resp.nonce != challenge.nonce:
                continue
            expected_hk = str(hotkeys[uid]) if uid < len(hotkeys) else None
            bound_responses.append(resp)
            expected_bindings.append((uid, expected_hk))

        weights = validator.evaluate_step(bound_responses, expected_bindings=expected_bindings)
        if subtensor is not None and weights:
            uids = sorted(weights.keys())
            vals = [weights[u] for u in uids]
            subtensor.set_weights(
                wallet=wallet,
                netuid=netuid,
                uids=uids,
                weights=vals,
                wait_for_inclusion=False,
            )
        return bound_responses, weights

    target_endpoints = endpoints or []
    responses = query_http_miners(challenge, target_endpoints, client=client)
    weights = validator.evaluate_step(responses) if responses else dict(validator.weights)
    return responses, weights
