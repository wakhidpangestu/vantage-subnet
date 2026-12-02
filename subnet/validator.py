"""Validator core for dispatching geo-vantage challenges, cooldown dedup, and scoring."""

import hashlib
import time
import uuid
from typing import Callable, Dict, List
from urllib.parse import urlparse

from subnet.protocol import VantageProbeSynapse
from subnet.reward import MinerObservation, compute_epoch_weights


class BaseValidator:
    """Issues nonced probes with per-domain rate-limit cooldown and evaluates responses."""

    def __init__(self, task_type: str = "live_probe", domain_cooldown_s: float = 600.0) -> None:
        self.task_type = task_type
        self.domain_cooldown_s = domain_cooldown_s
        self._last_probed: Dict[str, float] = {}
        self.ema_scores: Dict[int, float] = {}
        self.weights: Dict[int, float] = {}

    def can_probe_target(self, target_url: str, now: float | None = None) -> bool:
        """Enforce global per-domain cooldown across validator cohorts."""
        host = urlparse(target_url).netloc.lower() or target_url.lower()
        ts = time.time() if now is None else now
        last = self._last_probed.get(host)
        if last is not None and (ts - last) < self.domain_cooldown_s:
            return False
        self._last_probed[host] = ts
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

    def evaluate_step(
        self,
        responses: List[VantageProbeSynapse],
        scorer_fn: Callable[[VantageProbeSynapse], MinerObservation],
    ) -> Dict[int, float]:
        """Score a batch of miner responses and update normalized weights."""
        observations = [scorer_fn(resp) for resp in responses]
        self.weights = compute_epoch_weights(observations, previous_ema=self.ema_scores)
        return self.weights
