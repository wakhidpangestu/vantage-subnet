"""Validator skeleton for dispatching challenges and setting weights."""

import hashlib
import uuid
from typing import Callable, Dict, List

from subnet.protocol import ChallengeSynapse
from subnet.reward import MinerObservation, compute_epoch_weights


class BaseValidator:
    """Modular validator that issues nonced challenges and scores miner replies."""

    def __init__(self, task_type: str = "generic") -> None:
        self.task_type = task_type
        self.weights: Dict[int, float] = {}

    def build_challenge(self, payload: dict, deadline_ms: int = 5000) -> ChallengeSynapse:
        """Create a fresh challenge with a cryptographic nonce."""
        nonce = hashlib.sha256(uuid.uuid4().bytes).hexdigest()[:16]
        return ChallengeSynapse(
            task_id=str(uuid.uuid4()),
            task_type=self.task_type,
            payload=payload,
            nonce=nonce,
            deadline_ms=deadline_ms,
        )

    def evaluate_step(
        self,
        responses: List[ChallengeSynapse],
        scorer_fn: Callable[[ChallengeSynapse], MinerObservation],
    ) -> Dict[int, float]:
        """Score a batch of miner responses and update normalized weights."""
        observations = [scorer_fn(resp) for resp in responses]
        self.weights = compute_epoch_weights(observations)
        return self.weights
