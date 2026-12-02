"""Miner skeleton for handling validator challenges."""

import hashlib
import json
import time
from typing import Any, Callable, Dict

from subnet.protocol import ChallengeSynapse


class BaseMiner:
    """Modular miner that processes a ChallengeSynapse and attaches evidence hash."""

    def __init__(self, uid: int) -> None:
        self.uid = uid

    def handle(
        self,
        synapse: ChallengeSynapse,
        worker_fn: Callable[[Dict[str, Any], str], Dict[str, Any]],
    ) -> ChallengeSynapse:
        """Execute task logic and populate response fields with timing and hash."""
        start = time.perf_counter()
        output = worker_fn(synapse.payload, synapse.nonce)
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        canonical = json.dumps(
            {"nonce": synapse.nonce, "output": output},
            sort_keys=True,
            separators=(",", ":"),
        )
        evidence_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

        synapse.miner_uid = self.uid
        synapse.result = output
        synapse.evidence_hash = evidence_hash
        synapse.latency_ms = round(elapsed_ms, 3)
        return synapse
