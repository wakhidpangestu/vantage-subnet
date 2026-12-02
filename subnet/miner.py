"""Miner core for executing geo-vantage probes and binding cryptographic evidence."""

import hashlib
import json
import time
from typing import Any, Callable, Dict

from subnet.protocol import VantageProbeSynapse


class BaseMiner:
    """Processes a VantageProbeSynapse and attaches nonced evidence hash."""

    def __init__(
        self,
        uid: int,
        region: str = "APAC-ID",
        asn: str = "AS7713",
        asn_tier: str = "residential",
        ip_prefix_hash: str = "prefix_default",
    ) -> None:
        self.uid = uid
        self.region = region
        self.asn = asn
        self.asn_tier = asn_tier
        self.ip_prefix_hash = ip_prefix_hash

    def handle(
        self,
        synapse: VantageProbeSynapse,
        worker_fn: Callable[[VantageProbeSynapse], Dict[str, Any]],
    ) -> VantageProbeSynapse:
        """Execute task logic and populate nonced response fields and timing."""
        start = time.perf_counter()
        output = worker_fn(synapse)
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        dom_hash = str(output.get("dom_hash") or hashlib.sha256(b"").hexdigest())
        canonical = json.dumps(
            {
                "nonce": synapse.nonce,
                "target_url": synapse.target_url,
                "region": self.region,
                "asn": self.asn,
                "dom_hash": dom_hash,
                "output": output,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        evidence_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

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
        synapse.evidence_hash = evidence_hash
        synapse.latency_ms = round(elapsed_ms, 3)
        return synapse
