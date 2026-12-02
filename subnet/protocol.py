"""Protocol definitions (Synapse schemas) for miner-validator communication."""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class ChallengeSynapse:
    """Base challenge payload sent from Validator to Miner.

    When integrating with bittensor SDK, subclass `bt.Synapse` with these fields.
    """

    task_id: str
    task_type: str
    payload: Dict[str, Any]
    nonce: str
    deadline_ms: int = 5000

    # Populated by Miner
    miner_uid: Optional[int] = None
    result: Dict[str, Any] = field(default_factory=dict)
    evidence_hash: Optional[str] = None
    latency_ms: Optional[float] = None
    logs: List[str] = field(default_factory=list)
