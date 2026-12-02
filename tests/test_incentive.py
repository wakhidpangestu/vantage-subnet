"""Unit tests for subnet protocol, miner/validator flow, and incentive math."""

from api.server import get_health_status
from simulator.yuma_sim import SimulatedMiner, run_epoch_simulation
from subnet.miner import BaseMiner
from subnet.reward import MinerObservation, score_response
from subnet.validator import BaseValidator


def test_invalid_evidence_gets_zero_score() -> None:
    obs = MinerObservation(
        uid=1,
        correctness=1.0,
        novelty=1.0,
        latency_ms=50.0,
        evidence_valid=False,
    )
    assert score_response(obs) == 0.0


def test_honest_fast_beats_sybil_and_invalid() -> None:
    miners = [
        SimulatedMiner(uid=1, label="honest", correctness=0.95, novelty=0.90, latency_ms=200.0),
        SimulatedMiner(uid=2, label="sybil", correctness=0.95, novelty=0.05, latency_ms=200.0),
        SimulatedMiner(uid=3, label="cheater", correctness=1.0, novelty=1.0, latency_ms=100.0, evidence_valid=False),
    ]
    weights = run_epoch_simulation(miners)
    assert weights[1] > weights[2]
    assert weights[3] == 0.0
    assert abs(sum(weights.values()) - 1.0) < 1e-4


def test_validator_miner_roundtrip() -> None:
    validator = BaseValidator(task_type="probe")
    challenge = validator.build_challenge(payload={"target": "example.com"})
    miner = BaseMiner(uid=7)

    response = miner.handle(challenge, lambda payload, nonce: {"target": payload["target"], "ok": True})
    assert response.miner_uid == 7
    assert response.evidence_hash is not None
    assert response.latency_ms is not None

    weights = validator.evaluate_step(
        [response],
        lambda resp: MinerObservation(
            uid=resp.miner_uid or 0,
            correctness=1.0 if resp.result.get("ok") else 0.0,
            novelty=1.0,
            latency_ms=resp.latency_ms or 0.0,
            evidence_valid=resp.evidence_hash is not None,
        ),
    )
    assert weights[7] == 1.0


def test_api_health_stub() -> None:
    health = get_health_status(netuid=12, mode="vantage")
    assert health == {"status": "ok", "netuid": 12, "mode": "vantage"}
