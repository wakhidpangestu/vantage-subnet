"""Public round logs that the portal's /verify page must reproduce, unit for unit.

``tests/fixtures/public_round_logs.json`` holds random rounds written by the validator's own code.
``web/tests/round-log.test.mjs`` recomputes the same file in TypeScript. Rewrite it after a scoring
change with ``python -m tests.unit.core.test_public_round_logs``.
"""

from __future__ import annotations

import json
from pathlib import Path
import random
from typing import Any

from scripts.ops.publish_rounds import public_log
from subnet import reward
from subnet.early_warning import HIT_UNITS, apply_pool, apply_pool_v1
from subnet.reward import MinerObservation
from subnet.round_log import ROUND_LOG_SCHEMA_V1, build_round_log, recompute_weights, settle_round

LIVE_FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "live_round_logs.json"
FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "public_round_logs.json"
ROUNDS = 60


def _observation(rng: random.Random, uid: int) -> MinerObservation:
    page = rng.choice(["a", "a", "a", "b", None])
    return MinerObservation(
        uid=uid,
        correctness=round(rng.random(), 6),
        geo_score=rng.choice([1.0, 1.0, 0.75, 0.5]),
        discovery_novelty=rng.choice([0.5, 0.75, 1.0]),
        evidence_quality=rng.choice([1.0, 0.5]),
        latency_ms=round(rng.uniform(100, 13_000), 3),
        evidence_valid=rng.random() > 0.1,
        canary_passed=rng.random() > 0.1,
        asn_tier=rng.choice(["residential", "mobile", "datacenter", "unknown"]),
        asn_verified=rng.random() > 0.3,
        ip_prefix_hash=rng.choice([f"net-{uid}", f"net-{uid}", "net-shared", None]),
        dom_hash=page and f"raw-{page}",
        structural_dom_hash=page and rng.choice([f"dom-{page}", None]),
        status_class=rng.choice(["ok", "ok", "ok", "ok", "waf_blocked"]),
        region=rng.choice(["APAC-ID", "APAC-ID", "US-DC", None]),
        false_positive=rng.random() < 0.1,
        baseline_dom_hash=rng.choice(["raw-base", None]),
        volatile_markup=rng.random() < 0.4,
        witness_digest=rng.choice([None, None, None, "witness-shared"]),
    )


def build_logs() -> list[dict[str, Any]]:
    rng = random.Random(682)
    ema: dict[int, float] = {}
    logs = []
    for epoch in range(1, ROUNDS + 1):
        uids = sorted(rng.sample(range(1, 9), rng.randint(1, 8)))
        observations = [_observation(rng, uid) for uid in uids]
        active = None if epoch % 10 == 0 else list(range(9))
        settle: dict[str, Any] = dict(
            previous_ema=dict(ema),
            ema_alpha=0.20,
            raw_overrides={uids[0]: round(rng.random(), 6)} if rng.random() < 0.2 else {},
            active_uids=active,
            reserve_burn_uid=None if epoch % 7 == 0 else 0,
            quality_emission_target=reward.QUALITY_EMISSION_TARGET,
            skill={uid: rng.choice([0.0, 0.5, 0.95, 1.0]) for uid in range(9)} if rng.random() < 0.7 else None,
        )
        ema, burn = settle_round(observations, **settle)
        weights, pool = burn.weights, None
        version_1 = settle["skill"] is None and burn.burn_uid is not None
        if rng.random() < 0.5:
            pool = {
                "settlement_sha256": "0" * 64,
                "credit": {uid: rng.randint(1, 80) * HIT_UNITS // 3 for uid in rng.sample(range(1, 9), 3)},
            }
            pool_rule = apply_pool_v1 if version_1 else apply_pool
            units = pool_rule(burn.units, pool["credit"], burn.burn_uid)
            weights = {uid: n / reward.WEIGHT_UNITS for uid, n in units.items()}
        log = build_round_log(
            epoch=epoch,
            netuid=682,
            block=epoch * 60,
            observations=observations,
            targets=["https://probe.example/"] * len(observations),
            discovery=["none"] * len(observations),
            blocklist_sha256=None,
            weights=weights,
            early_warning=pool,
            **settle,
        )
        if version_1:
            log["schema"] = ROUND_LOG_SCHEMA_V1
            del log["skill"]
        logs.append(public_log(json.loads(json.dumps(log))))
    return logs


def test_fixture_is_current_and_every_round_recomputes() -> None:
    logs = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assert logs == build_logs()
    for log in logs:
        assert recompute_weights(log) == {int(uid): w for uid, w in log["weights"].items()}
    # The rounds reach every branch the portal mirrors.
    assert any(log["skill"] for log in logs) and any(log["early_warning"] for log in logs)
    assert any(log["raw_overrides"] for log in logs) and any(log["active_uids"] is None for log in logs)
    assert any(log["schema"] == ROUND_LOG_SCHEMA_V1 and log["early_warning"] for log in logs)

    # Rounds the live validator published under version 1, with the pool on and no credit yet.
    live = json.loads(LIVE_FIXTURE.read_text(encoding="utf-8"))
    assert all(log["schema"] == ROUND_LOG_SCHEMA_V1 and log["early_warning"] for log in live)
    for log in live:
        assert recompute_weights(log) == {int(uid): w for uid, w in log["weights"].items()}


if __name__ == "__main__":
    FIXTURE.write_text(json.dumps(build_logs(), separators=(",", ":"), sort_keys=True) + "\n", encoding="utf-8")
