"""Zero-drift Python / Rust parity for the mechanism v2 upgrades.

Both engines score the same shared fixture (``tests/fixtures/mechanism_parity_inputs.json``,
compiled into the Rust binary with ``include_str!``): quality-floored reserve burn, fixed-point
weight units with deterministic UID tie-breaks, cross-prefix collusion clusters, the
false-positive trust penalty, volatile-markup detection, the blind canary kit rotation and the
axon refresh schedule. Every comparison is exact (``==``), so any rounding drift fails.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
import subprocess
import sys
from typing import Any, Dict

import pytest

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from subnet import reward  # noqa: E402
from subnet.canary import canary_expected_verdict, canary_kit_for_round, freshness_token  # noqa: E402
from subnet.detector.drainer_parser import has_volatile_markup  # noqa: E402
from subnet.miner import axon_refresh_due  # noqa: E402
from subnet.validator import _normalise_weight_vector  # noqa: E402
from tests.unit.core.test_rust_parity import _resolve_rust_binary  # noqa: E402

FIXTURE = ROOT / "tests" / "fixtures" / "mechanism_parity_inputs.json"


def _f(value: Any) -> float:
    if isinstance(value, str):
        return {"NaN": math.nan, "Infinity": math.inf, "-Infinity": -math.inf}.get(value, math.nan)
    return float(value)


def _scores(raw: Dict[str, Any]) -> Dict[int, float]:
    return {int(k): _f(v) for k, v in raw.items()}


def _int_keys(raw: Dict[str, Any]) -> Dict[int, Any]:
    return {int(k): v for k, v in raw.items()}


@pytest.fixture(scope="module")
def inputs() -> Dict[str, Any]:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def rust() -> Dict[str, Any]:
    proc = subprocess.run(
        [str(_resolve_rust_binary()), "parity-json"], check=True, capture_output=True, text=True
    )
    return json.loads(proc.stdout)["mechanism_v2_vectors"]


def test_constants_match(rust: Dict[str, Any]) -> None:
    consts = rust["constants"]
    assert consts["quality_emission_target"] == reward.QUALITY_EMISSION_TARGET == 0.60
    assert consts["reserve_burn_uid"] == reward.RESERVE_BURN_UID == 0
    assert consts["false_positive_trust_penalty"] == reward.FALSE_POSITIVE_TRUST_PENALTY == 0.50
    assert consts["weight_units"] == reward.WEIGHT_UNITS == 1_000_000


def test_reserve_burn_zero_drift(inputs: Dict[str, Any], rust: Dict[str, Any]) -> None:
    for case, r_out in zip(inputs["burn_cases"], rust["burn"]):
        out = reward.apply_reserve_burn(
            _scores(case["ema"]),
            burn_uid=case["burn_uid"],
            target=case["target"],
            any_hard_gate_pass=case["any_pass"],
        )
        assert r_out["name"] == case["name"]
        assert out.units == _int_keys(r_out["units"]), case["name"]
        assert sum(out.units.values()) == r_out["unit_sum"] == reward.WEIGHT_UNITS
        assert out.reserve_burn_share == r_out["reserve_burn_share"]
        assert out.miner_share == r_out["miner_share"]
        assert out.top_miner_score == r_out["top_miner_score"]
        assert out.burn_uid == r_out["burn_uid"]
        assert out.triggered == r_out["triggered"]


def test_fixed_point_units_and_u16_zero_drift(inputs: Dict[str, Any], rust: Dict[str, Any]) -> None:
    for case, r_out in zip(inputs["unit_cases"], rust["units"]):
        units = reward.normalize_weight_units(_scores(case["scores"]))
        assert units == _int_keys(r_out["units"]), case["name"]
        assert sum(units.values()) in (0, reward.WEIGHT_UNITS)
        ordered = [units[uid] / reward.WEIGHT_UNITS for uid in sorted(units)]
        u16 = _normalise_weight_vector(ordered, scale=65535)
        assert u16 == r_out["u16_weights"], case["name"]
        assert sum(u16) == r_out["u16_sum"]
        if any(units.values()):
            assert sum(u16) == 65535


def test_collusion_ema_and_units_zero_drift(inputs: Dict[str, Any], rust: Dict[str, Any]) -> None:
    for case, r_out in zip(inputs["observation_cases"], rust["observations"]):
        obs = [reward.MinerObservation(**o) for o in case["observations"]]
        assert reward.compute_collusion_clusters(obs) == r_out["clusters"], case["name"]
        assert reward.compute_collusion_factors(obs) == _int_keys(r_out["collusion_factors"])
        ema = reward.compute_epoch_ema(obs, previous_ema=None, alpha=0.20)
        assert ema == _int_keys(r_out["ema"]), case["name"]
        assert reward.normalize_weight_units(ema) == _int_keys(r_out["units"])


def test_volatile_markup_canary_rotation_and_axon_schedule(
    inputs: Dict[str, Any], rust: Dict[str, Any]
) -> None:
    for case, r_val in zip(inputs["volatile_markup_cases"], rust["volatile_markup"]):
        assert has_volatile_markup(case["html"]) == r_val == case["expected"], case["html"]
    for case, r_val in zip(inputs["canary_verdict_cases"], rust["canary_verdicts"]):
        assert canary_expected_verdict(case["kit"], case["region"]) == r_val, case
    assert [canary_kit_for_round(i) for i in range(10)] == rust["kit_rotation"]
    assert freshness_token("parity-token") == rust["freshness_token"]
    assert [axon_refresh_due(103_599, 100_000), axon_refresh_due(103_600, 100_000)] == rust[
        "axon_refresh_due"
    ] == [False, True]


def test_detection_skill_zero_drift(inputs: Dict[str, Any], rust: Dict[str, Any]) -> None:
    skills = [reward.detection_skill(*case) for case in inputs["skill_cases"]]
    assert skills == rust["detection_skill"]
    named = dict(zip(map(tuple, inputs["skill_cases"]), skills))
    assert named[(0, 0, 0, 0)] == named[(2, 2, 1, 1)] == reward.UNPROVEN_SKILL
    assert named[(16, 16, 4, 4)] == 1.0
    # Always clean, always malicious and a coin flip are worth nothing.
    assert named[(0, 16, 4, 4)] == named[(16, 16, 0, 4)] == named[(8, 16, 2, 4)] == 0.0


def test_golden_expected_file_matches_rust(rust: Dict[str, Any]) -> None:
    """The committed golden file (read by the TypeScript Yuma mirror test) tracks the Rust engine."""
    golden = json.loads((ROOT / "tests" / "fixtures" / "mechanism_parity_expected.json").read_text("utf-8"))
    assert golden == json.loads(json.dumps(rust))
