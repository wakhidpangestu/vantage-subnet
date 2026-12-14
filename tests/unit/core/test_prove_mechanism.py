"""Keeps ``make prove-mechanism`` (``scripts/ops/prove_mechanism.py``) from bitrotting."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.ops import prove_mechanism  # noqa: E402

SCRIPT = ROOT / "scripts" / "ops" / "prove_mechanism.py"


def test_prove_mechanism_json_cli_passes_with_zero_errors() -> None:
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--json"], cwd=ROOT, capture_output=True, text=True, timeout=180
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    report = json.loads(proc.stdout)
    assert report["ok"] is True
    assert report["errors"] == []
    assert report["network_calls"] == 0
    assert report["summary"]["attacks_total"] == 15
    assert report["summary"]["attacks_neutralized"] == 15
    assert report["summary"]["max_attack_gain"] == 0.0
    assert report["summary"]["max_unit_drift"] == 0
    assert [a["id"] for a in report["attacks"]] == list(range(1, 16))
    assert all(a["passed"] for a in report["attacks"])
    burns = {a["id"]: a for a in report["attacks"] if a["metric"] == "reserve_burn_share"}
    assert burns[14]["metric_value"] == 1.0 and burns[11]["metric_value"] > 0.6
    parity = report["parity"]
    assert parity["engines"]["python"]["checksum"] == parity["reference_checksum"]
    assert parity["engines"]["python"]["unit_drift"] == 0


def test_human_report_names_every_attack_and_the_verdict() -> None:
    report = prove_mechanism.prove()
    text = prove_mechanism.render(report)
    assert "15/15 attacks neutralized" in text and "-> PASS" in text
    assert "\u2014" not in text


def test_parity_drift_is_detected() -> None:
    inputs = json.loads(prove_mechanism.FIXTURE_INPUTS.read_text(encoding="utf-8"))
    python = prove_mechanism.python_engine(inputs)
    drifted = copy.deepcopy(python)
    units = drifted["burn"][0]["units"]
    first, second = sorted(units)[:2]
    units[first] += 1
    units[second] -= 1
    assert prove_mechanism.unit_drift(python, drifted) == 2
    assert prove_mechanism.checksum(python) != prove_mechanism.checksum(drifted)
