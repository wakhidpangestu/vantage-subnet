"""End to end over real HTTP: detection skill on blind canaries decides the pay.

Three miners open the same pages. One reports what it sees, one always says "clean" and one always
says "malicious". All three fetch the page for real, so they pass the beacon and every other gate. The
honest one sits in another region than the one the round names, and must still be paid.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
from urllib.parse import urlsplit

import pytest

from scripts.ops.attack_fixed_verdict import fix_verdict
from scripts.servers.canary_server import create_canary_app
from subnet.auth import CallerGuard, CallerPolicy
from subnet.canary import CANARY_KIT_ROTATION, CanaryBeaconRegistry
from subnet.ed25519_pure import Ed25519Keypair
from subnet.miner import BaseMiner, create_miner_app
from subnet.round_log import recompute_weights
from subnet.validator import BaseValidator, run_validator_step
from tests.e2e.test_cheater_miner_e2e import _organic_app, _serve

SECRET = "skill-e2e-beacon-secret"
HONEST, ALWAYS_CLEAN, ALWAYS_MALICIOUS = 1, 2, 3


@pytest.mark.e2e
def test_a_fixed_verdict_earns_nothing_and_an_honest_one_keeps_full_skill(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    for name in ("VANTAGE_CANARY_TEST_HOOK", "VANTAGE_CANARY_HOSTS", "VANTAGE_DB_PATH", "CHEAT_FRACTION"):
        monkeypatch.delenv(name, raising=False)
    val_kp = Ed25519Keypair.from_seed(bytes([0x31] * 32))
    keys = {uid: Ed25519Keypair.from_seed(bytes([0x40 + uid] * 32)) for uid in (1, 2, 3)}
    registry = CanaryBeaconRegistry(SECRET)
    guard = lambda: CallerGuard(CallerPolicy(allowed_hotkeys=frozenset({val_kp.hotkey})))  # noqa: E731

    with _serve(create_canary_app(beacon_secret=SECRET, registry=registry)) as canary, _serve(
        _organic_app()
    ) as organic:
        ports = tuple(int(base.rsplit(":", 1)[1]) for base in (canary, organic))
        miners = {
            uid: BaseMiner(
                uid=uid, region="APAC-SG" if uid == HONEST else "APAC-ID", ip_prefix_hash=f"pref_{uid}", keypair=key, allow_loopback_ports=ports
            )
            for uid, key in keys.items()
        }
        for uid, verdict in ((ALWAYS_CLEAN, "clean"), (ALWAYS_MALICIOUS, "cloaked_malicious")):
            miners[uid].default_probe = fix_verdict(miners[uid].default_probe, verdict)
        with _serve(create_miner_app(miners[1], caller_guard=guard())) as one, _serve(
            create_miner_app(miners[2], caller_guard=guard())
        ) as two, _serve(create_miner_app(miners[3], caller_guard=guard())) as three:
            validator = BaseValidator(
                domain_cooldown_s=0.0,
                state_path=tmp_path / "state.json",
                allow_hmac=False,
                allow_unverified_geo=False,
                round_log_dir=tmp_path / "rounds",
            )
            wallet = type("W", (), {"hotkey": val_kp})()

            def step(target: str, kit: str | None, truth: str | None = None) -> dict[int, float]:
                is_canary = kit is not None
                responses, weights = run_validator_step(
                    validator,
                    target,
                    target_region="APAC-ID",
                    probe_tier="tier1_fast",
                    endpoints=[one, two, three],
                    endpoint_bindings=[(uid, key.hotkey) for uid, key in keys.items()],
                    mode="http",
                    wallet=wallet,
                    force_probe=True,
                    task_type="canary" if is_canary else "live_probe",
                    canary_beacon_secret=SECRET if is_canary else None,
                    canary_registry=registry if is_canary else None,
                    canary_kit=kit,
                    known_truth=truth,
                )
                assert len(responses) == 3
                if is_canary:
                    # The address of a test page is one opaque name: it does not give the answer away.
                    assert all(re.fullmatch(r"/[0-9a-f]{32}", urlsplit(r.target_url).path) for r in responses)
                return weights

            for kit in CANARY_KIT_ROTATION:
                step(canary, kit)
            weights = step(f"{organic}/docs", None)
            canary_only = {uid: dict(grades) for uid, grades in validator._canary_grades.items()}

            # Real sites with a certain answer count too, so spotting the test pages is not enough.
            step(f"{organic}/docs", None, "clean")
            step(f"{organic}/metamask-airdrop-claim", None, "phishing_risk")
            step(f"{organic}/docs", None, "phishing_risk")  # the page shows no threat, so nobody is graded

    assert validator._miner_telemetry[HONEST]["geo_score"] == 1.0
    assert not validator.fabrication_penalized_uids()
    assert validator.detection_skills(keys) == {HONEST: 1.0, ALWAYS_CLEAN: 0.0, ALWAYS_MALICIOUS: 0.0}
    assert weights == {HONEST: 1.0, ALWAYS_CLEAN: 0.0, ALWAYS_MALICIOUS: 0.0}

    added = {
        uid: {kind: grades[kind][len(canary_only[uid][kind]) :] for kind in grades}
        for uid, grades in validator._canary_grades.items()
    }
    assert added == {
        HONEST: {"threat": [1], "clean": [1]},
        ALWAYS_CLEAN: {"threat": [0], "clean": [1]},
        ALWAYS_MALICIOUS: {"threat": [1], "clean": [0]},
    }

    logs = [json.loads(p.read_text()) for p in sorted((tmp_path / "rounds").glob("*.json"))]
    assert all(recompute_weights(log) == {int(k): v for k, v in log["weights"].items()} for log in logs)
    # The record survives a restart.
    reloaded = BaseValidator(state_path=tmp_path / "state.json")
    assert reloaded.detection_skills(keys) == validator.detection_skills(keys)
