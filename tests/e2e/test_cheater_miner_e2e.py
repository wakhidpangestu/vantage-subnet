"""End-to-end: an honest miner vs a ``--cheat-fraction 0.5`` miner over real HTTP.

Real uvicorn servers on loopback: a validator-controlled canary origin (header-less, per-miner
beacon registry), an organic origin, and two miners behind production caller auth (validator
allowlist + receiver-bound signed requests). The validator runs ``run_validator_step`` rounds
(canary + organic) with per-miner challenges dispatched in parallel over ``httpx.AsyncClient``.

The cheater skips half of its probes and answers them with a fabricated clean page. It cannot
tell canaries from organic targets, so its first fabricated canary answer is caught, its
(uid, hotkey) is held at the canary reset, and it ends at weight 0.000 while the honest miner
takes the whole weight.
"""

from __future__ import annotations

import contextlib
import socket
import threading
import time
from typing import Iterator

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
import pytest
import uvicorn

from scripts.servers.canary_server import create_canary_app
from subnet.auth import CallerGuard, CallerPolicy
from subnet.canary import CanaryBeaconRegistry
from subnet.ed25519_pure import Ed25519Keypair
from subnet.miner import BaseMiner, create_miner_app
from subnet.validator import BaseValidator, run_validator_step

ORGANIC_HTML = (
    "<!doctype html><html><head><title>Docs</title></head>"
    "<body><main><h1>Protocol docs</h1><p>Read-only reference.</p></main></body></html>"
)
BEACON_SECRET = "cheater-e2e-beacon-secret"
ROUNDS = 6


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@contextlib.contextmanager
def _serve(app: object) -> Iterator[str]:
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", access_log=False))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10.0
    while not server.started:
        if time.monotonic() >= deadline or not thread.is_alive():
            server.should_exit = True
            raise RuntimeError("uvicorn test server failed to start")
        time.sleep(0.05)
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


def _organic_app() -> FastAPI:
    app = FastAPI()

    @app.get("/{path:path}", response_class=HTMLResponse)
    def page(path: str) -> HTMLResponse:
        return HTMLResponse(ORGANIC_HTML)

    return app


@pytest.mark.e2e
def test_cheater_miner_fraction_05_gets_zero_and_decays(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    # Production defaults: no canary test hook, no canary host list, so miners see canaries and
    # organic targets exactly the same way.
    monkeypatch.delenv("VANTAGE_CANARY_TEST_HOOK", raising=False)
    monkeypatch.delenv("VANTAGE_CANARY_HOSTS", raising=False)
    monkeypatch.delenv("VANTAGE_CHEAT_FRACTION", raising=False)
    monkeypatch.delenv("CHEAT_FRACTION", raising=False)
    monkeypatch.delenv("VANTAGE_DB_PATH", raising=False)

    val_kp = Ed25519Keypair.from_seed(bytes([0x11] * 32))
    honest_kp = Ed25519Keypair.from_seed(bytes([0x21] * 32))
    cheat_kp = Ed25519Keypair.from_seed(bytes([0x22] * 32))
    registry = CanaryBeaconRegistry(BEACON_SECRET)

    with _serve(create_canary_app(beacon_secret=BEACON_SECRET, registry=registry)) as canary_base, _serve(
        _organic_app()
    ) as organic_base:
        loopback_ports = (int(canary_base.rsplit(":", 1)[1]), int(organic_base.rsplit(":", 1)[1]))
        policy = CallerPolicy(allowed_hotkeys=frozenset({val_kp.hotkey}))
        honest = BaseMiner(
            uid=1, region="APAC-ID", ip_prefix_hash="pref_honest", keypair=honest_kp,
            allow_loopback_ports=loopback_ports, cheat_fraction=0.0,
        )
        cheater = BaseMiner(
            uid=2, region="APAC-ID", ip_prefix_hash="pref_cheater", keypair=cheat_kp,
            allow_loopback_ports=loopback_ports, cheat_fraction=0.5,
        )
        assert honest.cheat_fraction == 0.0 and cheater.cheat_fraction == 0.5

        with _serve(create_miner_app(honest, caller_guard=CallerGuard(policy))) as honest_ep, _serve(
            create_miner_app(cheater, caller_guard=CallerGuard(policy))
        ) as cheat_ep:
            validator = BaseValidator(
                task_type="live_probe",
                domain_cooldown_s=0.0,
                state_path=tmp_path / "validator_state.json",
                allow_hmac=False,
                allow_unverified_geo=False,
            )
            wallet = type("W", (), {"hotkey": val_kp})()
            endpoints = [honest_ep, cheat_ep]
            bindings = [(1, honest_kp.hotkey), (2, cheat_kp.hotkey)]

            cheater_ema: list[float] = []
            honest_ema: list[float] = []
            weights: dict[int, float] = {}
            for rnd in range(ROUNDS):
                for task_type, target in (
                    ("canary", f"{canary_base}/permit2-kit"),
                    ("live_probe", f"{organic_base}/docs/round-{rnd}"),
                ):
                    responses, weights = run_validator_step(
                        validator,
                        target,
                        target_region="APAC-ID",
                        probe_tier="tier1_fast",
                        endpoints=endpoints,
                        endpoint_bindings=bindings,
                        mode="http",
                        wallet=wallet,
                        force_probe=True,
                        task_type=task_type,
                        canary_beacon_secret=BEACON_SECRET if task_type == "canary" else None,
                        canary_registry=registry if task_type == "canary" else None,
                    )
                    # Both miners answered their own per-miner challenge every step.
                    assert sorted(int(r.miner_uid) for r in responses) == [1, 2]
                    assert len({r.nonce for r in responses}) == 2
                    cheater_ema.append(float(validator.ema_scores.get(2, 0.0)))
                    honest_ema.append(float(validator.ema_scores.get(1, 0.0)))

    # The cheater skipped exactly half of its probes (deterministic schedule) ...
    assert cheater.cheated_probes == ROUNDS  # 2 * ROUNDS probes at fraction 0.5
    assert honest.cheated_probes == 0
    # ... was caught fabricating a canary and held at the canary reset ...
    assert 2 in validator.fabrication_penalized_uids()
    assert validator.region_claim_status[2] == "canary_failed"
    # ... so its EMA never rises and ends at zero, and its normalized weight is 0.000.
    assert all(b <= a for a, b in zip(cheater_ema, cheater_ema[1:])), cheater_ema
    assert cheater_ema[-1] == 0.0
    assert weights[2] == 0.0
    assert f"{weights[2]:.3f}" == "0.000"
    # The honest miner keeps geo trust and takes (essentially) the whole weight.
    assert validator._verified_regions[1] == "APAC-ID"
    assert honest_ema[-1] > 0.0
    assert weights[1] > 0.9
    assert sum(weights.values()) == pytest.approx(1.0, abs=1e-9)
