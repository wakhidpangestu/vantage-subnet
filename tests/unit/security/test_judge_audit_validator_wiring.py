"""Validator wiring found in the Track 1 judge audit.

* The ``vantage-validator`` CLI must register per-miner canary beacons (Stage B removed the
  miner-visible canary headers), otherwise every honest miner fails a canary round.
* A canary round with no registry must never latch the 50-epoch fabrication penalty.
* ``query_http_miners`` signs each request only once it holds a concurrency slot, so a request
  queued behind slow miners never leaves with an almost-expired ``btauth/1`` timestamp.
* A Rust miner's sr25519 signature verifies with the Bittensor SDK (cross-language interop).
"""

from __future__ import annotations

import asyncio

import httpx
import pytest

import subnet.cli as cli
import subnet.validator as validator_mod
from subnet.canary import RemoteCanaryRegistry
from subnet.protocol import HAS_BITTENSOR, VantageProbeSynapse, bt, verify_sr25519_ss58
from subnet.validator import BaseValidator, _issue_per_miner_challenges, query_http_miners


def _capture_steps(monkeypatch: pytest.MonkeyPatch) -> list[dict]:
    calls: list[dict] = []

    def _fake_step(**kwargs):
        calls.append(kwargs)
        return [], {}

    monkeypatch.setattr(cli, "run_validator_step", _fake_step)
    return calls


def test_validator_cli_wires_remote_canary_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _capture_steps(monkeypatch)
    rc = cli.validator_main(
        [
            "--mode", "http",
            "--target-url", "https://docs.example/claim",
            "--canary-url", "http://127.0.0.1:8090/kit-a",
            "--canary-beacon-secret", "beacon-secret",
            "--task-type", "canary",
            "--once",
            "--allow-unsigned",
        ]
    )
    assert rc in (0, None)
    assert len(calls) == 1
    registry = calls[0]["canary_registry"]
    assert isinstance(registry, RemoteCanaryRegistry)
    assert registry.origin_url == "http://127.0.0.1:8090"
    assert registry.beacon_secret == "beacon-secret"


def test_validator_cli_register_url_override_and_live_probe_has_no_registry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _capture_steps(monkeypatch)
    cli.validator_main(
        [
            "--mode", "http",
            "--target-url", "https://docs.example/claim",
            "--canary-url", "https://canary.example/kit-a",
            "--canary-register-url", "http://10.0.0.5:8090/ignored/path",
            "--canary-beacon-secret", "beacon-secret",
            "--once",
            "--allow-unsigned",
        ]
    )
    # --once with the default live_probe task: a live probe never carries a canary registry.
    assert calls[0]["task_type"] == "live_probe"
    assert calls[0]["canary_registry"] is None
    registry = cli._build_canary_registry(
        "http://10.0.0.5:8090/ignored/path", "https://canary.example/kit-a", "s"
    )
    assert registry.origin_url == "http://10.0.0.5:8090"


def test_validator_cli_refuses_canary_without_beacon_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _capture_steps(monkeypatch)
    monkeypatch.delenv("VANTAGE_CANARY_BEACON_SECRET", raising=False)
    with pytest.raises(SystemExit):
        cli.validator_main(
            [
                "--mode", "http",
                "--target-url", "https://docs.example/claim",
                "--canary-url", "http://127.0.0.1:8090/kit-a",
                "--once",
            ]
        )
    assert calls == []


def test_canary_round_without_registry_never_latches_fabrication_penalty() -> None:
    val = BaseValidator(task_type="canary", require_signature=False)
    syns = _issue_per_miner_challenges(
        val,
        bindings=[(7, "5HotkeyOfMinerSeven")],
        target_url="http://127.0.0.1:8090/kit-a",
        target_region="APAC-ID",
        probe_tier="tier2_browser",
        task_type="canary",
        payload={},
        canary_registry=None,
    )
    assert len(syns) == 1
    assert val._issued_challenges[syns[0].task_id]["canary_registration_failed"] is True


def test_requests_are_signed_inside_the_concurrency_slot(monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[tuple[str, str]] = []
    real_headers = validator_mod._miner_request_headers

    def _recording_headers(syn: VantageProbeSynapse, **kwargs):
        events.append(("sign", syn.task_id))
        return real_headers(syn, **kwargs)

    monkeypatch.setattr(validator_mod, "_miner_request_headers", _recording_headers)

    async def _slow_miner(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(0.05)
        events.append(("done", request.url.host))
        return httpx.Response(503)

    val = BaseValidator(require_signature=False)
    syns = [
        val.build_challenge(
            target_url="https://docs.example/claim",
            target_region="APAC-ID",
            probe_tier="tier1_fast",
            miner_uid=i,
            receiver_hotkey=f"5Hotkey{i}",
        )
        for i in range(3)
    ]
    query_http_miners(
        None,
        [f"http://miner{i}.local" for i in range(3)],
        synapses=syns,
        receiver_hotkeys=[f"5Hotkey{i}" for i in range(3)],
        async_client=httpx.AsyncClient(transport=httpx.MockTransport(_slow_miner)),
        max_concurrency=1,
    )
    kinds = [k for k, _ in events]
    # With one slot, each request is signed only after the previous one finished.
    assert kinds == ["sign", "done", "sign", "done", "sign", "done"], events


@pytest.mark.skipif(not HAS_BITTENSOR, reason="bittensor v11 SDK not installed")
def test_bittensor_sdk_verifies_rust_sr25519_signature() -> None:
    """Golden vector from ``vantage_core::btauth::Sr25519Signer::from_seed(&[0x5A; 32])``."""
    ss58 = "5FezJRgQestMaqzff7CRcxn3D4SoFWNw3SXLgfq5GX1vKGoX"
    sig = bytes.fromhex(
        "506b2b3baeb97bcee21c432fc9bfdc205325a3e1792f52a105588bf6a1823d0f"
        "04dcd10628217986a13b3f1bb2f766f8bcdb40952d6aad661abf9c6ed66bf082"
    )
    msg = b'{"probe":"rust-signed-evidence"}'
    assert verify_sr25519_ss58(ss58, msg, sig) is True
    assert verify_sr25519_ss58(ss58, msg + b" ", sig) is False
    seed_kp = bt.sp_core.Keypair.create_from_seed(bytes([0x5A] * 32))
    assert seed_kp.ss58_address == ss58

