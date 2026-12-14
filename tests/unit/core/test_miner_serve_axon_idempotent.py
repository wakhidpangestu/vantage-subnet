"""Idempotent ServeAxon: fast miner restarts must not crash-loop on the serving rate limit."""

from __future__ import annotations

import sys
import types

import pytest

import subnet.miner as miner_mod
from subnet.miner import (
    BaseMiner,
    _axon_matches,
    _is_serving_rate_limit_error,
    _parse_axon_endpoint,
    _serve_axon_idempotent,
)

IP = "48.193.41.41"
PORT = 8091


class _FakeBt:
    class ServeAxon:
        def __init__(self, **kwargs):
            self.kwargs = kwargs


class _Wallet:
    hotkey = types.SimpleNamespace(ss58_address="5MinerHotkey")


class _Subtensor:
    network = "test"

    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.calls: list = []

    def execute(self, intent, wallet):
        self.calls.append((intent, wallet))

        def _raise():
            if self.error is not None:
                raise self.error
            return types.SimpleNamespace(extrinsic_id="x")

        return types.SimpleNamespace(raise_for_failure=_raise)


@pytest.fixture(autouse=True)
def _fake_bt(monkeypatch):
    monkeypatch.setattr(miner_mod, "bt", _FakeBt)
    monkeypatch.setattr(miner_mod, "HAS_BITTENSOR", True)


def _serve(subtensor, lookup):
    return _serve_axon_idempotent(
        subtensor=subtensor, wallet=_Wallet(), netuid=682,
        advertised_ip=IP, port=PORT, axon_lookup_fn=lookup)


def test_parse_and_match_axon_endpoints() -> None:
    assert _parse_axon_endpoint(f"{IP}:{PORT}") == (IP, PORT)
    assert _parse_axon_endpoint("[2606:4700::1111]:8092") == ("2606:4700::1111", 8092)
    assert _parse_axon_endpoint(types.SimpleNamespace(ip=IP, port=PORT)) == (IP, PORT)
    for empty in (None, "", "0:0", "0.0.0.0", "not an axon", "host.example:8091"):
        assert _axon_matches(empty, IP, PORT) is False
    assert _axon_matches("0.0.0.0:0", "0.0.0.0", 0) is False
    assert _axon_matches(f"{IP}:{PORT}", IP, PORT) is True
    assert _axon_matches(f"{IP}:8092", IP, PORT) is False


def test_skips_serve_axon_when_metagraph_already_matches(capsys) -> None:
    subtensor = _Subtensor()
    assert _serve(subtensor, lambda: f"{IP}:{PORT}") == "skipped"
    assert subtensor.calls == []
    assert "serve_axon_skipped" in capsys.readouterr().out


@pytest.mark.parametrize("advertised", ["0:0", "0.0.0.0:0", f"{IP}:8092", "20.205.40.66:8091", None])
def test_submits_serve_axon_when_axon_differs_or_unset(advertised) -> None:
    subtensor = _Subtensor()
    assert _serve(subtensor, lambda: advertised) == "submitted"
    assert len(subtensor.calls) == 1
    intent, wallet = subtensor.calls[0]
    assert isinstance(intent, _FakeBt.ServeAxon)
    assert intent.kwargs == {"netuid": 682, "ip": IP, "port": PORT}


def test_submits_when_metagraph_lookup_raises() -> None:
    subtensor = _Subtensor()

    def _boom():
        raise ConnectionError("rpc down")

    assert _serve(subtensor, _boom) == "submitted"
    assert len(subtensor.calls) == 1


def test_rate_limited_continues_only_when_already_advertised(capsys) -> None:
    # First read is stale (0:0), the re-read after the rate-limit error shows our endpoint.
    reads = iter(["0:0", f"{IP}:{PORT}"])
    subtensor = _Subtensor(error=RuntimeError("Custom error: ServingRateLimitExceeded"))
    assert _serve(subtensor, lambda: next(reads)) == "rate_limited_already_advertised"
    assert len(subtensor.calls) == 1
    assert "serve_axon_rate_limited" in capsys.readouterr().out


def test_rate_limited_with_different_axon_still_raises() -> None:
    subtensor = _Subtensor(error=RuntimeError("ServingRateLimitExceeded"))
    with pytest.raises(RuntimeError, match="ServingRateLimitExceeded"):
        _serve(subtensor, lambda: f"{IP}:8092")


def test_non_rate_limit_failure_raises_even_if_axon_matches_on_reread() -> None:
    reads = iter([None, f"{IP}:{PORT}"])
    subtensor = _Subtensor(error=RuntimeError("InsufficientBalance"))
    with pytest.raises(RuntimeError, match="InsufficientBalance"):
        _serve(subtensor, lambda: next(reads))


def test_rate_limit_error_detection() -> None:
    assert _is_serving_rate_limit_error(RuntimeError("ServingRateLimitExceeded"))
    assert _is_serving_rate_limit_error(RuntimeError("serving rate limit exceeded"))
    assert not _is_serving_rate_limit_error(RuntimeError("InsufficientBalance"))


def test_run_miner_server_restart_does_not_resubmit(monkeypatch) -> None:
    subtensor = _Subtensor(error=AssertionError("ServeAxon must not be submitted"))
    served: list = []
    monkeypatch.setitem(
        sys.modules, "uvicorn", types.SimpleNamespace(run=lambda app, host, port: served.append(port)))
    miner_mod.run_miner_server(
        BaseMiner(uid=6),
        host="0.0.0.0",
        external_ip=IP,
        port=PORT,
        mode="bittensor",
        wallet=_Wallet(),
        subtensor=subtensor,
        netuid=682,
        axon_lookup_fn=lambda: f"{IP}:{PORT}",
    )
    assert subtensor.calls == []
    assert served == [PORT]


def test_python_dash_m_subnet_forwards_to_cli() -> None:
    import subprocess

    proc = subprocess.run(
        [sys.executable, "-m", "subnet"], capture_output=True, text=True, timeout=120, check=False)
    assert proc.returncode == 2
    assert "usage: python -m subnet.cli {miner|validator}" in proc.stdout
