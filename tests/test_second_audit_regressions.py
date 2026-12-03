"""Regression tests for the second audit round (P0 wiring and P1 integrity gaps).

Each test encodes a defect that was found in the static audit and then fixed, so it cannot
silently come back:

P0-1  validator never sent credentials, so a fail-closed miner rejected the core path
P0-2  harness read a `submitted:<hash>` string the validator no longer produces, and accepted
      "submitted" as proof of finality
P0-3  the sandbox trusted an env var instead of verified network isolation
P0-4  browser routing allowed any HTTP method, so page JS could POST
P1-5  signed requests could be replayed and did not bind the payload
P1-11 the production CLI could advertise a loopback Axon address
"""
from __future__ import annotations

import os
from pathlib import Path
import sys
import time

import httpx
import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from api.server import _is_onchain_verified  # noqa: E402
from subnet.auth import (
    HDR_HOTKEY,
    HDR_NONCE,
    HDR_SIGNATURE,
    HDR_TIMESTAMP,
    CallerGuard,
    CallerPolicy,
    canonical_request_payload,
    header_value,
    payload_digest,
)  # noqa: E402
from subnet.miner import BaseMiner, _is_unroutable_axon_ip, create_miner_app  # noqa: E402
from subnet.protocol import VantageProbeSynapse  # noqa: E402
from subnet.validator import query_http_miners  # noqa: E402


class StubKeypair:
    def __init__(self, address: str, secret: bytes = b"stub") -> None:
        self.ss58_address = address
        self._secret = secret

    def sign(self, payload: bytes) -> bytes:
        import hashlib
        import hmac
        return hmac.new(self._secret, payload, hashlib.sha256).digest()

    def verify(self, payload: bytes, sig: bytes) -> bool:
        import hmac
        return hmac.compare_digest(self.sign(payload), sig)


@pytest.fixture()
def stub_verification(monkeypatch):
    import subnet.auth as auth_mod

    def _verify(hotkey, payload, signature_hex):
        try:
            sig = bytes.fromhex(signature_hex)
        except ValueError:
            return False
        return StubKeypair(hotkey).verify(payload, sig)

    monkeypatch.setattr(auth_mod, "_verify_signature", _verify)


class FakeTransport(httpx.BaseTransport):
    def __init__(self, client: TestClient) -> None:
        self._client = client

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        resp = self._client.request(
            request.method, str(request.url),
            headers=dict(request.headers), content=request.content)
        return httpx.Response(resp.status_code, headers=dict(resp.headers), content=resp.content)


def _synapse(nonce: str = "n-1", payload: dict | None = None) -> VantageProbeSynapse:
    return VantageProbeSynapse(
        task_id="task-reg", task_type="canary", target_url="https://target.example/",
        target_region="APAC-ID", probe_tier="tier1_fast",
        payload=payload or {}, nonce=nonce, deadline_ms=12000)


# ---------------------------------------------------------------- P0-1 wiring
def test_validator_signs_requests_for_a_production_policy_miner(stub_verification) -> None:
    """The core path must work with a real allowlist, not only allow_open."""
    kp = StubKeypair("5Validator")
    miner = BaseMiner(uid=5)
    policy = CallerPolicy(allowed_hotkeys=frozenset({kp.ss58_address}))
    app_client = TestClient(create_miner_app(miner, caller_guard=CallerGuard(policy)))

    synapse = _synapse()
    with httpx.Client(transport=FakeTransport(app_client), timeout=10.0) as http_client:
        responses, _ = query_http_miners(
            synapse, ["http://miner.local"], client=http_client, signer_keypair=kp)
    assert len(responses) == 1, "a signed request from an allowlisted validator must succeed"

    # And the same miner must reject an unsigned caller.
    with httpx.Client(transport=FakeTransport(app_client), timeout=10.0) as http_client:
        unsigned, _ = query_http_miners(
            synapse, ["http://miner.local"], client=http_client, signer_keypair=None)
    assert unsigned == [], "an unsigned request must not reach the miner"


def test_run_miner_server_requires_a_policy_or_explicit_open(monkeypatch) -> None:
    """run_miner_server must not silently build an unprotected app."""
    import subnet.miner as miner_mod

    captured: dict = {}

    def fake_create(miner, worker_fn=None, *, caller_policy=None, caller_guard=None):
        captured["policy"] = caller_policy
        return object()

    def fake_uvicorn_run(app, host, port):
        captured["ran"] = True

    monkeypatch.setattr(miner_mod, "create_miner_app", fake_create)
    monkeypatch.setitem(sys.modules, "uvicorn", type(
        "m", (), {"run": staticmethod(fake_uvicorn_run)}))

    miner_mod.run_miner_server(BaseMiner(uid=1), mode="http", port=0)
    policy = captured.get("policy")
    assert policy is not None, "a caller policy must always be supplied"
    assert policy.allow_open is False, "the default must be fail closed"


# ---------------------------------------------------------------- P1-5 replay
def test_replayed_signed_request_is_rejected(stub_verification) -> None:
    kp = StubKeypair("5Validator")
    policy = CallerPolicy(allowed_hotkeys=frozenset({kp.ss58_address}))
    app_client = TestClient(create_miner_app(BaseMiner(uid=1),
                                             caller_guard=CallerGuard(policy)))
    synapse = _synapse(nonce="nonce-replay")

    with httpx.Client(transport=FakeTransport(app_client), timeout=10.0) as http_client:
        first, _ = query_http_miners(synapse, ["http://miner.local"], client=http_client,
                                     signer_keypair=kp)
        second, _ = query_http_miners(synapse, ["http://miner.local"], client=http_client,
                                      signer_keypair=kp)

    assert len(first) == 1
    assert second == [], "an already-consumed nonce must not be accepted again"


def test_payload_is_bound_into_the_signature(stub_verification) -> None:
    """Changing the payload after signing must invalidate the signature."""
    kp = StubKeypair("5Validator")
    app_client = TestClient(create_miner_app(
        BaseMiner(uid=1),
        caller_guard=CallerGuard(CallerPolicy(
            allowed_hotkeys=frozenset({kp.ss58_address})))))

    synapse = _synapse(nonce="nonce-payload", payload={"html": "<html>benign</html>"})
    captured: dict = {}

    class Capturing(FakeTransport):
        def handle_request(self, request):
            captured["headers"] = dict(request.headers)
            return super().handle_request(request)

    with httpx.Client(transport=Capturing(app_client), timeout=10.0) as http_client:
        query_http_miners(synapse, ["http://miner.local"], client=http_client,
                          signer_keypair=kp)

    tampered = synapse.to_dict()
    tampered["payload"] = {"html": "<html>FORGED</html>"}
    resp = app_client.post("/probe", json=tampered, headers=captured["headers"])
    assert resp.status_code == 401, "a swapped payload must not reuse the old signature"


# ---------------------------------------------------------------- P0-2 status
def test_submitted_is_not_onchain_verified() -> None:
    base = {"network": "test", "netuid": 1, "block_number": 10}
    assert _is_onchain_verified({
        **base,
        "last_weight_tx_status": "submitted",
        "last_weight_inclusion": {"submitted": True, "included": False, "finalized": False},
    }) is False

    assert _is_onchain_verified({
        **base,
        "last_weight_tx_status": "included",
        "last_weight_inclusion": {"submitted": True, "included": True, "finalized": False},
    }) is True

    assert _is_onchain_verified({
        **base,
        "last_weight_tx_status": "finalized",
        "last_weight_inclusion": {"submitted": True, "included": True, "finalized": True},
    }) is True

    # Legacy submitted:<hash> without a block hash is not inclusion.
    assert _is_onchain_verified({**base, "last_weight_tx_status": "submitted:0xabc"}) is False


def test_harness_reads_structured_status_not_the_old_string() -> None:
    src = (ROOT / "scripts" / "run_subtensor_localnet_proof.py").read_text(encoding="utf-8")
    assert 'startswith("submitted:")' not in src, (
        "harness must not parse the retired submitted:<hash> string")
    assert "last_weight_inclusion" in src, "harness must read the structured inclusion record"
    assert "WEIGHT_TX_NOT_INCLUDED" in src, "submitted-without-inclusion must be a blocker"


# ---------------------------------------------------------------- P0-3 sandbox
def test_sandbox_env_var_alone_is_not_isolation(monkeypatch) -> None:
    import asyncio

    from subnet.prober.browser_prober import BrowserProberUnavailableError, probe_with_browser

    monkeypatch.setenv("VANTAGE_SANDBOX_ACTIVE", "1")
    monkeypatch.delenv("VANTAGE_SANDBOX_VERIFIED", raising=False)
    with pytest.raises(BrowserProberUnavailableError, match="network isolation was not verified"):
        asyncio.run(probe_with_browser("https://example.com/", settle_ms=0,
                                       require_sandbox_env=True))


def test_entrypoint_verifies_firewall_before_marking_active() -> None:
    script = (ROOT / "deploy" / "sandbox-entrypoint.sh").read_text(encoding="utf-8")
    assert "iptables -S OUTPUT" in script, "entrypoint must read rules back to verify them"
    assert "refusing to start with unverified network isolation" in script
    assert "VANTAGE_SANDBOX_VERIFIED=1" in script


# ---------------------------------------------------------------- P0-4 methods
def test_browser_prober_blocks_mutating_methods() -> None:
    from subnet.prober.browser_prober import _READONLY_METHODS

    assert "GET" in _READONLY_METHODS and "HEAD" in _READONLY_METHODS
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        assert method not in _READONLY_METHODS

    src = (ROOT / "subnet" / "prober" / "browser_prober.py").read_text(encoding="utf-8")
    assert "req_method not in _READONLY_METHODS" in src, (
        "routing must abort non-read methods at the network layer")


# ---------------------------------------------------------------- P1-11 axon
def test_axon_ip_rejects_unroutable_addresses() -> None:
    for bad in ("127.0.0.1", "10.1.2.3", "192.168.1.1", "172.16.0.5",
                "169.254.169.254", "203.0.113.10", "198.51.100.7", ""):
        assert _is_unroutable_axon_ip(bad) is True, f"{bad} must be rejected"
    for good in ("8.8.8.8", "1.1.1.1", "172.32.0.1"):
        assert _is_unroutable_axon_ip(good) is False, f"{good} must be accepted"


def test_run_miner_server_refuses_loopback_axon() -> None:
    import subnet.miner as miner_mod

    fake_subtensor = type("S", (), {"execute": lambda self, call, wallet: (_ for _ in ()).throw(
        AssertionError("must not reach the chain"))})()
    fake_wallet = object()

    class FakeBt:
        class ServeAxon:
            def __init__(self, **kwargs):
                pass

    original_bt = miner_mod.bt
    original_has = miner_mod.HAS_BITTENSOR
    miner_mod.bt = FakeBt
    miner_mod.HAS_BITTENSOR = True
    try:
        with pytest.raises(ValueError, match="non-routable Axon IP"):
            miner_mod.run_miner_server(
                BaseMiner(uid=1), host="127.0.0.1", port=8091, mode="bittensor",
                wallet=fake_wallet, subtensor=fake_subtensor)
    finally:
        miner_mod.bt = original_bt
        miner_mod.HAS_BITTENSOR = original_has
