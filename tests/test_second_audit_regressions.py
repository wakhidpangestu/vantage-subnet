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


# ---------------------------------------------------------------- Audit Round 3 targeted tests
def test_axon_ip_rejects_extended_unroutable_ranges() -> None:
    for bad in (
        "::1",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "2001:db8::1",
        "::ffff:8.8.8.8",
        "::ffff:127.0.0.1",
        "100.64.0.1",
        "100.127.255.254",
        "198.18.0.1",
        "192.0.2.5",
        "224.0.0.1",
        "ff0e::1",
        "not-an-ip",
        "example.com",
    ):
        assert _is_unroutable_axon_ip(bad) is True, f"{bad} must be rejected"
    assert _is_unroutable_axon_ip("2606:4700:4700::1111") is False


def test_probe_rejects_missing_auth_before_body_and_enforces_size_cap(stub_verification) -> None:
    import asyncio
    from subnet.miner import MAX_PROBE_REQUEST_BYTES

    kp = StubKeypair("5SyncWorkerVal")
    policy = CallerPolicy(allowed_hotkeys=frozenset({kp.ss58_address}))

    def _async_using_worker(syn: VantageProbeSynapse) -> dict:
        async def _inner() -> str:
            return "<html><body><p>ok</p></body></html>"

        html = asyncio.run(_inner())
        return {
            "dom_hash": "a" * 64,
            "evidence_html": html,
            "status_class": "clean",
            "status_code": 200,
        }

    client = TestClient(create_miner_app(BaseMiner(uid=1), worker_fn=_async_using_worker, caller_policy=policy))

    # Missing auth headers must fail with 401 BEFORE JSON or schema validation (even on empty/garbage body).
    r_empty = client.post("/probe", json={})
    assert r_empty.status_code == 401
    r_garbage = client.post("/probe", content=b"<<<not json>>>", headers={"Content-Type": "application/json"})
    assert r_garbage.status_code == 401

    # Oversized body must fail with 413 on open miner or authenticated request.
    open_client = TestClient(create_miner_app(BaseMiner(uid=1), caller_policy=CallerPolicy(allow_open=True)))
    huge_body = b'{"pad":"' + (b"x" * (MAX_PROBE_REQUEST_BYTES + 128)) + b'"}'
    r_huge = open_client.post("/probe", content=huge_body, headers={"Content-Type": "application/json"})
    assert r_huge.status_code == 413

    # Signed request invoking a sync worker that calls asyncio.run() succeeds via run_in_threadpool.
    syn = _synapse(nonce="threadpool-1")
    with httpx.Client(transport=FakeTransport(client), timeout=10.0) as http_client:
        resps, _ = query_http_miners(syn, ["http://miner.local"], client=http_client, signer_keypair=kp)
    assert len(resps) == 1
    assert resps[0].status_class == "clean"


def test_caller_guard_bucket_cap_min_interval_bad_deadline_and_identity_verifier(stub_verification) -> None:
    from subnet.auth import MAX_CALLER_BUCKETS, sign_request

    kp = StubKeypair("5DynamicValidator")
    seen_queries: list[str] = []

    def _verifier(hk: str) -> bool:
        seen_queries.append(hk)
        return hk == kp.ss58_address

    policy = CallerPolicy(identity_verifier=_verifier, min_interval_ms=5000)
    guard = CallerGuard(policy)

    # Non-integer deadline_ms must never raise ValueError in authenticate().
    headers = sign_request(
        keypair=kp,
        task_id="t1",
        task_type="canary",
        target_url="https://example.com/",
        target_region="APAC-ID",
        probe_tier="tier1_fast",
        nonce="n-bad-dl",
        deadline_ms=5000,
    )
    ok, reason = guard.authenticate(
        headers=headers,
        envelope={
            "task_id": "t1",
            "task_type": "canary",
            "target_url": "https://example.com/",
            "target_region": "APAC-ID",
            "probe_tier": "tier1_fast",
            "nonce": "n-bad-dl",
            "deadline_ms": "not-an-int",
        },
    )
    assert ok is False
    assert "deadline" in reason
    assert kp.ss58_address in seen_queries

    # min_interval_ms rejects immediate second request from same hotkey.
    first_ok, _ = guard.check_budget(hotkey="5CallerA", target_url="https://a.example/")
    second_ok, second_reason = guard.check_budget(hotkey="5CallerA", target_url="https://a.example/")
    assert first_ok is True
    assert second_ok is False
    assert "interval" in second_reason

    # Bucket cap holds at MAX_CALLER_BUCKETS.
    cap_guard = CallerGuard(CallerPolicy(allow_open=True))
    for i in range(MAX_CALLER_BUCKETS + 50):
        cap_guard.check_budget(hotkey=f"5Caller{i}", target_url="https://a.example/")
    assert len(cap_guard._buckets) == MAX_CALLER_BUCKETS

    # Failing identity_verifier fails closed.
    failing_policy = CallerPolicy(identity_verifier=lambda _hk: (_ for _ in ()).throw(RuntimeError("boom")))
    assert failing_policy.is_identity_allowed("5Anyone") is False


def test_metagraph_validator_authorizer_ttl_filters_and_fail_closed(monkeypatch) -> None:
    import types
    import subnet.miner as miner_mod
    from subnet.miner import MetagraphValidatorAuthorizer

    calls = {"n": 0}
    should_fail = {"flag": False}

    def _fake_fetch(subtensor, netuid, network):
        calls["n"] += 1
        if should_fail["flag"]:
            raise RuntimeError("rpc down")
        return types.SimpleNamespace(
            neurons=[
                types.SimpleNamespace(hotkey="5ValPermitHigh", validator_permit=True, stake=1500.0),
                types.SimpleNamespace(hotkey="5ValNoPermitHigh", validator_permit=False, stake=2000.0),
                types.SimpleNamespace(hotkey="5ValPermitLow", validator_permit=True, stake=10.0),
            ]
        )

    auth = MetagraphValidatorAuthorizer(
        subtensor=object(),
        netuid=1,
        min_stake=100.0,
        require_validator_permit=True,
        ttl_s=60.0,
        fetch_fn=_fake_fetch,
    )
    assert auth("5ValPermitHigh") is True
    assert auth("5ValNoPermitHigh") is False
    assert auth("5ValPermitLow") is False
    assert calls["n"] == 1  # Cached within TTL

    # Expire cache and simulate RPC outage -> fails closed.
    auth._expires_at = 0.0
    should_fail["flag"] = True
    assert auth("5ValPermitHigh") is False

    # Verify run_miner_server wires MetagraphValidatorAuthorizer in bittensor mode when policy omitted.
    captured: dict = {}

    class _FakeSubtensor:
        network = "test"

        def execute(self, intent, wallet):
            return types.SimpleNamespace(raise_for_failure=lambda: None)

    class _FakeBt:
        class ServeAxon:
            def __init__(self, **kwargs):
                pass

    monkeypatch.setattr(miner_mod, "bt", _FakeBt)
    monkeypatch.setattr(miner_mod, "HAS_BITTENSOR", True)
    monkeypatch.setattr(
        miner_mod,
        "create_miner_app",
        lambda miner, worker_fn=None, *, caller_policy=None, caller_guard=None: captured.setdefault("policy", caller_policy) or object(),
    )
    monkeypatch.setitem(sys.modules, "uvicorn", types.SimpleNamespace(run=lambda app, host, port: None))
    miner_mod.run_miner_server(
        BaseMiner(uid=1),
        host="127.0.0.1",
        external_ip="8.8.8.8",
        port=8091,
        mode="bittensor",
        wallet=object(),
        subtensor=_FakeSubtensor(),
        min_validator_stake=500.0,
        require_validator_permit=True,
    )
    policy = captured["policy"]
    assert policy.allow_open is False
    assert isinstance(policy.identity_verifier, MetagraphValidatorAuthorizer)
    assert policy.identity_verifier.min_stake == 500.0
    assert policy.identity_verifier.require_validator_permit is True


def test_harness_caller_policy_live_probe_cohort_and_ip_checks() -> None:
    from scripts.run_subtensor_localnet_proof import _is_unroutable_address, build_parser

    src = (ROOT / "scripts" / "run_subtensor_localnet_proof.py").read_text(encoding="utf-8")
    assert "caller_policy=CallerPolicy(" in src
    assert src.count("cohort_uids=_cohort_uids(args, miner_uid)") >= 2

    parsed = build_parser().parse_args(["--cohort-uids", "1,2,3"])
    assert parsed.cohort_uids == "1,2,3"

    for bad in ("::1", "fc00::1", "fe80::1", "::ffff:8.8.8.8", "100.127.0.1", "224.0.0.1", "not-an-ip"):
        assert _is_unroutable_address(bad) is True
    assert _is_unroutable_address("8.8.8.8") is False
    assert _is_unroutable_address("2606:4700:4700::1111") is False


def test_deploy_sandbox_artifacts_hardened() -> None:
    gitattrs = (ROOT / ".gitattributes").read_text(encoding="utf-8")
    assert "*.sh text eol=lf" in gitattrs

    compose = (ROOT / "deploy" / "docker-compose.browser-sandbox.yml").read_text(encoding="utf-8")
    for required in ("SETUID", "SETGID", 'shm_size: "512m"', "HOME=/tmp", "XDG_CONFIG_HOME=/tmp", "XDG_CACHE_HOME=/tmp", "VANTAGE_REQUIRE_BROWSER_SANDBOX=1"):
        assert required in compose
    assert "VANTAGE_SANDBOX_ACTIVE=1" not in compose

    dockerfile = (ROOT / "deploy" / "Dockerfile.browser-sandbox").read_text(encoding="utf-8")
    assert "requirements.lock" in dockerfile
    assert "sed -i 's/\\r$//' /usr/local/bin/sandbox-entrypoint.sh" in dockerfile

    raw_entry = (ROOT / "deploy" / "sandbox-entrypoint.sh").read_bytes()
    assert b"\r" not in raw_entry, "sandbox-entrypoint.sh must use LF line endings"
    entry = raw_entry.decode("utf-8")
    assert "ESTABLISHED,RELATED" in entry
    assert "127.0.0.11/32" in entry
    assert "100.64.0.0/10" in entry
    assert "ip6tables -S OUTPUT" in entry
