"""Regression tests for the three audit blockers and the two weight-path findings.

These encode the vulnerabilities as tests so a future commit cannot silently reintroduce them:

* a request without validator credentials must never reach `miner.handle()`
* a miner's `rpc_calls` must never earn correctness on its own
* the proof harness must refuse to advertise an unreachable Axon address
* dev-key funding must refuse a non-local endpoint
* a weight transaction must not report itself finalised when it is only submitted
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import types
import time

import pytest
from fastapi.testclient import TestClient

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
)
from subnet.detector.drainer_parser import analyze_html
from subnet.miner import BaseMiner, create_miner_app
from subnet.validator import (
    BaseValidator,
    _normalise_weight_vector,
    _resolve_inclusion_status,
)

ROOT = Path(__file__).resolve().parent.parent


# --------------------------------------------------------------------- helpers
class StubKeypair:
    """sr25519-shaped keypair for environments without bittensor."""

    def __init__(self, ss58_address: str, secret: bytes = b"stub") -> None:
        self.ss58_address = ss58_address
        self._secret = secret

    def sign(self, payload: bytes) -> bytes:
        import hashlib
        import hmac
        return hmac.new(self._secret, payload, hashlib.sha256).digest()

    def verify(self, payload: bytes, sig: bytes) -> bool:
        import hmac
        return hmac.compare_digest(self.sign(payload), sig)


def _install_stub_verification(monkeypatch) -> None:
    import subnet.auth as auth_mod

    def _verify(hotkey, payload, signature_hex):
        try:
            sig = bytes.fromhex(signature_hex)
        except ValueError:
            return False
        return StubKeypair(hotkey).verify(payload, sig)

    monkeypatch.setattr(auth_mod, "_verify_signature", _verify)


def _envelope(task_id: str = "t-1", nonce: str = "n-1") -> dict:
    return {
        "task_id": task_id, "task_type": "probe",
        "target_url": "https://signed.example/page",
        "target_region": "APAC-ID", "probe_tier": "tier1_fast",
        "payload": {}, "nonce": nonce, "deadline_ms": 12000, "miner_uid": 1,
    }


def _headers_for(kp, env: dict, *, target_override: str | None = None,
                 ts: int | None = None, nonce_override: str | None = None,
                 payload_override: dict | None = None) -> dict:
    when = ts if ts is not None else int(time.time() * 1000)
    signed_payload = env["payload"] if payload_override is None else payload_override
    payload = canonical_request_payload(
        task_id=env["task_id"], task_type=env["task_type"],
        target_url=target_override or env["target_url"],
        target_region=env["target_region"], probe_tier=env["probe_tier"],
        nonce=env["nonce"], deadline_ms=env["deadline_ms"],
        caller_hotkey=kp.ss58_address, timestamp_ms=when,
        payload_digest=payload_digest(signed_payload),
    )
    raw = kp.sign(payload)
    return {
        HDR_HOTKEY: kp.ss58_address,
        HDR_SIGNATURE: raw.hex() if isinstance(raw, (bytes, bytearray)) else str(raw),
        HDR_TIMESTAMP: str(when),
        HDR_NONCE: nonce_override if nonce_override is not None else env["nonce"],
    }


# ----------------------------------------------------------- blocker 1: auth
def test_probe_fails_closed_without_policy() -> None:
    """A miner with no caller policy must reject every probe request."""
    client = TestClient(create_miner_app(BaseMiner(uid=1)))
    r = client.post("/probe", json=_envelope())
    assert r.status_code == 401
    assert "credential" in r.json()["detail"].lower()


def test_probe_rejects_anonymous_even_with_valid_payload() -> None:
    """Schema validity is not authentication."""
    client = TestClient(create_miner_app(BaseMiner(uid=1)))
    env = _envelope()
    assert env["task_id"] and env["target_url"]  # payload itself is well formed
    r = client.post("/probe", json=env)
    assert r.status_code == 401


def test_probe_accepts_signed_request_and_rejects_forgeries(monkeypatch) -> None:
    _install_stub_verification(monkeypatch)
    kp = StubKeypair("5AuthorisedValidator")
    policy = CallerPolicy(allowed_hotkeys=frozenset({kp.ss58_address}))
    client = TestClient(create_miner_app(BaseMiner(uid=1),
                                         caller_guard=CallerGuard(policy)))
    env = _envelope()

    # valid signature
    r = client.post("/probe", json=env, headers=_headers_for(kp, env))
    assert r.status_code == 200, r.text

    # unknown caller
    other = StubKeypair("5Attacker")
    r = client.post("/probe", json=env, headers=_headers_for(other, env))
    assert r.status_code == 401

    # signature issued for a different target (replay to another URL)
    r = client.post("/probe", json=env,
                    headers=_headers_for(kp, env, target_override="https://other.example/"))
    assert r.status_code == 401

    # stale timestamp
    r = client.post("/probe", json=env,
                    headers=_headers_for(kp, env, ts=int(time.time() * 1000) - 300_000))
    assert r.status_code == 401

    # nonce mismatch
    r = client.post("/probe", json=env,
                    headers=_headers_for(kp, env, nonce_override="nope"))
    assert r.status_code == 401


def test_open_mode_is_explicit_only() -> None:
    client = TestClient(create_miner_app(BaseMiner(uid=1),
                                         caller_policy=CallerPolicy(allow_open=True)))
    assert client.post("/probe", json=_envelope()).status_code == 200


def test_header_lookup_is_case_insensitive() -> None:
    """dict(request.headers) lowercases keys; lookups must not silently fail."""
    assert header_value({"x-vantage-hotkey": "abc"}, HDR_HOTKEY) == "abc"
    assert header_value({HDR_HOTKEY: "abc"}, HDR_HOTKEY) == "abc"
    assert header_value({}, HDR_HOTKEY) == ""


def test_rate_limit_applies_per_caller(monkeypatch) -> None:
    _install_stub_verification(monkeypatch)
    kp = StubKeypair("5RateLimited")
    policy = CallerPolicy(allowed_hotkeys=frozenset({kp.ss58_address}),
                          max_requests_per_minute=2)
    client = TestClient(create_miner_app(BaseMiner(uid=1),
                                         caller_guard=CallerGuard(policy)))
    codes = []
    for i in range(3):
        env = _envelope(task_id=f"t-{i}", nonce=f"n-{i}")
        codes.append(client.post("/probe", json=env, headers=_headers_for(kp, env)).status_code)
    assert codes[:2] == [200, 200]
    assert codes[2] == 429


# ------------------------------------------------- blocker 2: rpc_calls trust
def test_miner_rpc_calls_alone_earn_no_correctness() -> None:
    """A benign page plus forged rpc_calls must not be evidence."""
    validator = BaseValidator(hmac_secret="demo")
    validator.mark_geo_verified(30, "APAC-ID")
    miner = BaseMiner(uid=30, region="APAC-ID", hmac_secret="demo")

    benign = "<html><head><script src='app.js'></script></head><body>welcome</body></html>"
    challenge = validator.build_challenge("https://forge.example/", target_region="APAC-ID")
    response = miner.handle(challenge, lambda _s: {
        "dom_hash": analyze_html(benign).dom_hash,
        "evidence_html": benign,
        "status_code": 200,
        "status_class": "cloaked_malicious",
        "rpc_calls": [{"method": "eth_sendTransaction"},
                      {"method": "eth_signTypedData_v4"}],
        "cloaking_delta": 0.99,
    })
    obs = validator.default_scorer(response, expected_uid=30)
    assert obs.evidence_valid is False
    assert obs.correctness == 0.0


def test_inline_drainer_code_still_scores() -> None:
    """The gate must not over-correct: real inline evidence still counts."""
    validator = BaseValidator(hmac_secret="demo")
    validator.mark_geo_verified(31, "APAC-ID")
    miner = BaseMiner(uid=31, region="APAC-ID", hmac_secret="demo")

    inline = ('<html><body><script>const p="Permit2";'
              'await signTypedData(p);eth_sendTransaction({});</script></body></html>')
    challenge = validator.build_challenge("https://inline.example/", target_region="APAC-ID")
    response = miner.handle(challenge, lambda _s: {
        "dom_hash": analyze_html(inline).dom_hash,
        "evidence_html": inline,
        "status_code": 200,
        "status_class": "cloaked_malicious",
        "cloaking_delta": 0.9,
    })
    obs = validator.default_scorer(response, expected_uid=31)
    assert obs.evidence_valid is True


# ------------------------------------------------ blocker 3: Axon resolution
def _load_harness_helpers() -> dict:
    src = (ROOT / "scripts" / "run_subtensor_localnet_proof.py").read_text(encoding="utf-8")
    ns: dict = {"urlparse": __import__("urllib.parse", fromlist=["urlparse"]).urlparse,
                "socket": __import__("socket"), "Optional": __import__("typing").Optional,
                "List": __import__("typing").List}
    start = src.index("def _detect_local_lan_ip")
    end = src.index("def _emit_report")
    exec(compile(src[start:end], "<harness>", "exec"), ns)  # noqa: S102
    return ns


def test_axon_ip_never_falls_back_to_documentation_address() -> None:
    ns = _load_harness_helpers()
    assert ns["_is_unroutable_address"]("203.0.113.10") is True
    assert ns["_is_unroutable_address"]("198.51.100.7") is True
    assert ns["_is_unroutable_address"]("127.0.0.1") is True
    assert ns["_is_unroutable_address"]("8.8.8.8") is False


def test_axon_ip_refuses_loopback_on_public_network() -> None:
    ns = _load_harness_helpers()
    with pytest.raises(SystemExit):
        ns["_resolve_axon_ip"](
            types.SimpleNamespace(axon_ip="127.0.0.1", network="test"), miner_port=8091)


def test_axon_ip_allows_loopback_only_on_local() -> None:
    ns = _load_harness_helpers()
    assert ns["_resolve_axon_ip"](
        types.SimpleNamespace(axon_ip="127.0.0.1", network="local"), miner_port=8091) == "127.0.0.1"


# ------------------------------------------------------ H5: dev-key funding
def test_fund_from_alice_refuses_remote_endpoint() -> None:
    ns = _load_harness_helpers()
    with pytest.raises(SystemExit):
        ns["_assert_localnet_endpoint"]("wss://entrypoint-finney.opentensor.ai:443",
                                        network="local")
    with pytest.raises(SystemExit):
        ns["_assert_localnet_endpoint"]("ws://127.0.0.1:9944", network="test")
    # the only accepted combination
    ns["_assert_localnet_endpoint"]("ws://127.0.0.1:9944", network="local")


# ------------------------------------------------- H6: weight tx truthfulness
def test_weight_vector_is_normalised() -> None:
    assert sum(_normalise_weight_vector([0.5, 0.5])) == 65535
    assert sum(_normalise_weight_vector([0.1, 0.2, 0.3, 0.4])) == 65535
    # a vanishing weight must not be promoted to 1 (even when its fractional part beats larger weights)
    assert _normalise_weight_vector([0.9999999, 0.0000001])[1] == 0
    sub_half = _normalise_weight_vector([0.5, 0.5, 0.000007])
    assert sum(sub_half) == 65535
    assert sub_half[2] == 0
    assert _normalise_weight_vector([0.0, 0.0]) == [0, 0]


def test_weight_status_is_not_overstated() -> None:
    class Tx:
        success = True
        block_hash = None
        error = ""
        extrinsic_hash = "0xabc"

    class NoFinality:
        pass

    class WithFinality:
        def is_finalized(self, block_hash):
            return True

    submitted = _resolve_inclusion_status(subtensor=NoFinality(), tx_res=Tx(), block_hash=None)
    assert submitted["status"] == "submitted" and not submitted["included"]

    included = _resolve_inclusion_status(subtensor=NoFinality(),
                                        tx_res=Tx(), block_hash="0xblock")
    assert included["status"] == "included" and not included["finalized"]

    finalized = _resolve_inclusion_status(subtensor=WithFinality(),
                                         tx_res=Tx(), block_hash="0xblock")
    assert finalized["status"] == "finalized" and finalized["finalized"]
