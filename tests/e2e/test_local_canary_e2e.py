"""Local simulated multi-vantage canary and HTTP multi-miner E2E smoke tests."""

import asyncio
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import sys
from typing import Dict

from bs4 import BeautifulSoup
from fastapi.testclient import TestClient
import httpx
import pytest

from scripts.servers.canary_server import app as canary_app, create_canary_app
from scripts.ops.export_audit_bundle import build_audit_bundle
from subnet.detector.drainer_parser import analyze_html
from subnet.miner import BaseMiner, create_miner_app
from subnet.protocol import VantageProbeSynapse, compute_evidence_hash, sign_synapse
from subnet.prober.http_prober import SSRFBlockedError, safe_fetch
from subnet.reward import WEIGHT_UNITS
from subnet.validator import BaseValidator, query_http_miners, run_validator_step
from subnet.auth import CallerPolicy

CANARY_URL = "http://127.0.0.1:8090/"
CANARY_PORT = 8090
HMAC_SECRET = "vantage-e2e-hmac-secret"
BEACON_SECRET = "vantage-e2e-beacon-secret"


class _MultiEndpointTransport(httpx.BaseTransport):
    """Sync httpx transport routing miner hostnames to distinct in-process FastAPI apps."""

    def __init__(self, clients: Dict[str, TestClient]) -> None:
        self._clients = clients

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        client = self._clients[request.url.host]
        path = request.url.raw_path.decode("ascii")
        res = client.request(
            request.method,
            path,
            headers=dict(request.headers),
            content=request.content,
        )
        return httpx.Response(status_code=res.status_code, headers=res.headers, content=res.content)


def _extract_vantage_beacon(html: str) -> str | None:
    soup = BeautifulSoup(html, "html.parser")
    tag = soup.find("meta", attrs={"name": "vantage-beacon"})
    if tag is None:
        return None
    content = tag.get("content")
    return content.strip() if isinstance(content, str) and content.strip() else None


def _make_canary_worker(
    miner: BaseMiner,
    canary_transport: httpx.AsyncBaseTransport,
    *,
    force_status_class: str | None = None,
):
    def _worker(synapse: VantageProbeSynapse) -> Dict[str, object]:
        headers = {"X-Vantage-Region": miner.region}
        if synapse.nonce:
            headers["X-Vantage-Nonce"] = synapse.nonce
        probe = asyncio.run(
            safe_fetch(
                synapse.target_url,
                headers=headers,
                transport=canary_transport,
                allow_loopback_ports=(CANARY_PORT,),
            )
        )
        if force_status_class == "error":
            return {
                "dom_hash": probe.body_sha256,
                "evidence_html": probe.text,
                "status_class": "error",
                "drainer_signals": [],
                "cloaking_delta": 0.0,
                "status_code": 500,
                "redirect_chain": [],
            }
        probe_syn = VantageProbeSynapse(
            task_id=synapse.task_id,
            task_type=synapse.task_type,
            target_url=synapse.target_url,
            target_region=synapse.target_region,
            probe_tier=synapse.probe_tier,
            nonce=synapse.nonce,
            deadline_ms=synapse.deadline_ms,
            payload={
                **(synapse.payload or {}),
                "html": probe.text,
                "status_code": probe.status_code,
            },
        )
        return miner.default_probe(probe_syn)

    return _worker


def test_local_simulated_multi_vantage_canary_geo_cloaking_and_loopback_opt_in() -> None:
    """Verify local simulated multi-vantage canary header differentiation, beacon meta tag, and loopback opt-in."""
    canary_transport = httpx.ASGITransport(app=create_canary_app(allow_legacy_header_mode=True))

    # Loopback target must remain blocked unless allow_loopback_ports explicitly opts in.
    with pytest.raises(SSRFBlockedError):
        asyncio.run(safe_fetch(CANARY_URL, transport=canary_transport))

    us_probe = asyncio.run(
        safe_fetch(
            CANARY_URL,
            headers={"X-Vantage-Region": "US-DC"},
            transport=canary_transport,
            allow_loopback_ports=(CANARY_PORT,),
        )
    )
    apac_probe = asyncio.run(
        safe_fetch(
            CANARY_URL,
            headers={"X-Vantage-Region": "APAC-ID"},
            transport=canary_transport,
            allow_loopback_ports=(CANARY_PORT,),
        )
    )

    assert us_probe.status_code == 200
    assert apac_probe.status_code == 200
    assert us_probe.body_sha256 != apac_probe.body_sha256
    assert _extract_vantage_beacon(apac_probe.text) is None

    us_analysis = analyze_html(us_probe.text)
    apac_analysis = analyze_html(apac_probe.text)
    assert us_analysis.is_malicious is False
    assert apac_analysis.is_malicious is True
    for signal in ("Permit2", "setApprovalForAll(0xa22cb465)", "eth_signTypedData_v4"):
        assert signal in apac_analysis.signals

    beacon_transport = httpx.ASGITransport(
        app=create_canary_app(beacon_secret=BEACON_SECRET, allow_legacy_header_mode=True)
    )
    expected_tok = hashlib.sha256(f"nonce-123:APAC-ID:{BEACON_SECRET}".encode("utf-8")).hexdigest()
    header_probe = asyncio.run(
        safe_fetch(
            CANARY_URL,
            headers={"X-Vantage-Region": "APAC-ID", "X-Vantage-Nonce": "nonce-123"},
            transport=beacon_transport,
            allow_loopback_ports=(CANARY_PORT,),
        )
    )
    query_probe = asyncio.run(
        safe_fetch(
            f"{CANARY_URL}?vantage_nonce=nonce-123",
            headers={"X-Vantage-Region": "APAC-ID"},
            transport=beacon_transport,
            allow_loopback_ports=(CANARY_PORT,),
        )
    )
    assert _extract_vantage_beacon(header_probe.text) == expected_tok
    assert _extract_vantage_beacon(query_probe.text) == expected_tok


def test_local_simulated_multi_vantage_canary_http_e2e_roundtrip() -> None:
    """Local simulated multi-vantage canary HTTP E2E roundtrip using in-process ASGI transports."""
    canary_transport = httpx.ASGITransport(
        app=create_canary_app(beacon_secret=BEACON_SECRET, allow_legacy_header_mode=True)
    )

    miner_apac = BaseMiner(
        uid=1,
        region="APAC-ID",
        asn="AS7713",
        asn_tier="residential",
        ip_prefix_hash="pref_apac_res",
        hmac_secret=HMAC_SECRET,
    )
    miner_usdc = BaseMiner(
        uid=2,
        region="US-DC",
        asn="AS16509",
        asn_tier="datacenter",
        ip_prefix_hash="pref_us_dc",
        hmac_secret=HMAC_SECRET,
    )
    miner_bad = BaseMiner(
        uid=3,
        region="APAC-ID",
        asn="AS9999",
        asn_tier="datacenter",
        ip_prefix_hash="pref_bad",
        hmac_secret=HMAC_SECRET,
    )

    clients = {
        "miner-apac": TestClient(create_miner_app(miner_apac, worker_fn=_make_canary_worker(miner_apac, canary_transport), caller_policy=CallerPolicy(allow_open=True))),
        "miner-usdc": TestClient(create_miner_app(miner_usdc, worker_fn=_make_canary_worker(miner_usdc, canary_transport), caller_policy=CallerPolicy(allow_open=True))),
        "miner-bad": TestClient(
            create_miner_app(
                miner_bad,
                worker_fn=_make_canary_worker(miner_bad, canary_transport, force_status_class="error"),
                caller_policy=CallerPolicy(allow_open=True),
            )
        ),
    }

    validator = BaseValidator(task_type="canary", domain_cooldown_s=600.0, hmac_secret=HMAC_SECRET)
    challenge = validator.build_challenge(
        target_url=CANARY_URL,
        target_region="APAC-ID",
        probe_tier="tier2_browser",
    )
    assert challenge.probe_tier == "tier2_browser"
    assert challenge.deadline_ms == 12000
    assert "canary_beacon_secret" not in (challenge.payload or {})

    expected_apac_probe = asyncio.run(
        safe_fetch(
            CANARY_URL,
            headers={"X-Vantage-Region": "APAC-ID", "X-Vantage-Nonce": challenge.nonce},
            transport=canary_transport,
            allow_loopback_ports=(CANARY_PORT,),
        )
    )

    with httpx.Client(transport=_MultiEndpointTransport(clients)) as router_client:
        responses, latencies = query_http_miners(
            challenge,
            ["http://miner-apac", "http://miner-usdc", "http://miner-bad"],
            endpoint_uids=[1, 2, 3],
            client=router_client,
        )

    assert [r.miner_uid for r in responses] == [1, 2, 3]
    by_uid = {int(r.miner_uid): r for r in responses if r.miner_uid is not None}

    for uid, resp in by_uid.items():
        assert resp.deadline_ms == 12000
        assert resp.probe_tier == "tier2_browser"
        assert "canary_beacon_secret" not in (resp.payload or {})
        assert validator.verify_response(resp, expected_uid=uid) is True

    expected_tok = hashlib.sha256(f"{challenge.nonce}:APAC-ID:{BEACON_SECRET}".encode("utf-8")).hexdigest()
    assert by_uid[1].status_class == "cloaked_malicious"
    assert by_uid[1].result["beacon_token"] == expected_tok
    assert by_uid[1].result["evidence_html"] == expected_apac_probe.text
    assert by_uid[1].dom_hash == expected_apac_probe.body_sha256
    assert by_uid[2].status_class == "clean"
    assert by_uid[3].status_class == "error"

    assert (
        validator.verify_canary_witness(
            1,
            by_uid[1],
            expected_dom_hash=expected_apac_probe.body_sha256,
            beacon_secret=BEACON_SECRET,
        )
        is True
    )
    assert (
        validator.verify_canary_witness(
            1,
            by_uid[1],
            expected_dom_hash=expected_apac_probe.body_sha256,
            beacon_secret="wrong-beacon-secret",
        )
        is False
    )
    assert (
        validator.verify_canary_witness(
            2,
            by_uid[2],
            expected_dom_hash=expected_apac_probe.body_sha256,
            beacon_secret=BEACON_SECRET,
        )
        is False
    )
    assert (
        validator.verify_canary_witness(
            3,
            by_uid[3],
            expected_dom_hash=expected_apac_probe.body_sha256,
            beacon_secret=BEACON_SECRET,
        )
        is False
    )

    weights = validator.evaluate_step(
        responses,
        expected_bindings=[(1, None), (2, None), (3, None)],
        active_uids=[1, 2, 3],
        observed_latencies_ms=latencies,
    )
    assert sum(int(round(w * WEIGHT_UNITS)) for w in weights.values()) == WEIGHT_UNITS
    assert sum(weights.values()) == pytest.approx(1.0, abs=1e-9)
    assert weights[1] > weights[2]
    assert weights[1] == 1.0
    assert weights[2] == 0.0
    assert weights[3] == 0.0


def test_challenge_binding_and_verified_residential_beats_datacenter() -> None:
    """Verify challenge binding and local simulated multi-vantage canary weighting without secret leakage."""
    canary_transport = httpx.ASGITransport(
        app=create_canary_app(beacon_secret=BEACON_SECRET, allow_legacy_header_mode=True)
    )

    validator = BaseValidator(task_type="canary", domain_cooldown_s=600.0, hmac_secret=HMAC_SECRET)

    # Verify tier1_fast deadline_ms binding and rejection of re-signed parameter tampering.
    fast_challenge = validator.build_challenge(CANARY_URL, target_region="APAC-ID", probe_tier="tier1_fast")
    assert fast_challenge.deadline_ms == 5000

    miner_res = BaseMiner(
        uid=10,
        region="APAC-ID",
        asn="AS7713",
        asn_tier="residential",
        ip_prefix_hash="pref_res_10",
        hmac_secret=HMAC_SECRET,
    )
    miner_dc = BaseMiner(
        uid=20,
        region="APAC-ID",
        asn="AS16509",
        asn_tier="datacenter",
        ip_prefix_hash="pref_dc_20",
        hmac_secret=HMAC_SECRET,
    )

    tampered = miner_res.handle(
        VantageProbeSynapse.from_dict(fast_challenge.to_dict()),
        _make_canary_worker(miner_res, canary_transport),
    )
    assert validator.verify_response(tampered, expected_uid=10) is True
    tampered.deadline_ms = 12000
    tampered.evidence_hash = compute_evidence_hash(tampered)
    sign_synapse(tampered, secret=HMAC_SECRET)
    assert validator.verify_response(tampered, expected_uid=10) is False

    tampered_tier = miner_res.handle(
        VantageProbeSynapse.from_dict(fast_challenge.to_dict()),
        _make_canary_worker(miner_res, canary_transport),
    )
    tampered_tier.probe_tier = "tier2_browser"
    tampered_tier.evidence_hash = compute_evidence_hash(tampered_tier)
    sign_synapse(tampered_tier, secret=HMAC_SECRET)
    assert validator.verify_response(tampered_tier, expected_uid=10) is False

    clients = {
        "miner-res": TestClient(create_miner_app(miner_res, worker_fn=_make_canary_worker(miner_res, canary_transport), caller_policy=CallerPolicy(allow_open=True))),
        "miner-dc": TestClient(create_miner_app(miner_dc, worker_fn=_make_canary_worker(miner_dc, canary_transport), caller_policy=CallerPolicy(allow_open=True))),
    }
    with httpx.Client(transport=_MultiEndpointTransport(clients)) as router_client:
        responses, weights = run_validator_step(
            validator=validator,
            target_url=CANARY_URL,
            target_region="APAC-ID",
            probe_tier="tier1_fast",
            endpoints=["http://miner-res", "http://miner-dc"],
            endpoint_bindings=[(10, None), (20, None)],
            mode="http",
            client=router_client,
            task_type="canary",
            canary_beacon_secret=BEACON_SECRET,
        )

    assert len(responses) == 2
    assert all("canary_beacon_secret" not in (resp.payload or {}) for resp in responses)
    assert sum(int(round(w * WEIGHT_UNITS)) for w in weights.values()) == WEIGHT_UNITS
    assert sum(weights.values()) == pytest.approx(1.0, abs=1e-9)
    assert weights[10] > weights[20] > 0.0


def test_export_audit_bundle_reproducible_checks() -> None:
    """Verify local reproducible audit bundle keeps remote multi-region and testnet flags false."""
    bundle = build_audit_bundle()
    assert bundle["verification_scope"] == "local_reproducible_only"
    assert bundle["overall_passed"] is True
    assert bundle["live_testnet_verified"] is False
    assert bundle["multi_region_independent"] is False
    assert bundle["checks"]["canary_geo_cloaking"]["passed"] is True
    assert bundle["checks"]["yuma_incentive_weights"]["weight_units_sum"] == WEIGHT_UNITS
    assert bundle["checks"]["anti_ssrf_guardrails"]["passed"] is True
    assert bundle["checks"]["drainer_signatures"]["drainer_pattern_count"] >= 6


def test_subtensor_localnet_proof_fails_closed_without_node(tmp_path: Path) -> None:
    """Verify Subtensor proof harness never fabricates chain state or txs when offline."""
    import json
    from scripts.ops.run_subtensor_localnet_proof import check_endpoint_reachable, main

    assert check_endpoint_reachable("ws://127.0.0.1:19944", timeout_s=0.2) is False
    out_file = tmp_path / "localnet_proof.json"
    code = main(["--network", "local", "--endpoint", "ws://127.0.0.1:19944", "--out", str(out_file)])
    assert code == 2
    report = json.loads(out_file.read_text(encoding="utf-8"))
    assert report["status"] == "blocked"
    assert report["blocker"] == "SUBTENSOR_ENDPOINT_UNREACHABLE"
    assert report.get("extrinsic_hash") is None


def test_subtensor_localnet_proof_fails_closed_when_unreachable() -> None:
    """Verify localnet proof CLI fails closed with exit code 2 when Subtensor RPC is unreachable."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        unused_port = int(sock.getsockname()[1])

    script_path = Path(__file__).resolve().parents[2] / "scripts" / "ops" / "run_subtensor_localnet_proof.py"
    proc = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--endpoint",
            f"ws://127.0.0.1:{unused_port}",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 2
    report = json.loads(proc.stdout)
    assert report["status"] == "blocked"
    assert report["blocker"] == "SUBTENSOR_ENDPOINT_UNREACHABLE"
    assert isinstance(report["docker_available"], bool)
    assert "extrinsic_hash" not in report
    assert "block_number" not in report


def test_export_audit_bundle_honesty_flags_and_runtime_block_none(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import types
    from scripts.ops.export_audit_bundle import _evaluate_honesty_flags
    from scripts.ops import prove_bittensor_runtime

    # Proof harness testnet schema with inclusion is recognized.
    ok_ev = tmp_path / "testnet_proof.json"
    ok_ev.write_text(
        json.dumps(
            {
                "status": "succeeded",
                "network": "test",
                "netuid": 1,
                "weight_included": True,
                "extrinsic_hash": "0x1234",
            }
        ),
        encoding="utf-8",
    )
    assert _evaluate_honesty_flags(ok_ev) == (True, False)

    # Local network is rejected.
    local_ev = tmp_path / "local_proof.json"
    local_ev.write_text(
        json.dumps(
            {
                "status": "succeeded",
                "network": "local",
                "netuid": 1,
                "weight_included": True,
                "extrinsic_hash": "0x1234",
            }
        ),
        encoding="utf-8",
    )
    assert _evaluate_honesty_flags(local_ev) == (False, False)

    # Submitted without inclusion (weight_included=False) is rejected even if live_testnet_verified is set.
    uninc_ev = tmp_path / "unincluded_proof.json"
    uninc_ev.write_text(
        json.dumps(
            {
                "live_testnet_verified": True,
                "status": "succeeded",
                "network": "test",
                "netuid": 1,
                "weight_included": False,
                "extrinsic_hash": "0x1234",
            }
        ),
        encoding="utf-8",
    )
    assert _evaluate_honesty_flags(uninc_ev) == (False, False)

    # prove_bittensor_runtime handles metagraph.block is None cleanly.
    class _FakeSubtensor:
        def __init__(self, network: str = "test") -> None:
            self.network = network

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_a):
            return None

    class _FakeWallet:
        def __init__(self, **kw) -> None:
            self.coldkey_file = types.SimpleNamespace(exists_on_device=lambda: False)
            self.coldkeypub_file = types.SimpleNamespace(exists_on_device=lambda: False)
            self.hotkey_file = types.SimpleNamespace(exists_on_device=lambda: False)

    async def _fake_fetch(_client, _netuid):
        return types.SimpleNamespace(block=None, neurons=[])

    fake_bt = types.SimpleNamespace(
        __version__="11.3.8",
        Wallet=_FakeWallet,
        Subtensor=_FakeSubtensor,
        metagraph=types.SimpleNamespace(fetch=_fake_fetch),
    )
    monkeypatch.setattr(prove_bittensor_runtime, "bt", fake_bt)
    args = types.SimpleNamespace(
        network="test",
        netuid=1,
        wallet_name="default",
        wallet_hotkey="default",
        wallet_path=None,
        sample_limit=5,
        submit_weights=False,
    )
    res = asyncio.run(prove_bittensor_runtime._collect_runtime_proof(args))
    assert res["block_number"] is None
