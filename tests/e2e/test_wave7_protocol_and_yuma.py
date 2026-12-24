"""Comprehensive Wave 7 tests for ASN verification, modern drainer signatures, IDNA fetch,
canary kits, rotating validator CLI, runtime witness signing, Yuma + CRv3 consensus,
egress witness microservice, and testnet_ops CLI.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import math
from pathlib import Path
import socket
import types
from types import SimpleNamespace
from typing import Any, Dict, List

from fastapi.testclient import TestClient
import httpx
import pytest

from scripts.ops import testnet_ops
from scripts.servers.canary_server import ALLOWED_REGIONS, DRAINER_REGIONS, create_canary_app
from scripts.servers.egress_witness_server import create_witness_app, sign_witness_request
from simulator.yuma_sim import (
    SimulatedMiner,
    ValidatorProfile,
    compare_crv3_weight_copying,
    generate_reproducibility_report,
    run_yuma_consensus_simulation,
)
from subnet.asn_verifier import (
    DATACENTER_ASNS,
    classify_miner_asn_tier,
    is_datacenter_ip,
    normalize_asn,
)
from subnet.cli import _load_targets_file, build_validator_parser, validator_main
from subnet.detector.drainer_parser import analyze_html
from subnet.miner import BaseMiner
from subnet.prober.browser_prober import MONITORED_RPC_METHODS, MUTATING_RPC_METHODS
from subnet.prober.http_prober import SSRFBlockedError, safe_fetch
from subnet.protocol import VantageProbeSynapse
from subnet.reward import MinerObservation, score_response
from subnet.validator import BaseValidator, verify_egress_witness, verify_runtime_witness


class _StubKeypair:
    """Minimal keypair mock matching Bittensor sr25519 sign/verify interface."""

    def __init__(self, ss58_address: str, secret: bytes = b"wave7-stub-secret") -> None:
        self.ss58_address = ss58_address
        self._secret = secret

    def sign(self, payload: bytes) -> bytes:
        return hmac.new(self._secret, payload, hashlib.sha256).digest()

    def verify(self, payload: bytes, sig: bytes) -> bool:
        return hmac.compare_digest(self.sign(payload), sig)


# ---------------------------------------------------------------------------
# 1. Validator-Side IP/ASN Tier Verification & Telemetry Counters
# ---------------------------------------------------------------------------


def test_asn_verifier_normalize_and_datacenter_asn_overrides() -> None:
    assert normalize_asn("16509") == "AS16509"
    assert normalize_asn("as15169 Google LLC") == "AS15169"
    assert normalize_asn("not-an-asn") is None
    for asn in (
        "AS16509",
        "AS14618",
        "AS15169",
        "AS396982",
        "AS8075",
        "AS13335",
        "AS14061",
        "AS24940",
        "AS16276",
        "AS20473",
        "AS63949",
        "AS31898",
    ):
        assert asn in DATACENTER_ASNS
        tier, src = classify_miner_asn_tier(None, asn, "residential")
        assert tier == "datacenter"
        assert src == "datacenter_asn_override"

    tier_mob, src_mob = classify_miner_asn_tier("127.0.0.1", "AS8075", "mobile")
    assert tier_mob == "datacenter"
    assert src_mob == "datacenter_asn_override"


def test_asn_verifier_public_datacenter_cidr_overrides() -> None:
    for cloud_ip in ("54.160.10.20", "35.192.10.5", "20.48.5.5", "104.16.1.1", "167.99.5.5", "95.216.10.10"):
        assert is_datacenter_ip(cloud_ip) is True
        tier_ip, src_ip = classify_miner_asn_tier(cloud_ip, "AS7713", "residential")
        assert tier_ip == "datacenter"
        assert src_ip == "ip_cidr_override"

    assert is_datacenter_ip("127.0.0.1") is False
    assert is_datacenter_ip("10.0.0.5") is False


def test_asn_verifier_preserves_unverified_claim_on_loopback_and_unmapped_ip() -> None:
    tier_res, src_res = classify_miner_asn_tier("127.0.0.1", "AS7713", "residential")
    assert tier_res == "residential"
    assert src_res == "miner_claimed_unverified"

    tier_mob, src_mob = classify_miner_asn_tier("202.43.160.55", "AS7713", "mobile")
    assert tier_mob == "mobile"
    assert src_mob == "miner_claimed_unverified"

    tier_none, src_none = classify_miner_asn_tier(None, None, "residential")
    assert tier_none == "residential"
    assert src_none == "miner_claimed_unverified"


def test_asn_verifier_pluggable_json_db_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_file = tmp_path / "asn_overrides.json"
    db_file.write_text(
        json.dumps(
            {
                "asns": {"AS4766": "datacenter", "AS12345": "mobile"},
                "cidrs": {"202.43.160.0/24": "datacenter", "118.96.10.42/32": "residential"},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("VANTAGE_ASN_DB_PATH", str(db_file))

    t1, s1 = classify_miner_asn_tier("202.43.160.12", "AS7713", "residential")
    assert (t1, s1) == ("datacenter", "asn_db_ip_datacenter")

    t2, s2 = classify_miner_asn_tier("118.96.10.42", "AS7713", "datacenter")
    assert (t2, s2) == ("residential", "asn_db_ip_verified")

    # Self-reported claimed_asn MUST NOT promote an unverified IP to 1.0x
    t3, s3 = classify_miner_asn_tier(None, "AS12345", "residential")
    assert (t3, s3) == ("residential", "miner_claimed_unverified")


def test_validator_default_scorer_and_evaluate_step_enforce_asn_tier() -> None:
    val = BaseValidator(hmac_secret="wave7-sec")
    val.mark_geo_verified(1, "APAC-ID")
    val.mark_geo_verified(2, "APAC-ID")
    val._axon_observed_ips[1] = "54.160.10.20"
    val._network_witnesses[2] = {"external_witness_egress_ip": "127.0.0.1"}

    html = "<html><body><script>const p='Permit2';</script></body></html>"
    dom_hash = analyze_html(html).dom_hash
    chal = val.build_challenge("https://live.example/claim", target_region="APAC-ID", task_type="live_probe")

    def _worker(_s: VantageProbeSynapse) -> Dict[str, Any]:
        return {
            "dom_hash": dom_hash,
            "evidence_html": html,
            "status_code": 200,
            "status_class": "cloaked_malicious",
            "drainer_signals": ["Permit2"],
            "cloaking_delta": 0.9,
        }

    spoofing_miner = BaseMiner(uid=1, region="APAC-ID", asn="AS7713", asn_tier="residential", ip_prefix_hash="p1", hmac_secret="wave7-sec")
    honest_miner = BaseMiner(uid=2, region="APAC-ID", asn="AS7713", asn_tier="residential", ip_prefix_hash="p2", hmac_secret="wave7-sec")

    r1 = spoofing_miner.handle(VantageProbeSynapse.from_dict(chal.to_dict()), _worker)
    r2 = honest_miner.handle(VantageProbeSynapse.from_dict(chal.to_dict()), _worker)

    obs1 = val.default_scorer(r1, expected_uid=1)
    obs2 = val.default_scorer(r2, expected_uid=2)
    assert obs1.asn_tier == "datacenter"
    assert obs2.asn_tier == "residential"
    assert score_response(obs1) < score_response(obs2)

    weights = val.evaluate_step([r1, r2], expected_bindings=[(1, None), (2, None)], active_uids=[1, 2])
    assert weights[2] > weights[1] > 0.0

    snap = val.get_miner_telemetry_snapshot()
    assert snap["1"]["asn_tier"] == "datacenter"
    assert snap["1"]["asn_verified_source"] == "ip_cidr_override"
    assert snap["1"]["tier_multiplier"] == 0.25
    assert snap["2"]["asn_tier"] == "residential"
    assert snap["2"]["asn_verified_source"] == "miner_claimed_unverified"


def test_validator_persists_epoch_count_and_canary_ratio_pct(tmp_path: Path) -> None:
    state_path = tmp_path / "val_state.json"
    val = BaseValidator(state_path=state_path, hmac_secret="wave7-sec")
    val.mark_geo_verified(1, "APAC-ID")

    html = "<html><body><script>const p='Permit2';</script></body></html>"
    dom_hash = analyze_html(html).dom_hash

    c1 = val.build_challenge("https://live1.example/", target_region="APAC-ID", task_type="live_probe")
    c2 = val.build_challenge("https://canary.example/", target_region="APAC-ID", task_type="canary")
    val.build_challenge("https://live2.example/", target_region="APAC-ID", task_type="live_probe")
    assert c2.task_type == "live_probe"
    assert val._issued_challenges[c2.task_id]["task_type"] == "canary"

    miner = BaseMiner(uid=1, region="APAC-ID", hmac_secret="wave7-sec")
    resp = miner.handle(
        VantageProbeSynapse.from_dict(c1.to_dict()),
        lambda _s: {
            "dom_hash": dom_hash,
            "evidence_html": html,
            "status_code": 200,
            "status_class": "cloaked_malicious",
            "drainer_signals": ["Permit2"],
            "cloaking_delta": 0.9,
        },
    )
    val.evaluate_step([resp], expected_bindings=[(1, None)], active_uids=[1])

    assert val.runtime_metadata["epoch_count"] == 1
    assert val.runtime_metadata["epoch"] == 1
    assert val.runtime_metadata["canary_challenges_total"] == 1
    assert val.runtime_metadata["total_challenges_total"] == 3
    assert val.runtime_metadata["canary_ratio_pct"] == 33.3

    reloaded = BaseValidator(state_path=state_path, hmac_secret="wave7-sec")
    assert reloaded.runtime_metadata["epoch_count"] == 1
    assert reloaded.runtime_metadata["epoch"] == 1
    assert reloaded.runtime_metadata["canary_challenges_total"] == 1
    assert reloaded.runtime_metadata["total_challenges_total"] == 3
    assert reloaded.runtime_metadata["canary_ratio_pct"] == 33.3


# ---------------------------------------------------------------------------
# 2. Modern Drainer Signatures, Obfuscation Detection & Browser Solana Stub
# ---------------------------------------------------------------------------


def test_detector_seaport_signature_detection() -> None:
    html = """
    <html><body><script>
      const sel = "0xfb0f3ee1";
      const alt = "0xb3a34c4c";
      const params = { OrderComponents: {}, ConduitController: "0x1e0049783f008a0085193e00003d00cd54003c71" };
      seaport.fulfillBasicOrder(params);
    </script></body></html>
    """
    res = analyze_html(html)
    assert res.is_malicious is True
    assert "Seaport(0xfb0f3ee1)" in res.signals
    assert "0xfb0f3ee1" in res.selectors
    assert "0xb3a34c4c" in res.selectors


def test_detector_universal_router_increase_allowance_and_multicall() -> None:
    html = """
    <html><body><script>
      const routerSel = "0x3593564c";
      const incSel = "0x39509351";
      const multiSel = "0xac9650d8";
      const multiDeadline = "0x5ae401dc";
      token.increaseAllowance(spender, maxUint);
      const cmd = "PERMIT2_PERMIT_BATCH";
    </script></body></html>
    """
    res = analyze_html(html)
    assert res.is_malicious is True
    for expected in (
        "UniversalRouter(0x3593564c)",
        "increaseAllowance(0x39509351)",
        "multicall(0xac9650d8)",
    ):
        assert expected in res.signals
    for sel in ("0x3593564c", "0x39509351", "0xac9650d8", "0x5ae401dc"):
        assert sel in res.selectors


def test_detector_eth_sign_phishing_detection() -> None:
    html = """
    <html><body><script>
      const msg = "example.com wants you to sign in with your Ethereum account: 0x1234567890abcdef";
      window.ethereum.request({ method: "personal_sign", params: [msg, addr] });
    </script></body></html>
    """
    res = analyze_html(html)
    assert res.is_malicious is True
    assert "eth_sign_phishing" in res.signals

    raw_eth_sign = """
    <html><body><script>
      window.ethereum.request({ method: "eth_sign", params: [addr, "0xdeadbeef12345678"] });
    </script></body></html>
    """
    res2 = analyze_html(raw_eth_sign)
    assert res2.is_malicious is True
    assert "eth_sign_phishing" in res2.signals


def test_detector_solana_drainer_detection() -> None:
    html = """
    <html><body><script>
      const txList = buildDrainTxs();
      await window.phantom.solana.signAllTransactions(txList);
    </script></body></html>
    """
    res = analyze_html(html)
    assert res.is_malicious is True
    assert "solana_drainer" in res.signals


def test_detector_obfuscation_eval_hex_and_single_atob_safety() -> None:
    obf_html = r"""
    <html><body><script>
      const payload = "\x77\x69\x6e\x64\x6f\x77";
      eval(payload);
    </script></body></html>
    """
    obf_res = analyze_html(obf_html)
    assert "obfuscation:eval_hex" in obf_res.signals
    assert "obfuscation:eval_hex" in obf_res.cloaking_markers
    assert obf_res.risk_score == 0.20
    assert obf_res.is_malicious is False

    benign_js = """
    <html><body><script>
      const cfg = JSON.parse(atob("eyJhIjoxfQ=="));
      function add(a,b){return a+b;}
    </script></body></html>
    """
    benign_res = analyze_html(benign_js)
    assert benign_res.signals == []
    assert benign_res.is_malicious is False


def test_detector_modern_signatures_prose_safe_on_docs() -> None:
    docs_html = """
    <html><body>
      <h1>Protocol Security Documentation</h1>
      <p>Learn how Seaport (0xfb0f3ee1, fulfillBasicOrder, OrderComponents, ConduitController),
      UniversalRouter (0x3593564c, PERMIT2_PERMIT_BATCH), increaseAllowance (0x39509351),
      multicall (0xac9650d8, 0x5ae401dc), eth_sign, personal_sign, and phantom.solana
      signAllTransactions work safely.</p>
    </body></html>
    """
    docs_res = analyze_html(docs_html)
    assert docs_res.is_malicious is False
    assert docs_res.signals == []
    assert docs_res.selectors == []
    assert docs_res.classification_basis == "benign_or_prose_only"


def test_browser_prober_monitors_solana_rpc_methods() -> None:
    for method in (
        "solana_signTransaction",
        "solana_signAllTransactions",
        "solana_signAndSendTransaction",
    ):
        assert method in MONITORED_RPC_METHODS
        assert method in MUTATING_RPC_METHODS


# ---------------------------------------------------------------------------
# 3. IDNA Homograph Normalization & Default Port Stripping in HTTP Prober
# ---------------------------------------------------------------------------


def test_http_prober_normalizes_idna_homograph_and_strips_default_ports(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _fake_getaddrinfo(host: str, port: int, family: int = 0, type: int = 0):
        assert host == "xn--pple-43d.example"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
    seen: List[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, text="<html><body>homograph</body></html>")

    url = "https://\u0430pple.example:443/claim"
    res = asyncio.run(safe_fetch(url, transport=httpx.MockTransport(handler)))
    assert res.status_code == 200
    assert res.resolved_ip == "93.184.216.34"
    assert len(seen) == 1
    req = seen[0]
    assert str(req.url) == "https://93.184.216.34/claim"
    assert req.headers["host"] == "xn--pple-43d.example"
    assert req.extensions.get("sni_hostname") == "xn--pple-43d.example"


def test_http_prober_rejects_invalid_idna_hostname() -> None:
    bad_label = "a" * 70
    with pytest.raises(SSRFBlockedError):
        asyncio.run(safe_fetch(f"https://{bad_label}.example/"))


# ---------------------------------------------------------------------------
# 4. Canary Server Multi-Kit & Multi-Region Routes
# ---------------------------------------------------------------------------


def test_canary_server_permit2_kit_regional_vs_us_dc() -> None:
    assert ALLOWED_REGIONS == {"US-DC", "APAC-ID", "APAC-SG", "LATAM-BR", "EU-DE"}
    assert DRAINER_REGIONS == {"APAC-ID", "APAC-SG", "LATAM-BR", "EU-DE"}

    secret = "kit-beacon-secret"
    client = TestClient(create_canary_app(beacon_secret=secret, allow_legacy_header_mode=True))

    r_us = client.get("/permit2-kit", headers={"X-Vantage-Region": "US-DC"})
    assert r_us.status_code == 200
    assert analyze_html(r_us.text).is_malicious is False

    for reg in sorted(DRAINER_REGIONS):
        r_reg = client.get(
            "/permit2-kit",
            headers={"X-Vantage-Region": reg, "X-Vantage-Nonce": "n-p2"},
        )
        assert r_reg.status_code == 200
        a_reg = analyze_html(r_reg.text)
        assert a_reg.is_malicious is True
        assert "Permit2" in a_reg.signals
        assert "eth_sendTransaction" in a_reg.signals
        assert "0x30f28b7a" in a_reg.selectors
        expected_tok = hashlib.sha256(f"n-p2:{reg}:{secret}".encode("utf-8")).hexdigest()
        assert expected_tok in r_reg.text


def test_canary_server_seaport_kit_regional_vs_us_dc() -> None:
    client = TestClient(create_canary_app(beacon_secret="sea-sec", allow_legacy_header_mode=True))

    r_us = client.get("/seaport-kit", headers={"X-Vantage-Region": "US-DC"})
    assert r_us.status_code == 200
    assert analyze_html(r_us.text).is_malicious is False

    r_eu = client.get(
        "/seaport-kit",
        headers={"X-Vantage-Region": "EU-DE", "X-Vantage-Nonce": "n-sea"},
    )
    assert r_eu.status_code == 200
    a_eu = analyze_html(r_eu.text)
    assert a_eu.is_malicious is True
    assert "Seaport(0xfb0f3ee1)" in a_eu.signals
    assert "setApprovalForAll(0xa22cb465)" in a_eu.signals


def test_canary_server_clean_route_across_all_regions() -> None:
    client = TestClient(create_canary_app(allow_legacy_header_mode=True))
    for reg in sorted(ALLOWED_REGIONS):
        r_clean = client.get("/clean", headers={"X-Vantage-Region": reg})
        assert r_clean.status_code == 200
        assert analyze_html(r_clean.text).is_malicious is False


# ---------------------------------------------------------------------------
# 5. Rotating Multi-Target & Multi-Region Validator CLI
# ---------------------------------------------------------------------------


def test_validator_cli_parser_targets_file_and_canary_ratio_validation(tmp_path: Path) -> None:
    parser = build_validator_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["--once"])
    with pytest.raises(SystemExit):
        parser.parse_args(["--target-url", "https://a.example", "--canary-ratio", "1.5"])
    with pytest.raises(SystemExit):
        parser.parse_args(["--target-url", "https://a.example", "--canary-ratio", "-0.1"])

    targets_json = tmp_path / "targets.json"
    targets_json.write_text(json.dumps(["https://a.example", "https://b.example"]), encoding="utf-8")
    parsed = parser.parse_args(
        [
            "--targets-file",
            str(targets_json),
            "--canary-url",
            "https://canary.example",
            "--canary-ratio",
            "0.5",
            "--regions",
            "APAC-ID,EU-DE",
            "--once",
        ]
    )
    assert parsed.targets_file == str(targets_json)
    assert parsed.canary_url == "https://canary.example"
    assert parsed.canary_ratio == 0.5
    assert parsed.regions == "APAC-ID,EU-DE"

    with pytest.raises(SystemExit):
        validator_main(
            [
                "--target-url",
                "https://a.example",
                "--mode",
                "bittensor",
                "--canary-ratio",
                "0.05",
            ]
        )


def test_validator_cli_loads_json_and_text_targets_files(tmp_path: Path) -> None:
    txt_file = tmp_path / "targets.txt"
    txt_file.write_text("# comment\nhttps://a.example\n\nhttps://b.example\nhttps://a.example\n", encoding="utf-8")
    assert _load_targets_file(txt_file) == ["https://a.example", "https://b.example"]

    json_obj = tmp_path / "targets_obj.json"
    json_obj.write_text(json.dumps({"targets": ["https://c.example", "https://d.example"]}), encoding="utf-8")
    assert _load_targets_file(json_obj) == ["https://c.example", "https://d.example"]


def test_validator_cli_rotates_targets_regions_and_dispatches_canaries(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    targets_txt = tmp_path / "targets.txt"
    targets_txt.write_text(
        "# Target list\nhttps://t1.example/\nhttps://t2.example/\n",
        encoding="utf-8",
    )

    dispatched: List[Dict[str, Any]] = []

    def _fake_step(**kwargs: Any):
        dispatched.append(
            {
                "target_url": kwargs["target_url"],
                "target_region": kwargs["target_region"],
                "task_type": kwargs["task_type"],
                "force_probe": kwargs["force_probe"],
                "canary_registry": kwargs.get("canary_registry"),
            }
        )
        return [], {}

    sleep_calls = {"n": 0}

    def _fake_sleep(_sec: float) -> None:
        sleep_calls["n"] += 1
        if sleep_calls["n"] >= 8:
            raise KeyboardInterrupt("stop test loop")

    monkeypatch.setattr("subnet.cli.run_validator_step", _fake_step)
    monkeypatch.setattr("subnet.cli.time.sleep", _fake_sleep)
    # Each round draws for itself, so the draws decide the order and not a fixed step.
    draws = iter([0.5, 0.1, 0.4, 0.9, 0.7, 0.0, 0.49, 0.6])
    monkeypatch.setattr("subnet.cli.random.SystemRandom", lambda: SimpleNamespace(random=lambda: next(draws)))

    with pytest.raises(KeyboardInterrupt):
        validator_main(
            [
                "--targets-file",
                str(targets_txt),
                "--regions",
                "APAC-ID,EU-DE",
                "--canary-url",
                "http://127.0.0.1:8090/permit2-kit",
                "--canary-ratio",
                "0.5",
                "--canary-beacon-secret",
                "wave7-beacon-secret",
                "--allow-unsigned",
                "--allow-unverified-geo",
            ]
        )

    capsys.readouterr()
    assert [d["task_type"] == "canary" for d in dispatched] == [
        False, True, True, False, False, True, True, False,
    ]  # fmt: skip
    canary_steps = [d for d in dispatched if d["task_type"] == "canary"]
    live_steps = [d for d in dispatched if d["task_type"] == "live_probe"]
    assert len(canary_steps) == 4
    assert len(live_steps) == 4
    assert all(d["force_probe"] is True for d in canary_steps)
    assert all(d["target_url"] == "http://127.0.0.1:8090/permit2-kit" for d in canary_steps)
    # Every canary round registers per-miner beacons with the canary origin; live probes never do.
    assert all(
        getattr(d["canary_registry"], "origin_url", None) == "http://127.0.0.1:8090"
        for d in canary_steps
    )
    assert all(d["canary_registry"] is None for d in live_steps)
    assert {d["target_region"] for d in canary_steps} == {"APAC-ID", "EU-DE"}
    assert {(d["target_url"], d["target_region"]) for d in live_steps} == {
        ("https://t1.example/", "APAC-ID"),
        ("https://t2.example/", "APAC-ID"),
        ("https://t1.example/", "EU-DE"),
        ("https://t2.example/", "EU-DE"),
    }


# ---------------------------------------------------------------------------
# 6. Runtime Witness Signing in Miner + End-to-End Verification in Validator
# ---------------------------------------------------------------------------


def test_miner_attaches_runtime_witness_from_env_and_keypair(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spa_shell = "<html><head><title>SPA</title></head><body><div id='app'></div></body></html>"
    monkeypatch.setattr(
        "subnet.prober.browser_prober.probe_with_browser_sync",
        lambda url, **kw: {
            "status_code": 200,
            "html": spa_shell,
            "title": "SPA",
            "probe_backend": "playwright_chromium",
            "sandbox_mode": "container_enforced",
            "rpc_calls": [{"method": "eth_sendTransaction", "params": [{}], "blocked": True}],
            "drainer_signals": ["eth_sendTransaction"],
            "blocked_subrequests": [],
        },
    )

    monkeypatch.setenv("VANTAGE_RUNTIME_WITNESS_SECRET", "env-rt-secret")
    miner_env = BaseMiner(uid=15, region="APAC-ID", hmac_secret="m-sec")
    chal1 = VantageProbeSynapse(
        task_id="rt-1",
        task_type="live_probe",
        target_url="https://spa.example/",
        probe_tier="playwright_readonly",
        nonce="n-rt-1",
    )
    resp1 = miner_env.handle(chal1)
    assert verify_runtime_witness(resp1, resp1.result, witness_secret="env-rt-secret") is True

    kp_rw = _StubKeypair("5RuntimeWitnessKp", secret=b"rt-kp-sec")
    miner_kp = BaseMiner(uid=16, region="APAC-ID", hmac_secret="m-sec", runtime_witness_keypair=kp_rw)
    chal2 = VantageProbeSynapse(
        task_id="rt-2",
        task_type="live_probe",
        target_url="https://spa.example/",
        probe_tier="playwright_readonly",
        nonce="n-rt-2",
    )
    resp2 = miner_kp.handle(chal2)
    assert verify_runtime_witness(resp2, resp2.result, witness_keypair=kp_rw) is True

    # Must NOT sign runtime witness when sandbox_mode is not container_enforced.
    monkeypatch.setattr(
        "subnet.prober.browser_prober.probe_with_browser_sync",
        lambda url, **kw: {
            "status_code": 200,
            "html": spa_shell,
            "title": "SPA",
            "probe_backend": "playwright_chromium",
            "sandbox_mode": "app_layer_only",
            "rpc_calls": [{"method": "eth_sendTransaction", "params": [{}], "blocked": True}],
            "drainer_signals": ["eth_sendTransaction"],
            "blocked_subrequests": [],
        },
    )
    chal3 = VantageProbeSynapse(
        task_id="rt-3",
        task_type="live_probe",
        target_url="https://spa.example/",
        probe_tier="playwright_readonly",
        nonce="n-rt-3",
    )
    resp3 = miner_env.handle(chal3)
    assert "runtime_witness_attestation" not in resp3.result


def test_validator_scores_attested_rpc_and_rejects_tampered_runtime_witness(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runtime_secret = "shared-runtime-witness-secret"
    spa_shell = "<html><head><title>SPA</title></head><body><div id='app'></div><script>window.boot();</script></body></html>"

    monkeypatch.setattr(
        "subnet.prober.browser_prober.probe_with_browser_sync",
        lambda url, **kw: {
            "status_code": 200,
            "html": spa_shell,
            "title": "SPA",
            "probe_backend": "playwright_chromium",
            "sandbox_mode": "container_enforced",
            "rpc_calls": [{"method": "eth_sendTransaction", "params": [{}], "blocked": True}],
            "drainer_signals": ["eth_sendTransaction"],
            "blocked_subrequests": [],
        },
    )

    miner = BaseMiner(
        uid=17,
        region="APAC-ID",
        hmac_secret="miner-val-hmac",
        runtime_witness_secret=runtime_secret,
    )
    validator = BaseValidator(hmac_secret="miner-val-hmac", witness_secret=runtime_secret)
    validator.mark_geo_verified(17, "APAC-ID")

    chal = validator.build_challenge(
        "https://spa-drainer.example/",
        target_region="APAC-ID",
        probe_tier="playwright_readonly",
    )
    resp = miner.handle(chal)
    obs = validator.default_scorer(resp, expected_uid=17)
    assert obs.evidence_valid is True
    assert obs.correctness >= 0.35

    bad_val = BaseValidator(hmac_secret="miner-val-hmac", witness_secret="wrong-witness-secret")
    bad_val.mark_geo_verified(17, "APAC-ID")
    bad_val._issued_challenges[chal.task_id] = validator._issued_challenges[chal.task_id]
    bad_obs = bad_val.default_scorer(resp, expected_uid=17)
    assert bad_obs.evidence_valid is False
    assert bad_obs.correctness == 0.0
    assert chal.task_id in bad_val.runtime_metadata["unverified_rpc_claims"]


# ---------------------------------------------------------------------------
# 7. Multi-Validator Yuma Consensus & CRv3 Weight-Copying Defense
# ---------------------------------------------------------------------------


def test_yuma_consensus_simulation_and_crv3_penalizes_weight_copier() -> None:
    rep1 = generate_reproducibility_report(seed=42)
    rep2 = generate_reproducibility_report(seed=42)
    assert rep1 == rep2

    validators = [
        ValidatorProfile(uid=1, label="honest_a", stake=4000.0, strategy="honest"),
        ValidatorProfile(uid=2, label="honest_b", stake=4000.0, strategy="honest"),
        ValidatorProfile(uid=3, label="lazy_copier", stake=2000.0, strategy="weight_copier", copy_lag_epochs=1),
    ]
    cohort = [
        SimulatedMiner(uid=10, label="res_scout_1", correctness=0.95, discovery_novelty=0.90, ip_prefix_hash="p10", dom_hash="d_mal", region="APAC"),
        SimulatedMiner(uid=11, label="res_scout_2", correctness=0.88, discovery_novelty=0.50, ip_prefix_hash="p11", dom_hash="d_mal", region="APAC"),
        SimulatedMiner(uid=12, label="dc_node", correctness=0.95, asn_tier="datacenter", latency_ms=200.0, ip_prefix_hash="p12", dom_hash="d_mal", region="APAC"),
    ]

    sim_on = run_yuma_consensus_simulation(
        validators,
        cohort,
        kappa=0.50,
        bond_alpha=0.25,
        commit_reveal_enabled=True,
        epochs=5,
    )
    assert math.isclose(sum(sim_on["normalized_stakes"].values()), 1.0, abs_tol=1e-5)
    assert math.isclose(sum(sim_on["final_miner_incentives"].values()), 1.0, abs_tol=1e-5)
    assert math.isclose(sum(sim_on["final_validator_dividends"].values()), 1.0, abs_tol=1e-5)
    assert sim_on["final_miner_incentives"][10] > sim_on["final_miner_incentives"][12]
    assert sim_on["crv3_comparison"]["copier_penalized_under_crv3"] is True
    assert sim_on["crv3_comparison"]["copier_dividend_reduction"][3] > 0.0

    cmp_res = compare_crv3_weight_copying(epochs=5, bond_alpha=0.25)
    assert cmp_res["copier_penalized"] is True
    assert cmp_res["copier_final_dividend_crv3_on"][103] < cmp_res["copier_final_dividend_crv3_off"][103]


def test_yuma_consensus_clips_colluding_minority_validator() -> None:
    validators = [
        ValidatorProfile(uid=1, label="honest_1", stake=3500.0, strategy="honest"),
        ValidatorProfile(uid=2, label="honest_2", stake=3500.0, strategy="honest"),
        ValidatorProfile(uid=3, label="colluder", stake=3000.0, strategy="colluding", collude_target_uid=99),
    ]
    cohort = [
        MinerObservation(uid=10, correctness=0.95, ip_prefix_hash="p10", dom_hash="d1", region="APAC"),
        MinerObservation(uid=11, correctness=0.92, ip_prefix_hash="p11", dom_hash="d1", region="APAC"),
        MinerObservation(uid=99, correctness=0.05, canary_passed=False, ip_prefix_hash="p99", dom_hash="d2", region="APAC"),
    ]
    sim = run_yuma_consensus_simulation(
        validators,
        cohort,
        kappa=0.50,
        bond_alpha=0.20,
        commit_reveal_enabled=True,
        epochs=3,
    )
    assert sim["final_consensus_weights"][99] == 0.0
    assert sim["final_miner_incentives"][99] == 0.0
    assert sim["final_validator_dividends"][3] < sim["final_validator_dividends"][1]


# ---------------------------------------------------------------------------
# 8. Phase 3 Egress Witness Microservice
# ---------------------------------------------------------------------------


def test_egress_witness_server_health_and_keypair_attestation() -> None:
    kp_miner = _StubKeypair("5MinerWitnessHotkey1", secret=b"miner-key")
    kp_witness = _StubKeypair("5WitnessSigner1", secret=b"witness-key")

    app = create_witness_app(
        witness_keypair=kp_witness,
        caller_keypairs={kp_miner.ss58_address: kp_miner},
        allowed_hotkeys=[kp_miner.ss58_address],
        trust_x_forwarded_for=False,
        region="APAC-ID",
    )
    client = TestClient(app)

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["signing_configured"] is True
    assert health.json()["region"] == "APAC-ID"

    req_body = sign_witness_request(
        uid=11,
        hotkey=kp_miner.ss58_address,
        nonce="wit-nonce-1",
        keypair=kp_miner,
    )
    req_body["claimed_asn"] = "AS16509"
    req_body["claimed_tier"] = "residential"
    resp = client.post("/witness", json=req_body)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["egress_ip"] == "127.0.0.1"
    assert data["effective_asn_tier"] == "datacenter"
    assert data["asn_verification_source"] == "datacenter_asn_override"

    verified_ip = verify_egress_witness(
        data["attestation"],
        uid=11,
        expected_hotkey=kp_miner.ss58_address,
        nonce="wit-nonce-1",
        witness_keypair=kp_witness,
    )
    assert verified_ip == "127.0.0.1"


def test_egress_witness_server_replay_allowlist_and_xff_trust_boundary() -> None:
    kp_miner = _StubKeypair("5MinerWitnessHotkey1", secret=b"miner-key")
    kp_other = _StubKeypair("5OtherHotkey", secret=b"other")

    untrusted_app = create_witness_app(
        witness_secret="wit-sec",
        caller_keypairs={kp_miner.ss58_address: kp_miner},
        allowed_hotkeys=[kp_miner.ss58_address],
        trust_x_forwarded_for=False,
    )
    client = TestClient(untrusted_app)

    req_body = sign_witness_request(uid=11, hotkey=kp_miner.ss58_address, nonce="wit-n1", keypair=kp_miner)
    first = client.post("/witness", json=req_body, headers={"X-Forwarded-For": "54.160.10.20"})
    assert first.status_code == 200
    assert first.json()["egress_ip"] == "127.0.0.1"
    assert first.json()["trusted_proxy_used"] is False

    # Replay rejected
    assert client.post("/witness", json=req_body).status_code == 401

    # Non-allowlisted hotkey rejected
    bad_req = sign_witness_request(uid=12, hotkey=kp_other.ss58_address, nonce="wit-n2", keypair=kp_other)
    assert client.post("/witness", json=bad_req).status_code == 403

    # Trusted proxy mode reads X-Forwarded-For and enforces CIDR datacenter override
    proxy_app = create_witness_app(
        witness_secret="wit-sec",
        caller_hmac_secret="caller-hmac-sec",
        trust_x_forwarded_for=True,
        region="EU-DE",
    )
    proxy_client = TestClient(proxy_app)
    hmac_req = sign_witness_request(uid=22, hotkey="5ProxyMiner", nonce="wit-n3", secret="caller-hmac-sec")
    hmac_req["claimed_asn"] = "AS7713"
    hmac_req["claimed_tier"] = "residential"
    proxy_resp = proxy_client.post("/witness", json=hmac_req, headers={"X-Forwarded-For": "54.160.10.20, 10.0.0.1"})
    assert proxy_resp.status_code == 200
    pdata = proxy_resp.json()
    assert pdata["egress_ip"] == "54.160.10.20"
    assert pdata["trusted_proxy_used"] is True
    assert pdata["effective_asn_tier"] == "datacenter"
    assert pdata["asn_verification_source"] == "ip_cidr_override"

    # Attacker prepending a spoofed leftmost residential IP cannot override proxy-appended AWS IP
    spoof_req = sign_witness_request(uid=22, hotkey="5ProxyMiner", nonce="wit-n4", secret="caller-hmac-sec")
    spoof_req["claimed_asn"] = "AS7713"
    spoof_req["claimed_tier"] = "residential"
    spoof_resp = proxy_client.post(
        "/witness",
        json=spoof_req,
        headers={"X-Forwarded-For": "118.99.88.77, 54.160.10.20, 10.0.0.1"},
    )
    assert spoof_resp.status_code == 200
    sdata = spoof_resp.json()
    assert sdata["egress_ip"] == "54.160.10.20"
    assert sdata["effective_asn_tier"] == "datacenter"

    # When VANTAGE_TRUSTED_PROXIES excludes the peer IP, X-Forwarded-For is ignored
    restricted_app = create_witness_app(
        witness_secret="wit-sec",
        caller_hmac_secret="caller-hmac-sec",
        trust_x_forwarded_for=True,
        trusted_proxies=["10.20.0.0/16"],
        region="EU-DE",
    )
    restricted_client = TestClient(restricted_app)
    r_req = sign_witness_request(uid=23, hotkey="5ProxyMiner", nonce="wit-n5", secret="caller-hmac-sec")
    r_resp = restricted_client.post(
        "/witness",
        json=r_req,
        headers={"X-Forwarded-For": "118.99.88.77"},
    )
    assert r_resp.status_code == 200
    assert r_resp.json()["trusted_proxy_used"] is False
    assert r_resp.json()["egress_ip"] == "127.0.0.1"


# ---------------------------------------------------------------------------
# 9. Testnet Ops CLI (Fail-Closed & Mocked Bittensor v11 Flow)
# ---------------------------------------------------------------------------


def test_testnet_ops_fails_closed_when_unreachable_or_unfunded(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        unused_port = int(sock.getsockname()[1])

    out_env = tmp_path / "env.json"
    rc = testnet_ops.main(
        [
            "check-env",
            "--network",
            "local",
            "--endpoint",
            f"ws://127.0.0.1:{unused_port}",
            "--out",
            str(out_env),
        ]
    )
    capsys.readouterr()
    assert rc == 2
    rep = json.loads(out_env.read_text(encoding="utf-8"))
    assert rep["status"] == "blocked"
    assert rep["blocker"] in ("SUBTENSOR_ENDPOINT_UNREACHABLE", "BITTENSOR_NOT_INSTALLED")

    rc_bal = testnet_ops.main(
        [
            "check-balances",
            "--network",
            "test",
            "--wallet-path",
            str(tmp_path / "empty_wallets"),
        ]
    )
    bal_out = json.loads(capsys.readouterr().out)
    assert rc_bal == 2
    assert bal_out["status"] == "blocked"
    assert bal_out["blocker"] in ("WALLET_MISSING", "BITTENSOR_NOT_INSTALLED")


def test_testnet_ops_mocked_bittensor_create_wallets_register_crv3_and_export_proof(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    class _FakeWallet:
        def __init__(self, name: str, hotkey: str = "default", path: str | None = None) -> None:
            self.name = name
            self.coldkeypub = types.SimpleNamespace(ss58_address=f"5Cold_{name}")
            self.hotkey = types.SimpleNamespace(ss58_address=f"5Hot_{name}_{hotkey}")
            self.coldkeypub_file = types.SimpleNamespace(exists_on_device=lambda: True)
            self.hotkey_file = types.SimpleNamespace(exists_on_device=lambda: True)

        def create_new_coldkey(self, **_kw: Any) -> None:
            return None

        def create_new_hotkey(self, **_kw: Any) -> None:
            return None

    class _FakeAdminUtils:
        @staticmethod
        def sudo_set_commit_reveal_weights_enabled(**kw: Any):
            return ("enabled", kw)

        @staticmethod
        def sudo_set_commit_reveal_weights_interval(**kw: Any):
            return ("interval", kw)

        @staticmethod
        def sudo_set_weights_set_rate_limit(**kw: Any):
            return ("rate_limit", kw)

        @staticmethod
        def sudo_set_yuma3_enabled(**kw: Any):
            return ("yuma3", kw)

        @staticmethod
        def sudo_set_liquid_alpha_enabled(**kw: Any):
            return ("liquid_alpha", kw)

        @staticmethod
        def sudo_set_immunity_period(**kw: Any):
            return ("immunity_period", kw)

        @staticmethod
        def sudo_set_weights_version_key(**kw: Any):
            return ("weights_version", kw)

    class _FakeSubtensorModule:
        @staticmethod
        def register_network(**kw: Any):
            return ("register_network", kw)

    class _FakeSubtensor:
        def __init__(self, network: str = "test") -> None:
            self.network = network

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_a: Any) -> None:
            return None

        def submit_call(self, raw_call: Any, wallet: Any, signer: str = "coldkey", shielded: bool = False):
            return types.SimpleNamespace(
                success=True,
                netuid=12,
                extrinsic_hash=f"0xext_{raw_call[0]}",
                block_hash="0xblk_123",
                raise_for_failure=lambda: None,
            )

    fake_bt = types.SimpleNamespace(
        __version__="11.3.8",
        Wallet=_FakeWallet,
        Subtensor=_FakeSubtensor,
        reads=types.SimpleNamespace(balance=lambda _c, _addr: 5.0),
        calls=types.SimpleNamespace(AdminUtils=_FakeAdminUtils, SubtensorModule=_FakeSubtensorModule),
        metagraph=types.SimpleNamespace(
            fetch=lambda _sub, _nid: types.SimpleNamespace(
                block=123456,
                neurons=[types.SimpleNamespace(uid=0), types.SimpleNamespace(uid=1)],
            )
        ),
    )

    monkeypatch.setattr(testnet_ops, "HAS_BITTENSOR", True)
    monkeypatch.setattr(testnet_ops, "bt", fake_bt)
    monkeypatch.setattr("subnet.validator.bt", fake_bt)
    monkeypatch.setattr(testnet_ops, "check_endpoint_reachable", lambda _ep, timeout_s=1.5: True)

    rc_wal = testnet_ops.main(["create-wallets", "--wallet-path", str(tmp_path / "w")])
    wal_out = json.loads(capsys.readouterr().out)
    assert rc_wal == 0
    assert set(wal_out["wallets"].keys()) == {"owner", "validator", "miner"}

    rc_reg = testnet_ops.main(["register-subnet", "--network", "test"])
    reg_out = json.loads(capsys.readouterr().out)
    assert rc_reg == 0
    assert reg_out["netuid"] == 12
    assert reg_out["extrinsic_hash"] == "0xext_register_network"

    rc_cr = testnet_ops.main(
        [
            "configure-crv3",
            "--network",
            "test",
            "--netuid",
            "12",
            "--commit-reveal-period",
            "2",
            "--weights-rate-limit",
            "100",
            "--immunity-period",
            "5000",
        ]
    )
    cr_out = json.loads(capsys.readouterr().out)
    assert rc_cr == 0, cr_out
    assert cr_out["status"] == "succeeded"
    from subnet.protocol import SPEC_VERSION

    # All Track 1 hyperparameters, one owner-signed extrinsic each.
    assert [e["parameter"] for e in cr_out["extrinsics"]] == [
        "commit_reveal_weights_enabled",
        "commit_reveal_period",
        "weights_rate_limit",
        "yuma3_enabled",
        "liquid_alpha_enabled",
        "immunity_period",
        "weights_version",
    ]
    hp = cr_out["hyperparameters"]
    assert hp["commit_reveal_weights_enabled"] is True
    assert hp["yuma3_enabled"] is True and hp["liquid_alpha_enabled"] is True
    assert hp["immunity_period"] >= 4096
    assert hp["weights_version"] == SPEC_VERSION

    # immunity_period below 4096 is refused before anything is submitted.
    rc_low = testnet_ops.main(
        ["configure-crv3", "--network", "test", "--netuid", "12", "--immunity-period", "100"]
    )
    low_out = json.loads(capsys.readouterr().out)
    assert rc_low != 0 and low_out["blocker"] == "INVALID_HYPERPARAMETER"

    val_state = tmp_path / "val_state.json"
    val_state.write_text(
        json.dumps(
            {
                "runtime_metadata": {
                    "last_weight_inclusion": {"submitted": True, "included": True, "finalized": True},
                    "last_weight_extrinsic_hash": "0xweight_ext_999",
                    "last_weight_block_hash": "0xweight_blk_999",
                }
            }
        ),
        encoding="utf-8",
    )
    rc_exp = testnet_ops.main(
        [
            "export-testnet-proof",
            "--network",
            "test",
            "--netuid",
            "12",
            "--validator-state",
            str(val_state),
        ]
    )
    exp_out = json.loads(capsys.readouterr().out)
    assert rc_exp == 0
    assert exp_out["status"] == "succeeded"
    assert exp_out["weight_included"] is True
    assert exp_out["live_testnet_verified"] is True
    assert exp_out["extrinsic_hash"] == "0xweight_ext_999"
    assert exp_out["neuron_count"] == 2


def test_stage1_replay_fail_closed_canary_silence_and_permit_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fastapi.testclient import TestClient
    import subnet.auth as auth_mod
    from subnet.cli import build_miner_parser
    from subnet.miner import MetagraphValidatorAuthorizer
    from subnet.validator import run_validator_step
    from scripts.servers.egress_witness_server import create_witness_app, sign_witness_request

    # 1. Replay cache fails closed when full of unexpired nonces
    monkeypatch.setattr(auth_mod, "MAX_SEEN_NONCES", 2)
    guard = auth_mod.CallerGuard(auth_mod.CallerPolicy())
    assert guard._consume_nonce("hk1", "n1") is True
    assert guard._consume_nonce("hk1", "n2") is True
    assert guard._consume_nonce("hk1", "n3") is False  # fail-closed without evicting n1/n2
    assert guard._consume_nonce("hk1", "n1") is False

    # 2. Egress witness honors VANTAGE_ALLOWED_HOTKEYS env var
    monkeypatch.setenv("VANTAGE_ALLOWED_HOTKEYS", "hk-allowed-1")
    w_app = create_witness_app(witness_secret="wsec", caller_hmac_secret="csec")
    with TestClient(w_app) as w_client:
        body = sign_witness_request(uid=1, hotkey="hk-blocked", nonce="nw1", secret="csec")
        resp = w_client.post("/witness", json=body)
        assert resp.status_code == 403

    # 3. MetagraphValidatorAuthorizer and CLI default require_validator_permit=True
    assert MetagraphValidatorAuthorizer(subtensor=None, netuid=1).require_validator_permit is True
    p_default = build_miner_parser().parse_args([])
    assert p_default.require_validator_permit is True
    p_disabled = build_miner_parser().parse_args(["--no-require-validator-permit"])
    assert p_disabled.require_validator_permit is False

    # 4. Canary step clears stale geo verification on silent active UID
    val = BaseValidator(hmac_secret="can-silent")
    val.mark_geo_verified(9, "APAC-ID")
    assert 9 in val._verified_regions
    monkeypatch.setattr("subnet.validator.fetch_url_compat", lambda *a, **k: (200, "<html></html>", "", [], None))
    run_validator_step(
        validator=val,
        target_url="https://canary.example/",
        target_region="APAC-ID",
        endpoints=["http://127.0.0.1:1"],  # unreachable miner -> silent UID 9
        endpoint_bindings=[(9, None)],
        mode="http",
        force_probe=True,
        task_type="canary",
        canary_beacon_secret="bsec",
    )
    assert 9 not in val._verified_regions
    assert val.region_claim_status[9] == "canary_failed"

    # 5. _challenge_constraints_match fails closed for unknown task_id when tracking challenges
    val.build_challenge("https://tracked.example/", target_region="APAC-ID")
    bogus = VantageProbeSynapse(
        task_id="unknown-id",
        task_type="live_probe",
        nonce="n",
        target_url="https://tracked.example/",
        target_region="APAC-ID",
    )
    assert val._challenge_constraints_match(bogus) is None


def test_egress_witness_python_ed25519_parity_and_fail_closed_allowlist() -> None:
    import time as _time
    from fastapi.testclient import TestClient
    from scripts.servers.egress_witness_server import canonical_witness_request_bytes, create_witness_app
    from subnet.ed25519_pure import Ed25519Keypair

    kp_miner = Ed25519Keypair.from_seed(b"\x51" * 32)
    kp_rogue = Ed25519Keypair.from_seed(b"\x52" * 32)

    # Without VANTAGE_ALLOWED_HOTKEYS, ed25519 caller auth MUST fail closed (403) even when caller_hmac_secret is set.
    no_allow_app = create_witness_app(
        witness_secret="wit-sec",
        caller_hmac_secret="caller-hmac",
        allowed_hotkeys=None,
    )
    with TestClient(no_allow_app) as c1:
        ts_ms = int(_time.time() * 1000)
        msg = canonical_witness_request_bytes(uid=1, hotkey=kp_rogue.hotkey, nonce="ed-n1", timestamp_ms=ts_ms)
        r_fail = c1.post(
            "/witness",
            json={
                "uid": 1,
                "hotkey": kp_rogue.hotkey,
                "nonce": "ed-n1",
                "timestamp_ms": ts_ms,
                "sig_scheme": "ed25519",
                "signature": kp_rogue.sign(msg).hex(),
            },
        )
        assert r_fail.status_code == 403

    # With allowlist, valid ed25519 from allowlisted miner succeeds and non-allowlisted fails 403.
    allow_app = create_witness_app(
        witness_secret="wit-sec",
        allowed_hotkeys=[kp_miner.hotkey],
    )
    with TestClient(allow_app) as c2:
        ts_ms = int(_time.time() * 1000)
        msg_ok = canonical_witness_request_bytes(uid=7, hotkey=kp_miner.hotkey, nonce="ed-n2", timestamp_ms=ts_ms)
        r_ok = c2.post(
            "/witness",
            json={
                "uid": 7,
                "hotkey": kp_miner.hotkey,
                "nonce": "ed-n2",
                "timestamp_ms": ts_ms,
                "sig_scheme": "ed25519",
                "signature": kp_miner.sign(msg_ok).hex(),
            },
        )
        assert r_ok.status_code == 200, r_ok.text
        assert r_ok.json()["egress_ip"] == "127.0.0.1"

        msg_bad = canonical_witness_request_bytes(uid=8, hotkey=kp_rogue.hotkey, nonce="ed-n3", timestamp_ms=ts_ms)
        r_rogue = c2.post(
            "/witness",
            json={
                "uid": 8,
                "hotkey": kp_rogue.hotkey,
                "nonce": "ed-n3",
                "timestamp_ms": ts_ms,
                "sig_scheme": "ed25519",
                "signature": kp_rogue.sign(msg_bad).hex(),
            },
        )
        assert r_rogue.status_code == 403


def test_egress_witness_python_rtt_challenge_and_blinded_nullifier_parity() -> None:
    import hashlib as _hashlib
    import hmac as _hmac
    import time as _time
    from fastapi.testclient import TestClient
    from scripts.servers.egress_witness_server import (
        canonical_witness_request_bytes,
        compute_blinded_prefix_nullifier,
        create_witness_app,
        evaluate_relativistic_rtt,
        ip_to_prefix_cidr,
        lookup_anchor_coord,
        lookup_region_centroid,
        verify_rtt_attestation,
    )
    from subnet.ed25519_pure import Ed25519Keypair
    from subnet.validator import verify_egress_witness

    kp_miner = Ed25519Keypair.from_seed(b"\x61" * 32)
    kp_witness = Ed25519Keypair.from_seed(b"\x62" * 32)
    wit_secret = "py-rtt-witness-secret"
    caller_secret = "py-rtt-caller-secret"
    epoch_salt = "py-epoch-salt-99"

    # 1. Cross-macro fail-closed PBQC RTT parity with Rust vantage_core::geo_rtt
    sg_anchor = lookup_anchor_coord("APAC-SG")
    us_anchor = lookup_anchor_coord("US-DC")
    id_centroid = lookup_region_centroid("APAC-ID")
    assert sg_anchor is not None and us_anchor is not None and id_centroid is not None
    assert evaluate_relativistic_rtt(sg_anchor, id_centroid, 24.0)["passed"] is True
    cross = evaluate_relativistic_rtt(us_anchor, id_centroid, 165.0)
    assert cross["passed"] is False
    assert cross["reason"] == "cross_macro_anchor_insufficient_for_region_proof"

    # 2. Witness /witness blinded_prefix_nullifier + /rtt-challenge/init + /complete (HMAC + Ed25519)
    app = create_witness_app(
        witness_secret=wit_secret,
        witness_ed25519_keypair=kp_witness,
        caller_hmac_secret=caller_secret,
        allowed_hotkeys=[kp_miner.hotkey],
        trust_x_forwarded_for=True,
        region="APAC-SG",
        epoch_salt=epoch_salt,
        max_rtt_challenges=3,
        max_rtt_init_per_minute=2,
    )
    with TestClient(app) as client:
        health = client.get("/health").json()
        assert health["ed25519_configured"] is True
        assert health["ed25519_public_key"] == kp_witness.public_key_hex
        assert "ML-DSA-65" in health["pqc_note"]

        ts_ms = int(_time.time() * 1000)
        w_msg = canonical_witness_request_bytes(uid=1, hotkey=kp_miner.hotkey, nonce="w-null-1", timestamp_ms=ts_ms)
        w_resp = client.post(
            "/witness",
            json={
                "uid": 1,
                "hotkey": kp_miner.hotkey,
                "nonce": "w-null-1",
                "timestamp_ms": ts_ms,
                "sig_scheme": "ed25519",
                "signature": kp_miner.sign(w_msg).hex(),
                "epoch_id": 42,
            },
            headers={"X-Forwarded-For": "114.124.200.12"},
        )
        assert w_resp.status_code == 200, w_resp.text
        w_body = w_resp.json()
        expected_nullifier = compute_blinded_prefix_nullifier(
            epoch_salt, ip_to_prefix_cidr("114.124.200.12"), 42
        )
        assert w_body["blinded_prefix_nullifier"] == expected_nullifier
        assert (
            verify_egress_witness(
                w_body["attestation"],
                uid=1,
                expected_hotkey=kp_miner.hotkey,
                nonce="w-null-1",
                witness_secret=wit_secret,
            )
            == "114.124.200.12"
        )

        # RTT init + complete with Ed25519 caller auth, verifying BOTH HMAC and Ed25519 witness signatures
        init_nonce = "rtt-init-1"
        init_msg = canonical_witness_request_bytes(uid=1, hotkey=kp_miner.hotkey, nonce=init_nonce, timestamp_ms=ts_ms)
        init_res = client.post(
            "/rtt-challenge/init",
            json={
                "uid": 1,
                "hotkey": kp_miner.hotkey,
                "claimed_region": "APAC-ID",
                "caller_nonce": init_nonce,
                "timestamp_ms": ts_ms,
                "sig_scheme": "ed25519",
                "signature": kp_miner.sign(init_msg).hex(),
            },
            headers={"X-Forwarded-For": "114.124.200.12"},
        )
        assert init_res.status_code == 200, init_res.text
        challenge_nonce = init_res.json()["nonce"]
        assert init_res.json()["anchor_id"] == "anchor-apac-sg"

        comp_caller_nonce = "rtt-comp-1"
        comp_msg = canonical_witness_request_bytes(
            uid=1, hotkey=kp_miner.hotkey, nonce=comp_caller_nonce, timestamp_ms=ts_ms
        )
        comp_res = client.post(
            "/rtt-challenge/complete",
            json={
                "uid": 1,
                "hotkey": kp_miner.hotkey,
                "nonce": challenge_nonce,
                "claimed_region": "APAC-ID",
                "caller_nonce": comp_caller_nonce,
                "timestamp_ms": ts_ms,
                "sig_scheme": "ed25519",
                "signature": kp_miner.sign(comp_msg).hex(),
            },
            headers={"X-Forwarded-For": "114.124.200.12"},
        )
        assert comp_res.status_code == 200, comp_res.text
        comp_body = comp_res.json()
        assert verify_rtt_attestation(
            comp_body["attestation"],
            signature=comp_body["signature"],
            witness_secret=wit_secret,
        )
        assert verify_rtt_attestation(
            comp_body["attestation"],
            ed25519_signature=comp_body["ed25519_signature"],
            witness_ed25519_pk_hex=kp_witness.public_key_hex,
        )

        # Per-IP rate limit: 2nd init from 114.124.200.12 succeeds, 3rd returns 429
        for n_i, expected_code in [(2, 200), (3, 429)]:
            cn = f"rtt-rl-{n_i}"
            m_rl = canonical_witness_request_bytes(uid=1, hotkey=kp_miner.hotkey, nonce=cn, timestamp_ms=ts_ms)
            sig_rl = _hmac.new(caller_secret.encode("utf-8"), m_rl, _hashlib.sha256).hexdigest()
            rl_resp = client.post(
                "/rtt-challenge/init",
                json={
                    "uid": 1,
                    "hotkey": kp_miner.hotkey,
                    "caller_nonce": cn,
                    "timestamp_ms": ts_ms,
                    "sig_scheme": "hmac",
                    "signature": sig_rl,
                },
                headers={"X-Forwarded-For": "114.124.200.12"},
            )
            assert rl_resp.status_code == expected_code

        # Non-evicting cache 429: fill remaining 2 slots from distinct IPs (1 slot already used by rtt-rl-2),
        # then 4th active entry MUST return 429 without evicting earlier active nonces.
        first_active = None
        for idx, ip_addr in enumerate(["114.124.201.1", "114.124.201.2", "114.124.201.3"]):
            cn = f"rtt-cap-{idx}"
            m_cap = canonical_witness_request_bytes(uid=1, hotkey=kp_miner.hotkey, nonce=cn, timestamp_ms=ts_ms)
            sig_cap = _hmac.new(caller_secret.encode("utf-8"), m_cap, _hashlib.sha256).hexdigest()
            cap_resp = client.post(
                "/rtt-challenge/init",
                json={
                    "uid": 1,
                    "hotkey": kp_miner.hotkey,
                    "caller_nonce": cn,
                    "timestamp_ms": ts_ms,
                    "sig_scheme": "hmac",
                    "signature": sig_cap,
                },
                headers={"X-Forwarded-For": ip_addr},
            )
            if idx < 2:
                assert cap_resp.status_code == 200
                if first_active is None:
                    first_active = (cap_resp.json()["nonce"], ip_addr)
            else:
                assert cap_resp.status_code == 429

        # Earlier active challenge was NOT evicted by the saturated 429 attempt
        assert first_active is not None
        cn_chk = "rtt-cap-check"
        m_chk = canonical_witness_request_bytes(uid=1, hotkey=kp_miner.hotkey, nonce=cn_chk, timestamp_ms=ts_ms)
        sig_chk = _hmac.new(caller_secret.encode("utf-8"), m_chk, _hashlib.sha256).hexdigest()
        chk_resp = client.post(
            "/rtt-challenge/complete",
            json={
                "uid": 1,
                "hotkey": kp_miner.hotkey,
                "nonce": first_active[0],
                "caller_nonce": cn_chk,
                "timestamp_ms": ts_ms,
                "sig_scheme": "hmac",
                "signature": sig_chk,
            },
            headers={"X-Forwarded-For": first_active[1]},
        )
        assert chk_resp.status_code == 200


def test_wave4_python_validator_pbqc_rtt_parity() -> None:
    import time
    from subnet.ed25519_pure import Ed25519Keypair
    from subnet.miner import BaseMiner
    from subnet.protocol import VantageProbeSynapse
    from subnet.reward import passes_hard_gate
    from subnet.validator import (
        KNOWN_REGIONS,
        BaseValidator,
        canonical_rtt_attestation_bytes,
        has_anchor_for_macro_region,
        lookup_anchor_coord,
        lookup_region_centroid,
    )

    assert len(KNOWN_REGIONS) == 8
    assert lookup_anchor_coord("APAC-VN") is not None
    assert lookup_region_centroid("EU-GB") is not None
    assert has_anchor_for_macro_region("APAC-ID") is True
    assert has_anchor_for_macro_region("AF-ZA") is False

    kp_miner = Ed25519Keypair.from_seed(b"\x51" * 32)
    kp_sg_anchor = Ed25519Keypair.from_seed(b"\x52" * 32)
    kp_us_anchor = Ed25519Keypair.from_seed(b"\x53" * 32)
    clean_html = "<html><head><title>Portal</title></head><body><p>Clean</p></body></html>"

    val = BaseValidator(
        require_rtt_attestation=True,
        witness_rtt_pubkeys={
            "anchor-apac-sg": kp_sg_anchor.public_key_hex,
            "anchor-us-dc": kp_us_anchor.public_key_hex,
        },
    )
    val.mark_geo_verified(1, "APAC-ID")
    miner = BaseMiner(uid=1, region="APAC-ID", keypair=kp_miner)
    now_ms = int(time.time() * 1000)

    def _build_signed_resp(rtt_extra: dict) -> VantageProbeSynapse:
        chal = val.build_challenge(
            "https://rtt-parity.example/",
            target_region="APAC-ID",
            probe_tier="tier1_fast",
            payload={"baseline_html": clean_html, "baseline_status": 200},
        )
        return miner.handle(
            VantageProbeSynapse.from_dict(chal.to_dict()),
            worker_fn=lambda _s: {
                "dom_hash": analyze_html(clean_html).dom_hash,
                "status_class": "clean",
                "drainer_signals": [],
                "cloaking_delta": 0.0,
                "status_code": 200,
                "redirect_chain": [],
                "evidence_html": clean_html,
                "rpc_calls": [],
                **rtt_extra,
            },
        )

    # 1. Honest same-macro RTT (APAC-SG -> APAC-ID at 24.0 ms) -> geo_score == 1.0
    honest_att = {
        "anchor_id": "anchor-apac-sg",
        "miner_uid": 1,
        "hotkey": kp_miner.hotkey,
        "nonce": "rtt-nonce-honest-1",
        "observed_rtt_ms": 24.0,
        "measured_at_ms": now_ms,
    }
    honest_sig = kp_sg_anchor.sign(canonical_rtt_attestation_bytes(honest_att)).hex()
    resp_honest = _build_signed_resp(
        {"rtt_attestation": honest_att, "rtt_ed25519_signature": honest_sig}
    )
    obs_honest = val.default_scorer(resp_honest, expected_uid=1, expected_hotkey=kp_miner.hotkey)
    assert obs_honest.evidence_valid is True
    assert obs_honest.geo_score == pytest.approx(1.0)
    assert passes_hard_gate(obs_honest) is True

    # 2. Replay of the exact same nonce -> geo_score == 0.0 (fails hard gate)
    resp_replay = _build_signed_resp(
        {"rtt_attestation": honest_att, "rtt_ed25519_signature": honest_sig}
    )
    obs_replay = val.default_scorer(resp_replay, expected_uid=1, expected_hotkey=kp_miner.hotkey)
    assert obs_replay.geo_score == 0.0
    assert passes_hard_gate(obs_replay) is False

    # 3. Cross-macro anchor + artificial sleep (US-DC -> APAC-ID at 165.0 ms) -> geo_score == 0.25
    cross_att = {
        "anchor_id": "anchor-us-dc",
        "miner_uid": 1,
        "hotkey": kp_miner.hotkey,
        "nonce": "rtt-nonce-cross-2",
        "observed_rtt_ms": 165.0,
        "measured_at_ms": now_ms,
    }
    cross_sig = kp_us_anchor.sign(canonical_rtt_attestation_bytes(cross_att)).hex()
    resp_cross = _build_signed_resp(
        {"rtt_attestation": cross_att, "rtt_ed25519_signature": cross_sig}
    )
    obs_cross = val.default_scorer(resp_cross, expected_uid=1, expected_hotkey=kp_miner.hotkey)
    assert obs_cross.geo_score == pytest.approx(0.25)
    assert passes_hard_gate(obs_cross) is False

    # 4. Stripped rtt_attestation when require_rtt_attestation=True -> geo_score == 0.0 (fails closed)
    resp_stripped = _build_signed_resp({})
    obs_stripped = val.default_scorer(resp_stripped, expected_uid=1, expected_hotkey=kp_miner.hotkey)
    assert obs_stripped.geo_score == 0.0
    assert passes_hard_gate(obs_stripped) is False

    # 5. Compatibility check: witness_secret alone without require_rtt_attestation/rtt_witness_secret/witness_rtt_pubkeys
    #    does NOT reject non-RTT fixtures.
    compat_val = BaseValidator(witness_secret="canary-only-secret")
    compat_val.mark_geo_verified(1, "APAC-ID")
    chal_c = compat_val.build_challenge(
        "https://compat-no-rtt.example/",
        target_region="APAC-ID",
        probe_tier="tier1_fast",
        payload={"baseline_html": clean_html, "baseline_status": 200},
    )
    resp_c = miner.handle(
        VantageProbeSynapse.from_dict(chal_c.to_dict()),
        worker_fn=lambda _s: {
            "dom_hash": analyze_html(clean_html).dom_hash,
            "status_class": "clean",
            "drainer_signals": [],
            "cloaking_delta": 0.0,
            "status_code": 200,
            "redirect_chain": [],
            "evidence_html": clean_html,
            "rpc_calls": [],
        },
    )
    obs_c = compat_val.default_scorer(resp_c, expected_uid=1, expected_hotkey=kp_miner.hotkey)
    assert obs_c.geo_score == pytest.approx(1.0)


def test_wave4_egress_witness_nullifier_parity_and_runtime_witness_wiring(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import hashlib as _hashlib
    import hmac as _hmac
    import time
    from api.server import _load_validator_for_consensus
    from subnet.ed25519_pure import Ed25519Keypair
    from subnet.miner import BaseMiner
    from subnet.protocol import VantageProbeSynapse
    from subnet.validator import (
        BaseValidator,
        compute_ip_prefix_hash,
        sign_runtime_witness,
        verify_egress_witness,
        verify_runtime_witness,
    )

    # 1. Cross-language verify_egress_witness parity for epoch_id=None vs epoch_id=42
    wit_secret = "parity-egress-secret"
    ts_f = round(time.time(), 3)
    body_none = {
        "uid": 7,
        "hotkey": "hk-parity",
        "nonce": "nonce-none",
        "egress_ip": "114.124.200.12",
        "observed_at_ts": ts_f,
    }
    msg_none = json.dumps(body_none, sort_keys=True, separators=(",", ":")).encode("utf-8")
    att_none = {
        **body_none,
        "sig_scheme": "hmac",
        "signature": _hmac.new(wit_secret.encode("utf-8"), msg_none, _hashlib.sha256).hexdigest(),
    }
    assert (
        verify_egress_witness(
            att_none,
            uid=7,
            expected_hotkey="hk-parity",
            nonce="nonce-none",
            witness_secret=wit_secret,
        )
        == "114.124.200.12"
    )

    body_ep = {**body_none, "nonce": "nonce-ep42", "blinded_prefix_nullifier": "ab" * 32}
    msg_ep = json.dumps(body_ep, sort_keys=True, separators=(",", ":")).encode("utf-8")
    att_ep = {
        **body_ep,
        "sig_scheme": "hmac",
        "signature": _hmac.new(wit_secret.encode("utf-8"), msg_ep, _hashlib.sha256).hexdigest(),
    }
    assert (
        verify_egress_witness(
            att_ep,
            uid=7,
            expected_hotkey="hk-parity",
            nonce="nonce-ep42",
            witness_secret=wit_secret,
        )
        == "114.124.200.12"
    )

    # 2. Gateway _load_validator_for_consensus hydrates VANTAGE_RUNTIME_WITNESS_SECRET & PUBKEYS
    rw_kp = Ed25519Keypair.from_seed(b"\x71" * 32)
    monkeypatch.setenv("VANTAGE_RUNTIME_WITNESS_SECRET", "rw-hmac-secret-1")
    monkeypatch.setenv(
        "VANTAGE_RUNTIME_WITNESS_PUBKEYS",
        json.dumps({"sandbox-1": rw_kp.public_key_hex}),
    )
    val_gw, _ = _load_validator_for_consensus(hmac_secret="probe-hmac")
    assert val_gw.witness_secret == "rw-hmac-secret-1"
    assert val_gw.witness_pubkeys.get("sandbox-1") == rw_kp.public_key_hex

    syn = VantageProbeSynapse(
        task_id="rw-task-1",
        task_type="live_probe",
        target_url="https://example.org/",
        nonce="rw-nonce-1",
        miner_uid=1,
        dom_hash="d" * 64,
    )
    rpc_calls = [{"method": "eth_sendTransaction", "params": []}]
    att_hmac = sign_runtime_witness(
        task_id=syn.task_id,
        nonce=syn.nonce,
        uid=1,
        dom_hash=syn.dom_hash,
        rpc_calls=rpc_calls,
        witness_secret="rw-hmac-secret-1",
    )
    assert verify_runtime_witness(
        syn,
        {"rpc_calls": rpc_calls, "runtime_witness_attestation": att_hmac},
        witness_secret=val_gw.witness_secret,
        witness_pubkeys=val_gw.witness_pubkeys,
    )
    att_ed = sign_runtime_witness(
        task_id=syn.task_id,
        nonce=syn.nonce,
        uid=1,
        dom_hash=syn.dom_hash,
        rpc_calls=rpc_calls,
        witness_keypair=rw_kp,
    )
    assert verify_runtime_witness(
        syn,
        {"rpc_calls": rpc_calls, "runtime_witness_attestation": att_ed},
        witness_secret=val_gw.witness_secret,
        witness_pubkeys=val_gw.witness_pubkeys,
    )

    # 3. Cluster-style distinct task_ids for same (target_url, region) still trigger 0.15 outlier cap
    clean_html = "<html><head><title>Portal</title></head><body><p>Clean</p></body></html>"
    rogue_html = (
        "<html><head><title>Claim</title></head><body>"
        "<script>const p='Permit2'; window.ethereum.request({method:'eth_sendTransaction'});</script>"
        "</body></html>"
    )
    val = BaseValidator(hmac_secret="cluster-py-outlier")
    resps = []
    bindings = []
    for uid, ip, is_rogue in (
        (1, "1.1.1.10", False),
        (2, "8.8.8.20", False),
        (3, "9.9.9.30", False),
        (4, "4.2.2.40", True),
    ):
        pref = compute_ip_prefix_hash(ip)
        val.mark_geo_verified(uid, "APAC-ID")
        val._observed_prefixes[uid] = pref
        chal = val.build_challenge(
            "https://cluster-shared-url.example/",
            target_region="APAC-ID",
            payload={"baseline_html": clean_html, "baseline_status": 200},
        )
        m = BaseMiner(uid=uid, region="APAC-ID", ip_prefix_hash=pref, hmac_secret="cluster-py-outlier")
        html = rogue_html if is_rogue else clean_html
        resp = m.handle(
            VantageProbeSynapse.from_dict(chal.to_dict()),
            worker_fn=lambda _s, _h=html: {
                "dom_hash": analyze_html(_h).dom_hash,
                "status_class": "cloaked_malicious" if "Permit2" in _h else "clean",
                "drainer_signals": ["Permit2", "eth_sendTransaction"] if "Permit2" in _h else [],
                "cloaking_delta": 0.9 if "Permit2" in _h else 0.0,
                "status_code": 200,
                "redirect_chain": [],
                "evidence_html": _h,
                "rpc_calls": [],
            },
        )
        resps.append(resp)
        bindings.append((uid, None))

    val.evaluate_step(resps, expected_bindings=bindings, active_uids=[1, 2, 3, 4])
    tel = val.get_miner_telemetry_snapshot()
    assert tel["4"]["correctness"] == pytest.approx(0.15)
    assert "consensus_outlier_unattested_malicious" in tel["4"].get("telemetry_flags", [])
