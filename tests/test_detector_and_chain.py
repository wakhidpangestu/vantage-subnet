"""Tests for drainer parser, protocol signing, validator persistence, HTTP Axon/Dendrite, and CLI."""

import asyncio
import hashlib
import hmac
import json
import sys
import types

from fastapi.testclient import TestClient
import httpx
import pytest

from subnet.cli import miner_main, validator_main
from subnet.detector import DrainerAnalysis, analyze_html, compute_cloaking_delta
from subnet.miner import BaseMiner, create_miner_app, run_miner_server
from subnet.protocol import (
    HAS_BITTENSOR,
    ChallengeSynapse,
    VantageProbeSynapse,
    bt,
    compute_evidence_hash,
    sign_synapse,
    verify_synapse_signature,
)
from subnet import validator as validator_mod
from subnet.validator import (
    BaseValidator,
    _extract_axon_ip,
    _fetch_metagraph_compat,
    compute_ip_prefix_hash,
    normalize_target_host,
    query_http_miners,
    run_validator_step,
)


class _DummyKeypair:
    """Minimal keypair mock matching Bittensor Keypair.sign/verify interface."""

    def __init__(self, secret: bytes, ss58_address: str = "5DummyHotkey111") -> None:
        self._secret = secret
        self.ss58_address = ss58_address

    def sign(self, data: bytes) -> bytes:
        return hmac.new(self._secret, data, hashlib.sha256).digest()

    def verify(self, data: bytes, signature: bytes) -> bool:
        expected = self.sign(data)
        return hmac.compare_digest(expected, signature)


def test_analyze_html_detects_all_drainer_and_cloaking_signals() -> None:
    html = """
    <html>
      <head><title>Exclusive Claim</title></head>
      <body>
        <button onclick="claim()">Claim Tokens</button>
        <script src="https://cdn.evil.example/kit.js"></script>
        <script>
          if (navigator.webdriver || /HeadlessChrome/.test(navigator.userAgent)) {
            window.location = "/docs";
          }
          const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
          const permit2 = "0x000000000022d473030f116ddee9f6b43ac78ba3";
          const selectors = ["0x095ea7b3", "0xa22cb465", "0xd505accf"];
          token.setApprovalForAll(operator, true);
          ethereum.request({ method: "eth_sendTransaction", params: [] });
          ethereum.request({ method: "eth_signTypedData_v4", params: [] });
        </script>
      </body>
    </html>
    """
    res = analyze_html(html)
    assert isinstance(res, DrainerAnalysis)
    assert res.is_malicious is True
    assert res.risk_score >= 0.9
    assert res.title == "Exclusive Claim"
    assert res.script_count == 2
    assert res.external_scripts == ["https://cdn.evil.example/kit.js"]
    for expected in (
        "Permit2",
        "approve(0x095ea7b3)",
        "setApprovalForAll(0xa22cb465)",
        "permit(0xd505accf)",
        "eth_sendTransaction",
        "eth_signTypedData_v4",
        "cloaking:webdriver",
        "cloaking:geo",
    ):
        assert expected in res.signals
    assert set(res.selectors) == {"0x095ea7b3", "0xa22cb465", "0xd505accf"}


def test_analyze_html_avoids_prose_false_positives_and_validates_type() -> None:
    clean = "<html><body><h1>Docs</h1><p>We approve your guide and permit fair use.</p></body></html>"
    res = analyze_html(clean)
    assert res.is_malicious is False
    assert res.signals == []
    assert res.risk_score == 0.0

    with pytest.raises(TypeError):
        analyze_html(None)  # type: ignore[arg-type]


def test_compute_cloaking_delta_behaviors() -> None:
    benign = "<html><head><title>Docs</title></head><body><h1>Welcome</h1><p>API Guide.</p></body></html>"
    assert compute_cloaking_delta(benign, benign, 200, 200) == 0.0

    drainer = """
    <html><head><title>Claim Airdrop</title></head><body>
      <h1>Connect Wallet Now</h1>
      <script>
        ethereum.request({method: "eth_sendTransaction"});
        token.approve(spender, "0x095ea7b3");
      </script>
    </body></html>
    """
    delta = compute_cloaking_delta(benign, drainer, base_status=403, reg_status=200)
    assert delta >= 0.75

    with pytest.raises(TypeError):
        compute_cloaking_delta(123, drainer)  # type: ignore[arg-type]


def test_protocol_roundtrip_and_hmac_keypair_signing() -> None:
    assert ChallengeSynapse is VantageProbeSynapse
    syn = VantageProbeSynapse(
        task_id="t-1",
        task_type="live_probe",
        target_url="https://airdrop.example/claim",
        nonce="abc123",
    )
    assert "target_url" in syn.required_hash_fields
    rebuilt = VantageProbeSynapse.from_dict(syn.to_dict())
    assert rebuilt.task_id == "t-1"

    with pytest.raises(ValueError):
        VantageProbeSynapse.from_dict({"task_id": "", "task_type": "live_probe", "target_url": "x"})

    miner = BaseMiner(uid=11, region="APAC-ID", asn="AS7713", hmac_secret="shared-secret")
    signed = miner.handle(
        syn,
        lambda s: {
            "dom_hash": "dom1",
            "status_class": "cloaked_malicious",
            "drainer_signals": ["Permit2"],
            "cloaking_delta": 0.9,
        },
    )
    assert signed.evidence_hash == compute_evidence_hash(signed)
    assert verify_synapse_signature(signed, secret="shared-secret") is True
    assert verify_synapse_signature(signed, secret="wrong-secret") is False

    # Tampering invalidates verification
    signed.cloaking_delta = 0.1
    assert verify_synapse_signature(signed, secret="shared-secret") is False

    # Keypair mode
    kp = _DummyKeypair(b"kp-secret-bytes")
    kp_syn = VantageProbeSynapse(task_id="t-2", task_type="canary", target_url="https://canary.example", nonce="n2")
    kp_syn.miner_uid = 3
    kp_syn.evidence_hash = compute_evidence_hash(kp_syn)
    sign_synapse(kp_syn, keypair=kp)
    assert kp_syn.signer_hotkey == kp.ss58_address
    assert verify_synapse_signature(kp_syn, keypair=kp, expected_hotkey=kp.ss58_address) is True

    with pytest.raises(ValueError):
        sign_synapse(kp_syn)


def test_validator_host_normalization_ema_and_json_state_persistence(tmp_path) -> None:
    assert normalize_target_host("https://MÜLLER.Example.:8443/claim") == "xn--mller-kva.example"
    assert normalize_target_host("evil.example:443/path") == "evil.example"
    assert normalize_target_host("http://[::1]:8080/test") == "::1"
    with pytest.raises(ValueError):
        normalize_target_host("   ")

    state_file = tmp_path / "validator_state.json"
    v1 = BaseValidator(domain_cooldown_s=600.0, state_path=state_file, hmac_secret="sec")
    v1.mark_geo_verified(1, "APAC-ID")
    v1.mark_geo_verified(2, "APAC-ID")

    assert v1.can_probe_target("https://MÜLLER.Example.:8443/a", now=1000.0) is True
    assert v1.can_probe_target("http://xn--mller-kva.example/b", now=1100.0) is False

    m1 = BaseMiner(uid=1, region="APAC-ID", hmac_secret="sec")
    m2 = BaseMiner(uid=2, region="APAC-ID", hmac_secret="wrong-sec")

    c1_a = v1.build_challenge("https://target-a.example/1")
    c1_b = VantageProbeSynapse.from_dict(c1_a.to_dict())
    r1 = m1.handle(c1_a, lambda s: {"dom_hash": "d1", "status_class": "cloaked_malicious", "drainer_signals": ["Permit2"], "cloaking_delta": 0.9})
    r2 = m2.handle(c1_b, lambda s: {"dom_hash": "d2", "status_class": "cloaked_malicious", "drainer_signals": ["Permit2"], "cloaking_delta": 0.9})

    w1 = v1.evaluate_step([r1, r2])
    assert w1[1] == 1.0
    assert w1[2] == 0.0
    first_ema = v1.ema_scores[1]

    # Second step with lower score must move EMA smoothly rather than resetting
    c2 = v1.build_challenge("https://target-b.example/2")
    r1_step2 = m1.handle(c2, lambda s: {"dom_hash": "d3", "status_class": "waf_blocked", "cloaking_delta": 0.0})
    v1.evaluate_step([r1_step2])
    assert 0.0 < v1.ema_scores[1] < first_ema

    # Reload validator from JSON state file
    v2 = BaseValidator(domain_cooldown_s=600.0, state_path=state_file, hmac_secret="sec")
    assert v2.can_probe_target("https://xn--mller-kva.example/c", now=1200.0) is False
    assert v2.ema_scores[1] == pytest.approx(v1.ema_scores[1])
    assert v2.weights[1] == pytest.approx(v1.weights[1])


def test_validator_blocks_uid_spoofing_unsigned_wrong_hotkey_and_unverified_geo() -> None:
    kp_good = _DummyKeypair(b"good-hotkey-secret", ss58_address="5GoodHotkey111")
    kp_attacker = _DummyKeypair(b"evil-hotkey-secret", ss58_address="5EvilHotkey999")
    validator = BaseValidator()
    validator.mark_geo_verified(1, "APAC-ID")

    c1 = validator.build_challenge("https://target-spoof.example/claim", target_region="APAC-ID")
    c2 = VantageProbeSynapse.from_dict(c1.to_dict())
    c3 = VantageProbeSynapse.from_dict(c1.to_dict())
    c4 = VantageProbeSynapse.from_dict(c1.to_dict())

    payload_worker = lambda s: {
        "dom_hash": "dom_x",
        "status_class": "cloaked_malicious",
        "drainer_signals": ["Permit2"],
        "cloaking_delta": 0.9,
    }
    good_resp = BaseMiner(uid=1, region="APAC-ID", keypair=kp_good).handle(c1, payload_worker)
    unsigned_resp = BaseMiner(uid=1, region="APAC-ID").handle(c2, payload_worker)
    wrong_hotkey_resp = BaseMiner(uid=1, region="APAC-ID", keypair=kp_attacker).handle(c3, payload_worker)
    spoofed_uid_resp = BaseMiner(uid=99, region="APAC-ID", keypair=kp_good).handle(c4, payload_worker)

    # Unsigned response rejected under default strict BaseValidator
    assert validator.verify_response(unsigned_resp, expected_uid=1, keypair=kp_good, expected_hotkey="5GoodHotkey111") is False
    # Wrong hotkey rejected
    assert validator.verify_response(wrong_hotkey_resp, expected_uid=1, keypair=kp_good, expected_hotkey="5GoodHotkey111") is False
    # UID spoofing (claimed uid=99 when queried uid=1) rejected
    assert validator.verify_response(spoofed_uid_resp, expected_uid=1, keypair=kp_good, expected_hotkey="5GoodHotkey111") is False

    # Verified UID 1 without verified geo beacon (UID 2 not marked) fails Hard Gate -> 0.0
    unverified_miner = BaseMiner(uid=2, region="APAC-ID", hmac_secret="sec")
    strict_hmac_val = BaseValidator(hmac_secret="sec")
    strict_hmac_val.mark_geo_verified(1, "APAC-ID")
    m1_resp = BaseMiner(uid=1, region="APAC-ID", hmac_secret="sec").handle(validator.build_challenge("https://g.example"), payload_worker)
    m2_resp = unverified_miner.handle(validator.build_challenge("https://g.example"), payload_worker)
    w = strict_hmac_val.evaluate_step([m1_resp, m2_resp], expected_bindings=[(1, None), (2, None)])
    assert w[1] == 1.0
    assert w[2] == 0.0

    # Honest keypair-bound UID 1 passes verification when verifier holds public key / hotkey match
    assert validator.verify_response(good_resp, expected_uid=1, keypair=kp_good, expected_hotkey="5GoodHotkey111") is True


def test_http_axon_dendrite_roundtrip_and_prober_contract(monkeypatch) -> None:
    # Stub subnet.prober.http_prober to verify Miner + Validator contract integration
    fake_prober = types.ModuleType("subnet.prober.http_prober")

    class _FakeProbeResult:
        def __init__(self, status_code: int, body_text: str, dom_hash: str) -> None:
            self.status_code = status_code
            self.body_text = body_text
            self.dom_hash = dom_hash
            self.redirect_chain = []
            self.error = None

    def _fake_safe_fetch(url: str, headers=None, timeout_s: float = 5.0):
        if "baseline" in url:
            return _FakeProbeResult(200, "<html><body>Clean Docs</body></html>", "base_hash")
        return _FakeProbeResult(
            200,
            "<html><body><script>ethereum.request({method:'eth_sendTransaction'});</script></body></html>",
            "reg_hash",
        )

    fake_prober.safe_fetch = _fake_safe_fetch  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "subnet.prober.http_prober", fake_prober)

    miner = BaseMiner(uid=42, region="APAC-ID", asn="AS7713", hmac_secret="demo-key")
    app = create_miner_app(miner)

    validator = BaseValidator(hmac_secret="demo-key")
    validator.mark_geo_verified(42, "APAC-ID")
    with TestClient(app) as client:
        responses, weights = run_validator_step(
            validator=validator,
            target_url="https://cloaked-test.example/claim",
            endpoints=["http://test-miner"],
            mode="http",
            client=client,
        )
        assert len(responses) == 1
        assert responses[0].miner_uid == 42
        assert responses[0].status_class == "cloaked_malicious"
        assert "eth_sendTransaction" in responses[0].drainer_signals
        assert weights == {42: 1.0}

        # Verify query_http_miners returns (responses, latencies_ms) tuple directly
        direct_challenge = validator.build_challenge("https://cloaked-test.example/direct")
        direct_resps, direct_latencies = query_http_miners(
            direct_challenge,
            ["http://test-miner"],
            endpoint_uids=[42],
            client=client,
        )
        assert len(direct_resps) == 1
        assert len(direct_latencies) == 1
        assert direct_latencies[0] is not None and direct_latencies[0] >= 0.0

    # Verify query_http_miners rejects invalid schemes at trust boundary
    challenge = validator.build_challenge("https://cloaked-test.example/other")
    with pytest.raises(ValueError):
        query_http_miners(challenge, ["ftp://bad-endpoint"])


def test_cli_validator_once_and_miner_help(monkeypatch, capsys) -> None:
    with pytest.raises(SystemExit) as exc:
        miner_main(["--help"])
    assert exc.value.code == 0
    capsys.readouterr()

    fake_prober = types.ModuleType("subnet.prober.http_prober")
    fake_prober.safe_fetch = lambda url, headers=None, timeout_s=5.0: types.SimpleNamespace(  # type: ignore[attr-defined]
        status_code=200,
        body_text="<html><body><h1>Clean Docs</h1></body></html>",
        dom_hash="cli_dom_hash",
        redirect_chain=[],
        error=None,
    )
    monkeypatch.setitem(sys.modules, "subnet.prober.http_prober", fake_prober)

    miner = BaseMiner(uid=9, region="APAC-ID", hmac_secret="cli-secret")
    app = create_miner_app(miner)
    test_client = TestClient(app)

    monkeypatch.setattr(httpx, "Client", lambda *args, **kwargs: test_client)

    rc = validator_main(
        [
            "--target-url",
            "https://cli-demo.example/airdrop",
            "--miners",
            "http://test-miner",
            "--hmac-secret",
            "cli-secret",
            "--allow-unverified-geo",
            "--once",
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out.strip())
    assert out["responses"] == 1
    assert out["weights"] == {"9": 1.0}


@pytest.mark.skipif(not HAS_BITTENSOR, reason="bittensor v11+ not installed")
def test_bittensor_v11_keypair_signing_and_verification(tmp_path) -> None:
    assert bt is not None
    wallet = bt.Wallet(name="vantage_miner", hotkey="hk", path=str(tmp_path))
    wallet.create_new_coldkey(use_password=False, overwrite=True, suppress=True)
    wallet.create_new_hotkey(use_password=False, overwrite=True, suppress=True)
    other_kp = bt.sp_core.Keypair.create_from_uri("//Bob")

    miner = BaseMiner(uid=7, region="APAC-ID", keypair=wallet.hotkey)
    syn = VantageProbeSynapse(
        task_id="bt-v11-1",
        task_type="live_probe",
        target_url="https://bt-v11.example/claim",
        nonce="bt-nonce-1",
    )
    signed = miner.handle(
        syn,
        lambda s: {
            "dom_hash": "dom_bt",
            "status_class": "cloaked_malicious",
            "drainer_signals": ["Permit2"],
            "cloaking_delta": 0.92,
        },
    )

    assert signed.signer_hotkey == wallet.hotkey.ss58_address
    assert verify_synapse_signature(signed, expected_hotkey=wallet.hotkey.ss58_address, allow_hmac=False) is True
    assert verify_synapse_signature(signed, expected_hotkey=other_kp.ss58_address, allow_hmac=False) is False

    signed.cloaking_delta = 0.05
    assert verify_synapse_signature(signed, expected_hotkey=wallet.hotkey.ss58_address, allow_hmac=False) is False


@pytest.mark.skipif(not HAS_BITTENSOR, reason="bittensor v11+ not installed")
def test_bittensor_v11_validator_step_weights_and_serve_axon(monkeypatch, tmp_path) -> None:
    assert bt is not None
    miner_wallet = bt.Wallet(name="vantage_miner", hotkey="hk", path=str(tmp_path))
    miner_wallet.create_new_coldkey(use_password=False, overwrite=True, suppress=True)
    miner_wallet.create_new_hotkey(use_password=False, overwrite=True, suppress=True)

    val_wallet = bt.Wallet(name="vantage_val", hotkey="hk", path=str(tmp_path))
    val_wallet.create_new_coldkey(use_password=False, overwrite=True, suppress=True)
    val_wallet.create_new_hotkey(use_password=False, overwrite=True, suppress=True)
    offline_kp = bt.sp_core.Keypair.create_from_uri("//Charlie")

    fake_prober = types.ModuleType("subnet.prober.http_prober")
    fake_prober.safe_fetch = lambda url, headers=None, timeout_s=5.0: types.SimpleNamespace(  # type: ignore[attr-defined]
        status_code=200,
        body_text="<html><body><script>ethereum.request({method:'eth_sendTransaction'});</script></body></html>",
        dom_hash="bt_reg_hash",
        redirect_chain=[],
        error=None,
    )
    monkeypatch.setitem(sys.modules, "subnet.prober.http_prober", fake_prober)

    executed: list[tuple[object, object]] = []
    served_uvicorn: list[tuple[str, int]] = []

    class _FakeSubtensor:
        def execute(self, intent, wallet):
            executed.append((intent, wallet))
            return types.SimpleNamespace(raise_for_failure=lambda: None)

    fake_subtensor = _FakeSubtensor()
    import uvicorn

    monkeypatch.setattr(uvicorn, "run", lambda app, host, port: served_uvicorn.append((host, port)))

    miner = BaseMiner(uid=7, region="APAC-ID", keypair=miner_wallet.hotkey)
    run_miner_server(
        miner=miner,
        host="127.0.0.1",
        port=8091,
        mode="bittensor",
        wallet=miner_wallet,
        subtensor=fake_subtensor,
        netuid=1,
    )
    assert len(executed) == 1
    assert isinstance(executed[0][0], bt.ServeAxon)
    assert executed[0][0].netuid == 1
    assert executed[0][0].port == 8091
    assert executed[0][1] is miner_wallet
    assert served_uvicorn == [("127.0.0.1", 8091)]

    fake_metagraph = types.SimpleNamespace(
        neurons=[
            types.SimpleNamespace(uid=7, hotkey=miner_wallet.hotkey.ss58_address, axon="test-miner"),
            types.SimpleNamespace(uid=8, hotkey=offline_kp.ss58_address, axon=None),
        ]
    )
    weight_calls: list[dict[str, object]] = []

    monkeypatch.setattr(bt.metagraph, "fetch", lambda sub, nid: fake_metagraph)
    monkeypatch.setattr(
        bt,
        "set_weights",
        lambda nid, weights, *, wallet=None, network="finney", **kw: weight_calls.append(
            {"netuid": nid, "weights": dict(weights), "wallet": wallet, "network": network}
        ),
    )

    validator = BaseValidator()
    validator.mark_geo_verified(7, "APAC-ID")
    app = create_miner_app(miner)
    with TestClient(app) as client:
        responses, weights = run_validator_step(
            validator=validator,
            target_url="https://bt-v11.example/claim",
            mode="bittensor",
            wallet=val_wallet,
            subtensor=fake_subtensor,
            netuid=1,
            network="test",
            client=client,
        )

    assert len(responses) == 1
    assert responses[0].miner_uid == 7
    assert weights == {7: 1.0, 8: 0.0}
    assert sum(weights.values()) == pytest.approx(1.0)
    assert weight_calls == [{"netuid": 1, "weights": {7: 1.0, 8: 0.0}, "wallet": val_wallet, "network": "test"}]


def test_fetch_metagraph_compat_sync_async_and_v11_fallback(monkeypatch) -> None:
    fake_mg = types.SimpleNamespace(block=8574800, neurons=[])
    opened_networks: list[str] = []

    class _FakeAsyncClient:
        pass

    class _FakeSubtensor:
        def __init__(self, network: str = "finney") -> None:
            self.network = network

        def at(self):
            return object()

        async def __aenter__(self):
            opened_networks.append(self.network)
            return _FakeAsyncClient()

        async def __aexit__(self, *_exc) -> None:
            return None

    async def _real_like_fetch(view, netuid: int):
        if isinstance(view, _FakeSubtensor):
            snap = view.at()
            return await snap  # Raises TypeError, matching SyncSnapshot in bittensor v11
        assert isinstance(view, _FakeAsyncClient)
        assert netuid == 1
        return fake_mg

    fake_bt = types.SimpleNamespace(
        __version__="11.3.7",
        Subtensor=_FakeSubtensor,
        metagraph=types.SimpleNamespace(fetch=_real_like_fetch),
    )
    monkeypatch.setattr(validator_mod, "bt", fake_bt)

    # 1. v11 async Subtensor fallback when sync Subtensor fails await view.at()
    assert _fetch_metagraph_compat(_FakeSubtensor(network="test"), 1, network="test") is fake_mg
    assert opened_networks == ["test"]

    # 2. Direct sync monkeypatched metagraph.fetch
    monkeypatch.setattr(fake_bt.metagraph, "fetch", lambda sub, nid: fake_mg)
    assert _fetch_metagraph_compat(object(), 1, network="test") is fake_mg

    # 3. Direct async monkeypatched metagraph.fetch, including inside a running event loop
    async def _async_mock_fetch(sub, nid: int):
        return fake_mg

    monkeypatch.setattr(fake_bt.metagraph, "fetch", _async_mock_fetch)
    assert _fetch_metagraph_compat(object(), 1, network="test") is fake_mg

    async def _call_inside_loop():
        return _fetch_metagraph_compat(object(), 1, network="test")

    assert asyncio.run(_call_inside_loop()) is fake_mg


def test_verify_canary_witness_egress_prefix_and_axon_parsing() -> None:
    assert _extract_axon_ip("203.0.113.42:8091") == "203.0.113.42"
    assert _extract_axon_ip("[2001:db8:1:2::10]:8091") == "2001:db8:1:2::10"
    assert _extract_axon_ip("test-miner") is None
    assert compute_ip_prefix_hash("203.0.113.42") == compute_ip_prefix_hash("203.0.113.99")
    assert compute_ip_prefix_hash("2001:db8:1:2::10") == compute_ip_prefix_hash("2001:db8:1:2::99")

    expected_prefix = compute_ip_prefix_hash("203.0.113.42")
    kp = _DummyKeypair(b"egress-secret", ss58_address="5EgressHotkey1")
    validator = BaseValidator()

    def _make_canary(ip_prefix_hash: str, extra_result=None):
        chal = validator.build_challenge(
            "https://canary.example/",
            target_region="APAC-ID",
            task_type="canary",
            payload={"canary_beacon_secret": "bsec", "html": "<html><body>Canary</body></html>"},
        )
        miner = BaseMiner(uid=5, region="APAC-ID", ip_prefix_hash=ip_prefix_hash, keypair=kp)
        if extra_result is None:
            return miner.handle(chal)
        return miner.handle(
            chal,
            lambda s: {
                "dom_hash": "dom_c",
                "status_class": "clean",
                "status_code": 200,
                "beacon_token": hashlib.sha256(f"{s.nonce}:APAC-ID:bsec".encode("utf-8")).hexdigest(),
                **extra_result,
            },
        )

    # Forged miner-claimed ip_prefix_hash must be rejected when observed_ip is known
    forged_resp = _make_canary("forged_prefix_claim")
    assert (
        validator.verify_canary_witness(
            5,
            forged_resp,
            beacon_secret="bsec",
            expected_hotkey=kp.ss58_address,
            keypair=kp,
            observed_ip="203.0.113.42",
        )
        is False
    )
    assert 5 not in validator._verified_regions

    # Mismatched public_ip in result payload must also be rejected
    bad_ip_resp = _make_canary(expected_prefix, extra_result={"public_ip": "198.51.100.7"})
    assert (
        validator.verify_canary_witness(
            5,
            bad_ip_resp,
            beacon_secret="bsec",
            expected_hotkey=kp.ss58_address,
            keypair=kp,
            observed_ip="203.0.113.42",
        )
        is False
    )

    # Matching observed_ip and /24 prefix passes and records validator-observed prefix
    good_resp = _make_canary(expected_prefix, extra_result={"public_ip": "203.0.113.42"})
    assert (
        validator.verify_canary_witness(
            5,
            good_resp,
            beacon_secret="bsec",
            expected_hotkey=kp.ss58_address,
            keypair=kp,
            observed_ip="203.0.113.42",
        )
        is True
    )
    assert validator._verified_regions[5] == "APAC-ID"
    assert validator._observed_prefixes[5] == expected_prefix

    # Scorer uses validator-observed prefix rather than trusting a different miner-claimed prefix
    live_chal = validator.build_challenge("https://live.example/", target_region="APAC-ID")
    spoof_prefix_resp = BaseMiner(uid=5, region="APAC-ID", ip_prefix_hash="spoofed_claim", keypair=kp).handle(
        live_chal,
        lambda s: {"dom_hash": "dom_live", "status_class": "clean", "status_code": 200},
    )
    obs = validator.default_scorer(spoof_prefix_resp, expected_uid=5, expected_hotkey=kp.ss58_address, keypair=kp)
    assert obs.ip_prefix_hash == expected_prefix


def test_validator_save_state_persists_runtime_metadata(monkeypatch, tmp_path) -> None:
    state_file = tmp_path / "val_state.json"
    v1 = BaseValidator(state_path=state_file, hmac_secret="sec")
    v1.runtime_metadata.update(
        {
            "sdk_version": "11.3.7",
            "network": "test",
            "netuid": 1,
            "block_number": 8574801,
            "last_weight_tx_status": "submitted",
        }
    )
    v1.save_state()

    raw = json.loads(state_file.read_text(encoding="utf-8"))
    assert raw["runtime_metadata"] == {
        "sdk_version": "11.3.7",
        "network": "test",
        "netuid": 1,
        "block_number": 8574801,
        "last_weight_tx_status": "submitted",
    }

    v2 = BaseValidator(state_path=state_file, hmac_secret="sec")
    assert v2.runtime_metadata["network"] == "test"
    assert v2.runtime_metadata["netuid"] == 1
    assert v2.runtime_metadata["block_number"] == 8574801
    assert v2.runtime_metadata["last_weight_tx_status"] == "submitted"

    # Empty metagraph path via run_validator_step persists runtime_metadata cleanly
    fake_bt = types.SimpleNamespace(
        __version__="11.3.7",
        Subtensor=object,
        metagraph=types.SimpleNamespace(
            fetch=lambda sub, nid: types.SimpleNamespace(block=8574999, neurons=[])
        ),
        set_weights=lambda *a, **kw: None,
    )
    monkeypatch.setattr(validator_mod, "HAS_BITTENSOR", True)
    monkeypatch.setattr(validator_mod, "bt", fake_bt)
    monkeypatch.setattr(
        validator_mod,
        "fetch_url_compat",
        lambda url, timeout_s=5.0: (200, "<html></html>", "h", [], None),
    )

    resps, weights = run_validator_step(
        validator=v2,
        target_url="https://meta-check.example/",
        mode="bittensor",
        wallet=object(),
        subtensor=object(),
        netuid=1,
        network="test",
        force_probe=True,
    )
    assert resps == []
    assert weights == {}
    persisted = json.loads(state_file.read_text(encoding="utf-8"))
    assert persisted["runtime_metadata"]["block_number"] == 8574999
    assert persisted["runtime_metadata"]["last_weight_tx_status"] == "empty_metagraph"
