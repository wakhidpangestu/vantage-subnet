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
from subnet.miner import (
    EVIDENCE_HTML_MAX_CHARS,
    BaseMiner,
    create_miner_app,
    fetch_url_compat,
    run_miner_server,
)
from subnet.protocol import (
    HAS_BITTENSOR,
    ChallengeSynapse,
    VantageProbeSynapse,
    bt,
    compute_evidence_hash,
    sign_synapse,
    verify_synapse_signature,
)
from subnet.reward import score_response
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
from subnet.auth import CallerPolicy
from subnet.canary import canary_beacon_token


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
          fetch("https://ipapi.co/json");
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

    malicious_html = "<html><body><script>const p = 'Permit2';</script></body></html>"
    malicious_hash = analyze_html(malicious_html).dom_hash
    c1_a = v1.build_challenge("https://target-a.example/1")
    c1_b = VantageProbeSynapse.from_dict(c1_a.to_dict())
    r1 = m1.handle(
        c1_a,
        lambda s: {
            "dom_hash": malicious_hash,
            "evidence_html": malicious_html,
            "status_code": 200,
            "status_class": "cloaked_malicious",
            "drainer_signals": ["Permit2"],
            "cloaking_delta": 0.9,
        },
    )
    r2 = m2.handle(
        c1_b,
        lambda s: {
            "dom_hash": malicious_hash,
            "evidence_html": malicious_html,
            "status_code": 200,
            "status_class": "cloaked_malicious",
            "drainer_signals": ["Permit2"],
            "cloaking_delta": 0.9,
        },
    )

    w1 = v1.evaluate_step([r1, r2])
    assert w1[1] == 1.0
    assert w1[2] == 0.0
    first_ema = v1.ema_scores[1]

    # Second step with lower score must move EMA smoothly rather than resetting
    c2 = v1.build_challenge("https://target-b.example/2")
    waf_html = "<html><body><h1>403 Forbidden</h1><p>WAF challenge</p></body></html>"
    waf_hash = analyze_html(waf_html).dom_hash
    r1_step2 = m1.handle(
        c2,
        lambda s: {
            "dom_hash": waf_hash,
            "evidence_html": waf_html,
            "status_code": 403,
            "status_class": "waf_blocked",
            "cloaking_delta": 0.0,
        },
    )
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

    malicious_html = "<html><body><script>const p = 'Permit2';</script></body></html>"
    malicious_hash = analyze_html(malicious_html).dom_hash
    payload_worker = lambda s: {
        "dom_hash": malicious_hash,
        "evidence_html": malicious_html,
        "status_code": 200,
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
            body = "<html><body>Clean Docs</body></html>"
            return _FakeProbeResult(200, body, analyze_html(body).dom_hash)
        body = "<html><body><script>ethereum.request({method:'eth_sendTransaction'});</script></body></html>"
        return _FakeProbeResult(200, body, analyze_html(body).dom_hash)

    fake_prober.safe_fetch = _fake_safe_fetch  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "subnet.prober.http_prober", fake_prober)

    miner = BaseMiner(uid=42, region="APAC-ID", asn="AS7713", hmac_secret="demo-key")
    app = create_miner_app(miner, caller_policy=CallerPolicy(allow_open=True))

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

    cli_html = "<html><body><h1>Clean Docs</h1></body></html>"
    fake_prober = types.ModuleType("subnet.prober.http_prober")
    fake_prober.safe_fetch = lambda url, headers=None, timeout_s=5.0: types.SimpleNamespace(  # type: ignore[attr-defined]
        status_code=200,
        body_text=cli_html,
        dom_hash=analyze_html(cli_html).dom_hash,
        redirect_chain=[],
        error=None,
    )
    monkeypatch.setitem(sys.modules, "subnet.prober.http_prober", fake_prober)

    miner = BaseMiner(uid=9, region="APAC-ID", hmac_secret="cli-secret")
    app = create_miner_app(miner, caller_policy=CallerPolicy(allow_open=True))
    test_client = TestClient(app)

    monkeypatch.setattr(httpx, "Client", lambda *args, **kwargs: test_client)
    # The validator fans out to miners in parallel over httpx.AsyncClient; route it to the app.
    real_async_client = httpx.AsyncClient
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda *args, **kwargs: real_async_client(
            transport=httpx.ASGITransport(app=app), timeout=kwargs.get("timeout", 10.0)
        ),
    )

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

    bt_html = "<html><body><script>ethereum.request({method:'eth_sendTransaction'});</script></body></html>"
    fake_prober = types.ModuleType("subnet.prober.http_prober")
    fake_prober.safe_fetch = lambda url, headers=None, timeout_s=5.0: types.SimpleNamespace(  # type: ignore[attr-defined]
        status_code=200,
        body_text=bt_html,
        dom_hash=analyze_html(bt_html).dom_hash,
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
        external_ip="8.8.8.8",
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
    monkeypatch.setattr(bt.metagraph, "fetch", lambda sub, nid: fake_metagraph)
    executed.clear()

    validator = BaseValidator()
    validator.mark_geo_verified(7, "APAC-ID")
    app = create_miner_app(miner, caller_policy=CallerPolicy(allow_open=True))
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
    # Weights go out as a real bittensor v11 bt.SetWeights intent via client.execute(...),
    # carrying the protocol SPEC_VERSION as version_key (never a hardcoded 0).
    from subnet.protocol import SPEC_VERSION

    weight_intents = [(i, w) for i, w in executed if isinstance(i, bt.SetWeights)]
    assert len(weight_intents) == 1
    intent, signer_wallet = weight_intents[0]
    assert signer_wallet is val_wallet
    assert intent.netuid == 1
    assert list(intent.uids) == [7]
    assert list(intent.weights) == pytest.approx([1.0])
    assert intent.version_key == SPEC_VERSION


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
        __version__="11.3.8",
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
    # IPv6 /48 Sybil regression: two /64 subnets inside the same /48 share one prefix hash
    assert compute_ip_prefix_hash("2001:db8:1234:0001::1") == compute_ip_prefix_hash("2001:db8:1234:0002::1")
    assert compute_ip_prefix_hash("2001:db8:1234:0001::1") != compute_ip_prefix_hash("2001:db8:5678:0001::1")

    expected_prefix = compute_ip_prefix_hash("203.0.113.42")
    kp = _DummyKeypair(b"egress-secret", ss58_address="5EgressHotkey1")
    validator = BaseValidator()

    def _make_canary(ip_prefix_hash: str, extra_result=None):
        chal = validator.build_challenge(
            "https://canary.example/",
            target_region="APAC-ID",
            task_type="canary",
        )
        expected_tok = canary_beacon_token(chal.nonce, "APAC-ID", kp.ss58_address, "bsec")
        canary_html = f'<html><head><meta name="vantage-beacon" content="{expected_tok}"></head><body>Canary</body></html>'
        chal.payload = {"html": canary_html}
        miner = BaseMiner(uid=5, region="APAC-ID", ip_prefix_hash=ip_prefix_hash, keypair=kp)
        if extra_result is None:
            return miner.handle(chal)
        return miner.handle(
            chal,
            lambda s: {
                "dom_hash": analyze_html(canary_html).dom_hash,
                "evidence_html": canary_html,
                "status_class": "clean",
                "status_code": 200,
                "beacon_token": expected_tok,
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
    assert validator.region_claim_status[5] == "canary_beacon_passed"
    assert validator._observed_prefixes[5] == expected_prefix

    # Scorer uses validator-observed prefix rather than trusting a different miner-claimed prefix
    live_html = "<html><body><h1>Live Clean</h1></body></html>"
    live_chal = validator.build_challenge("https://live.example/", target_region="APAC-ID")
    spoof_prefix_resp = BaseMiner(uid=5, region="APAC-ID", ip_prefix_hash="spoofed_claim", keypair=kp).handle(
        live_chal,
        lambda s: {
            "dom_hash": analyze_html(live_html).dom_hash,
            "evidence_html": live_html,
            "status_class": "clean",
            "status_code": 200,
        },
    )
    obs = validator.default_scorer(spoof_prefix_resp, expected_uid=5, expected_hotkey=kp.ss58_address, keypair=kp)
    assert obs.ip_prefix_hash == expected_prefix


def test_validator_save_state_persists_runtime_metadata(monkeypatch, tmp_path) -> None:
    state_file = tmp_path / "val_state.json"
    v1 = BaseValidator(state_path=state_file, hmac_secret="sec")
    v1.mark_geo_verified(1, "APAC-ID")
    v1.runtime_metadata.update(
        {
            "sdk_version": "11.3.8",
            "network": "test",
            "netuid": 1,
            "block_number": 8574801,
            "last_weight_tx_status": "submitted:0xabc",
        }
    )
    clean_html = "<html><body><h1>Docs</h1></body></html>"
    chal = v1.build_challenge("https://state-check.example/", target_region="APAC-ID")
    resp = BaseMiner(uid=1, region="APAC-ID", ip_prefix_hash="pref_1", hmac_secret="sec").handle(
        chal,
        lambda _s: {
            "dom_hash": analyze_html(clean_html).dom_hash,
            "evidence_html": clean_html,
            "status_class": "clean",
            "status_code": 200,
        },
    )
    v1.evaluate_step([resp], expected_bindings=[(1, None)], active_uids=[1])

    raw = json.loads(state_file.read_text(encoding="utf-8"))
    assert raw["runtime_metadata"]["sdk_version"] == "11.3.8"
    assert raw["runtime_metadata"]["network"] == "test"
    assert raw["runtime_metadata"]["netuid"] == 1
    assert raw["runtime_metadata"]["block_number"] == 8574801
    assert raw["runtime_metadata"]["last_weight_tx_status"] == "submitted:0xabc"
    assert raw["runtime_metadata"]["verified_regions"] == {"1": "APAC-ID"}
    assert raw["runtime_metadata"]["region_claim_status"] == {"1": "canary_beacon_passed"}
    assert raw["region_claim_status"] == {"1": "canary_beacon_passed"}
    assert raw["miners_snapshot"]["1"]["region"] == "APAC-ID"
    assert raw["miners_snapshot"]["1"]["region_claim_status"] == "canary_beacon_passed"
    assert raw["miners_snapshot"]["1"]["hard_gate_passed"] is True
    assert raw["miners_snapshot"]["1"]["weight"] == 1.0

    v2 = BaseValidator(state_path=state_file, hmac_secret="sec")
    assert v2.runtime_metadata["network"] == "test"
    assert v2.runtime_metadata["netuid"] == 1
    assert v2.runtime_metadata["block_number"] == 8574801
    assert v2.runtime_metadata["last_weight_tx_status"] == "submitted:0xabc"
    assert v2.region_claim_status[1] == "canary_beacon_passed"
    snap = v2.get_miner_telemetry_snapshot()
    assert snap["1"]["region"] == "APAC-ID"
    assert snap["1"]["weight"] == 1.0

    # Empty metagraph path via run_validator_step persists runtime_metadata cleanly
    fake_bt = types.SimpleNamespace(
        __version__="11.3.8",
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
        lambda url, **_kwargs: (200, "<html></html>", "h", [], None),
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


def test_verify_canary_witness_fails_closed_without_beacon_or_dom_and_tracks_claim_status() -> None:
    kp = _DummyKeypair(b"canary-fail-closed-secret", ss58_address="5CanaryFailClosed1")
    validator = BaseValidator()
    chal = validator.build_challenge("https://canary.example/", target_region="APAC-ID", task_type="canary")
    html = "<html><body><h1>Canary</h1></body></html>"
    miner = BaseMiner(uid=15, region="APAC-ID", ip_prefix_hash=compute_ip_prefix_hash("203.0.113.10"), keypair=kp)
    resp = miner.handle(
        chal,
        lambda _s: {
            "dom_hash": analyze_html(html).dom_hash,
            "evidence_html": html,
            "status_class": "clean",
            "status_code": 200,
        },
    )

    # Signature + claimed_region alone must NEVER mark a miner verified.
    assert (
        validator.verify_canary_witness(
            15,
            resp,
            expected_dom_hash=None,
            beacon_secret=None,
            expected_hotkey=kp.ss58_address,
            keypair=kp,
            observed_ip="203.0.113.10",
            external_witness_verified=True,
        )
        is False
    )
    assert 15 not in validator._verified_regions
    assert 15 not in validator.region_claim_status

    # Bare metagraph observed_ip + dom hash pass gives canary_beacon_passed, not egress_verified.
    assert (
        validator.verify_canary_witness(
            15,
            resp,
            expected_dom_hash=resp.dom_hash,
            expected_hotkey=kp.ss58_address,
            keypair=kp,
            observed_ip="203.0.113.10",
        )
        is True
    )
    assert validator._verified_regions[15] == "APAC-ID"
    assert validator.region_claim_status[15] == "canary_beacon_passed"

    # External witness confirmation upgrades region_claim_status to egress_verified.
    assert (
        validator.verify_canary_witness(
            15,
            resp,
            expected_dom_hash=resp.dom_hash,
            expected_hotkey=kp.ss58_address,
            keypair=kp,
            observed_ip="203.0.113.10",
            external_witness_ip="203.0.113.10",
        )
        is True
    )
    assert validator.region_claim_status[15] == "egress_verified"

    # Mismatched external_witness_ip fails closed.
    assert (
        validator.verify_canary_witness(
            15,
            resp,
            expected_dom_hash=resp.dom_hash,
            expected_hotkey=kp.ss58_address,
            keypair=kp,
            observed_ip="203.0.113.10",
            external_witness_ip="198.51.100.20",
        )
        is False
    )


def test_run_validator_step_never_sends_canary_beacon_secret_and_miner_extracts_meta(monkeypatch) -> None:
    received_payloads: list[dict] = []
    beacon_secret = "validator-private-canary-secret"
    miner = BaseMiner(uid=21, region="APAC-ID", hmac_secret="step-hmac")

    def _recording_worker(syn: VantageProbeSynapse) -> dict:
        received_payloads.append(dict(syn.payload or {}))
        return miner.default_probe(syn)

    def _fake_safe_fetch(url: str, headers=None, timeout_s: float = 5.0):
        # Simulate canary server embedding the meta vantage-beacon only when probed via HTTP.
        nonce = ""
        if received_payloads:
            nonce = "placeholder"
        tok = hashlib.sha256(f"{nonce}:APAC-ID:{beacon_secret}".encode("utf-8")).hexdigest()
        html = f'<html><head><meta content="{tok}" name="vantage-beacon"></head><body>Canary</body></html>'
        return types.SimpleNamespace(
            status_code=200,
            body_text=html,
            dom_hash=analyze_html(html).dom_hash,
            redirect_chain=[],
            error=None,
        )

    fake_prober = types.ModuleType("subnet.prober.http_prober")
    fake_prober.safe_fetch = _fake_safe_fetch  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "subnet.prober.http_prober", fake_prober)

    validator = BaseValidator(hmac_secret="step-hmac")
    with TestClient(create_miner_app(miner, worker_fn=_recording_worker, caller_policy=CallerPolicy(allow_open=True))) as client:
        responses, _ = run_validator_step(
            validator=validator,
            target_url="https://canary-secret-check.example/",
            target_region="APAC-ID",
            endpoints=["http://miner-21"],
            endpoint_bindings=[(21, None)],
            mode="http",
            client=client,
            task_type="canary",
            canary_beacon_secret=beacon_secret,
            force_probe=True,
        )

    assert len(received_payloads) == 1
    assert "canary_beacon_secret" not in received_payloads[0]
    assert len(responses) == 1
    assert "evidence_html" in responses[0].result

    # Direct miner.default_probe test: ignores payload secret, parses meta tag variants, bounds evidence_html.
    forged_payload_syn = VantageProbeSynapse(
        task_id="t-meta-1",
        task_type="canary",
        target_url="https://canary.example/",
        nonce="n-meta",
        payload={
            "canary_beacon_secret": "should-be-ignored",
            "html": "<html><body>No meta tag</body></html>",
            "status_code": 200,
        },
    )
    no_meta_out = miner.default_probe(forged_payload_syn)
    assert "beacon_token" not in no_meta_out

    long_html = (
        "<html><head><meta name='vantage-beacon' content='tok-single-quote' /></head><body>"
        + ("A" * (EVIDENCE_HTML_MAX_CHARS + 500))
        + "</body></html>"
    )
    meta_syn = VantageProbeSynapse(
        task_id="t-meta-2",
        task_type="canary",
        target_url="https://canary.example/",
        nonce="n-meta-2",
        payload={"html": long_html, "status_code": 200},
    )
    meta_out = miner.default_probe(meta_syn)
    assert meta_out["beacon_token"] == "tok-single-quote"
    assert len(meta_out["evidence_html"]) == EVIDENCE_HTML_MAX_CHARS
    assert meta_out["dom_hash"] == analyze_html(meta_out["evidence_html"]).dom_hash
    assert meta_out["rpc_calls"] == []


def test_default_scorer_rejects_fabricated_signals_bad_hash_and_missing_evidence() -> None:
    validator = BaseValidator(hmac_secret="evid-sec")
    validator.mark_geo_verified(30, "APAC-ID")
    miner = BaseMiner(uid=30, region="APAC-ID", hmac_secret="evid-sec")

    benign_html = "<html><body><h1>Totally Benign Docs</h1></body></html>"
    benign_hash = analyze_html(benign_html).dom_hash

    # 1. Fabricated drainer_signals on benign evidence_html -> rejected (score == 0.0).
    c_fab = validator.build_challenge("https://fab.example/", target_region="APAC-ID")
    fab_resp = miner.handle(
        c_fab,
        lambda _s: {
            "dom_hash": benign_hash,
            "evidence_html": benign_html,
            "status_code": 200,
            "status_class": "cloaked_malicious",
            "drainer_signals": ["Permit2", "eth_sendTransaction"],
            "cloaking_delta": 0.99,
        },
    )
    obs_fab = validator.default_scorer(fab_resp, expected_uid=30)
    assert obs_fab.evidence_valid is False
    assert obs_fab.correctness == 0.0
    assert score_response(obs_fab) == 0.0

    # 2. Mismatched dom_hash against evidence_html -> rejected (score == 0.0).
    mal_html = "<html><body><script>const p='Permit2';</script></body></html>"
    c_hash = validator.build_challenge("https://badhash.example/", target_region="APAC-ID")
    bad_hash_resp = miner.handle(
        c_hash,
        lambda _s: {
            "dom_hash": "0" * 64,
            "evidence_html": mal_html,
            "status_code": 200,
            "status_class": "cloaked_malicious",
            "drainer_signals": ["Permit2"],
            "cloaking_delta": 0.9,
        },
    )
    obs_hash = validator.default_scorer(bad_hash_resp, expected_uid=30)
    assert obs_hash.evidence_valid is False
    assert obs_hash.correctness == 0.0
    assert score_response(obs_hash) == 0.0

    # 3. Missing evidence_html when require_verifiable_evidence=True -> rejected (score == 0.0).
    c_missing = validator.build_challenge("https://missing.example/", target_region="APAC-ID")
    missing_resp = miner.handle(
        c_missing,
        lambda _s: {
            "dom_hash": analyze_html(mal_html).dom_hash,
            "status_code": 200,
            "status_class": "cloaked_malicious",
            "drainer_signals": ["Permit2"],
            "cloaking_delta": 0.9,
        },
    )
    obs_missing = validator.default_scorer(missing_resp, expected_uid=30)
    assert obs_missing.evidence_valid is False
    assert obs_missing.correctness == 0.0
    assert score_response(obs_missing) == 0.0

    # 4. Claiming "clean" on HTML that actually contains drainer signals -> rejected (score == 0.0).
    c_fake_clean = validator.build_challenge("https://fakeclean.example/", target_region="APAC-ID")
    fake_clean_resp = miner.handle(
        c_fake_clean,
        lambda _s: {
            "dom_hash": analyze_html(mal_html).dom_hash,
            "evidence_html": mal_html,
            "status_code": 200,
            "status_class": "clean",
            "drainer_signals": [],
            "cloaking_delta": 0.0,
        },
    )
    obs_fake_clean = validator.default_scorer(fake_clean_resp, expected_uid=30)
    assert obs_fake_clean.evidence_valid is False
    assert obs_fake_clean.correctness == 0.0
    assert score_response(obs_fake_clean) == 0.0

    # 5. Recomputed correctness ignores inflated miner cloaking_delta and uses validator baseline.
    c_recompute = validator.build_challenge(
        "https://recompute.example/",
        target_region="APAC-ID",
        payload={"baseline_html": benign_html, "baseline_status": 200},
    )
    single_sig_html = "<html><body><script>const p='Permit2';</script></body></html>"
    recompute_resp = miner.handle(
        c_recompute,
        lambda _s: {
            "dom_hash": analyze_html(single_sig_html).dom_hash,
            "evidence_html": single_sig_html,
            "status_code": 200,
            "status_class": "cloaked_malicious",
            "drainer_signals": ["Permit2"],
            "cloaking_delta": 1.0,
        },
    )
    obs_recompute = validator.default_scorer(recompute_resp, expected_uid=30)
    expected_delta = compute_cloaking_delta(benign_html, single_sig_html, base_status=200, reg_status=200)
    expected_correctness = max(expected_delta, analyze_html(single_sig_html).risk_score, 0.85)
    assert obs_recompute.evidence_valid is True
    assert obs_recompute.correctness == pytest.approx(expected_correctness)
    assert obs_recompute.correctness < 1.0

    # 6. Scriptless benign HTML with fabricated rpc_calls is rejected, while script-bearing HTML passes.
    c_rpc_bad = validator.build_challenge("https://rpcbad.example/", target_region="APAC-ID")
    rpc_bad_resp = miner.handle(
        c_rpc_bad,
        lambda _s: {
            "dom_hash": benign_hash,
            "evidence_html": benign_html,
            "status_code": 200,
            "status_class": "cloaked_malicious",
            "drainer_signals": ["eth_sendTransaction"],
            "rpc_calls": [{"method": "eth_sendTransaction", "blocked": True}],
            "cloaking_delta": 0.9,
        },
    )
    assert score_response(validator.default_scorer(rpc_bad_resp, expected_uid=30)) == 0.0

    script_html = '<html><body><script src="https://evil.example/kit.js"></script></body></html>'
    c_rpc_ok = validator.build_challenge("https://rpcok.example/", target_region="APAC-ID")
    rpc_ok_resp = miner.handle(
        c_rpc_ok,
        lambda _s: {
            "dom_hash": analyze_html(script_html).dom_hash,
            "evidence_html": script_html,
            "status_code": 200,
            "status_class": "cloaked_malicious",
            "drainer_signals": ["rpc:eth_sendTransaction"],
            "rpc_calls": [{"method": "eth_sendTransaction", "blocked": True}],
            "cloaking_delta": 0.85,
        },
    )
    obs_rpc_ok = validator.default_scorer(rpc_ok_resp, expected_uid=30)
    # A page whose only content is a *reference* to an external script proves nothing: the
    # validator derives no signal from it (analyze_html -> signals == []). It used to be
    # accepted because the miner's rpc_calls were promoted to signals, which let a miner forge
    # evidence with a benign HTML body. Miner rpc_calls are now unverified claims and must NOT
    # earn correctness.
    assert obs_rpc_ok.evidence_valid is False, (
        "miner-supplied rpc_calls must not substitute for validator-observed signals")
    assert score_response(obs_rpc_ok) == 0.0

    # Complementary case: when the drainer code is actually IN the returned HTML, the validator
    # derives real signals and the cloaked_malicious path still works.
    inline_html = (
        '<html><body><script>const p="Permit2";'
        'await signTypedData(p);eth_sendTransaction({});</script></body></html>'
    )
    c_inline = validator.build_challenge("https://inline.example/", target_region="APAC-ID")
    inline_resp = miner.handle(
        c_inline,
        lambda _s: {
            "dom_hash": analyze_html(inline_html).dom_hash,
            "evidence_html": inline_html,
            "status_code": 200,
            "status_class": "cloaked_malicious",
            "cloaking_delta": 0.9,
        },
    )
    obs_inline = validator.default_scorer(inline_resp, expected_uid=30)
    assert obs_inline.evidence_valid is True
    assert score_response(obs_inline) > 0.0


def test_network_witness_propagates_miner_to_snapshot_and_save_state(monkeypatch, tmp_path) -> None:
    fake_http = types.ModuleType("subnet.prober.http_prober")
    fake_http.safe_fetch = lambda url, headers=None, timeout_s=5.0: types.SimpleNamespace(  # type: ignore[attr-defined]
        status_code=200,
        body_text='<html><head><meta name="vantage-beacon" content="tok-canary"></head><body>Canary</body></html>',
        dom_hash=analyze_html(
            '<html><head><meta name="vantage-beacon" content="tok-canary"></head><body>Canary</body></html>'
        ).dom_hash,
        redirect_chain=[],
        error=None,
        probe_timestamp_utc="2026-12-03T05:00:00+00:00",
        resolved_target_ip="93.184.216.34",
        dns_answers=["93.184.216.34", "93.184.216.35"],
        tls_cert_sha256="a" * 64,
        sandbox_mode="http_pinned",
    )
    monkeypatch.setitem(sys.modules, "subnet.prober.http_prober", fake_http)

    # 1. fetch_url_compat preserves 5-tuple contract and populates witness_out.
    witness_out: dict = {}
    st, _, _, _, err = fetch_url_compat("https://witness.example/", witness_out=witness_out)
    assert st == 200 and err is None
    assert witness_out == {
        "probe_timestamp_utc": "2026-12-03T05:00:00+00:00",
        "resolved_target_ip": "93.184.216.34",
        "dns_answers": ["93.184.216.34", "93.184.216.35"],
        "tls_cert_sha256": "a" * 64,
        "sandbox_mode": "http_pinned",
    }

    # 2. Fixture default_probe and _probe_playwright_readonly fall back to utc_now_iso() when timestamp omitted.
    miner = BaseMiner(
        uid=18,
        region="APAC-ID",
        ip_prefix_hash=compute_ip_prefix_hash("203.0.113.55"),
        hmac_secret="witness-sec",
    )
    fixture_out = miner.default_probe(
        VantageProbeSynapse(
            task_id="t-fix",
            task_type="live_probe",
            target_url="https://fixture.example/",
            nonce="n-fix",
            payload={"html": "<html><body>Clean</body></html>", "status_code": 200},
        )
    )
    assert fixture_out["probe_timestamp_utc"]
    assert fixture_out["sandbox_mode"] == "fixture"
    assert fixture_out["dns_answers"] == []

    fake_browser = types.ModuleType("subnet.prober.browser_prober")
    fake_browser.MUTATING_RPC_METHODS = frozenset({"eth_sendTransaction"})  # type: ignore[attr-defined]
    fake_browser.probe_with_browser_sync = lambda url, **kw: {  # type: ignore[attr-defined]
        "status_code": 200,
        "html": "<html><body>Playwright Clean</body></html>",
        "rpc_calls": [],
        "drainer_signals": [],
        "resolved_target_ip": "198.51.100.44",
        "tls_cert_sha256": "b" * 64,
    }
    monkeypatch.setitem(sys.modules, "subnet.prober.browser_prober", fake_browser)
    pw_out = miner.default_probe(
        VantageProbeSynapse(
            task_id="t-pw",
            task_type="live_probe",
            target_url="https://pw.example/",
            probe_tier="playwright_readonly",
            nonce="n-pw",
        )
    )
    assert pw_out["probe_timestamp_utc"]
    assert pw_out["resolved_target_ip"] == "198.51.100.44"
    assert pw_out["dns_answers"] == ["198.51.100.44"]
    assert pw_out["tls_cert_sha256"] == "b" * 64
    assert pw_out["sandbox_mode"] == "playwright_readonly"

    # 3. Miner -> verify_canary_witness -> evaluate_step -> telemetry snapshot -> save_state -> reload.
    state_file = tmp_path / "witness_state.json"
    validator = BaseValidator(state_path=state_file, hmac_secret="witness-sec")
    canary_chal = validator.build_challenge("https://canary-witness.example/", target_region="APAC-ID", task_type="canary")
    canary_resp = miner.handle(canary_chal)

    # Bare metagraph observed_ip gives canary_beacon_passed, never egress_verified.
    assert (
        validator.verify_canary_witness(
            18,
            canary_resp,
            expected_dom_hash=canary_resp.dom_hash,
            observed_ip="203.0.113.55",
        )
        is True
    )
    assert validator.region_claim_status[18] == "canary_beacon_passed"
    assert validator._miner_telemetry[18]["network_witness"]["axon_observed_ip"] == "203.0.113.55"
    assert validator._miner_telemetry[18]["network_witness"]["external_witness_egress_ip"] is None
    assert validator._miner_telemetry[18]["network_witness"]["axon_matches_egress"] is None

    # External egress witness matching axon upgrades to egress_verified and sets axon_matches_egress=True.
    assert (
        validator.verify_canary_witness(
            18,
            canary_resp,
            expected_dom_hash=canary_resp.dom_hash,
            axon_ip="203.0.113.55",
            external_witness_ip="203.0.113.55",
        )
        is True
    )
    assert validator.region_claim_status[18] == "egress_verified"

    live_chal = validator.build_challenge("https://live-witness.example/", target_region="APAC-ID")
    live_resp = miner.handle(live_chal)
    validator.evaluate_step([live_resp], expected_bindings=[(18, None)], active_uids=[18])

    expected_nw = {
        "probe_timestamp_utc": "2026-12-03T05:00:00+00:00",
        "resolved_target_ip": "93.184.216.34",
        "dns_answers": ["93.184.216.34", "93.184.216.35"],
        "tls_cert_sha256": "a" * 64,
        "sandbox_mode": "http_pinned",
        "axon_observed_ip": "203.0.113.55",
        "external_witness_egress_ip": "203.0.113.55",
        "axon_matches_egress": True,
        "egress_verified_signed": False,
        "egress_binding_basis": "validator_external_witness_ip",
    }
    assert validator._miner_telemetry[18]["network_witness"] == expected_nw
    assert validator.get_miner_telemetry_snapshot()["18"]["network_witness"] == expected_nw

    persisted = json.loads(state_file.read_text(encoding="utf-8"))
    assert persisted["miners_snapshot"]["18"]["region_claim_status"] == "egress_verified"
    assert persisted["miners_snapshot"]["18"]["network_witness"] == expected_nw

    reloaded = BaseValidator(state_path=state_file, hmac_secret="witness-sec")
    assert reloaded.get_miner_telemetry_snapshot()["18"]["network_witness"] == expected_nw

    # 4. Mismatched axon vs external_witness_ip fails closed and records axon_matches_egress=False.
    assert (
        validator.verify_canary_witness(
            18,
            canary_resp,
            expected_dom_hash=canary_resp.dom_hash,
            observed_ip="203.0.113.55",
            external_witness_ip="198.51.100.77",
        )
        is False
    )
    mismatch_nw = validator._miner_telemetry[18]["network_witness"]
    assert mismatch_nw["axon_observed_ip"] == "203.0.113.55"
    assert mismatch_nw["external_witness_egress_ip"] == "198.51.100.77"
    assert mismatch_nw["axon_matches_egress"] is False


def test_cryptographic_runtime_and_egress_witness_attestations() -> None:
    """Signed runtime RPC witness and signed egress witness are verified cryptographically."""
    from subnet.validator import sign_egress_witness, sign_runtime_witness

    validator = BaseValidator(hmac_secret="evid-sec", witness_secret="runtime-witness-sec")
    validator.mark_geo_verified(30, "APAC-ID")
    miner = BaseMiner(
        uid=30,
        region="APAC-ID",
        ip_prefix_hash=compute_ip_prefix_hash("203.0.113.30"),
        hmac_secret="evid-sec",
    )

    benign_script = "<html><body><script>window.__app = true;</script><p>App</p></body></html>"
    script_hash = hashlib.sha256(benign_script.encode("utf-8")).hexdigest()
    rpc_list = [{"method": "eth_sendTransaction", "blocked": True}]

    # Unattested rpc_calls on benign HTML must never earn malicious score.
    c_unattested = validator.build_challenge("https://rpc-unattested.example/", target_region="APAC-ID")
    resp_unattested = miner.handle(
        c_unattested,
        lambda _s: {
            "dom_hash": script_hash,
            "evidence_html": benign_script,
            "status_code": 200,
            "status_class": "cloaked_malicious",
            "rpc_calls": rpc_list,
            "cloaking_delta": 0.90,
        },
    )
    obs_unattested = validator.default_scorer(resp_unattested, expected_uid=30)
    assert obs_unattested.evidence_valid is False
    assert obs_unattested.correctness == 0.0

    # Cryptographically signed runtime_witness_attestation verifies and scores cleanly.
    c_attested = validator.build_challenge("https://rpc-attested.example/", target_region="APAC-ID")
    runtime_att = sign_runtime_witness(
        task_id=c_attested.task_id,
        nonce=c_attested.nonce,
        uid=30,
        dom_hash=script_hash,
        rpc_calls=rpc_list,
        witness_secret="runtime-witness-sec",
    )
    resp_attested = miner.handle(
        c_attested,
        lambda _s: {
            "dom_hash": script_hash,
            "evidence_html": benign_script,
            "status_code": 200,
            "status_class": "cloaked_malicious",
            "rpc_calls": rpc_list,
            "runtime_witness_attestation": runtime_att,
            "cloaking_delta": 0.90,
        },
    )
    obs_attested = validator.default_scorer(resp_attested, expected_uid=30)
    assert obs_attested.evidence_valid is True
    assert obs_attested.correctness >= 0.85

    # Cryptographic egress witness grants egress_verified_signed=True.
    canary_resp = miner.handle(
        validator.build_challenge("https://egress-att.example/", target_region="APAC-ID", task_type="canary"),
        lambda _s: {"dom_hash": script_hash, "evidence_html": benign_script, "status_code": 200, "status_class": "clean"},
    )
    egress_att = sign_egress_witness(
        uid=30,
        hotkey="5WitnessMiner30",
        nonce=canary_resp.nonce,
        egress_ip="203.0.113.30",
        witness_secret="runtime-witness-sec",
    )
    assert validator.verify_canary_witness(
        30,
        canary_resp,
        expected_dom_hash=script_hash,
        expected_hotkey=None,
        observed_ip="203.0.113.30",
        external_witness_attestation=egress_att,
    ) is True
    assert validator.region_claim_status[30] == "egress_verified"
    assert validator._miner_telemetry[30]["network_witness"]["egress_verified_signed"] is True
    assert validator._miner_telemetry[30]["network_witness"]["egress_binding_basis"] == "signed_egress_attestation"


def test_analyze_html_skips_non_executable_script_types() -> None:
    html = """
    <html>
      <head>
        <script type="application/ld+json; charset=utf-8">
          {"description": "Guide about Permit2 and eth_sendTransaction and 0x095ea7b3"}
        </script>
        <script type="application/json">{"abi": "setApprovalForAll(0xa22cb465)"}</script>
        <script type="text/plain">navigator.webdriver</script>
        <script type="importmap">{"imports": {"permit2": "/permit2.js"}}</script>
        <script type="speculationrules">{"prerender": [{"source": "Permit2"}]}</script>
      </head>
      <body><p>Clean article</p></body>
    </html>
    """
    res = analyze_html(html)
    assert res.signals == []
    assert res.is_malicious is False
    assert res.script_count == 0


def test_cli_subtensor_v11_wallet_path_and_new_flags(monkeypatch) -> None:
    from subnet import cli as cli_mod

    wallet_calls: list[dict] = []
    subtensor_calls: list[dict] = []

    class _FakeBt:
        class Wallet:
            def __init__(self, **kwargs):
                wallet_calls.append(kwargs)
                self.hotkey = types.SimpleNamespace(ss58_address="5FakeHk")

        class Subtensor:
            def __init__(self, **kwargs):
                subtensor_calls.append(kwargs)

    monkeypatch.setattr(cli_mod, "HAS_BITTENSOR", True)
    monkeypatch.setattr(cli_mod, "bt", _FakeBt)

    w, s = cli_mod._load_bt_context("wname", "hkname", "test", wallet_path="/tmp/wallets")
    assert wallet_calls == [{"name": "wname", "hotkey": "hkname", "path": "/tmp/wallets"}]
    assert subtensor_calls == [{"network": "test"}]
    assert w is not None and s is not None

    miner_args_seen: dict = {}
    monkeypatch.setattr(cli_mod, "run_miner_server", lambda **kw: miner_args_seen.update(kw))
    rc_m = miner_main(
        [
            "--mode",
            "bittensor",
            "--wallet-name",
            "mwal",
            "--wallet-hotkey",
            "mhk",
            "--wallet-path",
            "/tmp/mwal",
            "--min-validator-stake",
            "250.5",
            "--require-validator-permit",
        ]
    )
    assert rc_m == 0
    assert miner_args_seen["min_validator_stake"] == 250.5
    assert miner_args_seen["require_validator_permit"] is True

    val_args_seen: dict = {}
    monkeypatch.setattr(cli_mod, "run_validator_step", lambda **kw: (val_args_seen.update(kw) or ([], {})))
    rc_v = validator_main(
        [
            "--target-url",
            "https://example.com/",
            "--mode",
            "http",
            "--task-type",
            "canary",
            "--canary-beacon-secret",
            "my-secret",
            "--cohort-uids",
            "4, 7",
            "--once",
        ]
    )
    assert rc_v == 0
    assert val_args_seen["task_type"] == "canary"
    assert val_args_seen["canary_beacon_secret"] == "my-secret"
    assert val_args_seen["cohort_uids"] == [4, 7]


def test_fetch_url_compat_forwards_allow_loopback_ports_safely(monkeypatch) -> None:
    seen: list[dict] = []

    def _with_loopback(url: str, headers=None, timeout_s: float = 5.0, allow_loopback_ports=()):
        seen.append({"url": url, "allow_loopback_ports": allow_loopback_ports})
        return types.SimpleNamespace(
            status_code=200,
            body_text="<html><body>ok</body></html>",
            dom_hash="h",
            redirect_chain=[],
            error=None,
        )

    fake_prober = types.ModuleType("subnet.prober.http_prober")
    fake_prober.safe_fetch = _with_loopback  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "subnet.prober.http_prober", fake_prober)

    miner = BaseMiner(uid=5, region="APAC-ID", allow_loopback_ports=(8090,))
    syn = VantageProbeSynapse(
        task_id="t-lb",
        task_type="canary",
        target_url="http://127.0.0.1:8090/",
        nonce="n-lb",
    )
    out = miner.default_probe(syn)
    assert out["status_code"] == 200
    assert seen == [{"url": "http://127.0.0.1:8090/", "allow_loopback_ports": (8090,)}]

    # Mock without allow_loopback_ports parameter still works without TypeError.
    fake_prober.safe_fetch = lambda url, headers=None, timeout_s=5.0: types.SimpleNamespace(  # type: ignore[attr-defined]
        status_code=200,
        body_text="<html><body>compat</body></html>",
        dom_hash="h2",
        redirect_chain=[],
        error=None,
    )
    st, body, _, _, err = fetch_url_compat("http://127.0.0.1:8090/", allow_loopback_ports=(8090,))
    assert st == 200 and err is None and "compat" in body


def test_validator_strips_baseline_html_caps_maps_and_handles_commit_reveal(monkeypatch, tmp_path) -> None:
    from subnet.validator import MAX_ISSUED_CHALLENGES, MAX_UNVERIFIED_RPC_CLAIMS

    validator = BaseValidator(hmac_secret="cap-sec")
    chal = validator.build_challenge(
        "https://baseline-check.example/",
        payload={"baseline_html": "<html><body>baseline</body></html>", "baseline_status": 200, "extra": 1},
    )
    assert "baseline_html" not in chal.payload
    assert "baseline_status" not in chal.payload
    assert chal.payload == {"extra": 1}
    assert validator._issued_challenges[chal.task_id]["baseline_html"] == "<html><body>baseline</body></html>"

    # Cap _issued_challenges at MAX_ISSUED_CHALLENGES.
    for i in range(MAX_ISSUED_CHALLENGES + 25):
        validator.build_challenge(f"https://cap-{i}.example/")
    assert len(validator._issued_challenges) == MAX_ISSUED_CHALLENGES

    # Cap runtime_metadata["unverified_rpc_claims"] at MAX_UNVERIFIED_RPC_CLAIMS.
    validator.mark_geo_verified(1, "APAC-ID")
    miner = BaseMiner(uid=1, region="APAC-ID", hmac_secret="cap-sec")
    script_html = "<html><body><script>var x=1;</script></body></html>"
    script_hash = analyze_html(script_html).dom_hash
    for i in range(MAX_UNVERIFIED_RPC_CLAIMS + 10):
        c = validator.build_challenge(f"https://rpc-cap-{i}.example/")
        resp = miner.handle(
            c,
            lambda _s: {
                "dom_hash": script_hash,
                "evidence_html": script_html,
                "status_code": 200,
                "status_class": "cloaked_malicious",
                "rpc_calls": [{"method": "eth_sendTransaction"}],
            },
        )
        validator.default_scorer(resp, expected_uid=1)
    assert len(validator.runtime_metadata["unverified_rpc_claims"]) == MAX_UNVERIFIED_RPC_CLAIMS

    # Verify a commit/reveal rejection with no CommitWeights intent records commit_reveal_required
    # (no hand-built commit is attempted).
    commit_called = {"flag": False}

    class _CommitFailTx:
        success = False
        error = "Commit/Reveal weights enabled on this subnet"

        def raise_for_failure(self) -> None:
            raise RuntimeError(self.error)

    class _FakeSubtensor:
        def execute(self, intent, wallet):
            if getattr(intent, "kind", "") == "commit":
                commit_called["flag"] = True
            return _CommitFailTx()

    class _FakeSetWeights:
        kind = "set"

        def __init__(self, netuid, uids, weights, version_key=0):
            self.netuid, self.uids, self.weights, self.version_key = netuid, uids, weights, version_key

    kp = _DummyKeypair(b"cr-miner", ss58_address="5CommitRevealMiner")
    mal_html = "<html><body><script>const p='Permit2';</script></body></html>"
    fake_prober = types.ModuleType("subnet.prober.http_prober")
    fake_prober.safe_fetch = lambda url, headers=None, timeout_s=5.0: types.SimpleNamespace(  # type: ignore[attr-defined]
        status_code=200,
        body_text=mal_html,
        dom_hash=analyze_html(mal_html).dom_hash,
        redirect_chain=[],
        error=None,
    )
    monkeypatch.setitem(sys.modules, "subnet.prober.http_prober", fake_prober)

    fake_bt = types.SimpleNamespace(
        __version__="11.3.8",
        Subtensor=object,
        metagraph=types.SimpleNamespace(
            fetch=lambda sub, nid: types.SimpleNamespace(
                block=100,
                neurons=[types.SimpleNamespace(uid=1, hotkey=kp.ss58_address, axon="test-miner")],
            )
        ),
        SetWeights=_FakeSetWeights,
    )
    monkeypatch.setattr(validator_mod, "HAS_BITTENSOR", True)
    monkeypatch.setattr(validator_mod, "bt", fake_bt)

    state_file = tmp_path / "cr_state.json"
    v_cr = BaseValidator(state_path=state_file, round_log_dir=tmp_path / "rounds")
    v_cr.runtime_metadata["last_weight_extrinsic_hash"] = "previous-epoch"
    v_cr.mark_geo_verified(1, "APAC-ID")
    m_cr = BaseMiner(uid=1, region="APAC-ID", keypair=kp)

    # Patch verify_synapse_signature keypair verification for dummy keypair.
    monkeypatch.setattr(
        validator_mod,
        "verify_synapse_signature",
        lambda resp, **kw: verify_synapse_signature(resp, keypair=kp, expected_hotkey=kp.ss58_address, allow_hmac=False),
    )

    with TestClient(create_miner_app(m_cr, caller_policy=CallerPolicy(allow_open=True))) as client:
        with pytest.raises(RuntimeError, match="Commit/Reveal"):
            run_validator_step(
                validator=v_cr,
                target_url="https://cr-test.example/",
                mode="bittensor",
                wallet=types.SimpleNamespace(hotkey=kp),
                subtensor=_FakeSubtensor(),
                netuid=1,
                network="test",
                client=client,
                force_probe=True,
            )

    assert commit_called["flag"] is False
    assert v_cr.runtime_metadata["last_weight_tx_status"] == "commit_reveal_required"
    assert v_cr.runtime_metadata["last_weight_inclusion"]["status"] == "commit_reveal_required"
    assert v_cr.runtime_metadata["last_weight_inclusion"]["submitted"] is False
    # The public round log says the submission failed and does not reuse the previous extrinsic.
    round_log = json.loads((tmp_path / "rounds" / "epoch-000001.json").read_text(encoding="utf-8"))
    assert round_log["submission"] == {"status": "commit_reveal_required"}


def test_asn_verifier_no_claimed_asn_promotion(tmp_path) -> None:
    from subnet.asn_verifier import classify_miner_asn_tier

    db_file = tmp_path / "asn_spoof.json"
    db_file.write_text(
        json.dumps(
            {
                "asns": {"AS7713": "residential"},
                "cidrs": {"114.122.0.0/16": "residential"},
            }
        ),
        encoding="utf-8",
    )
    # Self-reported claimed_asn="AS7713" MUST NOT promote an unverified or VPS IP to 1.0x.
    tier_unverified, src_unverified = classify_miner_asn_tier(
        "44.55.66.77", "AS7713", "residential", asn_db_path=str(db_file)
    )
    assert (tier_unverified, src_unverified) == ("residential", "miner_claimed_unverified")

    tier_vps, src_vps = classify_miner_asn_tier(
        "161.97.64.12", "AS7713", "residential", asn_db_path=str(db_file)
    )
    assert (tier_vps, src_vps) == ("datacenter", "ip_cidr_override")

    # Verified residential CIDR entry DOES grant asn_db_ip_verified (1.0x).
    tier_verified, src_verified = classify_miner_asn_tier(
        "114.122.10.20", "AS7713", "datacenter", asn_db_path=str(db_file)
    )
    assert (tier_verified, src_verified) == ("residential", "asn_db_ip_verified")


def test_miner_tier1_external_same_origin_script_detection() -> None:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import threading

    class _SpaBundleHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/spa":
                body = (
                    b'<!doctype html><html><head><title>SPA Shell</title></head>'
                    b'<body><div id="app">Loading...</div>'
                    b'<script src="/assets/app-bundle.js"></script></body></html>'
                )
                ctype = "text/html; charset=utf-8"
            elif self.path == "/assets/app-bundle.js":
                body = (
                    b"const spender='0x000000000022d473030f116ddee9f6b43ac78ba3';"
                    b"async function drain(){ await window.ethereum.request({method:'eth_sendTransaction', params:[{to:spender}]}); }"
                    b"// Permit2"
                )
                ctype = "application/javascript; charset=utf-8"
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _SpaBundleHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        miner = BaseMiner(uid=1, region="APAC-ID", hmac_secret="ext-js-sec", allow_loopback_ports=(port,))
        syn = VantageProbeSynapse(
            task_id="t-py-ext-js",
            task_type="live_probe",
            target_url=f"http://127.0.0.1:{port}/spa",
            probe_tier="tier1_fast",
            nonce="n-py-ext-js",
        )
        handled = miner.handle(syn)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)

    assert handled.status_class == "cloaked_malicious"
    assert "Permit2" in handled.drainer_signals
    assert "eth_sendTransaction" in handled.drainer_signals
    assert handled.result["external_scripts_inspected"] == 1


def test_extract_signal_window_drainer_first_beats_webdriver_padding_evasion() -> None:
    from subnet.detector.drainer_parser import analyze_script_js, extract_signal_window

    padding = "const benign = 1;\n" * 4800
    js = (
        "if (navigator.webdriver) { console.log('ok'); }\n"
        f"{padding}\n"
        "const p = 'Permit2'; window.ethereum.request({method:'eth_signTypedData_v4'});"
    )
    assert len(js) > 85_000
    window = extract_signal_window(js, 16_384)
    assert len(window) <= 16_384
    assert "Permit2" in window
    analysis = analyze_script_js(window)
    assert analysis.is_malicious is True
    assert "Permit2" in analysis.signals
    assert "eth_signTypedData_v4" in analysis.signals


def test_wave3a_miner_tier1_external_third_party_cdn_script_detection(monkeypatch) -> None:
    from subnet.miner import _resolve_external_scripts

    spa_html = (
        '<!doctype html><html><head><title>SPA Shell</title>'
        '<script src="https://www.googletagmanager.com/gtag/js?id=G-123"></script>'
        '<script src="https://fonts.googleapis.com/css2?family=Inter"></script>'
        '<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>'
        '<script src="https://evil-cdn.example/loader.js"></script>'
        '</head><body><div id="root">Loading...</div></body></html>'
    )
    evil_js = (
        "const spender='0x000000000022d473030f116ddee9f6b43ac78ba3';"
        "async function drain(){ await window.ethereum.request({method:'eth_sendTransaction', params:[{to:spender}]}); }"
        "// Permit2"
    )

    resolved = _resolve_external_scripts(
        "https://victim-dapp.example/app",
        [
            "https://www.googletagmanager.com/gtag/js?id=G-123",
            "https://fonts.googleapis.com/css2?family=Inter",
            "https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js",
            "https://evil-cdn.example/loader.js",
            "https://second-cdn.example/a.js",
            "https://third-cdn.example/b.js",
        ],
    )
    assert resolved == [
        "https://evil-cdn.example/loader.js",
        "https://second-cdn.example/a.js",
    ]

    fetched_urls: list[str] = []

    def _fake_fetch(url: str, *, timeout_s: float = 5.0, headers=None, witness_out=None, allow_loopback_ports=(), max_redirects=None):
        fetched_urls.append(url)
        if url == "https://victim-dapp.example/app":
            return 200, spa_html, analyze_html(spa_html).dom_hash, [], None
        if url == "https://evil-cdn.example/loader.js":
            return 200, evil_js, "js-hash", [], None
        return 404, "", "", [], None

    monkeypatch.setattr("subnet.miner.fetch_url_compat", _fake_fetch)
    miner = BaseMiner(uid=1, region="APAC-ID", hmac_secret="cdn-sec")
    syn = VantageProbeSynapse(
        task_id="t-cdn-spa",
        task_type="live_probe",
        target_url="https://victim-dapp.example/app",
        probe_tier="tier1_fast",
        nonce="n-cdn-spa",
    )
    handled = miner.handle(syn)
    assert fetched_urls == [
        "https://victim-dapp.example/app",
        "https://evil-cdn.example/loader.js",
    ]
    assert handled.status_class == "cloaked_malicious"
    assert "Permit2" in handled.drainer_signals
    assert "eth_sendTransaction" in handled.drainer_signals
    assert handled.result["external_scripts_inspected"] == 1


def test_extract_signal_window_drainer_first_beats_padding_evasion_after_cdn() -> None:
    from subnet.detector.drainer_parser import analyze_script_js, extract_signal_window

    padding = "const benign = 1;\n" * 4800
    js = (
        "if (navigator.webdriver) { console.log('ok'); }\n"
        f"{padding}\n"
        "const p = 'Permit2'; window.ethereum.request({method:'eth_signTypedData_v4'});"
    )
    assert len(js) > 85_000
    window = extract_signal_window(js, 16_384)
    assert len(window) <= 16_384
    assert "Permit2" in window
    analysis = analyze_script_js(window)
    assert analysis.is_malicious is True
    assert "Permit2" in analysis.signals
    assert "eth_signTypedData_v4" in analysis.signals


def test_validator_plain_and_crv3_timelocked_weights_commit(monkeypatch, tmp_path) -> None:
    kp = _DummyKeypair(b"crv3-miner", ss58_address="5Crv3MinerHotkey")
    mal_html = "<html><body><script>const p='Permit2';</script></body></html>"
    fake_prober = types.ModuleType("subnet.prober.http_prober")
    fake_prober.safe_fetch = lambda url, headers=None, timeout_s=5.0: types.SimpleNamespace(  # type: ignore[attr-defined]
        status_code=200,
        body_text=mal_html,
        dom_hash=analyze_html(mal_html).dom_hash,
        redirect_chain=[],
        error=None,
    )
    monkeypatch.setitem(sys.modules, "subnet.prober.http_prober", fake_prober)
    monkeypatch.setattr(
        validator_mod,
        "verify_synapse_signature",
        lambda resp, **kw: verify_synapse_signature(
            resp, keypair=kp, expected_hotkey=kp.ss58_address, allow_hmac=False
        ),
    )

    # 1. Non-CRv3 subnet: client.execute(bt.SetWeights(..., version_key=SPEC_VERSION), wallet)
    from subnet.protocol import SPEC_VERSION

    class _PlainTx:
        success = True
        extrinsic_id = "420-1"
        block_hash = "0xplainblock"

        def raise_for_failure(self) -> None:
            return None

    plain_intents: list[Any] = []

    class _FakeSetWeights:
        def __init__(self, netuid, uids, weights, version_key=0):
            self.netuid, self.uids, self.weights, self.version_key = netuid, uids, weights, version_key

    class _PlainSubtensor:
        def commit_reveal_weights_enabled(self, _netuid: int) -> bool:
            return False

        def execute(self, intent, wallet):
            plain_intents.append(intent)
            return _PlainTx()

    fake_bt_plain = types.SimpleNamespace(
        __version__="11.3.11",
        Subtensor=object,
        SetWeights=_FakeSetWeights,
        metagraph=types.SimpleNamespace(
            fetch=lambda sub, nid: types.SimpleNamespace(
                block=420,
                neurons=[types.SimpleNamespace(uid=1, hotkey=kp.ss58_address, axon="test-miner")],
            )
        ),
    )
    monkeypatch.setattr(validator_mod, "HAS_BITTENSOR", True)
    monkeypatch.setattr(validator_mod, "bt", fake_bt_plain)
    v_plain = BaseValidator(state_path=tmp_path / "plain_state.json")
    v_plain.mark_geo_verified(1, "APAC-ID")
    m_plain = BaseMiner(uid=1, region="APAC-ID", keypair=kp)
    with TestClient(create_miner_app(m_plain, caller_policy=CallerPolicy(allow_open=True))) as client:
        _, weights_plain = run_validator_step(
            validator=v_plain,
            target_url="https://plain-weights.example/",
            mode="bittensor",
            wallet=types.SimpleNamespace(hotkey=kp),
            subtensor=_PlainSubtensor(),
            netuid=682,
            network="finney",
            client=client,
            force_probe=True,
        )
    assert weights_plain[1] > 0.0
    assert v_plain.runtime_metadata["last_weight_tx_status"] == "included"
    assert v_plain.runtime_metadata["last_weight_extrinsic_hash"] == "420-1"
    assert len(plain_intents) == 1
    assert plain_intents[0].version_key == SPEC_VERSION
    assert plain_intents[0].uids == [1] and plain_intents[0].netuid == 682

    # 2. commit_reveal_weights_enabled=True uses bt.CommitWeights via subtensor.execute
    executed_intents: list[Any] = []

    class _Crv3Subtensor:
        def commit_reveal_weights_enabled(self, _netuid: int) -> bool:
            return True

        def execute(self, intent, wallet):
            executed_intents.append((intent, wallet))
            return types.SimpleNamespace(
                success=True,
                extrinsic_id="6820-2",
                block_hash="0xcrv3block",
                data={"reveal_round": 991234},
                raise_for_failure=lambda: None,
            )

    class _FakeCommitWeights:
        def __init__(self, netuid: int, uids: list, weights: list, version_key: int = 0):
            self.netuid = netuid
            self.uids = uids
            self.weights = weights
            self.version_key = version_key

    fake_bt_crv3 = types.SimpleNamespace(
        __version__="11.3.11",
        Subtensor=object,
        CommitWeights=_FakeCommitWeights,
        SetWeights=_FakeSetWeights,
        metagraph=fake_bt_plain.metagraph,
    )
    monkeypatch.setattr(validator_mod, "bt", fake_bt_crv3)
    v_crv3 = BaseValidator(state_path=tmp_path / "crv3_state.json")
    v_crv3.mark_geo_verified(1, "APAC-ID")
    with TestClient(create_miner_app(m_plain, caller_policy=CallerPolicy(allow_open=True))) as client:
        _, weights_crv3 = run_validator_step(
            validator=v_crv3,
            target_url="https://crv3-live.example/",
            mode="bittensor",
            wallet=types.SimpleNamespace(hotkey=kp),
            subtensor=_Crv3Subtensor(),
            netuid=682,
            network="finney",
            client=client,
            force_probe=True,
        )
    assert weights_crv3[1] > 0.0
    assert len(executed_intents) == 1
    assert isinstance(executed_intents[0][0], _FakeCommitWeights)
    assert executed_intents[0][0].netuid == 682
    assert executed_intents[0][0].version_key == SPEC_VERSION
    assert v_crv3.runtime_metadata["last_weight_tx_status"] == "crv3_committed"
    assert v_crv3.runtime_metadata["last_weight_inclusion"]["status"] == "crv3_committed"
    assert v_crv3.runtime_metadata["last_weight_inclusion"]["reveal_round"] == 991234
    assert v_crv3.runtime_metadata["last_weight_inclusion"]["extrinsic_id"] == "6820-2"
    assert v_crv3.runtime_metadata["last_weight_inclusion"]["block_number"] == 6820

    # 2b. One sealed commit per chain epoch: a second one could open later with older weights.
    class _EpochSubtensor(_Crv3Subtensor):
        epoch = 7

        @property
        def epochs(self):
            return types.SimpleNamespace(epoch_status=lambda _netuid: {"epoch_index": self.epoch})

    epoch_sub = _EpochSubtensor()
    statuses = []
    with TestClient(create_miner_app(m_plain, caller_policy=CallerPolicy(allow_open=True))) as client:
        for epoch in (7, 7, 8):
            epoch_sub.epoch = epoch
            run_validator_step(
                validator=v_crv3,
                target_url="https://crv3-live.example/",
                mode="bittensor",
                wallet=types.SimpleNamespace(hotkey=kp),
                subtensor=epoch_sub,
                netuid=682,
                network="finney",
                client=client,
                force_probe=True,
            )
            statuses.append(v_crv3.runtime_metadata["last_weight_tx_status"])
    assert statuses == ["crv3_committed", "skipped_already_committed_this_epoch", "crv3_committed"]
    assert len(executed_intents) == 3
    restarted = BaseValidator(state_path=tmp_path / "crv3_state.json")
    assert restarted.runtime_metadata["last_weight_commit_epoch"] == [682, 8]
    assert validator_mod._already_committed_this_epoch(restarted, epoch_sub, 682) is True
    assert validator_mod._already_committed_this_epoch(restarted, epoch_sub, 683) is False

    # 2c. An open subnet probes everyone on the metagraph except the UIDs its operator retired.
    asked, _ = run_validator_step(
        validator=v_crv3,
        target_url="https://crv3-live.example/",
        mode="bittensor",
        wallet=types.SimpleNamespace(hotkey=kp),
        subtensor=epoch_sub,
        netuid=682,
        exclude_uids=[1],
        force_probe=True,
    )
    assert asked == []
    assert 1 not in v_crv3.runtime_metadata["cohort_uids"]
    assert v_crv3.runtime_metadata["last_weight_tx_status"] == "empty_cohort"

    # 3. No CommitWeights intent: the validator must refuse rather than hand-build a timelock
    #    commit. A JSON payload sealed for a fixed "30s" is accepted by the commit extrinsic but
    #    cannot be SCALE-decoded as WeightsTlockPayload at reveal, so the weights would be lost
    #    while the validator reported "crv3_committed".
    fb_intents: list[Any] = []

    class _FallbackSubtensor:
        def execute(self, intent, wallet):
            fb_intents.append(intent)
            return types.SimpleNamespace(
                success=False,
                error="Commit/Reveal weights enabled on this subnet",
                raise_for_failure=lambda: (_ for _ in ()).throw(RuntimeError("Commit/Reveal weights enabled")),
            )

    fake_bt_fallback = types.SimpleNamespace(
        __version__="11.3.11",
        Subtensor=object,
        SetWeights=_FakeSetWeights,
        metagraph=fake_bt_plain.metagraph,
        timelock=types.SimpleNamespace(encrypt=lambda data, reveal_in="30s": None),
    )
    monkeypatch.setattr(validator_mod, "bt", fake_bt_fallback)
    v_fb = BaseValidator(state_path=tmp_path / "crv3_fallback_state.json")
    v_fb.mark_geo_verified(1, "APAC-ID")
    with TestClient(create_miner_app(m_plain, caller_policy=CallerPolicy(allow_open=True))) as client:
        with pytest.raises(RuntimeError):
            run_validator_step(
                validator=v_fb,
                target_url="https://crv3-fallback.example/",
                mode="bittensor",
                wallet=types.SimpleNamespace(hotkey=kp),
                subtensor=_FallbackSubtensor(),
                netuid=682,
                network="finney",
                client=client,
                force_probe=True,
            )
    # Only the SetWeights intent was attempted; no hand-built timelock commit was sent.
    assert [type(i).__name__ for i in fb_intents] == ["_FakeSetWeights"]
    assert v_fb.runtime_metadata["last_weight_tx_status"] == "commit_reveal_required"
    assert v_fb.runtime_metadata["last_weight_inclusion"]["submitted"] is False
