"""A newcomer who follows the miner guide must end up with a score, not with failed canaries."""

from __future__ import annotations

from types import SimpleNamespace

import httpx
import pytest

from subnet import join, relay
from subnet.canary import canary_beacon_token
from subnet.cli import build_miner_parser
from subnet.ed25519_pure import Ed25519Keypair
from subnet.miner import BaseMiner, analyze_html
from subnet.validator import BaseValidator

KEY = Ed25519Keypair.from_seed(b"\x07" * 32)
HOME_IP = "36.80.1.1"
HOME = {"ip": HOME_IP, "country": "ID", "asn": "AS7713"}


def _passes_canary(miner: BaseMiner, *, seen_ip: str = HOME_IP) -> bool:
    val = BaseValidator(allow_hmac=False)
    ask = val.build_challenge(
        "http://canary.example/x", target_region="APAC-ID", task_type="canary", miner_uid=9, receiver_hotkey=KEY.hotkey
    )
    token = canary_beacon_token(ask.nonce, "APAC-ID", KEY.hotkey, "s")
    html = f'<meta name="vantage-beacon" content="{token}">'
    page = {"dom_hash": analyze_html(html).dom_hash, "evidence_html": html, "beacon_token": token, "status_code": 200}
    answer = miner.handle(ask, lambda _syn: {"status_class": "clean", **page})
    return val.verify_canary_witness(
        9, answer, beacon_secret="s", expected_hotkey=KEY.hotkey, external_witness_ip=seen_ip
    )


@pytest.fixture
def ready(monkeypatch: pytest.MonkeyPatch):
    """Run ``prepare`` with a fake wallet, chain and network."""
    wallet = SimpleNamespace(ss58_address=KEY.hotkey, sign=KEY.sign)
    monkeypatch.setattr(join, "load_hotkey", lambda _args: wallet)
    monkeypatch.setattr(join, "_has_chromium", lambda: True)
    monkeypatch.setattr(join.httpx, "get", lambda url, **_k: httpx.Response(200, request=httpx.Request("GET", url)))

    def run(*argv: str, seen: dict | None = None, uid: int | None = 9):
        said: list[str] = []
        args = join.build_join_parser().parse_args(list(argv))
        worker = join.prepare(args, say=said.append, network=lambda: seen or HOME, uid_of=lambda *_a, **_k: uid)
        return worker, "\n".join(said)

    return run


def test_default_miner_flags_pass_a_canary_from_any_address() -> None:
    prefix = build_miner_parser().parse_args([]).ip_prefix_hash
    assert _passes_canary(BaseMiner(uid=9, keypair=KEY, hotkey=KEY.hotkey, ip_prefix_hash=prefix))
    # A wrong claim must keep failing: that is the check the old default tripped over.
    assert not _passes_canary(BaseMiner(uid=9, keypair=KEY, hotkey=KEY.hotkey, ip_prefix_hash="prefix_local"))


def test_join_finds_uid_region_and_network_by_itself(ready) -> None:
    worker, said = ready()
    miner = worker.miner
    assert (miner.uid, miner.region, miner.asn, miner.asn_tier) == (9, "APAC-ID", "AS7713", "residential")
    assert _passes_canary(miner)
    assert "UID 9" in said and "quarter" not in said


def test_join_says_when_the_network_is_a_datacenter(ready) -> None:
    worker, said = ready(seen={"ip": "20.1.1.1", "country": "SG", "asn": "AS8075"})
    assert worker.miner.asn_tier == "datacenter" and "quarter" in said


def test_join_stops_with_the_next_step(ready, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(join.SetupError, match="btcli subnets register --netuid 682 -n test -w vantage-miner"):
        ready(uid=None)
    with pytest.raises(join.SetupError, match="no Vantage region covers FR"):
        ready(seen={"ip": "", "country": "FR", "asn": "AS3215"})
    with monkeypatch.context() as patch:
        sick = httpx.Response(502, request=httpx.Request("GET", "http://relay.example/health"))
        patch.setattr(join.httpx, "get", lambda *_a, **_k: sick)
        with pytest.raises(join.SetupError, match="cannot reach the relay"):
            ready()
    # An operator can still name the region and network; then nothing is looked up.
    worker, _ = ready("--region", "EU-DE", "--asn", "AS3320", seen={})
    assert worker.miner.region == "EU-DE"


def test_worker_backs_off_when_the_relay_refuses_it(monkeypatch: pytest.MonkeyPatch) -> None:
    client = httpx.Client(transport=httpx.MockTransport(lambda _req: httpx.Response(401)))
    miner = BaseMiner(uid=9, keypair=KEY, hotkey=KEY.hotkey)
    worker = relay.RelayPullWorker(miner=miner, relay_url="http://relay.example", keypair=KEY, client=client)
    pauses: list[float] = []
    codes: list[int] = []

    class Stop:
        def is_set(self) -> bool:
            return len(pauses) >= 2

        def wait(self, seconds: float) -> None:
            pauses.append(seconds)

    worker.run_forever(stop_event=Stop(), on_result=lambda _h, exc: codes.append(exc.response.status_code))
    assert pauses == [relay.REFUSED_RETRY_S] * 2 and codes == [401, 401]
