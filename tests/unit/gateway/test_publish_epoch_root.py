"""Unit tests for scripts/ops/publish_epoch_root.py (no network: RPC is mocked)."""

from __future__ import annotations

import json

import httpx
import pytest

from api.registry_bridge import compute_domain_hash, function_selector
from api.threat_merkle import build_epoch_batch, compute_publish_root_digest, keccak256
from scripts.ops import publish_epoch_root as pub

REGISTRY = "0x5615dEB798BB3E4dFa0139dFa1b3D433Cc23b72f"


def _state(**over):
    base = {
        "chain_id": 945,
        "latest_epoch": 4,
        "quorum_threshold": 1,
        "strict_quorum_only": False,
        "paused": False,
        "max_epoch_gap": 256,
    }
    base.update(over)
    return base


def _records():
    return pub.normalize_records(
        [
            {"domain": "a-drain.xyz", "presentation_commitment": "0x" + keccak256(b"a").hex(), "region": "APAC-ID"},
            {"domain": "b-drain.xyz", "presentation_commitment": "0x" + keccak256(b"b").hex(), "region": "EU-DE", "verdict": 2},
        ]
    )


def test_normalize_records_hashes_domains_and_defaults_verdict() -> None:
    recs = _records()
    assert recs[0]["domain_hash"] == "0x" + compute_domain_hash("a-drain.xyz").hex()
    assert recs[0]["verdict"] == 3
    assert recs[1]["verdict"] == 2
    with pytest.raises(pub.PublishError):
        pub.normalize_records([{"domain": "x.xyz", "region": "EU-DE"}])


def test_choose_epoch_defaults_to_next_and_respects_contract_rules() -> None:
    assert pub.choose_epoch(_state(), None) == 5
    assert pub.choose_epoch(_state(), 260) == 260
    with pytest.raises(pub.PublishError):
        pub.choose_epoch(_state(), 4)  # not strictly increasing
    with pytest.raises(pub.PublishError):
        pub.choose_epoch(_state(), 4 + 257)  # beyond MAX_EPOCH_GAP


def test_single_attester_publication_encodes_publish_root() -> None:
    out = pub.build_publication(_state(), REGISTRY, 5, _records())
    batch = build_epoch_batch(_records(), 5)
    assert out["mode"] == "single_attester"
    assert out["root"] == batch["root"]
    assert out["leaf_count"] == 2
    assert out["calldata"].startswith("0x" + function_selector("publishRoot(uint64,bytes32,uint32)").hex())
    json.dumps(out)  # the batch file must be serialisable


def test_quorum_publication_binds_prev_epoch_and_waits_for_signatures() -> None:
    state = _state(quorum_threshold=2, strict_quorum_only=True)
    out = pub.build_publication(state, REGISTRY, 5, _records())
    assert out["mode"] == "quorum"
    assert out["calldata"] is None
    expected = compute_publish_root_digest(
        chain_id=945, verifying_contract=REGISTRY, epoch=5, root=out["root"], leaf_count=2, prev_epoch=4
    )
    assert out["publish_root_digest"] == "0x" + expected.hex()

    sigs = pub.parse_signatures(["0x00000000000000000000000000000000000000bb:" + "22" * 65,
                                 "0x00000000000000000000000000000000000000aa:" + "11" * 65])
    assert sigs == [bytes.fromhex("11" * 65), bytes.fromhex("22" * 65)]  # sorted by signer
    signed = pub.build_publication(state, REGISTRY, 5, _records(), sigs)
    assert signed["calldata"].startswith(
        "0x" + function_selector("publishRootQuorum(uint64,bytes32,uint32,bytes[])").hex()
    )


def test_signature_parsing_rejects_bad_input() -> None:
    with pytest.raises(pub.PublishError):
        pub.parse_signatures(["no-colon"])
    with pytest.raises(pub.PublishError):
        pub.parse_signatures(["0xaa:" + "11" * 64])
    with pytest.raises(pub.PublishError):
        pub.parse_signatures(["0xaa:" + "11" * 65, "0xAA:" + "22" * 65])


def test_empty_batch_is_refused() -> None:
    with pytest.raises(pub.PublishError):
        pub.build_publication(_state(), REGISTRY, 5, [])


def _mock_rpc(values):
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if body["method"] == "eth_chainId":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": hex(945)})
        selector = body["params"][0]["data"][:10]
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": values[selector]})

    return httpx.Client(transport=httpx.MockTransport(handler))


def _w(n: int) -> str:
    return "0x" + n.to_bytes(32, "big").hex()


def test_read_registry_state_parses_contract_views() -> None:
    sel = lambda s: "0x" + function_selector(s).hex()  # noqa: E731
    client = _mock_rpc(
        {
            sel("latestEpoch()"): _w(7),
            sel("quorumThreshold()"): _w(2),
            sel("strictQuorumOnly()"): _w(1),
            sel("paused()"): _w(0),
            sel("MAX_EPOCH_GAP()"): _w(256),
        }
    )
    state = pub.read_registry_state("http://rpc.invalid", REGISTRY, client)
    assert state == {
        "chain_id": 945,
        "latest_epoch": 7,
        "quorum_threshold": 2,
        "strict_quorum_only": True,
        "paused": False,
        "max_epoch_gap": 256,
    }
    assert pub.is_quorum_mode(state)
