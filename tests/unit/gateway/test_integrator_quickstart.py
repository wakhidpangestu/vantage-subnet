"""The integrator quickstart (examples/integrator_quickstart.py) against the real FastAPI gateway."""

from __future__ import annotations

from pathlib import Path
import sys
from typing import Any, Dict, List, Mapping, Optional, Tuple
import urllib.parse

from fastapi.testclient import TestClient
import pytest

ROOT = Path(__file__).resolve().parents[3]
for p in (ROOT, ROOT / "examples"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import integrator_quickstart as qs  # noqa: E402

from api.registry_bridge import (  # noqa: E402
    compute_domain_hash,
    decode_is_domain_flagged_result,
    encode_is_domain_flagged_call,
    keccak256,
)
from api.server import create_app  # noqa: E402

PERMIT2_UNLIMITED = [
    "0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",
    {
        "primaryType": "PermitSingle",
        "domain": {"name": "Permit2", "verifyingContract": "0x000000000022d473030f116ddee9f6b43ac78ba3"},
        "message": {
            "details": {
                "token": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
                "amount": "1461501637330902918203684832716283019655932542975",
            },
            "spender": "0xbad0000000000000000000000000000000000bad",
        },
    },
]


def _gateway_http(client: TestClient):
    def http(method: str, url: str, headers: Mapping[str, str], body: Optional[Dict[str, Any]]) -> Tuple[int, Any]:
        parts = urllib.parse.urlsplit(url)
        path = parts.path + (f"?{parts.query}" if parts.query else "")
        resp = client.request(method, path, headers=dict(headers), json=body)
        return resp.status_code, resp.json()

    return http


@pytest.fixture()
def client(tmp_path: Path) -> qs.VantageClient:
    app = create_app(db_path=tmp_path / "vantage.db")
    return qs.VantageClient("http://gateway.test", http=_gateway_http(TestClient(app)))


@pytest.mark.parametrize("data", [b"", b"abc", b"isDomainFlagged(bytes32)", bytes(range(256)) * 3])
def test_keccak_matches_registry_bridge(data: bytes) -> None:
    assert qs.keccak256(data) == keccak256(data)


@pytest.mark.parametrize(
    "domain", ["Example.ORG", "https://App.Uniswap.org/swap?x=1", "drainer.example.", "xn--80ak6aa92e.com"]
)
def test_domain_hash_and_calldata_match_the_contract_encoding(domain: str) -> None:
    host = urllib.parse.urlsplit(domain).hostname if "://" in domain else domain
    expected = compute_domain_hash(host)
    assert qs.domain_hash(domain) == "0x" + expected.hex()
    assert qs.encode_is_domain_flagged(qs.domain_hash(domain)) == "0x" + encode_is_domain_flagged_call(expected).hex()


def test_decode_is_domain_flagged_matches_registry_bridge() -> None:
    raw = "0x" + "01".rjust(64, "0") + "ab" * 32 + hex(8950)[2:].rjust(64, "0") + hex(1_765_000_000)[2:].rjust(64, "0")
    ours = qs.decode_is_domain_flagged(raw)
    theirs = decode_is_domain_flagged_result(raw)
    assert ours == theirs and ours["flagged"] is True and ours["cloaking_delta_bps"] == 8950
    with pytest.raises(ValueError):
        qs.decode_is_domain_flagged("0x" + "02".rjust(64, "0") + "00" * 96)


def test_preclick_check_against_real_gateway(client: qs.VantageClient) -> None:
    verdict = client.check("https://unscanned.example.org/", "APAC-ID")
    assert verdict["verdict"] == "UNKNOWN_UNSCANNED"
    assert client.preclick_action(verdict) == "allow:unscanned"
    homograph = client.check("https://xn--80ak6aa92e.com/", "APAC-ID")
    assert homograph["blocked"] is True
    assert client.preclick_action(homograph).startswith("block:")


def test_preclick_action_handles_noncloaked_phishing_and_cloaked_drainers() -> None:
    # Shapes returned by the Rust gateway (rust/crates/vantage-services/src/gateway/guard.rs).
    phishing = {"blocked": True, "verdict": "BLOCKED_PHISHING_RISK", "status_class": "phishing_risk"}
    cloaked = {"blocked": True, "verdict": "BLOCKED_CLOAKED_DRAINER", "status_class": "cloaked_malicious"}
    assert qs.VantageClient.preclick_action(phishing) == "warn:phishing_risk"
    assert qs.VantageClient.preclick_action(cloaked) == "block:cloaked_drainer"
    assert qs.VantageClient.preclick_action({"blocked": False, "verdict": "SAFE_PASS"}) == "allow"


def test_eip1193_firewall_raises_minus_32000_on_real_gateway(client: qs.VantageClient) -> None:
    with pytest.raises(qs.ProviderRpcError) as exc:
        client.enforce("eth_signTypedData_v4", PERMIT2_UNLIMITED, origin="https://airdrop-claim.example")
    assert exc.value.code == -32000
    assert "Vantage Pre-Click Guard" in str(exc.value)
    assert client.enforce("eth_chainId", [], origin="https://app.example") == {
        "allowed": True,
        "verdict": "NOT_A_SIGNING_METHOD",
    }


def test_onchain_is_domain_flagged_builds_eth_call() -> None:
    seen: List[Dict[str, Any]] = []
    flagged = "0x" + "01".rjust(64, "0") + "cd" * 32 + hex(9000)[2:].rjust(64, "0") + hex(1_766_000_000)[2:].rjust(64, "0")

    def fake_rpc(method: str, url: str, headers: Mapping[str, str], body: Optional[Dict[str, Any]]) -> Tuple[int, Any]:
        seen.append({"method": method, "url": url, "body": body})
        return 200, {"jsonrpc": "2.0", "id": 1, "result": flagged}

    out = qs.VantageClient("http://gateway.test", http=fake_rpc).is_domain_flagged("https://drainer.example/claim")
    assert out["flagged"] is True and out["cloaking_delta_bps"] == 9000
    call = seen[0]["body"]["params"][0]
    assert seen[0]["url"] == qs.CHAIN_945_RPC and seen[0]["body"]["method"] == "eth_call"
    assert call["to"] == qs.REGISTRY_ADDRESS.lower()
    assert call["data"] == "0x" + encode_is_domain_flagged_call(compute_domain_hash("drainer.example")).hex()
