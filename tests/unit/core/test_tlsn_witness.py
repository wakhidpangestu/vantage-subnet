"""Tier-2 TLSNotary witnesses in the Python validator.

* shared vectors with the Rust checker (``tests/fixtures/tlsn_witness_vectors.json``)
* the full ``default_scorer`` / ``evaluate_step`` path: Q_evid 1.0 for a matching witness, 0.5
  without one, response failed for a forged or mismatched one, unchanged when TLSN is off
* a real presentation (``tests/fixtures/tlsn``) checked with the real ``vantage-tlsn`` binary,
  skipped when the binary is not built
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
import time
from pathlib import Path

import pytest

from subnet import tlsn_witness
from subnet.miner import BaseMiner
from subnet.protocol import VantageProbeSynapse
from subnet.validator import TLSN_MISSING_EVIDENCE_QUALITY, BaseValidator

ROOT = Path(__file__).resolve().parents[3]
FIXTURES = ROOT / "tests" / "fixtures"
BIN = ROOT / "rust" / "tlsn-witness" / "target" / "release" / ("vantage-tlsn.exe" if sys.platform == "win32" else "vantage-tlsn")
KEY = "02a48f57e87f9daa9022e81e42d45da68c3cd043c63dace7d3a97c0f2514db2001"
CLEAN_HTML = "<html><head><title>Docs</title></head><body><p>Official documentation.</p></body></html>"


def test_python_matches_the_shared_vectors() -> None:
    v = json.loads((FIXTURES / "tlsn_witness_vectors.json").read_text(encoding="utf-8"))
    assert len(v["cases"]) >= 20
    for c in v["cases"]:
        ok, out = tlsn_witness.check_witness(
            c["witness"],
            trusted_notary_keys=c["trusted_keys"],
            target_url=c["target_url"],
            nonce=c["nonce"],
            now_unix=v["now_unix"],
            max_age_s=v["max_age_s"],
        )
        assert (None if ok else out) == c["expect_error"], c["name"]


def _validator(keys: list[str] | None) -> BaseValidator:
    v = BaseValidator(hmac_secret="sec")
    v.mark_geo_verified(1, "APAC-ID")
    v.tlsn_bin = "vantage-tlsn" if keys else None
    v.tlsn_notary_keys = keys or []
    return v


def _response(v: BaseValidator, witness: bool) -> VantageProbeSynapse:
    chal = v.build_challenge("https://docs.example/claim", target_region="APAC-ID")
    miner = BaseMiner(uid=1, region="APAC-ID", hmac_secret="sec")
    extra = {"tlsn_witness": {"presentation_b64": base64.b64encode(b"stub").decode()}} if witness else {}
    return miner.handle(
        chal,
        lambda s: {
            "dom_hash": hashlib.sha256(CLEAN_HTML.encode()).hexdigest(),
            "evidence_html": CLEAN_HTML,
            "status_code": 200,
            "status_class": "clean",
            "drainer_signals": [],
            "cloaking_delta": 0.0,
            **extra,
        },
    )


def _verified(
    resp: VantageProbeSynapse,
    nonce: str | None = None,
    host: str = "docs.example",
    *,
    method: str = "GET",
    response_head: str | None = "HTTP/1.1 200 OK\r\ncontent-type: text/html",
    body_sha256: str | None = None,
) -> dict:
    out = {
        "verified": True,
        "notary_public_key": KEY,
        "server_name": host,
        "connection_time_unix": int(time.time()),
        "request_revealed": f"{method} /claim HTTP/1.1\r\nhost: {host}\r\nx-vantage-nonce: {nonce or resp.nonce}\r\n\r\n",
        "response_body_redacted": False,
        "response_body_sha256": body_sha256 or hashlib.sha256(CLEAN_HTML.encode()).hexdigest(),
    }
    if response_head is not None:
        out["response_head"] = response_head
    return out


def test_scorer_unchanged_when_tlsn_is_off() -> None:
    v = _validator(None)
    obs = v.default_scorer(_response(v, witness=False), expected_uid=1)
    assert obs.evidence_valid is True
    assert obs.evidence_quality == 1.0


def test_missing_witness_halves_evidence_quality() -> None:
    v = _validator([KEY])
    obs = v.default_scorer(_response(v, witness=False), expected_uid=1)
    assert obs.evidence_valid is True
    assert obs.evidence_quality == TLSN_MISSING_EVIDENCE_QUALITY


def test_matching_witness_scores_full_and_mismatches_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    v = _validator([KEY])
    resp = _response(v, witness=True)

    monkeypatch.setattr(tlsn_witness, "verify_presentation", lambda b, p: (True, _verified(resp)))
    v.prepare_tlsn_witnesses([resp])
    obs = v.default_scorer(resp, expected_uid=1)
    assert obs.evidence_valid is True and obs.evidence_quality == 1.0
    assert v.runtime_metadata["tlsn_witnesses_last_step"]

    for bad in (
        _verified(resp, nonce="another-challenge"),
        _verified(resp, host="evil.example"),
        _verified(resp, method="HEAD"),
        _verified(resp, response_head="HTTP/1.1 404 Not Found\r\ncontent-type: text/plain"),
        _verified(resp, response_head=None),
        _verified(resp, body_sha256=hashlib.sha256(b"<html>forged</html>").hexdigest()),
    ):
        monkeypatch.setattr(tlsn_witness, "verify_presentation", lambda b, p, bad=bad: (True, bad))
        v.prepare_tlsn_witnesses([resp])
        assert v.default_scorer(resp, expected_uid=1).evidence_valid is False
        assert v.tlsn_witness_verified(resp) is False

    monkeypatch.setattr(tlsn_witness, "verify_presentation", lambda b, p: (False, "verification failed"))
    v.prepare_tlsn_witnesses([resp])
    assert v.default_scorer(resp, expected_uid=1).evidence_valid is False


def test_evaluate_step_verifies_witnesses_first(monkeypatch: pytest.MonkeyPatch) -> None:
    v = _validator([KEY])
    resp = _response(v, witness=True)
    calls: list[str] = []

    def fake(b: str, p: str):
        calls.append(p)
        return True, _verified(resp)

    monkeypatch.setattr(tlsn_witness, "verify_presentation", fake)
    weights = v.evaluate_step([resp], expected_bindings=[(1, None)])
    assert calls and weights[1] > 0.0


@pytest.mark.skipif(not BIN.exists(), reason="vantage-tlsn not built (cargo build --release --manifest-path rust/tlsn-witness/Cargo.toml)")
def test_real_presentation_with_the_real_verifier() -> None:
    meta = json.loads((FIXTURES / "tlsn" / "subtensor_chain_id.meta.json").read_text(encoding="utf-8"))
    raw = (FIXTURES / "tlsn" / "subtensor_chain_id.presentation.tlsn").read_bytes()
    ok, out = tlsn_witness.verify_presentation(str(BIN), base64.b64encode(raw).decode())
    assert ok, out
    assert out["server_name"] == "test.chain.opentensor.ai"
    assert '"result":"0x3b1"' in out["response_body_preview"]  # chain 945
    expect = dict(
        trusted_notary_keys=[meta["notary_public_key"]],
        target_url=meta["target_url"],
        now_unix=meta["connection_time_unix"],
        max_age_s=600,
    )
    matched, facts = tlsn_witness.check_witness(
        out,
        nonce=meta["nonce"],
        expected_method="POST",
        expected_body_sha256=meta["response_body_sha256"],
        require_status=True,
        **expect,
    )
    assert matched, facts
    assert facts["response_body_sha256"] == meta["response_body_sha256"]
    assert facts["request_method"] == "POST"
    assert facts["response_status"] == 200
    assert tlsn_witness.check_witness(out, nonce="other", expected_method="POST", **expect)[0] is False
    assert tlsn_witness.check_witness(out, nonce=meta["nonce"], expected_method="GET", **expect)[0] is False
    assert tlsn_witness.check_witness(out, nonce=meta["nonce"], expected_method="POST", **{**expect, "trusted_notary_keys": ["02" + "ab" * 32]})[0] is False

    tampered = bytearray(raw)
    tampered[len(tampered) // 2] ^= 1
    ok_t, reason = tlsn_witness.verify_presentation(str(BIN), base64.b64encode(bytes(tampered)).decode())
    assert ok_t is False and reason
