"""Asymmetric "1-vs-N" consensus wired into BaseValidator.evaluate_step.

One miner reports a cloaked drainer and backs it with a verified TLSNotary witness plus a signed,
passing RTT attestation. Same-region peers report the page clean. The verified witness overrides
the clean majority: it earns full credit and the contradicting same-region peers are slashed,
while a clean report from a different region (where the page really is clean) is not slashed.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import time
import uuid

import pytest

from subnet import tlsn_witness
from subnet.detector.drainer_parser import analyze_html
from subnet.miner import BaseMiner
from subnet.protocol import VantageProbeSynapse
from subnet.validator import BaseValidator, canonical_rtt_attestation_bytes

KEY = "02a48f57e87f9daa9022e81e42d45da68c3cd043c63dace7d3a97c0f2514db2001"
TARGET = "https://claim.example/airdrop"
DRAINER_HTML = (
    "<html><head><title>Claim</title></head><body>"
    "<script>const p='Permit2'; eth_sendTransaction({}); setApprovalForAll(true);</script>"
    "</body></html>"
)
CLEAN_HTML = "<html><head><title>Claim</title></head><body><p>Nothing to claim today.</p></body></html>"
RTT_SECRET = "rtt-witness-secret"
HMAC = "asym-sec"

REGION_ANCHORS = {"APAC-ID": "anchor-apac-id", "EU-DE": "anchor-eu-de"}


def _rtt(uid: int, region: str) -> dict:
    att = {
        "anchor_id": REGION_ANCHORS[region],
        "miner_uid": uid,
        "nonce": uuid.uuid4().hex,
        "observed_rtt_ms": 30.0,
        "measured_at_ms": int(time.time() * 1000),
    }
    sig = hmac.new(RTT_SECRET.encode(), canonical_rtt_attestation_bytes(att), hashlib.sha256).hexdigest()
    return {"attestation": att, "signature": sig}


def _validator(tlsn_on: bool) -> BaseValidator:
    v = BaseValidator(hmac_secret=HMAC, rtt_witness_secret=RTT_SECRET)
    v.tlsn_bin = "vantage-tlsn" if tlsn_on else None
    v.tlsn_notary_keys = [KEY] if tlsn_on else []
    for uid in (1, 2, 3, 4, 5):
        v.mark_geo_verified(uid, "EU-DE" if uid == 5 else "APAC-ID")
    return v


def _responses(v: BaseValidator) -> list[VantageProbeSynapse]:
    out = []
    plan = [
        (1, "APAC-ID", DRAINER_HTML, "cloaked_malicious", True),  # whistleblower
        (2, "APAC-ID", CLEAN_HTML, "clean", False),  # same-region liars
        (3, "APAC-ID", CLEAN_HTML, "clean", False),
        (4, "APAC-ID", CLEAN_HTML, "clean", False),
        (5, "EU-DE", CLEAN_HTML, "clean", False),  # different region: page genuinely clean
    ]
    for uid, region, html, status, witness in plan:
        chal = v.build_challenge(TARGET, target_region=region, miner_uid=uid)
        miner = BaseMiner(uid=uid, region=region, hmac_secret=HMAC, ip_prefix_hash=f"pref_{uid}")
        extra = {"tlsn_witness": {"presentation_b64": base64.b64encode(b"stub").decode()}} if witness else {}

        def _worker(_s, html=html, status=status, uid=uid, region=region, extra=extra):
            analysis = analyze_html(html)
            return {
                "dom_hash": analysis.dom_hash,
                "evidence_html": html,
                "status_code": 200,
                "status_class": status,
                "drainer_signals": list(analysis.signals) if status == "cloaked_malicious" else [],
                "cloaking_delta": 0.9 if status == "cloaked_malicious" else 0.0,
                "rtt_attestation": _rtt(uid, region),
                **extra,
            }

        out.append(miner.handle(chal, _worker))
    return out


def _verified_witness(resp: VantageProbeSynapse, *, html: str = DRAINER_HTML) -> dict:
    return {
        "verified": True,
        "notary_public_key": KEY,
        "server_name": "claim.example",
        "connection_time_unix": int(time.time()),
        "request_revealed": f"GET /airdrop HTTP/1.1\r\nhost: claim.example\r\nx-vantage-nonce: {resp.nonce}\r\n\r\n",
        "response_head": "HTTP/1.1 200 OK\r\ncontent-type: text/html",
        "response_body_redacted": False,
        "response_body_sha256": hashlib.sha256(html.encode()).hexdigest(),
    }


def _bindings(resps):
    return [(int(r.miner_uid), None) for r in resps]


def test_evaluate_step_verified_tlsn_whistleblower_overrides_clean_same_region_peers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Control: no TLSN witness verification -> the lone cloaked report is an unattested outlier.
    control = _validator(tlsn_on=False)
    c_resps = _responses(control)
    w_control = control.evaluate_step(
        c_resps, expected_bindings=_bindings(c_resps), active_uids=[1, 2, 3, 4, 5],
        observed_latencies_ms=[900.0] * 5,
    )
    assert all(w_control[u] > 0.0 for u in (2, 3, 4)), w_control
    assert w_control[1] < w_control[2]  # capped as an unattested minority
    assert "asymmetric_consensus_last_step" not in control.runtime_metadata

    # With a verified TLSN witness + passing signed RTT verdict, the 1 overrides the N.
    v = _validator(tlsn_on=True)
    resps = _responses(v)
    by_task = {r.task_id: r for r in resps}

    def _verify(_bin, b64):
        return True, _verified_witness(resps[0])

    monkeypatch.setattr(tlsn_witness, "verify_presentation", _verify)
    weights = v.evaluate_step(
        resps, expected_bindings=_bindings(resps), active_uids=[1, 2, 3, 4, 5],
        observed_latencies_ms=[900.0] * 5,
    )
    assert v.tlsn_witness_verified(resps[0]) is True
    assert v.rtt_verdict_passed(1, resps[0]) is True
    assert by_task[resps[0].task_id].status_class == "cloaked_malicious"

    summary = v.runtime_metadata["asymmetric_consensus_last_step"]
    assert len(summary) == 1
    assert summary[0]["convicted_regions"] == ["APAC-ID"]
    assert summary[0]["verified_witness_uids"] == [1]
    assert summary[0]["slashed_liar_uids"] == [2, 3, 4]

    assert weights[1] > 0.0
    for liar in (2, 3, 4):
        assert weights[liar] == 0.0
        assert v.ema_scores[liar] == 0.0
        assert "asymmetric_consensus_slashed_liar" in v._miner_telemetry[liar]["telemetry_flags"]
    assert "asymmetric_consensus_verified_witness" in v._miner_telemetry[1]["telemetry_flags"]
    assert "consensus_outlier_unattested_malicious" not in v._miner_telemetry[1].get("telemetry_flags", [])
    # The EU-DE miner saw a genuinely clean page in its region and is not slashed.
    assert weights[5] > 0.0
    assert weights[1] > weights[5]
    assert sum(weights.values()) == pytest.approx(1.0, abs=1e-9)


def test_unverified_tlsn_witness_cannot_trigger_slashing(monkeypatch: pytest.MonkeyPatch) -> None:
    """A forged witness (verification fails) must never slash honest clean peers."""
    v = _validator(tlsn_on=True)
    resps = _responses(v)
    monkeypatch.setattr(tlsn_witness, "verify_presentation", lambda _b, _p: (False, "verification failed"))
    weights = v.evaluate_step(
        resps, expected_bindings=_bindings(resps), active_uids=[1, 2, 3, 4, 5],
        observed_latencies_ms=[900.0] * 5,
    )
    assert "asymmetric_consensus_last_step" not in v.runtime_metadata
    assert weights[1] == 0.0  # forged witness fails the response outright
    assert all(weights[u] > 0.0 for u in (2, 3, 4, 5))


def test_mismatched_body_hash_tlsn_witness_cannot_forge_slashing(monkeypatch: pytest.MonkeyPatch) -> None:
    """A valid TLSNotary witness for clean HTML cannot back forged cloaked_malicious HTML (C-2)."""
    v = _validator(tlsn_on=True)
    resps = _responses(v)
    monkeypatch.setattr(
        tlsn_witness,
        "verify_presentation",
        lambda _b, _p: (True, _verified_witness(resps[0], html=CLEAN_HTML)),
    )
    weights = v.evaluate_step(
        resps, expected_bindings=_bindings(resps), active_uids=[1, 2, 3, 4, 5],
        observed_latencies_ms=[900.0] * 5,
    )
    assert v.tlsn_witness_verified(resps[0]) is False
    assert v.tlsn_evidence_quality(resps[0]) is None
    assert "asymmetric_consensus_last_step" not in v.runtime_metadata
    assert weights[1] == 0.0
    assert all(weights[u] > 0.0 for u in (2, 3, 4, 5))
