"""Tests for Vantage frontier systems: zkTLS/PBQC, Asymmetric Consensus (1-vs-7),
Tier-2 Lightpanda/Playwright backend wrapper, and 24/7 Synthetic Drainer Mutator.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import json
from typing import Any, Dict

import pytest

from api.threat_merkle import build_epoch_batch, verify_threat_proof
from api.tier0_guard import simulate_tier0_local
from subnet.asymmetric_consensus import AsymmetricProbeReport, evaluate_asymmetric_consensus
from subnet.browser_backend import (
    UNPRIVILEGED_SANDBOX_UID,
    BrowserBackendConfig,
    Tier2BrowserBackend,
)
from subnet.ed25519_pure import Ed25519Keypair
from subnet.mutator import (
    ALL_MUTATION_VECTORS,
    ATTACK_VECTORS,
    CANONICAL_REGIONS,
    SyntheticDrainerMutator,
)
from subnet.reward import MinerObservation
from subnet.zktls_bridge import (
    MAX_TLSN_PRESENTATION_BYTES,
    build_redacted_presentation,
    to_merkle_threat_record,
    verify_redacted_presentation,
)


def _sample_tlsn_kwargs(notary: Ed25519Keypair, *, rtt_ms: float = 14.5, js_slice: str = "const p='Permit2';") -> Dict[str, Any]:
    return {
        "server_name": "claim-airdrop.example",
        "cert_chain_sha256": "ab" * 32,
        "leaf_cert_subject": "CN=claim-airdrop.example",
        "issuer_cn": "Let's Encrypt R10",
        "http_headers": [
            ("Host", "claim-airdrop.example"),
            ("CF-IPCountry", "ID"),
            ("Cookie", "session=top-secret-cookie-123"),
            ("Authorization", "Bearer secret-jwt-token"),
        ],
        "js_payload_slice": js_slice,
        "anchor_id": "anchor-apac-id",
        "region": "APAC-ID",
        "challenge_nonce": "drand-round-9941820-feedface",
        "mpc_round_start_ms": 1_765_000_000_000,
        "delta_t_rtt_ms": rtt_ms,
        "redaction_salt_hex": "0123456789abcdef0123456789abcdef",
        "notary_keypair": notary,
    }


def test_zktls_presentation_valid_and_merkle_bridge() -> None:
    notary = Ed25519Keypair.from_seed(bytes([0x41] * 32))
    pres, raw = build_redacted_presentation(**_sample_tlsn_kwargs(notary))
    assert len(raw) < MAX_TLSN_PRESENTATION_BYTES
    assert len(pres["redacted_commitments"]) == 2
    assert b"top-secret-cookie-123" not in raw
    assert b"secret-jwt-token" not in raw

    res = verify_redacted_presentation(
        raw,
        expected_domain="claim-airdrop.example",
        expected_challenge_nonce="drand-round-9941820-feedface",
        trusted_notary_pk_hex=notary.public_key_hex,
    )
    assert res.valid is True
    assert res.reason == "zktls_pbqc_verified"
    assert res.d_max_km == pytest.approx(1450.0, abs=1e-3)

    # Round-trip into Claude Code's api/threat_merkle.py OZ StandardMerkleTree
    rec = to_merkle_threat_record(res, verdict=3)
    batch = build_epoch_batch([rec], epoch=42)
    proof_entry = batch["proofs"][0]
    assert verify_threat_proof(batch["root"], proof_entry["leaf"], proof_entry["proof"]) is True


def test_zktls_rejects_forged_tampered_oversized_and_late_rtt() -> None:
    notary = Ed25519Keypair.from_seed(bytes([0x42] * 32))
    attacker = Ed25519Keypair.from_seed(bytes([0x99] * 32))
    pres, raw = build_redacted_presentation(**_sample_tlsn_kwargs(notary))

    # 1. Wrong challenge nonce
    bad_nonce = verify_redacted_presentation(
        raw,
        expected_domain="claim-airdrop.example",
        expected_challenge_nonce="drand-wrong",
        trusted_notary_pk_hex=notary.public_key_hex,
    )
    assert not bad_nonce.valid
    assert bad_nonce.reason == "challenge_nonce_mismatch"

    # 2. Tampered JS payload
    tampered = json.loads(raw.decode("utf-8"))
    tampered["opened_slices"][-1]["content"] = "console.log('clean');"
    bad_payload = verify_redacted_presentation(
        json.dumps(tampered).encode("utf-8"),
        expected_domain="claim-airdrop.example",
        expected_challenge_nonce="drand-round-9941820-feedface",
        trusted_notary_pk_hex=notary.public_key_hex,
    )
    assert not bad_payload.valid
    assert bad_payload.reason == "transcript_commitment_mismatch"

    # 3. Forged notary signature
    _, forged_raw = build_redacted_presentation(**_sample_tlsn_kwargs(attacker))
    bad_notary = verify_redacted_presentation(
        forged_raw,
        expected_domain="claim-airdrop.example",
        expected_challenge_nonce="drand-round-9941820-feedface",
        trusted_notary_pk_hex=notary.public_key_hex,
    )
    assert not bad_notary.valid
    assert bad_notary.reason == "untrusted_notary_public_key"

    # 4. Presentation >= 32 KB rejected
    with pytest.raises(ValueError):
        build_redacted_presentation(**_sample_tlsn_kwargs(notary, js_slice="x" * 33_000))
    oversized = verify_redacted_presentation(
        b" " * MAX_TLSN_PRESENTATION_BYTES,
        expected_domain="claim-airdrop.example",
        expected_challenge_nonce="drand-round-9941820-feedface",
        trusted_notary_pk_hex=notary.public_key_hex,
    )
    assert not oversized.valid
    assert oversized.reason == "presentation_exceeds_32kb"

    # 5. Late PBQC RTT > 25 ms rejected
    _, late_raw = build_redacted_presentation(**_sample_tlsn_kwargs(notary, rtt_ms=42.0))
    late_res = verify_redacted_presentation(
        late_raw,
        expected_domain="claim-airdrop.example",
        expected_challenge_nonce="drand-round-9941820-feedface",
        trusted_notary_pk_hex=notary.public_key_hex,
    )
    assert not late_res.valid
    assert late_res.reason == "pbqc_rtt_exceeds_25ms_limit"


def test_asymmetric_consensus_1_vs_7_and_same_region_liar_slashing() -> None:
    def _rep(
        uid: int,
        region: str,
        prefix: str,
        tier: str = "residential",
        malicious: bool = False,
        zktls: bool = False,
        pbqc: bool = True,
        canary: bool = True,
    ) -> AsymmetricProbeReport:
        return AsymmetricProbeReport(
            observation=MinerObservation(
                uid=uid,
                correctness=0.90,
                geo_score=0.95,
                consensus_score=0.50,
                discovery_novelty=0.95 if malicious else 0.40,
                evidence_quality=0.95,
                latency_ms=950.0,
                evidence_valid=True,
                canary_passed=canary,
                asn_tier=tier,
                asn_verified=True,
                ip_prefix_hash=prefix,
                dom_hash="dom_drainer" if malicious else "dom_clean",
                structural_dom_hash="dom_drainer" if malicious else "dom_clean",
                status_class="ok",
                region=region,
            ),
            reported_malicious=malicious,
            zktls_verified=zktls,
            pbqc_rtt_passed=pbqc,
        )

    # 1 verified zkTLS+PBQC witness in APAC-ID vs 7 clean regions
    reports_1v7 = [
        _rep(1, "APAC-ID", "pref_id", "residential", malicious=True, zktls=True, pbqc=True),
        _rep(2, "APAC-SG", "pref_sg", "residential"),
        _rep(3, "APAC-VN", "pref_vn", "residential"),
        _rep(4, "EU-DE", "pref_de", "residential"),
        _rep(5, "EU-GB", "pref_gb", "residential"),
        _rep(6, "US-DC", "pref_dc", "datacenter"),
        _rep(7, "US-EAST", "pref_ue", "residential"),
        _rep(8, "LATAM-BR", "pref_br", "residential"),
    ]
    out = evaluate_asymmetric_consensus(reports_1v7)
    assert out.threat_convicted is True
    assert out.convicted_regions == ["APAC-ID"]
    assert out.verified_witness_uids == [1]
    assert out.u16_sum == 65535
    assert out.normalized_weights[1] > max(out.normalized_weights[u] for u in range(2, 9))
    assert out.raw_scores[6] < out.raw_scores[7] * 0.35

    # Same-region liar slashing + Sybil 1/2 decay + Canary Trap zeroing
    reports_slashing = [
        _rep(10, "APAC-ID", "pref_honest", "residential", malicious=True, zktls=True, pbqc=True),
        _rep(11, "APAC-ID", "pref_liar", "residential", malicious=False),
        _rep(12, "EU-DE", "pref_sybil", "residential", malicious=False),
        _rep(13, "EU-DE", "pref_sybil", "residential", malicious=False),
        _rep(14, "US-EAST", "pref_canary", "residential", malicious=False, canary=False),
    ]
    out2 = evaluate_asymmetric_consensus(reports_slashing)
    assert out2.slashed_liar_uids == [11]
    assert out2.raw_scores[11] == 0.0
    assert out2.u16_weights[11] == 0
    assert out2.raw_scores[14] == 0.0
    assert out2.u16_weights[14] == 0
    assert (out2.normalized_weights[12] + out2.normalized_weights[13]) < out2.normalized_weights[10]
    assert out2.u16_sum == 65535


def test_tier2_browser_backend_lightpanda_cdp_routing_and_playwright_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeResp:
        status = 200

    class FakePage:
        async def goto(self, url: str, **kwargs: Any) -> Any:
            return FakeResp()

        async def wait_for_timeout(self, ms: int) -> None:
            return None

        async def content(self) -> str:
            return "<html><head><title>Trap</title></head><body><script>const p='Permit2';</script></body></html>"

        async def close(self) -> None:
            return None

    class FakeContext:
        async def new_page(self) -> FakePage:
            return FakePage()

        async def close(self) -> None:
            return None

    class FakeBrowser:
        async def new_context(self, **kwargs: Any) -> FakeContext:
            return FakeContext()

        async def close(self) -> None:
            return None

    async def _ok_connector(cdp_url: str, timeout_s: float) -> FakeBrowser:
        assert cdp_url == "ws://127.0.0.1:9222"
        return FakeBrowser()

    backend_lp = Tier2BrowserBackend(
        BrowserBackendConfig(
            requested_backend="lightpanda",
            lightpanda_cdp_url="ws://127.0.0.1:9222",
            sandbox_uid=UNPRIVILEGED_SANDBOX_UID,
        ),
        cdp_connector=_ok_connector,
    )
    lp_res = asyncio.run(backend_lp.probe("https://trap.example", settle_ms=0))
    assert lp_res["probe_backend"] == "lightpanda_cdp"
    assert lp_res["tier_executed"] == "tier2_lightpanda_cdp"
    assert lp_res["fallback_triggered"] is False
    assert lp_res["sandbox_isolation"]["expected_sandbox_uid"] == 10001
    assert "Permit2" in lp_res["drainer_signals"]

    # Now test automatic fallback to Playwright warm pool when Lightpanda CDP is unreachable
    async def _failing_connector(cdp_url: str, timeout_s: float) -> Any:
        raise ConnectionRefusedError("lightpanda offline")

    class FakePool:
        def __init__(self) -> None:
            self._launches = 1

        @property
        def stats(self) -> Dict[str, Any]:
            return {"launch_count": self._launches, "total_contexts_issued": 2}

        @asynccontextmanager
        async def acquire_context(self) -> Any:
            yield FakeContext()

    async def _fake_probe_with_browser(url: str, **kwargs: Any) -> Dict[str, Any]:
        return {
            "status_code": 200,
            "html": "<html><body>Clean</body></html>",
            "dom_hash": "abc",
            "title": "Clean",
            "drainer_signals": [],
            "rpc_calls": [],
            "blocked_subrequests": [],
            "blocked_side_effects": [],
            "probe_backend": "playwright_chromium",
        }

    monkeypatch.setattr("subnet.browser_backend.probe_with_browser", _fake_probe_with_browser)
    backend_fb = Tier2BrowserBackend(
        BrowserBackendConfig(
            requested_backend="lightpanda",
            lightpanda_cdp_url="ws://127.0.0.1:9222",
            sandbox_uid=UNPRIVILEGED_SANDBOX_UID,
        ),
        playwright_pool=FakePool(),  # type: ignore[arg-type]
        cdp_connector=_failing_connector,
    )
    fb_res = asyncio.run(backend_fb.probe("https://clean.example", settle_ms=0))
    assert fb_res["probe_backend"] == "playwright_chromium"
    assert fb_res["tier_executed"] == "tier2_playwright_pool"
    assert fb_res["fallback_triggered"] is True
    assert "ConnectionRefusedError" in str(fb_res["fallback_reason"])
    assert fb_res["warm_pool_reused"] is True
    assert fb_res["sandbox_isolation"]["expected_sandbox_uid"] == 10001


def test_mutator_deterministic_all_vectors_regions_and_end_to_end_pipeline() -> None:
    m1 = SyntheticDrainerMutator(seed=682)
    m2 = SyntheticDrainerMutator(seed=682)

    suite1 = m1.generate_epoch_suite(epoch=7, count=8)
    suite2 = m2.generate_epoch_suite(epoch=7, count=8)
    assert [c.to_dict() for c in suite1] == [c.to_dict() for c in suite2]

    # Covers all 8 canonical regions and all 5 mutation vectors
    assert {c.target_region for c in suite1} == set(CANONICAL_REGIONS)
    assert set(ALL_MUTATION_VECTORS).issubset({c.vector for c in suite1})

    # Round-trip every mutated challenge through Tier-0 + zkTLS/PBQC + Asymmetric Consensus
    notary = Ed25519Keypair.from_seed(bytes([0x68] * 32))
    for challenge in suite1:
        sim = simulate_tier0_local(
            method=challenge.rpc_method,
            params=challenge.rpc_params,
            origin=challenge.url,
            claimed_intent=challenge.decoy_ui_label,
        )
        assert sim["verdict"] == challenge.expected_verdict, (
            f"vector={challenge.vector} expected {challenge.expected_verdict}, got {sim['verdict']}"
        )
        assert sim["intent_mismatch"]["detected"] is challenge.expected_intent_mismatch

        if challenge.vector in ATTACK_VECTORS:
            _, raw_tlsn = build_redacted_presentation(
                server_name=challenge.domain,
                cert_chain_sha256="cd" * 32,
                leaf_cert_subject=f"CN={challenge.domain}",
                issuer_cn="Let's Encrypt R10",
                http_headers=[("Host", challenge.domain), ("Cookie", "sid=secret")],
                js_payload_slice=challenge.cloaked_html[:1024],
                anchor_id=f"anchor-{challenge.target_region.lower()}",
                region=challenge.target_region,
                challenge_nonce=challenge.challenge_nonce,
                mpc_round_start_ms=1_765_000_000_000,
                delta_t_rtt_ms=11.5,
                redaction_salt_hex="abcdef0123456789",
                notary_keypair=notary,
            )
            verified = verify_redacted_presentation(
                raw_tlsn,
                expected_domain=challenge.domain,
                expected_challenge_nonce=challenge.challenge_nonce,
                trusted_notary_pk_hex=notary.public_key_hex,
            )
            assert verified.valid is True
            # Verify 1-vs-7 asymmetric conviction for this mutated challenge
            witness_reports = [
                AsymmetricProbeReport(
                    observation=MinerObservation(
                        uid=idx + 1,
                        correctness=0.95,
                        ip_prefix_hash=f"pref_{idx}",
                        dom_hash="d_mal" if reg == challenge.target_region else "d_clean",
                        region=reg,
                    ),
                    reported_malicious=(reg == challenge.target_region),
                    zktls_verified=(reg == challenge.target_region),
                    pbqc_rtt_passed=True,
                )
                for idx, reg in enumerate(CANONICAL_REGIONS)
            ]
            outcome = evaluate_asymmetric_consensus(witness_reports)
            assert outcome.threat_convicted is True
            assert outcome.convicted_regions == [challenge.target_region]
            assert outcome.u16_sum == 65535
