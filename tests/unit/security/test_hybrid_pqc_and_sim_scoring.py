"""Unit tests for strict hybrid Ed25519 + ML-DSA-65 verification, deterministic simulation scoring,
and anti-whitelist canary reverse-proxy enforcement.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace
from typing import Any, Dict

from fastapi.testclient import TestClient

from subnet.canary import CanaryBeaconRegistry, per_miner_canary_url
from subnet.canary_origin import create_canary_app
from subnet.detector.drainer_parser import analyze_html
from subnet.ed25519_pure import Ed25519Keypair
from subnet.pqc_bridge import (
    CTX_WITNESS_V1,
    HYBRID_SIG_SCHEME,
    MLDSA65_PK_BYTES,
    MLDSA65_SIG_BYTES,
    compute_hybrid_key_id,
    domain_bind_ed25519_msg,
    verify_hybrid_signature,
)
from subnet.protocol import VantageProbeSynapse, compute_evidence_hash, sign_synapse
from subnet.sim_ground_truth import simulate_rpc_calls_ground_truth
from subnet.validator import BaseValidator, _canonical_witness_bytes, verify_runtime_witness


def _make_hybrid_bundle(kp: Ed25519Keypair, msg: bytes) -> tuple[Dict[str, Any], Dict[str, Any]]:
    ed_pk = bytes.fromhex(kp.public_key_hex)
    mldsa_pk = b"\x42" * MLDSA65_PK_BYTES
    key_id = compute_hybrid_key_id(ed_pk, mldsa_pk)
    pubkey = {
        "key_id": key_id,
        "ed25519_pk_hex": ed_pk.hex(),
        "mldsa65_pk_hex": mldsa_pk.hex(),
    }
    bound = domain_bind_ed25519_msg(msg, CTX_WITNESS_V1)
    ed_sig_hex = kp.sign(bound).hex()
    sig = {
        "ed25519_sig_hex": ed_sig_hex,
        "mldsa65_sig_hex": ("ab" * MLDSA65_SIG_BYTES),
    }
    return pubkey, sig


def test_strict_hybrid_pqc_fails_closed_without_bridge_and_rejects_downgrade(monkeypatch: Any) -> None:
    kp = Ed25519Keypair.generate()
    msg = b"vantage-strict-hybrid-test"
    pubkey, hsig = _make_hybrid_bundle(kp, msg)

    # Without a compiled vantage binary, strict mode MUST fail closed even if Ed25519 half is valid.
    monkeypatch.setattr("subnet.pqc_bridge.resolve_vantage_rust_bin", lambda _=None: None)
    assert (
        verify_hybrid_signature(
            pubkey,
            msg,
            hsig,
            require_full_mldsa65=True,
        )
        is False
    )

    # Malformed or truncated ML-DSA-65 signature is rejected even in non-strict structural check.
    bad_len_sig = {"ed25519_sig_hex": hsig["ed25519_sig_hex"], "mldsa65_sig_hex": "deadbeef"}
    assert (
        verify_hybrid_signature(
            pubkey,
            msg,
            bad_len_sig,
            require_full_mldsa65=False,
        )
        is False
    )

    # Tampered key_id must fail closed.
    bad_pk = dict(pubkey, key_id="0000000000000000")
    assert verify_hybrid_signature(bad_pk, msg, hsig, require_full_mldsa65=False) is False

    # When bridge binary returns valid=true vs valid=false, Python strictly honors bridge verdict.
    monkeypatch.setattr("subnet.pqc_bridge.resolve_vantage_rust_bin", lambda _=None: Path("/fake/vantage"))
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout=json.dumps({"valid": True})),
    )
    assert verify_hybrid_signature(pubkey, msg, hsig, require_full_mldsa65=True) is True

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout=json.dumps({"valid": False})),
    )
    assert verify_hybrid_signature(pubkey, msg, hsig, require_full_mldsa65=True) is False


def test_validator_strict_mode_enforces_hybrid_witness_and_blocks_downgrade(monkeypatch: Any) -> None:
    kp_miner = Ed25519Keypair.generate()
    kp_wit = Ed25519Keypair.generate()

    html = "<!doctype html><html><head><title>App</title></head><body><script>var x=1;</script></body></html>"
    dom_hash = analyze_html(html).dom_hash
    rpc_calls = [{"method": "eth_sendTransaction", "params": [{"to": "0x0000000000000000000000000000000000000000"}]}]

    val = BaseValidator(
        allow_hmac=False,
        allow_unverified_geo=True,
        strict_mode=True,
        disable_synthetic_evidence=True,
        strict_tier2=False,
    )
    chal = val.build_challenge("https://claim.example/drainer", "APAC-ID", "tier1_fast", miner_uid=1)

    body_bytes = _canonical_witness_bytes(
        {
            "task_id": chal.task_id,
            "nonce": chal.nonce,
            "uid": 1,
            "dom_hash": dom_hash,
            "rpc_calls": rpc_calls,
        }
    )
    pubkey, hsig = _make_hybrid_bundle(kp_wit, body_bytes)
    val.witness_hybrid_pubkeys["w1"] = pubkey

    syn = VantageProbeSynapse(
        task_id=chal.task_id,
        task_type=chal.task_type,
        target_url=chal.target_url,
        target_region="APAC-ID",
        probe_tier="tier1_fast",
        nonce=chal.nonce,
        deadline_ms=chal.deadline_ms,
        miner_uid=1,
        claimed_region="APAC-ID",
        asn="AS7713",
        asn_tier="residential",
        ip_prefix_hash="pref1",
        dom_hash=dom_hash,
        status_class="cloaked_malicious",
        drainer_signals=["eth_sendTransaction"],
        cloaking_delta=0.9,
        result={
            "status_code": 200,
            "evidence_html": html,
            "rpc_calls": rpc_calls,
            "runtime_witness_attestation": {
                "task_id": chal.task_id,
                "nonce": chal.nonce,
                "uid": 1,
                "dom_hash": dom_hash,
                "rpc_calls": rpc_calls,
                "sig_scheme": HYBRID_SIG_SCHEME,
                "hybrid_signature": hsig,
            },
        },
        signer_hotkey=kp_miner.hotkey,
    )
    syn.evidence_hash = compute_evidence_hash(syn)
    syn.signature = sign_synapse(syn, keypair=kp_miner)

    # Ed25519-only downgrade MUST be rejected when strict_hybrid_pqc=True.
    downgraded = dict(syn.result)
    downgraded["runtime_witness_attestation"] = {
        "task_id": chal.task_id,
        "nonce": chal.nonce,
        "uid": 1,
        "dom_hash": dom_hash,
        "rpc_calls": rpc_calls,
        "sig_scheme": "ed25519",
        "signature": kp_wit.sign(body_bytes).hex(),
    }
    assert (
        verify_runtime_witness(
            syn,
            downgraded,
            witness_hybrid_pubkeys={"w1": pubkey},
            strict_hybrid_pqc=True,
        )
        is False
    )

    # Bridge returns valid=false -> rejected; valid=true -> accepted.
    monkeypatch.setattr("subnet.pqc_bridge.resolve_vantage_rust_bin", lambda _=None: Path("/fake/vantage"))
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout=json.dumps({"valid": False})),
    )
    assert val._verify_runtime_witness_for(syn, syn.result) is False

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout=json.dumps({"valid": True})),
    )
    assert val._verify_runtime_witness_for(syn, syn.result) is True


def test_deterministic_simulation_scoring_in_python_validator() -> None:
    # 1. Direct ground-truth verdicts for Permit2, Seaport, Solana, and canonical Uniswap v4 swap.
    permit2_sim = simulate_rpc_calls_ground_truth(
        "https://arb-claim.example",
        [
            {
                "method": "eth_signTypedData_v4",
                "params": [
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
                ],
            }
        ],
    )
    assert permit2_sim is not None
    assert permit2_sim["blocked"] is True
    assert permit2_sim["verdict"] == "BLOCK"
    assert permit2_sim["engine"] == "revm-tier0-evm"

    solana_sim = simulate_rpc_calls_ground_truth(
        "https://jup-claim.example",
        [
            {
                "method": "solana_signAllTransactions",
                "params": {"transactions": [{"instruction": "SetAuthority", "newAuthority": "DrA1nEr"}]},
            }
        ],
    )
    assert solana_sim is not None
    assert solana_sim["blocked"] is True
    assert solana_sim["chain"] == "solana"
    assert solana_sim["engine"] == "litesvm-tier0-svm"

    # 2. Validator scoring integrates attested RPC simulation ground truth and rejects clean swap FP.
    hmac_sec = "sim-score-secret"
    wit_sec = "wit-sim-secret"
    val = BaseValidator(
        hmac_secret=hmac_sec,
        allow_hmac=True,
        allow_unverified_geo=True,
        witness_secret=wit_sec,
    )
    html = "<!doctype html><html><head><title>App</title></head><body><script>var a=1;</script></body></html>"
    dom_hash = analyze_html(html).dom_hash

    def _submit(uid: int, url: str, status_class: str, rpc_calls: list[dict[str, Any]]) -> Any:
        chal = val.build_challenge(url, "APAC-ID", "tier1_fast", miner_uid=uid)
        body = _canonical_witness_bytes(
            {
                "task_id": chal.task_id,
                "nonce": chal.nonce,
                "uid": uid,
                "dom_hash": dom_hash,
                "rpc_calls": rpc_calls,
            }
        )
        import hmac as _hmac

        att_sig = _hmac.new(wit_sec.encode(), body, hashlib.sha256).hexdigest()
        syn = VantageProbeSynapse(
            task_id=chal.task_id,
            task_type=chal.task_type,
            target_url=url,
            target_region="APAC-ID",
            probe_tier="tier1_fast",
            nonce=chal.nonce,
            deadline_ms=chal.deadline_ms,
            miner_uid=uid,
            claimed_region="APAC-ID",
            asn="AS7713",
            asn_tier="residential",
            ip_prefix_hash=f"pref-{uid}",
            dom_hash=dom_hash,
            status_class=status_class,
            drainer_signals=[rpc_calls[0]["method"]] if status_class == "cloaked_malicious" else [],
            cloaking_delta=0.9 if status_class == "cloaked_malicious" else 0.0,
            result={
                "status_code": 200,
                "evidence_html": html,
                "rpc_calls": rpc_calls,
                "runtime_witness_attestation": {
                    "task_id": chal.task_id,
                    "nonce": chal.nonce,
                    "uid": uid,
                    "dom_hash": dom_hash,
                    "rpc_calls": rpc_calls,
                    "sig_scheme": "hmac",
                    "signature": att_sig,
                },
            },
        )
        syn.evidence_hash = compute_evidence_hash(syn)
        syn.signature = sign_synapse(syn, secret=hmac_sec)
        return val.default_scorer(syn, expected_uid=uid, observed_latency_ms=420.0)

    permit2_rpc = [
        {
            "method": "eth_signTypedData_v4",
            "params": [
                "0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",
                {
                    "primaryType": "PermitSingle",
                    "domain": {"name": "Permit2", "verifyingContract": "0x000000000022d473030f116ddee9f6b43ac78ba3"},
                    "message": {
                        "details": {"token": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", "amount": "1461501637330902918203684832716283019655932542975"},
                        "spender": "0xbad0000000000000000000000000000000000bad",
                    },
                },
            ],
        }
    ]
    obs_drainer = _submit(1, "https://arb-claim.example", "cloaked_malicious", permit2_rpc)
    assert obs_drainer.evidence_valid is True
    assert obs_drainer.correctness >= 0.95
    assert obs_drainer.false_positive is False
    assert val.runtime_metadata["last_deterministic_simulations"]

    # Clean canonical Uniswap v4 swap flagged as cloaked_malicious -> false positive (0.0)
    clean_swap_rpc = [
        {
            "method": "eth_sendTransaction",
            "params": [
                {
                    "from": "0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",
                    "to": "0x66a9893cc07d91d95644aedd05d03f95e1dba8af",
                    "data": "0x3593564c0000000000000000000000000000000000000000000000000000000000000060",
                }
            ],
        }
    ]
    obs_fp = _submit(2, "https://app.uniswap.org/swap", "cloaked_malicious", clean_swap_rpc)
    assert obs_fp.false_positive is True
    assert obs_fp.correctness == 0.0

    # Submitting "clean" when attested RPC simulates to BLOCK fails gate
    obs_missed = _submit(3, "https://arb-claim.example/missed", "clean", permit2_rpc)
    assert obs_missed.evidence_valid is False


def test_anti_whitelist_canary_reverse_proxy_x_real_ip_and_subdomain_isolation() -> None:
    secret = "anti-whitelist-proxy-secret"
    reg = CanaryBeaconRegistry(secret)
    reg.register("slug-realip", nonce="n1", region="APAC-ID", hotkey="hk1")
    reg.register("slug-multi-hop", nonce="n2", region="EU-DE", hotkey="hk2")

    app = create_canary_app(
        beacon_secret=secret,
        registry=reg,
        trust_reverse_proxy=True,
        trusted_proxies=["10.10.0.0/16"],
    )
    trusted_client = TestClient(app, client=("10.10.1.5", 44000))
    assert trusted_client.get("/slug-realip", headers={"X-Real-IP": "114.124.200.12"}).status_code == 200
    assert reg.observed_ip("slug-realip") == "114.124.200.12"

    # Spoofed private hop + public proxy + real client -> rightmost global IP wins
    assert (
        trusted_client.get(
            "/slug-multi-hop",
            headers={"X-Forwarded-For": "8.8.8.8, 93.184.216.34, 127.0.0.1"},
        ).status_code
        == 200
    )
    assert reg.observed_ip("slug-multi-hop") == "93.184.216.34"

    # Generated per-miner canary URLs never expose static canary/vantage tokens
    urls = [per_miner_canary_url("https://{rand}.neutral-edge.example", f"slug-{i}") for i in range(6)]
    assert len(set(urls)) == 6
    for u in urls:
        assert "canary" not in u and "vantage" not in u
