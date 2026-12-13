"""Adversarial regression suite for P1-A, P1-B, P1-C, and P1-D consensus & deployment integrity."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient
import httpx
import pytest

from api.server import create_app
from subnet.auth import CallerPolicy
from subnet.detector.drainer_parser import analyze_html
from subnet.ed25519_pure import (
    Ed25519Keypair,
    _pure_public_key_from_seed,
    _pure_sign,
    _pure_verify,
    parse_ed25519_hotkey,
    verify_ed25519_pk_hex,
)
from subnet.miner import BaseMiner, create_miner_app
from subnet.protocol import VantageProbeSynapse, compute_evidence_hash, sign_synapse, verify_synapse_signature
from subnet.validator import compute_ip_prefix_hash

ROOT = Path(__file__).resolve().parents[3]


def _install_miner_router(monkeypatch: pytest.MonkeyPatch, routes: dict[str, TestClient]) -> None:
    import api.server as server_mod
    from subnet.validator import query_http_miners as real_query

    def _routed_query(synapse, endpoints, **kwargs):
        class _MultiTransport(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                netloc = (
                    request.url.netloc.decode("ascii")
                    if isinstance(request.url.netloc, bytes)
                    else str(request.url.netloc)
                )
                base = f"{request.url.scheme}://{netloc}"
                tc = routes.get(base)
                if tc is None:
                    raise httpx.ConnectError("unknown test miner endpoint", request=request)
                resp = tc.request(
                    request.method,
                    request.url.path,
                    headers=dict(request.headers),
                    content=request.read(),
                )
                return httpx.Response(resp.status_code, headers=dict(resp.headers), content=resp.content)

        with httpx.Client(transport=_MultiTransport(), timeout=10.0) as http_client:
            return real_query(synapse, endpoints, client=http_client, **kwargs)

    monkeypatch.setattr(server_mod, "query_http_miners", _routed_query)


def _cloaked_worker(html: str, status_code: int = 200):
    def _worker(_synapse):
        analysis = analyze_html(html)
        return {
            "dom_hash": analysis.dom_hash,
            "status_class": "cloaked_malicious" if analysis.is_malicious else "clean",
            "drainer_signals": analysis.signals,
            "cloaking_delta": 0.9 if analysis.is_malicious else 0.0,
            "status_code": status_code,
            "evidence_html": html,
            "probe_timestamp_utc": "2026-12-07T00:00:00Z",
            "resolved_target_ip": "93.184.216.34",
            "dns_answers": ["93.184.216.34"],
        }

    return _worker


def _mock_us_dc_clean(monkeypatch: pytest.MonkeyPatch) -> None:
    clean_html = "<html><head><title>Portal</title></head><body><p>Clean baseline.</p></body></html>"

    async def _us_dc_fetch(url: str, headers=None, allow_loopback_ports=(), **kwargs):
        return SimpleNamespace(
            text=clean_html,
            status_code=200,
            latency_ms=15.0,
            probe_timestamp_utc="2026-12-07T00:00:00Z",
            resolved_target_ip="93.184.216.34",
            dns_answers=("93.184.216.34",),
            tls_cert_sha256="certdeadbeef",
        )

    monkeypatch.setattr("subnet.prober.http_prober.safe_fetch", _us_dc_fetch)


def test_rfc8032_pure_ed25519_vectors_and_strict_malleability_rejection() -> None:
    # RFC 8032 Section 7.1 TEST 1 (empty message), TEST 2 (1-byte 0x72), TEST 3 (2-byte 0xaf82)
    vectors = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ]
    for seed_hex, expected_pk_hex, msg_hex, expected_sig_hex in vectors:
        seed = bytes.fromhex(seed_hex)
        msg = bytes.fromhex(msg_hex)
        expected_pk = bytes.fromhex(expected_pk_hex)
        expected_sig = bytes.fromhex(expected_sig_hex)

        assert _pure_public_key_from_seed(seed) == expected_pk
        sig = _pure_sign(seed, msg)
        assert sig == expected_sig
        assert _pure_verify(expected_pk, msg, sig) is True
        assert _pure_verify(expected_pk, msg + b"\x00", sig) is False

        kp = Ed25519Keypair.from_seed(seed)
        assert kp.public_key_hex == expected_pk_hex
        assert kp.hotkey == f"ed25519:{expected_pk_hex}"
        assert kp.ss58_address == kp.hotkey
        assert kp.sign(msg) == expected_sig
        assert kp.verify(msg, expected_sig) is True
        assert verify_ed25519_pk_hex(expected_pk_hex, msg, expected_sig_hex) is True
        assert parse_ed25519_hotkey(f"ED25519:{expected_pk_hex.upper()}") == expected_pk

        # Non-canonical S >= L must fail strict verification
        bad_s = bytearray(expected_sig)
        bad_s[32:] = (
            int.from_bytes(bad_s[32:], "little") + (1 << 252) + 27742317777372353535851937790883648493
        ).to_bytes(32, "little", signed=False) if int.from_bytes(bad_s[32:], "little") < (1 << 255) - (
            (1 << 252) + 27742317777372353535851937790883648493
        ) else b"\xff" * 32
        assert _pure_verify(expected_pk, msg, bytes(bad_s)) is False

        # Small-order public key (identity point compressed) must fail strict verification
        small_order_pk = b"\x01" + b"\x00" * 31
        assert _pure_verify(small_order_pk, msg, expected_sig) is False


def test_p1a_unsigned_miner_rejected_when_hmac_secret_unset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _mock_us_dc_clean(monkeypatch)
    cloaked_html = (
        "<html><head><title>Airdrop</title></head><body>"
        "<script>const p='Permit2'; window.ethereum.request({method:'eth_sendTransaction'});</script>"
        "</body></html>"
    )
    unsigned_miner = BaseMiner(uid=1, region="APAC-ID", asn_tier="residential", ip_prefix_hash="pref_1")
    mc = TestClient(
        create_miner_app(unsigned_miner, worker_fn=_cloaked_worker(cloaked_html), caller_policy=CallerPolicy(allow_open=True))
    )
    _install_miner_router(monkeypatch, {"http://198.51.100.10:8091": mc})

    monkeypatch.delenv("VANTAGE_HMAC_SECRET", raising=False)
    monkeypatch.setenv("VANTAGE_MINER_ENDPOINTS", "1@http://198.51.100.10:8091")

    client = TestClient(create_app(db_path=tmp_path / "p1a.db"))
    res = client.post(
        "/v1/scan",
        json={"url": "https://p1a-unsigned.example/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["execution_mode"] == "single_host_canary"
    assert body["consensus_slash24_count"] == 0


def test_p1b_unbound_uid_spoofed_hotkey_and_hmac_impersonation_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _mock_us_dc_clean(monkeypatch)
    clean_html = "<html><head><title>Clean</title></head><body><p>OK</p></body></html>"

    # 1. Unbound bare URL in VANTAGE_MINER_ENDPOINTS must be excluded
    kp1 = Ed25519Keypair.generate()
    miner1 = BaseMiner(uid=1, region="APAC-ID", keypair=kp1)
    mc1 = TestClient(create_miner_app(miner1, worker_fn=_cloaked_worker(clean_html), caller_policy=CallerPolicy(allow_open=True)))
    _install_miner_router(monkeypatch, {"http://198.51.100.10:8091": mc1})

    monkeypatch.delenv("VANTAGE_HMAC_SECRET", raising=False)
    monkeypatch.setenv("VANTAGE_MINER_ENDPOINTS", "http://198.51.100.10:8091")
    client = TestClient(create_app(db_path=tmp_path / "p1b_unbound.db"))
    r_unbound = client.post(
        "/v1/scan",
        json={"url": "https://p1b-unbound.example/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert r_unbound.status_code == 200
    assert r_unbound.json()["execution_mode"] == "single_host_canary"

    # 2. Bound 1@url where endpoint returns miner_uid=2 must be rejected
    miner2 = BaseMiner(uid=2, region="APAC-ID", keypair=kp1)
    mc2 = TestClient(create_miner_app(miner2, worker_fn=_cloaked_worker(clean_html), caller_policy=CallerPolicy(allow_open=True)))
    _install_miner_router(monkeypatch, {"http://198.51.100.10:8091": mc2})
    monkeypatch.setenv("VANTAGE_MINER_ENDPOINTS", "1@http://198.51.100.10:8091")
    r_uid_mismatch = client.post(
        "/v1/scan",
        json={"url": "https://p1b-uid-mismatch.example/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert r_uid_mismatch.status_code == 200
    assert r_uid_mismatch.json()["execution_mode"] == "single_host_canary"

    # 3. Bound 1|ed25519:<pk1>@url signed by <sk2> OR signed with shared HMAC must be rejected
    kp2 = Ed25519Keypair.generate()
    miner_wrong_key = BaseMiner(uid=1, region="APAC-ID", keypair=kp2)
    mc_wrong_key = TestClient(
        create_miner_app(miner_wrong_key, worker_fn=_cloaked_worker(clean_html), caller_policy=CallerPolicy(allow_open=True))
    )
    _install_miner_router(monkeypatch, {"http://198.51.100.10:8091": mc_wrong_key})
    monkeypatch.setenv("VANTAGE_MINER_ENDPOINTS", f"1|{kp1.hotkey}@http://198.51.100.10:8091")
    r_wrong_key = client.post(
        "/v1/scan",
        json={"url": "https://p1b-wrong-key.example/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert r_wrong_key.status_code == 200
    assert r_wrong_key.json()["execution_mode"] == "single_host_canary"

    # Even with VANTAGE_HMAC_SECRET set, a miner presenting shared HMAC cannot impersonate a key-bound hotkey
    shared_sec = "shared-secret-must-not-bypass"
    miner_hmac_impersonator = BaseMiner(uid=1, region="APAC-ID", hmac_secret=shared_sec, hotkey=kp1.hotkey)
    mc_hmac_imp = TestClient(
        create_miner_app(miner_hmac_impersonator, worker_fn=_cloaked_worker(clean_html), caller_policy=CallerPolicy(allow_open=True))
    )
    _install_miner_router(monkeypatch, {"http://198.51.100.10:8091": mc_hmac_imp})
    monkeypatch.setenv("VANTAGE_HMAC_SECRET", shared_sec)
    r_hmac_imp = client.post(
        "/v1/scan",
        json={"url": "https://p1b-hmac-imp.example/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert r_hmac_imp.status_code == 200
    assert r_hmac_imp.json()["execution_mode"] == "single_host_canary"

    # Direct protocol-level check: shared HMAC never passes when expected_hotkey is bound
    syn = VantageProbeSynapse(task_id="t1", task_type="live_probe", target_url="https://example.com", nonce="n1", miner_uid=1)
    syn.evidence_hash = compute_evidence_hash(syn)
    syn.signer_hotkey = kp1.hotkey
    sign_synapse(syn, secret=shared_sec)
    assert verify_synapse_signature(syn, secret=shared_sec, expected_hotkey=kp1.hotkey, allow_hmac=True) is False

    # 4. Duplicate UID across two endpoints must be rejected cleanly
    mc_ok1 = TestClient(create_miner_app(miner1, worker_fn=_cloaked_worker(clean_html), caller_policy=CallerPolicy(allow_open=True)))
    mc_ok2 = TestClient(
        create_miner_app(
            BaseMiner(uid=1, region="LATAM-BR", keypair=kp2),
            worker_fn=_cloaked_worker(clean_html),
            caller_policy=CallerPolicy(allow_open=True),
        )
    )
    _install_miner_router(
        monkeypatch,
        {"http://198.51.100.10:8091": mc_ok1, "http://203.0.113.20:8092": mc_ok2},
    )
    monkeypatch.delenv("VANTAGE_HMAC_SECRET", raising=False)
    monkeypatch.setenv(
        "VANTAGE_MINER_ENDPOINTS",
        f"1|{kp1.hotkey}@http://198.51.100.10:8091,1|{kp2.hotkey}@http://203.0.113.20:8092",
    )
    r_dup = client.post(
        "/v1/scan",
        json={"url": "https://p1b-dup-uid.example/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert r_dup.status_code == 200
    assert r_dup.json()["execution_mode"] == "validator_consensus"
    assert r_dup.json()["miner_observations_count"] == 1

    # 5. Valid per-miner Ed25519Keypair bound endpoints accepted as validator_consensus WITHOUT VANTAGE_HMAC_SECRET
    miner2_valid = BaseMiner(uid=2, region="LATAM-BR", keypair=kp2)
    mc_valid2 = TestClient(
        create_miner_app(miner2_valid, worker_fn=_cloaked_worker(clean_html), caller_policy=CallerPolicy(allow_open=True))
    )
    _install_miner_router(
        monkeypatch,
        {"http://198.51.100.10:8091": mc_ok1, "http://203.0.113.20:8092": mc_valid2},
    )
    monkeypatch.setenv(
        "VANTAGE_MINER_ENDPOINTS",
        f"1|{kp1.hotkey}@http://198.51.100.10:8091,2|{kp2.hotkey}@http://203.0.113.20:8092",
    )
    r_valid = client.post(
        "/v1/scan",
        json={"url": "https://p1b-valid-ed25519.example/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert r_valid.status_code == 200
    body_valid = r_valid.json()
    assert body_valid["execution_mode"] == "validator_consensus"
    assert body_valid["miner_observations_count"] == 2


def test_p1c_verified_network_independence_blocks_self_claim_and_url_inflation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _mock_us_dc_clean(monkeypatch)
    cloaked_html = (
        "<html><head><title>Airdrop</title></head><body>"
        "<script>const p='Permit2'; window.ethereum.request({method:'eth_sendTransaction'});</script>"
        "</body></html>"
    )
    kp1 = Ed25519Keypair.generate()
    kp2 = Ed25519Keypair.generate()
    m1 = BaseMiner(uid=1, region="APAC-ID", ip_prefix_hash="self_claimed_fake_1", keypair=kp1)
    m2 = BaseMiner(uid=2, region="LATAM-BR", ip_prefix_hash="self_claimed_fake_2", keypair=kp2)
    mc1 = TestClient(create_miner_app(m1, worker_fn=_cloaked_worker(cloaked_html), caller_policy=CallerPolicy(allow_open=True)))
    mc2 = TestClient(create_miner_app(m2, worker_fn=_cloaked_worker(cloaked_html), caller_policy=CallerPolicy(allow_open=True)))
    _install_miner_router(
        monkeypatch,
        {"http://198.51.100.10:8091": mc1, "http://203.0.113.20:8092": mc2},
    )
    monkeypatch.delenv("VANTAGE_HMAC_SECRET", raising=False)
    monkeypatch.setenv(
        "VANTAGE_MINER_ENDPOINTS",
        f"1|{kp1.hotkey}@http://198.51.100.10:8091,2|{kp2.hotkey}@http://203.0.113.20:8092",
    )

    # Case 1: Authenticated non-loopback miners self-claiming distinct ip_prefix_hash WITHOUT validator-verified public IPs
    state_unverified = tmp_path / "state_unverified.json"
    monkeypatch.setenv("VANTAGE_VALIDATOR_STATE_PATH", str(state_unverified))
    client = TestClient(create_app(db_path=tmp_path / "p1c_1.db"))
    res1 = client.post(
        "/v1/scan",
        json={"url": "https://p1c-selfclaim.example/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert res1.status_code == 200
    b1 = res1.json()
    assert b1["execution_mode"] == "validator_consensus"
    assert b1["consensus_slash24_count"] == 0
    assert b1["multi_region_independent"] is False

    # Case 2: Two authenticated miners with validator-verified public IPs in SAME /24 -> count == 1, independent == False
    same_pref = compute_ip_prefix_hash("1.1.1.10")
    state_same = tmp_path / "state_same24.json"
    state_same.write_text(
        json.dumps(
            {
                "weights": {"1": 0.5, "2": 0.5},
                "ema_scores": {"1": 0.8, "2": 0.8},
                "verified_regions": {"1": "APAC-ID", "2": "LATAM-BR"},
                "region_claim_status": {"1": "egress_verified", "2": "egress_verified"},
                "observed_prefixes": {"1": same_pref, "2": same_pref},
                "miners_snapshot": {
                    "1": {"uid": 1, "network_witness": {"external_witness_egress_ip": "1.1.1.10"}},
                    "2": {"uid": 2, "network_witness": {"external_witness_egress_ip": "1.1.1.20"}},
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("VANTAGE_VALIDATOR_STATE_PATH", str(state_same))
    res2 = client.post(
        "/v1/scan",
        json={"url": "https://p1c-same24.example/", "target_region": "APAC-ID", "live_probe": True, "force_refresh": True},
    )
    assert res2.status_code == 200
    b2 = res2.json()
    assert b2["consensus_slash24_count"] == 1
    assert b2["multi_region_independent"] is False

    # Case 3: Two authenticated miners with validator-verified public IPs in DISTINCT public /24s -> count == 2, independent == True
    state_distinct = tmp_path / "state_distinct24.json"
    state_distinct.write_text(
        json.dumps(
            {
                "weights": {"1": 0.5, "2": 0.5},
                "ema_scores": {"1": 0.8, "2": 0.8},
                "verified_regions": {"1": "APAC-ID", "2": "LATAM-BR"},
                "region_claim_status": {"1": "egress_verified", "2": "egress_verified"},
                "observed_prefixes": {
                    "1": compute_ip_prefix_hash("1.1.1.10"),
                    "2": compute_ip_prefix_hash("8.8.8.20"),
                },
                "miners_snapshot": {
                    "1": {"uid": 1, "network_witness": {"external_witness_egress_ip": "1.1.1.10"}},
                    "2": {"uid": 2, "network_witness": {"external_witness_egress_ip": "8.8.8.20"}},
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("VANTAGE_VALIDATOR_STATE_PATH", str(state_distinct))
    res3 = client.post(
        "/v1/scan",
        json={"url": "https://p1c-distinct24.example/", "target_region": "APAC-ID", "live_probe": True, "force_refresh": True},
    )
    assert res3.status_code == 200
    b3 = res3.json()
    assert b3["consensus_slash24_count"] == 2
    assert b3["multi_region_independent"] is True
    assert b3["geo_verified"] is True


def test_p1d_production_compose_and_startup_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compose = (ROOT / "scripts/deploy/vps/docker-compose.gateway.yml").read_text(encoding="utf-8")
    assert "VANTAGE_PRODUCTION_MODE=${VANTAGE_PRODUCTION_MODE:-1}" in compose
    assert "VANTAGE_REQUIRE_API_KEY=${VANTAGE_REQUIRE_API_KEY:-1}" in compose
    assert "VANTAGE_DISABLE_SYNTHETIC_FALLBACK=${VANTAGE_DISABLE_SYNTHETIC_FALLBACK:-1}" in compose
    assert "VANTAGE_API_KEYS=${VANTAGE_API_KEYS:?set VANTAGE_API_KEYS}" in compose
    assert "VANTAGE_CORS_ORIGINS=${VANTAGE_CORS_ORIGINS:?set VANTAGE_CORS_ORIGINS}" in compose
    assert "VANTAGE_CORS_ORIGINS:-*" not in compose
    assert "VANTAGE_REQUIRE_API_KEY:-0" not in compose

    kp = Ed25519Keypair.generate()

    def _set_valid_prod() -> None:
        monkeypatch.setenv("VANTAGE_PRODUCTION_MODE", "1")
        monkeypatch.setenv("VANTAGE_REQUIRE_API_KEY", "1")
        monkeypatch.setenv("VANTAGE_API_KEYS", "test-fixture-key")
        monkeypatch.setenv("VANTAGE_CORS_ORIGINS", "https://vantage-subnet.vercel.app")
        monkeypatch.setenv("VANTAGE_DISABLE_SYNTHETIC_FALLBACK", "1")
        monkeypatch.setenv("VANTAGE_ALLOW_LOCAL_CANARY", "0")
        monkeypatch.setenv("VANTAGE_MINER_ENDPOINTS", f"1|{kp.hotkey}@https://miner1.vantage.example")

    _set_valid_prod()
    app = create_app(db_path=tmp_path / "prod_ok.db")
    assert app is not None

    # Violating each production invariant must fail closed at startup
    for var, bad_val in (
        ("VANTAGE_REQUIRE_API_KEY", "0"),
        ("VANTAGE_API_KEYS", ""),
        ("VANTAGE_CORS_ORIGINS", ""),
        ("VANTAGE_CORS_ORIGINS", "*"),
        ("VANTAGE_DISABLE_SYNTHETIC_FALLBACK", "0"),
        ("VANTAGE_ALLOW_LOCAL_CANARY", "1"),
        ("VANTAGE_MINER_ENDPOINTS", "https://unbound.vantage.example"),
        ("VANTAGE_MINER_ENDPOINTS", "1@https://no-hotkey.vantage.example"),
    ):
        _set_valid_prod()
        monkeypatch.setenv(var, bad_val)
        with pytest.raises(RuntimeError):
            create_app(db_path=tmp_path / f"prod_bad_{var}.db")


def test_split_scan_cache_ttl_clean_vs_cloaked_and_freshness_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sqlite3
    import time
    from datetime import datetime, timedelta, timezone

    clean_html = "<html><head><title>Safe</title></head><body><p>OK</p></body></html>"
    cloaked_html = (
        "<html><head><title>Airdrop</title></head><body>"
        "<script>const p='Permit2'; window.ethereum.request({method:'eth_sendTransaction'});</script>"
        "</body></html>"
    )

    async def _split_fetch(url: str, headers=None, allow_loopback_ports=(), **kwargs):
        hdrs = headers or {}
        is_us = hdrs.get("X-Vantage-Region") == "US-DC" or str(hdrs.get("Accept-Language", "")).startswith("en-US")
        if "cloaked" in url and not is_us:
            return SimpleNamespace(text=cloaked_html, status_code=200)
        return SimpleNamespace(text=clean_html, status_code=200)

    monkeypatch.setattr("subnet.prober.http_prober.safe_fetch", _split_fetch)
    monkeypatch.delenv("VANTAGE_SCAN_CACHE_TTL_S", raising=False)
    monkeypatch.delenv("VANTAGE_CLEAN_SCAN_CACHE_TTL_S", raising=False)

    db_path = tmp_path / "split_ttl.db"
    client = TestClient(create_app(db_path=db_path))

    # 1. Fresh clean scan -> cached=False, cache_age_s=0, cache_ttl_s=60
    r_clean = client.post(
        "/v1/scan",
        json={"url": "https://clean.example.org/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert r_clean.status_code == 200
    b_clean = r_clean.json()
    assert b_clean["is_cloaked"] is False
    assert b_clean["cached"] is False
    assert b_clean["cache_age_s"] == 0
    assert b_clean["cache_ttl_s"] == 60

    # Immediate repeat -> cached=True, cache_age_s>=0, cache_ttl_s=60
    r_clean_hit = client.post(
        "/v1/scan",
        json={"url": "https://clean.example.org/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert r_clean_hit.status_code == 200
    b_clean_hit = r_clean_hit.json()
    assert b_clean_hit["cached"] is True
    assert b_clean_hit["cache_age_s"] >= 0
    assert b_clean_hit["cache_ttl_s"] == 60

    # 2. Fresh cloaked scan -> cached=False, cache_age_s=0, cache_ttl_s=600
    r_cloak = client.post(
        "/v1/scan",
        json={"url": "https://cloaked.example.org/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert r_cloak.status_code == 200
    b_cloak = r_cloak.json()
    assert b_cloak["is_cloaked"] is True
    assert b_cloak["cached"] is False
    assert b_cloak["cache_age_s"] == 0
    assert b_cloak["cache_ttl_s"] == 600

    # 3. Backdate last_seen_at by 90s: clean expires (60s), cloaked still hits cache (600s)
    aged_iso = (datetime.now(timezone.utc) - timedelta(seconds=90)).isoformat()
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("UPDATE scans SET last_seen_at = ?", (aged_iso,))
        conn.commit()
    finally:
        conn.close()

    r_clean_exp = client.post(
        "/v1/scan",
        json={"url": "https://clean.example.org/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert r_clean_exp.status_code == 200
    b_clean_exp = r_clean_exp.json()
    assert b_clean_exp["cached"] is False
    assert b_clean_exp["cache_age_s"] == 0
    assert b_clean_exp["cache_ttl_s"] == 60

    r_cloak_hit = client.post(
        "/v1/scan",
        json={"url": "https://cloaked.example.org/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert r_cloak_hit.status_code == 200
    b_cloak_hit = r_cloak_hit.json()
    assert b_cloak_hit["cached"] is True
    assert b_cloak_hit["cache_age_s"] >= 90
    assert b_cloak_hit["cache_ttl_s"] == 600

    # 4. VANTAGE_CLEAN_SCAN_CACHE_TTL_S=1 expires clean verdict after >1s
    monkeypatch.setenv("VANTAGE_CLEAN_SCAN_CACHE_TTL_S", "1")
    r_short1 = client.post(
        "/v1/scan",
        json={"url": "https://short-ttl.example.org/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert r_short1.status_code == 200
    assert r_short1.json()["cached"] is False
    assert r_short1.json()["cache_ttl_s"] == 1

    time.sleep(1.1)
    r_short2 = client.post(
        "/v1/scan",
        json={"url": "https://short-ttl.example.org/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert r_short2.status_code == 200
    assert r_short2.json()["cached"] is False
    assert r_short2.json()["cache_ttl_s"] == 1


def test_python_caller_guard_ed25519_parity_and_probe_header_hygiene(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from subnet.auth import CallerGuard, CallerPolicy, sign_request
    from subnet.ed25519_pure import Ed25519Keypair
    from subnet.miner import BaseMiner
    from subnet.prober import http_prober
    from subnet.protocol import VantageProbeSynapse

    # 1. Ed25519 caller auth parity with Rust validator/client.rs format
    kp = Ed25519Keypair.from_seed(b"\x33" * 32)
    other_kp = Ed25519Keypair.from_seed(b"\x44" * 32)
    guard = CallerGuard(CallerPolicy(allowed_hotkeys=frozenset({kp.hotkey})))
    payload = {"baseline_html": "<html></html>", "baseline_status": 200}
    headers = sign_request(
        keypair=kp,
        task_id="task-ed-1",
        task_type="live_probe",
        target_url="https://example.com/",
        target_region="APAC-ID",
        probe_tier="tier1_fast",
        nonce="nonce-ed-1",
        deadline_ms=12000,
        payload=payload,
    )
    from subnet.auth import payload_digest as _payload_digest

    env = {
        "task_id": "task-ed-1",
        "task_type": "live_probe",
        "target_url": "https://example.com/",
        "target_region": "APAC-ID",
        "probe_tier": "tier1_fast",
        "nonce": "nonce-ed-1",
        "deadline_ms": 12000,
        "payload_digest": _payload_digest(payload),
    }
    ok, reason = guard.authenticate(headers=headers, envelope=env, consume_nonce=True)
    assert ok is True, reason

    # Replay fails
    ok_replay, _ = guard.authenticate(headers=headers, envelope=env, consume_nonce=True)
    assert ok_replay is False

    # Wrong signature fails
    bad_headers = dict(headers)
    bad_headers["X-Vantage-Signature"] = "00" * 64
    env_2 = dict(env, nonce="nonce-ed-2")
    bad_headers["X-Vantage-Nonce"] = "nonce-ed-2"
    ok_bad, _ = guard.authenticate(headers=bad_headers, envelope=env_2, consume_nonce=True)
    assert ok_bad is False

    # Wrong hotkey fails
    other_headers = sign_request(
        keypair=other_kp,
        task_id="task-ed-1",
        task_type="live_probe",
        target_url="https://example.com/",
        target_region="APAC-ID",
        probe_tier="tier1_fast",
        nonce="nonce-ed-3",
        deadline_ms=12000,
        payload=payload,
    )
    ok_other, _ = guard.authenticate(headers=other_headers, envelope=dict(env, nonce="nonce-ed-3"), consume_nonce=True)
    assert ok_other is False

    # 2. Public probe sends zero X-Vantage-* headers and realistic Chrome UA; canary still receives X-Vantage-*
    assert "VantageProber" not in http_prober.DEFAULT_USER_AGENT
    assert "Chrome/131.0.0.0" in http_prober.DEFAULT_USER_AGENT

    seen_headers: list[tuple[str, dict[str, str]]] = []

    def _fake_fetch(url: str, *, timeout_s: float, headers=None, witness_out=None, allow_loopback_ports=()):
        seen_headers.append((url, dict(headers or {})))
        return 200, "<html><title>OK</title><body><p>OK</p></body></html>", "h", [], None

    monkeypatch.setattr("subnet.miner.fetch_url_compat", _fake_fetch)
    miner = BaseMiner(uid=1, region="APAC-ID", hmac_secret="sec", allow_loopback_ports=(8090,))
    miner.handle(
        VantageProbeSynapse(
            task_id="t-pub",
            task_type="live_probe",
            target_url="https://public-site.example/",
            nonce="pub-nonce",
        )
    )
    miner.handle(
        VantageProbeSynapse(
            task_id="t-can",
            task_type="canary",
            target_url="http://127.0.0.1:8090/",
            nonce="can-nonce",
        )
    )
    pub_hdrs = seen_headers[0][1]
    can_hdrs = seen_headers[1][1]
    assert not any(k.lower().startswith("x-vantage-") for k in pub_hdrs)
    assert pub_hdrs.get("Accept-Language") == "id-ID,id;q=0.9"
    # Production default: a canary target gets exactly the same headers as an organic one, so a
    # miner cannot tell them apart (no canary host matching, no canary-only headers).
    assert not any(k.lower().startswith("x-vantage-") for k in can_hdrs)
    assert can_hdrs == pub_hdrs

    # Only the explicit local test hook re-enables the legacy canary headers.
    monkeypatch.setenv("VANTAGE_CANARY_TEST_HOOK", "1")
    miner.handle(
        VantageProbeSynapse(
            task_id="t-can-hook",
            task_type="live_probe",
            target_url="http://127.0.0.1:8090/",
            nonce="can-nonce",
        )
    )
    hook_hdrs = seen_headers[2][1]
    assert hook_hdrs.get("X-Vantage-Region") == "APAC-ID"
    assert hook_hdrs.get("X-Vantage-Nonce") == "can-nonce"
    monkeypatch.delenv("VANTAGE_CANARY_TEST_HOOK", raising=False)

    # 3. Single-host fallback reports single_host_gateway rather than fake residential
    async def _clean_fetch(url: str, headers=None, allow_loopback_ports=(), **kwargs):
        return SimpleNamespace(text="<html><body><p>Safe</p></body></html>", status_code=200)

    monkeypatch.setattr("subnet.prober.http_prober.safe_fetch", _clean_fetch)
    client = TestClient(create_app(db_path=tmp_path / "single_host.db"))
    scan = client.post(
        "/v1/scan",
        json={"url": "https://clean-single-host.example/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert scan.status_code == 200
    assert scan.json()["diff"]["regional_vantage"]["asn_tier"] == "single_host_gateway"


def test_dynamic_page_structural_dom_consensus_with_nonces_and_ray_ids(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _mock_us_dc_clean(monkeypatch)
    dyn_html_1 = (
        '<!doctype html><html><head><meta name="csrf-token" content="tokA1111222233334444555566667777">'
        '<script nonce="csp-nonce-111" src="/app.js?v=1700001&cb=111" integrity="sha384-aaa"></script></head>'
        '<body data-ray-id="8a1b2c3d4e5f1111" data-request-id="550e8400-e29b-41d4-a716-446655440000">'
        "<!-- render 1 --><div data-nonce=\"dn-1\">Dynamic Safe Portal</div></body></html>"
    )
    dyn_html_2 = (
        '<!doctype html><html><head><meta name="csrf-token" content="tokB9999888877776666555544443333">'
        '<script nonce="csp-nonce-222" src="/app.js?v=1700009&cb=222" integrity="sha384-bbb"></script></head>'
        '<body data-ray-id="8a1b2c3d4e5f2222" data-request-id="6ba7b810-9dad-11d1-80b4-00c04fd430c8">'
        "<!-- render 2 --><div data-nonce=\"dn-2\">Dynamic Safe Portal</div></body></html>"
    )
    dyn_cloaked = (
        '<!doctype html><html><head><script nonce="csp-nonce-333"></script></head>'
        '<body><script>const p="Permit2"; window.ethereum.request({method:"eth_sendTransaction"});</script></body></html>'
    )

    a1 = analyze_html(dyn_html_1)
    a2 = analyze_html(dyn_html_2)
    ac = analyze_html(dyn_cloaked)
    assert a1.dom_hash != a2.dom_hash
    assert a1.structural_dom_hash == a2.structural_dom_hash
    assert a1.structural_dom_hash != ac.structural_dom_hash

    kp1 = Ed25519Keypair.generate()
    kp2 = Ed25519Keypair.generate()
    m1 = BaseMiner(uid=1, region="APAC-ID", keypair=kp1)
    m2 = BaseMiner(uid=2, region="APAC-ID", keypair=kp2)

    def _dyn_worker(html: str):
        ah = analyze_html(html)

        def _fn(_syn):
            return {
                "dom_hash": ah.dom_hash,
                "evidence_html": html,
                "status_code": 200,
                "status_class": "cloaked_malicious" if ah.is_malicious else "clean",
                "drainer_signals": list(ah.signals),
                "cloaking_delta": 0.0,
            }

        return _fn

    mc1 = TestClient(create_miner_app(m1, worker_fn=_dyn_worker(dyn_html_1), caller_policy=CallerPolicy(allow_open=True)))
    mc2 = TestClient(create_miner_app(m2, worker_fn=_dyn_worker(dyn_html_2), caller_policy=CallerPolicy(allow_open=True)))
    _install_miner_router(
        monkeypatch,
        {"http://198.51.100.10:8091": mc1, "http://203.0.113.20:8092": mc2},
    )
    monkeypatch.delenv("VANTAGE_HMAC_SECRET", raising=False)
    monkeypatch.setenv(
        "VANTAGE_MINER_ENDPOINTS",
        f"1|{kp1.hotkey}@http://198.51.100.10:8091,2|{kp2.hotkey}@http://203.0.113.20:8092",
    )

    state_path = tmp_path / "dyn_state.json"
    state_path.write_text(
        json.dumps(
            {
                "weights": {"1": 0.5, "2": 0.5},
                "ema_scores": {"1": 0.8, "2": 0.8},
                "verified_regions": {"1": "APAC-ID", "2": "APAC-ID"},
                "region_claim_status": {"1": "egress_verified", "2": "egress_verified"},
                "observed_prefixes": {
                    "1": compute_ip_prefix_hash("1.1.1.10"),
                    "2": compute_ip_prefix_hash("8.8.8.20"),
                },
                "miners_snapshot": {
                    "1": {"uid": 1, "network_witness": {"external_witness_egress_ip": "1.1.1.10"}},
                    "2": {"uid": 2, "network_witness": {"external_witness_egress_ip": "8.8.8.20"}},
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("VANTAGE_VALIDATOR_STATE_PATH", str(state_path))
    client = TestClient(create_app(db_path=tmp_path / "dyn_consensus.db"))
    res = client.post(
        "/v1/scan",
        json={"url": "https://dynamic-portal.example/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["execution_mode"] == "validator_consensus"
    assert body["is_cloaked"] is False
    assert body["consensus_slash24_count"] == 2
    assert body["multi_region_independent"] is True

    # Also verify BaseValidator.compute_consensus_scores gives 100% consensus on dynamic pages
    from subnet.protocol import VantageProbeSynapse
    from subnet.reward import compute_consensus_scores
    from subnet.validator import BaseValidator

    val = BaseValidator(allow_unverified_geo=True)
    val.mark_geo_verified(1, "APAC-ID")
    val.mark_geo_verified(2, "APAC-ID")
    val._observed_prefixes[1] = compute_ip_prefix_hash("1.1.1.10")
    val._observed_prefixes[2] = compute_ip_prefix_hash("8.8.8.20")
    chal = val.build_challenge("https://dynamic-portal.example/", target_region="APAC-ID")
    r1 = m1.handle(VantageProbeSynapse.from_dict(chal.to_dict()), _dyn_worker(dyn_html_1))
    r2 = m2.handle(VantageProbeSynapse.from_dict(chal.to_dict()), _dyn_worker(dyn_html_2))
    obs1 = val.default_scorer(r1, expected_uid=1, expected_hotkey=kp1.hotkey)
    obs2 = val.default_scorer(r2, expected_uid=2, expected_hotkey=kp2.hotkey)
    scores = compute_consensus_scores([obs1, obs2])
    assert scores[1] == 1.0
    assert scores[2] == 1.0


def test_wave3a_anti_poisoning_tie_breaker_and_outlier_defense(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from subnet.validator import BaseValidator

    _mock_us_dc_clean(monkeypatch)
    clean_html = "<html><head><title>Portal</title></head><body><p>Clean baseline.</p></body></html>"
    rogue_html = (
        "<html><head><title>Airdrop</title></head><body>"
        "<script>const p='Permit2'; window.ethereum.request({method:'eth_sendTransaction'});</script>"
        "</body></html>"
    )

    # 1. 1-vs-1 tie on /24 prefix count in POST /v1/scan does NOT poison as cloaked_malicious
    kp1 = Ed25519Keypair.generate()
    kp2 = Ed25519Keypair.generate()
    m_clean = BaseMiner(uid=1, region="APAC-ID", keypair=kp1)
    m_rogue = BaseMiner(uid=2, region="APAC-ID", keypair=kp2)
    mc1 = TestClient(create_miner_app(m_clean, worker_fn=_cloaked_worker(clean_html), caller_policy=CallerPolicy(allow_open=True)))
    mc2 = TestClient(create_miner_app(m_rogue, worker_fn=_cloaked_worker(rogue_html), caller_policy=CallerPolicy(allow_open=True)))
    _install_miner_router(
        monkeypatch,
        {"http://198.51.100.10:8091": mc1, "http://203.0.113.20:8092": mc2},
    )
    monkeypatch.delenv("VANTAGE_HMAC_SECRET", raising=False)
    monkeypatch.setenv(
        "VANTAGE_MINER_ENDPOINTS",
        f"1|{kp1.hotkey}@http://198.51.100.10:8091,2|{kp2.hotkey}@http://203.0.113.20:8092",
    )

    state_path = tmp_path / "tie_state.json"
    state_path.write_text(
        json.dumps(
            {
                "weights": {"1": 0.5, "2": 0.5},
                "ema_scores": {"1": 0.8, "2": 0.8},
                "verified_regions": {"1": "APAC-ID", "2": "APAC-ID"},
                "region_claim_status": {"1": "egress_verified", "2": "egress_verified"},
                "observed_prefixes": {
                    "1": compute_ip_prefix_hash("1.1.1.10"),
                    "2": compute_ip_prefix_hash("8.8.8.20"),
                },
                "miners_snapshot": {
                    "1": {"uid": 1, "network_witness": {"external_witness_egress_ip": "1.1.1.10"}},
                    "2": {"uid": 2, "network_witness": {"external_witness_egress_ip": "8.8.8.20"}},
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("VANTAGE_VALIDATOR_STATE_PATH", str(state_path))
    client = TestClient(create_app(db_path=tmp_path / "tie_break.db"))
    res = client.post(
        "/v1/scan",
        json={"url": "https://tie-break-portal.example/", "target_region": "APAC-ID", "live_probe": True},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["execution_mode"] == "validator_consensus"
    assert body["is_cloaked"] is False
    assert body["status_class"] == "clean"

    # 2. 1 rogue miner forging drainer HTML vs 3 honest clean miners in evaluate_step -> capped at 0.15
    val = BaseValidator(hmac_secret="outlier-py-sec")
    chal = val.build_challenge(
        "https://honest-site.example/",
        target_region="APAC-ID",
        payload={"baseline_html": clean_html, "baseline_status": 200},
    )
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
        miner = BaseMiner(uid=uid, region="APAC-ID", ip_prefix_hash=pref, hmac_secret="outlier-py-sec")
        html = rogue_html if is_rogue else clean_html
        resp = miner.handle(VantageProbeSynapse.from_dict(chal.to_dict()), _cloaked_worker(html))
        resps.append(resp)
        bindings.append((uid, None))

    weights = val.evaluate_step(resps, expected_bindings=bindings, active_uids=[1, 2, 3, 4])
    tel = val.get_miner_telemetry_snapshot()
    assert tel["4"]["correctness"] == pytest.approx(0.15)
    assert "consensus_outlier_unattested_malicious" in tel["4"].get("telemetry_flags", [])
    assert tel["1"]["correctness"] >= 0.80
    assert weights[1] > weights[4]


def test_wave4_external_script_evidence_end_to_end_validator_and_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import hashlib
    import threading
    from subnet.validator import BaseValidator

    us_clean_html = "<!doctype html><html><head><title>App</title></head><body><p>Welcome</p></body></html>"
    drainer_js = (
        'const p = "Permit2"; const sel = "0x30f28b7a"; '
        'window.ethereum.request({method: "eth_sendTransaction"});'
    )

    class _CdnHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = drainer_js.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    cdn_server = HTTPServer(("127.0.0.1", 0), _CdnHandler)
    cdn_port = cdn_server.server_address[1]
    cdn_thread = threading.Thread(target=cdn_server.serve_forever, daemon=True)
    cdn_thread.start()

    spa_html = (
        "<!doctype html><html><head><title>Token Distribution</title>"
        f'<script src="http://127.0.0.1:{cdn_port}/drainer.js" defer></script></head>'
        "<body><main><h1>Ecosystem Portal</h1><p>Connect wallet to continue.</p></main></body></html>"
    )

    class _SpaHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            reg = self.headers.get("X-Vantage-Region", "")
            html_out = us_clean_html if reg == "US-DC" else spa_html
            body = html_out.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    spa_server = HTTPServer(("127.0.0.1", 0), _SpaHandler)
    spa_port = spa_server.server_address[1]
    spa_thread = threading.Thread(target=spa_server.serve_forever, daemon=True)
    spa_thread.start()

    try:
        target_url = f"http://127.0.0.1:{spa_port}/"
        kp1 = Ed25519Keypair.generate()
        kp2 = Ed25519Keypair.generate()
        m1 = BaseMiner(uid=1, region="APAC-ID", keypair=kp1, allow_loopback_ports=(spa_port, cdn_port))
        m2 = BaseMiner(uid=2, region="APAC-ID", keypair=kp2, allow_loopback_ports=(spa_port, cdn_port))

        # 1. Direct Miner -> Validator verification
        val = BaseValidator(allow_unverified_geo=True)
        val.mark_geo_verified(1, "APAC-ID")
        chal = val.build_challenge(
            target_url,
            target_region="APAC-ID",
            probe_tier="tier1_fast",
            payload={"baseline_html": us_clean_html, "baseline_status": 200},
        )
        resp1 = m1.handle(VantageProbeSynapse.from_dict(chal.to_dict()))
        assert resp1.status_class == "cloaked_malicious"
        assert "external_script_evidence" in resp1.result
        assert "external_script_sha256" in resp1.result
        assert resp1.result.get("external_script_urls") == [f"http://127.0.0.1:{cdn_port}/drainer.js"]
        obs1 = val.default_scorer(resp1, expected_uid=1, expected_hotkey=kp1.hotkey)
        assert obs1.evidence_valid is True
        assert obs1.correctness == 0.80
        from subnet.reward import passes_hard_gate

        assert passes_hard_gate(obs1) is True

        # 1b. Missing external_script_sha256 fails closed
        chal_no_sha = val.build_challenge(
            target_url,
            target_region="APAC-ID",
            probe_tier="tier1_fast",
            payload={"baseline_html": us_clean_html, "baseline_status": 200},
        )
        no_sha_resp = m1.handle(
            VantageProbeSynapse.from_dict(chal_no_sha.to_dict()),
            worker_fn=lambda _s: {
                "dom_hash": analyze_html(spa_html).dom_hash,
                "status_class": "cloaked_malicious",
                "drainer_signals": ["Permit2"],
                "cloaking_delta": 0.9,
                "status_code": 200,
                "redirect_chain": [],
                "evidence_html": spa_html,
                "external_script_evidence": drainer_js,
                "external_script_urls": [f"http://127.0.0.1:{cdn_port}/drainer.js"],
                "rpc_calls": [],
            },
        )
        no_sha_obs = val.default_scorer(no_sha_resp, expected_uid=1, expected_hotkey=kp1.hotkey)
        assert no_sha_obs.evidence_valid is False
        assert no_sha_obs.correctness == 0.0

        # 1c. Mismatched external_script_urls fails closed
        chal_bad_url = val.build_challenge(
            target_url,
            target_region="APAC-ID",
            probe_tier="tier1_fast",
            payload={"baseline_html": us_clean_html, "baseline_status": 200},
        )
        bad_url_resp = m1.handle(
            VantageProbeSynapse.from_dict(chal_bad_url.to_dict()),
            worker_fn=lambda _s: {
                "dom_hash": analyze_html(spa_html).dom_hash,
                "status_class": "cloaked_malicious",
                "drainer_signals": ["Permit2"],
                "cloaking_delta": 0.9,
                "status_code": 200,
                "redirect_chain": [],
                "evidence_html": spa_html,
                "external_script_evidence": drainer_js,
                "external_script_sha256": hashlib.sha256(drainer_js.encode("utf-8")).hexdigest(),
                "external_script_urls": ["https://attacker.example/spoofed.js"],
                "rpc_calls": [],
            },
        )
        bad_url_obs = val.default_scorer(bad_url_resp, expected_uid=1, expected_hotkey=kp1.hotkey)
        assert bad_url_obs.evidence_valid is False
        assert bad_url_obs.correctness == 0.0

        # 2. Plain HTML without <script src> cannot spoof external_script_evidence
        plain_html = "<!doctype html><html><head><title>Plain</title></head><body><p>Hello</p></body></html>"
        chal_spoof = val.build_challenge(
            target_url,
            target_region="APAC-ID",
            probe_tier="tier1_fast",
            payload={"baseline_html": plain_html, "baseline_status": 200},
        )
        spoof_resp = m1.handle(
            VantageProbeSynapse.from_dict(chal_spoof.to_dict()),
            worker_fn=lambda _s: {
                "dom_hash": analyze_html(plain_html).dom_hash,
                "status_class": "cloaked_malicious",
                "drainer_signals": ["Permit2"],
                "cloaking_delta": 0.9,
                "status_code": 200,
                "redirect_chain": [],
                "evidence_html": plain_html,
                "external_script_evidence": drainer_js,
                "external_script_sha256": hashlib.sha256(drainer_js.encode("utf-8")).hexdigest(),
                "rpc_calls": [],
            },
        )
        spoof_obs = val.default_scorer(spoof_resp, expected_uid=1, expected_hotkey=kp1.hotkey)
        assert spoof_obs.evidence_valid is False
        assert spoof_obs.correctness == 0.0

        # 3. Oversized external_script_evidence (> 32768) rejected fail-closed
        huge_js = drainer_js + (" " * 33000)
        chal_huge = val.build_challenge(target_url, target_region="APAC-ID", probe_tier="tier1_fast")
        huge_resp = m1.handle(
            VantageProbeSynapse.from_dict(chal_huge.to_dict()),
            worker_fn=lambda _s: {
                "dom_hash": analyze_html(spa_html).dom_hash,
                "status_class": "cloaked_malicious",
                "drainer_signals": ["Permit2"],
                "cloaking_delta": 0.9,
                "status_code": 200,
                "redirect_chain": [],
                "evidence_html": spa_html,
                "external_script_evidence": huge_js,
                "rpc_calls": [],
            },
        )
        huge_obs = val.default_scorer(huge_resp, expected_uid=1, expected_hotkey=kp1.hotkey)
        assert huge_obs.evidence_valid is False

        # 4. End-to-end POST /v1/scan detects CDN SPA drainer as cloaked_malicious
        from subnet.prober.browser_prober import BrowserProberUnavailableError

        def _no_pw(*_args: Any, **_kwargs: Any) -> Any:
            raise BrowserProberUnavailableError("force http_direct external-script path")

        monkeypatch.setattr("subnet.prober.browser_prober.probe_with_browser_sync", _no_pw)
        monkeypatch.setenv("VANTAGE_ALLOW_LOOPBACK_PORTS", f"{spa_port},{cdn_port}")
        monkeypatch.delenv("VANTAGE_HMAC_SECRET", raising=False)
        monkeypatch.setenv(
            "VANTAGE_MINER_ENDPOINTS",
            f"1|{kp1.hotkey}@http://198.51.100.11:8091,2|{kp2.hotkey}@http://203.0.113.22:8092",
        )
        mc1 = TestClient(create_miner_app(m1, caller_policy=CallerPolicy(allow_open=True)))
        mc2 = TestClient(create_miner_app(m2, caller_policy=CallerPolicy(allow_open=True)))
        _install_miner_router(
            monkeypatch,
            {"http://198.51.100.11:8091": mc1, "http://203.0.113.22:8092": mc2},
        )
        state_path = tmp_path / "spa_state.json"
        state_path.write_text(
            json.dumps(
                {
                    "weights": {"1": 0.5, "2": 0.5},
                    "ema_scores": {"1": 0.8, "2": 0.8},
                    "verified_regions": {"1": "APAC-ID", "2": "APAC-ID"},
                    "region_claim_status": {"1": "egress_verified", "2": "egress_verified"},
                    "observed_prefixes": {
                        "1": compute_ip_prefix_hash("1.1.1.11"),
                        "2": compute_ip_prefix_hash("8.8.8.22"),
                    },
                    "miners_snapshot": {
                        "1": {"uid": 1, "network_witness": {"external_witness_egress_ip": "1.1.1.11"}},
                        "2": {"uid": 2, "network_witness": {"external_witness_egress_ip": "8.8.8.22"}},
                    },
                }
            ),
            encoding="utf-8",
        )
        monkeypatch.setenv("VANTAGE_VALIDATOR_STATE_PATH", str(state_path))
        client = TestClient(create_app(db_path=tmp_path / "spa_scan.db"))
        scan_resp = client.post(
            "/v1/scan",
            json={"url": target_url, "target_region": "APAC-ID", "live_probe": True},
        )
        assert scan_resp.status_code == 200, scan_resp.text
        scan_body = scan_resp.json()
        assert scan_body["execution_mode"] == "validator_consensus"
        assert scan_body["is_cloaked"] is True
        assert scan_body["status_class"] == "cloaked_malicious"
        assert "Permit2" in scan_body["drainer_signals"]
    finally:
        spa_server.shutdown()
        spa_server.server_close()
        cdn_server.shutdown()
        cdn_server.server_close()


def test_wave5a_sqlite_consensus_poisoning_blocked_for_verified_defi(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sqlite3
    from subnet.validator import BaseValidator

    db_path = tmp_path / "wave5a_poison.db"
    monkeypatch.setenv("VANTAGE_DB_PATH", str(db_path))
    app = create_app(db_path=db_path)
    client = TestClient(app)
    # Trigger lazy SQLite WAL table initialization
    assert client.get("/health").status_code == 200
    assert client.get("/v1/feed").status_code == 200

    clean_html = "<!doctype html><html><head><title>Uniswap</title></head><body><main>Swap</main></body></html>"
    rogue_html = (
        "<!doctype html><html><head><title>Uniswap Airdrop</title></head><body>"
        "<script>const p='Permit2'; window.ethereum.request({method:'eth_sendTransaction'});</script>"
        "</body></html>"
    )

    val = BaseValidator(hmac_secret="wave5a-p0-py-sec")
    resps = []
    bindings = []
    for uid, ip, is_rogue in (
        (1, "1.1.1.10", False),
        (2, "8.8.8.20", False),
        (3, "9.9.9.30", False),
        (4, "4.2.2.40", False),
        (5, "5.5.5.50", True),
    ):
        pref = compute_ip_prefix_hash(ip)
        val.mark_geo_verified(uid, "APAC-ID")
        val._observed_prefixes[uid] = pref
        chal = val.build_challenge(
            "https://app.uniswap.org/",
            target_region="APAC-ID",
            probe_tier="tier1_fast",
            payload={"baseline_html": clean_html, "baseline_status": 200},
        )
        miner = BaseMiner(uid=uid, region="APAC-ID", ip_prefix_hash=pref, hmac_secret="wave5a-p0-py-sec")
        html = rogue_html if is_rogue else clean_html
        resps.append(miner.handle(VantageProbeSynapse.from_dict(chal.to_dict()), _cloaked_worker(html)))
        bindings.append((uid, None))

    val.evaluate_step(resps, expected_bindings=bindings, active_uids=[1, 2, 3, 4, 5])
    assert len(val.last_step_observations) == 5
    assert val.last_step_observations[4].correctness == pytest.approx(0.15)

    # Also prove 1 lone unattested rogue miner cannot poison verified DeFi origin
    lone_obs = val.default_scorer(resps[4], expected_uid=5)
    assert lone_obs.correctness >= 0.50
    val._sync_verified_cloaked_findings_to_sqlite([resps[4]], [lone_obs])

    conn = sqlite3.connect(str(db_path))
    try:
        cnt = conn.execute(
            "SELECT COUNT(*) FROM scans WHERE domain = 'app.uniswap.org' AND is_cloaked = 1"
        ).fetchone()[0]
    finally:
        conn.close()
    assert cnt == 0

    chk = client.get("/v1/check", params={"url": "https://app.uniswap.org/", "region": "APAC-ID"})
    assert chk.status_code == 200
    assert chk.json()["blocked"] is False

    rpc_ok = client.post(
        "/v1/rpc",
        json={
            "id": 1,
            "method": "eth_sendTransaction",
            "origin": "https://app.uniswap.org",
            "params": [{"to": "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD", "data": "0x3593564c00000001"}],
        },
    )
    assert rpc_ok.status_code == 200
    assert rpc_ok.json()["blocked"] is False
    assert rpc_ok.json()["verdict"] == "SAFE_PASS_VERIFIED_ORIGIN"


def test_wave5a_miner_smart_slice_mandatory_all_urls_and_witness_parity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hashlib
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import threading
    from scripts.servers.egress_witness_server import (
        CTX_WITNESS_V1 as EW_CTX,
        canonical_rtt_attestation_bytes,
        domain_bind_ed25519_msg as ew_domain_bind,
        verify_rtt_attestation as ew_verify_rtt,
    )
    from subnet.validator import (
        BaseValidator,
        CTX_WITNESS_V1,
        _canonical_witness_bytes,
        domain_bind_ed25519_msg,
        verify_runtime_witness,
    )

    vendor_js = "/* vendor-25kb */ const pad = '" + ("v" * 25_000) + "';"
    drainer_js = (
        'const p = "Permit2"; const sel = "0x30f28b7a"; '
        'window.ethereum.request({method: "eth_sendTransaction"});'
    )

    class _AssetHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = (vendor_js if self.path == "/vendor.js" else drainer_js).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt: str, *args) -> None:
            return

    cdn_srv = HTTPServer(("127.0.0.1", 0), _AssetHandler)
    cdn_port = cdn_srv.server_address[1]
    threading.Thread(target=cdn_srv.serve_forever, daemon=True).start()

    spa_html = (
        "<!doctype html><html><head><title>App</title>"
        f'<script src="http://127.0.0.1:{cdn_port}/vendor.js"></script>'
        f'<script src="http://127.0.0.1:{cdn_port}/drainer.js"></script>'
        "</head><body><main><h1>Portal</h1></main></body></html>"
    )

    class _PageHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = spa_html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt: str, *args) -> None:
            return

    spa_srv = HTTPServer(("127.0.0.1", 0), _PageHandler)
    spa_port = spa_srv.server_address[1]
    threading.Thread(target=spa_srv.serve_forever, daemon=True).start()

    try:
        target_url = f"http://127.0.0.1:{spa_port}/"
        kp = Ed25519Keypair.generate()
        miner = BaseMiner(uid=1, region="APAC-ID", keypair=kp, allow_loopback_ports=(spa_port, cdn_port))
        val = BaseValidator(allow_unverified_geo=True)
        val.mark_geo_verified(1, "APAC-ID")

        # 1. Smart per-script slicing keeps script #2 despite 25 KB benign script #1
        chal = val.build_challenge(
            target_url,
            target_region="APAC-ID",
            probe_tier="tier1_fast",
            payload={"baseline_html": "<html><body>Clean</body></html>", "baseline_status": 200},
        )
        resp = miner.handle(VantageProbeSynapse.from_dict(chal.to_dict()))
        assert resp.status_class == "cloaked_malicious"
        ev = resp.result["external_script_evidence"]
        assert "Permit2" in ev
        assert "vendor-25kb" not in ev
        assert resp.result["external_script_urls"] == [f"http://127.0.0.1:{cdn_port}/drainer.js"]
        obs = val.default_scorer(resp, expected_uid=1, expected_hotkey=kp.hotkey)
        assert obs.evidence_valid is True
        assert obs.correctness == 0.80

        # 2. Missing external_script_urls OR 1 valid + 1 spoofed URL fails closed (ALL-match)
        chal_miss = val.build_challenge(target_url, target_region="APAC-ID", probe_tier="tier1_fast")
        miss_resp = miner.handle(
            VantageProbeSynapse.from_dict(chal_miss.to_dict()),
            worker_fn=lambda _s: {
                "dom_hash": analyze_html(spa_html).dom_hash,
                "status_class": "cloaked_malicious",
                "drainer_signals": ["Permit2"],
                "cloaking_delta": 0.9,
                "status_code": 200,
                "evidence_html": spa_html,
                "external_script_evidence": drainer_js,
                "external_script_sha256": hashlib.sha256(drainer_js.encode("utf-8")).hexdigest(),
                "rpc_calls": [],
            },
        )
        assert val.default_scorer(miss_resp, expected_uid=1, expected_hotkey=kp.hotkey).evidence_valid is False

        chal_mix = val.build_challenge(target_url, target_region="APAC-ID", probe_tier="tier1_fast")
        mix_resp = miner.handle(
            VantageProbeSynapse.from_dict(chal_mix.to_dict()),
            worker_fn=lambda _s: {
                "dom_hash": analyze_html(spa_html).dom_hash,
                "status_class": "cloaked_malicious",
                "drainer_signals": ["Permit2"],
                "cloaking_delta": 0.9,
                "status_code": 200,
                "evidence_html": spa_html,
                "external_script_evidence": drainer_js,
                "external_script_sha256": hashlib.sha256(drainer_js.encode("utf-8")).hexdigest(),
                "external_script_urls": [
                    f"http://127.0.0.1:{cdn_port}/drainer.js",
                    "https://attacker.example/spoofed.js",
                ],
                "rpc_calls": [],
            },
        )
        assert val.default_scorer(mix_resp, expected_uid=1, expected_hotkey=kp.hotkey).evidence_valid is False

        # 3. egress_witness_server.verify_rtt_attestation CTX_WITNESS_V1 domain binding
        wkp = Ed25519Keypair.from_seed(b"\x52" * 32)
        att = {
            "anchor_id": "anchor-apac-sg",
            "miner_uid": 1,
            "nonce": "rtt-n1",
            "observed_rtt_ms": 24.0,
            "measured_at_ms": 1700000000000,
        }
        bound_rtt = ew_domain_bind(canonical_rtt_attestation_bytes(att), EW_CTX)
        hybrid_ed_sig = wkp.sign(bound_rtt).hex()
        assert ew_verify_rtt(
            att,
            hybrid_ed25519_signature=hybrid_ed_sig,
            witness_ed25519_pk_hex=wkp.public_key_hex,
        ) is True
        assert ew_verify_rtt(
            att,
            hybrid_ed25519_signature="00" * 64,
            witness_ed25519_pk_hex=wkp.public_key_hex,
        ) is False

        # 4. verify_runtime_witness hybrid-ed25519-mldsa65 domain-bound Ed25519 component
        rpc_calls = [{"method": "eth_sendTransaction", "params": [{"to": "0xdead"}]}]
        rt_syn = VantageProbeSynapse(
            task_id="rt-hyb-1",
            task_type="live_probe",
            target_url="https://example.org/",
            nonce="n-hyb-1",
            miner_uid=1,
            dom_hash="dom_abc",
        )
        rt_body = _canonical_witness_bytes(
            {
                "task_id": "rt-hyb-1",
                "nonce": "n-hyb-1",
                "uid": 1,
                "dom_hash": "dom_abc",
                "rpc_calls": rpc_calls,
            }
        )
        rt_sig_hex = wkp.sign(domain_bind_ed25519_msg(rt_body, CTX_WITNESS_V1)).hex()
        rt_result = {
            "rpc_calls": rpc_calls,
            "runtime_witness_attestation": {
                "task_id": "rt-hyb-1",
                "nonce": "n-hyb-1",
                "uid": 1,
                "dom_hash": "dom_abc",
                "rpc_calls": rpc_calls,
                "sig_scheme": "hybrid-ed25519-mldsa65",
                "hybrid_signature": {
                    "ed25519_sig_hex": rt_sig_hex,
                    "mldsa65_sig_hex": "aa" * 32,
                },
            },
        }
        assert verify_runtime_witness(
            rt_syn,
            rt_result,
            witness_hybrid_pubkeys={"w1": {"ed25519_pk_hex": wkp.public_key_hex}},
        ) is True
        assert verify_runtime_witness(
            rt_syn,
            rt_result,
            witness_pubkeys={"w1": wkp.public_key_hex},
        ) is True
    finally:
        spa_srv.shutdown()
        spa_srv.server_close()
        cdn_srv.shutdown()
        cdn_srv.server_close()
