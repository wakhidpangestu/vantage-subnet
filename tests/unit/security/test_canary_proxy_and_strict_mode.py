"""Unit tests for canary reverse-proxy IP tracking, hostname randomization, and strict Tier-2/non-synthetic mode."""

from __future__ import annotations

import hashlib
import re
from urllib.parse import urlparse

from fastapi.testclient import TestClient
import pytest

import subnet.cli as cli
from subnet.canary import (
    CanaryBeaconRegistry,
    NEUTRAL_CANARY_HOST_PREFIXES,
    parse_canary_url_pool,
    per_miner_canary_url,
    pick_canary_base_url,
    random_canary_subdomain_label,
    resolve_canary_base_url,
)
from subnet.canary_origin import create_canary_app
from subnet.detector.drainer_parser import analyze_html
from subnet.miner import BaseMiner
from subnet.protocol import VantageProbeSynapse, compute_evidence_hash, sign_synapse
from subnet.validator import BaseValidator, _issue_per_miner_challenges


CLEAN_HTML = "<html><head><title>Docs</title></head><body><p>Official documentation.</p></body></html>"


def test_canary_hostname_randomization_and_pool_expansion() -> None:
    label = random_canary_subdomain_label()
    assert re.match(r"^[a-z]+-[0-9a-f]{8}$", label)
    assert label.split("-")[0] in NEUTRAL_CANARY_HOST_PREFIXES
    assert "canary" not in label and "vantage" not in label

    assert resolve_canary_base_url("https://{rand}.assets-check.example/", rand_label="cdn-1234abcd") == (
        "https://cdn-1234abcd.assets-check.example"
    )
    assert resolve_canary_base_url("https://*.edge-portal.example/sub?k=1", rand_label="app-deadbeef") == (
        "https://app-deadbeef.edge-portal.example/sub?k=1"
    )

    pool = parse_canary_url_pool("https://{rand}.alpha.example, https://*.beta.example ")
    assert pool == ["https://{rand}.alpha.example", "https://*.beta.example"]

    picked = {pick_canary_base_url(pool) for _ in range(12)}
    assert len(picked) >= 6
    for url in picked:
        parsed = urlparse(url)
        assert parsed.scheme == "https"
        assert parsed.hostname is not None
        assert "{" not in parsed.hostname and "*" not in parsed.hostname

    per_miner = per_miner_canary_url("https://{rand}.edge-node.example", "abc123")
    parsed_pm = urlparse(per_miner)
    assert parsed_pm.path == "/abc123"
    assert parsed_pm.hostname is not None and parsed_pm.hostname.endswith(".edge-node.example")
    assert "{rand}" not in parsed_pm.hostname


def test_issue_per_miner_challenges_randomizes_canary_hostnames_per_miner() -> None:
    secret = "s" * 64
    reg = CanaryBeaconRegistry(secret)
    val = BaseValidator(task_type="canary", allow_hmac=False)
    syns = _issue_per_miner_challenges(
        val,
        bindings=[(1, "hk1"), (2, "hk2")],
        target_url="https://{rand}.neutral-cdn.example,https://*.neutral-edge.example",
        target_region="APAC-ID",
        probe_tier="tier2_browser",
        task_type="canary",
        payload={},
        canary_registry=reg,
        canary_kit="clean",
    )
    assert len(syns) == 2
    hosts = {urlparse(s.target_url).hostname for s in syns}
    paths = {urlparse(s.target_url).path for s in syns}
    assert len(hosts) == 2
    assert len(paths) == 2
    for host in hosts:
        assert host is not None
        assert "{" not in host and "*" not in host
        assert host.endswith((".neutral-cdn.example", ".neutral-edge.example"))


def test_canary_origin_reverse_proxy_ip_extraction_respects_trusted_proxies() -> None:
    secret = "p" * 64
    reg = CanaryBeaconRegistry(secret)
    reg.register("slug-untrusted", nonce="n1", region="APAC-ID", hotkey="hk1")
    reg.register("slug-trusted", nonce="n2", region="APAC-ID", hotkey="hk2")
    reg.register("slug-xff-spoof", nonce="n3", region="APAC-ID", hotkey="hk3")

    # 1. With trust_reverse_proxy=False, X-Forwarded-For is ignored.
    app_direct = create_canary_app(beacon_secret=secret, registry=reg, trust_reverse_proxy=False)
    client_direct = TestClient(app_direct, client=("127.0.0.1", 50000))
    resp = client_direct.get("/slug-untrusted", headers={"X-Forwarded-For": "203.0.113.99"})
    assert resp.status_code == 200
    assert reg.observed_ip("slug-untrusted") == "127.0.0.1"

    # 2. With trust_reverse_proxy=True and trusted loopback peer, rightmost global XFF hop wins.
    app_proxied = create_canary_app(
        beacon_secret=secret,
        registry=reg,
        trust_reverse_proxy=True,
        trusted_proxies=["127.0.0.1/32"],
    )
    client_proxied = TestClient(app_proxied, client=("127.0.0.1", 50001))
    resp_ok = client_proxied.get(
        "/slug-trusted",
        headers={"X-Forwarded-For": "151.101.1.69, 93.184.216.34, 10.0.0.2"},
    )
    assert resp_ok.status_code == 200
    assert reg.observed_ip("slug-trusted") == "93.184.216.34"

    # 3. With trust_reverse_proxy=True but untrusted peer IP, XFF header cannot spoof observed_ip.
    client_untrusted = TestClient(app_proxied, client=("192.0.2.10", 50002))
    resp_spoof = client_untrusted.get(
        "/slug-xff-spoof",
        headers={"X-Forwarded-For": "203.0.113.77"},
    )
    assert resp_spoof.status_code == 200
    assert reg.observed_ip("slug-xff-spoof") == "192.0.2.10"


def test_strict_mode_flags_reject_synthetic_and_http_fallback_in_miner_and_validator() -> None:
    hmac_sec = "strict-mode-secret"
    # Miner with strict flags enabled rejects inline synthetic fixture payloads.
    strict_miner = BaseMiner(
        uid=1,
        hmac_secret=hmac_sec,
        require_playwright_for_tier2=True,
        disable_synthetic_fixtures=True,
    )
    syn_fixture = VantageProbeSynapse(
        task_id="t-strict-fixture",
        task_type="live_probe",
        target_url="https://docs.example/",
        target_region="APAC-ID",
        probe_tier="tier2_browser",
        nonce="n-strict-1",
        deadline_ms=12000,
        payload={"html": CLEAN_HTML, "status_code": 200},
    )
    handled_fixture = strict_miner.handle(VantageProbeSynapse.from_dict(syn_fixture.to_dict()))
    assert handled_fixture.status_class == "error"
    assert handled_fixture.result.get("error") == "synthetic_fixture_disabled"

    # Validator with strict_tier2=True rejects http_direct_fallback / fixture on tier2_browser.
    strict_val = BaseValidator(
        hmac_secret=hmac_sec,
        allow_hmac=True,
        allow_unverified_geo=True,
        strict_tier2=True,
        disable_synthetic_evidence=True,
    )
    chal = strict_val.build_challenge(
        target_url="https://docs.example/",
        target_region="APAC-ID",
        probe_tier="tier2_browser",
        miner_uid=1,
    )

    def _signed_response(sandbox_mode: str, probe_backend: str = "") -> VantageProbeSynapse:
        res_map = {
            "evidence_html": CLEAN_HTML,
            "status_code": 200,
            "sandbox_mode": sandbox_mode,
        }
        if probe_backend:
            res_map["probe_backend"] = probe_backend
        r = VantageProbeSynapse(
            task_id=chal.task_id,
            task_type=chal.task_type,
            target_url=chal.target_url,
            target_region="APAC-ID",
            probe_tier="tier2_browser",
            nonce=chal.nonce,
            deadline_ms=chal.deadline_ms,
            miner_uid=1,
            claimed_region="APAC-ID",
            asn="AS7713",
            asn_tier="residential",
            ip_prefix_hash="pref1",
            dom_hash=analyze_html(CLEAN_HTML).dom_hash,
            status_class="clean",
            drainer_signals=[],
            cloaking_delta=0.0,
            latency_ms=420.0,
            result=res_map,
        )
        r.evidence_hash = compute_evidence_hash(r)
        r.signature = sign_synapse(r, secret=hmac_sec)
        return r

    obs_fallback = strict_val.default_scorer(
        _signed_response("http_direct_fallback"),
        expected_uid=1,
        observed_latency_ms=420.0,
        canary_passed=True,
    )
    assert obs_fallback.evidence_valid is False

    obs_fixture = strict_val.default_scorer(
        _signed_response("fixture"),
        expected_uid=1,
        observed_latency_ms=420.0,
        canary_passed=True,
    )
    assert obs_fixture.evidence_valid is False

    obs_browser = strict_val.default_scorer(
        _signed_response("container_enforced", probe_backend="playwright_chromium"),
        expected_uid=1,
        observed_latency_ms=420.0,
        canary_passed=True,
    )
    assert obs_browser.evidence_valid is True
    assert obs_browser.correctness > 0.0

    # CLI flags parse cleanly for both miner and validator.
    m_args = cli.build_miner_parser().parse_args(["--require-playwright-tier2", "--strict-mode"])
    assert m_args.require_playwright_tier2 is True
    assert m_args.strict_mode is True
    v_args = cli.build_validator_parser().parse_args(
        [
            "--target-url",
            "https://docs.example/",
            "--canary-public-urls",
            "https://{rand}.c1.example,https://*.c2.example",
            "--canary-trust-proxy",
            "--canary-trusted-proxies",
            "10.0.0.0/8",
            "--strict-tier2",
            "--strict-mode",
        ]
    )
    assert v_args.canary_public_urls == "https://{rand}.c1.example,https://*.c2.example"
    assert v_args.canary_trust_proxy is True
    assert v_args.canary_trusted_proxies == "10.0.0.0/8"
    assert v_args.strict_tier2 is True
    assert v_args.strict_mode is True
