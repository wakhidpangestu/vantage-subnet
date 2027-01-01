"""Cross-language parity tests between the native Rust engine (`vantage`) and Python."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any, Dict

import pytest

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from api.registry_bridge import (  # noqa: E402
    build_registry_commitment,
    compute_domain_hash,
    compute_report_id,
    decode_is_domain_flagged_result,
    delta_to_bps,
    encode_is_domain_flagged_call,
    keccak256,
    keccak256_hex,
    normalize_domain,
)
from subnet.asn_verifier import (  # noqa: E402
    DATACENTER_ASNS,
    classify_miner_asn_tier,
    normalize_asn,
)
from subnet.detector.drainer_parser import (  # noqa: E402
    analyze_html,
    analyze_phishing_lure_html,
    compute_cloaking_delta,
    is_symmetric_static_web3_surface,
)
from subnet.ed25519_pure import Ed25519Keypair, verify_ed25519_pk_hex  # noqa: E402
from subnet.protocol import VantageProbeSynapse, canonical_evidence_payload  # noqa: E402
from subnet.reward import (  # noqa: E402
    MinerObservation,
    compute_consensus_scores,
    compute_epoch_ema,
    compute_epoch_weights,
    compute_sybil_factors,
    passes_hard_gate,
)
from subnet.validator import _normalise_weight_vector, compute_ip_prefix_hash  # noqa: E402


def _resolve_rust_binary() -> Path:
    """Resolve the compiled `vantage` binary; fail explicitly if missing (never skip)."""
    env_bin = os.getenv("VANTAGE_RUST_BIN", "").strip()
    if env_bin:
        candidate = Path(env_bin)
        if not candidate.is_file():
            pytest.fail(f"VANTAGE_RUST_BIN is set to {env_bin!r}, but no binary exists there.")
        return candidate

    which_bin = shutil.which("vantage")
    if which_bin:
        return Path(which_bin)

    candidates = [
        ROOT / "rust" / "target" / "release" / "vantage.exe",
        ROOT / "rust" / "target" / "release" / "vantage",
        ROOT / "rust" / "target" / "debug" / "vantage.exe",
        ROOT / "rust" / "target" / "debug" / "vantage",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate

    pytest.fail(
        "Compiled Vantage Rust binary not found. Set VANTAGE_RUST_BIN or build "
        "`cargo build --manifest-path rust/Cargo.toml --release`."
    )


@pytest.fixture(scope="module")
def rust_parity_payload() -> Dict[str, Any]:
    rust_bin = _resolve_rust_binary()
    proc = subprocess.run(
        [str(rust_bin), "parity-json"],
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(proc.stdout)


def test_rust_parity_keccak256_and_registry(rust_parity_payload: Dict[str, Any]) -> None:
    expected_empty = "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    rust_empty = str(rust_parity_payload["keccak256_empty"]).lower()
    rust_empty_norm = rust_empty[2:] if rust_empty.startswith("0x") else rust_empty
    assert rust_empty_norm == expected_empty
    assert keccak256(b"").hex() == expected_empty
    assert "0x" + rust_empty_norm == "0x" + expected_empty

    rust_abc = str(rust_parity_payload["keccak256_abc"]).lower()
    rust_abc_norm = rust_abc[2:] if rust_abc.startswith("0x") else rust_abc
    assert rust_abc_norm == keccak256_hex(b"abc")

    ev_hex = "11" * 32
    vectors = rust_parity_payload["registry_vectors"]
    assert len(vectors) >= 4
    seen_domains = {row["domain"] for row in vectors}
    seen_regions = {row["target_region"] for row in vectors}
    assert {"  Example.COM. ", "example.com", "xn--pple-43d.com", "Claim-Airdrop.Example."} <= seen_domains
    assert {"APAC-ID", "LATAM-BR", "EU-DE"} <= seen_regions

    for row in vectors:
        domain = row["domain"]
        region = row["target_region"]
        delta = float(row["cloaking_delta"])

        dh = compute_domain_hash(domain)
        commitment = build_registry_commitment(domain, ev_hex, delta, region)
        assert commitment is not None
        report_id = compute_report_id(dh, ev_hex, region)
        calldata = "0x" + encode_is_domain_flagged_call(dh).hex()

        assert row["domain_hash"] == commitment["domain_hash"] == "0x" + dh.hex()
        assert row["evidence_bytes32"] == commitment["evidence_bytes32"] == "0x" + ev_hex
        assert row["cloaking_delta_bps"] == commitment["cloaking_delta_bps"]
        assert row["report_id"] == commitment["report_id"] == "0x" + report_id.hex()
        assert row["is_domain_flagged_calldata"] == calldata


def test_rust_parity_cloaking_delta(rust_parity_payload: Dict[str, Any]) -> None:
    clean_html = (
        "<!doctype html><html><head><title>Docs</title></head>"
        "<body><h1>Docs</h1><p>Read-only guide.</p></body></html>"
    )
    cloaked_html = (
        "<!doctype html><html><head><title>Claim</title></head>"
        "<body><h1>Claim Now</h1><script>const p='Permit2'; "
        "const s='0xfb0f3ee1'; eth_sendTransaction();</script></body></html>"
    )

    vectors = rust_parity_payload["cloaking_delta_vectors"]
    cases = {
        "identical_200_200": compute_cloaking_delta(clean_html, clean_html, 200, 200),
        "benign_vs_cloaked_200_200": compute_cloaking_delta(clean_html, cloaked_html, 200, 200),
        "status_200_vs_403": compute_cloaking_delta(clean_html, clean_html, 200, 403),
        "status_200_vs_206": compute_cloaking_delta(clean_html, clean_html, 200, 206),
    }
    assert cases["identical_200_200"] == 0.0
    assert compute_cloaking_delta(clean_html, clean_html, 200, 429) == pytest.approx(
        cases["status_200_vs_403"], abs=1e-6
    )

    for key, py_delta in cases.items():
        rust_delta = float(vectors[key])
        assert 0.0 <= rust_delta <= 1.0
        assert rust_delta == pytest.approx(py_delta, abs=1e-4)


def test_rust_parity_yuma_u16_weights(rust_parity_payload: Dict[str, Any]) -> None:
    obs_3 = [
        MinerObservation(
            uid=1,
            correctness=0.95,
            geo_score=0.95,
            discovery_novelty=0.80,
            latency_ms=1200.0,
            asn_tier="residential",
            ip_prefix_hash="p1",
            dom_hash="d1",
            region="APAC-ID",
        ),
        MinerObservation(
            uid=2,
            correctness=0.95,
            geo_score=0.95,
            discovery_novelty=0.80,
            latency_ms=200.0,
            asn_tier="datacenter",
            ip_prefix_hash="p2",
            dom_hash="d1",
            region="EU-DE",
        ),
        MinerObservation(
            uid=3,
            correctness=0.90,
            geo_score=0.90,
            discovery_novelty=0.60,
            latency_ms=1400.0,
            asn_tier="mobile",
            ip_prefix_hash="p3",
            dom_hash="d1",
            region="LATAM-BR",
        ),
    ]
    w3 = compute_epoch_weights(obs_3, previous_ema=None, alpha=0.20)
    py_u16_3 = _normalise_weight_vector([w3[1], w3[2], w3[3]], scale=65535)

    obs_5_sybil = [
        obs_3[0],
        MinerObservation(
            uid=2,
            correctness=0.94,
            geo_score=0.92,
            discovery_novelty=0.70,
            latency_ms=1450.0,
            asn_tier="mobile",
            ip_prefix_hash="p_br_2",
            dom_hash="d_p2",
            region="LATAM-BR",
        ),
        MinerObservation(
            uid=3,
            correctness=0.95,
            ip_prefix_hash="pref_sybil_sg_shared",
            dom_hash="d_clean",
            region="APAC-SG",
        ),
        MinerObservation(
            uid=4,
            correctness=0.95,
            asn_tier="datacenter",
            latency_ms=180.0,
            ip_prefix_hash="pref_eu_4",
            dom_hash="d_sp",
            region="EU-DE",
        ),
        MinerObservation(
            uid=5,
            correctness=0.95,
            ip_prefix_hash="pref_sybil_sg_shared",
            dom_hash="d_clean",
            region="APAC-SG",
        ),
    ]
    w5 = compute_epoch_weights(obs_5_sybil, previous_ema=None, alpha=0.20)
    py_u16_5 = _normalise_weight_vector([w5[1], w5[2], w5[3], w5[4], w5[5]], scale=65535)

    expected_vectors = {
        "cohort_3": py_u16_3,
        "cohort_5_sybil": py_u16_5,
        "uniform_3": _normalise_weight_vector([1.0 / 3.0, 1.0 / 3.0, 1.0 / 3.0], scale=65535),
        "vanishing": _normalise_weight_vector([0.999999, 0.000001], scale=65535),
        "all_tiny": _normalise_weight_vector([1e-8, 2e-8, 1e-8], scale=65535),
        "all_zero": _normalise_weight_vector([0.0, 0.0, 0.0], scale=65535),
    }

    yuma_vectors = rust_parity_payload["yuma_u16_vectors"]
    for name, py_vec in expected_vectors.items():
        rust_entry = yuma_vectors[name]
        rust_vec = rust_entry["u16_weights"]
        rust_sum = int(rust_entry["u16_sum"])
        assert all(isinstance(v, int) and 0 <= v <= 65535 for v in rust_vec)
        assert rust_vec == py_vec
        assert sum(rust_vec) == rust_sum
        if name == "all_zero":
            assert rust_sum == 0
        else:
            assert rust_sum == 65535

    assert yuma_vectors["vanishing"]["u16_weights"] == [65535, 0]
    assert yuma_vectors["all_tiny"]["u16_weights"] == [16384, 32767, 16384]


def test_rust_parity_asn_verifier(rust_parity_payload: Dict[str, Any]) -> None:
    assert normalize_asn("16509") == "AS16509"
    assert normalize_asn("as16509 Amazon") == "AS16509"
    assert normalize_asn(None) is None

    vectors = rust_parity_payload["asn_vectors"]
    assert len(vectors) >= len(DATACENTER_ASNS) + 5

    tested_asns = set()
    for row in vectors:
        obs_ip = row["observed_ip"]
        claimed_asn = row["claimed_asn"]
        claimed_tier = row["claimed_tier"]
        py_tier, py_src = classify_miner_asn_tier(obs_ip, claimed_asn, claimed_tier)
        assert (row["effective_asn_tier"], row["verification_source"]) == (py_tier, py_src)
        norm = normalize_asn(claimed_asn)
        if norm in DATACENTER_ASNS:
            tested_asns.add(norm)

    assert tested_asns == set(DATACENTER_ASNS.keys())
    assert classify_miner_asn_tier("127.0.0.1", "AS7713", "residential") == (
        "residential",
        "miner_claimed_unverified",
    )
    assert classify_miner_asn_tier(None, None, "mobile") == (
        "mobile",
        "miner_claimed_unverified",
    )


def test_rust_python_datacenter_cidrs_and_asn_spoofing_parity() -> None:
    import re
    from subnet.asn_verifier import _RAW_DATACENTER_CIDRS

    rust_asn_src = (ROOT / "rust" / "crates" / "vantage-core" / "src" / "asn_verifier.rs").read_text(
        encoding="utf-8"
    )
    m = re.search(r"const RAW_DATACENTER_CIDRS:[^=]*=\s*&\[(.*?)\];", rust_asn_src, re.DOTALL)
    assert m is not None
    rust_pairs = tuple(re.findall(r'\(\s*"([^"]+)"\s*,\s*"([^"]+)"\s*\)', m.group(1)))
    assert rust_pairs == _RAW_DATACENTER_CIDRS

    from subnet.reward import effective_tier_multiplier

    for vps_ip in (
        "161.97.64.5",
        "85.17.10.5",
        "146.70.10.5",
        "51.15.10.5",
        "47.88.10.5",
        "192.227.128.5",
        "147.93.10.5",
        "152.53.10.5",
        "138.199.10.5",
        # Wave 3A: AWS APAC/LATAM (Jakarta, SG, Brazil), Kamatera, and IPv6 VPS ranges
        "18.136.10.5",
        "13.212.10.5",
        "108.136.10.5",
        "18.228.10.5",
        "185.174.136.5",
        "194.156.100.5",
        "2001:41d0:1::1",
        "2604:a880:1::1",
        "2400:6180:1::1",
        "2001:19f0:1::1",
        "2600:3c00:1::1",
        "2603:c020:1::1",
        "2a02:c207:1::1",
        "2001:bc8:1::1",
    ):
        tier, src = classify_miner_asn_tier(vps_ip, "AS7713", "residential")
        assert (tier, src) == ("datacenter", "ip_cidr_override")
        assert effective_tier_multiplier(tier, src != "miner_claimed_unverified") == 0.25


def test_zero_em_dashes_in_rust_workspace() -> None:
    rust_root = ROOT / "rust"
    assert rust_root.is_dir()
    target_dir = (rust_root / "target").resolve()
    hits = []
    for path in rust_root.rglob("*"):
        if not path.is_file():
            continue
        resolved = path.resolve()
        if resolved == target_dir or target_dir in resolved.parents:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        cnt = text.count("\u2014")
        if cnt:
            hits.append((str(path.relative_to(ROOT)), cnt))
    assert hits == []


def test_stage1_drainer_idna_abi_and_scoring_parity() -> None:
    # Calldata selector, iframe srcdoc, and ASCII control-char javascript: obfuscation
    html = (
        '<html><body><script>const a="0x095ea7b300000000deadbeef";const b="0xb3a34c4c0000";</script>'
        '<iframe srcdoc="<script>setApprovalForAll(0x1)</script>'
        "<a href='java&#x09;script:eth_sendTransaction()'>x</a>\"></iframe></body></html>"
    )
    res = analyze_html(html)
    assert res.is_malicious is True
    assert "0x095ea7b3" in res.selectors
    assert "0xb3a34c4c" in res.selectors
    assert "Seaport(0xfb0f3ee1)" in res.signals
    assert "setApprovalForAll(0xa22cb465)" in res.signals
    assert "eth_sendTransaction" in res.signals

    # IDNA homograph domain normalization and Inf/NaN bounds
    assert normalize_domain("\u0430pple.com") == "xn--pple-43d.com"
    assert compute_domain_hash("\u0430pple.com") == compute_domain_hash("xn--pple-43d.com")
    assert delta_to_bps(float("inf")) == 0
    assert delta_to_bps(float("-inf")) == 0
    assert delta_to_bps(float("nan")) == 0

    # ABI canonical padding and trailing garbage rejection
    valid_hex = (
        "0x"
        + f"{1:064x}"
        + ("ab" * 32)
        + f"{8500:064x}"
        + f"{1700000000:064x}"
    )
    decoded = decode_is_domain_flagged_result(valid_hex)
    assert decoded["flagged"] is True
    assert decoded["cloaking_delta_bps"] == 8500
    with pytest.raises(ValueError):
        decode_is_domain_flagged_result(valid_hex + "deadbeef")
    bad_bool_hex = "0x" + ("ff" * 32) + ("00" * 96)
    with pytest.raises(ValueError):
        decode_is_domain_flagged_result(bad_bool_hex)

    # Hard gate status check, Sybil no-dom decay, unverified consensus grouping, NaN weight sanitization
    assert (
        passes_hard_gate(
            MinerObservation(
                uid=1,
                correctness=0.9,
                evidence_valid=True,
                canary_passed=True,
                status_class="error",
            )
        )
        is False
    )
    sf = compute_sybil_factors(
        [
            MinerObservation(uid=1, correctness=0.9, ip_prefix_hash="dup_24", dom_hash=None),
            MinerObservation(uid=2, correctness=0.9, ip_prefix_hash="dup_24", dom_hash=None),
            MinerObservation(uid=3, correctness=0.9, ip_prefix_hash="solo_24", dom_hash=None),
        ]
    )
    assert sf[1] == pytest.approx(0.5)
    assert sf[2] == pytest.approx(0.5)
    assert sf[3] == pytest.approx(1.0)

    cs = compute_consensus_scores(
        [
            MinerObservation(uid=10, correctness=0.9, ip_prefix_hash=None, dom_hash="dom_a", region="EU-DE"),
            MinerObservation(uid=11, correctness=0.9, ip_prefix_hash=None, dom_hash="dom_b", region="EU-DE"),
        ]
    )
    assert cs[10] == 0.0 and cs[11] == 0.0

    assert _normalise_weight_vector([float("nan"), 1.0, float("inf")]) == [0, 65535, 0]

    bad_syn = VantageProbeSynapse(
        task_id="t1",
        task_type="live_probe",
        target_url="https://example.org",
        cloaking_delta=float("nan"),
    )
    with pytest.raises(ValueError):
        canonical_evidence_payload(bad_syn)


def test_rust_parity_stage_b_receiver_beacon_spec_and_power(rust_parity_payload: Dict[str, Any]) -> None:
    """Receiver-bound request bytes, hotkey-bound beacons, SPEC_VERSION, WEIGHTS_POWER, cheat schedule."""
    from subnet.auth import canonical_request_payload, payload_digest
    from subnet.canary import canary_beacon_token
    from subnet.miner import cheat_schedule_hit
    from subnet.protocol import SPEC_VERSION
    from subnet.reward import WEIGHTS_POWER

    vec = rust_parity_payload["stage_b_vectors"]
    py_payload = canonical_request_payload(
        task_id="task-parity-1",
        task_type="live_probe",
        target_url="https://claim.example/airdrop",
        target_region="APAC-ID",
        probe_tier="tier2_browser",
        nonce="0123456789abcdef0123456789abcdef",
        deadline_ms=12000,
        caller_hotkey="5CallerHotkey",
        timestamp_ms=1_765_000_000_000,
        payload_digest=payload_digest({"k": "v"}),
        receiver_hotkey="5ReceiverHotkey",
    )
    assert vec["request_payload_hex"] == py_payload.hex()
    nonce = "0123456789abcdef0123456789abcdef"
    assert vec["beacon_hotkey_bound"] == canary_beacon_token(nonce, "APAC-ID", "5ReceiverHotkey", "parity-beacon-secret")
    assert vec["beacon_legacy"] == canary_beacon_token(nonce, "APAC-ID", None, "parity-beacon-secret")
    assert vec["beacon_hotkey_bound"] != vec["beacon_legacy"]
    assert int(vec["spec_version"]) == SPEC_VERSION
    assert float(vec["weights_power"]) == WEIGHTS_POWER == 2.0
    assert vec["cheat_schedule_05"] == [cheat_schedule_hit(i, 0.5) for i in range(8)]


def test_rust_parity_ed25519_signature(rust_parity_payload: Dict[str, Any]) -> None:
    vec = rust_parity_payload["ed25519_vector"]
    msg = bytes.fromhex(vec["message_hex"])
    assert vec["hotkey"] == f"ed25519:{vec['ed25519_pk_hex']}"
    assert verify_ed25519_pk_hex(vec["ed25519_pk_hex"], msg, vec["signature_hex"]) is True
    assert verify_ed25519_pk_hex(vec["ed25519_pk_hex"], msg + b"x", vec["signature_hex"]) is False

    # Pure-Python Ed25519Keypair signs with RFC 8032 deterministic key and verifies cleanly
    py_kp = Ed25519Keypair.from_seed(b"\x22" * 32)
    py_sig = py_kp.sign(msg)
    assert verify_ed25519_pk_hex(py_kp.public_key_hex, msg, py_sig.hex()) is True


def test_rust_parity_structural_dom_and_anti_gaming(rust_parity_payload: Dict[str, Any]) -> None:
    html_vecs = {row["label"]: row for row in rust_parity_payload["analyze_html_vectors"]}
    for label, row in html_vecs.items():
        py_res = analyze_html(row["html"])
        assert py_res.dom_hash == row["dom_hash"], label
        assert py_res.structural_dom_hash == row["structural_dom_hash"], label
        assert py_res.is_malicious is bool(row["is_malicious"]), label
        assert py_res.signals == row["signals"], label

    assert html_vecs["dyn_a"]["dom_hash"] != html_vecs["dyn_b"]["dom_hash"]
    assert html_vecs["dyn_a"]["structural_dom_hash"] == html_vecs["dyn_b"]["structural_dom_hash"]
    assert html_vecs["dyn_a"]["structural_dom_hash"] != html_vecs["dyn_cloaked"]["structural_dom_hash"]

    v6 = rust_parity_payload["ipv6_prefix_vectors"]
    assert v6["v6_a"] == compute_ip_prefix_hash("2001:db8:1234:0001::1")
    assert v6["v6_b"] == compute_ip_prefix_hash("2001:db8:1234:0002::1")
    assert v6["v6_a"] == v6["v6_b"]
    assert v6["v6_other_48"] == compute_ip_prefix_hash("2001:db8:5678:0001::1")
    assert v6["v6_a"] != v6["v6_other_48"]

    py_missing_sf = compute_sybil_factors(
        [
            MinerObservation(uid=1, correctness=0.95, ip_prefix_hash=None),
            MinerObservation(uid=2, correctness=0.95, ip_prefix_hash=""),
            MinerObservation(uid=3, correctness=0.95, ip_prefix_hash="real_24"),
        ]
    )
    rust_missing_sf = {int(k): float(v) for k, v in rust_parity_payload["sybil_missing_prefix_vectors"].items()}
    assert rust_missing_sf[1] == pytest.approx(py_missing_sf[1]) == pytest.approx(0.5)
    assert rust_missing_sf[2] == pytest.approx(py_missing_sf[2]) == pytest.approx(0.5)
    assert rust_missing_sf[3] == pytest.approx(py_missing_sf[3]) == pytest.approx(1.0)

    py_ema = compute_epoch_ema(
        [
            MinerObservation(uid=1, correctness=0.95, ip_prefix_hash="p1", dom_hash="d1", region="APAC-ID"),
            MinerObservation(uid=99, correctness=0.95, ip_prefix_hash="p2", dom_hash="d1", region="APAC-ID"),
        ],
        previous_ema={1: 0.80},
        alpha=0.20,
    )
    rust_ema = {int(k): float(v) for k, v in rust_parity_payload["cold_start_ema_vectors"].items()}
    assert rust_ema[1] == pytest.approx(py_ema[1], abs=1e-6)
    assert rust_ema[99] == pytest.approx(py_ema[99], abs=1e-6)

    for vec in rust_parity_payload["phishing_lure_vectors"]:
        py_phish = analyze_phishing_lure_html(vec["url"], vec["domain"], vec["html"])
        assert py_phish.is_phishing is bool(vec["is_phishing"]), vec["label"]
        assert py_phish.risk_score == pytest.approx(float(vec["risk_score"]), abs=1e-6), vec["label"]
        assert py_phish.signals == vec["signals"], vec["label"]
    posing = {v["label"]: v["signals"] for v in rust_parity_payload["phishing_lure_vectors"]}
    assert posing["posing_saved_copy"] == ["posing:copied_page"]
    assert posing["posing_canonical"] == ["posing:claims_other_address"]
    assert posing["posing_lure_name"] == ["posing:lure_name_of_linked_site", "posing:wallet_prompt_on_lure_name"]
    assert posing["posing_brand_on_free_host"] == ["posing:brand_page_on_free_host"]
    assert posing["real_site_second_address"] == posing["real_site_numbered_mirror"] == []
    assert posing["real_article_about_a_brand"] == []
    assert (
        is_symmetric_static_web3_surface(
            "portal-moonpay-----cdn.gitbook.io",
            "https://portal-moonpay-----cdn.gitbook.io/",
            same_full_body=True,
            delta=0.0,
            base_status=200,
            reg_status=200,
            base_external_scripts=[],
            reg_external_scripts=[],
            signals=["brand_impersonation:moonpay"],
        )
        is False
    )


def test_rust_witness_output_verifies_in_python_with_and_without_epoch_id() -> None:
    import socket
    import time
    import httpx
    from scripts.servers.egress_witness_server import sign_witness_request
    from subnet.validator import verify_egress_witness

    rust_bin = _resolve_rust_binary()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])

    env = dict(os.environ)
    env["VANTAGE_WITNESS_SECRET"] = "cross-lang-witness-secret"
    env["VANTAGE_CALLER_HMAC_SECRET"] = "cross-lang-caller-secret"
    env["VANTAGE_WITNESS_EPOCH_SALT"] = "cross-lang-epoch-salt"
    env["VANTAGE_TRUST_X_FORWARDED_FOR"] = "1"
    env["VANTAGE_WITNESS_REGION"] = "APAC-ID"

    proc = subprocess.Popen(
        [str(rust_bin), "witness", "--host", "127.0.0.1", "--port", str(port)],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        base = f"http://127.0.0.1:{port}"
        deadline = time.monotonic() + 8.0
        ready = False
        while time.monotonic() < deadline:
            try:
                r = httpx.get(f"{base}/health", timeout=0.5)
                if r.status_code == 200:
                    ready = True
                    break
            except Exception:
                time.sleep(0.1)
        assert ready, "Rust vantage witness failed to become ready"

        # 1. epoch_id omitted (None) -> Python verify_egress_witness succeeds
        req_none = sign_witness_request(
            uid=15,
            hotkey="hk-rust-py-1",
            nonce="rust-py-none",
            secret="cross-lang-caller-secret",
        )
        r_none = httpx.post(
            f"{base}/witness",
            json=req_none,
            headers={"X-Forwarded-For": "114.124.200.12"},
            timeout=2.0,
        )
        assert r_none.status_code == 200, r_none.text
        att_none = r_none.json()["attestation"]
        assert "blinded_prefix_nullifier" not in att_none
        assert (
            verify_egress_witness(
                att_none,
                uid=15,
                expected_hotkey="hk-rust-py-1",
                nonce="rust-py-none",
                witness_secret="cross-lang-witness-secret",
            )
            == "114.124.200.12"
        )

        # 2. epoch_id=42 -> Python verify_egress_witness succeeds with blinded_prefix_nullifier
        req_ep = sign_witness_request(
            uid=15,
            hotkey="hk-rust-py-1",
            nonce="rust-py-ep42",
            secret="cross-lang-caller-secret",
        )
        req_ep["epoch_id"] = 42
        r_ep = httpx.post(
            f"{base}/witness",
            json=req_ep,
            headers={"X-Forwarded-For": "114.124.200.12"},
            timeout=2.0,
        )
        assert r_ep.status_code == 200, r_ep.text
        att_ep = r_ep.json()["attestation"]
        assert att_ep.get("blinded_prefix_nullifier")
        assert (
            verify_egress_witness(
                att_ep,
                uid=15,
                expected_hotkey="hk-rust-py-1",
                nonce="rust-py-ep42",
                witness_secret="cross-lang-witness-secret",
            )
            == "114.124.200.12"
        )
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()


def test_rust_hybrid_rtt_attestation_verifies_in_python_validator() -> None:
    import socket
    import time
    import httpx
    from scripts.servers.egress_witness_server import sign_witness_request
    from subnet.miner import BaseMiner
    from subnet.validator import (
        CTX_WITNESS_V1,
        BaseValidator,
        domain_bind_ed25519_msg,
        verify_rtt_attestation,
    )

    rust_bin = _resolve_rust_binary()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])

    env = dict(os.environ)
    env["VANTAGE_WITNESS_PQC_SEED_HEX"] = "33" * 32
    env["VANTAGE_CALLER_HMAC_SECRET"] = "cross-lang-rtt-caller-secret"
    env["VANTAGE_TRUST_X_FORWARDED_FOR"] = "1"
    env["VANTAGE_WITNESS_REGION"] = "APAC-ID"

    proc = subprocess.Popen(
        [str(rust_bin), "witness", "--host", "127.0.0.1", "--port", str(port)],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        base = f"http://127.0.0.1:{port}"
        deadline = time.monotonic() + 8.0
        ready = False
        while time.monotonic() < deadline:
            try:
                r = httpx.get(f"{base}/health", timeout=0.5)
                if r.status_code == 200:
                    ready = True
                    break
            except Exception:
                time.sleep(0.1)
        assert ready, "Rust vantage witness failed to become ready"

        init_req = sign_witness_request(
            uid=15,
            hotkey="hk-rust-py-rtt",
            nonce="rtt-init-nonce-1",
            secret="cross-lang-rtt-caller-secret",
        )
        r_init = httpx.post(
            f"{base}/rtt-challenge/init",
            json=init_req,
            headers={"X-Forwarded-For": "114.124.200.12"},
            timeout=2.0,
        )
        assert r_init.status_code == 200, r_init.text
        rtt_nonce = r_init.json()["nonce"]

        comp_req = sign_witness_request(
            uid=15,
            hotkey="hk-rust-py-rtt",
            nonce=rtt_nonce,
            secret="cross-lang-rtt-caller-secret",
        )
        comp_req["claimed_region"] = "APAC-ID"
        r_comp = httpx.post(
            f"{base}/rtt-challenge/complete",
            json=comp_req,
            headers={"X-Forwarded-For": "114.124.200.12"},
            timeout=2.0,
        )
        assert r_comp.status_code == 200, r_comp.text
        body = r_comp.json()
        att = body["attestation"]
        hsig = body["hybrid_signature"]
        hpk = body["hybrid_public_key"]

        # Domain-bound (CTX_WITNESS_V1) Ed25519 signature inside hybrid_signature verifies True
        assert (
            verify_rtt_attestation(
                att,
                hybrid_ed25519_signature=hsig["ed25519_sig_hex"],
                witness_ed25519_pk_hex=hpk["ed25519_pk_hex"],
            )
            is True
        )
        # Wrong-context (raw msg without CTX_WITNESS_V1) must fail
        assert (
            verify_rtt_attestation(
                att,
                ed25519_signature=hsig["ed25519_sig_hex"],
                witness_ed25519_pk_hex=hpk["ed25519_pk_hex"],
            )
            is False
        )
        # Tampered signature or wrong domain context digest fails
        bad_sig = ("00" if hsig["ed25519_sig_hex"][:2] != "00" else "ff") + hsig["ed25519_sig_hex"][2:]
        assert (
            verify_rtt_attestation(
                att,
                hybrid_ed25519_signature=bad_sig,
                witness_ed25519_pk_hex=hpk["ed25519_pk_hex"],
            )
            is False
        )
        assert domain_bind_ed25519_msg(b"abc", CTX_WITNESS_V1) != domain_bind_ed25519_msg(
            b"abc", b"wrong.ctx"
        )

        # End-to-end BaseValidator.default_scorer validates Rust HybridKeypair RTT attestation (geo_score == 1.0)
        kp_miner = Ed25519Keypair.generate()
        miner = BaseMiner(uid=15, region="APAC-ID", keypair=kp_miner)
        val = BaseValidator(allow_unverified_geo=True)
        val.mark_geo_verified(15, "APAC-ID")
        val.witness_rtt_pubkeys[att["anchor_id"]] = hpk["ed25519_pk_hex"]
        val._axon_observed_ips[15] = "114.124.200.12"

        clean_html = "<!doctype html><html><head><title>App</title></head><body><p>Clean</p></body></html>"
        dom_hash = analyze_html(clean_html).dom_hash
        chal = val.build_challenge("https://example.org/", target_region="APAC-ID", probe_tier="tier1_fast")
        att_for_miner = dict(att)
        att_for_miner["hotkey"] = kp_miner.hotkey
        # Re-sign attestation bound to miner hotkey via second RTT challenge
        init_req2 = sign_witness_request(
            uid=15,
            hotkey=kp_miner.hotkey,
            nonce="rtt-init-nonce-2",
            secret="cross-lang-rtt-caller-secret",
        )
        r_init2 = httpx.post(
            f"{base}/rtt-challenge/init",
            json=init_req2,
            headers={"X-Forwarded-For": "114.124.200.12"},
            timeout=2.0,
        )
        assert r_init2.status_code == 200, r_init2.text
        rtt_nonce2 = r_init2.json()["nonce"]
        comp_req2 = sign_witness_request(
            uid=15,
            hotkey=kp_miner.hotkey,
            nonce=rtt_nonce2,
            secret="cross-lang-rtt-caller-secret",
        )
        comp_req2["claimed_region"] = "APAC-ID"
        r_comp2 = httpx.post(
            f"{base}/rtt-challenge/complete",
            json=comp_req2,
            headers={"X-Forwarded-For": "114.124.200.12"},
            timeout=2.0,
        )
        assert r_comp2.status_code == 200, r_comp2.text
        body2 = r_comp2.json()
        att2 = body2["attestation"]
        hsig2 = body2["hybrid_signature"]

        resp = miner.handle(
            VantageProbeSynapse.from_dict(chal.to_dict()),
            worker_fn=lambda _s: {
                "dom_hash": dom_hash,
                "status_class": "clean",
                "drainer_signals": [],
                "cloaking_delta": 0.0,
                "status_code": 200,
                "redirect_chain": [],
                "evidence_html": clean_html,
                "rpc_calls": [],
                "rtt_attestation": att2,
                "rtt_hybrid_signature": hsig2,
            },
        )
        obs = val.default_scorer(resp, expected_uid=15, expected_hotkey=kp_miner.hotkey)
        assert obs.evidence_valid is True
        assert obs.geo_score == 1.0

        # Tampered hybrid_signature in BaseValidator yields geo_score == 0.0
        chal_bad = val.build_challenge("https://example.org/", target_region="APAC-ID", probe_tier="tier1_fast")
        bad_hsig2 = {
            "ed25519_sig_hex": ("00" if hsig2["ed25519_sig_hex"][:2] != "00" else "ff")
            + hsig2["ed25519_sig_hex"][2:],
            "mldsa65_sig_hex": hsig2["mldsa65_sig_hex"],
        }
        resp_bad = miner.handle(
            VantageProbeSynapse.from_dict(chal_bad.to_dict()),
            worker_fn=lambda _s: {
                "dom_hash": dom_hash,
                "status_class": "clean",
                "drainer_signals": [],
                "cloaking_delta": 0.0,
                "status_code": 200,
                "redirect_chain": [],
                "evidence_html": clean_html,
                "rpc_calls": [],
                "rtt_attestation": att2,
                "rtt_hybrid_signature": bad_hsig2,
            },
        )
        obs_bad = val.default_scorer(resp_bad, expected_uid=15, expected_hotkey=kp_miner.hotkey)
        assert obs_bad.geo_score == 0.0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()


def test_python_validator_enforces_full_mldsa65_via_rust_cli_bridge() -> None:
    """Real cross-language FIPS 204 ML-DSA-65 + Ed25519 bridge verification via `vantage verify-hybrid`."""
    import socket
    import time
    import httpx
    from scripts.servers.egress_witness_server import sign_witness_request
    from subnet.ed25519_pure import Ed25519Keypair
    from subnet.validator import BaseValidator, canonical_rtt_attestation_bytes

    rust_bin = _resolve_rust_binary()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])

    env = dict(os.environ)
    env["VANTAGE_WITNESS_PQC_SEED_HEX"] = "55" * 32
    env["VANTAGE_CALLER_HMAC_SECRET"] = "bridge-pqc-secret"
    env["VANTAGE_TRUST_X_FORWARDED_FOR"] = "1"
    env["VANTAGE_WITNESS_REGION"] = "APAC-ID"

    proc = subprocess.Popen(
        [str(rust_bin), "witness", "--host", "127.0.0.1", "--port", str(port)],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        base = f"http://127.0.0.1:{port}"
        deadline = time.monotonic() + 8.0
        ready = False
        while time.monotonic() < deadline:
            try:
                if httpx.get(f"{base}/health", timeout=0.5).status_code == 200:
                    ready = True
                    break
            except Exception:
                time.sleep(0.1)
        assert ready, "Rust witness server did not start"

        kp_miner = Ed25519Keypair.generate()
        init_req = sign_witness_request(
            uid=21,
            hotkey=kp_miner.hotkey,
            nonce="bridge-init-1",
            secret="bridge-pqc-secret",
        )
        r_init = httpx.post(
            f"{base}/rtt-challenge/init",
            json=init_req,
            headers={"X-Forwarded-For": "114.124.200.12"},
            timeout=2.0,
        )
        assert r_init.status_code == 200
        comp_req = sign_witness_request(
            uid=21,
            hotkey=kp_miner.hotkey,
            nonce=r_init.json()["nonce"],
            secret="bridge-pqc-secret",
        )
        comp_req["claimed_region"] = "APAC-ID"
        r_comp = httpx.post(
            f"{base}/rtt-challenge/complete",
            json=comp_req,
            headers={"X-Forwarded-For": "114.124.200.12"},
            timeout=2.0,
        )
        assert r_comp.status_code == 200
        body = r_comp.json()
        att = body["attestation"]
        hsig = body["hybrid_signature"]
        hpk = body["hybrid_public_key"]

        from subnet.pqc_bridge import verify_hybrid_signature

        msg = canonical_rtt_attestation_bytes(att)
        assert (
            verify_hybrid_signature(
                hpk,
                msg,
                hsig,
                require_full_mldsa65=True,
                rust_bin=str(rust_bin),
            )
            is True
        )

        # Flip 1 hex nibble ONLY in mldsa65_sig_hex (leaving ed25519_sig_hex intact!) -> MUST FAIL
        bad_mldsa_sig = {
            "ed25519_sig_hex": hsig["ed25519_sig_hex"],
            "mldsa65_sig_hex": ("00" if hsig["mldsa65_sig_hex"][:2] != "00" else "ff")
            + hsig["mldsa65_sig_hex"][2:],
        }
        assert (
            verify_hybrid_signature(
                hpk,
                msg,
                bad_mldsa_sig,
                require_full_mldsa65=True,
                rust_bin=str(rust_bin),
            )
            is False
        )

        # Strict BaseValidator accepts valid ML-DSA-65 + Ed25519 RTT attestation and rejects tampered ML-DSA-65
        val = BaseValidator(
            allow_unverified_geo=True,
            strict_hybrid_pqc=True,
            rust_bin=str(rust_bin),
        )
        val.mark_geo_verified(21, "APAC-ID")
        val.witness_hybrid_pubkeys[att["anchor_id"]] = hpk
        val._axon_observed_ips[21] = "114.124.200.12"
        assert (
            val._verify_result_rtt_attestation(
                {"rtt_attestation": att, "rtt_hybrid_signature": hsig},
                bound_uid=21,
                expected_hotkey=kp_miner.hotkey,
                syn_signer_hotkey=kp_miner.hotkey,
            )
            is not None
        )
        assert (
            val._verify_result_rtt_attestation(
                {"rtt_attestation": att, "rtt_hybrid_signature": bad_mldsa_sig},
                bound_uid=21,
                expected_hotkey=kp_miner.hotkey,
                syn_signer_hotkey=kp_miner.hotkey,
            )
            is None
        )
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()
