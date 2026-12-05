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

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from api.registry_bridge import (  # noqa: E402
    build_registry_commitment,
    compute_domain_hash,
    compute_report_id,
    encode_is_domain_flagged_call,
    keccak256,
    keccak256_hex,
)
from subnet.asn_verifier import (  # noqa: E402
    DATACENTER_ASNS,
    classify_miner_asn_tier,
    normalize_asn,
)
from subnet.detector.drainer_parser import compute_cloaking_delta  # noqa: E402
from subnet.reward import MinerObservation, compute_epoch_weights  # noqa: E402
from subnet.validator import _normalise_weight_vector  # noqa: E402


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
