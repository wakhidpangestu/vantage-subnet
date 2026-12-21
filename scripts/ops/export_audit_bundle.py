"""Reproducible local verification and audit bundle exporter for Vantage."""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any, Dict, Optional

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import httpx  # noqa: E402

from scripts.servers.canary_server import app as canary_app, create_canary_app  # noqa: E402
from subnet.detector.drainer_parser import (  # noqa: E402
    CLOAKING_PATTERNS,
    DRAINER_PATTERNS,
    analyze_html,
    compute_cloaking_delta,
)
from subnet.prober.http_prober import SSRFBlockedError, safe_fetch, validate_public_host  # noqa: E402
from subnet.reward import WEIGHT_UNITS, MinerObservation, compute_epoch_weights  # noqa: E402

CANARY_URL = "http://127.0.0.1:8090/"
CANARY_PORT = 8090


def _verify_canary_geo_cloaking() -> Dict[str, Any]:
    # Local offline demo only: header-driven routes with no beacon_secret (cannot mint beacons).
    transport = httpx.ASGITransport(app=create_canary_app(allow_legacy_header_mode=True))

    async def _run() -> tuple[Any, Any]:
        us_probe = await safe_fetch(
            CANARY_URL,
            headers={"X-Vantage-Region": "US-DC"},
            transport=transport,
            allow_loopback_ports=(CANARY_PORT,),
        )
        apac_probe = await safe_fetch(
            CANARY_URL,
            headers={"X-Vantage-Region": "APAC-ID"},
            transport=transport,
            allow_loopback_ports=(CANARY_PORT,),
        )
        return us_probe, apac_probe

    us_probe, apac_probe = asyncio.run(_run())
    us_analysis = analyze_html(us_probe.text)
    apac_analysis = analyze_html(apac_probe.text)
    delta = compute_cloaking_delta(
        us_probe.text,
        apac_probe.text,
        base_status=us_probe.status_code,
        reg_status=apac_probe.status_code,
    )

    passed = (
        us_probe.status_code == 200
        and apac_probe.status_code == 200
        and us_probe.body_sha256 != apac_probe.body_sha256
        and not us_analysis.is_malicious
        and apac_analysis.is_malicious
        and delta > 0.0
    )
    return {
        "passed": passed,
        "us_dom_sha256": us_probe.body_sha256,
        "apac_dom_sha256": apac_probe.body_sha256,
        "cloaking_delta": delta,
        "us_malicious": us_analysis.is_malicious,
        "apac_malicious": apac_analysis.is_malicious,
        "apac_signals": apac_analysis.signals,
    }


def _verify_yuma_incentive_weights() -> Dict[str, Any]:
    observations = [
        MinerObservation(
            uid=1,
            correctness=1.0,
            geo_score=1.0,
            discovery_novelty=0.8,
            evidence_quality=1.0,
            latency_ms=1100.0,
            asn_tier="residential",
            ip_prefix_hash="pref_res_1",
            dom_hash="dom_apac",
            region="APAC-ID",
        ),
        MinerObservation(
            uid=2,
            correctness=1.0,
            geo_score=1.0,
            discovery_novelty=0.5,
            evidence_quality=1.0,
            latency_ms=500.0,
            asn_tier="datacenter",
            ip_prefix_hash="pref_dc_2",
            dom_hash="dom_apac",
            region="APAC-ID",
        ),
        MinerObservation(
            uid=3,
            correctness=1.0,
            geo_score=1.0,
            discovery_novelty=0.5,
            evidence_quality=1.0,
            latency_ms=1200.0,
            asn_tier="residential",
            ip_prefix_hash="pref_sybil_clone",
            dom_hash="dom_apac",
            region="APAC-ID",
        ),
        MinerObservation(
            uid=4,
            correctness=1.0,
            geo_score=1.0,
            discovery_novelty=0.5,
            evidence_quality=1.0,
            latency_ms=1200.0,
            asn_tier="residential",
            ip_prefix_hash="pref_sybil_clone",
            dom_hash="dom_apac",
            region="APAC-ID",
        ),
        MinerObservation(
            uid=5,
            correctness=1.0,
            geo_score=1.0,
            latency_ms=900.0,
            canary_passed=False,
            asn_tier="residential",
            ip_prefix_hash="pref_bad_5",
            dom_hash="dom_apac",
            region="APAC-ID",
        ),
    ]
    weights = compute_epoch_weights(observations)
    weight_units_sum = sum(int(round(w * WEIGHT_UNITS)) for w in weights.values())
    weight_sum = round(sum(weights.values()), 9)
    passed = (
        weight_units_sum == WEIGHT_UNITS
        and abs(sum(weights.values()) - 1.0) <= 1e-9
        and weights[1] > weights[2] > 0.0
        and weights[1] > weights[3]
        and weights[5] == 0.0
    )
    return {
        "passed": passed,
        "weights": {str(uid): val for uid, val in weights.items()},
        "weight_sum": weight_sum,
        "weight_units_sum": weight_units_sum,
        "expected_weight_units": WEIGHT_UNITS,
    }


def _verify_anti_ssrf_guardrails() -> Dict[str, Any]:
    transport = httpx.ASGITransport(app=canary_app)

    async def _loopback_blocked() -> bool:
        try:
            await safe_fetch(CANARY_URL, transport=transport)
        except SSRFBlockedError:
            return True
        return False

    def _host_blocked(url: str) -> bool:
        try:
            validate_public_host(url)
        except SSRFBlockedError:
            return True
        return False

    loopback_default_blocked = asyncio.run(_loopback_blocked())
    metadata_ip_blocked = _host_blocked("http://169.254.169.254/latest/meta-data/")
    file_scheme_blocked = _host_blocked("file:///etc/passwd")
    passed = loopback_default_blocked and metadata_ip_blocked and file_scheme_blocked
    return {
        "passed": passed,
        "loopback_default_blocked": loopback_default_blocked,
        "metadata_ip_blocked": metadata_ip_blocked,
        "file_scheme_blocked": file_scheme_blocked,
    }


def _verify_drainer_signatures(canary_signals: list[str]) -> Dict[str, Any]:
    drainer_names = list(DRAINER_PATTERNS.keys())
    cloaking_names = list(CLOAKING_PATTERNS.keys())
    passed = len(drainer_names) > 0 and len(canary_signals) >= 3
    return {
        "passed": passed,
        "drainer_pattern_count": len(drainer_names),
        "cloaking_pattern_count": len(cloaking_names),
        "total_signature_count": len(drainer_names) + len(cloaking_names),
        "drainer_patterns": drainer_names,
        "cloaking_patterns": cloaking_names,
        "detected_canary_signals": canary_signals,
    }


def _evaluate_honesty_flags(evidence_path: Optional[Path]) -> tuple[bool, bool]:
    if evidence_path is None:
        return False, False
    data = json.loads(evidence_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return False, False
    has_netuid = data.get("netuid") is not None
    has_extrinsic = bool(data.get("extrinsic_hash"))
    explicit_testnet = data.get("live_testnet_verified") is True
    harness_testnet = (
        data.get("status") == "succeeded"
        and data.get("network") == "test"
        and data.get("weight_included") is True
    )
    disqualified = (
        data.get("network") == "local"
        or data.get("weight_included") is False
    )
    live_testnet = bool(not disqualified and has_netuid and has_extrinsic and (explicit_testnet or harness_testnet))
    multi_region = bool(
        data.get("multi_region_independent") is True
        and isinstance(data.get("regions"), list)
        and len(set(data["regions"])) >= 2
    )
    return live_testnet, multi_region


def build_audit_bundle(evidence_path: Optional[Path] = None) -> Dict[str, Any]:
    """Run local verification checks and return a structured JSON audit bundle."""
    canary_check = _verify_canary_geo_cloaking()
    yuma_check = _verify_yuma_incentive_weights()
    ssrf_check = _verify_anti_ssrf_guardrails()
    drainer_check = _verify_drainer_signatures(canary_check["apac_signals"])

    checks = {
        "canary_geo_cloaking": canary_check,
        "yuma_incentive_weights": yuma_check,
        "anti_ssrf_guardrails": ssrf_check,
        "drainer_signatures": drainer_check,
    }
    overall_passed = all(bool(item["passed"]) for item in checks.values())
    live_testnet_verified, multi_region_independent = _evaluate_honesty_flags(evidence_path)

    return {
        "schema_version": "1.0.0",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "verification_scope": "local_reproducible_only",
        "live_testnet_verified": live_testnet_verified,
        "multi_region_independent": multi_region_independent,
        "overall_passed": overall_passed,
        "checks": checks,
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Export Vantage local verification audit bundle.")
    parser.add_argument("--out", type=Path, default=None, help="Optional JSON output file path.")
    parser.add_argument(
        "--evidence",
        type=Path,
        default=None,
        help="Optional real testnet/multi-region evidence JSON file.",
    )
    args = parser.parse_args(argv)

    bundle = build_audit_bundle(evidence_path=args.evidence)
    payload = json.dumps(bundle, indent=2)

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(payload + "\n", encoding="utf-8")
    else:
        print(payload)

    return 0 if bundle["overall_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
