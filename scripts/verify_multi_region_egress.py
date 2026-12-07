"""Multi-region egress witness verifier for Vantage Phase 3 Checkpoint #2."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

import httpx

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.egress_witness_server import sign_witness_request  # noqa: E402
from subnet.asn_verifier import _parse_public_ip  # noqa: E402
from subnet.protocol import BT_KEYPAIR_CLS  # noqa: E402
from subnet.validator import compute_ip_prefix_hash, verify_egress_witness  # noqa: E402


def parse_witness_specs(raw: str) -> List[Tuple[str, str]]:
    """Parse comma-separated `REGION=URL` witness specifications."""
    specs: List[Tuple[str, str]] = []
    seen_regions: set[str] = set()
    for item in (raw or "").split(","):
        cleaned = item.strip()
        if not cleaned:
            continue
        if "=" not in cleaned:
            raise ValueError(f"Invalid witness spec {cleaned!r}; expected REGION=URL")
        region_raw, url_raw = cleaned.split("=", 1)
        region = region_raw.strip().upper()
        url = url_raw.strip().rstrip("/")
        if not region:
            raise ValueError(f"Empty region in witness spec {cleaned!r}")
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"Invalid witness URL {url!r} for region {region}")
        if region in seen_regions:
            raise ValueError(f"Duplicate region {region!r} in witness specs")
        seen_regions.add(region)
        specs.append((region, url))
    if not specs:
        raise ValueError("At least one REGION=URL witness specification is required")
    return specs


def _load_keypair_from_wallet(
    *,
    wallet_name: Optional[str],
    wallet_hotkey: str,
    wallet_path: Optional[str],
) -> Any:
    if not wallet_name:
        return None
    from subnet.protocol import HAS_BITTENSOR, bt

    if not HAS_BITTENSOR or bt is None:
        raise RuntimeError("bittensor SDK is required when loading --wallet-name")
    kwargs: Dict[str, Any] = {"name": wallet_name, "hotkey": wallet_hotkey}
    if wallet_path:
        kwargs["path"] = wallet_path
    wallet = bt.Wallet(**kwargs)
    return wallet.hotkey


def verify_multi_region_egress(
    *,
    witnesses: Sequence[Tuple[str, str]],
    uid: int = 1,
    hotkey: Optional[str] = None,
    caller_keypair: Any = None,
    caller_secret: Optional[bytes | str] = None,
    witness_secret: Optional[bytes | str] = None,
    witness_keypair: Any = None,
    witness_keypairs: Optional[Dict[str, Any]] = None,
    min_regions: int = 2,
    timeout_s: float = 10.0,
    client: Optional[httpx.Client] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Query regional egress witness endpoints and verify distinct public egress IPs."""
    eff_hotkey = (hotkey or getattr(caller_keypair, "ss58_address", "") or "").strip()
    base_meta = {
        "uid": int(uid),
        "hotkey": eff_hotkey or None,
        "min_regions": int(min_regions),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }

    if len(witnesses) < int(min_regions):
        return 2, {
            **base_meta,
            "status": "blocked",
            "blocker": "INSUFFICIENT_WITNESS_ENDPOINTS",
            "detail": f"Configured {len(witnesses)} witness(es), need at least {min_regions}.",
            "egress_verified": False,
            "multi_region_independent": False,
            "regions_verified": [],
            "distinct_public_ips": [],
            "distinct_prefix_hashes": [],
            "results": [],
        }

    if not eff_hotkey:
        return 2, {
            **base_meta,
            "status": "blocked",
            "blocker": "MISSING_CALLER_HOTKEY",
            "detail": "Caller hotkey (--hotkey or --wallet-name) is required.",
            "egress_verified": False,
            "multi_region_independent": False,
            "regions_verified": [],
            "distinct_public_ips": [],
            "distinct_prefix_hashes": [],
            "results": [],
        }

    if caller_keypair is None and not caller_secret:
        return 2, {
            **base_meta,
            "status": "blocked",
            "blocker": "MISSING_CALLER_CREDENTIALS",
            "detail": "Caller keypair or VANTAGE_CALLER_HMAC_SECRET is required to authenticate to witnesses.",
            "egress_verified": False,
            "multi_region_independent": False,
            "regions_verified": [],
            "distinct_public_ips": [],
            "distinct_prefix_hashes": [],
            "results": [],
        }

    if witness_secret is None and witness_keypair is None and not witness_keypairs:
        return 2, {
            **base_meta,
            "status": "blocked",
            "blocker": "MISSING_WITNESS_VERIFIER",
            "detail": "Witness verification keypair (--witness-ss58) or VANTAGE_WITNESS_SECRET is required.",
            "egress_verified": False,
            "multi_region_independent": False,
            "regions_verified": [],
            "distinct_public_ips": [],
            "distinct_prefix_hashes": [],
            "results": [],
        }

    owns_client = client is None
    http = client if client is not None else httpx.Client(timeout=timeout_s)
    results: List[Dict[str, Any]] = []

    try:
        for region, base_url in witnesses:
            entry: Dict[str, Any] = {
                "region": region,
                "url": base_url,
                "verified": False,
                "error": None,
                "egress_ip": None,
                "ip_prefix_hash": None,
                "effective_asn_tier": None,
                "witness_region": None,
                "sig_scheme": None,
            }
            try:
                health_resp = http.get(f"{base_url}/health")
                if health_resp.status_code != 200:
                    entry["error"] = f"HEALTH_HTTP_{health_resp.status_code}"
                    results.append(entry)
                    continue
                health_data = health_resp.json()
                if not isinstance(health_data, dict) or health_data.get("status") != "ok":
                    entry["error"] = "HEALTH_NOT_OK"
                    results.append(entry)
                    continue
                if not health_data.get("signing_configured"):
                    entry["error"] = "WITNESS_SIGNING_NOT_CONFIGURED"
                    results.append(entry)
                    continue
                reported_region = str(health_data.get("region") or "").strip().upper()
                entry["witness_region"] = reported_region or None
                if reported_region and reported_region not in (region, "GLOBAL"):
                    entry["error"] = f"REGION_MISMATCH:{reported_region}"
                    results.append(entry)
                    continue

                nonce = secrets.token_hex(16)
                req_payload = sign_witness_request(
                    uid=int(uid),
                    hotkey=eff_hotkey,
                    nonce=nonce,
                    keypair=caller_keypair,
                    secret=caller_secret,
                )
                wit_resp = http.post(f"{base_url}/witness", json=req_payload)
                if wit_resp.status_code != 200:
                    entry["error"] = f"WITNESS_HTTP_{wit_resp.status_code}"
                    results.append(entry)
                    continue
                wit_data = wit_resp.json()
                if not isinstance(wit_data, dict):
                    entry["error"] = "INVALID_WITNESS_JSON"
                    results.append(entry)
                    continue

                att = wit_data.get("attestation") if isinstance(wit_data.get("attestation"), dict) else wit_data
                reg_kp = (witness_keypairs or {}).get(region) or witness_keypair
                verified_ip = verify_egress_witness(
                    att,
                    uid=int(uid),
                    expected_hotkey=eff_hotkey,
                    nonce=nonce,
                    witness_secret=witness_secret,
                    witness_keypair=reg_kp,
                )
                if not verified_ip:
                    entry["error"] = "INVALID_WITNESS_SIGNATURE"
                    results.append(entry)
                    continue

                public_addr = _parse_public_ip(verified_ip)
                if public_addr is None:
                    entry["error"] = f"NON_PUBLIC_EGRESS_IP:{verified_ip}"
                    entry["egress_ip"] = verified_ip
                    results.append(entry)
                    continue

                norm_ip = str(public_addr)
                entry["verified"] = True
                entry["egress_ip"] = norm_ip
                entry["ip_prefix_hash"] = compute_ip_prefix_hash(norm_ip)
                entry["effective_asn_tier"] = wit_data.get("effective_asn_tier")
                entry["sig_scheme"] = att.get("sig_scheme")
                entry["observed_at_ts"] = att.get("observed_at_ts")
                results.append(entry)
            except Exception as exc:
                entry["error"] = f"{type(exc).__name__}: {exc}"
                results.append(entry)
    finally:
        if owns_client:
            http.close()

    verified_rows = [r for r in results if r["verified"]]
    unique_ips = sorted({str(r["egress_ip"]) for r in verified_rows if r["egress_ip"]})
    unique_prefixes = sorted({str(r["ip_prefix_hash"]) for r in verified_rows if r["ip_prefix_hash"]})
    verified_regions = [str(r["region"]) for r in verified_rows]

    blocker: Optional[str] = None
    detail: Optional[str] = None
    if len(verified_rows) < len(witnesses):
        failed = [f"{r['region']}({r['error']})" for r in results if not r["verified"]]
        blocker = "WITNESS_VERIFICATION_FAILED"
        detail = f"Failed witness verification on: {', '.join(failed)}"
    elif len(verified_rows) < int(min_regions):
        blocker = "INSUFFICIENT_VERIFIED_REGIONS"
        detail = f"Verified {len(verified_rows)} region(s), need at least {min_regions}."
    elif len(unique_ips) < len(verified_rows):
        blocker = "DUPLICATE_EGRESS_IP"
        detail = f"Multiple regions attested identical egress IP(s): {unique_ips}"
    elif len(unique_prefixes) < int(min_regions):
        blocker = "DUPLICATE_SUBNET_PREFIX"
        detail = f"Verified regions did not yield {min_regions} distinct /24 (/48) prefixes."

    ok = blocker is None
    report = {
        **base_meta,
        "status": "succeeded" if ok else "blocked",
        "blocker": blocker,
        "detail": detail,
        "egress_verified": ok,
        "multi_region_independent": ok,
        "regions_verified": verified_regions,
        "distinct_public_ips": unique_ips,
        "distinct_prefix_hashes": unique_prefixes,
        "results": results,
    }
    return (0 if ok else 2), report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verify_multi_region_egress",
        description="Verify 2-3 regional Vantage egress witnesses and export egress_proof.json.",
    )
    parser.add_argument(
        "--witnesses",
        default=os.getenv("VANTAGE_WITNESS_URLS", ""),
        help="Comma-separated REGION=URL list, e.g. APAC-SG=https://w1,EU-DE=https://w2",
    )
    parser.add_argument("--uid", type=int, default=int(os.getenv("VANTAGE_MINER_UID", "1")))
    parser.add_argument("--hotkey", default=os.getenv("VANTAGE_MINER_HOTKEY", ""))
    parser.add_argument("--wallet-name", default=None)
    parser.add_argument("--wallet-hotkey", default="default")
    parser.add_argument("--wallet-path", default=None)
    parser.add_argument(
        "--caller-secret",
        default=os.getenv("VANTAGE_CALLER_HMAC_SECRET") or os.getenv("VANTAGE_HMAC_SECRET"),
    )
    parser.add_argument("--witness-secret", default=os.getenv("VANTAGE_WITNESS_SECRET"))
    parser.add_argument(
        "--witness-ss58",
        default=os.getenv("VANTAGE_WITNESS_SS58", ""),
        help="Optional witness SS58 public key for sr25519/ed25519 attestation verification.",
    )
    parser.add_argument("--min-regions", type=int, default=2)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--out", type=Path, default=None)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        specs = parse_witness_specs(args.witnesses)
    except ValueError as exc:
        report = {
            "status": "blocked",
            "blocker": "INVALID_WITNESS_SPEC",
            "detail": str(exc),
            "egress_verified": False,
            "multi_region_independent": False,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        }
        serialized = json.dumps(report, indent=2)
        if args.out is not None:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(serialized + "\n", encoding="utf-8")
        print(serialized, flush=True)
        return 2

    caller_kp = None
    if args.wallet_name:
        caller_kp = _load_keypair_from_wallet(
            wallet_name=args.wallet_name,
            wallet_hotkey=args.wallet_hotkey,
            wallet_path=args.wallet_path,
        )

    witness_kp = None
    if args.witness_ss58 and BT_KEYPAIR_CLS is not None:
        witness_kp = BT_KEYPAIR_CLS(ss58_address=args.witness_ss58.strip())

    code, report = verify_multi_region_egress(
        witnesses=specs,
        uid=args.uid,
        hotkey=args.hotkey or None,
        caller_keypair=caller_kp,
        caller_secret=args.caller_secret,
        witness_secret=args.witness_secret,
        witness_keypair=witness_kp,
        min_regions=args.min_regions,
        timeout_s=args.timeout,
    )
    serialized = json.dumps(report, indent=2)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(serialized + "\n", encoding="utf-8")
    print(serialized, flush=True)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
