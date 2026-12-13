"""Multi-region egress witness verifier for Vantage Phase 3 Checkpoint #2."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

import httpx

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.servers.egress_witness_server import sign_witness_request  # noqa: E402
from subnet.asn_verifier import _parse_public_ip  # noqa: E402
from subnet.protocol import HAS_BITTENSOR, PinnedSr25519PublicKey  # noqa: E402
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
                if not reported_region or reported_region == "GLOBAL" or reported_region != region:
                    entry["error"] = f"REGION_MISMATCH:{reported_region or 'MISSING'}"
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


def parse_ssh_ring_specs(raw: str) -> List[Tuple[str, str, str]]:
    """Parse comma-separated `REGION=USER@HOST[:PORT]` specs into `(region, ssh_target, witness_url)`."""
    specs: List[Tuple[str, str, str]] = []
    seen_regions: set[str] = set()
    for item in (raw or "").split(","):
        cleaned = item.strip()
        if not cleaned:
            continue
        if "=" not in cleaned:
            raise ValueError(f"Invalid ssh-ring spec {cleaned!r}; expected REGION=USER@HOST[:WITNESS_PORT]")
        region_raw, target_raw = cleaned.split("=", 1)
        region = region_raw.strip().upper()
        target = target_raw.strip()
        if not region or not target:
            raise ValueError(f"Empty region or target in ssh-ring spec {cleaned!r}")
        if region in seen_regions:
            raise ValueError(f"Duplicate region {region!r} in ssh-ring specs")
        seen_regions.add(region)

        user_host, _, port_str = target.rpartition(":")
        if user_host and port_str.isdigit():
            ssh_target = user_host
            witness_port = int(port_str)
        else:
            ssh_target = target
            witness_port = 8790

        host_only = ssh_target.rsplit("@", 1)[-1].strip()
        if not host_only:
            raise ValueError(f"Invalid host in ssh-ring spec {cleaned!r}")
        witness_url = f"http://{host_only}:{witness_port}"
        specs.append((region, ssh_target, witness_url))
    if len(specs) < 2:
        raise ValueError("At least 2 distinct REGION=USER@HOST[:PORT] entries are required for --ssh-ring")
    return specs


def request_single_witness_attestation(
    *,
    region: str,
    witness_url: str,
    uid: int = 1,
    hotkey: Optional[str] = None,
    caller_keypair: Any = None,
    caller_secret: Optional[bytes | str] = None,
    timeout_s: float = 10.0,
    client: Optional[httpx.Client] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Request one signed witness attestation from a peer regional witness endpoint."""
    eff_region = (region or "").strip().upper()
    base_url = (witness_url or "").strip().rstrip("/")
    eff_hotkey = (hotkey or getattr(caller_keypair, "ss58_address", "") or "").strip()
    if not eff_region:
        return 2, {"status": "blocked", "blocker": "MISSING_REGION", "detail": "--region is required"}
    if not base_url:
        return 2, {"status": "blocked", "blocker": "MISSING_WITNESS_URL", "detail": "--witness-url is required"}
    if not eff_hotkey:
        return 2, {"status": "blocked", "blocker": "MISSING_CALLER_HOTKEY", "detail": "--hotkey is required"}
    if caller_keypair is None and not caller_secret:
        return 2, {"status": "blocked", "blocker": "MISSING_CALLER_CREDENTIALS", "detail": "caller secret/keypair required"}

    owns_client = client is None
    http = client if client is not None else httpx.Client(timeout=timeout_s)
    try:
        health_resp = http.get(f"{base_url}/health")
        if health_resp.status_code != 200:
            return 2, {"status": "blocked", "blocker": f"HEALTH_HTTP_{health_resp.status_code}", "caller_region": eff_region, "witness_url": base_url}
        health_data = health_resp.json()
        witness_region = str(health_data.get("region") or "").strip().upper() or None
        if not witness_region or witness_region == "GLOBAL":
            return 2, {
                "status": "blocked",
                "blocker": "WITNESS_REGION_GLOBAL_OR_MISSING",
                "detail": f"Witness at {base_url} reported invalid region {witness_region!r}; named region required.",
                "caller_region": eff_region,
                "witness_url": base_url,
            }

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
            return 2, {
                "status": "blocked",
                "blocker": f"WITNESS_HTTP_{wit_resp.status_code}",
                "detail": wit_resp.text[:300],
                "caller_region": eff_region,
                "witness_url": base_url,
            }
        wit_data = wit_resp.json()
        att = wit_data.get("attestation") if isinstance(wit_data.get("attestation"), dict) else wit_data
        return 0, {
            "caller_region": eff_region,
            "witness_url": base_url,
            "witness_region": witness_region,
            "uid": int(uid),
            "hotkey": eff_hotkey,
            "nonce": nonce,
            "attestation": att,
            "effective_asn_tier": wit_data.get("effective_asn_tier"),
            "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        }
    except Exception as exc:
        return 2, {
            "status": "blocked",
            "blocker": f"{type(exc).__name__}",
            "detail": str(exc),
            "caller_region": eff_region,
            "witness_url": base_url,
        }
    finally:
        if owns_client:
            http.close()


def verify_attestation_records(
    records: Sequence[Dict[str, Any]],
    *,
    witness_secret: Optional[bytes | str] = None,
    witness_keypair: Any = None,
    witness_keypairs: Optional[Dict[str, Any]] = None,
    min_regions: int = 2,
) -> Tuple[int, Dict[str, Any]]:
    """Verify pre-collected peer-witnessed regional attestations into egress_proof.json format."""
    first_uid = int(records[0].get("uid", 1)) if records else 1
    first_hk = str(records[0].get("hotkey") or "").strip() if records else None
    base_meta = {
        "uid": first_uid,
        "hotkey": first_hk or None,
        "min_regions": int(min_regions),
        "verification_mode": "cross_region_peer_ring",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    if len(records) < int(min_regions):
        return 2, {
            **base_meta,
            "status": "blocked",
            "blocker": "INSUFFICIENT_WITNESS_ENDPOINTS",
            "detail": f"Received {len(records)} attestation(s), need at least {min_regions}.",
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

    results: List[Dict[str, Any]] = []
    seen_regions: set[str] = set()
    for rec in records:
        region = str(rec.get("caller_region") or rec.get("region") or "").strip().upper()
        w_url = str(rec.get("witness_url") or rec.get("url") or "").strip()
        w_region = str(rec.get("witness_region") or "").strip().upper() or None
        uid = int(rec.get("uid", first_uid))
        hotkey = str(rec.get("hotkey") or first_hk or "").strip()
        nonce = str(rec.get("nonce") or "").strip()
        att = rec.get("attestation") if isinstance(rec.get("attestation"), dict) else None
        entry: Dict[str, Any] = {
            "region": region or "UNKNOWN",
            "url": w_url,
            "witness_region": w_region,
            "verified": False,
            "error": None,
            "egress_ip": None,
            "ip_prefix_hash": None,
            "effective_asn_tier": rec.get("effective_asn_tier"),
            "sig_scheme": att.get("sig_scheme") if att else None,
        }
        if not region:
            entry["error"] = "MISSING_CALLER_REGION"
            results.append(entry)
            continue
        if region == "GLOBAL" or w_region == "GLOBAL":
            entry["error"] = "WITNESS_REGION_GLOBAL_REJECTED"
            results.append(entry)
            continue
        if region in seen_regions:
            entry["error"] = f"DUPLICATE_REGION:{region}"
            results.append(entry)
            continue
        seen_regions.add(region)
        if not att or not nonce or not hotkey:
            entry["error"] = "INCOMPLETE_ATTESTATION_RECORD"
            results.append(entry)
            continue

        reg_kp = (witness_keypairs or {}).get(w_region or region) or witness_keypair
        verified_ip = verify_egress_witness(
            att,
            uid=uid,
            expected_hotkey=hotkey,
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
        entry["observed_at_ts"] = att.get("observed_at_ts")
        results.append(entry)

    verified_rows = [r for r in results if r["verified"]]
    unique_ips = sorted({str(r["egress_ip"]) for r in verified_rows if r["egress_ip"]})
    unique_prefixes = sorted({str(r["ip_prefix_hash"]) for r in verified_rows if r["ip_prefix_hash"]})
    verified_regions = [str(r["region"]) for r in verified_rows]

    blocker: Optional[str] = None
    detail: Optional[str] = None
    if len(verified_rows) < len(records):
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


_REMOTE_STDLIB_ATTEST_PY = (
    "import hashlib,hmac,json,secrets,sys,time,urllib.request\n"
    "cfg=json.loads(sys.stdin.read())\n"
    "u=cfg['witness_url'].rstrip('/')\n"
    "with urllib.request.urlopen(u+'/health',timeout=10) as r:\n"
    "    h=json.loads(r.read().decode())\n"
    "nonce=secrets.token_hex(16)\n"
    "ts=int(time.time()*1000)\n"
    "body={'uid':int(cfg['uid']),'hotkey':cfg['hotkey'],'nonce':nonce,'timestamp_ms':ts}\n"
    "msg=json.dumps(body,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()\n"
    "sig=hmac.new(cfg['caller_secret'].encode(),msg,hashlib.sha256).hexdigest()\n"
    "payload={**body,'sig_scheme':'hmac','signature':sig}\n"
    "req=urllib.request.Request(u+'/witness',data=json.dumps(payload).encode(),headers={'Content-Type':'application/json'})\n"
    "with urllib.request.urlopen(req,timeout=10) as r:\n"
    "    w=json.loads(r.read().decode())\n"
    "att=w.get('attestation') if isinstance(w.get('attestation'),dict) else w\n"
    "print(json.dumps({'caller_region':cfg['caller_region'],'witness_url':u,'witness_region':h.get('region'),'uid':int(cfg['uid']),'hotkey':cfg['hotkey'],'nonce':nonce,'attestation':att,'effective_asn_tier':w.get('effective_asn_tier')}))\n"
)


def verify_ssh_witness_ring(
    *,
    ring: Sequence[Tuple[str, str, str]],
    uid: int = 1,
    hotkey: str,
    caller_secret: str,
    witness_secret: Optional[bytes | str] = None,
    witness_keypair: Any = None,
    min_regions: int = 2,
    timeout_s: float = 25.0,
) -> Tuple[int, Dict[str, Any]]:
    """Run a genuine cross-region witness ring via SSH: node[i] attests against node[(i+1)%n]."""
    if len(ring) < max(2, int(min_regions)):
        return verify_attestation_records([], witness_secret=witness_secret, witness_keypair=witness_keypair, min_regions=min_regions)

    collected: List[Dict[str, Any]] = []
    for idx, (caller_region, ssh_target, _own_witness_url) in enumerate(ring):
        peer_region, _peer_ssh, peer_witness_url = ring[(idx + 1) % len(ring)]
        stdin_cfg = json.dumps(
            {
                "caller_region": caller_region,
                "witness_url": peer_witness_url,
                "uid": int(uid),
                "hotkey": hotkey,
                "caller_secret": caller_secret,
            }
        )
        try:
            proc = subprocess.run(
                ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", ssh_target, "python3", "-c", _REMOTE_STDLIB_ATTEST_PY],
                input=stdin_cfg,
                capture_output=True,
                text=True,
                timeout=timeout_s,
                check=False,
            )
            if proc.returncode != 0:
                collected.append(
                    {
                        "caller_region": caller_region,
                        "witness_url": peer_witness_url,
                        "witness_region": peer_region,
                        "uid": int(uid),
                        "hotkey": hotkey,
                        "nonce": "",
                        "attestation": None,
                        "ssh_error": (proc.stderr or proc.stdout).strip()[:300],
                    }
                )
                continue
            rec = json.loads(proc.stdout.strip())
            collected.append(rec)
        except Exception as exc:
            collected.append(
                {
                    "caller_region": caller_region,
                    "witness_url": peer_witness_url,
                    "witness_region": peer_region,
                    "uid": int(uid),
                    "hotkey": hotkey,
                    "nonce": "",
                    "attestation": None,
                    "ssh_error": f"{type(exc).__name__}: {exc}",
                }
            )

    return verify_attestation_records(
        collected,
        witness_secret=witness_secret,
        witness_keypair=witness_keypair,
        min_regions=min_regions,
    )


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
    parser.add_argument(
        "--request-one",
        action="store_true",
        help="Run on a regional host to fetch one peer-witnessed attestation JSON record.",
    )
    parser.add_argument("--region", default=os.getenv("VANTAGE_WITNESS_REGION", ""), help="Caller region for --request-one.")
    parser.add_argument("--witness-url", default="", help="Peer witness URL for --request-one.")
    parser.add_argument(
        "--verify-attestations",
        type=Path,
        default=None,
        help="Path to JSON array or JSONL file of peer-witnessed attestation records from regional hosts.",
    )
    parser.add_argument(
        "--ssh-ring",
        default="",
        help="Comma-separated REGION=USER@HOST[:PORT] list to run cross-region peer attestation over SSH.",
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


def _write_output(report: Dict[str, Any], out: Optional[Path]) -> None:
    serialized = json.dumps(report, indent=2)
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(serialized + "\n", encoding="utf-8")
    print(serialized, flush=True)


def _load_attestation_file(path: Path) -> List[Dict[str, Any]]:
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return []
    if raw.startswith("["):
        parsed = json.loads(raw)
        return [x for x in parsed if isinstance(x, dict)]
    records: List[Dict[str, Any]] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        item = json.loads(line)
        if isinstance(item, dict):
            records.append(item)
    return records


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    caller_kp = None
    if args.wallet_name:
        caller_kp = _load_keypair_from_wallet(
            wallet_name=args.wallet_name,
            wallet_hotkey=args.wallet_hotkey,
            wallet_path=args.wallet_path,
        )

    witness_kp = None
    if args.witness_ss58 and HAS_BITTENSOR:
        witness_kp = PinnedSr25519PublicKey(args.witness_ss58.strip())

    if args.request_one:
        code, rec = request_single_witness_attestation(
            region=args.region,
            witness_url=args.witness_url,
            uid=args.uid,
            hotkey=args.hotkey or None,
            caller_keypair=caller_kp,
            caller_secret=args.caller_secret,
            timeout_s=args.timeout,
        )
        _write_output(rec, args.out)
        return code

    if args.verify_attestations is not None:
        try:
            records = _load_attestation_file(args.verify_attestations)
        except Exception as exc:
            _write_output(
                {
                    "status": "blocked",
                    "blocker": "INVALID_ATTESTATIONS_FILE",
                    "detail": str(exc),
                    "egress_verified": False,
                    "multi_region_independent": False,
                    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                },
                args.out,
            )
            return 2
        code, report = verify_attestation_records(
            records,
            witness_secret=args.witness_secret,
            witness_keypair=witness_kp,
            min_regions=args.min_regions,
        )
        _write_output(report, args.out)
        return code

    if args.ssh_ring:
        try:
            ring_specs = parse_ssh_ring_specs(args.ssh_ring)
        except ValueError as exc:
            _write_output(
                {
                    "status": "blocked",
                    "blocker": "INVALID_SSH_RING_SPEC",
                    "detail": str(exc),
                    "egress_verified": False,
                    "multi_region_independent": False,
                    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                },
                args.out,
            )
            return 2
        if not args.hotkey or not args.caller_secret:
            _write_output(
                {
                    "status": "blocked",
                    "blocker": "MISSING_CALLER_CREDENTIALS",
                    "detail": "--hotkey and VANTAGE_CALLER_HMAC_SECRET (--caller-secret) are required for --ssh-ring.",
                    "egress_verified": False,
                    "multi_region_independent": False,
                    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                },
                args.out,
            )
            return 2
        code, report = verify_ssh_witness_ring(
            ring=ring_specs,
            uid=args.uid,
            hotkey=args.hotkey.strip(),
            caller_secret=str(args.caller_secret),
            witness_secret=args.witness_secret,
            witness_keypair=witness_kp,
            min_regions=args.min_regions,
            timeout_s=max(15.0, args.timeout),
        )
        _write_output(report, args.out)
        return code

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
        _write_output(report, args.out)
        return 2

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
    _write_output(report, args.out)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
