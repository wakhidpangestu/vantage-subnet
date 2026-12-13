"""Deterministic Checkpoint #2 readiness gate auditor for Vantage Subnet."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.ops.capture_docker_sandbox_proof import verify_iptables_output  # noqa: E402
from subnet.asn_verifier import _parse_public_ip  # noqa: E402

REQUIRED_REPO_FILES: Tuple[str, ...] = (
    "rust/Cargo.toml",
    "rust/crates/vantage-core/src/lib.rs",
    "rust/crates/vantage-services/src/lib.rs",
    "rust/crates/vantage-cli/src/main.rs",
    "subnet/validator.py",
    "subnet/miner.py",
    "subnet/auth.py",
    "subnet/asn_verifier.py",
    "api/server.py",
    "simulator/yuma_sim.py",
    "contracts/src/VantageThreatRegistry.sol",
    "contracts/test/VantageThreatRegistry.t.sol",
    "clients/extension/manifest.json",
    "clients/extension/inpage.js",
    "clients/extension/content.js",
    "clients/extension/background.js",
    "web/package.json",
    "web/src/app/page.tsx",
    "web/src/app/workbench/page.tsx",
    "web/src/app/architecture/page.tsx",
    "web/src/app/api/gateway/[...path]/route.ts",
    "scripts/deploy/docker-compose.browser-sandbox.yml",
    "scripts/deploy/Dockerfile.browser-sandbox",
    "scripts/deploy/sandbox-entrypoint.sh",
    "scripts/deploy/egress-witness/Dockerfile",
    "scripts/deploy/egress-witness/docker-compose.yml",
    "scripts/servers/egress_witness_server.py",
    "scripts/ops/testnet_ops.py",
    "scripts/ops/verify_multi_region_egress.py",
    "scripts/ops/capture_docker_sandbox_proof.py",
)


def _check_zero_em_dashes(repo_root: Path) -> Dict[str, Any]:
    try:
        tracked = subprocess.check_output(
            ["git", "ls-files"],
            cwd=str(repo_root),
            text=True,
        ).splitlines()
    except (OSError, subprocess.SubprocessError):
        tracked = [
            str(p.relative_to(repo_root))
            for p in repo_root.rglob("*")
            if p.is_file() and ".git" not in p.parts and "node_modules" not in p.parts and "target" not in p.parts
        ]

    hits: List[str] = []
    scanned = 0
    for rel in tracked:
        fp = repo_root / rel
        if not fp.is_file():
            continue
        try:
            text = fp.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            continue
        scanned += 1
        if "\u2014" in text:
            hits.append(rel)

    return {
        "status": "VERIFIED" if not hits else "FAILED",
        "files_scanned": scanned,
        "em_dash_files": hits,
    }


def _check_local_gates(repo_root: Path) -> Dict[str, Any]:
    missing_files = [rel for rel in REQUIRED_REPO_FILES if not (repo_root / rel).is_file()]
    pnpm_workspace_present = (repo_root / "web" / "pnpm-workspace.yaml").exists()
    em_dash = _check_zero_em_dashes(repo_root)

    gates = {
        "required_files": {
            "status": "VERIFIED" if not missing_files else "FAILED",
            "missing_files": missing_files,
        },
        "no_web_pnpm_workspace": {
            "status": "VERIFIED" if not pnpm_workspace_present else "FAILED",
            "present": pnpm_workspace_present,
        },
        "zero_em_dashes": em_dash,
    }
    local_ok = all(g["status"] == "VERIFIED" for g in gates.values())
    return {
        "status": "VERIFIED" if local_ok else "FAILED",
        "gates": gates,
    }


def _load_json_artifact(path: Path) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if not path.is_file():
        return None, f"Artifact file not found: {path}"
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return None, f"Invalid JSON in {path}: {exc}"
    if not isinstance(parsed, dict):
        return None, f"Artifact root must be JSON object: {path}"
    return parsed, None


def validate_testnet_proof(path: Optional[Path]) -> Dict[str, Any]:
    """Validate Testnet NetUID + multi-UID + CRv3 + included weight proof artifact."""
    if path is None:
        return {
            "status": "PENDING_EXTERNAL",
            "detail": "Run scripts/ops/testnet_ops.py export-testnet-proof after Testnet funding & NetUID registration.",
        }
    data, err = _load_json_artifact(path)
    if err or data is None:
        return {"status": "FAILED", "detail": err}

    netuid = data.get("netuid")
    ext_hash = str(data.get("extrinsic_hash") or "").strip()
    neuron_count = data.get("neuron_count")
    neurons = data.get("neurons")
    distinct_hotkeys: set[str] = set()
    if isinstance(neurons, list):
        for entry in neurons:
            if isinstance(entry, dict):
                hk = str(entry.get("hotkey") or "").strip()
                if hk:
                    distinct_hotkeys.add(hk)
    if not distinct_hotkeys and isinstance(data.get("distinct_hotkeys"), list):
        for hk in data["distinct_hotkeys"]:
            hk_str = str(hk or "").strip()
            if hk_str:
                distinct_hotkeys.add(hk_str)

    multi_uid_ok = (
        isinstance(neuron_count, int)
        and neuron_count >= 4
        and len(distinct_hotkeys) >= 4
    )
    valid = (
        data.get("status") == "succeeded"
        and data.get("live_testnet_verified") is True
        and data.get("network") in ("test", "finney")
        and isinstance(netuid, int)
        and netuid > 0
        and data.get("weight_included") is True
        and bool(ext_hash)
        and multi_uid_ok
    )
    if not valid:
        detail = f"Testnet proof failed validation (blocker={data.get('blocker')})"
        if not multi_uid_ok:
            detail = (
                f"Testnet proof rejected: requires neuron_count >= 4 and >= 4 distinct hotkeys "
                f"(got neuron_count={neuron_count}, distinct_hotkeys={len(distinct_hotkeys)})"
            )
        return {
            "status": "FAILED",
            "detail": detail,
            "path": str(path),
        }
    return {
        "status": "VERIFIED",
        "network": data.get("network"),
        "netuid": netuid,
        "block_number": data.get("block_number"),
        "neuron_count": neuron_count,
        "distinct_hotkeys_count": len(distinct_hotkeys),
        "extrinsic_hash": ext_hash,
        "path": str(path),
    }


def validate_egress_proof(path: Optional[Path]) -> Dict[str, Any]:
    """Validate multi-region physical egress witness proof artifact."""
    if path is None:
        return {
            "status": "PENDING_EXTERNAL",
            "detail": "Deploy 2-3 regional witnesses and run scripts/ops/verify_multi_region_egress.py.",
        }
    data, err = _load_json_artifact(path)
    if err or data is None:
        return {"status": "FAILED", "detail": err}

    ips = data.get("distinct_public_ips")
    prefixes = data.get("distinct_prefix_hashes")
    regions = data.get("regions_verified")
    public_ok = (
        isinstance(ips, list)
        and len(ips) >= 2
        and len({str(ip) for ip in ips}) == len(ips)
        and all(_parse_public_ip(str(ip)) is not None for ip in ips)
    )
    prefixes_ok = (
        isinstance(prefixes, list)
        and len(prefixes) >= 2
        and len({str(p).strip() for p in prefixes if str(p).strip()}) >= 2
    )
    valid = (
        data.get("status") == "succeeded"
        and data.get("egress_verified") is True
        and data.get("multi_region_independent") is True
        and isinstance(regions, list)
        and len(regions) >= 2
        and public_ok
        and prefixes_ok
    )
    if not valid:
        return {
            "status": "FAILED",
            "detail": f"Egress proof failed validation (blocker={data.get('blocker')})",
            "path": str(path),
        }
    return {
        "status": "VERIFIED",
        "regions_verified": regions,
        "distinct_public_ips": ips,
        "path": str(path),
    }


def validate_docker_sandbox_proof(path: Optional[Path]) -> Dict[str, Any]:
    """Validate live Docker browser sandbox firewall + EIP-6963 sentinel proof artifact."""
    if path is None:
        return {
            "status": "PENDING_EXTERNAL",
            "detail": "Run scripts/ops/capture_docker_sandbox_proof.py on a host with Docker Engine running.",
        }
    data, err = _load_json_artifact(path)
    if err or data is None:
        return {"status": "FAILED", "detail": err}

    v4_lines = data.get("iptables_output")
    v6_lines = data.get("ip6tables_output")
    v4_text = "\n".join(str(x) for x in v4_lines) if isinstance(v4_lines, list) else ""
    v6_text = "\n".join(str(x) for x in v6_lines) if isinstance(v6_lines, list) else ""
    fw = verify_iptables_output(v4_text, v6_text)

    valid = (
        data.get("status") == "succeeded"
        and data.get("sandbox_verified") is True
        and data.get("uid_10001_verified") is True
        and data.get("internal_egress_blocked") is True
        and data.get("eip6963_sentinel_verified") is True
        and fw["ok"] is True
    )
    if not valid:
        return {
            "status": "FAILED",
            "detail": f"Docker sandbox proof failed validation (blocker={data.get('blocker')})",
            "firewall_check": fw,
            "path": str(path),
        }
    return {
        "status": "VERIFIED",
        "runtime_uid": data.get("runtime_uid"),
        "firewall_rules_count": len(v4_lines) if isinstance(v4_lines, list) else 0,
        "path": str(path),
    }


def validate_dashboard_url(
    url: Optional[str],
    *,
    probe: bool = True,
    allow_http: bool = False,
    timeout_s: float = 5.0,
) -> Dict[str, Any]:
    """Validate public dashboard URL reachability."""
    if not url or not url.strip():
        return {
            "status": "PENDING_EXTERNAL",
            "detail": "Deploy web/ + gateway publicly and pass --dashboard-url https://...",
        }
    cleaned = url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    allowed_schemes = ("https", "http") if allow_http else ("https",)
    if parsed.scheme not in allowed_schemes or not parsed.netloc:
        return {
            "status": "FAILED",
            "detail": f"Invalid dashboard URL {cleaned!r}; expected {'/'.join(allowed_schemes)}://...",
        }
    if not probe:
        return {"status": "VERIFIED", "url": cleaned, "probed": False}

    try:
        with httpx.Client(timeout=timeout_s, follow_redirects=True) as client:
            resp = client.get(cleaned)
            if resp.status_code != 200:
                return {
                    "status": "FAILED",
                    "url": cleaned,
                    "detail": f"Dashboard returned HTTP {resp.status_code}",
                }
            gw_url = f"{cleaned}/api/gateway/health"
            gw_resp = client.get(gw_url)
            if gw_resp.status_code != 200:
                return {
                    "status": "FAILED",
                    "url": cleaned,
                    "gateway_health_url": gw_url,
                    "detail": f"Dashboard gateway proxy /api/gateway/health returned HTTP {gw_resp.status_code}",
                }
        return {
            "status": "VERIFIED",
            "url": cleaned,
            "http_status": resp.status_code,
            "gateway_http_status": gw_resp.status_code,
            "probed": True,
        }
    except Exception as exc:
        return {
            "status": "FAILED",
            "url": cleaned,
            "detail": f"{type(exc).__name__}: {exc}",
        }


def evaluate_checkpoint2_readiness(
    *,
    repo_root: Path = ROOT,
    testnet_proof: Optional[Path] = None,
    egress_proof: Optional[Path] = None,
    docker_proof: Optional[Path] = None,
    dashboard_url: Optional[str] = None,
    probe_dashboard: bool = True,
    allow_http_dashboard: bool = False,
    strict_external: bool = False,
) -> Tuple[int, Dict[str, Any]]:
    """Compute full Checkpoint #2 readiness report separating local vs external gates."""
    local = _check_local_gates(repo_root)
    external = {
        "testnet_live_proof": validate_testnet_proof(testnet_proof),
        "multi_region_egress_proof": validate_egress_proof(egress_proof),
        "docker_sandbox_proof": validate_docker_sandbox_proof(docker_proof),
        "public_dashboard_url": validate_dashboard_url(
            dashboard_url,
            probe=probe_dashboard,
            allow_http=allow_http_dashboard,
        ),
    }

    ext_verified = sum(1 for v in external.values() if v["status"] == "VERIFIED")
    ext_failed = sum(1 for v in external.values() if v["status"] == "FAILED")
    ext_pending = sum(1 for v in external.values() if v["status"] == "PENDING_EXTERNAL")
    all_external_verified = ext_verified == len(external)

    local_ok = local["status"] == "VERIFIED"
    if strict_external:
        exit_code = 0 if (local_ok and all_external_verified) else 2
    else:
        exit_code = 0 if (local_ok and ext_failed == 0) else 2

    report: Dict[str, Any] = {
        "checkpoint": "Checkpoint #2: Working Prototype",
        "deadline_utc8": "2026-12-22T23:59:00+08:00",
        "VERIFIED_LOCAL": local,
        "PHASE3_EXTERNAL": {
            "status": "VERIFIED" if all_external_verified else ("FAILED" if ext_failed > 0 else "PENDING_EXTERNAL"),
            "verified_count": ext_verified,
            "pending_count": ext_pending,
            "failed_count": ext_failed,
            "total_count": len(external),
            "gates": external,
        },
        "ready_for_submission": bool(local_ok and all_external_verified),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    return exit_code, report


def format_scorecard(report: Dict[str, Any]) -> str:
    """Format a concise terminal scorecard table."""
    lines = [
        f"=== {report['checkpoint']} (Due {report['deadline_utc8']}) ===",
        f"VERIFIED_LOCAL: {report['VERIFIED_LOCAL']['status']}",
    ]
    for name, gate in report["VERIFIED_LOCAL"]["gates"].items():
        lines.append(f"  [LOCAL] {name}: {gate['status']}")
    ext = report["PHASE3_EXTERNAL"]
    lines.append(
        f"PHASE3_EXTERNAL: {ext['status']} ({ext['verified_count']}/{ext['total_count']} verified, "
        f"{ext['pending_count']} pending, {ext['failed_count']} failed)"
    )
    for name, gate in ext["gates"].items():
        lines.append(f"  [EXTERNAL] {name}: {gate['status']}")
    lines.append(f"ready_for_submission: {report['ready_for_submission']}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="checkpoint2_readiness",
        description="Audit Vantage Checkpoint #2 readiness separating VERIFIED_LOCAL and PHASE3_EXTERNAL.",
    )
    parser.add_argument("--testnet-proof", type=Path, default=None)
    parser.add_argument("--egress-proof", type=Path, default=None)
    parser.add_argument("--docker-proof", type=Path, default=None)
    parser.add_argument("--dashboard-url", default=None)
    parser.add_argument("--skip-dashboard-probe", action="store_true")
    parser.add_argument("--allow-http-dashboard", action="store_true")
    parser.add_argument(
        "--strict-external",
        action="store_true",
        help="Exit non-zero unless all PHASE3_EXTERNAL gates are also verified.",
    )
    parser.add_argument("--out", type=Path, default=None)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    code, report = evaluate_checkpoint2_readiness(
        repo_root=ROOT,
        testnet_proof=args.testnet_proof,
        egress_proof=args.egress_proof,
        docker_proof=args.docker_proof,
        dashboard_url=args.dashboard_url,
        probe_dashboard=not args.skip_dashboard_probe,
        allow_http_dashboard=args.allow_http_dashboard,
        strict_external=args.strict_external,
    )
    serialized = json.dumps(report, indent=2)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(serialized + "\n", encoding="utf-8")
    print(serialized, flush=True)
    print(format_scorecard(report), file=sys.stderr, flush=True)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
