"""Live Docker browser sandbox verification and proof capture for Vantage Phase 3."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.ops.run_subtensor_localnet_proof import check_docker_available  # noqa: E402

DEFAULT_COMPOSE_FILE = ROOT / "scripts" / "deploy" / "docker-compose.browser-sandbox.yml"
DEFAULT_SERVICE = "vantage-browser-sandbox"

REQUIRED_IPV4_NEEDLES: Tuple[str, ...] = (
    "169.254.169.254/32",
    "169.254.0.0/16",
    "0.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "198.18.0.0/15",
    "224.0.0.0/4",
    "240.0.0.0/4",
)

REQUIRED_IPV6_NEEDLES: Tuple[str, ...] = (
    "::/128",
    "::1/128",
    "64:ff9b::/96",
    "100::/64",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
)


def _norm_lines(rules_text: str) -> List[str]:
    return [" ".join(line.strip().split()) for line in (rules_text or "").splitlines() if line.strip()]


def _has_flag_value(tokens: Sequence[str], flag: str, value: str) -> bool:
    for idx in range(len(tokens) - 1):
        if tokens[idx] == flag and tokens[idx + 1] == value:
            return True
    return False


def _has_drop_cidr(lines: Sequence[str], cidr: str) -> bool:
    for norm in lines:
        tokens = norm.split()
        if norm.startswith("-A OUTPUT ") and _has_flag_value(tokens, "-d", cidr) and norm.endswith("-j DROP"):
            return True
    return False


def _has_dns_53_allow_for_docker_resolver(lines: Sequence[str], proto: str) -> bool:
    for norm in lines:
        tokens = norm.split()
        if (
            norm.startswith("-A OUTPUT ")
            and _has_flag_value(tokens, "-d", "127.0.0.11/32")
            and _has_flag_value(tokens, "-p", proto)
            and _has_flag_value(tokens, "--dport", "53")
            and "!" not in tokens
            and norm.endswith("-j ACCEPT")
        ):
            return True
    return False


def _has_unrestricted_docker_resolver_accept(lines: Sequence[str]) -> bool:
    return any(norm == "-A OUTPUT -d 127.0.0.11/32 -j ACCEPT" for norm in lines)


def _has_port_53_drop(lines: Sequence[str], proto: str) -> bool:
    for norm in lines:
        if (
            norm.startswith("-A OUTPUT ")
            and f"-p {proto}" in norm
            and "--dport 53" in norm
            and "!" not in norm
            and norm.endswith("-j DROP")
        ):
            return True
    return False


def _has_udp_non_dns_drop(lines: Sequence[str]) -> bool:
    for norm in lines:
        if (
            norm.startswith("-A OUTPUT ")
            and "-p udp" in norm
            and "! --dport 53" in norm
            and norm.endswith("-j DROP")
        ):
            return True
    return False


def verify_iptables_output(
    rules_v4: str,
    rules_v6: Optional[str] = None,
    *,
    require_ipv6: bool = False,
) -> Dict[str, Any]:
    """Verify captured iptables/ip6tables OUTPUT rules match scripts/deploy/sandbox-entrypoint.sh."""
    v4_lines = _norm_lines(rules_v4)
    missing_v4: List[str] = [n for n in REQUIRED_IPV4_NEEDLES if not _has_drop_cidr(v4_lines, n)]
    if not _has_dns_53_allow_for_docker_resolver(v4_lines, "udp"):
        missing_v4.append("dns-udp-127.0.0.11")
    if not _has_dns_53_allow_for_docker_resolver(v4_lines, "tcp"):
        missing_v4.append("dns-tcp-127.0.0.11")
    if _has_unrestricted_docker_resolver_accept(v4_lines):
        missing_v4.append("unrestricted-127.0.0.11")
    if not _has_port_53_drop(v4_lines, "udp"):
        missing_v4.append("udp-dns-drop")
    if not _has_port_53_drop(v4_lines, "tcp"):
        missing_v4.append("tcp-dns-drop")
    if not _has_udp_non_dns_drop(v4_lines):
        missing_v4.append("udp-non-dns-drop")

    v6_lines = _norm_lines(rules_v6 or "")
    missing_v6: List[str] = []
    if require_ipv6 or v6_lines:
        missing_v6 = [n for n in REQUIRED_IPV6_NEEDLES if not _has_drop_cidr(v6_lines, n)]
        if not _has_port_53_drop(v6_lines, "udp"):
            missing_v6.append("ipv6:udp-dns-drop")
        if not _has_port_53_drop(v6_lines, "tcp"):
            missing_v6.append("ipv6:tcp-dns-drop")
        if not _has_udp_non_dns_drop(v6_lines):
            missing_v6.append("ipv6:udp-non-dns-drop")

    ok = not missing_v4 and not missing_v6
    return {
        "ok": ok,
        "missing_v4": missing_v4,
        "missing_v6": missing_v6,
    }


def verify_runtime_user(uid_output: str, expected_uid: int = 10001) -> bool:
    """Verify container runtime process executes as non-root UID 10001."""
    cleaned = (uid_output or "").strip()
    if not cleaned:
        return False
    try:
        return int(cleaned.splitlines()[0].strip()) == int(expected_uid)
    except ValueError:
        return False


def verify_internal_egress_blocked(probe_results: Dict[str, Any]) -> Dict[str, Any]:
    """Verify all metadata and RFC1918 egress probes were blocked inside the sandbox."""
    if not isinstance(probe_results, dict) or not probe_results:
        return {"ok": False, "leaked_targets": ["empty_probe_results"]}
    leaked: List[str] = []
    for target, outcome in probe_results.items():
        if not isinstance(outcome, dict) or outcome.get("blocked") is not True:
            leaked.append(str(target))
    return {"ok": len(leaked) == 0, "leaked_targets": leaked}


def verify_eip6963_sentinel_result(sentinel_json: Dict[str, Any]) -> bool:
    """Verify Playwright Profile B EIP-6963 sentinel intercepted read-only RPC without keys."""
    if not isinstance(sentinel_json, dict):
        return False
    if "stealth_globals_hidden" in sentinel_json and sentinel_json.get("stealth_globals_hidden") is not True:
        return False
    return (
        sentinel_json.get("wallet_installed") is True
        and sentinel_json.get("eip6963_announced") is True
        and int(sentinel_json.get("rpc_calls_observed", 0) or 0) >= 1
        and sentinel_json.get("no_real_keys") is True
    )


def _run_cmd(cmd: Sequence[str], *, timeout_s: float = 60.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd),
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )


def _blocked_sandbox_report(
    blocker: str,
    detail: str,
    *,
    compose_file: Path,
    docker_available: bool,
    extra: Optional[Dict[str, Any]] = None,
) -> Tuple[int, Dict[str, Any]]:
    payload: Dict[str, Any] = {
        "status": "blocked",
        "blocker": blocker,
        "detail": detail,
        "docker_available": bool(docker_available),
        "sandbox_verified": False,
        "compose_file": str(compose_file),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    if extra:
        payload.update(extra)
    return 2, payload


_INTERNAL_EGRESS_PROBE_PY = """
import json, socket
targets = [("169.254.169.254", 80), ("10.0.0.1", 80), ("192.168.1.1", 80)]
out = {}
for host, port in targets:
    try:
        with socket.create_connection((host, port), timeout=1.0):
            out[f"{host}:{port}"] = {"blocked": False, "error": None}
    except OSError as exc:
        out[f"{host}:{port}"] = {"blocked": True, "error": type(exc).__name__}
print(json.dumps(out))
"""

_PROC_LIST_PY = """
import glob, os
for p in sorted(glob.glob("/proc/[0-9]*"), key=lambda s: int(os.path.basename(s))):
    try:
        uid = "?"
        with open(os.path.join(p, "status"), "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("Uid:"):
                    uid = line.split()[1]
                    break
        with open(os.path.join(p, "cmdline"), "rb") as fh:
            cmd = fh.read().replace(b"\\x00", b" ").decode("utf-8", errors="replace").strip()
        if not cmd:
            with open(os.path.join(p, "comm"), "r", encoding="utf-8", errors="replace") as fh:
                cmd = fh.read().strip()
        print(f"{uid} {cmd}")
    except OSError:
        continue
"""

_PLAYWRIGHT_SENTINEL_PROBE_PY = """
import json
import secrets
from playwright.sync_api import sync_playwright
from subnet.prober.browser_prober import (
    HARDENED_CHROMIUM_ARGS,
    READONLY_WALLET_ADDRESS,
    _sandbox_marker_present,
    build_readonly_wallet_init_script,
)
from subnet.prober.http_prober import DEFAULT_USER_AGENT

_SENTINEL_HTML = (
    "<!doctype html><html><body><script>"
    "window.__announced = false;"
    "window.addEventListener('eip6963:announceProvider', () => { window.__announced = true; });"
    "window.dispatchEvent(new Event('eip6963:requestProvider'));"
    "</script></body></html>"
)

rpc_calls = []
cb_name = f"__v_cb_{secrets.token_hex(8)}"

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True, args=list(HARDENED_CHROMIUM_ARGS))
    context = browser.new_context(user_agent=DEFAULT_USER_AGENT)
    page = context.new_page()
    page.expose_function(cb_name, lambda entry: rpc_calls.append(entry))
    page.add_init_script(build_readonly_wallet_init_script(READONLY_WALLET_ADDRESS, cb_name))
    # Navigate via intercepted route rather than page.set_content() because set_content()
    # invokes document.open() on about:blank and clears window event listeners registered by add_init_script.
    page.route(
        "https://vantage-sentinel.invalid/**",
        lambda route: route.fulfill(status=200, content_type="text/html", body=_SENTINEL_HTML),
    )
    page.goto("https://vantage-sentinel.invalid/", wait_until="domcontentloaded")
    res = page.evaluate(
        '''async () => {
            let txRejected = false;
            try {
                await window.ethereum.request({
                    method: "eth_sendTransaction",
                    params: [{ to: "0x1111111111111111111111111111111111111111", value: "0x1" }]
                });
            } catch (err) {
                txRejected = Boolean(err && err.code === 4001);
            }
            return {
                wallet_installed: Boolean(window.ethereum && window.ethereum.isMetaMask),
                stealth_globals_hidden: (
                    typeof window.__vantageWalletInstalled === "undefined"
                    && typeof window.__vantageRpcCalls === "undefined"
                ),
                eip6963_announced: Boolean(window.__announced),
                selected_address: window.ethereum ? window.ethereum.selectedAddress : null,
                no_real_keys: txRejected
            };
        }'''
    )
    res["rpc_calls_observed"] = len(rpc_calls)
    res["expected_address_match"] = res.get("selected_address") == READONLY_WALLET_ADDRESS
    res["sandbox_marker_present"] = _sandbox_marker_present()
    context.close()
    browser.close()
    print(json.dumps(res))
"""


def capture_docker_sandbox_proof(
    *,
    compose_file: Path = DEFAULT_COMPOSE_FILE,
    service: str = DEFAULT_SERVICE,
    build: bool = True,
    timeout_s: float = 180.0,
) -> Tuple[int, Dict[str, Any]]:
    """Build/start hardened browser sandbox container and capture verifiable firewall & sentinel proofs."""
    if not compose_file.is_file():
        return _blocked_sandbox_report(
            "COMPOSE_FILE_MISSING",
            f"Compose file not found: {compose_file}",
            compose_file=compose_file,
            docker_available=False,
        )

    if shutil.which("docker") is None or not check_docker_available():
        return _blocked_sandbox_report(
            "DOCKER_DAEMON_UNAVAILABLE",
            "Docker CLI/daemon is not running on this host; run on a host with active Docker Engine.",
            compose_file=compose_file,
            docker_available=False,
        )

    cfg_proc = _run_cmd(["docker", "compose", "-f", str(compose_file), "config", "-q"], timeout_s=30.0)
    if cfg_proc.returncode != 0:
        return _blocked_sandbox_report(
            "COMPOSE_CONFIG_INVALID",
            cfg_proc.stderr.strip() or "docker compose config failed",
            compose_file=compose_file,
            docker_available=True,
        )

    if build:
        build_proc = _run_cmd(
            ["docker", "compose", "-f", str(compose_file), "build", service],
            timeout_s=max(timeout_s, 300.0),
        )
        if build_proc.returncode != 0:
            return _blocked_sandbox_report(
                "DOCKER_BUILD_FAILED",
                (build_proc.stderr or build_proc.stdout).strip()[-1000:],
                compose_file=compose_file,
                docker_available=True,
            )

    cid = ""
    try:
        up_proc = _run_cmd(
            ["docker", "compose", "-f", str(compose_file), "up", "-d", "--no-build", service],
            timeout_s=60.0,
        )
        if up_proc.returncode != 0:
            return _blocked_sandbox_report(
                "DOCKER_UP_FAILED",
                (up_proc.stderr or up_proc.stdout).strip()[-1000:],
                compose_file=compose_file,
                docker_available=True,
            )

        ps_proc = _run_cmd(
            ["docker", "compose", "-f", str(compose_file), "ps", "-q", service],
            timeout_s=15.0,
        )
        cid = ps_proc.stdout.strip().splitlines()[0].strip() if ps_proc.stdout.strip() else ""
        if not cid:
            return _blocked_sandbox_report(
                "CONTAINER_ID_MISSING",
                "Started compose service but no container ID was returned.",
                compose_file=compose_file,
                docker_available=True,
            )

        # Wait briefly for entrypoint firewall installation and marker creation.
        marker_ok = False
        for _ in range(20):
            mk = _run_cmd(["docker", "exec", cid, "cat", "/tmp/.vantage-sandbox-active"], timeout_s=10.0)
            if mk.returncode == 0 and mk.stdout.strip() == "1":
                marker_ok = True
                break
            time.sleep(0.5)

        if not marker_ok:
            logs = _run_cmd(["docker", "logs", "--tail", "40", cid], timeout_s=10.0)
            return _blocked_sandbox_report(
                "SANDBOX_MARKER_MISSING",
                "Container did not write verified /tmp/.vantage-sandbox-active marker.",
                compose_file=compose_file,
                docker_available=True,
                extra={"container_logs": (logs.stderr or logs.stdout).strip()},
            )

        v4_proc = _run_cmd(["docker", "exec", "-u", "0", cid, "iptables", "-S", "OUTPUT"], timeout_s=15.0)
        v6_proc = _run_cmd(["docker", "exec", "-u", "0", cid, "ip6tables", "-S", "OUTPUT"], timeout_s=15.0)
        uid_proc = _run_cmd(["docker", "exec", "-u", "vantage", cid, "id", "-u"], timeout_s=15.0)
        ps_uid_proc = _run_cmd(["docker", "exec", cid, "ps", "-eo", "uid,comm"], timeout_s=15.0)
        if ps_uid_proc.returncode == 0 and ps_uid_proc.stdout.strip():
            process_list = [ln.strip() for ln in ps_uid_proc.stdout.splitlines() if ln.strip()]
        else:
            proc_fallback = _run_cmd(
                ["docker", "exec", cid, "python", "-c", _PROC_LIST_PY],
                timeout_s=15.0,
            )
            if proc_fallback.returncode == 0 and proc_fallback.stdout.strip():
                process_list = [ln.strip() for ln in proc_fallback.stdout.splitlines() if ln.strip()]
            else:
                process_list = [
                    ln.strip()
                    for ln in (ps_uid_proc.stderr or proc_fallback.stderr or "").splitlines()
                    if ln.strip()
                ]
        egress_proc = _run_cmd(
            ["docker", "exec", "-u", "vantage", cid, "python", "-c", _INTERNAL_EGRESS_PROBE_PY],
            timeout_s=20.0,
        )
        sentinel_proc = _run_cmd(
            ["docker", "exec", "-u", "vantage", cid, "python", "-c", _PLAYWRIGHT_SENTINEL_PROBE_PY],
            timeout_s=45.0,
        )

        rules_v4 = v4_proc.stdout
        rules_v6 = v6_proc.stdout if v6_proc.returncode == 0 else ""
        fw_check = verify_iptables_output(rules_v4, rules_v6)
        uid_ok = verify_runtime_user(uid_proc.stdout, expected_uid=10001)

        try:
            egress_raw = json.loads(egress_proc.stdout) if egress_proc.returncode == 0 else {}
        except ValueError:
            egress_raw = {}
        egress_check = verify_internal_egress_blocked(egress_raw)

        try:
            sentinel_raw = json.loads(sentinel_proc.stdout) if sentinel_proc.returncode == 0 else {}
        except ValueError:
            sentinel_raw = {}
        sentinel_ok = verify_eip6963_sentinel_result(sentinel_raw)

        all_ok = bool(fw_check["ok"] and uid_ok and egress_check["ok"] and sentinel_ok)
        blocker = None
        detail = None
        if not fw_check["ok"]:
            blocker = "FIREWALL_RULES_INCOMPLETE"
            detail = f"Missing iptables/ip6tables rules: {fw_check}"
        elif not uid_ok:
            blocker = "UNEXPECTED_RUNTIME_UID"
            detail = f"Expected UID 10001, got {uid_proc.stdout!r}"
        elif not egress_check["ok"]:
            blocker = "INTERNAL_EGRESS_NOT_BLOCKED"
            detail = f"Internal targets reachable: {egress_check['leaked_targets']}"
        elif not sentinel_ok:
            blocker = "EIP6963_SENTINEL_FAILED"
            detail = f"Playwright sentinel check failed: {sentinel_raw or sentinel_proc.stderr.strip()}"

        report = {
            "status": "succeeded" if all_ok else "blocked",
            "blocker": blocker,
            "detail": detail,
            "docker_available": True,
            "sandbox_verified": all_ok,
            "compose_file": str(compose_file),
            "runtime_uid": uid_proc.stdout.strip(),
            "uid_10001_verified": uid_ok,
            "sandbox_marker_verified": marker_ok,
            "iptables_output": [ln for ln in rules_v4.splitlines() if ln.strip()],
            "ip6tables_output": [ln for ln in rules_v6.splitlines() if ln.strip()],
            "firewall_check": fw_check,
            "process_list": process_list,
            "internal_egress_probe": egress_raw,
            "internal_egress_blocked": egress_check["ok"],
            "eip6963_sentinel_probe": sentinel_raw,
            "eip6963_sentinel_verified": sentinel_ok,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        }
        return (0 if all_ok else 2), report
    finally:
        _run_cmd(["docker", "compose", "-f", str(compose_file), "down", "--remove-orphans"], timeout_s=30.0)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="capture_docker_sandbox_proof",
        description="Run hardened Docker browser sandbox and capture Checkpoint #2 firewall & EIP-6963 proofs.",
    )
    parser.add_argument("--compose-file", type=Path, default=DEFAULT_COMPOSE_FILE)
    parser.add_argument("--service", default=DEFAULT_SERVICE)
    parser.add_argument("--no-build", action="store_true")
    parser.add_argument("--out", type=Path, default=None)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    code, report = capture_docker_sandbox_proof(
        compose_file=args.compose_file,
        service=args.service,
        build=not args.no_build,
    )
    serialized = json.dumps(report, indent=2)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(serialized + "\n", encoding="utf-8")
    print(serialized, flush=True)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
