"""Unit and integration tests for Phase 3 deployment, egress verification, sandbox proof, and Checkpoint #2 readiness."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
from types import SimpleNamespace
from typing import Dict

from fastapi.testclient import TestClient
import httpx
import pytest

from scripts.ops.capture_docker_sandbox_proof import (
    capture_docker_sandbox_proof,
    verify_eip6963_sentinel_result,
    verify_internal_egress_blocked,
    verify_iptables_output,
    verify_runtime_user,
)
from scripts.ops.checkpoint2_readiness import evaluate_checkpoint2_readiness
from scripts.servers.egress_witness_server import build_parser as build_witness_parser
from scripts.servers.egress_witness_server import create_witness_app
from scripts.ops.verify_multi_region_egress import (
    parse_ssh_ring_specs,
    parse_witness_specs,
    request_single_witness_attestation,
    verify_attestation_records,
    verify_multi_region_egress,
)

ROOT = Path(__file__).resolve().parents[2]


def _route_witness_apps(apps: Dict[str, tuple[TestClient, str]]) -> httpx.Client:
    """Create an httpx.Client routing base URLs to in-process witness TestClients with distinct XFF IPs."""

    class _Transport(httpx.BaseTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            netloc = (
                request.url.netloc.decode("ascii")
                if isinstance(request.url.netloc, bytes)
                else str(request.url.netloc)
            )
            base = f"{request.url.scheme}://{netloc}"
            entry = apps.get(base)
            if entry is None:
                raise httpx.ConnectError(f"Unknown mock witness {base}", request=request)
            tc, xff_ip = entry
            headers = dict(request.headers)
            if xff_ip:
                headers["x-forwarded-for"] = xff_ip
            resp = tc.request(
                request.method,
                request.url.path,
                headers=headers,
                content=request.read(),
            )
            return httpx.Response(resp.status_code, headers=dict(resp.headers), content=resp.content)

    return httpx.Client(transport=_Transport(), timeout=5.0)


def test_parse_witness_specs_validation() -> None:
    specs = parse_witness_specs("apac-sg=https://w1.example/, EU-DE = http://w2.example:8096")
    assert specs == [("APAC-SG", "https://w1.example"), ("EU-DE", "http://w2.example:8096")]

    for bad in ("", "APAC-SG", "=https://w1.example", "APAC-SG=ftp://bad", "APAC-SG=https://a,apac-sg=https://b"):
        with pytest.raises(ValueError):
            parse_witness_specs(bad)


def test_verify_multi_region_egress_distinct_public_ips_pass() -> None:
    w_sec = "phase3-witness-sec"
    c_sec = "phase3-caller-sec"
    app_sg = create_witness_app(
        witness_secret=w_sec,
        caller_hmac_secret=c_sec,
        trust_x_forwarded_for=True,
        region="APAC-SG",
    )
    app_de = create_witness_app(
        witness_secret=w_sec,
        caller_hmac_secret=c_sec,
        trust_x_forwarded_for=True,
        region="EU-DE",
    )
    client = _route_witness_apps(
        {
            "https://sg.witness.example": (TestClient(app_sg), "1.2.3.4, 10.0.0.2, 93.184.216.34"),
            "https://de.witness.example": (TestClient(app_de), "138.201.10.5"),
        }
    )
    try:
        code, report = verify_multi_region_egress(
            witnesses=[("APAC-SG", "https://sg.witness.example"), ("EU-DE", "https://de.witness.example")],
            uid=1,
            hotkey="5MinerHotkeyTest",
            caller_secret=c_sec,
            witness_secret=w_sec,
            min_regions=2,
            client=client,
        )
    finally:
        client.close()

    assert code == 0
    assert report["status"] == "succeeded"
    assert report["egress_verified"] is True
    assert report["multi_region_independent"] is True
    assert report["regions_verified"] == ["APAC-SG", "EU-DE"]
    assert report["distinct_public_ips"] == ["138.201.10.5", "93.184.216.34"]
    assert len(report["distinct_prefix_hashes"]) == 2


def test_verify_multi_region_egress_fails_closed_on_duplicate_ips_loopback_and_bad_sig() -> None:
    w_sec = "phase3-witness-sec"
    c_sec = "phase3-caller-sec"
    app_sg = create_witness_app(
        witness_secret=w_sec,
        caller_hmac_secret=c_sec,
        trust_x_forwarded_for=True,
        region="APAC-SG",
    )
    app_de = create_witness_app(
        witness_secret=w_sec,
        caller_hmac_secret=c_sec,
        trust_x_forwarded_for=True,
        region="EU-DE",
    )

    # 1. Duplicate public IP across two regions -> DUPLICATE_EGRESS_IP
    dup_client = _route_witness_apps(
        {
            "https://sg.witness.example": (TestClient(app_sg), "93.184.216.34"),
            "https://de.witness.example": (TestClient(app_de), "93.184.216.34"),
        }
    )
    try:
        code, report = verify_multi_region_egress(
            witnesses=[("APAC-SG", "https://sg.witness.example"), ("EU-DE", "https://de.witness.example")],
            uid=1,
            hotkey="5MinerHotkeyTest",
            caller_secret=c_sec,
            witness_secret=w_sec,
            client=dup_client,
        )
    finally:
        dup_client.close()
    assert code == 2
    assert report["blocker"] == "DUPLICATE_EGRESS_IP"
    assert report["egress_verified"] is False
    assert report["multi_region_independent"] is False

    # 2. Loopback or RFC1918 IP -> NON_PUBLIC_EGRESS_IP
    loop_client = _route_witness_apps(
        {
            "https://sg.witness.example": (TestClient(app_sg), "127.0.0.1"),
            "https://de.witness.example": (TestClient(app_de), "10.0.0.5"),
        }
    )
    try:
        code_loop, rep_loop = verify_multi_region_egress(
            witnesses=[("APAC-SG", "https://sg.witness.example"), ("EU-DE", "https://de.witness.example")],
            uid=1,
            hotkey="5MinerHotkeyTest",
            caller_secret=c_sec,
            witness_secret=w_sec,
            client=loop_client,
        )
    finally:
        loop_client.close()
    assert code_loop == 2
    assert rep_loop["blocker"] == "WITNESS_VERIFICATION_FAILED"
    assert rep_loop["egress_verified"] is False
    assert all("NON_PUBLIC_EGRESS_IP" in (r["error"] or "") for r in rep_loop["results"])

    # 3. Bad witness signature -> INVALID_WITNESS_SIGNATURE
    sig_client = _route_witness_apps(
        {
            "https://sg.witness.example": (TestClient(app_sg), "93.184.216.34"),
            "https://de.witness.example": (TestClient(app_de), "138.201.10.5"),
        }
    )
    try:
        code_sig, rep_sig = verify_multi_region_egress(
            witnesses=[("APAC-SG", "https://sg.witness.example"), ("EU-DE", "https://de.witness.example")],
            uid=1,
            hotkey="5MinerHotkeyTest",
            caller_secret=c_sec,
            witness_secret="wrong-witness-secret",
            client=sig_client,
        )
    finally:
        sig_client.close()
    assert code_sig == 2
    assert rep_sig["blocker"] == "WITNESS_VERIFICATION_FAILED"
    assert rep_sig["egress_verified"] is False
    assert all(r["error"] == "INVALID_WITNESS_SIGNATURE" for r in rep_sig["results"])


def test_egress_witness_cli_preserves_env_trust_xff(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VANTAGE_TRUST_X_FORWARDED_FOR", "1")
    args = build_witness_parser().parse_args([])
    assert args.trust_x_forwarded_for is None
    app = create_witness_app(
        witness_secret="w",
        caller_hmac_secret="c",
        trust_x_forwarded_for=args.trust_x_forwarded_for,
    )
    health = TestClient(app).get("/health").json()
    assert health["trust_x_forwarded_for"] is True


def test_docker_sandbox_proof_parsers_and_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    valid_v4 = "\n".join(
        [
            "-P OUTPUT ACCEPT",
            "-A OUTPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
            "-A OUTPUT -d 127.0.0.11/32 -p udp -m udp --dport 53 -j ACCEPT",
            "-A OUTPUT -d 127.0.0.11/32 -p tcp -m tcp --dport 53 -j ACCEPT",
            "-A OUTPUT -d 169.254.169.254/32 -j DROP",
            "-A OUTPUT -d 169.254.0.0/16 -j DROP",
            "-A OUTPUT -d 0.0.0.0/8 -j DROP",
            "-A OUTPUT -d 10.0.0.0/8 -j DROP",
            "-A OUTPUT -d 172.16.0.0/12 -j DROP",
            "-A OUTPUT -d 192.168.0.0/16 -j DROP",
            "-A OUTPUT -d 100.64.0.0/10 -j DROP",
            "-A OUTPUT -d 127.0.0.0/8 -j DROP",
            "-A OUTPUT -d 198.18.0.0/15 -j DROP",
            "-A OUTPUT -d 224.0.0.0/4 -j DROP",
            "-A OUTPUT -d 240.0.0.0/4 -j DROP",
            "-A OUTPUT -p udp -m udp --dport 53 -j DROP",
            "-A OUTPUT -p tcp -m tcp --dport 53 -j DROP",
            "-A OUTPUT -p udp -m udp ! --dport 53 -j DROP",
        ]
    )
    valid_v6 = "\n".join(
        [
            "-P OUTPUT ACCEPT",
            "-A OUTPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
            "-A OUTPUT -d ::/128 -j DROP",
            "-A OUTPUT -d ::1/128 -j DROP",
            "-A OUTPUT -d 64:ff9b::/96 -j DROP",
            "-A OUTPUT -d 100::/64 -j DROP",
            "-A OUTPUT -d fc00::/7 -j DROP",
            "-A OUTPUT -d fe80::/10 -j DROP",
            "-A OUTPUT -d ff00::/8 -j DROP",
            "-A OUTPUT -p udp -m udp --dport 53 -j DROP",
            "-A OUTPUT -p tcp -m tcp --dport 53 -j DROP",
            "-A OUTPUT -p udp -m udp ! --dport 53 -j DROP",
        ]
    )
    assert verify_iptables_output(valid_v4, valid_v6, require_ipv6=True)["ok"] is True
    assert verify_iptables_output(valid_v4.replace("169.254.169.254/32", "8.8.8.8/32"))["ok"] is False
    # Unrestricted 127.0.0.11 ACCEPT or missing port-53 DROP must fail closed
    assert verify_iptables_output(valid_v4 + "\n-A OUTPUT -d 127.0.0.11/32 -j ACCEPT")["ok"] is False
    assert verify_iptables_output(valid_v4.replace("-A OUTPUT -p udp -m udp --dport 53 -j DROP\n", ""))["ok"] is False
    assert verify_iptables_output(valid_v4, valid_v6.replace("::/128", "::2/128"), require_ipv6=True)["ok"] is False
    assert verify_runtime_user("10001\n") is True
    assert verify_runtime_user("0\n") is False
    assert verify_internal_egress_blocked(
        {"169.254.169.254:80": {"blocked": True}, "10.0.0.1:80": {"blocked": True}}
    )["ok"] is True
    assert verify_internal_egress_blocked({"10.0.0.1:80": {"blocked": False}})["ok"] is False
    assert verify_eip6963_sentinel_result(
        {"wallet_installed": True, "eip6963_announced": True, "rpc_calls_observed": 1, "no_real_keys": True}
    ) is True
    assert verify_eip6963_sentinel_result({"wallet_installed": True, "no_real_keys": False}) is False

    # Fail-closed when Docker daemon is unavailable
    monkeypatch.setattr("scripts.ops.capture_docker_sandbox_proof.check_docker_available", lambda: False)
    code, blocked = capture_docker_sandbox_proof()
    assert code == 2
    assert blocked["status"] == "blocked"
    assert blocked["blocker"] == "DOCKER_DAEMON_UNAVAILABLE"
    assert blocked["sandbox_verified"] is False

    # Mocked live sandbox run succeeds end-to-end
    monkeypatch.setattr("scripts.ops.capture_docker_sandbox_proof.check_docker_available", lambda: True)
    monkeypatch.setattr("scripts.ops.capture_docker_sandbox_proof.shutil.which", lambda _: "docker")

    def _fake_run(cmd, *, timeout_s: float = 60.0):
        joined = " ".join(cmd)
        if "ps -q" in joined:
            return SimpleNamespace(returncode=0, stdout="cid123456\n", stderr="")
        if "/tmp/.vantage-sandbox-active" in joined:
            return SimpleNamespace(returncode=0, stdout="1\n", stderr="")
        if "iptables -S OUTPUT" in joined:
            return SimpleNamespace(returncode=0, stdout=valid_v4, stderr="")
        if "ip6tables -S OUTPUT" in joined:
            return SimpleNamespace(returncode=0, stdout=valid_v6, stderr="")
        if "id -u" in joined:
            return SimpleNamespace(returncode=0, stdout="10001\n", stderr="")
        if "ps -eo" in joined:
            return SimpleNamespace(returncode=0, stdout="10001 vantage-miner\n", stderr="")
        if "create_connection" in joined:
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps(
                    {
                        "169.254.169.254:80": {"blocked": True, "error": "TimeoutError"},
                        "10.0.0.1:80": {"blocked": True, "error": "TimeoutError"},
                        "192.168.1.1:80": {"blocked": True, "error": "TimeoutError"},
                    }
                ),
                stderr="",
            )
        if "sync_playwright" in joined:
            return SimpleNamespace(
                returncode=0,
                stdout=json.dumps(
                    {
                        "wallet_installed": True,
                        "eip6963_announced": True,
                        "rpc_calls_observed": 1,
                        "no_real_keys": True,
                        "sandbox_marker_present": True,
                    }
                ),
                stderr="",
            )
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("scripts.ops.capture_docker_sandbox_proof._run_cmd", _fake_run)
    code_ok, proof = capture_docker_sandbox_proof(build=False)
    assert code_ok == 0
    assert proof["status"] == "succeeded"
    assert proof["sandbox_verified"] is True
    assert proof["uid_10001_verified"] is True
    assert proof["internal_egress_blocked"] is True
    assert proof["eip6963_sentinel_verified"] is True
    assert proof["process_list"] == ["10001 vantage-miner"]

    # Fallback to /proc Python reader when `ps` binary is absent in minimal image
    def _fake_run_no_ps(cmd, *, timeout_s: float = 60.0):
        joined = " ".join(cmd)
        if "ps -eo" in joined:
            return SimpleNamespace(
                returncode=1,
                stdout="",
                stderr='exec: "ps": executable file not found in $PATH',
            )
        if "/proc/[0-9]*" in joined:
            return SimpleNamespace(
                returncode=0,
                stdout="10001 vantage-miner --host 0.0.0.0 --port 8091\n",
                stderr="",
            )
        return _fake_run(cmd, timeout_s=timeout_s)

    monkeypatch.setattr("scripts.ops.capture_docker_sandbox_proof._run_cmd", _fake_run_no_ps)
    code_fb, proof_fb = capture_docker_sandbox_proof(build=False)
    assert code_fb == 0
    assert proof_fb["process_list"] == ["10001 vantage-miner --host 0.0.0.0 --port 8091"]

    # Sentinel probe must use real navigation (page.route + page.goto), never page.set_content()
    from scripts.ops.capture_docker_sandbox_proof import _PLAYWRIGHT_SENTINEL_PROBE_PY

    assert not any(
        ln.lstrip().startswith("page.set_content")
        for ln in _PLAYWRIGHT_SENTINEL_PROBE_PY.splitlines()
    )
    assert "page.route(" in _PLAYWRIGHT_SENTINEL_PROBE_PY
    assert "page.goto(" in _PLAYWRIGHT_SENTINEL_PROBE_PY


def test_checkpoint2_readiness_separates_local_vs_external(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Default repo audit: local verified, external pending
    code, report = evaluate_checkpoint2_readiness(repo_root=ROOT, strict_external=False)
    assert code == 0
    assert report["VERIFIED_LOCAL"]["status"] == "VERIFIED"
    assert report["PHASE3_EXTERNAL"]["status"] == "PENDING_EXTERNAL"
    assert report["PHASE3_EXTERNAL"]["verified_count"] == 0
    assert report["ready_for_submission"] is False

    code_strict, _ = evaluate_checkpoint2_readiness(repo_root=ROOT, strict_external=True)
    assert code_strict == 2

    # Valid external proofs -> 4/4 VERIFIED
    testnet_p = tmp_path / "testnet_proof.json"
    testnet_p.write_text(
        json.dumps(
            {
                "status": "succeeded",
                "live_testnet_verified": True,
                "network": "test",
                "netuid": 99,
                "block_number": 8607000,
                "neuron_count": 6,
                "neurons": [
                    {"uid": 0, "hotkey": "5Hk0"},
                    {"uid": 1, "hotkey": "5Hk1"},
                    {"uid": 2, "hotkey": "5Hk2"},
                    {"uid": 3, "hotkey": "5Hk3"},
                    {"uid": 4, "hotkey": "5Hk4"},
                    {"uid": 5, "hotkey": "5Hk5"},
                ],
                "weight_included": True,
                "extrinsic_hash": "0xabc123",
            }
        ),
        encoding="utf-8",
    )
    egress_p = tmp_path / "egress_proof.json"
    egress_p.write_text(
        json.dumps(
            {
                "status": "succeeded",
                "egress_verified": True,
                "multi_region_independent": True,
                "regions_verified": ["APAC-SG", "EU-DE"],
                "distinct_public_ips": ["93.184.216.34", "138.201.10.5"],
                "distinct_prefix_hashes": ["pref_sg_01", "pref_de_02"],
            }
        ),
        encoding="utf-8",
    )
    docker_p = tmp_path / "docker_sandbox_proof.json"
    docker_p.write_text(
        json.dumps(
            {
                "status": "succeeded",
                "sandbox_verified": True,
                "uid_10001_verified": True,
                "runtime_uid": "10001",
                "internal_egress_blocked": True,
                "eip6963_sentinel_verified": True,
                "iptables_output": [
                    "-A OUTPUT -d 127.0.0.11/32 -p udp -m udp --dport 53 -j ACCEPT",
                    "-A OUTPUT -d 127.0.0.11/32 -p tcp -m tcp --dport 53 -j ACCEPT",
                    "-A OUTPUT -d 169.254.169.254/32 -j DROP",
                    "-A OUTPUT -d 169.254.0.0/16 -j DROP",
                    "-A OUTPUT -d 0.0.0.0/8 -j DROP",
                    "-A OUTPUT -d 10.0.0.0/8 -j DROP",
                    "-A OUTPUT -d 172.16.0.0/12 -j DROP",
                    "-A OUTPUT -d 192.168.0.0/16 -j DROP",
                    "-A OUTPUT -d 100.64.0.0/10 -j DROP",
                    "-A OUTPUT -d 127.0.0.0/8 -j DROP",
                    "-A OUTPUT -d 198.18.0.0/15 -j DROP",
                    "-A OUTPUT -d 224.0.0.0/4 -j DROP",
                    "-A OUTPUT -d 240.0.0.0/4 -j DROP",
                    "-A OUTPUT -p udp -m udp --dport 53 -j DROP",
                    "-A OUTPUT -p tcp -m tcp --dport 53 -j DROP",
                    "-A OUTPUT -p udp ! --dport 53 -j DROP",
                ],
                "ip6tables_output": [],
            }
        ),
        encoding="utf-8",
    )

    code_full, rep_full = evaluate_checkpoint2_readiness(
        repo_root=ROOT,
        testnet_proof=testnet_p,
        egress_proof=egress_p,
        docker_proof=docker_p,
        dashboard_url="https://vantage.example.com",
        probe_dashboard=False,
        strict_external=True,
    )
    assert code_full == 0
    assert rep_full["PHASE3_EXTERNAL"]["status"] == "VERIFIED"
    assert rep_full["PHASE3_EXTERNAL"]["verified_count"] == 4
    assert rep_full["ready_for_submission"] is True

    # Tampered loopback IP or missing distinct_prefix_hashes (< 2) in egress_proof.json must fail closed
    egress_bad = tmp_path / "egress_bad.json"
    egress_bad.write_text(
        json.dumps(
            {
                "status": "succeeded",
                "egress_verified": True,
                "multi_region_independent": True,
                "regions_verified": ["APAC-SG", "EU-DE"],
                "distinct_public_ips": ["127.0.0.1", "138.201.10.5"],
                "distinct_prefix_hashes": ["pref_1", "pref_2"],
            }
        ),
        encoding="utf-8",
    )
    code_bad, rep_bad = evaluate_checkpoint2_readiness(
        repo_root=ROOT,
        egress_proof=egress_bad,
        strict_external=False,
    )
    assert code_bad == 2
    assert rep_bad["PHASE3_EXTERNAL"]["gates"]["multi_region_egress_proof"]["status"] == "FAILED"

    egress_one_pref = tmp_path / "egress_one_pref.json"
    egress_one_pref.write_text(
        json.dumps(
            {
                "status": "succeeded",
                "egress_verified": True,
                "multi_region_independent": True,
                "regions_verified": ["APAC-SG", "EU-DE"],
                "distinct_public_ips": ["93.184.216.34", "138.201.10.5"],
                "distinct_prefix_hashes": ["only_one_prefix"],
            }
        ),
        encoding="utf-8",
    )
    code_pref, rep_pref = evaluate_checkpoint2_readiness(
        repo_root=ROOT,
        egress_proof=egress_one_pref,
        strict_external=False,
    )
    assert code_pref == 2
    assert rep_pref["PHASE3_EXTERNAL"]["gates"]["multi_region_egress_proof"]["status"] == "FAILED"

    # Single-UID self-vote proof (neuron_count < 4 or < 4 distinct hotkeys) must fail closed
    testnet_single = tmp_path / "testnet_single.json"
    testnet_single.write_text(
        json.dumps(
            {
                "status": "succeeded",
                "live_testnet_verified": True,
                "network": "test",
                "netuid": 682,
                "block_number": 8606802,
                "neuron_count": 1,
                "neurons": [{"uid": 0, "hotkey": "5OnlyOne"}],
                "weight_included": True,
                "extrinsic_hash": "8606802-0006",
            }
        ),
        encoding="utf-8",
    )
    code_single, rep_single = evaluate_checkpoint2_readiness(
        repo_root=ROOT,
        testnet_proof=testnet_single,
        strict_external=False,
    )
    assert code_single == 2
    assert rep_single["PHASE3_EXTERNAL"]["gates"]["testnet_live_proof"]["status"] == "FAILED"

    # validate_dashboard_url probes both / and /api/gateway/health
    from scripts.ops.checkpoint2_readiness import validate_dashboard_url

    class _FakeDashClient:
        def __init__(self, gw_status: int) -> None:
            self.gw_status = gw_status

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url: str):
            if url.endswith("/api/gateway/health"):
                return SimpleNamespace(status_code=self.gw_status)
            return SimpleNamespace(status_code=200)

    monkeypatch.setattr("scripts.ops.checkpoint2_readiness.httpx.Client", lambda **kw: _FakeDashClient(200))
    dash_ok = validate_dashboard_url("https://vantage.example.com", probe=True)
    assert dash_ok["status"] == "VERIFIED"
    assert dash_ok["gateway_http_status"] == 200

    monkeypatch.setattr("scripts.ops.checkpoint2_readiness.httpx.Client", lambda **kw: _FakeDashClient(502))
    dash_fail = validate_dashboard_url("https://vantage.example.com", probe=True)
    assert dash_fail["status"] == "FAILED"
    assert "502" in dash_fail["detail"]


def test_phase3_files_present_and_zero_em_dashes() -> None:
    phase3_files = (
        "scripts/deploy/egress-witness/Dockerfile",
        "scripts/deploy/egress-witness/docker-compose.yml",
        "scripts/deploy/egress-witness/README.md",
        "scripts/ops/verify_multi_region_egress.py",
        "scripts/ops/capture_docker_sandbox_proof.py",
        "scripts/ops/checkpoint2_readiness.py",
        "scripts/servers/egress_witness_server.py",
        "rust/crates/vantage-services/src/egress_witness.rs",
        "tests/e2e/test_phase3_ops.py",
        "scripts/deploy/vps/Dockerfile.gateway",
        "scripts/deploy/vps/Caddyfile",
        "scripts/deploy/vps/docker-compose.gateway.yml",
        "scripts/deploy/vps/bootstrap-ubuntu.sh",
        "scripts/deploy/vps/README.md",
        "scripts/ops/build_checkpoint2_pdf.py",
        "submission/DEMO_VIDEO_SCRIPT.md",
    )
    for rel in phase3_files:
        fp = ROOT / rel
        assert fp.is_file(), f"Missing Phase 3 file: {rel}"
        assert "\u2014" not in fp.read_text(encoding="utf-8"), f"Em-dash found in {rel}"


def test_vps_bootstrap_kit_invariants() -> None:
    import shutil

    dockerfile = (ROOT / "scripts/deploy/vps/Dockerfile.gateway").read_text(encoding="utf-8")
    assert "USER vantage" in dockerfile
    assert "EXPOSE 8080" in dockerfile
    assert "/health" in dockerfile
    assert '"gateway"' in dockerfile
    assert "--locked" in dockerfile

    witness_df = (ROOT / "scripts/deploy/egress-witness/Dockerfile").read_text(encoding="utf-8")
    assert "USER vantage" in witness_df
    assert "--locked" in witness_df
    assert "vantage witness" in witness_df
    assert "scripts/__init__.py" not in witness_df

    caddyfile = (ROOT / "scripts/deploy/vps/Caddyfile").read_text(encoding="utf-8")
    assert "{$VANTAGE_PUBLIC_HOST}" in caddyfile
    assert "reverse_proxy {$VANTAGE_UPSTREAM:vantage-gateway:8080}" in caddyfile
    assert "Strict-Transport-Security" in caddyfile

    compose = (ROOT / "scripts/deploy/vps/docker-compose.gateway.yml").read_text(encoding="utf-8")
    assert "vantage-gateway:" in compose
    assert "caddy:" in compose
    assert "VANTAGE_PUBLIC_HOST" in compose
    assert "VANTAGE_TRUST_REVERSE_PROXY" in compose
    assert "service_healthy" in compose
    assert "read_only: true" in compose

    bootstrap = (ROOT / "scripts/deploy/vps/bootstrap-ubuntu.sh").read_text(encoding="utf-8")
    assert "set -euo pipefail" in bootstrap
    assert "--mode" in bootstrap
    assert "sslip.io" in bootstrap
    assert "ufw allow 22/tcp" in bootstrap
    assert "docker.io docker-compose-v2" in bootstrap
    assert "get.docker.com" not in bootstrap
    assert "\r\n" not in bootstrap

    entrypoint = (ROOT / "scripts/deploy/sandbox-entrypoint.sh").read_text(encoding="utf-8")
    assert "\r\n" not in entrypoint
    assert "iptables -F OUTPUT" in entrypoint

    # Syntax-check shell scripts with bash -n when bash is available (native Linux/macOS or Git Bash/WSL)
    bash_exe = shutil.which("bash")
    if bash_exe and "system32" not in bash_exe.lower():
        for sh_rel in ("scripts/deploy/vps/bootstrap-ubuntu.sh", "scripts/deploy/sandbox-entrypoint.sh"):
            subprocess.run([bash_exe, "-n", str(ROOT / sh_rel)], check=True)

    # Validate compose YAML structures when PyYAML is available
    try:
        import yaml  # type: ignore
    except ImportError:
        yaml = None
    if yaml is not None:
        for comp_rel in (
            "scripts/deploy/vps/docker-compose.gateway.yml",
            "scripts/deploy/egress-witness/docker-compose.yml",
            "scripts/deploy/docker-compose.browser-sandbox.yml",
        ):
            parsed = yaml.safe_load((ROOT / comp_rel).read_text(encoding="utf-8"))
            assert isinstance(parsed, dict) and "services" in parsed and len(parsed["services"]) >= 1

    # Verify witness_region == "GLOBAL" is rejected when verifying named regions
    w_sec = "phase3-global-check"
    c_sec = "phase3-global-caller"
    app_global = create_witness_app(
        witness_secret=w_sec,
        caller_hmac_secret=c_sec,
        trust_x_forwarded_for=True,
        region="GLOBAL",
    )
    app_de = create_witness_app(
        witness_secret=w_sec,
        caller_hmac_secret=c_sec,
        trust_x_forwarded_for=True,
        region="EU-DE",
    )
    global_client = _route_witness_apps(
        {
            "https://global.witness.example": (TestClient(app_global), "93.184.216.34"),
            "https://de.witness.example": (TestClient(app_de), "138.201.10.5"),
        }
    )
    try:
        code_glob, rep_glob = verify_multi_region_egress(
            witnesses=[("APAC-SG", "https://global.witness.example"), ("EU-DE", "https://de.witness.example")],
            uid=1,
            hotkey="5MinerHotkeyTest",
            caller_secret=c_sec,
            witness_secret=w_sec,
            client=global_client,
        )
    finally:
        global_client.close()
    assert code_glob == 2
    assert rep_glob["blocker"] == "WITNESS_VERIFICATION_FAILED"
    assert "REGION_MISMATCH:GLOBAL" in (rep_glob["results"][0]["error"] or "")


def test_build_checkpoint2_pdf_smoke(tmp_path: Path) -> None:
    from scripts.ops.build_checkpoint2_pdf import (
        FALLBACK_DOCKER_PROOF,
        FALLBACK_TESTNET_PROOF,
        build_checkpoint2_pdf,
        build_html_document,
    )

    html_doc = build_html_document(
        testnet=FALLBACK_TESTNET_PROOF,
        docker_proof=FALLBACK_DOCKER_PROOF,
        egress_proof={},
        dashboard_url=None,
        gateway_url=None,
    )
    assert "\u2014" not in html_doc
    assert "NetUID 682" in html_doc
    assert "UID 10001" in html_doc

    out_pdf = tmp_path / "checkpoint2_smoke.pdf"
    generated = build_checkpoint2_pdf(
        out_path=out_pdf,
        testnet_proof_path=ROOT / "artifacts/phase3/testnet_proof.json",
        docker_proof_path=ROOT / "artifacts/phase3/docker_sandbox_proof.json",
    )
    assert generated == out_pdf
    raw = out_pdf.read_bytes()
    assert raw.startswith(b"%PDF-")
    assert b"%%EOF" in raw
    assert len(raw) > 1000


def test_demo_script_structure_and_zero_em_dashes() -> None:
    script_text = (ROOT / "submission/DEMO_VIDEO_SCRIPT.md").read_text(encoding="utf-8")
    assert "\u2014" not in script_text
    for marker in ("0:00 - 0:25", "0:25 - 1:05", "1:05 - 1:45", "1:45 - 2:15", "2:15 - 2:45", "NetUID 682", "10001"):
        assert marker in script_text


def test_cross_region_peer_ring_attestation_verification() -> None:
    specs = parse_ssh_ring_specs("apac-sg=root@1.2.3.4:8790, eu-de=ubuntu@5.6.7.8")
    assert specs == [
        ("APAC-SG", "root@1.2.3.4", "http://1.2.3.4:8790"),
        ("EU-DE", "ubuntu@5.6.7.8", "http://5.6.7.8:8790"),
    ]

    w_sec = "ring-witness-sec"
    c_sec = "ring-caller-sec"
    app_sg = create_witness_app(witness_secret=w_sec, caller_hmac_secret=c_sec, trust_x_forwarded_for=True, region="APAC-SG")
    app_de = create_witness_app(witness_secret=w_sec, caller_hmac_secret=c_sec, trust_x_forwarded_for=True, region="EU-DE")
    app_us = create_witness_app(witness_secret=w_sec, caller_hmac_secret=c_sec, trust_x_forwarded_for=True, region="US-NY")

    client = _route_witness_apps(
        {
            "http://fra.example:8790": (TestClient(app_de), "128.199.10.20"),
            "http://nyc.example:8790": (TestClient(app_us), "138.201.40.50"),
            "http://sgp.example:8790": (TestClient(app_sg), "159.65.70.80"),
        }
    )
    try:
        c1, r1 = request_single_witness_attestation(
            region="APAC-SG",
            witness_url="http://fra.example:8790",
            uid=1,
            hotkey="5MinerHotkeyRing",
            caller_secret=c_sec,
            client=client,
        )
        c2, r2 = request_single_witness_attestation(
            region="EU-DE",
            witness_url="http://nyc.example:8790",
            uid=1,
            hotkey="5MinerHotkeyRing",
            caller_secret=c_sec,
            client=client,
        )
        c3, r3 = request_single_witness_attestation(
            region="US-NY",
            witness_url="http://sgp.example:8790",
            uid=1,
            hotkey="5MinerHotkeyRing",
            caller_secret=c_sec,
            client=client,
        )
    finally:
        client.close()

    assert (c1, c2, c3) == (0, 0, 0)
    code_ok, report = verify_attestation_records([r1, r2, r3], witness_secret=w_sec, min_regions=2)
    assert code_ok == 0
    assert report["status"] == "succeeded"
    assert report["egress_verified"] is True
    assert report["multi_region_independent"] is True
    assert report["regions_verified"] == ["APAC-SG", "EU-DE", "US-NY"]
    assert report["distinct_public_ips"] == ["128.199.10.20", "138.201.40.50", "159.65.70.80"]

    # Wrong witness secret must fail closed
    code_bad, rep_bad = verify_attestation_records([r1, r2], witness_secret="wrong-sec", min_regions=2)
    assert code_bad == 2
    assert rep_bad["blocker"] == "WITNESS_VERIFICATION_FAILED"
    assert rep_bad["egress_verified"] is False

    # Duplicate public IP across two regions must fail closed
    r2_dup = dict(r1)
    r2_dup["caller_region"] = "EU-DE"
    code_dup, rep_dup = verify_attestation_records([r1, r2_dup], witness_secret=w_sec, min_regions=2)
    assert code_dup == 2
    assert rep_dup["blocker"] == "DUPLICATE_EGRESS_IP"


def test_submission_docs_and_pdf_builder_ci_drift_guard() -> None:
    """CI drift guard preventing stale sentinels, outdated test/rule counts, and wrong HackQuest dates."""
    date_guarded_files = (
        "scripts/ops/build_checkpoint2_pdf.py",
        "submission/COMPLIANCE_AND_DISCLOSURES.md",
        "submission/GTM_PITCH.md",
        "submission/PITCH_DECK.md",
        "submission/PROPOSAL_CHECKPOINT_2.md",
        "submission/ROADMAP.md",
        "submission/SUBMISSION_ANSWERS.md",
        "submission/SUBMISSION_CHECKLIST.md",
    )
    all_guarded_files = date_guarded_files + (
        "README.md",
        ".github/SECURITY.md",
        "docs/architecture.md",
        "docs/mechanism.md",
        "submission/DEMO_VIDEO_SCRIPT.md",
        "submission/README_DISCLOSURE.md",
        "web/src/lib/vantage-docs.ts",
        "web/src/components/VantageDocsShell.tsx",
        "web/src/components/landing/FindingsAndComparisonSection.tsx",
        "web/src/components/landing/EditorialChaptersSection.tsx",
        "web/src/components/motion/PipelineGraph.tsx",
    )
    forbidden_tokens = (
        "0x000...dEaD",
        "0x0000...dEaD",
        "0x000..dEaD",
        "0x00...dEaD",
        "0x000000000000000000000000000000000000dEaD",
        "60/60",
        "14 iptables",
        "14 IPv4",
        "246.2 ms",
        "946.1 ms",
        "delta >= 0.65",
        "Jan 12, 2027",
        "Jan 16, 2027",
        "Dec 22, 2026",
        "Dec 6, 2026",
        "\u2014",
    )
    for rel in all_guarded_files:
        text = (ROOT / rel).read_text(encoding="utf-8")
        for token in forbidden_tokens:
            assert token not in text, f"Stale/forbidden token {token!r} found in {rel}"
        if rel in date_guarded_files:
            assert "Jan 23, 2027" in text, f"Expected official Reward Announcement date 'Jan 23, 2027' in {rel}"


def test_cgnat_relay_python_worker_end_to_end_scores_geo_one(monkeypatch: pytest.MonkeyPatch) -> None:
    """E2E CGNAT outbound pull worker: validator -> /relay/enqueue -> worker /relay/pull -> /relay/submit -> geo_score=1.0."""
    # Local lab only: the live drainer page is region-cloaked by header on the loopback canary,
    # which needs the explicit test hook. The canary check itself below is header-less.
    monkeypatch.setenv("VANTAGE_CANARY_TEST_HOOK", "1")
    import socket
    import threading
    import time

    import uvicorn

    from scripts.servers.canary_server import create_canary_app
    from subnet.canary import RemoteCanaryRegistry, new_slug, per_miner_canary_url
    from subnet.ed25519_pure import Ed25519Keypair
    from subnet.miner import BaseMiner
    from subnet.relay import RelayPullWorker, create_relay_app, enqueue_relay_challenge
    from subnet.validator import BaseValidator

    def _free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return int(s.getsockname()[1])

    def _start_uvicorn(app, port: int):
        config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        deadline = time.monotonic() + 5.0
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.02)
        return server, thread

    beacon_secret = "py-cgnat-beacon-sec"
    val_kp = Ed25519Keypair.from_seed(bytes([0x51] * 32))
    miner_kp = Ed25519Keypair.from_seed(bytes([0x62] * 32))

    canary_port = _free_port()
    relay_port = _free_port()
    canary_srv, canary_th = _start_uvicorn(
        create_canary_app(beacon_secret=beacon_secret, allow_legacy_header_mode=True),
        canary_port,
    )
    relay_app = create_relay_app(
        allow_open=False,
        validator_allowed_hotkeys=[val_kp.hotkey],
        miner_allowed_hotkeys=[miner_kp.hotkey],
    )
    relay_srv, relay_th = _start_uvicorn(relay_app, relay_port)
    relay_url = f"http://127.0.0.1:{relay_port}"

    try:
        miner = BaseMiner(
            uid=11,
            region="APAC-ID",
            asn="AS7713",
            asn_tier="residential",
            ip_prefix_hash="pref_cgnat_py_11",
            keypair=miner_kp,
            allow_loopback_ports=(canary_port,),
        )
        worker = RelayPullWorker(miner=miner, relay_url=relay_url, keypair=miner_kp, wait_ms=2500)

        validator = BaseValidator(
            task_type="live_probe",
            allow_hmac=False,
            allow_unverified_geo=False,
        )

        # 1. Unauthenticated /relay/enqueue must fail closed with 401
        unauth_syn = validator.build_challenge(
            target_url=f"http://127.0.0.1:{canary_port}/",
            target_region="APAC-ID",
            probe_tier="tier1_fast",
            task_type="canary",
        )
        unauth = httpx.post(
            f"{relay_url}/relay/enqueue",
            json={"target_uid": 11, "deadline_ms": 1000, "synapse": unauth_syn.to_dict()},
            timeout=5.0,
        )
        assert unauth.status_code == 401

        # 2. Canary witness through CGNAT outbound pull worker. Header-less canary: the validator
        #    gives the miner its own opaque canary URL and registers the hotkey-bound beacon.
        canary_slug = new_slug()
        canary_syn = validator.build_challenge(
            target_url=per_miner_canary_url(f"http://127.0.0.1:{canary_port}/", canary_slug),
            target_region="APAC-ID",
            probe_tier="tier1_fast",
            task_type="canary",
            miner_uid=11,
            receiver_hotkey=miner_kp.hotkey,
        )
        RemoteCanaryRegistry(f"http://127.0.0.1:{canary_port}", beacon_secret).register(
            canary_slug, nonce=canary_syn.nonce, region="APAC-ID", hotkey=miner_kp.hotkey
        )
        stop_ev = threading.Event()
        worker_errors: list[Exception] = []

        def _run_worker(count: int) -> None:
            try:
                worker.run_forever(stop_event=stop_ev, max_tasks=count)
            except Exception as exc:  # pragma: no cover
                worker_errors.append(exc)

        w_thread = threading.Thread(target=_run_worker, args=(2,), daemon=True)
        w_thread.start()

        canary_resp = enqueue_relay_challenge(
            relay_url,
            canary_syn,
            target_uid=11,
            target_region="APAC-ID",
            deadline_ms=5000,
            keypair=val_kp,
        )
        assert validator.verify_canary_witness(
            11,
            canary_resp,
            beacon_secret=beacon_secret,
            expected_hotkey=miner_kp.hotkey,
        ) is True

        # 3. Live cloaked drainer probe through CGNAT outbound pull worker
        live_syn = validator.build_challenge(
            target_url=f"http://127.0.0.1:{canary_port}/permit2-kit",
            target_region="APAC-ID",
            probe_tier="tier1_fast",
            task_type="live_probe",
            payload={
                "baseline_html": "<html><head><title>Clean</title></head><body><p>Docs</p></body></html>",
                "baseline_status": 200,
            },
        )
        live_resp = enqueue_relay_challenge(
            relay_url,
            live_syn,
            target_uid=11,
            target_region="APAC-ID",
            deadline_ms=5000,
            keypair=val_kp,
        )
        stop_ev.set()
        w_thread.join(timeout=5.0)
        assert not worker_errors
        assert live_resp.miner_uid == 11
        assert live_resp.status_class == "cloaked_malicious"
        assert live_resp.signer_hotkey == miner_kp.hotkey
        assert live_resp.signature is not None

        obs = validator.default_scorer(
            live_resp,
            expected_uid=11,
            expected_hotkey=miner_kp.hotkey,
            observed_latency_ms=30.0,
        )
        assert obs.geo_score == 1.0
        assert obs.correctness > 0.9
    finally:
        relay_srv.should_exit = True
        canary_srv.should_exit = True
        relay_th.join(timeout=3.0)
        canary_th.join(timeout=3.0)


def test_cgnat_relay_uid_binding_body_cap_validation_and_bucket_eviction() -> None:
    """Verify Python relay rejects mismatched uid<->hotkey (403), >512KiB body (413), bad uid (422), and cleans empty buckets."""
    import socket
    import threading
    import time
    from types import SimpleNamespace
    import httpx
    import uvicorn
    from scripts.servers.canary_server import create_canary_app
    from subnet.canary import RemoteCanaryRegistry, new_slug, per_miner_canary_url
    from subnet.ed25519_pure import Ed25519Keypair
    from subnet.miner import BaseMiner
    from subnet.relay import (
        MAX_RELAY_BODY_BYTES,
        RelayPullWorker,
        create_relay_app,
        sign_relay_pull,
    )
    from subnet.validator import BaseValidator, run_validator_step

    def _free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return int(s.getsockname()[1])

    def _start_uvicorn(app, port: int):
        config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        deadline = time.monotonic() + 5.0
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.02)
        return server, thread

    val_kp = Ed25519Keypair.from_seed(bytes([0x41]) * 32)
    miner_a_kp = Ed25519Keypair.from_seed(bytes([0x42]) * 32)
    miner_b_kp = Ed25519Keypair.from_seed(bytes([0x43]) * 32)

    relay_port = _free_port()
    relay_app = create_relay_app(
        validator_allowed_hotkeys=[val_kp.hotkey],
        miner_allowed_hotkeys=[miner_a_kp.hotkey, miner_b_kp.hotkey],
        miner_uid_bindings={miner_a_kp.hotkey: 11, miner_b_kp.hotkey: 12},
    )
    relay_srv, relay_th = _start_uvicorn(relay_app, relay_port)
    relay_url = f"http://127.0.0.1:{relay_port}"

    canary_port = _free_port()
    canary_srv, canary_th = _start_uvicorn(
        create_canary_app(beacon_secret="relay-bind-sec", allow_legacy_header_mode=True),
        canary_port,
    )
    try:
        # 1. Allowlisted Miner B attempting /relay/pull for Miner A's uid=11 -> 403 Forbidden
        pull_nonce = "bindcheck001"
        pull_headers = sign_relay_pull(
            uid=11,
            region="APAC-ID",
            wait_ms=0,
            nonce=pull_nonce,
            keypair=miner_b_kp,
        )
        r_forbid = httpx.post(
            f"{relay_url}/relay/pull",
            json={"uid": 11, "region": "APAC-ID", "wait_ms": 0, "nonce": pull_nonce},
            headers=pull_headers,
            timeout=5.0,
        )
        assert r_forbid.status_code == 403
        assert "not bound" in r_forbid.json()["detail"].lower()

        # 2. Oversized body (>512 KiB) -> 413 Payload Too Large
        big_payload = b"{" + b'"pad":"' + (b"a" * (MAX_RELAY_BODY_BYTES + 128)) + b'"}'
        r_big = httpx.post(
            f"{relay_url}/relay/pull",
            content=big_payload,
            headers={"Content-Type": "application/json"},
            timeout=5.0,
        )
        assert r_big.status_code == 413

        # 3. Malformed / non-int uid -> 422 (never 500)
        r_bad_uid = httpx.post(
            f"{relay_url}/relay/pull",
            json={"uid": "not-an-int", "region": "APAC-ID", "wait_ms": 0, "nonce": "n1"},
            timeout=5.0,
        )
        assert r_bad_uid.status_code == 422

        r_missing_uid = httpx.post(
            f"{relay_url}/relay/submit",
            json={"nonce": "n2", "synapse": {"task_id": "t1"}},
            timeout=5.0,
        )
        assert r_missing_uid.status_code == 422

        # 4. Empty notifier/event bucket cleanup after timeout pull + run_validator_step relay wiring
        r_empty_pull = httpx.post(
            f"{relay_url}/relay/pull",
            json={"uid": 11, "region": "APAC-ID", "wait_ms": 100, "nonce": "evict001"},
            headers=sign_relay_pull(
                uid=11,
                region="APAC-ID",
                wait_ms=100,
                nonce="evict001",
                keypair=miner_a_kp,
            ),
            timeout=5.0,
        )
        assert r_empty_pull.status_code == 204
        health_after_pull = httpx.get(f"{relay_url}/health", timeout=5.0).json()
        assert health_after_pull["uid_notifier_buckets"] == 0
        assert health_after_pull["region_notifier_buckets"] == 0

        # 5. run_validator_step with relay_url dispatches and scores CGNAT miner A
        miner_a = BaseMiner(
            uid=11,
            region="APAC-ID",
            asn="AS7713",
            asn_tier="residential",
            ip_prefix_hash="pref_a",
            keypair=miner_a_kp,
            allow_loopback_ports=(canary_port,),
        )
        worker = RelayPullWorker(miner=miner_a, relay_url=relay_url, keypair=miner_a_kp, wait_ms=2000)
        stop_ev = threading.Event()
        wt = threading.Thread(target=worker.run_forever, kwargs={"stop_event": stop_ev, "max_tasks": 1}, daemon=True)
        wt.start()

        val = BaseValidator(
            task_type="live_probe",
            require_signature=True,
            allow_hmac=False,
            allow_unverified_geo=True,
            relay_url=relay_url,
        )
        wallet_stub = SimpleNamespace(hotkey=val_kp)
        resps, weights = run_validator_step(
            val,
            f"http://127.0.0.1:{canary_port}/permit2-kit",
            target_region="APAC-ID",
            probe_tier="tier1_fast",
            endpoint_bindings=[(11, miner_a_kp.hotkey)],
            mode="http",
            wallet=wallet_stub,
            force_probe=True,
        )
        stop_ev.set()
        wt.join(timeout=4.0)
        assert len(resps) == 1
        assert weights[11] == 1.0
        health_done = httpx.get(f"{relay_url}/health", timeout=5.0).json()
        assert health_done["in_flight"] == 0
        assert health_done["uid_notifier_buckets"] == 0
        assert health_done["region_notifier_buckets"] == 0
    finally:
        relay_srv.should_exit = True
        canary_srv.should_exit = True
        relay_th.join(timeout=3.0)
        canary_th.join(timeout=3.0)
