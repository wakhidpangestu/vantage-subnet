"""Automated verification tests for Vantage Blue-Green zero-downtime deployment."""

from __future__ import annotations

import shutil
import threading
import time
from pathlib import Path
from typing import List, Tuple

import pytest

from deploy.blue_green_ctl import (
    BlueGreenController,
    BlueGreenProxyServer,
    SlotBackendServer,
    _http_get_with_slot,
    atomic_swap_upstream,
    main as ctl_main,
    parse_active_slot,
    run_local_verification,
    select_target_slot,
)

try:
    import yaml  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover - fallback when pyyaml is absent in minimal CI
    yaml = None

REPO_ROOT = Path(__file__).resolve().parents[2]
DEPLOY_DIR = REPO_ROOT / "deploy"
NGINX_DIR = DEPLOY_DIR / "nginx"
COMPOSE_FILE = DEPLOY_DIR / "docker-compose.blue-green.yml"
WORKFLOW_FILE = REPO_ROOT / ".github" / "workflows" / "deploy-blue-green.yml"
DEPLOY_SH = DEPLOY_DIR / "blue-green-deploy.sh"
ROLLBACK_SH = DEPLOY_DIR / "blue-green-rollback.sh"
RUNBOOK_MD = DEPLOY_DIR / "BLUE_GREEN.md"
CTL_PY = DEPLOY_DIR / "blue_green_ctl.py"

CREATED_FILES = (
    COMPOSE_FILE,
    NGINX_DIR / "vantage.conf",
    NGINX_DIR / "upstream-blue.conf",
    NGINX_DIR / "upstream-green.conf",
    NGINX_DIR / "active-upstream.conf",
    DEPLOY_SH,
    ROLLBACK_SH,
    CTL_PY,
    WORKFLOW_FILE,
    RUNBOOK_MD,
    Path(__file__).resolve(),
)


def _load_yaml_or_text(path: Path) -> Tuple[object, str]:
    text = path.read_text(encoding="utf-8")
    if yaml is not None:
        return yaml.safe_load(text), text
    return None, text


def test_compose_yaml_valid_and_complete() -> None:
    assert COMPOSE_FILE.is_file()
    parsed, text = _load_yaml_or_text(COMPOSE_FILE)

    for required_token in (
        "vantage-blue:",
        "vantage-green:",
        "vantage-proxy:",
        "127.0.0.1:8081:8080",
        "127.0.0.1:8082:8080",
        "VANTAGE_DEPLOY_SLOT: blue",
        "VANTAGE_DEPLOY_SLOT: green",
        "VANTAGE_SQLITE_WAL:",
        "nginx:1.27-alpine",
        "vantage_gateway_data:/var/lib/vantage",
        "deploy/vps/Dockerfile.gateway",
    ):
        assert required_token in text, f"Missing {required_token!r} in {COMPOSE_FILE}"

    if parsed is not None:
        assert isinstance(parsed, dict)
        services = parsed["services"]
        assert set(["vantage-blue", "vantage-green", "vantage-proxy"]).issubset(services.keys())
        for slot in ("blue", "green"):
            svc = services[f"vantage-{slot}"]
            assert "healthcheck" in svc
            assert svc["environment"]["VANTAGE_DEPLOY_SLOT"] == slot
            assert svc["environment"]["VANTAGE_SQLITE_WAL"] == "1"
            assert any("vantage_gateway_data:/var/lib/vantage" in v for v in svc["volumes"])
        proxy = services["vantage-proxy"]
        assert proxy["image"] == "nginx:1.27-alpine"
        assert any("./nginx:/etc/nginx/vantage:ro" in v for v in proxy["volumes"])


def test_github_workflow_yaml_valid_and_guarded() -> None:
    assert WORKFLOW_FILE.is_file()
    parsed, text = _load_yaml_or_text(WORKFLOW_FILE)

    for required_token in (
        "workflow_dispatch:",
        "workflow_run:",
        "Vantage CI",
        "AZURE_VM_HOST",
        "AZURE_SSH_USER",
        "AZURE_SSH_KEY",
        "blue-green-deploy.sh",
        "blue-green-rollback.sh",
        "https://vantage-subnet.vercel.app/api/subnet-status",
        "pytest tests/ops/test_blue_green_deploy.py",
    ):
        assert required_token in text, f"Missing {required_token!r} in {WORKFLOW_FILE}"

    if parsed is not None:
        assert isinstance(parsed, dict)
        # PyYAML parses top-level 'on' as boolean True in YAML 1.1
        triggers = parsed.get("on", parsed.get(True))
        assert isinstance(triggers, dict)
        assert "workflow_dispatch" in triggers
        assert "workflow_run" in triggers
        inputs = triggers["workflow_dispatch"]["inputs"]
        assert set(inputs["action"]["options"]) == {"deploy", "rollback"}
        assert "verify_vercel" in inputs
        assert "Vantage CI" in triggers["workflow_run"]["workflows"]


@pytest.mark.parametrize("script_path", [DEPLOY_SH, ROLLBACK_SH])
def test_shell_scripts_use_lf_line_endings_and_strict_mode(script_path: Path) -> None:
    assert script_path.is_file()
    raw = script_path.read_bytes()
    assert b"\r\n" not in raw, f"{script_path} must use LF line endings for Linux/Azure VMs"
    text = raw.decode("utf-8")
    assert text.startswith("#!/usr/bin/env bash\n")
    assert "set -euo pipefail" in text
    assert "nginx -t" in text
    assert "nginx -s reload" in text
    assert "--dry-run" in text


def test_nginx_templates_and_slot_parser(tmp_path: Path) -> None:
    vantage_conf = (NGINX_DIR / "vantage.conf").read_text(encoding="utf-8")
    blue_conf = (NGINX_DIR / "upstream-blue.conf").read_text(encoding="utf-8")
    green_conf = (NGINX_DIR / "upstream-green.conf").read_text(encoding="utf-8")

    assert "include /etc/nginx/vantage/active-upstream.conf;" in vantage_conf
    assert "proxy_pass http://vantage_active;" in vantage_conf
    assert "add_header X-Vantage-Slot $vantage_active_slot always;" in vantage_conf
    assert "proxy_next_upstream" in vantage_conf
    assert "proxy_buffering off;" in vantage_conf
    assert "X-Forwarded-For" in vantage_conf
    assert "X-Real-IP" in vantage_conf

    assert "server vantage-blue:8080" in blue_conf
    assert 'default "blue";' in blue_conf
    assert "server vantage-green:8080" in green_conf
    assert 'default "green";' in green_conf

    assert parse_active_slot(NGINX_DIR / "upstream-blue.conf") == "blue"
    assert parse_active_slot(NGINX_DIR / "upstream-green.conf") == "green"
    assert parse_active_slot(tmp_path / "does-not-exist.conf") == "blue"
    assert select_target_slot("blue") == "green"
    assert select_target_slot("green") == "blue"

    work_nginx = tmp_path / "nginx"
    work_nginx.mkdir()
    for name in ("upstream-blue.conf", "upstream-green.conf", "active-upstream.conf"):
        shutil.copy2(NGINX_DIR / name, work_nginx / name)

    atomic_swap_upstream(work_nginx, "green")
    assert parse_active_slot(work_nginx / "active-upstream.conf") == "green"
    atomic_swap_upstream(work_nginx, "blue")
    assert parse_active_slot(work_nginx / "active-upstream.conf") == "blue"


def test_live_blue_green_promote_abort_and_rollback_zero_dropped_requests(tmp_path: Path) -> None:
    work_nginx = tmp_path / "nginx"
    work_nginx.mkdir()
    for name in ("upstream-blue.conf", "upstream-green.conf", "active-upstream.conf"):
        shutil.copy2(NGINX_DIR / name, work_nginx / name)
    atomic_swap_upstream(work_nginx, "blue")

    blue = SlotBackendServer("blue", version="1.0.0", healthy=True).start()
    green = SlotBackendServer("green", version="2.0.0", healthy=True).start()
    proxy = BlueGreenProxyServer(work_nginx, {"blue": blue.port, "green": green.port}).start()
    ctl = BlueGreenController(
        work_nginx,
        {"blue": blue.base_url, "green": green.base_url},
        proxy,
    )

    try:
        # 1. Start concurrent background traffic while promoting blue -> green
        stop_flag = threading.Event()
        observed: List[Tuple[int, str]] = []
        lock = threading.Lock()

        def traffic_loop() -> None:
            while not stop_flag.is_set():
                code, slot, _ = _http_get_with_slot(f"{proxy.base_url}/health")
                with lock:
                    observed.append((code, slot))
                time.sleep(0.005)

        threads = [threading.Thread(target=traffic_loop, daemon=True) for _ in range(4)]
        for t in threads:
            t.start()

        time.sleep(0.05)
        promote = ctl.deploy(readiness_timeout_s=2.0)
        assert promote.ok is True
        assert promote.previous_slot == "blue"
        assert promote.active_slot == "green"
        assert parse_active_slot(work_nginx / "active-upstream.conf") == "green"

        time.sleep(0.05)

        # 2. Rollback green -> blue under concurrent traffic (<1s)
        rb = ctl.rollback(readiness_timeout_s=2.0)
        assert rb.ok is True
        assert rb.previous_slot == "green"
        assert rb.active_slot == "blue"
        assert rb.elapsed_ms < 1000.0
        assert parse_active_slot(work_nginx / "active-upstream.conf") == "blue"

        time.sleep(0.05)

        # 3. Unhealthy candidate aborts cleanly while blue keeps serving 100% 200 OK
        green.healthy = False
        aborted = ctl.deploy(readiness_timeout_s=0.25)
        assert aborted.ok is False
        assert aborted.aborted is True
        assert aborted.active_slot == "blue"
        assert parse_active_slot(work_nginx / "active-upstream.conf") == "blue"

        time.sleep(0.05)
        stop_flag.set()
        for t in threads:
            t.join(timeout=2.0)

        assert len(observed) >= 20, f"Expected concurrent traffic samples, got {len(observed)}"
        failures = [item for item in observed if item[0] != 200]
        assert failures == [], f"Zero-downtime violated; saw failed requests: {failures[:5]}"
        slots_seen = {slot for _, slot in observed}
        assert "blue" in slots_seen
        assert "green" in slots_seen
    finally:
        proxy.stop()
        blue.stop()
        green.stop()


def test_controller_cli_status_and_verify_local(tmp_path: Path) -> None:
    report = run_local_verification(NGINX_DIR, tmp_path / "verify")
    assert report["failed_requests"] == 0
    assert report["total_requests"] >= 10
    assert report["promote"]["ok"] is True
    assert report["rollback"]["ok"] is True
    assert report["unhealthy_abort"]["aborted"] is True

    assert ctl_main(["status", "--nginx-dir", str(NGINX_DIR)]) == 0
    assert ctl_main(["verify-local", "--nginx-dir", str(NGINX_DIR)]) == 0


def test_zero_em_dashes_across_all_blue_green_files() -> None:
    for path in CREATED_FILES:
        assert path.is_file(), f"Expected file to exist: {path}"
        text = path.read_text(encoding="utf-8")
        assert "\u2014" not in text, f"Em-dash found in {path}"
