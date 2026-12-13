"""Cross-platform Blue-Green zero-downtime deployment controller and local verifier.

Mirrors the exact state machine implemented in deploy/blue-green-deploy.sh and
deploy/blue-green-rollback.sh:
  - Active slot detection from deploy/nginx/active-upstream.conf
  - Atomic upstream config swap via temp file + os.replace
  - Strict multi-endpoint readiness gate (/health, /v1/network/health, /v1/merkle/latest)
  - Safe abort on unhealthy candidate leaving live traffic untouched
  - Graceful proxy cutover and instant rollback (<1s)
  - Built-in local loopback verification harness proving 0 dropped requests under load
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import shutil
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

VALID_SLOTS = ("blue", "green")
DEFAULT_HEALTH_ENDPOINTS: Tuple[str, ...] = (
    "/health",
    "/v1/network/health",
    "/v1/merkle/latest",
)

_SLOT_PATTERNS = (
    re.compile(r"vantage-(blue|green):8080"),
    re.compile(r"Active\s+slot:\s*(blue|green)", re.IGNORECASE),
    re.compile(r'default\s+"(blue|green)"'),
)


def parse_active_slot(config_path: Path) -> str:
    """Parse active slot ('blue' or 'green') from an Nginx upstream config file.

    Defaults to 'blue' on first run when the file does not exist or has no match.
    """
    if not config_path.is_file():
        return "blue"
    text = config_path.read_text(encoding="utf-8")
    for pattern in _SLOT_PATTERNS:
        match = pattern.search(text)
        if match:
            slot = match.group(1).lower()
            if slot in VALID_SLOTS:
                return slot
    return "blue"


def select_target_slot(active_slot: str) -> str:
    """Return the standby target slot opposite to active_slot."""
    if active_slot not in VALID_SLOTS:
        raise ValueError(f"Invalid slot: {active_slot!r}. Expected one of {VALID_SLOTS}.")
    return "green" if active_slot == "blue" else "blue"


def atomic_swap_upstream(nginx_dir: Path, target_slot: str) -> Path:
    """Atomically switch active-upstream.conf to upstream-<target_slot>.conf."""
    if target_slot not in VALID_SLOTS:
        raise ValueError(f"Invalid target slot: {target_slot!r}")

    source = nginx_dir / f"upstream-{target_slot}.conf"
    if not source.is_file():
        raise FileNotFoundError(f"Missing upstream template: {source}")

    dest = nginx_dir / "active-upstream.conf"
    tmp = nginx_dir / f"active-upstream.conf.tmp.{os.getpid()}.{threading.get_ident()}"
    data = source.read_bytes()
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, dest)
    return dest


def check_readiness(
    base_url: str,
    endpoints: Sequence[str] = DEFAULT_HEALTH_ENDPOINTS,
    timeout_s: float = 5.0,
    poll_interval_s: float = 0.05,
    request_timeout_s: float = 1.5,
) -> Tuple[bool, Dict[str, int]]:
    """Poll all readiness endpoints until every endpoint returns HTTP 200 or timeout expires."""
    base = base_url.rstrip("/")
    deadline = time.monotonic() + timeout_s
    last_statuses: Dict[str, int] = {ep: 0 for ep in endpoints}

    while True:
        all_ok = True
        for ep in endpoints:
            status = _http_get_status(f"{base}{ep}", timeout_s=request_timeout_s)
            last_statuses[ep] = status
            if status != 200:
                all_ok = False
        if all_ok:
            return True, last_statuses
        if time.monotonic() >= deadline:
            return False, last_statuses
        time.sleep(poll_interval_s)


def _http_get_status(url: str, timeout_s: float = 1.5) -> int:
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            return int(resp.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)
    except Exception:
        return 0


def _http_get_with_slot(url: str, timeout_s: float = 2.0) -> Tuple[int, str, bytes]:
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            slot = resp.headers.get("X-Vantage-Slot", "")
            return int(resp.status), slot, resp.read()
    except urllib.error.HTTPError as exc:
        slot = exc.headers.get("X-Vantage-Slot", "") if exc.headers else ""
        return int(exc.code), slot, b""
    except Exception:
        return 0, "", b""


class SlotBackendServer:
    """Lightweight local HTTP server simulating a Vantage gateway slot."""

    def __init__(self, slot: str, version: str = "1.0.0", healthy: bool = True) -> None:
        if slot not in VALID_SLOTS:
            raise ValueError(f"Invalid slot: {slot!r}")
        self.slot = slot
        self.version = version
        self.healthy = healthy
        self._lock = threading.Lock()
        self.request_count = 0

        backend = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                with backend._lock:
                    backend.request_count += 1
                    is_healthy = backend.healthy

                if not is_healthy:
                    body = json.dumps(
                        {"status": "unhealthy", "slot": backend.slot, "version": backend.version}
                    ).encode("utf-8")
                    self.send_response(503)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                    return

                payload = {
                    "status": "ok",
                    "slot": backend.slot,
                    "version": backend.version,
                    "path": self.path,
                }
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._httpd.daemon_threads = True
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> "SlotBackendServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=3.0)


class BlueGreenProxyServer:
    """Thread-safe local reverse proxy with atomic reload from active-upstream.conf."""

    def __init__(self, nginx_dir: Path, slot_ports: Dict[str, int]) -> None:
        self.nginx_dir = nginx_dir
        self._slot_ports = dict(slot_ports)
        self._lock = threading.RLock()
        self._active_slot = parse_active_slot(nginx_dir / "active-upstream.conf")

        proxy = self

        class ProxyHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                slot, port = proxy.current_target()
                conn: Optional[http.client.HTTPConnection] = None
                try:
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
                    conn.request(
                        "GET",
                        self.path,
                        headers={
                            "Host": self.headers.get("Host", "127.0.0.1"),
                            "X-Forwarded-For": self.client_address[0],
                            "X-Real-IP": self.client_address[0],
                            "Connection": "close",
                        },
                    )
                    resp = conn.getresponse()
                    body = resp.read()
                    self.send_response(resp.status)
                    self.send_header("Content-Type", resp.getheader("Content-Type", "application/json"))
                    self.send_header("X-Vantage-Slot", slot)
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                except Exception as exc:
                    body = json.dumps({"error": "upstream_unavailable", "detail": str(exc)}).encode("utf-8")
                    self.send_response(502)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("X-Vantage-Slot", slot)
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                finally:
                    if conn is not None:
                        conn.close()

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), ProxyHandler)
        self._httpd.daemon_threads = True
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def current_target(self) -> Tuple[str, int]:
        with self._lock:
            slot = self._active_slot
            return slot, self._slot_ports[slot]

    def reload(self) -> str:
        new_slot = parse_active_slot(self.nginx_dir / "active-upstream.conf")
        if new_slot not in self._slot_ports:
            raise ValueError(f"Unknown upstream slot in active-upstream.conf: {new_slot!r}")
        with self._lock:
            self._active_slot = new_slot
        return new_slot

    def start(self) -> "BlueGreenProxyServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=3.0)


@dataclass
class SwitchResult:
    ok: bool
    previous_slot: str
    active_slot: str
    aborted: bool = False
    elapsed_ms: float = 0.0
    readiness_statuses: Dict[str, int] = field(default_factory=dict)
    reason: str = ""


class BlueGreenController:
    """Coordinates zero-downtime promotion and instant rollback between blue and green slots."""

    def __init__(
        self,
        nginx_dir: Path,
        slot_urls: Dict[str, str],
        proxy: BlueGreenProxyServer,
        endpoints: Sequence[str] = DEFAULT_HEALTH_ENDPOINTS,
    ) -> None:
        self.nginx_dir = nginx_dir
        self.slot_urls = dict(slot_urls)
        self.proxy = proxy
        self.endpoints = tuple(endpoints)

    def active_slot(self) -> str:
        return parse_active_slot(self.nginx_dir / "active-upstream.conf")

    def deploy(self, readiness_timeout_s: float = 3.0) -> SwitchResult:
        t0 = time.monotonic()
        current = self.active_slot()
        target = select_target_slot(current)

        ready, statuses = check_readiness(
            self.slot_urls[target],
            endpoints=self.endpoints,
            timeout_s=readiness_timeout_s,
        )
        if not ready:
            return SwitchResult(
                ok=False,
                previous_slot=current,
                active_slot=current,
                aborted=True,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                readiness_statuses=statuses,
                reason=f"Target slot '{target}' failed readiness gate: {statuses}",
            )

        atomic_swap_upstream(self.nginx_dir, target)
        self.proxy.reload()

        status, header_slot, _ = _http_get_with_slot(f"{self.proxy.base_url}/health")
        if status != 200 or header_slot != target:
            atomic_swap_upstream(self.nginx_dir, current)
            self.proxy.reload()
            return SwitchResult(
                ok=False,
                previous_slot=current,
                active_slot=current,
                aborted=True,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                readiness_statuses=statuses,
                reason=f"Live proxy verification failed (status={status}, slot={header_slot!r})",
            )

        return SwitchResult(
            ok=True,
            previous_slot=current,
            active_slot=target,
            aborted=False,
            elapsed_ms=(time.monotonic() - t0) * 1000.0,
            readiness_statuses=statuses,
            reason=f"Promoted {current} -> {target}",
        )

    def rollback(self, readiness_timeout_s: float = 2.0) -> SwitchResult:
        t0 = time.monotonic()
        current = self.active_slot()
        previous = select_target_slot(current)

        ready, statuses = check_readiness(
            self.slot_urls[previous],
            endpoints=("/health",),
            timeout_s=readiness_timeout_s,
        )
        if not ready:
            return SwitchResult(
                ok=False,
                previous_slot=current,
                active_slot=current,
                aborted=True,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                readiness_statuses=statuses,
                reason=f"Rollback slot '{previous}' is unhealthy: {statuses}",
            )

        atomic_swap_upstream(self.nginx_dir, previous)
        self.proxy.reload()

        status, header_slot, _ = _http_get_with_slot(f"{self.proxy.base_url}/health")
        if status != 200 or header_slot != previous:
            return SwitchResult(
                ok=False,
                previous_slot=current,
                active_slot=self.active_slot(),
                aborted=True,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
                readiness_statuses=statuses,
                reason=f"Post-rollback verification failed (status={status}, slot={header_slot!r})",
            )

        return SwitchResult(
            ok=True,
            previous_slot=current,
            active_slot=previous,
            aborted=False,
            elapsed_ms=(time.monotonic() - t0) * 1000.0,
            readiness_statuses=statuses,
            reason=f"Rolled back {current} -> {previous}",
        )


def run_local_verification(nginx_template_dir: Path, work_dir: Path) -> Dict[str, object]:
    """Run an end-to-end local zero-dropped-request verification of deploy, abort, and rollback."""
    work_nginx = work_dir / "nginx"
    work_nginx.mkdir(parents=True, exist_ok=True)
    for name in ("upstream-blue.conf", "upstream-green.conf", "active-upstream.conf"):
        shutil.copy2(nginx_template_dir / name, work_nginx / name)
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
        stop_flag = threading.Event()
        traffic_results: List[Tuple[int, str]] = []
        traffic_lock = threading.Lock()

        def load_worker() -> None:
            while not stop_flag.is_set():
                code, slot, _ = _http_get_with_slot(f"{proxy.base_url}/health")
                with traffic_lock:
                    traffic_results.append((code, slot))
                time.sleep(0.005)

        workers = [threading.Thread(target=load_worker, daemon=True) for _ in range(4)]
        for w in workers:
            w.start()

        time.sleep(0.05)
        promote_res = ctl.deploy(readiness_timeout_s=2.0)
        time.sleep(0.05)
        rollback_res = ctl.rollback(readiness_timeout_s=2.0)
        time.sleep(0.05)

        # Unhealthy candidate test while traffic continues on blue
        green.healthy = False
        abort_res = ctl.deploy(readiness_timeout_s=0.25)
        time.sleep(0.05)

        stop_flag.set()
        for w in workers:
            w.join(timeout=2.0)

        failed = [item for item in traffic_results if item[0] != 200]
        slots_seen = sorted({slot for _, slot in traffic_results if slot})

        return {
            "total_requests": len(traffic_results),
            "failed_requests": len(failed),
            "slots_seen": slots_seen,
            "promote": {
                "ok": promote_res.ok,
                "active_slot": promote_res.active_slot,
                "elapsed_ms": round(promote_res.elapsed_ms, 2),
            },
            "rollback": {
                "ok": rollback_res.ok,
                "active_slot": rollback_res.active_slot,
                "elapsed_ms": round(rollback_res.elapsed_ms, 2),
            },
            "unhealthy_abort": {
                "ok": abort_res.ok,
                "aborted": abort_res.aborted,
                "active_slot": abort_res.active_slot,
            },
        }
    finally:
        proxy.stop()
        blue.stop()
        green.stop()


def main(argv: Optional[Iterable[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Vantage Blue-Green deployment controller")
    sub = parser.add_subparsers(dest="command", required=True)

    p_status = sub.add_parser("status", help="Show active and standby slots")
    p_status.add_argument(
        "--nginx-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "nginx",
        help="Path to deploy/nginx directory",
    )

    p_verify = sub.add_parser(
        "verify-local",
        help="Run a local zero-dropped-request Blue-Green cutover, rollback, and abort verification",
    )
    p_verify.add_argument(
        "--nginx-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "nginx",
        help="Path to deploy/nginx directory containing upstream templates",
    )

    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command == "status":
        active = parse_active_slot(args.nginx_dir / "active-upstream.conf")
        standby = select_target_slot(active)
        print(json.dumps({"active_slot": active, "standby_slot": standby}, indent=2))
        return 0

    if args.command == "verify-local":
        import tempfile

        with tempfile.TemporaryDirectory(prefix="vantage-bg-verify-") as tmpdir:
            report = run_local_verification(args.nginx_dir, Path(tmpdir))
        print(json.dumps(report, indent=2))
        ok = (
            report["failed_requests"] == 0
            and report["promote"]["ok"] is True
            and report["rollback"]["ok"] is True
            and report["unhealthy_abort"]["aborted"] is True
        )
        return 0 if ok else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
