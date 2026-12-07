"""Local multi-miner Vantage subnet cluster supervisor (canary + 5 miners + validator + API + web)."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import threading
import time
from typing import Dict, List, Optional, Sequence, Tuple
import urllib.error
import urllib.request


REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


MINER_SPECS: List[Dict[str, object]] = [
    {
        "uid": 1,
        "offset": 0,
        "region": "APAC-ID",
        "asn": "AS7713",
        "asn_tier": "residential",
        "ip_prefix_hash": "pref_apac_id_1",
        "preferred_route": "/",
    },
    {
        "uid": 2,
        "offset": 1,
        "region": "LATAM-BR",
        "asn": "AS28573",
        "asn_tier": "mobile",
        "ip_prefix_hash": "pref_latam_br_2",
        "preferred_route": "/permit2-kit",
    },
    {
        "uid": 3,
        "offset": 2,
        "region": "APAC-SG",
        "asn": "AS9506",
        "asn_tier": "residential",
        "ip_prefix_hash": "pref_sybil_sg_shared",
        "preferred_route": "/clean",
    },
    {
        "uid": 4,
        "offset": 3,
        "region": "EU-DE",
        "asn": "AS24940",
        "asn_tier": "datacenter",
        "ip_prefix_hash": "pref_eu_hetzner_4",
        "preferred_route": "/seaport-kit",
    },
    {
        "uid": 5,
        "offset": 4,
        "region": "APAC-SG",
        "asn": "AS9506",
        "asn_tier": "residential",
        "ip_prefix_hash": "pref_sybil_sg_shared",
        "preferred_route": "/clean",
    },
]


def load_dotenv_file(dotenv_path: Path, env: Dict[str, str]) -> None:
    """Parse a .env file with pure stdlib and populate missing environment keys."""
    if not dotenv_path.is_file():
        return
    try:
        lines = dotenv_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if not key:
            continue
        if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
            val = val[1:-1]
        if key not in env or env[key] == "":
            env[key] = val


def _http_status(url: str, timeout_s: float = 2.0) -> Optional[int]:
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            return int(resp.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)
    except Exception:
        return None


def wait_for_health(
    url: str,
    label: str,
    timeout_s: float = 25.0,
    stop_event: Optional[threading.Event] = None,
) -> bool:
    """Poll an HTTP endpoint until it returns HTTP 200 or timeout expires."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if stop_event is not None and stop_event.is_set():
            return False
        if _http_status(url, timeout_s=2.0) == 200:
            return True
        time.sleep(0.4)
    print(f"[warn] Timed out waiting for {label} at {url}", flush=True)
    return False


def _find_web_runner(web_dir: Path) -> Optional[List[str]]:
    if not web_dir.is_dir():
        return None
    pnpm_bin = shutil.which("pnpm")
    if pnpm_bin:
        return [pnpm_bin, "dev"]
    npm_bin = shutil.which("npm")
    if npm_bin:
        return [npm_bin, "run", "dev"]
    return None


def _run_validator_cycle(
    *,
    validator: object,
    canary_base: str,
    miner_endpoints: Sequence[str],
    beacon_secret: str,
    epoch_num: int,
    netuid: int,
) -> None:
    """Run one rotating canary pass plus a multi-region live probe batch across all 5 miners."""
    from subnet.miner import fetch_url_compat
    from subnet.protocol import VantageProbeSynapse
    from subnet.validator import BaseValidator, query_http_miners

    assert isinstance(validator, BaseValidator)
    validator.runtime_metadata["netuid"] = int(netuid)
    validator.runtime_metadata["network"] = "local_http_cluster"
    validator.runtime_metadata["epoch"] = int(epoch_num)

    # Check which canary routes are live (supports both pre-merge and full canary routes)
    available_routes: Dict[str, bool] = {"/": True}
    for route in ("/permit2-kit", "/seaport-kit", "/clean"):
        available_routes[route] = _http_status(f"{canary_base}{route}", timeout_s=1.5) == 200

    # 1. Rotating canary witness pass per miner region
    failed_canary_uids: set[int] = set()
    canary_checked = 0
    for spec, endpoint in zip(MINER_SPECS, miner_endpoints):
        uid = int(spec["uid"])
        region = str(spec["region"])
        canary_synapse = validator.build_challenge(
            target_url=f"{canary_base}/",
            target_region=region,
            probe_tier="tier1_fast",
            task_type="canary",
        )
        resps, _ = query_http_miners(
            canary_synapse,
            [endpoint],
            endpoint_uids=[uid],
        )
        if not resps:
            failed_canary_uids.add(uid)
            continue
        canary_checked += 1
        passed = validator.verify_canary_witness(
            uid,
            resps[0],
            beacon_secret=beacon_secret,
        )
        if not passed:
            failed_canary_uids.add(uid)
            validator._verified_regions.pop(uid, None)
            validator.region_claim_status[uid] = "canary_failed"

    # 2. Multi-region live probe batch evaluated jointly for /24 Sybil decay + 0.25x DC tier
    baseline_cache: Dict[str, Dict[str, object]] = {}
    batch_responses: List[VantageProbeSynapse] = []
    batch_bindings: List[Tuple[int, Optional[str]]] = []
    batch_latencies: List[Optional[float]] = []
    active_uids = [int(spec["uid"]) for spec in MINER_SPECS]

    for spec, endpoint in zip(MINER_SPECS, miner_endpoints):
        uid = int(spec["uid"])
        region = str(spec["region"])
        route = str(spec["preferred_route"])
        if not available_routes.get(route, False):
            route = "/"
        target_url = f"{canary_base}{route}"

        if target_url not in baseline_cache:
            b_status, b_body, _, _, b_err = fetch_url_compat(
                target_url,
                timeout_s=5.0,
                headers={"X-Vantage-Region": "US-DC"},
                allow_loopback_ports=(int(canary_base.rsplit(":", 1)[-1]),),
            )
            payload_data: Dict[str, object] = {}
            if not b_err and b_status > 0 and b_body:
                payload_data["baseline_html"] = b_body
                payload_data["baseline_status"] = b_status
            baseline_cache[target_url] = payload_data

        challenge = validator.build_challenge(
            target_url=target_url,
            target_region=region,
            probe_tier="tier1_fast",
            task_type="live_probe",
            payload=dict(baseline_cache[target_url]),
        )
        resps, lats = query_http_miners(
            challenge,
            [endpoint],
            endpoint_uids=[uid],
        )
        if resps:
            batch_responses.append(resps[0])
            batch_bindings.append((uid, None))
            batch_latencies.append(lats[0] if lats else None)

    weights = (
        validator.evaluate_step(
            batch_responses,
            expected_bindings=batch_bindings,
            active_uids=active_uids,
            observed_latencies_ms=batch_latencies,
            failed_canary_uids=failed_canary_uids,
        )
        if batch_responses
        else dict(validator.weights)
    )

    total_probes = max(1, canary_checked + len(batch_responses))
    validator.runtime_metadata["epoch"] = int(epoch_num)
    validator.runtime_metadata["canary_ratio_pct"] = round((canary_checked / total_probes) * 100.0, 1)
    validator.save_state()

    print(
        f"[validator] epoch={epoch_num} canary_ok={canary_checked - len(failed_canary_uids)}/{len(MINER_SPECS)} "
        f"responses={len(batch_responses)} weights={ {k: round(v, 4) for k, v in weights.items()} }",
        flush=True,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="run_local_cluster.py",
        description="Start full local Vantage subnet cluster (canary, 5 miners, validator state, API, web).",
    )
    parser.add_argument(
        "--no-web",
        action="store_true",
        help="Run backend cluster only (canary, 5 miners, validator, API) without Next.js dev server.",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=45.0,
        help="Seconds between background validator refresh epochs (default: 45).",
    )
    parser.add_argument(
        "--canary-port",
        type=int,
        default=8090,
        help="Port for local canary server (default: 8090).",
    )
    parser.add_argument(
        "--miner-base-port",
        type=int,
        default=8091,
        help="Starting port for the 5 regional miners (default: 8091 -> 8091..8095).",
    )
    parser.add_argument(
        "--api-port",
        type=int,
        default=8080,
        help="Port for FastAPI gateway (default: 8080).",
    )
    parser.add_argument(
        "--web-port",
        type=int,
        default=3000,
        help="Port for Next.js web UI (default: 3000).",
    )
    parser.add_argument(
        "--state-path",
        default=str(REPO_ROOT / ".vantage_runtime" / "validator_state.json"),
        help="Validator state JSON path (default: .vantage_runtime/validator_state.json).",
    )
    return parser


def _terminate_processes(procs: List[Tuple[str, subprocess.Popen[bytes]]]) -> None:
    for name, proc in reversed(procs):
        if proc.poll() is not None:
            continue
        print(f"[stop] Terminating {name} (PID {proc.pid})...", flush=True)
        try:
            proc.terminate()
        except Exception:
            pass

    deadline = time.monotonic() + 5.0
    for _, proc in reversed(procs):
        if proc.poll() is not None:
            continue
        remaining = max(0.1, deadline - time.monotonic())
        try:
            proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except Exception:
                pass


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    env = os.environ.copy()
    load_dotenv_file(REPO_ROOT / ".env", env)

    hmac_secret = env.get("VANTAGE_HMAC_SECRET") or "vantage-local-hmac"
    beacon_secret = env.get("VANTAGE_CANARY_BEACON_SECRET") or "vantage-local-cluster-beacon"
    netuid = int(env.get("VANTAGE_NETUID") or 1)
    state_path = Path(args.state_path).resolve()
    state_path.parent.mkdir(parents=True, exist_ok=True)

    miner_ports = [int(args.miner_base_port) + int(spec["offset"]) for spec in MINER_SPECS]
    miner_endpoints = [f"http://127.0.0.1:{port}" for port in miner_ports]
    miner_endpoint_bindings = [
        f"{int(spec['uid'])}@http://127.0.0.1:{port}" for spec, port in zip(MINER_SPECS, miner_ports)
    ]

    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONPATH"] = (
        f"{REPO_ROOT}{os.pathsep}{env['PYTHONPATH']}" if env.get("PYTHONPATH") else str(REPO_ROOT)
    )
    env["VANTAGE_HMAC_SECRET"] = hmac_secret
    env["VANTAGE_CANARY_BEACON_SECRET"] = beacon_secret
    env["VANTAGE_ALLOW_LOCAL_CANARY"] = "1"
    if int(args.canary_port) != 8090:
        existing_ports = [p.strip() for p in env.get("VANTAGE_ALLOW_LOOPBACK_PORTS", "").split(",") if p.strip()]
        if str(args.canary_port) not in existing_ports:
            existing_ports.append(str(args.canary_port))
        env["VANTAGE_ALLOW_LOOPBACK_PORTS"] = ",".join(existing_ports)
    env.setdefault("VANTAGE_DB_PATH", str(REPO_ROOT / "vantage.db"))
    env["VANTAGE_VALIDATOR_STATE_PATH"] = str(state_path)
    env["VANTAGE_MINER_ENDPOINTS"] = ",".join(miner_endpoint_bindings)
    env["VANTAGE_NETUID"] = str(netuid)
    if not env.get("VANTAGE_CORS_ORIGINS"):
        env["VANTAGE_CORS_ORIGINS"] = f"http://localhost:{args.web_port},http://127.0.0.1:{args.web_port}"

    stop_event = threading.Event()
    managed_procs: List[Tuple[str, subprocess.Popen[bytes]]] = []

    def _handle_signal(signum: int, _frame: object) -> None:
        print(f"\n[signal] Received signal {signum}; shutting down cluster...", flush=True)
        stop_event.set()

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)

    canary_base = f"http://127.0.0.1:{args.canary_port}"

    try:
        # 1. Start local canary server
        print(f"[1/4] Starting canary server on {canary_base}...", flush=True)
        canary_cmd = [
            sys.executable,
            "-m",
            "uvicorn",
            "scripts.canary_server:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(args.canary_port),
            "--log-level",
            "warning",
        ]
        canary_proc = subprocess.Popen(canary_cmd, cwd=str(REPO_ROOT), env=env)
        managed_procs.append(("canary_server", canary_proc))
        if not wait_for_health(f"{canary_base}/health", "canary_server", timeout_s=20.0, stop_event=stop_event):
            return 1

        # 2. Start 5 regional miners (including paired /24 Sybil pair and 0.25x datacenter node)
        print(
            f"[2/4] Starting 5 regional Vantage miners (ports {miner_ports[0]}..{miner_ports[-1]})...",
            flush=True,
        )
        miner_bootstrap = "import sys; from subnet.cli import miner_main; sys.exit(miner_main())"
        for spec, port in zip(MINER_SPECS, miner_ports):
            uid = int(spec["uid"])
            miner_cmd = [
                sys.executable,
                "-c",
                miner_bootstrap,
                "--uid",
                str(uid),
                "--region",
                str(spec["region"]),
                "--asn",
                str(spec["asn"]),
                "--asn-tier",
                str(spec["asn_tier"]),
                "--ip-prefix-hash",
                str(spec["ip_prefix_hash"]),
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--mode",
                "http",
                "--hmac-secret",
                hmac_secret,
                "--allow-local-canary",
                "--allow-open",
            ]
            proc = subprocess.Popen(miner_cmd, cwd=str(REPO_ROOT), env=env)
            managed_procs.append((f"miner_uid_{uid}", proc))

        for spec, port in zip(MINER_SPECS, miner_ports):
            uid = int(spec["uid"])
            if not wait_for_health(
                f"http://127.0.0.1:{port}/health",
                f"miner_uid_{uid}",
                timeout_s=20.0,
                stop_event=stop_event,
            ):
                return 1

        # 3. Run initial BaseValidator canary + multi-region batch before starting API gateway
        print(f"[3/4] Running initial validator consensus epoch -> {state_path}...", flush=True)
        from subnet.validator import BaseValidator

        validator = BaseValidator(
            task_type="live_probe",
            domain_cooldown_s=5.0,
            state_path=state_path,
            hmac_secret=hmac_secret,
            require_signature=True,
            allow_hmac=True,
            allow_unverified_geo=False,
        )
        epoch_counter = int(validator.runtime_metadata.get("epoch") or 0) + 1
        _run_validator_cycle(
            validator=validator,
            canary_base=canary_base,
            miner_endpoints=miner_endpoints,
            beacon_secret=beacon_secret,
            epoch_num=epoch_counter,
            netuid=netuid,
        )

        # Background daemon thread refreshing validator epochs
        refresh_interval = max(5.0, float(args.interval))

        def _validator_loop() -> None:
            nonlocal epoch_counter
            while not stop_event.wait(refresh_interval):
                epoch_counter += 1
                try:
                    _run_validator_cycle(
                        validator=validator,
                        canary_base=canary_base,
                        miner_endpoints=miner_endpoints,
                        beacon_secret=beacon_secret,
                        epoch_num=epoch_counter,
                        netuid=netuid,
                    )
                except Exception as exc:
                    print(f"[validator] refresh error: {exc}", flush=True)

        val_thread = threading.Thread(target=_validator_loop, name="vantage-validator-loop", daemon=True)
        val_thread.start()

        # 4. Start FastAPI gateway
        api_base = f"http://127.0.0.1:{args.api_port}"
        print(f"[4/4] Starting FastAPI gateway on {api_base}...", flush=True)
        api_cmd = [
            sys.executable,
            "-m",
            "uvicorn",
            "api.server:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(args.api_port),
            "--log-level",
            "info",
        ]
        api_proc = subprocess.Popen(api_cmd, cwd=str(REPO_ROOT), env=env)
        managed_procs.append(("api_gateway", api_proc))
        if not wait_for_health(f"{api_base}/health", "api_gateway", timeout_s=20.0, stop_event=stop_event):
            return 1

        # Optional Next.js dev server
        if not args.no_web:
            web_dir = REPO_ROOT / "web"
            web_cmd = _find_web_runner(web_dir)
            if web_cmd is not None:
                web_env = env.copy()
                web_env.setdefault("NEXT_PUBLIC_API_URL", api_base)
                web_env["PORT"] = str(args.web_port)
                print(f"[web] Starting Next.js UI on http://localhost:{args.web_port}...", flush=True)
                web_proc = subprocess.Popen(web_cmd, cwd=str(web_dir), env=web_env)
                managed_procs.append(("web_ui", web_proc))
            else:
                print("[web] pnpm/npm not found; skipping Next.js startup.", flush=True)

        print(
            "\n[ready] Vantage local cluster running:\n"
            f"  Canary    : {canary_base}/health\n"
            f"  Miners    : {', '.join(miner_endpoints)}\n"
            f"  Validator : {state_path}\n"
            f"  API       : {api_base}/health\n"
            + (f"  Web UI    : http://localhost:{args.web_port}\n" if not args.no_web else "")
            + "Press Ctrl+C to stop all cluster processes.",
            flush=True,
        )

        while not stop_event.is_set():
            for name, proc in managed_procs:
                rc = proc.poll()
                if rc is not None:
                    print(f"[exit] Process {name} exited with code {rc}; stopping cluster.", flush=True)
                    stop_event.set()
                    return rc if rc != 0 else 0
            time.sleep(0.5)

        return 0
    finally:
        stop_event.set()
        _terminate_processes(managed_procs)


if __name__ == "__main__":
    sys.exit(main())
