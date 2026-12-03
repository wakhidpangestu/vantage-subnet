"""Automated Subtensor localnet/testnet proof harness for Vantage (Bittensor v11)."""

from __future__ import annotations

import argparse
import asyncio
from contextlib import suppress
import hashlib
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx
import uvicorn

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.canary_server import create_canary_app  # noqa: E402
from scripts.prove_bittensor_runtime import _truncate_ss58  # noqa: E402
from subnet.miner import BaseMiner, create_miner_app  # noqa: E402
from subnet.prober.http_prober import safe_fetch  # noqa: E402
from subnet.protocol import HAS_BITTENSOR, VantageProbeSynapse, bt  # noqa: E402
from subnet.validator import BaseValidator, run_validator_step  # noqa: E402

DEFAULT_ENDPOINTS = {
    "local": "ws://127.0.0.1:9944",
    "test": "wss://test.finney.opentensor.ai:443",
}


def resolve_endpoint(network: str, endpoint: Optional[str] = None) -> str:
    """Resolve the Substrate WebSocket RPC endpoint from CLI flags."""
    if endpoint and endpoint.strip():
        return endpoint.strip()
    return DEFAULT_ENDPOINTS.get(network, DEFAULT_ENDPOINTS["local"])


def check_docker_available(timeout_s: float = 3.0) -> bool:
    """Return True only when the docker CLI exists and the daemon socket responds."""
    if shutil.which("docker") is None:
        return False
    try:
        proc = subprocess.run(
            ["docker", "info"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout_s,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def check_endpoint_reachable(endpoint: str, timeout_s: float = 1.5) -> bool:
    """Perform a non-fabricating TCP reachability check against the RPC endpoint."""
    raw = endpoint.strip()
    if not raw:
        return False
    parsed = urlparse(raw if "://" in raw else f"ws://{raw}")
    host = parsed.hostname
    if not host:
        return False
    try:
        port = parsed.port
    except ValueError:
        return False
    if port is None:
        port = 443 if parsed.scheme == "wss" else 9944
    try:
        with socket.create_connection((host, port), timeout=timeout_s):
            return True
    except OSError:
        return False


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _start_uvicorn_thread(app: Any, port: int) -> Tuple[uvicorn.Server, threading.Thread]:
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            resp = httpx.get(f"http://127.0.0.1:{port}/health", timeout=0.5)
            if resp.status_code == 200:
                return server, thread
        except httpx.HTTPError:
            pass
        time.sleep(0.05)
    server.should_exit = True
    thread.join(timeout=2.0)
    raise RuntimeError(f"Local HTTP server failed to bind 127.0.0.1:{port}")


def _emit_report(payload: Dict[str, Any], out_path: Optional[Path] = None) -> None:
    serialized = json.dumps(payload, indent=2)
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(serialized + "\n", encoding="utf-8")
    print(serialized, flush=True)


def _blocked_report(
    *,
    blocker: str,
    network: str,
    endpoint: str,
    netuid: int,
    docker_available: bool,
    bittensor_installed: bool,
    detail: Optional[str] = None,
) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "status": "blocked",
        "blocker": blocker,
        "docker_available": bool(docker_available),
        "bittensor_installed": bool(bittensor_installed),
        "network": network,
        "endpoint": endpoint,
        "netuid": int(netuid),
    }
    if detail:
        payload["detail"] = detail
    return payload


def _load_wallet(
    name: str,
    hotkey: str,
    wallet_path: Optional[Path],
    *,
    create: bool,
) -> Tuple[Any, bool]:
    assert bt is not None
    kwargs: Dict[str, Any] = {"name": name, "hotkey": hotkey}
    if wallet_path is not None:
        kwargs["path"] = str(wallet_path)
    wallet = bt.Wallet(**kwargs)
    if create:
        if not wallet.coldkey_file.exists_on_device():
            wallet.create_new_coldkey(use_password=False, overwrite=False, suppress=True)
        if not wallet.hotkey_file.exists_on_device():
            wallet.create_new_hotkey(use_password=False, overwrite=False, suppress=True)
    ready = bool(
        wallet.coldkey_file.exists_on_device()
        and wallet.coldkeypub_file.exists_on_device()
        and wallet.hotkey_file.exists_on_device()
    )
    return wallet, ready


async def _read_chain_state(
    target_network: str,
    netuid: int,
    val_ss58: str,
    miner_ss58: str,
) -> Tuple[Any, Optional[float], Optional[float]]:
    assert bt is not None
    async with bt.Subtensor(network=target_network) as client:
        metagraph = await bt.metagraph.fetch(client, netuid)
        val_bal = await bt.reads.balance(client, val_ss58)
        miner_bal = await bt.reads.balance(client, miner_ss58)
        return metagraph, float(val_bal.tao), float(miner_bal.tao)


def _execute_intent(subtensor: Any, intent_name: str, wallet: Any, **kwargs: Any) -> bool:
    assert bt is not None
    intent_cls = getattr(bt, intent_name, None)
    if intent_cls is None:
        return False
    subtensor.execute(intent_cls(**kwargs), wallet).raise_for_failure()
    return True


def _run_real_proof(
    args: argparse.Namespace,
    *,
    endpoint: str,
    docker_available: bool,
) -> Tuple[int, Dict[str, Any]]:
    assert bt is not None
    val_wallet, val_ready = _load_wallet(
        args.validator_wallet,
        args.validator_hotkey,
        args.wallet_path,
        create=args.create_wallets,
    )
    miner_wallet, miner_ready = _load_wallet(
        args.miner_wallet,
        args.miner_hotkey,
        args.wallet_path,
        create=args.create_wallets,
    )
    if not val_ready or not miner_ready:
        return 2, _blocked_report(
            blocker="NO_WALLET",
            network=args.network,
            endpoint=endpoint,
            netuid=args.netuid,
            docker_available=docker_available,
            bittensor_installed=True,
        )

    target_network = endpoint
    try:
        metagraph, val_tao, miner_tao = asyncio.run(
            _read_chain_state(
                target_network,
                args.netuid,
                val_wallet.coldkeypub.ss58_address,
                miner_wallet.coldkeypub.ss58_address,
            )
        )
    except Exception as exc:
        return 2, _blocked_report(
            blocker="SUBTENSOR_ENDPOINT_UNREACHABLE",
            network=args.network,
            endpoint=endpoint,
            netuid=args.netuid,
            docker_available=docker_available,
            bittensor_installed=True,
            detail=f"{type(exc).__name__}: {exc}",
        )

    if val_tao is None or val_tao <= 0.0:
        return 2, _blocked_report(
            blocker="INSUFFICIENT_TAO",
            network=args.network,
            endpoint=endpoint,
            netuid=args.netuid,
            docker_available=docker_available,
            bittensor_installed=True,
            detail="Validator coldkey has zero TAO balance.",
        )

    subtensor = bt.subtensor(network=target_network)
    if (metagraph is None or not getattr(metagraph, "neurons", None)) and args.create_subnet:
        for intent_name in ("RegisterSubnet", "CreateSubnet"):
            if _execute_intent(subtensor, intent_name, val_wallet):
                break
        metagraph, val_tao, miner_tao = asyncio.run(
            _read_chain_state(
                target_network,
                args.netuid,
                val_wallet.coldkeypub.ss58_address,
                miner_wallet.coldkeypub.ss58_address,
            )
        )

    neurons = list(getattr(metagraph, "neurons", []) or []) if metagraph is not None else []
    if args.register:
        registered_hks = {str(getattr(n, "hotkey", "")) for n in neurons}
        for candidate_wallet, bal in ((val_wallet, val_tao), (miner_wallet, miner_tao)):
            if candidate_wallet.hotkey.ss58_address not in registered_hks:
                if bal is None or bal <= 0.0:
                    return 2, _blocked_report(
                        blocker="INSUFFICIENT_TAO",
                        network=args.network,
                        endpoint=endpoint,
                        netuid=args.netuid,
                        docker_available=docker_available,
                        bittensor_installed=True,
                        detail="Coldkey needs TAO to register UID on subnet.",
                    )
                for intent_name in ("BurnedRegister", "Register"):
                    if _execute_intent(subtensor, intent_name, candidate_wallet, netuid=args.netuid):
                        break
        metagraph, _, _ = asyncio.run(
            _read_chain_state(
                target_network,
                args.netuid,
                val_wallet.coldkeypub.ss58_address,
                miner_wallet.coldkeypub.ss58_address,
            )
        )
        neurons = list(getattr(metagraph, "neurons", []) or []) if metagraph is not None else []

    if not neurons:
        return 2, _blocked_report(
            blocker="METAGRAPH_EMPTY",
            network=args.network,
            endpoint=endpoint,
            netuid=args.netuid,
            docker_available=docker_available,
            bittensor_installed=True,
        )

    miner_hk = miner_wallet.hotkey.ss58_address
    miner_uids = [int(n.uid) for n in neurons if str(getattr(n, "hotkey", "")) == miner_hk]
    if not miner_uids:
        return 2, _blocked_report(
            blocker="MINER_NOT_REGISTERED",
            network=args.network,
            endpoint=endpoint,
            netuid=args.netuid,
            docker_available=docker_available,
            bittensor_installed=True,
        )
    miner_uid = miner_uids[0]

    canary_port = _free_tcp_port()
    miner_port = _free_tcp_port()
    beacon_secret = hashlib.sha256(f"{args.netuid}:{miner_hk}".encode("utf-8")).hexdigest()[:24]
    canary_url = f"http://127.0.0.1:{canary_port}/"

    miner = BaseMiner(
        uid=miner_uid,
        region=args.target_region,
        keypair=miner_wallet.hotkey,
        allow_loopback_ports=(canary_port,),
    )

    def _worker(synapse: VantageProbeSynapse) -> Dict[str, Any]:
        if synapse.task_type == "canary" and synapse.target_url.startswith(canary_url):
            headers = {"X-Vantage-Region": miner.region}
            if synapse.nonce:
                headers["X-Vantage-Nonce"] = synapse.nonce
            probe = asyncio.run(
                safe_fetch(
                    synapse.target_url,
                    headers=headers,
                    allow_loopback_ports=(canary_port,),
                )
            )
            probe_syn = VantageProbeSynapse(
                task_id=synapse.task_id,
                task_type=synapse.task_type,
                target_url=synapse.target_url,
                target_region=synapse.target_region,
                probe_tier=synapse.probe_tier,
                nonce=synapse.nonce,
                deadline_ms=synapse.deadline_ms,
                payload={
                    **(synapse.payload or {}),
                    "html": probe.text,
                    "status_code": probe.status_code,
                },
            )
            return miner.default_probe(probe_syn)
        return miner.default_probe(synapse)

    canary_server, canary_thread = _start_uvicorn_thread(create_canary_app(beacon_secret=beacon_secret), canary_port)
    miner_server, miner_thread = _start_uvicorn_thread(create_miner_app(miner, worker_fn=_worker), miner_port)
    try:
        subtensor.execute(
            bt.ServeAxon(netuid=args.netuid, ip="127.0.0.1", port=miner_port),
            miner_wallet,
        ).raise_for_failure()

        metagraph, _, _ = asyncio.run(
            _read_chain_state(
                target_network,
                args.netuid,
                val_wallet.coldkeypub.ss58_address,
                miner_hk,
            )
        )
        neurons = list(getattr(metagraph, "neurons", []) or []) if metagraph is not None else []
        block_number = int(metagraph.block) if metagraph is not None and getattr(metagraph, "block", None) is not None else None

        expected_canary = asyncio.run(
            safe_fetch(
                canary_url,
                headers={"X-Vantage-Region": args.target_region},
                allow_loopback_ports=(canary_port,),
            )
        )

        validator = BaseValidator(task_type="canary", allow_hmac=False)
        canary_responses, _ = run_validator_step(
            validator=validator,
            target_url=canary_url,
            target_region=args.target_region,
            probe_tier="tier2_browser",
            mode="bittensor",
            wallet=val_wallet,
            subtensor=subtensor,
            netuid=args.netuid,
            network=target_network,
            force_probe=True,
            task_type="canary",
            canary_expected_dom_hash=expected_canary.body_sha256,
            canary_beacon_secret=beacon_secret,
        )
        live_responses, weights = run_validator_step(
            validator=validator,
            target_url=args.target_url,
            target_region=args.target_region,
            probe_tier="tier1_fast",
            mode="bittensor",
            wallet=val_wallet,
            subtensor=subtensor,
            netuid=args.netuid,
            network=target_network,
            force_probe=True,
            task_type="live_probe",
        )
    finally:
        for srv, th in ((miner_server, miner_thread), (canary_server, canary_thread)):
            srv.should_exit = True
            with suppress(Exception):
                th.join(timeout=2.0)

    tx_status = str(validator.runtime_metadata.get("last_weight_tx_status") or "")
    extrinsic_hash = tx_status.split(":", 1)[1] if tx_status.startswith("submitted:") else None
    if not extrinsic_hash:
        return 2, _blocked_report(
            blocker="WEIGHT_TX_NOT_CONFIRMED",
            network=args.network,
            endpoint=endpoint,
            netuid=args.netuid,
            docker_available=docker_available,
            bittensor_installed=True,
            detail=f"last_weight_tx_status={tx_status or 'none'}",
        )

    uids = [int(n.uid) for n in neurons]
    hotkeys = {str(int(n.uid)): _truncate_ss58(str(getattr(n, "hotkey", "") or "")) for n in neurons}
    return 0, {
        "status": "succeeded",
        "sdk_version": str(getattr(bt, "__version__", "unknown")),
        "network": args.network,
        "endpoint": endpoint,
        "docker_available": docker_available,
        "bittensor_installed": True,
        "block_number": block_number,
        "netuid": int(args.netuid),
        "uids": uids,
        "hotkeys": hotkeys,
        "extrinsic_hash": extrinsic_hash,
        "weights": {str(uid): w for uid, w in weights.items()},
        "canary_responses": len(canary_responses),
        "live_probe_responses": len(live_responses),
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="run_subtensor_localnet_proof",
        description="Run automated Vantage proof against a real Subtensor localnet or testnet RPC.",
    )
    parser.add_argument("--network", choices=("local", "test"), default="local", help="Target Bittensor network.")
    parser.add_argument("--endpoint", default=None, help="Explicit Substrate WebSocket RPC endpoint.")
    parser.add_argument("--netuid", type=int, default=1, help="Target subnet netuid.")
    parser.add_argument("--validator-wallet", default="vantage_validator", help="Validator coldkey wallet name.")
    parser.add_argument("--validator-hotkey", default="default", help="Validator hotkey name.")
    parser.add_argument("--miner-wallet", default="vantage_miner", help="Miner coldkey wallet name.")
    parser.add_argument("--miner-hotkey", default="default", help="Miner hotkey name.")
    parser.add_argument("--wallet-path", type=Path, default=None, help="Optional Bittensor wallet base directory.")
    parser.add_argument("--create-wallets", action="store_true", help="Create missing wallet files without password.")
    parser.add_argument("--create-subnet", action="store_true", help="Create subnet when netuid has no neurons.")
    parser.add_argument("--register", action="store_true", help="Register missing hotkeys onto netuid.")
    parser.add_argument("--target-url", default="https://example.com", help="Target URL for live_probe challenge.")
    parser.add_argument("--target-region", default="APAC-ID", help="Target region for canary and live probe.")
    parser.add_argument("--out", type=Path, default=None, help="Optional JSON output file path.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    endpoint = resolve_endpoint(args.network, args.endpoint)
    docker_available = check_docker_available()
    bittensor_installed = bool(HAS_BITTENSOR and bt is not None)

    if not check_endpoint_reachable(endpoint):
        report = _blocked_report(
            blocker="SUBTENSOR_ENDPOINT_UNREACHABLE",
            network=args.network,
            endpoint=endpoint,
            netuid=args.netuid,
            docker_available=docker_available,
            bittensor_installed=bittensor_installed,
        )
        _emit_report(report, out_path=args.out)
        return 2

    if not bittensor_installed:
        report = _blocked_report(
            blocker="BITTENSOR_NOT_INSTALLED",
            network=args.network,
            endpoint=endpoint,
            netuid=args.netuid,
            docker_available=docker_available,
            bittensor_installed=False,
        )
        _emit_report(report, out_path=args.out)
        return 2

    code, report = _run_real_proof(
        args,
        endpoint=endpoint,
        docker_available=docker_available,
    )
    _emit_report(report, out_path=args.out)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
