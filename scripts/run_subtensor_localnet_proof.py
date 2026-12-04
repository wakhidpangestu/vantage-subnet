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
import types
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx
import uvicorn

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.canary_server import create_canary_app  # noqa: E402
from scripts.prove_bittensor_runtime import _truncate_ss58  # noqa: E402
from subnet.auth import CallerPolicy  # noqa: E402
from subnet.miner import BaseMiner, create_miner_app  # noqa: E402
from subnet.prober.http_prober import safe_fetch  # noqa: E402
from subnet.protocol import HAS_BITTENSOR, VantageProbeSynapse, bt  # noqa: E402
from subnet.validator import (  # noqa: E402
    BaseValidator,
    _extract_axon_ip,
    compute_ip_prefix_hash,
    run_validator_step,
)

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


def _start_uvicorn_thread(app: Any, port: int, host: str = "127.0.0.1") -> Tuple[uvicorn.Server, threading.Thread]:
    config = uvicorn.Config(app, host=host, port=port, log_level="error")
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
    raise RuntimeError(f"Local HTTP server failed to bind {host}:{port}")


def _detect_local_lan_ip() -> Optional[str]:
    """Return this host's LAN address, or None when it cannot be determined.

    It must never invent an address. The previous fallback returned ``203.0.113.10``, a TEST-NET-3
    documentation address that is not routable and does not belong to the host. Advertising it as
    an Axon made the metagraph point at a phantom machine, so a validator could never reach the
    miner while the harness still reported success.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            ip_val = sock.getsockname()[0]
            if ip_val and not ip_val.startswith("127.") and not _is_unroutable_address(ip_val):
                return str(ip_val)
    except OSError:
        pass
    return None


def _is_unroutable_address(ip_value: str) -> bool:
    """True for loopback, link-local, RFC1918, CGNAT, multicast, reserved, documentation, or invalid IPs."""
    import ipaddress

    ip = (ip_value or "").strip()
    if not ip or "%" in ip:
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return True
    if not addr.is_global:
        return True
    if (
        addr.is_multicast
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True
    blocked_v4 = (
        ipaddress.ip_network("0.0.0.0/8"),
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("100.64.0.0/10"),
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("169.254.0.0/16"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("198.18.0.0/15"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
    )
    if isinstance(addr, ipaddress.IPv4Address) and any(addr in net for net in blocked_v4):
        return True
    return False


# Hostnames that identify a locally-controlled chain. Anything else must not receive dev funds.
_LOCALNET_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "0.0.0.0"})


def _assert_localnet_endpoint(endpoint: str, *, network: str) -> None:
    """Refuse to send dev-key funds unless the endpoint is provably a local chain.

    ``--network local`` only records an intent. The transaction follows ``--endpoint``, so the
    endpoint is the thing that must be checked. A remote or unrecognised endpoint means the
    ``--fund-from-alice`` flag is pointing dev money at someone else's chain.
    """
    candidate = (endpoint or "").strip()
    if not candidate:
        raise SystemExit(
            "--fund-from-alice requires an explicit local endpoint; none was resolved")

    host = ""
    if "://" in candidate:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").strip().lower()
    else:
        # Bare host:port form
        host = candidate.split("/")[0].split(":")[0].strip().lower()

    # Both conditions are required: a loopback endpoint AND a local network declaration.
    # A loopback endpoint on `--network test` still points a dev key at a chain we did not
    # declare as ours, so it is refused rather than assumed safe.
    if host in _LOCALNET_HOSTS and network == "local":
        return

    if network != "local":
        raise SystemExit(
            f"--fund-from-alice refused: network is {network!r} but the flag funds with the "
            f"well-known //Alice dev key. Dev funding is only allowed on --network local "
            f"against a local endpoint (got endpoint {endpoint!r}).")

    raise SystemExit(
        f"--fund-from-alice refused: endpoint {endpoint!r} does not resolve to loopback "
        f"(host={host!r}). Pass a local endpoint such as ws://127.0.0.1:9944, or fund the "
        "wallets yourself. Sending the well-known //Alice dev key to an arbitrary endpoint is "
        "never acceptable.")


def _resolve_axon_ip(args, *, miner_port: int) -> str:
    """Choose the Axon address to advertise, or fail closed.

    A loopback or documentation address is only acceptable for a private localnet. On any other
    network it produces a metagraph entry no validator can reach, so it must be an error rather
    than a silent fallback.
    """
    explicit = getattr(args, "axon_ip", None)
    network = getattr(args, "network", "local")

    if explicit:
        if _is_unroutable_address(explicit) and network != "local":
            raise SystemExit(
                f"refusing to advertise non-routable Axon IP {explicit!r} on network "
                f"{network!r}; pass a publicly reachable --axon-ip or use --network local")
        return str(explicit)

    if network == "local":
        detected = _detect_local_lan_ip()
        if detected:
            return detected
        # A private localnet may legitimately be loopback-only.
        return "127.0.0.1"

    detected = _detect_local_lan_ip()
    if detected:
        return detected

    raise SystemExit(
        "cannot determine a routable Axon IP for this host on network "
        f"{network!r}. Pass --axon-ip explicitly. Refusing to fall back to loopback or a "
        "documentation address: the metagraph would advertise an address no validator can "
        "reach, and the proof harness would report a false success.")


def _cohort_uids(args, miner_uid: int) -> List[int]:
    """Return the UIDs a proof run is allowed to challenge.

    A proof harness on a public metagraph must never send challenges to operators who did not
    opt in. Default is the miner under test only; ``--cohort-uids`` widens it explicitly.
    """
    raw = getattr(args, "cohort_uids", None)
    if raw:
        if isinstance(raw, (list, tuple)):
            values = [int(v) for v in raw]
        else:
            values = [int(part) for part in str(raw).replace(",", " ").split() if part.strip()]
        if values:
            return values
    return [int(miner_uid)]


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
    extra: Optional[Dict[str, Any]] = None,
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
    if extra:
        # Diagnostic context belongs in the report: a blocked run must say WHY it blocked,
        # including the real extrinsic error, not just that it did.
        payload.update({str(k): v for k, v in extra.items()})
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
    try:
        subtensor.execute(intent_cls(**kwargs), wallet).raise_for_failure()
        return True
    except Exception as exc:
        if "StorageFunctionNotFound" in f"{type(exc).__name__}: {exc}" and hasattr(subtensor, "submit_call"):
            if intent_name in ("BurnedRegister", "Register") and hasattr(bt, "calls"):
                call = bt.calls.SubtensorModule.burned_register(
                    netuid=int(kwargs["netuid"]),
                    hotkey=kwargs.get("hotkey_ss58") or wallet.hotkey.ss58_address,
                )
                res = subtensor.submit_call(call, wallet, shielded=False)
                err_txt = str(getattr(res, "error", "") or "")
                if not res.success and "already exists" not in err_txt.lower():
                    res.raise_for_failure()
                return True
        raise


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
    subtensor = bt.Subtensor(network=target_network)
    if getattr(args, "fund_from_alice", False):
        # Funding with the well-known dev key `//Alice` is only safe against a localnet we
        # control. Checking the --network flag alone was not enough: --endpoint overrides where
        # the connection actually goes, so the flag could say "local" while the transaction went
        # to an arbitrary chain. Validate the endpoint itself before touching a dev key.
        _assert_localnet_endpoint(endpoint, network=args.network)
        alice_kp = bt.sp_core.Keypair.create_from_uri("//Alice")
        alice_wallet = types.SimpleNamespace(coldkey=alice_kp, coldkeypub=alice_kp, hotkey=alice_kp)
        for target_w in (val_wallet, miner_wallet):
            subtensor.execute(
                bt.Transfer(dest_ss58=target_w.coldkeypub.ss58_address, amount_tao=bt.tao(2000.0)),
                alice_wallet,
            ).raise_for_failure()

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

    if (metagraph is None or not getattr(metagraph, "neurons", None)) and args.create_subnet:
        registered = False
        register_errors: list[str] = []
        for intent_name in ("RegisterSubnet", "CreateSubnet"):
            try:
                if _execute_intent(subtensor, intent_name, val_wallet):
                    registered = True
                    break
            except Exception as exc:
                register_errors.append(f"{intent_name}: {type(exc).__name__}: {exc}")

        started = False
        if hasattr(bt, "calls") and hasattr(bt.calls.SubtensorModule, "start_call"):
            sc = subtensor.submit_call(bt.calls.SubtensorModule.start_call(netuid=int(args.netuid)), val_wallet, shielded=False)
            sc_ok = bool(getattr(sc, "success", False))
            sc_err = str(getattr(sc, "error", "") or "")
            # "already started" is a success for our purposes; anything else is a real failure.
            if sc_ok or "already" in sc_err.lower():
                started = True
            else:
                return 2, _blocked_report(
                    blocker="SUBNET_START_FAILED",
                    network=args.network,
                    endpoint=endpoint,
                    netuid=args.netuid,
                    docker_available=docker_available,
                    bittensor_installed=True,
                    extra={
                        "start_error": sc_err,
                        "register_errors": register_errors,
                        "started": started,
                        "registered": registered,
                    },
                )

        metagraph, val_tao, miner_tao = asyncio.run(
            _read_chain_state(
                target_network,
                args.netuid,
                val_wallet.coldkeypub.ss58_address,
                miner_wallet.coldkeypub.ss58_address,
            )
        )

        # Verify the subnet actually exists now. Reporting "created" without checking is how a
        # harness reports success that the chain never delivered.
        still_empty = metagraph is None or not getattr(metagraph, "neurons", None)
        if still_empty:
            return 2, _blocked_report(
                blocker="METAGRAPH_EMPTY_AFTER_CREATE",
                network=args.network,
                endpoint=endpoint,
                netuid=args.netuid,
                docker_available=docker_available,
                bittensor_installed=True,
                extra={
                    "started": started,
                    "registered": registered,
                    "start_error": "",
                    "register_errors": register_errors,
                    "hint": "subnet was created/started but no neurons are registered yet; "
                            "register a hotkey before expecting a metagraph.",
                },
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
    miner_matches = [n for n in neurons if str(getattr(n, "hotkey", "")) == miner_hk]
    if not miner_matches:
        return 2, _blocked_report(
            blocker="MINER_NOT_REGISTERED",
            network=args.network,
            endpoint=endpoint,
            netuid=args.netuid,
            docker_available=docker_available,
            bittensor_installed=True,
        )
    miner_neuron = miner_matches[0]
    miner_uid = int(miner_neuron.uid)

    canary_port = _free_tcp_port()
    miner_port = _free_tcp_port()
    beacon_secret = hashlib.sha256(f"{args.netuid}:{miner_hk}".encode("utf-8")).hexdigest()[:24]
    canary_url = f"http://127.0.0.1:{canary_port}/"

    axon_ip = _resolve_axon_ip(args, miner_port=miner_port)
    serve_axon_tx = None
    try:
        serve_tx = subtensor.execute(
            bt.ServeAxon(netuid=args.netuid, ip=axon_ip, port=miner_port),
            miner_wallet,
        ).raise_for_failure()
        serve_axon_tx = getattr(serve_tx, "extrinsic_id", None) or getattr(serve_tx, "block_hash", None)
    except Exception as exc:
        existing_axon = str(getattr(miner_neuron, "axon", "") or "")
        if "rate limit" in str(exc).lower() and existing_axon:
            parsed_ax = urlparse(existing_axon if "://" in existing_axon else f"http://{existing_axon}")
            existing_ip = _extract_axon_ip(existing_axon)
            if existing_ip and parsed_ax.port:
                if _is_unroutable_address(existing_ip) and args.network != "local":
                    raise SystemExit(
                        f"refusing to reuse non-routable existing Axon IP {existing_ip!r} on network "
                        f"{args.network!r}; wait for ServeAxon rate limit or update metagraph axon"
                    ) from exc
                axon_ip = existing_ip
                miner_port = int(parsed_ax.port)
            else:
                raise
        else:
            raise

    miner = BaseMiner(
        uid=miner_uid,
        region=args.target_region,
        ip_prefix_hash=compute_ip_prefix_hash(axon_ip),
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
                    "probe_timestamp_utc": probe.probe_timestamp_utc,
                    "resolved_target_ip": probe.resolved_target_ip,
                    "dns_answers": list(probe.dns_answers),
                    "tls_cert_sha256": probe.tls_cert_sha256,
                },
            )
            return miner.default_probe(probe_syn)
        return miner.default_probe(synapse)

    canary_server, canary_thread = _start_uvicorn_thread(create_canary_app(beacon_secret=beacon_secret), canary_port)
    miner_server, miner_thread = _start_uvicorn_thread(
        create_miner_app(
            miner,
            worker_fn=_worker,
            caller_policy=CallerPolicy(allowed_hotkeys=frozenset({val_wallet.hotkey.ss58_address})),
        ),
        miner_port,
        host="0.0.0.0",
    )
    try:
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

        validator = BaseValidator(task_type="canary", allow_hmac=False)
        canary_responses, canary_weights = run_validator_step(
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
            canary_beacon_secret=beacon_secret,
            cohort_uids=_cohort_uids(args, miner_uid),
        )
        if getattr(args, "skip_live_probe", False):
            live_responses, weights = [], canary_weights
        else:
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
                cohort_uids=_cohort_uids(args, miner_uid),
            )
    finally:
        for srv, th in ((miner_server, miner_thread), (canary_server, canary_thread)):
            srv.should_exit = True
            with suppress(Exception):
                th.join(timeout=2.0)

    # The validator stores a structured inclusion record plus separate hashes. Reading a
    # `submitted:<hash>` string here was a schema mismatch: a successful transaction produced
    # "included"/"finalized" and this harness then reported WEIGHT_TX_NOT_CONFIRMED. Worse, it
    # accepted "submitted" as proof, which is not finality.
    inclusion = validator.runtime_metadata.get("last_weight_inclusion") or {}
    tx_status = str(validator.runtime_metadata.get("last_weight_tx_status") or "")
    extrinsic_hash = validator.runtime_metadata.get("last_weight_extrinsic_hash")
    weight_block_hash = validator.runtime_metadata.get("last_weight_block_hash")

    submitted = bool(inclusion.get("submitted")) or tx_status in ("submitted", "included", "finalized")
    included = bool(inclusion.get("included")) or tx_status in ("included", "finalized")
    finalized = bool(inclusion.get("finalized")) or tx_status == "finalized"

    if not submitted or not extrinsic_hash:
        return 2, _blocked_report(
            blocker="WEIGHT_TX_NOT_CONFIRMED",
            network=args.network,
            endpoint=endpoint,
            netuid=args.netuid,
            docker_available=docker_available,
            bittensor_installed=True,
            detail=f"last_weight_tx_status={tx_status or 'none'}",
            extra={
                "weight_submitted": submitted,
                "weight_included": included,
                "weight_finalized": finalized,
                "extrinsic_hash": str(extrinsic_hash) if extrinsic_hash else None,
            },
        )

    if not included:
        # Submitted but never observed in a block: not proof. Say so instead of claiming success.
        return 2, _blocked_report(
            blocker="WEIGHT_TX_NOT_INCLUDED",
            network=args.network,
            endpoint=endpoint,
            netuid=args.netuid,
            docker_available=docker_available,
            bittensor_installed=True,
            detail="weight transaction was submitted but no block inclusion was observed",
            extra={
                "weight_submitted": submitted,
                "weight_included": False,
                "weight_finalized": False,
                "extrinsic_hash": str(extrinsic_hash),
            },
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
        "axon_ip": axon_ip,
        "serve_axon_tx": str(serve_axon_tx) if serve_axon_tx else None,
        "uids": uids,
        "hotkeys": hotkeys,
        "extrinsic_hash": str(extrinsic_hash),
        "weight_block_hash": str(weight_block_hash) if weight_block_hash else None,
        # Report exactly what was proven: `finalized` is only true when the chain said so.
        "weight_submitted": submitted,
        "weight_included": included,
        "weight_finalized": finalized,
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
    parser.add_argument("--fund-from-alice", action="store_true", help="Fund wallets from //Alice on local devnet only.")
    parser.add_argument("--axon-ip", default=None, help="Explicit Axon IP for ServeAxon (auto-detected LAN IP for local).")
    parser.add_argument(
        "--cohort-uids",
        default=None,
        help="Optional comma- or space-separated miner UIDs allowed for this proof run (defaults to miner UID only).",
    )
    parser.add_argument("--skip-live-probe", action="store_true", help="Skip second external live_probe round after canary proof.")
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
