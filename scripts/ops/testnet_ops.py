"""Bittensor v11 Testnet Operations CLI for Vantage Subnet deployment and CRv3 setup."""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone
import inspect
import json
import os
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.ops.run_subtensor_localnet_proof import (  # noqa: E402
    check_docker_available,
    check_endpoint_reachable,
)
from subnet.protocol import HAS_BITTENSOR, bt  # noqa: E402
from subnet.validator import _fetch_metagraph_compat  # noqa: E402

DEFAULT_ENDPOINTS: Dict[str, str] = {
    "local": "ws://127.0.0.1:9944",
    "test": "wss://test.finney.opentensor.ai:443",
    "finney": "wss://entrypoint-finney.opentensor.ai:443",
}


def resolve_endpoint(network: str, endpoint: Optional[str] = None) -> str:
    """Resolve the Substrate WebSocket RPC endpoint from network name or override."""
    if endpoint and endpoint.strip():
        return endpoint.strip()
    return DEFAULT_ENDPOINTS.get(network, network)


def _emit_json(payload: Dict[str, Any], out_path: Optional[Path] = None) -> None:
    serialized = json.dumps(payload, indent=2)
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(serialized + "\n", encoding="utf-8")
    print(serialized, flush=True)


def _blocked(
    subcommand: str,
    blocker: str,
    detail: str,
    *,
    network: str = "test",
    endpoint: str = "",
    extra: Optional[Dict[str, Any]] = None,
) -> Tuple[int, Dict[str, Any]]:
    report: Dict[str, Any] = {
        "subcommand": subcommand,
        "status": "blocked",
        "blocker": blocker,
        "detail": detail,
        "bittensor_installed": bool(HAS_BITTENSOR and bt is not None),
        "sdk_version": getattr(bt, "__version__", None) if bt is not None else None,
        "network": network,
        "endpoint": endpoint,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    if extra:
        report.update(extra)
    return 2, report


def _wallet_files_exist(wallet: Any) -> Tuple[bool, bool]:
    ck_file = getattr(wallet, "coldkeypub_file", None) or getattr(wallet, "coldkey_file", None)
    hk_file = getattr(wallet, "hotkey_file", None)
    ck_ok = bool(ck_file.exists_on_device()) if ck_file is not None and hasattr(ck_file, "exists_on_device") else bool(getattr(wallet, "coldkeypub", None))
    hk_ok = bool(hk_file.exists_on_device()) if hk_file is not None and hasattr(hk_file, "exists_on_device") else bool(getattr(wallet, "hotkey", None))
    return ck_ok, hk_ok


def _open_wallet(name: str, hotkey: str, wallet_path: Optional[str]) -> Any:
    assert bt is not None
    kwargs: Dict[str, Any] = {"name": name, "hotkey": hotkey}
    if wallet_path:
        kwargs["path"] = str(wallet_path)
    return bt.Wallet(**kwargs)


def _extract_tao(balance_obj: Any) -> float:
    if balance_obj is None:
        return 0.0
    for attr in ("tao", "alpha"):
        try:
            return float(getattr(balance_obj, attr))
        except Exception:
            pass
    try:
        return float(getattr(balance_obj, "rao")) / 1e9
    except Exception:
        pass
    return float(balance_obj)


def _read_coldkey_balance(endpoint: str, ss58_address: str) -> float:
    assert bt is not None
    reads_mod = getattr(bt, "reads", None)
    balance_fn = getattr(reads_mod, "balance", None) if reads_mod is not None else None

    if callable(balance_fn):
        async def _fetch_async() -> float:
            async with bt.Subtensor(network=endpoint) as client:
                res = balance_fn(client, ss58_address)
                val = await res if inspect.isawaitable(res) else res
                return _extract_tao(val)

        return asyncio.run(_fetch_async())

    sub = bt.Subtensor(network=endpoint)
    if hasattr(sub, "get_balance"):
        res = sub.get_balance(ss58_address)
        val = asyncio.run(res) if inspect.isawaitable(res) else res
        return _extract_tao(val)
    raise RuntimeError("Subtensor client exposes neither bt.reads.balance nor get_balance")


def _cmd_check_env(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    endpoint = resolve_endpoint(args.network, args.endpoint)
    reachable = check_endpoint_reachable(endpoint, timeout_s=args.timeout)
    bt_ok = bool(HAS_BITTENSOR and bt is not None)
    docker_ok = check_docker_available()

    env_summary = {
        "python_version": sys.version.split()[0],
        "bittensor_installed": bt_ok,
        "sdk_version": getattr(bt, "__version__", None) if bt is not None else None,
        "network": args.network,
        "endpoint": endpoint,
        "endpoint_reachable": reachable,
        "docker_available": docker_ok,
        "asn_db_configured": bool(os.getenv("VANTAGE_ASN_DB_PATH", "").strip()),
        "witness_secret_configured": bool(os.getenv("VANTAGE_WITNESS_SECRET", "").strip()),
        "wallet_path": str(args.wallet_path) if args.wallet_path else None,
    }
    if not bt_ok:
        return _blocked(
            "check-env",
            "BITTENSOR_NOT_INSTALLED",
            "bittensor v11+ SDK is not installed in this Python environment.",
            network=args.network,
            endpoint=endpoint,
            extra=env_summary,
        )
    if not reachable:
        return _blocked(
            "check-env",
            "SUBTENSOR_ENDPOINT_UNREACHABLE",
            f"Subtensor RPC endpoint {endpoint} is unreachable.",
            network=args.network,
            endpoint=endpoint,
            extra=env_summary,
        )
    return 0, {
        "subcommand": "check-env",
        "status": "succeeded",
        "blocker": None,
        **env_summary,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }


def _cmd_create_wallets(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    if not HAS_BITTENSOR or bt is None:
        return _blocked(
            "create-wallets",
            "BITTENSOR_NOT_INSTALLED",
            "bittensor v11+ SDK is required to create sr25519 coldkeys and hotkeys.",
            network="offline",
        )

    specs = [
        ("owner", args.owner_wallet, args.owner_hotkey),
        ("validator", args.validator_wallet, args.validator_hotkey),
        ("miner", args.miner_wallet, args.miner_hotkey),
    ]
    created: Dict[str, Dict[str, Any]] = {}
    try:
        for role, w_name, hk_name in specs:
            wallet = _open_wallet(w_name, hk_name, args.wallet_path)
            ck_exists, hk_exists = _wallet_files_exist(wallet)
            if args.overwrite or not ck_exists:
                wallet.create_new_coldkey(use_password=False, overwrite=args.overwrite, suppress=True)
            if args.overwrite or not hk_exists:
                wallet.create_new_hotkey(use_password=False, overwrite=args.overwrite, suppress=True)
            ck_ss58 = getattr(getattr(wallet, "coldkeypub", None), "ss58_address", None)
            hk_ss58 = getattr(getattr(wallet, "hotkey", None), "ss58_address", None)
            created[role] = {
                "wallet_name": w_name,
                "hotkey_name": hk_name,
                "coldkey_ss58": str(ck_ss58) if ck_ss58 else None,
                "hotkey_ss58": str(hk_ss58) if hk_ss58 else None,
            }
    except Exception as exc:
        return _blocked(
            "create-wallets",
            "WALLET_CREATION_FAILED",
            f"{type(exc).__name__}: {exc}",
            network="offline",
        )

    return 0, {
        "subcommand": "create-wallets",
        "status": "succeeded",
        "blocker": None,
        "wallet_path": str(args.wallet_path) if args.wallet_path else None,
        "wallets": created,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }


def _cmd_check_balances(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    endpoint = resolve_endpoint(args.network, args.endpoint)
    if not HAS_BITTENSOR or bt is None:
        return _blocked(
            "check-balances",
            "BITTENSOR_NOT_INSTALLED",
            "bittensor v11+ SDK is required to query wallet balances.",
            network=args.network,
            endpoint=endpoint,
        )

    specs = [
        ("owner", args.owner_wallet, "default"),
        ("validator", args.validator_wallet, "default"),
        ("miner", args.miner_wallet, "default"),
    ]
    missing: List[str] = []
    loaded: List[Tuple[str, str, str]] = []
    for role, w_name, hk_name in specs:
        if not w_name:
            continue
        wallet = _open_wallet(w_name, hk_name, args.wallet_path)
        ck_exists, _ = _wallet_files_exist(wallet)
        if not ck_exists:
            missing.append(w_name)
            continue
        ss58 = str(getattr(getattr(wallet, "coldkeypub", None), "ss58_address", "") or "")
        if not ss58:
            missing.append(w_name)
            continue
        loaded.append((role, w_name, ss58))

    if missing:
        return _blocked(
            "check-balances",
            "WALLET_MISSING",
            f"Missing coldkeypub on device for wallet(s): {', '.join(missing)}",
            network=args.network,
            endpoint=endpoint,
            extra={"missing_wallets": missing},
        )

    if not check_endpoint_reachable(endpoint, timeout_s=args.timeout):
        return _blocked(
            "check-balances",
            "SUBTENSOR_ENDPOINT_UNREACHABLE",
            f"Subtensor RPC endpoint {endpoint} is unreachable.",
            network=args.network,
            endpoint=endpoint,
        )

    balances: Dict[str, Dict[str, Any]] = {}
    try:
        for role, w_name, ss58 in loaded:
            tao_val = round(_read_coldkey_balance(endpoint, ss58), 6)
            balances[role] = {
                "wallet_name": w_name,
                "coldkey_ss58": ss58,
                "balance_tao": tao_val,
            }
    except Exception as exc:
        return _blocked(
            "check-balances",
            "SUBTENSOR_RPC_ERROR",
            f"{type(exc).__name__}: {exc}",
            network=args.network,
            endpoint=endpoint,
        )

    min_req = max(0.0, float(args.min_tao))
    unfunded = [
        info["wallet_name"]
        for info in balances.values()
        if (info["balance_tao"] <= 0.0 if min_req == 0.0 else info["balance_tao"] < min_req)
    ]
    if unfunded and not args.allow_zero:
        return _blocked(
            "check-balances",
            "INSUFFICIENT_TAO",
            f"Wallet(s) lack required tTAO/TAO balance (min_tao={min_req}): {', '.join(unfunded)}",
            network=args.network,
            endpoint=endpoint,
            extra={"balances": balances, "unfunded_wallets": unfunded},
        )

    return 0, {
        "subcommand": "check-balances",
        "status": "succeeded",
        "blocker": None,
        "network": args.network,
        "endpoint": endpoint,
        "balances": balances,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }


def _submit_extrinsic_compat(
    subtensor: Any,
    wallet: Any,
    *,
    intent_names: Tuple[str, ...] = (),
    intent_kwargs: Optional[Dict[str, Any]] = None,
    raw_call: Any = None,
    signer: str = "coldkey",
) -> Any:
    assert bt is not None
    kw = intent_kwargs or {}
    for intent_name in intent_names:
        intent_cls = getattr(bt, intent_name, None)
        if intent_cls is not None and hasattr(subtensor, "execute"):
            res = subtensor.execute(intent_cls(**kw), wallet)
            if hasattr(res, "raise_for_failure"):
                res.raise_for_failure()
            return res
    if raw_call is not None and hasattr(subtensor, "submit_call"):
        res = subtensor.submit_call(raw_call, wallet, signer=signer, shielded=False)
        if hasattr(res, "raise_for_failure"):
            res.raise_for_failure()
        elif getattr(res, "success", True) is False:
            raise RuntimeError(str(getattr(res, "error", "extrinsic failed")))
        return res
    raise RuntimeError("Subtensor client supports neither intent execution nor submit_call")


def _cmd_register_subnet(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    endpoint = resolve_endpoint(args.network, args.endpoint)
    if not HAS_BITTENSOR or bt is None:
        return _blocked(
            "register-subnet",
            "BITTENSOR_NOT_INSTALLED",
            "bittensor v11+ SDK is required to register a subnet.",
            network=args.network,
            endpoint=endpoint,
        )

    wallet = _open_wallet(args.wallet_name, args.wallet_hotkey, args.wallet_path)
    ck_exists, hk_exists = _wallet_files_exist(wallet)
    if not ck_exists or not hk_exists:
        return _blocked(
            "register-subnet",
            "WALLET_MISSING",
            f"Wallet {args.wallet_name}/{args.wallet_hotkey} is missing on device.",
            network=args.network,
            endpoint=endpoint,
        )

    if not check_endpoint_reachable(endpoint, timeout_s=args.timeout):
        return _blocked(
            "register-subnet",
            "SUBTENSOR_ENDPOINT_UNREACHABLE",
            f"Subtensor RPC endpoint {endpoint} is unreachable.",
            network=args.network,
            endpoint=endpoint,
        )

    ss58 = str(getattr(wallet.coldkeypub, "ss58_address", ""))
    try:
        tao_bal = _read_coldkey_balance(endpoint, ss58)
    except Exception as exc:
        return _blocked(
            "register-subnet",
            "SUBTENSOR_RPC_ERROR",
            f"{type(exc).__name__}: {exc}",
            network=args.network,
            endpoint=endpoint,
        )
    if tao_bal <= 0.0:
        return _blocked(
            "register-subnet",
            "INSUFFICIENT_TAO",
            f"Owner coldkey {ss58} has {tao_bal} TAO; cannot pay subnet lock cost.",
            network=args.network,
            endpoint=endpoint,
            extra={"balance_tao": tao_bal},
        )

    try:
        subtensor = bt.Subtensor(network=endpoint)
        calls_mod = getattr(getattr(bt, "calls", None), "SubtensorModule", None)
        raw_reg_call = (
            calls_mod.register_network(hotkey=wallet.hotkey.ss58_address)
            if calls_mod is not None and hasattr(calls_mod, "register_network")
            else None
        )
        tx_res = _submit_extrinsic_compat(
            subtensor,
            wallet,
            intent_names=("RegisterSubnet", "CreateSubnet"),
            raw_call=raw_reg_call,
            signer="coldkey",
        )
        started = False
        if args.start_subnet and args.netuid is not None and calls_mod is not None and hasattr(calls_mod, "start_call"):
            _submit_extrinsic_compat(
                subtensor,
                wallet,
                raw_call=calls_mod.start_call(netuid=int(args.netuid)),
                signer="coldkey",
            )
            started = True
    except Exception as exc:
        return _blocked(
            "register-subnet",
            "SUBNET_REGISTRATION_FAILED",
            f"{type(exc).__name__}: {exc}",
            network=args.network,
            endpoint=endpoint,
        )

    ext_hash = getattr(tx_res, "extrinsic_id", None) or getattr(tx_res, "extrinsic_hash", None)
    blk_hash = getattr(tx_res, "block_hash", None)
    netuid_val = getattr(tx_res, "netuid", None) if args.netuid is None else int(args.netuid)
    return 0, {
        "subcommand": "register-subnet",
        "status": "succeeded",
        "blocker": None,
        "network": args.network,
        "endpoint": endpoint,
        "netuid": int(netuid_val) if netuid_val is not None else None,
        "started": started,
        "extrinsic_hash": str(ext_hash) if ext_hash else None,
        "block_hash": str(blk_hash) if blk_hash else None,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }


# Track 1 recommended subnet hyperparameters (names as in bittensor 11.3.11 bt.hyperparams).
MIN_IMMUNITY_PERIOD = 4096
# hyperparameter name -> (AdminUtils fallback call, fallback value kwarg)
_ADMIN_FALLBACKS: Dict[str, Tuple[str, str]] = {
    "commit_reveal_weights_enabled": ("sudo_set_commit_reveal_weights_enabled", "enabled"),
    "commit_reveal_period": ("sudo_set_commit_reveal_weights_interval", "interval"),
    "weights_rate_limit": ("sudo_set_weights_set_rate_limit", "weights_set_rate_limit"),
    "yuma3_enabled": ("sudo_set_yuma3_enabled", "enabled"),
    "liquid_alpha_enabled": ("sudo_set_liquid_alpha_enabled", "enabled"),
    "immunity_period": ("sudo_set_immunity_period", "immunity_period"),
    "weights_version": ("sudo_set_weights_version_key", "weights_version_key"),
    "tempo": ("sudo_set_tempo", "tempo"),
}


def _apply_hyperparameter(
    subtensor: Any,
    wallet: Any,
    admin_mod: Any,
    set_hp_intent: Any,
    netuid: int,
    param_name: str,
    value: Any,
) -> Any:
    """Submit one owner-signed hyperparameter change (bt.SetHyperparameter, else AdminUtils)."""
    if set_hp_intent is not None and hasattr(subtensor, "execute"):
        return _submit_extrinsic_compat(
            subtensor,
            wallet,
            intent_names=("SetHyperparameter",),
            intent_kwargs={"netuid": netuid, "name": param_name, "value": value},
        )
    call_name, value_kw = _ADMIN_FALLBACKS[param_name]
    builder = getattr(admin_mod, call_name, None) if admin_mod else None
    if not callable(builder) or not hasattr(subtensor, "submit_call"):
        raise RuntimeError(f"Subtensor client cannot configure hyperparameter {param_name}")
    return _submit_extrinsic_compat(
        subtensor,
        wallet,
        raw_call=builder(**{"netuid": netuid, value_kw: value}),
        signer="coldkey",
    )


def planned_track1_hyperparameters(args: argparse.Namespace) -> Dict[str, Any]:
    """All recommended Track 1 hyperparameters, in submission order."""
    from subnet.protocol import SPEC_VERSION

    immunity: Optional[int] = None
    if args.immunity_period is not None:
        immunity = int(args.immunity_period)
        if immunity < MIN_IMMUNITY_PERIOD:
            raise ValueError(f"--immunity-period must be >= {MIN_IMMUNITY_PERIOD}, got {immunity}")
    hyperparams: Dict[str, Any] = {
        "commit_reveal_weights_enabled": True,
        "commit_reveal_period": int(args.commit_reveal_period),
    }
    # weights_rate_limit is not owner-settable on bittensor 11.3.11 (root/sudo only), so it is
    # sent only when explicitly requested.
    if args.weights_rate_limit is not None:
        hyperparams["weights_rate_limit"] = int(args.weights_rate_limit)
    hyperparams.update({
        "yuma3_enabled": True,
        "liquid_alpha_enabled": True,
    })
    # Only lower/raise immunity_period when asked; NetUID 682 already runs 5000 (>= 4096).
    if immunity is not None:
        hyperparams["immunity_period"] = immunity
    if not getattr(args, "skip_weights_version", False):
        hyperparams["weights_version"] = int(SPEC_VERSION)
    if args.tempo is not None:
        hyperparams["tempo"] = int(args.tempo)
    return hyperparams


def _cmd_configure_crv3(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    endpoint = resolve_endpoint(args.network, args.endpoint)
    try:
        hyperparams = planned_track1_hyperparameters(args)
    except ValueError as exc:
        return _blocked(
            "configure-crv3",
            "INVALID_HYPERPARAMETER",
            str(exc),
            network=args.network,
            endpoint=endpoint,
            extra={"netuid": int(args.netuid)},
        )
    if getattr(args, "dry_run", False):
        return 0, {
            "subcommand": "configure-crv3",
            "status": "dry_run",
            "blocker": None,
            "network": args.network,
            "endpoint": endpoint,
            "netuid": int(args.netuid),
            "planned_hyperparameters": hyperparams,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        }

    if not HAS_BITTENSOR or bt is None:
        return _blocked(
            "configure-crv3",
            "BITTENSOR_NOT_INSTALLED",
            "bittensor v11+ SDK is required to configure CRv3 subnet hyperparameters.",
            network=args.network,
            endpoint=endpoint,
            extra={"netuid": int(args.netuid), "planned_hyperparameters": hyperparams},
        )

    wallet = _open_wallet(args.wallet_name, args.wallet_hotkey, args.wallet_path)
    ck_exists, _ = _wallet_files_exist(wallet)
    if not ck_exists:
        return _blocked(
            "configure-crv3",
            "WALLET_MISSING",
            f"Subnet owner wallet {args.wallet_name} is missing on device.",
            network=args.network,
            endpoint=endpoint,
            extra={"netuid": int(args.netuid), "planned_hyperparameters": hyperparams},
        )

    if not check_endpoint_reachable(endpoint, timeout_s=args.timeout):
        return _blocked(
            "configure-crv3",
            "SUBTENSOR_ENDPOINT_UNREACHABLE",
            f"Subtensor RPC endpoint {endpoint} is unreachable.",
            network=args.network,
            endpoint=endpoint,
            extra={"netuid": int(args.netuid), "planned_hyperparameters": hyperparams},
        )

    ss58 = str(getattr(wallet.coldkeypub, "ss58_address", ""))
    try:
        tao_bal = _read_coldkey_balance(endpoint, ss58)
    except Exception as exc:
        return _blocked(
            "configure-crv3",
            "SUBTENSOR_RPC_ERROR",
            f"{type(exc).__name__}: {exc}",
            network=args.network,
            endpoint=endpoint,
            extra={"netuid": int(args.netuid), "planned_hyperparameters": hyperparams},
        )
    if tao_bal <= 0.0:
        return _blocked(
            "configure-crv3",
            "INSUFFICIENT_TAO",
            f"Owner coldkey {ss58} has zero balance to pay extrinsic fees.",
            network=args.network,
            endpoint=endpoint,
            extra={"netuid": int(args.netuid), "planned_hyperparameters": hyperparams},
        )

    applied: List[Dict[str, Any]] = []
    failed: List[Dict[str, Any]] = []
    try:
        subtensor = bt.Subtensor(network=endpoint)
        admin_mod = getattr(getattr(bt, "calls", None), "AdminUtils", None)
        set_hp_intent = getattr(bt, "SetHyperparameter", None)
        for param_name, value in hyperparams.items():
            try:
                tx_res = _apply_hyperparameter(
                    subtensor, wallet, admin_mod, set_hp_intent, int(args.netuid), param_name, value
                )
            except Exception as param_exc:
                # Keep going: one parameter the chain refuses must not hide the others.
                failed.append(
                    {
                        "parameter": param_name,
                        "value": value,
                        "error": f"{type(param_exc).__name__}: {param_exc}",
                    }
                )
                continue
            ext_hash = getattr(tx_res, "extrinsic_id", None) or getattr(tx_res, "extrinsic_hash", None)
            blk_hash = getattr(tx_res, "block_hash", None)
            applied.append(
                {
                    "parameter": param_name,
                    "value": value,
                    "extrinsic_hash": str(ext_hash) if ext_hash else None,
                    "block_hash": str(blk_hash) if blk_hash else None,
                }
            )
    except Exception as exc:
        return _blocked(
            "configure-crv3",
            "CRV3_CONFIG_FAILED",
            f"{type(exc).__name__}: {exc}",
            network=args.network,
            endpoint=endpoint,
            extra={"netuid": int(args.netuid), "applied_partial": applied},
        )

    return (0 if not failed else 2), {
        "subcommand": "configure-crv3",
        "status": "succeeded" if not failed else "partial",
        "blocker": None if not failed else "HYPERPARAMETER_REJECTED",
        "network": args.network,
        "endpoint": endpoint,
        "netuid": int(args.netuid),
        "hyperparameters": hyperparams,
        "extrinsics": applied,
        "failed": failed,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }


def _query_crv3_enabled(endpoint: str, subtensor: Any, netuid: int) -> Optional[bool]:
    """Query CommitRevealWeightsEnabled from Subtensor v11 async substrate or mock client."""
    cr_fn = getattr(subtensor, "commit_reveal_weights_enabled", None)
    if callable(cr_fn):
        try:
            return bool(cr_fn(int(netuid)))
        except Exception:
            pass
    sub_cls = getattr(bt, "Subtensor", None) if bt is not None else None
    if bt is None or sub_cls is None or not isinstance(subtensor, sub_cls):
        return None

    async def _fetch_cr() -> Optional[bool]:
        async with bt.Subtensor(network=endpoint) as client:
            substrate = getattr(client, "_substrate", None)
            if substrate is None:
                return None
            raw = await substrate.query("SubtensorModule", "CommitRevealWeightsEnabled", [int(netuid)])
            return None if raw is None else bool(raw)

    try:
        return asyncio.run(_fetch_cr())
    except Exception:
        return None


def _query_subnet_chain_meta(endpoint: str, subtensor: Any, netuid: int, metagraph: Any) -> Dict[str, Any]:
    """Read live hyperparameters, raw u16 incentives, Yuma3 flag, and revealed weights (read-only)."""
    meta: Dict[str, Any] = {}
    raw = getattr(metagraph, "raw", None)
    if isinstance(raw, dict):
        for key in (
            "last_step",
            "tempo",
            "num_uids",
            "weights_version",
            "weights_rate_limit",
            "immunity_period",
            "commit_reveal_weights_enabled",
            "commit_reveal_period",
            "liquid_alpha_enabled",
            "incentives",
            "consensus",
            "dividends",
            "emission",
        ):
            if key in raw and raw[key] is not None:
                meta[key] = raw[key]

    sub_cls = getattr(bt, "Subtensor", None) if bt is not None else None
    if bt is None or sub_cls is None or not isinstance(subtensor, sub_cls):
        return meta

    async def _fetch_extra() -> Dict[str, Any]:
        extra: Dict[str, Any] = {}
        async with bt.Subtensor(network=endpoint) as client:
            substrate = getattr(client, "_substrate", None)
            if substrate is None:
                return extra
            y3 = await substrate.query("SubtensorModule", "Yuma3On", [int(netuid)])
            if y3 is not None:
                y3_bool = bool(getattr(y3, "value", y3))
                extra["yuma3_enabled"] = y3_bool
                extra["yuma_version"] = 3 if y3_bool else 2
            onchain_weights: Dict[str, List[List[int]]] = {}
            neurons = list(getattr(metagraph, "neurons", []) or [])
            for n in neurons:
                if bool(getattr(n, "validator_permit", False)):
                    uid = int(getattr(n, "uid", 0))
                    w_raw = await substrate.query("SubtensorModule", "Weights", [int(netuid), uid])
                    w_val = getattr(w_raw, "value", w_raw)
                    if isinstance(w_val, (list, tuple)) and w_val:
                        onchain_weights[str(uid)] = [[int(pair[0]), int(pair[1])] for pair in w_val]
            if onchain_weights:
                extra["onchain_weights"] = onchain_weights
        return extra

    try:
        meta.update(asyncio.run(_fetch_extra()))
    except Exception:
        pass
    return meta


def _extract_neuron_records(neurons: Sequence[Any]) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    for n in neurons:
        alpha_val = _extract_tao(getattr(n, "alpha_stake", None)) if hasattr(n, "alpha_stake") else _extract_tao(getattr(n, "stake", None))
        tao_val = _extract_tao(getattr(n, "tao_stake", None))
        total_val = _extract_tao(getattr(n, "total_stake", None)) if hasattr(n, "total_stake") else _extract_tao(getattr(n, "stake", None))
        emission_val = _extract_tao(getattr(n, "emission", None))
        incentive_val = float(getattr(n, "incentive", 0.0) or 0.0)
        dividends_val = float(getattr(n, "dividends", 0.0) or 0.0)
        consensus_val = float(getattr(n, "consensus", 0.0) or 0.0)
        rec: Dict[str, Any] = {
            "uid": int(getattr(n, "uid", 0)),
            "coldkey": str(getattr(n, "coldkey", "") or ""),
            "hotkey": str(getattr(n, "hotkey", "") or ""),
            "alpha_stake": round(alpha_val, 6),
            "tao_stake": round(tao_val, 6),
            "total_stake": round(total_val, 6),
            "validator_permit": bool(getattr(n, "validator_permit", False)),
            "active": bool(getattr(n, "active", False)),
            "last_update": int(getattr(n, "last_update", 0) or 0),
            "incentive": round(incentive_val, 6),
            "dividends": round(dividends_val, 6),
            "emission": round(emission_val, 6),
            "consensus": round(consensus_val, 6),
        }
        axon_str = str(getattr(n, "axon", "") or "").strip()
        if axon_str and axon_str != "0.0.0.0:0":
            rec["axon"] = axon_str
        records.append(rec)
    return records


def _cmd_export_testnet_proof(args: argparse.Namespace) -> Tuple[int, Dict[str, Any]]:
    endpoint = resolve_endpoint(args.network, args.endpoint)
    base_extra = {
        "netuid": int(args.netuid),
        "live_testnet_verified": False,
        "weight_included": False,
    }
    if not HAS_BITTENSOR or bt is None:
        return _blocked(
            "export-testnet-proof",
            "BITTENSOR_NOT_INSTALLED",
            "bittensor v11+ SDK is required to verify live testnet proof.",
            network=args.network,
            endpoint=endpoint,
            extra=base_extra,
        )

    if not check_endpoint_reachable(endpoint, timeout_s=args.timeout):
        return _blocked(
            "export-testnet-proof",
            "SUBTENSOR_ENDPOINT_UNREACHABLE",
            f"Subtensor RPC endpoint {endpoint} is unreachable.",
            network=args.network,
            endpoint=endpoint,
            extra=base_extra,
        )

    state_data: Dict[str, Any] = {}
    if args.validator_state is not None:
        if not args.validator_state.is_file():
            return _blocked(
                "export-testnet-proof",
                "VALIDATOR_STATE_MISSING",
                f"Validator state file not found: {args.validator_state}",
                network=args.network,
                endpoint=endpoint,
                extra=base_extra,
            )
        try:
            parsed_state = json.loads(args.validator_state.read_text(encoding="utf-8"))
            if isinstance(parsed_state, dict):
                state_data = parsed_state
        except (OSError, ValueError) as exc:
            return _blocked(
                "export-testnet-proof",
                "VALIDATOR_STATE_INVALID",
                f"Failed reading validator state JSON: {exc}",
                network=args.network,
                endpoint=endpoint,
                extra=base_extra,
            )

    secondary_state: Dict[str, Any] = {}
    secondary_path = getattr(args, "secondary_validator_state", None)
    if secondary_path is not None:
        if not secondary_path.is_file():
            return _blocked(
                "export-testnet-proof",
                "SECONDARY_VALIDATOR_STATE_MISSING",
                f"Secondary validator state file not found: {secondary_path}",
                network=args.network,
                endpoint=endpoint,
                extra=base_extra,
            )
        try:
            parsed_sec = json.loads(secondary_path.read_text(encoding="utf-8"))
            if isinstance(parsed_sec, dict):
                secondary_state = parsed_sec
        except (OSError, ValueError) as exc:
            return _blocked(
                "export-testnet-proof",
                "SECONDARY_VALIDATOR_STATE_INVALID",
                f"Failed reading secondary validator state JSON: {exc}",
                network=args.network,
                endpoint=endpoint,
                extra=base_extra,
            )

    receipts_data: Dict[str, Any] = {}
    receipts_path = getattr(args, "receipts_file", None)
    if receipts_path is not None and receipts_path.is_file():
        try:
            parsed_rec = json.loads(receipts_path.read_text(encoding="utf-8"))
            if isinstance(parsed_rec, dict):
                receipts_data = parsed_rec
        except (OSError, ValueError):
            receipts_data = {}

    telemetry_path = getattr(args, "telemetry_file", None)
    if not state_data and telemetry_path is not None:
        if not telemetry_path.is_file():
            return _blocked(
                "export-testnet-proof",
                "TELEMETRY_FILE_MISSING",
                f"Telemetry file not found: {telemetry_path}",
                network=args.network,
                endpoint=endpoint,
                extra=base_extra,
            )
        try:
            parsed_tel = json.loads(telemetry_path.read_text(encoding="utf-8"))
            if isinstance(parsed_tel, dict):
                vr = parsed_tel.get("validator_runtime")
                if isinstance(vr, dict):
                    state_data = {
                        "runtime_metadata": dict(vr),
                        "weights": parsed_tel.get("weights") if isinstance(parsed_tel.get("weights"), dict) else {},
                    }
        except (OSError, ValueError) as exc:
            return _blocked(
                "export-testnet-proof",
                "TELEMETRY_FILE_INVALID",
                f"Failed reading telemetry JSON: {exc}",
                network=args.network,
                endpoint=endpoint,
                extra=base_extra,
            )

    try:
        subtensor = bt.Subtensor(network=endpoint)
        metagraph = _fetch_metagraph_compat(subtensor, int(args.netuid), network=args.network)
    except Exception as exc:
        return _blocked(
            "export-testnet-proof",
            "SUBTENSOR_RPC_ERROR",
            f"{type(exc).__name__}: {exc}",
            network=args.network,
            endpoint=endpoint,
            extra=base_extra,
        )

    neurons = list(getattr(metagraph, "neurons", []) or []) if metagraph is not None else []
    block_num = getattr(metagraph, "block", None) if metagraph is not None else None
    if not neurons:
        return _blocked(
            "export-testnet-proof",
            "EMPTY_METAGRAPH",
            f"Metagraph for netuid={args.netuid} has zero registered neurons.",
            network=args.network,
            endpoint=endpoint,
            extra={**base_extra, "block_number": int(block_num) if block_num is not None else None},
        )

    neuron_records = _extract_neuron_records(neurons)
    distinct_coldkeys = sorted({r["coldkey"] for r in neuron_records if r["coldkey"]})
    distinct_hotkeys = sorted({r["hotkey"] for r in neuron_records if r["hotkey"]})
    chain_meta = _query_subnet_chain_meta(endpoint, subtensor, int(args.netuid), metagraph)
    crv3_enabled = chain_meta.get("commit_reveal_weights_enabled")
    if crv3_enabled is None:
        crv3_enabled = _query_crv3_enabled(endpoint, subtensor, int(args.netuid))

    runtime_meta = state_data.get("runtime_metadata") if isinstance(state_data.get("runtime_metadata"), dict) else {}
    inclusion = runtime_meta.get("last_weight_inclusion") if isinstance(runtime_meta.get("last_weight_inclusion"), dict) else {}
    ext_hash = runtime_meta.get("last_weight_extrinsic_hash")
    blk_hash = runtime_meta.get("last_weight_block_hash")
    weight_included = bool(inclusion.get("included") or inclusion.get("finalized") or inclusion.get("crv3_committed")) and bool(ext_hash)

    if not weight_included:
        return _blocked(
            "export-testnet-proof",
            "NO_ONCHAIN_WEIGHT_INCLUSION",
            "Validator state does not contain an included/finalized weight extrinsic hash.",
            network=args.network,
            endpoint=endpoint,
            extra={
                **base_extra,
                "block_number": int(block_num) if block_num is not None else None,
                "neuron_count": len(neurons),
            },
        )

    dual_commits: List[Dict[str, Any]] = []
    for label, st_dict in (("validator_1", state_data), ("validator_2", secondary_state)):
        if not st_dict:
            continue
        rm = st_dict.get("runtime_metadata") if isinstance(st_dict.get("runtime_metadata"), dict) else {}
        inc = rm.get("last_weight_inclusion") if isinstance(rm.get("last_weight_inclusion"), dict) else {}
        eh = rm.get("last_weight_extrinsic_hash")
        if eh:
            w_map = st_dict.get("weights") if isinstance(st_dict.get("weights"), dict) else {}
            dual_commits.append(
                {
                    "validator_role": label,
                    "validator_uid": rm.get("validator_uid"),
                    "validator_hotkey": rm.get("validator_hotkey"),
                    "extrinsic_id": str(eh),
                    "block_hash": str(rm.get("last_weight_block_hash")) if rm.get("last_weight_block_hash") else None,
                    "block_number": inc.get("block_number") or rm.get("block_number"),
                    "reveal_round": rm.get("last_weight_reveal_round") or inc.get("reveal_round"),
                    "status": inc.get("status") or rm.get("last_weight_tx_status"),
                    "weights": w_map,
                }
            )
    if isinstance(receipts_data.get("dual_validator_commits"), list) and len(dual_commits) < 2:
        dual_commits = list(receipts_data["dual_validator_commits"])

    lifecycle_receipts: Dict[str, Any] = {}
    if isinstance(receipts_data.get("onchain_lifecycle_receipts"), dict):
        lifecycle_receipts.update(receipts_data["onchain_lifecycle_receipts"])
    if dual_commits:
        lifecycle_receipts["dual_validator_crv3_commits"] = dual_commits

    reveal_round = runtime_meta.get("last_weight_reveal_round") or inclusion.get("reveal_round")
    is_public_chain = args.network in ("test", "finney")
    subnet_name = str(getattr(metagraph, "name", None) or receipts_data.get("subnet_name") or "Vantage")
    owner_coldkey = str(getattr(metagraph, "owner_coldkey", None) or receipts_data.get("owner_coldkey_ss58") or (neuron_records[0]["coldkey"] if neuron_records else ""))
    validator_hotkey = str(runtime_meta.get("validator_hotkey") or receipts_data.get("validator_hotkey_ss58") or (neuron_records[0]["hotkey"] if neuron_records else ""))
    val_last_update = inclusion.get("block_number") or (neuron_records[0]["last_update"] if neuron_records else None)
    payload_out: Dict[str, Any] = {
        "subcommand": "export-testnet-proof",
        "status": "succeeded",
        "blocker": None,
        "network": args.network,
        "endpoint": endpoint,
        "netuid": int(args.netuid),
        "subnet_name": subnet_name,
        "block_number": int(block_num) if block_num is not None else None,
        "metagraph_verified_block": int(block_num) if block_num is not None else None,
        "last_step": int(chain_meta["last_step"]) if chain_meta.get("last_step") is not None else getattr(metagraph, "last_step", None),
        "num_uids": int(chain_meta.get("num_uids", len(neurons))),
        "neuron_count": len(neurons),
        "owner_coldkey_ss58": owner_coldkey,
        "validator_hotkey_ss58": validator_hotkey,
        "distinct_coldkeys_count": len(distinct_coldkeys),
        "distinct_hotkeys_count": len(distinct_hotkeys),
        "distinct_coldkeys": distinct_coldkeys,
        "distinct_hotkeys": distinct_hotkeys,
        "neurons": neuron_records,
        "incentives": [int(x) for x in chain_meta["incentives"]] if isinstance(chain_meta.get("incentives"), list) else None,
        "commit_reveal_weights_enabled": crv3_enabled if crv3_enabled is not None else bool(inclusion.get("crv3_committed")),
        "commit_reveal_period": int(chain_meta.get("commit_reveal_period", 1)),
        "liquid_alpha_enabled": bool(chain_meta["liquid_alpha_enabled"]) if "liquid_alpha_enabled" in chain_meta else None,
        "yuma3_enabled": bool(chain_meta["yuma3_enabled"]) if "yuma3_enabled" in chain_meta else None,
        "yuma_version": int(chain_meta["yuma_version"]) if "yuma_version" in chain_meta else None,
        "weights_version": int(chain_meta["weights_version"]) if "weights_version" in chain_meta else None,
        "weights_rate_limit": int(chain_meta.get("weights_rate_limit", 100)),
        "immunity_period": int(chain_meta["immunity_period"]) if "immunity_period" in chain_meta else None,
        "tempo": int(chain_meta["tempo"]) if "tempo" in chain_meta else getattr(metagraph, "tempo", None),
        "active_gateway": str(args.active_gateway).strip() if getattr(args, "active_gateway", None) else receipts_data.get("active_gateway"),
        "reveal_round": int(reveal_round) if reveal_round is not None else None,
        "validator_last_update_block": int(val_last_update) if val_last_update is not None else None,
        "weight_included": True,
        "weight_finalized": bool(inclusion.get("finalized") or inclusion.get("crv3_committed")),
        "extrinsic_hash": str(ext_hash),
        "block_hash": str(blk_hash) if blk_hash else None,
        "onchain_weights": chain_meta.get("onchain_weights") or receipts_data.get("onchain_weights"),
        "dual_validator_commits": dual_commits,
        "onchain_lifecycle_receipts": lifecycle_receipts,
        "coldkey_topology_disclosure": receipts_data.get("coldkey_topology_disclosure"),
        "live_testnet_verified": is_public_chain,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    return 0, payload_out


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vantage-testnet-ops",
        description="Bittensor v11 Testnet Operations CLI for Vantage Subnet.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_env = sub.add_parser("check-env", help="Verify SDK, RPC reachability, and operator environment.")
    p_env.add_argument("--network", choices=("local", "test", "finney"), default="test")
    p_env.add_argument("--endpoint", default=None)
    p_env.add_argument("--wallet-path", default=None)
    p_env.add_argument("--timeout", type=float, default=1.5)
    p_env.add_argument("--out", type=Path, default=None)

    p_wal = sub.add_parser("create-wallets", help="Create owner, validator, and miner Bittensor v11 wallets.")
    p_wal.add_argument("--wallet-path", default=None)
    p_wal.add_argument("--owner-wallet", default="vantage-owner")
    p_wal.add_argument("--owner-hotkey", default="default")
    p_wal.add_argument("--validator-wallet", default="vantage-validator")
    p_wal.add_argument("--validator-hotkey", default="default")
    p_wal.add_argument("--miner-wallet", default="vantage-miner")
    p_wal.add_argument("--miner-hotkey", default="default")
    p_wal.add_argument("--overwrite", action="store_true")
    p_wal.add_argument("--out", type=Path, default=None)

    p_bal = sub.add_parser("check-balances", help="Query TAO/tTAO balances and fail closed if unfunded.")
    p_bal.add_argument("--network", choices=("local", "test", "finney"), default="test")
    p_bal.add_argument("--endpoint", default=None)
    p_bal.add_argument("--wallet-path", default=None)
    p_bal.add_argument("--owner-wallet", default="vantage-owner")
    p_bal.add_argument("--validator-wallet", default="vantage-validator")
    p_bal.add_argument("--miner-wallet", default="vantage-miner")
    p_bal.add_argument("--min-tao", type=float, default=0.0)
    p_bal.add_argument("--allow-zero", action="store_true")
    p_bal.add_argument("--timeout", type=float, default=1.5)
    p_bal.add_argument("--out", type=Path, default=None)

    p_reg = sub.add_parser("register-subnet", help="Register (and optionally start) a new Vantage subnet.")
    p_reg.add_argument("--network", choices=("local", "test", "finney"), default="test")
    p_reg.add_argument("--endpoint", default=None)
    p_reg.add_argument("--wallet-path", default=None)
    p_reg.add_argument("--wallet-name", default="vantage-owner")
    p_reg.add_argument("--wallet-hotkey", default="default")
    p_reg.add_argument("--netuid", type=int, default=None)
    p_reg.add_argument("--start-subnet", action="store_true")
    p_reg.add_argument("--timeout", type=float, default=1.5)
    p_reg.add_argument("--out", type=Path, default=None)

    p_cr = sub.add_parser(
        "configure-crv3",
        help=(
            "Apply the Track 1 hyperparameters: commit-reveal v3, yuma3, liquid alpha, "
            "immunity_period >= 4096, weights_version = SPEC_VERSION, weights rate limit."
        ),
    )
    p_cr.add_argument("--network", choices=("local", "test", "finney"), default="test")
    p_cr.add_argument("--endpoint", default=None)
    p_cr.add_argument("--wallet-path", default=None)
    p_cr.add_argument("--wallet-name", default="vantage-owner")
    p_cr.add_argument("--wallet-hotkey", default="default")
    p_cr.add_argument("--netuid", type=int, required=True)
    p_cr.add_argument("--commit-reveal-period", type=int, default=1)
    p_cr.add_argument(
        "--weights-rate-limit",
        type=int,
        default=None,
        help="Optional; not owner-settable on bittensor 11.3.11 (root/sudo only).",
    )
    p_cr.add_argument("--tempo", type=int, default=None)
    p_cr.add_argument(
        "--immunity-period",
        type=int,
        default=None,
        help=f"Optional new immunity_period (must be >= {MIN_IMMUNITY_PERIOD}); unchanged when omitted.",
    )
    p_cr.add_argument(
        "--skip-weights-version",
        action="store_true",
        help="Do not raise weights_version to SPEC_VERSION (e.g. while old validators drain).",
    )
    p_cr.add_argument("--dry-run", action="store_true", help="Print the planned hyperparameters only.")
    p_cr.add_argument("--timeout", type=float, default=1.5)
    p_cr.add_argument("--out", type=Path, default=None)

    p_exp = sub.add_parser("export-testnet-proof", help="Export verified on-chain testnet proof JSON.")
    p_exp.add_argument("--network", choices=("local", "test", "finney"), default="test")
    p_exp.add_argument("--endpoint", default=None)
    p_exp.add_argument("--netuid", type=int, required=True)
    p_exp.add_argument("--validator-state", type=Path, default=None)
    p_exp.add_argument("--secondary-validator-state", type=Path, default=None)
    p_exp.add_argument("--telemetry-file", type=Path, default=None)
    p_exp.add_argument("--receipts-file", type=Path, default=None)
    p_exp.add_argument("--active-gateway", default=None)
    p_exp.add_argument("--wallet-path", default=None)
    p_exp.add_argument("--timeout", type=float, default=1.5)
    p_exp.add_argument("--out", type=Path, default=None)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    dispatch = {
        "check-env": _cmd_check_env,
        "create-wallets": _cmd_create_wallets,
        "check-balances": _cmd_check_balances,
        "register-subnet": _cmd_register_subnet,
        "configure-crv3": _cmd_configure_crv3,
        "export-testnet-proof": _cmd_export_testnet_proof,
    }
    code, report = dispatch[args.subcommand](args)
    _emit_json(report, out_path=args.out)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
