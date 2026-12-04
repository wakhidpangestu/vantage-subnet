"""CLI entrypoints for running Vantage Geo-Miner and Validator nodes (Bittensor v11 compatible)."""

import argparse
import json
import os
import time
from typing import List, Optional

from subnet.auth import CallerPolicy
from subnet.miner import BaseMiner, run_miner_server
from subnet.protocol import HAS_BITTENSOR, bt
from subnet.validator import BaseValidator, run_validator_step


def _load_bt_context(
    wallet_name: Optional[str],
    wallet_hotkey: Optional[str],
    network: str,
    wallet_path: Optional[str] = None,
):
    if not HAS_BITTENSOR or bt is None:
        raise RuntimeError("bittensor package is not installed")
    if not wallet_name or not wallet_hotkey:
        raise ValueError("--wallet-name and --wallet-hotkey are required for bittensor mode")
    wallet_kwargs = {"name": wallet_name, "hotkey": wallet_hotkey}
    if wallet_path:
        wallet_kwargs["path"] = str(wallet_path)
    wallet = bt.Wallet(**wallet_kwargs)
    subtensor = bt.Subtensor(network=network)
    return wallet, subtensor


def build_miner_parser() -> argparse.ArgumentParser:
    """Build argument parser for vantage-miner CLI."""
    parser = argparse.ArgumentParser(prog="vantage-miner", description="Run a Vantage Geo-Miner node.")
    parser.add_argument("--uid", type=int, default=1)
    parser.add_argument("--region", default="APAC-ID")
    parser.add_argument("--asn", default="AS7713")
    parser.add_argument("--asn-tier", choices=["residential", "mobile", "datacenter"], default="residential")
    parser.add_argument("--ip-prefix-hash", default="prefix_local")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--external-ip", default=None)
    parser.add_argument("--port", type=int, default=8091)
    parser.add_argument("--mode", choices=["auto", "http", "bittensor"], default="auto")
    parser.add_argument("--hmac-secret", default=os.environ.get("VANTAGE_HMAC_SECRET"))
    parser.add_argument("--netuid", type=int, default=1)
    parser.add_argument("--wallet-name", default=None)
    parser.add_argument("--wallet-hotkey", default=None)
    parser.add_argument("--wallet-path", default=None, help="Optional Bittensor wallet base directory.")
    parser.add_argument("--network", default="test")
    parser.add_argument(
        "--allow-local-canary",
        action="store_true",
        help="Explicit opt-in allowing probes to loopback port 8090 for local canary demos only.",
    )
    parser.add_argument(
        "--allowed-validator-hotkey",
        action="append",
        default=[],
        help="Allowlisted validator SS58 hotkey permitted to invoke /probe (repeatable).",
    )
    parser.add_argument(
        "--min-validator-stake",
        type=float,
        default=0.0,
        help="Minimum TAO stake required for dynamic metagraph validator auth in Bittensor mode.",
    )
    parser.add_argument(
        "--require-validator-permit",
        action="store_true",
        help="Require validator_permit=True for dynamic metagraph validator auth in Bittensor mode.",
    )
    parser.add_argument(
        "--allow-open",
        action="store_true",
        help="Dev-only escape hatch allowing unauthenticated /probe requests on local miner demos.",
    )
    return parser


def miner_main(argv: Optional[List[str]] = None) -> int:
    """Entrypoint for vantage-miner CLI."""
    args = build_miner_parser().parse_args(argv)

    wallet = None
    subtensor = None
    keypair = None
    if args.mode == "bittensor" or (args.mode == "auto" and HAS_BITTENSOR and args.wallet_name):
        wallet, subtensor = _load_bt_context(
            args.wallet_name,
            args.wallet_hotkey,
            args.network,
            wallet_path=args.wallet_path,
        )
        keypair = wallet.hotkey

    allow_ports = (8090,) if args.allow_local_canary else ()
    caller_policy = None
    if args.allowed_validator_hotkey:
        caller_policy = CallerPolicy(allowed_hotkeys=frozenset(args.allowed_validator_hotkey))
    elif args.allow_open:
        caller_policy = CallerPolicy(allow_open=True)

    miner = BaseMiner(
        uid=args.uid,
        region=args.region,
        asn=args.asn,
        asn_tier=args.asn_tier,
        ip_prefix_hash=args.ip_prefix_hash,
        hmac_secret=args.hmac_secret,
        keypair=keypair,
        allow_loopback_ports=allow_ports,
    )
    run_miner_server(
        miner=miner,
        host=args.host,
        port=args.port,
        mode=args.mode,
        wallet=wallet,
        subtensor=subtensor,
        netuid=args.netuid,
        external_ip=args.external_ip,
        caller_policy=caller_policy,
        allow_open=args.allow_open,
        min_validator_stake=args.min_validator_stake,
        require_validator_permit=args.require_validator_permit,
    )
    return 0


def _parse_miners(raw_miners: List[str]) -> List[str]:
    endpoints: List[str] = []
    for item in raw_miners:
        for part in item.split(","):
            cleaned = part.strip()
            if cleaned:
                endpoints.append(cleaned)
    return endpoints


def _parse_cohort_uids(raw: Optional[str]) -> Optional[List[int]]:
    if not raw:
        return None
    parts = [part.strip() for part in str(raw).replace(",", " ").split() if part.strip()]
    return [int(part) for part in parts] if parts else None


def build_validator_parser() -> argparse.ArgumentParser:
    """Build argument parser for vantage-validator CLI."""
    parser = argparse.ArgumentParser(prog="vantage-validator", description="Run a Vantage Validator node.")
    parser.add_argument("--target-url", required=True, help="Target URL to probe.")
    parser.add_argument("--target-region", default="APAC-ID")
    parser.add_argument(
        "--probe-tier",
        choices=("tier1_fast", "tier2_browser", "playwright_readonly"),
        default="tier2_browser",
    )
    parser.add_argument(
        "--task-type",
        choices=("live_probe", "canary"),
        default="live_probe",
        help="Challenge task type to dispatch.",
    )
    parser.add_argument(
        "--canary-beacon-secret",
        default=os.environ.get("VANTAGE_CANARY_BEACON_SECRET"),
        help="Validator-side canary beacon secret (never sent to miners).",
    )
    parser.add_argument(
        "--cohort-uids",
        default=None,
        help="Optional comma- or space-separated miner UIDs to restrict Bittensor probing.",
    )
    parser.add_argument("--miners", nargs="+", default=["http://127.0.0.1:8091"], help="HTTP miner URLs.")
    parser.add_argument("--state-path", default=None, help="Optional JSON path for cooldown and EMA persistence.")
    parser.add_argument("--cooldown", type=float, default=600.0)
    parser.add_argument("--hmac-secret", default=os.environ.get("VANTAGE_HMAC_SECRET"))
    parser.add_argument("--allow-unsigned", action="store_true", help="Dev-only bypass for mandatory signatures.")
    parser.add_argument("--allow-unverified-geo", action="store_true", help="Dev-only bypass for canary geo witness.")
    parser.add_argument("--force", action="store_true", help="Bypass per-domain cooldown for this run.")
    parser.add_argument("--mode", choices=["auto", "http", "bittensor"], default="auto")
    parser.add_argument("--netuid", type=int, default=1)
    parser.add_argument("--wallet-name", default=None)
    parser.add_argument("--wallet-hotkey", default=None)
    parser.add_argument("--wallet-path", default=None, help="Optional Bittensor wallet base directory.")
    parser.add_argument("--network", default="test")
    parser.add_argument("--once", action="store_true", help="Run a single validation step and exit.")
    parser.add_argument("--interval", type=float, default=30.0, help="Loop interval in seconds.")
    return parser


def validator_main(argv: Optional[List[str]] = None) -> int:
    """Entrypoint for vantage-validator CLI."""
    args = build_validator_parser().parse_args(argv)

    wallet = None
    subtensor = None
    if args.mode == "bittensor" or (args.mode == "auto" and HAS_BITTENSOR and args.wallet_name):
        wallet, subtensor = _load_bt_context(
            args.wallet_name,
            args.wallet_hotkey,
            args.network,
            wallet_path=args.wallet_path,
        )

    validator = BaseValidator(
        task_type=args.task_type,
        domain_cooldown_s=args.cooldown,
        state_path=args.state_path,
        hmac_secret=args.hmac_secret,
        require_signature=not args.allow_unsigned,
        allow_hmac=(args.mode != "bittensor" and args.hmac_secret is not None),
        allow_unverified_geo=args.allow_unverified_geo,
    )
    endpoints = _parse_miners(args.miners)
    cohort_uids = _parse_cohort_uids(args.cohort_uids)

    while True:
        responses, weights = run_validator_step(
            validator=validator,
            target_url=args.target_url,
            target_region=args.target_region,
            probe_tier=args.probe_tier,
            endpoints=endpoints,
            mode=args.mode,
            wallet=wallet,
            subtensor=subtensor,
            netuid=args.netuid,
            network=args.network,
            force_probe=args.force,
            task_type=args.task_type,
            canary_beacon_secret=args.canary_beacon_secret,
            cohort_uids=cohort_uids,
        )
        print(
            json.dumps(
                {
                    "responses": len(responses),
                    "weights": {str(k): v for k, v in weights.items()},
                    "ema_scores": {str(k): round(v, 6) for k, v in validator.ema_scores.items()},
                }
            ),
            flush=True,
        )
        if args.once:
            break
        time.sleep(max(1.0, args.interval))

    return 0
