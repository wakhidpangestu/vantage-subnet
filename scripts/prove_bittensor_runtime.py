"""Read-only Bittensor v11 runtime proof script for Vantage."""

import argparse
import asyncio
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from subnet.protocol import HAS_BITTENSOR, bt  # noqa: E402
from subnet.validator import _extract_axon_ip, compute_ip_prefix_hash  # noqa: E402


def _truncate_ss58(value: str) -> str:
    if len(value) <= 12:
        return value
    return f"{value[:8]}...{value[-4:]}"


def _extract_axon_port(axon: Any) -> Optional[int]:
    if not isinstance(axon, str) or not axon.strip():
        return None
    raw = axon.strip()
    parsed = urlparse(raw if "://" in raw else f"http://{raw}")
    try:
        return parsed.port
    except ValueError:
        return None


def _sanitize_neuron(neuron: Any) -> Dict[str, Any]:
    axon_ip = _extract_axon_ip(getattr(neuron, "axon", None))
    hotkey = str(getattr(neuron, "hotkey", "") or "")
    return {
        "uid": int(neuron.uid),
        "hotkey": _truncate_ss58(hotkey),
        "ip_prefix_hash": compute_ip_prefix_hash(axon_ip) if axon_ip else None,
        "axon_port": _extract_axon_port(getattr(neuron, "axon", None)),
        "active": bool(getattr(neuron, "active", False)),
        "validator_permit": bool(getattr(neuron, "validator_permit", False)),
    }


async def _collect_runtime_proof(args: argparse.Namespace) -> Dict[str, Any]:
    assert bt is not None
    wallet_kwargs: Dict[str, Any] = {
        "name": args.wallet_name,
        "hotkey": args.wallet_hotkey,
    }
    if args.wallet_path:
        wallet_kwargs["path"] = args.wallet_path
    wallet = bt.Wallet(**wallet_kwargs)

    coldkey_present = bool(wallet.coldkey_file.exists_on_device())
    coldkeypub_present = bool(wallet.coldkeypub_file.exists_on_device())
    hotkey_present = bool(wallet.hotkey_file.exists_on_device())
    balance_tao: Optional[float] = None

    async with bt.Subtensor(network=args.network) as client:
        metagraph = await bt.metagraph.fetch(client, args.netuid)
        if coldkeypub_present:
            try:
                bal = await bt.reads.balance(client, wallet.coldkeypub.ss58_address)
                balance_tao = float(bal.tao)
            except Exception:
                balance_tao = None

    neurons = list(getattr(metagraph, "neurons", []) or []) if metagraph is not None else []
    axoned = [n for n in neurons if getattr(n, "axon", None)]
    samples = [_sanitize_neuron(n) for n in axoned[: max(0, int(args.sample_limit))]]

    blocker: Optional[str] = None
    if not (coldkey_present and hotkey_present):
        blocker = "NO_WALLET"
    elif balance_tao is None or balance_tao <= 0.0:
        blocker = "INSUFFICIENT_TAO"
    elif args.submit_weights:
        blocker = "NO_LIVE_WEIGHTS_GENERATED"

    return {
        "sdk_version": str(getattr(bt, "__version__", "unknown")),
        "network": args.network,
        "netuid": int(args.netuid),
        "block_number": (
            int(metagraph.block)
            if (metagraph is not None and getattr(metagraph, "block", None) is not None)
            else None
        ),
        "metagraph_neuron_count": len(neurons),
        "axoned_neuron_count": len(axoned),
        "sample_axoned_uids": samples,
        "wallet": {
            "name": args.wallet_name,
            "hotkey_name": args.wallet_hotkey,
            "coldkey_present": coldkey_present,
            "coldkeypub_present": coldkeypub_present,
            "hotkey_present": hotkey_present,
            "balance_tao": balance_tao,
        },
        "submit_weights_requested": bool(args.submit_weights),
        "blocker": blocker if args.submit_weights else None,
        "wallet_readiness_blocker": blocker,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="prove_bittensor_runtime",
        description="Verify live read-only Bittensor v11 async metagraph connectivity.",
    )
    parser.add_argument("--network", default="test", help="Bittensor network name or endpoint.")
    parser.add_argument("--netuid", type=int, default=1, help="Subnet netuid to inspect.")
    parser.add_argument("--wallet-name", default="default", help="Wallet name to check.")
    parser.add_argument("--wallet-hotkey", default="default", help="Wallet hotkey name to check.")
    parser.add_argument("--wallet-path", default=None, help="Optional wallet directory path.")
    parser.add_argument("--sample-limit", type=int, default=5, help="Max axoned UIDs to sample.")
    parser.add_argument("--out", default=None, help="Optional file path to write JSON artifact.")
    parser.add_argument(
        "--submit-weights",
        action="store_true",
        help="Check wallet/TAO prerequisites for weight submission without fabricating txs.",
    )
    args = parser.parse_args(argv)

    if not HAS_BITTENSOR or bt is None:
        payload = {
            "sdk_version": None,
            "network": args.network,
            "netuid": int(args.netuid),
            "blocker": "BITTENSOR_NOT_INSTALLED",
        }
        print(json.dumps(payload, indent=2), flush=True)
        return 1

    artifact = asyncio.run(_collect_runtime_proof(args))
    serialized = json.dumps(artifact, indent=2)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(serialized + "\n", encoding="utf-8")
    print(serialized, flush=True)

    if args.submit_weights and artifact.get("blocker"):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
