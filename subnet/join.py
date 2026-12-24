"""``vantage-join``: check a new miner's setup, then mine through the relay.

Needs a registered hotkey and nothing else: no open port, no Rust and no copied seed. The hotkey signs
on this machine and never leaves it.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import Any, Callable, Dict, List, Optional

import httpx

from subnet.asn_verifier import classify_miner_asn_tier
from subnet.canary import ALLOWED_REGIONS
from subnet.miner import BaseMiner
from subnet.protocol import HAS_BITTENSOR, VantageProbeSynapse, bt
from subnet.relay import RelayPullWorker

DEFAULT_RELAY_URL = "https://48-193-41-41.sslip.io"
NETWORK_LOOKUP_URL = "https://ipinfo.io/json"
REGION_BY_COUNTRY = {"ID": "APAC-ID", "SG": "APAC-SG", "BR": "LATAM-BR", "DE": "EU-DE", "US": "US-DC"}


class SetupError(Exception):
    """Something the operator has to fix. The message says what."""


def build_join_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vantage-join", description="Check this machine and mine on Vantage without an open port."
    )
    parser.add_argument("--wallet-name", default="vantage-miner")
    parser.add_argument("--wallet-hotkey", default="default")
    parser.add_argument("--wallet-path", default=None, help="Bittensor wallet folder, if not the default.")
    parser.add_argument("--network", default="test")
    parser.add_argument("--netuid", type=int, default=682)
    parser.add_argument("--relay-url", default=DEFAULT_RELAY_URL)
    parser.add_argument("--region", choices=sorted(ALLOWED_REGIONS), default=None, help="Default: from your IP address.")
    parser.add_argument("--asn", default=None, help="Your provider's network number. Default: from your IP address.")
    parser.add_argument("--mobile", action="store_true", help="This machine is on a mobile connection.")
    parser.add_argument("--early-warning-dir", type=Path, default=Path(".vantage_runtime/early_warning"))
    parser.add_argument("--check", action="store_true", help="Check the setup and stop.")
    return parser


def lookup_network() -> Dict[str, str]:
    """Public IP, country and ASN of this connection. Asks ipinfo.io, which sees only the IP address."""
    try:
        resp = httpx.get(NETWORK_LOOKUP_URL, timeout=10.0)
        resp.raise_for_status()
        body = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise SetupError(f"cannot look up your network ({type(exc).__name__}). Pass --region and --asn.") from exc
    return {
        "ip": str(body.get("ip") or ""),
        "country": str(body.get("country") or "").upper(),
        "asn": str(body.get("org") or "").split(" ", 1)[0],
    }


def find_uid(hotkey: str, *, netuid: int, network: str) -> Optional[int]:
    from subnet.validator import _fetch_metagraph_compat

    metagraph = _fetch_metagraph_compat(None, netuid, network=network)
    return next((int(n.uid) for n in metagraph.neurons if str(n.hotkey) == hotkey), None)


def load_hotkey(args: argparse.Namespace) -> Any:
    if not HAS_BITTENSOR or bt is None:
        raise SetupError('bittensor is not installed. Run: pip install -e ".[subnet,browser]"')
    extra = {"path": args.wallet_path} if args.wallet_path else {}
    try:
        return bt.Wallet(name=args.wallet_name, hotkey=args.wallet_hotkey, **extra).hotkey
    except Exception as exc:
        raise SetupError(
            f"cannot open hotkey {args.wallet_name}/{args.wallet_hotkey} ({type(exc).__name__}). "
            f"Create it with: btcli wallet create -w {args.wallet_name} -H {args.wallet_hotkey}"
        ) from exc


def prepare(
    args: argparse.Namespace,
    *,
    say: Callable[[str], None] = print,
    network: Callable[[], Dict[str, str]] = lookup_network,
    uid_of: Callable[..., Optional[int]] = find_uid,
) -> RelayPullWorker:
    """Check everything a first score depends on and return a worker that is ready to run."""
    hotkey = load_hotkey(args)
    ss58 = str(hotkey.ss58_address)
    say(f"ok    hotkey {ss58}")

    try:
        uid = uid_of(ss58, netuid=args.netuid, network=args.network)
    except Exception as exc:
        raise SetupError(f"cannot read subnet {args.netuid} from the chain ({type(exc).__name__}). Try again.") from exc
    if uid is None:
        raise SetupError(
            f"this hotkey is not registered on subnet {args.netuid}. Register it with: btcli subnets register "
            f"--netuid {args.netuid} -n {args.network} -w {args.wallet_name} -H {args.wallet_hotkey}"
        )
    say(f"ok    registered as UID {uid}")

    seen = {"ip": "", "country": "", "asn": ""} if args.region and args.asn else network()
    region = args.region or REGION_BY_COUNTRY.get(seen["country"])
    if region is None:
        raise SetupError(
            f"no Vantage region covers {seen['country'] or 'your country'} yet. "
            f"Covered countries: {', '.join(sorted(REGION_BY_COUNTRY))}."
        )
    asn = args.asn or seen["asn"]
    if not asn:
        raise SetupError("cannot tell your provider's network number. Pass --asn AS<number>.")
    tier, _ = classify_miner_asn_tier(seen["ip"] or None, asn, "mobile" if args.mobile else "residential")
    say(f"ok    region {region}, network {asn}, {tier}")
    if tier == "datacenter":
        say("note  this is a datacenter network or a VPN: its scores count a quarter of a home connection's")

    try:
        httpx.get(f"{args.relay_url.rstrip('/')}/health", timeout=10.0).raise_for_status()
    except httpx.HTTPError as exc:
        raise SetupError(f"cannot reach the relay at {args.relay_url} ({type(exc).__name__})") from exc
    say(f"ok    relay {args.relay_url}")

    if not _has_chromium():
        say("note  no Chromium, so pages that need JavaScript are missed. Fix: playwright install chromium")

    # No prefix claim: the validator reads the address itself, and a wrong claim fails its canaries.
    miner = BaseMiner(uid=uid, region=region, asn=asn, asn_tier=tier, ip_prefix_hash="", keypair=hotkey, hotkey=ss58)
    miner.early_warning_dir = args.early_warning_dir
    return RelayPullWorker(miner=miner, relay_url=args.relay_url, keypair=hotkey, hotkey=ss58)


def _has_chromium() -> bool:
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            return Path(p.chromium.executable_path).exists()
    except Exception:
        return False


def _report(handled: Optional[VantageProbeSynapse], error: Optional[Exception]) -> None:
    if handled is not None:
        print(f"answered a check in {(handled.latency_ms or 0) / 1000:.1f} s", flush=True)
    elif isinstance(error, httpx.HTTPStatusError):
        code = error.response.status_code
        hint = {
            401: "not on the relay's list yet, normal for about 20 minutes after you register",
            403: "this hotkey does not own its UID any more",
        }.get(code, "will try again")
        print(f"relay answered {code}: {hint}", file=sys.stderr, flush=True)
    elif error is not None:
        print(f"{type(error).__name__}: will try again", file=sys.stderr, flush=True)


def join_main(argv: Optional[List[str]] = None) -> int:
    args = build_join_parser().parse_args(argv)
    try:
        worker = prepare(args)
    except SetupError as exc:
        print(f"stop  {exc}", file=sys.stderr)
        return 1
    if args.check:
        print("Ready. Run the same command without --check to start mining.")
        return 0
    print("Mining. Checks arrive once per validator round. Stop with Ctrl+C.", flush=True)
    try:
        worker.run_forever(on_result=_report)
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(join_main())
