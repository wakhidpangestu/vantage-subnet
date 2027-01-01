"""CLI entrypoints for running Vantage Geo-Miner and Validator nodes (Bittensor v11 compatible)."""

import argparse
import json
import math
import os
from pathlib import Path
import random
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from subnet.auth import CallerPolicy
from subnet.canary import (
    DEFAULT_CANARY_RATIO,
    RemoteCanaryRegistry,
    draw_canary_kit,
    parse_canary_url_pool,
)
from subnet.discovery_baseline import DiscoveryBaseline
from subnet.miner import BaseMiner, resolve_cheat_fraction, run_miner_server
from subnet.protocol import HAS_BITTENSOR, bt
from subnet.target_feed import TargetFeed
from subnet.validator import BaseValidator, normalize_target_host, run_validator_step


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


def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _default_netuid() -> int:
    raw = os.environ.get("VANTAGE_NETUID", "").strip()
    if raw:
        try:
            val = int(raw)
            if val >= 0:
                return val
        except ValueError:
            pass
    return 682


def build_miner_parser() -> argparse.ArgumentParser:
    """Build argument parser for vantage-miner CLI."""
    parser = argparse.ArgumentParser(prog="vantage-miner", description="Run a Vantage Geo-Miner node.")
    parser.add_argument("--uid", type=int, default=1)
    parser.add_argument("--region", default="APAC-ID")
    parser.add_argument("--asn", default="AS7713")
    parser.add_argument("--asn-tier", choices=["residential", "mobile", "datacenter"], default="residential")
    parser.add_argument(
        "--ip-prefix-hash",
        default="",
        help="Leave empty: the validator reads the address itself, and a wrong claim fails its canaries.",
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--external-ip", default=None)
    parser.add_argument("--port", type=int, default=8091)
    parser.add_argument("--mode", choices=["auto", "http", "bittensor"], default="auto")
    parser.add_argument("--hmac-secret", default=os.environ.get("VANTAGE_HMAC_SECRET"))
    parser.add_argument("--netuid", type=int, default=_default_netuid())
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
        default=True,
        help="Require validator_permit=True for dynamic metagraph validator auth in Bittensor mode (default: True).",
    )
    parser.add_argument(
        "--no-require-validator-permit",
        action="store_false",
        dest="require_validator_permit",
        help="Allow validators without validator_permit when stake/allowlist checks pass.",
    )
    parser.add_argument(
        "--allow-open",
        action="store_true",
        help="Dev-only escape hatch allowing unauthenticated /probe requests on local miner demos.",
    )
    parser.add_argument(
        "--cheat-fraction",
        type=_cheat_fraction_arg,
        default=None,
        help=(
            "Evaluation/demo only: fraction in [0.0, 1.0] of probes this miner answers with a "
            "fabricated clean page instead of a real fetch (deterministic schedule). Default 0.0, "
            "or VANTAGE_CHEAT_FRACTION / CHEAT_FRACTION."
        ),
    )
    parser.add_argument(
        "--require-playwright-tier2",
        action="store_true",
        default=_env_flag("VANTAGE_REQUIRE_PLAYWRIGHT_FOR_TIER2") or _env_flag("VANTAGE_STRICT_TIER2"),
        help="Fail closed on Tier-2 probes if Playwright Chromium is unavailable.",
    )
    parser.add_argument(
        "--strict-mode",
        action="store_true",
        default=_env_flag("VANTAGE_PRODUCTION_MODE"),
        help="Strict production/benchmark mode: require Playwright Tier-2 and reject synthetic fixtures.",
    )
    return parser


def _cheat_fraction_arg(raw: str) -> float:
    try:
        return resolve_cheat_fraction(float(raw))
    except (TypeError, ValueError) as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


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

    ports: List[int] = [8090] if args.allow_local_canary else []
    raw_extra_ports = os.environ.get("VANTAGE_ALLOW_LOOPBACK_PORTS", "").strip()
    if args.allow_local_canary and raw_extra_ports:
        for part in raw_extra_ports.split(","):
            part = part.strip()
            if not part:
                continue
            try:
                p = int(part)
                if 1 <= p <= 65535 and p not in ports:
                    ports.append(p)
            except ValueError:
                pass
    allow_ports = tuple(ports)
    caller_policy = None
    if args.allowed_validator_hotkey:
        # In Bittensor mode an explicit allowlist still requires btauth/1 (sr25519, receiver-bound).
        caller_policy = CallerPolicy(
            allowed_hotkeys=frozenset(args.allowed_validator_hotkey),
            require_btauth=wallet is not None,
        )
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
        cheat_fraction=args.cheat_fraction,
        require_playwright_for_tier2=bool(args.require_playwright_tier2 or args.strict_mode),
        disable_synthetic_fixtures=bool(args.strict_mode or _env_flag("VANTAGE_DISABLE_SYNTHETIC_FALLBACK")),
    )
    if miner.cheat_fraction > 0.0:
        print(
            json.dumps({"warning": "cheat_fraction_enabled", "cheat_fraction": miner.cheat_fraction}),
            flush=True,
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


def _parse_regions(raw_regions: Optional[str], default_region: str) -> List[str]:
    if not raw_regions:
        cleaned_default = (default_region or "APAC-ID").strip()
        return [cleaned_default] if cleaned_default else ["APAC-ID"]
    out: List[str] = []
    for part in str(raw_regions).split(","):
        cleaned = part.strip()
        if cleaned and cleaned not in out:
            out.append(cleaned)
    return out or [(default_region or "APAC-ID").strip() or "APAC-ID"]


def _load_targets_file(targets_file: str | Path) -> List[str]:
    path = Path(targets_file)
    content = path.read_text(encoding="utf-8").strip()
    if not content:
        return []
    urls: List[str] = []
    if content.startswith("[") or content.startswith("{"):
        parsed = json.loads(content)
        if isinstance(parsed, dict):
            raw_items = parsed.get("targets") or parsed.get("urls") or []
        elif isinstance(parsed, list):
            raw_items = parsed
        else:
            raise ValueError("targets JSON file must contain a list or object with 'targets'/'urls'")
        if not isinstance(raw_items, list):
            raise ValueError("targets JSON entry must be a list of URL strings")
        for item in raw_items:
            if isinstance(item, str) and item.strip():
                val = item.strip()
                if val not in urls:
                    urls.append(val)
        return urls

    for line in content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped not in urls:
            urls.append(stripped)
    return urls


def _resolve_targets(target_url: Optional[str], targets_file: Optional[str]) -> List[str]:
    urls: List[str] = []
    if isinstance(target_url, str) and target_url.strip():
        urls.append(target_url.strip())
    if targets_file:
        for item in _load_targets_file(targets_file):
            if item not in urls:
                urls.append(item)
    return urls


class _ValidatorArgumentParser(argparse.ArgumentParser):
    """ArgumentParser enforcing mutually-optional --target-url / --targets-file and --canary-ratio bounds."""

    def parse_args(  # type: ignore[override]
        self,
        args: Optional[List[str]] = None,
        namespace: Optional[argparse.Namespace] = None,
    ) -> argparse.Namespace:
        parsed = super().parse_args(args=args, namespace=namespace)
        has_url = isinstance(getattr(parsed, "target_url", None), str) and bool(parsed.target_url.strip())
        has_file = isinstance(getattr(parsed, "targets_file", None), str) and bool(parsed.targets_file.strip())
        if not has_url and not has_file and not getattr(parsed, "target_feed", False):
            self.error("one of --target-url, --targets-file or --target-feed is required")
        raw_ratio = getattr(parsed, "canary_ratio", None)
        if raw_ratio is not None:
            if not math.isfinite(float(raw_ratio)) or float(raw_ratio) < 0.0 or float(raw_ratio) > 1.0:
                self.error("--canary-ratio must be a finite float in [0.0, 1.0]")
        return parsed


def build_validator_parser() -> argparse.ArgumentParser:
    """Build argument parser for vantage-validator CLI."""
    parser = _ValidatorArgumentParser(
        prog="vantage-validator",
        description="Run a Vantage Validator node.",
    )
    parser.add_argument("--target-url", default=None, help="Target URL to probe.")
    parser.add_argument(
        "--targets-file",
        default=None,
        help="Path to newline-delimited or JSON list of target URLs to rotate across.",
    )
    parser.add_argument(
        "--target-feed",
        action="store_true",
        help=(
            "Open a new real site every ordinary round: freshly listed phishing pages and real crypto "
            "projects (subnet/target_feed.py). --targets-file is the fallback when none can be opened."
        ),
    )
    parser.add_argument("--target-region", default="APAC-ID")
    parser.add_argument(
        "--regions",
        default=None,
        help="Optional comma-separated region codes to rotate across (e.g. APAC-ID,APAC-SG,LATAM-BR,EU-DE).",
    )
    parser.add_argument(
        "--canary-url",
        default=None,
        help="Optional canary URL to periodically challenge miners against.",
    )
    parser.add_argument(
        "--canary-ratio",
        type=float,
        default=None,
        help=(
            "Fraction of challenges in [0.0, 1.0] dispatched as canary probes (default 0.25 when a "
            "canary origin is configured, including the embedded one)."
        ),
    )
    parser.add_argument(
        "--no-embedded-canary",
        action="store_true",
        default=_env_flag("VANTAGE_DISABLE_EMBEDDED_CANARY"),
        help=(
            "Disable the in-process blind canary origin that runs by default when no --canary-url "
            "is given (looping mode only)."
        ),
    )
    parser.add_argument(
        "--canary-bind",
        default=os.environ.get("VANTAGE_CANARY_BIND", "0.0.0.0:8090"),
        help="host:port the embedded canary origin listens on (default 0.0.0.0:8090).",
    )
    parser.add_argument(
        "--canary-public-url",
        default=os.environ.get("VANTAGE_CANARY_PUBLIC_URL"),
        help=(
            "Base URL (or comma-separated pool / wildcard template like https://{rand}.canary.example) "
            "miners use to reach the embedded canary origin (default http://$VANTAGE_EXTERNAL_IP:<port>)."
        ),
    )
    parser.add_argument(
        "--canary-public-urls",
        default=os.environ.get("VANTAGE_CANARY_PUBLIC_URLS"),
        help="Optional comma-separated pool of reverse-proxy / randomized canary base URLs.",
    )
    parser.add_argument(
        "--canary-trust-proxy",
        action="store_true",
        default=_env_flag("VANTAGE_CANARY_TRUST_PROXY") or _env_flag("VANTAGE_TRUST_REVERSE_PROXY"),
        help="Trust X-Forwarded-For / X-Real-IP from trusted reverse proxies on the embedded canary origin.",
    )
    parser.add_argument(
        "--canary-trusted-proxies",
        default=os.environ.get("VANTAGE_CANARY_TRUSTED_PROXIES") or os.environ.get("VANTAGE_TRUSTED_PROXIES"),
        help="Comma-separated trusted proxy IPs or CIDRs for the embedded canary origin.",
    )
    parser.add_argument(
        "--reserve-burn-uid",
        default=os.environ.get("VANTAGE_RESERVE_BURN_UID"),
        help=(
            "UID that receives the quality-floored reserve burn (default 0 in Bittensor mode, "
            "disabled in HTTP mode; pass 'none' to disable)."
        ),
    )
    parser.add_argument(
        "--quality-emission-target",
        type=float,
        default=float(os.environ.get("VANTAGE_QUALITY_EMISSION_TARGET", "0.60")),
        help="Top-miner EMA needed for the full miner share; below it the rest is burned (default 0.60).",
    )
    parser.add_argument(
        "--discovery-blocklist",
        default=os.environ.get("VANTAGE_DISCOVERY_BLOCKLIST"),
        help=(
            "Blocklist snapshot from 'python -m subnet.discovery_baseline'. Findings that are not on "
            "it score higher novelty; without it novelty stays neutral."
        ),
    )
    parser.add_argument(
        "--round-log-dir",
        default=os.environ.get("VANTAGE_ROUND_LOG_DIR"),
        help="Write one public round log per epoch here (see scripts.ops.recompute_round).",
    )
    parser.add_argument(
        "--early-warning-dir",
        default=os.environ.get("VANTAGE_EARLY_WARNING_DIR"),
        help="Pay the early-warning pool from settlement.json in this folder (see scripts.ops.early_warning).",
    )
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
        "--canary-register-url",
        default=os.environ.get("VANTAGE_CANARY_REGISTER_URL"),
        help=(
            "Origin of the validator-controlled canary server that receives per-miner beacon "
            "registrations (default: scheme://host[:port] of --canary-url)."
        ),
    )
    parser.add_argument(
        "--witness-secret",
        default=os.environ.get("VANTAGE_WITNESS_SECRET"),
        help="Shared HMAC secret for verifying external egress/runtime witness attestations.",
    )
    parser.add_argument(
        "--rtt-witness-secret",
        default=os.environ.get("VANTAGE_RTT_WITNESS_SECRET"),
        help="Optional dedicated HMAC secret for RTT witness attestations.",
    )
    parser.add_argument(
        "--egress-witness-url",
        default=os.environ.get("VANTAGE_EGRESS_WITNESS_URL"),
        help="Optional external egress witness endpoint URL for canary verification.",
    )
    parser.add_argument(
        "--require-rtt",
        action="store_true",
        default=_env_flag("VANTAGE_REQUIRE_RTT") or _env_flag("VANTAGE_REQUIRE_RTT_ATTESTATION"),
        help="Require cryptographically verified RTT witness attestations (fail closed when missing/invalid).",
    )
    parser.add_argument(
        "--cohort-uids",
        default=None,
        help="Optional comma- or space-separated miner UIDs to restrict Bittensor probing.",
    )
    parser.add_argument(
        "--exclude-uids",
        default=None,
        help="Optional comma- or space-separated UIDs never to probe, such as retired miners.",
    )
    parser.add_argument(
        "--relay-url",
        default=os.environ.get("VANTAGE_RELAY_URL"),
        help="Optional CGNAT relay URL for probing unserved residential miners in Bittensor/HTTP mode.",
    )
    parser.add_argument(
        "--relay-hmac-secret",
        default=os.environ.get("VANTAGE_RELAY_VALIDATOR_HMAC_SECRET"),
        help="Optional HMAC secret for authenticating validator /relay/enqueue calls.",
    )
    parser.add_argument(
        "--relay-uids",
        default=None,
        help="Optional comma- or space-separated unserved miner UIDs to dispatch via --relay-url.",
    )
    parser.add_argument("--miners", nargs="+", default=["http://127.0.0.1:8091"], help="HTTP miner URLs.")
    parser.add_argument("--state-path", default=None, help="Optional JSON path for cooldown and EMA persistence.")
    parser.add_argument("--cooldown", type=float, default=600.0)
    parser.add_argument("--hmac-secret", default=os.environ.get("VANTAGE_HMAC_SECRET"))
    parser.add_argument("--allow-unsigned", action="store_true", help="Dev-only bypass for mandatory signatures.")
    parser.add_argument("--allow-unverified-geo", action="store_true", help="Dev-only bypass for canary geo witness.")
    parser.add_argument("--force", action="store_true", help="Bypass per-domain cooldown for this run.")
    parser.add_argument("--mode", choices=["auto", "http", "bittensor"], default="auto")
    parser.add_argument("--netuid", type=int, default=_default_netuid())
    parser.add_argument("--wallet-name", default=None)
    parser.add_argument("--wallet-hotkey", default=None)
    parser.add_argument("--wallet-path", default=None, help="Optional Bittensor wallet base directory.")
    parser.add_argument("--network", default="test")
    parser.add_argument("--once", action="store_true", help="Run a single validation step and exit.")
    parser.add_argument("--interval", type=float, default=30.0, help="Loop interval in seconds.")
    parser.add_argument(
        "--strict-tier2",
        action="store_true",
        default=_env_flag("VANTAGE_STRICT_TIER2"),
        help="Require real Playwright/browser execution on Tier-2 probes (reject HTTP fallback/fixtures).",
    )
    parser.add_argument(
        "--strict-mode",
        action="store_true",
        default=_env_flag("VANTAGE_PRODUCTION_MODE"),
        help="Strict production/benchmark mode: enforce Tier-2 browser checks and reject synthetic evidence.",
    )
    return parser


def _build_canary_registry(
    register_url: Optional[str], canary_url: Optional[str], beacon_secret: str
) -> RemoteCanaryRegistry:
    """Remote beacon registry for the validator-controlled canary origin.

    Stage B removed miner-visible canary headers, so a canary round only works when each
    miner's ``(slug, nonce, region, hotkey)`` beacon is registered with the canary server first.
    """
    raw = (register_url or "").strip() or (canary_url or "").strip()
    parsed = urlparse(raw if "://" in raw else f"http://{raw}")
    if not raw or parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(
            "canary probing needs a canary origin: pass --canary-url or --canary-register-url "
            "as http(s)://host[:port]"
        )
    return RemoteCanaryRegistry(f"{parsed.scheme}://{parsed.netloc}", beacon_secret)


def _resolve_reserve_burn_uid(raw: Optional[str], use_bittensor: bool) -> Optional[int]:
    """Reserve-burn UID: explicit value, ``none`` to disable, else UID 0 on chain only."""
    text = (raw or "").strip().lower()
    if text in ("none", "off", "disabled", "-1"):
        return None
    if text:
        value = int(text)
        if value < 0:
            raise ValueError("--reserve-burn-uid must be >= 0 or 'none'")
        return value
    return 0 if use_bittensor else None


def _parse_bind(raw: str) -> Tuple[str, int]:
    text = (raw or "").strip()
    host, _, port = text.rpartition(":")
    if not host or not port.isdigit() or not (0 < int(port) < 65536):
        raise ValueError("--canary-bind must be host:port")
    return host.strip("[]"), int(port)


def _embedded_canary_public_url(explicit: Optional[str], port: int) -> Tuple[str, bool]:
    """Public base URL for the embedded canary and whether it is routable for remote miners."""
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip().rstrip("/"), True
    ext_ip = (os.environ.get("VANTAGE_EXTERNAL_IP") or "").strip()
    if ext_ip:
        host = f"[{ext_ip}]" if ":" in ext_ip else ext_ip
        return f"http://{host}:{int(port)}", True
    return f"http://127.0.0.1:{int(port)}", False


def validator_main(argv: Optional[List[str]] = None) -> int:
    """Entrypoint for vantage-validator CLI."""
    parser = build_validator_parser()
    args = parser.parse_args(argv)

    try:
        targets = _resolve_targets(args.target_url, args.targets_file)
    except (OSError, ValueError, TypeError) as exc:
        parser.error(f"invalid --targets-file: {exc}")
    if not targets and (args.once or not args.target_feed):
        parser.error("no valid target URLs found in --target-url / --targets-file")

    regions = _parse_regions(args.regions, args.target_region)
    canary_url = args.canary_url.strip() if isinstance(args.canary_url, str) and args.canary_url.strip() else None
    canary_ratio = (
        (0.25 if args.canary_ratio is None else float(args.canary_ratio))
        if canary_url is not None
        else 0.0
    )

    use_bittensor = args.mode == "bittensor" or (args.mode == "auto" and HAS_BITTENSOR and bool(args.wallet_name))
    if use_bittensor and args.canary_ratio is not None and float(args.canary_ratio) < 0.10:
        parser.error("--canary-ratio must be >= 0.10 in production validator mode")
    try:
        reserve_burn_uid = _resolve_reserve_burn_uid(args.reserve_burn_uid, use_bittensor)
    except ValueError as exc:
        parser.error(str(exc))
    if not math.isfinite(args.quality_emission_target) or args.quality_emission_target <= 0.0:
        parser.error("--quality-emission-target must be finite and > 0.0")

    discovery_baseline = None
    if args.discovery_blocklist:
        try:
            discovery_baseline = DiscoveryBaseline.load(args.discovery_blocklist)
        except (OSError, ValueError) as exc:
            parser.error(f"invalid --discovery-blocklist: {exc}")

    # Always-on blind canaries: with no external --canary-url, a looping validator serves its own
    # canary origin in-process, so canary_challenges_total can never sit at 0 on a live subnet.
    embedded_canary = None
    canary_beacon_secret = args.canary_beacon_secret
    rotate_kits = False
    raw_public_urls = [
        item
        for chunk in (args.canary_public_url, args.canary_public_urls)
        for item in parse_canary_url_pool(chunk)
    ]
    merged_public_spec = ",".join(raw_public_urls) if raw_public_urls else None
    if canary_url is None and not args.once and not args.no_embedded_canary:
        from subnet.canary_origin import start_embedded_canary_origin
        import secrets as _secrets

        try:
            bind_host, bind_port = _parse_bind(args.canary_bind)
        except ValueError as exc:
            parser.error(str(exc))
        public_url, routable = _embedded_canary_public_url(merged_public_spec, bind_port)
        if not routable:
            # A canary miners cannot reach would fail every honest miner and reset its EMA, so the
            # embedded origin only runs with a routable public URL.
            print(
                json.dumps(
                    {
                        "event": "embedded_canary_disabled",
                        "reason": "no_routable_public_url",
                        "hint": "set --canary-public-url or VANTAGE_EXTERNAL_IP",
                    }
                ),
                flush=True,
            )
        else:
            secret = (args.canary_beacon_secret or "").strip() or _secrets.token_hex(32)
            origin = start_embedded_canary_origin(
                beacon_secret=secret,
                host=bind_host,
                port=bind_port,
                public_base_url=public_url,
                trust_reverse_proxy=bool(args.canary_trust_proxy),
                trusted_proxies=args.canary_trusted_proxies,
            )
            if not origin.wait_ready(timeout_s=10.0):
                origin.stop()
                print(
                    json.dumps(
                        {"event": "embedded_canary_disabled", "reason": "bind_failed", "bind": args.canary_bind}
                    ),
                    flush=True,
                )
            else:
                embedded_canary = origin
                canary_beacon_secret = secret
                canary_url = origin.base_url
                canary_ratio = DEFAULT_CANARY_RATIO if args.canary_ratio is None else float(args.canary_ratio)
                rotate_kits = True
                print(
                    json.dumps(
                        {
                            "event": "embedded_canary_started",
                            "bind": f"{bind_host}:{bind_port}",
                            "public_url": public_url,
                            "canary_ratio": canary_ratio,
                        }
                    ),
                    flush=True,
                )
    elif canary_url is not None:
        pool = parse_canary_url_pool(canary_url)
        first_url = pool[0] if pool else canary_url
        rotate_kits = urlparse(first_url.replace("{rand}", "node").replace("{random}", "node").replace("://*.", "://node.")).path.strip("/") == ""

    canary_registry = None
    if embedded_canary is not None:
        canary_registry = embedded_canary.registry
    elif canary_url is not None or args.task_type == "canary":
        beacon_secret = (args.canary_beacon_secret or "").strip()
        if not beacon_secret:
            parser.error(
                "canary probing requires --canary-beacon-secret (or VANTAGE_CANARY_BEACON_SECRET): "
                "without a registered per-miner beacon every honest miner would fail the canary"
            )
        try:
            canary_registry = _build_canary_registry(
                args.canary_register_url,
                canary_url or (targets[0] if targets else None),
                beacon_secret,
            )
        except ValueError as exc:
            parser.error(str(exc))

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
        witness_secret=args.witness_secret,
        require_rtt_attestation=bool(args.require_rtt),
        rtt_witness_secret=args.rtt_witness_secret,
        egress_witness_url=args.egress_witness_url,
        reserve_burn_uid=reserve_burn_uid,
        quality_emission_target=float(args.quality_emission_target),
        discovery_baseline=discovery_baseline,
        round_log_dir=args.round_log_dir,
        early_warning_dir=args.early_warning_dir,
        strict_tier2=bool(args.strict_tier2 or args.strict_mode),
        disable_synthetic_evidence=bool(args.strict_mode or _env_flag("VANTAGE_DISABLE_SYNTHETIC_FALLBACK")),
        strict_mode=bool(args.strict_mode),
    )
    endpoints = _parse_miners(args.miners)
    cohort_uids = _parse_cohort_uids(args.cohort_uids)
    relay_uids = _parse_cohort_uids(args.relay_uids)

    schedule_pairs: List[Tuple[str, str]] = [
        (url, reg) for reg in regions for url in targets
    ]
    pair_idx = 0
    canary_idx = 0
    target_feed = TargetFeed(blocklist=discovery_baseline) if args.target_feed and not args.once else None
    last_pair_probed: Dict[Tuple[str, str], float] = {}

    while True:
        step_kit: Optional[str] = None
        step_truth: Optional[str] = None
        if args.once:
            step_url, step_region = schedule_pairs[0]
            step_task_type = args.task_type
            step_force = bool(args.force)
        else:
            dispatch_canary = False
            if canary_url is not None and canary_ratio > 0.0:
                # Drawn fresh every round: a fixed "every fourth round" could be read off the past.
                dispatch_canary = random.SystemRandom().random() < canary_ratio

            if dispatch_canary and canary_url is not None:
                step_url = canary_url
                step_region = regions[canary_idx % len(regions)]
                step_kit = draw_canary_kit() if rotate_kits else None
                canary_idx += 1
                step_task_type = "canary"
                step_force = True
            elif (drawn := target_feed.draw() if target_feed is not None else None) is not None:
                step_url, step_truth = drawn.url, drawn.truth
                step_region = regions[pair_idx % len(regions)]
                pair_idx += 1
                step_task_type = args.task_type
                step_force = True
            elif not schedule_pairs:
                time.sleep(max(1.0, args.interval))
                continue
            else:
                step_url, step_region = schedule_pairs[pair_idx % len(schedule_pairs)]
                pair_idx += 1
                step_task_type = args.task_type
                if args.force:
                    step_force = True
                elif len(regions) > 1:
                    now_ts = time.time()
                    host_key = (normalize_target_host(step_url), step_region)
                    prev_ts = last_pair_probed.get(host_key)
                    if prev_ts is None or (now_ts - prev_ts) >= args.cooldown:
                        last_pair_probed[host_key] = now_ts
                        step_force = True
                    else:
                        step_force = False
                else:
                    step_force = False

        try:
            responses, weights = run_validator_step(
                validator=validator,
                target_url=step_url,
                target_region=step_region,
                probe_tier=args.probe_tier,
                endpoints=endpoints,
                mode=args.mode,
                wallet=wallet,
                subtensor=subtensor,
                netuid=args.netuid,
                network=args.network,
                force_probe=step_force,
                task_type=step_task_type,
                canary_beacon_secret=canary_beacon_secret,
                canary_registry=canary_registry if step_task_type == "canary" else None,
                canary_kit=step_kit,
                known_truth=step_truth,
                cohort_uids=cohort_uids,
                exclude_uids=_parse_cohort_uids(args.exclude_uids),
                relay_url=args.relay_url,
                relay_hmac_secret=args.relay_hmac_secret,
                relay_uids=relay_uids,
                egress_witness_url=args.egress_witness_url,
            )
        except Exception as exc:
            if args.once:
                raise
            print(
                json.dumps(
                    {
                        "target_url": step_url,
                        "target_region": step_region,
                        "task_type": step_task_type,
                        "error": type(exc).__name__,
                        "detail": str(exc)[:300],
                    }
                ),
                flush=True,
            )
            time.sleep(max(1.0, args.interval))
            continue
        print(
            json.dumps(
                {
                    "target_url": step_url,
                    "target_region": step_region,
                    "task_type": step_task_type,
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


def miner_check_main(argv: Optional[List[str]] = None) -> int:
    """Entrypoint for ``vantage-miner-check`` / ``python -m subnet.cli miner-check``."""
    import httpx
    from subnet.asn_verifier import classify_miner_asn_tier
    from subnet.canary import ALLOWED_REGIONS
    from subnet.join import (
        DEFAULT_RELAY_URL,
        REGION_BY_COUNTRY,
        SetupError,
        _has_chromium,
        find_uid,
        load_hotkey,
        lookup_network,
    )

    parser = argparse.ArgumentParser(
        prog="vantage-miner-check",
        description="Verify hotkey registration, IP/ASN tier, CGNAT relay reachability, and Chromium readiness.",
    )
    parser.add_argument("--wallet-name", default="vantage-miner")
    parser.add_argument("--wallet-hotkey", default="default")
    parser.add_argument("--wallet-path", default=None)
    parser.add_argument("--network", default="test")
    parser.add_argument("--netuid", type=int, default=_default_netuid())
    parser.add_argument("--relay-url", default=DEFAULT_RELAY_URL)
    parser.add_argument("--region", choices=sorted(ALLOWED_REGIONS), default=None)
    parser.add_argument("--asn", default=None)
    parser.add_argument("--mobile", action="store_true")
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)

    checks: Dict[str, Any] = {
        "netuid": args.netuid,
        "network": args.network,
        "relay_url": args.relay_url,
        "hotkey": None,
        "uid": None,
        "region": args.region,
        "asn": args.asn,
        "asn_tier": None,
        "relay_healthy": False,
        "chromium_ready": False,
        "ready": False,
        "errors": [],
    }

    def emit(msg: str) -> None:
        if not args.as_json:
            print(msg, flush=True)

    try:
        hotkey = load_hotkey(args)
        ss58 = str(hotkey.ss58_address)
        checks["hotkey"] = ss58
        emit(f"ok    hotkey {ss58}")
        uid = find_uid(ss58, netuid=args.netuid, network=args.network)
        if uid is None:
            raise SetupError(
                f"hotkey {ss58} is not registered on netuid {args.netuid}. "
                f"Run: btcli subnets register --netuid {args.netuid} -n {args.network} "
                f"-w {args.wallet_name} -H {args.wallet_hotkey}"
            )
        checks["uid"] = uid
        emit(f"ok    registered as UID {uid}")
    except SetupError as exc:
        checks["errors"].append(str(exc))
        emit(f"fail  {exc}")
    except Exception as exc:
        msg = f"chain check failed ({type(exc).__name__}: {exc})"
        checks["errors"].append(msg)
        emit(f"fail  {msg}")

    try:
        seen = {"ip": "", "country": "", "asn": ""} if args.region and args.asn else lookup_network()
        region = args.region or REGION_BY_COUNTRY.get(seen["country"])
        asn = args.asn or seen["asn"]
        if not region:
            raise SetupError(
                f"no Vantage region covers {seen['country'] or 'your country'} yet; pass --region"
            )
        if not asn:
            raise SetupError("could not detect ASN; pass --asn AS<number>")
        tier, _ = classify_miner_asn_tier(seen["ip"] or None, asn, "mobile" if args.mobile else "residential")
        checks["region"] = region
        checks["asn"] = asn
        checks["asn_tier"] = tier
        emit(f"ok    region {region}, network {asn}, {tier}")
    except SetupError as exc:
        checks["errors"].append(str(exc))
        emit(f"fail  {exc}")

    try:
        resp = httpx.get(f"{args.relay_url.rstrip('/')}/health", timeout=10.0)
        resp.raise_for_status()
        checks["relay_healthy"] = True
        emit(f"ok    relay {args.relay_url}")
    except httpx.HTTPError as exc:
        msg = f"relay unreachable at {args.relay_url} ({type(exc).__name__})"
        checks["errors"].append(msg)
        emit(f"fail  {msg}")

    checks["chromium_ready"] = _has_chromium()
    if checks["chromium_ready"]:
        emit("ok    chromium ready")
    else:
        emit("warn  chromium missing (run: playwright install chromium)")

    checks["ready"] = (
        bool(checks["hotkey"])
        and checks["uid"] is not None
        and bool(checks["region"])
        and bool(checks["asn"])
        and bool(checks["relay_healthy"])
        and not checks["errors"]
    )
    if args.as_json:
        print(json.dumps(checks, indent=2), flush=True)
    elif checks["ready"]:
        print(
            f"Ready. Start mining with: vantage-join --wallet-name {args.wallet_name} "
            f"--wallet-hotkey {args.wallet_hotkey} --network {args.network} --netuid {args.netuid} "
            f"--relay-url {args.relay_url}",
            flush=True,
        )
    return 0 if checks["ready"] else 1


def main(argv: Optional[List[str]] = None) -> int:
    """``python -m subnet.cli {miner|validator|miner-check} [options]`` (used by the Makefile targets)."""
    import sys

    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] not in ("miner", "validator", "miner-check"):
        print("usage: python -m subnet.cli {miner|validator} [options] (or miner-check)", flush=True)
        return 2
    role, rest = args[0], args[1:]
    if role == "miner":
        return miner_main(rest)
    if role == "miner-check":
        return miner_check_main(rest)
    return validator_main(rest)


if __name__ == "__main__":
    raise SystemExit(main())
