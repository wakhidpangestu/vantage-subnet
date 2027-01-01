"""FastAPI Threat & Telemetry Gateway for Vantage Subnet (SQLite WAL)."""

from __future__ import annotations

from collections import OrderedDict, deque
import asyncio
import copy
import hashlib
import hmac
import importlib
import ipaddress
import json
import logging
import math
import os
import re
import secrets
import sqlite3
import stat as stat_mod
import threading
import time
from contextlib import contextmanager
from dataclasses import replace as dc_replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, Iterator, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from fastapi import Body, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from starlette.concurrency import run_in_threadpool

from api.mcp_server import MAX_MCP_BODY_BYTES, handle_mcp_request
from api.pricing import get_pricing_telemetry
from api.registry_bridge import build_registry_commitment, compute_domain_hash, keccak256_hex
from api.threat_merkle import (
    VERDICT_BENIGN,
    VERDICT_MALICIOUS,
    VERDICT_SUSPICIOUS,
    build_epoch_batch,
    compute_threat_leaf,
    encode_verify_threat_call,
    verify_threat_proof,
)
from api.tier0_guard import simulate_tier0_local
from subnet.asn_verifier import is_globally_routable_ip
from subnet.detector.drainer_parser import (
    VERIFIED_DEFI_ORIGINS,
    analyze_html,
    analyze_script_js,
    compute_cloaking_delta,
    inspect_router_marketplace_calldata,
    is_symmetric_static_web3_surface,
    is_verified_defi_origin,
)
from subnet.ed25519_pure import Ed25519Keypair
from subnet.miner import EVIDENCE_HTML_MAX_CHARS
from subnet.registry_client import query_is_domain_flagged_safe_async
from subnet.reward import (
    VANTAGE_TIER_MULTIPLIERS,
    MinerObservation,
    compute_consensus_scores,
    compute_epoch_weights,
    compute_sybil_factors,
    passes_hard_gate,
    score_response,
)
from subnet.validator import (
    BaseValidator,
    MinerEndpointBinding,
    _external_script_evidence_within_bounds,
    _external_script_urls_match,
    _normalise_weight_vector,
    compute_ip_prefix_hash,
    query_http_miners,
    verify_runtime_witness,
)

SENSITIVE_QUERY_PARAMS = frozenset(
    {
        "token",
        "auth",
        "session",
        "email",
        "wallet",
        "access_token",
        "auth_token",
        "session_id",
        "api_key",
        "apikey",
        "code",
        "id_token",
        "refresh_token",
        "secret",
        "jwt",
        "signature",
    }
)
_logger = logging.getLogger("vantage.api")
CLOAKING_KEYWORDS = (
    "airdrop",
    "claim",
    "drainer",
    "permit",
    "phish",
    "evil",
    "cloak",
    "wallet-verify",
    "bonus",
    "canary-cloak",
)
BLOCKED_HOSTS = frozenset({"169.254.169.254", "metadata.google.internal"})
REGION_RE = re.compile(r"^[A-Z0-9-]{2,24}$")
DEFAULT_API_CREDITS = 1000
MAX_RATE_BUCKETS = 4096
LIVE_SCAN_CACHE_TTL_S = 600
CLEAN_SCAN_CACHE_TTL_S = 60
REGION_ACCEPT_LANGUAGE: Dict[str, str] = {
    "APAC-ID": "id-ID,id;q=0.9",
    "APAC-SG": "en-SG,en;q=0.9",
    "LATAM-BR": "pt-BR,pt;q=0.9",
    "EU-DE": "de-DE,de;q=0.9",
}
DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "vantage.db"
DEFAULT_READ_RATE_LIMIT_PER_MIN = 180
WAF_STATUS_CODES = frozenset({403, 429, 503})
CLOAKING_DELTA_THRESHOLD = 0.45
# A recently written state file is never served from cache: coarse filesystem timestamps could
# otherwise hide two writes that land inside one clock tick.
STATE_CACHE_MIN_AGE_NS = 2_000_000_000
MAX_SIMULATE_MINERS = 64
UINT256_MAX_HEX = "f" * 64
UINT160_MAX_HEX = "f" * 40
UINT256_MAX_DEC = str(2**256 - 1)
UINT255_MIN_INT = 1 << 255
UINT159_MIN_INT = 1 << 159
PERMIT2_ADDRESS = "0x000000000022d473030f116ddee9f6b43ac78ba3"
VERIFIED_HIJACK_MSG = (
    "Suspicious non-canonical unlimited spender on verified origin (possible frontend hijack)"
)
VERIFIED_MULTICALL_HIJACK_MSG = (
    "Non-canonical multicall target on verified origin (possible frontend hijack)"
)
VERIFIED_ROUTER_HIJACK_MSG = (
    "Non-canonical router/marketplace target on verified origin (possible frontend hijack)"
)
VERIFIED_ERC20_TRANSFER_MSG = (
    "Unexpected ERC20 transfer to non-canonical address (possible drain)"
)
VERIFIED_SWEEP_MSG = "Unexpected asset transfer / sweep on DeFi origin"
SEAPORT_1_5_ADDRESS = "0x00000000000000adc04c56bf30ac9d3c0aaf14dc"
SEAPORT_1_6_ADDRESS = "0x0000000000000068f116a894984e2db1123eb395"
ZERO_EVM_ADDRESS = "0x0000000000000000000000000000000000000000"
SEAPORT_TYPED_DATA_MSG = "Seaport typed-data order signature detected"
SEAPORT_ZERO_CONSIDERATION_MSG = (
    "Seaport zero-consideration / stolen-proceeds typed-data order (possible NFT drain)"
)
SIMULATION_REVERT_MSG = "Upstream eth_call simulation reverted (possible trap or hijack)"
SIMULATION_RPC_TIMEOUT_S = 2.0
SIMULATION_RPC_MAX_BYTES = 64 * 1024
CANONICAL_NATIVE_ETH_TARGETS = frozenset(
    {
        "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2",  # WETH9
        "0xae7ab96520de3a18e5e111b5eaab095312d7fe84",  # Lido stETH
    }
)
CANONICAL_PROTOCOL_SPENDERS = frozenset(
    {
        "0x000000000022d473030f116ddee9f6b43ac78ba3",  # Permit2
        "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad",  # Uniswap UniversalRouter
        "0x6ff5693b99212da76ad316178a184ab56d299b43",  # Uniswap UniversalRouter v2 / Base
        "0xef1c6e67703c7bd7107eed8303fbe6ec2554bf6b",  # Uniswap UniversalRouter v1
        "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45",  # Uniswap V3 Router
        "0x2626664c2603336e57b271c5c0b26f421741e481",  # Uniswap SwapRouter02 Base
        "0x00000000000001ad428e4906ae43d8f9852d0dd6",  # Seaport 1.4
        "0x00000000000000adc04c56bf30ac9d3c0aaf14dc",  # Seaport 1.5
        "0x0000000000000068f116a894984e2db1123eb395",  # Seaport 1.6
        "0x1111111254eeb25477b68fb85ed929f73a960582",  # 1inch Router v5
        "0x111111125421ca6dc452d289314280a0f8842a65",  # 1inch Router v6
        "0xc92e8bdf79f0507f65a392b0ab4667716bfe0110",  # CoW VaultRelayer
        "0x9008d19f58aabd9ed0d60971565aa8510560ab41",  # CoW GPv2Settlement
        "0x87870bca3f3fd6335c3f4ce8392d69350b4fa4e2",  # Aave v3 Pool
        "0x888888888889758f76e7103c6cbf23abbf58f946",  # Pendle Router
        "0xcf77a3ba9a5ca399b7c97c74d54e5b1beb874e43",  # Aerodrome Router
        "0xbbbbbbbbbb9cc5e90e3b3af64bdaf62c37eeffcb",  # Morpho Blue
        "0x13f4ea83d0bd40e75c8222255bc855a974568dd4",  # PancakeSwap SmartRouter
        "0x1b81d678ffb9c0263b24a97847620c99d213eb14",  # PancakeSwap V3 SmartRouter
        "0xba12222222228d8ba445958a75a0704d566bf2c8",  # Balancer Vault
    }
)
DANGEROUS_SELECTORS: Dict[str, str] = {
    "0x095ea7b3": "ERC20 approve",
    "0x39509351": "ERC20 increaseAllowance",
    "0xa22cb465": "setApprovalForAll",
    "0xd505accf": "ERC20 permit",
    "0x2b67b570": "Permit2 permit",
    "0x30f28b7a": "Permit2 permitTransferFrom",
    "0xac9650d8": "multicall",
    "0x5ae401dc": "multicall",
    "0xfb0f3ee1": "Seaport fulfillBasicOrder",
    "0xb3a34c4c": "Seaport fulfillOrder",
    "0x3593564c": "UniversalRouter execute",
    "0xa9059cbb": "ERC20 transfer",
    "0x23b872dd": "ERC20 transferFrom",
    "0x42842e0e": "ERC721 safeTransferFrom",
    "0xb88d4fde": "ERC721 safeTransferFrom(data)",
}
RPC_CALLDATA_METHODS = frozenset({"eth_sendtransaction", "eth_signtransaction"})
RPC_TYPED_DATA_METHODS = frozenset(
    {"eth_signtypeddata", "eth_signtypeddata_v1", "eth_signtypeddata_v3", "eth_signtypeddata_v4"}
)
PERMIT_PRIMARY_TYPES = frozenset(
    {
        "permit",
        "permitsingle",
        "permitbatch",
        "permittransferfrom",
        "permitbatchtransferfrom",
        "permitwitnesstransferfrom",
    }
)
SOLANA_METHOD_ALIASES: Dict[str, str] = {
    "solana_signalltransactions": "solana_signAllTransactions",
    "solana:signalltransactions": "solana_signAllTransactions",
    "solana_signandsendtransaction": "solana_signAndSendTransaction",
    "solana:signandsendtransaction": "solana_signAndSendTransaction",
    "solana_signtransaction": "solana_signTransaction",
    "solana:signtransaction": "solana_signTransaction",
    "solana_signmessage": "solana_signMessage",
    "solana:signmessage": "solana_signMessage",
}
_SOLANA_VERIFIED_DRAIN_MARKERS: Tuple[Tuple[str, bool], ...] = (
    ("setauthority", False),
    ("set_authority", False),
    ("closeaccount", False),
    ("close_account", False),
    ("assign", True),
    ("drain", False),
)
_SOLANA_TX_UNVERIFIED_CUES: Tuple[Tuple[str, bool], ...] = (
    ("setauthority", False),
    ("set_authority", False),
    ("closeaccount", False),
    ("close_account", False),
    ("assign", True),
    ("approve", True),
    ("approvechecked", False),
    ("transferchecked", False),
    ("transfer_checked", False),
    ("batch", True),
    ("drain", False),
    ("sweep", True),
)
_SOLANA_MSG_VERIFIED_PHISHING_CUES: Tuple[Tuple[str, bool], ...] = (
    ("seed phrase", False),
    ("recovery phrase", False),
    ("private key", False),
    ("setauthority", False),
    ("set_authority", False),
    ("drain", False),
)
_SOLANA_MSG_UNVERIFIED_CUES: Tuple[Tuple[str, bool], ...] = (
    ("seed phrase", False),
    ("recovery phrase", False),
    ("private key", False),
    ("claim airdrop", False),
    ("verify wallet", False),
    ("setauthority", False),
    ("set_authority", False),
    ("drain", False),
)

_TELEMETRY_COHORT: List[Tuple[str, MinerObservation]] = [
    (
        "APAC-ID",
        MinerObservation(
            uid=1,
            correctness=0.96,
            geo_score=0.95,
            consensus_score=1.0,
            discovery_novelty=0.85,
            latency_ms=1350.0,
            asn_tier="residential",
            ip_prefix_hash="pref_id_1",
            dom_hash="dom_ref",
        ),
    ),
    (
        "APAC-SG",
        MinerObservation(
            uid=2,
            correctness=0.94,
            geo_score=0.92,
            consensus_score=1.0,
            discovery_novelty=0.70,
            latency_ms=1600.0,
            asn_tier="residential",
            ip_prefix_hash="pref_sg_2",
            dom_hash="dom_ref",
        ),
    ),
    (
        "LATAM-BR",
        MinerObservation(
            uid=3,
            correctness=0.95,
            geo_score=0.90,
            consensus_score=1.0,
            discovery_novelty=0.60,
            latency_ms=1450.0,
            asn_tier="mobile",
            ip_prefix_hash="pref_br_3",
            dom_hash="dom_ref",
        ),
    ),
    (
        "US-DC",
        MinerObservation(
            uid=4,
            correctness=0.95,
            geo_score=0.85,
            consensus_score=1.0,
            discovery_novelty=0.50,
            latency_ms=320.0,
            asn_tier="datacenter",
            ip_prefix_hash="pref_us_4",
            dom_hash="dom_ref",
        ),
    ),
]


def _env_truthy(name: str) -> bool:
    """Parse boolean environment flags consistently across all gateway endpoints."""
    return os.getenv(name, "").strip().lower() in {"1", "true", "yes"}


def _allowed_loopback_ports() -> Tuple[int, ...]:
    """Return explicitly enabled local canary loopback ports."""
    ports: List[int] = []
    if _env_truthy("VANTAGE_ALLOW_LOCAL_CANARY"):
        ports.append(8090)
    raw_extra = os.getenv("VANTAGE_ALLOW_LOOPBACK_PORTS", "").strip()
    if raw_extra:
        for part in raw_extra.split(","):
            part = part.strip()
            if not part:
                continue
            try:
                port_num = int(part)
                if 1 <= port_num <= 65535 and port_num not in ports:
                    ports.append(port_num)
            except ValueError:
                pass
    return tuple(ports)


def _extract_nonneg_int(mapping: Optional[Dict[str, Any]], key: str) -> Optional[int]:
    if not isinstance(mapping, dict):
        return None
    val = mapping.get(key)
    if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
        return val
    return None


def _parse_env_nonneg_int(name: str) -> Optional[int]:
    raw = os.getenv(name, "").strip()
    if not raw:
        return None
    try:
        parsed = int(raw)
    except ValueError:
        return None
    return parsed if parsed >= 0 else None


def _get_cors_origins() -> List[str]:
    raw = os.getenv("VANTAGE_CORS_ORIGINS", "").strip()
    if _env_truthy("VANTAGE_PRODUCTION_MODE"):
        if not raw:
            return []
        return [item.strip() for item in raw.split(",") if item.strip() and item.strip() != "*"]
    if not raw:
        return ["*"]
    origins = [item.strip() for item in raw.split(",") if item.strip()]
    return origins or ["*"]


def get_health_status(netuid: Optional[int] = 682, mode: str = "vantage") -> Dict[str, object]:
    """Return current subnet gateway health payload."""
    return {
        "status": "ok",
        "netuid": netuid,
        "mode": mode,
    }


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _normalize_miners_snapshot(raw: Any) -> Dict[str, Dict[str, Any]]:
    """Normalize persisted miners_snapshot (dict or list) into a UID-keyed mapping."""
    out: Dict[str, Dict[str, Any]] = {}
    if isinstance(raw, dict):
        for k, v in raw.items():
            if isinstance(v, dict):
                out[str(k)] = v
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict) and item.get("uid") is not None:
                out[str(item["uid"])] = item
    return out


def _is_onchain_verified(runtime_metadata: Dict[str, Any]) -> bool:
    """Return True only when the weight transaction is genuinely on chain.

    The old check looked for the string prefix ``submitted:`` and treated it as on-chain proof.
    That overstates reality twice: the shape changed to a structured record, and "submitted" is
    not "included" or "finalized". Telemetry must not call a transaction verified until the chain
    has at least included it.
    """
    if not isinstance(runtime_metadata, dict):
        return False
    network = runtime_metadata.get("network")
    netuid = runtime_metadata.get("netuid")
    block_number = runtime_metadata.get("block_number")
    if not isinstance(network, str) or not network.strip():
        return False
    if not isinstance(netuid, int) or isinstance(netuid, bool) or netuid < 0:
        return False
    if not isinstance(block_number, int) or isinstance(block_number, bool) or block_number < 0:
        return False

    inclusion = runtime_metadata.get("last_weight_inclusion")
    if isinstance(inclusion, dict):
        # Structured form: require inclusion, not mere submission.
        return bool(inclusion.get("included")) or bool(inclusion.get("finalized"))

    # Backwards compatibility for older persisted state. Accept the plain status values that
    # genuinely mean included/finalized, and the legacy "submitted:<hash>" string only when a
    # block hash was also recorded (which is the only thing that evidences inclusion).
    status = runtime_metadata.get("last_weight_tx_status")
    if not isinstance(status, str):
        return False
    if status in ("included", "finalized"):
        return True
    if status.startswith("submitted:"):
        return bool(runtime_metadata.get("last_weight_block_hash"))
    return False


def _has_local_weight_tx_metadata(runtime_metadata: Dict[str, Any]) -> bool:
    """Return True when state records a submitted weight tx not yet included/finalized on chain."""
    if not isinstance(runtime_metadata, dict):
        return False
    inclusion = runtime_metadata.get("last_weight_inclusion")
    if isinstance(inclusion, dict) and inclusion.get("submitted") and not (
        inclusion.get("included") or inclusion.get("finalized")
    ):
        return True
    status = runtime_metadata.get("last_weight_tx_status")
    if isinstance(status, str):
        if status == "submitted" or status.startswith("submitted:"):
            return True
    return False


_STATE_CACHE_LOCK = threading.Lock()
_STATE_CACHE: "OrderedDict[Tuple[str, int, int], Optional[Dict[str, Any]]]" = OrderedDict()
_STATE_CACHE_MAX_ENTRIES = 8
_VALIDATOR_STATE_LOCK = threading.Lock()


def _invalidate_validator_state_cache() -> None:
    with _STATE_CACHE_LOCK:
        _STATE_CACHE.clear()


def _load_validator_state() -> Optional[Dict[str, Any]]:
    """Load persisted validator state from VANTAGE_VALIDATOR_STATE_PATH if valid.

    The parsed result is cached in memory keyed by ``(path, st_mtime_ns, st_size)`` so that
    ``/v1/telemetry`` and ``/health`` do not re-parse the JSON on every request unless the file
    changed. Files modified within the last two seconds are always re-read.
    """
    raw_path = os.getenv("VANTAGE_VALIDATOR_STATE_PATH", "").strip()
    if not raw_path:
        return None
    state_path = Path(raw_path)
    try:
        st = state_path.stat()
    except OSError:
        return None
    if not stat_mod.S_ISREG(st.st_mode):
        return None

    key = (str(state_path), int(st.st_mtime_ns), int(st.st_size))
    cacheable = (time.time_ns() - int(st.st_mtime_ns)) > STATE_CACHE_MIN_AGE_NS
    if cacheable:
        with _STATE_CACHE_LOCK:
            if key in _STATE_CACHE:
                _STATE_CACHE.move_to_end(key)
                return _STATE_CACHE[key]

    parsed = _parse_validator_state(state_path)
    if cacheable:
        with _STATE_CACHE_LOCK:
            _STATE_CACHE[key] = parsed
            _STATE_CACHE.move_to_end(key)
            while len(_STATE_CACHE) > _STATE_CACHE_MAX_ENTRIES:
                _STATE_CACHE.popitem(last=False)
    return parsed


def _parse_validator_state(state_path: Path) -> Optional[Dict[str, Any]]:
    """Parse and validate one persisted validator state file (uncached)."""
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return None
    if not isinstance(state, dict):
        return None

    raw_weights = state.get("weights")
    raw_ema = state.get("ema_scores")
    if not isinstance(raw_weights, dict) or not raw_weights:
        return None
    if not isinstance(raw_ema, dict) or not raw_ema:
        return None

    try:
        weights: Dict[str, float] = {}
        for k, v in raw_weights.items():
            if isinstance(v, bool):
                return None
            num = float(v)
            if not math.isfinite(num):
                return None
            weights[str(k)] = num

        ema_scores: Dict[str, float] = {}
        for k, v in raw_ema.items():
            if isinstance(v, bool):
                return None
            num = float(v)
            if not math.isfinite(num):
                return None
            ema_scores[str(k)] = num
    except (ValueError, TypeError):
        return None

    raw_runtime = state.get("runtime_metadata", {})
    runtime_metadata = raw_runtime if isinstance(raw_runtime, dict) else {}
    raw_regions = state.get("verified_regions", {})
    verified_regions = (
        {str(k): str(v) for k, v in raw_regions.items() if v is not None}
        if isinstance(raw_regions, dict)
        else {}
    )
    raw_tiers = state.get("asn_tiers") or runtime_metadata.get("asn_tiers") or {}
    asn_tiers = (
        {str(k): str(v) for k, v in raw_tiers.items() if v is not None}
        if isinstance(raw_tiers, dict)
        else {}
    )
    raw_claim_status = state.get("region_claim_status", {})
    region_claim_status = (
        {str(k): str(v) for k, v in raw_claim_status.items() if v is not None}
        if isinstance(raw_claim_status, dict)
        else {}
    )
    raw_prefixes = state.get("observed_prefixes", {})
    observed_prefixes = (
        {str(k): str(v) for k, v in raw_prefixes.items() if v is not None}
        if isinstance(raw_prefixes, dict)
        else {}
    )
    miners_snapshot = _normalize_miners_snapshot(state.get("miners_snapshot"))
    if not miners_snapshot:
        miners_snapshot = _normalize_miners_snapshot(state.get("miners"))
    return {
        "weights": weights,
        "ema_scores": ema_scores,
        "runtime_metadata": runtime_metadata,
        "verified_regions": verified_regions,
        "asn_tiers": asn_tiers,
        "region_claim_status": region_claim_status,
        "observed_prefixes": observed_prefixes,
        "miners_snapshot": miners_snapshot,
    }


MECHANISM_TELEMETRY_KEYS = (
    "reserve_burn_uid",
    "reserve_burn_share",
    "miner_emission_share",
    "top_miner_score",
    "quality_emission_target",
    "reserve_burn_triggered",
    "collusion_clusters_last_step",
    "collusion_clusters_total",
    "false_positive_total",
    "false_positive_uids_last_step",
    "canary_challenges_total",
    "total_challenges_total",
    "canary_ratio_pct",
)


def mechanism_telemetry(runtime_metadata: Any) -> Dict[str, Any]:
    """Mechanism v2 economics (reserve burn, collusion, false positives, canaries) for judges."""
    runtime = runtime_metadata if isinstance(runtime_metadata, dict) else {}
    return {key: runtime.get(key) for key in MECHANISM_TELEMETRY_KEYS}


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sanitize_target_url(raw_url: str) -> Tuple[str, str, List[str]]:
    """Validate http/https URL and strip sensitive query parameters."""
    cleaned = raw_url.strip()
    if not cleaned or len(cleaned) > 2048:
        raise ValueError("URL must be between 1 and 2048 characters")

    parts = urlsplit(cleaned)
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError("Only http and https URLs are allowed")
    if parts.username or parts.password:
        raise ValueError("Embedded URL credentials are not allowed")

    host = (parts.hostname or "").lower()
    if not host:
        raise ValueError("Invalid or blocked target host")
    # Normalise Unicode hostnames to ASCII punycode so homograph lookalikes cannot dodge cache
    # lookups and so the stored domain is always the on-the-wire form.
    try:
        host = host.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Invalid internationalized hostname") from exc
    if not host or host in BLOCKED_HOSTS:
        raise ValueError("Invalid or blocked target host")

    formatted_host = f"[{host}]" if ":" in host else host
    port = parts.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    port_suffix = f":{port}" if port else ""
    netloc = f"{formatted_host}{port_suffix}"
    path = parts.path or "/"

    kept_params: List[Tuple[str, str]] = []
    stripped_params: List[str] = []
    for key, val in parse_qsl(parts.query, keep_blank_values=True):
        if key.lower() in SENSITIVE_QUERY_PARAMS:
            if key not in stripped_params:
                stripped_params.append(key)
        else:
            kept_params.append((key, val))

    query = urlencode(kept_params, doseq=True)
    sanitized = urlunsplit((scheme, netloc, path, query, ""))
    return sanitized, host, stripped_params


def _has_punycode_label(host: str) -> bool:
    """True when any DNS label is punycode (``xn--``), the signature of an IDN lookalike."""
    return any(label.startswith("xn--") for label in host.split("."))


def _normalize_region(region: str) -> str:
    value = region.strip().upper()
    if not REGION_RE.match(value):
        raise ValueError("Invalid target_region format")
    return value


def _sanitize_key_label(raw: Optional[str]) -> str:
    if raw is None:
        return "demo-app"
    cleaned = "".join(
        " " if ch in ("\r", "\n", "\t") else ch
        for ch in str(raw)
        if ch in ("\r", "\n", "\t") or (ord(ch) >= 32 and ord(ch) != 127)
    )
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if not cleaned:
        return "demo-app"
    return cleaned[:48]


def _validate_api_key(
    x_api_key: Optional[str],
    conn: Optional[sqlite3.Connection] = None,
) -> Tuple[str, str, str]:
    """Return (api_key_hash, masked_label, auth_mode) from X-API-Key header."""
    require_key = _env_truthy("VANTAGE_REQUIRE_API_KEY")
    raw_allowlist = os.getenv("VANTAGE_API_KEYS", "").strip()
    allowed_keys = [k.strip() for k in raw_allowlist.split(",") if k.strip()] if raw_allowlist else []

    if x_api_key is not None:
        key = x_api_key.strip()
        if not key or len(key) > 128 or any(ord(ch) < 32 for ch in key):
            raise HTTPException(status_code=400, detail="Invalid X-API-Key header")

        if allowed_keys and any(hmac.compare_digest(key, candidate) for candidate in allowed_keys):
            label = f"{key[:4]}...{key[-4:]}" if len(key) > 8 else "key_***"
            return _sha256_hex(key), label, "allowlist_api_key"

        if conn is not None:
            key_hash = _sha256_hex(key)
            issued_row = conn.execute(
                "SELECT key_label FROM api_metering WHERE api_key_hash = ? AND is_issued = 1",
                (key_hash,),
            ).fetchone()
            if issued_row is not None:
                return key_hash, str(issued_row["key_label"]), "issued_demo_key"

        if require_key and not allowed_keys:
            has_issued = (
                conn is not None
                and conn.execute(
                    "SELECT 1 FROM api_metering WHERE is_issued = 1 LIMIT 1"
                ).fetchone()
                is not None
            )
            if not has_issued:
                raise HTTPException(
                    status_code=503,
                    detail="API key authentication required but VANTAGE_API_KEYS is not configured",
                )
            raise HTTPException(status_code=401, detail="Invalid API key")

        if require_key or allowed_keys:
            raise HTTPException(status_code=401, detail="Invalid API key")

        label = f"{key[:4]}...{key[-4:]}" if len(key) > 8 else "key_***"
        return _sha256_hex(key), label, "open_demo_metering"

    if require_key and not allowed_keys:
        has_issued = (
            conn is not None
            and conn.execute(
                "SELECT 1 FROM api_metering WHERE is_issued = 1 LIMIT 1"
            ).fetchone()
            is not None
        )
        if not has_issued:
            raise HTTPException(
                status_code=503,
                detail="API key authentication required but VANTAGE_API_KEYS is not configured",
            )
        raise HTTPException(status_code=401, detail="X-API-Key header required")

    if allowed_keys:
        raise HTTPException(status_code=401, detail="X-API-Key header required")

    return _sha256_hex("public-demo"), "public-demo", "open_demo_metering"


def _require_key_issuance_auth(
    x_api_key: Optional[str],
    x_admin_api_key: Optional[str] = None,
) -> None:
    """Enforce admin/operator auth on POST /v1/keys when auth or production mode is active."""
    prod_mode = _env_truthy("VANTAGE_PRODUCTION_MODE")
    require_key = _env_truthy("VANTAGE_REQUIRE_API_KEY")
    admin_key = os.getenv("VANTAGE_ADMIN_API_KEY", "").strip()
    raw_allowlist = os.getenv("VANTAGE_API_KEYS", "").strip()
    allowed_keys = [k.strip() for k in raw_allowlist.split(",") if k.strip()] if raw_allowlist else []

    if not (prod_mode or require_key or admin_key or allowed_keys):
        return

    operator_keys = [admin_key] if admin_key else allowed_keys
    if not operator_keys:
        raise HTTPException(
            status_code=403,
            detail="Self-service POST /v1/keys is disabled when API key auth is required and no admin/operator key is configured",
        )

    supplied = x_admin_api_key if x_admin_api_key is not None else x_api_key
    if supplied is None:
        raise HTTPException(
            status_code=401,
            detail="Admin or operator API key required for POST /v1/keys",
        )
    key = supplied.strip()
    if not key or len(key) > 128 or any(ord(ch) < 32 for ch in key):
        raise HTTPException(status_code=400, detail="Invalid X-API-Key header")

    if not any(hmac.compare_digest(key, candidate) for candidate in operator_keys):
        raise HTTPException(status_code=401, detail="Invalid admin or operator API key")


class DemoKeyRequest(BaseModel):
    """Input payload for POST /v1/keys self-service demo key issuance."""

    label: Optional[str] = Field(default=None, max_length=64)


class ScanRequest(BaseModel):
    """Input payload for POST /v1/scan (accepts url or target_url)."""

    url: str = Field(..., min_length=1, max_length=2048)
    target_region: str = Field(default="APAC-ID", min_length=2, max_length=24)
    force_refresh: bool = False
    live_probe: bool = False
    residential_relay: bool = False

    @model_validator(mode="before")
    @classmethod
    def _alias_target_url(cls, data: Any) -> Any:
        if isinstance(data, dict):
            updated = dict(data)
            if "url" not in updated and "target_url" in updated:
                updated["url"] = updated["target_url"]
            if "residential_relay" not in updated and "compare_residential" in updated:
                updated["residential_relay"] = updated["compare_residential"]
            return updated
        return data

    @field_validator("url")
    @classmethod
    def _check_url(cls, v: str) -> str:
        sanitize_target_url(v)
        return v.strip()

    @field_validator("target_region")
    @classmethod
    def _check_region(cls, v: str) -> str:
        return _normalize_region(v)


class SandboxRequest(BaseModel):
    """Input payload for POST /v1/sandbox (custom JS + EVM/Solana calldata simulation)."""

    url: str = Field(default="https://sandbox-payload.example/", max_length=2048)
    target_region: str = Field(default="APAC-ID", min_length=2, max_length=24)
    html_or_js: str = Field(default="", max_length=65536)
    method: Optional[str] = Field(default=None, max_length=128)
    params: Any = Field(default_factory=list)
    claimed_intent: Optional[str] = Field(default=None, max_length=256)

    @field_validator("target_region")
    @classmethod
    def _check_region(cls, v: str) -> str:
        return _normalize_region(v)


class RpcGuardRequest(BaseModel):
    """Input payload for POST /v1/rpc and POST /v1/guard (EIP-1193 + Solana Pre-Sign Guard)."""

    model_config = ConfigDict(extra="allow")

    id: Any = 1
    method: str = Field(..., min_length=1, max_length=128)
    params: Any = Field(default_factory=list)
    origin: Optional[str] = Field(default=None, max_length=2048)
    region: Optional[str] = Field(default=None, min_length=2, max_length=24)
    target_region: Optional[str] = Field(default=None, min_length=2, max_length=24)
    claimed_intent: Optional[str] = Field(default=None, max_length=256)
    known_counterparties: List[str] = Field(default_factory=list)

    @field_validator("region", "target_region")
    @classmethod
    def _check_region(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        return _normalize_region(v)


class MerkleProofRequest(BaseModel):
    """Read-only Merkle inclusion proof request for POST /v1/merkle/proof."""

    epoch: int = Field(default=1, ge=1)
    domain: Optional[str] = Field(default=None, max_length=255)
    domain_hash: Optional[str] = Field(default=None, max_length=66)
    presentation_commitment: Optional[str] = Field(default=None, max_length=66)
    region: Optional[str] = Field(default=None, min_length=2, max_length=24)
    verdict: Optional[int] = Field(default=None, ge=1, le=3)
    root: Optional[str] = Field(default=None, max_length=66)
    proof: Optional[List[str]] = Field(default=None)
    records: Optional[List[Dict[str, Any]]] = Field(default=None)


class SimulateMinerInput(BaseModel):
    """Single miner scenario row for POST /v1/simulate."""

    uid: int
    correctness: float = Field(default=0.95, ge=0.0, le=1.0)
    geo_score: float = Field(default=1.0, ge=0.0, le=1.0)
    consensus_score: float = Field(default=1.0, ge=0.0, le=1.0)
    discovery_novelty: float = Field(default=0.5, ge=0.0, le=1.0)
    evidence_quality: float = Field(default=1.0, ge=0.0, le=1.0)
    latency_ms: float = Field(default=1200.0, ge=0.0)
    evidence_valid: bool = True
    canary_passed: bool = True
    asn_tier: str = "residential"
    ip_prefix_hash: Optional[str] = None
    dom_hash: Optional[str] = "dom_ref"
    status_class: str = "ok"
    max_latency_ms: float = Field(default=12000.0, gt=0.0)
    region: Optional[str] = "APAC-ID"


class SimulateRequest(BaseModel):
    """Cohort simulation payload for POST /v1/simulate."""

    miners: List[SimulateMinerInput] = Field(..., min_length=1, max_length=MAX_SIMULATE_MINERS)
    previous_ema: Optional[Dict[str, float]] = None
    alpha: float = Field(default=0.20, ge=0.0, le=1.0)


def _connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=5.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


_SCANS_V2_DDL = """
    CREATE TABLE scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        domain TEXT NOT NULL,
        sanitized_url TEXT NOT NULL,
        target_region TEXT NOT NULL,
        is_cloaked INTEGER NOT NULL,
        status_class TEXT NOT NULL,
        cloaking_delta REAL NOT NULL,
        risk_score REAL NOT NULL,
        drainer_signals TEXT NOT NULL,
        us_dc_json TEXT NOT NULL,
        regional_json TEXT NOT NULL,
        evidence_hash TEXT NOT NULL,
        probe_source TEXT NOT NULL,
        is_simulated INTEGER NOT NULL DEFAULT 1,
        execution_mode TEXT NOT NULL DEFAULT 'synthetic_simulation',
        scan_count INTEGER NOT NULL DEFAULT 1,
        first_seen_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        UNIQUE(sanitized_url, target_region, execution_mode)
    )
"""


def _migrate_scans_table(conn: sqlite3.Connection) -> None:
    """Rebuild `scans` to add is_simulated/execution_mode, atomically.

    The old implementation ran RENAME / CREATE / INSERT / DROP as four separate statements with
    no enclosing transaction. If the process died between them the database was left with either a
    half-populated table or no `scans` table at all, and there was no backup to recover from.

    This version:
      1. takes an exclusive write lock so no other writer interleaves,
      2. copies the legacy table to a timestamped backup first,
      3. performs the whole rebuild inside one transaction,
      4. is idempotent, so a partial previous attempt is completed rather than compounded.
    """
    cols = {row["name"] for row in conn.execute("PRAGMA table_info(scans)").fetchall()}
    if "is_simulated" in cols and "execution_mode" in cols:
        return

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_name = f"scans_backup_{stamp}"

    # WAL allows one writer; BEGIN IMMEDIATE takes that lock up front so the rename/copy/drop
    # sequence cannot be split by another connection.
    if conn.in_transaction:
        conn.commit()
    conn.execute("BEGIN IMMEDIATE")
    try:
        # Re-check schema after acquiring write lock in case another connection migrated first.
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(scans)").fetchall()}
        if "is_simulated" in cols and "execution_mode" in cols:
            conn.execute("COMMIT")
            return

        # 1. Keep a recoverable copy. This is the safety net the old code never had.
        conn.execute(f"CREATE TABLE {backup_name} AS SELECT * FROM scans")

        # 2. Rebuild under the same transaction.
        conn.execute("DROP TABLE IF EXISTS scans_legacy")
        conn.execute("ALTER TABLE scans RENAME TO scans_legacy")
        conn.execute(_SCANS_V2_DDL)
        conn.execute(
            """
            INSERT INTO scans (
                id, domain, sanitized_url, target_region, is_cloaked, status_class,
                cloaking_delta, risk_score, drainer_signals, us_dc_json, regional_json,
                evidence_hash, probe_source, is_simulated, execution_mode,
                scan_count, first_seen_at, last_seen_at
            )
            SELECT
                id, domain, sanitized_url, target_region, is_cloaked, status_class,
                cloaking_delta, risk_score, drainer_signals, us_dc_json, regional_json,
                evidence_hash, probe_source,
                CASE WHEN probe_source LIKE 'http_prober%' THEN 0 ELSE 1 END,
                CASE WHEN probe_source LIKE 'http_prober%'
                     THEN 'single_host_canary' ELSE 'synthetic_simulation' END,
                scan_count, first_seen_at, last_seen_at
            FROM scans_legacy
            """
        )
        conn.execute("DROP TABLE scans_legacy")

        # 3. Sanity check before committing: the row counts must match.
        legacy_rows = conn.execute(f"SELECT COUNT(*) FROM {backup_name}").fetchone()[0]
        new_rows = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        if int(legacy_rows) != int(new_rows):
            raise RuntimeError(
                f"scan migration row-count mismatch: legacy={legacy_rows} new={new_rows}")
        conn.execute("COMMIT")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def _init_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = _connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                sanitized_url TEXT NOT NULL,
                target_region TEXT NOT NULL,
                is_cloaked INTEGER NOT NULL,
                status_class TEXT NOT NULL,
                cloaking_delta REAL NOT NULL,
                risk_score REAL NOT NULL,
                drainer_signals TEXT NOT NULL,
                us_dc_json TEXT NOT NULL,
                regional_json TEXT NOT NULL,
                evidence_hash TEXT NOT NULL,
                probe_source TEXT NOT NULL,
                is_simulated INTEGER NOT NULL DEFAULT 1,
                execution_mode TEXT NOT NULL DEFAULT 'synthetic_simulation',
                scan_count INTEGER NOT NULL DEFAULT 1,
                first_seen_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                UNIQUE(sanitized_url, target_region, execution_mode)
            )
            """
        )
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(scans)").fetchall()}
        if "is_simulated" not in cols or "execution_mode" not in cols:
            _migrate_scans_table(conn)
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scans_feed "
            "ON scans(is_simulated, is_cloaked, last_seen_at DESC, id DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scans_lookup "
            "ON scans(sanitized_url, target_region, is_simulated, last_seen_at DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scans_domain "
            "ON scans(domain, is_simulated, is_cloaked, last_seen_at DESC)"
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS api_metering (
                api_key_hash TEXT PRIMARY KEY,
                key_label TEXT NOT NULL,
                credits_limit INTEGER NOT NULL,
                credits_used INTEGER NOT NULL DEFAULT 0,
                last_used_at TEXT NOT NULL,
                is_issued INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        cols = {r[1] for r in conn.execute("PRAGMA table_info(api_metering)").fetchall()}
        if "is_issued" not in cols:
            conn.execute(
                "ALTER TABLE api_metering ADD COLUMN is_issued INTEGER NOT NULL DEFAULT 0"
            )
        conn.commit()
    finally:
        conn.close()


def _import_optional(candidates: Tuple[str, ...]) -> Optional[Any]:
    for name in candidates:
        try:
            return importlib.import_module(name)
        except ImportError:
            continue
    return None


def _synthetic_html_pair(sanitized_url: str, domain: str, target_region: str) -> Tuple[str, str]:
    lowered = sanitized_url.lower()
    is_cloaked = any(kw in lowered for kw in CLOAKING_KEYWORDS)
    base_html = (
        f"<html><head><title>{domain} - Overview</title></head>"
        f"<body><h1>Project Overview</h1><p>Official technical documentation for {domain}.</p></body></html>"
    )
    if not is_cloaked:
        return base_html, base_html

    extra = " setApprovalForAll();" if any(w in lowered for w in ("approval", "nft", "mint")) else ""
    reg_html = (
        f"<html><head><title>Urgent Token Airdrop - Connect Wallet ({target_region})</title></head>"
        f"<body><h1>Claim Your Airdrop Now</h1><p>Verify wallet eligibility immediately.</p>"
        f"<script>const p = 'Permit2'; window.ethereum.request({{method: 'eth_sendTransaction'}});{extra}</script>"
        f"</body></html>"
    )
    return base_html, reg_html


def _evidence_hash(
    sanitized_url: str,
    target_region: str,
    us_dom_hash: str,
    reg_dom_hash: str,
    signals: List[str],
) -> str:
    payload = json.dumps(
        {
            "sanitized_url": sanitized_url,
            "target_region": target_region,
            "us_dom_hash": us_dom_hash,
            "regional_dom_hash": reg_dom_hash,
            "signals": signals,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return _sha256_hex(payload)


def _deterministic_probe(sanitized_url: str, domain: str, target_region: str) -> Dict[str, Any]:
    """Deterministic US-DC vs regional vantage diff fallback."""
    lowered = sanitized_url.lower()
    is_cloaked = any(kw in lowered for kw in CLOAKING_KEYWORDS)
    us_dom_hash = _sha256_hex(f"US-DC:{domain}")
    baseline_us_dc = {
        "region": "US-DC",
        "asn_tier": "datacenter",
        "status_code": 200,
        "status_class": "clean",
        "title": f"{domain} - Overview",
        "dom_hash": us_dom_hash,
        "drainer_signals": [],
    }
    if is_cloaked:
        signals = ["Permit2", "eth_sendTransaction"]
        if any(w in lowered for w in ("approval", "nft", "mint")):
            signals.append("setApprovalForAll(0xa22cb465)")
        reg_dom_hash = _sha256_hex(f"{target_region}:{sanitized_url}:cloaked")
        cloaking_delta = 0.85
        risk_score = 0.89
        status_class = "cloaked_malicious"
        reg_title = f"Urgent Token Airdrop - Connect Wallet ({target_region})"
    else:
        signals = []
        reg_dom_hash = us_dom_hash
        cloaking_delta = 0.0
        risk_score = 0.0
        status_class = "clean"
        reg_title = baseline_us_dc["title"]

    regional_vantage = {
        "region": target_region,
        "asn_tier": "residential",
        "status_code": 200,
        "status_class": status_class,
        "title": reg_title,
        "dom_hash": reg_dom_hash,
        "drainer_signals": signals,
    }
    return {
        "is_cloaked": is_cloaked,
        "status_class": status_class,
        "cloaking_delta": cloaking_delta,
        "risk_score": risk_score,
        "drainer_signals": signals,
        "baseline_us_dc": baseline_us_dc,
        "regional_vantage": regional_vantage,
        "evidence_hash": _evidence_hash(
            sanitized_url, target_region, us_dom_hash, reg_dom_hash, signals
        ),
        "probe_source": "deterministic_fallback",
    }


def _extract_witness_fields(fetch_res: Any) -> Dict[str, Any]:
    """Extract optional network witness provenance from a safe_fetch result."""
    if fetch_res is None:
        return {}
    fields: Dict[str, Any] = {}
    ts = getattr(fetch_res, "probe_timestamp_utc", None)
    if isinstance(ts, str) and ts.strip():
        fields["probe_timestamp_utc"] = ts.strip()
    ip_val = getattr(fetch_res, "resolved_target_ip", None)
    if isinstance(ip_val, str) and ip_val.strip():
        fields["resolved_target_ip"] = ip_val.strip()
    dns_val = getattr(fetch_res, "dns_answers", None)
    if isinstance(dns_val, (list, tuple)) and dns_val:
        cleaned_dns = [str(item).strip() for item in dns_val if str(item).strip()]
        if cleaned_dns:
            fields["dns_answers"] = cleaned_dns
    tls_val = getattr(fetch_res, "tls_cert_sha256", None)
    if isinstance(tls_val, str) and tls_val.strip():
        fields["tls_cert_sha256"] = tls_val.strip()
    latency_val = getattr(fetch_res, "latency_ms", None)
    if (
        isinstance(latency_val, (int, float))
        and not isinstance(latency_val, bool)
        and math.isfinite(float(latency_val))
    ):
        fields["latency_ms"] = round(float(latency_val), 2)
    return fields


def _synthetic_disabled() -> bool:
    return _env_truthy("VANTAGE_DISABLE_SYNTHETIC_FALLBACK")


def _parse_clamped_ttl(name: str, default: int, min_s: int, max_s: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError:
        return default
    return max(min_s, min(max_s, val))


def _scan_cache_ttls() -> Tuple[int, int]:
    live_ttl_s = _parse_clamped_ttl("VANTAGE_SCAN_CACHE_TTL_S", LIVE_SCAN_CACHE_TTL_S, 1, 86400)
    clean_ttl_s = _parse_clamped_ttl("VANTAGE_CLEAN_SCAN_CACHE_TTL_S", CLEAN_SCAN_CACHE_TTL_S, 1, 3600)
    return live_ttl_s, clean_ttl_s


def _cache_age_seconds(last_seen_at: Any) -> Optional[float]:
    if not isinstance(last_seen_at, str) or not last_seen_at.strip():
        return None
    raw = last_seen_at.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - parsed).total_seconds()


def _is_cache_fresh(last_seen_at: Any, ttl_s: float = LIVE_SCAN_CACHE_TTL_S) -> bool:
    age_s = _cache_age_seconds(last_seen_at)
    return age_s is not None and age_s <= ttl_s


def _normalize_network_witness(raw: Any) -> Optional[Dict[str, Any]]:
    """Witness fields for the public telemetry route.

    The address a miner browses from is left out: it can be somebody's home. The axon address stays,
    because the miner publishes it on chain itself.
    """
    if not isinstance(raw, dict):
        return None

    def _opt_str(key: str) -> Optional[str]:
        val = raw.get(key)
        return val.strip() if isinstance(val, str) and val.strip() else None

    raw_dns = raw.get("dns_answers")
    dns_answers = (
        [str(item).strip() for item in raw_dns if str(item).strip()]
        if isinstance(raw_dns, (list, tuple))
        else []
    )
    raw_matches = raw.get("axon_matches_egress")
    axon_matches = raw_matches if isinstance(raw_matches, bool) else None
    raw_signed = raw.get("egress_verified_signed")
    egress_signed = raw_signed if isinstance(raw_signed, bool) else False
    return {
        "egress_verified_signed": egress_signed,
        "egress_binding_basis": _opt_str("egress_binding_basis"),
        "axon_matches_egress": axon_matches,
        "axon_observed_ip": _opt_str("axon_observed_ip"),
        "probe_timestamp_utc": _opt_str("probe_timestamp_utc"),
        "resolved_target_ip": _opt_str("resolved_target_ip"),
        "dns_answers": dns_answers,
        "tls_cert_sha256": _opt_str("tls_cert_sha256"),
        "sandbox_mode": _opt_str("sandbox_mode"),
    }


def _row_feed_provenance(is_simulated: bool, execution_mode: str) -> str:
    if is_simulated or execution_mode == "synthetic_simulation":
        return "synthetic_simulation"
    if execution_mode == "validator_consensus":
        return "validator_consensus"
    return "single_host_canary"


def _normalize_endpoint_url(raw: str) -> str:
    clean = raw.strip().rstrip("/")
    parsed = urlsplit(clean)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"invalid miner endpoint URL: {raw!r}")
    return clean


def _parse_miner_endpoint_binding(raw: str) -> MinerEndpointBinding:
    trimmed = raw.strip()
    if not trimmed:
        raise ValueError("empty miner endpoint entry")
    scheme_pos = trimmed.find("://")
    if scheme_pos < 0:
        raise ValueError(f"missing URL scheme in miner endpoint: {trimmed!r}")
    prefix = trimmed[:scheme_pos]
    at_pos = prefix.rfind("@")
    if at_pos < 0:
        raise ValueError(f"unbound miner endpoint {trimmed!r} (expected uid@url or uid|hotkey@url)")
    identity_part = trimmed[:at_pos].strip()
    url_part = trimmed[at_pos + 1 :]
    endpoint = _normalize_endpoint_url(url_part)
    if "|" in identity_part:
        uid_raw, hk_raw = identity_part.split("|", 1)
        hk_clean = hk_raw.strip()
        if not hk_clean:
            raise ValueError(f"empty hotkey in miner binding: {trimmed!r}")
        expected_hotkey: Optional[str] = hk_clean
    else:
        uid_raw = identity_part
        expected_hotkey = None
    try:
        uid = int(uid_raw.strip())
    except ValueError as exc:
        raise ValueError(f"invalid miner uid {uid_raw!r} in {trimmed!r}") from exc
    if uid < 0:
        raise ValueError(f"miner uid must be non-negative in {trimmed!r}")
    return MinerEndpointBinding(uid=uid, endpoint=endpoint, expected_hotkey=expected_hotkey)


def _parse_miner_bindings(
    validator: Optional[BaseValidator] = None,
) -> Tuple[List[MinerEndpointBinding], List[str]]:
    errors: List[str] = []
    json_bindings: List[MinerEndpointBinding] = []
    json_uids: set[int] = set()
    json_eps: set[str] = set()

    raw_json = os.getenv("VANTAGE_MINER_BINDINGS", "").strip()
    if raw_json:
        try:
            loaded = json.loads(raw_json)
            if not isinstance(loaded, list):
                raise ValueError("VANTAGE_MINER_BINDINGS must be a JSON array")
            for item in loaded:
                if not isinstance(item, dict):
                    errors.append("VANTAGE_MINER_BINDINGS entry must be an object")
                    continue
                raw_uid = item.get("uid")
                if isinstance(raw_uid, bool) or raw_uid is None:
                    errors.append("VANTAGE_MINER_BINDINGS entry missing integer uid")
                    continue
                try:
                    uid = int(raw_uid)
                except (TypeError, ValueError):
                    errors.append(f"invalid uid in VANTAGE_MINER_BINDINGS: {raw_uid!r}")
                    continue
                if uid < 0:
                    errors.append(f"negative uid in VANTAGE_MINER_BINDINGS: {uid}")
                    continue
                try:
                    endpoint = _normalize_endpoint_url(str(item.get("endpoint") or ""))
                except ValueError as exc:
                    errors.append(str(exc))
                    continue
                if uid in json_uids:
                    errors.append(f"duplicate uid {uid} in VANTAGE_MINER_BINDINGS")
                    continue
                if endpoint in json_eps:
                    errors.append(f"duplicate endpoint {endpoint} in VANTAGE_MINER_BINDINGS")
                    continue
                raw_hk = item.get("hotkey") or item.get("expected_hotkey")
                hk = str(raw_hk).strip() if isinstance(raw_hk, str) and raw_hk.strip() else None
                json_uids.add(uid)
                json_eps.add(endpoint)
                json_bindings.append(MinerEndpointBinding(uid=uid, endpoint=endpoint, expected_hotkey=hk))
        except (ValueError, TypeError) as exc:
            errors.append(f"invalid VANTAGE_MINER_BINDINGS JSON: {exc}")

    snapshot_by_ep: Dict[str, MinerEndpointBinding] = {}
    if validator is not None and isinstance(validator._miner_telemetry, dict):
        for uid_key, entry in validator._miner_telemetry.items():
            if not isinstance(entry, dict):
                continue
            raw_ep = entry.get("axon_endpoint")
            raw_hk = entry.get("hotkey")
            if isinstance(raw_ep, str) and raw_ep.strip() and isinstance(raw_hk, str) and raw_hk.strip():
                try:
                    ep_norm = _normalize_endpoint_url(raw_ep)
                    snapshot_by_ep[ep_norm] = MinerEndpointBinding(
                        uid=int(uid_key),
                        endpoint=ep_norm,
                        expected_hotkey=raw_hk.strip(),
                    )
                except (ValueError, TypeError):
                    continue

    out: List[MinerEndpointBinding] = []
    seen_uids: set[int] = set()
    seen_eps: set[str] = set()
    raw_eps = os.getenv("VANTAGE_MINER_ENDPOINTS", "").strip()
    items = [item.strip() for item in raw_eps.split(",") if item.strip()] if raw_eps else []
    for item in items:
        binding: Optional[MinerEndpointBinding] = None
        try:
            binding = _parse_miner_endpoint_binding(item)
        except ValueError as exc:
            try:
                norm_ep = _normalize_endpoint_url(item)
            except ValueError:
                _logger.warning("Rejecting invalid miner endpoint %s: %s", item, exc)
                errors.append(str(exc))
                continue
            matched_jb = next((j for j in json_bindings if j.endpoint == norm_ep), None)
            if matched_jb is not None:
                binding = matched_jb
            elif norm_ep in snapshot_by_ep:
                binding = snapshot_by_ep[norm_ep]
            else:
                _logger.warning("Rejecting unbound miner endpoint %s: %s", item, exc)
                errors.append(str(exc))
                continue

        matched_jb = next(
            (j for j in json_bindings if j.uid == binding.uid or j.endpoint == binding.endpoint),
            None,
        )
        if matched_jb is not None:
            if matched_jb.uid != binding.uid or matched_jb.endpoint != binding.endpoint:
                errors.append(
                    f"conflicting VANTAGE_MINER_BINDINGS entry for uid={binding.uid} endpoint={binding.endpoint}"
                )
                continue
            if matched_jb.expected_hotkey is not None:
                binding = MinerEndpointBinding(
                    uid=binding.uid,
                    endpoint=binding.endpoint,
                    expected_hotkey=matched_jb.expected_hotkey,
                )

        if binding.uid in seen_uids:
            errors.append(f"duplicate miner uid {binding.uid} in endpoints")
            continue
        if binding.endpoint in seen_eps:
            errors.append(f"duplicate miner endpoint {binding.endpoint}")
            continue
        seen_uids.add(binding.uid)
        seen_eps.add(binding.endpoint)
        out.append(binding)

    for jb in json_bindings:
        if jb.uid in seen_uids or jb.endpoint in seen_eps:
            continue
        seen_uids.add(jb.uid)
        seen_eps.add(jb.endpoint)
        out.append(jb)

    return out, errors


def _parse_miner_endpoints() -> List[str]:
    bindings, _ = _parse_miner_bindings(None)
    return [b.endpoint for b in bindings]


def validate_production_config() -> None:
    """Fail closed at startup when VANTAGE_PRODUCTION_MODE=1 and any security invariant is violated."""
    if not _env_truthy("VANTAGE_PRODUCTION_MODE"):
        return

    raw_keys = os.getenv("VANTAGE_API_KEYS", "").strip()
    api_keys = [k.strip() for k in raw_keys.split(",") if k.strip()] if raw_keys else []
    if not _env_truthy("VANTAGE_REQUIRE_API_KEY") or not api_keys:
        raise RuntimeError(
            "VANTAGE_PRODUCTION_MODE=1 requires VANTAGE_REQUIRE_API_KEY=1 and non-empty VANTAGE_API_KEYS"
        )

    raw_cors = os.getenv("VANTAGE_CORS_ORIGINS", "").strip()
    cors_origins = [item.strip() for item in raw_cors.split(",") if item.strip()] if raw_cors else []
    if not cors_origins or any(o == "*" for o in cors_origins):
        raise RuntimeError(
            "VANTAGE_PRODUCTION_MODE=1 requires explicit non-wildcard VANTAGE_CORS_ORIGINS"
        )

    if not _synthetic_disabled():
        raise RuntimeError(
            "VANTAGE_PRODUCTION_MODE=1 requires VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1"
        )

    if _env_truthy("VANTAGE_ALLOW_LOCAL_CANARY"):
        raise RuntimeError("VANTAGE_PRODUCTION_MODE=1 forbids VANTAGE_ALLOW_LOCAL_CANARY=1")

    bindings, ep_errors = _parse_miner_bindings(None)
    if ep_errors:
        raise RuntimeError(f"VANTAGE_PRODUCTION_MODE=1 invalid miner endpoint config: {'; '.join(ep_errors)}")
    raw_eps_set = bool(os.getenv("VANTAGE_MINER_ENDPOINTS", "").strip() or os.getenv("VANTAGE_MINER_BINDINGS", "").strip())
    if raw_eps_set and not bindings:
        raise RuntimeError(
            "VANTAGE_PRODUCTION_MODE=1 configured miner endpoints yielded zero valid bindings"
        )
    for b in bindings:
        if b.uid < 0 or not (b.expected_hotkey and b.expected_hotkey.strip()):
            raise RuntimeError(
                f"VANTAGE_PRODUCTION_MODE=1 requires explicit uid and asymmetric expected_hotkey for {b.endpoint}"
            )


def _is_loopback_host(host: str) -> bool:
    norm = host.strip().lower().strip("[]")
    if not norm or norm == "localhost":
        return True
    try:
        return ipaddress.ip_address(norm).is_loopback
    except ValueError:
        return False


def _is_loopback_endpoint(endpoint: str) -> bool:
    host = (urlsplit(endpoint.strip()).hostname or "").strip().lower()
    return _is_loopback_host(host)


def resolve_verified_miner_prefix(
    validator: BaseValidator,
    uid: int,
) -> Optional[str]:
    """Resolve a validator-verified public /24 (or /64) prefix hash for an authenticated miner UID.

    Never falls back to miner self-claimed ip_prefix_hash or URL/hostname hashes.
    """
    status = validator.region_claim_status.get(int(uid))
    if status not in ("egress_verified", "canary_beacon_passed"):
        return None
    nw = validator._network_witnesses.get(int(uid))
    if not isinstance(nw, dict):
        nw = validator._miner_telemetry.get(int(uid), {}).get("network_witness")
    ext_ip = (
        str(nw.get("external_witness_egress_ip") or "").strip()
        if isinstance(nw, dict)
        else ""
    )
    axon_ip = (
        str(nw.get("axon_observed_ip") or "").strip()
        if isinstance(nw, dict) and nw.get("axon_observed_ip")
        else str(validator._axon_observed_ips.get(int(uid)) or "").strip()
    )
    candidate_ip = (ext_ip or axon_ip) if status == "egress_verified" else (axon_ip or ext_ip)
    if not candidate_ip or not is_globally_routable_ip(candidate_ip):
        return None
    try:
        expected_prefix = compute_ip_prefix_hash(candidate_ip)
    except ValueError:
        return None
    obs_prefix = validator._observed_prefixes.get(int(uid))
    if obs_prefix is not None:
        return obs_prefix if obs_prefix == expected_prefix else None
    return expected_prefix


def _parse_runtime_witness_pubkeys(raw: str) -> Dict[str, str]:
    cleaned = (raw or "").strip()
    if not cleaned:
        return {}
    try:
        parsed = json.loads(cleaned)
    except ValueError:
        return {}
    if not isinstance(parsed, dict):
        return {}
    out: Dict[str, str] = {}
    for k, v in parsed.items():
        key = str(k).strip()
        if not key:
            continue
        if isinstance(v, str) and v.strip():
            out[key] = v.strip()
        elif isinstance(v, dict):
            ed_hex = v.get("ed25519_pk_hex")
            if isinstance(ed_hex, str) and ed_hex.strip():
                out[key] = ed_hex.strip()
    return out


def _load_validator_for_consensus(hmac_secret: Optional[str]) -> Tuple[BaseValidator, Optional[Path]]:
    """Build a BaseValidator seeded from VANTAGE_VALIDATOR_STATE_PATH if present and valid."""
    raw_path = os.getenv("VANTAGE_VALIDATOR_STATE_PATH", "").strip()
    state_path = Path(raw_path) if raw_path else None
    allow_hmac_cfg = bool(hmac_secret) and not _env_truthy("VANTAGE_PRODUCTION_MODE")
    raw_rw_only = os.getenv("VANTAGE_RUNTIME_WITNESS_SECRET", "").strip()
    raw_w_only = os.getenv("VANTAGE_WITNESS_SECRET", "").strip()
    raw_rw_secret = raw_rw_only or raw_w_only
    rw_secret: Optional[str] = raw_rw_secret if raw_rw_secret else None
    runtime_only_secret: Optional[str] = raw_rw_only if raw_rw_only else None
    rw_pubkeys = _parse_runtime_witness_pubkeys(os.getenv("VANTAGE_RUNTIME_WITNESS_PUBKEYS", ""))
    val = BaseValidator(
        task_type="live_probe",
        state_path=None,
        hmac_secret=hmac_secret,
        require_signature=True,
        allow_hmac=allow_hmac_cfg,
        allow_unverified_geo=True,
        witness_secret=rw_secret,
        witness_pubkeys=rw_pubkeys,
        runtime_witness_secret=runtime_only_secret,
    )
    if state_path is not None and state_path.is_file():
        try:
            state_val = BaseValidator(
                task_type="live_probe",
                state_path=state_path,
                hmac_secret=hmac_secret,
                require_signature=True,
                allow_hmac=allow_hmac_cfg,
                allow_unverified_geo=True,
            )
            val._verified_regions = dict(state_val._verified_regions)
            val.region_claim_status = dict(state_val.region_claim_status)
            val._observed_prefixes = dict(state_val._observed_prefixes)
            val._axon_observed_ips = dict(state_val._axon_observed_ips)
            val._network_witnesses = dict(state_val._network_witnesses)
            val._miner_telemetry = dict(state_val._miner_telemetry)
            val.ema_scores = dict(state_val.ema_scores)
            val.weights = dict(state_val.weights)
            val.runtime_metadata = dict(state_val.runtime_metadata)
        except (OSError, ValueError, TypeError):
            pass
    return val, state_path


def _persist_validator_consensus_state(
    state_path: Path,
    challenge_records: Dict[str, Dict[str, Any]],
    responses: List[Any],
    obs_latencies: List[Optional[float]],
    hmac_secret: Optional[str],
    expected_bindings: Optional[List[Tuple[int, Optional[str]]]] = None,
    allow_hmac: Optional[bool] = None,
) -> None:
    """Atomically evaluate and save validator consensus state under a lock.

    Never overwrites an existing validator state file that already carries authoritative
    validator state (active_uids, canary_failures, weights, or ema_scores); scan consensus
    results remain persisted in SQLite just like the native Rust gateway.
    """
    with _VALIDATOR_STATE_LOCK:
        try:
            if state_path.exists():
                try:
                    existing = json.loads(state_path.read_text(encoding="utf-8"))
                except (OSError, ValueError, TypeError):
                    existing = None
                existing_rt = existing.get("runtime_metadata") if isinstance(existing, dict) else None
                has_authoritative_validator_state = isinstance(existing, dict) and (
                    "active_uids" in existing
                    or "canary_failures" in existing
                    or (
                        isinstance(existing_rt, dict)
                        and (
                            int(existing_rt.get("canary_challenges_total") or 0) > 0
                            or existing_rt.get("last_weight_inclusion") is not None
                            or existing_rt.get("last_weight_tx_status") is not None
                        )
                    )
                )
                if has_authoritative_validator_state:
                    return
            eff_allow_hmac = (
                (bool(hmac_secret) and not _env_truthy("VANTAGE_PRODUCTION_MODE"))
                if allow_hmac is None
                else allow_hmac
            )
            val = BaseValidator(
                task_type="live_probe",
                state_path=state_path,
                hmac_secret=hmac_secret,
                require_signature=True,
                allow_hmac=eff_allow_hmac,
                allow_unverified_geo=True,
            )
            for task_id, record in challenge_records.items():
                val._issued_challenges[task_id] = dict(record)
            val.evaluate_step(
                responses,
                expected_bindings=expected_bindings,
                observed_latencies_ms=obs_latencies,
                allow_hmac=eff_allow_hmac,
                sync_sqlite=False,
            )
            _invalidate_validator_state_cache()
        except (OSError, ValueError, TypeError):
            return


def _is_canary_target(url: str, allow_ports: Tuple[int, ...]) -> bool:
    try:
        parsed = urlsplit((url or "").strip())
    except ValueError:
        return False
    host = (parsed.hostname or "").rstrip(".").lower()
    if not host:
        return False
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        port = 0
    if allow_ports and host in ("127.0.0.1", "localhost") and port in allow_ports:
        return True
    canary_hosts = {
        h.strip().rstrip(".").lower()
        for h in os.getenv("VANTAGE_CANARY_HOSTS", "").split(",")
        if h.strip()
    }
    return host in canary_hosts


def _normalize_verified_origin_host(raw: str) -> str:
    cleaned = raw.strip().lower()
    if not cleaned:
        return ""
    if "://" in cleaned:
        try:
            return (urlsplit(cleaned).hostname or "").rstrip(".").lower()
        except ValueError:
            return ""
    return cleaned.rstrip("/").rstrip(".")


def _is_verified_defi_origin(domain: str) -> bool:
    return is_verified_defi_origin(domain)


def _load_validator_caller_keypair() -> Optional[Ed25519Keypair]:
    """Load optional Ed25519 caller keypair from VANTAGE_VALIDATOR_CALLER_SEED_HEX."""
    raw = os.getenv("VANTAGE_VALIDATOR_CALLER_SEED_HEX", "").strip()
    if not raw:
        return None
    hex_str = raw[2:] if raw.lower().startswith("0x") else raw
    try:
        seed_bytes = bytes.fromhex(hex_str)
        if len(seed_bytes) != 32:
            raise ValueError("seed must be 32 bytes")
        return Ed25519Keypair.from_seed(seed_bytes)
    except ValueError as exc:
        _logger.warning("Ignoring invalid VANTAGE_VALIDATOR_CALLER_SEED_HEX: %s", exc)
        return None


async def _run_consensus_probe(
    sanitized_url: str,
    domain: str,
    target_region: str,
    miner_bindings: List[MinerEndpointBinding],
    *,
    safe_fetch: Any,
    ssrf_err: Any,
    redirect_err: Any,
    allow_ports: Tuple[int, ...],
    strict_no_synthetic: bool,
    validator: BaseValidator,
    state_path: Optional[Path],
    hmac_secret: Optional[str],
) -> Tuple[Optional[Dict[str, Any]], Any]:
    """Dispatch a signed VantageProbeSynapse across bound miners and aggregate consensus.

    Returns ``(verdict_or_none, us_res)``. If zero verified miners pass validator checks,
    returns ``(None, us_res)`` so the caller can fall back cleanly to single_host_canary.
    """
    try:
        us_headers: Dict[str, str] = {
            "Accept-Language": "en-US,en;q=0.9",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        }
        if _is_canary_target(sanitized_url, allow_ports):
            us_headers["X-Vantage-Region"] = "US-DC"
        us_res = await safe_fetch(
            sanitized_url,
            headers=us_headers,
            allow_loopback_ports=allow_ports,
        )
    except (ssrf_err, redirect_err) as exc:
        _logger.warning("Consensus baseline probe blocked by SSRF/redirect policy: %s", exc)
        raise HTTPException(status_code=422, detail="Probe blocked by security policy") from exc
    except Exception as exc:
        _logger.warning("Consensus baseline probe failed (%s): %s", type(exc).__name__, exc)
        if strict_no_synthetic:
            raise HTTPException(status_code=503, detail="Live probe failed") from exc
        raise HTTPException(status_code=502, detail="Live probe failed upstream") from exc

    if not miner_bindings:
        return None, us_res

    base_html, base_status = us_res.text, int(us_res.status_code)
    production_mode = _env_truthy("VANTAGE_PRODUCTION_MODE")
    # One challenge per bound miner: own task_id, own 128-bit nonce, bound to its UID and
    # hotkey, so no miner can answer with (or relay) another miner's challenge.
    per_miner_challenges = [
        validator.build_challenge(
            target_url=sanitized_url,
            target_region=target_region,
            probe_tier="tier2_browser",
            task_type="live_probe",
            payload={"baseline_html": base_html, "baseline_status": base_status},
            miner_uid=b.uid,
            receiver_hotkey=b.expected_hotkey,
        )
        for b in miner_bindings
    ]
    challenge_records = {
        c.task_id: dict(validator._issued_challenges[c.task_id]) for c in per_miner_challenges
    }

    bound_endpoints = [b.endpoint for b in miner_bindings]
    bound_uids = [b.uid for b in miner_bindings]
    binding_by_uid: Dict[int, MinerEndpointBinding] = {b.uid: b for b in miner_bindings}

    caller_keypair = _load_validator_caller_keypair()
    responses, obs_latencies = await run_in_threadpool(
        query_http_miners,
        None,
        bound_endpoints,
        endpoint_uids=bound_uids,
        signer_keypair=caller_keypair,
        synapses=per_miner_challenges,
        receiver_hotkeys=[b.expected_hotkey for b in miner_bindings],
    )

    verified_items: List[Dict[str, Any]] = []
    verified_responses: List[Any] = []
    verified_latencies: List[Optional[float]] = []
    verified_bindings: List[Tuple[int, Optional[str]]] = []
    seen_uids: set[int] = set()

    base_analysis = analyze_html(base_html)
    base_prefix = base_html[:EVIDENCE_HTML_MAX_CHARS]
    us_body_sha256 = str(getattr(us_res, "body_sha256", "") or "")
    us_tls_cert = str(getattr(us_res, "tls_cert_sha256", "") or "").strip()
    us_resolved_ip = str(getattr(us_res, "resolved_target_ip", "") or "").strip()
    for resp, obs_lat in zip(responses, obs_latencies):
        if resp.miner_uid is None:
            continue
        resp_uid = int(resp.miner_uid)
        binding = binding_by_uid.get(resp_uid)
        if binding is None or resp_uid in seen_uids:
            continue
        allow_hmac_for_miner = (
            not production_mode
            and bool(hmac_secret)
            and binding.expected_hotkey is None
        )
        if not validator.verify_response(
            resp,
            expected_uid=binding.uid,
            expected_hotkey=binding.expected_hotkey,
            require_signature=True,
            allow_hmac=allow_hmac_for_miner,
        ):
            continue
        obs = validator.default_scorer(
            resp,
            expected_uid=binding.uid,
            expected_hotkey=binding.expected_hotkey,
            observed_latency_ms=obs_lat,
            allow_hmac=allow_hmac_for_miner,
        )
        if not obs.evidence_valid:
            continue
        seen_uids.add(binding.uid)

        result_map = resp.result if isinstance(resp.result, dict) else {}
        reg_html = str(result_map.get("evidence_html") or "")
        raw_status = result_map.get("status_code", 200)
        reg_status = int(raw_status) if not isinstance(raw_status, bool) and raw_status is not None else 200
        reg_analysis = analyze_html(reg_html)
        reg_signals = list(reg_analysis.signals)
        reg_risk = float(reg_analysis.risk_score)
        reg_malicious = bool(reg_analysis.is_malicious)
        if reg_analysis.external_scripts:
            ext_js = result_map.get("external_script_evidence")
            if (
                isinstance(ext_js, str)
                and ext_js.strip()
                and _external_script_evidence_within_bounds(ext_js)
            ):
                claimed_sha = result_map.get("external_script_sha256")
                sha_ok = False
                if isinstance(claimed_sha, str) and claimed_sha.strip():
                    actual_sha = hashlib.sha256(ext_js.encode("utf-8", errors="replace")).hexdigest()
                    sha_ok = hmac.compare_digest(claimed_sha.strip(), actual_sha)
                ext_urls_val = result_map.get("external_script_urls")
                urls_ok = ext_urls_val is not None and _external_script_urls_match(
                    sanitized_url, reg_analysis.external_scripts, ext_urls_val
                )
                if sha_ok and urls_ok:
                    ext_analysis = analyze_script_js(ext_js)
                    for sig in ext_analysis.signals:
                        if sig not in reg_signals:
                            reg_signals.append(sig)
                    reg_risk = max(reg_risk, float(ext_analysis.risk_score))
                    reg_malicious = reg_malicious or bool(ext_analysis.is_malicious)
        result_body_sha256 = str(result_map.get("body_sha256") or "")
        miner_dom_hash = str(resp.dom_hash or "")
        same_full_body = (
            base_status == reg_status
            and bool(us_body_sha256)
            and (result_body_sha256 == us_body_sha256 or miner_dom_hash == us_body_sha256)
        )
        if same_full_body:
            delta = 0.0
        elif reg_html:
            delta = float(compute_cloaking_delta(base_prefix, reg_html, base_status=base_status, reg_status=reg_status))
        else:
            delta = float(resp.cloaking_delta or 0.0)
        raw_web3_surface = result_map.get("detected_web3_surface")
        detected_web3_surface: List[str] = (
            [str(s) for s in raw_web3_surface if isinstance(s, str)]
            if isinstance(raw_web3_surface, list)
            else []
        )
        is_static_web3_surface = is_symmetric_static_web3_surface(
            domain,
            sanitized_url,
            same_full_body=same_full_body,
            delta=delta,
            base_status=base_status,
            reg_status=reg_status,
            base_external_scripts=base_analysis.external_scripts,
            reg_external_scripts=reg_analysis.external_scripts,
            signals=reg_signals,
        )
        if is_static_web3_surface:
            for sig in reg_signals:
                if sig not in detected_web3_surface:
                    detected_web3_surface.append(sig)
            reg_signals = []
            reg_risk = 0.0
            reg_malicious = False
        if reg_status >= 400 and not reg_malicious:
            m_cloaked = False
            m_delta = 0.0
            m_status_class = "waf_blocked" if reg_status in WAF_STATUS_CODES else "clean"
            m_risk = reg_risk
        else:
            has_signals = bool(reg_signals)
            genuine_div = has_signals and delta >= CLOAKING_DELTA_THRESHOLD and reg_status < 400 and base_status < 400
            m_cloaked = bool(reg_malicious or genuine_div)
            m_delta = 0.0 if (not m_cloaked and base_status >= 400) else delta
            m_status_class = "cloaked_malicious" if m_cloaked else "clean"
            m_risk = max(reg_risk, round(m_delta, 4)) if m_cloaked else reg_risk

        item_signals = list(reg_signals)
        for sig in (resp.drainer_signals or []):
            if sig and sig not in item_signals and m_cloaked:
                item_signals.append(sig)

        dom_hash = str(resp.dom_hash or reg_analysis.dom_hash)
        structural_dom_hash = (
            reg_analysis.structural_dom_hash if reg_html.strip() else dom_hash
        )
        prefix = resolve_verified_miner_prefix(validator, binding.uid)
        miner_tls = str(result_map.get("tls_cert_sha256") or "").strip()
        miner_ip = str(result_map.get("resolved_target_ip") or "").strip()
        if us_tls_cert:
            tls_matched_baseline = bool(miner_tls and us_tls_cert == miner_tls)
        else:
            tls_matched_baseline = bool(us_resolved_ip and miner_ip == us_resolved_ip)
        runtime_attested = verify_runtime_witness(
            resp,
            result_map,
            witness_secret=(
                validator.runtime_witness_secret
                if validator.runtime_witness_secret is not None
                else validator.witness_secret
            ),
            witness_keypair=validator.witness_keypair,
            witness_pubkeys=validator.witness_pubkeys,
        )
        verified_responses.append(resp)
        verified_latencies.append(obs_lat)
        verified_bindings.append((binding.uid, binding.expected_hotkey))
        verified_items.append(
            {
                "resp": resp,
                "obs_lat": obs_lat,
                "endpoint": binding.endpoint,
                "prefix": prefix,
                "asn_tier": obs.asn_tier,
                "reg_html": reg_html,
                "reg_status": reg_status,
                "reg_analysis": reg_analysis,
                "dom_hash": dom_hash,
                "structural_dom_hash": structural_dom_hash,
                "is_cloaked": m_cloaked,
                "status_class": m_status_class,
                "delta": m_delta,
                "risk": m_risk,
                "signals": item_signals,
                "detected_web3_surface": detected_web3_surface,
                "result_map": result_map,
                "tls_matched_baseline": tls_matched_baseline,
                "runtime_attested": runtime_attested,
            }
        )

    if not verified_items:
        return None, us_res

    class_groups: Dict[str, Dict[str, Any]] = {}
    for item in verified_items:
        cls_bucket = class_groups.setdefault(item["status_class"], {"items": [], "prefixes": set()})
        cls_bucket["items"].append(item)
        if item["prefix"]:
            cls_bucket["prefixes"].add(item["prefix"])

    winning_status_class, winning_class_bucket = max(
        class_groups.items(),
        key=lambda kv: (
            len(kv[1]["prefixes"]),
            sum(
                1
                for it in kv[1]["items"]
                if it.get("runtime_attested") or it.get("tls_matched_baseline")
            ),
            len(kv[1]["items"]),
            1 if kv[0] == "clean" else 0,
        ),
    )
    winning_items = winning_class_bucket["items"]
    consensus_slash24_count = len(winning_class_bucket["prefixes"])

    dom_groups: Dict[str, Dict[str, Any]] = {}
    for item in winning_items:
        dbucket = dom_groups.setdefault(item["structural_dom_hash"], {"items": [], "prefixes": set()})
        dbucket["items"].append(item)
        if item["prefix"]:
            dbucket["prefixes"].add(item["prefix"])

    target_region_norm = target_region.strip().upper()
    winning_dom_items = max(
        dom_groups.values(),
        key=lambda b: (
            1
            if any(
                str(getattr(it["resp"], "claimed_region", "") or "").strip().upper() == target_region_norm
                for it in b["items"]
            )
            else 0,
            len(b["prefixes"]),
            len(b["items"]),
        ),
    )["items"]
    rep = max(
        winning_dom_items,
        key=lambda it: (
            1 if str(getattr(it["resp"], "claimed_region", "") or "").strip().upper() == target_region_norm else 0,
            1 if it["asn_tier"] in ("residential", "mobile") else 0,
        ),
    )

    checked_endpoints = [
        item["endpoint"] for item in verified_items if item["endpoint"] is not None
    ] or bound_endpoints
    all_loopback_axons = all(_is_loopback_endpoint(ep) for ep in checked_endpoints)
    multi_region_independent = bool(consensus_slash24_count >= 2 and not all_loopback_axons)
    geo_verified = any(
        validator.region_claim_status.get(int(item["resp"].miner_uid)) == "egress_verified"
        for item in verified_items
        if item["resp"].miner_uid is not None
    )

    is_cloaked = winning_status_class == "cloaked_malicious"
    cloaking_delta = round(sum(it["delta"] for it in winning_items) / len(winning_items), 4)
    risk_score = round(min(1.0, max(it["risk"] for it in winning_items)), 4)
    agg_signals: List[str] = []
    agg_web3_surface: List[str] = []
    for it in winning_items:
        for sig in it["signals"]:
            if sig not in agg_signals:
                agg_signals.append(sig)
        for sig in it.get("detected_web3_surface", []):
            if sig not in agg_web3_surface:
                agg_web3_surface.append(sig)

    rep_res = rep["result_map"]
    rep_lat = rep_res.get("latency_ms")
    if rep_lat is None:
        rep_lat = getattr(rep["resp"], "latency_ms", None) or rep["obs_lat"]

    if base_analysis.is_malicious:
        base_status_class = "cloaked_malicious"
    elif base_status in WAF_STATUS_CODES:
        base_status_class = "waf_blocked"
    else:
        base_status_class = "clean"

    base_title = base_analysis.title or f"{domain} - Overview"
    reg_title = rep["reg_analysis"].title or base_title

    baseline_us_dc = {
        "region": "US-DC",
        "asn_tier": "datacenter",
        "status_code": base_status,
        "status_class": base_status_class,
        "title": base_title,
        "dom_hash": base_analysis.dom_hash,
        "dom_snippet": base_html[:220],
        "drainer_signals": list(base_analysis.signals),
        **_extract_witness_fields(us_res),
    }
    regional_vantage: Dict[str, Any] = {
        "region": target_region,
        "asn_tier": str(rep.get("asn_tier") or getattr(rep["resp"], "asn_tier", "residential") or "residential"),
        # Cloud miners share the gateway's blind spot, so only a proven home or mobile network counts.
        "opened_from_home_network": any(
            it["prefix"] and it["asn_tier"] in ("residential", "mobile") for it in winning_items
        ),
        "status_code": rep["reg_status"],
        "status_class": winning_status_class,
        "title": reg_title,
        "dom_hash": rep["dom_hash"],
        "dom_snippet": rep["reg_html"][:220],
        "drainer_signals": agg_signals,
    }
    if agg_web3_surface:
        regional_vantage["detected_web3_surface"] = agg_web3_surface
    for witness_key in ("probe_timestamp_utc", "resolved_target_ip", "dns_answers", "tls_cert_sha256"):
        if witness_key in rep_res and rep_res[witness_key]:
            regional_vantage[witness_key] = rep_res[witness_key]
    if isinstance(rep_lat, (int, float)) and not isinstance(rep_lat, bool) and math.isfinite(float(rep_lat)):
        regional_vantage["latency_ms"] = round(float(rep_lat), 2)

    if state_path is not None:
        any_hmac_allowed = (not production_mode) and bool(hmac_secret) and any(
            hk is None for _, hk in verified_bindings
        )
        _persist_validator_consensus_state(
            state_path,
            challenge_records,
            verified_responses,
            verified_latencies,
            hmac_secret,
            expected_bindings=verified_bindings,
            allow_hmac=any_hmac_allowed,
        )

    return (
        {
            "is_cloaked": is_cloaked,
            "status_class": winning_status_class,
            "cloaking_delta": cloaking_delta,
            "risk_score": risk_score,
            "drainer_signals": agg_signals,
            "baseline_us_dc": baseline_us_dc,
            "regional_vantage": regional_vantage,
            "evidence_hash": _evidence_hash(
                sanitized_url,
                target_region,
                base_analysis.dom_hash,
                rep["dom_hash"],
                agg_signals,
            ),
            "probe_source": "validator_consensus+http_prober",
            "execution_mode": "validator_consensus",
            "challenge_nonce": (
                verified_responses[0].nonce if verified_responses else per_miner_challenges[0].nonce
            ),
            "consensus_slash24_count": consensus_slash24_count,
            "miner_observations_count": len(verified_items),
            "multi_region_independent": multi_region_independent,
            "geo_verified": geo_verified,
        },
        us_res,
    )


async def _run_diff_probe(
    sanitized_url: str,
    domain: str,
    target_region: str,
    live_probe: bool = False,
) -> Dict[str, Any]:
    """Run US-DC vs regional vantage diff using http_prober/drainer_parser or local fallback."""
    prober = _import_optional(("subnet.prober.http_prober", "http_prober"))
    parser = _import_optional(("subnet.detector.drainer_parser", "drainer_parser"))
    strict_no_synthetic = _synthetic_disabled()
    if strict_no_synthetic and not live_probe:
        raise HTTPException(status_code=400, detail="Synthetic simulation disabled; set live_probe=true")

    # A live probe must never be pre-seeded with synthetic HTML: if the upstream fetch fails the
    # request has to fail, not silently turn into a fabricated verdict.
    base_html, reg_html = (
        ("", "")
        if (strict_no_synthetic or live_probe)
        else _synthetic_html_pair(sanitized_url, domain, target_region)
    )
    base_status, reg_status = 200, 200
    probe_source = "deterministic_fallback"
    us_res: Any = None
    reg_res: Any = None

    safe_fetch = getattr(prober, "safe_fetch", None) if prober is not None else None
    ssrf_err = getattr(prober, "SSRFBlockedError", ValueError) if prober is not None else ValueError
    redirect_err = getattr(prober, "TooManyRedirectsError", ValueError) if prober is not None else ValueError
    allow_ports = _allowed_loopback_ports()
    if live_probe and not callable(safe_fetch):
        raise HTTPException(
            status_code=503,
            detail="Live http_prober unavailable; refusing to downgrade live_probe to synthetic simulation",
        )
    pre_fetched_us: Any = None
    has_configured_miners = bool(
        os.getenv("VANTAGE_MINER_ENDPOINTS", "").strip()
        or os.getenv("VANTAGE_MINER_BINDINGS", "").strip()
    )
    if live_probe and callable(safe_fetch) and has_configured_miners:
        hmac_secret = os.getenv("VANTAGE_HMAC_SECRET", "").strip() or None
        consensus_val, state_path = _load_validator_for_consensus(hmac_secret)
        miner_bindings, _ = _parse_miner_bindings(consensus_val)
        consensus_verdict, pre_fetched_us = await _run_consensus_probe(
            sanitized_url,
            domain,
            target_region,
            miner_bindings,
            safe_fetch=safe_fetch,
            ssrf_err=ssrf_err,
            redirect_err=redirect_err,
            allow_ports=allow_ports,
            strict_no_synthetic=strict_no_synthetic,
            validator=consensus_val,
            state_path=state_path,
            hmac_secret=hmac_secret,
        )
        if consensus_verdict is not None:
            return consensus_verdict

    if live_probe and callable(safe_fetch):
        reg_accept_lang = REGION_ACCEPT_LANGUAGE.get(target_region.upper(), "en-US,en;q=0.9")
        canary_target = _is_canary_target(sanitized_url, allow_ports)
        us_headers: Dict[str, str] = {
            "Accept-Language": "en-US,en;q=0.9",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        }
        reg_headers: Dict[str, str] = {
            "Accept-Language": reg_accept_lang,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        }
        if canary_target:
            us_headers["X-Vantage-Region"] = "US-DC"
            reg_headers["X-Vantage-Region"] = target_region
        try:
            us_res = pre_fetched_us or await safe_fetch(
                sanitized_url,
                headers=us_headers,
                allow_loopback_ports=allow_ports,
            )
            reg_res = await safe_fetch(
                sanitized_url,
                headers=reg_headers,
                allow_loopback_ports=allow_ports,
            )
            base_html, base_status = us_res.text, int(us_res.status_code)
            reg_html, reg_status = reg_res.text, int(reg_res.status_code)
            probe_source = "http_prober"
        except (ssrf_err, redirect_err) as exc:
            _logger.warning("Live probe blocked by SSRF/redirect policy: %s", exc)
            raise HTTPException(status_code=422, detail="Probe blocked by security policy") from exc
        except Exception as exc:
            _logger.warning("Live probe failed (%s): %s", type(exc).__name__, exc)
            if strict_no_synthetic:
                raise HTTPException(status_code=503, detail="Live probe failed") from exc
            # Fail closed: an upstream network, DNS, or TLS error is a bad gateway. It is never
            # charged and never persisted, and it never becomes a synthetic verdict.
            raise HTTPException(status_code=502, detail="Live probe failed upstream") from exc

    if strict_no_synthetic and probe_source != "http_prober":
        raise HTTPException(status_code=503, detail="Live probe unavailable with synthetic fallback disabled")
    if live_probe and probe_source != "http_prober":
        raise HTTPException(status_code=502, detail="Live probe produced no upstream response")

    analyze_fn = getattr(parser, "analyze_html", None) if parser is not None else None
    delta_fn = getattr(parser, "compute_cloaking_delta", None) if parser is not None else None
    has_parser = callable(analyze_fn) and callable(delta_fn)
    if not has_parser and probe_source != "http_prober":
        return _deterministic_probe(sanitized_url, domain, target_region)

    if has_parser:
        base_analysis = analyze_fn(base_html)
        reg_analysis = analyze_fn(reg_html)
        us_body_sha256 = str(getattr(us_res, "body_sha256", "") or "")
        reg_body_sha256 = str(getattr(reg_res, "body_sha256", "") or "")
        same_full_body = (
            base_status == reg_status
            and bool(us_body_sha256)
            and us_body_sha256 == reg_body_sha256
        )
        cloaking_delta = (
            0.0
            if same_full_body
            else float(delta_fn(base_html, reg_html, base_status=base_status, reg_status=reg_status))
        )
        signals = list(reg_analysis.signals)
        reg_risk = float(reg_analysis.risk_score)
        reg_malicious = bool(reg_analysis.is_malicious)
        detected_web3_surface: List[str] = []
        is_static_web3_surface = is_symmetric_static_web3_surface(
            domain,
            sanitized_url,
            same_full_body=same_full_body,
            delta=cloaking_delta,
            base_status=base_status,
            reg_status=reg_status,
            base_external_scripts=base_analysis.external_scripts,
            reg_external_scripts=reg_analysis.external_scripts,
            signals=signals,
        )
        if is_static_web3_surface:
            detected_web3_surface = list(signals)
            signals = []
            reg_risk = 0.0
            reg_malicious = False
        if reg_status >= 400 and not reg_malicious:
            # An HTTP error or WAF block page is not evidence of cloaking. A 403/429/503 is
            # classified waf_blocked and must never reach the cloaked feed.
            is_cloaked = False
            cloaking_delta = 0.0
            status_class = "waf_blocked" if reg_status in WAF_STATUS_CODES else "clean"
        else:
            genuine_divergence = (
                bool(signals)
                and cloaking_delta >= CLOAKING_DELTA_THRESHOLD
                and reg_status < 400
                and base_status < 400
            )
            is_cloaked = bool(reg_malicious or genuine_divergence)
            if not is_cloaked and base_status >= 400:
                # The US-DC baseline was itself blocked, so the delta is not meaningful.
                cloaking_delta = 0.0
            status_class = "cloaked_malicious" if is_cloaked else "clean"
        risk_score = max(reg_risk, round(cloaking_delta, 4)) if is_cloaked else reg_risk
        if base_analysis.is_malicious:
            base_status_class = "cloaked_malicious"
        elif base_status in WAF_STATUS_CODES:
            base_status_class = "waf_blocked"
        else:
            base_status_class = "clean"
        base_title = base_analysis.title or f"{domain} - Overview"
        reg_title = reg_analysis.title or base_title
        us_dom_hash = base_analysis.dom_hash
        reg_dom_hash = reg_analysis.dom_hash
        base_signals = list(base_analysis.signals)
        out_probe_source = "http_prober+drainer_parser" if probe_source == "http_prober" else "drainer_parser+fallback"
    else:
        # Without the parser only a genuine 2xx/3xx content divergence counts as cloaking.
        differs = base_status < 400 and reg_status < 400 and base_html != reg_html
        cloaking_delta = 0.5 if differs else 0.0
        signals = []
        is_cloaked = differs
        risk_score = cloaking_delta
        if is_cloaked:
            status_class = "cloaked_malicious"
        elif reg_status in WAF_STATUS_CODES:
            status_class = "waf_blocked"
        else:
            status_class = "clean"
        base_status_class = "waf_blocked" if base_status in WAF_STATUS_CODES else "clean"
        base_title = f"{domain} - Overview"
        reg_title = base_title
        us_dom_hash = _sha256_hex(base_html)
        reg_dom_hash = _sha256_hex(reg_html)
        base_signals = []
        out_probe_source = "http_prober"

    baseline_us_dc = {
        "region": "US-DC",
        "asn_tier": "datacenter",
        "status_code": base_status,
        "status_class": base_status_class,
        "title": base_title,
        "dom_hash": us_dom_hash,
        "dom_snippet": base_html[:220],
        "drainer_signals": base_signals,
        **_extract_witness_fields(us_res),
    }
    regional_vantage = {
        "region": target_region,
        "asn_tier": "single_host_gateway",
        "status_code": reg_status,
        "status_class": status_class,
        "title": reg_title,
        "dom_hash": reg_dom_hash,
        "dom_snippet": reg_html[:220],
        "drainer_signals": signals,
        **_extract_witness_fields(reg_res),
    }
    if has_parser and detected_web3_surface:
        regional_vantage["detected_web3_surface"] = detected_web3_surface
    return {
        "is_cloaked": is_cloaked,
        "status_class": status_class,
        "cloaking_delta": round(cloaking_delta, 4),
        "risk_score": round(min(1.0, risk_score), 4),
        "drainer_signals": signals,
        "baseline_us_dc": baseline_us_dc,
        "regional_vantage": regional_vantage,
        "evidence_hash": _evidence_hash(
            sanitized_url,
            target_region,
            us_dom_hash,
            reg_dom_hash,
            signals,
        ),
        "probe_source": out_probe_source,
    }


@contextmanager
def _immediate_txn(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Run a write block inside an explicit ``BEGIN IMMEDIATE`` transaction.

    A deferred transaction that starts as a read snapshot and is later upgraded to a write can
    fail with SQLITE_BUSY under WAL when another writer commits in between. Taking the write
    lock up front removes that failure mode and keeps the credit charge and the scan upsert
    atomic. Any exception rolls the whole block back.
    """
    if conn.in_transaction:
        conn.commit()
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    else:
        conn.execute("COMMIT")


def _refund_credit(conn: sqlite3.Connection, key_hash: str, now_iso: str) -> None:
    """Refund 1 reserved credit when an upstream probe fails or is blocked by policy."""
    with _immediate_txn(conn):
        conn.execute(
            """
            UPDATE api_metering
            SET credits_used = MAX(0, credits_used - 1),
                last_used_at = ?
            WHERE api_key_hash = ?
            """,
            (now_iso, key_hash),
        )


def _parse_trusted_proxy_nets() -> Tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    raw = os.getenv("VANTAGE_TRUSTED_PROXIES", "").strip()
    if not raw:
        return ()
    nets: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in raw.split(","):
        cleaned = item.strip()
        if not cleaned:
            continue
        try:
            nets.append(ipaddress.ip_network(cleaned, strict=False))
        except ValueError:
            continue
    return tuple(nets)


def _extract_client_ip(request: Request) -> str:
    """Return client IP; evaluate X-Forwarded-For FIRST and fall back to X-Real-IP only when XFF is absent/empty."""
    peer_host = request.client.host if request.client else "unknown"
    if not _env_truthy("VANTAGE_TRUST_REVERSE_PROXY"):
        return peer_host
    trusted_nets = _parse_trusted_proxy_nets()
    try:
        peer_addr = ipaddress.ip_address(peer_host)
        if trusted_nets:
            trusted_peer = peer_addr.is_loopback or any(peer_addr in net for net in trusted_nets)
        else:
            trusted_peer = peer_addr.is_loopback or peer_addr.is_private or peer_addr.is_link_local
    except ValueError:
        trusted_peer = peer_host == "testclient"
    if not trusted_peer:
        return peer_host

    xff = (request.headers.get("x-forwarded-for") or "").strip()
    if xff:
        parsed_hops: List[str] = []
        for part in xff.split(","):
            cand = part.strip().strip("[]")
            if not cand:
                continue
            try:
                parsed_hops.append(str(ipaddress.ip_address(cand)))
            except ValueError:
                continue
        if parsed_hops:
            for hop in reversed(parsed_hops):
                if is_globally_routable_ip(hop):
                    return hop
            return parsed_hops[-1]
        return peer_host

    x_real = (request.headers.get("x-real-ip") or "").strip().strip("[]")
    if x_real:
        try:
            return str(ipaddress.ip_address(x_real))
        except ValueError:
            pass
    return peer_host


def _charge_credit(
    conn: sqlite3.Connection,
    key_hash: str,
    key_label: str,
    now_iso: str,
    auth_mode: str = "open_demo_metering",
) -> Dict[str, Any]:
    if conn.in_transaction:
        return _charge_credit_locked(conn, key_hash, key_label, now_iso, auth_mode)
    with _immediate_txn(conn):
        return _charge_credit_locked(conn, key_hash, key_label, now_iso, auth_mode)


def _charge_credit_locked(
    conn: sqlite3.Connection,
    key_hash: str,
    key_label: str,
    now_iso: str,
    auth_mode: str,
) -> Dict[str, Any]:
    conn.execute(
        """
        INSERT OR IGNORE INTO api_metering (
            api_key_hash, key_label, credits_limit, credits_used, last_used_at
        )
        VALUES (?, ?, ?, 0, ?)
        """,
        (key_hash, key_label, DEFAULT_API_CREDITS, now_iso),
    )
    cursor = conn.execute(
        """
        UPDATE api_metering
        SET credits_used = credits_used + 1,
            last_used_at = ?
        WHERE api_key_hash = ? AND credits_used < credits_limit
        """,
        (now_iso, key_hash),
    )
    if cursor.rowcount == 0:
        raise HTTPException(status_code=429, detail="API credit limit exceeded")

    row = conn.execute(
        "SELECT credits_limit, credits_used FROM api_metering WHERE api_key_hash = ?",
        (key_hash,),
    ).fetchone()
    credits_limit = int(row["credits_limit"]) if row is not None else DEFAULT_API_CREDITS
    credits_used = int(row["credits_used"]) if row is not None else 1

    return {
        "key_label": key_label,
        "auth_mode": auth_mode,
        "billing_status": "demo_metering_not_billing",
        "credits_charged": 1,
        "credits_used": credits_used,
        "credits_remaining": max(0, credits_limit - credits_used),
    }


def _format_scan_response(
    domain: str,
    sanitized_url: str,
    stripped_params: List[str],
    target_region: str,
    is_cloaked: bool,
    status_class: str,
    cloaking_delta: float,
    risk_score: float,
    drainer_signals: List[str],
    baseline_us_dc: Dict[str, Any],
    regional_vantage: Dict[str, Any],
    evidence_hash: str,
    probe_source: str,
    cached: bool,
    metering: Dict[str, Any],
    *,
    cache_age_s: int = 0,
    cache_ttl_s: int = LIVE_SCAN_CACHE_TTL_S,
    execution_mode: Optional[str] = None,
    multi_region_independent: bool = False,
    geo_verified: bool = False,
    challenge_nonce: Optional[str] = None,
    consensus_slash24_count: int = 0,
    miner_observations_count: Optional[int] = None,
) -> Dict[str, Any]:
    is_live_http = (
        execution_mode in ("single_host_canary", "validator_consensus")
        if execution_mode is not None
        else (probe_source.startswith("http_prober") or probe_source.startswith("validator_consensus"))
    )
    eff_mode = execution_mode or ("single_host_canary" if is_live_http else "synthetic_simulation")
    is_simulated = eff_mode == "synthetic_simulation"
    if eff_mode == "validator_consensus":
        verdict_disclaimer = "VALIDATOR_CONSENSUS_SIGNAL"
    elif not is_simulated:
        verdict_disclaimer = "HEURISTIC_SINGLE_HOST_SIGNAL_NOT_CONSENSUS"
    else:
        verdict_disclaimer = "SYNTHETIC_DEMO_VERDICT_NOT_SECURITY_AUDIT"

    tier_executed = (
        "tier2_validator_consensus"
        if eff_mode == "validator_consensus"
        else ("tier1_live_probe" if not is_simulated else "synthetic_simulation")
    )
    zktls_attestation = {
        "verified": bool(geo_verified and multi_region_independent),
        "format_version": "vantage.tlsn.presentation.v1",
        "max_presentation_bytes": 32768,
        "pbqc_c_fiber_km_per_ms": 200.0,
        "pbqc_max_regional_rtt_ms": 25.0,
        "challenge_nonce": challenge_nonce,
        "presentation_commitment": (
            "0x" + keccak256_hex(f"vantage.scan.attest.v1|{domain}|{evidence_hash}|{target_region}".encode("utf-8"))
            if evidence_hash
            else None
        ),
    }
    scan_state_diff = (
        [
            {
                "asset": "DOM_EXECUTION_SURFACE",
                "delta_display": f"Cloaked drainer surface detected ({', '.join(drainer_signals[:4]) or 'cloaking_delta'})",
                "recipient_or_spender": domain,
                "is_unlimited": bool(is_cloaked),
                "risk_level": "CRITICAL" if is_cloaked else "LOW",
            }
        ]
        if is_cloaked
        else []
    )
    scan_intent_mismatch = {
        "detected": bool(is_cloaked),
        "claimed_intent": "benign_dapp_frontend",
        "simulated_action": (
            f"Regional cloaked payload in {target_region} (delta={float(cloaking_delta):.2f})"
            if is_cloaked
            else "Consistent frontend across baseline and regional vantage"
        ),
        "severity": "CRITICAL" if is_cloaked else "NONE",
        "summary": (
            f"Regional payload diverged from US-DC baseline (delta={float(cloaking_delta):.2f})"
            if is_cloaked
            else "No frontend cloaking mismatch detected"
        ),
    }

    out: Dict[str, Any] = {
        "domain": domain,
        "sanitized_url": sanitized_url,
        "stripped_params": stripped_params,
        "target_region": target_region,
        "is_cloaked": is_cloaked,
        "status_class": status_class,
        "cloaking_delta": float(cloaking_delta),
        "risk_score": float(risk_score),
        "drainer_signals": drainer_signals,
        "diff": {
            "baseline_us_dc": baseline_us_dc,
            "regional_vantage": regional_vantage,
        },
        "evidence_hash": evidence_hash,
        "probe_source": probe_source,
        "execution_mode": eff_mode,
        "verdict_disclaimer": verdict_disclaimer,
        "is_simulated": is_simulated,
        "multi_region_independent": bool(multi_region_independent),
        "geo_verified": bool(geo_verified),
        "punycode_homograph": _has_punycode_label(domain),
        "challenge_nonce": challenge_nonce,
        "consensus_slash24_count": int(consensus_slash24_count),
        "registry_commitment": build_registry_commitment(
            domain, evidence_hash, float(cloaking_delta), target_region
        ),
        "state_diff": scan_state_diff,
        "intent_mismatch": scan_intent_mismatch,
        "tier_executed": tier_executed,
        "zktls_attestation": zktls_attestation,
        "cached": cached,
        "cache_age_s": max(0, int(cache_age_s)),
        "cache_ttl_s": int(cache_ttl_s),
        "metering": metering,
    }
    if miner_observations_count is not None:
        out["miner_observations_count"] = int(miner_observations_count)
    return out


def create_app(db_path: str | Path | None = None) -> FastAPI:
    """Create and configure the Vantage FastAPI gateway."""
    validate_production_config()
    resolved_db = Path(db_path or os.getenv("VANTAGE_DB_PATH") or DEFAULT_DB_PATH)
    db_init_lock = threading.Lock()
    db_initialized = False

    @contextmanager
    def get_conn() -> Iterator[sqlite3.Connection]:
        nonlocal db_initialized
        if not db_initialized:
            with db_init_lock:
                if not db_initialized:
                    _init_db(resolved_db)
                    db_initialized = True
        conn = _connect(resolved_db)
        try:
            yield conn
        finally:
            conn.close()

    application = FastAPI(title="Vantage Threat & Telemetry Gateway", version="0.1.0")
    application.add_middleware(
        CORSMiddleware,
        allow_origins=_get_cors_origins(),
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    application.state.db_path = resolved_db
    rate_lock = threading.Lock()
    rate_buckets: OrderedDict[str, Deque[float]] = OrderedDict()
    host_rate_buckets: OrderedDict[str, Deque[float]] = OrderedDict()
    read_rate_buckets: OrderedDict[str, Deque[float]] = OrderedDict()
    application.state.rate_buckets = rate_buckets
    application.state.host_rate_buckets = host_rate_buckets
    application.state.read_rate_buckets = read_rate_buckets

    def _prune_and_check_bucket(
        buckets: OrderedDict[str, Deque[float]],
        bucket_key: str,
        limit_per_min: int,
        now_ts: float,
        cutoff: float,
    ) -> Optional[Deque[float]]:
        bucket = buckets.get(bucket_key)
        if bucket is not None:
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            buckets.move_to_end(bucket_key)
            if len(bucket) >= limit_per_min:
                raise HTTPException(status_code=429, detail="Rate limit exceeded")
            return bucket

        max_buckets = max(1, int(MAX_RATE_BUCKETS))
        if len(buckets) >= max_buckets:
            stale_keys = []
            for k, dq in buckets.items():
                while dq and dq[0] <= cutoff:
                    dq.popleft()
                if not dq:
                    stale_keys.append(k)
            for k in stale_keys:
                del buckets[k]
            while len(buckets) >= max_buckets:
                buckets.popitem(last=False)
        return None

    def _record_bucket(
        buckets: OrderedDict[str, Deque[float]],
        bucket_key: str,
        existing: Optional[Deque[float]],
        now_ts: float,
    ) -> None:
        if existing is not None:
            existing.append(now_ts)
        else:
            buckets[bucket_key] = deque([now_ts])

    def _enforce_rate_limit(bucket_key: str, *, client_host: str, auth_mode: str) -> None:
        raw_limit = os.getenv("VANTAGE_RATE_LIMIT_PER_MIN", "60").strip()
        try:
            limit_per_min = int(raw_limit)
        except ValueError:
            limit_per_min = 60
        if limit_per_min <= 0:
            return

        now_ts = time.monotonic()
        cutoff = now_ts - 60.0
        with rate_lock:
            key_bucket = _prune_and_check_bucket(rate_buckets, bucket_key, limit_per_min, now_ts, cutoff)

            host_bucket: Optional[Deque[float]] = None
            host_key = f"host:{client_host}"
            enforce_host = auth_mode == "open_demo_metering"
            if enforce_host:
                raw_host_limit = os.getenv("VANTAGE_DEMO_HOST_RATE_LIMIT_PER_MIN", "").strip()
                try:
                    host_limit = int(raw_host_limit) if raw_host_limit else limit_per_min * 3
                except ValueError:
                    host_limit = limit_per_min * 3
                if host_limit > 0:
                    host_bucket = _prune_and_check_bucket(
                        host_rate_buckets, host_key, host_limit, now_ts, cutoff
                    )
                else:
                    enforce_host = False

            _record_bucket(rate_buckets, bucket_key, key_bucket, now_ts)
            if enforce_host:
                _record_bucket(host_rate_buckets, host_key, host_bucket, now_ts)

    def _enforce_read_rate_limit(request: Request) -> None:
        raw_limit = os.getenv("VANTAGE_READ_RATE_LIMIT_PER_MIN", str(DEFAULT_READ_RATE_LIMIT_PER_MIN)).strip()
        try:
            limit_per_min = int(raw_limit)
        except ValueError:
            limit_per_min = DEFAULT_READ_RATE_LIMIT_PER_MIN
        if limit_per_min <= 0:
            return
        client_host = _extract_client_ip(request)
        now_ts = time.monotonic()
        cutoff = now_ts - 60.0
        bucket_key = f"read:{client_host}"
        with rate_lock:
            existing = _prune_and_check_bucket(read_rate_buckets, bucket_key, limit_per_min, now_ts, cutoff)
            _record_bucket(read_rate_buckets, bucket_key, existing, now_ts)

    def _lookup_preclick_verdict(
        conn: sqlite3.Connection,
        raw_url: str,
        norm_region: str,
    ) -> Dict[str, Any]:
        sanitized_url, domain, _ = sanitize_target_url(raw_url)
        punycode_homograph = _has_punycode_label(domain)

        row = conn.execute(
            """
            SELECT * FROM scans
            WHERE sanitized_url = ? AND target_region = ? AND is_simulated = 0
            ORDER BY last_seen_at DESC, id DESC LIMIT 1
            """,
            (sanitized_url, norm_region),
        ).fetchone()
        if row is None:
            row = conn.execute(
                """
                SELECT * FROM scans
                WHERE sanitized_url = ? AND is_simulated = 0
                ORDER BY last_seen_at DESC, id DESC LIMIT 1
                """,
                (sanitized_url,),
            ).fetchone()
        if row is None and not _is_loopback_host(domain):
            row = conn.execute(
                """
                SELECT * FROM scans
                WHERE domain = ? AND is_simulated = 0 AND is_cloaked = 1
                  AND execution_mode = 'validator_consensus'
                ORDER BY last_seen_at DESC, id DESC LIMIT 1
                """,
                (domain,),
            ).fetchone()

        if row is not None:
            is_cloaked = bool(row["is_cloaked"])
            cloaking_delta = float(row["cloaking_delta"])
            risk_score = float(row["risk_score"])
            signals = json.loads(row["drainer_signals"])
            evidence_hash = row["evidence_hash"]
            execution_mode = row["execution_mode"]
            commitment = build_registry_commitment(
                domain, evidence_hash, cloaking_delta, row["target_region"]
            )
            # A quiet page that no miner on a proven home or mobile network opened proves nothing: cloud
            # servers cannot see what a site shows to a home. Such a row can block, but never calls a
            # site safe. Loopback pages are the operator's own test canaries.
            regional = json.loads(row["regional_json"] or "{}")
            home_miner = isinstance(regional, dict) and regional.get("opened_from_home_network") is True
            confirmed = (
                execution_mode == "validator_consensus" and home_miner
            ) or _is_loopback_host(domain)
            if is_cloaked:
                verdict = "BLOCKED_CLOAKED_DRAINER"
                blocked = True
            elif punycode_homograph:
                verdict = "BLOCKED_PUNYCODE_HOMOGRAPH"
                blocked = True
                risk_score = max(risk_score, 0.75)
                if "punycode_homograph" not in signals:
                    signals = [*signals, "punycode_homograph"]
            elif confirmed:
                verdict = "SAFE_PASS"
                blocked = False
            else:
                verdict = "UNKNOWN_UNSCANNED"
                blocked = False
            return {
                "blocked": blocked,
                "verdict": verdict,
                "domain": domain,
                "sanitized_url": sanitized_url,
                "target_region": norm_region,
                "risk_score": risk_score,
                "cloaking_delta": cloaking_delta,
                "drainer_signals": signals,
                "evidence_hash": evidence_hash,
                "registry_commitment": commitment,
                "punycode_homograph": punycode_homograph,
                "execution_mode": execution_mode,
                # Clients read a cached row that blocks nothing as "safe".
                "cached": blocked or confirmed,
            }

        if punycode_homograph:
            return {
                "blocked": True,
                "verdict": "BLOCKED_PUNYCODE_HOMOGRAPH",
                "domain": domain,
                "sanitized_url": sanitized_url,
                "target_region": norm_region,
                "risk_score": 0.75,
                "cloaking_delta": 0.0,
                "drainer_signals": ["punycode_homograph"],
                "evidence_hash": None,
                "registry_commitment": None,
                "punycode_homograph": True,
                "execution_mode": "punycode_heuristic",
                "cached": False,
            }

        return {
            "blocked": False,
            "verdict": "UNKNOWN_UNSCANNED",
            "domain": domain,
            "sanitized_url": sanitized_url,
            "target_region": norm_region,
            "risk_score": 0.0,
            "cloaking_delta": 0.0,
            "drainer_signals": [],
            "evidence_hash": None,
            "registry_commitment": None,
            "punycode_homograph": False,
            "execution_mode": "cache_miss",
            "cached": False,
        }

    def _is_hex_ascii(text: str) -> bool:
        return bool(text) and all(c in "0123456789abcdef" for c in text)

    def _normalize_evm_addr(raw: Any) -> Optional[str]:
        if not isinstance(raw, str):
            return None
        norm = raw.strip().lower()
        if norm.startswith("0x") and len(norm) == 42 and _is_hex_ascii(norm[2:]):
            return norm
        return None

    def _value_is_unlimited_amount(value: Any, is_permit2_ctx: bool, depth: int = 0) -> bool:
        if depth > 16 or isinstance(value, bool):
            return False
        if isinstance(value, int):
            if value >= UINT255_MIN_INT:
                return True
            return bool(is_permit2_ctx and value >= UINT159_MIN_INT)
        if isinstance(value, str):
            norm = value.strip().lower()
            if norm.startswith("0x"):
                raw_hex = norm[2:]
                if _is_hex_ascii(raw_hex):
                    iv = int(raw_hex, 16)
                    if iv >= UINT255_MIN_INT:
                        return True
                    if is_permit2_ctx and iv >= UINT159_MIN_INT:
                        return True
                return len(raw_hex) >= 64 and UINT256_MAX_HEX in raw_hex
            if norm.isascii() and norm.isdigit():
                iv = int(norm)
                if iv >= UINT255_MIN_INT:
                    return True
                if is_permit2_ctx and iv >= UINT159_MIN_INT:
                    return True
            return norm == UINT256_MAX_DEC
        if isinstance(value, dict):
            return any(_value_is_unlimited_amount(v, is_permit2_ctx, depth + 1) for v in value.values())
        if isinstance(value, list):
            return any(_value_is_unlimited_amount(v, is_permit2_ctx, depth + 1) for v in value)
        return False

    def _collect_typed_data_spenders(value: Any, out: List[str], depth: int = 0) -> None:
        if depth > 16:
            return
        if isinstance(value, dict):
            for k, v in value.items():
                if str(k).strip().lower() in ("spender", "operator"):
                    addr = _normalize_evm_addr(v)
                    if addr is not None and addr not in out:
                        out.append(addr)
                _collect_typed_data_spenders(v, out, depth + 1)
        elif isinstance(value, list):
            for v in value:
                _collect_typed_data_spenders(v, out, depth + 1)

    def _collect_seaport_orders(
        value: Any,
        in_tree: bool,
        out: List[tuple[Dict[str, Any], bool]],
        depth: int = 0,
    ) -> None:
        if depth > 16:
            return
        if isinstance(value, list):
            for item in value:
                _collect_seaport_orders(item, in_tree, out, depth + 1)
        elif isinstance(value, dict):
            tree = value.get("tree")
            if isinstance(tree, list):
                _collect_seaport_orders(tree, True, out, depth + 1)
            elif any(k in value for k in ("offerer", "consideration", "offer")):
                out.append((value, in_tree))

    def _is_empty_seaport_tree_padding(order: Dict[str, Any]) -> bool:
        if _normalize_evm_addr(order.get("offerer")) != ZERO_EVM_ADDRESS:
            return False
        offer = order.get("offer")
        cons = order.get("consideration")
        offer_empty = not isinstance(offer, list) or len(offer) == 0
        cons_empty = not isinstance(cons, list) or len(cons) == 0
        return offer_empty and cons_empty

    def _seaport_order_is_zero_consideration(order: Dict[str, Any], value_nonzero_fn: Any) -> bool:
        offerer = _normalize_evm_addr(order.get("offerer"))
        if offerer is None or offerer == ZERO_EVM_ADDRESS:
            return True
        consideration = order.get("consideration")
        if not isinstance(consideration, list):
            return True
        for entry in consideration:
            if not isinstance(entry, dict):
                continue
            if _normalize_evm_addr(entry.get("recipient")) != offerer:
                continue
            if value_nonzero_fn(entry.get("startAmount")) or value_nonzero_fn(entry.get("endAmount")):
                return False
        return True

    def _seaport_typed_message_is_drain(msg_val: Any, value_nonzero_fn: Any) -> bool:
        if not isinstance(msg_val, (dict, list)):
            return True
        extracted: List[tuple[Dict[str, Any], bool]] = []
        _collect_seaport_orders(msg_val, False, extracted, 0)
        if not extracted:
            return True
        active_orders = [
            order
            for order, in_tree in extracted
            if not (in_tree and _is_empty_seaport_tree_padding(order))
        ]
        if not active_orders:
            return True
        return any(
            _seaport_order_is_zero_consideration(order, value_nonzero_fn)
            for order in active_orders
        )

    def _canonical_solana_method(method: str) -> Optional[str]:
        return SOLANA_METHOD_ALIASES.get(method.strip().lower())

    def _decode_ascii_hex_if_printable(raw: str) -> Optional[str]:
        cleaned = raw.strip()
        if not (cleaned.startswith("0x") or cleaned.startswith("0X")):
            return None
        hex_part = cleaned[2:]
        if not hex_part or len(hex_part) % 2 != 0 or len(hex_part) > 8192:
            return None
        try:
            text = bytes.fromhex(hex_part).decode("utf-8")
        except ValueError:
            return None
        if all((not c.isprintable() and c in ("\n", "\r", "\t")) or (ord(c) >= 32 and ord(c) != 127) for c in text):
            return text
        return None

    def _collect_solana_text_fragments(value: Any, out: List[str], depth: int = 0) -> None:
        if depth > 16 or len(out) >= 256:
            return
        if isinstance(value, str):
            trimmed = value.strip()
            if trimmed:
                out.append(trimmed.lower())
                decoded = _decode_ascii_hex_if_printable(trimmed)
                if decoded is not None:
                    out.append(decoded.lower())
        elif isinstance(value, list):
            for item in value:
                _collect_solana_text_fragments(item, out, depth + 1)
        elif isinstance(value, dict):
            for k, v in value.items():
                k_trim = str(k).strip()
                if k_trim:
                    out.append(k_trim.lower())
                _collect_solana_text_fragments(v, out, depth + 1)

    def _has_solana_transactions_array_gt_1(value: Any, depth: int = 0) -> bool:
        if depth > 16:
            return False
        if isinstance(value, dict):
            for k, v in value.items():
                if str(k).strip().lower() == "transactions" and isinstance(v, list) and len(v) > 1:
                    return True
                if _has_solana_transactions_array_gt_1(v, depth + 1):
                    return True
        elif isinstance(value, list):
            return any(_has_solana_transactions_array_gt_1(v, depth + 1) for v in value)
        return False

    def _contains_token_boundary(haystack_lower: str, token_lower: str) -> bool:
        start = 0
        while True:
            idx = haystack_lower.find(token_lower, start)
            if idx < 0:
                return False
            end = idx + len(token_lower)
            left_ok = idx == 0 or not (haystack_lower[idx - 1].isascii() and haystack_lower[idx - 1].isalnum())
            right_ok = end >= len(haystack_lower) or not (
                haystack_lower[end].isascii() and haystack_lower[end].isalnum()
            )
            if left_ok and right_ok:
                return True
            start = idx + max(1, len(token_lower))

    def _find_matching_solana_cue(
        fragments: List[str], cues: Tuple[Tuple[str, bool], ...]
    ) -> Optional[str]:
        for cue_lower, require_boundary in cues:
            matched = any(
                _contains_token_boundary(frag, cue_lower) if require_boundary else (cue_lower in frag)
                for frag in fragments
            )
            if matched:
                return cue_lower
        return None

    def _inspect_rpc_payload_detailed(method: str, params: Any) -> Dict[str, List[str]]:
        hard_reasons: List[str] = []
        unverified_block_reasons: List[str] = []
        verified_hijack_reasons: List[str] = []
        bounded_warnings: List[str] = []
        solana_warnings: List[str] = []
        method_lower = method.strip().lower()
        params_list = (
            params if isinstance(params, list) else ([params] if isinstance(params, dict) else [])
        )

        def _push_unique(target: List[str], msg: str) -> None:
            if msg not in target:
                target.append(msg)

        if method_lower == "eth_sign":
            _push_unique(hard_reasons, "Blind raw message signing (eth_sign) is high-risk")

        def _tx_value_is_nonzero(raw_val: Any) -> bool:
            if raw_val is None or isinstance(raw_val, bool):
                return False
            if isinstance(raw_val, (int, float)):
                return raw_val > 0
            if isinstance(raw_val, str):
                norm = raw_val.strip().lower()
                if not norm:
                    return False
                if norm.startswith("0x"):
                    hex_str = norm[2:]
                    return bool(hex_str) and _is_hex_ascii(hex_str) and any(c != "0" for c in hex_str)
                return norm.isascii() and norm.isdigit() and any(c != "0" for c in norm)
            return False

        def _inspect_tx_call_object(item: Dict[str, Any]) -> None:
            to_addr = str(item.get("to") or "").strip().lower()
            targets_permit2 = to_addr == PERMIT2_ADDRESS
            if targets_permit2:
                _push_unique(unverified_block_reasons, "Transaction targets Permit2 contract")
            raw_data = str(item.get("data") or item.get("input") or "").strip().lower()
            is_empty_calldata = not raw_data or raw_data == "0x"
            if (
                is_empty_calldata
                and _tx_value_is_nonzero(item.get("value"))
                and to_addr
                and to_addr not in CANONICAL_PROTOCOL_SPENDERS
                and to_addr not in CANONICAL_NATIVE_ETH_TARGETS
            ):
                _push_unique(verified_hijack_reasons, VERIFIED_SWEEP_MSG)
            if raw_data.startswith("0x"):
                rest = raw_data[2:]
                if len(rest) >= 8 and rest[:8].isascii():
                    selector = f"0x{rest[:8]}"
                    tail = rest[8:]
                    if selector in ("0x095ea7b3", "0x39509351"):
                        label = DANGEROUS_SELECTORS.get(selector, "ERC20 approval")
                        has_valid_args = (
                            len(rest) >= 136 and _is_hex_ascii(rest[:136])
                        )
                        if has_valid_args:
                            spender = f"0x{rest[32:72]}"
                            amount_word = rest[72:136]
                            byte36 = int(rest[72:74], 16)
                            is_unlimited = (byte36 & 0x80) != 0 or UINT256_MAX_HEX in tail
                            is_ge_uint160_max = (
                                any(c != "0" for c in amount_word[:24])
                                or amount_word[24:64] == UINT160_MAX_HEX
                            )
                            if not is_unlimited and not is_ge_uint160_max and not targets_permit2:
                                _push_unique(
                                    bounded_warnings,
                                    f"Bounded approval {selector} ({label}) for spender {spender} (< 2^255)",
                                )
                            else:
                                _push_unique(
                                    unverified_block_reasons,
                                    f"Dangerous selector {selector} ({label})",
                                )
                                if is_unlimited or is_ge_uint160_max:
                                    _push_unique(
                                        unverified_block_reasons,
                                        "Unlimited uint256 approval detected in calldata",
                                    )
                                    if spender not in CANONICAL_PROTOCOL_SPENDERS:
                                        _push_unique(verified_hijack_reasons, VERIFIED_HIJACK_MSG)
                        else:
                            _push_unique(
                                unverified_block_reasons,
                                f"Dangerous selector {selector} ({label})",
                            )
                            if UINT256_MAX_HEX in tail:
                                _push_unique(
                                    unverified_block_reasons,
                                    "Unlimited uint256 approval detected in calldata",
                                )
                    elif selector == "0xa22cb465":
                        _push_unique(
                            unverified_block_reasons,
                            "Dangerous selector 0xa22cb465 (setApprovalForAll)",
                        )
                        has_valid_args = len(rest) >= 136 and _is_hex_ascii(rest[:136])
                        if has_valid_args:
                            operator = f"0x{rest[32:72]}"
                            approved = any(c != "0" for c in rest[72:136])
                            if approved and operator not in CANONICAL_PROTOCOL_SPENDERS:
                                _push_unique(verified_hijack_reasons, VERIFIED_HIJACK_MSG)
                    elif selector == "0xd505accf":
                        _push_unique(
                            unverified_block_reasons,
                            "Dangerous selector 0xd505accf (ERC20 permit)",
                        )
                        has_valid_args = len(rest) >= 136 and _is_hex_ascii(rest[:136])
                        if has_valid_args:
                            spender = f"0x{rest[96:136]}"
                            if spender not in CANONICAL_PROTOCOL_SPENDERS:
                                _push_unique(verified_hijack_reasons, VERIFIED_HIJACK_MSG)
                        if UINT256_MAX_HEX in tail:
                            _push_unique(
                                unverified_block_reasons,
                                "Unlimited uint256 approval detected in calldata",
                            )
                    elif selector == "0x2b67b570":
                        _push_unique(
                            unverified_block_reasons,
                            "Dangerous selector 0x2b67b570 (Permit2 permit)",
                        )
                        if to_addr and to_addr not in CANONICAL_PROTOCOL_SPENDERS:
                            _push_unique(verified_hijack_reasons, VERIFIED_HIJACK_MSG)
                        has_spender_word = len(rest) >= 392 and _is_hex_ascii(rest[:392])
                        if has_spender_word:
                            spender = f"0x{rest[352:392]}"
                            if spender not in CANONICAL_PROTOCOL_SPENDERS:
                                _push_unique(verified_hijack_reasons, VERIFIED_HIJACK_MSG)
                        if UINT256_MAX_HEX in tail:
                            _push_unique(
                                unverified_block_reasons,
                                "Unlimited uint256 approval detected in calldata",
                            )
                    elif selector in ("0xac9650d8", "0x5ae401dc"):
                        _push_unique(
                            unverified_block_reasons,
                            f"Dangerous selector {selector} (multicall)",
                        )
                        if not to_addr or to_addr not in CANONICAL_PROTOCOL_SPENDERS:
                            _push_unique(verified_hijack_reasons, VERIFIED_MULTICALL_HIJACK_MSG)
                    elif selector == "0x30f28b7a":
                        _push_unique(
                            unverified_block_reasons,
                            "Dangerous selector 0x30f28b7a (Permit2 permitTransferFrom)",
                        )
                        if not to_addr or to_addr not in CANONICAL_PROTOCOL_SPENDERS:
                            _push_unique(verified_hijack_reasons, VERIFIED_HIJACK_MSG)
                        has_transfer_to = len(rest) >= 328 and _is_hex_ascii(rest[:328])
                        if has_transfer_to:
                            recipient = f"0x{rest[288:328]}"
                            if recipient not in CANONICAL_PROTOCOL_SPENDERS:
                                _push_unique(verified_hijack_reasons, VERIFIED_HIJACK_MSG)
                        if UINT256_MAX_HEX in tail:
                            _push_unique(
                                unverified_block_reasons,
                                "Unlimited uint256 approval detected in calldata",
                            )
                    elif selector == "0xa9059cbb":
                        _push_unique(
                            unverified_block_reasons,
                            "Dangerous selector 0xa9059cbb (ERC20 transfer)",
                        )
                        has_recipient = len(rest) >= 72 and _is_hex_ascii(rest[:72])
                        if has_recipient:
                            recipient = f"0x{rest[32:72]}"
                            if recipient not in CANONICAL_PROTOCOL_SPENDERS:
                                _push_unique(verified_hijack_reasons, VERIFIED_ERC20_TRANSFER_MSG)
                        else:
                            _push_unique(verified_hijack_reasons, VERIFIED_ERC20_TRANSFER_MSG)
                    elif selector in ("0x3593564c", "0xfb0f3ee1", "0xb3a34c4c"):
                        label = DANGEROUS_SELECTORS.get(selector, "router/marketplace call")
                        _push_unique(
                            unverified_block_reasons,
                            f"Dangerous selector {selector} ({label})",
                        )
                        if not to_addr or to_addr not in CANONICAL_PROTOCOL_SPENDERS:
                            _push_unique(verified_hijack_reasons, VERIFIED_ROUTER_HIJACK_MSG)
                        from_addr = str(item.get("from") or "").strip().lower()
                        for decoded_msg in inspect_router_marketplace_calldata(
                            selector, tail, from_addr, CANONICAL_PROTOCOL_SPENDERS
                        ):
                            _push_unique(verified_hijack_reasons, decoded_msg)
                            _push_unique(unverified_block_reasons, decoded_msg)
                        if UINT256_MAX_HEX in tail:
                            _push_unique(
                                unverified_block_reasons,
                                "Unlimited uint256 approval detected in calldata",
                            )
                    elif selector in ("0x23b872dd", "0x42842e0e", "0xb88d4fde"):
                        label = DANGEROUS_SELECTORS.get(selector, "asset transferFrom")
                        _push_unique(
                            unverified_block_reasons,
                            f"Dangerous selector {selector} ({label})",
                        )
                        has_valid_args = len(rest) >= 136 and _is_hex_ascii(rest[:136])
                        if has_valid_args:
                            recipient = f"0x{rest[96:136]}"
                            if recipient not in CANONICAL_PROTOCOL_SPENDERS:
                                _push_unique(verified_hijack_reasons, VERIFIED_SWEEP_MSG)
                    else:
                        if selector in DANGEROUS_SELECTORS:
                            _push_unique(
                                unverified_block_reasons,
                                f"Dangerous selector {selector} ({DANGEROUS_SELECTORS[selector]})",
                            )
                        if UINT256_MAX_HEX in tail:
                            _push_unique(
                                unverified_block_reasons,
                                "Unlimited uint256 approval detected in calldata",
                            )
                elif UINT256_MAX_HEX in rest:
                    _push_unique(
                        unverified_block_reasons,
                        "Unlimited uint256 approval detected in calldata",
                    )

        if method_lower in RPC_CALLDATA_METHODS:
            for item in params_list:
                if isinstance(item, dict):
                    _inspect_tx_call_object(item)
        elif method_lower == "wallet_sendcalls":
            for item in params_list:
                if not isinstance(item, dict):
                    continue
                calls = item.get("calls")
                if isinstance(calls, list):
                    for call_obj in calls:
                        if isinstance(call_obj, dict):
                            _inspect_tx_call_object(call_obj)

        if method_lower in RPC_TYPED_DATA_METHODS:
            for item in params_list:
                typed = item
                if isinstance(item, str):
                    stripped = item.strip()
                    if stripped.startswith("{"):
                        try:
                            typed = json.loads(stripped)
                        except ValueError:
                            typed = None
                if not isinstance(typed, dict):
                    continue
                primary_raw = str(typed.get("primaryType") or "").strip()
                primary_lower = primary_raw.lower()
                is_permit_primary = primary_lower in PERMIT_PRIMARY_TYPES or "permit" in primary_lower
                if is_permit_primary:
                    _push_unique(
                        unverified_block_reasons,
                        f"Permit typed-data signature ({primary_raw})",
                    )
                is_permit2_domain = False
                is_seaport_domain = False
                domain_obj = typed.get("domain")
                if isinstance(domain_obj, dict):
                    verifying = str(domain_obj.get("verifyingContract") or "").strip().lower()
                    domain_name = str(domain_obj.get("name") or "").strip().lower()
                    if verifying == PERMIT2_ADDRESS or "permit2" in domain_name:
                        is_permit2_domain = True
                        _push_unique(
                            unverified_block_reasons,
                            "Permit2 typed-data signature target detected",
                        )
                    if (
                        verifying in (SEAPORT_1_5_ADDRESS, SEAPORT_1_6_ADDRESS)
                        or "seaport" in domain_name
                    ):
                        is_seaport_domain = True
                is_seaport_typed = (
                    primary_lower in ("ordercomponents", "bulkorder") or is_seaport_domain
                )
                msg_val = typed.get("message")
                if is_seaport_typed:
                    _push_unique(unverified_block_reasons, SEAPORT_TYPED_DATA_MSG)
                    if _seaport_typed_message_is_drain(msg_val, _tx_value_is_nonzero):
                        _push_unique(verified_hijack_reasons, SEAPORT_ZERO_CONSIDERATION_MSG)
                permit_ctx = is_permit_primary or is_permit2_domain
                if primary_lower in (
                    "permittransferfrom",
                    "permitbatchtransferfrom",
                    "permitwitnesstransferfrom",
                ):
                    tf_spenders: List[str] = []
                    _collect_typed_data_spenders(msg_val, tf_spenders)
                    if any(s not in CANONICAL_PROTOCOL_SPENDERS for s in tf_spenders):
                        _push_unique(verified_hijack_reasons, VERIFIED_HIJACK_MSG)
                if _value_is_unlimited_amount(msg_val, permit_ctx):
                    _push_unique(
                        unverified_block_reasons,
                        "Unlimited uint256 approval in typed data",
                    )
                    if permit_ctx:
                        spenders: List[str] = []
                        _collect_typed_data_spenders(msg_val, spenders)
                        if any(s not in CANONICAL_PROTOCOL_SPENDERS for s in spenders):
                            _push_unique(verified_hijack_reasons, VERIFIED_HIJACK_MSG)

        sol_method = _canonical_solana_method(method_lower)
        if sol_method is not None:
            fragments: List[str] = []
            _collect_solana_text_fragments(params, fragments)
            if sol_method == "solana_signAllTransactions":
                cue = _find_matching_solana_cue(fragments, _SOLANA_VERIFIED_DRAIN_MARKERS)
                if cue is not None:
                    _push_unique(
                        verified_hijack_reasons,
                        f"Suspicious Solana drain marker ({cue}) in {sol_method} on verified origin (possible frontend hijack)",
                    )
                _push_unique(
                    unverified_block_reasons,
                    "Bulk multi-transaction Solana signing (solana_signAllTransactions) blocked on unverified origin",
                )
            elif sol_method == "solana_signAndSendTransaction":
                cue = _find_matching_solana_cue(fragments, _SOLANA_VERIFIED_DRAIN_MARKERS)
                if cue is not None:
                    _push_unique(
                        verified_hijack_reasons,
                        f"Suspicious Solana drain marker ({cue}) in {sol_method} on verified origin (possible frontend hijack)",
                    )
                _push_unique(
                    unverified_block_reasons,
                    "Direct Solana sign-and-send (solana_signAndSendTransaction) blocked on unverified origin",
                )
            elif sol_method == "solana_signTransaction":
                cue = _find_matching_solana_cue(fragments, _SOLANA_VERIFIED_DRAIN_MARKERS)
                if cue is not None:
                    _push_unique(
                        verified_hijack_reasons,
                        f"Suspicious Solana drain marker ({cue}) in {sol_method} on verified origin (possible frontend hijack)",
                    )
                if _has_solana_transactions_array_gt_1(params):
                    _push_unique(
                        unverified_block_reasons,
                        "Multi-transaction Solana batch (transactions length > 1) blocked on unverified origin (solana_signTransaction)",
                    )
                else:
                    tx_cue = _find_matching_solana_cue(fragments, _SOLANA_TX_UNVERIFIED_CUES)
                    if tx_cue is not None:
                        _push_unique(
                            unverified_block_reasons,
                            f"High-risk Solana instruction cue ({tx_cue}) blocked on unverified origin (solana_signTransaction)",
                        )
                    else:
                        _push_unique(
                            solana_warnings,
                            "Unverified origin requesting solana_signTransaction; verify transaction instructions and authority changes before signing",
                        )
            elif sol_method == "solana_signMessage":
                v_cue = _find_matching_solana_cue(fragments, _SOLANA_MSG_VERIFIED_PHISHING_CUES)
                if v_cue is not None:
                    _push_unique(
                        verified_hijack_reasons,
                        f"Suspicious Solana phishing/drain cue ({v_cue}) in {sol_method} on verified origin (possible frontend hijack)",
                    )
                u_cue = _find_matching_solana_cue(fragments, _SOLANA_MSG_UNVERIFIED_CUES)
                if u_cue is not None:
                    _push_unique(
                        unverified_block_reasons,
                        f"High-risk Solana message cue ({u_cue}) blocked on unverified origin (solana_signMessage)",
                    )
                else:
                    _push_unique(
                        solana_warnings,
                        "Unverified origin requesting solana_signMessage; verify off-chain message contents before signing",
                    )

        return {
            "hard_reasons": hard_reasons,
            "unverified_block_reasons": unverified_block_reasons,
            "verified_hijack_reasons": verified_hijack_reasons,
            "bounded_warnings": bounded_warnings,
            "solana_warnings": solana_warnings,
        }

    @application.get("/health")
    def health() -> Dict[str, object]:
        val_state = _load_validator_state()
        runtime = val_state["runtime_metadata"] if val_state is not None else None
        resolved_netuid = _extract_nonneg_int(runtime, "netuid")
        if resolved_netuid is None:
            resolved_netuid = _parse_env_nonneg_int("VANTAGE_NETUID")
        payload = get_health_status(netuid=resolved_netuid)
        payload["storage"] = "sqlite-wal"
        return payload

    @application.get("/v1/network/health")
    def network_health() -> Dict[str, Any]:
        val_state = _load_validator_state()
        runtime = val_state["runtime_metadata"] if val_state is not None else None
        resolved_netuid = _extract_nonneg_int(runtime, "netuid")
        if resolved_netuid is None:
            resolved_netuid = _parse_env_nonneg_int("VANTAGE_NETUID")
        if val_state is not None:
            epoch_val = _extract_nonneg_int(runtime, "epoch_count")
            if epoch_val is None:
                epoch_val = _extract_nonneg_int(runtime, "epoch")
            miner_count = len(val_state.get("weights", {}))
            vr_count = len(val_state.get("verified_regions", {}))
            ev_count = sum(
                1
                for v in val_state.get("region_claim_status", {}).values()
                if v == "egress_verified"
            )
            mode = "persisted_local_validator"
        else:
            epoch_val = None
            miner_count = 0
            vr_count = 0
            ev_count = 0
            mode = "standby"
        return {
            "status": "ok",
            "engine": "vantage-py",
            "netuid": resolved_netuid,
            "epoch": epoch_val,
            "miner_count": miner_count,
            "verified_geo_count": vr_count,
            "egress_verified_count": ev_count,
            "execution_mode": mode,
            "production_mode": _env_truthy("VANTAGE_PRODUCTION_MODE"),
        }

    @application.post("/v1/scan")
    async def scan_url(
        req: ScanRequest,
        request: Request,
        x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    ) -> Dict[str, Any]:
        with get_conn() as auth_conn:
            key_hash, key_label, auth_mode = _validate_api_key(x_api_key, conn=auth_conn)
        client_host = _extract_client_ip(request)
        _enforce_rate_limit(
            f"{key_hash}:{client_host}",
            client_host=client_host,
            auth_mode=auth_mode,
        )
        if _synthetic_disabled() and not req.live_probe:
            raise HTTPException(
                status_code=400,
                detail="Synthetic simulation disabled; set live_probe=true",
            )
        try:
            sanitized_url, domain, stripped_params = sanitize_target_url(req.url)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        # Bucket open demo metering by client_host so rotating arbitrary X-API-Key headers
        # cannot flood api_metering rows or bypass credit limits.
        metering_key_hash = (
            _sha256_hex(f"open-demo:{client_host}")
            if auth_mode == "open_demo_metering"
            else key_hash
        )
        now_iso = _utc_now_iso()
        live_ttl_s, clean_ttl_s = _scan_cache_ttls()
        cached_age_s = 0
        cached_ttl_s = clean_ttl_s
        # Reserve 1 credit atomically before any outbound probe (eliminates TOCTOU burst bypass).
        with get_conn() as conn:
            with _immediate_txn(conn):
                metering = _charge_credit(
                    conn, metering_key_hash, key_label, now_iso, auth_mode=auth_mode
                )
                cached_row = None
                if not req.force_refresh:
                    if req.live_probe:
                        candidate = conn.execute(
                            """
                            SELECT * FROM scans
                            WHERE sanitized_url = ? AND target_region = ?
                              AND is_simulated = 0 AND execution_mode != 'synthetic_simulation'
                            ORDER BY last_seen_at DESC, id DESC LIMIT 1
                            """,
                            (sanitized_url, req.target_region),
                        ).fetchone()
                        if candidate is not None:
                            row_ttl_s = live_ttl_s if bool(candidate["is_cloaked"]) else clean_ttl_s
                            age_f = _cache_age_seconds(candidate["last_seen_at"])
                            if age_f is not None and age_f <= row_ttl_s:
                                cached_row = candidate
                                cached_age_s = max(0, int(age_f))
                                cached_ttl_s = row_ttl_s
                    else:
                        cached_row = conn.execute(
                            """
                            SELECT * FROM scans
                            WHERE sanitized_url = ? AND target_region = ?
                              AND is_simulated = 1
                            ORDER BY last_seen_at DESC, id DESC LIMIT 1
                            """,
                            (sanitized_url, req.target_region),
                        ).fetchone()
                        if cached_row is not None:
                            age_f = _cache_age_seconds(cached_row["last_seen_at"])
                            cached_age_s = max(0, int(age_f)) if age_f is not None else 0
                            cached_ttl_s = live_ttl_s if bool(cached_row["is_cloaked"]) else clean_ttl_s
                if cached_row is not None:
                    conn.execute(
                        "UPDATE scans SET scan_count = scan_count + 1 WHERE id = ?",
                        (cached_row["id"],),
                    )

            if cached_row is not None:
                cached_reg_vantage = json.loads(cached_row["regional_json"])
                consensus_meta = (
                    cached_reg_vantage.pop("_consensus", {})
                    if isinstance(cached_reg_vantage, dict)
                    else {}
                )
                resp = _format_scan_response(
                    domain=cached_row["domain"],
                    sanitized_url=cached_row["sanitized_url"],
                    stripped_params=stripped_params,
                    target_region=cached_row["target_region"],
                    is_cloaked=bool(cached_row["is_cloaked"]),
                    status_class=cached_row["status_class"],
                    cloaking_delta=float(cached_row["cloaking_delta"]),
                    risk_score=float(cached_row["risk_score"]),
                    drainer_signals=json.loads(cached_row["drainer_signals"]),
                    baseline_us_dc=json.loads(cached_row["us_dc_json"]),
                    regional_vantage=cached_reg_vantage,
                    evidence_hash=cached_row["evidence_hash"],
                    probe_source=cached_row["probe_source"],
                    cached=True,
                    metering=metering,
                    cache_age_s=cached_age_s,
                    cache_ttl_s=cached_ttl_s,
                    execution_mode=cached_row["execution_mode"],
                    multi_region_independent=bool(consensus_meta.get("multi_region_independent", False)),
                    geo_verified=bool(consensus_meta.get("geo_verified", False)),
                    challenge_nonce=consensus_meta.get("challenge_nonce"),
                    consensus_slash24_count=int(consensus_meta.get("consensus_slash24_count", 0)),
                    miner_observations_count=consensus_meta.get("miner_observations_count"),
                )
                if req.residential_relay:
                    opened_home = bool(
                        isinstance(cached_reg_vantage, dict)
                        and cached_reg_vantage.get("opened_from_home_network")
                    )
                    relay_cfg = bool(
                        os.getenv("VANTAGE_MINER_ENDPOINTS", "").strip()
                        or os.getenv("VANTAGE_MINER_BINDINGS", "").strip()
                    )
                    resp["residential_comparison"] = {
                        "requested": True,
                        "relay_configured": relay_cfg,
                        "compared_from_home_network": opened_home,
                        "consensus_slash24_count": int(consensus_meta.get("consensus_slash24_count", 0)),
                        "cloaking_delta": float(cached_row["cloaking_delta"]),
                        "status": (
                            "compared_residential_vs_datacenter"
                            if opened_home
                            else ("relay_no_residential_miner_online" if relay_cfg else "relay_not_configured")
                        ),
                    }
                return resp

        try:
            verdict = await _run_diff_probe(
                sanitized_url,
                domain,
                req.target_region,
                live_probe=req.live_probe,
            )
        except Exception:
            with get_conn() as conn:
                _refund_credit(conn, metering_key_hash, _utc_now_iso())
            raise
        probe_source_str = str(verdict["probe_source"])
        if verdict.get("execution_mode") == "validator_consensus":
            execution_mode = "validator_consensus"
            is_simulated_int = 0
        elif probe_source_str.startswith("http_prober"):
            execution_mode = "single_host_canary"
            is_simulated_int = 0
        else:
            execution_mode = "synthetic_simulation"
            is_simulated_int = 1

        reg_vantage_db = copy.deepcopy(verdict["regional_vantage"])
        if execution_mode == "validator_consensus":
            reg_vantage_db["_consensus"] = {
                "challenge_nonce": verdict.get("challenge_nonce"),
                "consensus_slash24_count": int(verdict.get("consensus_slash24_count", 0)),
                "miner_observations_count": verdict.get("miner_observations_count"),
                "multi_region_independent": bool(verdict.get("multi_region_independent", False)),
                "geo_verified": bool(verdict.get("geo_verified", False)),
            }

        try:
            with get_conn() as conn:
                with _immediate_txn(conn):
                    conn.execute(
                        """
                        INSERT INTO scans (
                            domain, sanitized_url, target_region, is_cloaked, status_class,
                            cloaking_delta, risk_score, drainer_signals, us_dc_json, regional_json,
                            evidence_hash, probe_source, is_simulated, execution_mode,
                            scan_count, first_seen_at, last_seen_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                        ON CONFLICT(sanitized_url, target_region, execution_mode) DO UPDATE SET
                            is_cloaked = excluded.is_cloaked,
                            status_class = excluded.status_class,
                            cloaking_delta = excluded.cloaking_delta,
                            risk_score = excluded.risk_score,
                            drainer_signals = excluded.drainer_signals,
                            us_dc_json = excluded.us_dc_json,
                            regional_json = excluded.regional_json,
                            evidence_hash = excluded.evidence_hash,
                            probe_source = excluded.probe_source,
                            is_simulated = excluded.is_simulated,
                            scan_count = scans.scan_count + 1,
                            last_seen_at = excluded.last_seen_at
                        """,
                        (
                            domain,
                            sanitized_url,
                            req.target_region,
                            int(bool(verdict["is_cloaked"])),
                            verdict["status_class"],
                            float(verdict["cloaking_delta"]),
                            float(verdict["risk_score"]),
                            json.dumps(verdict["drainer_signals"]),
                            json.dumps(verdict["baseline_us_dc"]),
                            json.dumps(reg_vantage_db),
                            verdict["evidence_hash"],
                            verdict["probe_source"],
                            is_simulated_int,
                            execution_mode,
                            now_iso,
                            now_iso,
                        ),
                    )
        except Exception as exc:
            try:
                with get_conn() as refund_conn:
                    _refund_credit(refund_conn, metering_key_hash, _utc_now_iso())
            except Exception:
                pass
            _logger.error("Failed to persist scan row: %s", exc)
            raise HTTPException(status_code=500, detail="Database error") from exc

        resp = _format_scan_response(
            domain=domain,
            sanitized_url=sanitized_url,
            stripped_params=stripped_params,
            target_region=req.target_region,
            is_cloaked=bool(verdict["is_cloaked"]),
            status_class=verdict["status_class"],
            cloaking_delta=float(verdict["cloaking_delta"]),
            risk_score=float(verdict["risk_score"]),
            drainer_signals=verdict["drainer_signals"],
            baseline_us_dc=verdict["baseline_us_dc"],
            regional_vantage=verdict["regional_vantage"],
            evidence_hash=verdict["evidence_hash"],
            probe_source=verdict["probe_source"],
            cached=False,
            metering=metering,
            cache_age_s=0,
            cache_ttl_s=live_ttl_s if bool(verdict["is_cloaked"]) else clean_ttl_s,
            execution_mode=execution_mode,
            multi_region_independent=bool(verdict.get("multi_region_independent", False)),
            geo_verified=bool(verdict.get("geo_verified", False)),
            challenge_nonce=verdict.get("challenge_nonce"),
            consensus_slash24_count=int(verdict.get("consensus_slash24_count", 0)),
            miner_observations_count=verdict.get("miner_observations_count"),
        )
        if req.residential_relay:
            reg_v = verdict.get("regional_vantage") or {}
            opened_home = bool(isinstance(reg_v, dict) and reg_v.get("opened_from_home_network"))
            relay_cfg = bool(
                os.getenv("VANTAGE_MINER_ENDPOINTS", "").strip()
                or os.getenv("VANTAGE_MINER_BINDINGS", "").strip()
            )
            resp["residential_comparison"] = {
                "requested": True,
                "relay_configured": relay_cfg,
                "compared_from_home_network": opened_home,
                "consensus_slash24_count": int(verdict.get("consensus_slash24_count", 0)),
                "cloaking_delta": float(verdict["cloaking_delta"]),
                "status": (
                    "compared_residential_vs_datacenter"
                    if opened_home
                    else ("relay_no_residential_miner_online" if relay_cfg else "relay_not_configured")
                ),
            }
        return resp

    @application.get("/v1/feed")
    def threat_feed(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        region: Optional[str] = Query(default=None),
        include_simulated: bool = Query(default=False),
    ) -> Dict[str, Any]:
        _enforce_read_rate_limit(request)
        if include_simulated and _synthetic_disabled():
            raise HTTPException(
                status_code=400,
                detail="Simulated feed items disabled when VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1",
            )
        params: List[Any] = []
        where_clause = "WHERE is_cloaked = 1"
        if not include_simulated:
            where_clause += " AND is_simulated = 0"
        if region is not None:
            try:
                norm_region = _normalize_region(region)
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            where_clause += " AND target_region = ?"
            params.append(norm_region)

        params.append(limit)
        with get_conn() as conn:
            rows = conn.execute(
                f"""
                SELECT domain, sanitized_url, target_region, cloaking_delta, risk_score,
                       drainer_signals, evidence_hash, probe_source, is_simulated, execution_mode,
                       scan_count, first_seen_at, last_seen_at
                FROM scans
                {where_clause}
                ORDER BY last_seen_at DESC, id DESC
                LIMIT ?
                """,
                params,
            ).fetchall()

        items = [
            {
                "domain": r["domain"],
                "sanitized_url": r["sanitized_url"],
                "target_region": r["target_region"],
                "cloaking_delta": float(r["cloaking_delta"]),
                "risk_score": float(r["risk_score"]),
                "drainer_signals": json.loads(r["drainer_signals"]),
                "evidence_hash": r["evidence_hash"],
                "probe_source": r["probe_source"],
                "is_simulated": bool(r["is_simulated"]),
                "execution_mode": r["execution_mode"],
                "feed_provenance": _row_feed_provenance(bool(r["is_simulated"]), str(r["execution_mode"])),
                "scan_count": int(r["scan_count"]),
                "first_seen_at": r["first_seen_at"],
                "last_seen_at": r["last_seen_at"],
            }
            for r in rows
        ]
        response_is_simulated = bool(items) and all(item["is_simulated"] for item in items)
        if not items:
            response_provenance = "single_host_canary"
        elif all(item["feed_provenance"] == "validator_consensus" for item in items):
            response_provenance = "validator_consensus"
        elif all(item["feed_provenance"] == "synthetic_simulation" for item in items):
            response_provenance = "synthetic_simulation"
        elif all(item["feed_provenance"] == "single_host_canary" for item in items):
            response_provenance = "single_host_canary"
        else:
            response_provenance = "mixed"
        return {
            "count": len(items),
            "items": items,
            "is_simulated": response_is_simulated,
            "include_simulated": include_simulated,
            "execution_mode": "sqlite_gateway",
            "feed_provenance": response_provenance,
        }

    @application.get("/v1/telemetry")
    def telemetry(request: Request) -> Dict[str, Any]:
        _enforce_read_rate_limit(request)
        val_state = _load_validator_state()
        if val_state is None and _synthetic_disabled():
            raise HTTPException(
                status_code=503,
                detail="Synthetic cohort fallback disabled; configure VANTAGE_VALIDATOR_STATE_PATH",
            )
        miners: List[Dict[str, Any]] = []
        tier_1_weights: List[float] = []
        tier_025_weights: List[float] = []
        validator_runtime: Optional[Dict[str, Any]] = None

        if val_state is not None:
            weights_out = val_state["weights"]
            ema_out = val_state["ema_scores"]
            validator_runtime = val_state["runtime_metadata"]
            onchain_confirmed = _is_onchain_verified(validator_runtime)
            local_tx_submitted = _has_local_weight_tx_metadata(validator_runtime)
            if onchain_confirmed:
                execution_mode = "onchain_verified"
                chain_verification_status = "rpc_verified"
            elif local_tx_submitted:
                execution_mode = "persisted_local_validator"
                chain_verification_status = "unverified_local_metadata"
            else:
                execution_mode = "persisted_local_validator"
                chain_verification_status = "offchain_local_state"
            is_simulated = False
            all_uids = sorted(
                set(weights_out) | set(ema_out) | set(val_state["miners_snapshot"]),
                key=lambda k: (0, int(k)) if k.lstrip("-").isdigit() else (1, k),
            )
            for uid_key in all_uids:
                uid_val: Any = int(uid_key) if uid_key.lstrip("-").isdigit() else uid_key
                w = round(weights_out[uid_key], 6) if uid_key in weights_out else None
                ema_val = round(ema_out[uid_key], 6) if uid_key in ema_out else None
                meta = val_state["miners_snapshot"].get(uid_key, {})
                region = str(
                    meta.get("region")
                    or val_state["verified_regions"].get(uid_key)
                    or "unobserved"
                )
                asn_tier = str(
                    meta.get("asn_tier")
                    or val_state["asn_tiers"].get(uid_key)
                    or "unobserved"
                )
                raw_mult = meta.get("tier_multiplier")
                if raw_mult is not None and not isinstance(raw_mult, bool):
                    mult: Optional[float] = float(raw_mult)
                elif asn_tier in VANTAGE_TIER_MULTIPLIERS:
                    mult = VANTAGE_TIER_MULTIPLIERS[asn_tier]
                else:
                    mult = None

                if w is not None:
                    if asn_tier in ("residential", "mobile"):
                        tier_1_weights.append(w)
                    elif asn_tier == "datacenter":
                        tier_025_weights.append(w)

                ip_prefix = meta.get("ip_prefix_hash") or val_state["observed_prefixes"].get(uid_key)
                claim_status = (
                    meta.get("region_claim_status")
                    or val_state["region_claim_status"].get(uid_key)
                    or ("verified" if uid_key in val_state["verified_regions"] else "unobserved")
                )
                raw_sybil = meta.get("sybil_factor")
                sybil_factor = (
                    round(float(raw_sybil), 4)
                    if raw_sybil is not None and not isinstance(raw_sybil, bool)
                    else None
                )
                raw_hard_gate = meta.get("hard_gate_passed")
                hard_gate_passed = bool(raw_hard_gate) if raw_hard_gate is not None else None
                raw_canary = meta.get("canary_passed")
                canary_passed = (
                    bool(raw_canary)
                    if raw_canary is not None
                    else (True if uid_key in val_state["verified_regions"] else None)
                )
                raw_latency = meta.get("latency_ms")
                latency_ms = (
                    float(raw_latency)
                    if raw_latency is not None and not isinstance(raw_latency, bool)
                    else None
                )
                raw_correctness = meta.get("correctness")
                correctness = (
                    float(raw_correctness)
                    if raw_correctness is not None and not isinstance(raw_correctness, bool)
                    else None
                )
                raw_geo = meta.get("geo_score")
                geo_score = (
                    float(raw_geo)
                    if raw_geo is not None and not isinstance(raw_geo, bool)
                    else None
                )
                raw_status = meta.get("status_class")
                status_class = str(raw_status) if raw_status is not None else "unobserved"
                network_witness = _normalize_network_witness(meta.get("network_witness"))
                raw_collusion = meta.get("collusion_factor")
                collusion_factor = (
                    round(float(raw_collusion), 4)
                    if raw_collusion is not None and not isinstance(raw_collusion, bool)
                    else None
                )

                miners.append(
                    {
                        "uid": uid_val,
                        "region": region,
                        "region_claim_status": str(claim_status),
                        "asn_tier": asn_tier,
                        "tier_multiplier": mult,
                        "ip_prefix_hash": str(ip_prefix) if ip_prefix is not None else None,
                        "sybil_factor": sybil_factor,
                        "collusion_factor": collusion_factor,
                        "false_positive": bool(meta.get("false_positive") is True),
                        "hard_gate_passed": hard_gate_passed,
                        "canary_passed": canary_passed,
                        "latency_ms": latency_ms,
                        "correctness": correctness,
                        "geo_score": geo_score,
                        "status_class": status_class,
                        "ema": ema_val,
                        "weight": w,
                        "network_witness": network_witness,
                    }
                )
        else:
            observations = [obs for _, obs in _TELEMETRY_COHORT]
            weights_by_uid = compute_epoch_weights(observations)
            sybil = compute_sybil_factors(observations)
            ema_by_uid = {
                obs.uid: round(score_response(obs, sybil[obs.uid]), 6) for obs in observations
            }
            weights_out = {str(uid): w for uid, w in weights_by_uid.items()}
            ema_out = {str(uid): e for uid, e in ema_by_uid.items()}
            execution_mode = "synthetic_cohort"
            chain_verification_status = "synthetic_non_live"
            onchain_confirmed = False
            is_simulated = True

            for region, obs in _TELEMETRY_COHORT:
                mult = VANTAGE_TIER_MULTIPLIERS.get(obs.asn_tier, 0.25)
                w = weights_by_uid[obs.uid]
                if mult >= 1.0:
                    tier_1_weights.append(w)
                else:
                    tier_025_weights.append(w)
                miners.append(
                    {
                        "uid": obs.uid,
                        "region": region,
                        "region_claim_status": "verified",
                        "asn_tier": obs.asn_tier,
                        "tier_multiplier": mult,
                        "ip_prefix_hash": obs.ip_prefix_hash or f"pref_{obs.uid}",
                        "sybil_factor": round(float(sybil[obs.uid]), 4),
                        "hard_gate_passed": w > 0.0,
                        "canary_passed": bool(obs.canary_passed),
                        "latency_ms": float(obs.latency_ms),
                        "correctness": float(obs.correctness),
                        "geo_score": float(obs.geo_score),
                        "status_class": obs.status_class if w > 0.0 else "canary_slashed",
                        "ema": ema_by_uid[obs.uid],
                        "weight": w,
                        "network_witness": None,
                    }
                )

        with get_conn() as conn:
            reg_rows = conn.execute(
                """
                SELECT target_region,
                       COUNT(*) AS unique_urls,
                       SUM(scan_count) AS total_scans,
                       SUM(is_cloaked) AS cloaked_count,
                       ROUND(AVG(cloaking_delta), 4) AS avg_cloaking_delta
                FROM scans
                WHERE is_simulated = 0
                GROUP BY target_region
                ORDER BY total_scans DESC
                """
            ).fetchall()
            sim_row = conn.execute(
                "SELECT COUNT(*) AS simulated_scan_count FROM scans WHERE is_simulated = 1"
            ).fetchone()
            credits_row = conn.execute(
                "SELECT COALESCE(SUM(credits_used), 0) AS total_credits FROM api_metering"
            ).fetchone()

        region_stats = [
            {
                "region": r["target_region"],
                "unique_urls": int(r["unique_urls"]),
                "total_scans": int(r["total_scans"] or 0),
                "cloaked_count": int(r["cloaked_count"] or 0),
                "clean_count": int(r["unique_urls"]) - int(r["cloaked_count"] or 0),
                "avg_cloaking_delta": float(r["avg_cloaking_delta"] or 0.0),
            }
            for r in reg_rows
        ]

        if val_state is not None:
            epoch_val: Optional[int] = _extract_nonneg_int(validator_runtime, "epoch_count")
            if epoch_val is None:
                epoch_val = _extract_nonneg_int(validator_runtime, "epoch")
            raw_canary_ratio = (
                validator_runtime.get("canary_ratio_pct")
                if isinstance(validator_runtime, dict)
                else None
            )
            canary_ratio_pct: Optional[float] = (
                float(raw_canary_ratio)
                if isinstance(raw_canary_ratio, (int, float))
                and not isinstance(raw_canary_ratio, bool)
                and math.isfinite(float(raw_canary_ratio))
                else None
            )
        else:
            epoch_val = 1
            canary_ratio_pct = 25.0

        payload: Dict[str, Any] = {
            "netuid": _extract_nonneg_int(validator_runtime, "netuid"),
            "block_number": _extract_nonneg_int(validator_runtime, "block_number"),
            "epoch": epoch_val,
            "canary_ratio_pct": canary_ratio_pct,
            "weights": weights_out,
            "ema": ema_out,
            "tier_multipliers": dict(VANTAGE_TIER_MULTIPLIERS),
            "tier_comparison": {
                "1.0x": {
                    "tiers": ["residential", "mobile"],
                    "miner_count": len(tier_1_weights),
                    "total_weight": round(sum(tier_1_weights), 6),
                },
                "0.25x": {
                    "tiers": ["datacenter"],
                    "miner_count": len(tier_025_weights),
                    "total_weight": round(sum(tier_025_weights), 6),
                },
            },
            "miners": miners,
            "region_stats": region_stats,
            "simulated_scan_count": int(sim_row["simulated_scan_count"]) if sim_row else 0,
            "total_api_credits_used": int(credits_row["total_credits"]) if credits_row else 0,
            "execution_mode": execution_mode,
            "onchain_confirmed": onchain_confirmed,
            "chain_synced": execution_mode == "onchain_verified",
            "chain_verification_status": chain_verification_status,
            "is_simulated": is_simulated,
            "billing_status": "demo_metering_not_billing",
        }
        if validator_runtime is not None:
            payload["validator_runtime"] = validator_runtime
            payload["mechanism"] = mechanism_telemetry(validator_runtime)
        return payload

    auto_scan_inflight: Dict[Tuple[str, str], float] = {}
    auto_scan_rate: Deque[float] = deque()

    async def _run_background_autoscan(
        sanitized_url: str,
        domain: str,
        norm_region: str,
    ) -> None:
        try:
            verdict = await _run_diff_probe(
                sanitized_url,
                domain,
                norm_region,
                live_probe=True,
            )
            probe_source_str = str(verdict.get("probe_source") or "")
            if verdict.get("execution_mode") == "validator_consensus":
                execution_mode = "validator_consensus"
                is_simulated_int = 0
            elif probe_source_str.startswith("http_prober"):
                execution_mode = "single_host_canary"
                is_simulated_int = 0
            else:
                return
            reg_vantage_db = copy.deepcopy(verdict.get("regional_vantage") or {})
            if execution_mode == "validator_consensus":
                reg_vantage_db["_consensus"] = {
                    "challenge_nonce": verdict.get("challenge_nonce"),
                    "consensus_slash24_count": int(verdict.get("consensus_slash24_count", 0)),
                    "miner_observations_count": verdict.get("miner_observations_count"),
                    "multi_region_independent": bool(verdict.get("multi_region_independent", False)),
                    "geo_verified": bool(verdict.get("geo_verified", False)),
                }
            now_iso = _utc_now_iso()
            with get_conn() as conn:
                with _immediate_txn(conn):
                    conn.execute(
                        """
                        INSERT INTO scans (
                            domain, sanitized_url, target_region, is_cloaked, status_class,
                            cloaking_delta, risk_score, drainer_signals, us_dc_json, regional_json,
                            evidence_hash, probe_source, is_simulated, execution_mode,
                            scan_count, first_seen_at, last_seen_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                        ON CONFLICT(sanitized_url, target_region, execution_mode) DO UPDATE SET
                            is_cloaked = excluded.is_cloaked,
                            status_class = excluded.status_class,
                            cloaking_delta = excluded.cloaking_delta,
                            risk_score = excluded.risk_score,
                            drainer_signals = excluded.drainer_signals,
                            us_dc_json = excluded.us_dc_json,
                            regional_json = excluded.regional_json,
                            evidence_hash = excluded.evidence_hash,
                            probe_source = excluded.probe_source,
                            is_simulated = excluded.is_simulated,
                            scan_count = scans.scan_count + 1,
                            last_seen_at = excluded.last_seen_at
                        """,
                        (
                            domain,
                            sanitized_url,
                            norm_region,
                            int(bool(verdict.get("is_cloaked"))),
                            str(verdict.get("status_class") or "CLEAN"),
                            float(verdict.get("cloaking_delta") or 0.0),
                            float(verdict.get("risk_score") or 0.0),
                            json.dumps(verdict.get("drainer_signals") or []),
                            json.dumps(verdict.get("baseline_us_dc") or {}),
                            json.dumps(reg_vantage_db),
                            str(verdict.get("evidence_hash") or ""),
                            probe_source_str,
                            is_simulated_int,
                            execution_mode,
                            now_iso,
                            now_iso,
                        ),
                    )
        except Exception as exc:
            _logger.debug("Background auto-scan skipped for %s: %s", sanitized_url, exc)

    def _maybe_enqueue_background_autoscan(
        sanitized_url: str,
        domain: str,
        norm_region: str,
    ) -> bool:
        if not sanitized_url.lower().startswith("https://"):
            return False
        has_miners = bool(
            os.getenv("VANTAGE_MINER_ENDPOINTS", "").strip()
            or os.getenv("VANTAGE_MINER_BINDINGS", "").strip()
        )
        if not has_miners:
            return False
        now_ts = time.monotonic()
        cutoff = now_ts - 60.0
        key = (sanitized_url, norm_region)
        with rate_lock:
            expired = [k for k, ts in auto_scan_inflight.items() if ts <= cutoff]
            for k in expired:
                auto_scan_inflight.pop(k, None)
            if key in auto_scan_inflight:
                return False
            while auto_scan_rate and auto_scan_rate[0] <= cutoff:
                auto_scan_rate.popleft()
            if len(auto_scan_rate) >= 30:
                return False
            auto_scan_inflight[key] = now_ts
            auto_scan_rate.append(now_ts)
        try:
            asyncio.create_task(_run_background_autoscan(sanitized_url, domain, norm_region))
            return True
        except RuntimeError:
            return False

    @application.get("/v1/check")
    async def check_url(
        request: Request,
        url: str = Query(..., min_length=1, max_length=2048),
        region: Optional[str] = Query(default=None, min_length=2, max_length=24),
        target_region: Optional[str] = Query(default=None, min_length=2, max_length=24),
        residential: bool = Query(default=False),
        compare_residential: bool = Query(default=False),
    ) -> Dict[str, Any]:
        _enforce_read_rate_limit(request)
        try:
            norm_region = _normalize_region(target_region or region or "APAC-ID")
            sanitize_target_url(url)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        with get_conn() as conn:
            res = _lookup_preclick_verdict(conn, url, norm_region)
        if not res.get("blocked"):
            onchain = await query_is_domain_flagged_safe_async(
                str(res.get("domain") or ""),
                allow_loopback_ports=_allowed_loopback_ports(),
            )
            if onchain is not None and onchain.flagged:
                delta = float(onchain.cloaking_delta_bps) / 10000.0
                res["blocked"] = True
                res["verdict"] = "BLOCKED_ONCHAIN_REGISTRY"
                res["risk_score"] = max(delta, 0.85)
                res["cloaking_delta"] = delta
                res["execution_mode"] = "onchain_evm_registry"
                res["onchain_registry"] = {
                    "flagged": onchain.flagged,
                    "latest_report_id": onchain.latest_report_id,
                    "cloaking_delta_bps": onchain.cloaking_delta_bps,
                    "timestamp": onchain.timestamp,
                    "domain_hash": onchain.domain_hash,
                }
                return res
        if res.get("verdict") == "UNKNOWN_UNSCANNED":
            if _maybe_enqueue_background_autoscan(
                str(res.get("sanitized_url") or ""),
                str(res.get("domain") or ""),
                norm_region,
            ):
                res["auto_scan_queued"] = True
        if residential or compare_residential:
            has_miners = bool(
                os.getenv("VANTAGE_MINER_ENDPOINTS", "").strip()
                or os.getenv("VANTAGE_MINER_BINDINGS", "").strip()
            )
            from_home = res.get("execution_mode") == "validator_consensus" and bool(res.get("cached"))
            queued = bool(res.get("auto_scan_queued"))
            res["residential_comparison"] = {
                "requested": True,
                "region": norm_region,
                "relay_configured": has_miners,
                "compared_from_home_network": from_home,
                "auto_scan_queued": queued,
                "status": (
                    "compared_from_home_network"
                    if from_home
                    else (
                        "residential_autoscan_queued"
                        if queued
                        else ("relay_awaiting_residential_observation" if has_miners else "relay_not_configured")
                    )
                ),
            }
        return res

    async def _maybe_run_eth_call_simulation(method: str, params: Any) -> Dict[str, Any]:
        default_static: Dict[str, Any] = {"mode": "static_only", "reverted": False}
        sim_url = os.getenv("VANTAGE_SIMULATION_RPC_URL", "").strip()
        fail_closed = _env_truthy("VANTAGE_SIMULATION_FAIL_CLOSED")
        method_low = method.strip().lower()
        if not sim_url or method_low not in ("eth_sendtransaction", "wallet_sendcalls"):
            return default_static

        call_objs_raw: List[Dict[str, Any]] = []
        if method_low == "eth_sendtransaction":
            tx_obj = (
                params[0]
                if isinstance(params, list) and params and isinstance(params[0], dict)
                else (params if isinstance(params, dict) else None)
            )
            if tx_obj is not None:
                call_objs_raw.append(tx_obj)
        else:
            p_list = params if isinstance(params, list) else ([params] if isinstance(params, dict) else [])
            for item in p_list:
                if isinstance(item, dict) and isinstance(item.get("calls"), list):
                    for c in item["calls"][:16]:
                        if isinstance(c, dict):
                            call_objs_raw.append(c)
        if not call_objs_raw:
            return default_static
        prober = _import_optional(("subnet.prober.http_prober", "http_prober"))
        if prober is None or not hasattr(prober, "validate_public_host_async"):
            return {
                "mode": "static_only",
                "reverted": False,
                "fail_closed": fail_closed,
                "error": "simulation_rpc_blocked_by_ssrf_policy",
            }
        try:
            pinned_ips = await prober.validate_public_host_async(
                sim_url,
                allow_loopback_ports=_allowed_loopback_ports(),
            )
            if not pinned_ips:
                raise ValueError("no pinned IP")
        except Exception:
            return {
                "mode": "static_only",
                "reverted": False,
                "fail_closed": fail_closed,
                "error": "simulation_rpc_blocked_by_ssrf_policy",
            }

        parsed = urlsplit(sim_url)
        pinned_url = prober._pin_url(parsed, pinned_ips[0])
        host_header = parsed.netloc
        req_headers = {"Host": host_header, "Content-Type": "application/json"}
        extensions: Dict[str, Any] = {}
        if parsed.scheme.lower() == "https" and parsed.hostname:
            extensions["sni_hostname"] = parsed.hostname.encode("ascii")

        try:
            import httpx

            started = time.monotonic()
            last_ret: Optional[str] = None
            async with httpx.AsyncClient(
                trust_env=False,
                follow_redirects=False,
                timeout=SIMULATION_RPC_TIMEOUT_S,
            ) as sim_client:
                for idx_c, tx_obj in enumerate(call_objs_raw):
                    call_obj: Dict[str, str] = {}
                    for field in ("from", "to", "data", "input", "value", "gas"):
                        val = tx_obj.get(field)
                        if isinstance(val, str):
                            key = "data" if (field == "input" and "data" not in call_obj) else field
                            call_obj[key] = val
                    async with sim_client.stream(
                        "POST",
                        pinned_url,
                        json={
                            "jsonrpc": "2.0",
                            "id": idx_c + 1,
                            "method": "eth_call",
                            "params": [call_obj, "latest"],
                        },
                        headers=req_headers,
                        extensions=extensions or None,
                    ) as sim_resp:
                        chunks = bytearray()
                        async for chunk in sim_resp.aiter_bytes():
                            if len(chunks) + len(chunk) > SIMULATION_RPC_MAX_BYTES:
                                return {
                                    "mode": "upstream_eth_call",
                                    "reverted": False,
                                    "fail_closed": fail_closed,
                                    "error": "upstream_rpc_response_too_large",
                                }
                            chunks.extend(chunk)
                    try:
                        parsed_body = json.loads(bytes(chunks).decode("utf-8"))
                    except (ValueError, UnicodeDecodeError):
                        return {
                            "mode": "upstream_eth_call",
                            "reverted": False,
                            "fail_closed": fail_closed,
                            "latency_ms": round((time.monotonic() - started) * 1000.0, 2),
                            "error": "upstream_rpc_invalid_json",
                        }
                    if isinstance(parsed_body, dict) and parsed_body.get("error") is not None:
                        err_obj = parsed_body.get("error")
                        err_msg = (
                            str(err_obj.get("message") or "execution reverted")[:160]
                            if isinstance(err_obj, dict)
                            else str(err_obj)[:160]
                        )
                        out_rev: Dict[str, Any] = {
                            "mode": "upstream_eth_call",
                            "reverted": True,
                            "error_message": err_msg,
                            "latency_ms": round((time.monotonic() - started) * 1000.0, 2),
                        }
                        if method_low == "wallet_sendcalls":
                            out_rev["failed_call_index"] = idx_c
                        return out_rev
                    ret_val = parsed_body.get("result") if isinstance(parsed_body, dict) else None
                    last_ret = str(ret_val)[:138] if isinstance(ret_val, str) else None
            latency_ms = round((time.monotonic() - started) * 1000.0, 2)
        except Exception:
            return {
                "mode": "upstream_eth_call",
                "reverted": False,
                "fail_closed": fail_closed,
                "error": "upstream_rpc_unavailable",
            }

        out_ok: Dict[str, Any] = {
            "mode": "upstream_eth_call",
            "reverted": False,
            "return_data": last_ret,
            "latency_ms": latency_ms,
        }
        if method_low == "wallet_sendcalls":
            out_ok["calls_simulated"] = len(call_objs_raw)
        return out_ok

    @application.post("/v1/rpc")
    @application.post("/v1/guard")
    async def rpc_guard(req: RpcGuardRequest, request: Request) -> Dict[str, Any]:
        _enforce_read_rate_limit(request)
        reasons: List[str] = []
        warnings: List[str] = []
        registry_commitment: Optional[Dict[str, Any]] = None
        effective_region = req.target_region or req.region or "APAC-ID"
        origin_is_verified_https = False
        origin_is_clean_https = False

        origin_str = (req.origin or "").strip()
        origin_lower = origin_str.lower()
        is_https_origin = origin_lower.startswith("https://")
        if origin_str and (origin_lower.startswith("http://") or is_https_origin):
            try:
                with get_conn() as conn:
                    origin_check = _lookup_preclick_verdict(conn, origin_str, effective_region)
                if origin_check["blocked"]:
                    if origin_check["verdict"] == "BLOCKED_CLOAKED_DRAINER":
                        sol_method = _canonical_solana_method(req.method)
                        if sol_method is not None:
                            reasons.append(
                                f"Origin flagged as cloaked drainer ({origin_check['domain']}) for Solana {sol_method}"
                            )
                        else:
                            reasons.append(f"Origin flagged as cloaked drainer ({origin_check['domain']})")
                    elif origin_check["punycode_homograph"]:
                        reasons.append(f"Origin uses punycode homograph ({origin_check['domain']})")
                    registry_commitment = origin_check["registry_commitment"]
                else:
                    onchain = await query_is_domain_flagged_safe_async(
                        str(origin_check.get("domain") or ""),
                        allow_loopback_ports=_allowed_loopback_ports(),
                    )
                    if onchain is not None and onchain.flagged:
                        reasons.append(
                            f"Origin flagged onchain in VantageThreatRegistry ({origin_check['domain']})"
                        )
                        registry_commitment = {
                            "flagged": onchain.flagged,
                            "latest_report_id": onchain.latest_report_id,
                            "cloaking_delta_bps": onchain.cloaking_delta_bps,
                            "timestamp": onchain.timestamp,
                            "domain_hash": onchain.domain_hash,
                        }
                    elif is_https_origin and not origin_check.get("punycode_homograph"):
                        if _is_verified_defi_origin(str(origin_check.get("domain") or "")):
                            origin_is_verified_https = True
                        else:
                            origin_is_clean_https = True
            except ValueError:
                reasons.append("Malformed HTTP origin URL")

        inspection = _inspect_rpc_payload_detailed(req.method, req.params)
        solana_warnings: List[str] = []
        for msg in inspection["hard_reasons"]:
            if msg not in reasons:
                reasons.append(msg)

        if origin_is_verified_https:
            for msg in inspection["verified_hijack_reasons"]:
                if msg not in reasons:
                    reasons.append(msg)
            for msg in inspection["unverified_block_reasons"] + inspection["bounded_warnings"]:
                if msg not in warnings:
                    warnings.append(msg)
        elif origin_is_clean_https:
            for msg in inspection["unverified_block_reasons"]:
                if msg not in reasons:
                    reasons.append(msg)
            for msg in inspection["bounded_warnings"]:
                if msg not in warnings:
                    warnings.append(msg)
            for msg in inspection["solana_warnings"]:
                if msg not in solana_warnings:
                    solana_warnings.append(msg)
        else:
            for msg in inspection["unverified_block_reasons"] + inspection["bounded_warnings"]:
                if msg not in reasons:
                    reasons.append(msg)
            for msg in inspection["solana_warnings"]:
                if msg not in solana_warnings:
                    solana_warnings.append(msg)

        tier0 = simulate_tier0_local(
            method=req.method,
            params=req.params,
            origin=req.origin,
            claimed_intent=req.claimed_intent,
            known_counterparties=req.known_counterparties,
        )
        if tier0["intent_mismatch"]["detected"] and tier0["intent_mismatch"]["summary"] not in reasons:
            reasons.append(tier0["intent_mismatch"]["summary"])
        if tier0["domainless_firewall"]["address_poisoning_detected"]:
            poison_msg = (
                "Address poisoning lookalike detected matching counterparty "
                f"{tier0['domainless_firewall']['matched_counterparty'] or 'unknown'}"
            )
            if poison_msg not in reasons:
                reasons.append(poison_msg)

        zktls_attestation_meta = (
            {
                "verified": bool(registry_commitment is not None),
                "format_version": "vantage.tlsn.presentation.v1",
                "pbqc_max_regional_rtt_ms": 25.0,
                "max_presentation_bytes": 32768,
            }
            if registry_commitment is not None
            else None
        )

        simulation = await _maybe_run_eth_call_simulation(req.method, req.params)
        if simulation.get("reverted") is True and SIMULATION_REVERT_MSG not in reasons:
            reasons.append(SIMULATION_REVERT_MSG)
        if simulation.get("fail_closed") is True and simulation.get("error"):
            fc_msg = f"Upstream eth_call simulation unavailable (fail-closed): {simulation['error']}"
            if fc_msg not in reasons:
                reasons.append(fc_msg)

        tier0_fields = {
            "state_diff": tier0["state_diff"],
            "intent_mismatch": tier0["intent_mismatch"],
            "domainless_firewall": tier0["domainless_firewall"],
            "tier_executed": tier0["tier_executed"],
            "zktls_attestation": zktls_attestation_meta,
        }

        if reasons:
            return {
                "jsonrpc": "2.0",
                "id": req.id,
                "allowed": False,
                "blocked": True,
                "verdict": "BLOCKED",
                "error": {
                    "code": -32000,
                    "message": f"Vantage Pre-Click Guard: {'; '.join(reasons)}",
                },
                "reasons": reasons,
                "registry_commitment": registry_commitment,
                "simulation": simulation,
                **tier0_fields,
            }

        if origin_is_verified_https:
            return {
                "jsonrpc": "2.0",
                "id": req.id,
                "allowed": True,
                "blocked": False,
                "verdict": "SAFE_PASS_VERIFIED_ORIGIN",
                "reasons": [],
                "warnings": warnings,
                "simulation": simulation,
                **tier0_fields,
            }

        if solana_warnings:
            return {
                "jsonrpc": "2.0",
                "id": req.id,
                "allowed": True,
                "blocked": False,
                "verdict": "WARNING",
                "reasons": [],
                "warnings": solana_warnings,
                "simulation": simulation,
                **tier0_fields,
            }

        if origin_is_clean_https and warnings:
            return {
                "jsonrpc": "2.0",
                "id": req.id,
                "allowed": True,
                "blocked": False,
                "verdict": "SAFE_PASS_BOUNDED_APPROVAL",
                "reasons": [],
                "warnings": warnings,
                "simulation": simulation,
                **tier0_fields,
            }

        return {
            "jsonrpc": "2.0",
            "id": req.id,
            "allowed": True,
            "blocked": False,
            "verdict": "SAFE_PASS",
            "reasons": [],
            "simulation": simulation,
            **tier0_fields,
        }

    @application.post("/v1/simulate")
    def simulate_incentives(req: SimulateRequest, request: Request) -> Dict[str, Any]:
        _enforce_read_rate_limit(request)
        if not math.isfinite(req.alpha):
            raise HTTPException(status_code=422, detail="alpha must be finite")
        seen_uids: set[int] = set()
        observations: List[MinerObservation] = []
        for row in req.miners:
            if row.uid in seen_uids:
                raise HTTPException(status_code=422, detail=f"Duplicate miner uid: {row.uid}")
            if not all(
                math.isfinite(v)
                for v in (
                    row.correctness,
                    row.geo_score,
                    row.consensus_score,
                    row.discovery_novelty,
                    row.evidence_quality,
                    row.latency_ms,
                    row.max_latency_ms,
                )
            ):
                raise HTTPException(status_code=422, detail="Miner metric must be finite")
            seen_uids.add(row.uid)
            observations.append(
                MinerObservation(
                    uid=row.uid,
                    correctness=row.correctness,
                    geo_score=row.geo_score,
                    consensus_score=row.consensus_score,
                    discovery_novelty=row.discovery_novelty,
                    evidence_quality=row.evidence_quality,
                    latency_ms=row.latency_ms,
                    evidence_valid=row.evidence_valid,
                    canary_passed=row.canary_passed,
                    asn_tier=row.asn_tier,
                    ip_prefix_hash=row.ip_prefix_hash,
                    dom_hash=row.dom_hash,
                    status_class=row.status_class,
                    max_latency_ms=row.max_latency_ms,
                    region=row.region,
                )
            )

        prev_ema: Optional[Dict[int, float]] = None
        if req.previous_ema is not None:
            prev_ema = {}
            for k, v in req.previous_ema.items():
                try:
                    val = float(v)
                    if not math.isfinite(val):
                        raise ValueError("non-finite")
                    prev_ema[int(k)] = val
                except (TypeError, ValueError) as exc:
                    raise HTTPException(status_code=422, detail=f"Invalid previous_ema key/value: {k}") from exc

        sybil_factors = compute_sybil_factors(observations)
        consensus_scores = compute_consensus_scores(observations)
        raw_scores: Dict[int, float] = {
            obs.uid: score_response(
                dc_replace(obs, consensus_score=consensus_scores[obs.uid]),
                sybil_factor=sybil_factors[obs.uid],
            )
            for obs in observations
        }
        weights = compute_epoch_weights(observations, previous_ema=prev_ema, alpha=req.alpha)
        ordered_uids = [obs.uid for obs in observations]
        u16_list = _normalise_weight_vector([weights.get(uid, 0.0) for uid in ordered_uids])
        u16_weights = {str(uid): q for uid, q in zip(ordered_uids, u16_list)}

        return {
            "miner_count": len(observations),
            "raw_scores": {str(uid): round(raw_scores[uid], 6) for uid in ordered_uids},
            "sybil_factors": {str(uid): round(sybil_factors[uid], 6) for uid in ordered_uids},
            "consensus_scores": {str(uid): round(consensus_scores[uid], 6) for uid in ordered_uids},
            "normalized_weights": {str(uid): round(weights.get(uid, 0.0), 6) for uid in ordered_uids},
            "u16_weights": u16_weights,
            "u16_sum": sum(u16_list),
            "miners": [
                {
                    "uid": obs.uid,
                    "asn_tier": obs.asn_tier,
                    "region": obs.region,
                    "ip_prefix_hash": obs.ip_prefix_hash,
                    "hard_gate_passed": passes_hard_gate(obs),
                    "raw_score": round(raw_scores[obs.uid], 6),
                    "sybil_factor": round(sybil_factors[obs.uid], 6),
                    "consensus_score": round(consensus_scores[obs.uid], 6),
                    "normalized_weight": round(weights.get(obs.uid, 0.0), 6),
                    "u16_weight": u16_weights[str(obs.uid)],
                }
                for obs in observations
            ],
        }

    @application.get("/v1/economics")
    def economics(request: Request) -> Dict[str, Any]:
        _enforce_read_rate_limit(request)
        return get_pricing_telemetry()

    @application.post("/v1/keys")
    def create_demo_key(
        request: Request,
        req: Optional[DemoKeyRequest] = Body(default=None),
        x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
        x_admin_api_key: Optional[str] = Header(default=None, alias="X-Admin-API-Key"),
    ) -> Dict[str, Any]:
        _require_key_issuance_auth(x_api_key, x_admin_api_key)
        raw_limit = os.getenv("VANTAGE_KEY_ISSUE_RATE_LIMIT_PER_MIN", "10").strip()
        try:
            issue_limit = int(raw_limit)
        except ValueError:
            issue_limit = 10
        if issue_limit > 0:
            client_host = _extract_client_ip(request)
            now_ts = time.monotonic()
            cutoff = now_ts - 60.0
            issue_bucket_key = f"key_issue:{client_host}"
            with rate_lock:
                existing = _prune_and_check_bucket(
                    rate_buckets, issue_bucket_key, issue_limit, now_ts, cutoff
                )
                _record_bucket(rate_buckets, issue_bucket_key, existing, now_ts)

        raw_key = f"vtk_demo_{secrets.token_hex(12)}"
        key_hash = _sha256_hex(raw_key)
        key_label = _sanitize_key_label(req.label if req is not None else None)
        now_iso = _utc_now_iso()

        with get_conn() as conn:
            with _immediate_txn(conn):
                conn.execute(
                    """
                    INSERT INTO api_metering (
                        api_key_hash, key_label, credits_limit, credits_used, last_used_at, is_issued
                    )
                    VALUES (?, ?, ?, 0, ?, 1)
                    """,
                    (key_hash, key_label, DEFAULT_API_CREDITS, now_iso),
                )

        return {
            "api_key": raw_key,
            "key_prefix": raw_key[:13],
            "key_label": key_label,
            "credits": DEFAULT_API_CREDITS,
            "credits_limit": DEFAULT_API_CREDITS,
            "credits_used": 0,
            "credits_remaining": DEFAULT_API_CREDITS,
            "auth_mode": "issued_demo_key",
            "billing_status": "demo_metering_not_billing",
            "billing_note": "demo_metering_not_billing",
            "created_at": now_iso,
        }

    @application.get("/v1/keys/me")
    def get_my_key(
        request: Request,
        x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    ) -> Dict[str, Any]:
        _enforce_read_rate_limit(request)
        if x_api_key is None:
            raise HTTPException(status_code=401, detail="X-API-Key header required")
        key = x_api_key.strip()
        if not key or len(key) > 128 or any(ord(ch) < 32 for ch in key):
            raise HTTPException(status_code=400, detail="Invalid X-API-Key header")

        raw_allowlist = os.getenv("VANTAGE_API_KEYS", "").strip()
        allowed_keys = (
            [k.strip() for k in raw_allowlist.split(",") if k.strip()] if raw_allowlist else []
        )
        key_hash = _sha256_hex(key)

        with get_conn() as conn:
            row = conn.execute(
                """
                SELECT key_label, credits_limit, credits_used, last_used_at, is_issued
                FROM api_metering
                WHERE api_key_hash = ?
                """,
                (key_hash,),
            ).fetchone()

        in_allowlist = bool(
            allowed_keys and any(hmac.compare_digest(key, candidate) for candidate in allowed_keys)
        )
        if in_allowlist:
            resolved_mode = "allowlist_api_key"
            resolved_label = f"{key[:4]}...{key[-4:]}" if len(key) > 8 else "key_***"
        elif row is not None and int(row["is_issued"]) == 1:
            resolved_mode = "issued_demo_key"
            resolved_label = str(row["key_label"])
        else:
            raise HTTPException(status_code=401, detail="Invalid API key")

        credits_limit = int(row["credits_limit"]) if row is not None else DEFAULT_API_CREDITS
        credits_used = int(row["credits_used"]) if row is not None else 0
        last_used_at = str(row["last_used_at"]) if row is not None else None

        return {
            "authenticated": True,
            "key_label": resolved_label,
            "auth_mode": resolved_mode,
            "credits_limit": credits_limit,
            "credits_used": credits_used,
            "credits_remaining": max(0, credits_limit - credits_used),
            "billing_status": "demo_metering_not_billing",
            "billing_note": "demo_metering_not_billing",
            "last_used_at": last_used_at,
        }

    def _build_db_merkle_records(conn: sqlite3.Connection, epoch: int) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        rows = conn.execute(
            """
            SELECT domain, target_region, is_cloaked, risk_score, evidence_hash
            FROM scans
            WHERE is_simulated = 0
            ORDER BY last_seen_at DESC, id DESC
            LIMIT 128
            """
        ).fetchall()
        seen_leaves: set[bytes] = set()
        records: List[Dict[str, Any]] = []
        meta: List[Dict[str, Any]] = []
        for row in rows:
            domain = str(row["domain"])
            region = str(row["target_region"]).upper()
            ev_hash = str(row["evidence_hash"] or "")
            verdict_code = (
                VERDICT_MALICIOUS
                if bool(row["is_cloaked"])
                else (VERDICT_SUSPICIOUS if float(row["risk_score"]) >= 0.35 else VERDICT_BENIGN)
            )
            dh = "0x" + compute_domain_hash(domain).hex()
            commitment = "0x" + keccak256_hex(
                f"vantage.tlsn.scan.v1|{domain}|{ev_hash}|{region}".encode("utf-8")
            )
            leaf = compute_threat_leaf(dh, commitment, region, verdict_code, epoch)
            if leaf in seen_leaves:
                continue
            seen_leaves.add(leaf)
            records.append(
                {
                    "domain_hash": dh,
                    "presentation_commitment": commitment,
                    "region": region,
                    "verdict": verdict_code,
                }
            )
            meta.append(
                {
                    "domain": domain,
                    "domain_hash": dh,
                    "presentation_commitment": commitment,
                    "region": region,
                    "verdict": verdict_code,
                }
            )
        return records, meta

    @application.get("/v1/merkle/latest")
    def get_merkle_latest(
        request: Request,
        epoch: int = Query(default=1, ge=1),
    ) -> Dict[str, Any]:
        _enforce_read_rate_limit(request)
        with get_conn() as conn:
            records, meta = _build_db_merkle_records(conn, epoch)
        if not records:
            return {
                "epoch": epoch,
                "root": None,
                "leaf_count": 0,
                "records": [],
                "tree_layout": "openzeppelin_standard_merkle_tree_v1",
                "registry_version": "VantageThreatRegistry.v3",
            }
        batch = build_epoch_batch(records, epoch)
        return {
            "epoch": batch["epoch"],
            "root": batch["root"],
            "leaf_count": batch["leaf_count"],
            "records": [
                {**m, "leaf": p["leaf"], "proof_depth": len(p["proof"])}
                for m, p in zip(meta, batch["proofs"])
            ],
            "tree_layout": "openzeppelin_standard_merkle_tree_v1",
            "registry_version": "VantageThreatRegistry.v3",
        }

    @application.post("/v1/merkle/proof")
    def post_merkle_proof(req: MerkleProofRequest, request: Request) -> Dict[str, Any]:
        _enforce_read_rate_limit(request)
        # Mode 1: Direct proof verification against caller-supplied root and proof
        if req.root and req.proof is not None:
            dh = req.domain_hash or (
                "0x" + compute_domain_hash(req.domain).hex() if req.domain else None
            )
            if not dh or not req.presentation_commitment or not req.region or req.verdict is None:
                raise HTTPException(
                    status_code=422,
                    detail="domain/domain_hash, presentation_commitment, region, and verdict required with root+proof",
                )
            try:
                leaf = compute_threat_leaf(
                    dh, req.presentation_commitment, req.region, int(req.verdict), req.epoch
                )
                verified = verify_threat_proof(req.root, leaf, req.proof)
                calldata = encode_verify_threat_call(
                    req.epoch,
                    dh,
                    req.presentation_commitment,
                    req.region,
                    int(req.verdict),
                    req.proof,
                )
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            return {
                "verified": verified,
                "epoch": req.epoch,
                "root": req.root,
                "leaf": "0x" + leaf.hex(),
                "proof": req.proof,
                "verify_threat_calldata": "0x" + calldata.hex(),
            }

        # Mode 2: Build epoch batch from caller records or live SQLite verified scans
        records: List[Dict[str, Any]] = []
        if req.records:
            for item in req.records:
                dh = item.get("domain_hash")
                if not dh and item.get("domain"):
                    dh = "0x" + compute_domain_hash(str(item["domain"])).hex()
                records.append(
                    {
                        "domain_hash": dh,
                        "presentation_commitment": item["presentation_commitment"],
                        "region": item["region"],
                        "verdict": int(item.get("verdict", VERDICT_MALICIOUS)),
                    }
                )
        else:
            with get_conn() as conn:
                records, _ = _build_db_merkle_records(conn, req.epoch)
        if not records:
            raise HTTPException(status_code=404, detail="No threat records available for epoch Merkle tree")

        try:
            batch = build_epoch_batch(records, req.epoch)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        target_dh = req.domain_hash or (
            "0x" + compute_domain_hash(req.domain).hex() if req.domain else None
        )
        idx = 0
        if target_dh:
            matches = [
                i for i, rec in enumerate(records)
                if str(rec["domain_hash"]).lower() == str(target_dh).lower()
            ]
            if not matches:
                raise HTTPException(status_code=404, detail="Requested domain not found in epoch batch")
            idx = matches[0]
        rec = records[idx]
        proof_entry = batch["proofs"][idx]
        verified = verify_threat_proof(batch["root"], proof_entry["leaf"], proof_entry["proof"])
        calldata = encode_verify_threat_call(
            req.epoch,
            rec["domain_hash"],
            rec["presentation_commitment"],
            rec["region"],
            rec["verdict"],
            proof_entry["proof"],
        )
        return {
            "verified": verified,
            "epoch": req.epoch,
            "root": batch["root"],
            "leaf_count": batch["leaf_count"],
            "leaf": proof_entry["leaf"],
            "proof": proof_entry["proof"],
            "record": rec,
            "verify_threat_calldata": "0x" + calldata.hex(),
        }

    @application.post("/v1/sandbox")
    async def sandbox_evaluate(req: SandboxRequest, request: Request) -> Dict[str, Any]:
        _enforce_read_rate_limit(request)
        raw_payload = req.html_or_js.strip()
        html_doc = (
            raw_payload
            if ("<script" in raw_payload.lower() or "<html" in raw_payload.lower())
            else f"<!doctype html><html><body><script>{raw_payload}</script></body></html>"
        )
        html_analysis = analyze_html(html_doc)
        js_analysis = analyze_script_js(raw_payload)
        signals = list(dict.fromkeys([*html_analysis.signals, *js_analysis.signals]))
        sim_method = (req.method or "").strip()
        if not sim_method:
            lower_all = f"{' '.join(signals)} {raw_payload}".lower()
            if "solana" in lower_all or "setauthority" in lower_all:
                sim_method = "solana_signAllTransactions"
            elif "permit2" in lower_all or "seaport" in lower_all or "0x30f28b7a" in lower_all or "0xfb0f3ee1" in lower_all:
                sim_method = "eth_signTypedData_v4"
            else:
                sim_method = "eth_sendTransaction"
        tier0 = simulate_tier0_local(
            method=sim_method,
            params=req.params,
            origin=req.url,
            claimed_intent=req.claimed_intent or "Interact with dApp",
        )
        is_cloaked = bool(html_analysis.is_malicious or js_analysis.is_malicious or tier0.get("blocked"))
        risk_score = max(
            float(html_analysis.risk_score),
            float(js_analysis.risk_score),
            float(tier0.get("risk_score", 0.0)),
        )
        return {
            "ok": True,
            "engine": "vantage-py",
            "target_url": req.url,
            "target_region": req.target_region,
            "is_cloaked": is_cloaked,
            "verdict": "CLOAKED_DRAINER" if is_cloaked else "CLEAN_CONSISTENT",
            "cloaking_delta": round(max(0.85, risk_score), 4) if is_cloaked else 0.0,
            "risk_score": round(min(1.0, risk_score), 4),
            "drainer_signals": signals,
            "deterministic_simulation": tier0,
        }

    @application.post("/mcp")
    async def mcp_jsonrpc_endpoint(request: Request) -> Dict[str, Any]:
        _enforce_read_rate_limit(request)
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > MAX_MCP_BODY_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail=f"MCP request body exceeds {MAX_MCP_BODY_BYTES} byte limit",
                    )
            except ValueError:
                raise HTTPException(status_code=400, detail="Invalid Content-Length header")

        chunks: List[bytes] = []
        total_bytes = 0
        async for chunk in request.stream():
            total_bytes += len(chunk)
            if total_bytes > MAX_MCP_BODY_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail=f"MCP request body exceeds {MAX_MCP_BODY_BYTES} byte limit",
                )
            chunks.append(chunk)

        raw_body = b"".join(chunks)
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            }

        resp = handle_mcp_request(payload, db_path=resolved_db)
        if resp is None:
            return {
                "jsonrpc": "2.0",
                "id": payload.get("id") if isinstance(payload, dict) else None,
                "result": {"accepted": True},
            }
        return resp

    return application


app = create_app()
