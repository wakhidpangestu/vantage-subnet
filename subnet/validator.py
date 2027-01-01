"""Validator core for Bittensor v11 / HTTP probing, challenge binding, canary verification, and EMA pruning."""

import asyncio
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import hashlib
import hmac
import inspect
import ipaddress
import json
import logging
import math
import os
from pathlib import Path
import re
import secrets
import sqlite3
import tempfile
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlsplit, urlunsplit
import uuid

import httpx

from subnet import reward as reward_mod
from subnet.asn_verifier import classify_miner_asn_tier, is_globally_routable_ip
from subnet.detector.drainer_parser import (
    analyze_html,
    analyze_phishing_lure_html,
    analyze_script_js,
    compute_cloaking_delta,
    is_symmetric_static_web3_surface,
    has_volatile_markup,
    is_verified_defi_origin,
)
from subnet.discovery_baseline import DiscoveryBaseline, grade_finding, left_the_site
from subnet.early_warning import apply_pool, load_credits, save_reveals
from subnet.ed25519_pure import verify_ed25519_pk_hex
from subnet.miner import fetch_url_compat
from subnet.prober.browser_prober import MUTATING_RPC_METHODS
from subnet.auth import sign_btauth_request, sign_request
from subnet.canary import (
    ALLOWED_REGIONS,
    canary_beacon_token,
    canary_expected_verdict,
    kit_canary_base,
    new_slug,
    parse_canary_url_pool,
    per_miner_canary_url,
    pick_canary_base_url,
)
from subnet.protocol import (
    HAS_BITTENSOR,
    SPEC_VERSION,
    VantageProbeSynapse,
    bt,
    compute_evidence_hash,
    verify_synapse_signature,
)
from subnet.pqc_bridge import (
    CTX_WITNESS_V1 as PQC_CTX_WITNESS_V1,
    domain_bind_ed25519_msg as pqc_domain_bind_ed25519_msg,
    verify_hybrid_signature,
)
from subnet.sim_ground_truth import simulate_rpc_calls_ground_truth
from subnet.reward import MinerObservation
from subnet.round_log import build_round_log, write_round_log
from subnet import tlsn_witness

VALID_STATUS_CLASSES = frozenset({"clean", "cloaked_malicious", "phishing_risk", "waf_blocked"})
# Verdicts that accuse a target. Flagging a verified benign or decoy target with one of these is a
# false positive (reward.FALSE_POSITIVE_TRUST_PENALTY).
MALICIOUS_VERDICTS = frozenset({"cloaked_malicious", "phishing_risk"})
VERDICT_CLASSES = MALICIOUS_VERDICTS | {"clean"}
MAX_COLLUSION_HISTORY = 64
VALID_CLEAN_HTTP_STATUS = frozenset({200, 301, 302, 304})
VALID_WAF_HTTP_STATUS = frozenset({403, 429, 503})


@dataclass(frozen=True)
class MinerEndpointBinding:
    uid: int
    endpoint: str
    expected_hotkey: Optional[str] = None
_EXECUTABLE_HTML_RE = re.compile(r"<script\b|\bon[a-z]+\s*=", re.IGNORECASE)
_EVIDENCE_BASELINE_MAX_CHARS = 65536
MAX_MINER_HTTP_BODY_BYTES = 512 * 1024
MAX_EVIDENCE_HTML_CHARS = 65536
# Tier-2 TLSNotary witnesses (values match the Rust validator).
TLSN_MAX_AGE_S = 600
TLSN_MISSING_EVIDENCE_QUALITY = 0.5
MAX_EXTERNAL_SCRIPT_EVIDENCE_VALIDATOR_CHARS = 32768
MAX_EXTERNAL_SCRIPT_EVIDENCE_VALIDATOR_BYTES = 131072
MAX_EXTERNAL_SCRIPT_URLS = 32
MAX_RPC_CALLS = 64
MAX_DRAINER_SIGNALS = 32
MAX_REDIRECT_CHAIN = 16
MAX_RESULT_DEPTH = 8
MAX_WITNESS_AGE_S = 300.0
MAX_ISSUED_CHALLENGES = 512
# Leads kept in the state file for a person to review (BaseValidator._datacenter_redirects).
MAX_DATACENTER_REDIRECTS = 100
MAX_UNVERIFIED_RPC_CLAIMS = 512
# Bound on the per-domain cooldown map so a long-running validator cannot grow it without limit.
MAX_LAST_PROBED = 10_000
# Bounded parallel fan-out to miners (one in-flight signed request per miner, never retried).
MAX_PARALLEL_MINER_QUERIES = 64
# A miner that returns a *signed* answer to a canary without the canary's beacon (it claimed a
# successful fetch it did not do) is provably fabricating. Its (uid, hotkey) is held at the canary
# reset for this many epochs; a new hotkey on the UID clears it.
CANARY_FABRICATION_PENALTY_EPOCHS = 50
# The public canary counter moves once in this many epochs, never on the canary round itself.
CANARY_COUNTER_EPOCHS = 24

C_FIBER_KM_PER_MS = 200.0
FIBER_MEANDER_FACTOR = 1.35
RESIDENTIAL_JITTER_BUDGET_MS = 45.0
SUPERLUMINAL_TOLERANCE = 0.95
EARTH_RADIUS_KM = 6371.0
MAX_RTT_CLOCK_SKEW_MS = 60_000
MAX_RTT_AGE_MS = 600_000

KNOWN_REGIONS: Tuple[Tuple[str, str, float, float, float], ...] = (
    ("anchor-apac-id", "APAC-ID", -6.21, 106.85, 350.0),
    ("anchor-apac-sg", "APAC-SG", 1.35, 103.82, 150.0),
    ("anchor-apac-vn", "APAC-VN", 10.82, 106.63, 350.0),
    ("anchor-eu-de", "EU-DE", 50.11, 8.68, 400.0),
    ("anchor-eu-gb", "EU-GB", 51.51, -0.13, 250.0),
    ("anchor-us-dc", "US-DC", 38.90, -77.04, 400.0),
    ("anchor-us-east", "US-EAST", 39.04, -77.49, 450.0),
    ("anchor-latam-br", "LATAM-BR", -23.55, -46.63, 500.0),
)


def lookup_anchor_coord(anchor_or_region: str) -> Optional[Dict[str, Any]]:
    key = (anchor_or_region or "").strip().lower()
    for aid, reg, lat, lon, _ in KNOWN_REGIONS:
        if key == aid.lower() or key == reg.lower():
            return {"anchor_id": aid, "region": reg, "lat": lat, "lon": lon}
    return None


def lookup_region_centroid(region: str) -> Optional[Dict[str, Any]]:
    key = (region or "").strip().lower()
    for _, reg, lat, lon, rad in KNOWN_REGIONS:
        if key == reg.lower():
            return {
                "region": reg,
                "centroid_lat": lat,
                "centroid_lon": lon,
                "radius_km": rad,
            }
    return None


def _macro_region(region: str) -> str:
    trimmed = (region or "").strip()
    return trimmed.split("-", 1)[0].upper() if trimmed else ""


def has_anchor_for_macro_region(region: str) -> bool:
    target_macro = _macro_region(region)
    return bool(target_macro) and any(
        _macro_region(reg) == target_macro for _, reg, _, _, _ in KNOWN_REGIONS
    )


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    lat1_r, lon1_r = math.radians(lat1), math.radians(lon1)
    lat2_r, lon2_r = math.radians(lat2), math.radians(lon2)
    dlat = lat2_r - lat1_r
    dlon = lon2_r - lon1_r
    a = (math.sin(dlat / 2.0) ** 2) + math.cos(lat1_r) * math.cos(lat2_r) * (math.sin(dlon / 2.0) ** 2)
    c = 2.0 * math.asin(math.sqrt(min(1.0, max(0.0, a))))
    return EARTH_RADIUS_KM * c


def _round_3(val: float) -> float:
    if not math.isfinite(val):
        return 0.0
    r = round(val, 3)
    return 0.0 if r == 0.0 else r


def evaluate_relativistic_rtt(
    anchor: Dict[str, Any],
    claimed: Dict[str, Any],
    observed_rtt_ms: float,
) -> Dict[str, Any]:
    """Evaluate PBQC relativistic RTT bounds matching Rust vantage_core::geo_rtt."""
    lat1 = float(anchor["lat"])
    lon1 = float(anchor["lon"])
    lat2 = float(claimed["centroid_lat"])
    lon2 = float(claimed["centroid_lon"])
    rad_km = float(claimed["radius_km"])
    if (
        not math.isfinite(observed_rtt_ms)
        or observed_rtt_ms < 0.0
        or not all(math.isfinite(x) for x in (lat1, lon1, lat2, lon2, rad_km))
        or rad_km < 0.0
    ):
        return {
            "passed": False,
            "min_physical_rtt_ms": 0.0,
            "max_regional_rtt_ms": 0.0,
            "implied_max_radius_km": 0.0,
            "relay_suspected": False,
            "confidence": 0.0,
            "reason": "invalid_rtt_measurement",
        }

    d_km = haversine_km(lat1, lon1, lat2, lon2)
    min_physical_rtt_ms = _round_3((2.0 * max(0.0, d_km - rad_km)) / C_FIBER_KM_PER_MS)
    max_regional_rtt_ms = _round_3(
        (2.0 * (d_km + rad_km) * FIBER_MEANDER_FACTOR) / C_FIBER_KM_PER_MS
        + RESIDENTIAL_JITTER_BUDGET_MS
    )
    implied_max_radius_km = _round_3((observed_rtt_ms * C_FIBER_KM_PER_MS) / 2.0)

    if observed_rtt_ms < min_physical_rtt_ms * SUPERLUMINAL_TOLERANCE:
        return {
            "passed": False,
            "min_physical_rtt_ms": min_physical_rtt_ms,
            "max_regional_rtt_ms": max_regional_rtt_ms,
            "implied_max_radius_km": implied_max_radius_km,
            "relay_suspected": False,
            "confidence": 0.0,
            "reason": "superluminal_rtt_violation",
        }

    same_macro = _macro_region(str(anchor["region"])) == _macro_region(str(claimed["region"]))
    if (same_macro or d_km <= 3500.0) and observed_rtt_ms > max_regional_rtt_ms:
        return {
            "passed": False,
            "min_physical_rtt_ms": min_physical_rtt_ms,
            "max_regional_rtt_ms": max_regional_rtt_ms,
            "implied_max_radius_km": implied_max_radius_km,
            "relay_suspected": True,
            "confidence": 0.40,
            "reason": "cross_continent_relay_suspected",
        }

    if not same_macro and d_km > 3500.0:
        if observed_rtt_ms > max_regional_rtt_ms:
            return {
                "passed": False,
                "min_physical_rtt_ms": min_physical_rtt_ms,
                "max_regional_rtt_ms": max_regional_rtt_ms,
                "implied_max_radius_km": implied_max_radius_km,
                "relay_suspected": True,
                "confidence": 0.40,
                "reason": "cross_continent_relay_suspected",
            }
        if has_anchor_for_macro_region(str(claimed["region"])):
            return {
                "passed": False,
                "min_physical_rtt_ms": min_physical_rtt_ms,
                "max_regional_rtt_ms": max_regional_rtt_ms,
                "implied_max_radius_km": implied_max_radius_km,
                "relay_suspected": True,
                "confidence": 0.25,
                "reason": "cross_macro_anchor_insufficient_for_region_proof",
            }

    return {
        "passed": True,
        "min_physical_rtt_ms": min_physical_rtt_ms,
        "max_regional_rtt_ms": max_regional_rtt_ms,
        "implied_max_radius_km": implied_max_radius_km,
        "relay_suspected": False,
        "confidence": 1.0,
        "reason": "rtt_within_light_cone",
    }


CTX_WITNESS_V1 = PQC_CTX_WITNESS_V1


def domain_bind_ed25519_msg(msg: bytes, ctx: bytes = CTX_WITNESS_V1) -> bytes:
    """Domain-bind an Ed25519 payload matching Rust vantage_core::pqc::domain_bind_ed25519_msg."""
    return pqc_domain_bind_ed25519_msg(msg, ctx)


def canonical_rtt_attestation_bytes(attestation: Dict[str, Any]) -> bytes:
    """Serialize an RTT attestation dict into canonical UTF-8 JSON bytes matching Rust."""
    return json.dumps(
        attestation, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def verify_rtt_attestation(
    attestation: Dict[str, Any],
    *,
    signature: Optional[str] = None,
    ed25519_signature: Optional[str] = None,
    hybrid_ed25519_signature: Optional[str] = None,
    hybrid_signature: Optional[Dict[str, Any]] = None,
    witness_secret: Optional[bytes | str] = None,
    witness_ed25519_pk_hex: Optional[str] = None,
    witness_hybrid_pubkey: Optional[Dict[str, Any]] = None,
    strict_hybrid_pqc: bool = False,
    rust_bin: Optional[str] = None,
) -> bool:
    """Verify hybrid Ed25519 + ML-DSA-65, Ed25519, or HMAC signature over canonical RTT attestation bytes."""
    msg = canonical_rtt_attestation_bytes(attestation)
    if isinstance(witness_hybrid_pubkey, dict) and witness_hybrid_pubkey.get("mldsa65_pk_hex"):
        if not isinstance(hybrid_signature, dict):
            return False
        return verify_hybrid_signature(
            witness_hybrid_pubkey,
            msg,
            hybrid_signature,
            ctx=CTX_WITNESS_V1,
            require_full_mldsa65=strict_hybrid_pqc,
            rust_bin=rust_bin,
        )
    if strict_hybrid_pqc:
        return False
    if witness_ed25519_pk_hex:
        pk_hex = witness_ed25519_pk_hex.strip()
        if hybrid_ed25519_signature is not None:
            sig_h = hybrid_ed25519_signature.strip()
            return bool(sig_h) and verify_ed25519_pk_hex(
                pk_hex, domain_bind_ed25519_msg(msg, CTX_WITNESS_V1), sig_h
            )
        sig_to_check = (ed25519_signature or signature or "").strip()
        return bool(sig_to_check) and verify_ed25519_pk_hex(
            pk_hex, msg, sig_to_check
        )
    if witness_secret is not None and signature:
        sec_bytes = (
            witness_secret.encode("utf-8")
            if isinstance(witness_secret, str)
            else bytes(witness_secret)
        )
        if sec_bytes:
            expected = hmac.new(sec_bytes, msg, hashlib.sha256).hexdigest()
            return hmac.compare_digest(expected, signature.strip())
    return False


class RttReplayCache:
    """Bounded TTL cache rejecting replayed (anchor_id, nonce) RTT attestations."""

    def __init__(self, max_entries: int = 4096, ttl_ms: int = MAX_RTT_AGE_MS) -> None:
        self.max_entries = max(1, int(max_entries))
        self.ttl_ms = max(1, int(ttl_ms))
        self._entries: "OrderedDict[Tuple[str, str], int]" = OrderedDict()

    def check_and_consume(
        self,
        anchor_id: str,
        nonce: str,
        now_ms: Optional[int] = None,
    ) -> bool:
        key = (anchor_id.strip(), nonce.strip())
        if not key[0] or not key[1]:
            return False
        ts_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
        cutoff = ts_ms - self.ttl_ms
        expired = [k for k, seen_ms in self._entries.items() if seen_ms < cutoff]
        for k in expired:
            self._entries.pop(k, None)
        if key in self._entries:
            return False
        while len(self._entries) >= self.max_entries:
            self._entries.popitem(last=False)
        self._entries[key] = ts_ms
        return True


_SENSITIVE_FEED_QUERY_PARAMS = frozenset(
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


def _sanitize_url_for_feed(raw_url: str) -> Tuple[str, str]:
    """Normalize target URL (IDNA host, default port strip, sensitive query strip)."""
    parts = urlsplit(raw_url.strip())
    scheme = (parts.scheme or "http").lower()
    host = (parts.hostname or "").rstrip(".").encode("idna").decode("ascii").lower()
    formatted_host = f"[{host}]" if ":" in host else host
    port = parts.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    netloc = f"{formatted_host}:{port}" if port else formatted_host
    path = parts.path or "/"
    kept_params = [
        (k, v)
        for k, v in parse_qsl(parts.query, keep_blank_values=True)
        if k.lower() not in _SENSITIVE_FEED_QUERY_PARAMS
    ]
    sanitized = urlunsplit((scheme, netloc, path, urlencode(kept_params, doseq=True), ""))
    return sanitized, host


def _normalise_weight_vector(weights: list[float], *, scale: int = 65535) -> list[int]:
    """Convert float weights to a normalised u16 vector.

    A weight must never be promoted from ~0 to a non-zero value just because rounding clamps it
    to 1: that silently grants stake. Weights that are below half a unit are left as 0, the rest
    are scaled so the vector sums to `scale`.
    """
    cleaned: list[float] = []
    for w in weights:
        try:
            wf = float(w)
        except (TypeError, ValueError):
            wf = 0.0
        cleaned.append(max(0.0, wf) if math.isfinite(wf) else 0.0)
    total = sum(cleaned)
    if total <= 0.0:
        return [0 for _ in cleaned]
    raw = [w / total * scale for w in cleaned]
    eligible = [i for i, val in enumerate(raw) if val >= 0.5]
    if not eligible:
        eligible = [max(range(len(raw)), key=lambda i: raw[i])]
    eligible_set = set(eligible)
    eff = [w if i in eligible_set else 0.0 for i, w in enumerate(cleaned)]
    eff_total = sum(eff)
    if eff_total <= 0.0:
        return [0 for _ in cleaned]
    eff_raw = [w / eff_total * scale for w in eff]
    floors = [int(value) if i in eligible_set else 0 for i, value in enumerate(eff_raw)]
    remainder = scale - sum(floors)
    # Distribute the rounding remainder strictly among eligible indices by largest fractional part.
    order = sorted(eligible, key=lambda i: (eff_raw[i] - floors[i], eff_raw[i]), reverse=True)
    for k in range(max(0, remainder)):
        floors[order[k % len(order)]] += 1
    return [min(scale, max(0, value)) for value in floors]


def _extract_reveal_round(tx_res: Any) -> Optional[int]:
    """Extract drand reveal_round from a Bittensor v11 CRv3 ExtrinsicResult or mock response."""
    raw = getattr(tx_res, "reveal_round", None)
    if raw is None:
        for attr in ("data", "extras"):
            mapping = getattr(tx_res, attr, None)
            if isinstance(mapping, dict) and mapping.get("reveal_round") is not None:
                raw = mapping.get("reveal_round")
                break
    if raw is None or isinstance(raw, bool):
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def _extract_block_number(tx_res: Any, runtime_metadata: Dict[str, Any]) -> Optional[int]:
    """Extract block_number from ExtrinsicResult, extrinsic_id ('block-idx'), or runtime_metadata."""
    raw = getattr(tx_res, "block_number", None)
    if raw is None:
        data = getattr(tx_res, "data", None)
        if isinstance(data, dict):
            raw = data.get("block_number")
    if raw is None:
        ext_id = getattr(tx_res, "extrinsic_id", None) or getattr(tx_res, "extrinsic_hash", None)
        if isinstance(ext_id, str) and "-" in ext_id:
            head = ext_id.split("-", 1)[0].strip()
            if head.isdigit():
                raw = int(head)
    if raw is None:
        raw = runtime_metadata.get("block_number")
    if raw is None or isinstance(raw, bool):
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


class _Crv3UnsupportedError(RuntimeError):
    """Raised when the active Bittensor client exposes no CRv3 commit interface."""


def _is_commit_reveal_error(msg: str) -> bool:
    low = (msg or "").lower()
    return any(tok in low for tok in ("commit/reveal", "commit_reveal", "commitreveal", "commit-reveal"))


def _submit_crv3_timelocked_weights(
    *,
    subtensor: Any,
    wallet: Any,
    netuid: int,
    nonzero_weights: Dict[int, float],
    network: str = "test",
) -> Tuple[Any, Optional[int]]:
    """Encrypt and submit validator weights via Bittensor v11 CRv3 timelocked commit."""
    if bt is None:
        raise _Crv3UnsupportedError("bittensor is not installed")

    dests = sorted(int(uid) for uid in nonzero_weights)
    values = [float(nonzero_weights[uid]) for uid in dests]

    # Only the SDK intent builds the timelocked payload correctly. Subtensor decrypts a
    # timelocked commit at its drand reveal round and SCALE-decodes it as
    # `WeightsTlockPayload { hotkey, uids, values, version_key }`; a hand-built payload passes
    # the commit extrinsic and then fails to decode at reveal, silently dropping the weights.
    commit_intent_cls = getattr(bt, "CommitWeights", None)
    if commit_intent_cls is None or not hasattr(subtensor, "execute"):
        raise _Crv3UnsupportedError(
            "commit_reveal_weights_enabled is True, but Bittensor client lacks CRv3 commit API"
        )
    intent = commit_intent_cls(
        netuid=int(netuid), uids=dests, weights=values, version_key=SPEC_VERSION
    )
    tx_res = subtensor.execute(intent, wallet)
    if hasattr(tx_res, "raise_for_failure"):
        tx_res.raise_for_failure()
    elif getattr(tx_res, "success", True) is False:
        raise RuntimeError(str(getattr(tx_res, "error", "CommitWeights failed")))
    return tx_res, _extract_reveal_round(tx_res)


def _submit_set_weights_v11(
    *,
    subtensor: Any,
    wallet: Any,
    netuid: int,
    nonzero_weights: Dict[int, float],
) -> Tuple[Any, Optional[int]]:
    """Submit weights with ``client.execute(bt.SetWeights(..., version_key=SPEC_VERSION), wallet)``.

    ``bt.SetWeights`` conforms the vector to the subnet hyperparameters and auto-selects plain
    ``set_weights`` or a timelocked commit when commit-reveal is on. No private SDK helpers and
    no top-level module-level weight helper.
    """
    if bt is None:
        raise RuntimeError("bittensor v11+ is not installed")
    set_intent_cls = getattr(bt, "SetWeights", None)
    if set_intent_cls is None or not hasattr(subtensor, "execute"):
        raise RuntimeError("bittensor v11 client with bt.SetWeights intent is required")
    dests = sorted(int(uid) for uid in nonzero_weights)
    values = [float(nonzero_weights[uid]) for uid in dests]
    intent = set_intent_cls(netuid=int(netuid), uids=dests, weights=values, version_key=SPEC_VERSION)
    tx_res = subtensor.execute(intent, wallet)
    if hasattr(tx_res, "raise_for_failure"):
        tx_res.raise_for_failure()
    elif getattr(tx_res, "success", True) is False:
        raise RuntimeError(str(getattr(tx_res, "error", "SetWeights failed")))
    return tx_res, _extract_reveal_round(tx_res)


def _resolve_inclusion_status(
    *,
    subtensor: Any,
    tx_res: Any,
    block_hash: Optional[str],
    wait_seconds: float = 0.0,
) -> Dict[str, Any]:
    """Report whether a weight extrinsic was merely submitted, included, or finalised.

    `submitted` from the client means the call was accepted for broadcast. It is not proof that
    the chain included or finalised it. Callers must be able to tell those apart.
    """
    result: Dict[str, Any] = {
        "status": "submitted",
        "submitted": True,
        "included": False,
        "finalized": False,
        "detail": "",
    }
    if getattr(tx_res, "success", None) is False:
        result.update(status="failed", submitted=False,
                      detail=str(getattr(tx_res, "error", "") or ""))
        return result

    if not block_hash:
        result["detail"] = "no block hash returned; inclusion unknown"
        return result

    result["included"] = True
    result["status"] = "included"
    result["detail"] = "block hash present"

    # If the client exposes a finality check, use it; never assume finality.
    checker = None
    for name in ("is_finalized", "is_finalized_block", "block_is_finalized"):
        candidate = getattr(subtensor, name, None)
        if callable(candidate):
            checker = candidate
            break
    if checker is None:
        result["detail"] = "included; no finality API available on this client"
        return result

    try:
        finalized = bool(checker(block_hash))
    except Exception:
        return result
    if finalized:
        result["finalized"] = True
        result["status"] = "finalized"
        result["detail"] = "finalised on chain"
    return result


def _safe_http_status(result_map: Dict[str, Any]) -> int:
    raw = result_map.get("status_code", 0)
    if isinstance(raw, bool) or raw is None:
        return 0
    try:
        return int(raw)
    except (TypeError, ValueError):
        return 0


def _exceeds_depth(obj: Any, max_depth: int = MAX_RESULT_DEPTH, depth: int = 0) -> bool:
    if depth > max_depth:
        return True
    if isinstance(obj, dict):
        return any(_exceeds_depth(v, max_depth=max_depth, depth=depth + 1) for v in obj.values())
    if isinstance(obj, (list, tuple)):
        return any(_exceeds_depth(v, max_depth=max_depth, depth=depth + 1) for v in obj)
    return False


def _external_script_evidence_within_bounds(ext_s: str) -> bool:
    return (
        len(ext_s) <= MAX_EXTERNAL_SCRIPT_EVIDENCE_VALIDATOR_CHARS
        and len(ext_s.encode("utf-8", errors="replace")) <= MAX_EXTERNAL_SCRIPT_EVIDENCE_VALIDATOR_BYTES
    )


def _external_script_urls_match(
    target_url: str,
    html_scripts: Sequence[str],
    claimed_urls: Any,
) -> bool:
    if not isinstance(claimed_urls, list) or not claimed_urls or len(claimed_urls) > MAX_EXTERNAL_SCRIPT_URLS:
        return False
    if not html_scripts:
        return False
    listed: List[str] = []
    for item in claimed_urls:
        if not isinstance(item, str) or not item.strip():
            return False
        listed.append(item.strip())
    base = (target_url or "").strip()
    normalized_html: List[Tuple[str, str, Any]] = []
    for raw_src in html_scripts:
        raw_trimmed = (raw_src or "").strip()
        if not raw_trimmed:
            continue
        resolved = urljoin(base, raw_trimmed) if base else ""
        resolved_parts = urlsplit(resolved) if resolved else None
        normalized_html.append((raw_trimmed, resolved, resolved_parts))
    if not normalized_html:
        return False

    def _matches_any(claimed: str) -> bool:
        try:
            claimed_parts = urlsplit(claimed)
        except Exception:
            claimed_parts = None
        for raw_trimmed, resolved, resolved_parts in normalized_html:
            if claimed == raw_trimmed:
                return True
            if resolved:
                if claimed == resolved:
                    return True
                if resolved_parts is not None and claimed_parts == resolved_parts:
                    return True
        return False

    return all(_matches_any(claimed) for claimed in listed)


def _result_payload_within_bounds(resp: VantageProbeSynapse, result_map: Dict[str, Any]) -> bool:
    """Enforce bounded incoming payload structure before expensive parsing."""
    if _exceeds_depth(result_map):
        return False
    evidence_html = result_map.get("evidence_html")
    if evidence_html is not None:
        if not isinstance(evidence_html, str) or len(evidence_html) > MAX_EVIDENCE_HTML_CHARS:
            return False
    ext_script_ev = result_map.get("external_script_evidence")
    if ext_script_ev is not None:
        if not isinstance(ext_script_ev, str) or not _external_script_evidence_within_bounds(ext_script_ev):
            return False
    ext_script_urls = result_map.get("external_script_urls")
    if ext_script_urls is not None:
        if (
            not isinstance(ext_script_urls, list)
            or len(ext_script_urls) > MAX_EXTERNAL_SCRIPT_URLS
            or any(not isinstance(u, str) for u in ext_script_urls)
        ):
            return False
    raw_signals = resp.drainer_signals
    if not isinstance(raw_signals, list) or len(raw_signals) > MAX_DRAINER_SIGNALS:
        return False
    raw_rpc = result_map.get("rpc_calls")
    if raw_rpc is not None and (not isinstance(raw_rpc, list) or len(raw_rpc) > MAX_RPC_CALLS):
        return False
    raw_redirects = result_map.get("redirect_chain")
    if raw_redirects is not None and (not isinstance(raw_redirects, list) or len(raw_redirects) > MAX_REDIRECT_CHAIN):
        return False
    return True


def _canonical_witness_bytes(payload: Dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_egress_witness(
    *,
    uid: int,
    hotkey: str,
    nonce: str,
    egress_ip: str,
    observed_at_ts: Optional[float] = None,
    witness_secret: Optional[bytes | str] = None,
    witness_keypair: Any = None,
    blinded_prefix_nullifier: Optional[str] = None,
) -> Dict[str, Any]:
    """Create a cryptographic attestation from an independent regional egress witness."""
    norm_ip = str(ipaddress.ip_address(egress_ip.strip()))
    ts = float(time.time() if observed_at_ts is None else observed_at_ts)
    body: Dict[str, Any] = {
        "uid": int(uid),
        "hotkey": (hotkey or "").strip(),
        "nonce": (nonce or "").strip(),
        "egress_ip": norm_ip,
        "observed_at_ts": ts,
    }
    if blinded_prefix_nullifier is not None:
        body["blinded_prefix_nullifier"] = str(blinded_prefix_nullifier)
    msg = _canonical_witness_bytes(body)
    if witness_keypair is not None:
        raw_sig = witness_keypair.sign(msg)
        sig_hex = raw_sig.hex() if isinstance(raw_sig, (bytes, bytearray)) else str(raw_sig)
        return {**body, "sig_scheme": "keypair", "signature": sig_hex}
    if witness_secret is None:
        raise ValueError("witness_secret or witness_keypair is required")
    sec_bytes = witness_secret.encode("utf-8") if isinstance(witness_secret, str) else bytes(witness_secret)
    sig_hex = hmac.new(sec_bytes, msg, hashlib.sha256).hexdigest()
    return {**body, "sig_scheme": "hmac", "signature": sig_hex}


def verify_egress_witness(
    attestation: Any,
    *,
    uid: int,
    expected_hotkey: Optional[str],
    nonce: str,
    witness_secret: Optional[bytes | str] = None,
    witness_keypair: Any = None,
    max_age_s: float = MAX_WITNESS_AGE_S,
) -> Optional[str]:
    """Verify cryptographic witness attestation; return normalized egress IP or None."""
    if not isinstance(attestation, dict):
        return None
    if witness_secret is None and witness_keypair is None:
        return None
    try:
        att_uid = int(attestation.get("uid"))
        att_ip = str(ipaddress.ip_address(str(attestation.get("egress_ip", "")).strip()))
        att_ts = float(attestation.get("observed_at_ts"))
    except (TypeError, ValueError):
        return None
    if att_uid != int(uid):
        return None
    att_nonce = str(attestation.get("nonce") or "").strip()
    if not nonce or att_nonce != nonce.strip():
        return None
    att_hotkey = str(attestation.get("hotkey") or "").strip()
    if expected_hotkey and att_hotkey != expected_hotkey.strip():
        return None
    now_ts = time.time()
    if abs(now_ts - att_ts) > max_age_s:
        return None

    sig_val = attestation.get("signature")
    if not isinstance(sig_val, str) or not sig_val:
        return None
    scheme = attestation.get("sig_scheme")
    verify_body: Dict[str, Any] = {
        "uid": att_uid,
        "hotkey": att_hotkey,
        "nonce": att_nonce,
        "egress_ip": att_ip,
        "observed_at_ts": att_ts,
    }
    if attestation.get("blinded_prefix_nullifier") is not None:
        verify_body["blinded_prefix_nullifier"] = str(attestation["blinded_prefix_nullifier"])
    msg = _canonical_witness_bytes(verify_body)
    if scheme == "keypair" and witness_keypair is not None:
        try:
            sig_bytes = bytes.fromhex(sig_val)
            if bool(witness_keypair.verify(msg, sig_bytes)):
                return att_ip
        except Exception:
            return None
    elif scheme == "hmac" and witness_secret is not None:
        sec_bytes = witness_secret.encode("utf-8") if isinstance(witness_secret, str) else bytes(witness_secret)
        expected_sig = hmac.new(sec_bytes, msg, hashlib.sha256).hexdigest()
        if hmac.compare_digest(sig_val, expected_sig):
            return att_ip
    return None


def sign_runtime_witness(
    *,
    task_id: str,
    nonce: str,
    uid: int,
    dom_hash: str,
    rpc_calls: List[Dict[str, Any]],
    witness_secret: Optional[bytes | str] = None,
    witness_keypair: Any = None,
) -> Dict[str, Any]:
    """Sign trusted sandbox runtime RPC instrumentation output bound to a probe challenge."""
    body = {
        "task_id": str(task_id),
        "nonce": str(nonce),
        "uid": int(uid),
        "dom_hash": str(dom_hash),
        "rpc_calls": list(rpc_calls),
    }
    msg = _canonical_witness_bytes(body)
    if witness_keypair is not None:
        raw_sig = witness_keypair.sign(msg)
        sig_hex = raw_sig.hex() if isinstance(raw_sig, (bytes, bytearray)) else str(raw_sig)
        return {**body, "sig_scheme": "keypair", "signature": sig_hex}
    if witness_secret is None:
        raise ValueError("witness_secret or witness_keypair is required")
    sec_bytes = witness_secret.encode("utf-8") if isinstance(witness_secret, str) else bytes(witness_secret)
    sig_hex = hmac.new(sec_bytes, msg, hashlib.sha256).hexdigest()
    return {**body, "sig_scheme": "hmac", "signature": sig_hex}


def verify_runtime_witness(
    resp: VantageProbeSynapse,
    result_map: Dict[str, Any],
    *,
    witness_secret: Optional[bytes | str] = None,
    witness_keypair: Any = None,
    witness_pubkeys: Optional[Dict[str, str]] = None,
    witness_hybrid_pubkeys: Optional[Dict[str, Any]] = None,
    strict_hybrid_pqc: bool = False,
    rust_bin: Optional[str] = None,
) -> bool:
    """Verify cryptographic runtime RPC witness binding task_id, nonce, uid, dom_hash, and rpc_calls.

    Supports ``hybrid-ed25519-mldsa65`` (with full Ed25519 + NIST FIPS 204 ML-DSA-65 verification
    via ``vantage verify-hybrid`` when full hybrid pubkeys or ``strict_hybrid_pqc`` are active),
    as well as ``keypair``/``ed25519`` and ``hmac`` in non-strict mode.
    """
    if (
        witness_secret is None
        and witness_keypair is None
        and not witness_pubkeys
        and not witness_hybrid_pubkeys
    ):
        return False
    att = result_map.get("runtime_witness_attestation")
    if not isinstance(att, dict):
        return False
    raw_rpc = result_map.get("rpc_calls")
    if not isinstance(raw_rpc, list) or not raw_rpc:
        return False
    if att.get("task_id") != resp.task_id or att.get("nonce") != resp.nonce:
        return False
    if att.get("uid") != resp.miner_uid or att.get("dom_hash") != resp.dom_hash:
        return False
    if att.get("rpc_calls") != raw_rpc:
        return False
    msg = _canonical_witness_bytes(
        {
            "task_id": str(resp.task_id),
            "nonce": str(resp.nonce),
            "uid": int(resp.miner_uid) if resp.miner_uid is not None else -1,
            "dom_hash": str(resp.dom_hash),
            "rpc_calls": list(raw_rpc),
        }
    )
    scheme = att.get("sig_scheme")

    def _collect_hybrid_pks() -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        if isinstance(witness_hybrid_pubkeys, dict):
            for val in witness_hybrid_pubkeys.values():
                if isinstance(val, dict) and str(val.get("mldsa65_pk_hex") or "").strip():
                    out.append(val)
        return out

    def _collect_ed25519_pks() -> List[str]:
        pks: List[str] = []
        for mapping in (witness_pubkeys, witness_hybrid_pubkeys):
            if not isinstance(mapping, dict):
                continue
            for val in mapping.values():
                if isinstance(val, str) and val.strip():
                    pks.append(val.strip())
                elif isinstance(val, dict):
                    ed_hex = val.get("ed25519_pk_hex")
                    if isinstance(ed_hex, str) and ed_hex.strip():
                        pks.append(ed_hex.strip())
        return pks

    if scheme == "hybrid-ed25519-mldsa65":
        hsig = att.get("hybrid_signature")
        if not isinstance(hsig, dict):
            return False
        hybrid_pks = _collect_hybrid_pks()
        if strict_hybrid_pqc:
            if not hybrid_pks:
                return False
            return any(
                verify_hybrid_signature(
                    hpk,
                    msg,
                    hsig,
                    ctx=CTX_WITNESS_V1,
                    require_full_mldsa65=True,
                    rust_bin=rust_bin,
                )
                for hpk in hybrid_pks
            )
        if hybrid_pks:
            return any(
                verify_hybrid_signature(
                    hpk,
                    msg,
                    hsig,
                    ctx=CTX_WITNESS_V1,
                    require_full_mldsa65=False,
                    rust_bin=rust_bin,
                )
                for hpk in hybrid_pks
            )
        ed_sig_hex = hsig.get("ed25519_sig_hex")
        if not isinstance(ed_sig_hex, str) or not ed_sig_hex.strip():
            return False
        bound_msg = domain_bind_ed25519_msg(msg, CTX_WITNESS_V1)
        if witness_keypair is not None:
            try:
                if bool(witness_keypair.verify(bound_msg, bytes.fromhex(ed_sig_hex.strip()))):
                    return True
            except Exception:
                pass
        for pk_hex in _collect_ed25519_pks():
            if verify_ed25519_pk_hex(pk_hex, bound_msg, ed_sig_hex.strip()):
                return True
        return False

    if strict_hybrid_pqc:
        return False

    sig_val = att.get("signature")
    if not isinstance(sig_val, str) or not sig_val:
        return False
    if scheme in ("keypair", "ed25519"):
        if witness_keypair is not None:
            try:
                if bool(witness_keypair.verify(msg, bytes.fromhex(sig_val))):
                    return True
            except Exception:
                pass
        for pk_hex in _collect_ed25519_pks():
            if verify_ed25519_pk_hex(pk_hex, msg, sig_val.strip()):
                return True
        return False
    if scheme == "hmac" and witness_secret is not None:
        sec_bytes = witness_secret.encode("utf-8") if isinstance(witness_secret, str) else bytes(witness_secret)
        expected_sig = hmac.new(sec_bytes, msg, hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig_val, expected_sig)
    return False


def _extract_validated_rpc_signals(
    evidence_html: str,
    result_map: Dict[str, Any],
    script_count: int,
) -> Tuple[bool, List[str]]:
    """Validate rpc_calls structure and extract mutating RPC signals when HTML has script surface."""
    raw_rpc = result_map.get("rpc_calls")
    if raw_rpc is None:
        return True, []
    if not isinstance(raw_rpc, list):
        return False, []
    has_exec_surface = script_count > 0 or bool(_EXECUTABLE_HTML_RE.search(evidence_html))
    signals: List[str] = []
    for call in raw_rpc:
        if not isinstance(call, dict):
            return False, []
        method = call.get("method")
        if not isinstance(method, str) or not method.strip():
            return False, []
        clean_method = method.strip()
        if clean_method in MUTATING_RPC_METHODS or clean_method.startswith("eth_signTypedData"):
            if not has_exec_surface:
                return False, []
            if clean_method not in signals:
                signals.append(clean_method)
    return True, signals


def normalize_target_host(target_url: str) -> str:
    """Normalize target URL host via IDNA punycode, lowercase, port strip, and trailing-dot strip."""
    if not isinstance(target_url, str):
        raise TypeError("target_url must be a str")
    raw = target_url.strip()
    if not raw:
        raise ValueError("target_url must not be empty")

    parsed = urlparse(raw if "://" in raw else f"http://{raw}")
    host = (parsed.hostname or "").strip().rstrip(".").lower()
    if not host:
        raise ValueError(f"Invalid target_url host: {target_url!r}")

    try:
        return host.encode("idna").decode("ascii").rstrip(".").lower()
    except UnicodeError as exc:
        raise ValueError(f"Invalid IDNA host in target_url: {target_url!r}") from exc


def compute_ip_prefix_hash(ip_addr: str) -> str:
    """Compute truncated SHA-256 hash of a /24 (IPv4) or /48 (IPv6) egress prefix."""
    addr = ipaddress.ip_address(ip_addr.strip())
    prefix_len = 24 if addr.version == 4 else 48
    network = ipaddress.ip_network(f"{addr}/{prefix_len}", strict=False)
    return hashlib.sha256(str(network).encode("utf-8")).hexdigest()[:16]


def _normalize_ip_str(value: Any) -> Optional[str]:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def _strict_tier2_evidence_ok(
    issued_probe_tier: str,
    result_map: Dict[str, Any],
    *,
    strict_tier2: bool,
    disable_synthetic_evidence: bool,
) -> bool:
    """Enforce real Tier-2 browser execution and reject synthetic fixtures in strict mode."""
    sandbox_mode = str(result_map.get("sandbox_mode") or "").strip().lower()
    probe_backend = str(result_map.get("probe_backend") or "").strip().lower()
    exec_mode = str(result_map.get("execution_mode") or "").strip().lower()
    if disable_synthetic_evidence:
        if (
            sandbox_mode in {"fixture", "fixture_rejected", "synthetic", "synthetic_simulation"}
            or result_map.get("is_simulated") is True
            or exec_mode == "synthetic_simulation"
        ):
            return False
    if strict_tier2 and issued_probe_tier in ("tier2_browser", "playwright_readonly"):
        disallowed = {
            "",
            "http_direct",
            "http_direct_fallback",
            "http_direct_bridge_fallback",
            "fixture",
            "fixture_rejected",
            "synthetic",
            "synthetic_simulation",
        }
        if sandbox_mode in disallowed:
            return False
        allowed_modes = {
            "container_enforced",
            "app_layer_only",
            "playwright_readonly",
            "playwright_bridge",
            "tier2_playwright_pool",
            "tier2_lightpanda_cdp",
        }
        has_browser_backend = "playwright" in probe_backend or "lightpanda" in probe_backend
        if not has_browser_backend and sandbox_mode not in allowed_modes:
            return False
    return True
def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _build_network_witness(
    result_map: Optional[Dict[str, Any]] = None,
    *,
    prior: Optional[Dict[str, Any]] = None,
    axon_observed_ip: Optional[str] = None,
    external_witness_egress_ip: Optional[str] = None,
    egress_verified_signed: Optional[bool] = None,
    rtt_attestation: Optional[Dict[str, Any]] = None,
    rtt_verdict: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Merge miner probe network fields with validator axon and external egress IPs."""
    prev = dict(prior) if isinstance(prior, dict) else {}
    res = result_map if isinstance(result_map, dict) else {}

    def _pick_str(key: str) -> Optional[str]:
        val = res.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
        old = prev.get(key)
        return old.strip() if isinstance(old, str) and old.strip() else None

    raw_dns = res.get("dns_answers")
    if isinstance(raw_dns, (list, tuple)):
        dns_answers = [str(item).strip() for item in raw_dns if str(item).strip()]
    elif isinstance(prev.get("dns_answers"), list):
        dns_answers = [str(item).strip() for item in prev["dns_answers"] if str(item).strip()]
    else:
        dns_answers = []

    resolved_target_ip = _pick_str("resolved_target_ip")
    if not dns_answers and resolved_target_ip:
        dns_answers = [resolved_target_ip]

    eff_axon_ip = _normalize_ip_str(axon_observed_ip) or _normalize_ip_str(prev.get("axon_observed_ip"))
    eff_ext_ip = _normalize_ip_str(external_witness_egress_ip) or _normalize_ip_str(
        prev.get("external_witness_egress_ip")
    )
    axon_matches_egress: Optional[bool] = (
        (eff_axon_ip == eff_ext_ip) if (eff_axon_ip is not None and eff_ext_ip is not None) else None
    )
    signed_flag = (
        egress_verified_signed
        if egress_verified_signed is not None
        else (prev.get("egress_verified_signed") if isinstance(prev.get("egress_verified_signed"), bool) else False)
    )
    if signed_flag:
        binding_basis = "signed_egress_attestation"
    elif eff_ext_ip is not None:
        binding_basis = "validator_external_witness_ip"
    else:
        binding_basis = "canary_beacon_or_axon_only"

    out = {
        "probe_timestamp_utc": _pick_str("probe_timestamp_utc"),
        "resolved_target_ip": resolved_target_ip,
        "dns_answers": dns_answers,
        "tls_cert_sha256": _pick_str("tls_cert_sha256"),
        "sandbox_mode": _pick_str("sandbox_mode"),
        "axon_observed_ip": eff_axon_ip,
        "external_witness_egress_ip": eff_ext_ip,
        "axon_matches_egress": axon_matches_egress,
        "egress_verified_signed": bool(signed_flag),
        "egress_binding_basis": binding_basis,
    }
    eff_rtt_att = rtt_attestation if isinstance(rtt_attestation, dict) else prev.get("rtt_attestation")
    eff_rtt_verdict = rtt_verdict if isinstance(rtt_verdict, dict) else prev.get("rtt_verdict")
    if isinstance(eff_rtt_att, dict):
        out["rtt_attestation"] = dict(eff_rtt_att)
    if isinstance(eff_rtt_verdict, dict):
        out["rtt_verdict"] = dict(eff_rtt_verdict)
    return out


def _extract_axon_host(axon: Any) -> Optional[str]:
    """Extract host/IP from a Bittensor axon string ('ip:port', '[ipv6]:port', or host)."""
    if not isinstance(axon, str):
        return None
    raw = axon.strip()
    if not raw or any(ch.isspace() for ch in raw):
        return None
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        pass
    parsed = urlparse(raw if "://" in raw else f"http://{raw}")
    return parsed.hostname or None


def _extract_axon_ip(axon: Any) -> Optional[str]:
    """Extract normalized IPv4/IPv6 address from axon string, or None for non-IP hostnames."""
    host = _extract_axon_host(axon)
    if not host:
        return None
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return None


def _format_axon_endpoint(axon: str) -> str:
    """Format an axon string into an HTTP URL."""
    raw = axon.strip()
    if raw.startswith("http://") or raw.startswith("https://"):
        return raw
    try:
        addr = ipaddress.ip_address(raw)
        if addr.version == 6:
            return f"http://[{addr}]"
    except ValueError:
        pass
    return f"http://{raw}"


def _run_coro_sync(coro_fn: Callable[[], Any]) -> Any:
    """Run an async callable from sync code, safely bridging a running event loop if present."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro_fn())
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro_fn()).result()


def _fetch_metagraph_compat(subtensor: Any, netuid: int, network: str = "test") -> Any:
    """Fetch Bittensor metagraph supporting both sync/async test mocks and v11 async Subtensor."""
    if bt is None:
        raise RuntimeError("bittensor v11+ is not installed")

    eff_network = getattr(subtensor, "network", None) or network
    fetch_fn = bt.metagraph.fetch
    subtensor_cls = getattr(bt, "Subtensor", None)

    async def _fetch_with_async_client() -> Any:
        async with bt.Subtensor(network=eff_network) as client:
            return await bt.metagraph.fetch(client, netuid)

    # Avoid opening a blocking SyncClient loop when using the real v11 async bt.metagraph.fetch.
    is_real_async_fetch = (
        inspect.iscoroutinefunction(fetch_fn)
        and getattr(fetch_fn, "__module__", "").startswith("bittensor")
    )
    if is_real_async_fetch and (
        subtensor is None or (subtensor_cls is not None and isinstance(subtensor, subtensor_cls))
    ):
        return _run_coro_sync(_fetch_with_async_client)

    res = fetch_fn(subtensor, netuid)
    if not inspect.isawaitable(res):
        return res

    async def _await_or_reconnect() -> Any:
        try:
            return await res
        except TypeError:
            return await _fetch_with_async_client()

    return _run_coro_sync(_await_or_reconnect)


def _compute_ema_scores(
    observations: List[MinerObservation],
    previous_ema: Dict[int, float],
    alpha: float = 0.20,
) -> Dict[int, float]:
    """Use subnet.reward.compute_epoch_ema when present, else mirror its EMA logic."""
    if hasattr(reward_mod, "compute_epoch_ema"):
        return reward_mod.compute_epoch_ema(observations, previous_ema=previous_ema, alpha=alpha)

    sybil_factors = reward_mod.compute_sybil_factors(observations)
    has_prev = bool(previous_ema)
    updated: Dict[int, float] = {}
    for obs in observations:
        if not obs.canary_passed:
            updated[obs.uid] = 0.0
            continue
        raw = reward_mod.score_response(obs, sybil_factor=sybil_factors[obs.uid])
        if obs.uid in previous_ema:
            prior = previous_ema[obs.uid]
        elif has_prev:
            prior = 0.0
        else:
            prior = raw
        updated[obs.uid] = (alpha * raw) + ((1.0 - alpha) * prior)
    return updated


class BaseValidator:
    """Issues challenge-bound probes with strict identity/geo checks, canary witness, and EMA pruning."""

    def __init__(
        self,
        task_type: str = "live_probe",
        domain_cooldown_s: float = 600.0,
        state_path: Optional[str | Path] = None,
        hmac_secret: Optional[bytes | str] = None,
        require_signature: bool = True,
        allow_hmac: Optional[bool] = None,
        allow_unverified_geo: bool = False,
        verified_regions: Optional[Dict[int, str]] = None,
        ema_alpha: float = 0.20,
        require_verifiable_evidence: bool = True,
        witness_secret: Optional[bytes | str] = None,
        witness_keypair: Any = None,
        witness_pubkeys: Optional[Dict[str, str]] = None,
        require_rtt_attestation: Optional[bool] = None,
        witness_rtt_pubkeys: Optional[Dict[str, str]] = None,
        rtt_witness_secret: Optional[bytes | str] = None,
        runtime_witness_secret: Optional[bytes | str] = None,
        asn_db_path: Optional[str | Path] = None,
        relay_url: Optional[str] = None,
        egress_witness_url: Optional[str] = None,
        allow_uncorroborated_sync: Optional[bool] = None,
        reserve_burn_uid: Optional[int] = None,
        quality_emission_target: float = reward_mod.QUALITY_EMISSION_TARGET,
        discovery_baseline: Optional[DiscoveryBaseline] = None,
        round_log_dir: Optional[str | Path] = None,
        early_warning_dir: Optional[str | Path] = None,
        strict_tier2: Optional[bool] = None,
        disable_synthetic_evidence: Optional[bool] = None,
        strict_mode: Optional[bool] = None,
        strict_hybrid_pqc: Optional[bool] = None,
        witness_hybrid_pubkeys: Optional[Dict[str, Any]] = None,
        rust_bin: Optional[str] = None,
    ) -> None:
        self.task_type = task_type
        # Public blocklist snapshot that grades discovery_novelty. None keeps the neutral 0.5.
        self.discovery_baseline = discovery_baseline
        # Public round logs (subnet.round_log). None disables them.
        self.round_log_dir = Path(round_log_dir) if round_log_dir is not None else None
        self._last_round_log: Optional[Dict[str, Any]] = None
        # Early-warning pool (subnet.early_warning): settlement.json is read from here and miners'
        # reveals are saved here. None disables it.
        self.early_warning_dir = Path(early_warning_dir) if early_warning_dir is not None else None
        # Quality-floored reserve burn (subnet.reward.apply_reserve_burn). None disables it; the
        # live validator CLI sets it to RESERVE_BURN_UID (UID 0, the subnet owner hotkey).
        self.reserve_burn_uid: Optional[int] = (
            int(reserve_burn_uid) if reserve_burn_uid is not None and int(reserve_burn_uid) >= 0 else None
        )
        if not reward_mod._is_finite_number(quality_emission_target) or quality_emission_target <= 0.0:
            raise ValueError("quality_emission_target must be finite and > 0.0")
        self.quality_emission_target = float(quality_emission_target)
        self.domain_cooldown_s = domain_cooldown_s
        self.state_path = Path(state_path) if state_path is not None else None
        self.hmac_secret = hmac_secret
        self.require_signature = require_signature
        # Shared HMAC allowed only for local/demo mode when explicitly configured and not in strict keypair mode
        self.allow_hmac = (hmac_secret is not None) if allow_hmac is None else allow_hmac
        self.allow_unverified_geo = allow_unverified_geo
        self.require_verifiable_evidence = require_verifiable_evidence
        self.strict_mode: bool = (
            bool(strict_mode) if strict_mode is not None else _env_flag("VANTAGE_PRODUCTION_MODE")
        )
        self.strict_tier2: bool = (
            bool(strict_tier2)
            if strict_tier2 is not None
            else (self.strict_mode or _env_flag("VANTAGE_STRICT_TIER2"))
        )
        self.disable_synthetic_evidence: bool = (
            bool(disable_synthetic_evidence)
            if disable_synthetic_evidence is not None
            else (self.strict_mode or _env_flag("VANTAGE_DISABLE_SYNTHETIC_FALLBACK"))
        )
        self.strict_hybrid_pqc: bool = (
            bool(strict_hybrid_pqc)
            if strict_hybrid_pqc is not None
            else (self.strict_mode or _env_flag("VANTAGE_STRICT_HYBRID_PQC"))
        )
        if self.strict_mode and allow_hmac is None:
            self.allow_hmac = False
        self.witness_secret = witness_secret
        self.witness_keypair = witness_keypair
        self.witness_pubkeys: Dict[str, str] = dict(witness_pubkeys or {})
        self.witness_hybrid_pubkeys: Dict[str, Any] = dict(witness_hybrid_pubkeys or {})
        self.rust_bin: Optional[str] = rust_bin
        self.require_rtt_attestation = (
            bool(require_rtt_attestation)
            if require_rtt_attestation is not None
            else (_env_flag("VANTAGE_REQUIRE_RTT") or _env_flag("VANTAGE_REQUIRE_RTT_ATTESTATION"))
        )
        self.witness_rtt_pubkeys: Dict[str, str] = dict(witness_rtt_pubkeys or {})
        self.rtt_witness_secret: Optional[bytes | str] = rtt_witness_secret
        self.runtime_witness_secret: Optional[bytes | str] = runtime_witness_secret
        self.rtt_replay_cache = RttReplayCache()
        self._verified_rtt_by_task: "OrderedDict[Tuple[int, str], Tuple[Dict[str, Any], Dict[str, Any]]]" = OrderedDict()
        self.asn_db_path = str(asn_db_path) if asn_db_path is not None else None
        # Tier-2 TLSNotary witnesses (same configuration and rules as the Rust validator).
        self.tlsn_bin: Optional[str] = (os.environ.get("VANTAGE_TLSN_BIN") or "").strip() or None
        self.tlsn_notary_keys: List[str] = [
            k.strip().lower() for k in (os.environ.get("VANTAGE_TLSN_NOTARY_KEYS") or "").split(",") if k.strip()
        ]
        self._tlsn_verified: Dict[str, Tuple[bool, Any]] = {}
        self.relay_url = (
            relay_url.strip().rstrip("/")
            if isinstance(relay_url, str) and relay_url.strip()
            else None
        )
        raw_egress_url = (
            egress_witness_url
            if egress_witness_url is not None
            else os.getenv("VANTAGE_EGRESS_WITNESS_URL", "")
        )
        self.egress_witness_url: Optional[str] = (
            raw_egress_url.strip().rstrip("/")
            if isinstance(raw_egress_url, str) and raw_egress_url.strip()
            else None
        )
        self.allow_uncorroborated_sync: bool = (
            bool(allow_uncorroborated_sync)
            if allow_uncorroborated_sync is not None
            else _env_flag("VANTAGE_ALLOW_UNCORROBORATED_SYNC")
        )
        self._verified_regions: Dict[int, str] = dict(verified_regions or {})
        self.region_claim_status: Dict[int, str] = {}
        self._observed_prefixes: Dict[int, str] = {}
        self._axon_observed_ips: Dict[int, str] = {}
        self._network_witnesses: Dict[int, Dict[str, Any]] = {}
        self._miner_telemetry: Dict[int, Dict[str, Any]] = {}
        self._last_probed: "OrderedDict[str, float]" = OrderedDict()
        # (uid -> hotkey) last seen on the metagraph. A different hotkey on the same UID is a new
        # miner: every per-UID trust signal is reset before it can inherit anything.
        self.uid_hotkeys: Dict[int, str] = {}
        # uid -> last epoch (inclusive) of the canary-fabrication penalty.
        self._fabrication_penalty: Dict[int, int] = {}
        # uid -> the last graded canaries, 1 for a right verdict, split by what the page was.
        self._canary_grades: Dict[int, Dict[str, List[int]]] = {}
        # Canary counters as last published. The live count would tell a miner which round was one.
        self._published_canaries: Dict[str, int] = {"epoch": 0, "canary": 0, "total": 0}
        self._issued_challenges: Dict[str, Dict[str, Any]] = {}
        self._counted_challenge_ids: Dict[str, str] = {}
        self.ema_alpha = ema_alpha
        self.ema_scores: Dict[int, float] = {}
        self.weights: Dict[int, float] = {}
        self.last_step_observations: List[MinerObservation] = []
        self.runtime_metadata: Dict[str, Any] = {
            "sdk_version": getattr(bt, "__version__", None) if bt is not None else None,
            "network": None,
            "netuid": None,
            "block_number": None,
            "last_weight_tx_status": None,
            "epoch": 0,
            "epoch_count": 0,
            "canary_challenges_total": 0,
            "total_challenges_total": 0,
            "canary_ratio_pct": 0.0,
        }
        self._load_state()
        for uid in self._verified_regions:
            self.region_claim_status.setdefault(uid, "canary_beacon_passed")

    def strict_rtt_required(self) -> bool:
        return bool(
            self.require_rtt_attestation
            or self.witness_rtt_pubkeys
            or self.witness_hybrid_pubkeys
            or self.rtt_witness_secret is not None
        )

    def _verify_runtime_witness_for(
        self,
        resp: VantageProbeSynapse,
        result_map: Dict[str, Any],
    ) -> bool:
        return verify_runtime_witness(
            resp,
            result_map,
            witness_secret=(
                self.runtime_witness_secret
                if self.runtime_witness_secret is not None
                else self.witness_secret
            ),
            witness_keypair=self.witness_keypair,
            witness_pubkeys=self.witness_pubkeys,
            witness_hybrid_pubkeys=self.witness_hybrid_pubkeys,
            strict_hybrid_pqc=self.strict_hybrid_pqc,
            rust_bin=self.rust_bin,
        )

    def _verify_result_rtt_attestation(
        self,
        result_map: Dict[str, Any],
        *,
        bound_uid: int,
        expected_hotkey: Optional[str],
        syn_signer_hotkey: Optional[str],
    ) -> Optional[Dict[str, Any]]:
        if bound_uid < 0:
            return None
        att_val = result_map.get("rtt_attestation")
        if not isinstance(att_val, dict):
            return None
        raw_att = att_val.get("attestation") if isinstance(att_val.get("attestation"), dict) else att_val
        if not isinstance(raw_att, dict):
            return None

        anchor_id = str(raw_att.get("anchor_id") or "").strip()
        nonce = str(raw_att.get("nonce") or "").strip()
        if not anchor_id or not nonce:
            return None
        try:
            att_uid = int(raw_att["miner_uid"])
            observed_rtt_ms = float(raw_att["observed_rtt_ms"])
            measured_at_ms = int(raw_att["measured_at_ms"])
        except (KeyError, TypeError, ValueError):
            return None
        if isinstance(raw_att.get("miner_uid"), bool) or isinstance(raw_att.get("measured_at_ms"), bool):
            return None
        if att_uid != bound_uid or not math.isfinite(observed_rtt_ms):
            return None

        eff_hk = (expected_hotkey or syn_signer_hotkey or "").strip()
        raw_att_hk = raw_att.get("hotkey")
        if eff_hk:
            att_hk = str(raw_att_hk or "").strip()
            if not att_hk or not hmac.compare_digest(att_hk, eff_hk):
                return None

        val_ip = self._resolve_miner_observed_ip(bound_uid)
        raw_att_ip = raw_att.get("observed_ip")
        if val_ip is not None:
            att_ip = str(raw_att_ip or "").strip()
            if not att_ip:
                return None
            norm_att_ip = _normalize_ip_str(att_ip)
            norm_val_ip = _normalize_ip_str(val_ip)
            if norm_att_ip is not None and norm_val_ip is not None:
                if norm_att_ip != norm_val_ip:
                    return None
            elif att_ip != val_ip:
                return None

        now_ms = int(time.time() * 1000)
        if measured_at_ms > now_ms + MAX_RTT_CLOCK_SKEW_MS or (now_ms - measured_at_ms) > MAX_RTT_AGE_MS:
            return None

        clean_att: Dict[str, Any] = {
            "anchor_id": anchor_id,
            "miner_uid": att_uid,
            "nonce": nonce,
            "observed_rtt_ms": observed_rtt_ms,
            "measured_at_ms": measured_at_ms,
        }
        if raw_att_hk is not None:
            clean_att["hotkey"] = str(raw_att_hk)
        if raw_att_ip is not None:
            clean_att["observed_ip"] = str(raw_att_ip)

        hmac_sig = (
            result_map.get("rtt_signature")
            or result_map.get("rtt_attestation_signature")
            or att_val.get("signature")
        )
        ed25519_sig = (
            result_map.get("rtt_ed25519_signature")
            or result_map.get("rtt_attestation_ed25519_signature")
            or att_val.get("ed25519_signature")
        )
        hsig = (
            result_map.get("rtt_hybrid_signature")
            or result_map.get("rtt_attestation_hybrid_signature")
            or att_val.get("hybrid_signature")
        )
        hybrid_ed25519_sig = hsig.get("ed25519_sig_hex") if isinstance(hsig, dict) else None

        trusted_pk = self.witness_rtt_pubkeys.get(anchor_id)
        trusted_hybrid_pk = self.witness_hybrid_pubkeys.get(anchor_id)
        trusted_sec = (
            self.rtt_witness_secret if self.rtt_witness_secret is not None else self.witness_secret
        )
        if not verify_rtt_attestation(
            clean_att,
            signature=str(hmac_sig) if isinstance(hmac_sig, str) else None,
            ed25519_signature=str(ed25519_sig) if isinstance(ed25519_sig, str) else None,
            hybrid_ed25519_signature=(
                str(hybrid_ed25519_sig) if isinstance(hybrid_ed25519_sig, str) else None
            ),
            hybrid_signature=hsig if isinstance(hsig, dict) else None,
            witness_secret=trusted_sec,
            witness_ed25519_pk_hex=trusted_pk,
            witness_hybrid_pubkey=trusted_hybrid_pk if isinstance(trusted_hybrid_pk, dict) else None,
            strict_hybrid_pqc=self.strict_hybrid_pqc,
            rust_bin=self.rust_bin,
        ):
            return None
        if not self.rtt_replay_cache.check_and_consume(anchor_id, nonce, now_ms=now_ms):
            return None
        return clean_att

    def _evaluate_witness_rtt(
        self,
        *,
        bound_uid: int,
        expected_hotkey: Optional[str],
        syn_signer_hotkey: Optional[str],
        result_map: Dict[str, Any],
        claimed_region: str,
        task_id: Optional[str] = None,
    ) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
        submitted_att = "rtt_attestation" in result_map
        if not submitted_att and not self.strict_rtt_required():
            return None
        clean_tid = str(task_id or "").strip()
        if clean_tid and submitted_att:
            cached_eval = self._verified_rtt_by_task.get((int(bound_uid), clean_tid))
            if cached_eval is not None:
                cached_att, _ = cached_eval
                att_val = result_map.get("rtt_attestation")
                raw_att = (
                    att_val.get("attestation")
                    if isinstance(att_val, dict) and isinstance(att_val.get("attestation"), dict)
                    else att_val
                )
                if (
                    isinstance(raw_att, dict)
                    and str(raw_att.get("anchor_id") or "").strip() == str(cached_att.get("anchor_id") or "")
                    and str(raw_att.get("nonce") or "").strip() == str(cached_att.get("nonce") or "")
                ):
                    return cached_eval
        verified_att = self._verify_result_rtt_attestation(
            result_map,
            bound_uid=bound_uid,
            expected_hotkey=expected_hotkey,
            syn_signer_hotkey=syn_signer_hotkey,
        )
        if verified_att is None:
            return None
        centroid = lookup_region_centroid(claimed_region)
        anchor = lookup_anchor_coord(str(verified_att["anchor_id"]))
        if centroid is None or anchor is None:
            return None
        verdict = evaluate_relativistic_rtt(
            anchor,
            centroid,
            float(verified_att["observed_rtt_ms"]),
        )
        if clean_tid:
            self._verified_rtt_by_task[(int(bound_uid), clean_tid)] = (verified_att, verdict)
            while len(self._verified_rtt_by_task) > MAX_ISSUED_CHALLENGES * 2:
                self._verified_rtt_by_task.popitem(last=False)
        return verified_att, verdict

    def _resolve_miner_observed_ip(self, uid_int: int) -> Optional[str]:
        """Resolve observed miner IP from external witness IP or metagraph axon IP."""
        if uid_int < 0:
            return None
        nw = self._network_witnesses.get(uid_int)
        if not isinstance(nw, dict):
            nw = self._miner_telemetry.get(uid_int, {}).get("network_witness")
        ext_ip = _normalize_ip_str(nw.get("external_witness_egress_ip")) if isinstance(nw, dict) else None
        axon_ip = _normalize_ip_str(self._axon_observed_ips.get(uid_int))
        if axon_ip is None and isinstance(nw, dict):
            axon_ip = _normalize_ip_str(nw.get("axon_observed_ip"))
        for candidate in (ext_ip, axon_ip):
            if candidate is not None:
                try:
                    if ipaddress.ip_address(candidate).is_global:
                        return candidate
                except ValueError:
                    pass
        return ext_ip or axon_ip

    def _record_challenge_counter(self, task_id: str, task_type: str) -> None:
        """Increment total and canary challenge counters once per distinct challenge ID."""
        tid = (task_id or "").strip()
        if tid and tid in self._counted_challenge_ids:
            return
        if tid:
            self._counted_challenge_ids[tid] = str(task_type or "")
            while len(self._counted_challenge_ids) > MAX_ISSUED_CHALLENGES * 2:
                self._counted_challenge_ids.pop(next(iter(self._counted_challenge_ids)))
        total = int(self.runtime_metadata.get("total_challenges_total") or 0) + 1
        canary = int(self.runtime_metadata.get("canary_challenges_total") or 0)
        if str(task_type or "").strip() == "canary":
            canary += 1
        self.runtime_metadata["total_challenges_total"] = total
        self.runtime_metadata["canary_challenges_total"] = canary
        self.runtime_metadata["canary_ratio_pct"] = (
            round((canary / total) * 100.0, 1) if total > 0 else 0.0
        )

    def _reset_uid_state(self, uid_int: int) -> None:
        """Forget every per-UID trust signal (EMA, geo, prefix, axon IP, witnesses, penalties)."""
        self.ema_scores.pop(uid_int, None)
        self.weights.pop(uid_int, None)
        self._verified_regions.pop(uid_int, None)
        self.region_claim_status.pop(uid_int, None)
        self._observed_prefixes.pop(uid_int, None)
        self._axon_observed_ips.pop(uid_int, None)
        self._network_witnesses.pop(uid_int, None)
        self._miner_telemetry.pop(uid_int, None)
        self._fabrication_penalty.pop(uid_int, None)
        self._canary_grades.pop(uid_int, None)

    def _grade_canaries(
        self, responses: Sequence[VantageProbeSynapse], observations: Sequence[MinerObservation]
    ) -> None:
        """Record whether each miner that opened a page with a certain answer named it correctly.

        A silent miner or one that failed the beacon is not graded: it already loses the round.
        Real pages (``known_truth``, see ``subnet.target_feed``) can differ between visitors, so
        such an answer is graded only when the page the miner signed shows the same thing.
        """
        for resp, obs in zip(responses, observations):
            issued = self._issued_challenges.get(resp.task_id) or {}
            truth = issued.get("expected_verdict") or issued.get("known_truth")
            if obs.uid < 0 or not obs.canary_passed or truth not in VERDICT_CLASSES:
                continue
            right = resp.status_class == truth
            if not issued.get("expected_verdict"):
                if resp.status_class not in VERDICT_CLASSES or not self._signed_page_shows(resp, truth):
                    continue
                right = (resp.status_class in MALICIOUS_VERDICTS) == (truth in MALICIOUS_VERDICTS)
            kind = "threat" if truth in MALICIOUS_VERDICTS else "clean"
            grades = self._canary_grades.setdefault(int(obs.uid), {"threat": [], "clean": []})
            grades[kind] = [*grades[kind], int(right)][-reward_mod.SKILL_WINDOW :]

    def _signed_page_shows(self, resp: VantageProbeSynapse, truth: str) -> bool:
        """Does our own analyzer reach ``truth`` on the page copy this miner signed?"""
        html = resp.result.get("evidence_html") if isinstance(resp.result, dict) else None
        if not isinstance(html, str) or not html.strip():
            return False
        target = self._issued_target(resp)
        host = (urlparse(target).hostname or "").rstrip(".").lower()
        flagged = analyze_html(html).is_malicious or analyze_phishing_lure_html(target, host, html).is_phishing
        return flagged == (truth in MALICIOUS_VERDICTS)

    def detection_skills(self, uids: Iterable[int]) -> Optional[Dict[int, float]]:
        """Skill per UID, or None while no canary was ever graded (a validator without canaries)."""
        if not self._canary_grades:
            return None
        none: Dict[str, List[int]] = {"threat": [], "clean": []}
        out: Dict[int, float] = {}
        for uid in uids:
            grades = self._canary_grades.get(uid, none)
            out[uid] = reward_mod.detection_skill(
                sum(grades["threat"]), len(grades["threat"]), sum(grades["clean"]), len(grades["clean"])
            )
        return out

    def observe_uid_hotkey(self, uid: int, hotkey: Optional[str]) -> bool:
        """Record the hotkey bound to ``uid``; reset all UID state when it changed.

        Returns True when a reset happened. A UID recycled to a new hotkey (deregistration and
        re-registration, or a slashed miner re-entering) must start from zero: it may not
        inherit the previous owner's EMA, verified region, prefix, or witnesses.
        """
        hk = (hotkey or "").strip()
        if not hk:
            return False
        uid_int = int(uid)
        prior = self.uid_hotkeys.get(uid_int)
        if prior == hk:
            return False
        reset = prior is not None
        if reset:
            self._reset_uid_state(uid_int)
            logging.getLogger(__name__).warning(
                "uid_hotkey_rotated uid=%s state_reset=True", uid_int
            )
        self.uid_hotkeys[uid_int] = hk
        return reset

    def sync_uid_hotkeys(self, bindings: Dict[int, Optional[str]]) -> List[int]:
        """Apply ``observe_uid_hotkey`` for every metagraph ``uid -> hotkey``; return reset UIDs."""
        reset_uids = [int(uid) for uid, hk in bindings.items() if self.observe_uid_hotkey(uid, hk)]
        # A hotkey that came back on another UID must not stay listed under its old one: the
        # relay reads this map as its miner roster.
        listed = {int(uid) for uid in bindings}
        registered = {(hk or "").strip() for hk in bindings.values()}
        for uid in [u for u, hk in self.uid_hotkeys.items() if u not in listed and hk in registered]:
            self._reset_uid_state(uid)
            del self.uid_hotkeys[uid]
            reset_uids.append(uid)
        if reset_uids:
            self._save_state()
        return reset_uids

    def _current_epoch(self) -> int:
        return int(self.runtime_metadata.get("epoch_count") or 0)

    def fabrication_penalized_uids(self) -> set[int]:
        """UIDs still serving a canary-fabrication penalty (treated as failing the canary)."""
        epoch = self._current_epoch()
        for uid in [u for u, until in self._fabrication_penalty.items() if until < epoch]:
            self._fabrication_penalty.pop(uid, None)
        return set(self._fabrication_penalty)

    def record_canary_failure(
        self,
        uid: int,
        resp: Optional[VantageProbeSynapse],
        *,
        expected_hotkey: Optional[str] = None,
    ) -> bool:
        """Drop geo trust for a failed canary; latch a penalty when the failure is fabrication.

        A transport error (``status_class == "error"``) or a missing response is not proof of
        dishonesty. A response that is correctly signed by the miner, claims a successful
        fetch, and still fails the canary is: the miner asserted content it did not fetch.
        Returns True when the fabrication penalty was applied.
        """
        uid_int = int(uid)
        self._verified_regions.pop(uid_int, None)
        self.region_claim_status[uid_int] = "canary_failed"
        if resp is None or resp.status_class not in ("clean", "cloaked_malicious", "phishing_risk"):
            return False
        if resp.miner_uid is None or int(resp.miner_uid) != uid_int:
            return False
        result_map = resp.result if isinstance(resp.result, dict) else {}
        claimed_status = _safe_http_status(result_map)
        if not 200 <= claimed_status < 300:
            return False
        issued = self._issued_challenges.get(resp.task_id) or {}
        if issued.get("canary_registration_failed"):
            # Our canary origin never got this miner's beacon: not the miner's fault.
            return False
        if not resp.evidence_hash or not hmac.compare_digest(
            resp.evidence_hash, compute_evidence_hash(resp)
        ):
            return False
        signed_ok = verify_synapse_signature(
            resp,
            secret=self.hmac_secret if self.allow_hmac else None,
            expected_hotkey=expected_hotkey,
            allow_hmac=self.allow_hmac and expected_hotkey is None,
        )
        if not signed_ok:
            return False
        self._fabrication_penalty[uid_int] = self._current_epoch() + CANARY_FABRICATION_PENALTY_EPOCHS
        logging.getLogger(__name__).warning(
            "canary_fabrication_penalty uid=%s until_epoch=%s",
            uid_int,
            self._fabrication_penalty[uid_int],
        )
        return True

    def mark_geo_verified(
        self,
        uid: int,
        region: str,
        claim_status: str = "canary_beacon_passed",
    ) -> None:
        """Record that miner UID passed a validator canary/witness check for region."""
        uid_int = int(uid)
        self._verified_regions[uid_int] = region.strip()
        self.region_claim_status[uid_int] = claim_status
        self._save_state()

    def verify_canary_witness(
        self,
        uid: int,
        resp: VantageProbeSynapse,
        *,
        expected_dom_hash: Optional[str] = None,
        beacon_secret: Optional[str] = None,
        expected_hotkey: Optional[str] = None,
        keypair: Any = None,
        observed_ip: Optional[str] = None,
        axon_ip: Optional[str] = None,
        external_witness_ip: Optional[str] = None,
        external_witness_verified: bool = False,
        external_witness_attestation: Optional[Dict[str, Any]] = None,
        witness_secret: Optional[bytes | str] = None,
        witness_keypair: Any = None,
    ) -> bool:
        """Verify canary witness and record axon vs external probe-time egress audit trail.

        external_witness_ip or a cryptographically verified external_witness_attestation proves
        probe-time egress IP independently of metagraph axon_ip/observed_ip. A bare boolean flag
        alone cannot grant egress_verified.
        """
        has_beacon = isinstance(beacon_secret, str) and bool(beacon_secret)
        has_dom = isinstance(expected_dom_hash, str) and bool(expected_dom_hash)
        # Fail closed: signature + claimed_region alone must never mark a miner verified.
        if not has_beacon and not has_dom:
            return False

        if not self.verify_response(resp, expected_uid=uid, expected_hotkey=expected_hotkey, keypair=keypair):
            return False
        claimed = (resp.claimed_region or "").strip()
        if not claimed or resp.status_class not in VALID_STATUS_CLASSES:
            return False
        if expected_dom_hash is not None and (not has_dom or resp.dom_hash != expected_dom_hash):
            return False
        issued_rec = self._issued_challenges.get(resp.task_id) or {}
        result_map_strict = resp.result if isinstance(resp.result, dict) else {}
        issued_tier_strict = str(issued_rec.get("probe_tier") or resp.probe_tier or "")
        if not _strict_tier2_evidence_ok(
            issued_tier_strict,
            result_map_strict,
            strict_tier2=self.strict_tier2,
            disable_synthetic_evidence=self.disable_synthetic_evidence,
        ):
            return False
        blind_canary_region: Optional[str] = None
        if issued_rec.get("canary_slug"):
            blind_canary_region = str(
                issued_rec.get("target_region") or resp.target_region or claimed
            ).strip()
        if beacon_secret is not None:
            if not has_beacon:
                return False
            beacon_hk = (
                expected_hotkey
                or issued_rec.get("receiver_hotkey")
                or resp.signer_hotkey
                or None
            )
            beacon_region = blind_canary_region or claimed
            expected_tok = canary_beacon_token(resp.nonce, beacon_region, beacon_hk, beacon_secret)
            answer = resp.result if isinstance(resp.result, dict) else {}
            token, fetched = answer.get("beacon_token"), answer.get("evidence_html")
            # A blind page does not name its token. The miner's signed copy of the page holds it.
            reported = isinstance(token, str) and hmac.compare_digest(token, expected_tok)
            if not reported and not (isinstance(fetched, str) and expected_tok in fetched):
                return False

        result_map = resp.result if isinstance(resp.result, dict) else {}
        evidence_html = result_map.get("evidence_html")
        if isinstance(evidence_html, str) and evidence_html.strip() and resp.dom_hash:
            can_analysis = analyze_html(evidence_html)
            sha_can = hashlib.sha256(evidence_html.encode("utf-8", errors="replace")).hexdigest()
            if resp.dom_hash not in (can_analysis.dom_hash, sha_can):
                return False

        uid_int = int(uid)

        ext_addr = None
        if external_witness_ip is not None:
            try:
                ext_addr = ipaddress.ip_address(external_witness_ip.strip())
            except ValueError:
                return False

        egress_signed_ok = False
        eff_witness_secret = witness_secret if witness_secret is not None else self.witness_secret
        eff_witness_keypair = witness_keypair if witness_keypair is not None else self.witness_keypair
        if external_witness_attestation is not None:
            attested_ip = verify_egress_witness(
                external_witness_attestation,
                uid=uid_int,
                expected_hotkey=expected_hotkey or resp.signer_hotkey,
                nonce=resp.nonce,
                witness_secret=eff_witness_secret,
                witness_keypair=eff_witness_keypair,
            )
            if attested_ip is None:
                return False
            att_addr = ipaddress.ip_address(attested_ip)
            if ext_addr is not None and att_addr != ext_addr:
                return False
            ext_addr = att_addr
            egress_signed_ok = True

        raw_axon = axon_ip if axon_ip is not None else observed_ip
        axon_addr = None
        if raw_axon is not None:
            try:
                axon_addr = ipaddress.ip_address(raw_axon.strip())
            except ValueError:
                return False
        if observed_ip is not None and axon_ip is not None:
            try:
                if ipaddress.ip_address(observed_ip.strip()) != axon_addr:
                    return False
            except ValueError:
                return False

        obs_addr = axon_addr if axon_addr is not None else ext_addr
        if obs_addr is not None:
            if ext_addr is not None and obs_addr != ext_addr:
                mismatch_witness = _build_network_witness(
                    result_map,
                    prior=self._network_witnesses.get(uid_int),
                    axon_observed_ip=str(obs_addr),
                    external_witness_egress_ip=str(ext_addr),
                    egress_verified_signed=False,
                )
                self._network_witnesses[uid_int] = mismatch_witness
                entry = dict(self._miner_telemetry.get(uid_int, {"uid": uid_int}))
                entry["network_witness"] = mismatch_witness
                self._miner_telemetry[uid_int] = entry
                return False
            for ip_key in ("public_ip", "egress_ip", "observed_ip"):
                claimed_ip = result_map.get(ip_key)
                if isinstance(claimed_ip, str) and claimed_ip.strip():
                    try:
                        if ipaddress.ip_address(claimed_ip.strip()) != obs_addr:
                            return False
                    except ValueError:
                        return False
            validator_observed_prefix = compute_ip_prefix_hash(str(obs_addr))
            claimed_prefix = (resp.ip_prefix_hash or "").strip()
            if claimed_prefix and not hmac.compare_digest(claimed_prefix, validator_observed_prefix):
                return False
            self._observed_prefixes[uid_int] = validator_observed_prefix

        if axon_addr is not None:
            self._axon_observed_ips[uid_int] = str(axon_addr)

        submitted_rtt = "rtt_attestation" in result_map
        rtt_eval: Optional[Tuple[Dict[str, Any], Dict[str, Any]]] = None
        if submitted_rtt or self.strict_rtt_required():
            rtt_eval = self._evaluate_witness_rtt(
                bound_uid=uid_int,
                expected_hotkey=expected_hotkey,
                syn_signer_hotkey=resp.signer_hotkey,
                result_map=result_map,
                claimed_region=claimed,
                task_id=resp.task_id,
            )
            if self.strict_rtt_required() and (rtt_eval is None or not bool(rtt_eval[1].get("passed"))):
                return False
            if rtt_eval is not None and bool(rtt_eval[1].get("passed")):
                egress_signed_ok = True

        # Bare metagraph axon IP only proves beacon reachability; egress_verified requires
        # validator-supplied external_witness_ip or a cryptographically signed attestation.
        egress_ok = egress_signed_ok or (ext_addr is not None)
        claim_status = "egress_verified" if egress_ok else "canary_beacon_passed"

        witness = _build_network_witness(
            result_map,
            prior=self._network_witnesses.get(uid_int),
            axon_observed_ip=str(axon_addr) if axon_addr is not None else self._axon_observed_ips.get(uid_int),
            external_witness_egress_ip=str(ext_addr) if ext_addr is not None else None,
            egress_verified_signed=egress_signed_ok,
            rtt_attestation=rtt_eval[0] if rtt_eval is not None else None,
            rtt_verdict=rtt_eval[1] if rtt_eval is not None else None,
        )
        self._network_witnesses[uid_int] = witness
        eff_tier, asn_source = classify_miner_asn_tier(
            self._resolve_miner_observed_ip(uid_int),
            resp.asn,
            resp.asn_tier,
            asn_db_path=self.asn_db_path,
        )
        entry = dict(self._miner_telemetry.get(uid_int, {"uid": uid_int}))
        entry["region"] = claimed
        entry["region_claim_status"] = claim_status
        entry["asn_tier"] = eff_tier
        entry["asn_verified_source"] = asn_source
        entry["tier_multiplier"] = reward_mod.effective_tier_multiplier(
            eff_tier, asn_source != "miner_claimed_unverified"
        )
        entry["network_witness"] = witness
        self._miner_telemetry[uid_int] = entry

        if blind_canary_region is not None and claimed != blind_canary_region:
            # Miner honestly fetched the blind canary URL from another region: record egress/ASN
            # witness without falsely verifying the mismatched region or latching a fabrication penalty.
            self._save_state()
            return True

        self.mark_geo_verified(uid_int, claimed, claim_status=claim_status)
        return True

    def get_miner_telemetry_snapshot(self) -> Dict[str, Dict[str, Any]]:
        """Return structured per-miner telemetry keyed by UID string for API consumption."""
        all_uids = sorted(
            set(self.ema_scores)
            | set(self.weights)
            | set(self._verified_regions)
            | set(self._miner_telemetry)
        )
        snapshot: Dict[str, Dict[str, Any]] = {}
        for uid in all_uids:
            base = dict(self._miner_telemetry.get(uid, {}))
            region = base.get("region") or self._verified_regions.get(uid) or "unobserved"
            claim_status = self.region_claim_status.get(
                uid,
                base.get("region_claim_status")
                or ("canary_beacon_passed" if uid in self._verified_regions else "unobserved"),
            )
            asn_tier = base.get("asn_tier") or "unobserved"
            tier_mult = base.get("tier_multiplier")
            if tier_mult is None and asn_tier in reward_mod.VANTAGE_TIER_MULTIPLIERS:
                tier_mult = reward_mod.VANTAGE_TIER_MULTIPLIERS[asn_tier]
            witness = base.get("network_witness")
            if not isinstance(witness, dict):
                witness = self._network_witnesses.get(uid)
            norm_witness = (
                dict(witness)
                if isinstance(witness, dict)
                else _build_network_witness(axon_observed_ip=self._axon_observed_ips.get(uid))
            )
            snapshot[str(uid)] = {
                "uid": int(uid),
                "region": region,
                "region_claim_status": claim_status,
                "asn_tier": asn_tier,
                "asn_verified_source": base.get("asn_verified_source", "unobserved"),
                "tier_multiplier": tier_mult,
                "ip_prefix_hash": self._observed_prefixes.get(uid) or base.get("ip_prefix_hash"),
                "sybil_factor": base.get("sybil_factor"),
                "hard_gate_passed": base.get("hard_gate_passed"),
                "canary_passed": base.get("canary_passed", uid in self._verified_regions),
                "latency_ms": base.get("latency_ms"),
                "correctness": base.get("correctness"),
                "geo_score": base.get("geo_score"),
                "status_class": base.get("status_class", "unobserved"),
                "ema": round(float(self.ema_scores.get(uid, 0.0)), 6),
                "weight": round(float(self.weights.get(uid, 0.0)), 6),
                "network_witness": norm_witness,
            }
            raw_flags = base.get("telemetry_flags")
            if isinstance(raw_flags, list) and raw_flags:
                snapshot[str(uid)]["telemetry_flags"] = [str(f) for f in raw_flags]
        return snapshot

    def _load_state(self) -> None:
        if self.state_path is None or not self.state_path.exists():
            return
        raw = json.loads(self.state_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError(f"Validator state file must contain a JSON object: {self.state_path}")
        loaded_probed = sorted(
            ((str(k), float(v)) for k, v in raw.get("last_probed", {}).items()),
            key=lambda kv: kv[1],
        )
        self._last_probed = OrderedDict(loaded_probed[-MAX_LAST_PROBED:])
        raw_uid_hk = raw.get("uid_hotkeys", {})
        if isinstance(raw_uid_hk, dict):
            self.uid_hotkeys = {int(k): str(v) for k, v in raw_uid_hk.items() if str(v).strip()}
        raw_penalty = raw.get("fabrication_penalty", {})
        if isinstance(raw_penalty, dict):
            self._fabrication_penalty = {int(k): int(v) for k, v in raw_penalty.items()}
        raw_grades = raw.get("canary_grades", {})
        if isinstance(raw_grades, dict):
            self._canary_grades = {
                int(k): {kind: [int(g) for g in v.get(kind, [])] for kind in ("threat", "clean")}
                for k, v in raw_grades.items()
            }
        self.ema_scores = {int(k): float(v) for k, v in raw.get("ema_scores", {}).items()}
        self.weights = {int(k): float(v) for k, v in raw.get("weights", {}).items()}
        saved_regions = {int(k): str(v) for k, v in raw.get("verified_regions", {}).items()}
        for uid, reg in saved_regions.items():
            self._verified_regions.setdefault(uid, reg)
        saved_meta = raw.get("runtime_metadata")
        meta_claim_status = saved_meta.get("region_claim_status", {}) if isinstance(saved_meta, dict) else {}
        raw_claim_status = raw.get("region_claim_status") or meta_claim_status or {}
        if isinstance(raw_claim_status, dict):
            for k, v in raw_claim_status.items():
                self.region_claim_status.setdefault(int(k), str(v))
        saved_prefixes = {int(k): str(v) for k, v in raw.get("observed_prefixes", {}).items()}
        for uid, pref in saved_prefixes.items():
            self._observed_prefixes.setdefault(uid, pref)
        raw_snapshot = raw.get("miners_snapshot")
        if isinstance(raw_snapshot, dict):
            for k, entry in raw_snapshot.items():
                if isinstance(entry, dict):
                    uid_int = int(k)
                    self._miner_telemetry.setdefault(uid_int, dict(entry))
                    nw = entry.get("network_witness")
                    if isinstance(nw, dict):
                        self._network_witnesses.setdefault(uid_int, dict(nw))
                        axon_ip = _normalize_ip_str(nw.get("axon_observed_ip"))
                        if axon_ip is not None:
                            self._axon_observed_ips.setdefault(uid_int, axon_ip)
        if isinstance(saved_meta, dict):
            self.runtime_metadata.update(saved_meta)
            private = raw.get("canary_counters")
            if isinstance(private, dict):
                self.runtime_metadata["canary_challenges_total"] = int(private["canary"])
                self._published_canaries = {k: int(v) for k, v in private["published"].items()}
        epoch_cnt = int(self.runtime_metadata.get("epoch_count") or self.runtime_metadata.get("epoch") or 0)
        canary_tot = int(self.runtime_metadata.get("canary_challenges_total") or 0)
        total_tot = int(self.runtime_metadata.get("total_challenges_total") or 0)
        self.runtime_metadata["epoch_count"] = max(0, epoch_cnt)
        self.runtime_metadata["epoch"] = max(0, epoch_cnt)
        self.runtime_metadata["canary_challenges_total"] = max(0, canary_tot)
        self.runtime_metadata["total_challenges_total"] = max(0, total_tot)
        self.runtime_metadata["canary_ratio_pct"] = (
            round((max(0, canary_tot) / max(0, total_tot)) * 100.0, 1) if total_tot > 0 else 0.0
        )

    def save_state(self) -> None:
        """Persist validator cooldown, EMA, weights, geo, telemetry snapshot, and runtime metadata atomically."""
        self._save_state()

    def _save_state(self) -> None:
        if self.state_path is None:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        miners_snapshot = self.get_miner_telemetry_snapshot()
        asn_tiers = {
            uid_key: str(entry["asn_tier"])
            for uid_key, entry in miners_snapshot.items()
            if entry.get("asn_tier") and entry["asn_tier"] != "unobserved"
        }
        verified_regions_str = {str(k): v for k, v in self._verified_regions.items()}
        claim_status_str = {str(k): v for k, v in self.region_claim_status.items()}
        runtime_meta = dict(self.runtime_metadata)
        epoch_cnt = max(0, int(runtime_meta.get("epoch_count") or runtime_meta.get("epoch") or 0))
        canary_tot = max(0, int(runtime_meta.get("canary_challenges_total") or 0))
        total_tot = max(0, int(runtime_meta.get("total_challenges_total") or 0))
        runtime_meta["epoch_count"] = epoch_cnt
        runtime_meta["epoch"] = epoch_cnt
        published = self._published_canaries
        if not published["total"] or epoch_cnt - published["epoch"] >= CANARY_COUNTER_EPOCHS:
            published.update(epoch=epoch_cnt, canary=canary_tot, total=total_tot)
        runtime_meta["canary_challenges_total"] = published["canary"]
        runtime_meta["total_challenges_total"] = total_tot
        runtime_meta["canary_ratio_pct"] = (
            round((published["canary"] / published["total"]) * 100.0, 1) if published["total"] > 0 else 0.0
        )
        runtime_meta["verified_regions"] = verified_regions_str
        runtime_meta["region_claim_status"] = claim_status_str
        runtime_meta.setdefault("last_weight_tx_status", None)
        payload = {
            "last_probed": dict(self._last_probed),
            "uid_hotkeys": {str(k): v for k, v in self.uid_hotkeys.items()},
            "fabrication_penalty": {str(k): v for k, v in self._fabrication_penalty.items()},
            "canary_grades": {str(k): v for k, v in self._canary_grades.items()},
            "canary_counters": {"canary": canary_tot, "published": dict(published)},
            "ema_scores": {str(k): v for k, v in self.ema_scores.items()},
            "weights": {str(k): v for k, v in self.weights.items()},
            "verified_regions": verified_regions_str,
            "region_claim_status": claim_status_str,
            "observed_prefixes": {str(k): v for k, v in self._observed_prefixes.items()},
            "asn_tiers": asn_tiers,
            "miners_snapshot": miners_snapshot,
            "runtime_metadata": runtime_meta,
        }
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.state_path.parent),
            prefix=".vantage_state_",
            suffix=".tmp",
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, sort_keys=True, indent=2)
            os.replace(tmp_name, self.state_path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def can_probe_target(self, target_url: str, now: float | None = None) -> bool:
        """Enforce global per-domain cooldown using canonical normalized hosts."""
        host = normalize_target_host(target_url)
        ts = time.time() if now is None else now
        last = self._last_probed.get(host)
        if last is not None and (ts - last) < self.domain_cooldown_s:
            return False
        self._last_probed[host] = ts
        self._last_probed.move_to_end(host)
        # LRU bound: evict the least recently probed hosts beyond MAX_LAST_PROBED.
        while len(self._last_probed) > MAX_LAST_PROBED:
            self._last_probed.popitem(last=False)
        self._save_state()
        return True

    def build_challenge(
        self,
        target_url: str,
        target_region: str = "APAC-ID",
        probe_tier: str = "tier2_browser",
        task_type: str | None = None,
        payload: dict | None = None,
        miner_uid: Optional[int] = None,
        receiver_hotkey: Optional[str] = None,
    ) -> VantageProbeSynapse:
        """Create a fresh challenge and record immutable challenge bounds.

        Call once per ``(round, miner_uid, hotkey)``: every miner gets its own ``task_id`` and
        128-bit ``nonce``. When ``miner_uid`` / ``receiver_hotkey`` are given they are recorded
        with the challenge, so a response carrying this ``(task_id, nonce)`` is only accepted
        from that miner. Miner B cannot submit an answer it copied from Miner A.
        """
        normalize_target_host(target_url)
        nonce = secrets.token_hex(16)
        deadline_ms = 5000 if probe_tier == "tier1_fast" else 12000
        eff_type = task_type or self.task_type
        # Mask canary task type on the wire so miners cannot short-circuit canary probes.
        wire_type = "live_probe" if eff_type == "canary" else eff_type
        task_id = str(uuid.uuid4())
        challenge_record: Dict[str, Any] = {
            "target_url": target_url,
            "target_region": target_region,
            "probe_tier": probe_tier,
            "deadline_ms": deadline_ms,
            "task_type": eff_type,
            "wire_task_type": wire_type,
            "nonce": nonce,
            "miner_uid": int(miner_uid) if miner_uid is not None else None,
            "receiver_hotkey": (receiver_hotkey or "").strip() or None,
        }
        outbound_payload = dict(payload) if isinstance(payload, dict) else {}
        if isinstance(payload, dict) and isinstance(payload.get("baseline_html"), str):
            challenge_record["baseline_html"] = payload["baseline_html"][:_EVIDENCE_BASELINE_MAX_CHARS]
            challenge_record["baseline_status"] = _safe_http_status({"status_code": payload.get("baseline_status", 200)}) or 200
            if isinstance(payload.get("baseline_final_url"), str):
                challenge_record["baseline_final_url"] = payload["baseline_final_url"]
        # Keep the validator's own fetch strictly validator-side; never leak it to miners.
        outbound_payload.pop("baseline_final_url", None)
        outbound_payload.pop("baseline_html", None)
        outbound_payload.pop("baseline_status", None)
        self._issued_challenges[task_id] = challenge_record
        while len(self._issued_challenges) > MAX_ISSUED_CHALLENGES:
            self._issued_challenges.pop(next(iter(self._issued_challenges)))
        self._record_challenge_counter(task_id, eff_type)
        return VantageProbeSynapse(
            task_id=task_id,
            task_type=wire_type,
            target_url=target_url,
            target_region=target_region,
            probe_tier=probe_tier,
            payload=outbound_payload,
            nonce=nonce,
            deadline_ms=deadline_ms,
        )

    def _challenge_constraints_match(
        self,
        response: VantageProbeSynapse,
        expected_challenge: Optional[VantageProbeSynapse] = None,
    ) -> Optional[int]:
        """Return authoritative validator deadline_ms if challenge fields match, else None."""
        issued = self._issued_challenges.get(response.task_id)
        if expected_challenge is not None:
            issued = {
                "target_url": expected_challenge.target_url,
                "target_region": expected_challenge.target_region,
                "probe_tier": expected_challenge.probe_tier,
                "deadline_ms": expected_challenge.deadline_ms,
                "task_type": expected_challenge.task_type,
                "wire_task_type": expected_challenge.task_type,
                "nonce": expected_challenge.nonce,
            }
        if issued is None:
            # Fail closed once validator is actively tracking issued challenges;
            # keep standalone unit tests working when no challenges were built yet.
            return int(response.deadline_ms) if not self._issued_challenges else None
        expected_wire_type = issued.get("wire_task_type", issued["task_type"])
        if (
            response.nonce != issued["nonce"]
            or response.target_url != issued["target_url"]
            or response.target_region != issued["target_region"]
            or response.probe_tier != issued["probe_tier"]
            or response.task_type != expected_wire_type
            or int(response.deadline_ms) != int(issued["deadline_ms"])
        ):
            return None
        # Per-miner binding: a challenge issued to one miner is never valid from another.
        bound_uid = issued.get("miner_uid")
        if bound_uid is not None and (
            response.miner_uid is None or int(response.miner_uid) != int(bound_uid)
        ):
            return None
        bound_hk = issued.get("receiver_hotkey")
        if bound_hk and (
            not response.signer_hotkey or not hmac.compare_digest(str(response.signer_hotkey), str(bound_hk))
        ):
            return None
        return int(issued["deadline_ms"])

    def verify_response(
        self,
        response: VantageProbeSynapse,
        secret: Optional[bytes | str] = None,
        keypair: Any = None,
        expected_hotkey: Optional[str] = None,
        expected_uid: Optional[int] = None,
        require_signature: Optional[bool] = None,
        expected_challenge: Optional[VantageProbeSynapse] = None,
        allow_hmac: Optional[bool] = None,
    ) -> bool:
        """Verify challenge bounds, UID binding, evidence hash, and cryptographic signature."""
        if expected_uid is not None and response.miner_uid != expected_uid:
            return False
        if self._challenge_constraints_match(response, expected_challenge=expected_challenge) is None:
            return False
        if not response.evidence_hash:
            return False
        if not hmac.compare_digest(response.evidence_hash, compute_evidence_hash(response)):
            return False

        eff_hmac_allowed = self.allow_hmac if allow_hmac is None else allow_hmac
        eff_secret = (secret if secret is not None else self.hmac_secret) if eff_hmac_allowed else None
        must_sign = self.require_signature if require_signature is None else require_signature
        if must_sign or response.signature or eff_secret is not None or keypair is not None or expected_hotkey is not None:
            return verify_synapse_signature(
                response,
                secret=eff_secret,
                keypair=keypair,
                expected_hotkey=expected_hotkey,
                allow_hmac=eff_hmac_allowed,
            )
        return True

    @staticmethod
    def _tlsn_key(resp: VantageProbeSynapse) -> str:
        return f"{resp.task_id}:{resp.miner_uid if resp.miner_uid is not None else -1}"

    @staticmethod
    def _tlsn_presentation(resp: VantageProbeSynapse) -> Optional[str]:
        result = resp.result if isinstance(resp.result, dict) else {}
        witness = result.get("tlsn_witness")
        b64 = witness.get("presentation_b64") if isinstance(witness, dict) else None
        return b64 if isinstance(b64, str) else None

    def prepare_tlsn_witnesses(self, responses: Sequence[VantageProbeSynapse]) -> None:
        """Run ``vantage-tlsn verify`` on every TLSNotary witness before scoring (no-op when off)."""
        self._tlsn_verified = {}
        if not self.tlsn_bin or not self.tlsn_notary_keys:
            return
        summary: Dict[str, Any] = {}
        for resp in responses:
            b64 = self._tlsn_presentation(resp)
            if b64 is None:
                continue
            ok, out = tlsn_witness.verify_presentation(self.tlsn_bin, b64)
            self._tlsn_verified[self._tlsn_key(resp)] = (ok, out)
            summary[self._tlsn_key(resp)] = (
                {"verified": True, "server_name": out.get("server_name"), "response_body_sha256": out.get("response_body_sha256")}
                if ok
                else {"verified": False, "error": out}
            )
        self.runtime_metadata["tlsn_witnesses_last_step"] = summary

    def _verified_tlsn_facts(self, resp: VantageProbeSynapse) -> Optional[Dict[str, Any]]:
        """Validate a cached TLSNotary witness and bind it to ``resp.result['evidence_html']``."""
        verdict = self._tlsn_verified.get(self._tlsn_key(resp))
        if verdict is None or not verdict[0]:
            return None
        evidence_html = (resp.result or {}).get("evidence_html") if isinstance(resp.result, dict) else None
        expected_body_sha256 = tlsn_witness.sha256_evidence_html(evidence_html)
        if expected_body_sha256 is None:
            return None
        matched, facts = tlsn_witness.check_witness(
            verdict[1],
            trusted_notary_keys=self.tlsn_notary_keys,
            target_url=resp.target_url,
            nonce=resp.nonce,
            now_unix=tlsn_witness.now_unix(),
            max_age_s=TLSN_MAX_AGE_S,
            expected_method="GET",
            expected_body_sha256=expected_body_sha256,
            require_status=True,
        )
        return facts if matched and isinstance(facts, dict) else None

    def tlsn_evidence_quality(self, resp: VantageProbeSynapse) -> Optional[float]:
        """Q_evid for the TLSNotary part of a response, or ``None`` when the witness is forged or
        does not match the challenge (the response then fails). Mirrors the Rust validator."""
        if not self.tlsn_notary_keys or not resp.target_url.startswith("https://"):
            return 1.0
        if self._tlsn_presentation(resp) is None:
            return TLSN_MISSING_EVIDENCE_QUALITY
        verdict = self._tlsn_verified.get(self._tlsn_key(resp))
        if verdict is None:
            return TLSN_MISSING_EVIDENCE_QUALITY
        if not verdict[0]:
            return None
        facts = self._verified_tlsn_facts(resp)
        return 1.0 if facts is not None else None

    def tlsn_witness_verified(self, resp: VantageProbeSynapse) -> bool:
        """True only for a TLSNotary witness that verified AND matches this challenge and body."""
        if not self.tlsn_notary_keys or not resp.target_url.startswith("https://"):
            return False
        if self._tlsn_presentation(resp) is None:
            return False
        return self._verified_tlsn_facts(resp) is not None

    def rtt_verdict_passed(self, uid: int, resp: VantageProbeSynapse) -> bool:
        """True when this response's signed RTT attestation verified and passed the PBQC bound."""
        cached = self._verified_rtt_by_task.get((int(uid), str(resp.task_id or "").strip()))
        return bool(cached is not None and cached[1].get("passed"))

    def default_scorer(
        self,
        resp: VantageProbeSynapse,
        *,
        expected_uid: Optional[int] = None,
        expected_hotkey: Optional[str] = None,
        observed_latency_ms: Optional[float] = None,
        keypair: Any = None,
        allow_hmac: Optional[bool] = None,
        canary_passed: bool = True,
    ) -> MinerObservation:
        """Convert a verified miner VantageProbeSynapse into a MinerObservation (fail-closed on errors)."""
        bound_uid = expected_uid if expected_uid is not None else int(resp.miner_uid if resp.miner_uid is not None else -1)
        effective_prefix = self._observed_prefixes.get(bound_uid) or resp.ip_prefix_hash
        effective_asn_tier, asn_source = classify_miner_asn_tier(
            self._resolve_miner_observed_ip(bound_uid),
            resp.asn,
            resp.asn_tier,
            asn_db_path=self.asn_db_path,
        )
        asn_verified = asn_source != "miner_claimed_unverified"
        auth_deadline = self._challenge_constraints_match(resp)
        # Only validator-measured latency counts. The miner's self-reported ``resp.latency_ms`` is
        # never used: without a validator measurement the latency is pinned to the challenge
        # deadline (zero speed score), so a fake "1 ms" claim can never raise a score.
        deadline_cap = float(auth_deadline if auth_deadline is not None else resp.deadline_ms)
        if observed_latency_ms is not None and math.isfinite(float(observed_latency_ms)):
            latency_val = float(observed_latency_ms)
        else:
            latency_val = deadline_cap

        issued_for_resp = self._issued_challenges.get(resp.task_id) or {}
        expected_verdict = issued_for_resp.get("expected_verdict")
        if expected_verdict not in VALID_STATUS_CLASSES:
            expected_verdict = None

        def _fail_obs(max_lat: float, region_name: str) -> MinerObservation:
            return MinerObservation(
                uid=bound_uid,
                correctness=0.0,
                geo_score=0.0,
                latency_ms=latency_val,
                evidence_valid=False,
                canary_passed=canary_passed,
                asn_tier=effective_asn_tier,
                asn_verified=asn_verified,
                ip_prefix_hash=effective_prefix,
                dom_hash=resp.dom_hash,
                status_class="ok",
                max_latency_ms=max_lat,
                region=region_name,
            )

        if (
            bound_uid < 0
            or auth_deadline is None
            or resp.status_class not in VALID_STATUS_CLASSES
            or not self.verify_response(
                resp,
                expected_uid=expected_uid,
                expected_hotkey=expected_hotkey,
                keypair=keypair,
                allow_hmac=allow_hmac,
            )
        ):
            return _fail_obs(
                float(auth_deadline if auth_deadline is not None else resp.deadline_ms),
                resp.claimed_region or resp.target_region,
            )

        claimed = (resp.claimed_region or "").strip()
        target = resp.target_region.strip()
        if claimed and claimed == target and self._verified_regions.get(bound_uid) == claimed:
            base_geo_score = 1.0
        elif self.allow_unverified_geo and claimed and claimed == target:
            base_geo_score = 0.75
        else:
            base_geo_score = 0.50

        result_map = resp.result if isinstance(resp.result, dict) else {}
        if not _result_payload_within_bounds(resp, result_map):
            return _fail_obs(float(auth_deadline), claimed or target)
        issued_tier = str(issued_for_resp.get("probe_tier") or resp.probe_tier or "")
        if not _strict_tier2_evidence_ok(
            issued_tier,
            result_map,
            strict_tier2=self.strict_tier2,
            disable_synthetic_evidence=self.disable_synthetic_evidence,
        ):
            return _fail_obs(float(auth_deadline), claimed or target)
        tlsn_quality = self.tlsn_evidence_quality(resp)
        if tlsn_quality is None:
            return _fail_obs(float(auth_deadline), claimed or target)

        reg_name = claimed or target
        submitted_rtt = "rtt_attestation" in result_map
        if submitted_rtt or self.strict_rtt_required():
            rtt_eval = self._evaluate_witness_rtt(
                bound_uid=bound_uid,
                expected_hotkey=expected_hotkey,
                syn_signer_hotkey=resp.signer_hotkey,
                result_map=result_map,
                claimed_region=reg_name,
                task_id=resp.task_id,
            )
            if rtt_eval is None:
                geo_score = 0.0
            else:
                _, rtt_verdict = rtt_eval
                conf = float(rtt_verdict["confidence"])
                if rtt_verdict["passed"]:
                    geo_score = round(min(1.0, max(0.0, base_geo_score * conf)), 6)
                else:
                    geo_score = round(min(0.65, max(0.0, base_geo_score * conf)), 6)
        else:
            geo_score = base_geo_score

        evidence_html = result_map.get("evidence_html")
        has_evidence_html = isinstance(evidence_html, str) and bool(evidence_html.strip())

        if resp.status_class == "waf_blocked":
            http_status = _safe_http_status(result_map)
            if http_status not in VALID_WAF_HTTP_STATUS:
                return _fail_obs(float(auth_deadline), claimed or target)
            if self.require_verifiable_evidence and not has_evidence_html:
                return _fail_obs(float(auth_deadline), claimed or target)
            waf_structural_hash: Optional[str] = None
            if has_evidence_html:
                assert isinstance(evidence_html, str)
                waf_analysis = analyze_html(evidence_html)
                sha256_waf = hashlib.sha256(evidence_html.encode("utf-8", errors="replace")).hexdigest()
                if not resp.dom_hash or resp.dom_hash not in (waf_analysis.dom_hash, sha256_waf):
                    return _fail_obs(float(auth_deadline), claimed or target)
                if waf_analysis.is_malicious:
                    return _fail_obs(float(auth_deadline), claimed or target)
                waf_structural_hash = waf_analysis.structural_dom_hash
            return MinerObservation(
                uid=bound_uid,
                correctness=0.0,
                geo_score=geo_score,
                latency_ms=latency_val,
                evidence_valid=True,
                canary_passed=canary_passed,
                asn_tier=effective_asn_tier,
                asn_verified=asn_verified,
                ip_prefix_hash=effective_prefix,
                dom_hash=resp.dom_hash,
                structural_dom_hash=waf_structural_hash,
                evidence_quality=tlsn_quality,
                status_class="waf_blocked",
                max_latency_ms=float(auth_deadline),
                region=claimed or target,
            )

        if self.require_verifiable_evidence and not has_evidence_html:
            return _fail_obs(float(auth_deadline), claimed or target)

        structural_dom_hash: Optional[str] = None
        false_positive = False
        volatile_markup = False
        baseline_dom_hash: Optional[str] = None
        witness_digest: Optional[str] = None
        presentation = self._tlsn_presentation(resp)
        if presentation:
            witness_digest = hashlib.sha256(presentation.encode("utf-8", errors="replace")).hexdigest()
        issued_baseline = issued_for_resp.get("baseline_html")
        if isinstance(issued_baseline, str) and issued_baseline:
            baseline_dom_hash = hashlib.sha256(
                issued_baseline[:MAX_EVIDENCE_HTML_CHARS].encode("utf-8", errors="replace")
            ).hexdigest()
        if has_evidence_html:
            assert isinstance(evidence_html, str)
            volatile_markup = has_volatile_markup(evidence_html)
            analysis = analyze_html(evidence_html)
            sha256_html = hashlib.sha256(evidence_html.encode("utf-8", errors="replace")).hexdigest()
            if not resp.dom_hash or resp.dom_hash not in (analysis.dom_hash, sha256_html):
                return _fail_obs(float(auth_deadline), claimed or target)
            structural_dom_hash = analysis.structural_dom_hash

            rpc_ok, unverified_rpc_claims = _extract_validated_rpc_signals(
                evidence_html, result_map, analysis.script_count
            )
            if not rpc_ok:
                return _fail_obs(float(auth_deadline), claimed or target)

            # Treat unattested rpc_calls as untrusted claims recorded in metadata; only score
            # RPC signals when a cryptographic runtime witness verifies against validator key/secret.
            runtime_attested = bool(
                unverified_rpc_claims
                and self._verify_runtime_witness_for(resp, result_map)
            )
            if unverified_rpc_claims and not runtime_attested:
                claims_map = self.runtime_metadata.setdefault("unverified_rpc_claims", {})
                claims_map[resp.task_id] = list(unverified_rpc_claims)
                while len(claims_map) > MAX_UNVERIFIED_RPC_CLAIMS:
                    claims_map.pop(next(iter(claims_map)))

            rpc_signals = unverified_rpc_claims if runtime_attested else []
            combined_signals = list(analysis.signals)
            for sig in rpc_signals:
                if sig not in combined_signals:
                    combined_signals.append(sig)
            eff_risk_score = analysis.risk_score
            eff_is_malicious = analysis.is_malicious
            attested_rpc_sim = (
                simulate_rpc_calls_ground_truth(resp.target_url, result_map.get("rpc_calls") or [])
                if runtime_attested
                else None
            )
            if attested_rpc_sim is not None:
                sim_map = self.runtime_metadata.setdefault("last_deterministic_simulations", {})
                sim_map[f"{resp.task_id}:{bound_uid}"] = {
                    "engine": attested_rpc_sim.get("engine"),
                    "chain": attested_rpc_sim.get("chain"),
                    "verdict": attested_rpc_sim.get("verdict"),
                    "blocked": bool(attested_rpc_sim.get("blocked")),
                    "state_diff": attested_rpc_sim.get("state_diff", []),
                }
                while len(sim_map) > MAX_UNVERIFIED_RPC_CLAIMS:
                    sim_map.pop(next(iter(sim_map)))
                if attested_rpc_sim.get("blocked"):
                    eff_risk_score = max(eff_risk_score, float(attested_rpc_sim.get("risk_score", 0.0)))
                    eff_is_malicious = True
                    for sim_reason in attested_rpc_sim.get("reasons", []):
                        if sim_reason not in combined_signals:
                            combined_signals.append(sim_reason)
            ext_js = result_map.get("external_script_evidence")
            ext_urls_val = result_map.get("external_script_urls")
            if isinstance(ext_js, str) and ext_js.strip():
                claimed_sha = result_map.get("external_script_sha256")
                if not isinstance(claimed_sha, str) or not claimed_sha.strip():
                    return _fail_obs(float(auth_deadline), claimed or target)
                actual_sha = hashlib.sha256(ext_js.encode("utf-8", errors="replace")).hexdigest()
                if not hmac.compare_digest(claimed_sha.strip(), actual_sha):
                    return _fail_obs(float(auth_deadline), claimed or target)
                if ext_urls_val is None or not _external_script_urls_match(
                    resp.target_url, analysis.external_scripts, ext_urls_val
                ):
                    return _fail_obs(float(auth_deadline), claimed or target)
                if analysis.external_scripts:
                    ext_analysis = analyze_script_js(ext_js)
                    for sig in ext_analysis.signals:
                        if sig not in combined_signals:
                            combined_signals.append(sig)
                    eff_risk_score = max(eff_risk_score, ext_analysis.risk_score)
                    eff_is_malicious = eff_is_malicious or ext_analysis.is_malicious
            elif ext_urls_val is not None and not _external_script_urls_match(
                resp.target_url, analysis.external_scripts, ext_urls_val
            ):
                return _fail_obs(float(auth_deadline), claimed or target)

            http_status = _safe_http_status(result_map)
            issued = self._issued_challenges.get(resp.task_id) or {}
            baseline_html = issued.get("baseline_html")
            baseline_status = int(issued.get("baseline_status", 200))
            val_delta = (
                compute_cloaking_delta(
                    baseline_html[:MAX_EVIDENCE_HTML_CHARS],
                    evidence_html,
                    base_status=baseline_status,
                    reg_status=http_status or 200,
                )
                if isinstance(baseline_html, str)
                else 0.0
            )

            try:
                _, verdict_domain = _sanitize_url_for_feed(resp.target_url)
            except Exception:
                verdict_domain = ""
            phish_domain = (urlparse(resp.target_url).hostname or "").rstrip(".").lower()
            phishing_truth = analyze_phishing_lure_html(resp.target_url, phish_domain, evidence_html)
            if resp.status_class == "phishing_risk":
                # Non-cloaked phishing is reproducible: the validator re-runs the same analyzer on
                # the same URL and HTML. A claim it cannot reproduce on a site no public list names, or
                # one against a verified benign/decoy target, is a false positive.
                publicly_listed = (
                    self.discovery_baseline is not None and self.discovery_baseline.is_listed(resp.target_url)
                )
                if (
                    (phishing_truth.is_phishing or publicly_listed)
                    and expected_verdict in (None, "phishing_risk")
                    and not is_verified_defi_origin(verdict_domain)
                ):
                    # A listed page our analyzer finds nothing on pays the same as "clean" would, so a
                    # miner with a better detector is not punished and copying the list gains nothing.
                    correctness = max(0.85, min(1.0, float(phishing_truth.risk_score)))
                else:
                    correctness = 0.0
                    false_positive = True
            elif resp.status_class == "cloaked_malicious":
                if not combined_signals:
                    return _fail_obs(float(auth_deadline), claimed or target)
                rpc_risk = round(min(1.0, 0.35 * len(rpc_signals)), 6)
                val_risk = max(eff_risk_score, rpc_risk)
                correctness = max(0.0, min(1.0, max(val_delta, val_risk, 0.85)))
                if not analysis.signals and not rpc_signals:
                    correctness = min(correctness, 0.80)
                benign_truth = expected_verdict == "clean"
                if not benign_truth and isinstance(baseline_html, str) and is_verified_defi_origin(verdict_domain):
                    base_fp = analyze_html(baseline_html[:MAX_EVIDENCE_HTML_CHARS])
                    benign_truth = is_symmetric_static_web3_surface(
                        verdict_domain,
                        resp.target_url,
                        same_full_body=False,
                        delta=val_delta,
                        base_status=baseline_status,
                        reg_status=http_status or 200,
                        base_external_scripts=base_fp.external_scripts,
                        reg_external_scripts=analysis.external_scripts,
                        signals=combined_signals,
                    )
                if benign_truth and not self.tlsn_witness_verified(resp):
                    correctness = 0.0
                    false_positive = True
                if (
                    not analysis.signals
                    and attested_rpc_sim is not None
                    and attested_rpc_sim.get("verdict") == "ALLOW"
                    and not attested_rpc_sim.get("blocked")
                ):
                    correctness = 0.0
                    false_positive = True
            else:
                has_drainer_claim = any(
                    not str(s).startswith(("cloaking:", "obfuscation:"))
                    for s in resp.drainer_signals
                )
                symmetric_verified_defi = False
                structural_match = False
                if isinstance(baseline_html, str):
                    try:
                        _, dom_clean = _sanitize_url_for_feed(resp.target_url)
                    except Exception:
                        dom_clean = ""
                    base_analysis = analyze_html(baseline_html[:MAX_EVIDENCE_HTML_CHARS])
                    structural_match = (
                        bool(base_analysis.structural_dom_hash)
                        and base_analysis.structural_dom_hash == analysis.structural_dom_hash
                        and (baseline_status < 400) == ((http_status or 200) < 400)
                    )
                    symmetric_verified_defi = is_symmetric_static_web3_surface(
                        dom_clean,
                        resp.target_url,
                        same_full_body=False,
                        delta=val_delta,
                        base_status=baseline_status,
                        reg_status=http_status or 200,
                        base_external_scripts=base_analysis.external_scripts,
                        reg_external_scripts=analysis.external_scripts,
                        signals=combined_signals,
                    )
                if (
                    (eff_is_malicious and not symmetric_verified_defi)
                    or rpc_signals
                    or has_drainer_claim
                    or http_status not in VALID_CLEAN_HTTP_STATUS
                ):
                    return _fail_obs(float(auth_deadline), claimed or target)
                if isinstance(baseline_html, str):
                    eff_dyn_delta = 0.0 if (structural_match or symmetric_verified_defi) else val_delta
                    correctness = max(0.85, min(1.0, round(0.90 - (0.05 * eff_dyn_delta), 6)))
                else:
                    correctness = 0.80 if val_delta == 0.0 else max(0.0, min(1.0, 0.80 - val_delta))
                # Missed detection: a "clean" verdict on a validator-reproducible phishing lure or
                # on a canary whose ground truth is malicious earns no correctness credit.
                if expected_verdict in MALICIOUS_VERDICTS or (
                    expected_verdict is None
                    and phishing_truth.is_phishing
                    and not is_verified_defi_origin(verdict_domain)
                ):
                    correctness = 0.0
        else:
            correctness = 0.0
            if resp.status_class == "phishing_risk":
                return _fail_obs(float(auth_deadline), claimed or target)
            if resp.status_class == "cloaked_malicious" and resp.drainer_signals:
                correctness = max(0.0, min(1.0, max(float(resp.cloaking_delta), 0.85)))
            elif resp.status_class == "clean" and not resp.drainer_signals:
                http_status = _safe_http_status(result_map)
                if http_status in VALID_CLEAN_HTTP_STATUS:
                    delta_val = float(resp.cloaking_delta)
                    correctness = 0.80 if delta_val == 0.0 else max(0.0, min(1.0, 0.80 - delta_val))
            if correctness <= 0.0:
                return _fail_obs(float(auth_deadline), claimed or target)

        return MinerObservation(
            uid=bound_uid,
            correctness=correctness,
            geo_score=geo_score,
            latency_ms=latency_val,
            evidence_valid=True,
            canary_passed=canary_passed,
            asn_tier=effective_asn_tier,
            asn_verified=asn_verified,
            ip_prefix_hash=effective_prefix,
            dom_hash=resp.dom_hash,
            structural_dom_hash=structural_dom_hash,
            evidence_quality=tlsn_quality,
            status_class="ok",
            max_latency_ms=float(auth_deadline),
            region=claimed or target,
            false_positive=false_positive,
            baseline_dom_hash=baseline_dom_hash,
            volatile_markup=volatile_markup,
            witness_digest=witness_digest,
        )

    def _sync_verified_cloaked_findings_to_sqlite(
        self,
        responses: Sequence[VantageProbeSynapse],
        observations: Sequence[MinerObservation],
    ) -> None:
        """Persist verified cloaked findings into VANTAGE_DB_PATH with /24 quorum + outlier gating."""
        raw_db_path = os.getenv("VANTAGE_DB_PATH", "").strip()
        if not raw_db_path:
            return
        db_path = Path(raw_db_path)
        if not db_path.is_file():
            return

        groups: Dict[Tuple[str, str], Dict[str, Any]] = {}
        for idx, (resp, obs) in enumerate(zip(responses, observations)):
            if obs.uid < 0 or not obs.evidence_valid or not obs.canary_passed:
                continue
            if not reward_mod.passes_hard_gate(obs):
                continue
            issued_rec = self._issued_challenges.get(resp.task_id) or {}
            if (resp.task_type or "").strip() == "canary" or issued_rec.get("task_type") == "canary":
                continue
            try:
                sanitized_url, domain = _sanitize_url_for_feed(resp.target_url)
            except Exception:
                continue
            if not domain:
                continue
            target_region = (obs.region or resp.claimed_region or resp.target_region or "APAC-ID").strip().upper()
            raw_pref = self._observed_prefixes.get(int(obs.uid)) or obs.ip_prefix_hash
            prefix_key = (
                raw_pref.strip()
                if isinstance(raw_pref, str) and raw_pref.strip()
                else f"uid:{obs.uid}"
            )
            grp = groups.setdefault(
                (sanitized_url, target_region),
                {
                    "domain": domain,
                    "malicious_prefixes": set(),
                    "clean_prefixes": set(),
                    "any_runtime_attested": False,
                    "total_valid_obs": 0,
                    "malicious_candidates": [],
                },
            )
            grp["total_valid_obs"] += 1

            if resp.status_class == "cloaked_malicious":
                if float(obs.correctness) < 0.50:
                    continue
                rmap = resp.result if isinstance(resp.result, dict) else {}
                runtime_attested = self._verify_runtime_witness_for(resp, rmap)
                grp["malicious_prefixes"].add(prefix_key)
                if runtime_attested:
                    grp["any_runtime_attested"] = True
                grp["malicious_candidates"].append((idx, runtime_attested))
            elif resp.status_class == "clean":
                grp["clean_prefixes"].add(prefix_key)

        if not groups:
            return

        now_iso = datetime.now(timezone.utc).isoformat()
        rows_to_upsert: List[Tuple[Any, ...]] = []
        for (sanitized_url, target_region), grp in groups.items():
            mal_count = len(grp["malicious_prefixes"])
            clean_count = len(grp["clean_prefixes"])
            if mal_count == 0 or mal_count <= clean_count:
                continue
            domain = grp["domain"]
            is_uncorroborated = mal_count < 2 and not grp["any_runtime_attested"]
            if is_uncorroborated and (is_verified_defi_origin(domain) or not self.allow_uncorroborated_sync):
                continue
            cands = grp["malicious_candidates"]
            if not cands:
                continue
            best_idx, _ = max(
                cands,
                key=lambda item: (1 if item[1] else 0, float(observations[item[0]].correctness)),
            )
            resp = responses[best_idx]
            obs = observations[best_idx]
            if float(obs.correctness) < 0.50:
                continue
            try:
                result_map = resp.result if isinstance(resp.result, dict) else {}
                evidence_html = str(result_map.get("evidence_html") or "")
                reg_status = _safe_http_status(result_map) or 200
                reg_analysis = analyze_html(evidence_html) if evidence_html else None

                issued = self._issued_challenges.get(resp.task_id) or {}
                baseline_html = issued.get("baseline_html")
                baseline_status = _safe_http_status({"status_code": issued.get("baseline_status", 200)}) or 200
                base_analysis = analyze_html(baseline_html) if isinstance(baseline_html, str) and baseline_html else None

                us_dom_hash = (
                    base_analysis.dom_hash
                    if base_analysis is not None
                    else hashlib.sha256(f"US-DC:{domain}".encode("utf-8")).hexdigest()
                )
                reg_dom_hash = str(resp.dom_hash or (reg_analysis.dom_hash if reg_analysis is not None else ""))

                signals: List[str] = list(reg_analysis.signals) if reg_analysis is not None else []
                for sig in (resp.drainer_signals or []):
                    if sig and sig not in signals:
                        signals.append(sig)
                if not signals:
                    continue

                cloaking_delta = (
                    float(
                        compute_cloaking_delta(
                            baseline_html[:MAX_EVIDENCE_HTML_CHARS],
                            evidence_html,
                            base_status=baseline_status,
                            reg_status=reg_status,
                        )
                    )
                    if isinstance(baseline_html, str) and evidence_html
                    else float(resp.cloaking_delta or 0.0)
                )
                risk_score = round(
                    min(
                        1.0,
                        max(
                            float(reg_analysis.risk_score if reg_analysis is not None else 0.0),
                            cloaking_delta,
                            float(obs.correctness),
                        ),
                    ),
                    4,
                )
                ev_payload = json.dumps(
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
                evidence_hash = hashlib.sha256(ev_payload.encode("utf-8")).hexdigest()
                base_title = (base_analysis.title if base_analysis and base_analysis.title else f"{domain} - Overview")
                reg_title = (reg_analysis.title if reg_analysis and reg_analysis.title else base_title)
                us_dc_json = json.dumps(
                    {
                        "region": "US-DC",
                        "asn_tier": "datacenter",
                        "status_code": baseline_status,
                        "status_class": (
                            "cloaked_malicious"
                            if (base_analysis is not None and base_analysis.is_malicious)
                            else "clean"
                        ),
                        "title": base_title,
                        "dom_hash": us_dom_hash,
                        "dom_snippet": (baseline_html[:220] if isinstance(baseline_html, str) else ""),
                        "drainer_signals": list(base_analysis.signals) if base_analysis is not None else [],
                    }
                )
                regional_json = json.dumps(
                    {
                        "region": target_region,
                        "asn_tier": obs.asn_tier,
                        "status_code": reg_status,
                        "status_class": "cloaked_malicious",
                        "title": reg_title,
                        "dom_hash": reg_dom_hash,
                        "dom_snippet": evidence_html[:220],
                        "drainer_signals": signals,
                        "_consensus": {
                            "challenge_nonce": resp.nonce,
                            "consensus_slash24_count": mal_count,
                            "miner_observations_count": grp["total_valid_obs"],
                            "multi_region_independent": False,
                            "geo_verified": self.region_claim_status.get(int(obs.uid)) == "egress_verified",
                        },
                    }
                )
                execution_mode = (
                    "single_miner_uncorroborated"
                    if (mal_count == 1 and clean_count == 0 and not grp["any_runtime_attested"])
                    else "validator_consensus"
                )
                rows_to_upsert.append(
                    (
                        domain,
                        sanitized_url,
                        target_region,
                        1,
                        "cloaked_malicious",
                        round(cloaking_delta, 4),
                        risk_score,
                        json.dumps(signals),
                        us_dc_json,
                        regional_json,
                        evidence_hash,
                        "validator_consensus+http_prober",
                        0,
                        execution_mode,
                        now_iso,
                        now_iso,
                    )
                )
            except Exception:
                continue

        if not rows_to_upsert:
            return

        conn: Optional[sqlite3.Connection] = None
        try:
            conn = sqlite3.connect(str(db_path), timeout=5.0, check_same_thread=False)
            conn.execute("PRAGMA busy_timeout=5000;")
            has_scans = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='scans'"
            ).fetchone()
            if not has_scans:
                return
            cols = {row[1] for row in conn.execute("PRAGMA table_info(scans)").fetchall()}
            required_cols = {
                "domain",
                "sanitized_url",
                "target_region",
                "is_cloaked",
                "status_class",
                "cloaking_delta",
                "risk_score",
                "drainer_signals",
                "us_dc_json",
                "regional_json",
                "evidence_hash",
                "probe_source",
                "is_simulated",
                "execution_mode",
                "scan_count",
                "first_seen_at",
                "last_seen_at",
            }
            if not required_cols.issubset(cols):
                return

            if conn.in_transaction:
                conn.commit()
            conn.execute("BEGIN IMMEDIATE")
            try:
                for row_vals in rows_to_upsert:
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
                        row_vals,
                    )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
        except Exception:
            return
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _issued_target(self, resp: VantageProbeSynapse) -> str:
        issued = self._issued_challenges.get(str(resp.task_id or "").strip()) or {}
        return str(issued.get("target_url") or resp.target_url or "").strip()

    def _issued_truth(self, resp: VantageProbeSynapse) -> Optional[str]:
        issued = self._issued_challenges.get(str(resp.task_id or "").strip()) or {}
        truth = issued.get("known_truth")
        return truth if truth in ("phishing_risk", "clean") else None

    def _grade_discoveries(
        self, responses: Sequence[VantageProbeSynapse], observations: List[MinerObservation]
    ) -> List[str]:
        """Set ``discovery_novelty`` in place from the public baseline; return one grade per answer."""
        grades = ["none"] * len(observations)
        baseline = self.discovery_baseline
        if baseline is None:
            return grades

        accusers: Dict[int, str] = {}
        prefixes_by_target: Dict[str, set[str]] = {}
        for idx, (resp, obs) in enumerate(zip(responses, observations)):
            issued = self._issued_challenges.get(str(resp.task_id or "").strip()) or {}
            if (
                obs.uid < 0
                or resp.status_class not in MALICIOUS_VERDICTS
                or issued.get("task_type") == "canary"
                or obs.false_positive
                or obs.correctness < 0.5
                or not reward_mod.passes_hard_gate(obs)
            ):
                continue
            target = self._issued_target(resp)
            accusers[idx] = target
            prefix = self._observed_prefixes.get(int(obs.uid)) or obs.ip_prefix_hash
            if prefix:
                prefixes_by_target.setdefault(target, set()).add(prefix)

        datacenter_sees: Dict[str, Optional[bool]] = {}
        for idx, target in accusers.items():
            resp = responses[idx]
            if target not in datacenter_sees:
                issued = self._issued_challenges.get(str(resp.task_id or "").strip()) or {}
                html = issued.get("baseline_html")
                host = (urlparse(target).hostname or "").rstrip(".").lower()
                datacenter_sees[target] = (
                    analyze_html(html).is_malicious
                    or analyze_phishing_lure_html(target, host, html).is_phishing
                    if isinstance(html, str)
                    else None
                )
            grades[idx], novelty = grade_finding(
                accuses_target=True,
                credited=True,
                corroborated=len(prefixes_by_target.get(target, ())) >= 2 or self.tlsn_witness_verified(resp),
                listed=baseline.is_listed(target),
                datacenter_sees_it=datacenter_sees[target],
            )
            observations[idx] = replace(observations[idx], discovery_novelty=novelty)
        return grades

    def _datacenter_redirects(
        self, responses: Sequence[VantageProbeSynapse], observations: Sequence[MinerObservation]
    ) -> List[Dict[str, Any]]:
        """Targets that sent the validator's datacenter fetch to another owner's site but showed miners a page.

        Needs miners on two IP prefixes, or one with a verified TLSNotary proof. The result is a lead for a
        person to review: miners report their own landing URL, and a real site can redirect by country. It
        changes no score, and nothing is published or blocked because of it.
        """
        prefixes: Dict[str, set[str]] = {}
        proven: set[str] = set()
        landed: Dict[str, str] = {}
        for resp, obs in zip(responses, observations):
            issued = self._issued_challenges.get(str(resp.task_id or "").strip()) or {}
            target, datacenter_url = str(issued.get("target_url") or ""), issued.get("baseline_final_url")
            result = resp.result if isinstance(resp.result, dict) else {}
            miner_url = result.get("final_url")
            if (
                not isinstance(datacenter_url, str)
                or not isinstance(miner_url, str)
                or issued.get("baseline_status") != 200
                or issued.get("task_type") == "canary"
                or obs.uid < 0
                or not obs.evidence_valid
                or not obs.canary_passed
                or obs.asn_tier == "datacenter"
                or _safe_http_status(result) != 200
            ):
                continue
            try:
                hidden = left_the_site(target, datacenter_url) and not left_the_site(target, miner_url)
            except ValueError:
                continue
            if not hidden:
                continue
            landed[target] = datacenter_url
            prefix = self._observed_prefixes.get(int(obs.uid)) or obs.ip_prefix_hash
            if prefix:
                prefixes.setdefault(target, set()).add(prefix)
            if self.tlsn_witness_verified(resp):
                proven.add(target)
        return [
            {
                "target_url": target,
                "datacenter_landed_on": urlparse(url).hostname,
                "miner_prefixes": len(prefixes.get(target, ())),
                "tlsnotary": target in proven,
                "found_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }
            for target, url in landed.items()
            if target in proven or len(prefixes.get(target, ())) >= 2
        ]

    def _early_warning_credit(self, burn: reward_mod.ReserveBurnOutcome) -> Optional[Dict[str, Any]]:
        """Settled early-warning credit by UID, or None when the pool is off or cannot be trusted."""
        if self.early_warning_dir is None or burn.burn_uid is None:
            return None
        try:
            by_hotkey, digest = load_credits(
                self.early_warning_dir / "settlement.json", netuid=self.runtime_metadata.get("netuid")
            )
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            logging.getLogger(__name__).error("early-warning settlement ignored: %s", exc)
            return None
        return {
            "settlement_sha256": digest,
            "credit": {uid: by_hotkey[hk] for uid, hk in self.uid_hotkeys.items() if by_hotkey.get(hk, 0) > 0},
        }

    def _save_early_warning_reveals(
        self, responses: Sequence[VantageProbeSynapse], observations: Sequence[MinerObservation]
    ) -> None:
        """Keep the lists miners reveal. The daily settlement checks them against the chain."""
        if self.early_warning_dir is None:
            return
        for resp, obs in zip(responses, observations):
            hotkey = self.uid_hotkeys.get(int(obs.uid))
            result = resp.result if isinstance(resp.result, dict) else {}
            if hotkey and obs.evidence_valid:
                save_reveals(self.early_warning_dir, hotkey, result.get("early_warning_reveals"))

    def record_round_submission(self) -> None:
        """Attach the on-chain submission of this epoch's weights to its round log."""
        if self.round_log_dir is None or self._last_round_log is None:
            return
        meta = self.runtime_metadata
        status = meta.get("last_weight_tx_status")
        submission: Dict[str, Any] = {"status": status}
        # A skipped or failed epoch must not inherit the previous epoch's extrinsic.
        if not str(status).startswith(("skipped_", "rate_limited:", "error:", "commit_reveal_required")):
            submission["extrinsic"] = meta.get("last_weight_extrinsic_hash")
            submission["version_key"] = meta.get("last_weight_version_key")
            if status == "crv3_committed":
                submission["reveal_round"] = meta.get("last_weight_reveal_round")
        self._last_round_log["submission"] = submission
        write_round_log(self.round_log_dir, self._last_round_log)

    def evaluate_step(
        self,
        responses: List[VantageProbeSynapse],
        scorer_fn: Optional[Callable[[VantageProbeSynapse], MinerObservation]] = None,
        expected_bindings: Optional[List[Tuple[int, Optional[str]]]] = None,
        active_uids: Optional[Iterable[int]] = None,
        observed_latencies_ms: Optional[List[Optional[float]]] = None,
        allow_hmac: Optional[bool] = None,
        failed_canary_uids: Optional[Iterable[int]] = None,
        sync_sqlite: bool = True,
    ) -> Dict[int, float]:
        """Score responses, prune off-metagraph UIDs, zero offline weights, and persist state."""
        active_uids = None if active_uids is None else [int(u) for u in active_uids]
        self.prepare_tlsn_witnesses(responses)
        failed_canary_set = {int(u) for u in failed_canary_uids} if failed_canary_uids is not None else set()
        if observed_latencies_ms is not None and len(observed_latencies_ms) != len(responses):
            raise ValueError("observed_latencies_ms length must match responses length")
        latencies: List[Optional[float]] = (
            list(observed_latencies_ms) if observed_latencies_ms is not None else [None] * len(responses)
        )
        if expected_bindings is not None:
            if len(expected_bindings) != len(responses):
                raise ValueError("expected_bindings length must match responses length")
            # A new hotkey on a known UID resets that UID's state BEFORE anything is scored.
            for exp_uid, exp_hk in expected_bindings:
                if exp_uid is not None and int(exp_uid) >= 0 and exp_hk:
                    self.observe_uid_hotkey(int(exp_uid), exp_hk)
        failed_canary_set |= self.fabrication_penalized_uids()
        if expected_bindings is not None:
            observations = [
                self.default_scorer(
                    resp,
                    expected_uid=exp_uid,
                    expected_hotkey=exp_hk,
                    observed_latency_ms=obs_lat,
                    allow_hmac=allow_hmac,
                    canary_passed=(exp_uid not in failed_canary_set),
                )
                if scorer_fn is None
                else scorer_fn(resp)
                for resp, (exp_uid, exp_hk), obs_lat in zip(responses, expected_bindings, latencies)
            ]
        else:
            if scorer_fn is not None:
                observations = [scorer_fn(resp) for resp in responses]
            else:
                observations = [
                    self.default_scorer(
                        resp,
                        allow_hmac=allow_hmac,
                        observed_latency_ms=obs_lat,
                        canary_passed=(
                            (int(resp.miner_uid) not in failed_canary_set)
                            if resp.miner_uid is not None
                            else True
                        ),
                    )
                    for resp, obs_lat in zip(responses, latencies)
                ]

        self.runtime_metadata["epoch_count"] = int(self.runtime_metadata.get("epoch_count") or 0) + 1
        self.runtime_metadata["epoch"] = self.runtime_metadata["epoch_count"]
        for resp in responses:
            self._record_challenge_counter(resp.task_id, resp.task_type)

        asn_sources_by_uid: Dict[int, str] = {}
        normalized_observations: List[MinerObservation] = []
        for resp, obs in zip(responses, observations):
            if obs.uid < 0:
                normalized_observations.append(obs)
                continue
            uid_int = int(obs.uid)
            eff_tier, asn_source = classify_miner_asn_tier(
                self._resolve_miner_observed_ip(uid_int),
                resp.asn,
                obs.asn_tier if scorer_fn is not None else resp.asn_tier,
                asn_db_path=self.asn_db_path,
            )
            asn_sources_by_uid[uid_int] = asn_source
            asn_verified = asn_source != "miner_claimed_unverified"
            if eff_tier != obs.asn_tier or asn_verified != obs.asn_verified:
                obs = replace(obs, asn_tier=eff_tier, asn_verified=asn_verified)
            normalized_observations.append(obs)
        observations = normalized_observations
        self._grade_canaries(responses, observations)

        # Epoch-level consensus outlier defense: unattested minority cloaked_malicious vs >=2/3 clean.
        # Group by (target_url, region) using _issued_challenges[task_id] so multi-miner probes of
        # the same target in the same epoch are evaluated jointly even across distinct task_ids.
        outlier_flags_by_uid: Dict[int, List[str]] = {}
        task_groups: Dict[str, List[int]] = {}
        for idx, (resp, obs) in enumerate(zip(responses, observations)):
            tid = str(resp.task_id or "").strip()
            if tid and obs.uid >= 0 and obs.evidence_valid:
                issued_rec = self._issued_challenges.get(tid)
                if isinstance(issued_rec, dict) and issued_rec.get("target_url"):
                    norm_url = str(issued_rec["target_url"]).strip()
                    norm_reg = str(
                        obs.region
                        or resp.claimed_region
                        or issued_rec.get("target_region")
                        or ""
                    ).strip().upper()
                    group_key = f"url:{norm_url}|reg:{norm_reg}"
                else:
                    norm_url = str(resp.target_url or "").strip()
                    norm_reg = str(
                        obs.region or resp.claimed_region or resp.target_region or ""
                    ).strip().upper()
                    group_key = f"url:{norm_url}|reg:{norm_reg}" if (norm_url and norm_reg) else tid
                task_groups.setdefault(group_key, []).append(idx)

        # Asymmetric "1-vs-7" consensus: a cloaked-malicious report backed by a verified
        # TLSNotary witness AND a passing signed RTT verdict outranks any number of clean reports
        # from the same region (see subnet/asymmetric_consensus.py). Detect those witnesses first
        # so the unattested-outlier cap below never suppresses them.
        asym_witness_idx: set[int] = set()
        for idx, (resp, obs) in enumerate(zip(responses, observations)):
            if (
                obs.uid >= 0
                and resp.status_class == "cloaked_malicious"
                and reward_mod.passes_hard_gate(obs)
                and self.tlsn_witness_verified(resp)
                and self.rtt_verdict_passed(obs.uid, resp)
            ):
                asym_witness_idx.add(idx)

        for tid, idxs in task_groups.items():
            def _prefix_of(i: int) -> Optional[str]:
                o = observations[i]
                raw = self._observed_prefixes.get(int(o.uid)) or o.ip_prefix_hash
                if isinstance(raw, str) and raw.strip():
                    return raw.strip()
                return None

            all_prefixes: set[str] = set()
            clean_dom_prefixes: Dict[str, set[str]] = {}
            malicious_prefixes: set[str] = set()
            for i in idxs:
                pref = _prefix_of(i)
                if not pref:
                    continue
                all_prefixes.add(pref)
                cls = responses[i].status_class
                if cls == "clean":
                    sdom = observations[i].structural_dom_hash
                    if isinstance(sdom, str) and sdom.strip():
                        clean_dom_prefixes.setdefault(sdom, set()).add(pref)
                elif cls == "cloaked_malicious":
                    malicious_prefixes.add(pref)

            total_prefs = len(all_prefixes)
            if total_prefs == 0:
                continue
            if total_prefs >= 3:
                has_clean_supermajority = any(
                    len(prefs) * 3 >= total_prefs * 2 for prefs in clean_dom_prefixes.values()
                )
                if not has_clean_supermajority or len(malicious_prefixes) * 3 > total_prefs:
                    continue
            elif total_prefs == 2:
                has_clean_peer = any(len(prefs) >= 1 for prefs in clean_dom_prefixes.values())
                if not (has_clean_peer and len(malicious_prefixes) == 1):
                    continue
            else:
                if len(malicious_prefixes) != 1:
                    continue
                sample_url = ""
                for i in idxs:
                    issued_rec = self._issued_challenges.get(str(responses[i].task_id or "").strip())
                    sample_url = str(
                        (issued_rec or {}).get("target_url") or responses[i].target_url or ""
                    ).strip()
                    if sample_url:
                        break
                try:
                    _, grp_domain = _sanitize_url_for_feed(sample_url) if sample_url else ("", "")
                except Exception:
                    grp_domain = ""
                if not is_verified_defi_origin(grp_domain):
                    continue

            for i in idxs:
                if responses[i].status_class != "cloaked_malicious" or i in asym_witness_idx:
                    continue
                rmap = responses[i].result if isinstance(responses[i].result, dict) else {}
                runtime_attested = self._verify_runtime_witness_for(responses[i], rmap)
                if not runtime_attested:
                    observations[i] = replace(
                        observations[i],
                        correctness=min(float(observations[i].correctness), 0.15),
                    )
                    uid_out = int(observations[i].uid)
                    logging.getLogger(__name__).warning(
                        "consensus_outlier_unattested_malicious uid=%s task_id=%s",
                        uid_out,
                        tid,
                    )
                    flags = outlier_flags_by_uid.setdefault(uid_out, [])
                    if "consensus_outlier_unattested_malicious" not in flags:
                        flags.append("consensus_outlier_unattested_malicious")

        discovery_grades = self._grade_discoveries(responses, observations)
        self._save_early_warning_reveals(responses, observations)
        redirects = self._datacenter_redirects(responses, observations)
        if redirects:
            found = {lead["target_url"] for lead in redirects}
            known = [
                lead
                for lead in self.runtime_metadata.get("datacenter_redirects") or []
                if lead["target_url"] not in found
            ]
            self.runtime_metadata["datacenter_redirects"] = [*known, *redirects][-MAX_DATACENTER_REDIRECTS:]

        asym_raw_overrides: Dict[int, float] = {}
        if asym_witness_idx:
            from subnet.asymmetric_consensus import AsymmetricProbeReport, evaluate_asymmetric_consensus

            url_groups: Dict[str, List[int]] = {}
            for idx, (resp, obs) in enumerate(zip(responses, observations)):
                if obs.uid < 0:
                    continue
                issued_rec = self._issued_challenges.get(str(resp.task_id or "").strip()) or {}
                url_key = str(issued_rec.get("target_url") or resp.target_url or "").strip()
                url_groups.setdefault(url_key, []).append(idx)
            asym_summary: List[Dict[str, Any]] = []
            for url_key, idxs in url_groups.items():
                if not any(i in asym_witness_idx for i in idxs):
                    continue
                reports = [
                    AsymmetricProbeReport(
                        observation=observations[i],
                        reported_malicious=responses[i].status_class == "cloaked_malicious",
                        zktls_verified=i in asym_witness_idx,
                        pbqc_rtt_passed=i in asym_witness_idx,
                    )
                    for i in idxs
                ]
                outcome = evaluate_asymmetric_consensus(reports)
                if not outcome.threat_convicted:
                    continue
                for i in idxs:
                    uid_i = int(observations[i].uid)
                    asym_raw_overrides[uid_i] = float(outcome.raw_scores.get(uid_i, 0.0))
                for uid_s in outcome.slashed_liar_uids:
                    flags = outlier_flags_by_uid.setdefault(int(uid_s), [])
                    if "asymmetric_consensus_slashed_liar" not in flags:
                        flags.append("asymmetric_consensus_slashed_liar")
                for uid_w in outcome.verified_witness_uids:
                    flags = outlier_flags_by_uid.setdefault(int(uid_w), [])
                    if "asymmetric_consensus_verified_witness" not in flags:
                        flags.append("asymmetric_consensus_verified_witness")
                asym_summary.append(
                    {
                        "target_url": url_key,
                        "convicted_regions": list(outcome.convicted_regions),
                        "verified_witness_uids": list(outcome.verified_witness_uids),
                        "slashed_liar_uids": list(outcome.slashed_liar_uids),
                    }
                )
            self.runtime_metadata["asymmetric_consensus_last_step"] = asym_summary

        responded_uids = {obs.uid for obs in observations if obs.uid >= 0}
        sybil_factors = reward_mod.compute_sybil_factors(observations)
        collusion_clusters = reward_mod.compute_collusion_clusters(observations)
        collusion_factors = reward_mod.compute_collusion_factors(observations)
        for members in collusion_clusters:
            for uid_c in members:
                flags = outlier_flags_by_uid.setdefault(int(uid_c), [])
                if "cross_prefix_mirror_collusion" not in flags:
                    flags.append("cross_prefix_mirror_collusion")
        if collusion_clusters:
            history = self.runtime_metadata.setdefault("collusion_clusters", [])
            history.append(
                {"epoch": int(self.runtime_metadata.get("epoch_count") or 0), "clusters": collusion_clusters}
            )
            del history[:-MAX_COLLUSION_HISTORY]
            self.runtime_metadata["collusion_clusters_total"] = int(
                self.runtime_metadata.get("collusion_clusters_total") or 0
            ) + len(collusion_clusters)
        self.runtime_metadata["collusion_clusters_last_step"] = collusion_clusters
        fp_uids = sorted({int(o.uid) for o in observations if o.uid >= 0 and o.false_positive})
        self.runtime_metadata["false_positive_total"] = int(
            self.runtime_metadata.get("false_positive_total") or 0
        ) + len(fp_uids)
        self.runtime_metadata["false_positive_uids_last_step"] = fp_uids
        previous_ema = dict(self.ema_scores)
        step_ema = _compute_ema_scores(observations, previous_ema=self.ema_scores, alpha=self.ema_alpha)
        if asym_raw_overrides:
            has_prev = bool(self.ema_scores)
            for obs in observations:
                uid_o = int(obs.uid)
                if uid_o not in asym_raw_overrides or not obs.canary_passed:
                    continue
                raw_o = reward_mod._finite01(asym_raw_overrides[uid_o])
                if uid_o in self.ema_scores:
                    prior_o = reward_mod._finite01(self.ema_scores[uid_o])
                elif has_prev:
                    prior_o = 0.0
                else:
                    prior_o = raw_o
                step_ema[uid_o] = reward_mod._finite01(
                    (self.ema_alpha * raw_o) + ((1.0 - self.ema_alpha) * prior_o)
                )

        for resp, obs in zip(responses, observations):
            if obs.uid < 0:
                continue
            uid_int = int(obs.uid)
            hard_gate_ok = reward_mod.passes_hard_gate(obs)
            canary_ok = bool(obs.canary_passed and (uid_int in self._verified_regions or self.allow_unverified_geo))
            tier_mult = reward_mod.effective_tier_multiplier(obs.asn_tier, obs.asn_verified)
            prior_witness = self._network_witnesses.get(uid_int) or (
                self._miner_telemetry.get(uid_int, {}).get("network_witness")
            )
            result_for_witness = (
                resp.result if obs.evidence_valid and isinstance(resp.result, dict) else None
            )
            witness = _build_network_witness(
                result_for_witness,
                prior=prior_witness,
                axon_observed_ip=self._axon_observed_ips.get(uid_int),
            )
            self._network_witnesses[uid_int] = witness
            self._miner_telemetry[uid_int] = {
                "uid": uid_int,
                "region": obs.region or self._verified_regions.get(uid_int) or "unobserved",
                "region_claim_status": self.region_claim_status.get(
                    uid_int,
                    "canary_beacon_passed" if uid_int in self._verified_regions else "unobserved",
                ),
                "asn_tier": obs.asn_tier,
                "asn_verified_source": asn_sources_by_uid.get(uid_int, "miner_claimed_unverified"),
                "tier_multiplier": tier_mult,
                "ip_prefix_hash": self._observed_prefixes.get(uid_int) or obs.ip_prefix_hash,
                "sybil_factor": round(float(sybil_factors.get(uid_int, 1.0)), 4),
                "collusion_factor": round(float(collusion_factors.get(uid_int, 1.0)), 4),
                "false_positive": bool(obs.false_positive),
                "hard_gate_passed": hard_gate_ok,
                "canary_passed": canary_ok,
                "latency_ms": float(obs.latency_ms),
                "correctness": float(obs.correctness),
                "geo_score": float(obs.geo_score),
                "status_class": obs.status_class if obs.canary_passed else "canary_slashed",
                "network_witness": witness,
            }
            if uid_int in outlier_flags_by_uid:
                self._miner_telemetry[uid_int]["telemetry_flags"] = list(outlier_flags_by_uid[uid_int])

        if active_uids is not None:
            active_set = set(int(u) for u in active_uids)
            # Prune departed/deregistered UIDs from persisted state
            for stale_uid in [u for u in list(self.ema_scores.keys()) if u not in active_set]:
                self.ema_scores.pop(stale_uid, None)
                self._verified_regions.pop(stale_uid, None)
                self.region_claim_status.pop(stale_uid, None)
                self._observed_prefixes.pop(stale_uid, None)
                self._axon_observed_ips.pop(stale_uid, None)
                self._network_witnesses.pop(stale_uid, None)
                self._miner_telemetry.pop(stale_uid, None)
                self._canary_grades.pop(stale_uid, None)
            # Decay missed active UIDs and ensure offline UIDs receive 0.0 weight for this epoch
            for missed_uid in active_set - responded_uids:
                prior = self.ema_scores.get(missed_uid, 0.0)
                self.ema_scores[missed_uid] = (1.0 - self.ema_alpha) * prior
                entry = dict(self._miner_telemetry.get(missed_uid, {"uid": missed_uid}))
                entry["hard_gate_passed"] = False
                entry["status_class"] = "offline"
                if "network_witness" not in entry:
                    entry["network_witness"] = dict(
                        self._network_witnesses.get(missed_uid)
                        or _build_network_witness(axon_observed_ip=self._axon_observed_ips.get(missed_uid))
                    )
                self._miner_telemetry[missed_uid] = entry
        self.ema_scores.update(step_ema)

        # Normalize strictly over eligible responded UIDs in this batch (offline miners earn 0.0)
        eligible_scores = {uid: self.ema_scores.get(uid, 0.0) for uid in responded_uids}
        if active_uids is not None:
            for missed_uid in set(int(u) for u in active_uids) - responded_uids:
                eligible_scores[missed_uid] = 0.0
        skill = self.detection_skills(eligible_scores)
        if skill is not None:
            eligible_scores = {uid: score * skill[uid] for uid, score in eligible_scores.items()}
        burn_uid = self.reserve_burn_uid
        any_pass = any(
            reward_mod.passes_hard_gate(o) for o in observations if o.uid >= 0 and o.uid != burn_uid
        )
        if burn_uid is not None and active_uids is not None and burn_uid in set(int(u) for u in active_uids):
            eligible_scores.setdefault(burn_uid, 0.0)
        burn = reward_mod.apply_reserve_burn(
            eligible_scores,
            burn_uid=burn_uid,
            target=self.quality_emission_target,
            any_hard_gate_pass=any_pass,
        )
        self.weights = burn.weights
        early_warning = self._early_warning_credit(burn)
        if early_warning is not None:
            units = apply_pool(burn.units, early_warning["credit"], burn.burn_uid)
            self.weights = {uid: n / reward_mod.WEIGHT_UNITS for uid, n in units.items()}
        self.runtime_metadata["early_warning"] = early_warning
        self.runtime_metadata["reserve_burn_uid"] = burn.burn_uid
        self.runtime_metadata["reserve_burn_share"] = burn.reserve_burn_share
        self.runtime_metadata["miner_emission_share"] = burn.miner_share
        self.runtime_metadata["top_miner_score"] = burn.top_miner_score
        self.runtime_metadata["quality_emission_target"] = self.quality_emission_target
        self.runtime_metadata["reserve_burn_triggered"] = burn.triggered
        self.last_step_observations = list(observations)
        if self.round_log_dir is not None:
            self._last_round_log = build_round_log(
                epoch=int(self.runtime_metadata["epoch_count"]),
                netuid=self.runtime_metadata.get("netuid"),
                block=self.runtime_metadata.get("block_number"),
                observations=observations,
                targets=[self._issued_target(resp) for resp in responses],
                discovery=discovery_grades,
                known_truths=[self._issued_truth(resp) for resp in responses],
                blocklist_sha256=self.discovery_baseline.sha256 if self.discovery_baseline else None,
                previous_ema=previous_ema,
                ema_alpha=self.ema_alpha,
                raw_overrides=asym_raw_overrides,
                active_uids=active_uids,
                reserve_burn_uid=self.reserve_burn_uid,
                quality_emission_target=self.quality_emission_target,
                weights=self.weights,
                early_warning=early_warning,
                skill=skill,
            )
            write_round_log(self.round_log_dir, self._last_round_log)
        self._save_state()
        if sync_sqlite:
            self._sync_verified_cloaked_findings_to_sqlite(responses, observations)
        return self.weights


def _validator_signer_keypair(wallet: Any) -> Any:
    """Return the wallet hotkey keypair used to sign probe requests, or None.

    Returning None is not fatal: a local demo miner may run with ``allow_open``. But a miner
    with a production ``CallerPolicy`` rejects unsigned requests, so this must be wired for the
    authenticated path to work at all.
    """
    if wallet is None:
        return None
    hotkey = getattr(wallet, "hotkey", None)
    if hotkey is not None and hasattr(hotkey, "sign") and hasattr(hotkey, "ss58_address"):
        return hotkey
    return None


def _miner_request_headers(
    syn: VantageProbeSynapse,
    *,
    body: bytes,
    path: str,
    receiver_hotkey: Optional[str],
    signer_keypair: Any,
    btauth_signer: Any,
) -> Dict[str, str]:
    """Auth headers for one miner request, always bound to that miner's hotkey when known.

    Bittensor mode uses ``btauth/1`` (``bt.http_auth.sign``): method, raw path, body SHA-256 and
    the receiver hotkey are signed with the validator hotkey (sr25519). Otherwise the Vantage
    header scheme is used, which also signs ``receiver_hotkey``. Each call signs fresh, so a
    request is never re-sent with an old signature.
    """
    headers: Dict[str, str] = {"Content-Type": "application/json"}
    hk = (receiver_hotkey or "").strip()
    if btauth_signer is not None and hk:
        bt_headers = sign_btauth_request(
            signer=btauth_signer, path=path, body=body, receiver_hotkey=hk
        )
        if bt_headers:
            headers.update(bt_headers)
            return headers
    if signer_keypair is None:
        return headers
    try:
        headers.update(
            sign_request(
                keypair=signer_keypair,
                task_id=syn.task_id,
                task_type=syn.task_type,
                target_url=syn.target_url,
                target_region=syn.target_region,
                probe_tier=syn.probe_tier,
                nonce=syn.nonce,
                deadline_ms=syn.deadline_ms,
                payload=syn.payload,
                receiver_hotkey=hk or None,
            )
        )
    except Exception:
        pass
    return headers


def _accept_miner_response(
    raw: bytes,
    syn: VantageProbeSynapse,
    expected_uid: Optional[int],
) -> Optional[VantageProbeSynapse]:
    """Parse a miner reply and keep it only if it answers *this miner's* challenge."""
    if len(raw) > MAX_MINER_HTTP_BODY_BYTES:
        return None
    try:
        parsed = VantageProbeSynapse.from_dict(json.loads(raw.decode("utf-8")))
    except Exception:
        return None
    if parsed.task_id != syn.task_id or parsed.nonce != syn.nonce:
        return None
    if expected_uid is not None and parsed.miner_uid != expected_uid:
        return None
    return parsed


def _content_length_too_large(resp: Any) -> bool:
    raw_cl = resp.headers.get("content-length") if hasattr(resp, "headers") else None
    if raw_cl is None:
        return False
    try:
        return int(raw_cl) > MAX_MINER_HTTP_BODY_BYTES
    except ValueError:
        return True


def query_http_miners(
    synapse: Optional[VantageProbeSynapse],
    endpoints: Sequence[str],
    timeout_s: Optional[float] = None,
    client: Optional[httpx.Client] = None,
    endpoint_uids: Optional[Sequence[int]] = None,
    signer_keypair: Any = None,
    *,
    synapses: Optional[Sequence[VantageProbeSynapse]] = None,
    receiver_hotkeys: Optional[Sequence[Optional[str]]] = None,
    btauth_signer: Any = None,
    async_client: Optional[httpx.AsyncClient] = None,
    max_concurrency: int = MAX_PARALLEL_MINER_QUERIES,
) -> Tuple[List[VantageProbeSynapse], List[Optional[float]]]:
    """Dispatch challenges to HTTP miner endpoints and measure validator-side latencies.

    ``synapses`` gives one challenge per endpoint (each with its own ``task_id`` and 128-bit
    ``nonce`` from ``BaseValidator.build_challenge(miner_uid=..., receiver_hotkey=...)``), so no
    two miners ever answer the same ``(task_id, nonce)``. ``synapse`` alone is the legacy form
    that sends one challenge to every endpoint.

    All requests are sent concurrently (``httpx.AsyncClient`` + ``asyncio.gather`` behind a
    bounded semaphore), so a miner cannot finish first and relay its answer to a miner that has
    not been queried yet. Signed posts are never retried. When a synchronous ``client`` is
    injected (tests), requests go out one by one through it.

    ``receiver_hotkeys`` binds each request to its miner's hotkey (``btauth/1`` when
    ``btauth_signer`` is set, otherwise the receiver-bound Vantage header scheme).
    """
    if endpoint_uids is not None and len(endpoint_uids) != len(endpoints):
        raise ValueError("endpoint_uids length must match endpoints length")
    if synapses is not None:
        if len(synapses) != len(endpoints):
            raise ValueError("synapses length must match endpoints length")
        per_endpoint = list(synapses)
    else:
        if synapse is None:
            raise ValueError("either synapse or synapses is required")
        per_endpoint = [synapse] * len(endpoints)
    if receiver_hotkeys is not None and len(receiver_hotkeys) != len(endpoints):
        raise ValueError("receiver_hotkeys length must match endpoints length")

    clean_urls: List[str] = []
    for endpoint in endpoints:
        clean_url = endpoint.strip().rstrip("/")
        if not (clean_url.startswith("http://") or clean_url.startswith("https://")):
            raise ValueError(f"Invalid miner endpoint URL: {endpoint!r}")
        clean_urls.append(f"{clean_url}/probe")

    max_deadline = max((s.deadline_ms for s in per_endpoint), default=12000)
    eff_timeout = timeout_s if timeout_s is not None else max(2.0, max_deadline / 1000.0 + 1.0)

    def _prepare(idx: int) -> Tuple[str, bytes, Dict[str, str]]:
        syn = per_endpoint[idx]
        body = json.dumps(syn.to_dict(), separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        hk = receiver_hotkeys[idx] if receiver_hotkeys is not None else None
        headers = _miner_request_headers(
            syn,
            body=body,
            path=urlsplit(clean_urls[idx]).path or "/probe",
            receiver_hotkey=hk,
            signer_keypair=signer_keypair,
            btauth_signer=btauth_signer,
        )
        return clean_urls[idx], body, headers

    def _expected_uid(idx: int) -> Optional[int]:
        return endpoint_uids[idx] if endpoint_uids is not None else None

    results: List[Optional[Tuple[VantageProbeSynapse, float]]] = [None] * len(endpoints)

    if client is not None:
        for idx in range(len(endpoints)):
            url, body, headers = _prepare(idx)
            start = time.perf_counter()
            try:
                if hasattr(client, "stream"):
                    with client.stream("POST", url, content=body, headers=headers) as resp:
                        resp.raise_for_status()
                        if _content_length_too_large(resp):
                            continue
                        buf = bytearray()
                        for chunk in resp.iter_bytes():
                            buf.extend(chunk)
                            if len(buf) > MAX_MINER_HTTP_BODY_BYTES:
                                break
                        raw = bytes(buf)
                else:
                    resp = client.post(url, content=body, headers=headers)
                    resp.raise_for_status()
                    if _content_length_too_large(resp):
                        continue
                    raw = bytes(getattr(resp, "content", b"") or b"")
            except Exception:
                continue
            elapsed = round((time.perf_counter() - start) * 1000.0, 3)
            parsed = _accept_miner_response(raw, per_endpoint[idx], _expected_uid(idx))
            if parsed is not None:
                results[idx] = (parsed, elapsed)
    else:

        async def _one(
            http: httpx.AsyncClient, sem: asyncio.Semaphore, idx: int
        ) -> Optional[Tuple[VantageProbeSynapse, float]]:
            async with sem:
                # Sign only once this request holds a concurrency slot: a request queued behind
                # max_concurrency slow miners must not carry a btauth/1 timestamp that is already
                # close to BTAUTH_MAX_AGE_S when it is finally sent.
                url, body, headers = _prepare(idx)
                start = time.perf_counter()
                try:
                    async with http.stream("POST", url, content=body, headers=headers) as resp:
                        resp.raise_for_status()
                        if _content_length_too_large(resp):
                            return None
                        buf = bytearray()
                        async for chunk in resp.aiter_bytes():
                            buf.extend(chunk)
                            if len(buf) > MAX_MINER_HTTP_BODY_BYTES:
                                return None
                except Exception:
                    return None
                elapsed = round((time.perf_counter() - start) * 1000.0, 3)
            parsed = _accept_miner_response(bytes(buf), per_endpoint[idx], _expected_uid(idx))
            return (parsed, elapsed) if parsed is not None else None

        async def _fan_out() -> List[Optional[Tuple[VantageProbeSynapse, float]]]:
            sem = asyncio.Semaphore(max(1, int(max_concurrency)))
            count = len(endpoints)
            if async_client is not None:
                return list(await asyncio.gather(*(_one(async_client, sem, i) for i in range(count))))
            async with httpx.AsyncClient(timeout=eff_timeout) as http:
                return list(await asyncio.gather(*(_one(http, sem, i) for i in range(count))))

        if endpoints:
            results = _run_coro_sync(_fan_out)

    responses: List[VantageProbeSynapse] = []
    latencies_ms: List[Optional[float]] = []
    for item in results:
        if item is not None:
            responses.append(item[0])
            latencies_ms.append(item[1])
    return responses, latencies_ms


def _extract_result_egress_attestation(result_map: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Extract an optional signed egress witness attestation embedded in miner/relay output."""
    raw = result_map.get("external_witness_attestation")
    if not isinstance(raw, dict):
        raw = result_map.get("egress_witness_attestation")
    if not isinstance(raw, dict):
        return None
    inner = raw.get("attestation")
    if isinstance(inner, dict):
        return dict(inner)
    return dict(raw)


def _resolve_external_egress_witness(
    *,
    uid: int,
    hotkey: Optional[str],
    resp: VantageProbeSynapse,
    axon_ip: Optional[str] = None,
    egress_witness_url: Optional[str] = None,
    explicit_ips: Optional[Dict[int, str]] = None,
    explicit_attestations: Optional[Dict[int, Dict[str, Any]]] = None,
    witness_http_client: Optional[httpx.Client] = None,
) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    """Resolve external egress witness IP/attestation from overrides, miner/relay result, or witness URL."""
    ext_ip: Optional[str] = None
    if isinstance(explicit_ips, dict) and uid in explicit_ips:
        ext_ip = _normalize_ip_str(explicit_ips[uid]) or str(explicit_ips[uid]).strip() or None

    ext_att: Optional[Dict[str, Any]] = None
    if isinstance(explicit_attestations, dict) and isinstance(explicit_attestations.get(uid), dict):
        ext_att = dict(explicit_attestations[uid])
    else:
        result_map = resp.result if isinstance(resp.result, dict) else {}
        ext_att = _extract_result_egress_attestation(result_map)

    clean_url = (egress_witness_url or "").strip().rstrip("/")
    if clean_url and (ext_ip is None or ext_att is None):
        payload = {
            "uid": int(uid),
            "hotkey": hotkey or resp.signer_hotkey,
            "nonce": resp.nonce,
            "task_id": resp.task_id,
            "target_url": resp.target_url,
            "target_region": resp.target_region,
            "claimed_region": resp.claimed_region,
            "axon_ip": axon_ip,
        }
        try:
            owns_client = witness_http_client is None
            http = witness_http_client if witness_http_client is not None else httpx.Client(timeout=3.0)
            try:
                w_resp = http.post(clean_url, json=payload)
                if w_resp.status_code in (404, 405):
                    w_resp = http.get(
                        clean_url,
                        params={
                            "uid": int(uid),
                            "nonce": resp.nonce,
                            "hotkey": hotkey or resp.signer_hotkey or "",
                            "task_id": resp.task_id,
                        },
                    )
                if w_resp.status_code == 200:
                    data = w_resp.json()
                    if isinstance(data, dict):
                        url_att = (
                            data.get("external_witness_attestation")
                            or data.get("egress_witness_attestation")
                            or data.get("attestation")
                        )
                        if isinstance(url_att, dict):
                            if isinstance(url_att.get("attestation"), dict):
                                url_att = url_att["attestation"]
                            if ext_att is None:
                                ext_att = dict(url_att)
                        elif "egress_ip" in data and "signature" in data and ext_att is None:
                            ext_att = dict(data)
                        raw_url_ip = (
                            data.get("external_witness_ip")
                            or data.get("external_witness_egress_ip")
                            or data.get("egress_ip")
                            or data.get("observed_ip")
                        )
                        if isinstance(raw_url_ip, str) and raw_url_ip.strip() and ext_ip is None:
                            ext_ip = _normalize_ip_str(raw_url_ip) or raw_url_ip.strip()
            finally:
                if owns_client:
                    http.close()
        except Exception as exc:
            logging.getLogger(__name__).warning(
                "external_egress_witness_lookup_failed uid=%s url=%s err=%s",
                uid,
                clean_url,
                type(exc).__name__,
            )

    return ext_ip, ext_att


def _issue_per_miner_challenges(
    validator: "BaseValidator",
    *,
    bindings: Sequence[Tuple[Optional[int], Optional[str]]],
    target_url: str,
    target_region: str,
    probe_tier: str,
    task_type: str,
    payload: Dict[str, Any],
    canary_registry: Any = None,
    canary_kit: Optional[str] = None,
    known_truth: Optional[str] = None,
) -> List[VantageProbeSynapse]:
    """One challenge per ``(miner_uid, hotkey)``: own ``task_id``, own 128-bit nonce.

    Each miner is asked about the region it claimed in its last answer, and ``target_region`` is for
    a miner that has not answered yet. A miner fails the geo gate for any region but its own, so
    asking everybody about one region would zero the miners of every other region that round. The
    claim earns nothing by itself: only a canary for that region verifies it.

    For canary rounds with a ``canary_registry``, each miner also gets its own canary URL with an
    opaque slug, and the beacon for that miner's ``(nonce, region, hotkey)`` is registered with
    the validator-controlled canary origin. The miner sees an ordinary URL and no special
    headers, so a canary is indistinguishable from an organic probe.
    """
    out: List[VantageProbeSynapse] = []
    # Our own origin keeps the kit to itself. One in another process still needs it in the URL.
    blind = canary_kit is not None and hasattr(canary_registry, "set_page")
    skin = secrets.randbits(32)
    canary_pool = parse_canary_url_pool(target_url) if (canary_registry is not None and task_type == "canary") else []
    for uid, hk in bindings:
        url = target_url
        last_seen = validator._miner_telemetry.get(int(uid), {}) if uid is not None else {}
        claimed = str(last_seen.get("region") or "").strip()
        region = claimed if claimed in ALLOWED_REGIONS else target_region
        slug: Optional[str] = None
        if canary_registry is not None and task_type == "canary":
            slug = new_slug()
            chosen_target = pick_canary_base_url(canary_pool) if canary_pool else target_url
            base = kit_canary_base(chosen_target, canary_kit) if canary_kit and not blind else chosen_target
            url = per_miner_canary_url(base, slug)
        syn = validator.build_challenge(
            target_url=url,
            target_region=region,
            probe_tier=probe_tier,
            task_type=task_type,
            payload=payload,
            miner_uid=uid,
            receiver_hotkey=hk,
        )
        if known_truth in VERDICT_CLASSES:
            # Never sent to the miner: build_challenge already made the outbound payload.
            validator._issued_challenges[syn.task_id]["known_truth"] = known_truth
        if task_type == "canary" and canary_kit is not None:
            # Ground truth stays validator-side; the miner only sees an ordinary URL.
            rec = validator._issued_challenges.get(syn.task_id)
            if isinstance(rec, dict):
                rec["canary_kit"] = canary_kit
                rec["expected_verdict"] = canary_expected_verdict(canary_kit, region)
        if slug is None and task_type == "canary":
            # No registry means no per-miner beacon exists on the canary origin, so a beacon
            # mismatch here proves nothing about the miner: never latch a fabrication penalty.
            rec = validator._issued_challenges.get(syn.task_id)
            if isinstance(rec, dict):
                rec["canary_registration_failed"] = True
        if slug is not None:
            rec = validator._issued_challenges.get(syn.task_id)
            if isinstance(rec, dict):
                rec["canary_slug"] = slug
            try:
                canary_registry.register(slug, nonce=syn.nonce, region=region, hotkey=hk)
                if blind:
                    canary_registry.set_page(slug, canary_kit, skin)
            except Exception as exc:
                rec = validator._issued_challenges.get(syn.task_id)
                if isinstance(rec, dict):
                    rec["canary_registration_failed"] = True
                logging.getLogger(__name__).warning(
                    "canary_beacon_register_failed uid=%s err=%s", uid, type(exc).__name__
                )
        out.append(syn)
    return out


def _chain_epoch(subtensor: Any, netuid: int) -> Optional[List[int]]:
    """``[netuid, epoch counter]``, or None when the client cannot read it."""
    try:
        return [int(netuid), int(subtensor.epochs.epoch_status(int(netuid))["epoch_index"])]
    except Exception:
        return None


def _already_committed_this_epoch(validator: "BaseValidator", subtensor: Any, netuid: int) -> bool:
    """True when a sealed weight commit from this chain epoch is still waiting to open.

    Commits of one epoch open together, each at its own drand round, and the last one to open
    wins. With two commits in flight, older weights can overwrite newer ones.
    """
    last = validator.runtime_metadata.get("last_weight_commit_epoch")
    return last is not None and _chain_epoch(subtensor, netuid) == last


def _submit_validator_weights(
    validator: "BaseValidator",
    *,
    subtensor: Any,
    wallet: Any,
    netuid: int,
    nonzero: Dict[int, float],
) -> None:
    """Submit weights via ``bt.SetWeights`` / ``bt.CommitWeights`` with ``version_key=SPEC_VERSION``."""
    cr_check = getattr(subtensor, "commit_reveal_weights_enabled", None)
    try:
        cr_enabled = bool(cr_check(netuid)) if callable(cr_check) else False
    except Exception:
        cr_enabled = False

    def _record_status_and_raise(exc: Exception) -> None:
        err_text = f"{type(exc).__name__}: {exc}".lower()
        if "rate limit" in err_text or "toofast" in err_text or "too soon" in err_text:
            validator.runtime_metadata["last_weight_tx_status"] = f"rate_limited:{type(exc).__name__}"
        else:
            validator.runtime_metadata["last_weight_tx_status"] = f"error:{type(exc).__name__}"
        validator._save_state()
        raise exc

    def _record_crv3_required_and_raise(detail: str, cause: Exception) -> None:
        validator.runtime_metadata["last_weight_tx_status"] = "commit_reveal_required"
        validator.runtime_metadata["last_weight_inclusion"] = {
            "status": "commit_reveal_required",
            "submitted": False,
            "included": False,
            "finalized": False,
            "detail": detail,
        }
        validator._save_state()
        raise cause

    def _commit(trigger_exc: Optional[Exception] = None) -> Tuple[Any, Optional[int]]:
        try:
            return _submit_crv3_timelocked_weights(
                subtensor=subtensor, wallet=wallet, netuid=int(netuid), nonzero_weights=nonzero
            )
        except _Crv3UnsupportedError as unsup_exc:
            if trigger_exc is not None:
                _record_crv3_required_and_raise(str(trigger_exc), trigger_exc)
            _record_crv3_required_and_raise(str(unsup_exc), unsup_exc)
            raise
        except Exception as cr_exc:
            _record_status_and_raise(cr_exc)
            raise

    crv3_committed = False
    if cr_enabled:
        tx_res, reveal_round = _commit()
        crv3_committed = True
    else:
        try:
            tx_res, reveal_round = _submit_set_weights_v11(
                subtensor=subtensor, wallet=wallet, netuid=int(netuid), nonzero_weights=nonzero
            )
            crv3_committed = reveal_round is not None
        except Exception as exc:
            # A commit-reveal rejection is a different extrinsic, not a retry of the same one.
            if _is_commit_reveal_error(f"{type(exc).__name__}: {exc}"):
                tx_res, reveal_round = _commit(trigger_exc=exc)
                crv3_committed = True
            else:
                _record_status_and_raise(exc)
                raise

    # Keep the two identifiers distinct. `submitted` means the transaction was accepted for
    # inclusion; it does NOT mean it was included or finalised.
    extrinsic_hash = getattr(tx_res, "extrinsic_id", None) or getattr(tx_res, "extrinsic_hash", None)
    block_hash = getattr(tx_res, "block_hash", None)
    block_num_val = _extract_block_number(tx_res, validator.runtime_metadata)
    validator.runtime_metadata["last_weight_extrinsic_hash"] = str(extrinsic_hash) if extrinsic_hash else None
    validator.runtime_metadata["last_weight_block_hash"] = str(block_hash) if block_hash else None
    validator.runtime_metadata["last_weight_version_key"] = SPEC_VERSION
    inclusion = _resolve_inclusion_status(subtensor=subtensor, tx_res=tx_res, block_hash=block_hash)
    if crv3_committed:
        inclusion["status"] = "crv3_committed"
        inclusion["crv3_committed"] = True
        inclusion["reveal_round"] = reveal_round
        inclusion["extrinsic_id"] = str(extrinsic_hash) if extrinsic_hash else None
        inclusion["block_number"] = block_num_val
        validator.runtime_metadata["last_weight_tx_status"] = "crv3_committed"
        validator.runtime_metadata["last_weight_reveal_round"] = reveal_round
        # Read after the commit: it may have landed just past an epoch boundary.
        validator.runtime_metadata["last_weight_commit_epoch"] = _chain_epoch(subtensor, netuid)
    else:
        validator.runtime_metadata["last_weight_tx_status"] = inclusion["status"]
    validator.runtime_metadata["last_weight_inclusion"] = inclusion
    # A restart before the end of the step must not forget this commit and send a second one.
    validator._save_state()


def _run_canary_checks(
    validator: "BaseValidator",
    *,
    responses: Sequence[VantageProbeSynapse],
    bindings: Sequence[Tuple[int, Optional[str]]],
    dispatched_uids: Sequence[int],
    observed_ips: Dict[int, Optional[str]],
    canary_expected_dom_hash: Optional[str],
    canary_beacon_secret: Optional[str],
    eff_witness_url: Optional[str],
    external_witness_ips: Optional[Dict[int, str]],
    external_witness_attestations: Optional[Dict[int, Dict[str, Any]]],
    witness_client: Optional[httpx.Client],
    pass_observed_ip: bool,
    canary_registry: Any = None,
) -> set[int]:
    """Verify each canary response; silent miners fail too. Returns failed UIDs."""
    failed: set[int] = set()
    responded: set[int] = set()
    for resp, (uid, hk) in zip(responses, bindings):
        if uid < 0:
            continue
        responded.add(uid)
        axon_ip = observed_ips.get(uid) if pass_observed_ip else validator._axon_observed_ips.get(uid)
        ext_ip, ext_att = _resolve_external_egress_witness(
            uid=uid,
            hotkey=hk,
            resp=resp,
            axon_ip=axon_ip,
            egress_witness_url=eff_witness_url,
            explicit_ips=external_witness_ips,
            explicit_attestations=external_witness_attestations,
            witness_http_client=witness_client,
        )
        if ext_ip is None and canary_registry is not None and hasattr(canary_registry, "observed_ip"):
            slug = (validator._issued_challenges.get(resp.task_id) or {}).get("canary_slug")
            if isinstance(slug, str) and slug:
                hit_ip = _normalize_ip_str(canary_registry.observed_ip(slug))
                if hit_ip and is_globally_routable_ip(hit_ip):
                    ext_ip = hit_ip
        kwargs: Dict[str, Any] = {}
        if pass_observed_ip:
            kwargs["observed_ip"] = axon_ip
        passed = validator.verify_canary_witness(
            uid,
            resp,
            expected_dom_hash=canary_expected_dom_hash,
            beacon_secret=canary_beacon_secret,
            expected_hotkey=hk,
            external_witness_ip=ext_ip,
            external_witness_attestation=ext_att,
            **kwargs,
        )
        if not passed:
            failed.add(uid)
            validator.record_canary_failure(uid, resp, expected_hotkey=hk)
    # Silent miners also fail the canary instead of keeping stale geo trust.
    for silent_uid in set(int(u) for u in dispatched_uids) - responded:
        failed.add(silent_uid)
        validator.record_canary_failure(silent_uid, None)
    return failed


def run_validator_step(
    validator: BaseValidator,
    target_url: str,
    target_region: str = "APAC-ID",
    probe_tier: str = "tier2_browser",
    endpoints: Optional[Sequence[str]] = None,
    endpoint_bindings: Optional[List[Tuple[int, Optional[str]]]] = None,
    mode: str = "auto",
    wallet: Any = None,
    subtensor: Any = None,
    netuid: int = 682,
    network: str = "test",
    client: Optional[httpx.Client] = None,
    force_probe: bool = False,
    task_type: Optional[str] = None,
    canary_expected_dom_hash: Optional[str] = None,
    canary_beacon_secret: Optional[str] = None,
    cohort_uids: Optional[Sequence[int]] = None,
    exclude_uids: Optional[Sequence[int]] = None,
    relay_url: Optional[str] = None,
    relay_hmac_secret: Optional[bytes | str] = None,
    relay_uids: Optional[Sequence[int]] = None,
    egress_witness_url: Optional[str] = None,
    external_witness_ips: Optional[Dict[int, str]] = None,
    external_witness_attestations: Optional[Dict[int, Dict[str, Any]]] = None,
    witness_client: Optional[httpx.Client] = None,
    canary_registry: Any = None,
    canary_kit: Optional[str] = None,
    known_truth: Optional[str] = None,
) -> Tuple[List[VantageProbeSynapse], Dict[int, float]]:
    """Run one validation cycle over Bittensor v11 Subtensor metagraph or HTTP endpoints.

    Every miner gets its own challenge (``task_id`` + 128-bit nonce, bound to its UID and
    hotkey), all miners are queried in parallel, and requests are receiver-bound
    (``btauth/1`` in Bittensor mode).
    """
    if not force_probe and not validator.can_probe_target(target_url):
        return [], dict(validator.weights)

    payload: Dict[str, Any] = {}
    base_witness: Dict[str, Any] = {}
    base_status, base_body, _, _, base_err = fetch_url_compat(target_url, timeout_s=5.0, witness_out=base_witness)
    if not base_err and base_status > 0 and base_body:
        payload["baseline_html"] = base_body
        payload["baseline_status"] = base_status
        payload["baseline_final_url"] = base_witness.get("final_url")
    # Keep canary_beacon_secret strictly validator-side; never include it in miner payloads.

    eff_task_type = task_type or validator.task_type
    is_canary = eff_task_type == "canary"

    eff_witness_url = (
        egress_witness_url.strip().rstrip("/")
        if isinstance(egress_witness_url, str) and egress_witness_url.strip()
        else (getattr(validator, "egress_witness_url", None) or os.getenv("VANTAGE_EGRESS_WITNESS_URL", "").strip().rstrip("/") or None)
    )

    def _issue(bind: Sequence[Tuple[Optional[int], Optional[str]]]) -> List[VantageProbeSynapse]:
        return _issue_per_miner_challenges(
            validator,
            bindings=bind,
            target_url=target_url,
            target_region=target_region,
            probe_tier=probe_tier,
            task_type=eff_task_type,
            payload=payload,
            canary_registry=canary_registry,
            canary_kit=canary_kit if is_canary else None,
            known_truth=None if is_canary else known_truth,
        )

    eff_relay_url = (
        relay_url.strip().rstrip("/")
        if isinstance(relay_url, str) and relay_url.strip()
        else getattr(validator, "relay_url", None)
    )
    eff_relay_hmac = (
        relay_hmac_secret
        if relay_hmac_secret is not None
        else (os.getenv("VANTAGE_RELAY_VALIDATOR_HMAC_SECRET", "").strip() or validator.hmac_secret)
    )

    use_bt = mode == "bittensor" or (mode == "auto" and HAS_BITTENSOR and wallet is not None and subtensor is not None)
    if use_bt:
        if not HAS_BITTENSOR or bt is None:
            raise RuntimeError("bittensor v11+ is not installed; use mode='http'")
        if wallet is None or subtensor is None:
            raise ValueError("wallet and subtensor are required for bittensor mode")

        metagraph = _fetch_metagraph_compat(subtensor, netuid, network=network)
        block_raw = getattr(metagraph, "block", None) if metagraph is not None else None
        validator.runtime_metadata.update(
            {
                "sdk_version": getattr(bt, "__version__", None),
                "network": network,
                "netuid": int(netuid),
                "block_number": int(block_raw) if block_raw is not None else None,
                "spec_version": SPEC_VERSION,
            }
        )
        if metagraph is None or not getattr(metagraph, "neurons", None):
            validator.runtime_metadata["last_weight_tx_status"] = "empty_metagraph"
            validator._save_state()
            return [], {}

        # A new hotkey on a UID resets that UID's EMA, geo, prefix, IP, and witness state now.
        validator.sync_uid_hotkeys(
            {int(n.uid): str(getattr(n, "hotkey", "") or "") for n in metagraph.neurons}
        )

        active_uids = [int(n.uid) for n in metagraph.neurons]
        served = [n for n in metagraph.neurons if _extract_axon_host(getattr(n, "axon", None))]
        relayed: List[Any] = []
        if eff_relay_url:
            explicit_relay_set = {int(u) for u in relay_uids} if relay_uids is not None else None
            burn_uid = validator.reserve_burn_uid
            for n in metagraph.neurons:
                u = int(n.uid)
                if _extract_axon_host(getattr(n, "axon", None)):
                    continue
                if burn_uid is not None and u == burn_uid:
                    continue
                if explicit_relay_set is not None and u not in explicit_relay_set:
                    continue
                relayed.append(n)

        # Restrict to an explicit cohort when one is given. A proof run on a metagraph that
        # contains other operators must never send challenges to miners who did not agree to be
        # part of the test.
        if exclude_uids:
            allowed = active_uids if cohort_uids is None else cohort_uids
            cohort_uids = [uid for uid in allowed if uid not in set(exclude_uids)]
        if cohort_uids is not None:
            cohort = {int(uid) for uid in cohort_uids}
            unknown = cohort - set(active_uids)
            if unknown:
                validator.runtime_metadata["cohort_unknown_uids"] = sorted(unknown)
            served = [n for n in served if int(n.uid) in cohort]
            relayed = [n for n in relayed if int(n.uid) in cohort]
            active_uids = [uid for uid in active_uids if uid in cohort]
            validator.runtime_metadata["cohort_uids"] = sorted(cohort)
            validator.runtime_metadata["cohort_size"] = len(served) + len(relayed)
            if not served and not relayed:
                validator.runtime_metadata["last_weight_tx_status"] = "empty_cohort"
                validator._save_state()
                return [], dict(validator.weights)
        bt_endpoints = [_format_axon_endpoint(str(n.axon)) for n in served]
        bt_uids = [int(n.uid) for n in served]
        relay_bt_uids = [int(n.uid) for n in relayed]
        all_dispatched_uids = bt_uids + relay_bt_uids
        bt_hotkeys = {int(n.uid): str(n.hotkey) for n in (*served, *relayed)}
        bt_observed_ips = {int(n.uid): _extract_axon_ip(n.axon) for n in served}
        for uid, obs_ip in bt_observed_ips.items():
            if obs_ip is not None:
                validator._observed_prefixes[uid] = compute_ip_prefix_hash(obs_ip)
                validator._axon_observed_ips[uid] = obs_ip

        per_miner = _issue([(uid, bt_hotkeys.get(uid)) for uid in all_dispatched_uids])
        direct_synapses = per_miner[: len(bt_uids)]
        relay_synapses = per_miner[len(bt_uids) :]

        def _query_direct() -> Tuple[List[VantageProbeSynapse], List[Optional[float]]]:
            if not bt_endpoints:
                return [], []
            return query_http_miners(
                None,
                bt_endpoints,
                endpoint_uids=bt_uids,
                client=client,
                signer_keypair=_validator_signer_keypair(wallet),
                synapses=direct_synapses,
                receiver_hotkeys=[bt_hotkeys.get(uid) for uid in bt_uids],
                btauth_signer=wallet,
            )

        def _query_relayed() -> Tuple[List[VantageProbeSynapse], List[Optional[float]]]:
            if not relay_bt_uids or not eff_relay_url:
                return [], []
            from subnet.protocol import ss58_decode_public_key
            from subnet.relay import enqueue_relay_challenge

            signer_kp = _validator_signer_keypair(wallet) or (
                getattr(wallet, "hotkey", None)
                if hasattr(getattr(wallet, "hotkey", None), "sign")
                else None
            )
            val_hk = getattr(getattr(wallet, "hotkey", None), "ss58_address", None)
            # H-8: never pass shared HMAC for an SS58 hotkey; use asymmetric keypair signing.
            use_hmac = None if signer_kp is not None else (
                None if (val_hk and ss58_decode_public_key(str(val_hk)) is not None) else eff_relay_hmac
            )
            r_resps: List[VantageProbeSynapse] = []
            r_lats: List[Optional[float]] = []

            def _one_relay(r_uid: int, r_syn: VantageProbeSynapse) -> Optional[Tuple[VantageProbeSynapse, float]]:
                t0 = time.perf_counter()
                try:
                    resp = enqueue_relay_challenge(
                        eff_relay_url,
                        r_syn,
                        target_uid=r_uid,
                        target_region=r_syn.target_region,
                        keypair=signer_kp,
                        hmac_secret=use_hmac,
                        hotkey=val_hk,
                        client=client,
                    )
                except Exception:
                    return None
                if resp.task_id != r_syn.task_id or resp.nonce != r_syn.nonce or resp.miner_uid != r_uid:
                    return None
                return resp, round((time.perf_counter() - t0) * 1000.0, 3)

            if len(relay_bt_uids) == 1:
                got = _one_relay(relay_bt_uids[0], relay_synapses[0])
                if got is not None:
                    r_resps.append(got[0])
                    r_lats.append(got[1])
            else:
                with ThreadPoolExecutor(max_workers=min(len(relay_bt_uids), MAX_PARALLEL_MINER_QUERIES)) as pool:
                    for got in pool.map(lambda pair: _one_relay(*pair), zip(relay_bt_uids, relay_synapses)):
                        if got is not None:
                            r_resps.append(got[0])
                            r_lats.append(got[1])
            return r_resps, r_lats

        if bt_endpoints and relay_bt_uids:
            with ThreadPoolExecutor(max_workers=2) as fan:
                fut_direct = fan.submit(_query_direct)
                fut_relay = fan.submit(_query_relayed)
                direct_resps, direct_lats = fut_direct.result()
                relay_resps, relay_lats = fut_relay.result()
            responses = direct_resps + relay_resps
            obs_latencies = direct_lats + relay_lats
        elif bt_endpoints:
            responses, obs_latencies = _query_direct()
        else:
            responses, obs_latencies = _query_relayed()

        bindings = [
            (int(r.miner_uid), bt_hotkeys.get(int(r.miner_uid))) if r.miner_uid is not None else (-1, None)
            for r in responses
        ]
        failed_canary_uids: set[int] = set()
        if is_canary:
            failed_canary_uids = _run_canary_checks(
                validator,
                responses=responses,
                bindings=bindings,
                dispatched_uids=all_dispatched_uids,
                observed_ips=bt_observed_ips,
                canary_expected_dom_hash=canary_expected_dom_hash,
                canary_beacon_secret=canary_beacon_secret,
                eff_witness_url=eff_witness_url,
                external_witness_ips=external_witness_ips,
                external_witness_attestations=external_witness_attestations,
                witness_client=witness_client,
                pass_observed_ip=True,
                canary_registry=canary_registry,
            )

        weights = validator.evaluate_step(
            responses,
            expected_bindings=bindings,
            active_uids=active_uids,
            observed_latencies_ms=obs_latencies,
            allow_hmac=False,  # Strict hotkey signatures only on Bittensor chain
            failed_canary_uids=failed_canary_uids,
        )
        nonzero = {uid: w for uid, w in weights.items() if w > 0.0}
        if nonzero and _already_committed_this_epoch(validator, subtensor, int(netuid)):
            validator.runtime_metadata["last_weight_tx_status"] = "skipped_already_committed_this_epoch"
        elif nonzero:
            try:
                _submit_validator_weights(
                    validator, subtensor=subtensor, wallet=wallet, netuid=int(netuid), nonzero=nonzero
                )
            except Exception:
                validator.record_round_submission()
                raise
        else:
            validator.runtime_metadata["last_weight_tx_status"] = "skipped_zero_weights"
        validator.record_round_submission()
        validator._save_state()
        return responses, weights

    if eff_relay_url:
        from subnet.relay import enqueue_relay_challenge

        signer_kp = _validator_signer_keypair(wallet)
        responses = []
        obs_latencies = []
        relay_bindings: List[Tuple[Optional[int], Optional[str]]] = (
            list(endpoint_bindings) if endpoint_bindings else [(None, None)]
        )
        relay_challenges = _issue(relay_bindings)
        for (target_uid, _hk), sub_chal in zip(relay_bindings, relay_challenges):
            t0 = time.perf_counter()
            try:
                resp = enqueue_relay_challenge(
                    eff_relay_url,
                    sub_chal,
                    target_uid=target_uid,
                    target_region=sub_chal.target_region,
                    keypair=signer_kp,
                    hmac_secret=validator.hmac_secret,
                    client=client,
                )
                responses.append(resp)
                obs_latencies.append(round((time.perf_counter() - t0) * 1000.0, 2))
            except Exception:
                continue
    else:
        target_endpoints = list(endpoints or [])
        if endpoint_bindings is not None:
            if len(endpoint_bindings) != len(target_endpoints):
                raise ValueError("endpoint_bindings length must match endpoints length")
            http_bindings: List[Tuple[Optional[int], Optional[str]]] = [
                (int(uid), hk) for uid, hk in endpoint_bindings
            ]
        else:
            http_bindings = [(None, None)] * len(target_endpoints)
        per_miner = _issue(http_bindings)
        req_uids = [b[0] for b in endpoint_bindings] if endpoint_bindings is not None else None
        responses, obs_latencies = query_http_miners(
            None,
            target_endpoints,
            endpoint_uids=req_uids,
            client=client,
            signer_keypair=_validator_signer_keypair(wallet),
            synapses=per_miner,
            receiver_hotkeys=[hk for _, hk in http_bindings],
        )
    if endpoint_bindings is not None:
        hk_map = dict(endpoint_bindings)
        bindings = [
            (int(r.miner_uid), hk_map.get(int(r.miner_uid))) if r.miner_uid is not None else (-1, None)
            for r in responses
        ]
        active = [b[0] for b in endpoint_bindings]
    else:
        bindings = [
            (int(r.miner_uid), None) if r.miner_uid is not None else (-1, None)
            for r in responses
        ]
        active = None

    failed_canary_uids_http: set[int] = set()
    if is_canary:
        failed_canary_uids_http = _run_canary_checks(
            validator,
            responses=responses,
            bindings=bindings,
            dispatched_uids=active or [],
            observed_ips={},
            canary_expected_dom_hash=canary_expected_dom_hash,
            canary_beacon_secret=canary_beacon_secret,
            eff_witness_url=eff_witness_url,
            external_witness_ips=external_witness_ips,
            external_witness_attestations=external_witness_attestations,
            witness_client=witness_client,
            pass_observed_ip=False,
            canary_registry=canary_registry,
        )

    weights = (
        validator.evaluate_step(
            responses,
            expected_bindings=bindings if bindings else None,
            active_uids=active,
            observed_latencies_ms=obs_latencies,
            failed_canary_uids=failed_canary_uids_http,
        )
        if responses
        else dict(validator.weights)
    )
    return responses, weights
