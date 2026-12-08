"""Phase 3 independent regional egress witness microservice for Vantage Geo-Miners.

Provides GET /health, POST /witness (with blinded_prefix_nullifier support),
POST /rtt-challenge/init, and POST /rtt-challenge/complete (PBQC-inspired
relativistic RTT bounding with HMAC + Ed25519 signing, per-IP rate limiting,
and non-evicting 429 cache bounds). Note: NIST FIPS 204 ML-DSA-65 hybrid PQC
attestation signing runs in the native Rust `vantage witness` binary.
"""

from __future__ import annotations

import argparse
from collections import OrderedDict
import hashlib
import hmac
import ipaddress
import json
import math
import os
from pathlib import Path
import sys
import threading
import time
from typing import Any, Dict, Iterable, Optional
import uuid

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fastapi import FastAPI, HTTPException, Request  # noqa: E402
from pydantic import BaseModel, Field  # noqa: E402
import uvicorn  # noqa: E402

from subnet.asn_verifier import classify_miner_asn_tier  # noqa: E402
from subnet.ed25519_pure import Ed25519Keypair, parse_ed25519_hotkey, verify_ed25519_pk_hex  # noqa: E402
from subnet.protocol import BT_KEYPAIR_CLS  # noqa: E402
from subnet.validator import sign_egress_witness  # noqa: E402

MAX_WITNESS_CLOCK_SKEW_MS = 60_000
MAX_SEEN_NONCES = 4096
MAX_RTT_CHALLENGES = 4096
RTT_CHALLENGE_TTL_S = 30.0
MAX_RTT_INIT_PER_MINUTE_PER_IP = 30
RTT_INIT_RATE_WINDOW_S = 60.0
MAX_RTT_RATE_LIMIT_IPS = 4096

C_FIBER_KM_PER_MS = 200.0
FIBER_MEANDER_FACTOR = 1.35
RESIDENTIAL_JITTER_BUDGET_MS = 45.0
SUPERLUMINAL_TOLERANCE = 0.95
EARTH_RADIUS_KM = 6371.0

KNOWN_REGIONS: tuple[tuple[str, str, float, float, float], ...] = (
    ("anchor-apac-id", "APAC-ID", -6.21, 106.85, 350.0),
    ("anchor-apac-sg", "APAC-SG", 1.35, 103.82, 150.0),
    ("anchor-apac-vn", "APAC-VN", 10.82, 106.63, 350.0),
    ("anchor-eu-de", "EU-DE", 50.11, 8.68, 400.0),
    ("anchor-eu-gb", "EU-GB", 51.51, -0.13, 250.0),
    ("anchor-us-dc", "US-DC", 38.90, -77.04, 400.0),
    ("anchor-us-east", "US-EAST", 39.04, -77.49, 450.0),
    ("anchor-latam-br", "LATAM-BR", -23.55, -46.63, 500.0),
)


def ip_to_prefix_cidr(raw_ip: str) -> str:
    """Normalize an IPv4/IPv6 address into its /24 or /48 prefix CIDR matching Rust."""
    addr = ipaddress.ip_address(raw_ip.strip())
    prefix_len = 24 if addr.version == 4 else 48
    return str(ipaddress.ip_network(f"{addr}/{prefix_len}", strict=False))


def compute_blinded_prefix_nullifier(
    epoch_salt: bytes | str,
    prefix_cidr: str,
    epoch_id: int,
) -> str:
    """Compute epoch-scoped unlinkable prefix nullifier HMAC-SHA256(epoch_salt, prefix_cidr|epoch_id)."""
    salt_bytes = epoch_salt.encode("utf-8") if isinstance(epoch_salt, str) else bytes(epoch_salt)
    if not salt_bytes:
        raise ValueError("epoch_salt must not be empty")
    msg = f"{prefix_cidr.strip()}|{int(epoch_id)}".encode("utf-8")
    return hmac.new(salt_bytes, msg, hashlib.sha256).hexdigest()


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
    """Evaluate PBQC relativistic RTT bounds matching Rust `vantage_core::geo_rtt`."""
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


CTX_WITNESS_V1 = b"vantage.egress_witness.v1"


def domain_bind_ed25519_msg(msg: bytes, ctx: bytes = CTX_WITNESS_V1) -> bytes:
    """Domain-bind an Ed25519 payload matching Rust vantage_core::pqc::domain_bind_ed25519_msg."""
    return hashlib.sha256(len(ctx).to_bytes(8, "big") + ctx + msg).digest()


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
    witness_secret: Optional[bytes | str] = None,
    witness_ed25519_pk_hex: Optional[str] = None,
) -> bool:
    """Verify Ed25519, domain-bound hybrid Ed25519 (CTX_WITNESS_V1), or HMAC signature over RTT attestation bytes."""
    msg = canonical_rtt_attestation_bytes(attestation)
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


def canonical_witness_request_bytes(
    *,
    uid: int,
    hotkey: str,
    nonce: str,
    timestamp_ms: int,
) -> bytes:
    """Serialize caller witness request fields into canonical UTF-8 JSON bytes."""
    body = {
        "uid": int(uid),
        "hotkey": (hotkey or "").strip(),
        "nonce": (nonce or "").strip(),
        "timestamp_ms": int(timestamp_ms),
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sign_witness_request(
    *,
    uid: int,
    hotkey: str,
    nonce: str,
    timestamp_ms: Optional[int] = None,
    keypair: Any = None,
    secret: Optional[bytes | str] = None,
) -> Dict[str, Any]:
    """Build a signed POST /witness JSON request payload for a miner or verifier."""
    ts_ms = int(time.time() * 1000) if timestamp_ms is None else int(timestamp_ms)
    clean_hk = (hotkey or getattr(keypair, "ss58_address", "") or "").strip()
    if not clean_hk:
        raise ValueError("hotkey is required to sign witness request")
    msg = canonical_witness_request_bytes(
        uid=int(uid),
        hotkey=clean_hk,
        nonce=nonce,
        timestamp_ms=ts_ms,
    )
    if keypair is not None:
        raw_sig = keypair.sign(msg)
        sig_hex = raw_sig.hex() if isinstance(raw_sig, (bytes, bytearray)) else str(raw_sig)
        scheme = "keypair"
    elif secret is not None:
        sec_bytes = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
        if not sec_bytes:
            raise ValueError("secret must not be empty")
        sig_hex = hmac.new(sec_bytes, msg, hashlib.sha256).hexdigest()
        scheme = "hmac"
    else:
        raise ValueError("Either keypair or secret is required to sign witness request")

    return {
        "uid": int(uid),
        "hotkey": clean_hk,
        "nonce": nonce.strip(),
        "timestamp_ms": ts_ms,
        "sig_scheme": scheme,
        "signature": sig_hex,
    }


def _verify_caller_hotkey_sig(
    hotkey: str,
    msg: bytes,
    signature_hex: str,
    keypair_map: Optional[Dict[str, Any]] = None,
) -> bool:
    try:
        sig_bytes = bytes.fromhex(signature_hex)
    except ValueError:
        return False

    if keypair_map and hotkey in keypair_map:
        try:
            return bool(keypair_map[hotkey].verify(msg, sig_bytes))
        except Exception:
            return False

    if BT_KEYPAIR_CLS is None:
        return False
    try:
        kp = BT_KEYPAIR_CLS(ss58_address=hotkey)
        return bool(kp.verify(msg, sig_bytes))
    except Exception:
        return False


class WitnessRequest(BaseModel):
    """Caller request payload for POST /witness."""

    uid: int = Field(..., ge=0)
    hotkey: str = Field(..., min_length=1, max_length=128)
    nonce: str = Field(..., min_length=1, max_length=128)
    timestamp_ms: int
    sig_scheme: str = Field(default="keypair")
    signature: str = Field(..., min_length=1, max_length=512)
    claimed_asn: Optional[str] = Field(default=None, max_length=64)
    claimed_tier: str = Field(default="residential", max_length=32)
    epoch_id: Optional[int] = Field(default=None, ge=0)


class RttChallengeInitRequest(BaseModel):
    """Caller request payload for POST /rtt-challenge/init."""

    uid: int = Field(..., ge=0)
    hotkey: str = Field(..., min_length=1, max_length=128)
    claimed_region: Optional[str] = Field(default=None, max_length=32)
    caller_nonce: Optional[str] = Field(default=None, max_length=128)
    nonce: Optional[str] = Field(default=None, max_length=128)
    timestamp_ms: Optional[int] = None
    sig_scheme: str = Field(default="hmac")
    signature: str = Field(default="", max_length=512)


class RttChallengeCompleteRequest(BaseModel):
    """Caller request payload for POST /rtt-challenge/complete."""

    uid: int = Field(..., ge=0)
    hotkey: str = Field(..., min_length=1, max_length=128)
    nonce: str = Field(..., min_length=1, max_length=128)
    claimed_region: Optional[str] = Field(default=None, max_length=32)
    caller_nonce: Optional[str] = Field(default=None, max_length=128)
    timestamp_ms: Optional[int] = None
    sig_scheme: str = Field(default="hmac")
    signature: str = Field(default="", max_length=512)


def _parse_trusted_proxies(
    raw: Optional[Iterable[str] | str],
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    if raw is None:
        return ()
    items = raw.split(",") if isinstance(raw, str) else list(raw)
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in items:
        cleaned = str(item or "").strip()
        if not cleaned:
            continue
        try:
            nets.append(ipaddress.ip_network(cleaned, strict=False))
        except ValueError:
            continue
    return tuple(nets)


def _extract_observed_peer_ip(
    request: Request,
    *,
    trust_x_forwarded_for: bool,
    trusted_proxies: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (),
) -> tuple[str, bool]:
    """Extract and normalize observed TCP peer IP; read rightmost public XFF hop ONLY when trusted."""
    peer_host = request.client.host if request.client is not None else ""
    if peer_host == "testclient":
        peer_ip: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.ip_address("127.0.0.1")
    elif not peer_host:
        raise HTTPException(status_code=400, detail="Unable to determine TCP peer IP")
    else:
        try:
            peer_ip = ipaddress.ip_address(peer_host.strip())
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid TCP peer IP: {peer_host!r}") from exc

    proxy_trusted = peer_ip.is_loopback if not trusted_proxies else any(peer_ip in net for net in trusted_proxies)

    if trust_x_forwarded_for and proxy_trusted:
        raw_xff = request.headers.get("x-forwarded-for", "").strip()
        if raw_xff:
            hops = [part.strip() for part in raw_xff.split(",") if part.strip()]
            parsed_hops = []
            for hop in hops:
                try:
                    parsed_hops.append(ipaddress.ip_address(hop))
                except ValueError as exc:
                    raise HTTPException(status_code=400, detail="Invalid IP in X-Forwarded-For header") from exc
            if parsed_hops:
                # Pick the rightmost globally routable hop appended by the trusted proxy chain so
                # an attacker cannot spoof a residential IP by prepending a leftmost XFF value.
                for addr in reversed(parsed_hops):
                    if addr.is_global and not addr.is_private and not addr.is_loopback:
                        return str(addr), True
                return str(parsed_hops[-1]), True

    return str(peer_ip), False


def create_witness_app(
    *,
    witness_secret: Optional[bytes | str] = None,
    witness_keypair: Any = None,
    witness_ed25519_keypair: Optional[Ed25519Keypair] = None,
    caller_hmac_secret: Optional[bytes | str] = None,
    caller_keypairs: Optional[Dict[str, Any]] = None,
    allowed_hotkeys: Optional[Iterable[str]] = None,
    trust_x_forwarded_for: Optional[bool] = None,
    trusted_proxies: Optional[Iterable[str] | str] = None,
    asn_db_path: Optional[str] = None,
    region: Optional[str] = None,
    epoch_salt: Optional[bytes | str] = None,
    max_rtt_challenges: int = MAX_RTT_CHALLENGES,
    max_rtt_init_per_minute: int = MAX_RTT_INIT_PER_MINUTE_PER_IP,
) -> FastAPI:
    """Create the FastAPI egress witness microservice application."""
    env_witness_sec = os.getenv("VANTAGE_WITNESS_SECRET")
    eff_witness_secret: Optional[bytes | str] = (
        witness_secret
        if witness_secret is not None
        else (env_witness_sec if env_witness_sec else None)
    )
    eff_witness_ed25519: Optional[Ed25519Keypair] = witness_ed25519_keypair
    if eff_witness_ed25519 is None:
        raw_ed_seed = os.getenv("VANTAGE_WITNESS_ED25519_SEED_HEX", "").strip()
        if raw_ed_seed:
            seed_hex = raw_ed_seed[2:] if raw_ed_seed.lower().startswith("0x") else raw_ed_seed
            try:
                seed_bytes = bytes.fromhex(seed_hex)
                if len(seed_bytes) == 32:
                    eff_witness_ed25519 = Ed25519Keypair.from_seed(seed_bytes)
            except ValueError:
                pass
    env_epoch_salt = os.getenv("VANTAGE_WITNESS_EPOCH_SALT")
    eff_epoch_salt: Optional[bytes | str] = (
        epoch_salt
        if epoch_salt is not None
        else (env_epoch_salt if env_epoch_salt else None)
    )
    env_caller_hmac = os.getenv("VANTAGE_CALLER_HMAC_SECRET") or os.getenv("VANTAGE_HMAC_SECRET")
    eff_caller_hmac: Optional[bytes | str] = (
        caller_hmac_secret
        if caller_hmac_secret is not None
        else (env_caller_hmac if env_caller_hmac else None)
    )
    eff_trust_xff = (
        bool(trust_x_forwarded_for)
        if trust_x_forwarded_for is not None
        else (os.getenv("VANTAGE_TRUST_X_FORWARDED_FOR", "").strip().lower() in {"1", "true", "yes"})
    )
    eff_trusted_proxies = _parse_trusted_proxies(
        trusted_proxies if trusted_proxies is not None else os.getenv("VANTAGE_TRUSTED_PROXIES", "")
    )
    eff_region = (region or os.getenv("VANTAGE_WITNESS_REGION") or "GLOBAL").strip()
    env_allowed = os.getenv("VANTAGE_ALLOWED_HOTKEYS", "").strip()
    if allowed_hotkeys is not None:
        raw_allowlist = [h.strip() for h in allowed_hotkeys if h.strip()]
    elif env_allowed:
        raw_allowlist = [h.strip() for h in env_allowed.split(",") if h.strip()]
    else:
        raw_allowlist = None
    allowlist = frozenset(raw_allowlist) if raw_allowlist is not None else None

    nonce_lock = threading.Lock()
    seen_nonces: OrderedDict[tuple[str, str], int] = OrderedDict()
    rtt_lock = threading.Lock()
    rtt_challenges: OrderedDict[str, Dict[str, Any]] = OrderedDict()
    rtt_rate_lock = threading.Lock()
    rtt_rate_windows: Dict[str, tuple[float, int]] = {}
    eff_max_rtt_challenges = max(1, int(max_rtt_challenges))
    eff_max_rtt_init_per_min = max(1, int(max_rtt_init_per_minute))

    witness_app = FastAPI(title="Vantage Egress Witness", version="0.1.0")

    def _authenticate_caller(
        *,
        uid: int,
        clean_hk: str,
        auth_nonce: str,
        timestamp_ms: Optional[int],
        sig_scheme: str,
        signature: str,
    ) -> int:
        if allowlist is not None and clean_hk not in allowlist:
            raise HTTPException(status_code=403, detail="Caller hotkey is not allowlisted")

        scheme = (sig_scheme or "").strip().lower()
        if scheme in {"ed25519", "keypair"} and not allowlist:
            raise HTTPException(
                status_code=403,
                detail="Asymmetric caller auth requires VANTAGE_ALLOWED_HOTKEYS allowlist",
            )

        if timestamp_ms is None:
            raise HTTPException(status_code=401, detail="Missing request timestamp_ms")

        now_ms = int(time.time() * 1000)
        if abs(now_ms - int(timestamp_ms)) > MAX_WITNESS_CLOCK_SKEW_MS:
            raise HTTPException(status_code=401, detail="Stale or future request timestamp")

        if not auth_nonce:
            raise HTTPException(status_code=401, detail="Missing caller auth nonce")

        msg = canonical_witness_request_bytes(
            uid=uid,
            hotkey=clean_hk,
            nonce=auth_nonce,
            timestamp_ms=int(timestamp_ms),
        )
        sig_ok = False
        if scheme == "keypair":
            sig_ok = _verify_caller_hotkey_sig(
                clean_hk,
                msg,
                signature.strip(),
                keypair_map=caller_keypairs,
            )
        elif scheme == "ed25519":
            pk_bytes = parse_ed25519_hotkey(clean_hk)
            if pk_bytes is not None:
                sig_ok = verify_ed25519_pk_hex(pk_bytes.hex(), msg, signature.strip())
        elif scheme == "hmac" and eff_caller_hmac is not None:
            sec_bytes = (
                eff_caller_hmac.encode("utf-8")
                if isinstance(eff_caller_hmac, str)
                else bytes(eff_caller_hmac)
            )
            if sec_bytes:
                expected = hmac.new(sec_bytes, msg, hashlib.sha256).hexdigest()
                sig_ok = hmac.compare_digest(expected, signature.strip())
        if not sig_ok:
            raise HTTPException(status_code=401, detail="Invalid caller signature")

        with nonce_lock:
            cutoff = now_ms - (MAX_WITNESS_CLOCK_SKEW_MS * 2)
            while seen_nonces:
                oldest_key, oldest_ts = next(iter(seen_nonces.items()))
                if oldest_ts < cutoff:
                    seen_nonces.pop(oldest_key, None)
                else:
                    break
            nonce_key = (clean_hk, auth_nonce)
            if nonce_key in seen_nonces:
                raise HTTPException(status_code=401, detail="Replay detected: nonce already used")
            if len(seen_nonces) >= MAX_SEEN_NONCES:
                raise HTTPException(status_code=429, detail="Replay protection cache full; retry later")
            seen_nonces[nonce_key] = now_ms
        return now_ms

    @witness_app.get("/health")
    def health() -> Dict[str, Any]:
        return {
            "status": "ok",
            "service": "vantage-egress-witness",
            "region": eff_region,
            "trust_x_forwarded_for": eff_trust_xff,
            "signing_configured": bool(
                eff_witness_secret is not None
                or witness_keypair is not None
                or eff_witness_ed25519 is not None
            ),
            "ed25519_configured": eff_witness_ed25519 is not None,
            "ed25519_public_key": eff_witness_ed25519.public_key_hex if eff_witness_ed25519 else None,
            "pqc_configured": False,
            "pqc_note": "ML-DSA-65 hybrid PQC signing runs in native Rust vantage witness",
        }

    @witness_app.post("/witness")
    def issue_witness(req: WitnessRequest, request: Request) -> Dict[str, Any]:
        if eff_witness_secret is None and witness_keypair is None and eff_witness_ed25519 is None:
            raise HTTPException(
                status_code=503,
                detail="Witness signing key/secret is not configured",
            )

        clean_hk = req.hotkey.strip()
        clean_nonce = req.nonce.strip()
        if not clean_hk or not clean_nonce:
            raise HTTPException(status_code=422, detail="hotkey and nonce must not be blank")

        _authenticate_caller(
            uid=req.uid,
            clean_hk=clean_hk,
            auth_nonce=clean_nonce,
            timestamp_ms=req.timestamp_ms,
            sig_scheme=req.sig_scheme,
            signature=req.signature,
        )

        observed_ip, used_xff = _extract_observed_peer_ip(
            request,
            trust_x_forwarded_for=eff_trust_xff,
            trusted_proxies=eff_trusted_proxies,
        )
        effective_tier, verification_source = classify_miner_asn_tier(
            observed_ip,
            req.claimed_asn,
            req.claimed_tier,
            asn_db_path=asn_db_path,
        )
        blinded_prefix_nullifier: Optional[str] = None
        if req.epoch_id is not None:
            salt = eff_epoch_salt if eff_epoch_salt is not None else eff_witness_secret
            if salt:
                prefix_cidr = ip_to_prefix_cidr(observed_ip)
                blinded_prefix_nullifier = compute_blinded_prefix_nullifier(
                    salt, prefix_cidr, req.epoch_id
                )

        eff_kp = witness_keypair if witness_keypair is not None else eff_witness_ed25519
        attestation = sign_egress_witness(
            uid=req.uid,
            hotkey=clean_hk,
            nonce=clean_nonce,
            egress_ip=observed_ip,
            witness_secret=eff_witness_secret,
            witness_keypair=eff_kp if eff_witness_secret is None or witness_keypair is not None else None,
            blinded_prefix_nullifier=blinded_prefix_nullifier,
        )
        return {
            **attestation,
            "blinded_prefix_nullifier": blinded_prefix_nullifier,
            "effective_asn_tier": effective_tier,
            "asn_verification_source": verification_source,
            "witness_region": eff_region,
            "trusted_proxy_used": used_xff,
            "attestation": attestation,
        }

    @witness_app.post("/rtt-challenge/init")
    def rtt_challenge_init(req: RttChallengeInitRequest, request: Request) -> Dict[str, Any]:
        clean_hk = req.hotkey.strip()
        if not clean_hk:
            raise HTTPException(status_code=422, detail="hotkey must not be blank")
        auth_nonce = (req.caller_nonce or req.nonce or "").strip()
        _authenticate_caller(
            uid=req.uid,
            clean_hk=clean_hk,
            auth_nonce=auth_nonce,
            timestamp_ms=req.timestamp_ms,
            sig_scheme=req.sig_scheme,
            signature=req.signature,
        )

        observed_ip, _ = _extract_observed_peer_ip(
            request,
            trust_x_forwarded_for=eff_trust_xff,
            trusted_proxies=eff_trusted_proxies,
        )

        now_mono = time.monotonic()
        with rtt_rate_lock:
            existing = rtt_rate_windows.get(observed_ip)
            if existing is not None:
                win_start, count = existing
                if (now_mono - win_start) >= RTT_INIT_RATE_WINDOW_S:
                    rtt_rate_windows[observed_ip] = (now_mono, 1)
                elif count >= eff_max_rtt_init_per_min:
                    raise HTTPException(
                        status_code=429,
                        detail="Rate limit exceeded for RTT challenge initialization",
                    )
                else:
                    rtt_rate_windows[observed_ip] = (win_start, count + 1)
            else:
                if len(rtt_rate_windows) >= MAX_RTT_RATE_LIMIT_IPS:
                    expired_ips = [
                        ip_k
                        for ip_k, (ws, _) in rtt_rate_windows.items()
                        if (now_mono - ws) >= RTT_INIT_RATE_WINDOW_S
                    ]
                    for ip_k in expired_ips:
                        rtt_rate_windows.pop(ip_k, None)
                    if len(rtt_rate_windows) >= MAX_RTT_RATE_LIMIT_IPS:
                        oldest_ip = min(rtt_rate_windows.items(), key=lambda kv: kv[1][0])[0]
                        rtt_rate_windows.pop(oldest_ip, None)
                rtt_rate_windows[observed_ip] = (now_mono, 1)

        nonce = hashlib.sha256(uuid.uuid4().bytes).hexdigest()[:24]
        issued_at_ms = int(time.time() * 1000)
        entry = {
            "uid": int(req.uid),
            "hotkey": clean_hk,
            "observed_ip": observed_ip,
            "claimed_region": req.claimed_region,
            "issued_at_mono": now_mono,
        }
        with rtt_lock:
            while rtt_challenges:
                oldest_k, oldest_v = next(iter(rtt_challenges.items()))
                if (now_mono - oldest_v["issued_at_mono"]) > RTT_CHALLENGE_TTL_S:
                    rtt_challenges.pop(oldest_k, None)
                else:
                    break
            if len(rtt_challenges) >= eff_max_rtt_challenges:
                stale_keys = [
                    k
                    for k, v in rtt_challenges.items()
                    if (now_mono - v["issued_at_mono"]) > RTT_CHALLENGE_TTL_S
                ]
                for k in stale_keys:
                    rtt_challenges.pop(k, None)
            if len(rtt_challenges) >= eff_max_rtt_challenges:
                raise HTTPException(
                    status_code=429,
                    detail="RTT challenge cache saturated; retry later",
                )
            rtt_challenges[nonce] = entry

        anchor = lookup_anchor_coord(eff_region)
        anchor_id = anchor["anchor_id"] if anchor else f"anchor-{eff_region.lower()}"
        return {
            "nonce": nonce,
            "anchor_id": anchor_id,
            "witness_region": eff_region,
            "issued_at_ms": issued_at_ms,
        }

    @witness_app.post("/rtt-challenge/complete")
    def rtt_challenge_complete(
        req: RttChallengeCompleteRequest, request: Request
    ) -> Dict[str, Any]:
        if eff_witness_secret is None and witness_keypair is None and eff_witness_ed25519 is None:
            raise HTTPException(
                status_code=503,
                detail="Witness signing key/secret is not configured",
            )

        clean_hk = req.hotkey.strip()
        clean_nonce = req.nonce.strip()
        if not clean_hk or not clean_nonce:
            raise HTTPException(status_code=422, detail="hotkey and nonce must not be blank")

        auth_nonce = (req.caller_nonce or "").strip() or clean_nonce
        _authenticate_caller(
            uid=req.uid,
            clean_hk=clean_hk,
            auth_nonce=auth_nonce,
            timestamp_ms=req.timestamp_ms,
            sig_scheme=req.sig_scheme,
            signature=req.signature,
        )

        observed_ip, _ = _extract_observed_peer_ip(
            request,
            trust_x_forwarded_for=eff_trust_xff,
            trusted_proxies=eff_trusted_proxies,
        )

        now_mono = time.monotonic()
        with rtt_lock:
            entry = rtt_challenges.pop(clean_nonce, None)
        if entry is None or (now_mono - entry["issued_at_mono"]) > RTT_CHALLENGE_TTL_S:
            raise HTTPException(status_code=401, detail="Unknown or expired RTT challenge nonce")
        if (
            entry["uid"] != int(req.uid)
            or entry["hotkey"] != clean_hk
            or entry["observed_ip"] != observed_ip
        ):
            raise HTTPException(status_code=401, detail="RTT challenge uid/hotkey/ip mismatch")

        observed_rtt_ms = _round_3((now_mono - entry["issued_at_mono"]) * 1000.0)
        measured_at_ms = int(time.time() * 1000)
        anchor = lookup_anchor_coord(eff_region)
        anchor_id = anchor["anchor_id"] if anchor else eff_region

        attestation: Dict[str, Any] = {
            "anchor_id": anchor_id,
            "miner_uid": int(req.uid),
            "hotkey": clean_hk,
            "nonce": clean_nonce,
            "observed_rtt_ms": observed_rtt_ms,
            "measured_at_ms": measured_at_ms,
            "observed_ip": observed_ip,
        }

        claimed_reg = req.claimed_region or entry.get("claimed_region")
        verdict = None
        if anchor is not None and claimed_reg:
            centroid = lookup_region_centroid(claimed_reg)
            if centroid is not None:
                verdict = evaluate_relativistic_rtt(anchor, centroid, observed_rtt_ms)

        att_bytes = canonical_rtt_attestation_bytes(attestation)
        hmac_sig: Optional[str] = None
        if eff_witness_secret is not None:
            sec_bytes = (
                eff_witness_secret.encode("utf-8")
                if isinstance(eff_witness_secret, str)
                else bytes(eff_witness_secret)
            )
            if sec_bytes:
                hmac_sig = hmac.new(sec_bytes, att_bytes, hashlib.sha256).hexdigest()

        ed25519_sig: Optional[str] = None
        ed25519_pk: Optional[str] = None
        if eff_witness_ed25519 is not None:
            ed25519_sig = eff_witness_ed25519.sign(att_bytes).hex()
            ed25519_pk = eff_witness_ed25519.public_key_hex
        elif witness_keypair is not None:
            raw_sig = witness_keypair.sign(att_bytes)
            ed25519_sig = raw_sig.hex() if isinstance(raw_sig, (bytes, bytearray)) else str(raw_sig)
            ed25519_pk = getattr(witness_keypair, "public_key_hex", None)

        primary_sig = hmac_sig if hmac_sig is not None else ed25519_sig
        sig_scheme = "hmac" if hmac_sig is not None else "ed25519"
        return {
            "attestation": attestation,
            "verdict": verdict,
            "sig_scheme": sig_scheme,
            "signature": primary_sig,
            "ed25519_signature": ed25519_sig,
            "ed25519_public_key": ed25519_pk,
        }

    return witness_app


app = create_witness_app()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vantage-egress-witness",
        description="Run the Vantage regional egress witness microservice.",
    )
    parser.add_argument("--host", default=os.getenv("VANTAGE_WITNESS_HOST", "127.0.0.1"))
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.getenv("PORT") or os.getenv("VANTAGE_WITNESS_PORT") or "8096"),
    )
    parser.add_argument("--region", default=os.getenv("VANTAGE_WITNESS_REGION", "GLOBAL"))
    parser.add_argument(
        "--trust-x-forwarded-for",
        action="store_true",
        default=None,
        help="Trust rightmost public hop in X-Forwarded-For only when deployed behind a verified reverse proxy.",
    )
    parser.add_argument("--asn-db-path", default=os.getenv("VANTAGE_ASN_DB_PATH"))
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    server_app = create_witness_app(
        trust_x_forwarded_for=args.trust_x_forwarded_for,
        asn_db_path=args.asn_db_path,
        region=args.region,
    )
    uvicorn.run(server_app, host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
