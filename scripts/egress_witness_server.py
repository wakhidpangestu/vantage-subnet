"""Phase 3 independent regional egress witness microservice for Vantage Geo-Miners."""

from __future__ import annotations

import argparse
from collections import OrderedDict
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import sys
import threading
import time
from typing import Any, Dict, Iterable, Optional

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fastapi import FastAPI, HTTPException, Request  # noqa: E402
from pydantic import BaseModel, Field  # noqa: E402
import uvicorn  # noqa: E402

from subnet.asn_verifier import classify_miner_asn_tier  # noqa: E402
from subnet.ed25519_pure import parse_ed25519_hotkey, verify_ed25519_pk_hex  # noqa: E402
from subnet.protocol import BT_KEYPAIR_CLS  # noqa: E402
from subnet.validator import sign_egress_witness  # noqa: E402

MAX_WITNESS_CLOCK_SKEW_MS = 60_000
MAX_SEEN_NONCES = 4096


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
    caller_hmac_secret: Optional[bytes | str] = None,
    caller_keypairs: Optional[Dict[str, Any]] = None,
    allowed_hotkeys: Optional[Iterable[str]] = None,
    trust_x_forwarded_for: Optional[bool] = None,
    trusted_proxies: Optional[Iterable[str] | str] = None,
    asn_db_path: Optional[str] = None,
    region: Optional[str] = None,
) -> FastAPI:
    """Create the FastAPI egress witness microservice application."""
    env_witness_sec = os.getenv("VANTAGE_WITNESS_SECRET")
    eff_witness_secret: Optional[bytes | str] = (
        witness_secret
        if witness_secret is not None
        else (env_witness_sec if env_witness_sec else None)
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

    witness_app = FastAPI(title="Vantage Egress Witness", version="0.1.0")

    @witness_app.get("/health")
    def health() -> Dict[str, Any]:
        return {
            "status": "ok",
            "service": "vantage-egress-witness",
            "region": eff_region,
            "trust_x_forwarded_for": eff_trust_xff,
            "signing_configured": bool(eff_witness_secret is not None or witness_keypair is not None),
        }

    @witness_app.post("/witness")
    def issue_witness(req: WitnessRequest, request: Request) -> Dict[str, Any]:
        if eff_witness_secret is None and witness_keypair is None:
            raise HTTPException(
                status_code=503,
                detail="Witness signing key/secret is not configured",
            )

        clean_hk = req.hotkey.strip()
        clean_nonce = req.nonce.strip()
        if not clean_hk or not clean_nonce:
            raise HTTPException(status_code=422, detail="hotkey and nonce must not be blank")

        if allowlist is not None and clean_hk not in allowlist:
            raise HTTPException(status_code=403, detail="Caller hotkey is not allowlisted")

        scheme = req.sig_scheme.strip().lower()
        if scheme in {"ed25519", "keypair"} and not allowlist:
            raise HTTPException(
                status_code=403,
                detail="Asymmetric caller auth requires VANTAGE_ALLOWED_HOTKEYS allowlist",
            )

        now_ms = int(time.time() * 1000)
        if abs(now_ms - int(req.timestamp_ms)) > MAX_WITNESS_CLOCK_SKEW_MS:
            raise HTTPException(status_code=401, detail="Stale or future request timestamp")

        msg = canonical_witness_request_bytes(
            uid=req.uid,
            hotkey=clean_hk,
            nonce=clean_nonce,
            timestamp_ms=req.timestamp_ms,
        )
        sig_ok = False
        if scheme == "keypair":
            sig_ok = _verify_caller_hotkey_sig(
                clean_hk,
                msg,
                req.signature.strip(),
                keypair_map=caller_keypairs,
            )
        elif scheme == "ed25519":
            pk_bytes = parse_ed25519_hotkey(clean_hk)
            if pk_bytes is not None:
                sig_ok = verify_ed25519_pk_hex(pk_bytes.hex(), msg, req.signature.strip())
        elif scheme == "hmac" and eff_caller_hmac is not None:
            sec_bytes = (
                eff_caller_hmac.encode("utf-8")
                if isinstance(eff_caller_hmac, str)
                else bytes(eff_caller_hmac)
            )
            if sec_bytes:
                expected = hmac.new(sec_bytes, msg, hashlib.sha256).hexdigest()
                sig_ok = hmac.compare_digest(expected, req.signature.strip())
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
            nonce_key = (clean_hk, clean_nonce)
            if nonce_key in seen_nonces:
                raise HTTPException(status_code=401, detail="Replay detected: nonce already used")
            if len(seen_nonces) >= MAX_SEEN_NONCES:
                raise HTTPException(status_code=429, detail="Replay protection cache full; retry later")
            seen_nonces[nonce_key] = now_ms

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
        attestation = sign_egress_witness(
            uid=req.uid,
            hotkey=clean_hk,
            nonce=clean_nonce,
            egress_ip=observed_ip,
            witness_secret=eff_witness_secret,
            witness_keypair=witness_keypair,
        )
        return {
            **attestation,
            "effective_asn_tier": effective_tier,
            "asn_verification_source": verification_source,
            "witness_region": eff_region,
            "trusted_proxy_used": used_xff,
            "attestation": attestation,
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
