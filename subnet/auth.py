"""Caller authentication for the miner probe endpoint.

The audit found that ``POST /probe`` ran ``miner.handle()`` for anyone who could reach the port.
A signature check is not enough on its own: the miner signs its *response*, which only proves the
miner signed a payload - not that a legitimate validator asked for it. Two separate measures are
needed:

1. **Request authentication** - the caller must prove it holds a hotkey we accept, by signing a
   canonical challenge envelope. Without it the request never reaches the probe.
2. **Replay and resource control** - a signed request is still one request. Nonces are bound to
   the envelope so a captured request cannot be replayed, and per-caller rate/target budgets stop
   a valid caller from using the miner as a free fetcher.

Design: fail closed. A miner with no configured allowlist refuses probe requests outright, unless
the operator explicitly opts into open mode for a local demo.
"""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
import hashlib
import json
import threading
import time
from typing import Any, Callable, Dict, Optional, Tuple

# Header names. Kept in one place so the validator client and miner server cannot drift.
HDR_HOTKEY = "X-Vantage-Hotkey"
HDR_SIGNATURE = "X-Vantage-Signature"
HDR_TIMESTAMP = "X-Vantage-Timestamp"
HDR_NONCE = "X-Vantage-Nonce"

# A signed request is valid for this long. Short enough to stop replay, long enough for clock skew.
MAX_CLOCK_SKEW_MS = 60_000
MAX_CALLER_BUCKETS = 2048
MAX_SEEN_NONCES = 8192


def header_value(headers: Any, name: str) -> str:
    """Read a header case-insensitively.

    ``dict(request.headers)`` lowercases every key, while a plain dict in a test keeps the
    caller's casing. Looking up the exact name silently fails in the first case, which would
    turn every authenticated request into "missing credentials".
    """
    if headers is None:
        return ""
    getter = getattr(headers, "get", None)
    if getter is not None:
        for candidate in (name, name.lower(), name.upper()):
            try:
                value = getter(candidate)
            except Exception:
                value = None
            if value:
                return str(value).strip()
    try:
        items = headers.items()
    except Exception:
        return ""
    lowered = name.lower()
    for key, value in items:
        if str(key).lower() == lowered and value:
            return str(value).strip()
    return ""


def canonical_request_payload(
    *,
    task_id: str,
    task_type: str,
    target_url: str,
    target_region: str,
    probe_tier: str,
    nonce: str,
    deadline_ms: int,
    caller_hotkey: str,
    timestamp_ms: int,
    payload_digest: str = "",
) -> bytes:
    """Canonical bytes a validator signs to authorise one probe request.

    Every field that influences what the miner will fetch is bound here, so a signature cannot be
    replayed against a different target.

    ``payload_digest`` binds the request ``payload`` dictionary. That matters because the miner
    uses ``payload`` to choose probe behaviour (including fixture HTML paths); without it a caller
    could keep a valid signature while swapping the payload to change what the miner does.
    """
    body = {
        "task_id": task_id,
        "task_type": task_type,
        "target_url": target_url,
        "target_region": target_region,
        "probe_tier": probe_tier,
        "nonce": nonce,
        "deadline_ms": int(deadline_ms),
        "caller_hotkey": caller_hotkey,
        "timestamp_ms": int(timestamp_ms),
        "payload_digest": payload_digest,
    }
    return json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("utf-8")


def payload_digest(payload: Any) -> str:
    """Stable digest of a request payload, so a signature covers the whole request."""
    try:
        canonical = json.dumps(payload or {}, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=True, default=str)
    except (TypeError, ValueError):
        canonical = json.dumps({}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


@dataclass
class CallerPolicy:
    """Who may call this miner, and how much.

    ``allowed_hotkeys=None`` means "no identity allowlist configured". In that state the miner
    fails closed unless ``allow_open`` is explicitly True (local demo / trusted loopback).
    """

    allowed_hotkeys: Optional[frozenset[str]] = None
    allow_open: bool = False
    max_requests_per_minute: int = 60
    max_distinct_targets_per_minute: int = 40
    # Hosts a caller may ask us to fetch even when authenticated.
    max_url_length: int = 2048
    min_interval_ms: int = 0
    identity_verifier: Optional[Callable[[str], bool]] = None

    def is_identity_allowed(self, hotkey: str) -> bool:
        if self.allow_open:
            return True
        if self.allowed_hotkeys and hotkey in self.allowed_hotkeys:
            return True
        if self.identity_verifier is not None:
            try:
                return bool(self.identity_verifier(hotkey))
            except Exception:
                return False
        return False


@dataclass
class _Bucket:
    window_started_ms: int = 0
    requests: int = 0
    targets: set[str] = field(default_factory=set)
    last_seen_ms: int = 0


class CallerGuard:
    """Enforces authentication policy and per-caller budgets. In-memory, per-process."""

    def __init__(self, policy: CallerPolicy) -> None:
        self.policy = policy
        self._lock = threading.Lock()
        self._buckets: OrderedDict[str, _Bucket] = OrderedDict()
        # Consumed nonces, keyed by (hotkey, nonce) with the time they were seen. Without this a
        # signed request could be replayed for as long as the timestamp window allowed.
        self._seen_nonces: OrderedDict[Tuple[str, str], int] = OrderedDict()

    # ------------------------------------------------------------------ auth
    def _consume_nonce(self, hotkey: str, nonce: str) -> bool:
        """Atomically mark a nonce as used. False if it was already consumed."""
        now_ms = int(time.time() * 1000)
        cutoff = now_ms - (MAX_CLOCK_SKEW_MS * 2)
        with self._lock:
            # Evict expired entries from the front in O(1) amortized time and enforce a hard cap.
            while self._seen_nonces:
                oldest_key, oldest_ts = next(iter(self._seen_nonces.items()))
                if oldest_ts < cutoff:
                    self._seen_nonces.pop(oldest_key, None)
                else:
                    break

            key = (hotkey, nonce)
            if key in self._seen_nonces:
                return False
            # Fail closed when full of unexpired entries so replay cache cannot be flushed.
            if len(self._seen_nonces) >= MAX_SEEN_NONCES:
                return False
            self._seen_nonces[key] = now_ms
            return True

    def authenticate(
        self,
        *,
        headers: Dict[str, str],
        envelope: Dict[str, Any],
        consume_nonce: bool = True,
    ) -> Tuple[bool, str]:
        """Verify the caller identity from signed headers. Never raises.

        ``consume_nonce`` defaults to True: a successful authentication burns the nonce so the
        exact request cannot be replayed. Health/validation probes may pass False.
        """
        # Open mode is an explicit operator decision for a local demo: no credentials needed.
        # This must be checked first, otherwise a demo app would demand headers it never asks
        # the caller to send.
        if self.policy.allow_open:
            return True, "open mode"

        hotkey = header_value(headers, HDR_HOTKEY)
        signature = header_value(headers, HDR_SIGNATURE)
        ts_raw = header_value(headers, HDR_TIMESTAMP)
        nonce = header_value(headers, HDR_NONCE)

        if not hotkey or not signature or not ts_raw or not nonce:
            return False, "missing caller credentials"

        if not self.policy.is_identity_allowed(hotkey):
            return False, "caller hotkey not authorised"

        try:
            ts = int(ts_raw)
        except ValueError:
            return False, "invalid timestamp"

        now_ms = int(time.time() * 1000)
        if abs(now_ms - ts) > MAX_CLOCK_SKEW_MS:
            return False, "stale or future timestamp"

        # The nonce in the header must be the one inside the signed body, otherwise the caller
        # could pair a fresh header with an old signature.
        if nonce != envelope.get("nonce"):
            return False, "nonce mismatch"

        raw_deadline = envelope.get("deadline_ms", 0)
        if isinstance(raw_deadline, bool):
            return False, "invalid deadline_ms"
        try:
            deadline_ms = int(raw_deadline or 0)
        except (TypeError, ValueError):
            return False, "invalid deadline_ms"

        payload = canonical_request_payload(
            task_id=str(envelope.get("task_id", "")),
            task_type=str(envelope.get("task_type", "")),
            target_url=str(envelope.get("target_url", "")),
            target_region=str(envelope.get("target_region", "")),
            probe_tier=str(envelope.get("probe_tier", "")),
            nonce=nonce,
            deadline_ms=deadline_ms,
            caller_hotkey=hotkey,
            timestamp_ms=ts,
            payload_digest=str(envelope.get("payload_digest", "") or ""),
        )

        if not _verify_signature(hotkey, payload, signature):
            return False, "invalid signature"

        # Reject a replay of an already-consumed request.
        if consume_nonce and not self._consume_nonce(hotkey, nonce):
            return False, "nonce already used (replay)"

        return True, "ok"

    # ------------------------------------------------------------------ budget
    def check_budget(self, *, hotkey: str, target_url: str) -> Tuple[bool, str]:
        """Per-caller rate, interval, and target-breadth limits (thread-safe, bounded)."""
        now_ms = int(time.time() * 1000)
        with self._lock:
            bucket = self._buckets.get(hotkey)
            if bucket is None:
                while len(self._buckets) >= MAX_CALLER_BUCKETS:
                    self._buckets.popitem(last=False)
                bucket = _Bucket(window_started_ms=now_ms)
                self._buckets[hotkey] = bucket
            else:
                self._buckets.move_to_end(hotkey)

            if (
                self.policy.min_interval_ms > 0
                and bucket.last_seen_ms > 0
                and (now_ms - bucket.last_seen_ms) < self.policy.min_interval_ms
            ):
                return False, "minimum request interval not elapsed"

            if now_ms - bucket.window_started_ms >= 60_000:
                bucket.window_started_ms = now_ms
                bucket.requests = 0
                bucket.targets = set()

            if bucket.requests >= self.policy.max_requests_per_minute:
                return False, "rate limit exceeded"

            if len(target_url) > self.policy.max_url_length:
                return False, "target url too long"

            target_key = _target_key(target_url)
            if target_key and target_key not in bucket.targets:
                if len(bucket.targets) >= self.policy.max_distinct_targets_per_minute:
                    return False, "distinct target limit exceeded"

            bucket.requests += 1
            bucket.last_seen_ms = now_ms
            if target_key:
                bucket.targets.add(target_key)
            return True, "ok"


def _target_key(url: str) -> str:
    """Bare host+path of a target, used only for breadth counting."""
    s = (url or "").strip().lower()
    if "://" in s:
        s = s.split("://", 1)[1]
    return s.split("?", 1)[0].split("#", 1)[0]


def _verify_signature(hotkey: str, payload: bytes, signature_hex: str) -> bool:
    """Verify an Ed25519 or sr25519 hotkey signature over the canonical request payload."""
    try:
        from subnet.ed25519_pure import parse_ed25519_hotkey, verify_ed25519_pk_hex

        pk_bytes = parse_ed25519_hotkey(hotkey)
        if pk_bytes is not None:
            return verify_ed25519_pk_hex(pk_bytes.hex(), payload, signature_hex)
    except Exception:
        return False

    try:
        from subnet.protocol import BT_KEYPAIR_CLS
    except Exception:
        return False
    if BT_KEYPAIR_CLS is None:
        return False
    try:
        sig_bytes = bytes.fromhex(signature_hex)
    except ValueError:
        return False
    try:
        keypair = BT_KEYPAIR_CLS(ss58_address=hotkey)
        return bool(keypair.verify(payload, sig_bytes))
    except Exception:
        return False


def sign_request(
    *,
    keypair: Any,
    task_id: str,
    task_type: str,
    target_url: str,
    target_region: str,
    probe_tier: str,
    nonce: str,
    deadline_ms: int,
    timestamp_ms: Optional[int] = None,
    payload: Optional[Any] = None,
) -> Dict[str, str]:
    """Build the authentication headers a validator attaches to a probe request.

    ``payload`` must be the same dict that is placed in the request body; its digest is bound
    into the signature so the payload cannot be swapped after signing.
    """
    ts = int(timestamp_ms if timestamp_ms is not None else time.time() * 1000)
    hotkey = str(getattr(keypair, "ss58_address", ""))
    payload_bytes = canonical_request_payload(
        task_id=task_id, task_type=task_type, target_url=target_url,
        target_region=target_region, probe_tier=probe_tier, nonce=nonce,
        deadline_ms=deadline_ms, caller_hotkey=hotkey, timestamp_ms=ts,
        payload_digest=payload_digest(payload),
    )
    raw = keypair.sign(payload_bytes)
    sig = raw.hex() if isinstance(raw, (bytes, bytearray)) else str(raw)
    return {
        HDR_HOTKEY: hotkey,
        HDR_SIGNATURE: sig,
        HDR_TIMESTAMP: str(ts),
        HDR_NONCE: nonce,
    }
