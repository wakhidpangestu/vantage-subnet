"""CGNAT outbound pull-worker client and authenticated relay protocol helpers.

Allows residential Python/Playwright home-lab miners behind ISP CGNAT to pull
validator probe challenges via outbound HTTPS POST (`/relay/pull`), execute
`BaseMiner.handle(...)` locally, and return signed `VantageProbeSynapse`
responses via `/relay/submit` with zero open inbound TCP ports.
"""

from __future__ import annotations

import asyncio
from collections import deque
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import threading
import time
from typing import Any, Callable, Deque, Dict, Iterable, Optional, Set, Tuple
import uuid

from fastapi import FastAPI, HTTPException, Request, Response
import httpx

from subnet.auth import (
    HDR_HOTKEY,
    HDR_NONCE,
    HDR_SIGNATURE,
    HDR_TIMESTAMP,
    MAX_CLOCK_SKEW_MS,
    canonical_request_payload,
    header_value,
    payload_digest,
)
from subnet.canary import ALLOWED_REGIONS
from subnet.ed25519_pure import (
    Ed25519Keypair,
    parse_ed25519_hotkey,
    verify_ed25519_pk_hex,
)
from subnet.miner import BaseMiner
from subnet.protocol import (
    VantageProbeSynapse,
    ss58_decode_public_key,
    verify_sr25519_ss58,
)

MAX_PENDING_PER_MINER = 64
MAX_TOTAL_IN_FLIGHT = 4096
MAX_NOTIFIER_BUCKETS = 4096
MAX_RELAY_BODY_BYTES = 512 * 1024
MAX_ENQUEUE_DEADLINE_MS = 15_000
MIN_ENQUEUE_DEADLINE_MS = 100
MAX_PULL_WAIT_MS = 5_000
DEFAULT_PULL_WAIT_MS = 3_000
# Pause after the relay refused the miner's hotkey, so a new miner does not hammer it.
REFUSED_RETRY_S = 15.0


async def _read_bounded_relay_json(request: Request) -> Dict[str, Any]:
    raw_cl = request.headers.get("content-length")
    if raw_cl is not None:
        try:
            if int(raw_cl) > MAX_RELAY_BODY_BYTES:
                raise HTTPException(status_code=413, detail="request body too large")
        except ValueError:
            pass
    chunks = bytearray()
    async for chunk in request.stream():
        if len(chunks) + len(chunk) > MAX_RELAY_BODY_BYTES:
            raise HTTPException(status_code=413, detail="request body too large")
        chunks.extend(chunk)
    try:
        parsed = json.loads(bytes(chunks).decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=f"invalid json body: {exc}") from exc
    if not isinstance(parsed, dict):
        raise HTTPException(status_code=422, detail="json object body required")
    return parsed


def _parse_relay_int(
    body: Dict[str, Any],
    key: str,
    *,
    required: bool = True,
    default: Optional[int] = None,
) -> Optional[int]:
    if key not in body or body[key] is None:
        if required:
            raise HTTPException(status_code=422, detail=f"{key} is required")
        return default
    val = body[key]
    if isinstance(val, bool) or not isinstance(val, int):
        raise HTTPException(status_code=422, detail=f"{key} must be an integer")
    return int(val)


def _validate_canonical_region(region: str) -> None:
    if region and region not in ALLOWED_REGIONS:
        raise HTTPException(status_code=422, detail="unsupported canonical region")


def canonical_relay_enqueue_payload(
    *,
    synapse: VantageProbeSynapse,
    target_uid: Optional[int],
    target_region: str,
    deadline_ms: int,
    relay_id: str,
    caller_hotkey: str,
    timestamp_ms: int,
    payload_digest_hex: str,
) -> bytes:
    """Canonical bytes signed by validators for `POST /relay/enqueue` (matches Rust relay.rs)."""
    body = {
        "action": "relay_enqueue",
        "caller_hotkey": caller_hotkey,
        "deadline_ms": int(deadline_ms),
        "nonce": synapse.nonce,
        "payload_digest": payload_digest_hex,
        "probe_tier": synapse.probe_tier,
        "relay_id": (relay_id or "").strip(),
        "synapse_deadline_ms": int(synapse.deadline_ms),
        "target_region": (target_region or "").strip().upper(),
        "target_uid": int(target_uid) if target_uid is not None else None,
        "target_url": synapse.target_url,
        "task_id": synapse.task_id,
        "task_type": synapse.task_type,
        "timestamp_ms": int(timestamp_ms),
    }
    return json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("utf-8")


def canonical_relay_pull_payload(
    *,
    uid: int,
    region: str,
    wait_ms: int,
    nonce: str,
    caller_hotkey: str,
    timestamp_ms: int,
) -> bytes:
    """Canonical bytes signed by miners for `POST /relay/pull` (matches Rust relay.rs)."""
    body = {
        "action": "relay_pull",
        "caller_hotkey": caller_hotkey,
        "nonce": nonce,
        "region": (region or "").strip().upper(),
        "timestamp_ms": int(timestamp_ms),
        "uid": int(uid),
        "wait_ms": int(wait_ms),
    }
    return json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("utf-8")


def canonical_relay_submit_payload(
    *,
    uid: int,
    task_id: str,
    evidence_hash: str,
    nonce: str,
    caller_hotkey: str,
    timestamp_ms: int,
) -> bytes:
    """Canonical bytes signed by miners for `POST /relay/submit` (matches Rust relay.rs)."""
    body = {
        "action": "relay_submit",
        "caller_hotkey": caller_hotkey,
        "evidence_hash": evidence_hash or "",
        "nonce": nonce,
        "task_id": task_id,
        "timestamp_ms": int(timestamp_ms),
        "uid": int(uid),
    }
    return json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("utf-8")


def _sign_message(
    msg: bytes,
    *,
    keypair: Optional[Any] = None,
    hmac_secret: Optional[bytes | str] = None,
    hotkey: Optional[str] = None,
    nonce: str,
    timestamp_ms: Optional[int] = None,
) -> Dict[str, str]:
    ts = int(timestamp_ms if timestamp_ms is not None else time.time() * 1000)
    if keypair is not None:
        default_hk = getattr(keypair, "hotkey", None) or getattr(keypair, "ss58_address", None) or ""
        hk = (hotkey or "").strip() or str(default_hk)
        raw_sig = keypair.sign(msg)
        sig = raw_sig.hex() if isinstance(raw_sig, (bytes, bytearray)) else str(raw_sig)
        return {
            HDR_HOTKEY: hk,
            HDR_SIGNATURE: sig,
            HDR_TIMESTAMP: str(ts),
            HDR_NONCE: nonce,
        }
    if hmac_secret is not None:
        sec_bytes = hmac_secret.encode("utf-8") if isinstance(hmac_secret, str) else bytes(hmac_secret)
        hk = (hotkey or "").strip() or "vantage-relay-caller"
        sig = hmac.new(sec_bytes, msg, hashlib.sha256).hexdigest()
        return {
            HDR_HOTKEY: hk,
            HDR_SIGNATURE: sig,
            HDR_TIMESTAMP: str(ts),
            HDR_NONCE: nonce,
        }
    return {}


def sign_relay_enqueue(
    synapse: VantageProbeSynapse,
    *,
    target_uid: Optional[int] = None,
    target_region: Optional[str] = None,
    deadline_ms: Optional[int] = None,
    relay_id: str = "",
    keypair: Optional[Any] = None,
    hmac_secret: Optional[bytes | str] = None,
    hotkey: Optional[str] = None,
    timestamp_ms: Optional[int] = None,
) -> Dict[str, str]:
    """Build `X-Vantage-*` validator auth headers for `POST /relay/enqueue`."""
    ts = int(timestamp_ms if timestamp_ms is not None else time.time() * 1000)
    default_hk = (
        getattr(keypair, "hotkey", None) or getattr(keypair, "ss58_address", None)
        if keypair is not None
        else None
    )
    eff_hotkey = (hotkey or "").strip() or str(default_hk or "vantage-relay-caller")
    eff_region = (target_region if target_region is not None else synapse.target_region or "").strip().upper()
    eff_deadline = max(
        MIN_ENQUEUE_DEADLINE_MS,
        min(int(deadline_ms if deadline_ms is not None else synapse.deadline_ms), MAX_ENQUEUE_DEADLINE_MS),
    )
    msg = canonical_relay_enqueue_payload(
        synapse=synapse,
        target_uid=target_uid,
        target_region=eff_region,
        deadline_ms=eff_deadline,
        relay_id=relay_id,
        caller_hotkey=eff_hotkey,
        timestamp_ms=ts,
        payload_digest_hex=payload_digest(synapse.payload),
    )
    return _sign_message(
        msg,
        keypair=keypair,
        hmac_secret=hmac_secret,
        hotkey=eff_hotkey,
        nonce=synapse.nonce,
        timestamp_ms=ts,
    )


def sign_relay_pull(
    *,
    uid: int,
    region: str,
    wait_ms: int,
    nonce: str,
    keypair: Optional[Ed25519Keypair] = None,
    hmac_secret: Optional[bytes | str] = None,
    hotkey: Optional[str] = None,
    timestamp_ms: Optional[int] = None,
) -> Dict[str, str]:
    """Build `X-Vantage-*` miner auth headers for `POST /relay/pull`."""
    ts = int(timestamp_ms if timestamp_ms is not None else time.time() * 1000)
    eff_hotkey = (hotkey or "").strip() or (
        keypair.hotkey if keypair is not None else "vantage-relay-caller"
    )
    msg = canonical_relay_pull_payload(
        uid=uid,
        region=region,
        wait_ms=wait_ms,
        nonce=nonce,
        caller_hotkey=eff_hotkey,
        timestamp_ms=ts,
    )
    return _sign_message(
        msg,
        keypair=keypair,
        hmac_secret=hmac_secret,
        hotkey=eff_hotkey,
        nonce=nonce,
        timestamp_ms=ts,
    )


def sign_relay_submit(
    *,
    uid: int,
    task_id: str,
    evidence_hash: str,
    nonce: str,
    keypair: Optional[Ed25519Keypair] = None,
    hmac_secret: Optional[bytes | str] = None,
    hotkey: Optional[str] = None,
    timestamp_ms: Optional[int] = None,
) -> Dict[str, str]:
    """Build `X-Vantage-*` miner auth headers for `POST /relay/submit`."""
    ts = int(timestamp_ms if timestamp_ms is not None else time.time() * 1000)
    eff_hotkey = (hotkey or "").strip() or (
        keypair.hotkey if keypair is not None else "vantage-relay-caller"
    )
    msg = canonical_relay_submit_payload(
        uid=uid,
        task_id=task_id,
        evidence_hash=evidence_hash,
        nonce=nonce,
        caller_hotkey=eff_hotkey,
        timestamp_ms=ts,
    )
    return _sign_message(
        msg,
        keypair=keypair,
        hmac_secret=hmac_secret,
        hotkey=eff_hotkey,
        nonce=nonce,
        timestamp_ms=ts,
    )


def enqueue_relay_challenge(
    relay_url: str,
    synapse: VantageProbeSynapse,
    *,
    target_uid: Optional[int] = None,
    target_region: Optional[str] = None,
    deadline_ms: Optional[int] = None,
    relay_id: str = "",
    keypair: Optional[Any] = None,
    hmac_secret: Optional[bytes | str] = None,
    hotkey: Optional[str] = None,
    client: Optional[httpx.Client] = None,
) -> VantageProbeSynapse:
    """Validator helper to enqueue a challenge via `POST /relay/enqueue` and await response."""
    base = relay_url.strip().rstrip("/")
    eff_region = (target_region if target_region is not None else synapse.target_region or "").strip().upper()
    eff_deadline = max(
        MIN_ENQUEUE_DEADLINE_MS,
        min(int(deadline_ms if deadline_ms is not None else synapse.deadline_ms), MAX_ENQUEUE_DEADLINE_MS),
    )
    headers = sign_relay_enqueue(
        synapse,
        target_uid=target_uid,
        target_region=eff_region,
        deadline_ms=eff_deadline,
        relay_id=relay_id,
        keypair=keypair,
        hmac_secret=hmac_secret,
        hotkey=hotkey,
    )
    body: Dict[str, Any] = {
        "target_uid": target_uid,
        "target_region": eff_region,
        "deadline_ms": eff_deadline,
        "synapse": synapse.to_dict(),
    }
    own_client = client is None
    eff_client = client or httpx.Client(timeout=20.0)
    try:
        resp = eff_client.post(f"{base}/relay/enqueue", json=body, headers=headers)
        resp.raise_for_status()
        return VantageProbeSynapse.from_dict(resp.json())
    finally:
        if own_client:
            eff_client.close()


class RelayPullWorker:
    """Outbound-only CGNAT miner worker polling `/relay/pull` and posting `/relay/submit`."""

    def __init__(
        self,
        miner: BaseMiner,
        relay_url: str,
        *,
        keypair: Optional[Ed25519Keypair] = None,
        hmac_secret: Optional[bytes | str] = None,
        hotkey: Optional[str] = None,
        wait_ms: int = DEFAULT_PULL_WAIT_MS,
        client: Optional[httpx.Client] = None,
    ) -> None:
        self.miner = miner
        self.relay_url = relay_url.strip().rstrip("/")
        self.keypair = keypair
        self.hmac_secret = hmac_secret
        self.hotkey = (hotkey or "").strip() or (
            keypair.hotkey if keypair is not None else (miner.hotkey or None)
        )
        self.wait_ms = max(0, min(int(wait_ms), MAX_PULL_WAIT_MS))
        self._client = client

    def poll_once(self) -> Optional[VantageProbeSynapse]:
        """Perform one outbound long-poll, execute probe locally if received, and submit."""
        own_client = self._client is None
        client = self._client or httpx.Client(timeout=(self.wait_ms / 1000.0) + 15.0)
        try:
            pull_nonce = uuid.uuid4().hex
            pull_headers = sign_relay_pull(
                uid=self.miner.uid,
                region=self.miner.region,
                wait_ms=self.wait_ms,
                nonce=pull_nonce,
                keypair=self.keypair,
                hmac_secret=self.hmac_secret,
                hotkey=self.hotkey,
            )
            pull_body = {
                "uid": self.miner.uid,
                "region": self.miner.region,
                "wait_ms": self.wait_ms,
                "nonce": pull_nonce,
            }
            resp = client.post(
                f"{self.relay_url}/relay/pull",
                json=pull_body,
                headers=pull_headers,
            )
            if resp.status_code == 204:
                return None
            resp.raise_for_status()
            payload = resp.json()
            synapse = VantageProbeSynapse.from_dict(payload["synapse"])

            handled = self.miner.handle(synapse)
            submit_nonce = uuid.uuid4().hex
            submit_headers = sign_relay_submit(
                uid=self.miner.uid,
                task_id=handled.task_id,
                evidence_hash=handled.evidence_hash or "",
                nonce=submit_nonce,
                keypair=self.keypair,
                hmac_secret=self.hmac_secret,
                hotkey=self.hotkey,
            )
            submit_body = {
                "uid": self.miner.uid,
                "nonce": submit_nonce,
                "synapse": handled.to_dict(),
            }
            submit_resp = client.post(
                f"{self.relay_url}/relay/submit",
                json=submit_body,
                headers=submit_headers,
            )
            submit_resp.raise_for_status()
            return handled
        finally:
            if own_client:
                client.close()

    def run_forever(
        self,
        *,
        stop_event: Optional[threading.Event] = None,
        max_tasks: Optional[int] = None,
        error_backoff_s: float = 0.25,
        on_result: Optional[Callable[[Optional[VantageProbeSynapse], Optional[Exception]], None]] = None,
    ) -> int:
        """Run outbound pull loop until stopped or `max_tasks` probes are completed.

        `on_result` gets every handled probe and every error; idle polls are not reported.
        """
        completed = 0
        while True:
            if stop_event is not None and stop_event.is_set():
                return completed
            if max_tasks is not None and completed >= max_tasks:
                return completed
            try:
                handled = self.poll_once()
                if handled is not None:
                    completed += 1
                    if on_result is not None:
                        on_result(handled, None)
            except Exception as exc:
                if stop_event is not None and stop_event.is_set():
                    return completed
                if on_result is not None:
                    on_result(None, exc)
                refused = isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code in (401, 403)
                pause = REFUSED_RETRY_S if refused else error_backoff_s
                if stop_event is not None:
                    stop_event.wait(pause)
                else:
                    time.sleep(pause)


@dataclass
class _PyPendingTask:
    task_id: str
    synapse_dict: Dict[str, Any]
    expires_at: float


@dataclass
class _PyInFlight:
    future: asyncio.Future[Dict[str, Any]]
    claimed_by_uid: Optional[int] = None
    claimed_by_hotkey: Optional[str] = None
    expires_at: float = 0.0


class _PartitionedReplayCache:
    """Per-caller bounded TTL replay cache (H-5): one flooding caller cannot DoS honest callers."""

    def __init__(
        self,
        *,
        ttl_ms: int = MAX_CLOCK_SKEW_MS * 2,
        max_per_caller: int = 1024,
        max_total: int = 65536,
        max_callers: int = 4096,
    ) -> None:
        self.ttl_ms = max(1, int(ttl_ms))
        self.max_per_caller = max(1, int(max_per_caller))
        self.max_total = max(1, int(max_total))
        self.max_callers = max(1, int(max_callers))
        self._buckets: Dict[str, Dict[str, int]] = {}
        self._total = 0

    def _expire_bucket(self, caller: str, cutoff: int) -> None:
        bucket = self._buckets.get(caller)
        if bucket is None:
            return
        stale = [n for n, ts in bucket.items() if ts < cutoff]
        for n in stale:
            bucket.pop(n, None)
            self._total -= 1
        if not bucket:
            self._buckets.pop(caller, None)

    def _expire_all(self, cutoff: int) -> None:
        for c in list(self._buckets.keys()):
            self._expire_bucket(c, cutoff)

    def check_and_consume(self, caller: str, nonce: str, now_ms: int) -> bool:
        cutoff = now_ms - self.ttl_ms
        self._expire_bucket(caller, cutoff)
        bucket = self._buckets.get(caller)
        if bucket is not None:
            if nonce in bucket:
                return False
            if len(bucket) >= self.max_per_caller:
                return False
        if self._total >= self.max_total or (
            caller not in self._buckets and len(self._buckets) >= self.max_callers
        ):
            self._expire_all(cutoff)
        if self._total >= self.max_total:
            return False
        if caller not in self._buckets and len(self._buckets) >= self.max_callers:
            return False
        bucket = self._buckets.setdefault(caller, {})
        if nonce in bucket:
            return False
        bucket[nonce] = now_ms
        self._total += 1
        return True


def _verify_py_relay_auth(
    *,
    headers: Any,
    expected_nonce: str,
    allowed_hotkeys: Optional[Set[str]],
    hmac_secret: Optional[bytes],
    replay_cache: _PartitionedReplayCache,
    build_msg: Any,
) -> str:
    hotkey = header_value(headers, HDR_HOTKEY)
    signature = header_value(headers, HDR_SIGNATURE)
    ts_raw = header_value(headers, HDR_TIMESTAMP)
    nonce = header_value(headers, HDR_NONCE)
    if not hotkey or not signature or not ts_raw or not nonce:
        raise HTTPException(status_code=401, detail="unauthorised: missing caller credentials")
    if not allowed_hotkeys or hotkey not in allowed_hotkeys:
        raise HTTPException(status_code=401, detail="unauthorised: caller hotkey not authorised")
    try:
        ts = int(ts_raw)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail="unauthorised: invalid timestamp") from exc
    now_ms = int(time.time() * 1000)
    if abs(now_ms - ts) > MAX_CLOCK_SKEW_MS:
        raise HTTPException(status_code=401, detail="unauthorised: stale or future timestamp")
    if not expected_nonce.strip() or nonce != expected_nonce:
        raise HTTPException(status_code=401, detail="unauthorised: nonce mismatch")

    msg = build_msg(hotkey, ts)
    pk_bytes = parse_ed25519_hotkey(hotkey)
    if pk_bytes is not None:
        if not verify_ed25519_pk_hex(pk_bytes.hex(), msg, signature):
            raise HTTPException(status_code=401, detail="unauthorised: invalid ed25519 signature")
    elif ss58_decode_public_key(hotkey) is not None:
        # H-8: SS58 hotkeys MUST verify asymmetrically (sr25519); never fall back to shared HMAC.
        sig_hex = signature.strip()
        if sig_hex.startswith("0x") or sig_hex.startswith("0X"):
            sig_hex = sig_hex[2:]
        try:
            sig_bytes = bytes.fromhex(sig_hex)
        except ValueError as exc:
            raise HTTPException(status_code=401, detail="unauthorised: invalid sr25519 signature") from exc
        if not verify_sr25519_ss58(hotkey, msg, sig_bytes):
            raise HTTPException(status_code=401, detail="unauthorised: invalid sr25519 signature")
    else:
        if hmac_secret is None:
            raise HTTPException(status_code=401, detail="unauthorised: hmac verifier not configured")
        expected_sig = hmac.new(hmac_secret, msg, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_sig, signature):
            raise HTTPException(status_code=401, detail="unauthorised: invalid hmac signature")

    if not replay_cache.check_and_consume(hotkey, nonce, now_ms):
        raise HTTPException(status_code=401, detail="unauthorised: nonce already used (replay)")
    return hotkey


def create_relay_app(
    *,
    allow_open: bool = False,
    validator_allowed_hotkeys: Optional[Iterable[str]] = None,
    miner_allowed_hotkeys: Optional[Iterable[str]] = None,
    miner_uid_bindings: Optional[Dict[str, int]] = None,
    miner_region_bindings: Optional[Dict[str, str]] = None,
    validator_hmac_secret: Optional[bytes | str] = None,
    miner_hmac_secret: Optional[bytes | str] = None,
    max_pending_per_miner: int = MAX_PENDING_PER_MINER,
    relay_id: str = "",
) -> FastAPI:
    """Create a FastAPI CGNAT relay matching the Rust `relay_router` HTTP contract."""
    app = FastAPI(title="Vantage CGNAT Relay")
    val_hk = set(validator_allowed_hotkeys) if validator_allowed_hotkeys else None
    miner_hk = set(miner_allowed_hotkeys) if miner_allowed_hotkeys else None
    uid_bindings: Dict[str, int] = (
        {str(k).strip(): int(v) for k, v in miner_uid_bindings.items() if str(k).strip()}
        if miner_uid_bindings
        else {}
    )
    region_bindings: Dict[str, str] = (
        {
            str(k).strip(): str(v).strip().upper()
            for k, v in miner_region_bindings.items()
            if str(k).strip() and str(v).strip()
        }
        if miner_region_bindings
        else {}
    )
    val_sec = (
        validator_hmac_secret.encode("utf-8")
        if isinstance(validator_hmac_secret, str)
        else validator_hmac_secret
    )
    miner_sec = (
        miner_hmac_secret.encode("utf-8")
        if isinstance(miner_hmac_secret, str)
        else miner_hmac_secret
    )
    cap = max(1, int(max_pending_per_miner))
    eff_relay_id = (relay_id or "").strip()

    uid_queues: Dict[int, Deque[_PyPendingTask]] = {}
    region_queues: Dict[str, Deque[_PyPendingTask]] = {}
    in_flight: Dict[str, _PyInFlight] = {}
    uid_waiter_events: Dict[int, Deque[asyncio.Event]] = {}
    region_waiter_events: Dict[str, Deque[asyncio.Event]] = {}
    val_replay = _PartitionedReplayCache()
    miner_replay = _PartitionedReplayCache()

    def _wake_one(waiter_map: Dict[Any, Deque[asyncio.Event]], key: Any) -> None:
        q = waiter_map.get(key)
        if not q:
            return
        while q:
            ev = q.popleft()
            if not ev.is_set():
                ev.set()
                break
        if not q:
            waiter_map.pop(key, None)

    def _purge() -> None:
        now = time.monotonic()
        expired = [tid for tid, entry in in_flight.items() if entry.expires_at <= now]
        for tid in expired:
            in_flight.pop(tid, None)
        for u_key in list(uid_queues.keys()):
            q = uid_queues[u_key]
            while q and (q[0].expires_at <= now or q[0].task_id not in in_flight):
                q.popleft()
            if not q:
                uid_queues.pop(u_key, None)
        for r_key in list(region_queues.keys()):
            q = region_queues[r_key]
            while q and (q[0].expires_at <= now or q[0].task_id not in in_flight):
                q.popleft()
            if not q:
                region_queues.pop(r_key, None)
        for u_key in list(uid_waiter_events.keys()):
            if not uid_waiter_events[u_key]:
                uid_waiter_events.pop(u_key, None)
        for r_key in list(region_waiter_events.keys()):
            if not region_waiter_events[r_key]:
                region_waiter_events.pop(r_key, None)

    def _try_claim(uid: int, region: str, hotkey: str) -> Optional[_PyPendingTask]:
        _purge()
        now = time.monotonic()
        for q, kind in ((uid_queues.get(uid), "uid"), (region_queues.get(region) if region else None, "region")):
            if not q:
                continue
            while q:
                task = q.popleft()
                if task.expires_at <= now:
                    continue
                entry = in_flight.get(task.task_id)
                if entry is not None and entry.claimed_by_uid is None and not entry.future.done():
                    entry.claimed_by_uid = uid
                    entry.claimed_by_hotkey = hotkey or None
                    if q:
                        if kind == "uid":
                            _wake_one(uid_waiter_events, uid)
                        elif region:
                            _wake_one(region_waiter_events, region)
                    return task
        return None

    @app.get("/health")
    async def health() -> Dict[str, Any]:
        _purge()
        return {
            "status": "ok",
            "service": "vantage-relay",
            "auth_required": not allow_open,
            "max_pending_per_miner": cap,
            "pending_uid_tasks": sum(len(q) for q in uid_queues.values()),
            "pending_region_tasks": sum(len(q) for q in region_queues.values()),
            "in_flight": len(in_flight),
            "uid_notifier_buckets": len(uid_waiter_events),
            "region_notifier_buckets": len(region_waiter_events),
        }

    @app.post("/relay/enqueue")
    async def enqueue(request: Request) -> Dict[str, Any]:
        body = await _read_bounded_relay_json(request)
        syn_dict = body.get("synapse")
        if not isinstance(syn_dict, dict):
            raise HTTPException(status_code=422, detail="synapse object required")
        try:
            syn = VantageProbeSynapse.from_dict(syn_dict)
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"invalid synapse: {exc}") from exc

        target_uid = _parse_relay_int(body, "target_uid", required=False)
        target_region = str(body.get("target_region") or syn.target_region or "").strip().upper()
        if target_uid is None and not target_region:
            raise HTTPException(status_code=422, detail="target_uid or target_region is required")
        _validate_canonical_region(target_region)

        raw_dl = _parse_relay_int(body, "deadline_ms", required=False)
        deadline_ms = max(
            MIN_ENQUEUE_DEADLINE_MS,
            min(int(raw_dl if raw_dl is not None else syn.deadline_ms), MAX_ENQUEUE_DEADLINE_MS),
        )

        if not allow_open:
            pd = payload_digest(syn.payload)
            _verify_py_relay_auth(
                headers=request.headers,
                expected_nonce=syn.nonce,
                allowed_hotkeys=val_hk,
                hmac_secret=val_sec,
                replay_cache=val_replay,
                build_msg=lambda hk, ts: canonical_relay_enqueue_payload(
                    synapse=syn,
                    target_uid=target_uid,
                    target_region=target_region,
                    deadline_ms=deadline_ms,
                    relay_id=eff_relay_id,
                    caller_hotkey=hk,
                    timestamp_ms=ts,
                    payload_digest_hex=pd,
                ),
            )

        _purge()
        if len(in_flight) >= MAX_TOTAL_IN_FLIGHT:
            raise HTTPException(status_code=429, detail="relay in-flight capacity reached")
        if syn.task_id in in_flight:
            raise HTTPException(status_code=409, detail="duplicate task_id already in flight")

        expires_at = time.monotonic() + (deadline_ms / 1000.0)
        task = _PyPendingTask(task_id=syn.task_id, synapse_dict=syn.to_dict(), expires_at=expires_at)
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[Dict[str, Any]] = loop.create_future()

        if target_uid is not None:
            uid_int = int(target_uid)
            q = uid_queues.setdefault(uid_int, deque())
            if len(q) >= cap:
                raise HTTPException(status_code=429, detail="pending queue full for target_uid")
            q.append(task)
            in_flight[syn.task_id] = _PyInFlight(future=fut, expires_at=expires_at)
            _wake_one(uid_waiter_events, uid_int)
        else:
            q = region_queues.setdefault(target_region, deque())
            if len(q) >= cap:
                raise HTTPException(status_code=429, detail="pending queue full for target_region")
            q.append(task)
            in_flight[syn.task_id] = _PyInFlight(future=fut, expires_at=expires_at)
            _wake_one(region_waiter_events, target_region)

        try:
            return await asyncio.wait_for(fut, timeout=deadline_ms / 1000.0)
        except asyncio.TimeoutError as exc:
            in_flight.pop(syn.task_id, None)
            _purge()
            raise HTTPException(
                status_code=504,
                detail="relay timed out waiting for miner worker response",
            ) from exc

    @app.post("/relay/pull")
    async def pull(request: Request) -> Any:
        body = await _read_bounded_relay_json(request)
        uid = _parse_relay_int(body, "uid", required=True)
        assert uid is not None
        region = str(body.get("region") or "").strip().upper()
        _validate_canonical_region(region)
        wait_raw = _parse_relay_int(body, "wait_ms", required=False, default=DEFAULT_PULL_WAIT_MS)
        wait_ms = max(0, min(int(wait_raw if wait_raw is not None else DEFAULT_PULL_WAIT_MS), MAX_PULL_WAIT_MS))
        nonce = str(body.get("nonce") or "")

        if allow_open:
            caller_hk = header_value(request.headers, HDR_HOTKEY)
        else:
            caller_hk = _verify_py_relay_auth(
                headers=request.headers,
                expected_nonce=nonce,
                allowed_hotkeys=miner_hk,
                hmac_secret=miner_sec,
                replay_cache=miner_replay,
                build_msg=lambda hk, ts: canonical_relay_pull_payload(
                    uid=uid,
                    region=region,
                    wait_ms=wait_ms,
                    nonce=nonce,
                    caller_hotkey=hk,
                    timestamp_ms=ts,
                ),
            )
            if uid_bindings and uid_bindings.get(caller_hk) != uid:
                raise HTTPException(
                    status_code=403,
                    detail="Caller hotkey is not bound to requested miner uid",
                )
            bound_reg = region_bindings.get(caller_hk)
            if bound_reg and region and bound_reg != region:
                raise HTTPException(
                    status_code=403,
                    detail="Caller hotkey is not bound to requested region",
                )

        deadline = time.monotonic() + (wait_ms / 1000.0)
        while True:
            task = _try_claim(uid, region, caller_hk)
            if task is not None:
                return {"task_id": task.task_id, "synapse": task.synapse_dict}
            remaining = deadline - time.monotonic()
            if wait_ms <= 0 or remaining <= 0:
                _purge()
                return Response(status_code=204)
            if uid not in uid_waiter_events and len(uid_waiter_events) >= MAX_NOTIFIER_BUCKETS:
                raise HTTPException(status_code=429, detail="relay uid notifier bucket limit reached")
            if region and region not in region_waiter_events and len(region_waiter_events) >= MAX_NOTIFIER_BUCKETS:
                raise HTTPException(status_code=429, detail="relay region notifier bucket limit reached")
            # Per-waiter asyncio.Event eliminates lost wakeups from shared Event.clear() (M-3).
            waiter_ev = asyncio.Event()
            uid_waiter_events.setdefault(uid, deque()).append(waiter_ev)
            if region:
                region_waiter_events.setdefault(region, deque()).append(waiter_ev)
            try:
                await asyncio.wait_for(waiter_ev.wait(), timeout=remaining)
            except asyncio.TimeoutError:
                pass
            finally:
                uq = uid_waiter_events.get(uid)
                if uq is not None:
                    try:
                        uq.remove(waiter_ev)
                    except ValueError:
                        pass
                    if not uq:
                        uid_waiter_events.pop(uid, None)
                if region:
                    rq = region_waiter_events.get(region)
                    if rq is not None:
                        try:
                            rq.remove(waiter_ev)
                        except ValueError:
                            pass
                        if not rq:
                            region_waiter_events.pop(region, None)
                _purge()

    @app.post("/relay/submit")
    async def submit(request: Request) -> Dict[str, Any]:
        body = await _read_bounded_relay_json(request)
        uid = _parse_relay_int(body, "uid", required=True)
        assert uid is not None
        nonce = str(body.get("nonce") or "")
        syn_dict = body.get("synapse")
        if not isinstance(syn_dict, dict):
            raise HTTPException(status_code=422, detail="synapse object required")
        task_id = str(syn_dict.get("task_id") or "").strip()
        if not task_id:
            raise HTTPException(status_code=422, detail="synapse.task_id is required")
        raw_miner_uid = syn_dict.get("miner_uid")
        if raw_miner_uid is not None:
            if isinstance(raw_miner_uid, bool) or not isinstance(raw_miner_uid, int):
                raise HTTPException(status_code=422, detail="synapse.miner_uid must be an integer")
            if raw_miner_uid != uid:
                raise HTTPException(status_code=403, detail="synapse.miner_uid does not match submit uid")
        ev_hash = str(syn_dict.get("evidence_hash") or "")

        if allow_open:
            caller_hk = header_value(request.headers, HDR_HOTKEY)
        else:
            caller_hk = _verify_py_relay_auth(
                headers=request.headers,
                expected_nonce=nonce,
                allowed_hotkeys=miner_hk,
                hmac_secret=miner_sec,
                replay_cache=miner_replay,
                build_msg=lambda hk, ts: canonical_relay_submit_payload(
                    uid=uid,
                    task_id=task_id,
                    evidence_hash=ev_hash,
                    nonce=nonce,
                    caller_hotkey=hk,
                    timestamp_ms=ts,
                ),
            )
            if uid_bindings and uid_bindings.get(caller_hk) != uid:
                raise HTTPException(
                    status_code=403,
                    detail="Caller hotkey is not bound to requested miner uid",
                )

        _purge()
        entry = in_flight.get(task_id)
        if entry is None:
            raise HTTPException(status_code=404, detail="unknown or expired task_id")
        if entry.claimed_by_uid != uid:
            raise HTTPException(status_code=403, detail="task_id is not owned by this miner uid")
        if not allow_open and entry.claimed_by_hotkey and entry.claimed_by_hotkey != caller_hk:
            raise HTTPException(status_code=403, detail="task_id is not owned by this miner hotkey")
        in_flight.pop(task_id, None)
        _purge()
        if entry.future.done():
            raise HTTPException(status_code=409, detail="task_id already fulfilled")
        entry.future.set_result(syn_dict)
        return {"status": "delivered", "task_id": task_id}

    return app
