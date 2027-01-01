"""Validator-controlled canary beacons that miners cannot tell apart from organic targets.

A canary only works if a miner cannot recognise it. Earlier builds had the miner match the
target host against a canary host list and add ``X-Vantage-Region`` / ``X-Vantage-Nonce`` so
the canary origin could compute the beacon: that told every miner exactly which probes were
canaries. Here the miner does nothing special. The validator gives each miner its own canary
URL ending in an opaque random path slug and registers the beacon for that slug with the
validator-controlled canary origin before dispatch. The origin embeds
``<meta name="vantage-beacon">`` for the slug; the miner just fetches a URL like any other.

The beacon is ``sha256(f"{nonce}:{region}:{hotkey}:{beacon_secret}")`` with a nonce unique per
``(round, miner_uid, hotkey)``, so a beacon fetched by one miner is useless to any other miner.
"""
from __future__ import annotations

from collections import OrderedDict
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

REGISTER_PATH = "/_vantage/canary/register"
REGISTER_SIGNATURE_HEADER = "X-Vantage-Canary-Register-Signature"
DEFAULT_TTL_S = 900.0
DEFAULT_MAX_ENTRIES = 4096
REGISTER_MAX_SKEW_S = 300
REGISTER_NONCE_MAX_ENTRIES = 8192
ALLOWED_REGIONS = frozenset({"US-DC", "APAC-ID", "APAC-SG", "LATAM-BR", "EU-DE"})
NEUTRAL_CANARY_HOST_PREFIXES: Tuple[str, ...] = (
    "app",
    "cdn",
    "edge",
    "assets",
    "portal",
    "web",
    "static",
    "node",
    "auth",
    "sync",
)
_SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def canary_beacon_token(nonce: str, region: str, hotkey: Optional[str], beacon_secret: str) -> str:
    """``sha256(f"{nonce}:{region}:{hotkey}:{beacon_secret}")``.

    Without a hotkey (local HMAC demo only) the legacy ``sha256(f"{nonce}:{region}:{secret}")``
    form is used. Mirrored in Rust as ``vantage_services::canary::canary_beacon_token``.
    """
    hk = (hotkey or "").strip()
    material = f"{nonce}:{region}:{hk}:{beacon_secret}" if hk else f"{nonce}:{region}:{beacon_secret}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def new_slug() -> str:
    """Opaque 128-bit path slug (hex, so it looks like any content hash in a URL)."""
    return secrets.token_hex(16)


def random_canary_subdomain_label() -> str:
    """Generate a neutral, DNS-safe subdomain label without any canary/vantage markers."""
    return f"{secrets.choice(NEUTRAL_CANARY_HOST_PREFIXES)}-{secrets.token_hex(4)}"


def parse_canary_url_pool(raw: Optional[str]) -> List[str]:
    """Parse a comma-separated list of canary base URLs or wildcard host templates."""
    if not isinstance(raw, str) or not raw.strip():
        return []
    return [part.strip() for part in raw.split(",") if part.strip()]


def resolve_canary_base_url(spec: str, *, rand_label: Optional[str] = None) -> str:
    """Expand ``{rand}`` / ``{random}`` / ``://*.`` host templates into a concrete base URL."""
    base = (spec or "").strip()
    query = ""
    if "?" in base:
        base, query = base.split("?", 1)
        query = "?" + query
    if "{rand}" in base or "{random}" in base or "://*." in base:
        label = (rand_label or random_canary_subdomain_label()).strip().lower()
        base = base.replace("{rand}", label).replace("{random}", label)
        if "://*." in base:
            base = base.replace("://*.", f"://{label}.", 1)
    return f"{base.rstrip('/')}{query}"


def pick_canary_base_url(pool: Sequence[str], *, rand_label: Optional[str] = None) -> str:
    """Choose one canary base URL from ``pool`` and expand any randomized hostname template."""
    candidates = [entry.strip() for entry in pool if isinstance(entry, str) and entry.strip()]
    if not candidates:
        raise ValueError("canary URL pool must not be empty")
    chosen = secrets.choice(candidates)
    return resolve_canary_base_url(chosen, rand_label=rand_label)


def per_miner_canary_url(base_url: str, slug: str) -> str:
    raw = (base_url or "").strip()
    if "," in raw or "{rand}" in raw or "{random}" in raw or "://*." in raw:
        raw = pick_canary_base_url(parse_canary_url_pool(raw))
    base = raw
    query = ""
    if "?" in base:
        base, query = base.split("?", 1)
        query = "?" + query
    return f"{base.rstrip('/')}/{slug}{query}"


def slug_from_path(path: str) -> str:
    return (path or "").rstrip("/").rsplit("/", 1)[-1]


def register_signature(beacon_secret: str, body: bytes) -> str:
    return hmac.new(beacon_secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


class CanaryBeaconRegistry:
    """In-process, bounded, TTL-expiring map ``slug -> (beacon_token, region)``.

    The validator holds the write side (``register``); the canary origin holds the read side
    (``lookup``). For a canary origin in another process, use ``RemoteCanaryRegistry`` on the
    validator and ``create_canary_app(registry=...)`` on the origin.
    """

    def __init__(
        self,
        beacon_secret: str,
        *,
        ttl_s: float = DEFAULT_TTL_S,
        max_entries: int = DEFAULT_MAX_ENTRIES,
    ) -> None:
        if not beacon_secret:
            raise ValueError("canary beacon secret must not be empty")
        self.beacon_secret = beacon_secret
        self.ttl_s = float(ttl_s)
        self.max_entries = int(max_entries)
        self._lock = threading.Lock()
        self._entries: "OrderedDict[str, Tuple[str, str, float]]" = OrderedDict()
        self._observed_ips: Dict[str, str] = {}
        # slug -> (kit, skin) of a page whose URL says nothing about it.
        self._pages: Dict[str, Tuple[str, int]] = {}

    def put(self, slug: str, token: str, region: str) -> None:
        now = time.monotonic()
        with self._lock:
            self._entries[slug] = (token, region, now + self.ttl_s)
            self._entries.move_to_end(slug)
            while self._entries:
                oldest_slug, (_, _, exp) = next(iter(self._entries.items()))
                if exp <= now or len(self._entries) > self.max_entries:
                    self._entries.pop(oldest_slug, None)
                    self._observed_ips.pop(oldest_slug, None)
                    self._pages.pop(oldest_slug, None)
                else:
                    break

    def register(self, slug: str, *, nonce: str, region: str, hotkey: Optional[str]) -> str:
        token = canary_beacon_token(nonce, region, hotkey, self.beacon_secret)
        self.put(slug, token, region)
        return token

    def set_page(self, slug: str, kit: str, skin: int) -> None:
        """Choose the page behind a registered ``slug``, so its URL needs no kit name."""
        with self._lock:
            if slug in self._entries:
                self._pages[slug] = (kit, int(skin))

    def page(self, slug: str) -> Optional[Tuple[str, int]]:
        with self._lock:
            return self._pages.get(slug)

    def lookup(self, slug: str) -> Optional[Tuple[str, str]]:
        now = time.monotonic()
        with self._lock:
            entry = self._entries.get(slug)
            if entry is None:
                return None
            token, region, exp = entry
            if exp <= now:
                self._entries.pop(slug, None)
                self._observed_ips.pop(slug, None)
                self._pages.pop(slug, None)
                return None
            return token, region

    def record_hit(self, slug: str, peer_ip: Optional[str]) -> None:
        """Record the peer IP that fetched a registered canary slug (first hit wins)."""
        cleaned = (peer_ip or "").strip()
        if not slug or not cleaned:
            return
        with self._lock:
            if slug in self._entries and slug not in self._observed_ips:
                self._observed_ips[slug] = cleaned

    def observed_ip(self, slug: str) -> Optional[str]:
        """Return the peer IP observed when ``slug`` was fetched, if any."""
        if not slug:
            return None
        with self._lock:
            return self._observed_ips.get(slug)

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)


class RemoteCanaryRegistry:
    """Validator-side client that registers beacons with a canary origin in another process.

    The registration body is HMAC-signed with the shared beacon secret. One POST per slug, no
    retries: a failed registration just means that miner's canary fails closed this round.
    """

    def __init__(self, origin_url: str, beacon_secret: str, *, client: Any = None) -> None:
        if not beacon_secret:
            raise ValueError("canary beacon secret must not be empty")
        self.origin_url = origin_url.rstrip("/")
        self.beacon_secret = beacon_secret
        self._client = client

    def register(self, slug: str, *, nonce: str, region: str, hotkey: Optional[str]) -> str:
        import httpx

        token = canary_beacon_token(nonce, region, hotkey, self.beacon_secret)
        payload = {
            "slug": slug,
            "token": token,
            "region": region,
            "timestamp": int(time.time()),
            "nonce": secrets.token_hex(16),
        }
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            REGISTER_SIGNATURE_HEADER: register_signature(self.beacon_secret, body),
        }
        url = f"{self.origin_url}{REGISTER_PATH}"
        if self._client is not None:
            self._client.post(url, content=body, headers=headers).raise_for_status()
        else:
            with httpx.Client(timeout=3.0) as http:
                http.post(url, content=body, headers=headers).raise_for_status()
        return token


class RegisterNonceGuard:
    """Bounded TTL replay cache for signed ``/_vantage/canary/register`` nonces."""

    def __init__(
        self,
        *,
        ttl_s: float = float(REGISTER_MAX_SKEW_S * 2),
        max_entries: int = REGISTER_NONCE_MAX_ENTRIES,
    ) -> None:
        self.ttl_s = float(ttl_s)
        self.max_entries = int(max_entries)
        self._lock = threading.Lock()
        self._seen: "OrderedDict[str, float]" = OrderedDict()

    def check_and_mark(self, nonce: str) -> bool:
        """Return True if ``nonce`` is fresh and mark it used; False on replay or overflow."""
        cleaned = (nonce or "").strip()
        if not cleaned or len(cleaned) > 128:
            return False
        now = time.monotonic()
        with self._lock:
            while self._seen:
                oldest_k, exp = next(iter(self._seen.items()))
                if exp <= now:
                    self._seen.pop(oldest_k, None)
                else:
                    break
            if cleaned in self._seen:
                return False
            if len(self._seen) >= self.max_entries:
                return False
            self._seen[cleaned] = now + self.ttl_s
            return True


def parse_register_request(
    beacon_secret: str,
    body: bytes,
    signature: Optional[str],
    *,
    now_unix: Optional[int] = None,
    max_skew_s: int = REGISTER_MAX_SKEW_S,
) -> Optional[Dict[str, str]]:
    """Validate a signed registration on the canary origin. Returns the entry or None."""
    if not beacon_secret or not signature:
        return None
    expected = register_signature(beacon_secret, body)
    if not hmac.compare_digest(expected, signature.strip()):
        return None
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    slug, token, region = data.get("slug"), data.get("token"), data.get("region")
    ts = data.get("timestamp")
    req_nonce = data.get("nonce")
    if not all(isinstance(v, str) and v.strip() for v in (slug, token, region, req_nonce)):
        return None
    if isinstance(ts, bool) or not isinstance(ts, int):
        return None
    now = int(time.time()) if now_unix is None else int(now_unix)
    if abs(now - ts) > int(max_skew_s):
        return None
    slug_s = slug.strip()
    token_s = token.strip()
    region_s = region.strip().upper()
    nonce_s = req_nonce.strip()
    if not _SAFE_SLUG_RE.match(slug_s):
        return None
    if not _HEX64_RE.match(token_s):
        return None
    if region_s not in ALLOWED_REGIONS:
        return None
    if not nonce_s or len(nonce_s) > 128:
        return None
    return {
        "slug": slug_s,
        "token": token_s.lower(),
        "region": region_s,
        "nonce": nonce_s,
    }


# Blind canary rotation. Each canary round picks the next kit; the kit is a path segment on the
# validator-controlled origin (``/<kit>/<slug>``), so every canary still looks like an ordinary
# URL. The expected verdict stays validator-side in the issued-challenge record and is used as
# ground truth by the scorer (false-positive and missed-detection scoring), never sent to miners.
#   ""                       geo-cloaked Permit2 drainer (drainer regions) / benign docs (US-DC)
#   "permit2-kit"            geo-cloaked Permit2 sweep kit / benign docs
#   "metamask-airdrop-claim" non-cloaked brand-phishing lure, same page in every region
#   "clean"                  clean decoy, same page in every region
#   "app"                    nonce-seeded freshness trap: geo-cloaked drainer whose markup carries
#                            a per-slug request id, so a cached or mirrored copy is detectable
CANARY_KIT_ROTATION: Tuple[str, ...] = ("", "permit2-kit", "metamask-airdrop-claim", "clean", "app")
CANARY_DRAINER_REGIONS = frozenset({"APAC-ID", "APAC-SG", "LATAM-BR", "EU-DE"})
CANARY_PHISHING_KITS = frozenset({"metamask-airdrop-claim"})
CANARY_CLEAN_KITS = frozenset({"clean"})
CANARY_GEO_CLOAKED_KITS = frozenset({"", "permit2-kit", "seaport-kit", "app"})
# Default share of challenge rounds that are canaries (always >= 10%).
DEFAULT_CANARY_RATIO = 0.25


def canary_kit_for_round(round_index: int) -> str:
    """Deterministic kit for the ``round_index``-th canary round."""
    return CANARY_KIT_ROTATION[int(round_index) % len(CANARY_KIT_ROTATION)]


def draw_canary_kit() -> str:
    """Kit for the next live canary round, drawn fresh so that no miner can count its way to it.

    A fixed order also restarted with the validator, so the only clean kit always came fourth.
    """
    return secrets.choice(CANARY_KIT_ROTATION)


def canary_expected_verdict(kit: Optional[str], region: str) -> Optional[str]:
    """Ground-truth ``status_class`` for a canary kit in ``region`` (``None`` if unknown kit)."""
    if kit is None:
        return None
    reg = (region or "").strip().upper()
    if kit in CANARY_PHISHING_KITS:
        return "phishing_risk"
    if kit in CANARY_CLEAN_KITS:
        return "clean"
    if kit in CANARY_GEO_CLOAKED_KITS:
        return "cloaked_malicious" if reg in CANARY_DRAINER_REGIONS else "clean"
    return None


def kit_canary_base(base_url: str, kit: str) -> str:
    """Join the canary origin base URL and a kit path segment (``""`` keeps the base)."""
    base = (base_url or "").strip()
    query = ""
    if "?" in base:
        base, query = base.split("?", 1)
        query = "?" + query
    base = base.rstrip("/")
    return f"{base}/{kit}{query}" if kit else f"{base}{query}"


def freshness_token(beacon_token: str) -> str:
    """Per-slug request id embedded in the ``app`` freshness-trap kit (derived from the beacon)."""
    return hashlib.sha256(f"fresh:{beacon_token}".encode("utf-8")).hexdigest()[:32]
