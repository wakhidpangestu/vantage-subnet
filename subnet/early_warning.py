"""Early warning: pay a miner for naming a phishing site before the public blocklists do.

One round per UTC day, closing at 06:00:

1. Commit. Before the deadline a miner writes one commitment on chain: the round, the number of
   sites and a SHA-256. Nobody can read the sites yet, so nobody can copy them.
2. Reveal. After the deadline the miner attaches the list to its probe answers.
3. Resolve. Seven days later each site is a hit if MetaMask or Scam Sniffer listed it in between, and
   a miss if not. Validators do not judge anything: the lists are public Git repositories, and each
   round is settled against snapshots pinned by commit and SHA-256.

What the rules are for:

* A site already listed at the deadline is void, so copying a public list earns nothing.
* The commitment states how many sites it holds. A list that is never revealed, or does not match its
  hash, counts as that many misses, so a miner cannot show only its lucky guesses.
* The first round to name a site owns it. Miners in the same round split one hit.
* A miss costs a third of a hit, and pay starts at 20 resolved sites with the 95% lower bound of the
  hit rate at 25% or more. The best guessing strategy we measured on 151 days of real lists reached
  1.3% (docs/early-warning.md), also when it is spread over many hotkeys.
* Sites on a shared host (``x.pages.dev``) are void, because planting one there is free.

Known limit: a miner can register a bad domain, commit it and report it to a list. That costs a
domain and a list reviewer's approval per hit, so the pool must stay below that cost per hit.

Everything is integer arithmetic, so a settlement recomputes to the same bytes anywhere.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta, timezone
from functools import lru_cache
import hashlib
import json
import math
from pathlib import Path
import re
from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Tuple

from subnet.discovery_baseline import SHARED_HOSTS, normalize_domain
from subnet.reward import WEIGHT_UNITS

CLAIMS_SCHEMA = "vantage-claims/1"
SETTLEMENT_SCHEMA = "vantage-early-warning/1"
COMMITMENT_PREFIX = "vew1"
DEADLINE_HOUR_UTC = 6
RESOLVE_DAYS = 7
WINDOW_ROUNDS = 14
MAX_CLAIMS = 200
HIT_UNITS = 3_000_000
MISS_UNITS = 1_000_000
MIN_RESOLVED = 20
MIN_HIT_RATE = 0.25
# 30% of the miners' emission. It pays in full once the window holds this many net hits.
POOL_UNITS = 300_000
FULL_POOL_HITS = 100

PUBLIC_SUFFIX_LIST = Path(__file__).resolve().parent / "data" / "public_suffix_list.dat"

_COMMITMENT = re.compile(r"^vew1\|(\d{4}-\d{2}-\d{2})\|(\d{1,3})\|([0-9a-f]{64})$")
_SALT = re.compile(r"^[0-9a-f]{32}$")


@lru_cache(maxsize=1)
def _public_suffixes() -> Tuple[FrozenSet[str], FrozenSet[str]]:
    """Registry suffixes (``co.uk``) and suffixes whose names are handed out by a host (``pages.dev``)."""
    registry, private = PUBLIC_SUFFIX_LIST.read_text(encoding="utf-8").split("// ===BEGIN PRIVATE DOMAINS===")
    first, second = (
        frozenset(line for line in part.splitlines() if line and not line.startswith("//")) for part in (registry, private)
    )
    return first, second | SHARED_HOSTS


def owned_site(host: str) -> str:
    """The part of a host one owner controls (``a.b.example.com`` -> ``example.com``), or ``""``.

    A bare public suffix (``co.uk``) returns ``""``, because every site below it would count as a hit.
    So does a shared host (``x.pages.dev``), because anyone can open a page there for free.
    """
    labels = normalize_domain(host).split(".")
    registry, private = _public_suffixes()
    for i in range(len(labels)):
        name, parent = ".".join(labels[i:]), ".".join(labels[i + 1 :])
        if f"!{name}" in registry:
            return name
        if name in private or (parent and f"*.{parent}" in private):
            return ""
        if name in registry or (parent and f"*.{parent}" in registry):
            return ".".join(labels[i - 1 :]) if i else ""
    return ".".join(labels[-2:]) if len(labels) > 1 else ""


def deadline(round_day: str) -> datetime:
    return datetime.combine(date.fromisoformat(round_day), time(DEADLINE_HOUR_UTC), tzinfo=timezone.utc)


def open_round(now: datetime) -> str:
    """The round a commitment made at ``now`` belongs to."""
    now = now.astimezone(timezone.utc)
    return (now.date() if now < deadline(now.date().isoformat()) else now.date() + timedelta(days=1)).isoformat()


# --------------------------------------------------------------------------- commit and reveal
def build_claims(*, netuid: int, hotkey: str, round_day: str, sites: Iterable[str], salt: str) -> Dict[str, Any]:
    owned = sorted({s for s in map(owned_site, sites) if s})
    if not owned or len(owned) > MAX_CLAIMS:
        raise ValueError(f"claims must hold 1 to {MAX_CLAIMS} sites, got {len(owned)}")
    if not _SALT.match(salt):
        raise ValueError("salt must be 32 lowercase hex characters")
    date.fromisoformat(round_day)
    return {
        "schema": CLAIMS_SCHEMA,
        "netuid": int(netuid),
        "hotkey": hotkey,
        "round": round_day,
        "salt": salt,
        "sites": owned,
    }


def claims_sha256(claims: Mapping[str, Any]) -> str:
    return hashlib.sha256(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def commitment_text(claims: Mapping[str, Any]) -> str:
    return f"{COMMITMENT_PREFIX}|{claims['round']}|{len(claims['sites'])}|{claims_sha256(claims)}"


@dataclass(frozen=True)
class Commitment:
    hotkey: str
    round_day: str
    count: int
    sha256: str
    block: int = 0


def parse_commitment(hotkey: str, text: Any, *, block: int, committed_at: datetime) -> Optional[Commitment]:
    """A commitment for the round that was open when its block was made, else ``None``."""
    found = _COMMITMENT.match(text) if isinstance(text, str) else None
    if not found:
        return None
    round_day, count, digest = found.group(1), int(found.group(2)), found.group(3)
    if not 1 <= count <= MAX_CLAIMS or round_day != open_round(committed_at):
        return None
    return Commitment(hotkey=hotkey, round_day=round_day, count=count, sha256=digest, block=int(block))


def revealed_sites(commitment: Commitment, claims: Any, *, netuid: int) -> Optional[Tuple[str, ...]]:
    """The committed sites, or ``None`` when the reveal does not match the commitment."""
    if not isinstance(claims, dict):
        return None
    sites = claims.get("sites")
    if not isinstance(sites, list) or len(sites) != commitment.count or not all(isinstance(s, str) for s in sites):
        return None
    try:
        rebuilt = build_claims(
            netuid=netuid,
            hotkey=commitment.hotkey,
            round_day=commitment.round_day,
            sites=sites,
            salt=str(claims.get("salt")),
        )
    except ValueError:
        return None
    if rebuilt["sites"] != sites or claims_sha256(rebuilt) != commitment.sha256:
        return None
    return tuple(sites)


# --------------------------------------------------------------------------- settlement
@dataclass(frozen=True)
class Entry:
    """One miner's list in one round. ``sites`` is ``None`` when it was not revealed."""

    hotkey: str
    count: int
    sites: Optional[Tuple[str, ...]]


@dataclass
class Tally:
    hits: int = 0
    misses: int = 0
    void: int = 0
    units: int = 0

    def add(self, other: "Tally") -> None:
        self.hits += other.hits
        self.misses += other.misses
        self.void += other.void
        self.units += other.units


@dataclass
class Settler:
    """Settles rounds in date order. ``first_listed(site)`` is the first snapshot day that lists it."""

    first_listed: Callable[[str], Optional[str]]
    known_real: FrozenSet[str] = frozenset()
    _owner: Dict[str, str] = field(default_factory=dict)

    def settle(self, round_day: str, entries: Sequence[Entry]) -> Dict[str, Tally]:
        last = (date.fromisoformat(round_day) + timedelta(days=RESOLVE_DAYS)).isoformat()
        claimed_by: Dict[str, int] = {}
        for entry in entries:
            for site in entry.sites or ():
                claimed_by[site] = claimed_by.get(site, 0) + 1

        out: Dict[str, Tally] = {}
        for entry in entries:
            tally = out.setdefault(entry.hotkey, Tally())
            if entry.sites is None:
                tally.misses += entry.count
                tally.units -= entry.count * MISS_UNITS
                continue
            for site in entry.sites:
                listed = self.first_listed(site)
                owner = self._owner.get(site)
                if site in self.known_real:
                    listed = None  # A list that names a real, popular site is wrong. So is the miner.
                elif (listed is not None and listed <= round_day) or (owner is not None and owner < round_day):
                    tally.void += 1
                    continue
                if listed is not None and listed <= last:
                    tally.hits += 1
                    tally.units += HIT_UNITS // claimed_by[site]
                else:
                    tally.misses += 1
                    tally.units -= MISS_UNITS
        for site in claimed_by:
            listed = self.first_listed(site)
            if listed is not None and round_day < listed <= last:
                self._owner.setdefault(site, round_day)
        return out


def hit_rate_floor(hits: int, resolved: int, z: float = 1.96) -> float:
    """Lower end of the 95% Wilson interval."""
    if resolved <= 0:
        return 0.0
    p = hits / resolved
    centre = p + z * z / (2 * resolved)
    margin = z * math.sqrt(p * (1 - p) / resolved + z * z / (4 * resolved * resolved))
    return max(0.0, (centre - margin) / (1 + z * z / resolved))


def credits(rounds: Sequence[Mapping[str, Tally]]) -> Dict[str, int]:
    """Units each hotkey is paid for over the last ``WINDOW_ROUNDS`` settled rounds."""
    totals: Dict[str, Tally] = {}
    for settled in rounds[-WINDOW_ROUNDS:]:
        for hotkey, tally in settled.items():
            totals.setdefault(hotkey, Tally()).add(tally)
    return {
        hotkey: t.units
        for hotkey, t in sorted(totals.items())
        if t.units > 0
        and t.hits + t.misses >= MIN_RESOLVED
        and hit_rate_floor(t.hits, t.hits + t.misses) >= MIN_HIT_RATE
    }


def apply_pool(
    units: Mapping[int, int], credit: Mapping[int, int], burn_uid: Optional[int]
) -> Dict[int, int]:
    """Move up to ``POOL_UNITS`` of the miners' units into the pool and pay it out by credit.

    The pool grows with the net hits and is full at ``FULL_POOL_HITS``. The part nobody earned is
    never taken, so with no credit the weights do not change. Only miners that already earned
    something for this round's probes can be paid, and ``burn_uid`` is not a miner.
    """
    miners = {uid: n for uid, n in units.items() if uid != burn_uid and n > 0}
    out = dict(units)
    payable = {uid: credit[uid] for uid in sorted(miners) if credit.get(uid, 0) > 0}
    earned = sum(payable.values())
    if earned <= 0:
        return out
    full = FULL_POOL_HITS * HIT_UNITS
    pool = 0
    for uid, n in miners.items():
        held = n * POOL_UNITS * min(earned, full) // (full * WEIGHT_UNITS)
        out[uid] = n - held
        pool += held
    paid = 0
    for uid, value in payable.items():
        share = pool * value // earned
        out[uid] += share
        paid += share
    # Rounding dust goes to the largest credit, the lowest UID on a tie.
    out[max(payable, key=lambda uid: (payable[uid], -uid))] += pool - paid
    return out


def apply_pool_v1(
    units: Mapping[int, int], credit: Mapping[int, int], burn_uid: int
) -> Dict[int, int]:
    """The pool rule behind ``vantage-round-log/1``, kept only to recheck those rounds.

    It always took the full pool from the miners and burned the part nobody earned.
    """
    miners = {uid: n for uid, n in units.items() if uid != burn_uid and n > 0}
    out = dict(units)
    pool = 0
    for uid, n in miners.items():
        held = n * POOL_UNITS // WEIGHT_UNITS
        out[uid] = n - held
        pool += held
    payable = {uid: credit[uid] for uid in sorted(miners) if credit.get(uid, 0) > 0}
    scale = max(sum(payable.values()), FULL_POOL_HITS * HIT_UNITS)
    paid = 0
    for uid, value in payable.items():
        share = pool * value // scale
        out[uid] += share
        paid += share
    out[burn_uid] += pool - paid
    return out


# --------------------------------------------------------------------------- files
def write_settlement(
    path: Path, *, netuid: int, snapshots: Mapping[str, Any], rounds: Mapping[str, Mapping[str, Tally]]
) -> Dict[str, Any]:
    """Write what the validator reads: every settled round in the window and the resulting credit."""
    days = sorted(rounds)[-WINDOW_ROUNDS:]
    body = {
        "schema": SETTLEMENT_SCHEMA,
        "netuid": int(netuid),
        "snapshots": dict(snapshots),
        "rounds": {day: {hk: vars(t) for hk, t in sorted(rounds[day].items())} for day in days},
        "credits": credits([rounds[day] for day in days]),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(body, indent=2, sort_keys=True), encoding="utf-8")
    tmp.replace(path)
    return body


def load_credits(path: Path, *, netuid: Optional[int]) -> Tuple[Dict[str, int], Optional[str]]:
    """Credit by hotkey and the SHA-256 of the settlement file. A missing file means no credit."""
    if not path.exists():
        return {}, None
    raw = path.read_bytes()
    body = json.loads(raw)
    if not isinstance(body, dict):
        raise ValueError("settlement is not a JSON object")
    if body.get("schema") != SETTLEMENT_SCHEMA:
        raise ValueError(f"unsupported settlement schema: {body.get('schema')!r}")
    if netuid is not None and body.get("netuid") != int(netuid):
        raise ValueError(f"settlement is for netuid {body.get('netuid')}, not {netuid}")
    rounds: List[Dict[str, Tally]] = [
        {hk: Tally(**row) for hk, row in body["rounds"][day].items()} for day in sorted(body["rounds"])
    ]
    recomputed = credits(rounds)
    if recomputed != body["credits"]:
        raise ValueError("settlement credits do not follow from its rounds")
    return recomputed, hashlib.sha256(raw).hexdigest()


def save_reveals(directory: Path, hotkey: str, reveals: Any) -> int:
    """Store well-formed reveals of ``hotkey`` whose deadline has passed. Returns how many are new."""
    if not isinstance(reveals, list) or not re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{40,60}", hotkey):
        return 0
    now, saved = datetime.now(timezone.utc), 0
    for claims in reveals[: RESOLVE_DAYS + 1]:
        if not isinstance(claims, dict) or claims.get("hotkey") != hotkey or claims.get("schema") != CLAIMS_SCHEMA:
            continue
        try:
            round_day = date.fromisoformat(str(claims.get("round"))).isoformat()
            build_claims(
                netuid=int(claims["netuid"]), hotkey=hotkey, round_day=round_day,
                sites=claims["sites"], salt=str(claims["salt"]),
            )
        except (KeyError, TypeError, ValueError):
            continue
        age = now - deadline(round_day)
        path = directory / "reveals" / round_day / f"{hotkey}-{claims_sha256(claims)[:16]}.json"
        if not timedelta(0) <= age <= timedelta(days=RESOLVE_DAYS) or path.exists():
            continue
        if path.parent.exists() and len(list(path.parent.glob(f"{hotkey}-*.json"))) >= 3:
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(claims, indent=2, sort_keys=True), encoding="utf-8")
        saved += 1
    return saved


def load_reveals(directory: Optional[Path]) -> List[Dict[str, Any]]:
    """This miner's own lists whose deadline has passed and that are not settled yet."""
    if directory is None:
        return []
    now, out = datetime.now(timezone.utc), []
    for path in sorted((directory / "claims").glob("*.json"), reverse=True)[: RESOLVE_DAYS + 2]:
        try:
            claims = json.loads(path.read_text(encoding="utf-8"))
            age = now - deadline(claims["round"])
        except (OSError, ValueError, KeyError, TypeError):
            continue
        if timedelta(0) <= age <= timedelta(days=RESOLVE_DAYS):
            out.append(claims)
    return out
