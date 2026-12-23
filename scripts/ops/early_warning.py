"""Run the early-warning pool (rules in ``subnet/early_warning.py``, guide in ``docs/early-warning.md``).

Miner, once a day before 06:00 UTC::

    python -m scripts.ops.early_warning commit --dir .vantage_runtime/early_warning --sites sites.txt \\
        --wallet-name miner --wallet-hotkey default --submit

Validator, every few minutes and once a day after 06:00 UTC::

    python -m scripts.ops.early_warning watch --dir .vantage_runtime/early_warning
    python -m scripts.ops.early_warning settle --dir .vantage_runtime/early_warning

Anyone, on 151 days of real blocklist history::

    python -m scripts.ops.early_warning replay --manifest artifacts/real_world/blocklist_manifest.json \\
        --snapshots /tmp/snapshots --out replay.json

No command here contacts a phishing site.
"""

from __future__ import annotations

import argparse
import asyncio
from collections import Counter
from datetime import date, datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import random
import re
import secrets
import sys
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.ops.blocklist_study import LISTS, raw_url, snapshot_path  # noqa: E402
from subnet import early_warning as ew  # noqa: E402
from subnet.discovery_baseline import fetch_bytes, parse_blocklist  # noqa: E402

BLOCK_SECONDS = 12
KNOWN_SITES = ROOT / "web" / "data" / "known-sites.json"


# --------------------------------------------------------------------------- miner
def commit(args: argparse.Namespace) -> int:
    round_day = ew.open_round(datetime.now(timezone.utc))
    path = args.dir / "claims" / f"{round_day}.json"
    wallet = None
    hotkey = args.hotkey
    if args.submit:
        import bittensor as bt

        wallet = bt.Wallet(name=args.wallet_name, hotkey=args.wallet_hotkey)
        hotkey = wallet.hotkey.ss58_address
    if not hotkey:
        raise SystemExit("pass --hotkey for a dry run, or --submit with a wallet")
    sites = args.sites.read_text(encoding="utf-8").split()
    claims = ew.build_claims(
        netuid=args.netuid, hotkey=hotkey, round_day=round_day, sites=sites, salt=secrets.token_hex(16)
    )
    text = ew.commitment_text(claims)
    print(f"round {round_day}, closes {ew.deadline(round_day).isoformat()}, {len(claims['sites'])} sites")
    print(text)
    if wallet is None:
        print("dry run: nothing saved or sent")
        return 0

    # Saved first: a commitment whose list is lost counts as all misses.
    previous = path.read_text(encoding="utf-8") if path.exists() else None
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(claims, indent=2, sort_keys=True), encoding="utf-8")

    async def send() -> Any:
        info = {"fields": [{f"Raw{len(text)}": text.encode()}]}
        async with bt.Subtensor(network=args.network) as client:
            call = bt.calls.Commitments.set_commitment(netuid=args.netuid, info=info)
            return await client.submit_call(call, wallet, signer="hotkey")

    result = asyncio.run(send())
    if getattr(result, "success", False) is not True:
        if previous is not None:
            path.write_text(previous, encoding="utf-8")
        print(f"not committed: {getattr(result, 'error', result)}", file=sys.stderr)
        return 1
    print("committed on chain")
    return 0


# --------------------------------------------------------------------------- validator
def record_commitments(
    directory: Path, rows: Iterable[Tuple[str, str, int]], *, head_block: int, now: datetime
) -> int:
    """Store each hotkey's latest commitment made before its round's deadline. Returns how many changed."""
    changed = 0
    for hotkey, text, block in rows:
        committed_at = now - timedelta(seconds=BLOCK_SECONDS * max(0, head_block - block))
        found = ew.parse_commitment(hotkey, text, block=block, committed_at=committed_at)
        if found is None:
            continue
        path = directory / "commitments" / f"{found.round_day}.json"
        known = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        if known.get(hotkey, {}).get("block", -1) >= found.block:
            continue
        known[hotkey] = {"text": text, "block": found.block, "count": found.count, "sha256": found.sha256}
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(known, indent=2, sort_keys=True), encoding="utf-8")
        changed += 1
    return changed


def watch(args: argparse.Namespace) -> int:
    import bittensor as bt

    async def read() -> Mapping[str, Any]:
        async with bt.Subtensor(network=args.network) as client:
            return await client.subnets.commitments(args.netuid)

    found = [c for c in asyncio.run(read()).values() if c.uid is not None]
    head = max((c.queried_block for c in found), default=0)
    rows = [(c.hotkey, c.data, c.block) for c in found]
    changed = record_commitments(args.dir, rows, head_block=head, now=datetime.now(timezone.utc))
    print(f"{len(found)} commitments on netuid {args.netuid}, {changed} new for the early-warning pool")
    return 0


def pin_snapshot(name: str, day: str, fetch: Callable[[str], bytes]) -> Dict[str, str]:
    """The last commit of a list before the deadline of ``day``."""
    until = quote(ew.deadline(day).strftime("%Y-%m-%dT%H:%M:%SZ"))
    url = f"https://api.github.com/repos/{LISTS[name]['repo']}/commits?path={LISTS[name]['path']}&until={until}&per_page=1"
    return {"commit": json.loads(fetch(url))[0]["sha"]}


def listed_among(body: str, sites: Set[str]) -> Set[str]:
    """Which of ``sites`` a blocklist file names, directly or through a subdomain or page."""
    found: Set[str] = set()
    for entry in parse_blocklist(body):
        labels = entry.split("/", 1)[0].split(".")
        found.update(tail for i in range(len(labels) - 1) if (tail := ".".join(labels[i:])) in sites)
    return found


def first_listed(
    directory: Path, days: Sequence[str], sites: Set[str], pins: Dict[str, Any], fetch: Callable[[str], bytes]
) -> Dict[str, str]:
    """First snapshot day that lists each site. Fills ``pins`` with the commit and SHA-256 used."""
    first: Dict[str, str] = {}
    for day in days:
        for name in LISTS:
            pin = pins.setdefault(name, {}).setdefault(day, None) or pin_snapshot(name, day, fetch)
            path = snapshot_path(directory / "snapshots", name, day)
            body = path.read_bytes() if path.exists() else fetch(raw_url(name, pin["commit"]))
            digest = hashlib.sha256(body).hexdigest()
            if pin.get("sha256", digest) != digest:
                raise ValueError(f"{name} {day}: snapshot does not match its pinned SHA-256")
            pins[name][day] = {"commit": pin["commit"], "sha256": digest}
            if not path.exists():
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(body)
            for site in listed_among(body.decode("utf-8"), sites):
                first.setdefault(site, day)
    return first


def known_real_sites() -> frozenset[str]:
    """Popular and official sites. A list entry for one of them never counts as a hit."""
    hosts = json.loads(KNOWN_SITES.read_text(encoding="utf-8"))["hosts"].split()
    return frozenset(s for s in map(ew.owned_site, hosts) if s)


def settle(args: argparse.Namespace, *, now: Optional[datetime] = None, fetch: Callable[[str], bytes] = fetch_bytes) -> int:
    now = now or datetime.now(timezone.utc)
    done = [
        p.stem
        for p in sorted((args.dir / "commitments").glob("*.json"))
        if now >= ew.deadline(p.stem) + timedelta(days=ew.RESOLVE_DAYS)
    ][-(ew.WINDOW_ROUNDS + ew.RESOLVE_DAYS):]
    entries: Dict[str, List[ew.Entry]] = {}
    for round_day in done:
        rows = json.loads((args.dir / "commitments" / f"{round_day}.json").read_text(encoding="utf-8"))
        for hotkey, row in sorted(rows.items()):
            made = ew.Commitment(hotkey, round_day, row["count"], row["sha256"], row["block"])
            reveals = (args.dir / "reveals" / round_day).glob(f"{hotkey}-*.json")
            opened = [ew.revealed_sites(made, json.loads(p.read_text(encoding="utf-8")), netuid=args.netuid) for p in reveals]
            sites = next((s for s in opened if s is not None), None)
            entries.setdefault(round_day, []).append(ew.Entry(hotkey, made.count, sites))

    pins_path = args.dir / "snapshots" / "pins.json"
    pins = json.loads(pins_path.read_text(encoding="utf-8")) if pins_path.exists() else {}
    rounds: Dict[str, Dict[str, ew.Tally]] = {}
    if done:
        span = (date.fromisoformat(done[-1]) - date.fromisoformat(done[0])).days + ew.RESOLVE_DAYS
        days = [(date.fromisoformat(done[0]) + timedelta(days=n)).isoformat() for n in range(span + 1)]
        sites = {s for listed in entries.values() for e in listed for s in e.sites or ()}
        first = first_listed(args.dir, days, sites, pins, fetch)
        pins_path.write_text(json.dumps(pins, indent=2, sort_keys=True), encoding="utf-8")
        settler = ew.Settler(first.get, known_real_sites())
        rounds = {day: settler.settle(day, entries[day]) for day in done}
    body = ew.write_settlement(args.dir / "settlement.json", netuid=args.netuid, snapshots=pins, rounds=rounds)
    print(f"settled {len(body['rounds'])} rounds, {len(body['credits'])} hotkeys with credit")
    return 0


# --------------------------------------------------------------------------- replay on real history
def listing_history(manifest: Mapping[str, Any], snapshots: Path) -> Tuple[Dict[str, str], List[str]]:
    """First day each ownable site was on either list, and every snapshot day."""
    first: Dict[str, str] = {}
    days = [snap["date"] for snap in next(iter(manifest["lists"].values()))["snapshots"]]
    for name, spec in manifest["lists"].items():
        previous: Set[str] = set()
        for snap in spec["snapshots"]:
            body = snapshot_path(snapshots, name, snap["date"]).read_bytes()
            if hashlib.sha256(body).hexdigest() != snap["sha256"]:
                raise ValueError(f"{name} {snap['date']}: snapshot does not match the manifest")
            data = json.loads(body)
            entries = set(data["blacklist"] if isinstance(data, dict) else data)
            for entry in entries - previous:
                site = ew.owned_site(entry) if isinstance(entry, str) else ""
                if site and snap["date"] < first.get(site, "9999"):
                    first[site] = snap["date"]
            previous = entries
    return first, days


def suffix_guesses(site: str, suffixes: Sequence[str]) -> List[str]:
    name, own = site.split(".", 1)
    return [f"{name}.{s}" for s in suffixes if s != own]


def number_guesses(site: str) -> List[str]:
    """``claim-17.example`` -> ``claim-18``, ``claim-19`` and ``claim-20``."""
    name, own = site.split(".", 1)
    found = re.search(r"\d+(?=\D*$)", name)
    if not found:
        return []
    digits = found.group()
    return [
        f"{name[:found.start()]}{str(int(digits) + n).zfill(len(digits))}{name[found.end():]}.{own}" for n in (1, 2, 3)
    ]


def replay(args: argparse.Namespace) -> int:
    first, days = listing_history(json.loads(args.manifest.read_text(encoding="utf-8")), args.snapshots)
    arrivals: Dict[str, List[str]] = {}
    for site, day in first.items():
        arrivals.setdefault(day, []).append(site)
    for sites in arrivals.values():
        sites.sort()
    rng = random.Random(682)
    # Known on day 1 of the history, so the guesser does not look ahead.
    suffixes = [s for s, _ in Counter(x.split(".", 1)[1] for x in arrivals[days[0]]).most_common(12)]
    rounds = days[1 : -ew.RESOLVE_DAYS]
    guessed: Set[str] = set()

    def soon(day: str) -> List[str]:
        start = date.fromisoformat(day)
        return [s for n in range(1, ew.RESOLVE_DAYS + 1) for s in arrivals.get((start + timedelta(days=n)).isoformat(), [])]

    def fresh(day: str, make: Callable[[str], List[str]], limit: int) -> Tuple[str, ...]:
        """Up to ``limit`` guesses from today's new listings that were not public or tried before."""
        pool = [g for s in arrivals.get(day, []) for g in make(s) if first.get(g, "9999") > day and g not in guessed]
        chosen = tuple(sorted(set(rng.sample(pool, min(limit, len(pool))))))
        guessed.update(chosen)
        return chosen

    def scout(day: str, right: int, wrong: int) -> Tuple[str, ...]:
        """SIMULATED skill: it is told ``right`` real future listings and adds ``wrong`` bad names."""
        real = rng.sample(soon(day), right)
        return tuple(sorted(set(real) | {f"wrong-{day}-{n}-{right}.example" for n in range(wrong)}))

    table: Dict[str, List[Dict[str, ew.Tally]]] = {}
    settlers: Dict[str, ew.Settler] = {}

    def play(name: str, day: str, entries: List[ew.Entry]) -> None:
        settler = settlers.setdefault(name, ew.Settler(first.get))
        table.setdefault(name, []).append(settler.settle(day, [e for e in entries if e.count]))

    def entry(hotkey: str, sites: Tuple[str, ...], revealed: bool = True) -> ew.Entry:
        return ew.Entry(hotkey, len(sites), sites if revealed else None)

    yesterday: Tuple[str, ...] = ()
    for day in rounds:
        public = tuple(arrivals.get(day, [])[: ew.MAX_CLAIMS])
        play("copies the public lists", day, [entry("a", public)])
        play("guesses other endings (.com, .xyz, ...)", day, [entry("a", fresh(day, lambda s: suffix_guesses(s, suffixes), 200))])
        numbers = fresh(day, number_guesses, 200)
        play("guesses the next number in a name", day, [entry("a", numbers)])
        play("same guesses, split over 20 hotkeys", day, [entry(f"s{n:02d}", numbers[n::20]) for n in range(20)])
        lucky = sum(first.get(s, "9999") <= (date.fromisoformat(day) + timedelta(days=7)).isoformat() for s in numbers)
        play("same guesses, reveals only days with a hit", day, [entry("a", numbers, revealed=lucky > 0)])
        found = scout(day, 10, 10)
        play("SIMULATED scout, 10 of 20 right", day, [entry("a", found)])
        play("copies that scout one day later", day, [entry("scout", found), entry("a", yesterday)])
        play("SIMULATED scout, 2 of 4 right", day, [entry("a", scout(day, 2, 2))])
        play("SIMULATED scout, 4 of 20 right", day, [entry("a", scout(day, 4, 16))])
        yesterday = found

    rows = []
    for name, settled in table.items():
        total = ew.Tally()
        for one in settled:
            for hotkey, tally in one.items():
                if hotkey != "scout":
                    total.add(tally)
        shares = []
        for end in range(ew.WINDOW_ROUNDS, len(settled) + 1):
            credit = {hk: c for hk, c in ew.credits(settled[:end]).items() if hk != "scout"}
            shares.append(min(1.0, sum(credit.values()) / (ew.FULL_POOL_HITS * ew.HIT_UNITS)))
        resolved = total.hits + total.misses
        rows.append(
            {
                "strategy": name,
                "simulated": "SIMULATED" in name or "scout" in name,
                "hits": total.hits,
                "misses": total.misses,
                "void": total.void,
                "hit_rate": round(total.hits / resolved, 4) if resolved else None,
                "mean_pool_share": round(sum(shares) / len(shares), 4),
                "max_pool_share": round(max(shares), 4),
            }
        )
    report = {
        "schema": "vantage-early-warning-replay/1",
        "window": {"from": rounds[0], "to": rounds[-1], "rounds": len(rounds)},
        "rules": {
            "resolve_days": ew.RESOLVE_DAYS,
            "window_rounds": ew.WINDOW_ROUNDS,
            "miss_cost_in_hits": round(ew.MISS_UNITS / ew.HIT_UNITS, 4),
            "min_resolved": ew.MIN_RESOLVED,
            "min_hit_rate_95_low": ew.MIN_HIT_RATE,
            "pool_share_of_miner_emission": ew.POOL_UNITS / ew.WEIGHT_UNITS,
        },
        "new_ownable_sites_listed_per_day": round(sum(len(arrivals.get(d, [])) for d in days[1:]) / (len(days) - 1), 1),
        "strategies": rows,
        "limits": [
            "Listing dates are real. The guessing strategies use only names that were public that day.",
            "Rows marked simulated are told future listings. They show what the rules pay for a given skill, not that a miner has it.",
            "The replay does not include miners that register a domain and report it themselves.",
        ],
    }
    text = json.dumps(report, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    for name, fn, text in (
        ("commit", commit, "Miner: seal a list of sites on chain."),
        ("watch", watch, "Validator: record commitments from the chain."),
        ("settle", settle, "Validator: settle finished rounds against the public lists."),
    ):
        cmd = sub.add_parser(name, help=text)
        cmd.set_defaults(run=fn)
        cmd.add_argument("--dir", type=Path, required=True)
        cmd.add_argument("--netuid", type=int, default=682)
        if name != "settle":
            cmd.add_argument("--network", default="test")
        if name == "commit":
            cmd.add_argument("--sites", type=Path, required=True, help="One site per line.")
            cmd.add_argument("--hotkey", help="Hotkey address for a dry run.")
            cmd.add_argument("--wallet-name", default="default")
            cmd.add_argument("--wallet-hotkey", default="default")
            cmd.add_argument("--submit", action="store_true", help="Sign with the hotkey and send.")
    cmd = sub.add_parser("replay", help="Replay strategies on real blocklist history.")
    cmd.set_defaults(run=replay)
    cmd.add_argument("--manifest", type=Path, required=True)
    cmd.add_argument("--snapshots", type=Path, required=True)
    cmd.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    return args.run(args)


if __name__ == "__main__":
    raise SystemExit(main())
