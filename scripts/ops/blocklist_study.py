"""How much do the two big free wallet-phishing blocklists cover, and how late are they?

Input is the public git history of MetaMask eth-phishing-detect and Scam Sniffer scam-database, one
snapshot per day. Every snapshot is pinned by commit and SHA-256 in the manifest, so anyone can
download the same bytes and get the same report::

    python -m scripts.ops.blocklist_study download --manifest artifacts/real_world/blocklist_manifest.json --dir /tmp/snapshots
    python -m scripts.ops.blocklist_study report --manifest artifacts/real_world/blocklist_manifest.json --dir /tmp/snapshots \\
        --out artifacts/real_world/blocklist_gap.json

``manifest`` builds a new one from two metadata-only clones (``git clone --filter=blob:none --no-checkout``).
No phishing site is contacted: only the lists themselves are read.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import statistics
import subprocess
import sys
from typing import Any, Dict, FrozenSet, List, Optional, Sequence

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from subnet.discovery_baseline import fetch_bytes, parse_blocklist  # noqa: E402

LISTS: Dict[str, Dict[str, str]] = {
    "metamask": {"repo": "MetaMask/eth-phishing-detect", "path": "src/config.json"},
    "scamsniffer": {"repo": "scamsniffer/scam-database", "path": "blacklist/domains.json"},
}
SNAPSHOT_HOUR_UTC = 6
# A domain counts as "never listed by the other" only after the other list had this long to add it.
FOLLOW_UP_DAYS = 30


def raw_url(name: str, commit: str) -> str:
    return f"https://raw.githubusercontent.com/{LISTS[name]['repo']}/{commit}/{LISTS[name]['path']}"


def build_manifest(clones: Dict[str, Path], end: date, days: int) -> Dict[str, Any]:
    """Pick the last commit before 06:00 UTC of each day from each clone."""
    out: Dict[str, Any] = {"schema": "vantage-blocklist-manifest/1", "lists": {}}
    for name, clone in clones.items():
        since = (end - timedelta(days=days + 30)).isoformat()
        log = subprocess.run(
            ["git", "-C", str(clone), "log", "--first-parent", "--format=%H %cI", f"--since={since}"],
            capture_output=True, text=True, check=True,
        ).stdout.split("\n")
        commits = [(datetime.fromisoformat(line.split()[1]), line.split()[0]) for line in log if line]
        snaps = []
        for offset in range(days, -1, -1):
            day = end - timedelta(days=offset)
            cutoff = datetime(day.year, day.month, day.day, SNAPSHOT_HOUR_UTC, tzinfo=timezone.utc)
            earlier = [c for c in commits if c[0] <= cutoff]
            if not earlier:
                raise ValueError(f"{name}: no commit before {cutoff.isoformat()}")
            snaps.append({"date": day.isoformat(), "commit": max(earlier)[1]})
        out["lists"][name] = {**LISTS[name], "snapshots": snaps}
    return out


def snapshot_path(directory: Path, name: str, day: str) -> Path:
    return directory / name / f"{day}.json"


def download(manifest: Dict[str, Any], directory: Path) -> None:
    """Fetch every pinned snapshot. Fills in missing hashes and refuses bytes that do not match."""

    def one(job: Any) -> None:
        name, snap = job
        path = snapshot_path(directory, name, snap["date"])
        body = path.read_bytes() if path.exists() else fetch_bytes(raw_url(name, snap["commit"]))
        digest = hashlib.sha256(body).hexdigest()
        if snap.setdefault("sha256", digest) != digest:
            raise ValueError(f"{name} {snap['date']}: SHA-256 does not match the manifest")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)

    jobs = [(name, snap) for name, entry in manifest["lists"].items() for snap in entry["snapshots"]]
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(one, jobs))


def entries(body: str) -> FrozenSet[str]:
    """Normalized entries; ``www.example.com`` and ``example.com`` count once."""
    return frozenset(e.removeprefix("www.") for e in parse_blocklist(body))


def _covering_names(entry: str) -> List[str]:
    """The entry itself, then every parent domain that would also cover it."""
    host = entry.split("/", 1)[0]
    labels = host.split(".")
    return [entry, *(".".join(labels[i:]) for i in range(len(labels) - 1))]


def first_seen(snapshots: Sequence[FrozenSet[str]]) -> Dict[str, int]:
    seen: Dict[str, int] = {}
    for index, snap in enumerate(snapshots):
        for entry in snap:
            seen.setdefault(entry, index)
    return seen


def cover_day(entry: str, seen: Dict[str, int]) -> Optional[int]:
    days = [seen[name] for name in _covering_names(entry) if name in seen]
    return min(days) if days else None


def follow(new_on: Dict[str, int], other: Dict[str, int], last: int) -> Dict[str, Any]:
    """What the other list did about domains that first appeared on this one inside the window."""
    cohort = {e: d for e, d in new_on.items() if 0 < d <= last - FOLLOW_UP_DAYS}
    lags = []
    already = 0
    for entry, day in cohort.items():
        covered = cover_day(entry, other)
        if covered is None:
            continue
        if covered <= day:
            already += 1
        else:
            lags.append(covered - day)
    never = len(cohort) - already - len(lags)
    return {
        "new_domains": len(cohort),
        "already_on_other_list": already,
        "added_later_by_other_list": len(lags),
        "never_on_other_list": never,
        "never_share": round(never / len(cohort), 4) if cohort else 0.0,
        "median_days_late": statistics.median(lags) if lags else None,
    }


def build_report(days: Sequence[str], history: Dict[str, Sequence[FrozenSet[str]]]) -> Dict[str, Any]:
    now = {name: snaps[-1] for name, snaps in history.items()}
    mm, ss = now["metamask"], now["scamsniffer"]
    seen = {name: first_seen(snaps) for name, snaps in history.items()}
    last = len(days) - 1

    def covered(entry: str, names: FrozenSet[str]) -> bool:
        return any(name in names for name in _covering_names(entry))

    union = mm | ss
    return {
        "schema": "vantage-blocklist-gap/1",
        "window": {"from": days[0], "to": days[-1], "daily_snapshots": len(days)},
        "today": {
            "metamask_entries": len(mm),
            "scamsniffer_entries": len(ss),
            "on_both": len(mm & ss),
            "either": len(union),
            "metamask_covers_share": round(sum(covered(e, mm) for e in union) / len(union), 4),
            "scamsniffer_covers_share": round(sum(covered(e, ss) for e in union) / len(union), 4),
        },
        "new_on_metamask": follow(seen["metamask"], seen["scamsniffer"], last),
        "new_on_scamsniffer": follow(seen["scamsniffer"], seen["metamask"], last),
        "follow_up_days": FOLLOW_UP_DAYS,
        "limits": [
            "Scam Sniffer publishes its public list seven days late; its paid API is not measured here.",
            "Daily snapshots: a domain added and removed on the same day is missed.",
            "A listed domain is a claim by the list, not proof. Neither list is ground truth.",
            "Lists also remove dead domains, so 'today' undercounts what each has ever covered.",
        ],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Measure coverage and delay of public wallet-phishing blocklists.")
    sub = parser.add_subparsers(dest="command", required=True)
    p_man = sub.add_parser("manifest", help="Pin one commit per day from two metadata-only clones.")
    p_man.add_argument("--metamask-clone", type=Path, required=True)
    p_man.add_argument("--scamsniffer-clone", type=Path, required=True)
    p_man.add_argument("--end", type=date.fromisoformat, required=True)
    p_man.add_argument("--days", type=int, default=150)
    p_man.add_argument("--out", type=Path, required=True)
    for name, text in (("download", "Fetch the pinned snapshots."), ("report", "Write the coverage report.")):
        p = sub.add_parser(name, help=text)
        p.add_argument("--manifest", type=Path, required=True)
        p.add_argument("--dir", type=Path, required=True)
        if name == "report":
            p.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)

    if args.command == "manifest":
        clones = {"metamask": args.metamask_clone, "scamsniffer": args.scamsniffer_clone}
        manifest = build_manifest(clones, args.end, args.days)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
        return 0

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    if args.command == "download":
        download(manifest, args.dir)
        args.manifest.write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
        return 0

    history: Dict[str, List[FrozenSet[str]]] = {}
    for name, entry in manifest["lists"].items():
        history[name] = []
        for snap in entry["snapshots"]:
            body = snapshot_path(args.dir, name, snap["date"]).read_bytes()
            if hashlib.sha256(body).hexdigest() != snap["sha256"]:
                raise ValueError(f"{name} {snap['date']}: SHA-256 does not match the manifest")
            history[name].append(entries(body.decode("utf-8")))
    days = [s["date"] for s in manifest["lists"]["metamask"]["snapshots"]]
    report = build_report(days, history)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
