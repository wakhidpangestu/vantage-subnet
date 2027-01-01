"""Recompute a validator's weights from its public round logs.

    python -m scripts.ops.recompute_round artifacts/rounds/epoch-000044.json
    python -m scripts.ops.recompute_round --from https://48-193-41-41.sslip.io/rounds
    python -m scripts.ops.recompute_round --from https://48-193-41-41.sslip.io/rounds --latest 5

``--from`` downloads every round listed in ``index.json`` there (or the newest ``--latest``
rounds), checks each file against its SHA-256 and names the missing epochs. Exit code 0 means
every weight matches its log exactly, 1 means at least one does not.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any, List, Mapping, Optional

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from subnet.discovery_baseline import fetch_bytes  # noqa: E402
from subnet.round_log import recompute_weights  # noqa: E402


def check_log(name: str, log: Mapping[str, Any]) -> bool:
    """Print one line per UID and return whether every recomputed weight equals the published one."""
    published = {int(k): float(v) for k, v in log["weights"].items()}
    recomputed = recompute_weights(log)
    print(f"{name}: epoch {log['epoch']}, {len(log['observations'])} observations")
    for uid in sorted(set(published) | set(recomputed)):
        want, got = published.get(uid), recomputed.get(uid)
        print(f"  uid {uid:>4}  published {want}  recomputed {got}  {'OK' if want == got else 'MISMATCH'}")
    return published == recomputed


def check_site(base: str, *, latest: Optional[int] = None) -> bool:
    """Download and check rounds a validator publishes at ``base``."""
    base = base.rstrip("/")
    all_rounds = json.loads(fetch_bytes(f"{base}/index.json"))["rounds"]
    all_rounds = sorted(all_rounds, key=lambda r: int(r["epoch"]))
    if not all_rounds or not all(re.fullmatch(r"epoch-\d{6,}\.json", str(r["file"])) for r in all_rounds):
        print(f"no usable round list at {base}")
        return False
    rounds = all_rounds[-latest:] if latest and latest > 0 else all_rounds
    names = [str(r["file"]) for r in rounds]
    with ThreadPoolExecutor(max_workers=4) as pool:
        files = list(pool.map(lambda name: fetch_bytes(f"{base}/{name}"), names))
    matched = True
    for entry, name, data in zip(rounds, names, files):
        if hashlib.sha256(data).hexdigest() != entry["sha256"]:
            print(f"{name}: does not match the SHA-256 in the index  MISMATCH")
            matched = False
        matched &= check_log(name, json.loads(data))
    epochs = {int(r["epoch"]) for r in all_rounds}
    missing = sorted(set(range(min(epochs), max(epochs) + 1)) - epochs)
    if latest and latest > 0:
        print(
            f"checked {len(rounds)} of {len(epochs)} rounds (epochs {min(epochs)} to {max(epochs)}), "
            f"missing: {missing or 'none'}"
        )
    else:
        print(f"{len(epochs)} rounds, epochs {min(epochs)} to {max(epochs)}, missing: {missing or 'none'}")
    return matched


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Recompute weights from Vantage round logs.")
    parser.add_argument("logs", nargs="*", type=Path, help="Round log JSON files.")
    parser.add_argument("--from", dest="site", help="Public folder of a validator, with an index.json.")
    parser.add_argument(
        "--latest",
        type=int,
        default=0,
        help="When using --from, verify only the N newest rounds (0 = all rounds).",
    )
    args = parser.parse_args(argv)
    if bool(args.logs) == bool(args.site):
        parser.error("give round log files or --from, not both")

    if args.site:
        matched = check_site(args.site, latest=args.latest if args.latest > 0 else None)
    else:
        matched = all([check_log(path.name, json.loads(path.read_text(encoding="utf-8"))) for path in args.logs])
    print("MATCH" if matched else "MISMATCH")
    return 0 if matched else 1


if __name__ == "__main__":
    raise SystemExit(main())
