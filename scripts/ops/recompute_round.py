"""Recompute a validator's weights from its public round log.

    python -m scripts.ops.recompute_round artifacts/rounds/epoch-000044.json

Exit code 0 means every weight matches the log exactly, 1 means at least one does not.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import List, Optional

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from subnet.round_log import recompute_weights  # noqa: E402


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Recompute weights from Vantage round logs.")
    parser.add_argument("logs", nargs="+", type=Path, help="Round log JSON files.")
    args = parser.parse_args(argv)

    mismatched = False
    for path in args.logs:
        log = json.loads(path.read_text(encoding="utf-8"))
        published = {int(k): float(v) for k, v in log["weights"].items()}
        recomputed = recompute_weights(log)
        print(f"{path.name}: epoch {log['epoch']}, {len(log['observations'])} observations")
        for uid in sorted(set(published) | set(recomputed)):
            want, got = published.get(uid), recomputed.get(uid)
            mismatched |= want != got
            print(f"  uid {uid:>4}  published {want}  recomputed {got}  {'OK' if want == got else 'MISMATCH'}")
    print("MISMATCH" if mismatched else "MATCH")
    return 1 if mismatched else 0


if __name__ == "__main__":
    raise SystemExit(main())
