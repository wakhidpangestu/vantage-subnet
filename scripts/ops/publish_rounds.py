"""Copy a validator's round logs to a public folder once their weights are revealed on chain.

    python -m scripts.ops.publish_rounds --source .vantage_runtime/rounds --out /srv/vantage-public/rounds

Run it on a timer and serve the folder as static files. ``index.json`` lists every round with the
SHA-256 of its log, so ``python -m scripts.ops.recompute_round --from <url>`` can check them all.

A log holds the weights of its round. Weights are committed sealed and open one tempo later, so a
log younger than ``--min-age-hours`` stays private: publishing it earlier would let another
validator copy the weights that commit-reveal hides. A log that does not recompute is published and
marked, never dropped.

Page hashes become per-round labels (``h1``, ``h2``, ...) and the target hash is left out. Scoring
only compares hashes for equality, so the weights are unchanged. With the raw values anyone could
hash the few sites the validator visits and name the blind canary among the rest.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from typing import Any, Dict, List, Mapping, Optional

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from subnet.round_log import _OBSERVATION_FIELDS, SUPPORTED_SCHEMAS, recompute_weights  # noqa: E402

INDEX_SCHEMA = "vantage-round-index/1"
# Two tempos of 360 blocks: the longest a commit can wait for its reveal, plus a margin.
MIN_AGE_HOURS = 3.0
_LOG_FIELDS = {
    "schema", "epoch", "netuid", "metagraph_block", "blocklist_sha256", "params", "active_uids",
    "previous_ema", "raw_overrides", "skill", "observations", "weights", "early_warning", "submission",
}  # fmt: skip
_NESTED_FIELDS = {
    "params": {"ema_alpha", "reserve_burn_uid", "quality_emission_target"},
    "early_warning": {"settlement_sha256", "credit"},
    "submission": {"status", "extrinsic", "version_key", "reveal_round"},
}
_HASH_FIELDS = ("dom_hash", "structural_dom_hash", "baseline_dom_hash", "witness_digest")
_ROW_FIELDS = {*_OBSERVATION_FIELDS, "target_sha256", "discovery", "known_truth"}


def public_log(log: Mapping[str, Any]) -> Dict[str, Any]:
    """The log as it may be published, or ValueError when it holds anything unexpected."""
    if log.get("schema") not in SUPPORTED_SCHEMAS:
        raise ValueError(f"unsupported schema {log.get('schema')!r}")
    unknown = set(log) - _LOG_FIELDS
    labels: Dict[str, str] = {}
    rows = []
    for name, allowed in _NESTED_FIELDS.items():
        unknown |= {f"{name}.{key}" for key in set(log[name] or {}) - allowed}
    for row in log["observations"]:
        unknown |= set(row) - _ROW_FIELDS
        # An empty prefix is a miner with no verified prefix, the same as None: nothing to redact.
        # Only the exact empty string, because scoring treats other strings (even blank ones) as prefixes.
        if row["ip_prefix_hash"] == "":
            row = {**row, "ip_prefix_hash": None}
        label = row["ip_prefix_hash"]
        if label is not None and not (label[:1] == "p" and label[1:].isdigit()):
            raise ValueError("an IP prefix is not redacted")
        row = {key: value for key, value in row.items() if key != "target_sha256"}
        for key in _HASH_FIELDS:
            if row[key]:
                row[key] = labels.setdefault(row[key], f"h{len(labels) + 1}")
        rows.append(row)
    if unknown:
        raise ValueError(f"unknown fields {sorted(unknown)}")
    submission = log["submission"]
    if submission is not None:
        # Error text can name internal hosts. Its kind is enough for a reader.
        submission = {**submission, "status": str(submission["status"]).split(":", 1)[0]}
    public = {**log, "observations": rows, "submission": submission}
    if recompute_weights(public) != recompute_weights(log):
        raise ValueError("redaction changes the weights")
    return public


def _write(path: Path, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".publish_")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def publish(source: Path, out: Path, *, min_age_hours: float = MIN_AGE_HOURS) -> List[str]:
    """Publish every log old enough and rebuild the index. Returns one line per refused log."""
    out.mkdir(parents=True, exist_ok=True)
    newest = time.time() - min_age_hours * 3600
    refused: List[str] = []
    for path in sorted(source.glob("epoch-*.json")):
        if path.stat().st_mtime > newest:
            continue
        try:
            log = public_log(json.loads(path.read_text(encoding="utf-8")))
        except (ValueError, KeyError, TypeError) as exc:
            refused.append(f"{path.name}: {exc}")
            continue
        data = json.dumps(log, indent=2, sort_keys=True).encode("utf-8")
        target = out / path.name
        if not target.exists() or target.read_bytes() != data:
            _write(target, data)

    rounds = []
    netuid = None
    for path in sorted(out.glob("epoch-*.json")):
        data = path.read_bytes()
        log = json.loads(data)
        netuid = log["netuid"]
        weights = {int(uid): float(w) for uid, w in log["weights"].items()}
        rounds.append(
            {
                "epoch": log["epoch"],
                "file": path.name,
                "sha256": hashlib.sha256(data).hexdigest(),
                "metagraph_block": log["metagraph_block"],
                "observations": len(log["observations"]),
                "weights": log["weights"],
                "submission": log["submission"],
                "recomputes": recompute_weights(log) == weights,
            }
        )
    index = {"schema": INDEX_SCHEMA, "netuid": netuid, "rounds": rounds}
    _write(out / "index.json", json.dumps(index, indent=2, sort_keys=True).encode("utf-8"))
    return refused


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Publish Vantage round logs after their weights are revealed.")
    parser.add_argument("--source", type=Path, required=True, help="The validator's --round-log-dir.")
    parser.add_argument("--out", type=Path, required=True, help="Folder served to the public.")
    parser.add_argument("--min-age-hours", type=float, default=MIN_AGE_HOURS)
    args = parser.parse_args(argv)
    refused = publish(args.source, args.out, min_age_hours=args.min_age_hours)
    for line in refused:
        print(f"refused {line}", file=sys.stderr)
    print(f"{len(list(args.out.glob('epoch-*.json')))} rounds published in {args.out}")
    return 1 if refused else 0


if __name__ == "__main__":
    raise SystemExit(main())
