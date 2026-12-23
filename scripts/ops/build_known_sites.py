"""Build the known-site list that stops a public blocklist entry from blocking a popular real site.

The public Scam Sniffer list holds real sites by mistake (``www.bing.com`` on 23 Dec 2026). A client
that merges blocklists without a check would block them. This writes two files:

- ``web/data/known-sites.json``: Chrome's top-50K sites, crypto project sites, the live DeFi
  hosts and the official brand domains, minus anything MetaMask lists.
- ``artifacts/real_world/popular_sites_on_blocklists.json``: which top-100K sites each list names today.

    python -m scripts.ops.build_known_sites --snapshots DIR --crux current.csv.gz --chains-repo chains --trustwallet-repo assets
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import sys
from typing import Dict, List, Optional

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.ml.train_domain_classifier import crypto_sites, git_head, normalize  # noqa: E402
from scripts.ops.blocklist_study import entries  # noqa: E402
from subnet.detector.drainer_parser import PROTECTED_WEB3_BRANDS  # noqa: E402
from subnet.discovery_baseline import SHARED_HOSTS, DiscoveryBaseline  # noqa: E402

KNOWN_MAX_RANK = 50_000
REPORT_MAX_RANK = 100_000


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Build the known-site guard for public blocklist hits.")
    ap.add_argument("--snapshots", type=Path, required=True, help="Directory filled by blocklist_study download.")
    ap.add_argument("--crux", type=Path, required=True)
    ap.add_argument("--chains-repo", type=Path, required=True)
    ap.add_argument("--trustwallet-repo", type=Path, required=True)
    args = ap.parse_args(argv)

    latest = {name: max((args.snapshots / name).glob("*.json")) for name in ("metamask", "scamsniffer")}
    lists = {
        name: DiscoveryBaseline(domains=entries(path.read_text(encoding="utf-8")), sha256="") for name, path in latest.items()
    }
    ranks: Dict[str, int] = {}
    for row in gzip.decompress(args.crux.read_bytes()).decode("utf-8").splitlines()[1:]:
        origin, rank = row.rsplit(",", 1)
        ranks.setdefault(normalize(origin), int(rank))
    wild = json.loads((ROOT / "artifacts" / "phase3" / "wild_corpus_benchmark.json").read_text(encoding="utf-8"))

    known = {h for h, rank in ranks.items() if rank <= KNOWN_MAX_RANK}
    known |= crypto_sites(args.chains_repo, args.trustwallet_repo)
    known |= {normalize(s["url"]) for s in wild["live_defi"]["sites"]}
    known |= {root for roots in PROTECTED_WEB3_BRANDS.values() for root in roots}
    known = {h for h in known if h not in SHARED_HOSTS and not lists["metamask"].is_listed(h)}
    sources = {
        "crux_sha256": hashlib.sha256(args.crux.read_bytes()).hexdigest(),
        "crux_max_rank": KNOWN_MAX_RANK,
        "ethereum_lists_chains_commit": git_head(args.chains_repo),
        "trustwallet_assets_commit": git_head(args.trustwallet_repo),
        "snapshot_date": latest["scamsniffer"].stem,
    }
    out = ROOT / "web" / "data" / "known-sites.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({**sources, "count": len(known), "hosts": " ".join(sorted(known))}) + "\n", encoding="utf-8")

    named = {
        name: sorted((h for h, r in ranks.items() if r <= REPORT_MAX_RANK and h in lists[name].domains), key=lambda h: (ranks[h], h))
        for name in lists
    }
    report = {
        "schema": "vantage-popular-sites-on-blocklists/1",
        "sources": sources,
        "chrome_top_100k_sites_named": {
            name: {"count": len(hosts), "sites": [{"site": h, "chrome_rank_bucket": ranks[h]} for h in hosts]}
            for name, hosts in named.items()
        },
        "note": "A popular site on a list is not always a mistake: some are piracy, betting or lookalike sites. "
        "Vantage shows these for review instead of blocking when only Scam Sniffer names them.",
    }
    path = ROOT / "artifacts" / "real_world" / "popular_sites_on_blocklists.json"
    path.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    print(len(known), "known sites;", {k: v[:12] for k, v in named.items()}, {k: len(v) for k, v in named.items()})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
