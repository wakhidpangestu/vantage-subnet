"""How many real phishing pages does the page detector recognise?

    python -m scripts.ops.page_recall --scan home.jsonl.gz --out report.json
    python -m scripts.ops.page_recall --scan popular.jsonl.gz --out control.json

Reads a scan written by ``scripts.ops.field_study scan`` and runs the validator's own analyzers on
the stored HTML. Nothing is fetched. The report holds counts and no page content, so it can be
published even though the scan cannot. A listed site can be parked, emptied or taken over, so pages
that are clearly not the phishing page any more are counted apart.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import urlsplit

from scripts.ops.field_study import _read_scan, is_isp_filter, left_the_site, wilson_interval
from subnet.detector.drainer_parser import _extract_dom_parts, analyze_html, analyze_phishing_lure_html

PARKED = re.compile(
    r"domain (is |name )?(for sale|has expired|is parked|parking)|buy this domain|suspected phishing"
    r"|account (has been )?suspended|deceptive site|site not found|there isn.t a github pages site"
    r"|default web site page|welcome to nginx|index of /|coming soon|under construction",
    re.IGNORECASE,
)


def page_kind(row: Dict[str, Any]) -> str:
    """What the stored page is, before asking whether it is harmful."""
    if row["status"] != 200:
        return "not_live"
    if is_isp_filter(row):
        return "isp_filter"
    if left_the_site(row):
        return "redirected_elsewhere"
    html = row.get("html") or ""
    text, scripts, title, external, _, _ = _extract_dom_parts(html) if html.strip() else ("", [], "", [], 0, "")
    if PARKED.search(f"{title} {text}"[:4000]):
        return "parked_or_removed"
    if len(f"{title} {text}".split()) < 5:
        return "needs_javascript" if scripts or external else "empty"
    return "page"


def verdict(row: Dict[str, Any]) -> str:
    html = row.get("html") or ""
    if analyze_html(html).is_malicious:
        return "drainer_code"
    host = urlsplit(row["url"]).hostname or ""
    return "phishing_text" if analyze_phishing_lure_html(row["url"], host, html).is_phishing else "missed"


def report(rows: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    kinds: Counter = Counter()
    by_feed: Dict[str, Counter] = defaultdict(Counter)
    for row in rows:
        kind = page_kind(row)
        kinds[kind] += 1
        if kind in ("page", "needs_javascript"):
            by_feed[row["feed"]][f"{kind}:{verdict(row)}"] += 1
    total: Counter = sum(by_feed.values(), Counter())
    out: Dict[str, Any] = {"rows": len(rows), "kinds": dict(sorted(kinds.items()))}
    for kind in ("page", "needs_javascript"):
        seen = sum(v for k, v in total.items() if k.startswith(kind + ":"))
        hits = seen - total[f"{kind}:missed"]
        out[kind] = {
            "seen": seen,
            "flagged": hits,
            "share": round(hits / seen, 4) if seen else None,
            "ci95": wilson_interval(hits, seen) if seen else None,
        }
    out["by_feed"] = {feed: dict(sorted(c.items())) for feed, c in sorted(by_feed.items())}
    return out


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--scan", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    result = report(_read_scan(args.scan))
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
