"""Field study: how often do fresh phishing sites hide from datacenters?

Three steps, run on two machines:

    # 1. Once, anywhere: freeze one target list so both machines scan the same sites.
    python -m scripts.ops.field_study sample --limit 300 --out targets.json

    # 2. Within the same hour, on a cloud VM and on a home connection:
    python -m scripts.ops.field_study scan --targets targets.json --label datacenter --out dc.jsonl.gz
    python -m scripts.ops.field_study scan --targets targets.json --label residential --out home.jsonl.gz

    # 3. Compare. --control is a second datacenter scan that measures ordinary page churn.
    python -m scripts.ops.field_study compare --datacenter dc.jsonl.gz --residential home.jsonl.gz \\
        --control dc2.jsonl.gz --out artifacts/field_study/report.json

``scan`` only sends plain GET requests through ``subnet.prober.http_prober.safe_fetch`` (public IPs
only, size and redirect caps). It runs no JavaScript, submits nothing and connects no wallet, so
kits that cloak in JavaScript are missed and the result is a lower bound. Scan files contain the
raw phishing HTML: keep them private. The report holds only defanged URLs and counts.
"""

from __future__ import annotations

import argparse
import asyncio
from collections import Counter
from datetime import datetime, timezone
import gzip
import json
import math
from pathlib import Path
import sys
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from subnet.detector.drainer_parser import (  # noqa: E402
    analyze_html,
    analyze_phishing_lure_html,
    compute_cloaking_delta,
)
from subnet.discovery_baseline import SHARED_HOSTS, fetch_bytes  # noqa: E402
from subnet.prober.http_prober import safe_fetch  # noqa: E402

FEEDS: Dict[str, str] = {
    # Wallet-phishing domains, updated many times a day. New entries go to the end of the list.
    "metamask": "https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/main/src/config.json",
    # Wallet-drainer domains, newest first. The public copy is published seven days late.
    "scamsniffer": "https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/domains.json",
    # Popular real sites, as a control group: how often does an honest site trip the same rule?
    "popular": "https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/global/current.csv.gz",
    # General phishing URLs, refreshed through the day.
    "openphish": "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt",
}
BROWSER_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}
MAX_HTML_CHARS = 65536
BLOCKED_STATUSES = frozenset({401, 403, 406, 429, 451, 503})
DIFFERENT_CONTENT_DELTA = 0.35
MAX_SCAN_GAP_MINUTES = 120.0
# Landing hosts of national and ISP content filters. They replace the page for a home visitor.
ISP_FILTER_HOSTS = ("internetpositif.id", "internet-positif.org", "komdigi.go.id", "kominfo.go.id", "uzone.id")

# The home visitor gets a page that the datacenter visitor is kept away from.
HIDING_OUTCOMES = ("cloaked_from_datacenter", "datacenter_sent_elsewhere")

Fetch = Callable[[str], Awaitable[Any]]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def defang(url: str) -> str:
    return url.replace("http", "hxxp", 1).replace(".", "[.]")


def parse_feed(body: str) -> List[str]:
    """URLs, newest first. Bare domains become ``https://`` URLs."""
    if body.lstrip().startswith("{"):
        items = json.loads(body)["blacklist"][::-1]
    else:
        items = json.loads(body) if body.lstrip().startswith("[") else body.splitlines()
    urls = []
    for item in items:
        text = str(item).strip()
        if text and not text.startswith("#"):
            urls.append(text if "://" in text else f"https://{text}/")
    return list(dict.fromkeys(urls))


def _feed_text(body: bytes) -> str:
    if body[:2] == b"\x1f\x8b":
        rows = gzip.decompress(body).decode("utf-8").splitlines()[1:]
        return "\n".join(row.rsplit(",", 1)[0] for row in rows)
    return body.decode("utf-8")


def _host_or_empty(url: str) -> str:
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


def build_sample(feeds: Dict[str, List[str]], limit: int) -> List[Dict[str, str]]:
    """Take the newest entries from each feed in turn, one URL per host."""
    seen: set[str] = set()
    picked: List[Dict[str, str]] = []
    queues = {name: iter(urls) for name, urls in feeds.items()}
    while queues and len(picked) < limit:
        for name in list(queues):
            for url in queues[name]:
                host = _host_or_empty(url)
                if host and host not in seen:
                    seen.add(host)
                    picked.append({"url": url, "feed": name})
                    break
            else:
                del queues[name]
            if len(picked) >= limit:
                break
    return picked


async def scan_targets(
    targets: Sequence[Dict[str, str]], label: str, fetch: Fetch, concurrency: int
) -> List[Dict[str, Any]]:
    gate = asyncio.Semaphore(concurrency)

    async def one(target: Dict[str, str]) -> Dict[str, Any]:
        row: Dict[str, Any] = {**target, "label": label}
        async with gate:
            row["scanned_at"] = _now()
            try:
                res = await fetch(target["url"])
            except Exception as exc:
                return {**row, "status": 0, "error": type(exc).__name__, "error_detail": str(exc)[:200], "html": ""}
        return {
            **row,
            "status": res.status_code,
            "final_host": urlsplit(res.final_url).hostname,
            "html": res.body.decode("utf-8", errors="replace")[:MAX_HTML_CHARS],
        }

    return list(await asyncio.gather(*(one(t) for t in targets)))


def is_harmful(row: Dict[str, Any]) -> bool:
    """The response carries drainer code or a phishing lure this repo's detector recognises."""
    if row["status"] != 200:
        return False
    host = row.get("final_host") or urlsplit(row["url"]).hostname or ""
    return analyze_html(row["html"]).is_malicious or analyze_phishing_lure_html(row["url"], host, row["html"]).is_phishing


def page_delta(a: Dict[str, Any], b: Dict[str, Any]) -> float:
    return compute_cloaking_delta(a["html"], b["html"], base_status=a["status"], reg_status=b["status"])


def site_of(host: str) -> str:
    """The part of a host one owner controls: ``a.b.example.com`` -> ``example.com``.

    Customers of a shared host (``x.pages.dev``) are separate sites.
    """
    labels = host.lower().rstrip(".").split(".")
    for i in range(1, len(labels)):
        if ".".join(labels[i:]) in SHARED_HOSTS:
            return ".".join(labels[i - 1 :])
    two_part_suffix = len(labels) > 2 and len(labels[-1]) == 2 and len(labels[-2]) <= 3
    return ".".join(labels[-3:] if two_part_suffix else labels[-2:])


def left_the_site(row: Dict[str, Any]) -> bool:
    """The visitor was redirected to a different owner's site."""
    asked = urlsplit(row["url"]).hostname or ""
    return bool(row["status"]) and site_of(row.get("final_host") or asked) != site_of(asked)


def is_isp_filter(row: Dict[str, Any]) -> bool:
    host = row.get("final_host") or ""
    return any(host == h or host.endswith(f".{h}") for h in ISP_FILTER_HOSTS)


def classify(dc: Dict[str, Any], home: Dict[str, Any], control: Optional[Dict[str, Any]]) -> str:
    if home["status"] == 0 and dc["status"] == 0:
        return "dead"
    if is_isp_filter(home):
        return "filtered_by_isp"
    if home["status"] != 200:
        return "not_served_to_home"
    # A 4xx or 5xx is a rate limit or an error, not a decoy: Google answers datacenters with a 429 page.
    if (
        dc["status"] == 200
        and left_the_site(dc)
        and not left_the_site(home)
        and (control is None or left_the_site(control))
    ):
        return "datacenter_sent_elsewhere"
    if dc["status"] in BLOCKED_STATUSES:
        return "blocked_for_datacenter"
    if dc["status"] != 200:
        return "unavailable_to_datacenter"
    if page_delta(dc, home) < DIFFERENT_CONTENT_DELTA:
        return "same_page"
    if control is not None and (
        control["status"] != 200 or page_delta(dc, control) >= DIFFERENT_CONTENT_DELTA
    ):
        return "unstable_page"
    if is_harmful(home) and not is_harmful(dc):
        return "cloaked_from_datacenter"
    return "different_page"


def wilson_interval(hits: int, total: int, z: float = 1.96) -> List[float]:
    if total == 0:
        return [0.0, 0.0]
    p = hits / total
    centre = p + z * z / (2 * total)
    margin = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total))
    scale = 1 + z * z / total
    return [round(max(0.0, (centre - margin) / scale), 4), round(min(1.0, (centre + margin) / scale), 4)]


def _is_live(home: Dict[str, Any]) -> bool:
    return home["status"] == 200 and not is_isp_filter(home)


def _gap_minutes(a: Dict[str, Any], b: Dict[str, Any]) -> float:
    t = [datetime.fromisoformat(r["scanned_at"].replace("Z", "+00:00")) for r in (a, b)]
    return abs((t[0] - t[1]).total_seconds()) / 60.0


def compare_scans(
    datacenter: Sequence[Dict[str, Any]],
    residential: Sequence[Dict[str, Any]],
    control: Optional[Sequence[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    dc_by_url = {r["url"]: r for r in datacenter}
    home_by_url = {r["url"]: r for r in residential}
    control_by_url = {r["url"]: r for r in control or ()}
    if set(dc_by_url) != set(home_by_url):
        raise ValueError("the two scans cover different targets; use one targets file for both")
    if not dc_by_url:
        raise ValueError("the scans are empty")
    if control is not None and set(control_by_url) != set(dc_by_url):
        raise ValueError("the control scan covers different targets")

    outcomes: Counter[str] = Counter()
    outcome_by_url: Dict[str, str] = {}
    findings: List[Dict[str, Any]] = []
    gap = 0.0
    for url, dc in dc_by_url.items():
        home = home_by_url[url]
        gap = max(gap, _gap_minutes(dc, home))
        outcome = classify(dc, home, control_by_url.get(url))
        outcomes[outcome] += 1
        outcome_by_url[url] = outcome
        if outcome in HIDING_OUTCOMES or outcome == "blocked_for_datacenter":
            findings.append(
                {
                    "url": defang(url),
                    "feed": dc.get("feed"),
                    "outcome": outcome,
                    "datacenter_status": dc["status"],
                    "datacenter_landed_on": defang(dc.get("final_host") or ""),
                    "residential_harmful": is_harmful(home),
                    "delta": page_delta(dc, home),
                }
            )
    live = sum(1 for r in home_by_url.values() if _is_live(r))
    hiding = sum(outcomes[name] for name in HIDING_OUTCOMES)
    warnings = []
    if gap > MAX_SCAN_GAP_MINUTES:
        warnings.append(f"scans are up to {gap:.0f} minutes apart; some differences may be page changes")
    if control is None:
        warnings.append("no control scan; pages that change on every load can look cloaked")
    return {
        "schema": "vantage-field-study/1",
        "generated_at": _now(),
        "targets": len(dc_by_url),
        "live_on_residential": live,
        "outcomes": dict(sorted(outcomes.items())),
        "hiding_from_datacenter": hiding,
        "hiding_share_of_live": round(hiding / live, 4) if live else 0.0,
        "hiding_share_95ci": wilson_interval(hiding, live),
        "by_feed": {
            feed: {
                "live": sum(1 for u, h in home_by_url.items() if _is_live(h) and dc_by_url[u].get("feed") == feed),
                "hiding": sum(1 for u, o in outcome_by_url.items() if o in HIDING_OUTCOMES and dc_by_url[u].get("feed") == feed),
            }
            for feed in sorted({str(r.get("feed")) for r in datacenter})
        },
        "max_scan_gap_minutes": round(gap, 1),
        "warnings": warnings,
        "method": "Plain HTTP GET, no JavaScript: JavaScript cloaking is not counted, so this is a lower bound.",
        "findings": findings,
    }


def _read_scan(path: Path) -> List[Dict[str, Any]]:
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        return [json.loads(line) for line in fh]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Measure datacenter cloaking on fresh phishing sites.")
    sub = parser.add_subparsers(dest="command", required=True)
    p_sample = sub.add_parser("sample", help="Freeze a target list from public phishing feeds.")
    p_sample.add_argument("--feed", action="append", choices=sorted(FEEDS), help="Repeatable; default all phishing feeds.")
    p_sample.add_argument("--exclude", type=Path, action="append", default=[], help="Skip hosts in an earlier targets file.")
    p_sample.add_argument("--limit", type=int, default=300)
    p_sample.add_argument("--out", type=Path, required=True)
    p_scan = sub.add_parser("scan", help="Fetch every target from this machine's network.")
    p_scan.add_argument("--targets", type=Path, required=True)
    p_scan.add_argument("--label", choices=("datacenter", "residential"), required=True)
    p_scan.add_argument("--concurrency", type=int, default=8)
    p_scan.add_argument("--timeout", type=float, default=12.0)
    p_scan.add_argument("--out", type=Path, required=True)
    p_cmp = sub.add_parser("compare", help="Compare a datacenter scan with a residential scan.")
    p_cmp.add_argument("--datacenter", type=Path, required=True)
    p_cmp.add_argument("--residential", type=Path, required=True)
    p_cmp.add_argument("--control", type=Path, help="Second datacenter scan of the same targets.")
    p_cmp.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    args.out.parent.mkdir(parents=True, exist_ok=True)

    if args.command == "sample":
        if args.limit < 1:
            parser.error("--limit must be positive")
        names = args.feed or [name for name in sorted(FEEDS) if name != "popular"]
        feeds = {name: parse_feed(_feed_text(fetch_bytes(FEEDS[name]))) for name in names}
        used = {
            urlsplit(t["url"]).hostname
            for path in args.exclude
            for t in json.loads(path.read_text(encoding="utf-8"))["targets"]
        }
        feeds = {name: [u for u in urls if _host_or_empty(u) not in used] for name, urls in feeds.items()}
        targets = build_sample(feeds, args.limit)
        args.out.write_text(json.dumps({"sampled_at": _now(), "targets": targets}, indent=1), encoding="utf-8")
        print(f"{len(targets)} targets -> {args.out}")
        return 0

    if args.command == "scan":
        if args.concurrency < 1:
            parser.error("--concurrency must be positive")
        targets = json.loads(args.targets.read_text(encoding="utf-8"))["targets"]

        async def fetch(url: str) -> Any:
            return await safe_fetch(url, headers=BROWSER_HEADERS, timeout_s=args.timeout)

        rows = asyncio.run(scan_targets(targets, args.label, fetch, args.concurrency))
        with gzip.open(args.out, "wt", encoding="utf-8") as fh:
            fh.writelines(json.dumps(row) + "\n" for row in rows)
        answered = sum(1 for r in rows if r["status"])
        print(f"{answered}/{len(rows)} targets answered -> {args.out} (contains phishing HTML, keep private)")
        return 0

    report = compare_scans(
        _read_scan(args.datacenter), _read_scan(args.residential), _read_scan(args.control) if args.control else None
    )
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in report.items() if k != "findings"}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
