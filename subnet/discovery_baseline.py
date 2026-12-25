"""Public baseline that decides whether a miner's finding is new.

``reward.score_response`` pays 40% of the consensus/novelty component for ``discovery_novelty``.
This module measures that input instead of leaving it at its neutral default. A finding is graded
against what anyone can already get for free:

1. a pinned snapshot of public phishing blocklists, and
2. the validator's own datacenter fetch of the same URL.

| Grade            | Novelty | Meaning                                                              |
| :--------------- | :-----: | :------------------------------------------------------------------- |
| ``exclusive``    | 1.00    | Not listed, and the validator's datacenter fetch looks clean         |
| ``novel``        | 0.75    | Not listed, but the datacenter fetch shows it too (or did not load)  |
| ``listed``       | 0.50    | Already on a public blocklist                                        |
| ``uncorroborated`` | 0.50  | Not listed, but only one network prefix saw it and no TLS witness    |
| ``none``         | 0.50    | Clean, blocked, rejected, false-positive or canary answers           |

Only the upside moves: 0.50 is the previous fixed value, so an honest "clean" answer never loses
score, and no miner gains by calling a listed site clean.

Build a snapshot with::

    python -m subnet.discovery_baseline --out .vantage_runtime/blocklist.json
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from subnet.detector.drainer_parser import _FREE_HOST_SUFFIXES

NOVELTY_EXCLUSIVE = 1.0
NOVELTY_NOVEL = 0.75
NOVELTY_NEUTRAL = 0.5

SNAPSHOT_SCHEMA = "vantage-blocklist-snapshot/1"
MAX_SOURCE_BYTES = 64 * 1024 * 1024

PUBLIC_BLOCKLISTS: Tuple[Tuple[str, str], ...] = (
    (
        "metamask-eth-phishing-detect",
        "https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/main/src/config.json",
    ),
    (
        "scamsniffer-scam-database",
        "https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/domains.json",
    ),
)

# Hosts where every subdomain or page belongs to a different customer.
SHARED_HOSTS: FrozenSet[str] = frozenset(_FREE_HOST_SUFFIXES) | {
    "cloudflare-ipfs.com",
    "github.io",
    "ipfs.io",
    "r2.dev",
    "web.app",
    "workers.dev",
}


def normalize_domain(raw: str) -> str:
    """Lowercase host of a URL or bare domain, or ``""`` when there is none."""
    text = str(raw or "").strip().lower()
    if not text or text.startswith("#"):
        return ""
    try:
        host = urlsplit(text if "://" in text else f"//{text}").hostname or ""
    except ValueError:
        return ""
    host = host.rstrip(".")
    return host if "." in host else ""


def normalize_entry(raw: str) -> str:
    """``host`` for a domain entry, ``host/path`` for an entry that names one page.

    A bare shared host (``sites.google.com``) would mark every site on it as known, so it is dropped.
    """
    host = normalize_domain(raw)
    if not host:
        return ""
    text = str(raw).strip()
    path = urlsplit(text if "://" in text else f"//{text}").path.strip("/")
    if path:
        return f"{host}/{path}"
    return "" if host in SHARED_HOSTS else host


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


def left_the_site(asked: str, landed: str) -> bool:
    """A visitor who asked for one URL ended up on a different owner's site."""
    hosts = [urlsplit(url).hostname or "" for url in (asked, landed)]
    return all(hosts) and site_of(hosts[0]) != site_of(hosts[1])


def parse_blocklist(content: str) -> List[str]:
    """Entries from a JSON list, a ``{"blacklist"|"domains": [...]}`` object, or plain lines."""
    text = content.strip()
    items: Iterable[Any]
    if text.startswith(("[", "{")):
        data = json.loads(text)
        if isinstance(data, dict):
            data = data.get("domains") or data.get("blacklist") or []
        if not isinstance(data, list):
            raise ValueError("blocklist JSON must hold a list of domains")
        items = data
    else:
        items = text.splitlines()
    return sorted({d for d in (normalize_entry(i) for i in items if isinstance(i, str)) if d})


def _domains_sha256(domains: Sequence[str]) -> str:
    return hashlib.sha256("\n".join(domains).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class DiscoveryBaseline:
    """Pinned set of publicly known malicious domains."""

    domains: FrozenSet[str]
    sha256: str
    fetched_at: Optional[str] = None

    @classmethod
    def from_domains(cls, domains: Iterable[str], fetched_at: Optional[str] = None) -> "DiscoveryBaseline":
        ordered = sorted({d for d in (normalize_entry(x) for x in domains) if d})
        return cls(domains=frozenset(ordered), sha256=_domains_sha256(ordered), fetched_at=fetched_at)

    @classmethod
    def load(cls, path: str | Path) -> "DiscoveryBaseline":
        content = Path(path).read_text(encoding="utf-8")
        fetched_at = None
        if content.lstrip().startswith("{"):
            fetched_at = json.loads(content).get("fetched_at")
        baseline = cls.from_domains(parse_blocklist(content), fetched_at=fetched_at)
        if not baseline.domains:
            raise ValueError(f"blocklist snapshot {path} holds no domains")
        return baseline

    def is_listed(self, target_url: str) -> bool:
        """True when the host, a parent domain, or the page (or a parent path) is on the snapshot."""
        host = normalize_domain(target_url)
        if not host:
            return False
        labels = host.split(".")
        if any(".".join(labels[i:]) in self.domains for i in range(len(labels) - 1)):
            return True
        text = str(target_url).strip()
        parts = [p for p in urlsplit(text if "://" in text else f"//{text}").path.split("/") if p]
        return any("/".join([host, *parts[:n]]) in self.domains for n in range(1, len(parts) + 1))


def grade_finding(
    *,
    accuses_target: bool,
    credited: bool,
    corroborated: bool,
    listed: bool,
    datacenter_sees_it: Optional[bool],
) -> Tuple[str, float]:
    """Grade one answer. ``datacenter_sees_it`` is None when the validator's own fetch failed."""
    if not accuses_target or not credited:
        return "none", NOVELTY_NEUTRAL
    if listed:
        return "listed", NOVELTY_NEUTRAL
    if not corroborated:
        return "uncorroborated", NOVELTY_NEUTRAL
    if datacenter_sees_it is False:
        return "exclusive", NOVELTY_EXCLUSIVE
    return "novel", NOVELTY_NOVEL


def build_snapshot(sources: Sequence[Tuple[str, str]], fetch: Any) -> Dict[str, Any]:
    """Download ``sources`` with ``fetch(url) -> bytes`` and merge them into one snapshot."""
    merged: set[str] = set()
    provenance: List[Dict[str, Any]] = []
    for name, url in sources:
        body = fetch(url)
        if len(body) > MAX_SOURCE_BYTES:
            raise ValueError(f"{name} is larger than {MAX_SOURCE_BYTES} bytes")
        domains = parse_blocklist(body.decode("utf-8"))
        if not domains:
            raise ValueError(f"{name} returned no domains")
        merged.update(domains)
        provenance.append(
            {"name": name, "url": url, "sha256": hashlib.sha256(body).hexdigest(), "domains": len(domains)}
        )
    ordered = sorted(merged)
    return {
        "schema": SNAPSHOT_SCHEMA,
        "fetched_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "sources": provenance,
        "domain_count": len(ordered),
        "domains_sha256": _domains_sha256(ordered),
        "domains": ordered,
    }


def fetch_bytes(url: str, timeout_s: float = 60.0) -> bytes:
    import httpx

    resp = httpx.get(url, timeout=timeout_s, follow_redirects=True)
    resp.raise_for_status()
    return resp.content


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Snapshot public phishing blocklists for novelty scoring.")
    parser.add_argument("--out", required=True, help="Where to write the snapshot JSON.")
    args = parser.parse_args(argv)
    snapshot = build_snapshot(PUBLIC_BLOCKLISTS, fetch_bytes)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(snapshot, indent=1), encoding="utf-8")
    print(json.dumps({k: v for k, v in snapshot.items() if k != "domains"}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
