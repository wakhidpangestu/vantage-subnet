"""Real websites for ordinary rounds: freshly listed phishing pages next to real crypto sites.

Until 25 December 2026 the NetUID 682 validator rotated three well-known clean sites, so only canary
rounds tested detection, and any address outside those three was a canary. This feed draws a new
site every round, half of them from public phishing lists and half from real crypto projects, opens
it first, and skips it when it is dead, moved or empty.

Some pages also have a certain answer, and those are graded like canaries (``known_truth``):

- a listed page on which the validator's own analyzer finds the phishing too is a threat
- a real project's site that no list names and on which the analyzer finds nothing is clean

A listed page the analyzer finds nothing on is asked but not graded: it may be emptied by now, or
the analyzer may be too weak, and neither is the miner's fault. The feed therefore looks through
several listed pages for one with a certain answer before it settles for such a page.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
import logging
import re
import secrets
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from subnet.detector.drainer_parser import (
    PROTECTED_WEB3_BRANDS,
    _extract_dom_parts,
    analyze_html,
    analyze_phishing_lure_html,
)
from subnet.discovery_baseline import (
    DiscoveryBaseline,
    fetch_bytes,
    left_the_site,
    normalize_domain,
    parse_blocklist,
)
from subnet.miner import fetch_url_compat

THREAT_FEEDS: Tuple[Tuple[str, str], ...] = (
    # New entries go to the end of the MetaMask list and to the front of the Scam Sniffer list.
    ("metamask", "https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/main/src/config.json"),
    ("scamsniffer", "https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/domains.json"),
)
# Home pages of every registered EVM chain. Real crypto sites are the hard case for a detector.
CHAIN_LIST = "https://chainid.network/chains.json"
NEWEST_PER_FEED = 1000
REFRESH_S = 6 * 3600.0
RETRY_S = 900.0
MAX_TRIES = 12
# Most listed pages are dead or beyond the analyzer, so one threat round looks through many of them.
THREAT_CANDIDATES = 48
OPEN_AT_ONCE = 8
# After this many seconds the round goes to the fallback targets instead of waiting for a dead list or site.
DRAW_BUDGET_S = 60.0
DOWNLOAD_TIMEOUT_S = 15.0
MIN_PAGE_CHARS = 200

# What answers on a dead or guarded address: hosting placeholders, takedown notes and bot checks.
NOT_THE_SITE = re.compile(
    r"domain (is |name )?(for sale|has expired|is parked|parking)|buy this domain|suspected phishing"
    r"|account (has been )?suspended|deceptive site|site not found|there isn.t a github pages site"
    r"|default web site page|welcome to nginx|index of /|coming soon|under construction|fastpanel"
    r"|\u7ad9\u70b9\u521b\u5efa\u6210\u529f|verify you are human|one moment, please|just a moment\.\.\."
    r"|checking your browser|attention required",
    re.IGNORECASE,
)

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class RoundTarget:
    url: str
    truth: Optional[str]  # "phishing_risk", "clean", or None when the page has no certain answer


def not_the_site(html: str) -> bool:
    text, _, title, _, _, _ = _extract_dom_parts(html)
    return bool(NOT_THE_SITE.search(f"{title} {text}"[:4000]))


def newest_entries(name: str, body: bytes, limit: int = NEWEST_PER_FEED) -> List[str]:
    """The newest ``limit`` addresses of one public list, as URLs."""
    data = json.loads(body)
    items = data["blacklist"][::-1] if isinstance(data, dict) else data
    urls = [str(item).strip() for item in items[:limit]]
    return [u if "://" in u else f"https://{u}/" for u in urls if u]


def chain_sites(body: bytes) -> List[str]:
    """Home-page hosts from the chain list."""
    hosts = {normalize_domain(str(chain.get("infoURL") or "")) for chain in json.loads(body)}
    return sorted(hosts - {""})


def download_list(url: str) -> bytes:
    return fetch_bytes(url, timeout_s=DOWNLOAD_TIMEOUT_S)


def page_flagged(url: str, html: str) -> bool:
    host = (urlsplit(url).hostname or "").rstrip(".").lower()
    return analyze_html(html).is_malicious or analyze_phishing_lure_html(url, host, html).is_phishing


class TargetFeed:
    """Draws one live website per round. Never raises: a failed download keeps the last list."""

    def __init__(
        self,
        *,
        blocklist: Optional[DiscoveryBaseline] = None,
        download: Callable[[str], bytes] = download_list,
        fetch: Callable[..., Tuple[int, str, str, List[str], Optional[str]]] = fetch_url_compat,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._blocklist = blocklist
        self._real = sorted({root for roots in PROTECTED_WEB3_BRANDS.values() for root in roots})
        self._brands = list(self._real)
        self._download = download
        self._fetch = fetch
        self._clock = clock
        self._threats: Dict[str, List[str]] = {}
        self._listed: Dict[str, DiscoveryBaseline] = {}  # every entry of each list, not only the newest
        self._refresh_at = float("-inf")

    def _refresh(self, deadline: float) -> None:
        if self._clock() < self._refresh_at:
            return
        failed = False
        for name, url in THREAT_FEEDS:
            if self._clock() >= deadline:
                failed = True
                break
            try:
                body = self._download(url)
                newest = newest_entries(name, body)
                self._listed[name] = DiscoveryBaseline.from_domains(parse_blocklist(body.decode("utf-8")))
                self._threats[name] = newest
            except Exception as exc:
                failed = True
                log.warning("target_feed_download_failed feed=%s err=%s", name, type(exc).__name__)
        try:
            if self._clock() >= deadline:
                raise TimeoutError
            self._real = sorted({*self._brands, *chain_sites(self._download(CHAIN_LIST))})
        except Exception as exc:
            failed = True
            log.warning("target_feed_download_failed feed=chains err=%s", type(exc).__name__)
        self._refresh_at = self._clock() + (RETRY_S if failed else REFRESH_S)

    def _open(self, url: str) -> Optional[str]:
        """The page's HTML, or None when it is dead, moved, empty or only a placeholder."""
        seen: Dict[str, Any] = {}
        try:
            status, html, _, _, error = self._fetch(url, timeout_s=5.0, witness_out=seen)
        except Exception:
            return None
        if error or status != 200 or not isinstance(html, str) or len(html) < MIN_PAGE_CHARS or not_the_site(html):
            return None
        return None if left_the_site(url, str(seen.get("final_url") or url)) else html

    def _on_no_list(self, url: str) -> bool:
        """No threat list names the site. False too while a list is missing: then nobody can say."""
        if len(self._listed) < len(THREAT_FEEDS):
            return False
        known = [*self._listed.values(), *([self._blocklist] if self._blocklist else [])]
        return not any(entries.is_listed(url) for entries in known)

    def _draw_threat(self, deadline: float) -> Optional[RoundTarget]:
        """A listed page the analyzer recognises too, else any listed page that is alive."""
        lists = [urls for urls in self._threats.values() if urls]
        if not lists:
            return None
        picks = list(dict.fromkeys(secrets.choice(secrets.choice(lists)) for _ in range(THREAT_CANDIDATES)))
        ungraded: Optional[RoundTarget] = None
        with ThreadPoolExecutor(max_workers=OPEN_AT_ONCE) as pool:
            for start in range(0, len(picks), OPEN_AT_ONCE):
                if self._clock() >= deadline:
                    break
                batch = picks[start : start + OPEN_AT_ONCE]
                for url, html in zip(batch, pool.map(self._open, batch)):
                    if html is None:
                        continue
                    if page_flagged(url, html):
                        return RoundTarget(url, "phishing_risk")
                    ungraded = ungraded or RoundTarget(url, None)
        return ungraded

    def _draw_clean(self, deadline: float) -> Optional[RoundTarget]:
        for _ in range(MAX_TRIES):
            if self._clock() >= deadline:
                break
            url = f"https://{secrets.choice(self._real)}/"
            html = self._open(url)
            # A real site that trips the analyzer or a list would teach miners to accuse it.
            if html is not None and not page_flagged(url, html) and self._on_no_list(url):
                return RoundTarget(url, "clean")
        return None

    def draw(self) -> Optional[RoundTarget]:
        """A live site for this round, or None when nothing could be opened in time."""
        deadline = self._clock() + DRAW_BUDGET_S
        self._refresh(deadline)
        if secrets.randbelow(2):
            return self._draw_threat(deadline) or self._draw_clean(deadline)
        return self._draw_clean(deadline) or self._draw_threat(deadline)
