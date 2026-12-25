"""Scratch: which cheap page signals separate listed phishing pages from real ones? Not for main.

    python -m scripts.ops.page_signals_scratch phish.jsonl.gz popular.jsonl.gz crypto.jsonl.gz
"""
from collections import Counter
import json
from pathlib import Path
import re
import sys
from urllib.parse import urljoin, urlsplit

from scripts.ops.field_study import _read_scan
from scripts.ops.page_recall import page_kind, verdict
from subnet.detector.drainer_parser import _extract_dom_parts, _matched_free_host
from subnet.discovery_baseline import site_of

LINK = re.compile(r"<link\b[^>]*rel=[\"']?canonical[^>]*>", re.I)
OG = re.compile(r"<meta\b[^>]*property=[\"']?og:url[^>]*>", re.I)
URL = re.compile(r"(?:href|content)=[\"']?(https?://[^\"'\s>]+)", re.I)
A = re.compile(r"<a\b[^>]*href=[\"']?(https?://[^\"'\s>]+)", re.I)
MIRROR = re.compile(r"(?:saved from url=\(\d+\)|Mirrored from )\s*(?:https?://)?([a-z0-9.-]+)", re.I)
LURE = re.compile(r"claim|airdrop|vote|advent|presale|migrat|proposal|reward|bonus|verif|secure|connect|wallet|desktop|login|support|help", re.I)
BRANDS = ("instagram", "facebook", "meta", "netflix", "amazon", "paypal", "microsoft", "yahoo", "roblox", "shopee",
          "whatsapp", "telegram", "coinbase", "binance", "apple", "google", "office 365", "outlook", "aramex", "dhl",
          "okx", "kraken", "ledger", "trezor", "phantom", "solana", "polygon", "avalanche", "arbitrum")
SOCIAL = {"twitter.com", "x.com", "t.me", "discord.gg", "discord.com", "github.com", "medium.com", "facebook.com",
          "instagram.com", "youtube.com", "linkedin.com", "reddit.com", "google.com", "apple.com", "telegram.org",
          "tiktok.com", "whatsapp.com", "wa.me", "pinterest.com"}


def host(u):
    try:
        return (urlsplit(u).hostname or "").lower()
    except ValueError:
        return ""


def signals(row):
    html, own = row["html"], host(row["url"])
    me, out = site_of(own), set()
    text, _, title, _, _, _ = _extract_dom_parts(html)
    low, t = text.lower(), title.lower()
    for name, tag in (("canonical", LINK), ("og_url", OG)):
        m = tag.search(html)
        u = URL.search(m.group(0)) if m else None
        h = host(u.group(1)) if u else ""
        if "." in h and site_of(h) != me:
            out.add(f"{name}_elsewhere")
    m = MIRROR.search(html)
    if m and "." in m.group(1) and site_of(m.group(1).lower()) != me:
        out.add("mirror_comment")
    links = Counter(site_of(h) for h in map(host, A.findall(html)) if "." in h)
    links = Counter({k: v for k, v in links.items() if k != me and k not in SOCIAL})
    if links:
        top, n = links.most_common(1)[0]
        label = top.split(".")[0].replace("-", "")
        if len(label) >= 4 and label in own.replace("-", "").replace(".", ""):
            out.add("named_after_linked_site")
            if n >= 2:
                out.add("named_after_linked_site_2plus")
        if n >= 5 and n >= 0.6 * sum(links.values()):
            out.add("links_mostly_to_one_other_site")
    if "connect wallet" in low or "connect your wallet" in low:
        out.add("connect_wallet")
        if LURE.search(own):
            out.add("connect_wallet_and_lure_domain")
    if LURE.search(own):
        out.add("lure_domain")
    if re.search(r"seed phrase|recovery phrase|private key|12.word|24.word", low):
        out.add("asks_seed_words")
    if re.search(r"type=[\"']?password", html, re.I):
        out.add("password_field")
    hit = [b for b in BRANDS if re.search(rf"\b{re.escape(b)}\b", t)]
    if hit:
        if _matched_free_host(own):
            out.add("brand_title_on_free_host")
        if not any(b.replace(" ", "") in me.replace("-", "") for b in hit):
            out.add("brand_title_other_domain")
        else:
            out.add("brand_title_and_brand_in_domain")
    return out


for path in sys.argv[1:]:
    rows = [r for r in _read_scan(Path(path)) if page_kind(r) == "page"]
    count, alone, now, ex = Counter(), Counter(), 0, {}
    for r in rows:
        got = signals(r)
        flagged = verdict(r) != "missed"
        now += flagged
        for g in got:
            count[g] += 1
            alone[g] += not flagged
            ex.setdefault(g, []).append(host(r["url"]).replace(".", "[.]"))
    print(json.dumps({"scan": Path(path).name, "pages": len(rows), "flagged_now": now,
                      "signals": {k: {"hits": v, "new": alone[k], "examples": ex[k][:12]} for k, v in count.most_common()}}, indent=1))
