"""Field study sampling, scanning and classification, all offline."""

from __future__ import annotations

import asyncio
import gzip
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts.ops import field_study as fs

LURE = (
    "<html><head><title>MetaMask Wallet Login</title></head><body><h1>Verify your MetaMask wallet</h1>"
    "<form><input name='seed phrase'></form><p>Connect wallet to claim your airdrop</p></body></html>"
)
DECOY = "<html><head><title>Garden tips</title></head><body><ul><li>Water the roses</li><li>Prune in May</li></ul></body></html>"
OTHER = "<html><head><title>Weather</title></head><body><table><tr><td>Rain</td><td>Sunday</td></tr></table></body></html>"


def _row(url: str, status: int, html: str, at: str = "2026-12-23T10:00:00Z") -> dict:
    return {"url": url, "feed": "scamsniffer", "status": status, "html": html, "scanned_at": at}


def test_feed_parsing_and_sampling_takes_one_url_per_host_from_each_feed() -> None:
    drainers = fs.parse_feed('["new.example", "old.example"]')
    assert drainers == ["https://new.example/", "https://old.example/"]
    general = fs.parse_feed("# header\nhttp://phish.example/a\nhttp://phish.example/b\nhttp://second.example/\n")
    sample = fs.build_sample({"scamsniffer": drainers, "openphish": general}, limit=3)
    assert [t["url"] for t in sample] == ["https://new.example/", "http://phish.example/a", "https://old.example/"]
    assert len(fs.build_sample({"scamsniffer": drainers, "openphish": general}, limit=99)) == 4


def test_metamask_config_is_read_newest_first() -> None:
    config = json.dumps({"version": 2, "whitelist": ["good.example"], "blacklist": ["old.example", "new.example"]})
    assert fs.parse_feed(config) == ["https://new.example/", "https://old.example/"]


def test_isp_filter_page_is_not_counted_as_cloaking() -> None:
    url = "https://claims-portal.example/"
    home = {**_row(url, 200, LURE), "final_host": "lamanlabuh.internetpositif.id"}
    assert fs.classify(_row(url, 200, DECOY), home, None) == "filtered_by_isp"
    report = fs.compare_scans([_row(url, 200, DECOY)], [home])
    assert (report["live_on_residential"], report["hiding_from_datacenter"]) == (0, 0)


def test_datacenter_sent_to_another_site_counts_as_hiding_only_when_repeated() -> None:
    url = "https://claims-portal.example/"
    home = {**_row(url, 200, OTHER), "final_host": "www.claims-portal.example"}
    sent_away = {**_row(url, 200, DECOY), "final_host": "www.google.com"}
    stayed = {**_row(url, 200, OTHER), "final_host": "claims-portal.example"}
    assert fs.classify(sent_away, home, None) == "datacenter_sent_elsewhere"
    assert fs.classify(sent_away, home, sent_away) == "datacenter_sent_elsewhere"
    assert fs.classify(sent_away, home, stayed) != "datacenter_sent_elsewhere"
    both = {**_row(url, 200, DECOY), "final_host": "www.google.com"}
    assert fs.classify(sent_away, both, None) == "same_page"
    rate_limited = {**sent_away, "status": 429}
    assert fs.classify(rate_limited, home, rate_limited) == "blocked_for_datacenter"
    report = fs.compare_scans([sent_away], [home], [sent_away])
    assert report["hiding_from_datacenter"] == 1
    assert report["by_feed"] == {"scamsniffer": {"live": 1, "hiding": 1}}
    assert report["findings"][0]["datacenter_landed_on"] == "www[.]google[.]com"


@pytest.mark.parametrize(
    ("host", "site"),
    [
        ("www.example.com", "example.com"),
        ("shop.example.co.id", "example.co.id"),
        ("a.fake-wallet.pages.dev", "fake-wallet.pages.dev"),
        ("pages.dev", "pages.dev"),
    ],
)
def test_site_of_separates_customers_of_shared_hosts(host: str, site: str) -> None:
    assert fs.site_of(host) == site


def test_popular_control_feed_and_excluded_hosts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    crux = gzip.compress(b"origin,rank\nhttps://known.example,1000\nhttps://www.other.example,1000\n")
    monkeypatch.setattr(fs, "fetch_bytes", lambda url: crux)
    earlier, out = tmp_path / "earlier.json", tmp_path / "targets.json"
    earlier.write_text(json.dumps({"targets": [{"url": "https://known.example/", "feed": "popular"}]}), encoding="utf-8")
    assert fs.main(["sample", "--feed", "popular", "--exclude", str(earlier), "--out", str(out)]) == 0
    assert [t["url"] for t in json.loads(out.read_text(encoding="utf-8"))["targets"]] == ["https://www.other.example"]


def test_scan_keeps_going_when_a_target_fails() -> None:
    async def fetch(url: str) -> SimpleNamespace:
        if "dead" in url:
            raise OSError("no route")
        return SimpleNamespace(status_code=200, final_url=url, body=DECOY.encode())

    targets = [{"url": "https://dead.example/", "feed": "x"}, {"url": "https://up.example/", "feed": "x"}]
    rows = asyncio.run(fs.scan_targets(targets, "residential", fetch, 2))
    assert [(r["status"], r.get("error")) for r in rows] == [(0, "OSError"), (200, None)]
    assert rows[1]["html"] == DECOY


@pytest.mark.parametrize(
    ("dc", "home", "control", "expected"),
    [
        ((0, ""), (0, ""), None, "dead"),
        ((200, DECOY), (404, ""), None, "not_served_to_home"),
        ((403, ""), (200, LURE), None, "blocked_for_datacenter"),
        ((0, ""), (200, LURE), None, "unavailable_to_datacenter"),
        ((200, LURE), (200, LURE), None, "same_page"),
        ((200, DECOY), (200, LURE), (200, DECOY), "cloaked_from_datacenter"),
        ((200, DECOY), (200, LURE), (200, OTHER), "unstable_page"),
        ((200, DECOY), (200, OTHER), None, "different_page"),
    ],
)
def test_classification(dc: tuple, home: tuple, control: tuple | None, expected: str) -> None:
    url = "https://claims-portal.example/"
    rows = [None if v is None else _row(url, *v) for v in (dc, home, control)]
    assert fs.classify(*rows) == expected


def test_report_counts_only_real_cloaking_and_defangs_urls(tmp_path: Path) -> None:
    urls = [f"https://site{i}.example/" for i in range(4)]
    dc = [_row(u, 200, DECOY) for u in urls]
    home = [_row(urls[0], 200, LURE), *(_row(u, 200, DECOY, "2026-12-23T13:00:00Z") for u in urls[1:])]
    paths = {}
    for name, rows in (("dc", dc), ("home", home)):
        paths[name] = tmp_path / f"{name}.jsonl.gz"
        with gzip.open(paths[name], "wt", encoding="utf-8") as fh:
            fh.writelines(json.dumps(r) + "\n" for r in rows)
    out = tmp_path / "report.json"
    assert fs.main(["compare", "--datacenter", str(paths["dc"]), "--residential", str(paths["home"]), "--out", str(out)]) == 0
    text = out.read_text(encoding="utf-8")
    report = json.loads(text)
    assert report["targets"] == report["live_on_residential"] == 4
    assert report["hiding_from_datacenter"] == 1
    assert report["hiding_share_of_live"] == 0.25
    low, high = report["hiding_share_95ci"]
    assert low < 0.25 < high
    assert report["findings"][0]["url"] == "hxxps://site0[.]example/"
    assert urls[0] not in text and "seed phrase" not in text
    assert len(report["warnings"]) == 2  # Three hours apart, and no control scan.

    with pytest.raises(ValueError, match="different targets"):
        fs.compare_scans(dc, home[1:])
    assert fs.wilson_interval(0, 0) == [0.0, 0.0]
