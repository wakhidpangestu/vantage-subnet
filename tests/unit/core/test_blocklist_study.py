"""The blocklist study counts overlap and delay from pinned daily snapshots."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from scripts.ops import blocklist_study as bs


def test_www_and_plain_host_count_once_and_a_parent_covers_its_subdomain() -> None:
    assert bs.entries('["www.bad.example", "bad.example"]') == {"bad.example"}
    seen = {"bad.example": 3}
    assert bs.cover_day("login.bad.example", seen) == 3
    assert bs.cover_day("other.example", seen) is None


def test_follow_up_splits_new_domains_into_already_later_and_never() -> None:
    last = bs.FOLLOW_UP_DAYS + 10
    new_on = {"old.example": 0, "known.example": 5, "late.example": 5, "never.example": 5, "too-new.example": 11}
    other = {"known.example": 2, "late.example": 12}
    result = bs.follow(new_on, other, last)
    # Present on day one or inside the last 30 days: the study cannot say what happened to it.
    assert result["new_domains"] == 3
    assert (result["already_on_other_list"], result["added_later_by_other_list"]) == (1, 1)
    assert (result["never_on_other_list"], result["median_days_late"]) == (1, 7)


def test_download_refuses_bytes_that_do_not_match_the_manifest(tmp_path: Path) -> None:
    path = bs.snapshot_path(tmp_path, "metamask", "2026-12-23")
    path.parent.mkdir(parents=True)
    path.write_bytes(b'["changed.example"]')
    snap = {"date": "2026-12-23", "commit": "0" * 40, "sha256": hashlib.sha256(b"[]").hexdigest()}
    with pytest.raises(ValueError, match="does not match"):
        bs.download({"lists": {"metamask": {"snapshots": [snap]}}}, tmp_path)
