"""Early-warning pool: only naming a phishing site before the public lists do is paid."""

from __future__ import annotations

from argparse import Namespace
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

import pytest

from scripts.ops import early_warning as ops
from subnet import early_warning as ew
from subnet.miner import BaseMiner
from subnet.reward import MinerObservation
from subnet.round_log import recompute_weights
from subnet.validator import BaseValidator

SCOUT = "5" + "S" * 47
IDLE = "5" + "Z" * 47
SALT = "ab" * 16
DAY = "2026-12-01"


def _claims(sites: list[str], *, hotkey: str = SCOUT, day: str = DAY) -> dict:
    return ew.build_claims(netuid=682, hotkey=hotkey, round_day=day, sites=sites, salt=SALT)


def _days_after(day: str, n: int) -> str:
    return (datetime.fromisoformat(day) + timedelta(days=n)).date().isoformat()


def test_sites_are_reduced_to_what_one_owner_controls() -> None:
    assert ew.owned_site("https://Claim.Evil.example/x?y=1") == "evil.example"
    assert ew.owned_site("a.evil.com.cn") == "evil.com.cn"
    assert ew.owned_site("free-page.pages.dev") == "" == ew.owned_site("localhost")
    # Naming a whole public suffix would turn every new listing below it into a hit.
    for suffix in ("co.uk", "com.au", "asso.fr", "com", "ck", "anything.ck", "duckdns.org"):
        assert ew.owned_site(suffix) == "", suffix
    assert ew.owned_site("a.evil.asso.fr") == "evil.asso.fr"
    assert ew.owned_site("a.www.ck") == "www.ck"
    assert ew.owned_site("a.app.io") == "app.io"
    assert _claims(["a.evil.example", "b.evil.example"])["sites"] == ["evil.example"]
    with pytest.raises(ValueError):
        _claims(["only.pages.dev"])
    with pytest.raises(ValueError):
        _claims([f"evil-{n}.example" for n in range(ew.MAX_CLAIMS + 1)])


def test_commitment_counts_only_for_the_round_that_was_open() -> None:
    text = ew.commitment_text(_claims(["evil.example"]))
    assert len(text) <= 128
    before = datetime(2026, 12, 1, 5, 59, tzinfo=timezone.utc)
    made = ew.parse_commitment(SCOUT, text, block=9, committed_at=before)
    assert made is not None and (made.round_day, made.count) == (DAY, 1)
    assert ew.parse_commitment(SCOUT, text, block=9, committed_at=before + timedelta(minutes=1)) is None
    assert ew.parse_commitment(SCOUT, "vew1|2026-12-01|0|" + "0" * 64, block=9, committed_at=before) is None
    assert ew.parse_commitment(SCOUT, None, block=9, committed_at=before) is None


def test_reveal_must_match_the_commitment_and_its_hotkey() -> None:
    claims = _claims(["evil.example", "worse.example"])
    made = ew.Commitment(SCOUT, DAY, 2, ew.claims_sha256(claims))
    assert ew.revealed_sites(made, claims, netuid=682) == ("evil.example", "worse.example")
    assert ew.revealed_sites(made, {**claims, "sites": ["evil.example", "other.example"]}, netuid=682) is None
    assert ew.revealed_sites(made, {**claims, "sites": ["evil.example"]}, netuid=682) is None
    assert ew.revealed_sites(replace(made, hotkey=IDLE), claims, netuid=682) is None
    assert ew.revealed_sites(made, claims, netuid=1) is None


def test_settlement_pays_hits_and_charges_misses_and_hidden_lists() -> None:
    listed = {"new.example": _days_after(DAY, 7), "late.example": _days_after(DAY, 8), "old.example": DAY}
    settler = ew.Settler(listed.get, frozenset({"bank.example"}))
    out = settler.settle(
        DAY,
        [
            ew.Entry("a", 4, ("bank.example", "late.example", "new.example", "old.example")),
            ew.Entry("b", 1, ("new.example",)),
            ew.Entry("hidden", 5, None),
        ],
    )
    assert vars(out["a"]) == {
        "hits": 1, "misses": 2, "void": 1, "units": ew.HIT_UNITS // 2 - 2 * ew.MISS_UNITS
    }
    assert out["b"].units == ew.HIT_UNITS // 2
    assert vars(out["hidden"]) == {"hits": 0, "misses": 5, "void": 0, "units": -5 * ew.MISS_UNITS}
    # The next day the site is still unlisted, but it already belongs to the first round.
    assert settler.settle(_days_after(DAY, 1), [ew.Entry("copy", 1, ("new.example",))])["copy"].void == 1


def test_credit_needs_enough_sites_and_a_hit_rate_no_guesser_reaches() -> None:
    def credit(hits: int, misses: int) -> dict:
        units = hits * ew.HIT_UNITS - misses * ew.MISS_UNITS
        return ew.credits([{SCOUT: ew.Tally(hits=hits, misses=misses, units=units)}])

    assert credit(19, 0) == {}
    assert credit(8, 12) == {}
    assert credit(10, 10) == {SCOUT: 10 * ew.HIT_UNITS - 10 * ew.MISS_UNITS}
    # Splitting guesses over hotkeys leaves each one under the minimum.
    assert ew.credits([{f"s{n}": ew.Tally(hits=1, units=ew.HIT_UNITS) for n in range(20)}]) == {}
    # Results older than the window stop paying.
    good = {SCOUT: ew.Tally(hits=20, units=20 * ew.HIT_UNITS)}
    assert ew.credits([good, *[{} for _ in range(ew.WINDOW_ROUNDS)]]) == {}


def test_pool_conserves_weight_and_takes_only_what_was_earned() -> None:
    units = {0: 100_000, 1: 450_000, 2: 450_000}
    nobody = ew.apply_pool(units, {}, 0)
    assert nobody == units
    half = ew.apply_pool(units, {1: ew.FULL_POOL_HITS * ew.HIT_UNITS // 2}, 0)
    assert half == {0: 100_000, 1: 517_500, 2: 382_500}
    full = ew.apply_pool(units, {1: 10 * ew.FULL_POOL_HITS * ew.HIT_UNITS, 7: ew.HIT_UNITS}, 0)
    assert full == {0: 100_000, 1: 585_000, 2: 315_000}
    assert all(sum(x.values()) == 1_000_000 for x in (nobody, half, full))
    # Credit for a miner that earned nothing this round, or for the burn UID, is not paid.
    assert ew.apply_pool({**units, 3: 0}, {0: 500, 3: 500}, 0) == {**units, 3: 0}


def _validator(tmp_path: Path) -> BaseValidator:
    val = BaseValidator(
        hmac_secret="s", reserve_burn_uid=0, round_log_dir=tmp_path / "rounds", early_warning_dir=tmp_path / "ew"
    )
    val.runtime_metadata["netuid"] = 682
    val.sync_uid_hotkeys({1: SCOUT, 2: IDLE})
    return val


def _epoch(val: BaseValidator, results: dict[int, dict] | None = None) -> dict[int, float]:
    """Both miners answer the same probe equally well."""
    responses, by_task = [], {}
    for uid in (1, 2):
        syn = val.build_challenge("https://quiet.example/", miner_uid=uid)
        syn = replace(syn, miner_uid=uid, status_class="clean", result=(results or {}).get(uid, {}))
        by_task[syn.task_id] = MinerObservation(
            uid=uid, correctness=0.9, ip_prefix_hash=f"p{uid}", region="APAC-ID", structural_dom_hash="same"
        )
        responses.append(syn)
    return val.evaluate_step(
        responses, scorer_fn=lambda r: by_task[r.task_id], active_uids=[0, 1, 2], sync_sqlite=False
    )


def test_validator_pays_the_scout_and_the_round_log_recomputes(tmp_path: Path) -> None:
    val = _validator(tmp_path)
    weights = _epoch(val)
    assert weights[1] == pytest.approx(weights[2], abs=2e-6)

    good = {SCOUT: ew.Tally(hits=100, units=100 * ew.HIT_UNITS)}
    ew.write_settlement(tmp_path / "ew" / "settlement.json", netuid=682, snapshots={}, rounds={DAY: good})
    paid = _epoch(val)
    assert paid[1] / paid[2] == pytest.approx((0.35 + 0.30) / 0.35, rel=1e-4)
    assert sum(paid.values()) == pytest.approx(1.0)
    logs = [json.loads(p.read_text()) for p in sorted((tmp_path / "rounds").glob("*.json"))]
    assert [recompute_weights(log) for log in logs] == [weights, paid]

    # An edited or foreign settlement is ignored, never paid.
    path = tmp_path / "ew" / "settlement.json"
    body = json.loads(path.read_text())
    for bad in ({**body, "credits": {IDLE: 10**9}}, [], {**body, "rounds": {DAY: []}}):
        path.write_text(json.dumps(bad))
        ignored = _epoch(val)
        assert ignored[1] == pytest.approx(ignored[2], abs=2e-6)
        assert val.runtime_metadata["early_warning"] is None


def test_commit_reveal_and_settle_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    now = datetime.now(timezone.utc)
    day = ew.open_round(now - timedelta(days=1))
    sites = [f"evil-{n}.example" for n in range(20)]
    claims = _claims(sites, day=day)
    folder = tmp_path / "ew"

    committed_at = ew.deadline(day) - timedelta(hours=1)
    row = (SCOUT, ew.commitment_text(claims), 100)
    assert ops.record_commitments(folder, [row, (IDLE, "hello", 100)], head_block=100, now=committed_at) == 1
    assert ops.record_commitments(folder, [row], head_block=100, now=committed_at) == 0

    # The miner attaches the list to a signed probe answer once the deadline has passed.
    own = tmp_path / "miner" / "claims"
    own.mkdir(parents=True)
    (own / f"{day}.json").write_text(json.dumps(claims))
    (own / "2099-01-01.json").write_text(json.dumps(_claims(["later.example"], day="2099-01-01")))
    monkeypatch.setenv("VANTAGE_EARLY_WARNING_DIR", str(tmp_path / "miner"))
    val = _validator(tmp_path)
    probe = val.build_challenge("https://quiet.example/", miner_uid=1)
    answer = BaseMiner(uid=1, hmac_secret="s").handle(probe, lambda _syn: {"status_class": "clean"})
    assert answer.result["early_warning_reveals"] == [claims]
    _epoch(val, {1: answer.result, 2: {"early_warning_reveals": [claims, "junk", {"hotkey": IDLE}]}})
    assert [p.name.split("-")[0] for p in (folder / "reveals" / day).iterdir()] == [SCOUT]

    listed_from = _days_after(day, 3)

    def fetch(url: str) -> bytes:
        if "api.github.com" in url:
            return json.dumps([{"sha": url.split("until=")[1][:10]}]).encode()
        at = url.split("/")[5]
        names = ["seen.example", *(["www." + s for s in sites] if at >= listed_from else [])]
        return json.dumps({"blacklist": names} if "MetaMask" in url else ["seen.example"]).encode()

    args = Namespace(dir=folder, netuid=682)
    assert ops.settle(args, now=ew.deadline(day) + timedelta(days=6), fetch=fetch) == 0
    assert ew.load_credits(folder / "settlement.json", netuid=682)[0] == {}
    assert ops.settle(args, now=ew.deadline(day) + timedelta(days=7), fetch=fetch) == 0
    assert ew.load_credits(folder / "settlement.json", netuid=682)[0] == {SCOUT: 20 * ew.HIT_UNITS}
    paid = _epoch(val)
    assert paid[1] > paid[2]


def test_known_real_sites_and_guess_helpers() -> None:
    assert {"google.com", "uniswap.org"} <= ops.known_real_sites()
    assert ops.number_guesses("claim-09.example") == ["claim-10.example", "claim-11.example", "claim-12.example"]
    assert ops.number_guesses("claim.example") == []
    assert ops.suffix_guesses("claim.example", ["com", "example"]) == ["claim.com"]
    listing = '["www.a.evil.example", "fine.example/x"]'
    assert ops.listed_among(listing, {"evil.example", "other.example"}) == {"evil.example"}
