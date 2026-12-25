"""Novelty graded against a public baseline, and round logs that recompute to the same weights."""

from __future__ import annotations

from dataclasses import replace
from functools import partial
import hashlib
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import threading

import pytest

from scripts.ops.publish_rounds import public_log, publish
from subnet.asymmetric_consensus import AsymmetricConsensusOutcome
import subnet.asymmetric_consensus as asymmetric_mod
from subnet.discovery_baseline import (
    DiscoveryBaseline,
    PUBLIC_BLOCKLISTS,
    build_snapshot,
    grade_finding,
    normalize_domain,
    parse_blocklist,
)
from subnet.reward import MinerObservation
from subnet.round_log import ROUND_LOG_SCHEMA, recompute_weights
from subnet.target_feed import CHAIN_LIST, THREAT_FEEDS, TargetFeed
from subnet.validator import BaseValidator

ROOT = Path(__file__).resolve().parents[3]
CLEAN_HTML = "<html><body><h1>Recipes</h1><p>Soup of the day.</p></body></html>"
DRAINER_HTML = (
    "<html><body><button onclick=\"ethereum.request({method:'eth_sendTransaction',"
    "params:[{data:'0x30f28b7a'}]})\">Claim</button>"
    "<script>ethereum.request({method:'eth_signTypedData_v4',params:[a,"
    "{primaryType:'PermitBatchTransferFrom',domain:{name:'Permit2'}}]})</script></body></html>"
)


def _round(
    val: BaseValidator,
    url: str,
    answers: dict[int, dict],
    *,
    baseline_html: str | None = CLEAN_HTML,
    task_type: str = "live_probe",
    active_uids: list[int] | None = None,
) -> dict[int, float]:
    """Run one epoch where each miner's observation is given directly."""
    responses, by_task = [], {}
    for uid, spec in answers.items():
        payload = {"baseline_html": baseline_html} if baseline_html is not None else {}
        syn = val.build_challenge(url, task_type=task_type, miner_uid=uid, payload=payload)
        syn = replace(syn, miner_uid=uid, status_class=spec["verdict"])
        by_task[syn.task_id] = MinerObservation(
            uid=uid,
            correctness=spec.get("correctness", 0.9),
            ip_prefix_hash=spec["prefix"],
            region="APAC-ID",
            asn_tier=spec.get("tier", "residential"),
            canary_passed=spec.get("canary_passed", True),
            false_positive=spec.get("false_positive", False),
            structural_dom_hash=spec["verdict"],
        )
        responses.append(syn)
    return val.evaluate_step(
        responses, scorer_fn=lambda r: by_task[r.task_id], active_uids=active_uids, sync_sqlite=False
    )


def _novelty(val: BaseValidator) -> dict[int, float]:
    return {o.uid: o.discovery_novelty for o in val.last_step_observations}


def test_blocklist_formats_and_parent_domain_match() -> None:
    assert parse_blocklist('["https://Evil.Example/Claim/", "evil.example", 7]') == ["evil.example", "evil.example/Claim"]
    assert parse_blocklist('{"fuzzylist": ["metamask.io"], "blacklist": ["bad.example"]}') == ["bad.example"]
    assert parse_blocklist("# comment\nbad.example\n\nhttp://two.example/x\n") == ["bad.example", "two.example/x"]
    assert normalize_domain("localhost") == ""

    baseline = DiscoveryBaseline.from_domains(["bad.example"])
    assert baseline.is_listed("https://app.bad.example/claim")
    assert not baseline.is_listed("https://notbad.example/")
    # One bad page on a shared host must not mark every site on that host as known.
    shared = DiscoveryBaseline.from_domains(["sites.google.com", "r2.dev", "sites.google.com/view/fake-wallet"])
    assert shared.is_listed("https://sites.google.com/view/fake-wallet/home")
    assert not shared.is_listed("https://sites.google.com/view/other")
    assert not shared.is_listed("https://pub-1.r2.dev/index.html")
    # The digest identifies the content, not the input order.
    assert (
        DiscoveryBaseline.from_domains(["b.example", "a.example"]).sha256
        == DiscoveryBaseline.from_domains(["a.example", "b.example", "a.example"]).sha256
    )


def test_snapshot_build_and_load(tmp_path: Path) -> None:
    bodies = {PUBLIC_BLOCKLISTS[0][1]: b'{"blacklist": ["a.example"]}', PUBLIC_BLOCKLISTS[1][1]: b'["b.example"]'}
    snapshot = build_snapshot(PUBLIC_BLOCKLISTS, bodies.__getitem__)
    path = tmp_path / "blocklist.json"
    path.write_text(json.dumps(snapshot), encoding="utf-8")
    loaded = DiscoveryBaseline.load(path)
    assert loaded.sha256 == snapshot["domains_sha256"]
    assert loaded.fetched_at == snapshot["fetched_at"]
    assert loaded.domains == {"a.example", "b.example"}

    with pytest.raises(ValueError, match="no domains"):
        build_snapshot(PUBLIC_BLOCKLISTS, lambda _url: b"[]")

    # The same lists feed ordinary rounds with real sites. Only a certain answer is graded.
    lure = "<title>MetaMask airdrop</title><p>Claim your airdrop, connect wallet now.</p>" + "<p>text</p>" * 30
    plain = "<title>Weather</title><p>Sunny.</p>" + "<p>text</p>" * 30
    pages = {
        "https://metamask-gift.example/": (200, lure),
        "https://emptied.example/": (200, plain),
        "https://dead.example/": (404, lure),
        "https://chain.example/": (200, plain),
        "https://listed-chain.example/": (200, plain),
        "https://live-listed.example/": (200, plain),
    }
    chains = [{"infoURL": "https://chain.example/docs"}, {"infoURL": "https://listed-chain.example"}, {"name": "x"}]
    chains.append({"infoURL": "https://live-listed.example"})  # only today's list names it, not the snapshot
    lists = {
        THREAT_FEEDS[0][1]: b'{"blacklist": ["dead.example", "metamask-gift.example"]}',
        THREAT_FEEDS[1][1]: b'["emptied.example", "live-listed.example"]',
        CHAIN_LIST: json.dumps(chains).encode(),
    }

    def fetch(url: str, **_kw: object) -> tuple[int, str, str, list[str], None]:
        status, html = pages.get(url, (0, ""))
        return status, html, "", [], None

    known = DiscoveryBaseline.from_domains(["listed-chain.example"])
    feed = TargetFeed(blocklist=known, download=lists.__getitem__, fetch=fetch)
    drawn = {(t.url, t.truth) for t in (feed.draw() for _ in range(400)) if t}
    # A listed page with a certain answer wins over listed pages the analyzer finds nothing on.
    assert drawn == {("https://metamask-gift.example/", "phishing_risk"), ("https://chain.example/", "clean")}
    pages["https://metamask-gift.example/"] = (404, lure)
    drawn = {(t.url, t.truth) for t in (feed.draw() for _ in range(400)) if t}
    assert drawn == {
        ("https://emptied.example/", None),
        ("https://live-listed.example/", None),
        ("https://chain.example/", "clean"),
    }
    # Without any download the round still gets an answer: nothing to draw, never an exception.
    assert TargetFeed(download=lambda _url: b"broken", fetch=lambda *_a, **_k: (0, "", "", [], "down")).draw() is None
    # A missing threat list means nobody can call a real site clean.
    partial = {**lists, THREAT_FEEDS[1][1]: b"broken"}
    feed = TargetFeed(download=partial.__getitem__, fetch=fetch)
    assert "clean" not in {t.truth for t in (feed.draw() for _ in range(100)) if t}
    # Dead sites cost at most the time budget plus the batch that was running.
    now = [0.0]

    def slow(*_a: object, **_k: object) -> tuple[int, str, str, list[str], str]:
        now[0] += 5.0
        return 0, "", "", [], "timeout"

    assert TargetFeed(download=lists.__getitem__, fetch=slow, clock=lambda: now[0]).draw() is None
    assert now[0] <= 60.0 + 8 * 5.0


def test_grades_only_ever_add_to_the_neutral_score() -> None:
    base = dict(accuses_target=True, credited=True, corroborated=True, listed=False, datacenter_sees_it=False)
    assert grade_finding(**base) == ("exclusive", 1.0)
    assert grade_finding(**{**base, "datacenter_sees_it": True}) == ("novel", 0.75)
    assert grade_finding(**{**base, "datacenter_sees_it": None}) == ("novel", 0.75)
    assert grade_finding(**{**base, "listed": True}) == ("listed", 0.5)
    assert grade_finding(**{**base, "corroborated": False}) == ("uncorroborated", 0.5)
    assert grade_finding(**{**base, "accuses_target": False}) == ("none", 0.5)
    assert grade_finding(**{**base, "credited": False}) == ("none", 0.5)


def test_validator_pays_more_for_findings_missing_from_public_baseline() -> None:
    accuse = {
        1: {"verdict": "cloaked_malicious", "prefix": "aa"},
        2: {"verdict": "cloaked_malicious", "prefix": "bb"},
    }
    baseline = DiscoveryBaseline.from_domains(["listed.example"])

    def run(url: str, answers: dict[int, dict] = accuse, **kwargs) -> tuple[dict[int, float], dict[int, float]]:
        val = BaseValidator(require_signature=False, discovery_baseline=baseline)
        _round(val, url, answers, **kwargs)
        return _novelty(val), dict(val.ema_scores)

    fresh, fresh_ema = run("https://fresh.example/claim")
    listed, listed_ema = run("https://listed.example/claim")
    visible, _ = run("https://fresh.example/claim", baseline_html=DRAINER_HTML)
    unfetched, _ = run("https://fresh.example/claim", baseline_html=None)
    assert fresh == {1: 1.0, 2: 1.0}
    assert listed == {1: 0.5, 2: 0.5}
    assert visible == {1: 0.75, 2: 0.75}
    assert unfetched == {1: 0.75, 2: 0.75}
    assert fresh_ema[1] > listed_ema[1]

    # Two hotkeys behind one /24 do not corroborate each other.
    same_net = {uid: {**spec, "prefix": "aa"} for uid, spec in accuse.items()}
    assert run("https://fresh.example/claim", same_net)[0] == {1: 0.5, 2: 0.5}
    # A canary is the validator's own page, and a rejected accusation is not a discovery.
    assert run("https://fresh.example/claim", task_type="canary")[0] == {1: 0.5, 2: 0.5}
    wrong = {uid: {**spec, "false_positive": True} for uid, spec in accuse.items()}
    assert run("https://fresh.example/claim", wrong)[0] == {1: 0.5, 2: 0.5}


def test_novelty_stays_neutral_without_a_baseline() -> None:
    val = BaseValidator(require_signature=False)
    _round(
        val,
        "https://fresh.example/",
        {
            1: {"verdict": "cloaked_malicious", "prefix": "aa"},
            2: {"verdict": "cloaked_malicious", "prefix": "bb"},
        },
    )
    assert _novelty(val) == {1: 0.5, 2: 0.5}


def test_round_logs_recompute_to_the_published_weights(tmp_path: Path) -> None:
    val = BaseValidator(
        require_signature=False,
        reserve_burn_uid=0,
        discovery_baseline=DiscoveryBaseline.from_domains(["listed.example"]),
        round_log_dir=tmp_path,
    )
    active = [0, 1, 2, 3, 4]
    clean, bad = "clean", "cloaked_malicious"
    rounds = [
        ("https://one.example/", {1: {"verdict": bad, "prefix": "secret-prefix"}, 2: {"verdict": bad, "prefix": "bb"}}),
        ("https://two.example/", {1: {"verdict": clean, "prefix": "secret-prefix"}, 3: {"verdict": clean, "prefix": "cc", "tier": "datacenter"}}),
        ("https://three.example/", {2: {"verdict": clean, "prefix": "bb", "canary_passed": False}, 3: {"verdict": clean, "prefix": "cc"}}),
    ]
    for url, answers in rounds:
        _round(val, url, answers, active_uids=active)
    # UID 4 leaves the metagraph; UID 9 joins late.
    _round(val, "https://four.example/", {9: {"verdict": clean, "prefix": "dd"}}, active_uids=[0, 1, 2, 3, 9])

    paths = sorted(tmp_path.glob("epoch-*.json"))
    assert [p.name for p in paths] == [f"epoch-{n:06d}.json" for n in range(1, 5)]
    for path in paths:
        text = path.read_text(encoding="utf-8")
        log = json.loads(text)
        assert recompute_weights(log) == {int(k): v for k, v in log["weights"].items()}
        assert "secret-prefix" not in text
        # Version 3 names the known answer of each row; a round with no graded real page has none.
        assert log["schema"] == ROUND_LOG_SCHEMA and all(row["known_truth"] is None for row in log["observations"])
        assert ".example" not in text
    assert json.loads(paths[-1].read_text(encoding="utf-8"))["weights"] == {
        str(k): v for k, v in val.weights.items()
    }
    assert json.loads(paths[0].read_text(encoding="utf-8"))["observations"][0]["discovery"] == "exclusive"

    cmd = [sys.executable, "-m", "scripts.ops.recompute_round"]
    ok = subprocess.run([*cmd, *map(str, paths)], cwd=ROOT, capture_output=True, text=True)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert ok.stdout.strip().endswith("MATCH")

    _check_public_folder(paths, tmp_path / "public", cmd)

    # A validator that publishes weights its own evidence does not support is caught.
    forged = json.loads(paths[0].read_text(encoding="utf-8"))
    forged["weights"]["1"], forged["weights"]["2"] = 1.0, 0.0
    paths[0].write_text(json.dumps(forged), encoding="utf-8")
    bad_run = subprocess.run([*cmd, str(paths[0])], cwd=ROOT, capture_output=True, text=True)
    assert bad_run.returncode == 1
    assert "MISMATCH" in bad_run.stdout


def _check_public_folder(paths: list[Path], out: Path, cmd: list[str]) -> None:
    """Publish the logs, serve them and check them from the outside."""
    source = paths[0].parent
    assert publish(source, out) == [] and not list(out.glob("epoch-*"))  # Weights still sealed.
    for path in paths[:3]:
        os.utime(path, (0, 0))
    assert publish(source, out) == []
    index = json.loads((out / "index.json").read_text(encoding="utf-8"))
    assert [r["epoch"] for r in index["rounds"]] == [1, 2, 3]
    assert all(r["recomputes"] for r in index["rounds"])
    for entry in index["rounds"]:
        assert hashlib.sha256((out / entry["file"]).read_bytes()).hexdigest() == entry["sha256"]

    server = ThreadingHTTPServer(("127.0.0.1", 0), partial(SimpleHTTPRequestHandler, directory=str(out)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        site = [*cmd, "--from", f"http://127.0.0.1:{server.server_port}"]
        ok = subprocess.run(site, cwd=ROOT, capture_output=True, text=True)
        assert ok.returncode == 0, ok.stdout + ok.stderr
        assert "3 rounds, epochs 1 to 3, missing: none" in ok.stdout
        (out / "epoch-000002.json").write_bytes((out / "epoch-000002.json").read_bytes() + b"\n")
        changed = subprocess.run(site, cwd=ROOT, capture_output=True, text=True)
        assert changed.returncode == 1 and "SHA-256" in changed.stdout
    finally:
        server.shutdown()
        server.server_close()

    log = json.loads(paths[0].read_text(encoding="utf-8"))
    # Nothing a reader could hash a known site against, and equal hashes stay equal.
    first, second = log["observations"]
    first["dom_hash"], second["dom_hash"], first["baseline_dom_hash"] = "aa" * 32, "aa" * 32, "bb" * 32
    shown = public_log(log)["observations"]
    assert shown[0]["dom_hash"] == shown[1]["dom_hash"] != shown[0]["baseline_dom_hash"]
    assert "aa" * 32 not in json.dumps(shown) and "target_sha256" not in shown[0]
    log["submission"] = {"status": "error: no route to 10.0.0.4"}
    assert public_log(log)["submission"] == {"status": "error"}
    log["observations"][0]["ip_prefix_hash"] = "secret-prefix"
    with pytest.raises(ValueError, match="not redacted"):
        public_log(log)
    # A blank prefix (the attack-test miner has one) publishes as unknown and keeps the same weights.
    log["observations"][0]["ip_prefix_hash"] = ""
    assert public_log(log)["observations"][0]["ip_prefix_hash"] is None
    # Whitespace is a different prefix to scoring, so it is not rewritten and the round is refused, not changed.
    log["observations"][0]["ip_prefix_hash"] = " "
    with pytest.raises(ValueError, match="not redacted"):
        public_log(log)
    with pytest.raises(ValueError, match="unknown fields"):
        public_log({**log, "observations": [], "miner_host": "x"})
    with pytest.raises(ValueError, match="submission.relay"):
        public_log({**log, "observations": [], "submission": {"status": "ok", "relay": "10.0.0.4"}})


def test_round_log_covers_asymmetric_consensus_overrides(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    val = BaseValidator(require_signature=False, round_log_dir=tmp_path)
    monkeypatch.setattr(val, "tlsn_witness_verified", lambda _resp: True)
    monkeypatch.setattr(val, "rtt_verdict_passed", lambda _uid, _resp: True)
    monkeypatch.setattr(
        asymmetric_mod,
        "evaluate_asymmetric_consensus",
        lambda _reports: AsymmetricConsensusOutcome(
            threat_convicted=True,
            convicted_regions=["APAC-ID"],
            verified_witness_uids=[1],
            slashed_liar_uids=[2],
            raw_scores={1: 0.97, 2: 0.0},
            normalized_weights={},
            u16_weights={},
            u16_sum=0,
        ),
    )
    answers = {
        1: {"verdict": "cloaked_malicious", "prefix": "aa"},
        2: {"verdict": "clean", "prefix": "bb"},
    }
    for url in ("https://one.example/", "https://two.example/"):
        _round(val, url, answers, active_uids=[1, 2])
    for path in tmp_path.glob("epoch-*.json"):
        log = json.loads(path.read_text(encoding="utf-8"))
        assert log["raw_overrides"] == {"1": 0.97, "2": 0.0}
        assert recompute_weights(log) == {int(k): v for k, v in log["weights"].items()}


def test_round_log_records_the_onchain_submission(tmp_path: Path) -> None:
    val = BaseValidator(require_signature=False, round_log_dir=tmp_path)
    val.record_round_submission()  # Nothing scored yet: no file, no error.
    assert not list(tmp_path.iterdir())
    _round(val, "https://one.example/", {1: {"verdict": "clean", "prefix": "aa"}})
    val.runtime_metadata.update(
        last_weight_tx_status="crv3_committed",
        last_weight_extrinsic_hash="8664293-0009",
        last_weight_reveal_round=77,
        last_weight_version_key=2010,
    )
    val.record_round_submission()
    log = json.loads((tmp_path / "epoch-000001.json").read_text(encoding="utf-8"))
    assert log["submission"] == {
        "status": "crv3_committed",
        "extrinsic": "8664293-0009",
        "version_key": 2010,
        "reveal_round": 77,
    }
    # A round that submitted nothing must not inherit the previous round's extrinsic.
    val.runtime_metadata["last_weight_tx_status"] = "skipped_zero_weights"
    val.record_round_submission()
    log = json.loads((tmp_path / "epoch-000001.json").read_text(encoding="utf-8"))
    assert log["submission"] == {"status": "skipped_zero_weights"}
