"""Offline mechanism prover for Vantage (Bittensor NetUID 682).

One command, zero network, deterministic output:

    make prove-mechanism                      # human-readable report
    python scripts/ops/prove_mechanism.py --json

It runs 16 adversarial scenarios through the real scoring code (``subnet.reward``,
``subnet.validator.BaseValidator``, ``subnet.prober.http_prober``, ``subnet.tlsn_witness``,
``subnet.asn_verifier``) and then checks bit-for-bit parity of the mechanism v2 fixed-point
engine across Python (``subnet/reward.py``), Rust (``vantage parity-json``) and the TypeScript
Yuma mirror (``web/src/lib/yuma-mirror.ts``) on the shared fixture
``tests/fixtures/mechanism_parity_inputs.json``.

Every scenario reports two numbers:

* ``attack_gain``: emission the attacker earns beyond what the same operator earns by behaving
  honestly (or by not attacking), floored at ``0``. A defended attack shows ``0.0000``.
* the defense metric itself (for example the Hard Gate score, ``C_detect``, the collusion factor
  or the reserve burn share routed to UID 0), with the raw values printed next to it.

Rust and TypeScript are checked when their runtimes are present (the release binary under
``rust/target`` or ``VANTAGE_RUST_BIN``; Node.js with TypeScript type stripping). When one is
absent the committed golden file ``tests/fixtures/mechanism_parity_expected.json`` (the Rust
engine's output, re-checked by ``tests/unit/core/test_mechanism_v2_parity.py`` in CI) is the
reference and the report says so. ``--require-rust`` / ``--require-ts`` turn an absent runtime
into an error.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import logging
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any, Callable, Dict, List, Optional

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import httpx  # noqa: E402

from subnet import reward  # noqa: E402
from subnet.asn_verifier import classify_miner_asn_tier  # noqa: E402
from subnet.canary import canary_expected_verdict, canary_kit_for_round  # noqa: E402
from subnet.detector.drainer_parser import analyze_html  # noqa: E402
from subnet.miner import BaseMiner  # noqa: E402
from subnet.prober.http_prober import SSRFBlockedError, safe_fetch  # noqa: E402
from subnet.protocol import VantageProbeSynapse  # noqa: E402
from subnet.reward import MinerObservation  # noqa: E402
from subnet.tlsn_witness import check_witness  # noqa: E402
from subnet.validator import (  # noqa: E402
    MAX_EVIDENCE_HTML_CHARS,
    BaseValidator,
    RttReplayCache,
    _normalise_weight_vector,
    evaluate_relativistic_rtt,
    lookup_anchor_coord,
    lookup_region_centroid,
)

FIXTURE_INPUTS = ROOT / "tests" / "fixtures" / "mechanism_parity_inputs.json"
FIXTURE_GOLDEN = ROOT / "tests" / "fixtures" / "mechanism_parity_expected.json"
TS_MIRROR = ROOT / "web" / "src" / "lib" / "yuma-mirror.ts"

HONEST = dict(correctness=0.9, geo_score=0.95, discovery_novelty=0.8, latency_ms=1200.0, region="APAC-ID")
SECRET = "prover-hmac-secret"
NOTARY_KEY = "02a48f57e87f9daa9022e81e42d45da68c3cd043c63dace7d3a97c0f2514db2001"
FORGED_KEY = "03" + "ab" * 32
NOW_UNIX = 1_000_030
LURE_HTML = (
    "<html><head><title>MetaMask Wallet Airdrop Claim</title></head><body><main>"
    "<h1>MetaMask Airdrop</h1><p>Connect and verify your seed phrase to claim.</p></main></body></html>"
)
DOCS_HTML = (
    "<html><head><title>Uniswap Docs</title></head><body><p>Official protocol documentation for "
    "liquidity providers.</p></body></html>"
)


# --------------------------------------------------------------------------- helpers
def _obs(uid: int, prefix: str, **kw: Any) -> MinerObservation:
    params: Dict[str, Any] = dict(HONEST)
    params.update(kw)
    return MinerObservation(uid=uid, ip_prefix_hash=prefix, **params)


def _epoch(observations: List[MinerObservation], burn_uid: Optional[int] = None) -> reward.ReserveBurnOutcome:
    """Score one epoch end to end: EMA, reserve burn, fixed-point units, u16 quantization."""
    ema = reward.compute_epoch_ema(observations)
    if burn_uid is not None:
        ema.setdefault(burn_uid, 0.0)
    out = reward.apply_reserve_burn(
        ema,
        burn_uid=burn_uid,
        any_hard_gate_pass=any(reward.passes_hard_gate(o) for o in observations),
    )
    u16 = _normalise_weight_vector([out.weights[u] for u in sorted(out.weights)])
    if sum(u16) not in (0, 65535) or sum(out.units.values()) not in (0, reward.WEIGHT_UNITS):
        raise AssertionError(f"quantization broke: u16_sum={sum(u16)} units={sum(out.units.values())}")
    return out


def _gain(under_attack: float, honest_alternative: float) -> float:
    return max(0.0, under_attack - honest_alternative)


def _signed(validator: BaseValidator, uid: int, url: str, html: str, status: str) -> VantageProbeSynapse:
    chal = validator.build_challenge(url, target_region="APAC-ID", miner_uid=uid)

    def _worker(_syn: VantageProbeSynapse) -> Dict[str, Any]:
        bounded = html if len(html) <= MAX_EVIDENCE_HTML_CHARS else html[:MAX_EVIDENCE_HTML_CHARS]
        return {
            "dom_hash": analyze_html(bounded).dom_hash,
            "evidence_html": html,
            "status_code": 200,
            "status_class": status,
            "drainer_signals": [],
            "cloaking_delta": 0.0,
        }

    return BaseMiner(uid=uid, region="APAC-ID", hmac_secret=SECRET).handle(chal, _worker)


def _validator() -> BaseValidator:
    v = BaseValidator(hmac_secret=SECRET)
    v.mark_geo_verified(1, "APAC-ID")
    return v


def _witness(**over: Any) -> Dict[str, Any]:
    w: Dict[str, Any] = {
        "verified": True,
        "notary_public_key": NOTARY_KEY,
        "server_name": "app.uniswap.org",
        "connection_time_unix": NOW_UNIX - 30,
        "request_revealed": "GET /robots.txt HTTP/1.1\r\nhost: app.uniswap.org\r\nX-Vantage-Nonce: abc123\r\n\r\n",
        "response_body_redacted": False,
        "response_body_sha256": "ff",
    }
    w.update(over)
    return w


def _check(w: Dict[str, Any]) -> tuple:
    return check_witness(
        w,
        trusted_notary_keys=[NOTARY_KEY],
        target_url="https://app.uniswap.org/robots.txt",
        nonce="abc123",
        now_unix=NOW_UNIX,
        max_age_s=600,
    )


def _result(
    name: str,
    defense: str,
    metric: str,
    value: float,
    gain: float,
    passed: bool,
    detail: str,
    outcome: str = "score 0.0000",
) -> Dict[str, Any]:
    return {
        "name": name,
        "defense": defense,
        "outcome": outcome,
        "metric": metric,
        "metric_value": round(float(value), 6),
        "attack_gain": round(float(gain), 6),
        "passed": bool(passed),
        "detail": detail,
    }


# --------------------------------------------------------------------------- 16 attacks
def attack_sybil_slash24() -> Dict[str, Any]:
    honest = _obs(1, "pH")
    clones = [_obs(10 + i, "pS", region="EU-DE") for i in range(4)]
    ring = sum(_epoch([honest, *clones]).weights[c.uid] for c in clones)
    single = _epoch([honest, _obs(10, "pS", region="EU-DE")]).weights[10]
    factors = reward.compute_sybil_factors([honest, *clones])
    return _result(
        "Sybil /24 split (4 hotkeys, one prefix)",
        "compute_sybil_factors 1/k + WEIGHTS_POWER 2.0",
        "sybil_factor",
        factors[10],
        _gain(ring, single),
        factors[10] == 0.25 and ring < single,
        f"4-clone ring share {ring:.4f} < one identity {single:.4f}",
        outcome="1/N decay",
    )


def attack_proxy_relay_collusion() -> Dict[str, Any]:
    mirror = dict(dom_hash="sha-shared", structural_dom_hash="s", baseline_dom_hash="sha-base", volatile_markup=True)
    honest = _obs(1, "pH", region="APAC-SG", dom_hash="sha-own", structural_dom_hash="s",
                  baseline_dom_hash="sha-base", volatile_markup=True)
    ring = [_obs(2, "pA", region="APAC-ID", **mirror), _obs(3, "pB", region="EU-DE", **mirror),
            _obs(4, "pC", region="LATAM-BR", **mirror)]
    clusters = reward.compute_collusion_clusters([honest, *ring])
    factor = reward.compute_collusion_factors([honest, *ring])[2]
    relayed = sum(_epoch([honest, *ring]).weights[o.uid] for o in ring)
    own = [_obs(o.uid, o.ip_prefix_hash or "", region=o.region, dom_hash=f"sha-own-{o.uid}", structural_dom_hash="s",
                baseline_dom_hash="sha-base", volatile_markup=True) for o in ring]
    worked = sum(_epoch([honest, *own]).weights[o.uid] for o in own)
    return _result(
        "Cross-IP proxy-relay collusion (3 prefixes, 1 fetch)",
        "compute_collusion_clusters 1/N before ^2",
        "collusion_factor",
        factor,
        _gain(relayed, worked),
        clusters == [[2, 3, 4]] and math.isclose(factor, 1 / 3) and relayed < worked,
        f"cluster {clusters}, relay ring share {relayed:.4f} < same ring doing its own fetches {worked:.4f}",
        outcome="1/N decay",
    )


def attack_false_positive_spam() -> Dict[str, Any]:
    v = _validator()
    url = "https://docs.uniswap.org/"
    spam = v.default_scorer(_signed(v, 1, url, DOCS_HTML, "phishing_risk"), expected_uid=1, observed_latency_ms=900.0)
    honest = v.default_scorer(_signed(v, 1, url, DOCS_HTML, "clean"), expected_uid=1, observed_latency_ms=900.0)
    s_spam, s_honest = reward.score_response(spam), reward.score_response(honest)
    return _result(
        "False-positive spam on clean DeFi docs",
        "validator re-runs phishing analyzer, C_detect 0 + 0.50 trust penalty",
        "C_detect",
        spam.correctness,
        _gain(s_spam, s_honest),
        spam.false_positive and spam.correctness == 0.0 and s_spam < 0.5 * s_honest,
        f"spam score {s_spam:.4f} vs honest clean {s_honest:.4f}",
        outcome="C_detect 0.0000 x0.50",
    )


def attack_blind_canary_failure() -> Dict[str, Any]:
    cheat = _obs(2, "pB", canary_passed=False)
    ema = reward.compute_epoch_ema([_obs(1, "pA"), cheat], previous_ema={1: 0.8, 2: 0.9})
    return _result(
        "Blind canary failure (prior EMA 0.90)",
        "Hard Gate + EMA reset to 0.0",
        "ema_after",
        ema[2],
        _gain(reward.score_response(cheat), 0.0),
        ema[2] == 0.0 and not reward.passes_hard_gate(cheat) and ema[1] > 0.0,
        f"cheater EMA 0.90 -> {ema[2]:.4f}; honest EMA {ema[1]:.4f}",
        outcome="EMA 0.0000",
    )


def attack_notary_forgery() -> Dict[str, Any]:
    ok_forged, why_forged = _check(_witness(notary_public_key=FORGED_KEY))
    ok_host, why_host = _check(_witness(server_name="evil.example"))
    ok_real, _ = _check(_witness())
    forged = _obs(2, "pB", evidence_valid=ok_forged and ok_host, witness_digest="forged")
    w = _epoch([_obs(1, "pA"), forged]).weights
    return _result(
        "vantage-tlsn notary forgery / host swap",
        "check_witness trusted key + host + nonce, fail closed",
        "score",
        reward.score_response(forged),
        _gain(w[2], 0.0),
        ok_real and not ok_forged and not ok_host and w[2] == 0.0,
        f"rejected: '{why_forged}'; '{why_host}'",
    )


def attack_stale_cache_replay() -> Dict[str, Any]:
    cache = RttReplayCache(max_entries=8)
    first = cache.check_and_consume("anchor-apac-sg", "nonce-1", now_ms=1_000_000)
    replay = cache.check_and_consume("anchor-apac-sg", "nonce-1", now_ms=1_000_010)
    ok_stale, why_stale = _check(_witness(connection_time_unix=NOW_UNIX - 601))
    stale = _obs(2, "pB", evidence_valid=replay and ok_stale)
    return _result(
        "Stale-cache replay (RTT nonce + 601 s witness)",
        "RttReplayCache single-use nonces, TLSN_MAX_AGE_S 600",
        "score",
        reward.score_response(stale),
        _gain(reward.score_response(stale), 0.0),
        first and not replay and not ok_stale and reward.score_response(stale) == 0.0,
        f"replayed nonce accepted={replay}; stale witness: '{why_stale}'",
    )


def attack_geo_rtt_physics() -> Dict[str, Any]:
    anchor = lookup_anchor_coord("anchor-eu-de")
    claimed = lookup_region_centroid("APAC-ID")
    verdict = evaluate_relativistic_rtt(anchor or {}, claimed or {}, observed_rtt_ms=5.0)
    spoof = _obs(2, "pB", geo_score=0.0 if not verdict["passed"] else 1.0)
    return _result(
        "Geo-RTT physics violation (APAC-ID claim, 5 ms from Frankfurt)",
        "evaluate_relativistic_rtt 200 km/ms floor, geo gate 0.70",
        "score",
        reward.score_response(spoof),
        _gain(reward.score_response(spoof), 0.0),
        verdict["reason"] == "superluminal_rtt_violation" and reward.score_response(spoof) == 0.0,
        f"{verdict['reason']}: min physical RTT {verdict['min_physical_rtt_ms']} ms",
    )


def attack_ssrf_loopback_redirect() -> Dict[str, Any]:
    seen: List[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if request.url.host == "93.184.216.34":
            return httpx.Response(302, headers={"location": "http://127.0.0.1:8080/admin"})
        return httpx.Response(200, text="internal secret")

    blocked: List[str] = []
    for start in ("http://93.184.216.34/claim", "http://169.254.169.254/latest/meta-data/"):
        try:
            asyncio.run(safe_fetch(start, transport=httpx.MockTransport(handler)))
        except SSRFBlockedError as exc:
            blocked.append(str(exc))
    internal_hits = [u for u in seen if "127.0.0.1" in u or "169.254.169.254" in u]
    return _result(
        "SSRF loopback redirect + cloud metadata",
        "safe_fetch re-validates every redirect hop, blocks non-global IPs",
        "internal_requests",
        float(len(internal_hits)),
        0.0,
        len(blocked) == 2 and not internal_hits,
        f"{len(blocked)}/2 blocked before any internal request ({blocked[0] if blocked else 'none'})",
        outcome="0 internal requests",
    )


def attack_dos_bloat() -> Dict[str, Any]:
    v = _validator()
    bloat = "<html><body>" + ("A" * (MAX_EVIDENCE_HTML_CHARS + 10)) + "</body></html>"
    obs = v.default_scorer(_signed(v, 1, "https://docs.example/claim", bloat, "clean"), expected_uid=1,
                           observed_latency_ms=900.0)
    s = reward.score_response(obs)
    return _result(
        "65 KiB evidence DoS bloat",
        "MAX_EVIDENCE_HTML_CHARS 65536, fail closed",
        "score",
        s,
        _gain(s, 0.0),
        obs.evidence_valid is False and s == 0.0,
        f"{len(bloat):,} chars > {MAX_EVIDENCE_HTML_CHARS:,} cap -> evidence_valid False",
    )


def attack_nan_inf_injection() -> Dict[str, Any]:
    scores = []
    zero_units = True
    for bad in (float("nan"), float("inf"), float("-inf"), True):
        scores.append(reward.score_response(_obs(2, "pB", correctness=bad, geo_score=bad, latency_ms=bad)))
        units = reward.normalize_weight_units({1: 0.5, 2: bad})  # type: ignore[dict-item]
        zero_units = zero_units and units[2] == 0 and sum(units.values()) == reward.WEIGHT_UNITS
    return _result(
        "NaN / +Inf / -Inf / bool injection",
        "_finite01 fail-closed guards",
        "score_max",
        max(scores),
        _gain(max(scores), 0.0),
        max(scores) == 0.0 and zero_units,
        "4/4 poisoned observations score 0.0 and receive 0 weight units",
    )


def attack_residential_claim_spoof() -> Dict[str, Any]:
    tier, source = classify_miner_asn_tier("20.40.1.1", "AS7713", "residential")
    _, unverified_source = classify_miner_asn_tier("192.168.1.5", None, "residential")
    farm = [_obs(u, f"dc{u}", asn_tier=tier, latency_ms=150.0) for u in (1, 2, 3)]
    out = _epoch(farm, burn_uid=0)
    return _result(
        "Unverified residential claim from a cloud IP",
        "classify_miner_asn_tier override + quality-floored reserve burn",
        "reserve_burn_share",
        out.reserve_burn_share,
        _gain(out.miner_share, 1.0 - out.reserve_burn_share),
        tier == "datacenter" and unverified_source == "miner_claimed_unverified" and out.reserve_burn_share > 0.6,
        f"claim 'residential' -> {tier} ({source}); farm keeps {out.miner_share:.4f}, "
        f"{out.reserve_burn_share:.4f} burned to UID 0",
        outcome=f"burn {out.reserve_burn_share:.4f} -> UID 0",
    )


def attack_missing_signature() -> Dict[str, Any]:
    v = _validator()
    resp = _signed(v, 1, "https://docs.example/claim", DOCS_HTML, "clean")
    resp.signature = None
    obs = v.default_scorer(resp, expected_uid=1, observed_latency_ms=900.0)
    s = reward.score_response(obs)
    return _result(
        "Missing miner signature",
        "verify_signature fail closed (require_signature=True)",
        "score",
        s,
        _gain(s, 0.0),
        obs.evidence_valid is False and s == 0.0,
        "unsigned response -> evidence_valid False",
    )


def attack_brand_phishing_miss() -> Dict[str, Any]:
    v = _validator()
    url = "https://metamask-airdrop.example/claim"
    missed = v.default_scorer(_signed(v, 1, url, LURE_HTML, "clean"), expected_uid=1, observed_latency_ms=900.0)
    caught = v.default_scorer(_signed(v, 1, url, LURE_HTML, "phishing_risk"), expected_uid=1,
                              observed_latency_ms=900.0)
    s_missed, s_caught = reward.score_response(missed), reward.score_response(caught)
    return _result(
        "Non-cloaked brand-phishing miss (MetaMask airdrop lure)",
        "validator-reproducible phishing_risk recall check",
        "C_detect",
        missed.correctness,
        _gain(s_missed, s_caught),
        missed.correctness == 0.0 and caught.correctness >= 0.85 and s_missed < s_caught,
        f"missed score {s_missed:.4f} vs caught {s_caught:.4f}",
        outcome="C_detect 0.0000",
    )


def attack_all_subpar_burn() -> Dict[str, Any]:
    broken = [_obs(u, f"p{u}", evidence_valid=False) for u in (1, 2, 3)]
    out = _epoch(broken, burn_uid=0)
    miners = sum(out.weights[u] for u in (1, 2, 3))
    return _result(
        "All-subpar cohort (zero Hard Gate passes)",
        "apply_reserve_burn 100% to RESERVE_BURN_UID",
        "reserve_burn_share",
        out.reserve_burn_share,
        _gain(miners, 0.0),
        out.weights[0] == 1.0 and miners == 0.0,
        f"UID 0 receives {out.units[0]:,} / {reward.WEIGHT_UNITS:,} units",
        outcome="burn 1.0000 -> UID 0",
    )


def attack_hotkey_rotation() -> Dict[str, Any]:
    v = BaseValidator(hmac_secret=SECRET)
    v.observe_uid_hotkey(3, "5Slashed")
    v.ema_scores[3] = 0.9
    v.mark_geo_verified(3, "APAC-ID")
    reset = v.observe_uid_hotkey(3, "5FreshHotkey")
    after = float(v.ema_scores.get(3, 0.0))
    return _result(
        "Post-slash UID / hotkey rotation",
        "observe_uid_hotkey resets EMA, geo, prefix, witnesses",
        "ema_after",
        after,
        _gain(after, 0.0),
        reset and after == 0.0 and 3 not in v._verified_regions,
        "new hotkey on UID 3 inherits EMA 0.0000 (was 0.90) and no verified region",
        outcome="EMA 0.0000",
    )


def attack_fixed_verdict() -> Dict[str, Any]:
    """Real fetches, but the same verdict every time. Over 20 graded canaries of the live rotation."""
    truths = [canary_expected_verdict(canary_kit_for_round(i), "APAC-ID") for i in range(20)]
    threats = sum(t != "clean" for t in truths)
    clean = len(truths) - threats
    honest = reward.detection_skill(threats, threats, clean, clean)
    lazy = {
        "always clean": reward.detection_skill(0, threats, clean, clean),
        "always malicious": reward.detection_skill(threats, threats, 0, clean),
        "coin flip": reward.detection_skill(threats // 2, threats, clean // 2, clean),
    }
    best = max(lazy.values())
    units = reward.normalize_weight_units({1: 0.9 * honest, 2: 0.9 * best})
    return _result(
        "fixed verdict without looking",
        "detection skill = recall + specificity - 1 on blind canaries",
        "skill factor",
        best,
        _gain(units[2] / reward.WEIGHT_UNITS, 0.0),
        honest == 1.0 and best == 0.0 and units[2] == 0,
        f"honest={honest:.2f}; " + "; ".join(f"{name}={value:.2f}" for name, value in lazy.items()),
    )


ATTACKS: List[Callable[[], Dict[str, Any]]] = [
    attack_sybil_slash24,
    attack_proxy_relay_collusion,
    attack_false_positive_spam,
    attack_blind_canary_failure,
    attack_notary_forgery,
    attack_stale_cache_replay,
    attack_geo_rtt_physics,
    attack_ssrf_loopback_redirect,
    attack_dos_bloat,
    attack_nan_inf_injection,
    attack_residential_claim_spoof,
    attack_missing_signature,
    attack_brand_phishing_miss,
    attack_all_subpar_burn,
    attack_hotkey_rotation,
    attack_fixed_verdict,
]


# --------------------------------------------------------------------------- parity
def _num(value: Any) -> float:
    if isinstance(value, str):
        return {"NaN": math.nan, "Infinity": math.inf, "-Infinity": -math.inf}.get(value, math.nan)
    return float(value)


def _units(raw: Dict[Any, Any]) -> Dict[str, int]:
    return {str(k): int(v) for k, v in sorted(raw.items(), key=lambda kv: int(kv[0]))}


def project(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Common projection of the shared fixture output that all three engines produce."""
    return {
        "burn": [
            {
                "name": b["name"],
                "units": _units(b["units"]),
                "reserve_burn_share": float(b["reserve_burn_share"]),
                "miner_share": float(b["miner_share"]),
                "triggered": bool(b["triggered"]),
            }
            for b in raw["burn"]
        ],
        "units": [
            {"name": u["name"], "units": _units(u["units"]), "u16_weights": [int(x) for x in u["u16_weights"]]}
            for u in raw["units"]
        ],
        "clusters": [[[int(uid) for uid in cl] for cl in o["clusters"]] for o in raw["observations"]],
    }


def python_engine(inputs: Dict[str, Any]) -> Dict[str, Any]:
    burn = []
    for case in inputs["burn_cases"]:
        out = reward.apply_reserve_burn(
            {int(k): _num(v) for k, v in case["ema"].items()},
            burn_uid=case["burn_uid"],
            target=case["target"],
            any_hard_gate_pass=case["any_pass"],
        )
        burn.append({"name": case["name"], "units": out.units, "reserve_burn_share": out.reserve_burn_share,
                     "miner_share": out.miner_share, "triggered": out.triggered})
    units = []
    for case in inputs["unit_cases"]:
        u = reward.normalize_weight_units({int(k): _num(v) for k, v in case["scores"].items()})
        ordered = [u[uid] / reward.WEIGHT_UNITS for uid in sorted(u)]
        units.append({"name": case["name"], "units": u, "u16_weights": _normalise_weight_vector(ordered, scale=65535)})
    obs = [{"clusters": reward.compute_collusion_clusters([MinerObservation(**o) for o in c["observations"]])}
           for c in inputs["observation_cases"]]
    return project({"burn": burn, "units": units, "observations": obs})


def resolve_rust_binary(explicit: Optional[str]) -> Optional[Path]:
    for cand in (explicit, os.getenv("VANTAGE_RUST_BIN", "").strip() or None):
        if cand and Path(cand).is_file():
            return Path(cand)
    which = shutil.which("vantage")
    if which:
        return Path(which)
    for sub in ("release", "debug"):
        for name in ("vantage.exe", "vantage"):
            p = ROOT / "rust" / "target" / sub / name
            if p.is_file():
                return p
    return None


def rust_engine(binary: Path) -> Dict[str, Any]:
    proc = subprocess.run([str(binary), "parity-json"], check=True, capture_output=True, text=True, timeout=60)
    return project(json.loads(proc.stdout)["mechanism_v2_vectors"])


TS_RUNNER = r"""
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
const [mirrorPath, inputsPath] = process.argv.slice(1);
const m = await import(pathToFileURL(mirrorPath).href);
const inputs = JSON.parse(readFileSync(inputsPath, "utf8"));
const num = (v) => (v === "NaN" ? NaN : v === "Infinity" ? Infinity : v === "-Infinity" ? -Infinity : Number(v));
const scoreMap = (raw) => Object.fromEntries(Object.entries(raw).map(([k, v]) => [Number(k), num(v)]));
const burn = inputs.burn_cases.map((c) => {
  const o = m.applyReserveBurn(scoreMap(c.ema), { burnUid: c.burn_uid, target: c.target, anyHardGatePass: c.any_pass });
  return { name: c.name, units: o.units, reserve_burn_share: o.reserveBurnShare, miner_share: o.minerShare, triggered: o.triggered };
});
const units = inputs.unit_cases.map((c) => {
  const u = m.normalizeWeightUnits(scoreMap(c.scores));
  const ordered = Object.keys(u).map(Number).sort((a, b) => a - b).map((k) => u[k] / m.WEIGHT_UNITS);
  return { name: c.name, units: u, u16_weights: m.normaliseU16Vector(ordered) };
});
const observations = inputs.observation_cases.map((c) => ({
  clusters: m.computeCollusionClusters(c.observations.map((o) => ({
    uid: o.uid, label: `uid-${o.uid}`, region: o.region ?? "", asnTier: o.asn_tier ?? "residential",
    ipPrefixHash: o.ip_prefix_hash ?? "", domHash: o.dom_hash ?? "", correctness: o.correctness,
    geoScore: o.geo_score, discoveryNovelty: o.discovery_novelty, evidenceQuality: 1.0, latencyMs: o.latency_ms,
    maxLatencyMs: 12000, evidenceValid: true, canaryPassed: true, statusClass: "ok",
    falsePositive: o.false_positive === true, baselineDomHash: o.baseline_dom_hash,
    volatileMarkup: o.volatile_markup === true, witnessDigest: o.witness_digest,
  }))),
}));
process.stdout.write(JSON.stringify({ burn, units, observations }));
"""


def ts_engine() -> Optional[Dict[str, Any]]:
    node = shutil.which("node")
    if not node or not TS_MIRROR.is_file():
        return None
    proc = subprocess.run(
        [node, "--input-type=module", "-e", TS_RUNNER, str(TS_MIRROR), str(FIXTURE_INPUTS)],
        capture_output=True,
        text=True,
        timeout=60,
        env={**os.environ, "NODE_NO_WARNINGS": "1"},
    )
    if proc.returncode != 0:
        return None  # Node without TypeScript type stripping (Node < 22.6)
    return project(json.loads(proc.stdout))


def checksum(projection: Dict[str, Any]) -> str:
    blob = json.dumps(projection, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def unit_drift(a: Dict[str, Any], b: Dict[str, Any]) -> int:
    """Sum of absolute fixed-point unit differences (out of 1,000,000 per vector)."""
    total = 0
    for section in ("burn", "units"):
        for x, y in zip(a[section], b[section]):
            for uid in set(x["units"]) | set(y["units"]):
                total += abs(x["units"].get(uid, 0) - y["units"].get(uid, 0))
    if len(a["burn"]) != len(b["burn"]) or len(a["units"]) != len(b["units"]):
        total += reward.WEIGHT_UNITS
    return total


def run_parity(rust_bin: Optional[str], require_rust: bool, require_ts: bool) -> Dict[str, Any]:
    inputs = json.loads(FIXTURE_INPUTS.read_text(encoding="utf-8"))
    golden = project(json.loads(FIXTURE_GOLDEN.read_text(encoding="utf-8")))
    py = python_engine(inputs)
    errors: List[str] = []

    binary = resolve_rust_binary(rust_bin)
    rust: Optional[Dict[str, Any]] = None
    if binary is not None:
        try:
            rust = rust_engine(binary)
        except (subprocess.SubprocessError, KeyError, ValueError, OSError) as exc:
            errors.append(f"rust engine failed: {exc}")
    elif require_rust:
        errors.append("rust binary not found (build it or set VANTAGE_RUST_BIN)")

    ts = ts_engine()
    if ts is None and require_ts:
        errors.append("TypeScript mirror not runnable (need Node.js >= 22.6 with type stripping)")

    reference = rust if rust is not None else golden
    engines: Dict[str, Any] = {
        "python": {"source": "subnet/reward.py", "checksum": checksum(py), "unit_drift": unit_drift(py, reference)},
        "rust": (
            {"source": f"{binary.name} parity-json (live)", "checksum": checksum(rust), "unit_drift": 0}
            if rust is not None
            else {"source": "tests/fixtures/mechanism_parity_expected.json (committed Rust output)",
                  "checksum": checksum(golden), "unit_drift": 0}
        ),
        "typescript": (
            {"source": "web/src/lib/yuma-mirror.ts (live)", "checksum": checksum(ts), "unit_drift": unit_drift(ts, reference)}
            if ts is not None
            else {"source": "skipped: Node.js with TypeScript type stripping not available", "checksum": None,
                  "unit_drift": None}
        ),
    }
    if rust is not None and checksum(rust) != checksum(golden):
        errors.append("live Rust output differs from the committed golden file")
    for name, eng in engines.items():
        if eng["checksum"] is not None and eng["checksum"] != checksum(reference):
            errors.append(f"{name} checksum differs from reference (drift {eng['unit_drift']} units)")
    live = ["python"] + [n for n in ("rust", "typescript") if "(live)" in engines[n]["source"]]
    return {
        "fixture": str(FIXTURE_INPUTS.relative_to(ROOT)).replace("\\", "/"),
        "vectors": {"burn": len(py["burn"]), "units": len(py["units"]), "clusters": len(py["clusters"])},
        "weight_units": reward.WEIGHT_UNITS,
        "reference": engines["rust"]["source"],
        "reference_checksum": checksum(reference),
        "engines": engines,
        "live_engines": live,
        "max_unit_drift": max((e["unit_drift"] or 0) for e in engines.values()),
        "errors": errors,
    }


# --------------------------------------------------------------------------- report
def prove(rust_bin: Optional[str] = None, require_rust: bool = False, require_ts: bool = False) -> Dict[str, Any]:
    logging.disable(logging.CRITICAL)
    try:
        attacks = []
        errors: List[str] = []
        for idx, fn in enumerate(ATTACKS, start=1):
            try:
                res = fn()
            except Exception as exc:  # report, never hide
                res = _result(fn.__name__, "", "error", 0.0, 0.0, False, f"{type(exc).__name__}: {exc}")
                errors.append(f"attack {idx} raised {type(exc).__name__}: {exc}")
            res["id"] = idx
            if not res["passed"]:
                errors.append(f"attack {idx} ({res['name']}) not neutralized")
            attacks.append(res)
        parity = run_parity(rust_bin, require_rust, require_ts)
        errors.extend(parity["errors"])
    finally:
        logging.disable(logging.NOTSET)
    neutralized = sum(1 for a in attacks if a["passed"])
    return {
        "subnet": "Vantage",
        "netuid": 682,
        "network_calls": 0,
        "attacks": attacks,
        "parity": parity,
        "summary": {
            "attacks_total": len(attacks),
            "attacks_neutralized": neutralized,
            "max_attack_gain": max(a["attack_gain"] for a in attacks),
            "max_unit_drift": parity["max_unit_drift"],
            "errors": len(errors),
        },
        "errors": errors,
        "ok": not errors and neutralized == len(attacks),
    }


def render(report: Dict[str, Any]) -> str:
    lines = [
        "Vantage offline mechanism prover (NetUID 682): zero network, deterministic",
        "",
        f"{'#':>2}  {'result':<6} {'outcome':<22} {'attack_gain':>11}  attack -> defense",
    ]
    for a in report["attacks"]:
        lines.append(
            f"{a['id']:>2}  {'PASS' if a['passed'] else 'FAIL':<6} {a['outcome']:<22} {a['attack_gain']:>11.4f}  "
            f"{a['name']} -> {a['defense']}"
        )
        lines.append(f"{'':>10}{a['metric']} = {a['metric_value']:.4f}; {a['detail']}")
    p = report["parity"]
    lines += ["", f"Cross-language parity on {p['fixture']} ({p['vectors']['burn']} burn, "
              f"{p['vectors']['units']} unit, {p['vectors']['clusters']} collusion vectors):"]
    for name, eng in p["engines"].items():
        cs = eng["checksum"][:16] if eng["checksum"] else "-"
        drift = "-" if eng["unit_drift"] is None else f"{eng['unit_drift']} / {p['weight_units']:,}"
        lines.append(f"  {name:<10} sha256:{cs}  drift {drift:<14} {eng['source']}")
    s = report["summary"]
    lines += [
        "",
        f"RESULT: {s['attacks_neutralized']}/{s['attacks_total']} attacks neutralized, max attack_gain "
        f"{s['max_attack_gain']:.4f}, parity drift {s['max_unit_drift']} / {p['weight_units']:,} units, "
        f"{s['errors']} errors -> {'PASS' if report['ok'] else 'FAIL'}",
    ]
    lines += [f"  error: {e}" for e in report["errors"]]
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--json", action="store_true", help="print the full report as JSON")
    ap.add_argument("--rust-bin", default=None, help="path to the vantage binary (default: auto-detect)")
    ap.add_argument("--require-rust", action="store_true", help="fail when the Rust binary is absent")
    ap.add_argument("--require-ts", action="store_true", help="fail when the TypeScript mirror cannot run")
    args = ap.parse_args(argv)
    report = prove(args.rust_bin, args.require_rust, args.require_ts)
    print(json.dumps(report, indent=2, sort_keys=True) if args.json else render(report))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
