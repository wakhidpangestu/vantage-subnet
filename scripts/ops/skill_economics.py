"""What a miner earns next to an honest one, with and without the detection-skill factor.

    python -m scripts.ops.skill_economics

Two equal home miners on separate networks answer the same rounds. A quarter are blind canaries in
the live kit rotation. Miner 1 answers every page right. Miner 2 follows one of the strategies below.
Both fetch every page, so only the verdict differs. Scoring runs through ``subnet.reward``.
"""

from __future__ import annotations

import argparse
import random
from typing import Dict, List

from subnet import reward
from subnet.canary import DEFAULT_CANARY_RATIO, canary_expected_verdict, canary_kit_for_round
from subnet.reward import MinerObservation

STRATEGIES = ("always clean", "always malicious", "coin flip", "wrong on 10% of pages", "wrong on 5% of pages")


def _claims_threat(strategy: str, threat: bool, rng: random.Random) -> bool:
    if strategy == "always clean":
        return False
    if strategy == "always malicious":
        return True
    if strategy == "coin flip":
        return rng.random() < 0.5
    wrong = rng.random() < (0.10 if "10%" in strategy else 0.05)
    return threat != wrong


def _observation(uid: int, claims: bool, truth: str) -> MinerObservation:
    base = dict(uid=uid, ip_prefix_hash=f"net-{uid}", region="APAC-ID", structural_dom_hash="page")
    threat = truth != "clean"
    if claims == threat:
        return MinerObservation(correctness=0.9, **base)
    if truth == "phishing_risk":
        return MinerObservation(correctness=0.0, **base)
    # The validator re-reads the page and rejects a verdict the page contradicts.
    return MinerObservation(correctness=0.0, geo_score=0.0, evidence_valid=False, **base)


def relative_pay(strategy: str, *, skill_factor: bool, rounds: int, seed: int = 682) -> float:
    """Miner 2's total weight divided by the honest miner's."""
    rng = random.Random(seed)
    ema: Dict[int, float] = {}
    grades: Dict[int, Dict[bool, List[int]]] = {uid: {True: [], False: []} for uid in (1, 2)}
    paid = {1: 0.0, 2: 0.0}
    canaries = 0
    for _ in range(rounds):
        is_canary = rng.random() < DEFAULT_CANARY_RATIO
        truth = "clean"
        if is_canary:
            truth = str(canary_expected_verdict(canary_kit_for_round(canaries), "APAC-ID"))
            canaries += 1
        threat = truth != "clean"
        claims = {1: threat, 2: _claims_threat(strategy, threat, rng)}
        observations = [_observation(uid, claims[uid], truth) for uid in (1, 2)]
        ema = reward.compute_epoch_ema(observations, previous_ema=ema)
        scores = dict(ema)
        if is_canary:
            for uid in (1, 2):
                record = grades[uid][threat]
                record.append(int(claims[uid] == threat))
                del record[: -reward.SKILL_WINDOW]
        if skill_factor:
            for uid in (1, 2):
                caught, passed = grades[uid][True], grades[uid][False]
                scores[uid] *= reward.detection_skill(sum(caught), len(caught), sum(passed), len(passed))
        weights = reward.normalize_weights(scores)
        for uid in (1, 2):
            paid[uid] += weights[uid]
    return paid[2] / paid[1]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rounds", type=int, default=20_000)
    rounds = parser.parse_args().rounds
    print(f"Pay next to an honest miner, {rounds:,} rounds")
    print(f"{'strategy':<24}{'without skill':>15}{'with skill':>12}")
    for strategy in STRATEGIES:
        before, after = (relative_pay(strategy, skill_factor=on, rounds=rounds) for on in (False, True))
        print(f"{strategy:<24}{before:>15.1%}{after:>12.1%}")


if __name__ == "__main__":
    main()
