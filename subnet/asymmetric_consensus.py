"""Asymmetric Consensus Scoring (1-vs-7) for geo-cloaked Web3 drainer detection.

Mirrors `rust/crates/vantage-core/src/asymmetric_consensus.rs`:
- 1 cryptographically verified 2PC-TLS + PBQC RTT drainer proof from an affected region
  beats 7 clean reports from other regions, convicting the threat and awarding full
  consensus + discovery weight to the discovering witness.
- Miners in the *same* region who falsely reported CLEAN when a verified peer proved a
  drainer with valid 2PC-TLS + PBQC RTT are slashed to `0.0`.
- Preserves existing `subnet.reward` invariants: `1/k` `/24` Sybil decay before `^2` (`WEIGHTS_POWER`),
  `0.25x` datacenter ASN cap vs `1.0x` residential, Canary Trap zeroing, and exact
  `u16_sum == 65535` Bittensor weight vector quantization.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any, Dict, List, Optional, Sequence

from subnet.reward import (
    WEIGHTS_POWER,
    MinerObservation,
    compute_consensus_scores,
    compute_sybil_factors,
    normalize_weights,
    passes_hard_gate,
    score_response,
)
from subnet.validator import _normalise_weight_vector

U16_MAX_SCALE = 65535


@dataclass(frozen=True)
class AsymmetricProbeReport:
    """Regional miner report paired with 2PC-TLS and PBQC RTT verification status."""

    observation: MinerObservation
    reported_malicious: bool
    zktls_verified: bool
    pbqc_rtt_passed: bool
    presentation_commitment: Optional[str] = None


@dataclass(frozen=True)
class AsymmetricConsensusOutcome:
    """Result of asymmetric 1-vs-7 consensus evaluation and u16 weight quantization."""

    threat_convicted: bool
    convicted_regions: List[str]
    verified_witness_uids: List[int]
    slashed_liar_uids: List[int]
    raw_scores: Dict[int, float]
    normalized_weights: Dict[int, float]
    u16_weights: Dict[int, int]
    u16_sum: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "threat_convicted": self.threat_convicted,
            "convicted_regions": list(self.convicted_regions),
            "verified_witness_uids": list(self.verified_witness_uids),
            "slashed_liar_uids": list(self.slashed_liar_uids),
            "raw_scores": dict(self.raw_scores),
            "normalized_weights": dict(self.normalized_weights),
            "u16_weights": dict(self.u16_weights),
            "u16_sum": self.u16_sum,
        }


def _norm_region(obs: MinerObservation) -> str:
    if isinstance(obs.region, str) and obs.region.strip():
        return obs.region.strip().upper()
    return "__GLOBAL__"


def evaluate_asymmetric_consensus(
    reports: Sequence[AsymmetricProbeReport],
) -> AsymmetricConsensusOutcome:
    """Evaluate 1-vs-7 asymmetric consensus and quantize weights to `u16_sum == 65535`."""
    if not reports:
        return AsymmetricConsensusOutcome(
            threat_convicted=False,
            convicted_regions=[],
            verified_witness_uids=[],
            slashed_liar_uids=[],
            raw_scores={},
            normalized_weights={},
            u16_weights={},
            u16_sum=0,
        )

    base_obs = [r.observation for r in reports]
    sybil_factors = compute_sybil_factors(base_obs)
    base_consensus = compute_consensus_scores(base_obs)

    convicted_regions_set: set[str] = set()
    verified_witness_uids_set: set[int] = set()

    for rep in reports:
        if (
            rep.reported_malicious
            and rep.zktls_verified
            and rep.pbqc_rtt_passed
            and passes_hard_gate(rep.observation)
        ):
            convicted_regions_set.add(_norm_region(rep.observation))
            verified_witness_uids_set.add(rep.observation.uid)

    slashed_liar_uids_set: set[int] = set()
    raw_scores: Dict[int, float] = {}

    for rep in reports:
        uid = rep.observation.uid
        region = _norm_region(rep.observation)
        sf = sybil_factors.get(uid, 1.0)

        if not rep.observation.canary_passed or not passes_hard_gate(rep.observation):
            raw_scores[uid] = 0.0
            continue

        # Same-region liar slashing when a peer witness in the same region holds valid 2PC-TLS+PBQC proof
        if region in convicted_regions_set and not rep.reported_malicious:
            slashed_liar_uids_set.add(uid)
            raw_scores[uid] = 0.0
            continue

        if uid in verified_witness_uids_set:
            eff_obs = replace(
                rep.observation,
                correctness=1.0,
                consensus_score=1.0,
                discovery_novelty=max(rep.observation.discovery_novelty, 0.95),
                evidence_quality=1.0,
            )
        elif rep.reported_malicious and (not rep.zktls_verified or not rep.pbqc_rtt_passed):
            eff_obs = replace(
                rep.observation,
                correctness=0.0,
                consensus_score=0.0,
                evidence_quality=0.0,
            )
        else:
            eff_obs = replace(
                rep.observation,
                consensus_score=base_consensus.get(uid, rep.observation.consensus_score),
            )

        raw_scores[uid] = score_response(eff_obs, sybil_factor=sf)

    normalized_weights = normalize_weights(raw_scores, sharpen_power=WEIGHTS_POWER)
    ordered_uids = sorted(normalized_weights.keys())
    float_vec = [normalized_weights[uid] for uid in ordered_uids]
    quant_vec = _normalise_weight_vector(float_vec, scale=U16_MAX_SCALE)
    u16_weights = {uid: int(w) for uid, w in zip(ordered_uids, quant_vec)}

    return AsymmetricConsensusOutcome(
        threat_convicted=bool(convicted_regions_set),
        convicted_regions=sorted(convicted_regions_set),
        verified_witness_uids=sorted(verified_witness_uids_set),
        slashed_liar_uids=sorted(slashed_liar_uids_set),
        raw_scores=dict(sorted(raw_scores.items())),
        normalized_weights=dict(sorted(normalized_weights.items())),
        u16_weights=u16_weights,
        u16_sum=sum(u16_weights.values()),
    )
