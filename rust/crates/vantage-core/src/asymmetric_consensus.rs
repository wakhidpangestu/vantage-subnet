//! Asymmetric Consensus Scoring (1-vs-7) for geo-cloaked drainer detection.
//!
//! Closes the naive majority-vote trap where 7 unaffected regions observe `CLEAN`
//! while 1 targeted region observes a geo-cloaked drainer:
//! - 1 cryptographically verified 2PC-TLS + PBQC RTT drainer proof from an affected
//!   region overrides 7 clean reports from other regions, triggering full threat
//!   conviction and full reward weight for the discovering witness.
//! - Miners in the *same* region who falsely reported `CLEAN` when a verified peer
//!   proved a drainer with valid 2PC-TLS + PBQC RTT are slashed to `0.0`.
//! - Preserves every existing anti-gaming invariant from `crate::reward`:
//!   `1/k` `/24` Sybil decay before `^2` (`WEIGHTS_POWER`), `0.25x` datacenter ASN cap vs `1.0x`
//!   residential, Canary Trap zeroing, and `u16_sum == 65535` quantization.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::reward::{
    compute_consensus_scores, compute_sybil_factors, normalise_weight_vector, normalize_weights,
    passes_hard_gate, score_response, MinerObservation, U16_MAX_SCALE, WEIGHTS_POWER,
};

/// Miner probe report combining standard observation telemetry with 2PC-TLS/PBQC proof status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AsymmetricProbeReport {
    pub observation: MinerObservation,
    pub reported_malicious: bool,
    pub zktls_verified: bool,
    pub pbqc_rtt_passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presentation_commitment: Option<String>,
}

/// Output of asymmetric 1-vs-7 consensus evaluation and Bittensor u16 weight quantization.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AsymmetricConsensusOutcome {
    pub threat_convicted: bool,
    pub convicted_regions: Vec<String>,
    pub verified_witness_uids: Vec<i64>,
    pub slashed_liar_uids: Vec<i64>,
    pub raw_scores: BTreeMap<i64, f64>,
    pub normalized_weights: BTreeMap<i64, f64>,
    pub u16_weights: BTreeMap<i64, u16>,
    pub u16_sum: u32,
}

fn norm_region(obs: &MinerObservation) -> String {
    obs.region
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase)
        .unwrap_or_else(|| "__GLOBAL__".to_string())
}

/// Evaluate asymmetric consensus across multi-region probe reports while preserving
/// `/24` Sybil `1/k` decay before `^2` (`WEIGHTS_POWER`), `0.25x` datacenter cap, Canary zeroing,
/// and exact `u16_sum == 65535` normalization.
pub fn evaluate_asymmetric_consensus(
    reports: &[AsymmetricProbeReport],
) -> Result<AsymmetricConsensusOutcome> {
    if reports.is_empty() {
        return Ok(AsymmetricConsensusOutcome {
            threat_convicted: false,
            convicted_regions: Vec::new(),
            verified_witness_uids: Vec::new(),
            slashed_liar_uids: Vec::new(),
            raw_scores: BTreeMap::new(),
            normalized_weights: BTreeMap::new(),
            u16_weights: BTreeMap::new(),
            u16_sum: 0,
        });
    }

    let base_obs: Vec<MinerObservation> = reports.iter().map(|r| r.observation.clone()).collect();
    let sybil_factors = compute_sybil_factors(&base_obs);
    let base_consensus = compute_consensus_scores(&base_obs);

    let mut convicted_regions_set: BTreeSet<String> = BTreeSet::new();
    let mut verified_witness_uids_set: BTreeSet<i64> = BTreeSet::new();

    for rep in reports {
        if rep.reported_malicious
            && rep.zktls_verified
            && rep.pbqc_rtt_passed
            && passes_hard_gate(&rep.observation)
        {
            convicted_regions_set.insert(norm_region(&rep.observation));
            verified_witness_uids_set.insert(rep.observation.uid);
        }
    }

    let mut slashed_liar_uids_set: BTreeSet<i64> = BTreeSet::new();
    let mut raw_scores: BTreeMap<i64, f64> = BTreeMap::new();

    for rep in reports {
        let uid = rep.observation.uid;
        let region = norm_region(&rep.observation);
        let sf = *sybil_factors.get(&uid).unwrap_or(&1.0);

        if !rep.observation.canary_passed || !passes_hard_gate(&rep.observation) {
            raw_scores.insert(uid, 0.0);
            continue;
        }

        // Same-region liar slashing: region has verified cryptographic drainer proof,
        // yet this miner in the SAME region reported CLEAN.
        if convicted_regions_set.contains(&region) && !rep.reported_malicious {
            slashed_liar_uids_set.insert(uid);
            raw_scores.insert(uid, 0.0);
            continue;
        }

        let mut eff = rep.observation.clone();
        if verified_witness_uids_set.contains(&uid) {
            // Cryptographically proven discovering witness overrides naive majority penalty
            // and receives full consensus + discovery weight (still subject to Sybil 1/k & ASN tier).
            eff.correctness = 1.0;
            eff.consensus_score = 1.0;
            eff.discovery_novelty = eff.discovery_novelty.max(0.95);
            eff.evidence_quality = 1.0;
        } else if rep.reported_malicious && (!rep.zktls_verified || !rep.pbqc_rtt_passed) {
            // Unverified drainer claim without valid 2PC-TLS+PBQC proof cannot convict and is penalized.
            eff.correctness = 0.0;
            eff.consensus_score = 0.0;
            eff.evidence_quality = 0.0;
        } else {
            eff.consensus_score = *base_consensus.get(&uid).unwrap_or(&eff.consensus_score);
        }

        raw_scores.insert(uid, score_response(&eff, sf));
    }

    let normalized_weights = normalize_weights(&raw_scores, WEIGHTS_POWER)?;
    let ordered_uids: Vec<i64> = normalized_weights.keys().copied().collect();
    let weight_vec: Vec<f64> = ordered_uids
        .iter()
        .map(|uid| normalized_weights[uid])
        .collect();
    let quant = normalise_weight_vector(&weight_vec, U16_MAX_SCALE);

    let mut u16_weights = BTreeMap::new();
    let mut u16_sum: u32 = 0;
    for (uid, w) in ordered_uids.into_iter().zip(quant) {
        u16_weights.insert(uid, w);
        u16_sum += u32::from(w);
    }

    Ok(AsymmetricConsensusOutcome {
        threat_convicted: !convicted_regions_set.is_empty(),
        convicted_regions: convicted_regions_set.into_iter().collect(),
        verified_witness_uids: verified_witness_uids_set.into_iter().collect(),
        slashed_liar_uids: slashed_liar_uids_set.into_iter().collect(),
        raw_scores,
        normalized_weights,
        u16_weights,
        u16_sum,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn make_report(
        uid: i64,
        region: &str,
        prefix: &str,
        asn_tier: &str,
        malicious: bool,
        zktls: bool,
        pbqc: bool,
        canary: bool,
    ) -> AsymmetricProbeReport {
        AsymmetricProbeReport {
            observation: MinerObservation {
                uid,
                correctness: 0.90,
                geo_score: 0.95,
                consensus_score: 0.50,
                discovery_novelty: if malicious { 0.95 } else { 0.40 },
                evidence_quality: 0.95,
                latency_ms: 950.0,
                evidence_valid: true,
                canary_passed: canary,
                asn_tier: asn_tier.to_string(),
                asn_verified: true,
                ip_prefix_hash: Some(prefix.to_string()),
                dom_hash: Some(
                    if malicious {
                        "dom_drainer"
                    } else {
                        "dom_clean"
                    }
                    .to_string(),
                ),
                structural_dom_hash: Some(
                    if malicious {
                        "dom_drainer"
                    } else {
                        "dom_clean"
                    }
                    .to_string(),
                ),
                status_class: "ok".to_string(),
                max_latency_ms: 12000.0,
                region: Some(region.to_string()),
                ..Default::default()
            },
            reported_malicious: malicious,
            zktls_verified: zktls,
            pbqc_rtt_passed: pbqc,
            presentation_commitment: if zktls {
                Some("0x".to_string() + &"ab".repeat(32))
            } else {
                None
            },
        }
    }

    #[test]
    fn test_asymmetric_1_vs_7_dominance_and_u16_sum_65535() {
        let reports = vec![
            // 1 verified 2PC-TLS+PBQC witness in APAC-ID discovers geo-cloaked drainer
            make_report(
                1,
                "APAC-ID",
                "pref_id_1",
                "residential",
                true,
                true,
                true,
                true,
            ),
            // 7 clean reports across the other 7 canonical regions
            make_report(
                2,
                "APAC-SG",
                "pref_sg_1",
                "residential",
                false,
                false,
                true,
                true,
            ),
            make_report(
                3,
                "APAC-VN",
                "pref_vn_1",
                "residential",
                false,
                false,
                true,
                true,
            ),
            make_report(
                4,
                "EU-DE",
                "pref_de_1",
                "residential",
                false,
                false,
                true,
                true,
            ),
            make_report(
                5,
                "EU-GB",
                "pref_gb_1",
                "residential",
                false,
                false,
                true,
                true,
            ),
            make_report(
                6,
                "US-DC",
                "pref_us_1",
                "datacenter",
                false,
                false,
                true,
                true,
            ),
            make_report(
                7,
                "US-EAST",
                "pref_ue_1",
                "residential",
                false,
                false,
                true,
                true,
            ),
            make_report(
                8,
                "LATAM-BR",
                "pref_br_1",
                "residential",
                false,
                false,
                true,
                true,
            ),
        ];

        let out = evaluate_asymmetric_consensus(&reports).expect("asymmetric consensus");
        assert!(
            out.threat_convicted,
            "1 verified 2PC-TLS+PBQC witness must beat 7 clean regions"
        );
        assert_eq!(out.convicted_regions, vec!["APAC-ID".to_string()]);
        assert_eq!(out.verified_witness_uids, vec![1]);
        assert!(out.slashed_liar_uids.is_empty());
        assert_eq!(out.u16_sum, 65535);

        // Discovering witness uid 1 receives strictly highest weight
        let w1 = out.normalized_weights[&1];
        for uid in 2..=8 {
            assert!(
                w1 > out.normalized_weights[&uid],
                "discovering witness weight {w1} should exceed peer {uid} weight {}",
                out.normalized_weights[&uid]
            );
        }
        // Datacenter uid 6 capped at 0.25x compared to residential uid 7
        assert!(out.raw_scores[&6] < out.raw_scores[&7] * 0.35);
    }

    #[test]
    fn test_same_region_liar_slashed_while_sybil_and_canary_preserved() {
        let reports = vec![
            // Honest APAC-ID witness with valid 2PC-TLS + PBQC
            make_report(
                10,
                "APAC-ID",
                "pref_id_honest",
                "residential",
                true,
                true,
                true,
                true,
            ),
            // Liar in SAME region APAC-ID falsely claiming CLEAN -> SLASHED to 0.0
            make_report(
                11,
                "APAC-ID",
                "pref_id_liar",
                "residential",
                false,
                false,
                true,
                true,
            ),
            // Two Sybil miners sharing same /24 in EU-DE -> 1/2 decay before ^2 (WEIGHTS_POWER)
            make_report(
                12,
                "EU-DE",
                "pref_sybil_shared",
                "residential",
                false,
                false,
                true,
                true,
            ),
            make_report(
                13,
                "EU-DE",
                "pref_sybil_shared",
                "residential",
                false,
                false,
                true,
                true,
            ),
            // Canary-failed miner in US-EAST -> 0.0
            make_report(
                14,
                "US-EAST",
                "pref_canary_fail",
                "residential",
                false,
                false,
                true,
                false,
            ),
        ];

        let out = evaluate_asymmetric_consensus(&reports).expect("asymmetric consensus");
        assert!(out.threat_convicted);
        assert_eq!(out.slashed_liar_uids, vec![11]);
        assert_eq!(out.raw_scores[&11], 0.0);
        assert_eq!(out.normalized_weights[&11], 0.0);
        assert_eq!(out.u16_weights[&11], 0);
        assert_eq!(out.raw_scores[&14], 0.0);
        assert_eq!(out.u16_weights[&14], 0);
        // Combined Sybil weights strictly < honest single witness
        assert!(
            out.normalized_weights[&12] + out.normalized_weights[&13] < out.normalized_weights[&10]
        );
        assert_eq!(out.u16_sum, 65535);
    }
}
