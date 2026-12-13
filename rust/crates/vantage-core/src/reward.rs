//! Incentive mechanism, Hard Gate, Sybil clustering, u16 quantization,
//! and multi-validator Yuma Consensus with Commit-Reveal v3 (CRv3) simulation.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};

use crate::error::{Result, VantageError};
use crate::protocol::round_6;

pub const LATENCY_FLOOR_MS: f64 = 800.0;
pub const DEFAULT_MAX_LATENCY_MS: f64 = 12000.0;
pub const GEO_GATE_THRESHOLD: f64 = 0.70;
pub const WAF_PARTIAL_SCORE: f64 = 0.30;
pub const UNCORROBORATED_MINORITY_CONSENSUS: f64 = 0.50;
pub const UNVERIFIED_CLAIM_MULTIPLIER: f64 = 0.50;
pub const WEIGHT_UNITS: i64 = 1_000_000;
pub const U16_MAX_SCALE: u32 = 65535;
const UNVERIFIED_PREFIX_BUCKET: &str = "__unverified_prefix__";

/// Deterministic ASN tier reward multiplier. Fail closed (0.0) for unknown tiers.
pub fn tier_multiplier(asn_tier: &str) -> f64 {
    match asn_tier {
        "residential" | "mobile" => 1.0,
        "datacenter" => 0.25,
        _ => 0.0,
    }
}

/// Apply unverified-claim cap (`0.50x`) when residential/mobile ASN claim is unverified.
pub fn effective_tier_multiplier(asn_tier: &str, asn_verified: bool) -> f64 {
    let base = tier_multiplier(asn_tier);
    if base <= 0.0 {
        return 0.0;
    }
    if asn_verified {
        base
    } else {
        base.min(UNVERIFIED_CLAIM_MULTIPLIER)
    }
}

/// Normalized observation of a miner response for scoring.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MinerObservation {
    pub uid: i64,
    pub correctness: f64,
    #[serde(default = "default_one")]
    pub geo_score: f64,
    #[serde(default = "default_one")]
    pub consensus_score: f64,
    #[serde(default = "default_half")]
    pub discovery_novelty: f64,
    #[serde(default = "default_one")]
    pub evidence_quality: f64,
    #[serde(default = "default_latency")]
    pub latency_ms: f64,
    #[serde(default = "default_true")]
    pub evidence_valid: bool,
    #[serde(default = "default_true")]
    pub canary_passed: bool,
    #[serde(default = "default_res_tier")]
    pub asn_tier: String,
    #[serde(default = "default_true")]
    pub asn_verified: bool,
    #[serde(default)]
    pub ip_prefix_hash: Option<String>,
    #[serde(default)]
    pub dom_hash: Option<String>,
    #[serde(default)]
    pub structural_dom_hash: Option<String>,
    #[serde(default = "default_status_ok")]
    pub status_class: String,
    #[serde(default = "default_max_latency")]
    pub max_latency_ms: f64,
    #[serde(default)]
    pub region: Option<String>,
}

fn default_one() -> f64 {
    1.0
}
fn default_half() -> f64 {
    0.5
}
fn default_latency() -> f64 {
    1000.0
}
fn default_true() -> bool {
    true
}
fn default_res_tier() -> String {
    "residential".to_string()
}
fn default_status_ok() -> String {
    "ok".to_string()
}
fn default_max_latency() -> f64 {
    DEFAULT_MAX_LATENCY_MS
}

impl Default for MinerObservation {
    fn default() -> Self {
        Self {
            uid: 0,
            correctness: 0.0,
            geo_score: 1.0,
            consensus_score: 1.0,
            discovery_novelty: 0.5,
            evidence_quality: 1.0,
            latency_ms: 1000.0,
            evidence_valid: true,
            canary_passed: true,
            asn_tier: "residential".to_string(),
            asn_verified: true,
            ip_prefix_hash: None,
            dom_hash: None,
            structural_dom_hash: None,
            status_class: "ok".to_string(),
            max_latency_ms: DEFAULT_MAX_LATENCY_MS,
            region: None,
        }
    }
}

pub fn finite01(value: f64, default: f64) -> f64 {
    if !value.is_finite() {
        return default;
    }
    value.clamp(0.0, 1.0)
}

/// Verify mandatory cryptographic, geo, canary, status, and latency bounds.
pub fn passes_hard_gate(obs: &MinerObservation) -> bool {
    if !obs.evidence_valid || !obs.canary_passed {
        return false;
    }
    if obs.status_class != "ok" && obs.status_class != "waf_blocked" {
        return false;
    }
    if !obs.geo_score.is_finite() || obs.geo_score < GEO_GATE_THRESHOLD {
        return false;
    }
    if !obs.latency_ms.is_finite()
        || !obs.max_latency_ms.is_finite()
        || obs.max_latency_ms <= 0.0
        || obs.latency_ms < 0.0
        || obs.latency_ms > obs.max_latency_ms
    {
        return false;
    }
    true
}

/// Compute bounded latency score with 800ms floor so datacenter speed cannot dominate.
pub fn compute_speed_score(latency_ms: f64, floor_ms: f64, max_latency_ms: f64) -> f64 {
    if !latency_ms.is_finite()
        || !floor_ms.is_finite()
        || !max_latency_ms.is_finite()
        || latency_ms < 0.0
        || floor_ms < 0.0
        || max_latency_ms <= 0.0
    {
        return 0.0;
    }
    if latency_ms <= floor_ms {
        return 1.0;
    }
    let span = (max_latency_ms - floor_ms).max(1.0);
    let decay = (latency_ms - floor_ms) / span;
    finite01(1.0 - decay, 0.0)
}

/// Penalize duplicate or equivocating responses coming from the same IP prefix cluster by `1/k`.
/// Missing/empty `ip_prefix_hash` entries share `"__unverified_prefix__"` so multi-UID
/// missing-prefix submissions decay by `1/k` instead of escaping Sybil checks.
pub fn compute_sybil_factors(observations: &[MinerObservation]) -> BTreeMap<i64, f64> {
    let mut prefix_by_uid: HashMap<i64, &str> = HashMap::new();
    let mut counts: HashMap<&str, usize> = HashMap::new();

    for obs in observations {
        let bucket = obs
            .ip_prefix_hash
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(UNVERIFIED_PREFIX_BUCKET);
        prefix_by_uid.insert(obs.uid, bucket);
        *counts.entry(bucket).or_insert(0) += 1;
    }

    let mut factors = BTreeMap::new();
    for obs in observations {
        let bucket = prefix_by_uid
            .get(&obs.uid)
            .copied()
            .unwrap_or(UNVERIFIED_PREFIX_BUCKET);
        let count = *counts.get(bucket).unwrap_or(&1) as f64;
        factors.insert(obs.uid, 1.0 / count);
    }
    factors
}

fn region_key(region: Option<&str>) -> String {
    match region {
        Some(r) if !r.trim().is_empty() => r.trim().to_string(),
        _ => "__global__".to_string(),
    }
}

struct RegionalConsensusCollected {
    region_prefixes: HashMap<String, BTreeSet<String>>,
    dom_prefixes: HashMap<(String, String), BTreeSet<String>>,
    conflicted: BTreeSet<(String, String)>,
}

fn obs_consensus_dom(obs: &MinerObservation) -> Option<&str> {
    obs.structural_dom_hash
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| obs.dom_hash.as_deref().filter(|s| !s.is_empty()))
}

fn collect_regional_consensus(observations: &[MinerObservation]) -> RegionalConsensusCollected {
    let mut prefix_doms: HashMap<(String, String), BTreeSet<String>> = HashMap::new();
    for obs in observations {
        if !passes_hard_gate(obs) || obs.status_class != "ok" {
            continue;
        }
        let Some(dom) = obs_consensus_dom(obs) else {
            continue;
        };
        let reg = region_key(obs.region.as_deref());
        let pref = obs
            .ip_prefix_hash
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("__unverified__")
            .to_string();
        prefix_doms
            .entry((reg, pref))
            .or_default()
            .insert(dom.to_string());
    }

    let mut region_prefixes: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut dom_prefixes: HashMap<(String, String), BTreeSet<String>> = HashMap::new();
    let mut conflicted: BTreeSet<(String, String)> = BTreeSet::new();

    for ((reg, pref), dom_set) in prefix_doms {
        if dom_set.len() > 1 {
            conflicted.insert((reg, pref));
            continue;
        }
        if let Some(only_dom) = dom_set.into_iter().next() {
            region_prefixes
                .entry(reg.clone())
                .or_default()
                .insert(pref.clone());
            dom_prefixes
                .entry((reg, only_dom))
                .or_default()
                .insert(pref);
        }
    }

    RegionalConsensusCollected {
        region_prefixes,
        dom_prefixes,
        conflicted,
    }
}

/// Compute cross-`/24` DOM consensus within each region with equivocation rejection.
pub fn compute_consensus_scores(observations: &[MinerObservation]) -> BTreeMap<i64, f64> {
    let collected = collect_regional_consensus(observations);
    let mut scores = BTreeMap::new();

    for obs in observations {
        if !passes_hard_gate(obs) {
            scores.insert(obs.uid, 0.0);
            continue;
        }
        let dom_opt = obs_consensus_dom(obs);
        if obs.status_class == "waf_blocked" || dom_opt.is_none() {
            scores.insert(obs.uid, finite01(obs.consensus_score, 0.0));
            continue;
        }
        if obs.status_class != "ok" {
            scores.insert(obs.uid, 0.0);
            continue;
        }
        let reg = region_key(obs.region.as_deref());
        let pref = obs
            .ip_prefix_hash
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("__unverified__")
            .to_string();
        if collected.conflicted.contains(&(reg.clone(), pref)) {
            scores.insert(obs.uid, 0.0);
            continue;
        }
        let total_prefixes = collected.region_prefixes.get(&reg).map_or(0, BTreeSet::len);
        if total_prefixes == 0 {
            scores.insert(obs.uid, 0.0);
        } else if total_prefixes == 1 {
            scores.insert(obs.uid, UNCORROBORATED_MINORITY_CONSENSUS);
        } else {
            let dom = dom_opt.unwrap_or("");
            let agreed = collected
                .dom_prefixes
                .get(&(reg, dom.to_string()))
                .map_or(0, BTreeSet::len);
            scores.insert(
                obs.uid,
                finite01(agreed as f64 / total_prefixes as f64, 0.0),
            );
        }
    }
    scores
}

/// Compute bounded reward in `[0.0, 1.0]` using Hard Gate + 5-factor formula.
pub fn score_response(obs: &MinerObservation, sybil_factor: f64) -> f64 {
    if !passes_hard_gate(obs) {
        return 0.0;
    }
    let tier_mult = effective_tier_multiplier(&obs.asn_tier, obs.asn_verified);
    if tier_mult <= 0.0 {
        return 0.0;
    }
    let sf = finite01(sybil_factor, 0.0);
    if obs.status_class == "waf_blocked" {
        return round_6(finite01(WAF_PARTIAL_SCORE * tier_mult * sf, 0.0));
    }

    let c_detect = finite01(obs.correctness, 0.0);
    let s_geo = finite01(obs.geo_score, 0.0);
    let n_component = finite01(
        (0.60 * finite01(obs.consensus_score, 0.0)) + (0.40 * finite01(obs.discovery_novelty, 0.0)),
        0.0,
    );
    let q_evid = finite01(obs.evidence_quality, 0.0);
    let l_speed = compute_speed_score(obs.latency_ms, LATENCY_FLOOR_MS, obs.max_latency_ms);

    let weighted = (0.35 * c_detect)
        + (0.25 * s_geo)
        + (0.20 * n_component)
        + (0.10 * q_evid)
        + (0.10 * l_speed);
    round_6(finite01(weighted * tier_mult * sf, 0.0))
}

fn safe_sharpen(value: f64, power: f64) -> f64 {
    if !value.is_finite() || value <= 0.0 {
        return 0.0;
    }
    let out = value.powf(power);
    if out.is_finite() {
        out
    } else {
        0.0
    }
}

/// Sharpening exponent applied to EMA scores before normalization (mirrors Python
/// `subnet.reward.WEIGHTS_POWER`). A Sybil operator splitting one score `s` across `N`
/// same-prefix hotkeys gets `s/N` each (`1/k` decay), so its combined weight is
/// `N * (s/N)^p = s^p * N^(1-p)`: strictly below one honest miner for `p > 1`, and `1/N` at `p = 2`.
pub const WEIGHTS_POWER: f64 = 2.0;

/// Normalize positive scores with `^sharpen_power` sharpening to exact `1.0` via `1_000_000` integer units.
pub fn normalize_weights(
    scores: &BTreeMap<i64, f64>,
    sharpen_power: f64,
) -> Result<BTreeMap<i64, f64>> {
    if !sharpen_power.is_finite() || sharpen_power <= 0.0 {
        return Err(VantageError::Validation(
            "sharpen_power must be finite and > 0.0".to_string(),
        ));
    }
    if scores.is_empty() {
        return Ok(BTreeMap::new());
    }

    let sharpened: BTreeMap<i64, f64> = scores
        .iter()
        .map(|(&uid, &val)| (uid, safe_sharpen(val, sharpen_power)))
        .collect();
    let total: f64 = sharpened.values().sum();
    if total <= 0.0 || !total.is_finite() {
        return Ok(sharpened.keys().map(|&uid| (uid, 0.0)).collect());
    }

    let mut units: BTreeMap<i64, i64> = sharpened
        .iter()
        .map(|(&uid, &val)| (uid, ((val / total) * WEIGHT_UNITS as f64) as i64))
        .collect();
    let unit_sum: i64 = units.values().sum();
    let remainder = WEIGHT_UNITS - unit_sum;
    if remainder != 0 {
        let max_val = sharpened
            .values()
            .copied()
            .fold(f64::NEG_INFINITY, f64::max);
        let top_uids: Vec<i64> = sharpened
            .iter()
            .filter(|(_, &v)| v == max_val)
            .map(|(&uid, _)| uid)
            .collect();
        let step: i64 = if remainder > 0 { 1 } else { -1 };
        for idx in 0..remainder.unsigned_abs() as usize {
            let target_uid = top_uids[idx % top_uids.len()];
            if let Some(entry) = units.get_mut(&target_uid) {
                *entry += step;
            }
        }
    }

    Ok(units
        .into_iter()
        .map(|(uid, count)| (uid, count as f64 / WEIGHT_UNITS as f64))
        .collect())
}

/// Convert float weights to a normalised `u16` vector summing strictly to `scale` (`65535`).
pub fn normalise_weight_vector(weights: &[f64], scale: u32) -> Vec<u16> {
    let cleaned: Vec<f64> = weights
        .iter()
        .map(|&w| if w.is_finite() { w.max(0.0) } else { 0.0 })
        .collect();
    let total: f64 = cleaned.iter().sum();
    if total <= 0.0 || cleaned.is_empty() {
        return vec![0; cleaned.len()];
    }

    let raw: Vec<f64> = cleaned
        .iter()
        .map(|&w| (w / total) * scale as f64)
        .collect();
    let mut eligible: Vec<usize> = raw
        .iter()
        .enumerate()
        .filter(|(_, &val)| val >= 0.5)
        .map(|(i, _)| i)
        .collect();
    if eligible.is_empty() {
        if let Some((best_idx, _)) = raw
            .iter()
            .enumerate()
            .max_by(|(ia, a), (ib, b)| a.total_cmp(b).then_with(|| ib.cmp(ia)))
        {
            eligible.push(best_idx);
        }
    }
    let eligible_set: BTreeSet<usize> = eligible.iter().copied().collect();
    let eff: Vec<f64> = cleaned
        .iter()
        .enumerate()
        .map(|(i, &w)| if eligible_set.contains(&i) { w } else { 0.0 })
        .collect();
    let eff_total: f64 = eff.iter().sum();
    if eff_total <= 0.0 {
        return vec![0; cleaned.len()];
    }

    let eff_raw: Vec<f64> = eff
        .iter()
        .map(|&w| (w / eff_total) * scale as f64)
        .collect();
    let mut floors: Vec<u32> = eff_raw
        .iter()
        .enumerate()
        .map(|(i, &val)| {
            if eligible_set.contains(&i) {
                val.floor() as u32
            } else {
                0
            }
        })
        .collect();

    let floor_sum: u32 = floors.iter().sum();
    let remainder = scale.saturating_sub(floor_sum) as usize;

    let mut order = eligible;
    order.sort_by(|&a, &b| {
        let fa = eff_raw[a] - floors[a] as f64;
        let fb = eff_raw[b] - floors[b] as f64;
        fb.total_cmp(&fa)
            .then_with(|| eff_raw[b].total_cmp(&eff_raw[a]))
            .then_with(|| a.cmp(&b))
    });

    for k in 0..remainder {
        let idx = order[k % order.len()];
        floors[idx] += 1;
    }

    floors
        .into_iter()
        .map(|v| v.min(scale).min(u16::MAX as u32) as u16)
        .collect()
}

/// Compute bounded EMA scores with internal regional consensus, Sybil decay, and canary reset.
pub fn compute_epoch_ema(
    observations: &[MinerObservation],
    previous_ema: Option<&BTreeMap<i64, f64>>,
    alpha: f64,
) -> Result<BTreeMap<i64, f64>> {
    if !alpha.is_finite() || !(0.0..=1.0).contains(&alpha) {
        return Err(VantageError::Validation(
            "alpha must be finite in [0.0, 1.0]".to_string(),
        ));
    }

    let sybil_factors = compute_sybil_factors(observations);
    let consensus_scores = compute_consensus_scores(observations);
    let has_prev = previous_ema.is_some_and(|m| !m.is_empty());
    let mut ema_scores = BTreeMap::new();

    for obs in observations {
        if !obs.canary_passed {
            ema_scores.insert(obs.uid, 0.0);
            continue;
        }
        let mut effective_obs = obs.clone();
        effective_obs.consensus_score = *consensus_scores.get(&obs.uid).unwrap_or(&0.0);
        let sf = *sybil_factors.get(&obs.uid).unwrap_or(&1.0);
        let raw = score_response(&effective_obs, sf);
        let prior = match previous_ema.and_then(|m| m.get(&obs.uid).copied()) {
            Some(p) => finite01(p, 0.0),
            // On ongoing epochs (epoch 2+), newly arrived/rotated UIDs ramp up from 0.0.
            None if has_prev => 0.0,
            None => raw,
        };
        ema_scores.insert(
            obs.uid,
            finite01((alpha * raw) + ((1.0 - alpha) * prior), 0.0),
        );
    }
    Ok(ema_scores)
}

/// Aggregate epoch observations with Sybil clustering, EMA, and canary reset, returning normalized weights.
pub fn compute_epoch_weights(
    observations: &[MinerObservation],
    previous_ema: Option<&BTreeMap<i64, f64>>,
    alpha: f64,
) -> Result<BTreeMap<i64, f64>> {
    let ema = compute_epoch_ema(observations, previous_ema, alpha)?;
    normalize_weights(&ema, WEIGHTS_POWER)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidatorProfile {
    pub uid: i64,
    pub label: String,
    pub stake: f64,
    #[serde(default = "default_honest_strategy")]
    pub strategy: String, // "honest" | "weight_copier" | "noisy" | "colluding"
    #[serde(default)]
    pub noise_scale: f64,
    #[serde(default = "default_copy_lag")]
    pub copy_lag_epochs: usize,
    #[serde(default)]
    pub collude_target_uid: Option<i64>,
    #[serde(default)]
    pub custom_weights: Option<BTreeMap<i64, f64>>,
}

fn default_honest_strategy() -> String {
    "honest".to_string()
}
fn default_copy_lag() -> usize {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YumaEpochRecord {
    pub epoch: usize,
    pub validator_weights: BTreeMap<i64, BTreeMap<i64, f64>>,
    pub consensus_weights: BTreeMap<i64, f64>,
    pub clipped_weights: BTreeMap<i64, BTreeMap<i64, f64>>,
    pub validator_alignment: BTreeMap<i64, f64>,
    pub miner_incentives: BTreeMap<i64, f64>,
    pub validator_bonds: BTreeMap<i64, BTreeMap<i64, f64>>,
    pub validator_dividends: BTreeMap<i64, f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Crv3Comparison {
    pub copier_uids: Vec<i64>,
    pub crv3_enabled_final_dividends: BTreeMap<i64, f64>,
    pub crv3_disabled_final_dividends: BTreeMap<i64, f64>,
    pub crv3_enabled_mean_dividends: BTreeMap<i64, f64>,
    pub crv3_disabled_mean_dividends: BTreeMap<i64, f64>,
    pub copier_dividend_reduction: BTreeMap<i64, f64>,
    pub copier_penalized_under_crv3: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YumaSimulationResult {
    pub commit_reveal_enabled: bool,
    pub kappa: f64,
    pub bond_alpha: f64,
    pub num_epochs: usize,
    pub normalized_stakes: BTreeMap<i64, f64>,
    pub epochs: Vec<YumaEpochRecord>,
    pub final_consensus_weights: BTreeMap<i64, f64>,
    pub final_miner_incentives: BTreeMap<i64, f64>,
    pub final_validator_bonds: BTreeMap<i64, BTreeMap<i64, f64>>,
    pub final_validator_dividends: BTreeMap<i64, f64>,
    pub mean_validator_dividends: BTreeMap<i64, f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crv3_comparison: Option<Crv3Comparison>,
}

fn normalize_stakes(validators: &[ValidatorProfile]) -> Result<BTreeMap<i64, f64>> {
    if validators.is_empty() {
        return Err(VantageError::Validation(
            "validators must not be empty".to_string(),
        ));
    }
    let mut cleaned = BTreeMap::new();
    for val in validators {
        if cleaned.contains_key(&val.uid) {
            return Err(VantageError::Validation(format!(
                "Duplicate validator uid: {}",
                val.uid
            )));
        }
        if !val.stake.is_finite() || val.stake <= 0.0 {
            return Err(VantageError::Validation(format!(
                "Validator {} stake must be finite and > 0",
                val.uid
            )));
        }
        cleaned.insert(val.uid, val.stake);
    }
    let total: f64 = cleaned.values().sum();
    Ok(cleaned
        .into_iter()
        .map(|(uid, s)| (uid, s / total))
        .collect())
}

fn normalize_simple_vector(vec: &BTreeMap<i64, f64>, miner_uids: &[i64]) -> BTreeMap<i64, f64> {
    let pos: BTreeMap<i64, f64> = miner_uids
        .iter()
        .map(|&uid| {
            let val = vec.get(&uid).copied().unwrap_or(0.0);
            let clean = if val.is_finite() { val.max(0.0) } else { 0.0 };
            (uid, clean)
        })
        .collect();
    let tot: f64 = pos.values().sum();
    if tot <= 0.0 || !tot.is_finite() {
        return miner_uids.iter().map(|&uid| (uid, 0.0)).collect();
    }
    miner_uids
        .iter()
        .map(|&uid| (uid, pos[&uid] / tot))
        .collect()
}

fn compute_stake_weighted_consensus(
    validator_weights: &BTreeMap<i64, BTreeMap<i64, f64>>,
    normalized_stakes: &BTreeMap<i64, f64>,
    miner_uids: &[i64],
    kappa: f64,
) -> BTreeMap<i64, f64> {
    let mut consensus = BTreeMap::new();
    let threshold = kappa.clamp(1e-9, 1.0);
    for &m_uid in miner_uids {
        let mut pairs: Vec<(f64, f64)> = normalized_stakes
            .iter()
            .map(|(&v_uid, &stake)| {
                let w = validator_weights
                    .get(&v_uid)
                    .and_then(|m| m.get(&m_uid).copied())
                    .unwrap_or(0.0);
                (w, stake)
            })
            .collect();
        pairs.sort_by(|a, b| b.0.total_cmp(&a.0));
        let mut cum_stake = 0.0;
        let mut w_c = 0.0;
        for (weight_val, stake_share) in pairs {
            cum_stake += stake_share;
            if cum_stake >= threshold - 1e-12 {
                w_c = weight_val;
                break;
            }
        }
        consensus.insert(m_uid, round_6(w_c.max(0.0)));
    }
    consensus
}

fn build_epoch_observations(
    base_obs: &[MinerObservation],
    epochs: usize,
) -> Result<Vec<Vec<MinerObservation>>> {
    if base_obs.is_empty() {
        return Err(VantageError::Validation(
            "miner_observations must not be empty".to_string(),
        ));
    }
    if epochs == 1 {
        return Ok(vec![base_obs.to_vec()]);
    }
    let mut out_epochs = Vec::with_capacity(epochs);
    out_epochs.push(base_obs.to_vec());
    let n_miners = base_obs.len();
    for ep_idx in 1..epochs {
        let mut shifted = Vec::with_capacity(n_miners);
        for (pos, obs) in base_obs.iter().enumerate() {
            if !obs.evidence_valid || !obs.canary_passed || obs.status_class != "ok" {
                shifted.push(obs.clone());
                continue;
            }
            let scout_slot = (pos + ep_idx) % n_miners;
            let novelty = if scout_slot == 0 {
                0.95
            } else if scout_slot == 1 {
                0.20
            } else {
                0.45 + 0.05 * ((scout_slot % 4) as f64)
            };
            let corr_delta = if scout_slot == 0 {
                0.04
            } else if scout_slot == 1 {
                -0.08
            } else {
                0.0
            };
            let new_corr = round_6((obs.correctness + corr_delta).clamp(0.05, 1.0));
            let mut next = obs.clone();
            next.correctness = new_corr;
            next.discovery_novelty = novelty;
            shifted.push(next);
        }
        out_epochs.push(shifted);
    }
    Ok(out_epochs)
}

/// Deterministic LCG pseudo-random helper in `[-scale, scale]` for noisy validator perturbation.
fn deterministic_noise(seed: u64, scale: f64) -> f64 {
    let mixed = seed
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    let unit = ((mixed >> 11) as f64) / ((1u64 << 53) as f64); // [0, 1)
    ((unit * 2.0) - 1.0) * scale
}

/// Simulate multi-validator stake-weighted Yuma Consensus and Commit-Reveal v3 (CRv3).
pub fn run_yuma_consensus_simulation(
    validators: &[ValidatorProfile],
    miner_observations: &[MinerObservation],
    kappa: f64,
    bond_alpha: f64,
    commit_reveal_enabled: bool,
    epochs: usize,
    include_counterfactual: bool,
) -> Result<YumaSimulationResult> {
    if epochs < 1 {
        return Err(VantageError::Validation("epochs must be >= 1".to_string()));
    }
    if !kappa.is_finite() || kappa <= 0.0 || kappa >= 1.0 {
        return Err(VantageError::Validation(
            "kappa must be finite in (0.0, 1.0)".to_string(),
        ));
    }
    if !bond_alpha.is_finite() || bond_alpha <= 0.0 || bond_alpha > 1.0 {
        return Err(VantageError::Validation(
            "bond_alpha must be finite in (0.0, 1.0]".to_string(),
        ));
    }

    let normalized_stakes = normalize_stakes(validators)?;
    let epoch_obs_list = build_epoch_observations(miner_observations, epochs)?;
    let mut uid_set = BTreeSet::new();
    for ep in &epoch_obs_list {
        for obs in ep {
            uid_set.insert(obs.uid);
        }
    }
    if uid_set.is_empty() {
        return Err(VantageError::Validation(
            "No miner UIDs present in miner_observations".to_string(),
        ));
    }
    let miner_uids: Vec<i64> = uid_set.into_iter().collect();
    let uniform_weights: BTreeMap<i64, f64> = miner_uids
        .iter()
        .map(|&uid| (uid, 1.0 / miner_uids.len() as f64))
        .collect();

    let mut validator_emas: HashMap<i64, Option<BTreeMap<i64, f64>>> =
        validators.iter().map(|v| (v.uid, None)).collect();
    let mut bonds: BTreeMap<i64, BTreeMap<i64, f64>> = validators
        .iter()
        .map(|v| (v.uid, miner_uids.iter().map(|&m| (m, 0.0)).collect()))
        .collect();
    let mut consensus_history: Vec<BTreeMap<i64, f64>> = Vec::with_capacity(epochs);
    let mut epoch_records: Vec<YumaEpochRecord> = Vec::with_capacity(epochs);

    for (ep_idx, obs_batch) in epoch_obs_list.iter().enumerate() {
        let mut non_copier_weights: BTreeMap<i64, BTreeMap<i64, f64>> = BTreeMap::new();
        for val in validators {
            if val.strategy == "weight_copier" {
                continue;
            }
            if let Some(ref custom) = val.custom_weights {
                non_copier_weights.insert(val.uid, normalize_simple_vector(custom, &miner_uids));
                continue;
            }
            if val.strategy == "colluding" {
                let target = val
                    .collude_target_uid
                    .filter(|t| miner_uids.contains(t))
                    .unwrap_or_else(|| *miner_uids.last().expect("non-empty"));
                let vec = miner_uids
                    .iter()
                    .map(|&uid| (uid, if uid == target { 1.0 } else { 0.0 }))
                    .collect();
                non_copier_weights.insert(val.uid, vec);
                continue;
            }

            let perturbed: Vec<MinerObservation> =
                if val.strategy == "noisy" || val.noise_scale > 0.0 {
                    let scale = if val.noise_scale > 0.0 {
                        val.noise_scale
                    } else {
                        0.08
                    };
                    obs_batch
                        .iter()
                        .enumerate()
                        .map(|(i, o)| {
                            let seed = ((val.uid as u64).wrapping_mul(1009))
                                .wrapping_add((ep_idx as u64).wrapping_mul(97))
                                .wrapping_add((i as u64).wrapping_mul(31))
                                .wrapping_add(42);
                            let delta = deterministic_noise(seed, scale);
                            let mut clone = o.clone();
                            clone.correctness = (o.correctness + delta).clamp(0.0, 1.0);
                            clone
                        })
                        .collect()
                } else {
                    obs_batch.to_vec()
                };

            let prev = validator_emas.get(&val.uid).and_then(|o| o.as_ref());
            let next_ema = compute_epoch_ema(&perturbed, prev, 0.50)?;
            let raw_w = normalize_weights(&next_ema, WEIGHTS_POWER)?;
            validator_emas.insert(val.uid, Some(next_ema));
            non_copier_weights.insert(val.uid, normalize_simple_vector(&raw_w, &miner_uids));
        }

        let live_copy_vec = if !non_copier_weights.is_empty() {
            let nc_stake_sum: f64 = non_copier_weights
                .keys()
                .map(|u| normalized_stakes[u])
                .sum();
            let nc_stakes: BTreeMap<i64, f64> = non_copier_weights
                .keys()
                .map(|&u| (u, normalized_stakes[&u] / nc_stake_sum))
                .collect();
            let live_target = compute_stake_weighted_consensus(
                &non_copier_weights,
                &nc_stakes,
                &miner_uids,
                kappa,
            );
            normalize_simple_vector(&live_target, &miner_uids)
        } else {
            uniform_weights.clone()
        };

        let mut validator_weights = non_copier_weights;
        for val in validators {
            if val.strategy != "weight_copier" {
                continue;
            }
            if !commit_reveal_enabled {
                validator_weights.insert(val.uid, live_copy_vec.clone());
            } else {
                let lag = val.copy_lag_epochs.max(1);
                if ep_idx >= lag {
                    let src_idx = ep_idx - lag;
                    let stale = normalize_simple_vector(&consensus_history[src_idx], &miner_uids);
                    validator_weights.insert(val.uid, stale);
                } else {
                    validator_weights.insert(val.uid, uniform_weights.clone());
                }
            }
        }

        let consensus_w = compute_stake_weighted_consensus(
            &validator_weights,
            &normalized_stakes,
            &miner_uids,
            kappa,
        );
        consensus_history.push(consensus_w.clone());

        let mut clipped_weights: BTreeMap<i64, BTreeMap<i64, f64>> = BTreeMap::new();
        let mut validator_alignment: BTreeMap<i64, f64> = BTreeMap::new();
        for val in validators {
            let mut clipped_row = BTreeMap::new();
            let mut sum_align = 0.0;
            for &m_uid in &miner_uids {
                let w = validator_weights[&val.uid]
                    .get(&m_uid)
                    .copied()
                    .unwrap_or(0.0);
                let cw = w.min(consensus_w[&m_uid]);
                sum_align += cw;
                clipped_row.insert(m_uid, round_6(cw));
            }
            validator_alignment.insert(val.uid, round_6(sum_align));
            clipped_weights.insert(val.uid, clipped_row);
        }

        let mut raw_ranks: BTreeMap<i64, f64> = BTreeMap::new();
        for &m_uid in &miner_uids {
            let r: f64 = validators
                .iter()
                .map(|v| {
                    let w = validator_weights[&v.uid]
                        .get(&m_uid)
                        .copied()
                        .unwrap_or(0.0);
                    let cw = w.min(consensus_w[&m_uid]);
                    normalized_stakes[&v.uid] * cw
                })
                .sum();
            raw_ranks.insert(m_uid, r);
        }
        let rank_sum: f64 = raw_ranks.values().sum();
        let miner_incentives: BTreeMap<i64, f64> = miner_uids
            .iter()
            .map(|&m_uid| {
                let val = if rank_sum > 0.0 {
                    round_6(raw_ranks[&m_uid] / rank_sum)
                } else {
                    0.0
                };
                (m_uid, val)
            })
            .collect();

        for &m_uid in &miner_uids {
            let denom = raw_ranks[&m_uid];
            for val in validators {
                let w = validator_weights[&val.uid]
                    .get(&m_uid)
                    .copied()
                    .unwrap_or(0.0);
                let cw = w.min(consensus_w[&m_uid]);
                let delta_b = if denom > 0.0 {
                    (normalized_stakes[&val.uid] * cw) / denom
                } else {
                    0.0
                };
                let prior_b = bonds[&val.uid][&m_uid];
                let next_b = (bond_alpha * delta_b) + ((1.0 - bond_alpha) * prior_b);
                if let Some(row) = bonds.get_mut(&val.uid) {
                    row.insert(m_uid, next_b);
                }
            }
        }

        let mut raw_dividends: BTreeMap<i64, f64> = BTreeMap::new();
        for val in validators {
            let d: f64 = miner_uids
                .iter()
                .map(|&m_uid| bonds[&val.uid][&m_uid] * miner_incentives[&m_uid])
                .sum();
            raw_dividends.insert(val.uid, d);
        }
        let div_sum: f64 = raw_dividends.values().sum();
        let validator_dividends: BTreeMap<i64, f64> = validators
            .iter()
            .map(|v| {
                let val = if div_sum > 0.0 {
                    round_6(raw_dividends[&v.uid] / div_sum)
                } else {
                    0.0
                };
                (v.uid, val)
            })
            .collect();

        let rounded_vweights = validator_weights
            .into_iter()
            .map(|(v_uid, m)| {
                (
                    v_uid,
                    m.into_iter().map(|(mu, w)| (mu, round_6(w))).collect(),
                )
            })
            .collect();
        let rounded_bonds = bonds
            .iter()
            .map(|(&v_uid, m)| (v_uid, m.iter().map(|(&mu, &b)| (mu, round_6(b))).collect()))
            .collect();

        epoch_records.push(YumaEpochRecord {
            epoch: ep_idx + 1,
            validator_weights: rounded_vweights,
            consensus_weights: consensus_w,
            clipped_weights,
            validator_alignment,
            miner_incentives,
            validator_bonds: rounded_bonds,
            validator_dividends,
        });
    }

    let mean_validator_dividends: BTreeMap<i64, f64> = validators
        .iter()
        .map(|val| {
            let sum: f64 = epoch_records
                .iter()
                .map(|ep| ep.validator_dividends[&val.uid])
                .sum();
            (val.uid, round_6(sum / epoch_records.len() as f64))
        })
        .collect();

    let last = epoch_records.last().expect("at least one epoch").clone();
    let rounded_stakes = normalized_stakes
        .into_iter()
        .map(|(u, s)| (u, round_6(s)))
        .collect();

    let mut result = YumaSimulationResult {
        commit_reveal_enabled,
        kappa,
        bond_alpha,
        num_epochs: epochs,
        normalized_stakes: rounded_stakes,
        epochs: epoch_records,
        final_consensus_weights: last.consensus_weights,
        final_miner_incentives: last.miner_incentives,
        final_validator_bonds: last.validator_bonds,
        final_validator_dividends: last.validator_dividends,
        mean_validator_dividends,
        crv3_comparison: None,
    };

    let has_copier = validators.iter().any(|v| v.strategy == "weight_copier");
    if include_counterfactual && has_copier {
        let counter = run_yuma_consensus_simulation(
            validators,
            miner_observations,
            kappa,
            bond_alpha,
            !commit_reveal_enabled,
            epochs,
            false,
        )?;
        let (cr_on, cr_off) = if commit_reveal_enabled {
            (&result, &counter)
        } else {
            (&counter, &result)
        };
        let copier_uids: Vec<i64> = validators
            .iter()
            .filter(|v| v.strategy == "weight_copier")
            .map(|v| v.uid)
            .collect();
        let copier_dividend_reduction: BTreeMap<i64, f64> = copier_uids
            .iter()
            .map(|&uid| {
                (
                    uid,
                    round_6(
                        cr_off.final_validator_dividends[&uid]
                            - cr_on.final_validator_dividends[&uid],
                    ),
                )
            })
            .collect();
        let copier_penalized_under_crv3 = copier_uids.iter().all(|uid| {
            cr_on.final_validator_dividends[uid] < cr_off.final_validator_dividends[uid]
        });
        result.crv3_comparison = Some(Crv3Comparison {
            copier_uids,
            crv3_enabled_final_dividends: cr_on.final_validator_dividends.clone(),
            crv3_disabled_final_dividends: cr_off.final_validator_dividends.clone(),
            crv3_enabled_mean_dividends: cr_on.mean_validator_dividends.clone(),
            crv3_disabled_mean_dividends: cr_off.mean_validator_dividends.clone(),
            copier_dividend_reduction,
            copier_penalized_under_crv3,
        });
    }

    Ok(result)
}
