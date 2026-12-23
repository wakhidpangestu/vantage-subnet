//! Threat feed (`GET /v1/feed`), subnet telemetry (`GET /v1/telemetry`),
//! and live Yuma incentive simulator (`POST /v1/simulate`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use rusqlite::params;
use serde::Deserialize;
use serde_json::{json, Value};

use vantage_core::protocol::round_6;
use vantage_core::reward::{
    compute_consensus_scores, compute_epoch_weights, compute_sybil_factors,
    normalise_weight_vector, passes_hard_gate, score_response, tier_multiplier, MinerObservation,
    U16_MAX_SCALE,
};

use crate::validator::load_validator_state_from;

use super::auth::{check_sliding_bucket, client_ip_str};
use super::db::open_read_conn;
use super::{
    api_err, db_err, join_err, normalize_region, round_4, ApiErr, GatewayState, MAX_SIMULATE_MINERS,
};

#[derive(Debug, Deserialize)]
pub(crate) struct FeedQuery {
    #[serde(default = "default_feed_limit")]
    limit: usize,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    include_simulated: bool,
}

fn default_feed_limit() -> usize {
    50
}

pub(crate) async fn threat_feed(
    State(state): State<GatewayState>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<FeedQuery>,
) -> Result<Json<Value>, ApiErr> {
    check_sliding_bucket(
        &state.read_rate_buckets,
        &format!(
            "read:{}",
            client_ip_str(&state.cfg, &headers, Some(peer_addr))
        ),
        state.cfg.read_rate_limit_per_min,
    )?;
    if q.include_simulated && state.cfg.disable_synthetic_fallback {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Simulated feed items disabled when VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1",
        ));
    }
    let limit = q.limit.clamp(1, 200) as i64;
    let norm_region = match q.region {
        Some(ref r) => {
            Some(normalize_region(r).map_err(|e| api_err(StatusCode::UNPROCESSABLE_ENTITY, e))?)
        }
        None => None,
    };
    let include_sim = q.include_simulated;
    let db_path = state.cfg.db_path.clone();

    let items = tokio::task::spawn_blocking(move || -> Result<Vec<Value>, ApiErr> {
        let conn = open_read_conn(&db_path).map_err(|e| db_err("threat_feed_open", e))?;
        let mut where_clause = String::from("WHERE is_cloaked = 1");
        if !include_sim {
            where_clause.push_str(" AND is_simulated = 0");
        }
        if norm_region.is_some() {
            where_clause.push_str(" AND target_region = ?1");
        }
        let sql = format!(
            "SELECT domain, sanitized_url, target_region, cloaking_delta, risk_score,
                    drainer_signals, evidence_hash, probe_source, is_simulated, execution_mode,
                    scan_count, first_seen_at, last_seen_at
             FROM scans
             {where_clause}
             ORDER BY last_seen_at DESC, id DESC
             LIMIT {}",
            limit
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| db_err("threat_feed_prepare", e))?;

        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<Value> {
            let is_sim = r.get::<_, i64>(8)? != 0;
            let exec_mode: String = r.get(9)?;
            let provenance = if is_sim || exec_mode == "synthetic_simulation" {
                "synthetic_simulation"
            } else if exec_mode == "validator_consensus" {
                "validator_consensus"
            } else {
                "single_host_canary"
            };
            let sigs: Vec<String> =
                serde_json::from_str(&r.get::<_, String>(5)?).unwrap_or_default();
            Ok(json!({
                "domain": r.get::<_, String>(0)?,
                "sanitized_url": r.get::<_, String>(1)?,
                "target_region": r.get::<_, String>(2)?,
                "cloaking_delta": r.get::<_, f64>(3)?,
                "risk_score": r.get::<_, f64>(4)?,
                "drainer_signals": sigs,
                "evidence_hash": r.get::<_, String>(6)?,
                "probe_source": r.get::<_, String>(7)?,
                "is_simulated": is_sim,
                "execution_mode": exec_mode,
                "feed_provenance": provenance,
                "scan_count": r.get::<_, i64>(10)?,
                "first_seen_at": r.get::<_, String>(11)?,
                "last_seen_at": r.get::<_, String>(12)?,
            }))
        };

        let rows = if let Some(ref reg) = norm_region {
            stmt.query_map(params![reg], map_row)
        } else {
            stmt.query_map([], map_row)
        }
        .map_err(|e| db_err("threat_feed_query", e))?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| db_err("threat_feed_row", e))?);
        }
        Ok(out)
    })
    .await
    .map_err(|e| join_err("threat_feed", e))??;

    let response_is_simulated = !items.is_empty()
        && items
            .iter()
            .all(|i| i["is_simulated"].as_bool() == Some(true));
    let response_provenance = if items.is_empty() {
        "single_host_canary"
    } else if items
        .iter()
        .all(|i| i["feed_provenance"].as_str() == Some("validator_consensus"))
    {
        "validator_consensus"
    } else if items
        .iter()
        .all(|i| i["feed_provenance"].as_str() == Some("synthetic_simulation"))
    {
        "synthetic_simulation"
    } else if items
        .iter()
        .all(|i| i["feed_provenance"].as_str() == Some("single_host_canary"))
    {
        "single_host_canary"
    } else {
        "mixed"
    };

    Ok(Json(json!({
        "count": items.len(),
        "items": items,
        "is_simulated": response_is_simulated,
        "include_simulated": include_sim,
        "execution_mode": "sqlite_gateway",
        "feed_provenance": response_provenance,
    })))
}

pub(crate) async fn network_health(State(state): State<GatewayState>) -> Json<Value> {
    let val_state = load_validator_state_from(
        state.cfg.shared_validator_state.as_ref(),
        state.cfg.validator_state_path.as_ref(),
    )
    .await;
    let (netuid, epoch, miner_count, verified_geo_count, egress_verified_count, mode) =
        if let Some(vs) = val_state {
            let runtime = vs.get("runtime_metadata");
            let netuid = runtime
                .and_then(|m| m.get("netuid"))
                .and_then(Value::as_i64)
                .or(state.cfg.netuid);
            let epoch = runtime
                .and_then(|m| m.get("epoch_count").or_else(|| m.get("epoch")))
                .and_then(Value::as_i64);
            let miners_len = vs
                .get("weights")
                .and_then(Value::as_object)
                .map(|m| m.len())
                .unwrap_or(0);
            let vr_len = vs
                .get("verified_regions")
                .and_then(Value::as_object)
                .map(|m| m.len())
                .unwrap_or(0);
            let ev_len = vs
                .get("region_claim_status")
                .and_then(Value::as_object)
                .map(|m| {
                    m.values()
                        .filter(|v| v.as_str() == Some("egress_verified"))
                        .count()
                })
                .unwrap_or(0);
            (
                netuid,
                epoch,
                miners_len,
                vr_len,
                ev_len,
                "persisted_local_validator",
            )
        } else {
            (state.cfg.netuid, None, 0, 0, 0, "standby")
        };

    Json(json!({
        "status": "ok",
        "engine": "vantage-rs",
        "netuid": netuid,
        "epoch": epoch,
        "miner_count": miner_count,
        "verified_geo_count": verified_geo_count,
        "egress_verified_count": egress_verified_count,
        "execution_mode": mode,
        "production_mode": state.cfg.production_mode,
    }))
}

/// The witness without the address a miner browses from. That can be somebody's home, and this
/// route is public. The axon address stays, because the miner publishes it on chain itself.
fn public_network_witness(meta: Option<&serde_json::Map<String, Value>>) -> Value {
    let mut witness = meta
        .and_then(|m| m.get("network_witness"))
        .cloned()
        .unwrap_or(Value::Null);
    if let Some(fields) = witness.as_object_mut() {
        fields.remove("external_witness_egress_ip");
    }
    witness
}

pub(crate) async fn telemetry(
    State(state): State<GatewayState>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiErr> {
    check_sliding_bucket(
        &state.read_rate_buckets,
        &format!(
            "read:{}",
            client_ip_str(&state.cfg, &headers, Some(peer_addr))
        ),
        state.cfg.read_rate_limit_per_min,
    )?;

    let val_state = load_validator_state_from(
        state.cfg.shared_validator_state.as_ref(),
        state.cfg.validator_state_path.as_ref(),
    )
    .await;
    if val_state.is_none() && state.cfg.disable_synthetic_fallback {
        return Err(api_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "Synthetic cohort fallback disabled; configure VANTAGE_VALIDATOR_STATE_PATH",
        ));
    }

    let db_path = state.cfg.db_path.clone();
    let (region_stats, sim_count, total_credits) =
        tokio::task::spawn_blocking(move || -> Result<(Vec<Value>, i64, i64), ApiErr> {
            let conn = open_read_conn(&db_path).map_err(|e| db_err("telemetry_open", e))?;
            let mut stmt = conn
                .prepare(
                    "SELECT target_region,
                            COUNT(*) AS unique_urls,
                            SUM(scan_count) AS total_scans,
                            SUM(is_cloaked) AS cloaked_count,
                            ROUND(AVG(cloaking_delta), 4) AS avg_cloaking_delta
                     FROM scans
                     WHERE is_simulated = 0
                     GROUP BY target_region
                     ORDER BY total_scans DESC",
                )
                .map_err(|e| db_err("telemetry_prepare", e))?;
            let reg_rows = stmt
                .query_map([], |r| {
                    let unique_urls: i64 = r.get(1)?;
                    let cloaked: i64 = r.get::<_, Option<i64>>(3)?.unwrap_or(0);
                    Ok(json!({
                        "region": r.get::<_, String>(0)?,
                        "unique_urls": unique_urls,
                        "total_scans": r.get::<_, Option<i64>>(2)?.unwrap_or(0),
                        "cloaked_count": cloaked,
                        "clean_count": unique_urls - cloaked,
                        "avg_cloaking_delta": r.get::<_, Option<f64>>(4)?.unwrap_or(0.0),
                    }))
                })
                .map_err(|e| db_err("telemetry_query", e))?;

            let mut stats = Vec::new();
            for row in reg_rows {
                stats.push(row.map_err(|e| db_err("telemetry_row", e))?);
            }
            let sim_count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM scans WHERE is_simulated = 1",
                    [],
                    |r| r.get(0),
                )
                .map_err(|e| db_err("telemetry_sim_count", e))?;
            let total_credits: i64 = conn
                .query_row(
                    "SELECT COALESCE(SUM(credits_used), 0) FROM api_metering",
                    [],
                    |r| r.get(0),
                )
                .map_err(|e| db_err("telemetry_credits", e))?;
            Ok((stats, sim_count, total_credits))
        })
        .await
        .map_err(|e| join_err("telemetry", e))??;

    let mut miners: Vec<Value> = Vec::new();
    let mut tier_1_weights: Vec<f64> = Vec::new();
    let mut tier_025_weights: Vec<f64> = Vec::new();

    if let Some(vs) = val_state {
        let weights_map = vs
            .get("weights")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let ema_map = vs
            .get("ema_scores")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let snap_map = vs
            .get("miners_snapshot")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let vr_map = vs
            .get("verified_regions")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let tiers_map = vs
            .get("asn_tiers")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let cs_map = vs
            .get("region_claim_status")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let op_map = vs
            .get("observed_prefixes")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let runtime = vs
            .get("runtime_metadata")
            .cloned()
            .unwrap_or_else(|| json!({}));

        let inclusion_confirmed = runtime
            .get("last_weight_inclusion")
            .and_then(Value::as_object)
            .is_some_and(|inc| {
                inc.get("included").and_then(Value::as_bool) == Some(true)
                    || inc.get("finalized").and_then(Value::as_bool) == Some(true)
            });
        let local_tx_submitted = runtime
            .get("last_weight_tx_status")
            .and_then(Value::as_str)
            .is_some_and(|s| s == "submitted" || s.starts_with("submitted:"));

        let (execution_mode, chain_verification_status) = if inclusion_confirmed {
            ("onchain_verified", "rpc_verified")
        } else if local_tx_submitted {
            ("persisted_local_validator", "unverified_local_metadata")
        } else {
            ("persisted_local_validator", "offchain_local_state")
        };

        let mut uid_keys: BTreeSet<i64> = BTreeSet::new();
        for k in weights_map
            .keys()
            .chain(ema_map.keys())
            .chain(snap_map.keys())
        {
            if let Ok(u) = k.parse::<i64>() {
                uid_keys.insert(u);
            }
        }
        for uid_int in uid_keys {
            let uid_str = uid_int.to_string();
            let w = weights_map
                .get(&uid_str)
                .and_then(Value::as_f64)
                .map(round_6);
            let ema_v = ema_map.get(&uid_str).and_then(Value::as_f64).map(round_6);
            let meta = snap_map.get(&uid_str).and_then(Value::as_object);
            let region = meta
                .and_then(|m| m.get("region").and_then(Value::as_str))
                .or_else(|| vr_map.get(&uid_str).and_then(Value::as_str))
                .unwrap_or("unobserved");
            let asn_tier = meta
                .and_then(|m| m.get("asn_tier").and_then(Value::as_str))
                .or_else(|| tiers_map.get(&uid_str).and_then(Value::as_str))
                .unwrap_or("unobserved");
            let mult = meta
                .and_then(|m| m.get("tier_multiplier").and_then(Value::as_f64))
                .or_else(|| {
                    let m = tier_multiplier(asn_tier);
                    if m > 0.0 {
                        Some(m)
                    } else {
                        None
                    }
                });
            if let Some(wv) = w {
                if asn_tier == "residential" || asn_tier == "mobile" {
                    tier_1_weights.push(wv);
                } else if asn_tier == "datacenter" {
                    tier_025_weights.push(wv);
                }
            }
            let ip_prefix = meta
                .and_then(|m| m.get("ip_prefix_hash").and_then(Value::as_str))
                .or_else(|| op_map.get(&uid_str).and_then(Value::as_str));
            let claim_status = meta
                .and_then(|m| m.get("region_claim_status").and_then(Value::as_str))
                .or_else(|| cs_map.get(&uid_str).and_then(Value::as_str))
                .unwrap_or_else(|| {
                    if vr_map.contains_key(&uid_str) {
                        "verified"
                    } else {
                        "unobserved"
                    }
                });

            miners.push(json!({
                "uid": uid_int,
                "region": region,
                "region_claim_status": claim_status,
                "asn_tier": asn_tier,
                "tier_multiplier": mult,
                "ip_prefix_hash": ip_prefix,
                "sybil_factor": meta.and_then(|m| m.get("sybil_factor")).cloned().unwrap_or(Value::Null),
                "collusion_factor": meta.and_then(|m| m.get("collusion_factor")).cloned().unwrap_or(Value::Null),
                "false_positive": meta.and_then(|m| m.get("false_positive")).and_then(Value::as_bool).unwrap_or(false),
                "hard_gate_passed": meta.and_then(|m| m.get("hard_gate_passed")).cloned().unwrap_or(Value::Null),
                "canary_passed": meta.and_then(|m| m.get("canary_passed")).cloned().unwrap_or(Value::Null),
                "latency_ms": meta.and_then(|m| m.get("latency_ms")).cloned().unwrap_or(Value::Null),
                "correctness": meta.and_then(|m| m.get("correctness")).cloned().unwrap_or(Value::Null),
                "geo_score": meta.and_then(|m| m.get("geo_score")).cloned().unwrap_or(Value::Null),
                "status_class": meta.and_then(|m| m.get("status_class")).and_then(Value::as_str).unwrap_or("unobserved"),
                "ema": ema_v,
                "weight": w,
                "network_witness": public_network_witness(meta),
            }));
        }

        let epoch_val = runtime
            .get("epoch_count")
            .or_else(|| runtime.get("epoch"))
            .and_then(Value::as_i64);
        let canary_ratio_pct = runtime.get("canary_ratio_pct").and_then(Value::as_f64);
        let netuid = runtime.get("netuid").and_then(Value::as_i64);
        let block_number = runtime.get("block_number").and_then(Value::as_i64);

        return Ok(Json(json!({
            "engine": "vantage-rs",
            "netuid": netuid,
            "block_number": block_number,
            "epoch": epoch_val,
            "canary_ratio_pct": canary_ratio_pct,
            "weights": weights_map,
            "ema": ema_map,
            "tier_multipliers": {
                "residential": 1.0,
                "mobile": 1.0,
                "datacenter": 0.25,
            },
            "tier_comparison": {
                "1.0x": {
                    "tiers": ["residential", "mobile"],
                    "miner_count": tier_1_weights.len(),
                    "total_weight": round_6(tier_1_weights.iter().sum()),
                },
                "0.25x": {
                    "tiers": ["datacenter"],
                    "miner_count": tier_025_weights.len(),
                    "total_weight": round_6(tier_025_weights.iter().sum()),
                },
            },
            "miners": miners,
            "region_stats": region_stats,
            "simulated_scan_count": sim_count,
            "total_api_credits_used": total_credits,
            "execution_mode": execution_mode,
            "onchain_confirmed": inclusion_confirmed,
            "chain_synced": execution_mode == "onchain_verified",
            "chain_verification_status": chain_verification_status,
            "is_simulated": false,
            "billing_status": "demo_metering_not_billing",
            "mechanism": mechanism_telemetry(&runtime),
            "validator_runtime": runtime,
        })));
    }

    // Synthetic cohort fallback when no validator_state.json exists and synthetic fallback is enabled.
    let cohort = vec![
        (
            "APAC-ID",
            MinerObservation {
                uid: 1,
                correctness: 0.96,
                geo_score: 0.95,
                consensus_score: 1.0,
                discovery_novelty: 0.85,
                latency_ms: 1350.0,
                asn_tier: "residential".to_string(),
                ip_prefix_hash: Some("pref_id_1".to_string()),
                dom_hash: Some("dom_ref".to_string()),
                ..Default::default()
            },
        ),
        (
            "APAC-SG",
            MinerObservation {
                uid: 2,
                correctness: 0.94,
                geo_score: 0.92,
                consensus_score: 1.0,
                discovery_novelty: 0.70,
                latency_ms: 1600.0,
                asn_tier: "residential".to_string(),
                ip_prefix_hash: Some("pref_sg_2".to_string()),
                dom_hash: Some("dom_ref".to_string()),
                ..Default::default()
            },
        ),
        (
            "LATAM-BR",
            MinerObservation {
                uid: 3,
                correctness: 0.95,
                geo_score: 0.90,
                consensus_score: 1.0,
                discovery_novelty: 0.60,
                latency_ms: 1450.0,
                asn_tier: "mobile".to_string(),
                ip_prefix_hash: Some("pref_br_3".to_string()),
                dom_hash: Some("dom_ref".to_string()),
                ..Default::default()
            },
        ),
        (
            "US-DC",
            MinerObservation {
                uid: 4,
                correctness: 0.95,
                geo_score: 0.85,
                consensus_score: 1.0,
                discovery_novelty: 0.50,
                latency_ms: 320.0,
                asn_tier: "datacenter".to_string(),
                ip_prefix_hash: Some("pref_us_4".to_string()),
                dom_hash: Some("dom_ref".to_string()),
                ..Default::default()
            },
        ),
    ];

    let obs_list: Vec<MinerObservation> = cohort.iter().map(|(_, o)| o.clone()).collect();
    let weights_by_uid = compute_epoch_weights(&obs_list, None, 0.20).unwrap_or_default();
    let sybil = compute_sybil_factors(&obs_list);
    let mut weights_out = BTreeMap::new();
    let mut ema_out = BTreeMap::new();

    for (region, obs) in &cohort {
        let mult = tier_multiplier(&obs.asn_tier);
        let w = weights_by_uid.get(&obs.uid).copied().unwrap_or(0.0);
        let ema_v = round_6(score_response(obs, sybil[&obs.uid]));
        weights_out.insert(obs.uid.to_string(), w);
        ema_out.insert(obs.uid.to_string(), ema_v);
        if mult >= 1.0 {
            tier_1_weights.push(w);
        } else {
            tier_025_weights.push(w);
        }
        miners.push(json!({
            "uid": obs.uid,
            "region": region,
            "region_claim_status": "verified",
            "asn_tier": obs.asn_tier,
            "tier_multiplier": mult,
            "ip_prefix_hash": obs.ip_prefix_hash,
            "sybil_factor": round_4(sybil[&obs.uid]),
            "hard_gate_passed": w > 0.0,
            "canary_passed": obs.canary_passed,
            "latency_ms": obs.latency_ms,
            "correctness": obs.correctness,
            "geo_score": obs.geo_score,
            "status_class": if w > 0.0 { &obs.status_class } else { "canary_slashed" },
            "ema": ema_v,
            "weight": w,
            "network_witness": Value::Null,
        }));
    }

    Ok(Json(json!({
        "engine": "vantage-rs",
        "netuid": Value::Null,
        "block_number": Value::Null,
        "epoch": 1,
        "canary_ratio_pct": 25.0,
        "weights": weights_out,
        "ema": ema_out,
        "tier_multipliers": {
            "residential": 1.0,
            "mobile": 1.0,
            "datacenter": 0.25,
        },
        "tier_comparison": {
            "1.0x": {
                "tiers": ["residential", "mobile"],
                "miner_count": tier_1_weights.len(),
                "total_weight": round_6(tier_1_weights.iter().sum()),
            },
            "0.25x": {
                "tiers": ["datacenter"],
                "miner_count": tier_025_weights.len(),
                "total_weight": round_6(tier_025_weights.iter().sum()),
            },
        },
        "miners": miners,
        "region_stats": region_stats,
        "simulated_scan_count": sim_count,
        "total_api_credits_used": total_credits,
        "execution_mode": "synthetic_cohort",
        "onchain_confirmed": false,
        "chain_synced": false,
        "chain_verification_status": "synthetic_non_live",
        "is_simulated": true,
        "billing_status": "demo_metering_not_billing",
    })))
}

#[derive(Debug, Deserialize)]
pub(crate) struct SimulateMinerInput {
    uid: i64,
    #[serde(default = "default_sim_corr")]
    correctness: f64,
    #[serde(default = "default_one")]
    geo_score: f64,
    #[serde(default = "default_one")]
    consensus_score: f64,
    #[serde(default = "default_half")]
    discovery_novelty: f64,
    #[serde(default = "default_one")]
    evidence_quality: f64,
    #[serde(default = "default_sim_lat")]
    latency_ms: f64,
    #[serde(default = "default_true")]
    evidence_valid: bool,
    #[serde(default = "default_true")]
    canary_passed: bool,
    #[serde(default = "default_res_tier")]
    asn_tier: String,
    #[serde(default)]
    ip_prefix_hash: Option<String>,
    #[serde(default = "default_dom_ref")]
    dom_hash: Option<String>,
    #[serde(default = "default_status_ok")]
    status_class: String,
    #[serde(default = "default_max_lat")]
    max_latency_ms: f64,
    #[serde(default = "default_opt_region")]
    region: Option<String>,
}

fn default_sim_corr() -> f64 {
    0.95
}
fn default_one() -> f64 {
    1.0
}
fn default_half() -> f64 {
    0.5
}
fn default_sim_lat() -> f64 {
    1200.0
}
fn default_true() -> bool {
    true
}
fn default_res_tier() -> String {
    "residential".to_string()
}
fn default_dom_ref() -> Option<String> {
    Some("dom_ref".to_string())
}
fn default_status_ok() -> String {
    "ok".to_string()
}
fn default_max_lat() -> f64 {
    12000.0
}
fn default_opt_region() -> Option<String> {
    Some("APAC-ID".to_string())
}

#[derive(Debug, Deserialize)]
pub(crate) struct SimulateRequest {
    miners: Vec<SimulateMinerInput>,
    #[serde(default)]
    previous_ema: Option<HashMap<String, f64>>,
    #[serde(default = "default_alpha")]
    alpha: f64,
}

fn default_alpha() -> f64 {
    0.20
}

pub(crate) async fn simulate_incentives(
    Json(req): Json<SimulateRequest>,
) -> Result<Json<Value>, ApiErr> {
    if req.miners.is_empty() || req.miners.len() > MAX_SIMULATE_MINERS {
        return Err(api_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("miners count must be in 1..={MAX_SIMULATE_MINERS}"),
        ));
    }
    if !req.alpha.is_finite() || !(0.0..=1.0).contains(&req.alpha) {
        return Err(api_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "alpha must be in [0.0, 1.0]",
        ));
    }

    let mut seen = BTreeSet::new();
    let mut observations = Vec::with_capacity(req.miners.len());
    for row in req.miners {
        if !seen.insert(row.uid) {
            return Err(api_err(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("Duplicate miner uid: {}", row.uid),
            ));
        }
        if !row.correctness.is_finite()
            || !row.geo_score.is_finite()
            || !row.consensus_score.is_finite()
            || !row.discovery_novelty.is_finite()
            || !row.evidence_quality.is_finite()
            || !row.latency_ms.is_finite()
            || !row.max_latency_ms.is_finite()
            || !(0.0..=1.0).contains(&row.correctness)
            || !(0.0..=1.0).contains(&row.geo_score)
            || !(0.0..=1.0).contains(&row.consensus_score)
            || !(0.0..=1.0).contains(&row.discovery_novelty)
            || !(0.0..=1.0).contains(&row.evidence_quality)
            || row.latency_ms < 0.0
            || row.max_latency_ms <= 0.0
        {
            return Err(api_err(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Miner metric out of valid bounds",
            ));
        }
        observations.push(MinerObservation {
            uid: row.uid,
            correctness: row.correctness,
            geo_score: row.geo_score,
            consensus_score: row.consensus_score,
            discovery_novelty: row.discovery_novelty,
            evidence_quality: row.evidence_quality,
            latency_ms: row.latency_ms,
            evidence_valid: row.evidence_valid,
            canary_passed: row.canary_passed,
            asn_tier: row.asn_tier,
            ip_prefix_hash: row.ip_prefix_hash,
            dom_hash: row.dom_hash,
            status_class: row.status_class,
            max_latency_ms: row.max_latency_ms,
            region: row.region,
            ..Default::default()
        });
    }

    let prev_ema = match req.previous_ema {
        Some(map) => {
            let mut parsed = BTreeMap::new();
            for (k, v) in map {
                let uid = k.parse::<i64>().map_err(|_| {
                    api_err(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        format!("Invalid previous_ema key: {k}"),
                    )
                })?;
                if !v.is_finite() {
                    return Err(api_err(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        format!("Invalid previous_ema value for {k}"),
                    ));
                }
                parsed.insert(uid, v);
            }
            Some(parsed)
        }
        None => None,
    };

    let sybil_factors = compute_sybil_factors(&observations);
    let consensus_scores = compute_consensus_scores(&observations);
    let mut raw_scores = BTreeMap::new();
    for obs in &observations {
        let mut eff = obs.clone();
        eff.consensus_score = consensus_scores[&obs.uid];
        raw_scores.insert(obs.uid, score_response(&eff, sybil_factors[&obs.uid]));
    }
    let weights = compute_epoch_weights(&observations, prev_ema.as_ref(), req.alpha)
        .map_err(|e| api_err(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;

    let ordered_uids: Vec<i64> = observations.iter().map(|o| o.uid).collect();
    let float_vec: Vec<f64> = ordered_uids
        .iter()
        .map(|uid| weights.get(uid).copied().unwrap_or(0.0))
        .collect();
    let u16_list = normalise_weight_vector(&float_vec, U16_MAX_SCALE);
    let u16_sum: u32 = u16_list.iter().map(|&q| u32::from(q)).sum();

    let mut raw_scores_json = serde_json::Map::new();
    let mut sybil_json = serde_json::Map::new();
    let mut consensus_json = serde_json::Map::new();
    let mut norm_weights_json = serde_json::Map::new();
    let mut u16_weights_json = serde_json::Map::new();
    let mut miner_rows = Vec::with_capacity(observations.len());

    for (obs, &q) in observations.iter().zip(u16_list.iter()) {
        let uid_str = obs.uid.to_string();
        let rs = round_6(raw_scores[&obs.uid]);
        let sf = round_6(sybil_factors[&obs.uid]);
        let cs = round_6(consensus_scores[&obs.uid]);
        let nw = round_6(weights.get(&obs.uid).copied().unwrap_or(0.0));
        raw_scores_json.insert(uid_str.clone(), json!(rs));
        sybil_json.insert(uid_str.clone(), json!(sf));
        consensus_json.insert(uid_str.clone(), json!(cs));
        norm_weights_json.insert(uid_str.clone(), json!(nw));
        u16_weights_json.insert(uid_str, json!(q));
        miner_rows.push(json!({
            "uid": obs.uid,
            "asn_tier": obs.asn_tier,
            "region": obs.region,
            "ip_prefix_hash": obs.ip_prefix_hash,
            "hard_gate_passed": passes_hard_gate(obs),
            "raw_score": rs,
            "sybil_factor": sf,
            "consensus_score": cs,
            "normalized_weight": nw,
            "u16_weight": q,
        }));
    }

    Ok(Json(json!({
        "engine": "vantage-rs",
        "miner_count": observations.len(),
        "raw_scores": raw_scores_json,
        "sybil_factors": sybil_json,
        "consensus_scores": consensus_json,
        "normalized_weights": norm_weights_json,
        "u16_weights": u16_weights_json,
        "u16_sum": u16_sum,
        "miners": miner_rows,
    })))
}

/// Mechanism v2 economics (reserve burn, collusion, false positives, canaries) for judges.
/// Mirrors Python `api.server.mechanism_telemetry`.
pub fn mechanism_telemetry(runtime: &Value) -> Value {
    const KEYS: [&str; 13] = [
        "reserve_burn_uid",
        "reserve_burn_share",
        "miner_emission_share",
        "top_miner_score",
        "quality_emission_target",
        "reserve_burn_triggered",
        "collusion_clusters_last_step",
        "collusion_clusters_total",
        "false_positive_total",
        "false_positive_uids_last_step",
        "canary_challenges_total",
        "total_challenges_total",
        "canary_ratio_pct",
    ];
    let mut out = serde_json::Map::new();
    for key in KEYS {
        out.insert(
            key.to_string(),
            runtime.get(key).cloned().unwrap_or(Value::Null),
        );
    }
    Value::Object(out)
}
