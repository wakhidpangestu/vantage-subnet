//! SQLite WAL persistence for verified validator cloaked findings and gateway evidence hashes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use chrono::Utc;
use rusqlite::{params, Connection, TransactionBehavior};
use serde_json::{json, Value};

use vantage_core::drainer::{analyze_html, compute_cloaking_delta};
use vantage_core::prober::sanitize_target_url;
use vantage_core::protocol::{canonical_json_bytes, sha256_hex, VantageProbeSynapse};
use vantage_core::reward::{passes_hard_gate, MinerObservation};

use crate::gateway::guard::is_verified_defi_origin_default;

use super::{round_4, BaseValidator, MAX_EVIDENCE_HTML_CHARS};

const MIN_QUORUM_MALICIOUS_CORRECTNESS: f64 = 0.50;

/// Bit-identical gateway `evidence_hash`: lowercase 64-char SHA-256 hex of compact JSON
/// with keys sorted alphabetically (`regional_dom_hash`, `sanitized_url`, `signals`, `target_region`, `us_dom_hash`).
pub fn compute_gateway_evidence_hash(
    sanitized_url: &str,
    target_region: &str,
    us_dom_hash: &str,
    reg_dom_hash: &str,
    signals: &[String],
) -> String {
    let payload = json!({
        "regional_dom_hash": reg_dom_hash,
        "sanitized_url": sanitized_url,
        "signals": signals,
        "target_region": target_region,
        "us_dom_hash": us_dom_hash,
    });
    sha256_hex(&canonical_json_bytes(&payload))
}

impl BaseValidator {
    /// Persist confirmed cloaked verdicts to SQLite WAL (`scans` table) using `BEGIN IMMEDIATE`,
    /// enforcing strict /24 quorum majority, outlier correctness gating, and verified DeFi origin protection.
    pub fn sync_verified_cloaked_findings_to_sqlite(
        &self,
        db_path: &Path,
        responses: &[VantageProbeSynapse],
        observations: &[MinerObservation],
    ) {
        if !db_path.is_file() {
            return;
        }

        struct QuorumGroup {
            domain: String,
            malicious_prefixes: BTreeSet<String>,
            clean_prefixes: BTreeSet<String>,
            any_runtime_attested: bool,
            total_valid_obs: usize,
            malicious_candidates: Vec<(usize, bool)>,
        }

        let mut groups: BTreeMap<(String, String), QuorumGroup> = BTreeMap::new();
        for (idx, (resp, obs)) in responses.iter().zip(observations.iter()).enumerate() {
            let issued = self.issued_challenges.get(&resp.task_id);
            let is_canary = resp.task_type.trim() == "canary"
                || issued.is_some_and(|i| i.task_type == "canary");
            if obs.uid < 0
                || !obs.evidence_valid
                || !obs.canary_passed
                || !passes_hard_gate(obs)
                || is_canary
            {
                continue;
            }
            let Ok((sanitized_url, domain, _)) = sanitize_target_url(&resp.target_url) else {
                continue;
            };
            let target_region = obs
                .region
                .as_deref()
                .or(resp.claimed_region.as_deref())
                .unwrap_or(&resp.target_region)
                .trim()
                .to_uppercase();
            let prefix_key = self
                .observed_prefixes
                .get(&obs.uid)
                .map(String::as_str)
                .or(obs.ip_prefix_hash.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| format!("uid:{}", obs.uid));

            let grp = groups
                .entry((sanitized_url, target_region))
                .or_insert_with(|| QuorumGroup {
                    domain: domain.clone(),
                    malicious_prefixes: BTreeSet::new(),
                    clean_prefixes: BTreeSet::new(),
                    any_runtime_attested: false,
                    total_valid_obs: 0,
                    malicious_candidates: Vec::new(),
                });
            grp.total_valid_obs += 1;

            if resp.status_class == "cloaked_malicious" {
                if obs.correctness < MIN_QUORUM_MALICIOUS_CORRECTNESS {
                    continue;
                }
                let runtime_attested = resp
                    .result
                    .as_object()
                    .is_some_and(|m| self.verify_runtime_witness_for(resp, m));
                grp.malicious_prefixes.insert(prefix_key);
                if runtime_attested {
                    grp.any_runtime_attested = true;
                }
                grp.malicious_candidates.push((idx, runtime_attested));
            } else if resp.status_class == "clean" {
                grp.clean_prefixes.insert(prefix_key);
            }
        }

        let now_iso = Utc::now().to_rfc3339();
        let mut rows: Vec<Vec<String>> = Vec::new();
        let mut numeric_rows: Vec<(i64, f64, f64)> = Vec::new();

        for ((sanitized_url, target_region), grp) in groups {
            let mal_count = grp.malicious_prefixes.len();
            let clean_count = grp.clean_prefixes.len();
            if mal_count == 0 || mal_count <= clean_count {
                continue;
            }
            if is_verified_defi_origin_default(&grp.domain)
                && mal_count < 2
                && !grp.any_runtime_attested
            {
                continue;
            }

            let Some(&(best_idx, _)) =
                grp.malicious_candidates
                    .iter()
                    .max_by(|&&(i1, a1), &&(i2, a2)| {
                        let c1 = observations[i1].correctness;
                        let c2 = observations[i2].correctness;
                        a1.cmp(&a2).then_with(|| c1.total_cmp(&c2))
                    })
            else {
                continue;
            };
            let resp = &responses[best_idx];
            let obs = &observations[best_idx];
            if obs.correctness < MIN_QUORUM_MALICIOUS_CORRECTNESS {
                continue;
            }
            let issued = self.issued_challenges.get(&resp.task_id);
            let domain = grp.domain;
            let result_map = resp.result.as_object();
            let evidence_html = result_map
                .and_then(|m| m.get("evidence_html"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let reg_status = result_map
                .and_then(|m| m.get("status_code"))
                .and_then(Value::as_i64)
                .unwrap_or(200);
            let reg_analysis = if evidence_html.is_empty() {
                None
            } else {
                Some(analyze_html(evidence_html))
            };
            let baseline_html = issued.and_then(|i| i.baseline_html.as_deref());
            let baseline_status = issued.map_or(200, |i| i.baseline_status);
            let base_analysis = baseline_html.map(analyze_html);
            let us_dom_hash = base_analysis
                .as_ref()
                .map(|a| a.dom_hash.clone())
                .unwrap_or_else(|| sha256_hex(format!("US-DC:{domain}").as_bytes()));
            let reg_dom_hash = resp
                .dom_hash
                .clone()
                .or_else(|| reg_analysis.as_ref().map(|a| a.dom_hash.clone()))
                .unwrap_or_default();

            let mut signals: Vec<String> = reg_analysis
                .as_ref()
                .map(|a| a.signals.clone())
                .unwrap_or_default();
            for sig in &resp.drainer_signals {
                if !sig.is_empty() && !signals.contains(sig) {
                    signals.push(sig.clone());
                }
            }
            if signals.is_empty() {
                continue;
            }

            let cloaking_delta = match baseline_html {
                Some(bh) if !evidence_html.is_empty() => {
                    let base_prefix: String = bh.chars().take(MAX_EVIDENCE_HTML_CHARS).collect();
                    compute_cloaking_delta(&base_prefix, evidence_html, baseline_status, reg_status)
                }
                _ => resp.cloaking_delta,
            };
            let risk_score = round_4(
                reg_analysis
                    .as_ref()
                    .map_or(0.0, |a| a.risk_score)
                    .max(cloaking_delta)
                    .max(obs.correctness)
                    .clamp(0.0, 1.0),
            );
            let ev_hash = compute_gateway_evidence_hash(
                &sanitized_url,
                &target_region,
                &us_dom_hash,
                &reg_dom_hash,
                &signals,
            );
            let base_title = base_analysis
                .as_ref()
                .filter(|a| !a.title.is_empty())
                .map(|a| a.title.clone())
                .unwrap_or_else(|| format!("{domain} - Overview"));
            let reg_title = reg_analysis
                .as_ref()
                .filter(|a| !a.title.is_empty())
                .map(|a| a.title.clone())
                .unwrap_or_else(|| base_title.clone());

            let us_dc_json = json!({
                "region": "US-DC",
                "asn_tier": "datacenter",
                "status_code": baseline_status,
                "status_class": if base_analysis.as_ref().is_some_and(|a| a.is_malicious) {
                    "cloaked_malicious"
                } else {
                    "clean"
                },
                "title": base_title,
                "dom_hash": us_dom_hash,
                "dom_snippet": baseline_html.unwrap_or("").chars().take(220).collect::<String>(),
                "drainer_signals": base_analysis.map(|a| a.signals).unwrap_or_default(),
            });

            let regional_json = json!({
                "region": target_region,
                "asn_tier": obs.asn_tier,
                "status_code": reg_status,
                "status_class": "cloaked_malicious",
                "title": reg_title,
                "dom_hash": reg_dom_hash,
                "dom_snippet": evidence_html.chars().take(220).collect::<String>(),
                "drainer_signals": signals,
                "_consensus": {
                    "challenge_nonce": resp.nonce,
                    "consensus_slash24_count": mal_count,
                    "miner_observations_count": grp.total_valid_obs,
                    "multi_region_independent": false,
                    "geo_verified": self.region_claim_status.get(&obs.uid).is_some_and(|s| s == "egress_verified"),
                }
            });

            let execution_mode = if mal_count == 1 && clean_count == 0 && !grp.any_runtime_attested
            {
                "single_miner_uncorroborated".to_string()
            } else {
                "validator_consensus".to_string()
            };

            rows.push(vec![
                domain,
                sanitized_url,
                target_region,
                "cloaked_malicious".to_string(),
                serde_json::to_string(&signals).unwrap_or_else(|_| "[]".to_string()),
                us_dc_json.to_string(),
                regional_json.to_string(),
                ev_hash,
                "validator_consensus+http_prober".to_string(),
                execution_mode,
                now_iso.clone(),
            ]);
            numeric_rows.push((1, round_4(cloaking_delta), risk_score));
        }

        if rows.is_empty() {
            return;
        }
        let Ok(mut conn) = Connection::open(db_path) else {
            return;
        };
        let _ = conn.busy_timeout(Duration::from_millis(5000));
        let Ok(tx) = conn.transaction_with_behavior(TransactionBehavior::Immediate) else {
            return;
        };
        for (str_cols, (is_cloaked, delta, risk)) in rows.iter().zip(numeric_rows.iter()) {
            let _ = tx.execute(
                "INSERT INTO scans (
                    domain, sanitized_url, target_region, is_cloaked, status_class,
                    cloaking_delta, risk_score, drainer_signals, us_dc_json, regional_json,
                    evidence_hash, probe_source, is_simulated, execution_mode,
                    scan_count, first_seen_at, last_seen_at
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 0, ?13, 1, ?14, ?14)
                ON CONFLICT(sanitized_url, target_region, execution_mode) DO UPDATE SET
                    is_cloaked = excluded.is_cloaked,
                    status_class = excluded.status_class,
                    cloaking_delta = excluded.cloaking_delta,
                    risk_score = excluded.risk_score,
                    drainer_signals = excluded.drainer_signals,
                    us_dc_json = excluded.us_dc_json,
                    regional_json = excluded.regional_json,
                    evidence_hash = excluded.evidence_hash,
                    probe_source = excluded.probe_source,
                    is_simulated = excluded.is_simulated,
                    scan_count = scans.scan_count + 1,
                    last_seen_at = excluded.last_seen_at",
                params![
                    str_cols[0],
                    str_cols[1],
                    str_cols[2],
                    is_cloaked,
                    str_cols[3],
                    delta,
                    risk,
                    str_cols[4],
                    str_cols[5],
                    str_cols[6],
                    str_cols[7],
                    str_cols[8],
                    str_cols[9],
                    str_cols[10],
                ],
            );
        }
        let _ = tx.commit();
    }
}
