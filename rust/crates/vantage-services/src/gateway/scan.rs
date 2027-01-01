//! Differential regional scanning (`POST /v1/scan`) and multi-miner consensus probing.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;

use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::Utc;
use reqwest::Url;
use serde::Deserialize;
use serde_json::{json, Value};
use tracing::error;

use vantage_core::asn_verifier::is_globally_routable_ip;
use vantage_core::drainer::{
    analyze_html, analyze_phishing_lure_html, analyze_script_js, compute_cloaking_delta,
    is_symmetric_static_web3_surface,
};
use vantage_core::prober::{
    has_punycode_label, is_canary_target, safe_fetch, sanitize_target_url, DEFAULT_MAX_REDIRECTS,
    DEFAULT_TIMEOUT_S,
};
use vantage_core::protocol::{compute_ip_prefix_hash, constant_time_eq_str, sha256_hex};
use vantage_core::registry::build_registry_commitment;
use vantage_core::VantageError;

use crate::miner::EVIDENCE_HTML_MAX_CHARS;
use crate::validator::{
    compute_gateway_evidence_hash, load_validator_state_from, query_btauth_miners_per_miner,
    query_http_miners_per_miner, verify_runtime_witness, BaseValidator, MinerDispatch,
    NetworkWitness, RELAY_ENDPOINT_PREFIX,
};

use super::auth::{check_sliding_bucket, client_ip_str, validate_api_key};
use super::db::{
    refund_credit_sync, reserve_scan_or_cache_sync, upsert_scan_row_sync, ReserveOutcome,
};
use super::guard::is_loopback_host;
use super::{
    api_err, join_err, normalize_region, round_2, round_4, ApiErr, GatewayConfig, GatewayState,
    MinerEndpointBinding, CLOAKING_DELTA_THRESHOLD,
};

/// Longest wait for Bittensor-mode miners. Testnet miners answer in about two seconds.
const MAX_MINER_WAIT_S: f64 = 8.0;
/// The portal aborts a scan after 12 seconds, so the whole answer has to fit in this.
const PUBLIC_SCAN_BUDGET_S: f64 = 11.0;

/// Seconds left for miners after the gateway's own fetch took `baseline_s`. When no miner answers
/// the gateway fetches the page a second time, so that time is kept free as well.
fn miner_wait_s(baseline_s: f64) -> f64 {
    (PUBLIC_SCAN_BUDGET_S - 2.0 * baseline_s).clamp(1.0, MAX_MINER_WAIT_S)
}

const CLOAKING_KEYWORDS: [&str; 10] = [
    "airdrop",
    "claim",
    "drainer",
    "permit",
    "phish",
    "evil",
    "cloak",
    "wallet-verify",
    "bonus",
    "canary-cloak",
];

#[derive(Debug, Deserialize)]
pub(crate) struct ScanRequestRaw {
    url: Option<String>,
    target_url: Option<String>,
    #[serde(default = "default_region_id")]
    target_region: String,
    #[serde(default)]
    force_refresh: bool,
    #[serde(default)]
    live_probe: bool,
    #[serde(default, alias = "compare_residential")]
    residential_relay: bool,
}

fn default_region_id() -> String {
    "APAC-ID".to_string()
}

fn region_accept_language(region: &str) -> &'static str {
    match region.to_uppercase().as_str() {
        "APAC-ID" => "id-ID,id;q=0.9",
        "APAC-SG" => "en-SG,en;q=0.9",
        "LATAM-BR" => "pt-BR,pt;q=0.9",
        "EU-DE" => "de-DE,de;q=0.9",
        _ => "en-US,en;q=0.9",
    }
}

pub(crate) fn synthetic_html_pair(
    sanitized_url: &str,
    domain: &str,
    target_region: &str,
) -> (String, String) {
    let lowered = sanitized_url.to_lowercase();
    let is_cloaked = CLOAKING_KEYWORDS.iter().any(|kw| lowered.contains(kw));
    let base_html = format!(
        "<html><head><title>{domain} - Overview</title></head><body><h1>Project Overview</h1><p>Official technical documentation for {domain}.</p></body></html>"
    );
    if !is_cloaked {
        return (base_html.clone(), base_html);
    }
    let extra = if ["approval", "nft", "mint"]
        .iter()
        .any(|w| lowered.contains(w))
    {
        " setApprovalForAll();"
    } else {
        ""
    };
    let reg_html = format!(
        "<html><head><title>Urgent Token Airdrop - Connect Wallet ({target_region})</title></head><body><h1>Claim Your Airdrop Now</h1><p>Verify wallet eligibility immediately.</p><script>const p = 'Permit2'; window.ethereum.request({{method: 'eth_sendTransaction'}});{extra}</script></body></html>"
    );
    (base_html, reg_html)
}

fn is_loopback_endpoint(ep: &str) -> bool {
    // A relay address says where the relay runs, not where the miner browses from.
    if ep.trim().starts_with(RELAY_ENDPOINT_PREFIX) {
        return false;
    }
    let Ok(u) = Url::parse(ep.trim()) else {
        return false;
    };
    let Some(host) = u.host_str() else {
        return true;
    };
    is_loopback_host(host)
}

/// Resolve a validator-verified public /24 (or /64) prefix hash for an authenticated miner UID.
/// Never falls back to miner-claimed `ip_prefix_hash` or URL/hostname hashes.
pub(crate) fn resolve_verified_miner_prefix(validator: &BaseValidator, uid: i64) -> Option<String> {
    let status = validator
        .region_claim_status
        .get(&uid)
        .map(String::as_str)?;
    if status != "egress_verified" && status != "canary_beacon_passed" {
        return None;
    }
    let nw = validator.network_witnesses.get(&uid);
    let ext_ip = nw
        .and_then(|w| w.external_witness_egress_ip.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let axon_ip = nw
        .and_then(|w| w.axon_observed_ip.as_deref())
        .or_else(|| validator.axon_observed_ips.get(&uid).map(String::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let candidate_ip = if status == "egress_verified" {
        ext_ip.or(axon_ip)
    } else {
        axon_ip.or(ext_ip)
    }?;
    if !is_globally_routable_ip(candidate_ip) {
        return None;
    }
    let expected_prefix = compute_ip_prefix_hash(candidate_ip)?;
    if let Some(obs_prefix) = validator.observed_prefixes.get(&uid) {
        if obs_prefix != &expected_prefix {
            return None;
        }
        return Some(obs_prefix.clone());
    }
    Some(expected_prefix)
}

fn is_waf_status(code: i64) -> bool {
    matches!(code, 403 | 429 | 503)
}

struct PhishingEvalTarget<'a> {
    sanitized_url: &'a str,
    domain: &'a str,
    base_html: &'a str,
    reg_html: &'a str,
    is_cloaked: bool,
}

fn apply_phishing_lure_detection(
    target: PhishingEvalTarget<'_>,
    status_class: &mut String,
    risk_score: &mut f64,
    signals: &mut Vec<String>,
    base_status_class: &mut String,
    base_signals: &mut Vec<String>,
) {
    let base_phish =
        analyze_phishing_lure_html(target.sanitized_url, target.domain, target.base_html);
    let reg_phish =
        analyze_phishing_lure_html(target.sanitized_url, target.domain, target.reg_html);
    let any_phish = base_phish.is_phishing || reg_phish.is_phishing;
    if !any_phish {
        return;
    }

    for sig in base_phish.signals.iter().chain(reg_phish.signals.iter()) {
        if !signals.contains(sig) {
            signals.push(sig.clone());
        }
    }
    for sig in &base_phish.signals {
        if !base_signals.contains(sig) {
            base_signals.push(sig.clone());
        }
    }

    let phish_risk = base_phish.risk_score.max(reg_phish.risk_score);
    *risk_score = round_4((*risk_score).max(phish_risk).clamp(0.70, 1.0));
    if !target.is_cloaked {
        *status_class = "phishing_risk".to_string();
    }
    if *base_status_class != "cloaked_malicious" {
        *base_status_class = "phishing_risk".to_string();
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn format_scan_response(
    domain: &str,
    sanitized_url: &str,
    stripped_params: &[String],
    target_region: &str,
    is_cloaked: bool,
    status_class: &str,
    cloaking_delta: f64,
    risk_score: f64,
    drainer_signals: &[String],
    baseline_us_dc: &Value,
    regional_vantage: &Value,
    evidence_hash: &str,
    probe_source: &str,
    cached: bool,
    cache_age_s: i64,
    cache_ttl_s: i64,
    metering: &Value,
    execution_mode: &str,
    multi_region_independent: bool,
    geo_verified: bool,
    challenge_nonce: Option<&str>,
    consensus_slash24_count: usize,
    miner_observations_count: Option<usize>,
) -> Value {
    let is_simulated = execution_mode == "synthetic_simulation";
    let verdict_disclaimer = if execution_mode == "validator_consensus" {
        "VALIDATOR_CONSENSUS_SIGNAL"
    } else if !is_simulated {
        "HEURISTIC_SINGLE_HOST_SIGNAL_NOT_CONSENSUS"
    } else {
        "SYNTHETIC_DEMO_VERDICT_NOT_SECURITY_AUDIT"
    };

    let mut out = json!({
        "domain": domain,
        "sanitized_url": sanitized_url,
        "stripped_params": stripped_params,
        "target_region": target_region,
        "is_cloaked": is_cloaked,
        "status_class": status_class,
        "cloaking_delta": cloaking_delta,
        "risk_score": risk_score,
        "drainer_signals": drainer_signals,
        "diff": {
            "baseline_us_dc": baseline_us_dc,
            "regional_vantage": regional_vantage,
        },
        "evidence_hash": evidence_hash,
        "probe_source": probe_source,
        "execution_mode": execution_mode,
        "verdict_disclaimer": verdict_disclaimer,
        "is_simulated": is_simulated,
        "multi_region_independent": multi_region_independent,
        "geo_verified": geo_verified,
        "punycode_homograph": has_punycode_label(domain),
        "challenge_nonce": challenge_nonce,
        "consensus_slash24_count": consensus_slash24_count,
        "registry_commitment": build_registry_commitment(domain, evidence_hash, cloaking_delta, target_region),
        "cached": cached,
        "cache_age_s": cache_age_s.max(0),
        "cache_ttl_s": cache_ttl_s,
        "metering": metering,
        "engine": "vantage-rs",
    });
    if let Some(cnt) = miner_observations_count {
        if let Some(obj) = out.as_object_mut() {
            obj.insert("miner_observations_count".to_string(), json!(cnt));
        }
    }
    out
}

fn map_probe_error(cfg: &GatewayConfig, exc: VantageError) -> ApiErr {
    match exc {
        VantageError::SsrfBlocked(m) | VantageError::TooManyRedirects(m) => api_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("Probe blocked by security policy: {m}"),
        ),
        other => {
            error!(error = %other, "live probe failed upstream");
            if cfg.disable_synthetic_fallback {
                api_err(StatusCode::SERVICE_UNAVAILABLE, "Live probe unavailable")
            } else {
                api_err(StatusCode::BAD_GATEWAY, "Live probe upstream failed")
            }
        }
    }
}

pub(crate) async fn run_consensus_probe(
    cfg: &GatewayConfig,
    sanitized_url: &str,
    domain: &str,
    target_region: &str,
) -> Result<(Option<Value>, vantage_core::prober::ProbeResult), ApiErr> {
    let mut hdrs = BTreeMap::new();
    hdrs.insert("Accept-Language".to_string(), "en-US,en;q=0.9".to_string());
    hdrs.insert(
        "Accept".to_string(),
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8".to_string(),
    );
    if is_canary_target(sanitized_url, &cfg.allow_loopback_ports) {
        hdrs.insert("X-Vantage-Region".to_string(), "US-DC".to_string());
    }

    let started = std::time::Instant::now();
    let us_res = safe_fetch(
        sanitized_url,
        Some(&hdrs),
        DEFAULT_TIMEOUT_S,
        DEFAULT_MAX_REDIRECTS,
        &cfg.allow_loopback_ports,
    )
    .await
    .map_err(|exc| map_probe_error(cfg, exc))?;
    let miner_wait = miner_wait_s(started.elapsed().as_secs_f64());

    let base_html = us_res.text();
    let base_status = i64::from(us_res.status_code);

    // Hydrate read-only cluster metadata (verified regions, observed prefixes, axon IPs)
    // without attaching state_path or shared_state so single-region /v1/scan queries never
    // overwrite multi-region cluster telemetry or miner hard-gate statuses.
    let mut validator =
        BaseValidator::new("live_probe", 600.0, None, cfg.hmac_secret.clone(), true);
    validator.require_signature = true;
    validator.allow_hmac = !cfg.production_mode && cfg.hmac_secret.is_some();
    validator.runtime_witness_secret = cfg.runtime_witness_secret.clone().or_else(|| {
        std::env::var("VANTAGE_RUNTIME_WITNESS_SECRET")
            .ok()
            .or_else(|| std::env::var("VANTAGE_WITNESS_SECRET").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(|s| s.into_bytes())
    });
    validator.runtime_witness_hybrid_pubkeys = if !cfg.runtime_witness_pubkeys.is_empty() {
        cfg.runtime_witness_pubkeys.clone()
    } else {
        std::env::var("VANTAGE_RUNTIME_WITNESS_PUBKEYS")
            .ok()
            .map(|raw| super::parse_runtime_witness_pubkeys(&raw))
            .unwrap_or_default()
    };

    let val_state_opt = load_validator_state_from(
        cfg.shared_validator_state.as_ref(),
        cfg.validator_state_path.as_ref(),
    )
    .await;
    if let Some(ref vs) = val_state_opt {
        // The network facts below belong to these hotkeys. A binding to another hotkey on the same
        // UID resets them instead of inheriting them.
        if let Some(hks) = vs.get("uid_hotkeys").and_then(Value::as_object) {
            for (k, v) in hks {
                if let (Ok(uid), Some(s)) = (k.parse::<i64>(), v.as_str()) {
                    validator.miner_hotkeys.insert(uid, s.to_string());
                }
            }
        }
        if let Some(vr) = vs.get("verified_regions").and_then(Value::as_object) {
            for (k, v) in vr {
                if let (Ok(uid), Some(s)) = (k.parse::<i64>(), v.as_str()) {
                    validator.verified_regions.insert(uid, s.to_string());
                }
            }
        }
        if let Some(cs) = vs.get("region_claim_status").and_then(Value::as_object) {
            for (k, v) in cs {
                if let (Ok(uid), Some(s)) = (k.parse::<i64>(), v.as_str()) {
                    validator.region_claim_status.insert(uid, s.to_string());
                }
            }
        }
        if let Some(op) = vs.get("observed_prefixes").and_then(Value::as_object) {
            for (k, v) in op {
                if let (Ok(uid), Some(s)) = (k.parse::<i64>(), v.as_str()) {
                    validator.observed_prefixes.insert(uid, s.to_string());
                }
            }
        }
        if let Some(snap) = vs.get("miners_snapshot").and_then(Value::as_object) {
            for (k, v) in snap {
                if let Ok(uid) = k.parse::<i64>() {
                    if let Some(nw_val) = v.get("network_witness") {
                        if let Ok(nw) = serde_json::from_value::<NetworkWitness>(nw_val.clone()) {
                            if let Some(ref ip) = nw.axon_observed_ip {
                                validator.axon_observed_ips.insert(uid, ip.clone());
                            }
                            validator.network_witnesses.insert(uid, nw);
                        }
                    }
                }
            }
        }
    }

    let (mut bindings, _) = cfg.effective_miner_bindings();
    if bindings.is_empty() && !cfg.miner_endpoints.is_empty() {
        if let Some(ref vs) = val_state_opt {
            if let Some(snap) = vs.get("miners_snapshot").and_then(Value::as_object) {
                let mut seen_uids = BTreeSet::new();
                let mut seen_eps = BTreeSet::new();
                for raw_ep in &cfg.miner_endpoints {
                    let norm = raw_ep.trim().trim_end_matches('/');
                    for (k, v) in snap {
                        let Ok(uid) = k.parse::<i64>() else {
                            continue;
                        };
                        let snap_ep = v
                            .get("axon_endpoint")
                            .and_then(Value::as_str)
                            .map(|s| s.trim().trim_end_matches('/'));
                        let snap_hk = v
                            .get("hotkey")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        if snap_ep == Some(norm)
                            && snap_hk.is_some()
                            && seen_uids.insert(uid)
                            && seen_eps.insert(norm.to_string())
                        {
                            bindings.push(MinerEndpointBinding {
                                uid,
                                endpoint: norm.to_string(),
                                expected_hotkey: snap_hk.map(ToString::to_string),
                                expected_hybrid_pubkey: None,
                            });
                            break;
                        }
                    }
                }
            }
        }
    }
    if bindings.is_empty() {
        return Ok((None, us_res));
    }

    for b in &bindings {
        if let Some(ref hk) = b.expected_hotkey {
            validator.observe_uid_hotkey(b.uid, hk);
        }
        if let Some(ref pk) = b.expected_hybrid_pubkey {
            validator.miner_hybrid_pubkeys.insert(b.uid, pk.clone());
        }
    }

    let binding_by_uid: HashMap<i64, &MinerEndpointBinding> =
        bindings.iter().map(|b| (b.uid, b)).collect();

    // One challenge per bound miner (own task_id + 128-bit nonce, bound to its UID and hotkey),
    // dispatched concurrently and signed for each miner's own receiver hotkey.
    let dispatches: Vec<MinerDispatch> = bindings
        .iter()
        .map(|b| {
            let syn = validator.build_challenge_for(
                sanitized_url,
                target_region,
                "tier2_browser",
                Some("live_probe"),
                Some(base_html.clone()),
                Some(base_status),
                Some(b.uid),
                b.expected_hotkey.as_deref(),
            );
            MinerDispatch {
                endpoint: b.endpoint.clone(),
                synapse: syn,
                expected_uid: Some(b.uid),
                receiver_hotkey: b.expected_hotkey.clone(),
            }
        })
        .collect();
    let mut challenge_nonce = dispatches
        .first()
        .map(|d| d.synapse.nonce.clone())
        .unwrap_or_default();
    let results = if let Some(ref signer) = cfg.caller_sr25519 {
        query_btauth_miners_per_miner(&dispatches, Some(miner_wait), signer).await
    } else {
        query_http_miners_per_miner(
            &dispatches,
            None,
            cfg.caller_keypair.as_deref(),
            cfg.hmac_secret.as_deref(),
            None,
        )
        .await
    };
    if let Some((_, first, _)) = results.first() {
        challenge_nonce = first.nonce.clone();
    }

    struct VerifiedItem {
        uid: Option<i64>,
        endpoint: String,
        claimed_region: String,
        prefix: Option<String>,
        asn_tier: String,
        reg_html: String,
        reg_status: i64,
        reg_title: String,
        dom_hash: String,
        structural_dom_hash: String,
        status_class: String,
        delta: f64,
        risk: f64,
        signals: Vec<String>,
        detected_web3_surface: Vec<String>,
        result_map: serde_json::Map<String, Value>,
        latency_ms: f64,
        tls_matched_baseline: bool,
        runtime_attested: bool,
    }

    let base_analysis = analyze_html(&base_html);
    let base_prefix: String = base_html.chars().take(EVIDENCE_HTML_MAX_CHARS).collect();
    let mut verified_items = Vec::new();
    let mut seen_uids = BTreeSet::new();

    for (_idx, resp, obs_lat) in results {
        let Some(resp_uid) = resp.miner_uid else {
            continue;
        };
        let Some(&binding) = binding_by_uid.get(&resp_uid) else {
            continue;
        };
        if seen_uids.contains(&binding.uid) {
            continue;
        }
        let allow_hmac_for_miner = !cfg.production_mode
            && cfg.hmac_secret.is_some()
            && binding.expected_hotkey.is_none()
            && binding.expected_hybrid_pubkey.is_none();

        if !validator.verify_response_with_identity(
            &resp,
            Some(binding.uid),
            binding.expected_hotkey.as_deref(),
            binding.expected_hybrid_pubkey.as_ref(),
            Some(allow_hmac_for_miner),
        ) {
            continue;
        }
        let obs = validator.default_scorer_with_identity(
            &resp,
            Some(binding.uid),
            binding.expected_hotkey.as_deref(),
            binding.expected_hybrid_pubkey.as_ref(),
            Some(allow_hmac_for_miner),
            Some(obs_lat),
            true,
        );
        if !obs.evidence_valid {
            continue;
        }
        seen_uids.insert(binding.uid);
        let result_map = resp.result.as_object().cloned().unwrap_or_default();
        let reg_html = result_map
            .get("evidence_html")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let reg_status = result_map
            .get("status_code")
            .and_then(Value::as_i64)
            .unwrap_or(200);
        let reg_analysis = analyze_html(&reg_html);
        let mut reg_signals = reg_analysis.signals.clone();
        let mut reg_risk = reg_analysis.risk_score;
        let mut reg_malicious = reg_analysis.is_malicious;
        if !reg_analysis.external_scripts.is_empty() {
            if let Some(ext_js) = result_map
                .get("external_script_evidence")
                .and_then(Value::as_str)
                .filter(|s| {
                    !s.trim().is_empty() && BaseValidator::external_script_evidence_within_bounds(s)
                })
            {
                let sha_ok = result_map
                    .get("external_script_sha256")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_some_and(|claimed| {
                        constant_time_eq_str(claimed, &sha256_hex(ext_js.as_bytes()))
                    });
                let urls_ok = result_map
                    .get("external_script_urls")
                    .filter(|v| !v.is_null())
                    .is_some_and(|urls_val| {
                        BaseValidator::external_script_urls_match(
                            sanitized_url,
                            &reg_analysis.external_scripts,
                            urls_val,
                        )
                    });
                if sha_ok && urls_ok {
                    let ext_analysis = analyze_script_js(ext_js);
                    for sig in ext_analysis.signals {
                        if !reg_signals.contains(&sig) {
                            reg_signals.push(sig);
                        }
                    }
                    reg_risk = reg_risk.max(ext_analysis.risk_score);
                    reg_malicious = reg_malicious || ext_analysis.is_malicious;
                }
            }
        }
        let result_body_sha256 = result_map
            .get("body_sha256")
            .and_then(Value::as_str)
            .unwrap_or("");
        let miner_dom_hash = resp.dom_hash.as_deref().unwrap_or("");
        let same_full_body = base_status == reg_status
            && !us_res.body_sha256.is_empty()
            && (result_body_sha256 == us_res.body_sha256 || miner_dom_hash == us_res.body_sha256);
        let delta = if same_full_body {
            0.0
        } else if !reg_html.is_empty() {
            compute_cloaking_delta(&base_prefix, &reg_html, base_status, reg_status)
        } else {
            resp.cloaking_delta
        };

        let mut detected_web3_surface: Vec<String> = result_map
            .get("detected_web3_surface")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let is_static_web3_surface = is_symmetric_static_web3_surface(
            domain,
            sanitized_url,
            same_full_body,
            delta,
            base_status,
            reg_status,
            &base_analysis.external_scripts,
            &reg_analysis.external_scripts,
            &reg_signals,
        );
        if is_static_web3_surface {
            for sig in &reg_signals {
                if !detected_web3_surface.contains(sig) {
                    detected_web3_surface.push(sig.clone());
                }
            }
            reg_signals.clear();
            reg_risk = 0.0;
            reg_malicious = false;
        }

        let (m_cloaked, m_delta, m_status_class, m_risk) = if reg_status >= 400 && !reg_malicious {
            let sc = if is_waf_status(reg_status) {
                "waf_blocked"
            } else {
                "clean"
            };
            (false, 0.0, sc.to_string(), reg_risk)
        } else {
            let has_signals = !reg_signals.is_empty();
            let genuine_div = has_signals
                && delta >= CLOAKING_DELTA_THRESHOLD
                && reg_status < 400
                && base_status < 400;
            let cloaked = reg_malicious || genuine_div;
            let d = if !cloaked && base_status >= 400 {
                0.0
            } else {
                delta
            };
            let sc = if cloaked {
                "cloaked_malicious"
            } else {
                "clean"
            };
            let r = if cloaked {
                reg_risk.max(round_4(d))
            } else {
                reg_risk
            };
            (cloaked, d, sc.to_string(), r)
        };

        let mut item_signals = reg_signals;
        for sig in &resp.drainer_signals {
            if !item_signals.contains(sig) && m_cloaked {
                item_signals.push(sig.clone());
            }
        }
        let dom_hash = resp
            .dom_hash
            .clone()
            .unwrap_or_else(|| reg_analysis.dom_hash.clone());
        let structural_dom_hash = if !reg_html.trim().is_empty() {
            reg_analysis.structural_dom_hash.clone()
        } else {
            dom_hash.clone()
        };

        let prefix = resolve_verified_miner_prefix(&validator, binding.uid);

        let rep_lat = result_map
            .get("latency_ms")
            .and_then(Value::as_f64)
            .or(resp.latency_ms)
            .unwrap_or(obs_lat);

        let base_tls = us_res
            .tls_cert_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let base_ip = Some(us_res.resolved_target_ip.trim()).filter(|s| !s.is_empty());
        let miner_tls = result_map
            .get("tls_cert_sha256")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let miner_ip = result_map
            .get("resolved_target_ip")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let tls_matched_baseline = match (base_tls, miner_tls) {
            (Some(bt), Some(mt)) => bt == mt,
            (Some(_), None) => false,
            (None, _) => base_ip.is_some() && miner_ip == base_ip,
        };
        let combined_runtime_pubkeys = validator.combined_runtime_witness_pubkeys();
        let runtime_attested = verify_runtime_witness(
            &resp,
            &result_map,
            validator
                .runtime_witness_secret
                .as_deref()
                .or(validator.witness_secret.as_deref()),
            &combined_runtime_pubkeys,
        );

        verified_items.push(VerifiedItem {
            uid: Some(binding.uid),
            endpoint: binding.endpoint.clone(),
            claimed_region: resp
                .claimed_region
                .unwrap_or_default()
                .trim()
                .to_uppercase(),
            prefix,
            asn_tier: obs.asn_tier,
            reg_html,
            reg_status,
            reg_title: reg_analysis.title,
            dom_hash,
            structural_dom_hash,
            status_class: m_status_class,
            delta: m_delta,
            risk: m_risk,
            signals: item_signals,
            detected_web3_surface,
            result_map,
            latency_ms: rep_lat,
            tls_matched_baseline,
            runtime_attested,
        });
    }

    if verified_items.is_empty() {
        return Ok((None, us_res));
    }

    let mut class_groups: HashMap<String, (Vec<usize>, BTreeSet<String>)> = HashMap::new();
    for (idx, it) in verified_items.iter().enumerate() {
        let entry = class_groups
            .entry(it.status_class.clone())
            .or_insert_with(|| (Vec::new(), BTreeSet::new()));
        entry.0.push(idx);
        if let Some(ref p) = it.prefix {
            entry.1.insert(p.clone());
        }
    }

    let (winning_status_class, (winning_idxs, winning_prefixes)) = class_groups
        .into_iter()
        .max_by_key(|(cls, (idxs, prefs))| {
            let attested_or_tls_verified_count = idxs
                .iter()
                .filter(|&&i| {
                    verified_items[i].runtime_attested || verified_items[i].tls_matched_baseline
                })
                .count();
            (
                prefs.len(),
                attested_or_tls_verified_count,
                idxs.len(),
                usize::from(cls == "clean"),
            )
        })
        .expect("non-empty");
    let consensus_slash24_count = winning_prefixes.len();
    // Cloud miners share the blind spot of this gateway: a site that hides from datacenters hides
    // from them too. Only a proven home or mobile network can confirm a quiet page.
    let opened_from_home_network = winning_idxs.iter().any(|&i| {
        let it = &verified_items[i];
        it.prefix.is_some() && matches!(it.asn_tier.as_str(), "residential" | "mobile")
    });

    let mut dom_groups: HashMap<String, (Vec<usize>, BTreeSet<String>)> = HashMap::new();
    for &idx in &winning_idxs {
        let it = &verified_items[idx];
        let entry = dom_groups
            .entry(it.structural_dom_hash.clone())
            .or_insert_with(|| (Vec::new(), BTreeSet::new()));
        entry.0.push(idx);
        if let Some(ref p) = it.prefix {
            entry.1.insert(p.clone());
        }
    }

    let target_region_norm = target_region.trim().to_uppercase();
    let winning_dom_idxs = dom_groups
        .into_values()
        .max_by_key(|(idxs, prefs)| {
            let has_region = idxs
                .iter()
                .any(|&i| verified_items[i].claimed_region == target_region_norm);
            (usize::from(has_region), prefs.len(), idxs.len())
        })
        .expect("non-empty")
        .0;

    let rep_idx = *winning_dom_idxs
        .iter()
        .max_by_key(|&&i| {
            let it = &verified_items[i];
            (
                usize::from(it.claimed_region == target_region_norm),
                usize::from(it.asn_tier == "residential" || it.asn_tier == "mobile"),
            )
        })
        .expect("non-empty");
    let rep = &verified_items[rep_idx];

    let all_loopback = if verified_items.is_empty() {
        bindings.iter().all(|b| is_loopback_endpoint(&b.endpoint))
    } else {
        verified_items
            .iter()
            .all(|it| is_loopback_endpoint(&it.endpoint))
    };
    let multi_region_independent = consensus_slash24_count >= 2 && !all_loopback;
    let geo_verified = verified_items.iter().any(|it| {
        it.uid.is_some_and(|u| {
            validator
                .region_claim_status
                .get(&u)
                .is_some_and(|s| s == "egress_verified")
        })
    });

    let is_cloaked = winning_status_class == "cloaked_malicious";
    let mut final_status_class = winning_status_class.clone();
    let sum_delta: f64 = winning_idxs.iter().map(|&i| verified_items[i].delta).sum();
    let cloaking_delta = round_4(sum_delta / winning_idxs.len() as f64);
    let mut risk_score = round_4(
        winning_idxs
            .iter()
            .map(|&i| verified_items[i].risk)
            .fold(0.0_f64, f64::max)
            .min(1.0),
    );
    let mut agg_signals = Vec::new();
    let mut agg_web3_surface = Vec::new();
    for &i in &winning_idxs {
        for sig in &verified_items[i].signals {
            if !agg_signals.contains(sig) {
                agg_signals.push(sig.clone());
            }
        }
        for sig in &verified_items[i].detected_web3_surface {
            if !agg_web3_surface.contains(sig) {
                agg_web3_surface.push(sig.clone());
            }
        }
    }

    let mut base_status_class = if base_analysis.is_malicious {
        "cloaked_malicious"
    } else if is_waf_status(base_status) {
        "waf_blocked"
    } else {
        "clean"
    }
    .to_string();
    let mut base_signals = base_analysis.signals.clone();
    apply_phishing_lure_detection(
        PhishingEvalTarget {
            sanitized_url,
            domain,
            base_html: &base_html,
            reg_html: &rep.reg_html,
            is_cloaked,
        },
        &mut final_status_class,
        &mut risk_score,
        &mut agg_signals,
        &mut base_status_class,
        &mut base_signals,
    );
    let base_title = if base_analysis.title.is_empty() {
        format!("{domain} - Overview")
    } else {
        base_analysis.title.clone()
    };
    let reg_title = if rep.reg_title.is_empty() {
        base_title.clone()
    } else {
        rep.reg_title.clone()
    };

    let mut baseline_us_dc = json!({
        "region": "US-DC",
        "asn_tier": "datacenter",
        "status_code": base_status,
        "status_class": base_status_class,
        "title": base_title,
        "dom_hash": base_analysis.dom_hash,
        "structural_dom_hash": base_analysis.structural_dom_hash,
        "dom_snippet": base_html.chars().take(220).collect::<String>(),
        "drainer_signals": base_signals,
        "probe_timestamp_utc": us_res.probe_timestamp_utc,
        "resolved_target_ip": us_res.resolved_target_ip,
        "dns_answers": us_res.dns_answers,
        "latency_ms": round_2(us_res.latency_ms),
    });
    if let Some(ref cert_hash) = us_res.tls_cert_sha256 {
        if let Some(obj) = baseline_us_dc.as_object_mut() {
            obj.insert("tls_cert_sha256".to_string(), json!(cert_hash));
        }
    }

    let mut reg_vantage = json!({
        "region": target_region,
        "asn_tier": rep.asn_tier,
        "opened_from_home_network": opened_from_home_network,
        "status_code": rep.reg_status,
        "status_class": final_status_class,
        "title": reg_title,
        "dom_hash": rep.dom_hash,
        "structural_dom_hash": rep.structural_dom_hash,
        "dom_snippet": rep.reg_html.chars().take(220).collect::<String>(),
        "drainer_signals": agg_signals,
        "latency_ms": round_2(rep.latency_ms),
    });
    if let Some(obj) = reg_vantage.as_object_mut() {
        if !agg_web3_surface.is_empty() {
            obj.insert("detected_web3_surface".to_string(), json!(agg_web3_surface));
        }
        for k in [
            "probe_timestamp_utc",
            "resolved_target_ip",
            "dns_answers",
            "tls_cert_sha256",
        ] {
            if let Some(v) = rep.result_map.get(k) {
                if !v.is_null() {
                    obj.insert(k.to_string(), v.clone());
                }
            }
        }
    }

    let evidence_hash = compute_gateway_evidence_hash(
        sanitized_url,
        target_region,
        &base_analysis.dom_hash,
        &rep.dom_hash,
        &agg_signals,
    );

    Ok((
        Some(json!({
            "is_cloaked": is_cloaked,
            "status_class": final_status_class,
            "cloaking_delta": cloaking_delta,
            "risk_score": risk_score,
            "drainer_signals": agg_signals,
            "baseline_us_dc": baseline_us_dc,
            "regional_vantage": reg_vantage,
            "evidence_hash": evidence_hash,
            "probe_source": "validator_consensus+http_prober",
            "execution_mode": "validator_consensus",
            "challenge_nonce": challenge_nonce,
            "consensus_slash24_count": consensus_slash24_count,
            "miner_observations_count": verified_items.len(),
            "multi_region_independent": multi_region_independent,
            "geo_verified": geo_verified,
        })),
        us_res,
    ))
}

pub(crate) async fn run_diff_probe(
    cfg: &GatewayConfig,
    sanitized_url: &str,
    domain: &str,
    target_region: &str,
    live_probe: bool,
    use_miners: bool,
) -> Result<Value, ApiErr> {
    if cfg.disable_synthetic_fallback && !live_probe {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Synthetic simulation disabled; set live_probe=true",
        ));
    }

    let mut pre_fetched_us = None;
    if live_probe && use_miners {
        let (consensus_opt, us_res) =
            run_consensus_probe(cfg, sanitized_url, domain, target_region).await?;
        if let Some(verdict) = consensus_opt {
            return Ok(verdict);
        }
        pre_fetched_us = Some(us_res);
    }

    let (base_html, base_status, reg_html, reg_status, us_res_opt, reg_res_opt, probe_source) =
        if live_probe {
            let canary_target = is_canary_target(sanitized_url, &cfg.allow_loopback_ports);
            let us_res = match pre_fetched_us {
                Some(r) => r,
                None => {
                    let mut hdrs = BTreeMap::new();
                    hdrs.insert("Accept-Language".to_string(), "en-US,en;q=0.9".to_string());
                    hdrs.insert(
                        "Accept".to_string(),
                        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
                            .to_string(),
                    );
                    if canary_target {
                        hdrs.insert("X-Vantage-Region".to_string(), "US-DC".to_string());
                    }
                    safe_fetch(
                        sanitized_url,
                        Some(&hdrs),
                        DEFAULT_TIMEOUT_S,
                        DEFAULT_MAX_REDIRECTS,
                        &cfg.allow_loopback_ports,
                    )
                    .await
                    .map_err(|exc| map_probe_error(cfg, exc))?
                }
            };

            let mut reg_hdrs = BTreeMap::new();
            reg_hdrs.insert(
                "Accept-Language".to_string(),
                region_accept_language(target_region).to_string(),
            );
            reg_hdrs.insert(
                "Accept".to_string(),
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8".to_string(),
            );
            if canary_target {
                reg_hdrs.insert("X-Vantage-Region".to_string(), target_region.to_string());
            }
            let reg_res = safe_fetch(
                sanitized_url,
                Some(&reg_hdrs),
                DEFAULT_TIMEOUT_S,
                DEFAULT_MAX_REDIRECTS,
                &cfg.allow_loopback_ports,
            )
            .await
            .map_err(|exc| map_probe_error(cfg, exc))?;

            let bh = us_res.text();
            let bs = i64::from(us_res.status_code);
            let rh = reg_res.text();
            let rs = i64::from(reg_res.status_code);
            (
                bh,
                bs,
                rh,
                rs,
                Some(us_res),
                Some(reg_res),
                "http_prober+drainer_parser",
            )
        } else {
            let (bh, rh) = synthetic_html_pair(sanitized_url, domain, target_region);
            (bh, 200, rh, 200, None, None, "drainer_parser+fallback")
        };

    let base_analysis = analyze_html(&base_html);
    let reg_analysis = analyze_html(&reg_html);
    let same_full_body = base_status == reg_status
        && us_res_opt
            .as_ref()
            .zip(reg_res_opt.as_ref())
            .is_some_and(|(u, r)| !u.body_sha256.is_empty() && u.body_sha256 == r.body_sha256);
    let mut cloaking_delta = if same_full_body {
        0.0
    } else {
        compute_cloaking_delta(&base_html, &reg_html, base_status, reg_status)
    };
    let mut signals = reg_analysis.signals.clone();
    let mut reg_risk = reg_analysis.risk_score;
    let mut reg_malicious = reg_analysis.is_malicious;
    let mut detected_web3_surface: Vec<String> = Vec::new();
    let is_static_web3_surface = is_symmetric_static_web3_surface(
        domain,
        sanitized_url,
        same_full_body,
        cloaking_delta,
        base_status,
        reg_status,
        &base_analysis.external_scripts,
        &reg_analysis.external_scripts,
        &signals,
    );
    if is_static_web3_surface {
        detected_web3_surface = signals.clone();
        signals.clear();
        reg_risk = 0.0;
        reg_malicious = false;
    }

    let (is_cloaked, mut status_class) = if reg_status >= 400 && !reg_malicious {
        cloaking_delta = 0.0;
        (
            false,
            if is_waf_status(reg_status) {
                "waf_blocked".to_string()
            } else {
                "clean".to_string()
            },
        )
    } else {
        let genuine_div = !signals.is_empty()
            && cloaking_delta >= CLOAKING_DELTA_THRESHOLD
            && reg_status < 400
            && base_status < 400;
        let cloaked = reg_malicious || genuine_div;
        if !cloaked && base_status >= 400 {
            cloaking_delta = 0.0;
        }
        (
            cloaked,
            if cloaked {
                "cloaked_malicious".to_string()
            } else {
                "clean".to_string()
            },
        )
    };

    let mut risk_score = if is_cloaked {
        reg_risk.max(round_4(cloaking_delta))
    } else {
        reg_risk
    };
    let mut base_status_class = if base_analysis.is_malicious {
        "cloaked_malicious"
    } else if is_waf_status(base_status) {
        "waf_blocked"
    } else {
        "clean"
    }
    .to_string();
    let mut base_signals = base_analysis.signals.clone();
    apply_phishing_lure_detection(
        PhishingEvalTarget {
            sanitized_url,
            domain,
            base_html: &base_html,
            reg_html: &reg_html,
            is_cloaked,
        },
        &mut status_class,
        &mut risk_score,
        &mut signals,
        &mut base_status_class,
        &mut base_signals,
    );
    let base_title = if base_analysis.title.is_empty() {
        format!("{domain} - Overview")
    } else {
        base_analysis.title.clone()
    };
    let reg_title = if reg_analysis.title.is_empty() {
        base_title.clone()
    } else {
        reg_analysis.title.clone()
    };

    let mut baseline_us_dc = json!({
        "region": "US-DC",
        "asn_tier": "datacenter",
        "status_code": base_status,
        "status_class": base_status_class,
        "title": base_title,
        "dom_hash": base_analysis.dom_hash,
        "structural_dom_hash": base_analysis.structural_dom_hash,
        "dom_snippet": base_html.chars().take(220).collect::<String>(),
        "drainer_signals": base_signals,
    });
    if let Some(ref us_res) = us_res_opt {
        if let Some(obj) = baseline_us_dc.as_object_mut() {
            obj.insert(
                "probe_timestamp_utc".to_string(),
                json!(us_res.probe_timestamp_utc),
            );
            obj.insert(
                "resolved_target_ip".to_string(),
                json!(us_res.resolved_target_ip),
            );
            obj.insert("dns_answers".to_string(), json!(us_res.dns_answers));
            obj.insert("latency_ms".to_string(), json!(round_2(us_res.latency_ms)));
            if let Some(ref cert_hash) = us_res.tls_cert_sha256 {
                obj.insert("tls_cert_sha256".to_string(), json!(cert_hash));
            }
        }
    }

    let mut regional_vantage = json!({
        "region": target_region,
        "asn_tier": "single_host_gateway",
        "status_code": reg_status,
        "status_class": status_class,
        "title": reg_title,
        "dom_hash": reg_analysis.dom_hash,
        "structural_dom_hash": reg_analysis.structural_dom_hash,
        "dom_snippet": reg_html.chars().take(220).collect::<String>(),
        "drainer_signals": signals,
    });
    if !detected_web3_surface.is_empty() {
        if let Some(obj) = regional_vantage.as_object_mut() {
            obj.insert(
                "detected_web3_surface".to_string(),
                json!(detected_web3_surface),
            );
        }
    }
    if let Some(ref reg_res) = reg_res_opt {
        if let Some(obj) = regional_vantage.as_object_mut() {
            obj.insert(
                "probe_timestamp_utc".to_string(),
                json!(reg_res.probe_timestamp_utc),
            );
            obj.insert(
                "resolved_target_ip".to_string(),
                json!(reg_res.resolved_target_ip),
            );
            obj.insert("dns_answers".to_string(), json!(reg_res.dns_answers));
            obj.insert("latency_ms".to_string(), json!(round_2(reg_res.latency_ms)));
            if let Some(ref cert_hash) = reg_res.tls_cert_sha256 {
                obj.insert("tls_cert_sha256".to_string(), json!(cert_hash));
            }
        }
    }

    let ev_hash = compute_gateway_evidence_hash(
        sanitized_url,
        target_region,
        &base_analysis.dom_hash,
        &reg_analysis.dom_hash,
        &signals,
    );

    Ok(json!({
        "is_cloaked": is_cloaked,
        "status_class": status_class,
        "cloaking_delta": round_4(cloaking_delta),
        "risk_score": round_4(risk_score.min(1.0)),
        "drainer_signals": signals,
        "baseline_us_dc": baseline_us_dc,
        "regional_vantage": regional_vantage,
        "evidence_hash": ev_hash,
        "probe_source": probe_source,
    }))
}

pub(crate) async fn scan_url(
    State(state): State<GatewayState>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<ScanRequestRaw>,
) -> Result<Json<Value>, ApiErr> {
    let (key_hash, key_label, auth_mode) = validate_api_key(&state.cfg, &headers)?;
    let client_host = client_ip_str(&state.cfg, &headers, Some(peer_addr));
    check_sliding_bucket(
        &state.rate_buckets,
        &format!("{key_hash}:{client_host}"),
        state.cfg.rate_limit_per_min,
    )?;
    if auth_mode == "open_demo_metering" && state.cfg.rate_limit_per_min > 0 {
        check_sliding_bucket(
            &state.host_rate_buckets,
            &format!("host:{client_host}"),
            state.cfg.rate_limit_per_min * 3,
        )?;
    }

    if state.cfg.disable_synthetic_fallback && !req.live_probe {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Synthetic simulation disabled; set live_probe=true",
        ));
    }

    let raw_url = req
        .url
        .or(req.target_url)
        .ok_or_else(|| api_err(StatusCode::UNPROCESSABLE_ENTITY, "url is required"))?;
    let (sanitized_url, domain, stripped_params) = sanitize_target_url(&raw_url)
        .map_err(|e| api_err(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;
    let target_region = normalize_region(&req.target_region)
        .map_err(|e| api_err(StatusCode::UNPROCESSABLE_ENTITY, e))?;

    let metering_key_hash = if auth_mode == "open_demo_metering" {
        sha256_hex(format!("open-demo:{client_host}").as_bytes())
    } else {
        key_hash
    };
    let now_iso = Utc::now().to_rfc3339();

    let db_path = state.cfg.db_path.clone();
    let write_lock = state.db_write_lock.clone();
    let m_hash_clone = metering_key_hash.clone();
    let k_label_clone = key_label.clone();
    let auth_clone = auth_mode.clone();
    let san_clone = sanitized_url.clone();
    let reg_clone = target_region.clone();
    let now_clone = now_iso.clone();
    let force_refresh = req.force_refresh;
    let live_probe = req.live_probe;
    let stripped_clone = stripped_params.clone();
    let live_ttl_s = state.cfg.scan_cache_ttl_s.clamp(1, 86_400);
    let clean_ttl_s = state.cfg.clean_scan_cache_ttl_s.clamp(1, 3_600);

    let reserve_outcome = tokio::task::spawn_blocking(move || -> Result<ReserveOutcome, ApiErr> {
        reserve_scan_or_cache_sync(
            &db_path,
            &write_lock,
            &m_hash_clone,
            &k_label_clone,
            &auth_clone,
            &san_clone,
            &reg_clone,
            &now_clone,
            force_refresh,
            live_probe,
            &stripped_clone,
            live_ttl_s,
            clean_ttl_s,
        )
    })
    .await
    .map_err(|e| join_err("scan_reserve", e))??;

    let metering = match reserve_outcome {
        ReserveOutcome::Cached(hit) => return Ok(Json(hit)),
        ReserveOutcome::Reserved(m) => m,
    };

    // Out of miner budget is not an error: the gateway answers alone and says so.
    let use_miners = req.live_probe && has_miners(&state.cfg) && take_miner_scan_slot(&state);
    let verdict = match run_diff_probe(
        &state.cfg,
        &sanitized_url,
        &domain,
        &target_region,
        req.live_probe,
        use_miners,
    )
    .await
    {
        Ok(v) => v,
        Err(err) => {
            let db_path_r = state.cfg.db_path.clone();
            let wl_r = state.db_write_lock.clone();
            let m_hash_r = metering_key_hash.clone();
            let _ = tokio::task::spawn_blocking(move || {
                refund_credit_sync(&db_path_r, &wl_r, &m_hash_r);
            })
            .await;
            return Err(err);
        }
    };

    let probe_source_str = verdict
        .get("probe_source")
        .and_then(Value::as_str)
        .unwrap_or("deterministic_fallback")
        .to_string();
    let execution_mode =
        if verdict.get("execution_mode").and_then(Value::as_str) == Some("validator_consensus") {
            "validator_consensus".to_string()
        } else if probe_source_str.starts_with("http_prober") {
            "single_host_canary".to_string()
        } else {
            "synthetic_simulation".to_string()
        };
    let is_simulated_int: i64 = i64::from(execution_mode == "synthetic_simulation");

    let is_cloaked = verdict
        .get("is_cloaked")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let status_class = verdict
        .get("status_class")
        .and_then(Value::as_str)
        .unwrap_or("clean")
        .to_string();
    let cloaking_delta = verdict
        .get("cloaking_delta")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let risk_score = verdict
        .get("risk_score")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let drainer_signals: Vec<String> = verdict
        .get("drainer_signals")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    let baseline_us_dc = verdict.get("baseline_us_dc").cloned().unwrap_or(json!({}));
    let regional_vantage = verdict
        .get("regional_vantage")
        .cloned()
        .unwrap_or(json!({}));
    let evidence_hash = verdict
        .get("evidence_hash")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let challenge_nonce = verdict
        .get("challenge_nonce")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let consensus_slash24_count = verdict
        .get("consensus_slash24_count")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let miner_observations_count = verdict
        .get("miner_observations_count")
        .and_then(Value::as_u64)
        .map(|n| n as usize);
    let multi_region_independent = verdict
        .get("multi_region_independent")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let geo_verified = verdict
        .get("geo_verified")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut reg_vantage_db = regional_vantage.clone();
    if execution_mode == "validator_consensus" {
        if let Some(obj) = reg_vantage_db.as_object_mut() {
            obj.insert(
                "_consensus".to_string(),
                json!({
                    "challenge_nonce": challenge_nonce,
                    "consensus_slash24_count": consensus_slash24_count,
                    "miner_observations_count": miner_observations_count,
                    "multi_region_independent": multi_region_independent,
                    "geo_verified": geo_verified,
                }),
            );
        }
    }

    let db_path = state.cfg.db_path.clone();
    let write_lock = state.db_write_lock.clone();
    let dom_c = domain.clone();
    let san_c = sanitized_url.clone();
    let reg_c = target_region.clone();
    let sc_c = status_class.clone();
    let sigs_json = serde_json::to_string(&drainer_signals).unwrap_or_else(|_| "[]".to_string());
    let base_json = baseline_us_dc.to_string();
    let reg_db_json = reg_vantage_db.to_string();
    let ev_c = evidence_hash.clone();
    let ps_c = probe_source_str.clone();
    let em_c = execution_mode.clone();
    let now_c = now_iso.clone();

    let upsert_res = tokio::task::spawn_blocking(move || -> Result<(), ApiErr> {
        upsert_scan_row_sync(
            &db_path,
            &write_lock,
            &dom_c,
            &san_c,
            &reg_c,
            is_cloaked,
            &sc_c,
            cloaking_delta,
            risk_score,
            &sigs_json,
            &base_json,
            &reg_db_json,
            &ev_c,
            &ps_c,
            is_simulated_int,
            &em_c,
            &now_c,
        )
    })
    .await;
    let write_outcome: Result<(), ApiErr> = match upsert_res {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => Err(err),
        Err(join_e) => Err(join_err("scan_write", join_e)),
    };
    if let Err(err) = write_outcome {
        let db_path_r = state.cfg.db_path.clone();
        let wl_r = state.db_write_lock.clone();
        let m_hash_r = metering_key_hash.clone();
        let _ = tokio::task::spawn_blocking(move || {
            refund_credit_sync(&db_path_r, &wl_r, &m_hash_r);
        })
        .await;
        return Err(err);
    }

    let cache_ttl_s = if is_cloaked || status_class == "phishing_risk" {
        live_ttl_s
    } else {
        clean_ttl_s
    };

    let mut response = format_scan_response(
        &domain,
        &sanitized_url,
        &stripped_params,
        &target_region,
        is_cloaked,
        &status_class,
        cloaking_delta,
        risk_score,
        &drainer_signals,
        &baseline_us_dc,
        &regional_vantage,
        &evidence_hash,
        &probe_source_str,
        false,
        0,
        cache_ttl_s,
        &metering,
        &execution_mode,
        multi_region_independent,
        geo_verified,
        challenge_nonce.as_deref(),
        consensus_slash24_count,
        miner_observations_count,
    );
    attach_scan_deterministic_simulation(
        &mut response,
        &sanitized_url,
        &drainer_signals,
        &regional_vantage,
    );
    if req.residential_relay {
        attach_residential_comparison(
            &mut response,
            &state.cfg,
            &regional_vantage,
            cloaking_delta,
            consensus_slash24_count,
        );
    }
    Ok(Json(response))
}

fn attach_residential_comparison(
    response: &mut Value,
    cfg: &GatewayConfig,
    regional_vantage: &Value,
    cloaking_delta: f64,
    consensus_slash24_count: usize,
) {
    let opened_from_home = regional_vantage
        .get("opened_from_home_network")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let relay_configured = has_miners(cfg);
    let status = if opened_from_home {
        "compared_residential_vs_datacenter"
    } else if relay_configured {
        "relay_no_residential_miner_online"
    } else {
        "relay_not_configured"
    };
    if let Some(obj) = response.as_object_mut() {
        obj.insert(
            "residential_comparison".to_string(),
            json!({
                "requested": true,
                "relay_configured": relay_configured,
                "compared_from_home_network": opened_from_home,
                "consensus_slash24_count": consensus_slash24_count,
                "cloaking_delta": cloaking_delta,
                "status": status,
            }),
        );
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct SandboxRequestRaw {
    #[serde(default = "default_sandbox_url")]
    url: String,
    #[serde(default)]
    target_region: Option<String>,
    #[serde(default)]
    html_or_js: String,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    params: Value,
    #[serde(default)]
    claimed_intent: Option<String>,
}

fn default_sandbox_url() -> String {
    "https://sandbox-payload.example/".to_string()
}

pub(crate) async fn sandbox_evaluate(
    State(state): State<GatewayState>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<SandboxRequestRaw>,
) -> Result<Json<Value>, ApiErr> {
    check_sliding_bucket(
        &state.read_rate_buckets,
        &format!(
            "sandbox:{}",
            client_ip_str(&state.cfg, &headers, Some(peer_addr))
        ),
        state.cfg.read_rate_limit_per_min,
    )?;

    let target_url = if req.url.trim().is_empty() {
        default_sandbox_url()
    } else {
        req.url.trim().to_string()
    };
    let region = normalize_region(req.target_region.as_deref().unwrap_or("APAC-ID"))
        .map_err(|e| api_err(StatusCode::UNPROCESSABLE_ENTITY, e))?;
    let raw_payload = req.html_or_js.trim().to_string();
    let html_doc = if raw_payload.is_empty() {
        "<html><body><p>Empty payload</p></body></html>".to_string()
    } else if raw_payload.to_ascii_lowercase().contains("<script")
        || raw_payload.to_ascii_lowercase().contains("<html")
    {
        raw_payload.clone()
    } else {
        format!("<!doctype html><html><body><script>{raw_payload}</script></body></html>")
    };

    let method_opt = req
        .method
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let params_val = req.params.clone();
    let claimed_intent = req.claimed_intent.clone();
    let url_c = target_url.clone();
    let region_c = region.clone();

    let out = tokio::task::spawn_blocking(move || -> Value {
        let opts = vantage_jsbox::JsBoxOptions {
            url: url_c.clone(),
            ..Default::default()
        };
        let js_report = vantage_jsbox::run_page(&html_doc, &opts);
        let html_analysis = analyze_html(&html_doc);
        let js_analysis = analyze_script_js(&raw_payload);
        let mut signals: Vec<String> = html_analysis.signals.clone();
        for sig in js_analysis.signals {
            if !signals.contains(&sig) {
                signals.push(sig);
            }
        }
        for finding in &js_report.findings {
            if !signals.contains(&finding.rule) {
                signals.push(finding.rule.clone());
            }
        }

        let mut rpc_calls: Vec<Value> = js_report
            .wallet_calls
            .iter()
            .map(|c| {
                json!({
                    "method": c.method,
                    "params": c.params,
                    "claimed_intent": claimed_intent.clone().unwrap_or_else(|| "Claim / Interact".to_string()),
                })
            })
            .collect();

        if let Some(ref m) = method_opt {
            rpc_calls.insert(
                0,
                json!({
                    "method": m,
                    "params": params_val,
                    "claimed_intent": claimed_intent.clone().unwrap_or_else(|| "Sign Transaction".to_string()),
                }),
            );
        }

        let sim = vantage_core::tier0_sim::simulate_scan_ground_truth(
            &url_c,
            &signals,
            &rpc_calls,
            &html_doc,
        )
        .or_else(|| {
            method_opt.as_ref().map(|m| {
                vantage_core::tier0_sim::simulate_tier0(
                    &vantage_core::tier0_sim::Tier0SimulationRequest {
                        method: m.clone(),
                        params: params_val.clone(),
                        origin: Some(url_c.clone()),
                        claimed_intent: claimed_intent.clone(),
                        known_counterparties: Vec::new(),
                    },
                )
            })
        });

        let sim_blocked = sim.as_ref().is_some_and(|s| s.blocked);
        let is_cloaked = js_report.malicious
            || html_analysis.is_malicious
            || js_analysis.is_malicious
            || sim_blocked;
        let risk_score = html_analysis
            .risk_score
            .max(js_analysis.risk_score)
            .max(sim.as_ref().map_or(0.0, |s| s.risk_score))
            .max(if js_report.malicious { 0.92 } else { 0.0 });
        let cloaking_delta = if is_cloaked {
            (0.85f64).max(risk_score).min(1.0)
        } else {
            0.0
        };
        let ev_hash = compute_gateway_evidence_hash(
            &url_c,
            &region_c,
            "0x0000000000000000000000000000000000000000000000000000000000000000",
            &html_analysis.dom_hash,
            &signals,
        );

        json!({
            "ok": true,
            "engine": "vantage-rs",
            "target_url": url_c,
            "target_region": region_c,
            "is_cloaked": is_cloaked,
            "verdict": if is_cloaked { "CLOAKED_DRAINER" } else { "CLEAN_CONSISTENT" },
            "cloaking_delta": round_4(cloaking_delta),
            "risk_score": round_4(risk_score.min(1.0)),
            "drainer_signals": signals,
            "evidence_hash": ev_hash,
            "jsbox": {
                "engine": js_report.engine,
                "honey_account": js_report.honey_account,
                "scripts_run": js_report.scripts_run,
                "wallet_calls": js_report.wallet_calls,
                "findings": js_report.findings,
                "malicious": js_report.malicious,
                "memory_used_bytes": js_report.memory_used_bytes,
                "memory_limit_bytes": js_report.memory_limit_bytes,
                "elapsed_us": js_report.elapsed_us,
                "errors": js_report.errors,
            },
            "deterministic_simulation": sim.map(|s| json!({
                "engine": s.engine,
                "tier_executed": s.tier_executed,
                "chain": s.chain,
                "vector": s.vector,
                "verdict": s.verdict,
                "blocked": s.blocked,
                "risk_score": s.risk_score,
                "state_diff": s.state_diff,
                "intent_mismatch": s.intent_mismatch,
                "domainless_firewall": s.domainless_firewall,
                "reasons": s.reasons,
                "latency_us": s.latency_us,
            })),
        })
    })
    .await
    .map_err(|e| join_err("sandbox_evaluate", e))?;

    Ok(Json(out))
}

fn attach_scan_deterministic_simulation(
    response: &mut Value,
    sanitized_url: &str,
    drainer_signals: &[String],
    regional_vantage: &Value,
) {
    let reg_html = regional_vantage
        .get("dom_snippet")
        .and_then(Value::as_str)
        .unwrap_or("");
    let rpc_calls = regional_vantage
        .get("rpc_calls")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let Some(sim) = vantage_core::tier0_sim::simulate_scan_ground_truth(
        sanitized_url,
        drainer_signals,
        &rpc_calls,
        reg_html,
    ) else {
        return;
    };
    if let Some(obj) = response.as_object_mut() {
        obj.insert(
            "deterministic_simulation".to_string(),
            json!({
                "engine": sim.engine,
                "chain": sim.chain,
                "vector": sim.vector,
                "verdict": sim.verdict,
                "blocked": sim.blocked,
                "risk_score": sim.risk_score,
                "state_diff": sim.state_diff,
                "intent_mismatch": sim.intent_mismatch,
                "latency_us": sim.latency_us,
            }),
        );
    }
}

const AUTO_SCAN_DEDUP_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(60);
const AUTO_SCAN_MAX_INFLIGHT_ENTRIES: usize = 2048;

fn has_miners(cfg: &GatewayConfig) -> bool {
    !cfg.miner_endpoints.is_empty() || !cfg.miner_bindings.is_empty()
}

/// One minute-long budget for every scan that reaches miners (`/v1/scan` and the background scan
/// of `/v1/check`), over all callers together, so public traffic cannot flood the miners or push
/// the gateway's hotkey over the per-caller cap that miners enforce themselves.
fn take_miner_scan_slot(state: &GatewayState) -> bool {
    let now = std::time::Instant::now();
    let mut rate = state
        .miner_scan_rate
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    while rate
        .front()
        .is_some_and(|t| now.duration_since(*t) >= std::time::Duration::from_secs(60))
    {
        rate.pop_front();
    }
    if rate.len() >= state.cfg.miner_scans_per_min {
        return false;
    }
    rate.push_back(now);
    true
}

/// Enqueue a non-blocking, deduplicated, rate-limited background consensus scan when
/// `GET /v1/check` hits `UNKNOWN_UNSCANNED` on a public HTTPS origin with configured miners.
pub(crate) fn maybe_enqueue_background_autoscan(
    state: &GatewayState,
    sanitized_url: &str,
    domain: &str,
    target_region: &str,
) -> bool {
    if !sanitized_url.starts_with("https://") || is_loopback_host(domain) {
        return false;
    }
    let (bindings, _) = state.cfg.effective_miner_bindings();
    if bindings.is_empty() && state.cfg.miner_endpoints.is_empty() {
        return false;
    }

    let now = std::time::Instant::now();
    let dedup_key = format!("{sanitized_url}|{target_region}");
    {
        let mut inflight = state
            .auto_scan_inflight
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(&prev) = inflight.get(&dedup_key) {
            if now.duration_since(prev) < AUTO_SCAN_DEDUP_COOLDOWN {
                return false;
            }
        }
        if inflight.len() >= AUTO_SCAN_MAX_INFLIGHT_ENTRIES {
            inflight.retain(|_, ts| now.duration_since(*ts) < AUTO_SCAN_DEDUP_COOLDOWN);
        }
        if inflight.len() >= AUTO_SCAN_MAX_INFLIGHT_ENTRIES {
            return false;
        }
        if !take_miner_scan_slot(state) {
            return false;
        }
        inflight.insert(dedup_key, now);
    }

    let cfg = state.cfg.clone();
    let db_path = state.cfg.db_path.clone();
    let write_lock = state.db_write_lock.clone();
    let url_c = sanitized_url.to_string();
    let dom_c = domain.to_string();
    let reg_c = target_region.to_string();
    tokio::spawn(async move {
        let Ok((Some(verdict), _)) = run_consensus_probe(&cfg, &url_c, &dom_c, &reg_c).await else {
            return;
        };
        let is_cloaked = verdict
            .get("is_cloaked")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let status_class = verdict
            .get("status_class")
            .and_then(Value::as_str)
            .unwrap_or("clean")
            .to_string();
        let cloaking_delta = verdict
            .get("cloaking_delta")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        let risk_score = verdict
            .get("risk_score")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        let drainer_signals: Vec<String> = verdict
            .get("drainer_signals")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let baseline_us_dc = verdict.get("baseline_us_dc").cloned().unwrap_or(json!({}));
        let mut reg_vantage_db = verdict
            .get("regional_vantage")
            .cloned()
            .unwrap_or(json!({}));
        if let Some(obj) = reg_vantage_db.as_object_mut() {
            obj.insert(
                "_consensus".to_string(),
                json!({
                    "challenge_nonce": verdict.get("challenge_nonce").cloned().unwrap_or(Value::Null),
                    "consensus_slash24_count": verdict.get("consensus_slash24_count").cloned().unwrap_or(json!(0)),
                    "miner_observations_count": verdict.get("miner_observations_count").cloned().unwrap_or(Value::Null),
                    "multi_region_independent": verdict.get("multi_region_independent").cloned().unwrap_or(json!(false)),
                    "geo_verified": verdict.get("geo_verified").cloned().unwrap_or(json!(false)),
                }),
            );
        }
        let evidence_hash = verdict
            .get("evidence_hash")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let probe_source = verdict
            .get("probe_source")
            .and_then(Value::as_str)
            .unwrap_or("validator_consensus+http_prober")
            .to_string();
        let now_iso = Utc::now().format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string();
        let sigs_json =
            serde_json::to_string(&drainer_signals).unwrap_or_else(|_| "[]".to_string());
        let base_json = baseline_us_dc.to_string();
        let reg_db_json = reg_vantage_db.to_string();
        let _ = tokio::task::spawn_blocking(move || {
            let _ = upsert_scan_row_sync(
                &db_path,
                &write_lock,
                &dom_c,
                &url_c,
                &reg_c,
                is_cloaked,
                &status_class,
                cloaking_delta,
                risk_score,
                &sigs_json,
                &base_json,
                &reg_db_json,
                &evidence_hash,
                &probe_source,
                0,
                "validator_consensus",
                &now_iso,
            );
        })
        .await;
    });
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn miner_wait_keeps_a_public_scan_inside_the_portal_limit() {
        assert_eq!(miner_wait_s(0.3), MAX_MINER_WAIT_S);
        for baseline in [0.0, 1.0, 2.5, DEFAULT_TIMEOUT_S] {
            let worst_case = 2.0 * baseline + miner_wait_s(baseline);
            assert!(worst_case <= PUBLIC_SCAN_BUDGET_S, "{baseline}");
        }
    }

    #[test]
    fn test_resolve_verified_miner_prefix_rejects_unverified_and_private_ips() {
        let mut val = BaseValidator::new("live_probe", 600.0, None, None, false);

        // 1. Unobserved miner with only observed_prefixes -> None
        val.observed_prefixes
            .insert(1, compute_ip_prefix_hash("1.1.1.10").unwrap());
        assert_eq!(resolve_verified_miner_prefix(&val, 1), None);

        // 2. canary_beacon_passed with loopback IP -> None
        val.region_claim_status
            .insert(1, "canary_beacon_passed".to_string());
        val.axon_observed_ips.insert(1, "127.0.0.1".to_string());
        assert_eq!(resolve_verified_miner_prefix(&val, 1), None);

        // 3. canary_beacon_passed with RFC5737 TEST-NET IP -> None
        val.axon_observed_ips.insert(1, "198.51.100.10".to_string());
        assert_eq!(resolve_verified_miner_prefix(&val, 1), None);

        // 4. egress_verified with globally routable public IP and matching observed prefix -> Some(prefix)
        val.region_claim_status
            .insert(2, "egress_verified".to_string());
        let p2 = compute_ip_prefix_hash("8.8.8.20").unwrap();
        val.observed_prefixes.insert(2, p2.clone());
        val.network_witnesses.insert(
            2,
            NetworkWitness {
                external_witness_egress_ip: Some("8.8.8.20".to_string()),
                ..Default::default()
            },
        );
        assert_eq!(resolve_verified_miner_prefix(&val, 2), Some(p2));
    }
}
