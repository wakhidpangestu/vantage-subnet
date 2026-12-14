//! Single-binary local cluster supervisor (`vantage cluster`):
//! Canary (:8090), 5 Regional Miners (:8091..8095), Validator Epoch Loop,
//! and API Gateway (:8080) inside one Tokio runtime with synchronous listener binding
//! and graceful Ctrl-C / SIGINT shutdown.

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tracing::{error, info, warn};

use vantage_core::pqc::HybridKeypair;
use vantage_core::prober::safe_fetch;
use vantage_core::protocol::VantageProbeSynapse;

use crate::canary::{
    canary_kit_for_round, canary_router_with_registry, kit_canary_base, new_slug,
    per_miner_canary_url, CanaryRegistry,
};
use crate::gateway::{gateway_router, init_db, GatewayConfig, MinerEndpointBinding};
use crate::miner::{miner_router, MinerConfig};
use crate::validator::{
    query_http_miners_per_miner, BaseValidator, MinerDispatch, SharedValidatorState,
};

/// Probe tier used for both canary and organic cluster probes, matching the gateway's organic
/// `/v1/scan` tier so a miner cannot separate canaries by tier.
pub const CLUSTER_PROBE_TIER: &str = "tier2_browser";

#[derive(Debug, Clone)]
pub struct ClusterMinerSpec {
    pub uid: i64,
    pub offset: u16,
    pub region: &'static str,
    pub asn: &'static str,
    pub asn_tier: &'static str,
    pub ip_prefix_hash: &'static str,
    pub preferred_route: &'static str,
}

pub const DEFAULT_MINER_SPECS: [ClusterMinerSpec; 5] = [
    ClusterMinerSpec {
        uid: 1,
        offset: 0,
        region: "APAC-ID",
        asn: "AS7713",
        asn_tier: "residential",
        ip_prefix_hash: "pref_apac_id_1",
        preferred_route: "/",
    },
    ClusterMinerSpec {
        uid: 2,
        offset: 1,
        region: "LATAM-BR",
        asn: "AS28573",
        asn_tier: "mobile",
        ip_prefix_hash: "pref_latam_br_2",
        preferred_route: "/permit2-kit",
    },
    ClusterMinerSpec {
        uid: 3,
        offset: 2,
        region: "APAC-SG",
        asn: "AS9506",
        asn_tier: "residential",
        ip_prefix_hash: "pref_sybil_sg_shared",
        preferred_route: "/clean",
    },
    ClusterMinerSpec {
        uid: 4,
        offset: 3,
        region: "EU-DE",
        asn: "AS24940",
        asn_tier: "datacenter",
        ip_prefix_hash: "pref_eu_hetzner_4",
        preferred_route: "/seaport-kit",
    },
    ClusterMinerSpec {
        uid: 5,
        offset: 4,
        region: "APAC-SG",
        asn: "AS9506",
        asn_tier: "residential",
        ip_prefix_hash: "pref_sybil_sg_shared",
        preferred_route: "/clean",
    },
];

#[derive(Debug, Clone)]
pub struct ClusterConfig {
    pub host: String,
    pub canary_port: u16,
    pub miner_base_port: u16,
    pub api_port: u16,
    pub interval_secs: u64,
    pub state_path: PathBuf,
    pub db_path: PathBuf,
    pub hmac_secret: String,
    pub beacon_secret: String,
    pub netuid: i64,
    pub cors_origins: Vec<String>,
}

fn load_dotenv_if_present() {
    let Ok(contents) = std::fs::read_to_string(".env") else {
        return;
    };
    for raw_line in contents.lines() {
        let mut line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(stripped) = line.strip_prefix("export ") {
            line = stripped.trim();
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        if key.is_empty() || std::env::var_os(key).is_some() {
            continue;
        }
        let mut val = raw_val.trim();
        if val.len() >= 2
            && ((val.starts_with('"') && val.ends_with('"'))
                || (val.starts_with('\'') && val.ends_with('\'')))
        {
            val = &val[1..val.len() - 1];
        }
        std::env::set_var(key, val);
    }
}

impl Default for ClusterConfig {
    fn default() -> Self {
        load_dotenv_if_present();
        let hmac_secret = std::env::var("VANTAGE_HMAC_SECRET")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "vantage-local-hmac".to_string());
        let beacon_secret = std::env::var("VANTAGE_CANARY_BEACON_SECRET")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "vantage-local-cluster-beacon".to_string());
        let netuid = std::env::var("VANTAGE_NETUID")
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .unwrap_or(682);
        let state_path = std::env::var("VANTAGE_VALIDATOR_STATE_PATH")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(".vantage_runtime/validator_state.json"));
        let db_path = std::env::var("VANTAGE_DB_PATH")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("vantage.db"));
        let cors_origins = std::env::var("VANTAGE_CORS_ORIGINS")
            .ok()
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|x| !x.is_empty())
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            })
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| {
                vec![
                    "http://localhost:3000".to_string(),
                    "http://127.0.0.1:3000".to_string(),
                ]
            });

        Self {
            host: "127.0.0.1".to_string(),
            canary_port: 8090,
            miner_base_port: 8091,
            api_port: 8080,
            interval_secs: 45,
            state_path,
            db_path,
            hmac_secret,
            beacon_secret,
            netuid,
            cors_origins,
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_validator_epoch(
    validator: &mut BaseValidator,
    canary_port: u16,
    miner_endpoints: &[String],
    beacon_secret: &str,
    netuid: i64,
    db_path: &Path,
    caller_keypair: Option<&HybridKeypair>,
    canary_registry: &CanaryRegistry,
) {
    let canary_base = format!("http://127.0.0.1:{canary_port}");
    validator
        .runtime_metadata
        .insert("netuid".to_string(), serde_json::json!(netuid));
    validator.runtime_metadata.insert(
        "network".to_string(),
        serde_json::json!("local_http_cluster"),
    );

    let uids: Vec<i64> = DEFAULT_MINER_SPECS.iter().map(|s| s.uid).collect();
    let mut failed_canary_uids = BTreeSet::new();
    let mut canary_checked = 0usize;

    // 1. Rotating canary witness pass: one challenge per miner (own task_id + 128-bit nonce,
    // bound to its UID and hotkey), its own opaque canary URL with the hotkey-bound beacon
    // registered on the canary origin, and all miners queried concurrently. Nothing on the wire
    // distinguishes the canary from an organic probe (same tier, no canary-only headers).
    // The kit rotates every epoch (drainer, Permit2 kit, phishing lure, clean decoy, freshness
    // trap); its ground-truth verdict is recorded validator-side only.
    let epoch_idx = validator
        .runtime_metadata
        .get("epoch_count")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let kit = canary_kit_for_round(epoch_idx);
    let kit_base = kit_canary_base(&format!("{canary_base}/"), kit);
    let mut canary_dispatches: Vec<MinerDispatch> = Vec::new();
    for (spec, ep) in DEFAULT_MINER_SPECS.iter().zip(miner_endpoints.iter()) {
        let hk = validator.miner_hotkeys.get(&spec.uid).cloned();
        let slug = new_slug();
        let can_syn = validator.build_challenge_for(
            &per_miner_canary_url(&kit_base, &slug),
            spec.region,
            CLUSTER_PROBE_TIER,
            Some("canary"),
            None,
            None,
            Some(spec.uid),
            hk.as_deref(),
        );
        // Canary challenges must always be masked on the wire so miners see a standard probe.
        debug_assert_ne!(can_syn.task_type, "canary");
        validator.tag_canary_kit(&can_syn.task_id, kit);
        canary_registry.register(
            &slug,
            &can_syn.nonce,
            spec.region,
            hk.as_deref(),
            beacon_secret,
        );
        canary_dispatches.push(MinerDispatch {
            endpoint: ep.clone(),
            synapse: can_syn,
            expected_uid: Some(spec.uid),
            receiver_hotkey: hk,
        });
    }
    let canary_resps = query_http_miners_per_miner(
        &canary_dispatches,
        Some(5.0),
        caller_keypair,
        validator.hmac_secret.as_deref(),
        None,
    )
    .await;
    let mut canary_responded: BTreeSet<i64> = BTreeSet::new();
    for (idx, resp, _) in canary_resps {
        let Some(uid) = canary_dispatches.get(idx).and_then(|d| d.expected_uid) else {
            continue;
        };
        canary_checked += 1;
        canary_responded.insert(uid);
        if !validator.verify_canary_witness(uid, &resp, beacon_secret) {
            failed_canary_uids.insert(uid);
            validator.record_canary_failure(uid, Some(&resp));
        }
    }
    for spec in DEFAULT_MINER_SPECS.iter() {
        if !canary_responded.contains(&spec.uid) {
            failed_canary_uids.insert(spec.uid);
            validator.record_canary_failure(spec.uid, None);
        }
    }

    // 2. Multi-region live probe batch evaluated jointly for /24 Sybil decay + 0.25x DC tier.
    // Group miners probing the same (target_url, region) under a shared challenge so
    // epoch-level multi-miner consensus outlier defense applies cleanly in cluster mode.
    let mut baseline_cache: HashMap<String, (Option<String>, Option<i64>)> = HashMap::new();
    let mut batch_responses: Vec<VantageProbeSynapse> = Vec::new();
    let mut batch_bindings: Vec<i64> = Vec::new();
    let mut batch_latencies: Vec<f64> = Vec::new();

    let mut group_order: Vec<(String, String)> = Vec::new();
    let mut grouped_miners: HashMap<(String, String), Vec<(i64, String)>> = HashMap::new();
    for (spec, ep) in DEFAULT_MINER_SPECS.iter().zip(miner_endpoints.iter()) {
        let target_url = format!("{canary_base}{}", spec.preferred_route);
        let key = (target_url, spec.region.to_string());
        if !grouped_miners.contains_key(&key) {
            group_order.push(key.clone());
        }
        grouped_miners
            .entry(key)
            .or_default()
            .push((spec.uid, ep.clone()));
    }

    // Optional public https targets every miner also probes in its own region (e.g. to exercise
    // Tier-2 TLSNotary witnesses, which need a real TLS server).
    let extra_targets: Vec<String> = std::env::var("VANTAGE_CLUSTER_EXTRA_TARGETS")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| s.starts_with("https://"))
        .take(4)
        .collect();
    for extra in &extra_targets {
        for (spec, ep) in DEFAULT_MINER_SPECS.iter().zip(miner_endpoints.iter()) {
            let key = (extra.clone(), spec.region.to_string());
            if !grouped_miners.contains_key(&key) {
                group_order.push(key.clone());
            }
            grouped_miners
                .entry(key)
                .or_default()
                .push((spec.uid, ep.clone()));
        }
    }

    for (target_url, region) in group_order {
        let Some(members) = grouped_miners.get(&(target_url.clone(), region.clone())) else {
            continue;
        };
        if !baseline_cache.contains_key(&target_url) {
            let mut hdrs = std::collections::BTreeMap::new();
            hdrs.insert("X-Vantage-Region".to_string(), "US-DC".to_string());
            let fetched = safe_fetch(&target_url, Some(&hdrs), 5.0, 2, &[canary_port]).await;
            let entry = match fetched {
                Ok(res) if res.status_code > 0 => {
                    (Some(res.text()), Some(i64::from(res.status_code)))
                }
                _ => (None, None),
            };
            baseline_cache.insert(target_url.clone(), entry);
        }
        let (base_html, base_status) = baseline_cache
            .get(&target_url)
            .cloned()
            .unwrap_or((None, None));
        // Per-miner challenges even inside one (target, region) group: no shared (task_id, nonce).
        let dispatches: Vec<MinerDispatch> = members
            .iter()
            .map(|(uid, ep)| {
                let hk = validator.miner_hotkeys.get(uid).cloned();
                let syn = validator.build_challenge_for(
                    &target_url,
                    &region,
                    CLUSTER_PROBE_TIER,
                    Some("live_probe"),
                    base_html.clone(),
                    base_status,
                    Some(*uid),
                    hk.as_deref(),
                );
                MinerDispatch {
                    endpoint: ep.clone(),
                    synapse: syn,
                    expected_uid: Some(*uid),
                    receiver_hotkey: hk,
                }
            })
            .collect();
        let resps = query_http_miners_per_miner(
            &dispatches,
            Some(5.0),
            caller_keypair,
            validator.hmac_secret.as_deref(),
            None,
        )
        .await;
        for (idx, resp, lat) in resps {
            if let Some(&(uid, _)) = members.get(idx) {
                batch_responses.push(resp);
                batch_bindings.push(uid);
                batch_latencies.push(lat);
            }
        }
    }

    validator.prepare_tlsn_witnesses(&batch_responses).await;
    let weights = if !batch_responses.is_empty() {
        validator.evaluate_step(
            &batch_responses,
            Some(&batch_bindings),
            Some(&uids),
            Some(&batch_latencies),
            &failed_canary_uids,
        )
    } else {
        validator.last_step_observations.clear();
        validator.weights.clone()
    };

    let total_probes = (canary_checked + batch_responses.len()).max(1);
    let ratio = ((canary_checked as f64 / total_probes as f64) * 1000.0).round() / 10.0;
    validator
        .runtime_metadata
        .insert("canary_ratio_pct".to_string(), serde_json::json!(ratio));
    validator.save_state();
    validator.sync_verified_cloaked_findings_to_sqlite(
        db_path,
        &batch_responses,
        &validator.last_step_observations,
    );

    let ep = validator
        .runtime_metadata
        .get("epoch_count")
        .and_then(|v| v.as_i64())
        .unwrap_or(1);
    info!(
        "validator epoch={} canary_ok={}/{} responses={} weights={:?}",
        ep,
        canary_checked.saturating_sub(failed_canary_uids.len()),
        DEFAULT_MINER_SPECS.len(),
        batch_responses.len(),
        weights
    );
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = term.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Bind all 7 `127.0.0.1` listeners synchronously, start Canary + 5 Miners,
/// run initial validator epoch, serve Gateway + periodic validator loop,
/// and shut down cleanly on Ctrl-C / SIGINT.
pub async fn run_cluster(cfg: ClusterConfig) -> Result<(), String> {
    let _ = init_db(&cfg.db_path);

    // 1. Bind all 7 127.0.0.1 listeners synchronously before spawning.
    let canary_addr: SocketAddr = format!("127.0.0.1:{}", cfg.canary_port)
        .parse()
        .map_err(|e| format!("invalid canary addr: {e}"))?;
    let canary_listener = TcpListener::bind(canary_addr)
        .await
        .map_err(|e| format!("failed to bind canary on {canary_addr}: {e}"))?;

    let mut miner_listeners = Vec::with_capacity(DEFAULT_MINER_SPECS.len());
    let mut miner_endpoints = Vec::with_capacity(DEFAULT_MINER_SPECS.len());
    for spec in &DEFAULT_MINER_SPECS {
        let port = cfg.miner_base_port + spec.offset;
        let addr: SocketAddr = format!("127.0.0.1:{port}")
            .parse()
            .map_err(|e| format!("invalid miner addr: {e}"))?;
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| format!("failed to bind miner {} on {addr}: {e}", spec.uid,))?;
        miner_listeners.push((spec.clone(), port, listener));
        miner_endpoints.push(format!("http://127.0.0.1:{port}"));
    }

    let api_addr: SocketAddr = tokio::net::lookup_host((cfg.host.as_str(), cfg.api_port))
        .await
        .map_err(|e| {
            format!(
                "failed to resolve gateway host {}:{}: {e}",
                cfg.host, cfg.api_port
            )
        })?
        .next()
        .ok_or_else(|| {
            format!(
                "no addresses resolved for gateway host {}:{}",
                cfg.host, cfg.api_port
            )
        })?;
    let api_listener = TcpListener::bind(api_addr)
        .await
        .map_err(|e| format!("failed to bind gateway on {api_addr}: {e}"))?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut join_set = JoinSet::new();

    // 2. Spawn Canary server (legacy region routes + header-less per-miner registry routes)
    let canary_registry = CanaryRegistry::default();
    let canary_app =
        canary_router_with_registry(Some(cfg.beacon_secret.clone()), canary_registry.clone());
    let mut canary_rx = shutdown_rx.clone();
    join_set.spawn(async move {
        let srv = axum::serve(canary_listener, canary_app).with_graceful_shutdown(async move {
            let _ = canary_rx.changed().await;
        });
        if let Err(e) = srv.await {
            error!("canary server exited with error: {e}");
        }
    });

    // 3. Spawn 5 Regional Miners with distinct per-miner Ed25519 + ML-DSA-65 keypairs,
    // dedicated validator caller Ed25519 auth, and local signed PQC witness + RTT receipts.
    let validator_kp = Arc::new(HybridKeypair::generate());
    let mut allowed_callers = BTreeSet::new();
    allowed_callers.insert(validator_kp.ed25519_hotkey());

    let pqc_enabled = std::env::var("VANTAGE_WITNESS_PQC_ENABLED")
        .ok()
        .map(|v| !matches!(v.trim().to_lowercase().as_str(), "0" | "false" | "no"))
        .unwrap_or(true);
    let witness_kp: Option<Arc<HybridKeypair>> = if pqc_enabled {
        let kp = std::env::var("VANTAGE_WITNESS_PQC_SEED_HEX")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .and_then(|hex_seed| HybridKeypair::from_seed_hex(&hex_seed).ok())
            .unwrap_or_else(HybridKeypair::generate);
        Some(Arc::new(kp))
    } else {
        None
    };
    let witness_secret = Some(
        std::env::var("VANTAGE_WITNESS_SECRET")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "vantage-local-witness-secret".to_string())
            .into_bytes(),
    );

    let mut miner_bindings = Vec::with_capacity(DEFAULT_MINER_SPECS.len());
    for ((spec, _port, listener), ep) in miner_listeners.into_iter().zip(miner_endpoints.iter()) {
        let kp = Arc::new(HybridKeypair::generate());
        let hk = kp.ed25519_hotkey();
        let pk = kp.public_key();
        miner_bindings.push(MinerEndpointBinding {
            uid: spec.uid,
            endpoint: ep.clone(),
            expected_hotkey: Some(hk.clone()),
            expected_hybrid_pubkey: Some(pk),
        });
        let miner_cfg = MinerConfig {
            uid: spec.uid,
            region: spec.region.to_string(),
            asn: spec.asn.to_string(),
            asn_tier: spec.asn_tier.to_string(),
            ip_prefix_hash: spec.ip_prefix_hash.to_string(),
            hmac_secret: None,
            keypair: Some(kp),
            hotkey: Some(hk),
            allow_loopback_ports: vec![cfg.canary_port],
            allow_open: false,
            allowed_hotkeys: Some(allowed_callers.clone()),
            witness_keypair: witness_kp.clone(),
            witness_secret: witness_secret.clone(),
            // Local lab only: the loopback canary simulates geo-cloaking by region header.
            canary_test_hook: true,
            ..Default::default()
        };
        let app = miner_router(miner_cfg).into_make_service_with_connect_info::<SocketAddr>();
        let mut rx = shutdown_rx.clone();
        join_set.spawn(async move {
            let srv = axum::serve(listener, app).with_graceful_shutdown(async move {
                let _ = rx.changed().await;
            });
            if let Err(e) = srv.await {
                error!("miner uid={} exited with error: {e}", spec.uid);
            }
        });
    }

    // Yield briefly so listeners are actively accepting before initial validator epoch
    tokio::task::yield_now().await;

    // 4. Initial Validator epoch 1 -> populates validator_state.json + shared in-process state
    let shared_state: SharedValidatorState = Arc::new(RwLock::new(None));
    let mut validator =
        BaseValidator::new("live_probe", 5.0, Some(cfg.state_path.clone()), None, false);
    validator.require_signature = true;
    validator.allow_hmac = false;
    validator.require_rtt_attestation = std::env::var("VANTAGE_REQUIRE_RTT_ATTESTATION")
        .ok()
        .map(|v| !matches!(v.trim().to_lowercase().as_str(), "0" | "false" | "no"))
        .unwrap_or(true);
    validator.witness_secret = witness_secret.clone();
    if let Some(ref wkp) = witness_kp {
        let wpk = wkp.public_key();
        for anchor_id in [
            "anchor-apac-id",
            "anchor-apac-sg",
            "anchor-apac-vn",
            "anchor-eu-de",
            "anchor-eu-gb",
            "anchor-us-dc",
            "anchor-us-east",
            "anchor-latam-br",
        ] {
            validator
                .witness_hybrid_pubkeys
                .insert(anchor_id.to_string(), wpk.clone());
        }
    }
    for binding in &miner_bindings {
        if let Some(ref hk) = binding.expected_hotkey {
            validator.observe_uid_hotkey(binding.uid, hk);
        }
        if let Some(ref pk) = binding.expected_hybrid_pubkey {
            validator
                .miner_hybrid_pubkeys
                .insert(binding.uid, pk.clone());
        }
    }
    validator.shared_state = Some(shared_state.clone());

    run_validator_epoch(
        &mut validator,
        cfg.canary_port,
        &miner_endpoints,
        &cfg.beacon_secret,
        cfg.netuid,
        &cfg.db_path,
        Some(validator_kp.as_ref()),
        &canary_registry,
    )
    .await;

    // 5. Spawn Gateway (:8080)
    let mut gw_cfg = GatewayConfig::from_env();
    gw_cfg.db_path = cfg.db_path.clone();
    gw_cfg.validator_state_path = Some(cfg.state_path.clone());
    gw_cfg.shared_validator_state = Some(shared_state.clone());
    gw_cfg.miner_endpoints = miner_endpoints.clone();
    gw_cfg.miner_bindings = miner_bindings;
    gw_cfg.endpoint_config_errors.clear();
    gw_cfg.hmac_secret = None;
    gw_cfg.caller_keypair = Some(validator_kp.clone());
    gw_cfg.netuid = Some(cfg.netuid);
    gw_cfg.allow_local_canary = true;
    gw_cfg.allow_loopback_ports = vec![cfg.canary_port];
    gw_cfg.cors_origins = cfg.cors_origins.clone();
    gw_cfg.production_mode = false;

    let gw_app = gateway_router(gw_cfg).into_make_service_with_connect_info::<SocketAddr>();
    let mut gw_rx = shutdown_rx.clone();
    join_set.spawn(async move {
        let srv = axum::serve(api_listener, gw_app).with_graceful_shutdown(async move {
            let _ = gw_rx.changed().await;
        });
        if let Err(e) = srv.await {
            error!("gateway server exited with error: {e}");
        }
    });

    // 6. Spawn periodic Validator epoch loop
    let interval_secs = cfg.interval_secs.max(5);
    let mut val_rx = shutdown_rx.clone();
    let canary_port = cfg.canary_port;
    let beacon_secret = cfg.beacon_secret.clone();
    let netuid = cfg.netuid;
    let db_path = cfg.db_path.clone();
    let epoch_caller_kp = validator_kp.clone();
    let epoch_registry = canary_registry.clone();
    join_set.spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
        ticker.tick().await; // skip immediate tick since initial epoch already ran
        loop {
            tokio::select! {
                _ = val_rx.changed() => break,
                _ = ticker.tick() => {
                    run_validator_epoch(
                        &mut validator,
                        canary_port,
                        &miner_endpoints,
                        &beacon_secret,
                        netuid,
                        &db_path,
                        Some(epoch_caller_kp.as_ref()),
                        &epoch_registry,
                    ).await;
                }
            }
        }
    });

    info!(
        "Vantage Rust cluster ready: Canary http://127.0.0.1:{}/health | Miners :{}..{} | API http://{}:{}/health",
        cfg.canary_port,
        cfg.miner_base_port,
        cfg.miner_base_port + 4,
        api_addr.ip(),
        cfg.api_port
    );

    wait_for_shutdown_signal().await;
    info!("Shutdown signal received; draining cluster servers...");
    let _ = shutdown_tx.send(true);

    let drain_deadline = tokio::time::sleep(Duration::from_secs(5));
    tokio::pin!(drain_deadline);
    loop {
        tokio::select! {
            _ = &mut drain_deadline => {
                warn!("Graceful drain window elapsed; aborting remaining tasks.");
                join_set.abort_all();
                break;
            }
            res = join_set.join_next() => {
                if res.is_none() {
                    break;
                }
            }
        }
    }

    Ok(())
}
