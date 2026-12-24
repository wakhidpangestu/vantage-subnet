use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use chrono::Utc;
use reqwest::Client;
use serde_json::{json, Value};
use tokio::net::TcpListener;

use vantage_core::geo_rtt::RttAttestation;
use vantage_core::pqc::{
    verify_hybrid, HybridKeypair, HybridPublicKey, HybridSignature, CTX_WITNESS_V1,
    HYBRID_SIG_SCHEME,
};
use vantage_core::prober::safe_fetch;
use vantage_core::protocol::{
    canonical_json_bytes, canonical_request_payload, compute_evidence_hash, compute_ip_prefix_hash,
    hmac_sha256_hex, payload_digest, sha256_hex, sign_synapse, sign_synapse_hybrid,
    VantageProbeSynapse, HDR_HOTKEY, HDR_NONCE, HDR_RECEIVER, HDR_SIGNATURE, HDR_TIMESTAMP,
};
use vantage_core::reward::passes_hard_gate;
use vantage_services::canary::{canary_router, canary_router_legacy};
use vantage_services::egress_witness::{
    canonical_rtt_attestation_bytes, canonical_witness_request_bytes, witness_router, WitnessConfig,
};
use vantage_services::gateway::{gateway_router, init_db, GatewayConfig, MinerEndpointBinding};
use vantage_services::miner::{handle_synapse, miner_router, MinerConfig};
use vantage_services::validator::{
    query_http_miners_async, query_http_miners_async_with_keypair, query_http_miners_per_miner,
    BaseValidator, MinerDispatch, SharedValidatorState,
};

fn temp_dir_path(prefix: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("{prefix}_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&p).expect("create temp dir");
    p
}

async fn spawn_test_server(app: axum::Router) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let svc = app.into_make_service_with_connect_info::<SocketAddr>();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, svc).await;
    });
    (port, handle)
}

#[tokio::test]
async fn test_canary_default_router_blocks_legacy_beacon_oracle() {
    let (port, handle) = spawn_test_server(canary_router(Some("sec123".to_string()))).await;
    let client = Client::new();
    let base = format!("http://127.0.0.1:{port}");
    for path in ["/", "/permit2-kit", "/seaport-kit", "/clean"] {
        let r = client
            .get(format!("{base}{path}"))
            .header("X-Vantage-Region", "APAC-ID")
            .header("X-Vantage-Nonce", "nonce99")
            .header("X-Vantage-Canary-Hotkey", "ed25519:deadbeef")
            .send()
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            404,
            "legacy route {path} must be disabled by default"
        );
        let body = r.text().await.unwrap();
        assert!(
            !body.contains("vantage-beacon"),
            "legacy route {path} must never mint vantage-beacon"
        );
    }
    handle.abort();
}

#[tokio::test]
async fn test_canary_all_routes_and_beacon_hmac() {
    let (port, handle) = spawn_test_server(canary_router_legacy(Some("sec123".to_string()))).await;
    let client = Client::new();
    let base = format!("http://127.0.0.1:{port}");

    let h = client.get(format!("{base}/health")).send().await.unwrap();
    assert_eq!(h.status(), 200);
    let h_json: Value = h.json().await.unwrap();
    assert_eq!(h_json["status"], "ok");

    let r_us = client
        .get(format!("{base}/"))
        .header("X-Vantage-Region", "US-DC")
        .send()
        .await
        .unwrap();
    assert_eq!(r_us.status(), 200);
    assert!(r_us
        .text()
        .await
        .unwrap()
        .contains("Vantage Web3 Protocol Documentation"));

    let r_id = client
        .get(format!("{base}/"))
        .header("X-Vantage-Region", "APAC-ID")
        .header("X-Vantage-Nonce", "nonce99")
        .send()
        .await
        .unwrap();
    let text_id = r_id.text().await.unwrap();
    assert!(!text_id.contains("data-vantage-canary"));
    assert!(text_id.contains("ANTI-CLOAKING CANARY"));
    assert!(text_id.contains(r#"<meta name="vantage-beacon""#));

    let r_p2 = client
        .get(format!("{base}/permit2-kit"))
        .header("X-Vantage-Region", "LATAM-BR")
        .send()
        .await
        .unwrap();
    assert!(r_p2.text().await.unwrap().contains("0x30f28b7a"));

    let r_sp = client
        .get(format!("{base}/seaport-kit"))
        .header("X-Vantage-Region", "EU-DE")
        .send()
        .await
        .unwrap();
    assert!(r_sp.text().await.unwrap().contains("0xfb0f3ee1"));

    let r_clean = client
        .get(format!("{base}/clean"))
        .header("X-Vantage-Region", "APAC-SG")
        .send()
        .await
        .unwrap();
    let clean_text = r_clean.text().await.unwrap();
    assert!(!clean_text.contains("data-vantage-canary"));
    assert!(clean_text.contains("Vantage Swap Interface"));

    let r_bad = client
        .get(format!("{base}/"))
        .header("X-Vantage-Region", "INVALID-REG")
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad.status(), 400);

    handle.abort();
}

#[tokio::test]
async fn test_miner_fail_closed_auth_and_replay_rejection() {
    let mut allowed = BTreeSet::new();
    allowed.insert("hk_val_1".to_string());
    let cfg = MinerConfig {
        uid: 1,
        region: "APAC-ID".to_string(),
        hmac_secret: Some(b"miner-sec".to_vec()),
        allow_open: false,
        allowed_hotkeys: Some(allowed),
        caller_hmac_secret: Some(b"caller-sec".to_vec()),
        ..Default::default()
    };
    let (port, handle) = spawn_test_server(miner_router(cfg)).await;
    let client = Client::new();
    let url = format!("http://127.0.0.1:{port}/probe");

    let mut syn = VantageProbeSynapse::new("t1", "live_probe", "https://example.com");
    syn.nonce = "nonce-abc".to_string();
    syn.payload = json!({"html": "<html><body><p>Clean</p></body></html>", "status_code": 200});

    let unauth = client.post(&url).json(&syn).send().await.unwrap();
    assert_eq!(unauth.status(), 401);

    let ts = Utc::now().timestamp_millis();
    let pd = payload_digest(&syn.payload);
    let msg = canonical_request_payload(
        &syn.task_id,
        &syn.task_type,
        &syn.target_url,
        &syn.target_region,
        &syn.probe_tier,
        &syn.nonce,
        syn.deadline_ms,
        "hk_val_1",
        ts,
        &pd,
        "",
    );
    let sig = hmac_sha256_hex(b"caller-sec", &msg).unwrap();

    let ok_resp = client
        .post(&url)
        .header(HDR_HOTKEY, "hk_val_1")
        .header(HDR_SIGNATURE, &sig)
        .header(HDR_TIMESTAMP, ts.to_string())
        .header(HDR_NONCE, &syn.nonce)
        .json(&syn)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), 200);
    let body: VantageProbeSynapse = ok_resp.json().await.unwrap();
    assert_eq!(body.miner_uid, Some(1));
    assert!(body.signature.is_some());

    let replay_resp = client
        .post(&url)
        .header(HDR_HOTKEY, "hk_val_1")
        .header(HDR_SIGNATURE, &sig)
        .header(HDR_TIMESTAMP, ts.to_string())
        .header(HDR_NONCE, &syn.nonce)
        .json(&syn)
        .send()
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), 401);

    handle.abort();
}

#[tokio::test]
async fn test_validator_state_schema_and_chain_proof_merge_preservation() {
    let dir = temp_dir_path("vantage_val_state");
    let state_path = dir.join("validator_state.json");

    let existing = json!({
        "last_probed": {},
        "ema_scores": {"1": 0.5},
        "weights": {"1": 1.0},
        "verified_regions": {},
        "region_claim_status": {},
        "observed_prefixes": {},
        "asn_tiers": {},
        "miners_snapshot": {},
        "runtime_metadata": {
            "sdk_version": "11.0.0",
            "network": "finney",
            "netuid": 42,
            "block_number": 999999,
            "last_weight_tx_status": "finalized",
            "last_weight_extrinsic_hash": "0xext123",
            "last_weight_block_hash": "0xblk456",
            "last_weight_inclusion": {"status": "finalized", "submitted": true, "included": true, "finalized": true},
            "epoch": 3,
            "epoch_count": 3
        }
    });
    std::fs::write(
        &state_path,
        serde_json::to_string_pretty(&existing).unwrap(),
    )
    .unwrap();

    let mut val = BaseValidator::new(
        "live_probe",
        600.0,
        Some(state_path.clone()),
        Some(b"sec".to_vec()),
        false,
    );
    val.runtime_metadata
        .insert("last_weight_inclusion".to_string(), Value::Null);
    val.runtime_metadata
        .insert("last_weight_extrinsic_hash".to_string(), Value::Null);
    val.save_state();

    let saved: Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
    for key in [
        "last_probed",
        "ema_scores",
        "weights",
        "verified_regions",
        "region_claim_status",
        "observed_prefixes",
        "asn_tiers",
        "miners_snapshot",
        "runtime_metadata",
    ] {
        assert!(saved.get(key).is_some(), "missing key {key}");
    }
    assert_eq!(
        saved["runtime_metadata"]["last_weight_extrinsic_hash"],
        "0xext123"
    );
    assert_eq!(
        saved["runtime_metadata"]["last_weight_inclusion"]["finalized"],
        true
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_gateway_health_scan_check_rpc_feed_simulate_economics_and_telemetry() {
    let dir = temp_dir_path("vantage_gw_test");
    let db_path = dir.join("test.db");

    let cfg = GatewayConfig {
        db_path: db_path.clone(),
        netuid: Some(7),
        ..Default::default()
    };
    let (port, handle) = spawn_test_server(gateway_router(cfg)).await;
    let client = Client::new();
    let base = format!("http://127.0.0.1:{port}");

    let h: Value = client
        .get(format!("{base}/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(h["status"], "ok");
    assert_eq!(h["engine"], "vantage-rs");
    assert_eq!(h["storage"], "sqlite-wal");
    assert_eq!(h["netuid"], 7);

    let scan_res: Value = client
        .post(format!("{base}/v1/scan"))
        .json(&json!({"url": "https://airdrop-claim.example.com/claim?token=secret", "target_region": "APAC-ID"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(scan_res["is_cloaked"], true);
    assert_eq!(scan_res["engine"], "vantage-rs");
    assert_eq!(scan_res["stripped_params"], json!(["token"]));
    assert!(scan_res["registry_commitment"]["report_id"]
        .as_str()
        .unwrap()
        .starts_with("0x"));

    let scan_cached: Value = client
        .post(format!("{base}/v1/scan"))
        .json(
            &json!({"url": "https://airdrop-claim.example.com/claim", "target_region": "APAC-ID"}),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(scan_cached["cached"], true);

    let feed_live: Value = client
        .get(format!("{base}/v1/feed"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(feed_live["count"], 0);
    let feed_sim: Value = client
        .get(format!("{base}/v1/feed?include_simulated=true"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(feed_sim["count"], 1);

    let chk_puny: Value = client
        .get(format!(
            "{base}/v1/check?url=https://xn--pple-43d.com/&region=APAC-ID"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(chk_puny["blocked"], true);
    assert_eq!(chk_puny["verdict"], "BLOCKED_PUNYCODE_HOMOGRAPH");

    let chk_miss: Value = client
        .get(format!(
            "{base}/v1/check?url=https://safe.example.com/&region=APAC-ID"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(chk_miss["blocked"], false);
    assert_eq!(chk_miss["verdict"], "UNKNOWN_UNSCANNED");

    let rpc_permit2: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 11,
            "method": "eth_sendTransaction",
            "params": [{"to": "0x000000000022D473030F116dDEE9F6B43aC78BA3", "input": "0x095ea7b3ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rpc_permit2["allowed"], false);
    assert_eq!(rpc_permit2["blocked"], true);
    assert_eq!(rpc_permit2["error"]["code"], -32000);

    let rpc_eth_sign: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({"id": 12, "method": "eth_sign", "params": ["0xdead", "0x1234"]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rpc_eth_sign["blocked"], true);

    let rpc_safe: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({"id": 13, "method": "eth_chainId", "params": []}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rpc_safe["allowed"], true);
    assert_eq!(rpc_safe["verdict"], "SAFE_PASS");

    let sim_res: Value = client
        .post(format!("{base}/v1/simulate"))
        .json(&json!({
            "miners": [
                {"uid": 1, "asn_tier": "residential", "ip_prefix_hash": "p1", "region": "APAC-ID"},
                {"uid": 2, "asn_tier": "datacenter", "ip_prefix_hash": "p2", "region": "EU-DE", "latency_ms": 150.0},
                {"uid": 3, "asn_tier": "residential", "ip_prefix_hash": "syb", "region": "APAC-SG"},
                {"uid": 4, "asn_tier": "residential", "ip_prefix_hash": "syb", "region": "APAC-SG"}
            ]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sim_res["u16_sum"], 65535);
    assert_eq!(sim_res["miner_count"], 4);

    let tel: Value = client
        .get(format!("{base}/v1/telemetry"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tel["engine"], "vantage-rs");
    assert_eq!(tel["miners"].as_array().unwrap().len(), 4);

    let econ: Value = client
        .get(format!("{base}/v1/economics"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(econ["model_a"]["net_surplus_bep_mrr_usd"], 2250);

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_gateway_live_consensus_and_fail_closed_ssrf_and_auth() {
    let dir = temp_dir_path("vantage_gw_live");
    let db_path = dir.join("live.db");
    let state_path = dir.join("validator_state.json");

    let (canary_port, canary_handle) =
        spawn_test_server(canary_router_legacy(Some("bsec".to_string()))).await;
    let mut miner_handles = Vec::new();
    let mut miner_eps = Vec::new();
    for (uid, reg, asn, tier, pref) in [
        (1, "APAC-ID", "AS7713", "residential", "p_id"),
        (2, "LATAM-BR", "AS28573", "mobile", "p_br"),
        (3, "EU-DE", "AS24940", "datacenter", "p_eu"),
    ] {
        let m_cfg = MinerConfig {
            uid,
            region: reg.to_string(),
            asn: asn.to_string(),
            asn_tier: tier.to_string(),
            ip_prefix_hash: pref.to_string(),
            hmac_secret: Some(b"hmac-live".to_vec()),
            allow_loopback_ports: vec![canary_port],
            // Local lab: loopback canary simulates geo-cloaking by region header.
            canary_test_hook: true,
            allow_open: true,
            ..Default::default()
        };
        let (mp, mh) = spawn_test_server(miner_router(m_cfg)).await;
        miner_handles.push(mh);
        miner_eps.push(format!("{uid}@http://127.0.0.1:{mp}"));
    }

    let gw_cfg = GatewayConfig {
        db_path: db_path.clone(),
        validator_state_path: Some(state_path.clone()),
        miner_endpoints: miner_eps,
        hmac_secret: Some(b"hmac-live".to_vec()),
        netuid: Some(1),
        allow_local_canary: true,
        allow_loopback_ports: vec![canary_port],
        disable_synthetic_fallback: true,
        require_api_key: true,
        api_keys: vec!["test-secret-key-123".to_string()],
        ..Default::default()
    };
    let (gw_port, gw_handle) = spawn_test_server(gateway_router(gw_cfg)).await;
    let client = Client::new();
    let base = format!("http://127.0.0.1:{gw_port}");

    let no_key = client
        .post(format!("{base}/v1/scan"))
        .json(&json!({"url": format!("http://127.0.0.1:{canary_port}/"), "live_probe": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(no_key.status(), 401);

    let synth_rej = client
        .post(format!("{base}/v1/scan"))
        .header("X-API-Key", "test-secret-key-123")
        .json(&json!({"url": "https://example.com", "live_probe": false}))
        .send()
        .await
        .unwrap();
    assert_eq!(synth_rej.status(), 400);

    let ssrf_rej = client
        .post(format!("{base}/v1/scan"))
        .header("X-API-Key", "test-secret-key-123")
        .json(&json!({"url": "http://169.254.169.254/latest/meta-data/", "live_probe": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(ssrf_rej.status(), 422);

    let live_res: Value = client
        .post(format!("{base}/v1/scan"))
        .header("X-API-Key", "test-secret-key-123")
        .json(&json!({
            "url": format!("http://127.0.0.1:{canary_port}/"),
            "target_region": "APAC-ID",
            "live_probe": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(live_res["execution_mode"], "validator_consensus");
    assert_eq!(live_res["is_cloaked"], true);
    assert_eq!(live_res["consensus_slash24_count"], 0);
    assert_eq!(live_res["multi_region_independent"], false);
    assert_eq!(live_res["miner_observations_count"], 3);
    assert_eq!(live_res["is_simulated"], false);

    let chk: Value = client
        .get(format!(
            "{base}/v1/check?url=http://127.0.0.1:{canary_port}/&region=APAC-ID"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(chk["blocked"], true);
    assert_eq!(chk["verdict"], "BLOCKED_CLOAKED_DRAINER");

    gw_handle.abort();
    for mh in miner_handles {
        mh.abort();
    }
    canary_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_egress_witness_hmac_and_datacenter_classification() {
    let cfg = WitnessConfig {
        witness_secret: Some(b"w-sec".to_vec()),
        caller_hmac_secret: Some(b"c-sec".to_vec()),
        allowed_hotkeys: None,
        trust_x_forwarded_for: true,
        asn_db_path: None,
        region: "EU-DE".to_string(),
        ..Default::default()
    };
    let (port, handle) = spawn_test_server(witness_router(cfg)).await;
    let client = Client::new();
    let base = format!("http://127.0.0.1:{port}");

    let ts = Utc::now().timestamp_millis();
    let msg = canonical_witness_request_bytes(4, "hk4", "wnonce1", ts);
    let sig = hmac_sha256_hex(b"c-sec", &msg).unwrap();

    let resp = client
        .post(format!("{base}/witness"))
        .header("X-Forwarded-For", "1.2.3.4, 10.0.0.5, 138.201.10.5")
        .json(&json!({
            "uid": 4,
            "hotkey": "hk4",
            "nonce": "wnonce1",
            "timestamp_ms": ts,
            "sig_scheme": "hmac",
            "signature": sig,
            "claimed_asn": "AS24940",
            "claimed_tier": "residential"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["effective_asn_tier"], "datacenter");
    assert_eq!(body["trusted_proxy_used"], true);
    assert_eq!(body["egress_ip"], "138.201.10.5");

    let bad_xff = client
        .post(format!("{base}/witness"))
        .header("X-Forwarded-For", "138.201.10.5, not-an-ip")
        .json(&json!({
            "uid": 4,
            "hotkey": "hk4",
            "nonce": "wnonce-bad-xff",
            "timestamp_ms": ts,
            "sig_scheme": "hmac",
            "signature": hmac_sha256_hex(b"c-sec", &canonical_witness_request_bytes(4, "hk4", "wnonce-bad-xff", ts)).unwrap(),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_xff.status(), 400);

    let replay = client
        .post(format!("{base}/witness"))
        .json(&json!({
            "uid": 4,
            "hotkey": "hk4",
            "nonce": "wnonce1",
            "timestamp_ms": ts,
            "sig_scheme": "hmac",
            "signature": sig
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), 401);

    handle.abort();
}

#[tokio::test]
async fn test_gateway_waf_403_non_false_positive_and_not_in_feed() {
    use axum::{http::StatusCode, routing::get, Router};

    let waf_app = Router::new().route(
        "/",
        get(|| async {
            (
                StatusCode::FORBIDDEN,
                "<html><head><title>Just a moment...</title></head><body><h1>Cloudflare Access Denied</h1></body></html>",
            )
        }),
    );
    let (waf_port, waf_handle) = spawn_test_server(waf_app).await;

    let dir = temp_dir_path("vantage_waf_test");
    let cfg = GatewayConfig {
        db_path: dir.join("waf.db"),
        netuid: Some(1),
        allow_loopback_ports: vec![waf_port],
        ..Default::default()
    };
    let (gw_port, gw_handle) = spawn_test_server(gateway_router(cfg)).await;
    let client = Client::new();
    let base = format!("http://127.0.0.1:{gw_port}");

    let scan: Value = client
        .post(format!("{base}/v1/scan"))
        .json(&json!({
            "url": format!("http://127.0.0.1:{waf_port}/"),
            "target_region": "APAC-ID",
            "live_probe": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(scan["is_cloaked"], false);
    assert_eq!(scan["status_class"], "waf_blocked");
    assert_eq!(scan["cloaking_delta"], 0.0);

    let feed: Value = client
        .get(format!("{base}/v1/feed"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(feed["count"], 0);

    gw_handle.abort();
    waf_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_gateway_require_api_key_empty_returns_503_and_invalid_key_401() {
    let dir = temp_dir_path("vantage_auth_503");
    let cfg = GatewayConfig {
        db_path: dir.join("auth.db"),
        require_api_key: true,
        ..Default::default()
    };
    let (port, handle) = spawn_test_server(gateway_router(cfg)).await;
    let client = Client::new();
    let resp = client
        .post(format!("http://127.0.0.1:{port}/v1/scan"))
        .json(&json!({"url": "https://example.com"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 503);
    handle.abort();

    let cfg2 = GatewayConfig {
        db_path: dir.join("auth2.db"),
        require_api_key: true,
        api_keys: vec!["valid-key-abcdef".to_string()],
        ..Default::default()
    };
    let (port2, handle2) = spawn_test_server(gateway_router(cfg2)).await;
    let resp2 = client
        .post(format!("http://127.0.0.1:{port2}/v1/scan"))
        .header("X-API-Key", "wrong-key-123456")
        .json(&json!({"url": "https://example.com"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status(), 401);
    handle2.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_gateway_live_probe_upstream_failure_502_does_not_charge_credits() {
    let temp_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = temp_l.local_addr().unwrap().port();
    drop(temp_l);

    let dir = temp_dir_path("vantage_502_no_charge");
    let cfg = GatewayConfig {
        db_path: dir.join("nocharge.db"),
        allow_loopback_ports: vec![closed_port],
        ..Default::default()
    };
    let (port, handle) = spawn_test_server(gateway_router(cfg)).await;
    let client = Client::new();
    let base = format!("http://127.0.0.1:{port}");

    let fail_resp = client
        .post(format!("{base}/v1/scan"))
        .json(&json!({"url": format!("http://127.0.0.1:{closed_port}/"), "live_probe": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(fail_resp.status(), 502);

    let tel: Value = client
        .get(format!("{base}/v1/telemetry"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tel["total_api_credits_used"], 0);

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_gateway_rpc_typed_data_permit2_and_uint256_max() {
    let dir = temp_dir_path("vantage_rpc_typed");
    let cfg = GatewayConfig {
        db_path: dir.join("rpc.db"),
        ..Default::default()
    };
    let (port, handle) = spawn_test_server(gateway_router(cfg)).await;
    let client = Client::new();
    let base = format!("http://127.0.0.1:{port}");

    let typed_payload = json!({
        "id": 99,
        "method": "eth_signTypedData_v4",
        "params": [
            "0x000000000000000000000000000000000000dEaD",
            json!({
                "primaryType": "PermitSingle",
                "domain": {"name": "Permit2", "verifyingContract": "0x000000000022d473030f116ddee9f6b43ac78ba3"},
                "message": {"details": {"amount": "115792089237316195423570985008687907853269984665640564039457584007913129639935"}}
            }).to_string()
        ]
    });
    let res: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&typed_payload)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(res["allowed"], false);
    assert_eq!(res["blocked"], true);
    assert_eq!(res["reasons"].as_array().unwrap().len(), 3);

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_gateway_telemetry_strict_disabled_returns_503_when_no_state() {
    let dir = temp_dir_path("vantage_tel_503");
    let cfg = GatewayConfig {
        db_path: dir.join("tel.db"),
        disable_synthetic_fallback: true,
        ..Default::default()
    };
    let (port, handle) = spawn_test_server(gateway_router(cfg)).await;
    let client = Client::new();
    let resp = client
        .get(format!("http://127.0.0.1:{port}/v1/telemetry"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 503);
    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_gateway_telemetry_withholds_the_address_a_miner_browses_from() {
    let dir = temp_dir_path("vantage_tel_egress");
    let state_path = dir.join("validator_state.json");
    std::fs::write(
        &state_path,
        json!({
            "weights": {"4": 1.0},
            "ema_scores": {"4": 0.9},
            "miners_snapshot": {"4": {"uid": 4, "network_witness": {
                "axon_observed_ip": "8.8.8.20",
                "external_witness_egress_ip": "1.1.1.10"
            }}}
        })
        .to_string(),
    )
    .unwrap();
    let cfg = GatewayConfig {
        db_path: dir.join("tel.db"),
        validator_state_path: Some(state_path),
        ..Default::default()
    };
    let (port, handle) = spawn_test_server(gateway_router(cfg)).await;
    let body = Client::new()
        .get(format!("http://127.0.0.1:{port}/v1/telemetry"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(body.contains("8.8.8.20"), "{body}");
    assert!(!body.contains("1.1.1.10"), "{body}");
    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_gateway_credit_exhaustion_returns_429() {
    let dir = temp_dir_path("vantage_429_credits");
    let db_path = dir.join("credits.db");
    init_db(&db_path).unwrap();
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let key_hash = vantage_core::protocol::sha256_hex(b"capped-key");
        conn.execute(
            "INSERT INTO api_metering (api_key_hash, key_label, credits_limit, credits_used, last_used_at) VALUES (?1, 'capp...dkey', 1, 0, '2026-01-01T00:00:00Z')",
            rusqlite::params![key_hash],
        )
        .unwrap();
    }

    let cfg = GatewayConfig {
        db_path: db_path.clone(),
        require_api_key: true,
        api_keys: vec!["capped-key".to_string()],
        ..Default::default()
    };
    let (port, handle) = spawn_test_server(gateway_router(cfg)).await;
    let client = Client::new();
    let base = format!("http://127.0.0.1:{port}");

    let ok = client
        .post(format!("{base}/v1/scan"))
        .header("X-API-Key", "capped-key")
        .json(&json!({"url": "https://example.com"}))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);

    let exhausted = client
        .post(format!("{base}/v1/scan"))
        .header("X-API-Key", "capped-key")
        .json(&json!({"url": "https://example.com"}))
        .send()
        .await
        .unwrap();
    assert_eq!(exhausted.status(), 429);

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_validator_sqlite_sync_and_17_field_snapshot() {
    let dir = temp_dir_path("vantage_val_sqlite");
    let db_path = dir.join("sync.db");
    let state_path = dir.join("validator_state.json");
    init_db(&db_path).unwrap();

    let (canary_port, canary_handle) =
        spawn_test_server(canary_router_legacy(Some("bsec".to_string()))).await;
    let m_cfg = MinerConfig {
        uid: 1,
        region: "APAC-ID".to_string(),
        asn: "AS7713".to_string(),
        asn_tier: "residential".to_string(),
        ip_prefix_hash: "pref1".to_string(),
        hmac_secret: Some(b"hmac1".to_vec()),
        allow_loopback_ports: vec![canary_port],
        // Local lab: loopback canary simulates geo-cloaking by region header.
        canary_test_hook: true,
        allow_open: true,
        ..Default::default()
    };
    let (mp, mh) = spawn_test_server(miner_router(m_cfg)).await;

    let mut val = BaseValidator::new(
        "live_probe",
        5.0,
        Some(state_path.clone()),
        Some(b"hmac1".to_vec()),
        false,
    );
    let can_syn = val.build_challenge(
        &format!("http://127.0.0.1:{canary_port}/"),
        "APAC-ID",
        "tier1_fast",
        Some("canary"),
        None,
        None,
    );
    let can_resps = query_http_miners_async(
        &can_syn,
        &[format!("http://127.0.0.1:{mp}")],
        Some(&[1]),
        Some(5.0),
    )
    .await;
    assert_eq!(can_resps.len(), 1);
    assert!(val.verify_canary_witness(1, &can_resps[0].1, "bsec"));

    let live_syn = val.build_challenge(
        &format!("http://127.0.0.1:{canary_port}/"),
        "APAC-ID",
        "tier1_fast",
        Some("live_probe"),
        Some("<html><head><title>Benign</title></head><body><p>Docs</p></body></html>".to_string()),
        Some(200),
    );
    let live_resps = query_http_miners_async(
        &live_syn,
        &[format!("http://127.0.0.1:{mp}")],
        Some(&[1]),
        Some(5.0),
    )
    .await;
    let syns: Vec<_> = live_resps.iter().map(|(_, r, _)| r.clone()).collect();
    let lats: Vec<_> = live_resps.iter().map(|(_, _, l)| *l).collect();
    let failed = BTreeSet::new();
    let w = val.evaluate_step(&syns, Some(&[1]), Some(&[1]), Some(&lats), &failed);
    assert!((w[&1] - 1.0).abs() < 1e-6);

    let obs: Vec<_> = syns
        .iter()
        .zip(lats.iter())
        .map(|(r, l)| val.default_scorer(r, Some(1), Some(*l), true))
        .collect();
    val.sync_verified_cloaked_findings_to_sqlite(&db_path, &syns, &obs);

    let state_json: Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
    let snap = &state_json["miners_snapshot"]["1"];
    for field in [
        "uid",
        "region",
        "region_claim_status",
        "asn_tier",
        "asn_verified_source",
        "tier_multiplier",
        "ip_prefix_hash",
        "sybil_factor",
        "hard_gate_passed",
        "canary_passed",
        "latency_ms",
        "correctness",
        "geo_score",
        "status_class",
        "ema",
        "weight",
        "network_witness",
    ] {
        assert!(snap.get(field).is_some(), "missing snapshot field {field}");
    }

    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let single_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM scans WHERE execution_mode = 'single_miner_uncorroborated' AND is_cloaked = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(single_count, 1);

    // Corroborated >=2 distinct /24 prefixes promotes execution_mode to validator_consensus
    let mut syn2 = syns[0].clone();
    syn2.miner_uid = Some(2);
    let mut obs2 = obs[0].clone();
    obs2.uid = 2;
    obs2.ip_prefix_hash = Some("pref2".to_string());
    val.sync_verified_cloaked_findings_to_sqlite(
        &db_path,
        &[syns[0].clone(), syn2],
        &[obs[0].clone(), obs2],
    );
    let consensus_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM scans WHERE execution_mode = 'validator_consensus' AND is_cloaked = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(consensus_count, 1);

    mh.abort();
    canary_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_gateway_rpc_blocks_punycode_origin() {
    let dir = temp_dir_path("vantage_rpc_puny");
    let cfg = GatewayConfig {
        db_path: dir.join("rpc_puny.db"),
        ..Default::default()
    };
    let (port, handle) = spawn_test_server(gateway_router(cfg)).await;
    let client = Client::new();
    let res: Value = client
        .post(format!("http://127.0.0.1:{port}/v1/rpc"))
        .json(&json!({
            "id": 77,
            "method": "eth_requestAccounts",
            "params": [],
            "origin": "https://xn--pple-43d.com"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(res["allowed"], false);
    assert_eq!(res["blocked"], true);
    assert!(res["reasons"][0]
        .as_str()
        .unwrap()
        .contains("punycode homograph"));
    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_gateway_rpc_target_region_and_clean_path_scoping_f01() {
    let dir = temp_dir_path("vantage_f01_scoping");
    let db_path = dir.join("f01.db");

    let (canary_port, canary_handle) =
        spawn_test_server(canary_router_legacy(Some("bsec-f01".to_string()))).await;
    let m_cfg = MinerConfig {
        uid: 1,
        region: "APAC-ID".to_string(),
        asn: "AS7713".to_string(),
        asn_tier: "residential".to_string(),
        ip_prefix_hash: "p_id".to_string(),
        hmac_secret: Some(b"hmac-f01".to_vec()),
        allow_loopback_ports: vec![canary_port],
        // Local lab: loopback canary simulates geo-cloaking by region header.
        canary_test_hook: true,
        allow_open: true,
        ..Default::default()
    };
    let (mp, mh) = spawn_test_server(miner_router(m_cfg)).await;

    let gw_cfg = GatewayConfig {
        db_path: db_path.clone(),
        miner_endpoints: vec![format!("1@http://127.0.0.1:{mp}")],
        hmac_secret: Some(b"hmac-f01".to_vec()),
        netuid: Some(1),
        allow_local_canary: true,
        allow_loopback_ports: vec![canary_port],
        disable_synthetic_fallback: true,
        ..Default::default()
    };
    let (gw_port, gw_handle) = spawn_test_server(gateway_router(gw_cfg)).await;
    let client = Client::new();
    let base = format!("http://127.0.0.1:{gw_port}");
    let canary_base = format!("http://127.0.0.1:{canary_port}");

    // 1. Scan cloaked /permit2-kit in APAC-ID
    let scan_kit: Value = client
        .post(format!("{base}/v1/scan"))
        .json(&json!({
            "url": format!("{canary_base}/permit2-kit"),
            "target_region": "APAC-ID",
            "live_probe": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(scan_kit["is_cloaked"], true);

    // 2. Scan clean /clean in APAC-SG
    let scan_clean: Value = client
        .post(format!("{base}/v1/scan"))
        .json(&json!({
            "url": format!("{canary_base}/clean"),
            "target_region": "APAC-SG",
            "live_probe": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(scan_clean["is_cloaked"], false);

    // 3. POST /v1/rpc with target_region="APAC-SG" and clean origin must return SAFE_PASS (not -32000)
    let rpc_clean: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "origin": format!("{canary_base}/clean"),
            "target_region": "APAC-SG",
            "method": "eth_sendTransaction",
            "params": [{"to": "0x1111111111111111111111111111111111111111", "data": "0x"}]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rpc_clean["allowed"], true);
    assert_eq!(rpc_clean["blocked"], false);
    assert_eq!(rpc_clean["verdict"], "SAFE_PASS");

    // 4. Cross-region /v1/check on exact clean path must remain SAFE_PASS
    let chk_clean_other_region: Value = client
        .get(format!(
            "{base}/v1/check?url={canary_base}/clean&region=APAC-ID"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(chk_clean_other_region["blocked"], false);
    assert_eq!(chk_clean_other_region["verdict"], "SAFE_PASS");

    // 5. POST /v1/rpc against cloaked /permit2-kit with target_region="APAC-ID" is blocked (-32000)
    let rpc_kit: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "origin": format!("{canary_base}/permit2-kit"),
            "target_region": "APAC-ID",
            "method": "eth_sendTransaction",
            "params": [{"to": "0x1111111111111111111111111111111111111111", "data": "0x"}]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rpc_kit["allowed"], false);
    assert_eq!(rpc_kit["blocked"], true);
    assert_eq!(rpc_kit["error"]["code"], -32000);

    gw_handle.abort();
    mh.abort();
    canary_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_single_region_scan_does_not_clobber_multi_region_cluster_telemetry_f02() {
    let dir = temp_dir_path("vantage_f02_cluster");
    let db_path = dir.join("f02.db");
    let state_path = dir.join("validator_state.json");
    init_db(&db_path).unwrap();

    let beacon_secret = "bsec-f02";
    let hmac_secret = "hmac-f02";
    let (canary_port, canary_handle) =
        spawn_test_server(canary_router_legacy(Some(beacon_secret.to_string()))).await;

    let specs = [
        (1_i64, "APAC-ID", "AS7713", "residential", "pref_id_1", "/"),
        (
            2_i64,
            "LATAM-BR",
            "AS28573",
            "mobile",
            "pref_br_2",
            "/permit2-kit",
        ),
        (
            3_i64,
            "APAC-SG",
            "AS9506",
            "residential",
            "pref_sybil_sg",
            "/clean",
        ),
        (
            4_i64,
            "EU-DE",
            "AS24940",
            "datacenter",
            "pref_eu_4",
            "/seaport-kit",
        ),
        (
            5_i64,
            "APAC-SG",
            "AS9506",
            "residential",
            "pref_sybil_sg",
            "/clean",
        ),
    ];

    let mut miner_handles = Vec::new();
    let mut miner_urls = Vec::new();
    let mut miner_eps = Vec::new();
    for (uid, reg, asn, tier, pref, _) in specs {
        let m_cfg = MinerConfig {
            uid,
            region: reg.to_string(),
            asn: asn.to_string(),
            asn_tier: tier.to_string(),
            ip_prefix_hash: pref.to_string(),
            hmac_secret: Some(hmac_secret.as_bytes().to_vec()),
            allow_loopback_ports: vec![canary_port],
            // Local lab: loopback canary simulates geo-cloaking by region header.
            canary_test_hook: true,
            allow_open: true,
            ..Default::default()
        };
        let (mp, mh) = spawn_test_server(miner_router(m_cfg)).await;
        miner_handles.push(mh);
        let url = format!("http://127.0.0.1:{mp}");
        miner_urls.push(url.clone());
        miner_eps.push(format!("{uid}@{url}"));
    }

    let shared_state: SharedValidatorState = Arc::new(RwLock::new(None));
    let mut val = BaseValidator::new(
        "live_probe",
        5.0,
        Some(state_path.clone()),
        Some(hmac_secret.as_bytes().to_vec()),
        false,
    );
    val.shared_state = Some(shared_state.clone());

    let canary_base = format!("http://127.0.0.1:{canary_port}");
    let mut failed_canary = BTreeSet::new();
    for ((uid, reg, _, _, _, _), ep) in specs.iter().zip(miner_urls.iter()) {
        let can_syn = val.build_challenge(
            &format!("{canary_base}/"),
            reg,
            "tier1_fast",
            Some("canary"),
            None,
            None,
        );
        let resps =
            query_http_miners_async(&can_syn, std::slice::from_ref(ep), Some(&[*uid]), Some(5.0))
                .await;
        assert_eq!(resps.len(), 1);
        if !val.verify_canary_witness(*uid, &resps[0].1, beacon_secret) {
            failed_canary.insert(*uid);
        }
    }
    assert!(failed_canary.is_empty());

    let mut batch_resps = Vec::new();
    let mut batch_bindings = Vec::new();
    let mut batch_lats = Vec::new();
    for ((uid, reg, _, _, _, route), ep) in specs.iter().zip(miner_urls.iter()) {
        let target_url = format!("{canary_base}{route}");
        let live_syn = val.build_challenge(
            &target_url,
            reg,
            "tier1_fast",
            Some("live_probe"),
            Some(
                "<html><head><title>Benign</title></head><body><p>Docs</p></body></html>"
                    .to_string(),
            ),
            Some(200),
        );
        let resps = query_http_miners_async(
            &live_syn,
            std::slice::from_ref(ep),
            Some(&[*uid]),
            Some(5.0),
        )
        .await;
        assert_eq!(resps.len(), 1);
        batch_resps.push(resps[0].1.clone());
        batch_bindings.push(*uid);
        batch_lats.push(resps[0].2);
    }
    let uids: Vec<i64> = specs.iter().map(|s| s.0).collect();
    val.evaluate_step(
        &batch_resps,
        Some(&batch_bindings),
        Some(&uids),
        Some(&batch_lats),
        &failed_canary,
    );

    let gw_cfg = GatewayConfig {
        db_path: db_path.clone(),
        validator_state_path: Some(state_path.clone()),
        shared_validator_state: Some(shared_state.clone()),
        miner_endpoints: miner_eps,
        hmac_secret: Some(hmac_secret.as_bytes().to_vec()),
        netuid: Some(1),
        allow_local_canary: true,
        allow_loopback_ports: vec![canary_port],
        disable_synthetic_fallback: true,
        ..Default::default()
    };
    let (gw_port, gw_handle) = spawn_test_server(gateway_router(gw_cfg)).await;
    let client = Client::new();
    let base = format!("http://127.0.0.1:{gw_port}");

    let tel_before: Value = client
        .get(format!("{base}/v1/telemetry"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let miners_before = tel_before["miners"].as_array().unwrap();
    assert_eq!(miners_before.len(), 5);
    assert!(miners_before.iter().all(|m| m["hard_gate_passed"] == true));
    let epoch_before = tel_before["epoch"].as_i64().unwrap();

    // Run single-region POST /v1/scan (APAC-SG)
    let scan_res: Value = client
        .post(format!("{base}/v1/scan"))
        .json(&json!({
            "url": format!("{canary_base}/clean"),
            "target_region": "APAC-SG",
            "live_probe": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(scan_res["execution_mode"], "validator_consensus");
    assert_eq!(scan_res["is_cloaked"], false);

    // Telemetry must still have all 5 miners passing hard gates and identical epoch/weights
    let tel_after: Value = client
        .get(format!("{base}/v1/telemetry"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tel_after["epoch"].as_i64().unwrap(), epoch_before);
    let miners_after = tel_after["miners"].as_array().unwrap();
    assert_eq!(miners_after.len(), 5);
    for m in miners_after {
        assert_eq!(
            m["hard_gate_passed"], true,
            "miner {} hard gate clobbered",
            m["uid"]
        );
        assert_eq!(
            m["geo_score"], 1.0,
            "miner {} geo_score clobbered",
            m["uid"]
        );
    }
    assert_eq!(tel_after["weights"], tel_before["weights"]);

    gw_handle.abort();
    for mh in miner_handles {
        mh.abort();
    }
    canary_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_prober_rejects_huge_and_nonfinite_timeout_without_panic_f10() {
    for bad_timeout in [f64::NAN, f64::INFINITY, -1.0, 0.0, f64::MAX] {
        let res = safe_fetch("https://example.com/", None, bad_timeout, 1, &[]).await;
        assert!(
            res.is_err(),
            "expected validation error for timeout {bad_timeout}"
        );
    }
}

#[tokio::test]
async fn test_large_clean_html_identical_no_truncation_false_positive() {
    use axum::{http::HeaderMap, http::StatusCode, routing::get, Router};

    let filler =
        "<p>Official documentation section for clean web3 protocol reference.</p>".repeat(1500);
    let large_clean_html = format!(
        "<!doctype html><html><head><title>Large Clean Portal</title></head><body><h1>Docs</h1>{filler}</body></html>"
    );
    assert!(large_clean_html.len() > 80_000);
    let shared_html = Arc::new(large_clean_html);
    let localized_html = Arc::new(format!(
        "<!doctype html><html><head><title>Portal Dokumentasi Resmi</title></head><body><h1>Dokumentasi</h1>{}</body></html>",
        "<p>Bagian dokumentasi resmi berbahasa Indonesia untuk referensi protokol bersih.</p>".repeat(1500)
    ));

    let html_for_route = shared_html.clone();
    let loc_for_route = localized_html.clone();
    let site_app = Router::new()
        .route(
            "/large-clean",
            get(move || {
                let body = html_for_route.clone();
                async move { (StatusCode::OK, (*body).clone()) }
            }),
        )
        .route(
            "/localized-clean",
            get(move |headers: HeaderMap| {
                let en = shared_html.clone();
                let id = loc_for_route.clone();
                async move {
                    let lang = headers
                        .get("accept-language")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if lang.contains("id-ID") {
                        (StatusCode::OK, (*id).clone())
                    } else {
                        (StatusCode::OK, (*en).clone())
                    }
                }
            }),
        );
    let (site_port, site_handle) = spawn_test_server(site_app).await;

    let dir = temp_dir_path("vantage_large_clean");
    let mut miner_handles = Vec::new();
    let mut miner_eps = Vec::new();
    for (uid, reg, pref) in [(1_i64, "APAC-ID", "p_lg_1"), (2_i64, "APAC-ID", "p_lg_2")] {
        let m_cfg = MinerConfig {
            uid,
            region: reg.to_string(),
            asn: "AS7713".to_string(),
            asn_tier: "residential".to_string(),
            ip_prefix_hash: pref.to_string(),
            hmac_secret: Some(b"hmac-large".to_vec()),
            allow_loopback_ports: vec![site_port],
            // Local lab: loopback canary simulates geo-cloaking by region header.
            canary_test_hook: true,
            allow_open: true,
            ..Default::default()
        };
        let (mp, mh) = spawn_test_server(miner_router(m_cfg)).await;
        miner_handles.push(mh);
        miner_eps.push(format!("{uid}@http://127.0.0.1:{mp}"));
    }

    let gw_cfg = GatewayConfig {
        db_path: dir.join("large_clean.db"),
        miner_endpoints: miner_eps,
        hmac_secret: Some(b"hmac-large".to_vec()),
        netuid: Some(1),
        allow_local_canary: true,
        allow_loopback_ports: vec![site_port],
        disable_synthetic_fallback: true,
        ..Default::default()
    };
    let (gw_port, gw_handle) = spawn_test_server(gateway_router(gw_cfg)).await;
    let client = Client::new();
    let base = format!("http://127.0.0.1:{gw_port}");

    let scan: Value = client
        .post(format!("{base}/v1/scan"))
        .json(&json!({
            "url": format!("http://127.0.0.1:{site_port}/large-clean"),
            "target_region": "APAC-ID",
            "live_probe": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(scan["execution_mode"], "validator_consensus");
    assert_eq!(scan["cloaking_delta"], 0.0);
    assert_eq!(scan["is_cloaked"], false);
    assert_eq!(scan["status_class"], "clean");

    let scan_loc: Value = client
        .post(format!("{base}/v1/scan"))
        .json(&json!({
            "url": format!("http://127.0.0.1:{site_port}/localized-clean"),
            "target_region": "APAC-ID",
            "live_probe": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(scan_loc["is_cloaked"], false);
    assert_eq!(scan_loc["status_class"], "clean");

    let feed: Value = client
        .get(format!("{base}/v1/feed"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(feed["count"], 0);

    gw_handle.abort();
    for mh in miner_handles {
        mh.abort();
    }
    site_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_gateway_cors_wildcard_allows_vercel_origin() {
    let dir = temp_dir_path("vantage_cors_wildcard");
    let cfg = GatewayConfig {
        db_path: dir.join("cors.db"),
        netuid: Some(682),
        cors_origins: vec!["*".to_string()],
        ..Default::default()
    };
    let (port, handle) = spawn_test_server(gateway_router(cfg)).await;
    let client = Client::new();
    let resp = client
        .get(format!("http://127.0.0.1:{port}/health"))
        .header("Origin", "https://vantage-subnet.vercel.app")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("*")
    );
    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_gateway_credit_toctou_atomic_and_refund_on_upstream_failure() {
    let dir = temp_dir_path("vantage_credit_toctou");
    let db_path = dir.join("credit.db");
    let dead_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let cfg = GatewayConfig {
        db_path: db_path.clone(),
        netuid: Some(682),
        require_api_key: true,
        api_keys: vec!["k_one_credit".to_string()],
        rate_limit_per_min: 100,
        read_rate_limit_per_min: 200,
        cors_origins: vec!["*".to_string()],
        ..Default::default()
    };
    init_db(&db_path).expect("init db");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "INSERT INTO api_metering(api_key_hash, key_label, credits_limit, credits_used, last_used_at) VALUES (?1, 'test', 1, 0, '2026-01-01T00:00:00Z')",
            [vantage_core::protocol::sha256_hex(b"k_one_credit")],
        )
        .unwrap();
    }
    let (port, handle) = spawn_test_server(gateway_router(cfg)).await;
    let client = Client::new();
    let base = format!("http://127.0.0.1:{port}");

    let mut set = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let c = client.clone();
        let u = format!("{base}/v1/scan");
        set.spawn(async move {
            c.post(u)
                .header("X-API-Key", "k_one_credit")
                .json(&json!({"url": "https://example.org", "target_region": "APAC-ID"}))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        });
    }
    let mut codes = Vec::new();
    while let Some(res) = set.join_next().await {
        codes.push(res.unwrap());
    }
    assert_eq!(codes.iter().filter(|&&s| s == 200).count(), 1);
    assert_eq!(codes.iter().filter(|&&s| s == 429).count(), 7);

    handle.abort();

    // Now test 5xx refund when live probes fail against a closed local port.
    let db_path2 = dir.join("credit_refund.db");
    let cfg2 = GatewayConfig {
        db_path: db_path2.clone(),
        netuid: Some(682),
        allow_loopback_ports: vec![dead_port],
        disable_synthetic_fallback: true,
        require_api_key: true,
        api_keys: vec!["k_refund".to_string()],
        rate_limit_per_min: 100,
        read_rate_limit_per_min: 200,
        cors_origins: vec!["*".to_string()],
        ..Default::default()
    };
    init_db(&db_path2).expect("init db2");
    let key_hash = vantage_core::protocol::sha256_hex(b"k_refund");
    {
        let conn = rusqlite::Connection::open(&db_path2).unwrap();
        conn.execute(
            "INSERT INTO api_metering(api_key_hash, key_label, credits_limit, credits_used, last_used_at) VALUES (?1, 'refund', 1, 0, '2026-01-01T00:00:00Z')",
            [&key_hash],
        )
        .unwrap();
    }
    let (port2, handle2) = spawn_test_server(gateway_router(cfg2)).await;
    let r502 = client
        .post(format!("http://127.0.0.1:{port2}/v1/scan"))
        .header("X-API-Key", "k_refund")
        .json(&json!({"url": format!("http://127.0.0.1:{dead_port}/"), "target_region": "APAC-ID", "live_probe": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(r502.status(), 503);
    {
        let conn = rusqlite::Connection::open(&db_path2).unwrap();
        let used: i64 = conn
            .query_row(
                "SELECT credits_used FROM api_metering WHERE api_key_hash = ?1",
                [&key_hash],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(used, 0);
    }
    handle2.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_gateway_wal_concurrency_and_reverse_proxy_rate_buckets() {
    let dir = temp_dir_path("vantage_wal_proxy");
    let cfg = GatewayConfig {
        db_path: dir.join("wal.db"),
        netuid: Some(682),
        rate_limit_per_min: 100,
        read_rate_limit_per_min: 200,
        cors_origins: vec!["*".to_string()],
        ..Default::default()
    };
    let (port, handle) = spawn_test_server(gateway_router(cfg)).await;
    let client = Client::new();
    let base = format!("http://127.0.0.1:{port}");

    let mut set = tokio::task::JoinSet::new();
    for i in 0..50 {
        let c = client.clone();
        let b = base.clone();
        set.spawn(async move {
            let s = c
                .post(format!("{b}/v1/scan"))
                .json(&json!({"url": format!("https://wal-{i}.example.org/p"), "target_region": "APAC-ID"}))
                .send()
                .await
                .unwrap();
            assert_eq!(s.status(), 200);
            let v = c
                .get(format!("{b}/v1/check?url=https://wal-{i}.example.org/p"))
                .send()
                .await
                .unwrap();
            assert_eq!(v.status(), 200);
        });
    }
    while let Some(r) = set.join_next().await {
        r.unwrap();
    }
    handle.abort();

    // Reverse proxy trust enabled: separate buckets by X-Real-IP.
    let cfg_proxy = GatewayConfig {
        db_path: dir.join("proxy.db"),
        netuid: Some(682),
        rate_limit_per_min: 2,
        read_rate_limit_per_min: 100,
        cors_origins: vec!["*".to_string()],
        trust_reverse_proxy: true,
        ..Default::default()
    };
    let (p2, h2) = spawn_test_server(gateway_router(cfg_proxy)).await;
    let base2 = format!("http://127.0.0.1:{p2}");
    for expected in [200u16, 200u16, 429u16] {
        let r = client
            .post(format!("{base2}/v1/scan"))
            .header("X-Real-IP", "198.51.100.10")
            .json(&json!({"url": "https://a.example.org", "target_region": "APAC-ID"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), expected);
    }
    let r_other = client
        .post(format!("{base2}/v1/scan"))
        .header("X-Real-IP", "198.51.100.11")
        .json(&json!({"url": "https://b.example.org", "target_region": "APAC-ID"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_other.status(), 200);
    h2.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_gateway_rpc_utf8_safety_sendcalls_seaport_and_domain_isolation() {
    let dir = temp_dir_path("vantage_rpc_domain_iso");
    let cfg = GatewayConfig {
        db_path: dir.join("iso.db"),
        netuid: Some(682),
        cors_origins: vec!["*".to_string()],
        ..Default::default()
    };
    let (port, handle) = spawn_test_server(gateway_router(cfg)).await;
    let client = Client::new();
    let base = format!("http://127.0.0.1:{port}");

    // Non-ASCII UTF-8 bytes at byte 9-11 must not panic.
    let utf8_resp = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "method": "eth_sendTransaction",
            "params": [{"to": "0x1111", "data": "0x\u{20ac}\u{20ac}\u{20ac}\u{20ac}\u{20ac}\u{20ac}"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(utf8_resp.status(), 200);

    // Non-ASCII suffix after dangerous selector or uint256 max must still block.
    let utf8_bypass: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "method": "eth_sendTransaction",
            "params": [{"to": "0x1111", "data": "0x095ea7b3\u{00e9}\u{00e9}"}]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(utf8_bypass["blocked"], true);

    let utf8_max_bypass: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "method": "eth_sendTransaction",
            "params": [{"to": "0x1111", "data": format!("0x12345678{}\u{00e9}", "f".repeat(64))}]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(utf8_max_bypass["blocked"], true);

    // wallet_sendCalls + 0xb3a34c4c (fulfillOrder) must trigger Block.
    let sc_resp: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "method": "wallet_sendCalls",
            "params": [{
                "calls": [{"to": "0x00000000000000adc04c56bf30ac9d3c0aaf14dc", "data": "0xb3a34c4c000000000000"}]
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sc_resp["verdict"], "BLOCKED");
    assert_eq!(sc_resp["blocked"], true);

    // Synthetic cloaked scan must not poison domain-wide lookup for another URL.
    let syn_scan: Value = client
        .post(format!("{base}/v1/scan"))
        .json(&json!({"url": "https://poison-test.example.org/airdrop-claim", "target_region": "APAC-ID"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(syn_scan["execution_mode"], "synthetic_simulation");

    let other_verdict: Value = client
        .get(format!(
            "{base}/v1/check?url=https://poison-test.example.org/clean-home"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(other_verdict["blocked"], false);
    assert_eq!(other_verdict["verdict"], "UNKNOWN_UNSCANNED");

    // Verify canary wire masking hides "canary" on wire while keeping record intact.
    let mut val = BaseValidator::new("live_probe", 5.0, None, Some(b"s".to_vec()), false);
    let masked = val.build_challenge(
        "https://example.org",
        "APAC-ID",
        "tier1_fast",
        Some("canary"),
        None,
        None,
    );
    assert_eq!(masked.task_type, "live_probe");
    assert_eq!(val.runtime_metadata["canary_challenges_total"], json!(1));

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_egress_witness_hybrid_pqc_nullifier_and_rtt_challenge() {
    let witness_kp = Arc::new(HybridKeypair::from_seed([0x19u8; 32]));
    let caller_kp = HybridKeypair::from_seed([0x29u8; 32]);
    let caller_hk = caller_kp.ed25519_hotkey();

    let mut allowed = BTreeSet::new();
    allowed.insert(caller_hk.clone());
    allowed.insert("hk9".to_string());
    let cfg = WitnessConfig {
        witness_secret: Some(b"w-sec-pqc".to_vec()),
        caller_hmac_secret: Some(b"c-sec-pqc".to_vec()),
        allowed_hotkeys: Some(allowed),
        trust_x_forwarded_for: true,
        asn_db_path: None,
        region: "APAC-SG".to_string(),
        hybrid_keypair: Some(witness_kp.clone()),
        epoch_salt: Some(b"epoch-salt-99".to_vec()),
        ..Default::default()
    };
    let (port, handle) = spawn_test_server(witness_router(cfg)).await;
    let client = Client::new();
    let base = format!("http://127.0.0.1:{port}");

    let health: Value = client
        .get(format!("{base}/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["pqc_configured"], true);
    let advertised_pk: HybridPublicKey =
        serde_json::from_value(health["hybrid_public_key"].clone()).unwrap();
    assert_eq!(advertised_pk, witness_kp.public_key());

    let ts = Utc::now().timestamp_millis();

    // Unbound caller_hybrid_pk decoupled from hotkey MUST return 401
    let unbound_msg = canonical_witness_request_bytes(9, "hk9", "nonce-unbound", ts);
    let unbound_sig = caller_kp.sign_hybrid(&unbound_msg, CTX_WITNESS_V1);
    let unbound_resp = client
        .post(format!("{base}/witness"))
        .json(&json!({
            "uid": 9,
            "hotkey": "hk9",
            "nonce": "nonce-unbound",
            "timestamp_ms": ts,
            "sig_scheme": HYBRID_SIG_SCHEME,
            "caller_hybrid_pk": caller_kp.public_key(),
            "hybrid_signature": unbound_sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unbound_resp.status(), 401);

    let msg1 = canonical_witness_request_bytes(9, &caller_hk, "nonce-pqc-1", ts);
    let sig1 = caller_kp.sign_hybrid(&msg1, CTX_WITNESS_V1);

    let w_resp: Value = client
        .post(format!("{base}/witness"))
        .header("X-Forwarded-For", "114.124.200.12")
        .json(&json!({
            "uid": 9,
            "hotkey": caller_hk,
            "nonce": "nonce-pqc-1",
            "timestamp_ms": ts,
            "sig_scheme": HYBRID_SIG_SCHEME,
            "caller_hybrid_pk": caller_kp.public_key(),
            "hybrid_signature": sig1,
            "epoch_id": 42,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(w_resp["sig_scheme"], HYBRID_SIG_SCHEME);
    let hsig: HybridSignature = serde_json::from_value(w_resp["hybrid_signature"].clone()).unwrap();
    let att_bytes = canonical_json_bytes(&json!({
        "uid": 9,
        "hotkey": caller_hk,
        "nonce": "nonce-pqc-1",
        "egress_ip": "114.124.200.12",
        "observed_at_ts": w_resp["observed_at_ts"],
        "blinded_prefix_nullifier": w_resp["blinded_prefix_nullifier"],
    }));
    assert!(verify_hybrid(
        &advertised_pk,
        &att_bytes,
        CTX_WITNESS_V1,
        &hsig
    ));

    let msg2 = canonical_witness_request_bytes(9, &caller_hk, "nonce-pqc-2", ts);
    let sig2 = caller_kp.sign_hybrid(&msg2, CTX_WITNESS_V1);
    let w_resp2: Value = client
        .post(format!("{base}/witness"))
        .header("X-Forwarded-For", "114.124.200.99")
        .json(&json!({
            "uid": 9,
            "hotkey": caller_hk,
            "nonce": "nonce-pqc-2",
            "timestamp_ms": ts,
            "sig_scheme": HYBRID_SIG_SCHEME,
            "caller_hybrid_pk": caller_kp.public_key(),
            "hybrid_signature": sig2,
            "epoch_id": 42,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        w_resp["blinded_prefix_nullifier"],
        w_resp2["blinded_prefix_nullifier"]
    );

    // Unauthenticated /rtt-challenge/init and wrong-key init MUST return 401
    let unauth_init = client
        .post(format!("{base}/rtt-challenge/init"))
        .json(&json!({"uid": 9, "hotkey": caller_hk, "claimed_region": "APAC-ID"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_init.status(), 401);

    let wrong_init_msg = canonical_witness_request_bytes(9, &caller_hk, "init-bad", ts);
    let wrong_init_sig = hmac_sha256_hex(b"wrong-secret", &wrong_init_msg).unwrap();
    let wrong_key_init = client
        .post(format!("{base}/rtt-challenge/init"))
        .json(&json!({
            "uid": 9,
            "hotkey": caller_hk,
            "claimed_region": "APAC-ID",
            "caller_nonce": "init-bad",
            "timestamp_ms": ts,
            "sig_scheme": "hmac",
            "signature": wrong_init_sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_key_init.status(), 401);

    // Two-step RTT challenge init + complete signed with hybrid key (10ms sleep satisfies APAC-SG -> APAC-ID light cone)
    let init_msg = canonical_witness_request_bytes(9, &caller_hk, "rtt-init-1", ts);
    let init_sig = caller_kp.sign_hybrid(&init_msg, CTX_WITNESS_V1);
    let init_res: Value = client
        .post(format!("{base}/rtt-challenge/init"))
        .header("X-Forwarded-For", "114.124.200.12")
        .json(&json!({
            "uid": 9,
            "hotkey": caller_hk,
            "claimed_region": "APAC-ID",
            "caller_nonce": "rtt-init-1",
            "timestamp_ms": ts,
            "sig_scheme": HYBRID_SIG_SCHEME,
            "caller_hybrid_pk": caller_kp.public_key(),
            "hybrid_signature": init_sig,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rtt_nonce = init_res["nonce"].as_str().unwrap().to_string();
    assert_eq!(init_res["anchor_id"], "anchor-apac-sg");

    // Unauthenticated /rtt-challenge/complete MUST return 401
    let unauth_comp = client
        .post(format!("{base}/rtt-challenge/complete"))
        .json(&json!({"uid": 9, "hotkey": caller_hk, "nonce": rtt_nonce, "claimed_region": "APAC-ID"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_comp.status(), 401);

    // Mismatched observed IP on /rtt-challenge/complete MUST return 401
    let bad_ip_msg = canonical_witness_request_bytes(9, &caller_hk, "rtt-comp-bad-ip", ts);
    let bad_ip_sig = caller_kp.sign_hybrid(&bad_ip_msg, CTX_WITNESS_V1);
    let mismatch_ip = client
        .post(format!("{base}/rtt-challenge/complete"))
        .header("X-Forwarded-For", "114.124.200.99")
        .json(&json!({
            "uid": 9,
            "hotkey": caller_hk,
            "nonce": rtt_nonce,
            "claimed_region": "APAC-ID",
            "caller_nonce": "rtt-comp-bad-ip",
            "timestamp_ms": ts,
            "sig_scheme": HYBRID_SIG_SCHEME,
            "caller_hybrid_pk": caller_kp.public_key(),
            "hybrid_signature": bad_ip_sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(mismatch_ip.status(), 401);

    // Re-init since take_valid consumed nonce on mismatch, then complete with matching IP
    let init_msg2 = canonical_witness_request_bytes(9, &caller_hk, "rtt-init-2", ts);
    let init_sig2 = caller_kp.sign_hybrid(&init_msg2, CTX_WITNESS_V1);
    let init_res2: Value = client
        .post(format!("{base}/rtt-challenge/init"))
        .header("X-Forwarded-For", "114.124.200.12")
        .json(&json!({
            "uid": 9,
            "hotkey": caller_hk,
            "claimed_region": "APAC-ID",
            "caller_nonce": "rtt-init-2",
            "timestamp_ms": ts,
            "sig_scheme": HYBRID_SIG_SCHEME,
            "caller_hybrid_pk": caller_kp.public_key(),
            "hybrid_signature": init_sig2,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rtt_nonce2 = init_res2["nonce"].as_str().unwrap().to_string();

    tokio::time::sleep(std::time::Duration::from_millis(6)).await;

    let comp_msg = canonical_witness_request_bytes(9, &caller_hk, &rtt_nonce2, ts);
    let comp_ed_sig = caller_kp.sign_raw_ed25519_hex(&comp_msg);
    let comp_res: Value = client
        .post(format!("{base}/rtt-challenge/complete"))
        .header("X-Forwarded-For", "114.124.200.12")
        .json(&json!({
            "uid": 9,
            "hotkey": caller_hk,
            "nonce": rtt_nonce2,
            "claimed_region": "APAC-ID",
            "timestamp_ms": ts,
            "sig_scheme": "ed25519",
            "signature": comp_ed_sig,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(comp_res["attestation"]["anchor_id"], "anchor-apac-sg");
    assert_eq!(comp_res["attestation"]["hotkey"], caller_hk);
    assert_eq!(comp_res["verdict"]["passed"], true);
    assert!(comp_res["hybrid_signature"].is_object());

    // Reusing the same RTT nonce must fail
    let replay_rtt = client
        .post(format!("{base}/rtt-challenge/complete"))
        .header("X-Forwarded-For", "114.124.200.12")
        .json(&json!({
            "uid": 9,
            "hotkey": caller_hk,
            "nonce": rtt_nonce2,
            "claimed_region": "APAC-ID",
            "timestamp_ms": ts,
            "sig_scheme": "ed25519",
            "signature": comp_ed_sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay_rtt.status(), 401);

    handle.abort();
}

#[tokio::test]
async fn test_egress_witness_trusted_proxies_enforcement() {
    let cfg = WitnessConfig {
        witness_secret: Some(b"w-sec-tp".to_vec()),
        caller_hmac_secret: Some(b"c-sec-tp".to_vec()),
        trust_x_forwarded_for: true,
        trusted_proxies: vec!["10.0.0.0/8".parse().unwrap()],
        region: "EU-DE".to_string(),
        ..Default::default()
    };
    let (port, handle) = spawn_test_server(witness_router(cfg)).await;
    let client = Client::new();
    let base = format!("http://127.0.0.1:{port}");
    let ts = Utc::now().timestamp_millis();
    let msg = canonical_witness_request_bytes(7, "hk7", "tp-nonce-1", ts);
    let sig = hmac_sha256_hex(b"c-sec-tp", &msg).unwrap();

    // Peer is 127.0.0.1 which is NOT in VANTAGE_TRUSTED_PROXIES=10.0.0.0/8 -> XFF MUST be ignored
    let resp: Value = client
        .post(format!("{base}/witness"))
        .header("X-Forwarded-For", "118.99.88.77")
        .json(&json!({
            "uid": 7,
            "hotkey": "hk7",
            "nonce": "tp-nonce-1",
            "timestamp_ms": ts,
            "sig_scheme": "hmac",
            "signature": sig,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resp["trusted_proxy_used"], false);
    assert_eq!(resp["egress_ip"], "127.0.0.1");

    handle.abort();
}

#[test]
fn test_validator_geo_score_integrates_relativistic_rtt_verdicts() {
    let html = "<html><head><title>Safe</title></head><body><p>Clean</p></body></html>";
    let dom_hash = vantage_core::drainer::analyze_html(html).dom_hash;
    let witness_kp = HybridKeypair::from_seed([0x77u8; 32]);

    let mut val = BaseValidator::new("live_probe", 600.0, None, Some(b"sec".to_vec()), false);
    val.witness_hybrid_pubkeys
        .insert("anchor-apac-sg".to_string(), witness_kp.public_key());
    val.verified_regions.insert(1, "APAC-ID".to_string());
    val.verified_regions.insert(2, "EU-DE".to_string());
    val.verified_regions.insert(3, "APAC-ID".to_string());
    val.verified_regions.insert(4, "APAC-ID".to_string());

    let now_ms = Utc::now().timestamp_millis();
    let make_signed_resp = |uid: i64, region: &str, rtt_ms: f64, sign: bool| {
        let mut syn =
            VantageProbeSynapse::new(format!("t-{uid}"), "live_probe", "https://example.com");
        syn.target_region = region.to_string();
        syn.nonce = format!("n-{uid}");
        syn.miner_uid = Some(uid);
        syn.claimed_region = Some(region.to_string());
        syn.asn_tier = "residential".to_string();
        syn.dom_hash = Some(dom_hash.clone());
        syn.status_class = "clean".to_string();
        let att = RttAttestation {
            anchor_id: "anchor-apac-sg".to_string(),
            miner_uid: uid as u64,
            hotkey: None,
            nonce: format!("rtt-{uid}"),
            observed_rtt_ms: rtt_ms,
            measured_at_ms: now_ms,
            observed_ip: None,
        };
        let mut res_obj = serde_json::Map::new();
        res_obj.insert("status_code".to_string(), json!(200));
        res_obj.insert("evidence_html".to_string(), json!(html));
        res_obj.insert("rtt_attestation".to_string(), json!(att));
        if sign {
            let hsig =
                witness_kp.sign_hybrid(&canonical_rtt_attestation_bytes(&att), CTX_WITNESS_V1);
            res_obj.insert("rtt_hybrid_signature".to_string(), json!(hsig));
        } else {
            // Attacker also tries to inject a forged rtt_verdict directly
            res_obj.insert(
                "rtt_verdict".to_string(),
                json!({
                    "passed": true,
                    "min_physical_rtt_ms": 0.0,
                    "max_regional_rtt_ms": 100.0,
                    "implied_max_radius_km": 1000.0,
                    "relay_suspected": false,
                    "confidence": 1.0,
                    "reason": "forged"
                }),
            );
        }
        syn.result = Value::Object(res_obj);
        syn.evidence_hash = Some(compute_evidence_hash(&syn));
        sign_synapse(&mut syn, b"sec").unwrap();
        syn
    };

    // 1. Legitimately signed honest APAC-ID measured from APAC-SG at 24 ms -> passes hard gate
    let obs1 = val.default_scorer(
        &make_signed_resp(1, "APAC-ID", 24.0, true),
        Some(1),
        Some(900.0),
        true,
    );
    assert_eq!(obs1.geo_score, 1.0);
    assert!(passes_hard_gate(&obs1));

    // 2. Legitimately signed superluminal EU-DE measured from APAC-SG at 18 ms -> fails hard gate
    let obs2 = val.default_scorer(
        &make_signed_resp(2, "EU-DE", 18.0, true),
        Some(2),
        Some(900.0),
        true,
    );
    assert_eq!(obs2.geo_score, 0.0);
    assert!(!passes_hard_gate(&obs2));

    // 3. Legitimately signed proxy relay APAC-ID measured from APAC-SG at 215 ms -> drops to 0.40
    let obs3 = val.default_scorer(
        &make_signed_resp(3, "APAC-ID", 215.0, true),
        Some(3),
        Some(900.0),
        true,
    );
    assert_eq!(obs3.geo_score, 0.40);
    assert!(!passes_hard_gate(&obs3));

    // 4. Forged/unsigned rtt_attestation (even with fake superluminal/relay values or fake verdict)
    // is completely ignored by BaseValidator and fails closed (geo_score == 0.0) when witness
    // anchors are configured.
    let forged_syn = make_signed_resp(4, "EU-DE", 18.0, false);
    let obs4 = val.default_scorer(&forged_syn, Some(4), Some(900.0), true);
    assert_eq!(obs4.geo_score, 0.0);

    // And evaluate_step MUST NOT store forged rtt_attestation or rtt_verdict into NetworkWitness
    val.evaluate_step(
        &[forged_syn],
        Some(&[4]),
        Some(&[4]),
        Some(&[900.0]),
        &BTreeSet::new(),
    );
    let nw4 = val.network_witnesses.get(&4).expect("witness 4");
    assert!(nw4.rtt_attestation.is_none());
    assert!(nw4.rtt_verdict.is_none());
}

#[tokio::test]
async fn test_p1_rust_consensus_integrity_hybrid_binding_and_fail_closed() {
    let dir = temp_dir_path("vantage_p1_rust");
    let (canary_port, canary_handle) =
        spawn_test_server(canary_router_legacy(Some("p1-beacon".to_string()))).await;

    // 1. P1-A: Unsigned miner rejected even when Gateway hmac_secret is None
    let m_unsigned = MinerConfig {
        uid: 1,
        region: "APAC-ID".to_string(),
        hmac_secret: None,
        keypair: None,
        allow_loopback_ports: vec![canary_port],
        // Local lab: loopback canary simulates geo-cloaking by region header.
        canary_test_hook: true,
        allow_open: true,
        ..Default::default()
    };
    let (mp_unsigned, mh_unsigned) = spawn_test_server(miner_router(m_unsigned)).await;
    let gw_unsigned = GatewayConfig {
        db_path: dir.join("p1a.db"),
        miner_endpoints: vec![format!("1@http://127.0.0.1:{mp_unsigned}")],
        hmac_secret: None,
        allow_local_canary: true,
        allow_loopback_ports: vec![canary_port],
        disable_synthetic_fallback: true,
        ..Default::default()
    };
    let (gw_p1a, gh_p1a) = spawn_test_server(gateway_router(gw_unsigned)).await;
    let client = Client::new();
    let r_p1a: Value = client
        .post(format!("http://127.0.0.1:{gw_p1a}/v1/scan"))
        .json(&json!({"url": format!("http://127.0.0.1:{canary_port}/"), "target_region": "APAC-ID", "live_probe": true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_p1a["execution_mode"], "single_host_canary");
    gh_p1a.abort();
    mh_unsigned.abort();

    // 2. P1-B: HybridKeypair bound miners accepted WITHOUT hmac_secret, and spoofed key/HMAC rejected
    let kp1 = Arc::new(HybridKeypair::from_seed([0x61u8; 32]));
    let kp2 = Arc::new(HybridKeypair::from_seed([0x62u8; 32]));

    let m1 = MinerConfig {
        uid: 1,
        region: "APAC-ID".to_string(),
        ip_prefix_hash: "self_claimed_fake_1".to_string(),
        keypair: Some(kp1.clone()),
        hotkey: Some(kp1.ed25519_hotkey()),
        allow_loopback_ports: vec![canary_port],
        // Local lab: loopback canary simulates geo-cloaking by region header.
        canary_test_hook: true,
        allow_open: true,
        ..Default::default()
    };
    let m2 = MinerConfig {
        uid: 2,
        region: "LATAM-BR".to_string(),
        ip_prefix_hash: "self_claimed_fake_2".to_string(),
        keypair: Some(kp2.clone()),
        hotkey: Some(kp2.ed25519_hotkey()),
        allow_loopback_ports: vec![canary_port],
        // Local lab: loopback canary simulates geo-cloaking by region header.
        canary_test_hook: true,
        allow_open: true,
        ..Default::default()
    };
    let (mp1, mh1) = spawn_test_server(miner_router(m1)).await;
    let (mp2, mh2) = spawn_test_server(miner_router(m2)).await;

    // 2a. Unbound bare URL rejected
    let gw_unbound = GatewayConfig {
        db_path: dir.join("p1b_unbound.db"),
        miner_endpoints: vec![format!("http://127.0.0.1:{mp1}")],
        allow_local_canary: true,
        allow_loopback_ports: vec![canary_port],
        disable_synthetic_fallback: true,
        ..Default::default()
    };
    let (gw_ub_p, gh_ub) = spawn_test_server(gateway_router(gw_unbound)).await;
    let r_ub: Value = client
        .post(format!("http://127.0.0.1:{gw_ub_p}/v1/scan"))
        .json(&json!({"url": format!("http://127.0.0.1:{canary_port}/"), "target_region": "APAC-ID", "live_probe": true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_ub["execution_mode"], "single_host_canary");
    gh_ub.abort();

    // 2b. Bound uid 1 expecting kp2 (wrong key) rejected even if shared HMAC secret is set
    let gw_wrong_key = GatewayConfig {
        db_path: dir.join("p1b_wrong.db"),
        miner_bindings: vec![MinerEndpointBinding {
            uid: 1,
            endpoint: format!("http://127.0.0.1:{mp1}"),
            expected_hotkey: Some(kp2.ed25519_hotkey()),
            expected_hybrid_pubkey: Some(kp2.public_key()),
        }],
        hmac_secret: Some(b"shared-hmac-must-not-bypass".to_vec()),
        allow_local_canary: true,
        allow_loopback_ports: vec![canary_port],
        disable_synthetic_fallback: true,
        ..Default::default()
    };
    let (gw_wk_p, gh_wk) = spawn_test_server(gateway_router(gw_wrong_key)).await;
    let r_wk: Value = client
        .post(format!("http://127.0.0.1:{gw_wk_p}/v1/scan"))
        .json(&json!({"url": format!("http://127.0.0.1:{canary_port}/"), "target_region": "APAC-ID", "live_probe": true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_wk["execution_mode"], "single_host_canary");
    gh_wk.abort();

    // 2c. Valid HybridKeypair bindings accepted WITHOUT hmac_secret; self-claimed /24 stays 0
    let gw_valid = GatewayConfig {
        db_path: dir.join("p1bc_valid.db"),
        miner_bindings: vec![
            MinerEndpointBinding {
                uid: 1,
                endpoint: format!("http://127.0.0.1:{mp1}"),
                expected_hotkey: Some(kp1.ed25519_hotkey()),
                expected_hybrid_pubkey: Some(kp1.public_key()),
            },
            MinerEndpointBinding {
                uid: 2,
                endpoint: format!("http://127.0.0.1:{mp2}"),
                expected_hotkey: Some(kp2.ed25519_hotkey()),
                expected_hybrid_pubkey: Some(kp2.public_key()),
            },
        ],
        hmac_secret: None,
        allow_local_canary: true,
        allow_loopback_ports: vec![canary_port],
        disable_synthetic_fallback: true,
        ..Default::default()
    };
    let (gw_ok_p, gh_ok) = spawn_test_server(gateway_router(gw_valid)).await;
    let r_ok: Value = client
        .post(format!("http://127.0.0.1:{gw_ok_p}/v1/scan"))
        .json(&json!({"url": format!("http://127.0.0.1:{canary_port}/"), "target_region": "APAC-ID", "live_probe": true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_ok["execution_mode"], "validator_consensus");
    assert_eq!(r_ok["miner_observations_count"], 2);
    assert_eq!(r_ok["consensus_slash24_count"], 0);
    assert_eq!(r_ok["multi_region_independent"], false);

    // Check /v1/network/health returns 200 OK
    let nh = client
        .get(format!("http://127.0.0.1:{gw_ok_p}/v1/network/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(nh.status(), 200);
    let nh_json: Value = nh.json().await.unwrap();
    assert_eq!(nh_json["status"], "ok");

    gh_ok.abort();
    mh1.abort();
    mh2.abort();
    canary_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_miner_ed25519_caller_auth_and_replay_rejection() {
    let val_kp = HybridKeypair::from_seed([0x71u8; 32]);
    let wrong_kp = HybridKeypair::from_seed([0x72u8; 32]);
    let miner_kp = Arc::new(HybridKeypair::from_seed([0x73u8; 32]));
    let val_hk = val_kp.ed25519_hotkey();
    let miner_hk = miner_kp.ed25519_hotkey();

    let mut allowed = BTreeSet::new();
    allowed.insert(val_hk.clone());

    // Even with caller_hmac_secret: None, Ed25519 caller auth must work.
    // Also test a second miner with caller_hmac_secret: Some(...) to prove no HMAC fallback for ed25519: hotkeys.
    let cfg_no_hmac = MinerConfig {
        uid: 1,
        region: "APAC-ID".to_string(),
        keypair: Some(miner_kp.clone()),
        hotkey: Some(miner_kp.ed25519_hotkey()),
        allow_open: false,
        allowed_hotkeys: Some(allowed.clone()),
        caller_hmac_secret: None,
        ..Default::default()
    };
    let cfg_with_hmac = MinerConfig {
        uid: 2,
        region: "LATAM-BR".to_string(),
        keypair: Some(miner_kp.clone()),
        hotkey: Some(miner_kp.ed25519_hotkey()),
        allow_open: false,
        allowed_hotkeys: Some(allowed),
        caller_hmac_secret: Some(b"shared-hmac-secret".to_vec()),
        ..Default::default()
    };
    let (p1, h1) = spawn_test_server(miner_router(cfg_no_hmac)).await;
    let (p2, h2) = spawn_test_server(miner_router(cfg_with_hmac)).await;
    let ep1 = format!("http://127.0.0.1:{p1}");
    let url1 = format!("{ep1}/probe");
    let url2 = format!("http://127.0.0.1:{p2}/probe");

    let mut syn1 = VantageProbeSynapse::new("t-ed-1", "live_probe", "https://example.com");
    syn1.nonce = "ed-nonce-1".to_string();
    syn1.payload = json!({"html": "<html><body><p>Clean</p></body></html>", "status_code": 200});

    let dispatch1 = vec![MinerDispatch {
        endpoint: ep1.clone(),
        synapse: syn1.clone(),
        expected_uid: Some(1),
        receiver_hotkey: Some(miner_hk.clone()),
    }];

    // 0. A request signed without the receiver binding is refused by a miner with a hotkey.
    let unbound = query_http_miners_async_with_keypair(
        &syn1,
        std::slice::from_ref(&ep1),
        Some(&[1]),
        Some(5.0),
        Some(&val_kp),
        None,
        None,
    )
    .await;
    assert!(unbound.is_empty());

    // 1. Valid Ed25519 keypair caller succeeds with caller_hmac_secret: None
    let resps = query_http_miners_per_miner(&dispatch1, Some(5.0), Some(&val_kp), None, None).await;
    assert_eq!(resps.len(), 1);
    assert_eq!(resps[0].1.miner_uid, Some(1));

    // 2. Replayed nonce with valid keypair -> 401 (empty vec from client, 401 raw status)
    let replay_resps =
        query_http_miners_per_miner(&dispatch1, Some(5.0), Some(&val_kp), None, None).await;
    assert!(replay_resps.is_empty());

    // 3. Wrong keypair claiming val_hk -> 401
    let mut syn2 = VantageProbeSynapse::new("t-ed-2", "live_probe", "https://example.com");
    syn2.nonce = "ed-nonce-2".to_string();
    syn2.payload = json!({"html": "<html><body><p>Clean</p></body></html>", "status_code": 200});
    let wrong_resps = query_http_miners_async_with_keypair(
        &syn2,
        std::slice::from_ref(&ep1),
        Some(&[1]),
        Some(5.0),
        Some(&wrong_kp),
        None,
        Some(&val_hk),
    )
    .await;
    assert!(wrong_resps.is_empty());

    // 4. Unallowed hotkey (wrong_kp's own hotkey) -> 401
    let client = Client::new();
    let ts = Utc::now().timestamp_millis();
    let pd = payload_digest(&syn2.payload);
    let wrong_hk = wrong_kp.ed25519_hotkey();
    let msg_wrong_hk = canonical_request_payload(
        &syn2.task_id,
        &syn2.task_type,
        &syn2.target_url,
        &syn2.target_region,
        &syn2.probe_tier,
        &syn2.nonce,
        syn2.deadline_ms,
        &wrong_hk,
        ts,
        &pd,
        &miner_hk,
    );
    let r_wrong_hk = client
        .post(&url1)
        .header(HDR_RECEIVER, &miner_hk)
        .header(HDR_HOTKEY, &wrong_hk)
        .header(HDR_SIGNATURE, wrong_kp.sign_raw_ed25519_hex(&msg_wrong_hk))
        .header(HDR_TIMESTAMP, ts.to_string())
        .header(HDR_NONCE, &syn2.nonce)
        .json(&syn2)
        .send()
        .await
        .unwrap();
    assert_eq!(r_wrong_hk.status(), 401);

    // 5. Forged signature under allowed val_hk -> 401
    let r_forged = client
        .post(&url1)
        .header(HDR_RECEIVER, &miner_hk)
        .header(HDR_HOTKEY, &val_hk)
        .header(HDR_SIGNATURE, "00".repeat(64))
        .header(HDR_TIMESTAMP, ts.to_string())
        .header(HDR_NONCE, &syn2.nonce)
        .json(&syn2)
        .send()
        .await
        .unwrap();
    assert_eq!(r_forged.status(), 401);

    // 6. HMAC signature under ed25519: allowed hotkey must be rejected (no HMAC fallback)
    let msg_val_hk = canonical_request_payload(
        &syn2.task_id,
        &syn2.task_type,
        &syn2.target_url,
        &syn2.target_region,
        &syn2.probe_tier,
        &syn2.nonce,
        syn2.deadline_ms,
        &val_hk,
        ts,
        &pd,
        &miner_hk,
    );
    let hmac_sig = hmac_sha256_hex(b"shared-hmac-secret", &msg_val_hk).unwrap();
    let r_hmac_fallback = client
        .post(&url2)
        .header(HDR_RECEIVER, &miner_hk)
        .header(HDR_HOTKEY, &val_hk)
        .header(HDR_SIGNATURE, &hmac_sig)
        .header(HDR_TIMESTAMP, ts.to_string())
        .header(HDR_NONCE, &syn2.nonce)
        .json(&syn2)
        .send()
        .await
        .unwrap();
    assert_eq!(r_hmac_fallback.status(), 401);

    h1.abort();
    h2.abort();
}

#[tokio::test]
async fn test_gateway_split_scan_cache_ttl_clean_vs_cloaked() {
    let dir = temp_dir_path("vantage_split_ttl");
    let db_path = dir.join("ttl.db");
    let (canary_port, canary_handle) =
        spawn_test_server(canary_router_legacy(Some("ttl-beacon".to_string()))).await;

    let cfg = GatewayConfig {
        db_path: db_path.clone(),
        allow_local_canary: true,
        allow_loopback_ports: vec![canary_port],
        disable_synthetic_fallback: true,
        ..Default::default()
    };
    let (gw_port, gw_handle) = spawn_test_server(gateway_router(cfg)).await;
    let client = Client::new();
    let base = format!("http://127.0.0.1:{gw_port}");
    let clean_url = format!("http://127.0.0.1:{canary_port}/clean");
    let cloaked_url = format!("http://127.0.0.1:{canary_port}/");

    // 1. Fresh clean scan -> cached=false, cache_age_s=0, cache_ttl_s=60
    let clean_fresh: Value = client
        .post(format!("{base}/v1/scan"))
        .json(&json!({"url": clean_url, "target_region": "APAC-ID", "live_probe": true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(clean_fresh["is_cloaked"], false);
    assert_eq!(clean_fresh["cached"], false);
    assert_eq!(clean_fresh["cache_age_s"], 0);
    assert_eq!(clean_fresh["cache_ttl_s"], 60);

    // 2. Immediate repeat -> cached=true, cache_age_s>=0, cache_ttl_s=60
    let clean_hit: Value = client
        .post(format!("{base}/v1/scan"))
        .json(&json!({"url": clean_url, "target_region": "APAC-ID", "live_probe": true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(clean_hit["cached"], true);
    assert!(clean_hit["cache_age_s"].as_i64().unwrap() >= 0);
    assert_eq!(clean_hit["cache_ttl_s"], 60);

    // 3. Fresh cloaked scan -> cached=false, cache_age_s=0, cache_ttl_s=600
    let cloaked_fresh: Value = client
        .post(format!("{base}/v1/scan"))
        .json(&json!({"url": cloaked_url, "target_region": "APAC-ID", "live_probe": true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cloaked_fresh["is_cloaked"], true);
    assert_eq!(cloaked_fresh["cached"], false);
    assert_eq!(cloaked_fresh["cache_age_s"], 0);
    assert_eq!(cloaked_fresh["cache_ttl_s"], 600);

    // 4. Backdate last_seen_at by 90s in SQLite: clean (60s TTL) expires, cloaked (600s TTL) stays cached
    let aged_iso = (Utc::now() - chrono::Duration::seconds(90)).to_rfc3339();
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute("UPDATE scans SET last_seen_at = ?1", [&aged_iso])
            .unwrap();
    }

    let clean_expired: Value = client
        .post(format!("{base}/v1/scan"))
        .json(&json!({"url": clean_url, "target_region": "APAC-ID", "live_probe": true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(clean_expired["cached"], false);
    assert_eq!(clean_expired["cache_age_s"], 0);
    assert_eq!(clean_expired["cache_ttl_s"], 60);

    let cloaked_still_cached: Value = client
        .post(format!("{base}/v1/scan"))
        .json(&json!({"url": cloaked_url, "target_region": "APAC-ID", "live_probe": true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cloaked_still_cached["cached"], true);
    assert!(cloaked_still_cached["cache_age_s"].as_i64().unwrap() >= 90);
    assert_eq!(cloaked_still_cached["cache_ttl_s"], 600);

    gw_handle.abort();

    // 5. Short clean_scan_cache_ttl_s=1 expires after 1.1s
    let cfg_short = GatewayConfig {
        db_path: dir.join("ttl_short.db"),
        allow_local_canary: true,
        allow_loopback_ports: vec![canary_port],
        disable_synthetic_fallback: true,
        clean_scan_cache_ttl_s: 1,
        ..Default::default()
    };
    let (short_port, short_handle) = spawn_test_server(gateway_router(cfg_short)).await;
    let short_base = format!("http://127.0.0.1:{short_port}");

    let s1: Value = client
        .post(format!("{short_base}/v1/scan"))
        .json(&json!({"url": clean_url, "target_region": "APAC-ID", "live_probe": true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(s1["cached"], false);
    assert_eq!(s1["cache_ttl_s"], 1);

    tokio::time::sleep(std::time::Duration::from_millis(1150)).await;

    let s2: Value = client
        .post(format!("{short_base}/v1/scan"))
        .json(&json!({"url": clean_url, "target_region": "APAC-ID", "live_probe": true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(s2["cached"], false);
    assert_eq!(s2["cache_ttl_s"], 1);

    short_handle.abort();
    canary_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_rpc_verified_defi_origin_and_probe_header_hygiene() {
    use axum::{http::HeaderMap, routing::get, Router};
    use std::sync::Mutex;
    use vantage_core::prober::{is_canary_target, DEFAULT_USER_AGENT};

    assert!(!DEFAULT_USER_AGENT.contains("VantageProber"));
    assert!(DEFAULT_USER_AGENT.contains("Chrome/131.0.0.0"));
    assert!(!is_canary_target("https://app.uniswap.org/swap", &[8090]));
    assert!(is_canary_target("http://127.0.0.1:8090/", &[8090]));

    let seen_headers = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let seen_clone = seen_headers.clone();
    let probe_app = Router::new().route(
        "/",
        get(move |headers: HeaderMap| {
            let sc = seen_clone.clone();
            async move {
                let mut guard = sc.lock().unwrap();
                for (k, v) in &headers {
                    if let Ok(vs) = v.to_str() {
                        guard.push((k.as_str().to_lowercase(), vs.to_string()));
                    }
                }
                "<html><head><title>Safe</title></head><body><p>OK</p></body></html>"
            }
        }),
    );
    let (probe_port, probe_handle) = spawn_test_server(probe_app).await;
    let fetch_res = safe_fetch(
        &format!("http://127.0.0.1:{probe_port}/"),
        None,
        5.0,
        2,
        &[probe_port],
    )
    .await
    .unwrap();
    assert_eq!(fetch_res.status_code, 200);
    {
        let guard = seen_headers.lock().unwrap();
        assert!(guard
            .iter()
            .any(|(k, v)| k == "user-agent" && v == DEFAULT_USER_AGENT));
        assert!(!guard.iter().any(|(k, _)| k.starts_with("x-vantage-")));
    }
    probe_handle.abort();

    let dir = temp_dir_path("vantage_rpc_verified_defi");
    let db_path = dir.join("rpc_defi.db");
    let cfg = GatewayConfig {
        db_path: db_path.clone(),
        ..Default::default()
    };
    let (port, handle) = spawn_test_server(gateway_router(cfg)).await;
    let client = Client::new();
    let base = format!("http://127.0.0.1:{port}");

    // 1. Verified HTTPS DeFi origin (Uniswap) allows Permit2 / UniversalRouter / approve with warnings
    let uni_permit2: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 101,
            "origin": "https://app.uniswap.org/swap",
            "method": "eth_sendTransaction",
            "params": [{
                "to": "0x000000000022D473030F116dDEE9F6B43aC78BA3",
                "data": "0x3593564cffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(uni_permit2["allowed"], true);
    assert_eq!(uni_permit2["blocked"], false);
    assert_eq!(uni_permit2["verdict"], "SAFE_PASS_VERIFIED_ORIGIN");
    assert_eq!(uni_permit2["reasons"], json!([]));
    assert!(!uni_permit2["warnings"].as_array().unwrap().is_empty());

    // 2. Deprecated raw eth_sign STILL hard-blocks even on verified DeFi origin
    let uni_eth_sign: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 102,
            "origin": "https://app.uniswap.org",
            "method": "eth_sign",
            "params": ["0xdead", "0x1234"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(uni_eth_sign["allowed"], false);
    assert_eq!(uni_eth_sign["blocked"], true);
    assert_eq!(uni_eth_sign["error"]["code"], -32000);

    // 3. Unverified / http-only / lookalike origin still blocks Permit2
    for bad_origin in [
        "http://app.uniswap.org",
        "https://app.uniswap.org.evil.com",
        "https://unknown-dapp.example",
    ] {
        let blocked_res: Value = client
            .post(format!("{base}/v1/rpc"))
            .json(&json!({
                "id": 103,
                "origin": bad_origin,
                "method": "eth_sendTransaction",
                "params": [{
                    "to": "0x000000000022D473030F116dDEE9F6B43aC78BA3",
                    "data": "0x095ea7b3ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                }]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            blocked_res["blocked"], true,
            "expected block for {bad_origin}"
        );
        assert_eq!(blocked_res["error"]["code"], -32000);
    }

    // 4. Flagged verified origin in DB STILL hard-blocks
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "INSERT INTO scans (domain, sanitized_url, target_region, is_cloaked, status_class, cloaking_delta, risk_score, drainer_signals, us_dc_json, regional_json, evidence_hash, probe_source, is_simulated, execution_mode, scan_count, first_seen_at, last_seen_at)
             VALUES ('app.uniswap.org', 'https://app.uniswap.org/', 'APAC-ID', 1, 'cloaked_malicious', 0.9, 0.95, '[\"Permit2\"]', '{}', '{}', '1111111111111111111111111111111111111111111111111111111111111111', 'http_prober', 0, 'validator_consensus', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
            [],
        )
        .unwrap();
    }
    let flagged_uni: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 104,
            "origin": "https://app.uniswap.org/",
            "method": "eth_sendTransaction",
            "params": [{"to": "0x1111111111111111111111111111111111111111", "data": "0x"}]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(flagged_uni["blocked"], true);
    assert_eq!(flagged_uni["error"]["code"], -32000);

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_witness_asymmetric_auth_fail_closed_and_rtt_rate_limit() {
    let miner_kp = HybridKeypair::from_seed([0x71u8; 32]);
    let rogue_kp = HybridKeypair::from_seed([0x72u8; 32]);
    let witness_kp = HybridKeypair::from_seed([0x73u8; 32]);
    let miner_hk = miner_kp.ed25519_hotkey();
    let rogue_hk = rogue_kp.ed25519_hotkey();

    // 1. Witness configured with caller_hmac_secret + allowed_hotkeys: None MUST FAIL CLOSED
    // for self-signed ed25519 and hybrid-ed25519-mldsa65 on BOTH /witness and /rtt-challenge/init.
    let cfg_no_allowlist = WitnessConfig {
        witness_secret: Some(b"wit-sec-1".to_vec()),
        caller_hmac_secret: Some(b"caller-hmac-1".to_vec()),
        allowed_hotkeys: None,
        region: "APAC-SG".to_string(),
        hybrid_keypair: Some(Arc::new(witness_kp.clone())),
        ..Default::default()
    };
    let (p1, h1) = spawn_test_server(witness_router(cfg_no_allowlist)).await;
    let client = Client::new();
    let base1 = format!("http://127.0.0.1:{p1}");
    let now_ms = Utc::now().timestamp_millis();

    let ed_msg_w = canonical_witness_request_bytes(1, &rogue_hk, "n-ed-1", now_ms);
    let ed_sig_w = rogue_kp.sign_raw_ed25519_hex(&ed_msg_w);
    let r_w_ed = client
        .post(format!("{base1}/witness"))
        .json(&json!({
            "uid": 1,
            "hotkey": rogue_hk,
            "nonce": "n-ed-1",
            "timestamp_ms": now_ms,
            "sig_scheme": "ed25519",
            "signature": ed_sig_w,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_w_ed.status(), 403);

    let hy_msg_w = canonical_witness_request_bytes(1, &rogue_hk, "n-hy-1", now_ms);
    let hy_sig_w = rogue_kp.sign_hybrid(&hy_msg_w, CTX_WITNESS_V1);
    let r_w_hy = client
        .post(format!("{base1}/witness"))
        .json(&json!({
            "uid": 1,
            "hotkey": rogue_hk,
            "nonce": "n-hy-1",
            "timestamp_ms": now_ms,
            "sig_scheme": HYBRID_SIG_SCHEME,
            "signature": hy_sig_w.ed25519_sig_hex,
            "caller_hybrid_pk": rogue_kp.public_key(),
            "hybrid_signature": hy_sig_w,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_w_hy.status(), 403);

    let r_rtt_ed = client
        .post(format!("{base1}/rtt-challenge/init"))
        .json(&json!({
            "uid": 1,
            "hotkey": rogue_hk,
            "nonce": "n-rtt-ed-1",
            "timestamp_ms": now_ms,
            "sig_scheme": "ed25519",
            "signature": rogue_kp.sign_raw_ed25519_hex(&canonical_witness_request_bytes(1, &rogue_hk, "n-rtt-ed-1", now_ms)),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_rtt_ed.status(), 403);

    let rtt_hy_msg = canonical_witness_request_bytes(1, &rogue_hk, "n-rtt-hy-1", now_ms);
    let rtt_hy_sig = rogue_kp.sign_hybrid(&rtt_hy_msg, CTX_WITNESS_V1);
    let r_rtt_hy = client
        .post(format!("{base1}/rtt-challenge/init"))
        .json(&json!({
            "uid": 1,
            "hotkey": rogue_hk,
            "nonce": "n-rtt-hy-1",
            "timestamp_ms": now_ms,
            "sig_scheme": HYBRID_SIG_SCHEME,
            "signature": rtt_hy_sig.ed25519_sig_hex,
            "caller_hybrid_pk": rogue_kp.public_key(),
            "hybrid_signature": rtt_hy_sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_rtt_hy.status(), 403);

    // HMAC caller auth still works when caller_hmac_secret is configured and allowed_hotkeys is None.
    let hmac_msg = canonical_witness_request_bytes(2, "5HmacCaller", "n-hmac-1", now_ms);
    let hmac_sig = hmac_sha256_hex(b"caller-hmac-1", &hmac_msg).unwrap();
    let r_hmac_ok = client
        .post(format!("{base1}/witness"))
        .json(&json!({
            "uid": 2,
            "hotkey": "5HmacCaller",
            "nonce": "n-hmac-1",
            "timestamp_ms": now_ms,
            "sig_scheme": "hmac",
            "signature": hmac_sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_hmac_ok.status(), 200);
    h1.abort();

    // 2. Witness with allowed_hotkeys: Some({miner_hk}) ACCEPTS miner_hk ed25519/hybrid and
    // REJECTS non-allowlisted hotkeys, and rate-limits /rtt-challenge/init at 429 before eviction.
    let mut allowed = BTreeSet::new();
    allowed.insert(miner_hk.clone());
    let cfg_allow = WitnessConfig {
        witness_secret: Some(b"wit-sec-2".to_vec()),
        caller_hmac_secret: None,
        allowed_hotkeys: Some(allowed),
        region: "APAC-SG".to_string(),
        hybrid_keypair: Some(Arc::new(witness_kp)),
        ..Default::default()
    };
    let (p2, h2) = spawn_test_server(witness_router(cfg_allow)).await;
    let base2 = format!("http://127.0.0.1:{p2}");

    let rogue_reject = client
        .post(format!("{base2}/witness"))
        .json(&json!({
            "uid": 9,
            "hotkey": rogue_hk,
            "nonce": "n-rogue-1",
            "timestamp_ms": now_ms,
            "sig_scheme": "ed25519",
            "signature": rogue_kp.sign_raw_ed25519_hex(&canonical_witness_request_bytes(9, &rogue_hk, "n-rogue-1", now_ms)),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rogue_reject.status(), 403);

    // Allowlisted ed25519 accepted on /witness
    let ok_ed_msg = canonical_witness_request_bytes(7, &miner_hk, "n-miner-ed", now_ms);
    let ok_ed = client
        .post(format!("{base2}/witness"))
        .json(&json!({
            "uid": 7,
            "hotkey": miner_hk,
            "nonce": "n-miner-ed",
            "timestamp_ms": now_ms,
            "sig_scheme": "ed25519",
            "signature": miner_kp.sign_raw_ed25519_hex(&ok_ed_msg),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_ed.status(), 200);

    // First /rtt-challenge/init succeeds and binds observed_ip on /rtt-challenge/complete
    let init_msg0 = canonical_witness_request_bytes(7, &miner_hk, "rtt-init-0", now_ms);
    let init_hy0 = miner_kp.sign_hybrid(&init_msg0, CTX_WITNESS_V1);
    let init_resp0 = client
        .post(format!("{base2}/rtt-challenge/init"))
        .json(&json!({
            "uid": 7,
            "hotkey": miner_hk,
            "claimed_region": "APAC-ID",
            "caller_nonce": "rtt-init-0",
            "timestamp_ms": now_ms,
            "sig_scheme": HYBRID_SIG_SCHEME,
            "signature": init_hy0.ed25519_sig_hex,
            "caller_hybrid_pk": miner_kp.public_key(),
            "hybrid_signature": init_hy0,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(init_resp0.status(), 200);
    let init_json0: Value = init_resp0.json().await.unwrap();
    let challenge_nonce = init_json0["nonce"].as_str().unwrap().to_string();

    // Flood /rtt-challenge/init from same peer IP -> hits 429 before evicting honest challenge!
    let mut saw_429 = false;
    for i in 1..=35 {
        let c_nonce = format!("rtt-flood-{i}");
        let msg = canonical_witness_request_bytes(7, &miner_hk, &c_nonce, now_ms);
        let resp = client
            .post(format!("{base2}/rtt-challenge/init"))
            .json(&json!({
                "uid": 7,
                "hotkey": miner_hk,
                "caller_nonce": c_nonce,
                "timestamp_ms": now_ms,
                "sig_scheme": "ed25519",
                "signature": miner_kp.sign_raw_ed25519_hex(&msg),
            }))
            .send()
            .await
            .unwrap();
        if resp.status() == 429 {
            saw_429 = true;
            break;
        }
        assert_eq!(resp.status(), 200);
    }
    assert!(
        saw_429,
        "expected 429 rate limit on /rtt-challenge/init flood"
    );

    // Honest challenge from step 0 is STILL intact (not evicted!) and completes with observed_ip bound.
    let comp_msg = canonical_witness_request_bytes(7, &miner_hk, "rtt-comp-0", now_ms);
    let comp_resp = client
        .post(format!("{base2}/rtt-challenge/complete"))
        .json(&json!({
            "uid": 7,
            "hotkey": miner_hk,
            "nonce": challenge_nonce,
            "claimed_region": "APAC-ID",
            "caller_nonce": "rtt-comp-0",
            "timestamp_ms": now_ms,
            "sig_scheme": "ed25519",
            "signature": miner_kp.sign_raw_ed25519_hex(&comp_msg),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(comp_resp.status(), 200);
    let comp_json: Value = comp_resp.json().await.unwrap();
    assert_eq!(comp_json["attestation"]["observed_ip"], "127.0.0.1");
    h2.abort();
}

#[tokio::test]
async fn test_validator_rtt_strict_fail_closed_replay_and_ip_binding() {
    let witness_kp = HybridKeypair::from_seed([0x81u8; 32]);
    let miner_kp = HybridKeypair::from_seed([0x82u8; 32]);
    let miner_hk = miner_kp.ed25519_hotkey();

    let html = "<html><body><p>Clean site</p></body></html>";
    let dom_hash = vantage_core::drainer::analyze_html(html).dom_hash;

    let mut val = BaseValidator::new("live_probe", 600.0, None, Some(b"sec".to_vec()), false);
    val.witness_hybrid_pubkeys
        .insert("anchor-apac-sg".to_string(), witness_kp.public_key());
    val.verified_regions.insert(1, "APAC-ID".to_string());
    val.axon_observed_ips.insert(1, "203.0.113.10".to_string());
    val.miner_hotkeys.insert(1, miner_hk.clone());

    let now_ms = Utc::now().timestamp_millis();
    let make_resp = |nonce: &str, obs_ip: Option<&str>, include_att: bool| {
        let mut syn =
            VantageProbeSynapse::new(format!("t-{nonce}"), "live_probe", "https://example.com");
        syn.target_region = "APAC-ID".to_string();
        syn.nonce = format!("sn-{nonce}");
        syn.miner_uid = Some(1);
        syn.claimed_region = Some("APAC-ID".to_string());
        syn.asn_tier = "residential".to_string();
        syn.dom_hash = Some(dom_hash.clone());
        syn.status_class = "clean".to_string();
        let mut res_obj = serde_json::Map::new();
        res_obj.insert("status_code".to_string(), json!(200));
        res_obj.insert("evidence_html".to_string(), json!(html));
        if include_att {
            let att = RttAttestation {
                anchor_id: "anchor-apac-sg".to_string(),
                miner_uid: 1,
                hotkey: Some(miner_hk.clone()),
                nonce: nonce.to_string(),
                observed_rtt_ms: 24.0,
                measured_at_ms: now_ms,
                observed_ip: obs_ip.map(ToString::to_string),
            };
            let hsig =
                witness_kp.sign_hybrid(&canonical_rtt_attestation_bytes(&att), CTX_WITNESS_V1);
            res_obj.insert("rtt_attestation".to_string(), json!(att));
            res_obj.insert("rtt_hybrid_signature".to_string(), json!(hsig));
        }
        syn.result = Value::Object(res_obj);
        syn.signer_hotkey = Some(miner_hk.clone());
        syn.evidence_hash = Some(compute_evidence_hash(&syn));
        vantage_core::protocol::sign_synapse_hybrid(&mut syn, &miner_kp).unwrap();
        syn
    };

    // 1. Stripping rtt_attestation when witness anchor is configured -> geo_score == 0.0 (fail closed)
    let stripped = make_resp("stripped", None, false);
    let obs_stripped = val.default_scorer(&stripped, Some(1), Some(900.0), true);
    assert_eq!(obs_stripped.geo_score, 0.0);
    assert!(!passes_hard_gate(&obs_stripped));

    // 2. Mismatched observed_ip on RttAttestation -> rejected (geo_score == 0.0)
    let bad_ip = make_resp("bad-ip", Some("198.51.100.99"), true);
    let obs_bad_ip = val.default_scorer(&bad_ip, Some(1), Some(900.0), true);
    assert_eq!(obs_bad_ip.geo_score, 0.0);

    // 3. Matching observed_ip passes first time, then replaying the same nonce is rejected!
    let good = make_resp("once-nonce", Some("203.0.113.10"), true);
    let obs_first = val.default_scorer(&good, Some(1), Some(900.0), true);
    assert_eq!(obs_first.geo_score, 1.0);
    assert!(passes_hard_gate(&obs_first));

    let obs_replay = val.default_scorer(&good, Some(1), Some(900.0), true);
    assert_eq!(obs_replay.geo_score, 0.0);
    assert!(!passes_hard_gate(&obs_replay));
}

#[tokio::test]
async fn test_miner_tier1_external_same_origin_script_detection() {
    use axum::response::Html;
    use axum::routing::get;

    let app = axum::Router::new()
        .route(
            "/spa",
            get(|| async {
                Html(
                    r#"<!doctype html><html><head><title>Clean Shell</title></head><body><div id="root">Loading...</div><script src="/assets/app-bundle.js"></script></body></html>"#,
                )
            }),
        )
        .route(
            "/assets/app-bundle.js",
            get(|| async {
                "const spender='0x000000000022d473030f116ddee9f6b43ac78ba3'; async function drain(){ await window.ethereum.request({method:'eth_sendTransaction', params:[{to:spender}]}); } // Permit2"
            }),
        );
    let (site_port, site_handle) = spawn_test_server(app).await;

    let miner_cfg = MinerConfig {
        uid: 1,
        region: "APAC-ID".to_string(),
        hmac_secret: Some(b"miner-sec".to_vec()),
        allow_loopback_ports: vec![site_port],
        // Local lab: loopback canary simulates geo-cloaking by region header.
        canary_test_hook: true,
        allow_open: true,
        ..Default::default()
    };
    let (miner_port, miner_handle) = spawn_test_server(miner_router(miner_cfg)).await;

    let client = Client::new();
    let mut syn = VantageProbeSynapse::new(
        "t-ext-js",
        "live_probe",
        format!("http://127.0.0.1:{site_port}/spa"),
    );
    syn.probe_tier = "tier1_fast".to_string();
    syn.nonce = "n-ext-js".to_string();

    let resp: VantageProbeSynapse = client
        .post(format!("http://127.0.0.1:{miner_port}/probe"))
        .json(&syn)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(resp.status_class, "cloaked_malicious");
    assert!(resp.drainer_signals.contains(&"Permit2".to_string()));
    assert!(resp
        .drainer_signals
        .contains(&"eth_sendTransaction".to_string()));
    assert_eq!(resp.result["external_scripts_inspected"], json!(1));

    miner_handle.abort();
    site_handle.abort();
}

#[tokio::test]
async fn test_gateway_rpc_bounded_approval_verified_hijack_and_cache_billing_parity() {
    let dir = temp_dir_path("vantage_wave2b_parity");
    let db_path = dir.join("parity.db");
    let cfg = GatewayConfig {
        db_path: db_path.clone(),
        require_api_key: true,
        api_keys: vec!["parity-key".to_string()],
        ..Default::default()
    };
    let (port, handle) = spawn_test_server(gateway_router(cfg)).await;
    let client = Client::new();
    let base = format!("http://127.0.0.1:{port}");

    let cow_relayer_pad = "000000000000000000000000c92e8bdf79f0507f65a392b0ab4667716bfe0110";
    let eoa_pad = "000000000000000000000000deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    let finite_amount = format!("{:064x}", 100_000_000u64);
    let unlimited_amount = "f".repeat(64);

    // 1. Non-allowlist clean HTTPS DeFi dApp performing bounded ERC20 approve -> SAFE_PASS_BOUNDED_APPROVAL
    let bounded: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 1,
            "origin": "https://app.velodrome.finance",
            "method": "eth_sendTransaction",
            "params": [{
                "to": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                "data": format!("0x095ea7b3{cow_relayer_pad}{finite_amount}"),
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bounded["allowed"], true);
    assert_eq!(bounded["blocked"], false);
    assert_eq!(bounded["verdict"], "SAFE_PASS_BOUNDED_APPROVAL");
    assert_eq!(bounded["warnings"].as_array().unwrap().len(), 1);

    // 2. Non-allowlist HTTPS dApp performing unlimited ERC20 approve -> HARD BLOCK (-32000)
    let unlimited: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 2,
            "origin": "https://app.velodrome.finance",
            "method": "eth_sendTransaction",
            "params": [{
                "to": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                "data": format!("0x095ea7b3{eoa_pad}{unlimited_amount}"),
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(unlimited["allowed"], false);
    assert_eq!(unlimited["blocked"], true);
    assert_eq!(unlimited["error"]["code"], -32000);

    // 3. DNS-hijacked verified origin (app.uniswap.org) Permit2 unlimited non-canonical EOA spender -> HARD BLOCK (-32000)
    let hijack: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 3,
            "origin": "https://app.uniswap.org",
            "method": "eth_signTypedData_v4",
            "params": [
                "0x1111111111111111111111111111111111111111",
                {
                    "primaryType": "PermitSingle",
                    "domain": {"name": "Permit2", "verifyingContract": "0x000000000022d473030f116ddee9f6b43ac78ba3"},
                    "message": {
                        "details": {"amount": "1461501637330902918203684832716283019655932542975"},
                        "spender": "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
                    }
                }
            ]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(hijack["allowed"], false);
    assert_eq!(hijack["blocked"], true);
    assert_eq!(hijack["error"]["code"], -32000);

    // 4. Verified origin with canonical UniversalRouter spender + uint160.max -> SAFE_PASS_VERIFIED_ORIGIN
    let canonical: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 4,
            "origin": "https://app.uniswap.org",
            "method": "eth_signTypedData_v4",
            "params": [
                "0x1111111111111111111111111111111111111111",
                {
                    "primaryType": "PermitSingle",
                    "domain": {"name": "Permit2", "verifyingContract": "0x000000000022d473030f116ddee9f6b43ac78ba3"},
                    "message": {
                        "details": {"amount": "0xffffffffffffffffffffffffffffffffffffffff"},
                        "spender": "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad"
                    }
                }
            ]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(canonical["allowed"], true);
    assert_eq!(canonical["blocked"], false);
    assert_eq!(canonical["verdict"], "SAFE_PASS_VERIFIED_ORIGIN");

    // 5. Cache-hit billing parity: fresh POST /v1/scan = 1 credit, cached POST /v1/scan = 1 credit, GET /v1/check = 0 credits, 422 SSRF = refunded
    let scan1: Value = client
        .post(format!("{base}/v1/scan"))
        .header("X-API-Key", "parity-key")
        .json(
            &json!({"url": "https://airdrop-claim.example.com/claim", "target_region": "APAC-ID"}),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(scan1["cached"], false);
    assert_eq!(scan1["metering"]["credits_charged"], 1);
    assert_eq!(scan1["metering"]["credits_used"], 1);

    let scan2: Value = client
        .post(format!("{base}/v1/scan"))
        .header("X-API-Key", "parity-key")
        .json(
            &json!({"url": "https://airdrop-claim.example.com/claim", "target_region": "APAC-ID"}),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(scan2["cached"], true);
    assert_eq!(scan2["metering"]["credits_charged"], 1);
    assert_eq!(scan2["metering"]["credits_used"], 2);

    let chk: Value = client
        .get(format!(
            "{base}/v1/check?url=https://airdrop-claim.example.com/claim&region=APAC-ID"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(chk["blocked"], false); // synthetic scan is not in live feed

    let ssrf_resp = client
        .post(format!("{base}/v1/scan"))
        .header("X-API-Key", "parity-key")
        .json(&json!({"url": "http://127.0.0.1:9999/admin", "target_region": "APAC-ID", "live_probe": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(ssrf_resp.status(), 422);

    let tel: Value = client
        .get(format!("{base}/v1/telemetry"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tel["total_api_credits_used"], 2);

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_wave3a_pbqc_rtt_cross_macro_stripped_ip_and_hybrid_downgrade() {
    let us_witness_kp = HybridKeypair::from_seed([0x91u8; 32]);
    let sg_witness_kp = HybridKeypair::from_seed([0x92u8; 32]);
    let miner_kp = HybridKeypair::from_seed([0x93u8; 32]);
    let miner_hk = miner_kp.ed25519_hotkey();
    let shared_hmac_secret = b"witness-hmac-fallback-secret".to_vec();

    let html = "<html><body><p>Clean site</p></body></html>";
    let dom_hash = vantage_core::drainer::analyze_html(html).dom_hash;

    let mut val = BaseValidator::new("live_probe", 600.0, None, Some(b"sec".to_vec()), false);
    val.witness_secret = Some(shared_hmac_secret.clone());
    val.witness_hybrid_pubkeys
        .insert("anchor-us-dc".to_string(), us_witness_kp.public_key());
    val.witness_hybrid_pubkeys
        .insert("anchor-apac-sg".to_string(), sg_witness_kp.public_key());
    val.verified_regions.insert(1, "APAC-ID".to_string());
    val.axon_observed_ips.insert(1, "203.0.113.10".to_string());
    val.miner_hotkeys.insert(1, miner_hk.clone());

    let now_ms = Utc::now().timestamp_millis();
    let build_rtt_resp = |nonce: &str,
                          claimed_region: &str,
                          anchor_id: &str,
                          rtt_ms: f64,
                          obs_ip: Option<&str>,
                          sign_kp: Option<&HybridKeypair>,
                          include_hmac: bool| {
        let mut syn = VantageProbeSynapse::new(
            format!("t-w3a-{nonce}"),
            "live_probe",
            "https://example.com",
        );
        syn.target_region = claimed_region.to_string();
        syn.nonce = format!("sn-w3a-{nonce}");
        syn.miner_uid = Some(1);
        syn.claimed_region = Some(claimed_region.to_string());
        syn.asn_tier = "residential".to_string();
        syn.dom_hash = Some(dom_hash.clone());
        syn.status_class = "clean".to_string();
        let mut res_obj = serde_json::Map::new();
        res_obj.insert("status_code".to_string(), json!(200));
        res_obj.insert("evidence_html".to_string(), json!(html));

        let att = RttAttestation {
            anchor_id: anchor_id.to_string(),
            miner_uid: 1,
            hotkey: Some(miner_hk.clone()),
            nonce: nonce.to_string(),
            observed_rtt_ms: rtt_ms,
            measured_at_ms: now_ms,
            observed_ip: obs_ip.map(ToString::to_string),
        };
        let msg = canonical_rtt_attestation_bytes(&att);
        res_obj.insert("rtt_attestation".to_string(), json!(att));
        if let Some(kp) = sign_kp {
            let hsig = kp.sign_hybrid(&msg, CTX_WITNESS_V1);
            res_obj.insert("rtt_hybrid_signature".to_string(), json!(hsig));
        }
        if include_hmac {
            let hmac_sig = hmac_sha256_hex(&shared_hmac_secret, &msg).unwrap();
            res_obj.insert("rtt_signature".to_string(), json!(hmac_sig));
        }
        syn.result = Value::Object(res_obj);
        syn.signer_hotkey = Some(miner_hk.clone());
        syn.evidence_hash = Some(compute_evidence_hash(&syn));
        vantage_core::protocol::sign_synapse_hybrid(&mut syn, &miner_kp).unwrap();
        syn
    };

    // a) Claiming APAC-ID using anchor-us-dc + 165ms (simulated sleep(160ms)) fails cross-macro gate
    let cross_macro = build_rtt_resp(
        "cross-macro",
        "APAC-ID",
        "anchor-us-dc",
        165.0,
        Some("203.0.113.10"),
        Some(&us_witness_kp),
        false,
    );
    let obs_cm = val.default_scorer(&cross_macro, Some(1), Some(900.0), true);
    assert_eq!(obs_cm.geo_score, 0.25);
    assert!(!passes_hard_gate(&obs_cm));

    // b) Stripping observed_ip (None) when validator knows miner IP fails closed (geo_score == 0.0)
    let stripped_ip = build_rtt_resp(
        "stripped-ip",
        "APAC-ID",
        "anchor-apac-sg",
        24.0,
        None,
        Some(&sg_witness_kp),
        false,
    );
    let obs_no_ip = val.default_scorer(&stripped_ip, Some(1), Some(900.0), true);
    assert_eq!(obs_no_ip.geo_score, 0.0);
    assert!(!passes_hard_gate(&obs_no_ip));

    // c) Stripping rtt_hybrid_signature when anchor has hybrid pubkey fails closed even with valid HMAC
    let downgraded = build_rtt_resp(
        "downgraded-hmac",
        "APAC-ID",
        "anchor-apac-sg",
        24.0,
        Some("203.0.113.10"),
        None,
        true,
    );
    let obs_downgraded = val.default_scorer(&downgraded, Some(1), Some(900.0), true);
    assert_eq!(obs_downgraded.geo_score, 0.0);
    assert!(!passes_hard_gate(&obs_downgraded));

    // d) Unknown claimed region centroid in strict RTT mode fails closed (geo_score == 0.0)
    let unknown_reg = build_rtt_resp(
        "unknown-reg",
        "AF-ZA",
        "anchor-apac-sg",
        140.0,
        Some("203.0.113.10"),
        Some(&sg_witness_kp),
        false,
    );
    let obs_unknown = val.default_scorer(&unknown_reg, Some(1), Some(900.0), true);
    assert_eq!(obs_unknown.geo_score, 0.0);
}

#[tokio::test]
async fn test_wave3a_anti_poisoning_tie_breaker_and_outlier_defense() {
    use axum::response::Html;
    use axum::routing::get;

    let clean_html = "<html><head><title>Safe DeFi Docs</title></head><body><h1>Docs</h1><p>Clean portal.</p></body></html>";
    let rogue_html = "<html><head><title>Claim Now</title></head><body><script>const p='Permit2'; window.ethereum.request({method:'eth_sendTransaction'});</script></body></html>";
    let clean_dom = vantage_core::drainer::analyze_html(clean_html).dom_hash;
    let rogue_dom = vantage_core::drainer::analyze_html(rogue_html).dom_hash;

    // 1. 1-vs-1 /24 prefix tie in POST /v1/scan must NOT poison verdict as cloaked_malicious
    let target_app = axum::Router::new().route("/", get(move || async move { Html(clean_html) }));
    let (target_port, target_handle) = spawn_test_server(target_app).await;

    let kp_honest = HybridKeypair::from_seed([0xa1u8; 32]);
    let kp_rogue = HybridKeypair::from_seed([0xa2u8; 32]);

    let honest_miner_app = {
        let kp = kp_honest.clone();
        let dom = clean_dom.clone();
        axum::Router::new().route(
            "/probe",
            axum::routing::post(
                move |axum::Json(mut syn): axum::Json<VantageProbeSynapse>| {
                    let kp = kp.clone();
                    let dom = dom.clone();
                    async move {
                        syn.miner_uid = Some(1);
                        syn.claimed_region = Some("APAC-ID".to_string());
                        syn.asn = Some("AS7713".to_string());
                        syn.asn_tier = "residential".to_string();
                        syn.dom_hash = Some(dom);
                        syn.status_class = "clean".to_string();
                        syn.drainer_signals = Vec::new();
                        syn.cloaking_delta = 0.0;
                        syn.result = json!({
                            "status_code": 200,
                            "evidence_html": clean_html,
                            "resolved_target_ip": "127.0.0.1",
                        });
                        syn.signer_hotkey = Some(kp.ed25519_hotkey());
                        syn.evidence_hash = Some(compute_evidence_hash(&syn));
                        vantage_core::protocol::sign_synapse_hybrid(&mut syn, &kp).unwrap();
                        axum::Json(syn)
                    }
                },
            ),
        )
    };

    let rogue_miner_app = {
        let kp = kp_rogue.clone();
        let dom = rogue_dom.clone();
        axum::Router::new().route(
            "/probe",
            axum::routing::post(
                move |axum::Json(mut syn): axum::Json<VantageProbeSynapse>| {
                    let kp = kp.clone();
                    let dom = dom.clone();
                    async move {
                        syn.miner_uid = Some(2);
                        syn.claimed_region = Some("APAC-ID".to_string());
                        syn.asn = Some("AS7713".to_string());
                        syn.asn_tier = "residential".to_string();
                        syn.dom_hash = Some(dom);
                        syn.status_class = "cloaked_malicious".to_string();
                        syn.drainer_signals =
                            vec!["Permit2".to_string(), "eth_sendTransaction".to_string()];
                        syn.cloaking_delta = 0.95;
                        syn.result = json!({
                            "status_code": 200,
                            "evidence_html": rogue_html,
                            "resolved_target_ip": "127.0.0.1",
                        });
                        syn.signer_hotkey = Some(kp.ed25519_hotkey());
                        syn.evidence_hash = Some(compute_evidence_hash(&syn));
                        vantage_core::protocol::sign_synapse_hybrid(&mut syn, &kp).unwrap();
                        axum::Json(syn)
                    }
                },
            ),
        )
    };

    let (m1_port, m1_handle) = spawn_test_server(honest_miner_app).await;
    let (m2_port, m2_handle) = spawn_test_server(rogue_miner_app).await;

    let dir = temp_dir_path("vantage_w3a_tie");
    let state_path = dir.join("validator_state.json");
    let pref1 = vantage_core::protocol::compute_ip_prefix_hash("1.1.1.10").unwrap();
    let pref2 = vantage_core::protocol::compute_ip_prefix_hash("8.8.8.20").unwrap();
    std::fs::write(
        &state_path,
        serde_json::to_string_pretty(&json!({
            "verified_regions": {"1": "APAC-ID", "2": "APAC-ID"},
            "region_claim_status": {"1": "egress_verified", "2": "egress_verified"},
            "observed_prefixes": {"1": pref1, "2": pref2},
            "miners_snapshot": {
                "1": {"uid": 1, "network_witness": {"external_witness_egress_ip": "1.1.1.10"}},
                "2": {"uid": 2, "network_witness": {"external_witness_egress_ip": "8.8.8.20"}}
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let gw_cfg = GatewayConfig {
        db_path: dir.join("tie.db"),
        validator_state_path: Some(state_path),
        miner_bindings: vec![
            MinerEndpointBinding {
                uid: 1,
                endpoint: format!("http://127.0.0.1:{m1_port}"),
                expected_hotkey: Some(kp_honest.ed25519_hotkey()),
                expected_hybrid_pubkey: Some(kp_honest.public_key()),
            },
            MinerEndpointBinding {
                uid: 2,
                endpoint: format!("http://127.0.0.1:{m2_port}"),
                expected_hotkey: Some(kp_rogue.ed25519_hotkey()),
                expected_hybrid_pubkey: Some(kp_rogue.public_key()),
            },
        ],
        allow_loopback_ports: vec![target_port],
        ..Default::default()
    };
    let (gw_port, gw_handle) = spawn_test_server(gateway_router(gw_cfg)).await;
    let client = Client::new();
    let scan: Value = client
        .post(format!("http://127.0.0.1:{gw_port}/v1/scan"))
        .json(&json!({
            "url": format!("http://127.0.0.1:{target_port}/"),
            "target_region": "APAC-ID",
            "live_probe": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(scan["execution_mode"], "validator_consensus");
    assert_eq!(scan["is_cloaked"], false);
    assert_eq!(scan["status_class"], "clean");

    gw_handle.abort();
    m1_handle.abort();
    m2_handle.abort();
    target_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);

    // 2. 1 rogue miner forging drainer HTML vs 3 honest clean miners in evaluate_step -> capped at 0.15
    let mut val = BaseValidator::new(
        "live_probe",
        600.0,
        None,
        Some(b"outlier-sec".to_vec()),
        false,
    );
    let chal = val.build_challenge(
        "https://honest-target.example/",
        "APAC-ID",
        "tier1_fast",
        Some("live_probe"),
        Some(clean_html.to_string()),
        Some(200),
    );
    let mut resps = Vec::new();
    for (uid, ip, is_rogue) in [
        (1i64, "1.1.1.10", false),
        (2i64, "8.8.8.20", false),
        (3i64, "9.9.9.30", false),
        (4i64, "4.2.2.40", true),
    ] {
        val.verified_regions.insert(uid, "APAC-ID".to_string());
        val.observed_prefixes.insert(
            uid,
            vantage_core::protocol::compute_ip_prefix_hash(ip).unwrap(),
        );
        let mut s = chal.clone();
        s.miner_uid = Some(uid);
        s.claimed_region = Some("APAC-ID".to_string());
        s.asn_tier = "residential".to_string();
        s.ip_prefix_hash = val.observed_prefixes.get(&uid).cloned();
        if is_rogue {
            s.dom_hash = Some(rogue_dom.clone());
            s.status_class = "cloaked_malicious".to_string();
            s.drainer_signals = vec!["Permit2".to_string(), "eth_sendTransaction".to_string()];
            s.cloaking_delta = 0.95;
            s.result = json!({"status_code": 200, "evidence_html": rogue_html});
        } else {
            s.dom_hash = Some(clean_dom.clone());
            s.status_class = "clean".to_string();
            s.drainer_signals = Vec::new();
            s.cloaking_delta = 0.0;
            s.result = json!({"status_code": 200, "evidence_html": clean_html});
        }
        s.evidence_hash = Some(compute_evidence_hash(&s));
        sign_synapse(&mut s, b"outlier-sec").unwrap();
        resps.push(s);
    }

    let weights = val.evaluate_step(
        &resps,
        Some(&[1, 2, 3, 4]),
        Some(&[1, 2, 3, 4]),
        None,
        &BTreeSet::new(),
    );
    let rogue_tel = val.miner_telemetry.get(&4).expect("rogue telemetry");
    let honest_tel = val.miner_telemetry.get(&1).expect("honest telemetry");
    assert_eq!(rogue_tel.correctness, Some(0.15));
    assert!(rogue_tel
        .telemetry_flags
        .contains(&"consensus_outlier_unattested_malicious".to_string()));
    assert!(honest_tel.correctness.unwrap() >= 0.80);
    assert!(weights[&1] > weights[&4]);
}

#[tokio::test]
async fn test_wave3a_miner_tier1_third_party_cdn_external_script_detection() {
    use axum::response::Html;
    use axum::routing::get;

    // Distinct origin (separate port) simulating external third-party CDN script host
    let cdn_app = axum::Router::new().route(
        "/loader.js",
        get(|| async {
            "const spender='0x000000000022d473030f116ddee9f6b43ac78ba3'; async function run(){ await window.ethereum.request({method:'eth_sendTransaction', params:[{to:spender}]}); } // Permit2"
        }),
    );
    let (cdn_port, cdn_handle) = spawn_test_server(cdn_app).await;

    let spa_html = format!(
        r#"<!doctype html><html><head><title>Clean Shell</title><script src="https://www.googletagmanager.com/gtag/js?id=G-123"></script><script src="http://127.0.0.1:{cdn_port}/loader.js"></script></head><body><div id="root">Loading</div></body></html>"#
    );
    let site_app = axum::Router::new().route(
        "/spa",
        get(move || {
            let body = spa_html.clone();
            async move { Html(body) }
        }),
    );
    let (site_port, site_handle) = spawn_test_server(site_app).await;

    let miner_cfg = MinerConfig {
        uid: 1,
        region: "APAC-ID".to_string(),
        hmac_secret: Some(b"miner-sec".to_vec()),
        allow_loopback_ports: vec![site_port, cdn_port],
        // Local lab: loopback canary simulates geo-cloaking by region header.
        canary_test_hook: true,
        allow_open: true,
        ..Default::default()
    };
    let (miner_port, miner_handle) = spawn_test_server(miner_router(miner_cfg)).await;

    let client = Client::new();
    let mut syn = VantageProbeSynapse::new(
        "t-cdn-js",
        "live_probe",
        format!("http://127.0.0.1:{site_port}/spa"),
    );
    syn.probe_tier = "tier1_fast".to_string();
    syn.nonce = "n-cdn-js".to_string();

    let resp: VantageProbeSynapse = client
        .post(format!("http://127.0.0.1:{miner_port}/probe"))
        .json(&syn)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(resp.status_class, "cloaked_malicious");
    assert!(resp.drainer_signals.contains(&"Permit2".to_string()));
    assert!(resp
        .drainer_signals
        .contains(&"eth_sendTransaction".to_string()));
    assert_eq!(resp.result["external_scripts_inspected"], json!(1));

    miner_handle.abort();
    site_handle.abort();
    cdn_handle.abort();
}

#[tokio::test]
async fn test_wave3b_verified_origin_hijacks_simulation_hook_and_xff_priority() {
    use axum::routing::post;
    use axum::Json;

    // Mock upstream eth_call RPC server
    let mock_rpc = axum::Router::new().route(
        "/",
        post(|Json(body): Json<Value>| async move {
            let data = body["params"][0]["data"].as_str().unwrap_or("");
            if data.starts_with("0xdead") {
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "error": {"code": 3, "message": "execution reverted: trap"},
                }))
            } else {
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": "0x01",
                }))
            }
        }),
    );
    let (rpc_port, rpc_handle) = spawn_test_server(mock_rpc).await;

    let tmp = temp_dir_path("wave3b");
    let cfg = GatewayConfig {
        db_path: tmp.join("wave3b.db"),
        trust_reverse_proxy: true,
        rate_limit_per_min: 2,
        read_rate_limit_per_min: 100,
        allow_loopback_ports: vec![rpc_port],
        simulation_rpc_url: Some(format!("http://127.0.0.1:{rpc_port}/")),
        ..Default::default()
    };
    let (port, handle) = spawn_test_server(gateway_router(cfg)).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = Client::new();

    let eoa_pad = "000000000000000000000000deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    let owner_pad = "0000000000000000000000001111111111111111111111111111111111111111";
    let seaport_pad = "00000000000000000000000000000000000000adc04c56bf30ac9d3c0aaf14dc";
    let uni_pad = "0000000000000000000000003fc91a3afd70395cd496c647d5a6cc9d4b2b7fad";
    let u160_max = format!("{}{}", "0".repeat(24), "f".repeat(40));

    // 1. Verified origin ERC20.approve uint160.max to EOA -> HARD BLOCK (-32000)
    let r_u160: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 1,
            "origin": "https://app.uniswap.org",
            "method": "eth_sendTransaction",
            "params": [{
                "to": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                "data": format!("0x095ea7b3{eoa_pad}{u160_max}"),
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_u160["blocked"], true);
    assert_eq!(r_u160["error"]["code"], -32000);
    assert_eq!(r_u160["simulation"]["mode"], "upstream_eth_call");
    assert_eq!(r_u160["simulation"]["reverted"], false);

    // 2. Verified origin setApprovalForAll(EOA, true) -> BLOCK; canonical Seaport -> PASS
    let r_safa: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 2,
            "origin": "https://opensea.io",
            "method": "eth_sendTransaction",
            "params": [{
                "to": "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D",
                "data": format!("0xa22cb465{eoa_pad}{}1", "0".repeat(63)),
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_safa["blocked"], true);

    let r_safa_ok: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 3,
            "origin": "https://opensea.io",
            "method": "eth_sendTransaction",
            "params": [{
                "to": "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D",
                "data": format!("0xa22cb465{seaport_pad}{}1", "0".repeat(63)),
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_safa_ok["blocked"], false);
    assert_eq!(r_safa_ok["verdict"], "SAFE_PASS_VERIFIED_ORIGIN");

    // 3. Verified origin ERC20.permit calldata to EOA, Permit2.permitTransferFrom to EOA vs UniversalRouter, transferFrom, and bare ETH sweep
    let r_perm: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 4,
            "origin": "https://app.aave.com",
            "method": "eth_sendTransaction",
            "params": [{
                "to": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                "data": format!("0xd505accf{owner_pad}{eoa_pad}{}", "f".repeat(64)),
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_perm["blocked"], true);

    let w_amt = format!("{}05f5e100", "0".repeat(56));
    let w_zero = "0".repeat(64);
    let r_p2_eoa: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 5,
            "origin": "https://app.uniswap.org",
            "method": "eth_sendTransaction",
            "params": [{
                "to": "0x000000000022d473030f116ddee9f6b43ac78ba3",
                "data": format!("0x30f28b7a{owner_pad}{w_amt}{w_zero}{w_amt}{eoa_pad}{w_amt}{owner_pad}"),
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_p2_eoa["blocked"], true);

    let r_p2_canon: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 6,
            "origin": "https://app.uniswap.org",
            "method": "eth_sendTransaction",
            "params": [{
                "to": "0x000000000022d473030f116ddee9f6b43ac78ba3",
                "data": format!("0x30f28b7a{owner_pad}{w_amt}{w_zero}{w_amt}{uni_pad}{w_amt}{owner_pad}"),
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_p2_canon["blocked"], false);
    assert_eq!(r_p2_canon["verdict"], "SAFE_PASS_VERIFIED_ORIGIN");

    let r_xfer: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 7,
            "origin": "https://app.curve.fi",
            "method": "eth_sendTransaction",
            "params": [{
                "to": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                "data": format!("0x23b872dd{owner_pad}{eoa_pad}{w_amt}"),
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_xfer["blocked"], true);

    let r_sweep: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 8,
            "origin": "https://app.uniswap.org",
            "method": "eth_sendTransaction",
            "params": [{
                "to": "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
                "value": "0xde0b6b3a7640000",
                "data": "0x",
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_sweep["blocked"], true);

    // 4. Simulation hook reports revert on 0xdead calldata AND hard-blocks (-32000)
    let r_rev: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 9,
            "origin": "https://app.uniswap.org",
            "method": "eth_sendTransaction",
            "params": [{"to": "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD", "data": "0xdead0001"}]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_rev["simulation"]["mode"], "upstream_eth_call");
    assert_eq!(r_rev["simulation"]["reverted"], true);
    assert_eq!(r_rev["blocked"], true);
    assert_eq!(r_rev["error"]["code"], -32000);

    // 4b. Wave 4 verified-origin Permit2.permit (0x2b67b570), multicall (0xac9650d8), and non-canonical permitTransferFrom target
    let r_p2_perm_eoa: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 91,
            "origin": "https://app.uniswap.org",
            "method": "eth_sendTransaction",
            "params": [{
                "to": "0x000000000022d473030f116ddee9f6b43ac78ba3",
                "data": format!("0x2b67b570{owner_pad}{owner_pad}{w_amt}{w_amt}{w_zero}{eoa_pad}{w_amt}"),
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_p2_perm_eoa["blocked"], true);
    assert_eq!(r_p2_perm_eoa["error"]["code"], -32000);

    let r_p2_perm_canon: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 92,
            "origin": "https://app.uniswap.org",
            "method": "eth_sendTransaction",
            "params": [{
                "to": "0x000000000022d473030f116ddee9f6b43ac78ba3",
                "data": format!("0x2b67b570{owner_pad}{owner_pad}{w_amt}{w_amt}{w_zero}{uni_pad}{w_amt}"),
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_p2_perm_canon["blocked"], false);
    assert_eq!(r_p2_perm_canon["verdict"], "SAFE_PASS_VERIFIED_ORIGIN");

    let r_mc_bad: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 93,
            "origin": "https://app.uniswap.org",
            "method": "eth_sendTransaction",
            "params": [{
                "to": "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
                "data": "0xac9650d80000",
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_mc_bad["blocked"], true);
    assert_eq!(r_mc_bad["error"]["code"], -32000);

    let r_mc_ok: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 94,
            "origin": "https://app.uniswap.org",
            "method": "eth_sendTransaction",
            "params": [{
                "to": "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45",
                "data": "0xac9650d80000",
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_mc_ok["blocked"], false);
    assert_eq!(r_mc_ok["verdict"], "SAFE_PASS_VERIFIED_ORIGIN");

    let r_mc2_bad: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 941,
            "origin": "https://app.uniswap.org",
            "method": "eth_sendTransaction",
            "params": [{
                "to": "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
                "data": "0x5ae401dc0000",
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_mc2_bad["blocked"], true);
    assert_eq!(r_mc2_bad["error"]["code"], -32000);

    let r_mc2_ok: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 942,
            "origin": "https://app.uniswap.org",
            "method": "eth_sendTransaction",
            "params": [{
                "to": "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45",
                "data": "0x5ae401dc0000",
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_mc2_ok["blocked"], false);
    assert_eq!(r_mc2_ok["verdict"], "SAFE_PASS_VERIFIED_ORIGIN");

    let r_p2_bad_to: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 95,
            "origin": "https://app.uniswap.org",
            "method": "eth_sendTransaction",
            "params": [{
                "to": "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
                "data": format!("0x30f28b7a{owner_pad}{w_amt}{w_zero}{w_amt}{uni_pad}{w_amt}{owner_pad}"),
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_p2_bad_to["blocked"], true);
    assert_eq!(r_p2_bad_to["error"]["code"], -32000);

    // 5. X-Forwarded-For priority over spoofed X-Real-IP
    for idx in 0..2 {
        let resp = client
            .post(format!("{base}/v1/scan"))
            .header("X-Forwarded-For", "198.51.100.55, 10.0.0.1")
            .header("X-Real-IP", format!("192.0.2.{}", idx + 1))
            .json(&json!({"url": format!("https://xff-rust-{idx}.example/"), "target_region": "APAC-ID"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }
    let blocked_rl = client
        .post(format!("{base}/v1/scan"))
        .header("X-Forwarded-For", "198.51.100.55, 10.0.0.1")
        .header("X-Real-IP", "192.0.2.99")
        .json(&json!({"url": "https://xff-rust-3.example/", "target_region": "APAC-ID"}))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_rl.status().as_u16(), 429);

    // 6. SSRF-blocked simulation RPC URL falls back cleanly to static_only
    let cfg_ssrf = GatewayConfig {
        db_path: tmp.join("wave3b_ssrf.db"),
        simulation_rpc_url: Some("http://169.254.169.254/latest/meta-data".to_string()),
        ..Default::default()
    };
    let (p2, h2) = spawn_test_server(gateway_router(cfg_ssrf)).await;
    let r_ssrf: Value = client
        .post(format!("http://127.0.0.1:{p2}/v1/rpc"))
        .json(&json!({
            "id": 10,
            "origin": "https://app.uniswap.org",
            "method": "eth_sendTransaction",
            "params": [{"to": "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD", "data": "0x3593564c0000"}]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_ssrf["simulation"]["mode"], "static_only");
    assert_eq!(
        r_ssrf["simulation"]["error"],
        "simulation_rpc_blocked_by_ssrf_policy"
    );

    h2.abort();
    handle.abort();
    rpc_handle.abort();
}

#[tokio::test]
async fn test_wave4_external_script_evidence_end_to_end_validator_and_scan() {
    let drainer_js = r#"const p = "Permit2"; const s = "0x30f28b7a"; window.ethereum.request({method:"eth_sendTransaction"});"#;
    let cdn_app = axum::Router::new().route(
        "/drainer.js",
        axum::routing::get(move || async move { drainer_js }),
    );
    let (cdn_port, cdn_handle) = spawn_test_server(cdn_app).await;

    let us_clean_html =
        "<!doctype html><html><head><title>App</title></head><body><p>Clean US</p></body></html>";
    let spa_html = format!(
        r#"<!doctype html><html><head><title>Token Portal</title><script src="http://127.0.0.1:{cdn_port}/drainer.js" defer></script></head><body><main><h1>Portal</h1></main></body></html>"#
    );
    let spa_html_clone = spa_html.clone();
    let spa_app = axum::Router::new().route(
        "/",
        axum::routing::get(move |headers: axum::http::HeaderMap| {
            let spa_body = spa_html_clone.clone();
            async move {
                let reg = headers
                    .get("x-vantage-region")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if reg == "US-DC" {
                    us_clean_html.to_string()
                } else {
                    spa_body
                }
            }
        }),
    );
    let (spa_port, spa_handle) = spawn_test_server(spa_app).await;

    let target_url = format!("http://127.0.0.1:{spa_port}/");
    let kp1 = Arc::new(HybridKeypair::from_seed([0x61u8; 32]));
    let kp2 = Arc::new(HybridKeypair::from_seed([0x62u8; 32]));
    let m1_cfg = MinerConfig {
        uid: 1,
        region: "APAC-ID".to_string(),
        ip_prefix_hash: compute_ip_prefix_hash("1.1.1.10").unwrap(),
        keypair: Some(kp1.clone()),
        hotkey: Some(kp1.ed25519_hotkey()),
        allow_loopback_ports: vec![spa_port, cdn_port],
        // Local lab: loopback canary simulates geo-cloaking by region header.
        canary_test_hook: true,
        allow_open: true,
        ..Default::default()
    };
    let m2_cfg = MinerConfig {
        uid: 2,
        region: "APAC-ID".to_string(),
        ip_prefix_hash: compute_ip_prefix_hash("8.8.8.20").unwrap(),
        keypair: Some(kp2.clone()),
        hotkey: Some(kp2.ed25519_hotkey()),
        allow_loopback_ports: vec![spa_port, cdn_port],
        // Local lab: loopback canary simulates geo-cloaking by region header.
        canary_test_hook: true,
        allow_open: true,
        ..Default::default()
    };

    // 1. Direct Miner -> Validator verification
    let mut val = BaseValidator::new("live_probe", 600.0, None, None, true);
    val.verified_regions.insert(1, "APAC-ID".to_string());
    val.miner_hotkeys.insert(1, kp1.ed25519_hotkey());
    val.miner_hybrid_pubkeys.insert(1, kp1.public_key());
    let chal = val.build_challenge(
        &target_url,
        "APAC-ID",
        "tier1_fast",
        Some("live_probe"),
        Some(us_clean_html.to_string()),
        Some(200),
    );
    let resp1 = handle_synapse(&m1_cfg, chal).await;
    assert_eq!(resp1.status_class, "cloaked_malicious");
    assert!(resp1.result["external_script_evidence"].as_str().is_some());
    assert!(resp1.result["external_script_sha256"].as_str().is_some());
    let ext_urls = resp1.result["external_script_urls"]
        .as_array()
        .expect("external_script_urls array");
    assert!(!ext_urls.is_empty());

    let obs1 = val.default_scorer_with_identity(
        &resp1,
        Some(1),
        Some(&kp1.ed25519_hotkey()),
        Some(&kp1.public_key()),
        Some(false),
        Some(50.0),
        true,
    );
    assert!(obs1.evidence_valid);
    assert_eq!(obs1.correctness, 0.80);
    assert!(vantage_core::reward::passes_hard_gate(&obs1));

    // 1b. Missing external_script_sha256 fails closed
    let mut missing_sha_syn = val.build_challenge(
        &target_url,
        "APAC-ID",
        "tier1_fast",
        Some("live_probe"),
        Some(us_clean_html.to_string()),
        Some(200),
    );
    let spa_analysis = vantage_core::drainer::analyze_html(&spa_html);
    missing_sha_syn.miner_uid = Some(1);
    missing_sha_syn.claimed_region = Some("APAC-ID".to_string());
    missing_sha_syn.dom_hash = Some(spa_analysis.dom_hash.clone());
    missing_sha_syn.status_class = "cloaked_malicious".to_string();
    missing_sha_syn.drainer_signals = vec!["Permit2".to_string()];
    missing_sha_syn.cloaking_delta = 0.9;
    missing_sha_syn.result = json!({
        "status_code": 200,
        "evidence_html": spa_html,
        "external_script_evidence": drainer_js,
        "external_script_urls": [format!("http://127.0.0.1:{cdn_port}/drainer.js")],
    });
    missing_sha_syn.evidence_hash = Some(compute_evidence_hash(&missing_sha_syn));
    missing_sha_syn.signer_hotkey = Some(kp1.ed25519_hotkey());
    sign_synapse_hybrid(&mut missing_sha_syn, &kp1).unwrap();
    let missing_sha_obs = val.default_scorer_with_identity(
        &missing_sha_syn,
        Some(1),
        Some(&kp1.ed25519_hotkey()),
        Some(&kp1.public_key()),
        Some(false),
        Some(50.0),
        true,
    );
    assert!(!missing_sha_obs.evidence_valid);
    assert_eq!(missing_sha_obs.correctness, 0.0);

    // 1c. Mismatched external_script_urls fails closed
    let mut bad_url_syn = val.build_challenge(
        &target_url,
        "APAC-ID",
        "tier1_fast",
        Some("live_probe"),
        Some(us_clean_html.to_string()),
        Some(200),
    );
    bad_url_syn.miner_uid = Some(1);
    bad_url_syn.claimed_region = Some("APAC-ID".to_string());
    bad_url_syn.dom_hash = Some(spa_analysis.dom_hash);
    bad_url_syn.status_class = "cloaked_malicious".to_string();
    bad_url_syn.drainer_signals = vec!["Permit2".to_string()];
    bad_url_syn.cloaking_delta = 0.9;
    bad_url_syn.result = json!({
        "status_code": 200,
        "evidence_html": spa_html,
        "external_script_evidence": drainer_js,
        "external_script_sha256": sha256_hex(drainer_js.as_bytes()),
        "external_script_urls": ["https://attacker.example/spoofed.js"],
    });
    bad_url_syn.evidence_hash = Some(compute_evidence_hash(&bad_url_syn));
    bad_url_syn.signer_hotkey = Some(kp1.ed25519_hotkey());
    sign_synapse_hybrid(&mut bad_url_syn, &kp1).unwrap();
    let bad_url_obs = val.default_scorer_with_identity(
        &bad_url_syn,
        Some(1),
        Some(&kp1.ed25519_hotkey()),
        Some(&kp1.public_key()),
        Some(false),
        Some(50.0),
        true,
    );
    assert!(!bad_url_obs.evidence_valid);
    assert_eq!(bad_url_obs.correctness, 0.0);

    // 2. Plain HTML without <script src> cannot spoof external_script_evidence
    let plain_html =
        "<!doctype html><html><head><title>Plain</title></head><body><p>Clean</p></body></html>";
    let mut spoof_syn = val.build_challenge(
        &target_url,
        "APAC-ID",
        "tier1_fast",
        Some("live_probe"),
        Some(plain_html.to_string()),
        Some(200),
    );
    let plain_analysis = vantage_core::drainer::analyze_html(plain_html);
    spoof_syn.miner_uid = Some(1);
    spoof_syn.claimed_region = Some("APAC-ID".to_string());
    spoof_syn.dom_hash = Some(plain_analysis.dom_hash);
    spoof_syn.status_class = "cloaked_malicious".to_string();
    spoof_syn.drainer_signals = vec!["Permit2".to_string()];
    spoof_syn.cloaking_delta = 0.9;
    spoof_syn.result = json!({
        "status_code": 200,
        "evidence_html": plain_html,
        "external_script_evidence": drainer_js,
        "external_script_sha256": sha256_hex(drainer_js.as_bytes()),
    });
    spoof_syn.evidence_hash = Some(compute_evidence_hash(&spoof_syn));
    spoof_syn.signer_hotkey = Some(kp1.ed25519_hotkey());
    sign_synapse_hybrid(&mut spoof_syn, &kp1).unwrap();
    let spoof_obs = val.default_scorer_with_identity(
        &spoof_syn,
        Some(1),
        Some(&kp1.ed25519_hotkey()),
        Some(&kp1.public_key()),
        Some(false),
        Some(50.0),
        true,
    );
    assert!(!spoof_obs.evidence_valid);
    assert_eq!(spoof_obs.correctness, 0.0);

    // 3. End-to-end /v1/scan detects CDN SPA drainer via consensus miners
    let (m1_port, m1_handle) = spawn_test_server(miner_router(m1_cfg)).await;
    let (m2_port, m2_handle) = spawn_test_server(miner_router(m2_cfg)).await;

    let tmp = temp_dir_path("wave4_spa");
    let state_path = tmp.join("validator_state.json");
    std::fs::create_dir_all(&tmp).unwrap();
    std::fs::write(
        &state_path,
        serde_json::to_string_pretty(&json!({
            "weights": {"1": 0.5, "2": 0.5},
            "verified_regions": {"1": "APAC-ID", "2": "APAC-ID"},
            "region_claim_status": {"1": "egress_verified", "2": "egress_verified"},
            "observed_prefixes": {
                "1": compute_ip_prefix_hash("1.1.1.10").unwrap(),
                "2": compute_ip_prefix_hash("8.8.8.20").unwrap(),
            },
            "miners_snapshot": {
                "1": {"uid": 1, "network_witness": {"external_witness_egress_ip": "1.1.1.10"}},
                "2": {"uid": 2, "network_witness": {"external_witness_egress_ip": "8.8.8.20"}},
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let gw_cfg = GatewayConfig {
        db_path: tmp.join("spa_gw.db"),
        validator_state_path: Some(state_path),
        miner_bindings: vec![
            MinerEndpointBinding {
                uid: 1,
                endpoint: format!("http://127.0.0.1:{m1_port}"),
                expected_hotkey: Some(kp1.ed25519_hotkey()),
                expected_hybrid_pubkey: Some(kp1.public_key()),
            },
            MinerEndpointBinding {
                uid: 2,
                endpoint: format!("http://127.0.0.1:{m2_port}"),
                expected_hotkey: Some(kp2.ed25519_hotkey()),
                expected_hybrid_pubkey: Some(kp2.public_key()),
            },
        ],
        allow_loopback_ports: vec![spa_port, cdn_port],
        ..Default::default()
    };
    let (gw_port, gw_handle) = spawn_test_server(gateway_router(gw_cfg)).await;
    let client = Client::new();
    let scan_res: Value = client
        .post(format!("http://127.0.0.1:{gw_port}/v1/scan"))
        .json(&json!({
            "url": target_url,
            "target_region": "APAC-ID",
            "live_probe": true,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(scan_res["execution_mode"], "validator_consensus");
    assert_eq!(scan_res["is_cloaked"], true);
    assert_eq!(scan_res["status_class"], "cloaked_malicious");
    let sigs = scan_res["drainer_signals"].as_array().unwrap();
    assert!(sigs.iter().any(|v| v.as_str() == Some("Permit2")));

    gw_handle.abort();
    m1_handle.abort();
    m2_handle.abort();
    spa_handle.abort();
    cdn_handle.abort();
}

#[tokio::test]
async fn test_wave4_witness_nullifier_parity_runtime_wiring_and_cluster_outlier_grouping() {
    // 1. /witness omits blinded_prefix_nullifier from signed canonical body when epoch_id is None,
    //    and includes it when epoch_id is Some(42) (matching Python verify_egress_witness 1:1).
    let wit_secret = b"wave4-witness-hmac-secret";
    let caller_secret = b"wave4-caller-hmac-secret";
    let wit_cfg = WitnessConfig {
        witness_secret: Some(wit_secret.to_vec()),
        caller_hmac_secret: Some(caller_secret.to_vec()),
        trust_x_forwarded_for: true,
        region: "APAC-ID".to_string(),
        epoch_salt: Some(b"wave4-epoch-salt".to_vec()),
        ..Default::default()
    };
    let (wit_port, wit_handle) = spawn_test_server(witness_router(wit_cfg)).await;
    let client = Client::new();
    let ts = chrono::Utc::now().timestamp_millis();

    let msg_none = canonical_witness_request_bytes(7, "hk-parity", "nonce-none", ts);
    let sig_none = hmac_sha256_hex(caller_secret, &msg_none).unwrap();
    let resp_none: Value = client
        .post(format!("http://127.0.0.1:{wit_port}/witness"))
        .header("X-Forwarded-For", "114.124.200.12")
        .json(&json!({
            "uid": 7,
            "hotkey": "hk-parity",
            "nonce": "nonce-none",
            "timestamp_ms": ts,
            "sig_scheme": "hmac",
            "signature": sig_none,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(resp_none["attestation"]
        .get("blinded_prefix_nullifier")
        .is_none());
    let expected_body_none = canonical_json_bytes(&json!({
        "uid": 7,
        "hotkey": "hk-parity",
        "nonce": "nonce-none",
        "egress_ip": "114.124.200.12",
        "observed_at_ts": resp_none["observed_at_ts"],
    }));
    let expected_sig_none = hmac_sha256_hex(wit_secret, &expected_body_none).unwrap();
    assert_eq!(
        resp_none["signature"].as_str(),
        Some(expected_sig_none.as_str())
    );

    let msg_ep = canonical_witness_request_bytes(7, "hk-parity", "nonce-ep42", ts);
    let sig_ep = hmac_sha256_hex(caller_secret, &msg_ep).unwrap();
    let resp_ep: Value = client
        .post(format!("http://127.0.0.1:{wit_port}/witness"))
        .header("X-Forwarded-For", "114.124.200.12")
        .json(&json!({
            "uid": 7,
            "hotkey": "hk-parity",
            "nonce": "nonce-ep42",
            "timestamp_ms": ts,
            "sig_scheme": "hmac",
            "signature": sig_ep,
            "epoch_id": 42,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bpn = resp_ep["blinded_prefix_nullifier"].as_str().unwrap();
    assert!(!bpn.is_empty());
    let expected_body_ep = canonical_json_bytes(&json!({
        "uid": 7,
        "hotkey": "hk-parity",
        "nonce": "nonce-ep42",
        "egress_ip": "114.124.200.12",
        "observed_at_ts": resp_ep["observed_at_ts"],
        "blinded_prefix_nullifier": bpn,
    }));
    let expected_sig_ep = hmac_sha256_hex(wit_secret, &expected_body_ep).unwrap();
    assert_eq!(
        resp_ep["signature"].as_str(),
        Some(expected_sig_ep.as_str())
    );
    wit_handle.abort();

    // 2. Cluster-style distinct task_ids for the same (target_url, region) still trigger 0.15 outlier cap
    let clean_html =
        "<!doctype html><html><head><title>Portal</title></head><body><p>Clean</p></body></html>";
    let rogue_html = "<!doctype html><html><head><title>Claim</title></head><body><script>const p='Permit2'; window.ethereum.request({method:'eth_sendTransaction'});</script></body></html>";
    let hmac_sec = b"cluster-outlier-sec";
    let mut val = BaseValidator::new("live_probe", 600.0, None, Some(hmac_sec.to_vec()), true);
    let mut resps = Vec::new();
    let mut bindings = Vec::new();
    for (uid, ip, is_rogue) in [
        (1, "1.1.1.10", false),
        (2, "8.8.8.20", false),
        (3, "9.9.9.30", false),
        (4, "4.2.2.40", true),
    ] {
        let pref = compute_ip_prefix_hash(ip).unwrap();
        val.verified_regions.insert(uid, "APAC-ID".to_string());
        val.observed_prefixes.insert(uid, pref.clone());
        // Issue a distinct challenge (distinct task_id) per miner for the same URL + region
        let mut chal = val.build_challenge(
            "https://shared-cluster-target.example/",
            "APAC-ID",
            "tier1_fast",
            Some("live_probe"),
            Some(clean_html.to_string()),
            Some(200),
        );
        chal.payload = json!({
            "html": if is_rogue { rogue_html } else { clean_html },
            "status_code": 200,
        });
        let mcfg = MinerConfig {
            uid,
            region: "APAC-ID".to_string(),
            ip_prefix_hash: pref,
            hmac_secret: Some(hmac_sec.to_vec()),
            ..Default::default()
        };
        resps.push(handle_synapse(&mcfg, chal).await);
        bindings.push(uid);
    }
    let failed = BTreeSet::new();
    val.evaluate_step(&resps, Some(&bindings), Some(&bindings), None, &failed);
    let rogue_tel = val.miner_telemetry.get(&4).unwrap();
    assert_eq!(rogue_tel.correctness, Some(0.15));
    assert!(rogue_tel
        .telemetry_flags
        .contains(&"consensus_outlier_unattested_malicious".to_string()));
}

#[tokio::test]
async fn test_p1_runtime_witness_secret_does_not_enable_strict_rtt_or_slash_non_rtt_miners() {
    let rt_secret = b"gateway-runtime-witness-secret";

    // 1. BaseValidator unit check: runtime_witness_secret leaves strict_rtt_required() == false
    let mut val = BaseValidator::new("live_probe", 600.0, None, None, true);
    val.runtime_witness_secret = Some(rt_secret.to_vec());
    assert!(!val.strict_rtt_required());
    val.verified_regions.insert(1, "APAC-ID".to_string());

    let us_html =
        "<!doctype html><html><head><title>App</title></head><body><p>Clean</p></body></html>";
    let cloaked_html = "<!doctype html><html><head><title>Claim</title></head><body><script>const p='Permit2';</script></body></html>";
    let kp1 = Arc::new(HybridKeypair::from_seed([0x71u8; 32]));
    val.miner_hotkeys.insert(1, kp1.ed25519_hotkey());
    val.miner_hybrid_pubkeys.insert(1, kp1.public_key());

    let mut syn = val.build_challenge(
        "https://example.org/app",
        "APAC-ID",
        "tier2_browser",
        Some("live_probe"),
        Some(us_html.to_string()),
        Some(200),
    );
    let analysis = vantage_core::drainer::analyze_html(cloaked_html);
    let rpc_calls = vec![json!({
        "method": "eth_sendTransaction",
        "params": [{"to": "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef", "data": "0x5ae401dc0000"}]
    })];
    let att_body = json!({
        "task_id": syn.task_id,
        "nonce": syn.nonce,
        "uid": 1,
        "dom_hash": analysis.dom_hash,
        "rpc_calls": rpc_calls,
    });
    let att_sig = hmac_sha256_hex(rt_secret, &canonical_json_bytes(&att_body)).unwrap();

    syn.miner_uid = Some(1);
    syn.claimed_region = Some("APAC-ID".to_string());
    syn.dom_hash = Some(analysis.dom_hash);
    syn.status_class = "cloaked_malicious".to_string();
    syn.drainer_signals = vec!["Permit2".to_string()];
    syn.cloaking_delta = 0.9;
    syn.result = json!({
        "status_code": 200,
        "evidence_html": cloaked_html,
        "rpc_calls": rpc_calls,
        "runtime_witness_attestation": {
            "task_id": syn.task_id,
            "nonce": syn.nonce,
            "uid": 1,
            "dom_hash": syn.dom_hash,
            "rpc_calls": rpc_calls,
            "sig_scheme": "hmac",
            "signature": att_sig,
        }
    });
    syn.evidence_hash = Some(compute_evidence_hash(&syn));
    syn.signer_hotkey = Some(kp1.ed25519_hotkey());
    sign_synapse_hybrid(&mut syn, &kp1).unwrap();

    // Non-RTT miner (no rtt_attestation) must NOT be slashed to geo_score == 0.0
    let obs = val.default_scorer_with_identity(
        &syn,
        Some(1),
        Some(&kp1.ed25519_hotkey()),
        Some(&kp1.public_key()),
        Some(false),
        Some(50.0),
        true,
    );
    assert!(obs.evidence_valid);
    assert_eq!(obs.geo_score, 1.0);
    assert!(vantage_core::reward::passes_hard_gate(&obs));
    assert!(val.verify_runtime_witness_for(&syn, syn.result.as_object().unwrap()));

    // 2. End-to-end Gateway /v1/scan with runtime_witness_secret verifies runtime_witness_attestation
    //    (winning tie-break over unattested clean) WITHOUT slashing non-RTT miners to geo_score == 0.0
    let cloaked_body = cloaked_html.to_string();
    let us_body = us_html.to_string();
    let target_app = axum::Router::new().route(
        "/",
        axum::routing::get(move |headers: axum::http::HeaderMap| {
            let u = us_body.clone();
            let c = cloaked_body.clone();
            async move {
                let reg = headers
                    .get("x-vantage-region")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if reg == "US-DC" {
                    u
                } else {
                    c
                }
            }
        }),
    );
    let (target_port, target_handle) = spawn_test_server(target_app).await;

    let kp_m1 = kp1.clone();
    let hk_m1 = kp_m1.ed25519_hotkey();
    let rt_sec_vec = rt_secret.to_vec();
    let cloaked_for_miner = cloaked_html.to_string();
    let miner1_app = axum::Router::new().route(
        "/probe",
        axum::routing::post(move |axum::Json(mut s): axum::Json<VantageProbeSynapse>| {
            let kp = kp_m1.clone();
            let hk = hk_m1.clone();
            let sec = rt_sec_vec.clone();
            let html = cloaked_for_miner.clone();
            async move {
                let a = vantage_core::drainer::analyze_html(&html);
                let rpcs = vec![json!({
                    "method": "eth_sendTransaction",
                    "params": [{"to": "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef", "data": "0x5ae401dc0000"}]
                })];
                let body = json!({
                    "task_id": s.task_id,
                    "nonce": s.nonce,
                    "uid": 1,
                    "dom_hash": a.dom_hash,
                    "rpc_calls": rpcs,
                });
                let sig = hmac_sha256_hex(&sec, &canonical_json_bytes(&body)).unwrap();
                s.miner_uid = Some(1);
                s.claimed_region = Some("APAC-ID".to_string());
                s.dom_hash = Some(a.dom_hash);
                s.status_class = "cloaked_malicious".to_string();
                s.drainer_signals = vec!["Permit2".to_string()];
                s.cloaking_delta = 0.9;
                s.result = json!({
                    "status_code": 200,
                    "evidence_html": html,
                    "rpc_calls": rpcs,
                    "runtime_witness_attestation": {
                        "task_id": s.task_id,
                        "nonce": s.nonce,
                        "uid": 1,
                        "dom_hash": s.dom_hash,
                        "rpc_calls": rpcs,
                        "sig_scheme": "hmac",
                        "signature": sig,
                    }
                });
                s.evidence_hash = Some(compute_evidence_hash(&s));
                s.signer_hotkey = Some(hk);
                sign_synapse_hybrid(&mut s, &kp).unwrap();
                axum::Json(s)
            }
        }),
    );
    let (miner1_port, miner1_handle) = spawn_test_server(miner1_app).await;

    let kp2 = Arc::new(HybridKeypair::from_seed([0x72u8; 32]));
    let kp_m2 = kp2.clone();
    let hk_m2 = kp_m2.ed25519_hotkey();
    let us_for_miner2 = us_html.to_string();
    let miner2_app = axum::Router::new().route(
        "/probe",
        axum::routing::post(move |axum::Json(mut s): axum::Json<VantageProbeSynapse>| {
            let kp = kp_m2.clone();
            let hk = hk_m2.clone();
            let html = us_for_miner2.clone();
            async move {
                let a = vantage_core::drainer::analyze_html(&html);
                s.miner_uid = Some(2);
                s.claimed_region = Some("APAC-ID".to_string());
                s.dom_hash = Some(a.dom_hash);
                s.status_class = "clean".to_string();
                s.drainer_signals = Vec::new();
                s.cloaking_delta = 0.0;
                s.result = json!({
                    "status_code": 200,
                    "evidence_html": html,
                    "rpc_calls": [],
                });
                s.evidence_hash = Some(compute_evidence_hash(&s));
                s.signer_hotkey = Some(hk);
                sign_synapse_hybrid(&mut s, &kp).unwrap();
                axum::Json(s)
            }
        }),
    );
    let (miner2_port, miner2_handle) = spawn_test_server(miner2_app).await;

    let tmp = temp_dir_path("p1_rt_no_rtt_slash");
    let state_path = tmp.join("validator_state.json");
    std::fs::create_dir_all(&tmp).unwrap();
    std::fs::write(
        &state_path,
        serde_json::to_string_pretty(&json!({
            "weights": {"1": 0.5, "2": 0.5},
            "verified_regions": {"1": "APAC-ID", "2": "APAC-ID"},
            "region_claim_status": {"1": "canary_beacon_passed", "2": "canary_beacon_passed"},
            "observed_prefixes": {
                "1": compute_ip_prefix_hash("1.1.1.10").unwrap(),
                "2": compute_ip_prefix_hash("8.8.8.20").unwrap(),
            },
            "miners_snapshot": {
                "1": {"uid": 1, "network_witness": {"external_witness_egress_ip": "1.1.1.10"}},
                "2": {"uid": 2, "network_witness": {"external_witness_egress_ip": "8.8.8.20"}},
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let gw_cfg = GatewayConfig {
        db_path: tmp.join("gw.db"),
        validator_state_path: Some(state_path),
        runtime_witness_secret: Some(rt_secret.to_vec()),
        miner_bindings: vec![
            MinerEndpointBinding {
                uid: 1,
                endpoint: format!("http://127.0.0.1:{miner1_port}"),
                expected_hotkey: Some(kp1.ed25519_hotkey()),
                expected_hybrid_pubkey: Some(kp1.public_key()),
            },
            MinerEndpointBinding {
                uid: 2,
                endpoint: format!("http://127.0.0.1:{miner2_port}"),
                expected_hotkey: Some(kp2.ed25519_hotkey()),
                expected_hybrid_pubkey: Some(kp2.public_key()),
            },
        ],
        allow_loopback_ports: vec![target_port],
        ..Default::default()
    };
    let (gw_port, gw_handle) = spawn_test_server(gateway_router(gw_cfg)).await;
    let client = Client::new();
    let scan_res: Value = client
        .post(format!("http://127.0.0.1:{gw_port}/v1/scan"))
        .json(&json!({
            "url": format!("http://127.0.0.1:{target_port}/"),
            "target_region": "APAC-ID",
            "live_probe": true,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(scan_res["execution_mode"], "validator_consensus");
    // Without runtime_witness verification, clean would win the 1-vs-1 tie-breaker.
    // With runtime_witness verified, attested cloaked_malicious wins!
    assert_eq!(scan_res["is_cloaked"], true);
    assert_eq!(scan_res["miner_observations_count"], 2);

    gw_handle.abort();
    miner1_handle.abort();
    miner2_handle.abort();
    target_handle.abort();
}

#[tokio::test]
async fn test_wave5a_sqlite_consensus_poisoning_quorum_and_verified_defi_gate() {
    let dir = temp_dir_path("wave5a_p0_poison");
    let db_path = dir.join("poison.db");
    init_db(&db_path).unwrap();

    let clean_html = "<!doctype html><html><head><title>Uniswap Interface</title></head><body><main><h1>Swap</h1></main></body></html>";
    let rogue_html = "<!doctype html><html><head><title>Uniswap Airdrop</title></head><body><script>const p='Permit2'; window.ethereum.request({method:'eth_sendTransaction'});</script></body></html>";
    let hmac_sec = b"wave5a-p0-hmac";
    let mut val = BaseValidator::new("live_probe", 600.0, None, Some(hmac_sec.to_vec()), true);

    let mut resps = Vec::new();
    let mut bindings = Vec::new();
    for (uid, ip, is_rogue) in [
        (1, "1.1.1.10", false),
        (2, "8.8.8.20", false),
        (3, "9.9.9.30", false),
        (4, "4.2.2.40", false),
        (5, "5.5.5.50", true),
    ] {
        let pref = compute_ip_prefix_hash(ip).unwrap();
        val.verified_regions.insert(uid, "APAC-ID".to_string());
        val.observed_prefixes.insert(uid, pref.clone());
        let mut chal = val.build_challenge(
            "https://app.uniswap.org/",
            "APAC-ID",
            "tier1_fast",
            Some("live_probe"),
            Some(clean_html.to_string()),
            Some(200),
        );
        chal.payload = json!({
            "html": if is_rogue { rogue_html } else { clean_html },
            "status_code": 200,
        });
        let mcfg = MinerConfig {
            uid,
            region: "APAC-ID".to_string(),
            ip_prefix_hash: pref,
            hmac_secret: Some(hmac_sec.to_vec()),
            ..Default::default()
        };
        resps.push(handle_synapse(&mcfg, chal).await);
        bindings.push(uid);
    }

    let failed = BTreeSet::new();
    val.evaluate_step(&resps, Some(&bindings), Some(&bindings), None, &failed);
    assert_eq!(val.last_step_observations.len(), 5);
    assert_eq!(val.last_step_observations[4].correctness, 0.15);

    // Sync using last_step_observations: rogue miner MUST NOT poison SQLite scans
    val.sync_verified_cloaked_findings_to_sqlite(&db_path, &resps, &val.last_step_observations);

    // Even if a single unattested rogue miner probed app.uniswap.org alone (0 clean peers),
    // verified DeFi origin protection requires >= 2 /24 prefixes OR cryptographic runtime_attested.
    let single_rogue_obs = val.default_scorer(&resps[4], Some(5), Some(40.0), true);
    assert!(single_rogue_obs.correctness >= 0.50);
    val.sync_verified_cloaked_findings_to_sqlite(
        &db_path,
        std::slice::from_ref(&resps[4]),
        &[single_rogue_obs],
    );

    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let poisoned_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM scans WHERE domain = 'app.uniswap.org' AND is_cloaked = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(poisoned_count, 0);

    // Verify GET /v1/check and POST /v1/rpc do NOT block app.uniswap.org
    let gw_cfg = GatewayConfig {
        db_path: db_path.clone(),
        ..Default::default()
    };
    let (gw_port, gw_handle) = spawn_test_server(gateway_router(gw_cfg)).await;
    let client = Client::new();
    let base = format!("http://127.0.0.1:{gw_port}");

    let chk: Value = client
        .get(format!(
            "{base}/v1/check?url=https://app.uniswap.org/&region=APAC-ID"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(chk["blocked"], false);

    let rpc_ok: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 1,
            "method": "eth_sendTransaction",
            "origin": "https://app.uniswap.org",
            "params": [{
                "to": "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD",
                "data": "0x3593564c00000001"
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rpc_ok["blocked"], false);
    assert_eq!(rpc_ok["verdict"], "SAFE_PASS_VERIFIED_ORIGIN");

    gw_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_wave5a_miner_smart_slice_mandatory_all_match_urls_and_rpc_blind_spots() {
    use axum::{routing::get, Router};

    // 1. 25 KB benign vendor script #1 + malicious drainer script #2
    let vendor_js = format!("/* react-vendor */ const v = '{}';", "a".repeat(25_000));
    let drainer_js = "const p = 'Permit2'; const sel = '0x30f28b7a'; window.ethereum.request({method:'eth_sendTransaction'});";
    let vendor_clone = vendor_js.clone();
    let drainer_clone = drainer_js.to_string();
    let cdn_app = Router::new()
        .route(
            "/vendor.js",
            get(move || async move { vendor_clone.clone() }),
        )
        .route(
            "/drainer.js",
            get(move || async move { drainer_clone.clone() }),
        );
    let (cdn_port, cdn_handle) = spawn_test_server(cdn_app).await;

    let spa_html = format!(
        "<!doctype html><html><head><title>App</title>\
        <script src=\"http://127.0.0.1:{cdn_port}/vendor.js\"></script>\
        <script src=\"http://127.0.0.1:{cdn_port}/drainer.js\"></script>\
        </head><body><main><h1>Portal</h1></main></body></html>"
    );
    let spa_clone = spa_html.clone();
    let spa_app = Router::new().route("/", get(move || async move { spa_clone.clone() }));
    let (spa_port, spa_handle) = spawn_test_server(spa_app).await;

    let kp = Arc::new(HybridKeypair::from_seed([0x61u8; 32]));
    let mcfg = MinerConfig {
        uid: 1,
        region: "APAC-ID".to_string(),
        keypair: Some(kp.clone()),
        hotkey: Some(kp.ed25519_hotkey()),
        allow_loopback_ports: vec![spa_port, cdn_port],
        // Local lab: loopback canary simulates geo-cloaking by region header.
        canary_test_hook: true,
        ..Default::default()
    };

    let mut val = BaseValidator::new("live_probe", 600.0, None, None, true);
    val.verified_regions.insert(1, "APAC-ID".to_string());
    val.miner_hotkeys.insert(1, kp.ed25519_hotkey());
    val.miner_hybrid_pubkeys.insert(1, kp.public_key());

    let target_url = format!("http://127.0.0.1:{spa_port}/");
    let chal = val.build_challenge(
        &target_url,
        "APAC-ID",
        "tier1_fast",
        Some("live_probe"),
        Some("<!doctype html><html><body>Clean</body></html>".to_string()),
        Some(200),
    );
    let resp = handle_synapse(&mcfg, chal).await;
    assert_eq!(resp.status_class, "cloaked_malicious");
    let ev = resp.result["external_script_evidence"].as_str().unwrap();
    assert!(ev.contains("Permit2"));
    assert!(!ev.contains("react-vendor"));
    assert_eq!(
        resp.result["external_script_urls"],
        json!([format!("http://127.0.0.1:{cdn_port}/drainer.js")])
    );
    let obs = val.default_scorer_with_identity(
        &resp,
        Some(1),
        Some(&kp.ed25519_hotkey()),
        Some(&kp.public_key()),
        Some(false),
        Some(50.0),
        true,
    );
    assert!(obs.evidence_valid);
    assert_eq!(obs.correctness, 0.80);
    assert!(passes_hard_gate(&obs));

    // 2. Mandatory ALL-match external_script_urls: omitting OR mixing 1 valid + 1 spoofed fails closed
    let analysis = vantage_core::drainer::analyze_html(&spa_html);
    let mut missing_urls_syn = val.build_challenge(
        &target_url,
        "APAC-ID",
        "tier1_fast",
        Some("live_probe"),
        None,
        None,
    );
    missing_urls_syn.miner_uid = Some(1);
    missing_urls_syn.claimed_region = Some("APAC-ID".to_string());
    missing_urls_syn.dom_hash = Some(analysis.dom_hash.clone());
    missing_urls_syn.status_class = "cloaked_malicious".to_string();
    missing_urls_syn.drainer_signals = vec!["Permit2".to_string()];
    missing_urls_syn.result = json!({
        "status_code": 200,
        "evidence_html": spa_html,
        "external_script_evidence": drainer_js,
        "external_script_sha256": sha256_hex(drainer_js.as_bytes()),
        "rpc_calls": [],
    });
    missing_urls_syn.evidence_hash = Some(compute_evidence_hash(&missing_urls_syn));
    missing_urls_syn.signer_hotkey = Some(kp.ed25519_hotkey());
    sign_synapse_hybrid(&mut missing_urls_syn, &kp).unwrap();
    let miss_obs = val.default_scorer_with_identity(
        &missing_urls_syn,
        Some(1),
        Some(&kp.ed25519_hotkey()),
        Some(&kp.public_key()),
        Some(false),
        Some(50.0),
        true,
    );
    assert!(!miss_obs.evidence_valid);

    let mut mixed_urls_syn = val.build_challenge(
        &target_url,
        "APAC-ID",
        "tier1_fast",
        Some("live_probe"),
        None,
        None,
    );
    mixed_urls_syn.miner_uid = Some(1);
    mixed_urls_syn.claimed_region = Some("APAC-ID".to_string());
    mixed_urls_syn.dom_hash = Some(analysis.dom_hash);
    mixed_urls_syn.status_class = "cloaked_malicious".to_string();
    mixed_urls_syn.drainer_signals = vec!["Permit2".to_string()];
    mixed_urls_syn.result = json!({
        "status_code": 200,
        "evidence_html": spa_html,
        "external_script_evidence": drainer_js,
        "external_script_sha256": sha256_hex(drainer_js.as_bytes()),
        "external_script_urls": [
            format!("http://127.0.0.1:{cdn_port}/drainer.js"),
            "https://attacker.example/spoofed.js"
        ],
        "rpc_calls": [],
    });
    mixed_urls_syn.evidence_hash = Some(compute_evidence_hash(&mixed_urls_syn));
    mixed_urls_syn.signer_hotkey = Some(kp.ed25519_hotkey());
    sign_synapse_hybrid(&mut mixed_urls_syn, &kp).unwrap();
    let mixed_obs = val.default_scorer_with_identity(
        &mixed_urls_syn,
        Some(1),
        Some(&kp.ed25519_hotkey()),
        Some(&kp.public_key()),
        Some(false),
        Some(50.0),
        true,
    );
    assert!(!mixed_obs.evidence_valid);

    // 3. /v1/rpc blind spots: ERC20.transfer (0xa9059cbb) + non-canonical UniversalRouter/Seaport
    let dir = temp_dir_path("wave5a_rpc");
    let gw_cfg = GatewayConfig {
        db_path: dir.join("rpc.db"),
        ..Default::default()
    };
    let (gw_port, gw_handle) = spawn_test_server(gateway_router(gw_cfg)).await;
    let client = Client::new();
    let base = format!("http://127.0.0.1:{gw_port}");

    let erc20_transfer: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 101,
            "method": "eth_sendTransaction",
            "origin": "https://app.uniswap.org",
            "params": [{
                "to": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                "data": "0xa9059cbb000000000000000000000000deadbeefdeadbeefdeadbeefdeadbeefdeadbeef000000000000000000000000000000000000000000000000000000003b9aca00"
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(erc20_transfer["blocked"], true);
    assert_eq!(erc20_transfer["error"]["code"], -32000);

    let bad_ur: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 102,
            "method": "eth_sendTransaction",
            "origin": "https://app.uniswap.org",
            "params": [{
                "to": "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
                "data": "0x3593564c00000001"
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bad_ur["blocked"], true);
    assert_eq!(bad_ur["error"]["code"], -32000);

    let bad_seaport: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 103,
            "method": "eth_sendTransaction",
            "origin": "https://opensea.io",
            "params": [{
                "to": "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
                "data": "0xfb0f3ee100000001"
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bad_seaport["blocked"], true);
    assert_eq!(bad_seaport["error"]["code"], -32000);

    let good_seaport: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 104,
            "method": "eth_sendTransaction",
            "origin": "https://opensea.io",
            "params": [{
                "to": "0x00000000000000ADc04C56Bf30aC9d3c0aAF14dC",
                "data": "0xfb0f3ee100000001"
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(good_seaport["blocked"], false);
    assert_eq!(good_seaport["verdict"], "SAFE_PASS_VERIFIED_ORIGIN");

    gw_handle.abort();
    spa_handle.abort();
    cdn_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_cgnat_relay_end_to_end_authenticated_worker_scores_geo_one() {
    use vantage_core::pqc::HybridKeypair;
    use vantage_services::relay::{
        enqueue_via_relay, relay_router, run_relay_worker_once, RelayConfig,
    };

    let beacon_secret = "cgnat-relay-beacon-sec";
    let (canary_port, canary_handle) =
        spawn_test_server(canary_router_legacy(Some(beacon_secret.to_string()))).await;

    let val_kp = HybridKeypair::from_seed([0x31u8; 32]);
    let miner_kp = Arc::new(HybridKeypair::from_seed([0x42u8; 32]));
    let val_hk = val_kp.ed25519_hotkey();
    let miner_hk = miner_kp.ed25519_hotkey();

    let relay_cfg = RelayConfig {
        allow_open: false,
        validator_allowed_hotkeys: Some(BTreeSet::from([val_hk.clone()])),
        miner_allowed_hotkeys: Some(BTreeSet::from([miner_hk.clone()])),
        ..Default::default()
    };
    let (relay_port, relay_handle) = spawn_test_server(relay_router(relay_cfg)).await;
    let relay_url = format!("http://127.0.0.1:{relay_port}");

    let miner_cfg = MinerConfig {
        uid: 7,
        region: "APAC-ID".to_string(),
        asn: "AS7713".to_string(),
        asn_tier: "residential".to_string(),
        ip_prefix_hash: "pref_cgnat_id_7".to_string(),
        keypair: Some(miner_kp.clone()),
        hotkey: Some(miner_hk.clone()),
        allow_loopback_ports: vec![canary_port],
        // Local lab: loopback canary simulates geo-cloaking by region header.
        canary_test_hook: true,
        allow_open: false,
        ..Default::default()
    };

    let mut validator = BaseValidator::new("live_probe", 5.0, None, None, false);
    validator.allow_hmac = false;
    validator.miner_hotkeys.insert(7, miner_hk.clone());
    validator
        .miner_hybrid_pubkeys
        .insert(7, miner_kp.public_key());

    let client = Client::new();

    // 1. Unauthenticated /relay/enqueue must fail closed with 401
    let unauth_syn = validator.build_challenge(
        &format!("http://127.0.0.1:{canary_port}/"),
        "APAC-ID",
        "tier1_fast",
        Some("canary"),
        None,
        None,
    );
    let unauth_resp = client
        .post(format!("{relay_url}/relay/enqueue"))
        .json(&json!({
            "target_uid": 7,
            "deadline_ms": 1500,
            "synapse": unauth_syn,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_resp.status(), 401);

    // 2. Timeout when no CGNAT worker pulls returns 504 Gateway Timeout
    let timeout_syn = validator.build_challenge(
        &format!("http://127.0.0.1:{canary_port}/"),
        "APAC-ID",
        "tier1_fast",
        Some("canary"),
        None,
        None,
    );
    let timeout_err = enqueue_via_relay(
        &client,
        &relay_url,
        &timeout_syn,
        Some(99),
        Some("APAC-ID"),
        Some(200),
        Some(&val_kp),
        None,
        Some(&val_hk),
    )
    .await
    .unwrap_err();
    assert!(
        timeout_err.contains("504"),
        "expected 504, got: {timeout_err}"
    );

    // 3. Full E2E Canary witness via CGNAT outbound pull worker (no inbound TCP on miner!)
    let canary_syn = validator.build_challenge(
        &format!("http://127.0.0.1:{canary_port}/"),
        "APAC-ID",
        "tier1_fast",
        Some("canary"),
        None,
        None,
    );
    let worker_client = client.clone();
    let worker_cfg = miner_cfg.clone();
    let worker_relay_url = relay_url.clone();
    let worker_task = tokio::spawn(async move {
        run_relay_worker_once(&worker_client, &worker_cfg, &worker_relay_url, 3000, None).await
    });

    let canary_resp = enqueue_via_relay(
        &client,
        &relay_url,
        &canary_syn,
        Some(7),
        Some("APAC-ID"),
        Some(5000),
        Some(&val_kp),
        None,
        Some(&val_hk),
    )
    .await
    .expect("canary relay response");
    let worker_handled = worker_task.await.unwrap().expect("worker ok");
    assert!(worker_handled.is_some());
    assert!(validator.verify_canary_witness(7, &canary_resp, beacon_secret));

    // 4. Full E2E Live cloaked drainer probe via CGNAT outbound pull worker
    let live_syn = validator.build_challenge(
        &format!("http://127.0.0.1:{canary_port}/permit2-kit"),
        "APAC-ID",
        "tier1_fast",
        Some("live_probe"),
        Some("<html><head><title>Clean</title></head><body><p>Docs</p></body></html>".to_string()),
        Some(200),
    );
    let worker_client2 = client.clone();
    let worker_cfg2 = miner_cfg.clone();
    let worker_relay_url2 = relay_url.clone();
    let worker_task2 = tokio::spawn(async move {
        run_relay_worker_once(
            &worker_client2,
            &worker_cfg2,
            &worker_relay_url2,
            3000,
            None,
        )
        .await
    });

    let live_resp = enqueue_via_relay(
        &client,
        &relay_url,
        &live_syn,
        Some(7),
        Some("APAC-ID"),
        Some(5000),
        Some(&val_kp),
        None,
        Some(&val_hk),
    )
    .await
    .expect("live relay response");
    let worker_handled2 = worker_task2.await.unwrap().expect("worker2 ok");
    assert!(worker_handled2.is_some());

    assert_eq!(live_resp.miner_uid, Some(7));
    assert_eq!(live_resp.status_class, "cloaked_malicious");
    assert!(live_resp.hybrid_signature.is_some());
    assert!(live_resp
        .result
        .get("evidence_html")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty()));

    let obs = validator.default_scorer(&live_resp, Some(7), Some(25.0), true);
    assert_eq!(obs.geo_score, 1.0);
    assert!(obs.correctness > 0.9);
    let weights = validator.evaluate_step(
        &[live_resp],
        Some(&[7]),
        Some(&[7]),
        Some(&[25.0]),
        &BTreeSet::new(),
    );
    assert!((weights[&7] - 1.0).abs() < 1e-6);

    relay_handle.abort();
    canary_handle.abort();
}

#[tokio::test]
async fn test_gateway_rpc_seaport_ordercomponents_and_bulkorder_drain_guard() {
    let dir = temp_dir_path("vantage_rpc_seaport_typed");
    let cfg = GatewayConfig {
        db_path: dir.join("seaport_typed.db"),
        ..Default::default()
    };
    init_db(&cfg.db_path).unwrap();
    let (port, handle) = spawn_test_server(gateway_router(cfg)).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = Client::new();

    let seaport_16 = "0x0000000000000068f116a894984e2db1123eb395";
    let victim = "0x2222222222222222222222222222222222222222";
    let attacker = "0x9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b";
    let nft = "0xbc4ca0eda7647a8ab7c2061c2e118a18a936f13d";

    // 1. Unverified origin OrderComponents zero-consideration -> BLOCKED (-32000)
    let unverified_zero: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 1,
            "method": "eth_signTypedData_v4",
            "origin": "https://collab-verify-session.example",
            "params": [
                victim,
                {
                    "primaryType": "OrderComponents",
                    "domain": {"name": "Seaport", "version": "1.6", "verifyingContract": seaport_16},
                    "message": {
                        "offerer": victim,
                        "offer": [{"itemType": 2, "token": nft}],
                        "consideration": []
                    }
                }
            ]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(unverified_zero["blocked"], true);
    assert_eq!(unverified_zero["allowed"], false);
    assert_eq!(unverified_zero["error"]["code"], -32000);

    // 2. Verified origin (opensea.io) OrderComponents with empty consideration -> BLOCKED (-32000)
    let verified_empty: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 2,
            "method": "eth_signTypedData_v4",
            "origin": "https://opensea.io",
            "params": [
                victim,
                {
                    "primaryType": "OrderComponents",
                    "domain": {"name": "Seaport", "version": "1.6", "verifyingContract": seaport_16},
                    "message": {
                        "offerer": victim,
                        "offer": [{"itemType": 2, "token": nft}],
                        "consideration": []
                    }
                }
            ]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(verified_empty["blocked"], true);
    assert_eq!(verified_empty["error"]["code"], -32000);

    // 3. Verified origin (opensea.io) OrderComponents paying attacker -> BLOCKED (-32000)
    let verified_stolen: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 3,
            "method": "eth_signTypedData_v4",
            "origin": "https://opensea.io",
            "params": [
                victim,
                {
                    "primaryType": "OrderComponents",
                    "domain": {"name": "Seaport", "version": "1.6", "verifyingContract": seaport_16},
                    "message": {
                        "offerer": victim,
                        "offer": [{"itemType": 2, "token": nft}],
                        "consideration": [
                            {"recipient": attacker, "startAmount": "1000000000000000000", "endAmount": "1000000000000000000"}
                        ]
                    }
                }
            ]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(verified_stolen["blocked"], true);
    assert_eq!(verified_stolen["error"]["code"], -32000);

    // 4. Verified origin (opensea.io) BulkOrder with zero-consideration leaf -> BLOCKED (-32000)
    let verified_bulk: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 4,
            "method": "eth_signTypedData_v4",
            "origin": "https://opensea.io",
            "params": [
                victim,
                {
                    "primaryType": "BulkOrder",
                    "domain": {"name": "Seaport", "version": "1.6", "verifyingContract": seaport_16},
                    "message": {
                        "tree": [[
                            {
                                "offerer": victim,
                                "offer": [{"itemType": 2, "token": nft}],
                                "consideration": [{"recipient": victim, "startAmount": "1000000000000000000", "endAmount": "1000000000000000000"}]
                            },
                            {
                                "offerer": victim,
                                "offer": [{"itemType": 2, "token": nft}],
                                "consideration": []
                            }
                        ]]
                    }
                }
            ]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(verified_bulk["blocked"], true);
    assert_eq!(verified_bulk["error"]["code"], -32000);

    // 5. Verified origin (opensea.io) legitimate OrderComponents paying offerer -> SAFE_PASS_VERIFIED_ORIGIN
    let verified_legit: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 5,
            "method": "eth_signTypedData_v4",
            "origin": "https://opensea.io",
            "params": [
                victim,
                {
                    "primaryType": "OrderComponents",
                    "domain": {"name": "Seaport", "version": "1.6", "verifyingContract": seaport_16},
                    "message": {
                        "offerer": victim,
                        "offer": [{"itemType": 2, "token": nft}],
                        "consideration": [
                            {"recipient": victim, "startAmount": "1500000000000000000", "endAmount": "1500000000000000000"}
                        ]
                    }
                }
            ]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(verified_legit["blocked"], false);
    assert_eq!(verified_legit["allowed"], true);
    assert_eq!(verified_legit["verdict"], "SAFE_PASS_VERIFIED_ORIGIN");

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

/// A miner that registered on the subnet can join the relay without its operator, but only for the
/// UID the metagraph gives it.
#[tokio::test]
async fn test_relay_admits_registered_hotkeys_from_the_roster() {
    use std::time::Duration;
    use vantage_core::btauth::Sr25519Signer;
    use vantage_services::relay::{
        canonical_relay_pull_payload, relay_router, RelayConfig, MAX_OPEN_PULLS_PER_UID,
    };

    let miner = Sr25519Signer::from_seed(&[0x71; 32]).unwrap();
    let successor = Sr25519Signer::from_seed(&[0x72; 32]).unwrap();
    let dir = temp_dir_path("vantage_relay_roster");
    std::fs::create_dir_all(&dir).unwrap();
    let roster = dir.join("validator_state.json");
    let write_roster = |body: String, age_s: u64| {
        std::fs::write(&roster, body).unwrap();
        let modified = std::time::SystemTime::now() - Duration::from_secs(age_s);
        std::fs::File::options()
            .write(true)
            .open(&roster)
            .unwrap()
            .set_modified(modified)
            .unwrap();
    };
    write_roster(json!({"uid_hotkeys": {"9": miner.ss58()}}).to_string(), 60);

    let (port, handle) = spawn_test_server(relay_router(RelayConfig {
        miner_roster_path: Some(roster.clone()),
        ..Default::default()
    }))
    .await;
    let pull = |signer: &Sr25519Signer, uid: i64, wait_ms: u64| {
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let ts = chrono::Utc::now().timestamp_millis();
        let msg = canonical_relay_pull_payload(uid, "APAC-ID", wait_ms, &nonce, signer.ss58(), ts);
        let req = Client::new()
            .post(format!("http://127.0.0.1:{port}/relay/pull"))
            .header("X-Vantage-Hotkey", signer.ss58())
            .header("X-Vantage-Signature", hex::encode(signer.sign(&msg)))
            .header("X-Vantage-Timestamp", ts.to_string())
            .header("X-Vantage-Nonce", &nonce)
            .json(&json!({"uid": uid, "region": "APAC-ID", "wait_ms": wait_ms, "nonce": nonce}));
        async move { req.send().await.unwrap().status().as_u16() }
    };

    assert_eq!(pull(&miner, 9, 0).await, 204);
    assert_eq!(pull(&miner, 4, 0).await, 403, "another miner's UID");
    assert_eq!(pull(&successor, 9, 0).await, 401, "not registered");

    // A half-written file keeps the last good roster. The next good one replaces it.
    write_roster("{\"uid_hotkeys\": {".to_string(), 40);
    assert_eq!(pull(&miner, 9, 0).await, 204);
    write_roster(
        json!({"uid_hotkeys": {"9": successor.ss58()}}).to_string(),
        20,
    );
    assert_eq!(pull(&successor, 9, 0).await, 204);
    assert_eq!(pull(&miner, 9, 0).await, 401, "UID was taken over");

    let held: Vec<_> = (0..MAX_OPEN_PULLS_PER_UID)
        .map(|_| tokio::spawn(pull(&successor, 9, 1_000)))
        .collect();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(pull(&successor, 9, 0).await, 429);
    for task in held {
        assert_eq!(task.await.unwrap(), 204);
    }
    assert_eq!(pull(&successor, 9, 0).await, 204);

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_cgnat_relay_uid_hotkey_binding_and_notifier_bucket_eviction() {
    use std::collections::HashMap;
    use vantage_services::relay::{
        canonical_relay_pull_payload, enqueue_via_relay, relay_router, run_relay_worker_once,
        RelayConfig,
    };

    let val_kp = HybridKeypair::from_seed([0x61u8; 32]);
    let miner_a_kp = HybridKeypair::from_seed([0x62u8; 32]);
    let miner_b_kp = HybridKeypair::from_seed([0x63u8; 32]);
    let val_hk = val_kp.ed25519_hotkey();
    let miner_a_hk = miner_a_kp.ed25519_hotkey();
    let miner_b_hk = miner_b_kp.ed25519_hotkey();

    let mut bindings = HashMap::new();
    bindings.insert(miner_a_hk.clone(), 11);
    bindings.insert(miner_b_hk.clone(), 12);

    let relay_cfg = RelayConfig {
        allow_open: false,
        validator_allowed_hotkeys: Some([val_hk.clone()].into_iter().collect()),
        miner_allowed_hotkeys: Some(
            [miner_a_hk.clone(), miner_b_hk.clone()]
                .into_iter()
                .collect(),
        ),
        miner_uid_bindings: bindings,
        ..Default::default()
    };
    let (relay_port, relay_handle) = spawn_test_server(relay_router(relay_cfg)).await;
    let relay_url = format!("http://127.0.0.1:{relay_port}");
    let (canary_port, canary_handle) =
        spawn_test_server(canary_router_legacy(Some("rust-bind-sec".to_string()))).await;

    let client = Client::builder().no_proxy().build().unwrap();

    // 1. Allowlisted Miner B attempting /relay/pull for Miner A's uid=11 -> 403 Forbidden
    let ts_ms = chrono::Utc::now().timestamp_millis();
    let nonce = "bindcheck_rust_1";
    let pull_msg = canonical_relay_pull_payload(11, "APAC-ID", 0, nonce, &miner_b_hk, ts_ms);
    let sig_b = miner_b_kp.sign_raw_ed25519_hex(&pull_msg);
    let forbid_resp = client
        .post(format!("{relay_url}/relay/pull"))
        .header("X-Vantage-Hotkey", &miner_b_hk)
        .header("X-Vantage-Signature", &sig_b)
        .header("X-Vantage-Timestamp", ts_ms.to_string())
        .header("X-Vantage-Nonce", nonce)
        .json(&json!({"uid": 11, "region": "APAC-ID", "wait_ms": 0, "nonce": nonce}))
        .send()
        .await
        .unwrap();
    assert_eq!(forbid_resp.status().as_u16(), 403);

    // 2. Timeout pull creates and then evicts empty notifier buckets
    let nonce2 = "bindcheck_rust_2";
    let ts2 = chrono::Utc::now().timestamp_millis();
    let msg2 = canonical_relay_pull_payload(11, "APAC-ID", 80, nonce2, &miner_a_hk, ts2);
    let sig_a = miner_a_kp.sign_raw_ed25519_hex(&msg2);
    let empty_pull = client
        .post(format!("{relay_url}/relay/pull"))
        .header("X-Vantage-Hotkey", &miner_a_hk)
        .header("X-Vantage-Signature", &sig_a)
        .header("X-Vantage-Timestamp", ts2.to_string())
        .header("X-Vantage-Nonce", nonce2)
        .json(&json!({"uid": 11, "region": "APAC-ID", "wait_ms": 80, "nonce": nonce2}))
        .send()
        .await
        .unwrap();
    assert_eq!(empty_pull.status().as_u16(), 204);

    let health_after_timeout: Value = client
        .get(format!("{relay_url}/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health_after_timeout["uid_notifier_buckets"], 0);
    assert_eq!(health_after_timeout["region_notifier_buckets"], 0);

    // 3. Complete task via bound Miner A and confirm in_flight + notifier buckets return to 0
    let mut val = BaseValidator::new("live_probe", 5.0, None, None, true);
    let syn = val.build_challenge(
        &format!("http://127.0.0.1:{canary_port}/permit2-kit"),
        "APAC-ID",
        "tier1_fast",
        Some("live_probe"),
        Some("<html><body><p>Clean</p></body></html>".to_string()),
        Some(200),
    );
    let miner_cfg = MinerConfig {
        uid: 11,
        region: "APAC-ID".to_string(),
        asn: "AS7713".to_string(),
        asn_tier: "residential".to_string(),
        ip_prefix_hash: "pref_rust_11".to_string(),
        keypair: Some(Arc::new(miner_a_kp)),
        hotkey: Some(miner_a_hk),
        allow_loopback_ports: vec![canary_port],
        // Local lab: loopback canary simulates geo-cloaking by region header.
        canary_test_hook: true,
        allow_open: false,
        ..Default::default()
    };
    let w_client = client.clone();
    let w_url = relay_url.clone();
    let w_task = tokio::spawn(async move {
        run_relay_worker_once(&w_client, &miner_cfg, &w_url, 2500, None).await
    });
    let resp = enqueue_via_relay(
        &client,
        &relay_url,
        &syn,
        Some(11),
        Some("APAC-ID"),
        Some(5000),
        Some(&val_kp),
        None,
        Some(&val_hk),
    )
    .await
    .expect("bound miner relay response");
    assert!(w_task.await.unwrap().unwrap().is_some());
    assert_eq!(resp.miner_uid, Some(11));

    let health_done: Value = client
        .get(format!("{relay_url}/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health_done["in_flight"], 0);
    assert_eq!(health_done["uid_notifier_buckets"], 0);
    assert_eq!(health_done["region_notifier_buckets"], 0);

    relay_handle.abort();
    canary_handle.abort();
}

/// One cloud server cannot see what a site shows to a home network, so a quiet page that only the
/// gateway opened must not come back as safe. The same quiet page seen by miners may.
#[tokio::test]
async fn test_gateway_check_never_calls_a_page_safe_that_no_miner_opened() {
    let dir = temp_dir_path("vantage_check_unconfirmed");
    let cfg = GatewayConfig {
        db_path: dir.join("unconfirmed.db"),
        ..Default::default()
    };
    init_db(&cfg.db_path).unwrap();
    {
        let conn = rusqlite::Connection::open(&cfg.db_path).unwrap();
        for (domain, mode, cloaked, class, home) in [
            (
                "quiet-alone.example",
                "single_host_canary",
                0,
                "clean",
                false,
            ),
            (
                "quiet-miners.example",
                "validator_consensus",
                0,
                "clean",
                true,
            ),
            (
                "cloud-miners.example",
                "validator_consensus",
                0,
                "clean",
                false,
            ),
            (
                "bad-alone.example",
                "single_host_canary",
                1,
                "cloaked_malicious",
                false,
            ),
        ] {
            conn.execute(
                "INSERT INTO scans (
                    domain, sanitized_url, target_region, is_cloaked, status_class,
                    cloaking_delta, risk_score, drainer_signals, us_dc_json, regional_json, evidence_hash,
                    probe_source, execution_mode, is_simulated, first_seen_at, last_seen_at, scan_count
                ) VALUES (?1, ?2, 'APAC-ID', ?3, ?4, 0.0, 0.0, '[]', '{}', ?7, ?5, 'http_prober', ?6, 0, '2026-12-23T00:00:00Z', '2026-12-23T00:00:00Z', 1)",
                rusqlite::params![domain, format!("https://{domain}/"), cloaked, class, "ab".repeat(32), mode, json!({"opened_from_home_network": home}).to_string()],
            )
            .unwrap();
        }
    }
    let (port, handle) = spawn_test_server(gateway_router(cfg)).await;
    let client = Client::new();
    for (domain, verdict, blocked, cached) in [
        ("quiet-alone.example", "UNKNOWN_UNSCANNED", false, false),
        ("quiet-miners.example", "SAFE_PASS", false, true),
        ("cloud-miners.example", "UNKNOWN_UNSCANNED", false, false),
        ("bad-alone.example", "BLOCKED_CLOAKED_DRAINER", true, true),
    ] {
        let res: Value = client
            .get(format!(
                "http://127.0.0.1:{port}/v1/check?url=https://{domain}/"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(res["verdict"], verdict, "{domain}");
        assert_eq!(res["blocked"], blocked, "{domain}");
        assert_eq!(res["cached"], cached, "{domain}");
    }
    handle.abort();
}

#[tokio::test]
async fn test_gateway_rpc_solana_presign_guard() {
    let dir = temp_dir_path("vantage_rpc_solana_guard");
    let cfg = GatewayConfig {
        db_path: dir.join("solana_guard.db"),
        ..Default::default()
    };
    init_db(&cfg.db_path).unwrap();
    {
        let conn = rusqlite::Connection::open(&cfg.db_path).unwrap();
        conn.execute(
            "INSERT INTO scans (
                domain, sanitized_url, target_region, is_cloaked, status_class,
                cloaking_delta, risk_score, drainer_signals, us_dc_json, regional_json, evidence_hash,
                probe_source, execution_mode, is_simulated, first_seen_at, last_seen_at, scan_count
            ) VALUES (?1, ?2, ?3, 1, 'cloaked_malicious', 0.94, 0.95, ?4, '{}', '{}', ?5, 'http_prober', 'validator_consensus', 0, '2026-12-08T00:00:00Z', '2026-12-08T00:00:00Z', 1)",
            rusqlite::params![
                "cloaked-sol.example",
                "https://cloaked-sol.example/",
                "APAC-SG",
                "[\"solana_drainer\"]",
                "ab".repeat(32)
            ],
        )
        .unwrap();
    }
    let (port, handle) = spawn_test_server(gateway_router(cfg)).await;
    let base = format!("http://127.0.0.1:{port}");
    let client = Client::new();

    // 1. solana_signAllTransactions and solana:signAllTransactions on unverified origin -> BLOCKED (-32000)
    for method in ["solana_signAllTransactions", "solana:signAllTransactions"] {
        let res: Value = client
            .post(format!("{base}/v1/rpc"))
            .json(&json!({
                "id": 1,
                "method": method,
                "origin": "https://sol-claim.example",
                "params": [{"transactions": ["tx1", "tx2"]}]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(res["allowed"], false, "expected {method} to be blocked");
        assert_eq!(res["blocked"], true, "expected {method} to be blocked");
        assert_eq!(res["verdict"], "BLOCKED");
        assert_eq!(res["error"]["code"], -32000);
    }

    // 2. solana_signAndSendTransaction and solana:signAndSendTransaction on unverified origin -> BLOCKED (-32000)
    for method in [
        "solana_signAndSendTransaction",
        "solana:signAndSendTransaction",
    ] {
        let res: Value = client
            .post(format!("{base}/v1/rpc"))
            .json(&json!({
                "id": 2,
                "method": method,
                "origin": "https://sol-claim.example",
                "params": [{"transaction": "base64tx"}]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(res["allowed"], false, "expected {method} to be blocked");
        assert_eq!(res["blocked"], true, "expected {method} to be blocked");
        assert_eq!(res["verdict"], "BLOCKED");
        assert_eq!(res["error"]["code"], -32000);
    }

    // 3. solana_signTransaction on verified Solana DeFi origins -> SAFE_PASS_VERIFIED_ORIGIN
    for origin in [
        "https://jup.ag",
        "https://raydium.io",
        "https://orca.so",
        "https://marinade.finance",
        "https://tensor.trade",
        "https://magiceden.io",
    ] {
        let res: Value = client
            .post(format!("{base}/v1/rpc"))
            .json(&json!({
                "id": 3,
                "method": "solana_signTransaction",
                "origin": origin,
                "params": [{"transaction": "swap_tx_payload"}]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(res["allowed"], true, "expected {origin} to pass");
        assert_eq!(res["blocked"], false, "expected {origin} to pass");
        assert_eq!(res["verdict"], "SAFE_PASS_VERIFIED_ORIGIN");
    }

    // 4. Verified origin with explicit SetAuthority drain marker -> BLOCKED (-32000)
    let verified_hijack: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 4,
            "method": "solana_signTransaction",
            "origin": "https://jup.ag",
            "params": [{"instructions": ["SetAuthority"]}]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(verified_hijack["allowed"], false);
    assert_eq!(verified_hijack["blocked"], true);
    assert_eq!(verified_hijack["error"]["code"], -32000);

    // 5. Unknown origin solana_signTransaction with SetAuthority cue -> BLOCKED (-32000)
    let unverified_drain: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 5,
            "method": "solana_signTransaction",
            "origin": "https://sol-claim.example",
            "params": [{"instructions": ["SetAuthority"]}]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(unverified_drain["allowed"], false);
    assert_eq!(unverified_drain["blocked"], true);
    assert_eq!(unverified_drain["error"]["code"], -32000);

    // 6. Unknown origin clean solana_signTransaction -> WARNING / allowed: true
    let unverified_warn: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 6,
            "method": "solana:signTransaction",
            "origin": "https://unknown-sol.example",
            "params": [{"transaction": "opaque_single_tx"}]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(unverified_warn["allowed"], true);
    assert_eq!(unverified_warn["blocked"], false);
    assert_eq!(unverified_warn["verdict"], "WARNING");
    assert!(!unverified_warn["warnings"].as_array().unwrap().is_empty());

    // 7. Unknown origin solana_signMessage phishing cue -> BLOCKED (-32000); clean -> WARNING
    let msg_phish: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 7,
            "method": "solana_signMessage",
            "origin": "https://sol-claim.example",
            "params": [{"message": "Enter your recovery phrase to claim airdrop"}]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(msg_phish["allowed"], false);
    assert_eq!(msg_phish["blocked"], true);
    assert_eq!(msg_phish["error"]["code"], -32000);

    let msg_warn: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 8,
            "method": "solana:signMessage",
            "origin": "https://unknown-sol.example",
            "params": [{"message": "Sign in to Solana forum nonce 42"}]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(msg_warn["allowed"], true);
    assert_eq!(msg_warn["blocked"], false);
    assert_eq!(msg_warn["verdict"], "WARNING");

    // 8. Flagged cloaked origin + Solana method -> BLOCKED (-32000) citing origin and method
    let cloaked_sol: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 9,
            "method": "solana_signTransaction",
            "origin": "https://cloaked-sol.example",
            "region": "APAC-SG",
            "params": [{"transaction": "opaque_tx"}]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cloaked_sol["allowed"], false);
    assert_eq!(cloaked_sol["blocked"], true);
    assert_eq!(cloaked_sol["error"]["code"], -32000);
    let cloaked_msg = cloaked_sol["error"]["message"].as_str().unwrap();
    assert!(cloaked_msg.contains("cloaked-sol.example"));
    assert!(cloaked_msg.contains("solana_signTransaction"));

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

fn abi_word_u64_test(val: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..32].copy_from_slice(&val.to_be_bytes());
    w
}

fn abi_word_addr_test(hex20: &str) -> [u8; 32] {
    let mut w = [0u8; 32];
    let raw = hex::decode(hex20.trim_start_matches("0x")).expect("valid 20-byte addr");
    w[12..32].copy_from_slice(&raw);
    w
}

fn build_universal_router_sweep_calldata(token: &str, recipient: &str, amount_min: u64) -> String {
    let mut out = hex::decode("3593564c").unwrap();
    out.extend_from_slice(&abi_word_u64_test(96));
    out.extend_from_slice(&abi_word_u64_test(160));
    out.extend_from_slice(&abi_word_u64_test(1_800_000_000));
    out.extend_from_slice(&abi_word_u64_test(1));
    let mut cmd_word = [0u8; 32];
    cmd_word[0] = 0x04;
    out.extend_from_slice(&cmd_word);
    out.extend_from_slice(&abi_word_u64_test(1));
    out.extend_from_slice(&abi_word_u64_test(32));
    out.extend_from_slice(&abi_word_u64_test(96));
    out.extend_from_slice(&abi_word_addr_test(token));
    out.extend_from_slice(&abi_word_addr_test(recipient));
    out.extend_from_slice(&abi_word_u64_test(amount_min));
    format!("0x{}", hex::encode(out))
}

fn build_seaport_basic_order_zero_offer_calldata(recipient: &str) -> String {
    let mut out = hex::decode("fb0f3ee1").unwrap();
    out.extend_from_slice(&abi_word_u64_test(32));
    let mut struct_words = vec![[0u8; 32]; 18];
    struct_words[2] = abi_word_u64_test(1_000_000);
    struct_words[3] = abi_word_addr_test(recipient);
    struct_words[16] = abi_word_u64_test(17 * 32);
    struct_words[17] = abi_word_u64_test(0);
    for w in struct_words {
        out.extend_from_slice(&w);
    }
    format!("0x{}", hex::encode(out))
}

fn build_seaport_fulfill_order_calldata(offerer: &str, third_party_recipient: &str) -> String {
    let mut out = hex::decode("b3a34c4c").unwrap();
    out.extend_from_slice(&abi_word_u64_test(64));
    out.extend_from_slice(&[0u8; 32]);
    out.extend_from_slice(&abi_word_u64_test(64));
    out.extend_from_slice(&abi_word_u64_test(0));
    out.extend_from_slice(&abi_word_addr_test(offerer));
    out.extend_from_slice(&abi_word_addr_test(
        "0x0000000000000000000000000000000000000000",
    ));
    out.extend_from_slice(&abi_word_u64_test(128));
    out.extend_from_slice(&abi_word_u64_test(128));
    out.extend_from_slice(&abi_word_u64_test(1));
    out.extend_from_slice(&abi_word_u64_test(1));
    out.extend_from_slice(&abi_word_addr_test(
        "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
    ));
    out.extend_from_slice(&abi_word_u64_test(0));
    out.extend_from_slice(&abi_word_u64_test(500));
    out.extend_from_slice(&abi_word_u64_test(500));
    out.extend_from_slice(&abi_word_addr_test(third_party_recipient));
    format!("0x{}", hex::encode(out))
}

#[tokio::test]
async fn test_wave_a_cluster_default_netuid_682_and_signed_rtt_canary_blinding() {
    if std::env::var("VANTAGE_NETUID").is_err() {
        let def_cfg = vantage_services::cluster::ClusterConfig::default();
        assert_eq!(def_cfg.netuid, 682);
    }

    let (canary_port, canary_h) =
        spawn_test_server(canary_router_legacy(Some("bsec".to_string()))).await;
    let miner_kp = Arc::new(HybridKeypair::generate());
    let witness_kp = Arc::new(HybridKeypair::generate());
    let m_cfg = MinerConfig {
        uid: 1,
        region: "APAC-ID".to_string(),
        asn: "AS7713".to_string(),
        asn_tier: "residential".to_string(),
        ip_prefix_hash: "p_id".to_string(),
        keypair: Some(miner_kp.clone()),
        hotkey: Some(miner_kp.ed25519_hotkey()),
        allow_loopback_ports: vec![canary_port],
        // Local lab: loopback canary simulates geo-cloaking by region header.
        canary_test_hook: true,
        allow_open: true,
        witness_keypair: Some(witness_kp.clone()),
        witness_secret: Some(b"wsec".to_vec()),
        ..MinerConfig::default()
    };
    let (m_port, m_h) = spawn_test_server(miner_router(m_cfg)).await;

    let dir = temp_dir_path("wave_a_cluster_rtt");
    let mut val = BaseValidator::new("live_probe", 600.0, Some(dir.join("val.json")), None, true);
    val.require_rtt_attestation = true;
    val.miner_hotkeys.insert(1, miner_kp.ed25519_hotkey());
    val.miner_hybrid_pubkeys.insert(1, miner_kp.public_key());
    val.witness_secret = Some(b"wsec".to_vec());
    if let Some(anchor) = vantage_core::geo_rtt::lookup_anchor_coord("APAC-ID") {
        val.witness_hybrid_pubkeys
            .insert(anchor.anchor_id, witness_kp.public_key());
    }
    val.witness_hybrid_pubkeys
        .insert("anchor-apac-sg".to_string(), witness_kp.public_key());
    val.verified_regions.insert(1, "APAC-ID".to_string());

    let can_syn = val.build_challenge(
        &format!("http://127.0.0.1:{canary_port}/?canary=1"),
        "APAC-ID",
        "tier1_fast",
        Some("canary"),
        None,
        None,
    );
    assert_eq!(can_syn.task_type, "live_probe");
    assert_ne!(can_syn.task_type, "canary");

    let ep = format!("http://127.0.0.1:{m_port}");
    let can_resps =
        query_http_miners_async(&can_syn, std::slice::from_ref(&ep), Some(&[1]), Some(10.0)).await;
    assert_eq!(can_resps.len(), 1);
    assert!(val.verify_canary_witness(1, &can_resps[0].1, "bsec"));

    let live_syn = val.build_challenge(
        &format!("http://127.0.0.1:{canary_port}/"),
        "APAC-ID",
        "tier1_fast",
        Some("live_probe"),
        Some("<html><head><title>Safe</title></head><body><p>Clean</p></body></html>".to_string()),
        Some(200),
    );
    let live_resps = query_http_miners_async(&live_syn, &[ep], Some(&[1]), Some(10.0)).await;
    assert_eq!(live_resps.len(), 1);

    let failed = BTreeSet::new();
    let weights = val.evaluate_step(
        &[live_resps[0].1.clone()],
        Some(&[1]),
        Some(&[1]),
        Some(&[live_resps[0].2]),
        &failed,
    );
    assert!(weights.get(&1).copied().unwrap_or(0.0) > 0.0);
    assert_eq!(
        val.region_claim_status.get(&1).map(String::as_str),
        Some("egress_verified")
    );
    let witness = val
        .network_witnesses
        .get(&1)
        .expect("network witness persisted for miner 1");
    assert!(witness.egress_verified_signed);
    assert!(witness.rtt_verdict.is_some());

    canary_h.abort();
    m_h.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_wave_a_miner_playwright_bridge_dispatch_and_fallback() {
    use axum::{routing::post, Json as AxumJson, Router};

    let (canary_port, canary_h) =
        spawn_test_server(canary_router_legacy(Some("bsec".to_string()))).await;
    let bridge_app = Router::new().route(
        "/probe",
        post(|AxumJson(req): AxumJson<Value>| async move {
            let target = req.get("target_url").and_then(Value::as_str).unwrap_or("");
            AxumJson(json!({
                "status_code": 200,
                "evidence_html": format!("<html><body><script>window.ethereum.request({{method:'eth_sign', params:['0x1111111111111111111111111111111111111111','0xdeadbeef']}}); setApprovalForAll('{target}', true);</script></body></html>"),
                "dom_hash": "bridge_dom_hash_123",
                "redirect_chain": [target],
                "rpc_calls": [{"method": "eth_sendTransaction"}],
                "sandbox_mode": "playwright_dom_only"
            }))
        }),
    );
    let (bridge_port, bridge_h) = spawn_test_server(bridge_app).await;

    let mut syn = VantageProbeSynapse::new(
        "bridge-task-1",
        "live_probe",
        format!("http://127.0.0.1:{canary_port}/"),
    );
    syn.target_region = "APAC-ID".to_string();
    syn.probe_tier = "tier2_browser".to_string();
    syn.nonce = "nonce_bridge_1".to_string();

    let cfg_ok = MinerConfig {
        allow_loopback_ports: vec![canary_port],
        // Local lab: loopback canary simulates geo-cloaking by region header.
        canary_test_hook: true,
        playwright_bridge_url: Some(format!("http://127.0.0.1:{bridge_port}")),
        ..MinerConfig::default()
    };
    let res_ok = handle_synapse(&cfg_ok, syn.clone()).await;
    assert_eq!(res_ok.status_class, "cloaked_malicious");
    assert!(res_ok
        .drainer_signals
        .iter()
        .any(|s| s == "eth_sign_phishing"));
    assert_eq!(
        res_ok.result.get("sandbox_mode").and_then(Value::as_str),
        Some("playwright_dom_only")
    );

    bridge_h.abort();
    let cfg_fallback = MinerConfig {
        allow_loopback_ports: vec![canary_port],
        // Local lab: loopback canary simulates geo-cloaking by region header.
        canary_test_hook: true,
        playwright_bridge_url: Some("http://127.0.0.1:1".to_string()),
        ..MinerConfig::default()
    };
    let res_fb = handle_synapse(&cfg_fallback, syn).await;
    assert_eq!(
        res_fb.result.get("status_code").and_then(Value::as_u64),
        Some(200)
    );
    assert_eq!(
        res_fb.result.get("sandbox_mode").and_then(Value::as_str),
        Some("http_direct_bridge_fallback")
    );

    canary_h.abort();
}

#[tokio::test]
async fn test_wave_a_rpc_universal_router_seaport_calldata_sendcalls_fail_closed_and_autoscan() {
    use axum::{routing::post, Json as AxumJson, Router};

    let sim_app = Router::new().route(
        "/",
        post(|AxumJson(req): AxumJson<Value>| async move {
            let data = req["params"][0]["data"].as_str().unwrap_or("");
            if data.contains("deaddead") {
                AxumJson(json!({
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "error": {"code": -32000, "message": "execution reverted: second call drain"}
                }))
            } else {
                AxumJson(json!({"jsonrpc": "2.0", "id": req["id"], "result": "0x01"}))
            }
        }),
    );
    let (sim_port, sim_h) = spawn_test_server(sim_app).await;

    let miner_cfg = MinerConfig {
        uid: 1,
        region: "APAC-ID".to_string(),
        allow_open: true,
        ..MinerConfig::default()
    };
    let (m_port, m_h) = spawn_test_server(miner_router(miner_cfg)).await;

    let dir = temp_dir_path("wave_a_rpc_hardening");
    let db_path = dir.join("gw.db");
    init_db(&db_path).unwrap();

    let cfg = GatewayConfig {
        db_path: db_path.clone(),
        allow_loopback_ports: vec![sim_port, m_port],
        miner_endpoints: vec![format!("http://127.0.0.1:{m_port}")],
        simulation_rpc_url: Some(format!("http://127.0.0.1:{sim_port}/")),
        simulation_fail_closed: false,
        ..GatewayConfig::default()
    };
    let (port, handle) = spawn_test_server(gateway_router(cfg)).await;
    let client = Client::new();
    let base = format!("http://127.0.0.1:{port}");

    let sender = "0x1111111111111111111111111111111111111111";
    let attacker = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    let usdc = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";

    // 1. UniversalRouter SWEEP to third-party attacker even on verified app.uniswap.org -> BLOCKED
    let ur_hijack: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 1,
            "origin": "https://app.uniswap.org",
            "method": "eth_sendTransaction",
            "params": [{
                "from": sender,
                "to": "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD",
                "data": build_universal_router_sweep_calldata(usdc, attacker, 100),
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ur_hijack["allowed"], false);
    assert_eq!(ur_hijack["error"]["code"], -32000);

    // 2. UniversalRouter SWEEP to self (sender) on verified app.uniswap.org -> ALLOWED
    let ur_self: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 2,
            "origin": "https://app.uniswap.org",
            "method": "eth_sendTransaction",
            "params": [{
                "from": sender,
                "to": "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD",
                "data": build_universal_router_sweep_calldata(usdc, sender, 100),
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ur_self["allowed"], true);
    assert_eq!(ur_self["verdict"], "SAFE_PASS_VERIFIED_ORIGIN");

    // 3. Seaport fulfillBasicOrder (0xfb0f3ee1) zero-offer third-party payout -> BLOCKED
    let sp_basic: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 3,
            "origin": "https://app.uniswap.org",
            "method": "eth_sendTransaction",
            "params": [{
                "from": sender,
                "to": "0x00000000000000adc04c56bf30ac9d3c0aaf14dc",
                "data": build_seaport_basic_order_zero_offer_calldata(attacker),
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sp_basic["allowed"], false);
    assert_eq!(sp_basic["error"]["code"], -32000);

    // 4. Seaport fulfillOrder (0xb3a34c4c) third-party consideration -> BLOCKED
    let sp_order: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 4,
            "origin": "https://opensea.io",
            "method": "eth_sendTransaction",
            "params": [{
                "from": sender,
                "to": "0x00000000000000adc04c56bf30ac9d3c0aaf14dc",
                "data": build_seaport_fulfill_order_calldata(sender, attacker),
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sp_order["allowed"], false);
    assert_eq!(sp_order["error"]["code"], -32000);

    // 5. wallet_sendCalls batch simulation where 2nd call reverts
    let send_calls: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 5,
            "origin": "https://app.uniswap.org",
            "method": "wallet_sendCalls",
            "params": [{
                "from": sender,
                "calls": [
                    {"to": usdc, "data": "0x01020304"},
                    {"to": usdc, "data": "0xdeaddead0000"},
                ]
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(send_calls["allowed"], false);
    assert_eq!(send_calls["simulation"]["reverted"], true);
    assert_eq!(send_calls["simulation"]["failed_call_index"], 1);

    // 6. GET /v1/check on UNKNOWN_UNSCANNED HTTPS domain queues background auto-scan once
    let chk1: Value = client
        .get(format!(
            "{base}/v1/check?url=https://autoscan-target.example/"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(chk1["verdict"], "UNKNOWN_UNSCANNED");
    assert_eq!(chk1["auto_scan_queued"], true);
    let chk2: Value = client
        .get(format!(
            "{base}/v1/check?url=https://autoscan-target.example/"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(chk2.get("auto_scan_queued").is_none());

    // 7. Fail-closed simulation RPC blocks when upstream unavailable
    handle.abort();
    sim_h.abort();
    let cfg_fc = GatewayConfig {
        db_path: db_path.clone(),
        simulation_rpc_url: Some("http://127.0.0.1:1/".to_string()),
        simulation_fail_closed: true,
        allow_loopback_ports: vec![1],
        ..GatewayConfig::default()
    };
    let (fc_port, fc_h) = spawn_test_server(gateway_router(cfg_fc)).await;
    let fc_res: Value = client
        .post(format!("http://127.0.0.1:{fc_port}/v1/rpc"))
        .json(&json!({
            "id": 6,
            "origin": "https://app.uniswap.org",
            "method": "eth_sendTransaction",
            "params": [{"from": sender, "to": usdc, "data": "0x12345678"}]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fc_res["allowed"], false);
    assert_eq!(fc_res["error"]["code"], -32000);
    assert_eq!(fc_res["simulation"]["fail_closed"], true);

    fc_h.abort();
    m_h.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_wave_a_evm_registry_calldata_client_and_gateway_integration() {
    use axum::{routing::post, Json as AxumJson, Router};
    use vantage_core::registry::{compute_domain_hash, function_selector, keccak256};
    use vantage_services::gateway::evm_registry::{
        encode_anchor_quorum_report_calldata, encode_anchor_report_calldata,
        query_is_domain_flagged, verify_anchor_receipt, AnchorQuorumParams,
        DEFAULT_EVM_RPC_TIMEOUT,
    };

    let report_cd =
        encode_anchor_report_calldata(&[0x11u8; 32], &[0x22u8; 32], 8500, "APAC-ID").unwrap();
    assert_eq!(
        &report_cd[0..4],
        &function_selector("anchorReport(bytes32,bytes32,uint16,string)")
    );

    let quorum_params = AnchorQuorumParams {
        domain_hash: [0x11u8; 32],
        evidence_hash: [0x22u8; 32],
        miner_bundle_root: [0x33u8; 32],
        cloaking_delta_bps: 8500,
        subtensor_netuid: 682,
        subtensor_block: 123_456,
        target_region: "APAC-ID".to_string(),
        evidence_uri: "ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
            .to_string(),
    };
    let quorum_cd =
        encode_anchor_quorum_report_calldata(&quorum_params, &[vec![0xaa; 65], vec![0xbb; 65]])
            .unwrap();
    assert_eq!(hex::encode(&quorum_cd[0..4]), "c31f7a60");

    let flagged_hash_hex = format!(
        "0x{}",
        hex::encode(compute_domain_hash("flagged-onchain.example").unwrap())
    );
    let topic0 = format!(
        "0x{}",
        hex::encode(keccak256(
            b"ReportAnchored(bytes32,bytes32,bytes32,uint16,string,address,uint40)"
        ))
    );
    let expected_rid = format!("0x{}", "44".repeat(32));
    let expected_rid_resp = expected_rid.clone();
    let flagged_hash_resp = flagged_hash_hex.clone();

    let evm_app = Router::new().route(
        "/",
        post(move |AxumJson(req): AxumJson<Value>| {
            let f_hex = flagged_hash_resp.clone();
            let rid_hex = expected_rid_resp.clone();
            let t0 = topic0.clone();
            async move {
                let method = req["method"].as_str().unwrap_or("");
                if method == "eth_call" {
                    let data = req["params"][0]["data"].as_str().unwrap_or("");
                    let arg_hex = format!("0x{}", data.trim_start_matches("0x").get(8..).unwrap_or(""));
                    if arg_hex.eq_ignore_ascii_case(&f_hex) {
                        let mut res = Vec::with_capacity(128);
                        res.extend_from_slice(&abi_word_u64_test(1));
                        res.extend_from_slice(&[0x44u8; 32]);
                        res.extend_from_slice(&abi_word_u64_test(9100));
                        res.extend_from_slice(&abi_word_u64_test(1_700_000_123));
                        AxumJson(json!({"jsonrpc": "2.0", "id": req["id"], "result": format!("0x{}", hex::encode(res))}))
                    } else {
                        AxumJson(json!({"jsonrpc": "2.0", "id": req["id"], "result": format!("0x{}", "00".repeat(128))}))
                    }
                } else if method == "eth_getTransactionReceipt" {
                    AxumJson(json!({
                        "jsonrpc": "2.0",
                        "id": req["id"],
                        "result": {
                            "status": "0x1",
                            "blockNumber": "0x10",
                            "logs": [{
                                "address": "0x1234567890ABCDEF1234567890abcdef12345678",
                                "topics": [t0, rid_hex]
                            }]
                        }
                    }))
                } else {
                    AxumJson(json!({"jsonrpc": "2.0", "id": req["id"], "result": Value::Null}))
                }
            }
        }),
    );
    let (evm_port, evm_h) = spawn_test_server(evm_app).await;
    let evm_url = format!("http://127.0.0.1:{evm_port}/");
    let reg_addr = "0x1234567890abcdef1234567890abcdef12345678";

    let flagged = query_is_domain_flagged(
        &evm_url,
        reg_addr,
        "flagged-onchain.example",
        &[evm_port],
        DEFAULT_EVM_RPC_TIMEOUT,
    )
    .await
    .unwrap();
    assert!(flagged.flagged);
    assert_eq!(flagged.cloaking_delta_bps, 9100);

    let receipt = verify_anchor_receipt(
        &evm_url,
        reg_addr,
        &format!("0x{}", "99".repeat(32)),
        Some(&expected_rid),
        &[evm_port],
        DEFAULT_EVM_RPC_TIMEOUT,
    )
    .await
    .unwrap();
    assert_eq!(receipt["confirmed"], true);
    assert_eq!(receipt["report_matched"], true);

    // The same ReportAnchored log, checked against a different registry address, must not count:
    // any contract can emit that topic.
    let spoofed = verify_anchor_receipt(
        &evm_url,
        "0x00000000000000000000000000000000deadbeef",
        &format!("0x{}", "99".repeat(32)),
        Some(&expected_rid),
        &[evm_port],
        DEFAULT_EVM_RPC_TIMEOUT,
    )
    .await
    .unwrap();
    assert_eq!(spoofed["confirmed"], false);
    assert_eq!(spoofed["report_matched"], false);

    let dir = temp_dir_path("wave_a_evm_gateway");
    let db_path = dir.join("gw.db");
    init_db(&db_path).unwrap();
    let gw_cfg = GatewayConfig {
        db_path,
        evm_rpc_url: Some(evm_url),
        registry_address: Some(reg_addr.to_string()),
        allow_loopback_ports: vec![evm_port],
        ..GatewayConfig::default()
    };
    let (gw_port, gw_h) = spawn_test_server(gateway_router(gw_cfg)).await;
    let client = Client::new();
    let base = format!("http://127.0.0.1:{gw_port}");

    let chk_flagged: Value = client
        .get(format!(
            "{base}/v1/check?url=https://flagged-onchain.example/claim"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(chk_flagged["blocked"], true);
    assert_eq!(chk_flagged["verdict"], "BLOCKED_ONCHAIN_REGISTRY");

    let rpc_flagged: Value = client
        .post(format!("{base}/v1/rpc"))
        .json(&json!({
            "id": 1,
            "origin": "https://flagged-onchain.example",
            "method": "eth_sendTransaction",
            "params": [{"to": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", "data": "0x01020304"}]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rpc_flagged["allowed"], false);
    assert_eq!(rpc_flagged["error"]["code"], -32000);

    gw_h.abort();
    evm_h.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_wave_d_symmetric_unlisted_defi_not_flagged_and_cloaked_flagged() {
    use vantage_core::drainer::is_symmetric_static_web3_surface;

    let defi_html = "<html><head><title>New DEX</title><script src=\"/assets/app.js\"></script></head><body><script>const p='Permit2'; window.ethereum.request({method:'eth_sendTransaction'});</script></body></html>";
    let clean_html = "<html><head><title>Docs</title></head><body><p>Welcome to our protocol docs.</p></body></html>";
    let base_a = vantage_core::drainer::analyze_html(defi_html);
    let clean_a = vantage_core::drainer::analyze_html(clean_html);
    assert!(!base_a.signals.is_empty());

    // 1. Unlisted symmetric clean DeFi frontend (delta == 0.0, identical scripts, no hard malicious signal)
    assert!(is_symmetric_static_web3_surface(
        "new-defi-dex.example",
        "https://new-defi-dex.example/",
        true,
        0.0,
        200,
        200,
        &base_a.external_scripts,
        &base_a.external_scripts,
        &base_a.signals,
    ));

    // 2. Geo-cloaked drainer (clean decoy in US-DC, Permit2 in APAC-ID -> delta > 0)
    let delta = vantage_core::drainer::compute_cloaking_delta(clean_html, defi_html, 200, 200);
    assert!(delta >= 0.5);
    assert!(!is_symmetric_static_web3_surface(
        "cloaked-drainer.example",
        "https://cloaked-drainer.example/",
        false,
        delta,
        200,
        200,
        &clean_a.external_scripts,
        &base_a.external_scripts,
        &base_a.signals,
    ));

    // 3. Punycode homograph and hard malicious signals are NEVER exempted even if symmetric
    assert!(!is_symmetric_static_web3_surface(
        "xn--unswap-f1a.example",
        "https://xn--unswap-f1a.example/",
        true,
        0.0,
        200,
        200,
        &base_a.external_scripts,
        &base_a.external_scripts,
        &base_a.signals,
    ));
    let hard_sigs = vec!["eth_sign_phishing".to_string()];
    assert!(!is_symmetric_static_web3_surface(
        "new-defi-dex.example",
        "https://new-defi-dex.example/",
        true,
        0.0,
        200,
        200,
        &base_a.external_scripts,
        &base_a.external_scripts,
        &hard_sigs,
    ));

    // 4. End-to-end miner + validator consensus: unlisted symmetric Permit2 site stays clean,
    //    while geo-cloaked Permit2 site flags cloaked_malicious.
    let dir = temp_dir_path("vantage_sym_unlisted");
    let db_path = dir.join("sym.db");
    init_db(&db_path).unwrap();

    let sym_html_srv = defi_html.to_string();
    let sym_app = axum::Router::new().route(
        "/",
        axum::routing::get(move || {
            let h = sym_html_srv.clone();
            async move { axum::response::Html(h) }
        }),
    );
    let (sym_port, sym_h) = spawn_test_server(sym_app).await;

    let clk_clean = clean_html.to_string();
    let clk_drainer = defi_html.to_string();
    let clk_app = axum::Router::new().route(
        "/",
        axum::routing::get(move |headers: axum::http::HeaderMap| {
            let clean = clk_clean.clone();
            let drainer = clk_drainer.clone();
            async move {
                let is_us = headers
                    .get("x-vantage-region")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|s| s.eq_ignore_ascii_case("US-DC"))
                    || headers
                        .get("accept-language")
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|s| s.starts_with("en-US"));
                axum::response::Html(if is_us { clean } else { drainer })
            }
        }),
    );
    let (clk_port, clk_h) = spawn_test_server(clk_app).await;

    let kp = Arc::new(HybridKeypair::from_seed([0x61u8; 32]));
    let m_cfg = MinerConfig {
        uid: 1,
        region: "APAC-ID".to_string(),
        asn: "AS7713".to_string(),
        asn_tier: "residential".to_string(),
        ip_prefix_hash: "pref_sym_1".to_string(),
        keypair: Some(kp.clone()),
        hotkey: Some(kp.ed25519_hotkey()),
        allow_loopback_ports: vec![sym_port, clk_port],
        // Local lab: loopback canary simulates geo-cloaking by region header.
        canary_test_hook: true,
        allow_open: true,
        witness_secret: Some(b"wit-sym".to_vec()),
        ..MinerConfig::default()
    };
    let (m_port, m_h) = spawn_test_server(miner_router(m_cfg)).await;
    let m_ep = format!("http://127.0.0.1:{m_port}");

    // Verify gateway /v1/scan (single-host live_probe=true) treats unlisted symmetric DeFi as clean
    let gw_cfg = GatewayConfig {
        db_path,
        allow_loopback_ports: vec![sym_port, clk_port],
        ..GatewayConfig::default()
    };
    let (gw_port, gw_h) = spawn_test_server(gateway_router(gw_cfg)).await;
    let client = Client::new();

    let sym_scan: Value = client
        .post(format!("http://127.0.0.1:{gw_port}/v1/scan"))
        .json(&json!({
            "url": format!("http://127.0.0.1:{sym_port}/"),
            "target_region": "APAC-ID",
            "live_probe": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sym_scan["is_cloaked"], false);
    assert_eq!(sym_scan["status_class"], "clean");
    assert_eq!(sym_scan["cloaking_delta"], 0.0);
    assert!(
        sym_scan["diff"]["regional_vantage"]["detected_web3_surface"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v == "Permit2"))
    );

    let clk_scan: Value = client
        .post(format!("http://127.0.0.1:{gw_port}/v1/scan"))
        .json(&json!({
            "url": format!("http://127.0.0.1:{clk_port}/"),
            "target_region": "APAC-ID",
            "live_probe": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(clk_scan["is_cloaked"], true);
    assert_eq!(clk_scan["status_class"], "cloaked_malicious");
    assert!(clk_scan["drainer_signals"]
        .as_array()
        .is_some_and(|a| a.iter().any(|v| v == "Permit2")));

    let mut val = BaseValidator::new("live_probe", 600.0, None, None, true);
    val.allow_unverified_geo = true;
    val.miner_hotkeys.insert(1, kp.ed25519_hotkey());
    val.miner_hybrid_pubkeys.insert(1, kp.public_key());
    val.verified_regions.insert(1, "APAC-ID".to_string());

    let mut syn_sym = val.build_challenge(
        &format!("http://127.0.0.1:{sym_port}/"),
        "APAC-ID",
        "tier1_fast",
        Some("live_probe"),
        None,
        None,
    );
    syn_sym.payload = json!({"baseline_html": defi_html, "baseline_status": 200});
    let resps_sym = query_http_miners_async(
        &syn_sym,
        std::slice::from_ref(&m_ep),
        Some(&[1]),
        Some(10.0),
    )
    .await;
    assert_eq!(resps_sym.len(), 1);
    let resp_sym = &resps_sym[0].1;
    assert_eq!(resp_sym.status_class, "clean");
    assert_eq!(resp_sym.cloaking_delta, 0.0);
    assert!(resp_sym.result["detected_web3_surface"]
        .as_array()
        .is_some_and(|a| a.iter().any(|v| v == "Permit2")));

    // Geo-cloaked challenge: US-DC baseline is clean_html, regional fetch returns defi_html
    let syn_clk = val.build_challenge(
        &format!("http://127.0.0.1:{sym_port}/"),
        "APAC-ID",
        "tier1_fast",
        Some("live_probe"),
        Some(clean_html.to_string()),
        Some(200),
    );
    let resps_clk = query_http_miners_async(
        &syn_clk,
        std::slice::from_ref(&m_ep),
        Some(&[1]),
        Some(10.0),
    )
    .await;
    assert_eq!(resps_clk.len(), 1);
    let resp_clk = &resps_clk[0].1;
    assert_eq!(resp_clk.status_class, "cloaked_malicious");
    assert!(resp_clk.cloaking_delta >= 0.5);
    assert!(resp_clk.drainer_signals.iter().any(|s| s == "Permit2"));
    // Also verify RTT attestation uses measured latency rather than a hardcoded 12.0 placeholder
    let rtt_ms = resp_clk.result["rtt_attestation"]["observed_rtt_ms"]
        .as_f64()
        .unwrap();
    assert!(rtt_ms > 0.0 && rtt_ms != 12.0);

    gw_h.abort();
    m_h.abort();
    clk_h.abort();
    sym_h.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_rust_self_service_demo_key_issuance_and_strict_auth() {
    use rusqlite::Connection;
    use vantage_core::protocol::sha256_hex;

    let dir = std::env::temp_dir().join(format!("vantage_keys_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("gw.db");

    let cfg = GatewayConfig {
        db_path: db_path.clone(),
        require_api_key: true,
        api_keys: Vec::new(),
        ..Default::default()
    };
    let app = gateway_router(cfg);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let gw_h = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let client = reqwest::Client::new();
    let base = format!("http://127.0.0.1:{port}");

    // 1. Fail-closed 503 when require_api_key=true and neither allowlist nor issued keys exist
    let pre_res = client
        .post(format!("{base}/v1/scan"))
        .json(&json!({"url": "https://docs.example.org/"}))
        .send()
        .await
        .unwrap();
    assert_eq!(pre_res.status(), 503);

    // 2. Issue demo key via POST /v1/keys
    let issue_res = client
        .post(format!("{base}/v1/keys"))
        .json(&json!({"label": "Rust Swap App"}))
        .send()
        .await
        .unwrap();
    assert_eq!(issue_res.status(), 200);
    let issued: Value = issue_res.json().await.unwrap();
    let raw_key = issued["api_key"].as_str().unwrap().to_string();
    assert!(raw_key.starts_with("vtk_demo_"));
    assert_eq!(raw_key.len(), "vtk_demo_".len() + 24);
    assert_eq!(issued["key_label"], "Rust Swap App");
    assert_eq!(issued["credits"], 1000);
    assert_eq!(issued["auth_mode"], "issued_demo_key");
    assert_eq!(issued["billing_note"], "demo_metering_not_billing");

    // 3. Only SHA-256 hash stored in SQLite
    let expected_hash = sha256_hex(raw_key.as_bytes());
    let conn = Connection::open(&db_path).unwrap();
    let row: (String, i64, i64, i64) = conn
        .query_row(
            "SELECT key_label, credits_limit, credits_used, is_issued FROM api_metering WHERE api_key_hash = ?1",
            rusqlite::params![&expected_hash],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    drop(conn);
    assert_eq!(row, ("Rust Swap App".to_string(), 1000, 0, 1));

    // 4. Reject missing/unknown key with 401; accept issued key on /v1/scan and /v1/keys/me
    let unauth = client
        .post(format!("{base}/v1/scan"))
        .json(&json!({"url": "https://docs.example.org/"}))
        .header("X-API-Key", "wrong-key")
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);

    let scan_ok = client
        .post(format!("{base}/v1/scan"))
        .json(&json!({"url": "https://docs.example.org/", "target_region": "APAC-ID"}))
        .header("X-API-Key", &raw_key)
        .send()
        .await
        .unwrap();
    assert_eq!(scan_ok.status(), 200);
    let scan_body: Value = scan_ok.json().await.unwrap();
    assert_eq!(scan_body["metering"]["auth_mode"], "issued_demo_key");
    assert_eq!(scan_body["metering"]["credits_used"], 1);
    assert_eq!(scan_body["metering"]["credits_remaining"], 999);

    let me_ok = client
        .get(format!("{base}/v1/keys/me"))
        .header("X-API-Key", &raw_key)
        .send()
        .await
        .unwrap();
    assert_eq!(me_ok.status(), 200);
    let me_body: Value = me_ok.json().await.unwrap();
    assert_eq!(me_body["authenticated"], true);
    assert_eq!(me_body["credits_remaining"], 999);

    gw_h.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_gateway_merkle_latest_and_proof_match_python_vectors() {
    // A fresh instance must answer the readiness probe on /v1/merkle/latest with 200
    // before it has stored any scan.
    let dir = temp_dir_path("vantage_merkle");
    let cfg = GatewayConfig {
        db_path: dir.join("merkle.db"),
        ..Default::default()
    };
    let (port, handle) = spawn_test_server(gateway_router(cfg)).await;
    let client = Client::new();
    let base = format!("http://127.0.0.1:{port}");

    let resp = client
        .get(format!("{base}/v1/merkle/latest"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let latest: Value = resp.json().await.unwrap();
    assert_eq!(latest["leaf_count"], 0);
    assert!(latest["root"].is_null());
    assert_eq!(latest["registry_version"], "VantageThreatRegistry.v3");

    // Same records as api/threat_merkle.py vectors (epoch 7); root and calldata are pinned.
    let k = |d: &str| {
        format!(
            "0x{}",
            hex::encode(vantage_core::registry::keccak256(d.as_bytes()))
        )
    };
    let records = json!([
        {"domain": "a-drain.xyz", "presentation_commitment": k("a-drain.xyz"), "region": "APAC-ID", "verdict": 3},
        {"domain": "b-drain.xyz", "presentation_commitment": k("b-drain.xyz"), "region": "LATAM-BR", "verdict": 3},
        {"domain": "c-drain.xyz", "presentation_commitment": k("c-drain.xyz"), "region": "EU-DE", "verdict": 2}
    ]);
    let built: Value = client
        .post(format!("{base}/v1/merkle/proof"))
        .json(&json!({"epoch": 7, "records": records, "domain": "b-drain.xyz"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(built["verified"], true);
    assert_eq!(
        built["root"],
        "0x0c0df7c2140203c9d8f4b101362cdd6f1b5a22bbc82de4970942eac97ea91450"
    );
    assert_eq!(built["leaf_count"], 3);
    assert!(built["verify_threat_calldata"]
        .as_str()
        .unwrap()
        .starts_with("0x98c6f7d9"));

    let verify = |verdict: u8| {
        json!({
            "epoch": 7,
            "root": built["root"],
            "proof": built["proof"],
            "domain": "b-drain.xyz",
            "presentation_commitment": k("b-drain.xyz"),
            "region": "LATAM-BR",
            "verdict": verdict
        })
    };
    let ok: Value = client
        .post(format!("{base}/v1/merkle/proof"))
        .json(&verify(3))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ok["verified"], true);
    let tampered: Value = client
        .post(format!("{base}/v1/merkle/proof"))
        .json(&verify(1))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tampered["verified"], false);

    for (body, want) in [
        (json!({"epoch": 0}), 422u16),
        (json!({"epoch": 7}), 404),
        (
            json!({"epoch": 7, "records": [records[0].clone(), records[0].clone()]}),
            422,
        ),
        (json!({"epoch": 7, "root": built["root"], "proof": []}), 422),
    ] {
        let status = client
            .post(format!("{base}/v1/merkle/proof"))
            .json(&body)
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(status.as_u16(), want, "body {body}");
    }

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn gateway_flags_non_cloaked_phishing_lures_and_exposes_structural_dom_hash() {
    use axum::response::Html;
    use axum::routing::get;

    let app_mock = axum::Router::new().route(
        "/moonpay-lure",
        get(|| async {
            Html(
                "<!doctype html><html><head><title>Moonpay Login</title></head><body><p>Sign in to Moonpay</p></body></html>",
            )
        }),
    );
    let (mock_port, mock_handle) = spawn_test_server(app_mock).await;

    let dir = temp_dir_path("phishing_scan");
    let cfg = GatewayConfig {
        db_path: dir.join("gw.db"),
        allow_loopback_ports: vec![mock_port],
        ..Default::default()
    };
    let (gw_port, gw_handle) = spawn_test_server(gateway_router(cfg)).await;

    let client = Client::new();
    let base = format!("http://127.0.0.1:{gw_port}");

    // 1. Simulated scan (non-live) on typosquat domain exodue.com -> phishing_risk, is_cloaked=false, structural_dom_hash exposed
    let typo_res: Value = client
        .post(format!("{base}/v1/scan"))
        .json(&json!({
            "url": "https://exodue.com/",
            "target_region": "APAC-ID",
            "live_probe": false
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(typo_res["is_cloaked"], false);
    assert_eq!(typo_res["status_class"], "phishing_risk");
    assert!(typo_res["risk_score"].as_f64().unwrap() >= 0.70);
    assert!(typo_res["drainer_signals"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s == "typosquat:exodus"));
    assert!(typo_res["diff"]["baseline_us_dc"]["structural_dom_hash"]
        .as_str()
        .is_some_and(|s| s.len() == 64));
    assert!(typo_res["diff"]["regional_vantage"]["structural_dom_hash"]
        .as_str()
        .is_some_and(|s| s.len() == 64));

    // 2. Live probe against local HTTP mock verifies structural_dom_hash + non-cloaked brand impersonation
    let live_phish: Value = client
        .post(format!("{base}/v1/scan"))
        .json(&json!({
            "url": format!("http://127.0.0.1:{mock_port}/moonpay-lure"),
            "target_region": "APAC-SG",
            "live_probe": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(live_phish["is_cloaked"], false);
    assert_eq!(live_phish["status_class"], "phishing_risk");
    assert!(live_phish["risk_score"].as_f64().unwrap() >= 0.70);
    assert!(live_phish["drainer_signals"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s == "brand_impersonation:moonpay"));
    assert_eq!(
        live_phish["diff"]["baseline_us_dc"]["structural_dom_hash"],
        live_phish["diff"]["regional_vantage"]["structural_dom_hash"]
    );

    // 3. GET /v1/check blocks URL-level phishing lures immediately
    let chk_gsites: Value = client
        .get(format!(
            "{base}/v1/check?url=https://sites.google.com/view/yp9aoek7/ledger-%25e8%25b4%25a8%25e6%258a%25bceth&region=APAC-ID"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(chk_gsites["blocked"], true);
    assert_eq!(chk_gsites["verdict"], "BLOCKED_PHISHING_RISK");

    let chk_uni: Value = client
        .get(format!(
            "{base}/v1/check?url=https://app.uniswap.org/&region=APAC-ID"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(chk_uni["blocked"], false);

    mock_handle.abort();
    gw_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Public scans in Bittensor mode: the gateway signs `btauth/1` with its own hotkey, reaches one
/// miner directly and one through the CGNAT relay, and only trusts replies signed by the bound
/// sr25519 hotkeys.
#[tokio::test]
async fn test_public_scan_is_opened_by_btauth_and_relayed_miners() {
    use vantage_core::btauth::Sr25519Signer;
    use vantage_services::gateway::resolve_miner_bindings;
    use vantage_services::relay::{relay_router, run_relay_worker_once, RelayConfig};

    let dir = temp_dir_path("vantage_btauth_scan");
    let state_path = dir.join("validator_state.json");
    let gateway_key = Arc::new(Sr25519Signer::from_seed(&[0x21; 32]).unwrap());
    let stranger_key = Arc::new(Sr25519Signer::from_seed(&[0x22; 32]).unwrap());
    let direct_key = Arc::new(Sr25519Signer::from_seed(&[0x23; 32]).unwrap());
    let home_key = Arc::new(Sr25519Signer::from_seed(&[0x24; 32]).unwrap());
    let allowed = BTreeSet::from([gateway_key.ss58().to_string()]);

    let (site_port, site_handle) =
        spawn_test_server(canary_router_legacy(Some("bsec".to_string()))).await;
    let miner_cfg = |uid: i64, key: &Arc<Sr25519Signer>| MinerConfig {
        uid,
        region: "APAC-ID".to_string(),
        asn: "AS7713".to_string(),
        asn_tier: "residential".to_string(),
        ip_prefix_hash: format!("p{uid}"),
        sr25519_signer: Some(key.clone()),
        require_btauth: true,
        allowed_hotkeys: Some(allowed.clone()),
        allow_loopback_ports: vec![site_port],
        canary_test_hook: true,
        ..Default::default()
    };
    let (miner_port, miner_handle) = spawn_test_server(miner_router(MinerConfig {
        asn: "AS24940".to_string(),
        asn_tier: "datacenter".to_string(),
        ..miner_cfg(6, &direct_key)
    }))
    .await;
    let (relay_port, relay_handle) = spawn_test_server(relay_router(RelayConfig {
        allow_open: false,
        validator_allowed_hotkeys: Some(allowed.clone()),
        // The home miner is in no list: the relay knows it from the metagraph roster alone.
        miner_roster_path: Some(state_path.clone()),
        ..Default::default()
    }))
    .await;
    let relay_url = format!("http://127.0.0.1:{relay_port}");
    let home_cfg = miner_cfg(4, &home_key);
    let worker_url = relay_url.clone();
    let worker_handle = tokio::spawn(async move {
        let client = Client::new();
        loop {
            let _ = run_relay_worker_once(&client, &home_cfg, &worker_url, 200, None).await;
        }
    });

    std::fs::create_dir_all(&dir).unwrap();
    let snapshot = |ip: &str| {
        json!({"network_witness": {
            "external_witness_egress_ip": ip,
            "dns_answers": [],
            "egress_verified_signed": false,
            "egress_binding_basis": "validator_external_witness_ip",
        }})
    };
    std::fs::write(
        &state_path,
        json!({
            "weights": {"4": 0.5, "6": 0.5},
            "ema_scores": {"4": 0.5, "6": 0.5},
            "uid_hotkeys": {"4": home_key.ss58(), "6": direct_key.ss58()},
            "region_claim_status": {"4": "egress_verified", "6": "egress_verified"},
            "miners_snapshot": {
                "4": snapshot("180.240.0.1"),
                "6": snapshot("1.1.1.1"),
            },
        })
        .to_string(),
    )
    .unwrap();

    let bindings = json!([
        {"uid": 4, "endpoint": format!("relay+{relay_url}"), "hotkey": home_key.ss58()},
        {"uid": 6, "endpoint": format!("http://127.0.0.1:{miner_port}"), "hotkey": direct_key.ss58()},
    ])
    .to_string();
    let scan =
        |name: &str, key: &Arc<Sr25519Signer>, bindings: String, scans: Vec<&'static str>| {
            let (miner_bindings, errors) = resolve_miner_bindings(&[], Some(&bindings));
            assert!(errors.is_empty(), "{errors:?}");
            let cfg = GatewayConfig {
                db_path: dir.join(format!("{name}.db")),
                validator_state_path: Some(state_path.clone()),
                miner_bindings,
                caller_sr25519: Some(key.clone()),
                miner_scans_per_min: 1,
                allow_loopback_ports: vec![site_port],
                disable_synthetic_fallback: true,
                ..Default::default()
            };
            async move {
                let (port, handle) = spawn_test_server(gateway_router(cfg)).await;
                let mut out = Vec::new();
                for region in scans {
                    let res: Value = Client::new()
                        .post(format!("http://127.0.0.1:{port}/v1/scan"))
                        .json(&json!({
                            "url": format!("http://127.0.0.1:{site_port}/"),
                            "target_region": region,
                            "live_probe": true
                        }))
                        .send()
                        .await
                        .unwrap()
                        .json()
                        .await
                        .unwrap();
                    out.push(res);
                }
                handle.abort();
                out
            }
        };

    let res = scan(
        "ok",
        &gateway_key,
        bindings.clone(),
        vec!["APAC-ID", "EU-DE"],
    )
    .await;
    assert_eq!(
        res[0]["execution_mode"], "validator_consensus",
        "{}",
        res[0]
    );
    assert_eq!(res[0]["miner_observations_count"], 2);
    assert_eq!(res[0]["consensus_slash24_count"], 2);
    assert_eq!(res[0]["is_cloaked"], true);
    assert_eq!(
        res[0]["diff"]["regional_vantage"]["opened_from_home_network"],
        true
    );
    // The shared budget (one scan a minute here) is spent: answered alone, and labelled so.
    assert_eq!(res[1]["execution_mode"], "single_host_canary");
    assert_eq!(res[1]["consensus_slash24_count"], 0);

    // Miners and the relay refuse a caller hotkey they do not allow.
    let res = scan("stranger", &stranger_key, bindings.clone(), vec!["APAC-ID"]).await;
    assert_eq!(res[0]["execution_mode"], "single_host_canary");

    // A reply signed by another hotkey than the bound one does not count.
    let swapped = bindings.replace(home_key.ss58(), stranger_key.ss58());
    let res = scan("swapped", &gateway_key, swapped, vec!["APAC-ID"]).await;
    assert_eq!(res[0]["miner_observations_count"], 1);
    assert_eq!(res[0]["consensus_slash24_count"], 1);
    // Only the cloud miner is left, and that alone never confirms a quiet page.
    assert_eq!(
        res[0]["diff"]["regional_vantage"]["opened_from_home_network"],
        false
    );

    worker_handle.abort();
    relay_handle.abort();
    miner_handle.abort();
    site_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_relay_bindings_share_a_url_but_need_an_ss58_hotkey() {
    use vantage_core::btauth::Sr25519Signer;
    use vantage_services::gateway::resolve_miner_bindings;
    let a = Sr25519Signer::from_seed(&[1; 32]).unwrap();
    let b = Sr25519Signer::from_seed(&[2; 32]).unwrap();
    let raw = [
        format!("4|{}@relay+https://relay.example", a.ss58()),
        format!("5|{}@relay+https://relay.example/", b.ss58()),
        "7@relay+https://relay.example".to_string(),
    ];
    let (bindings, errors) = resolve_miner_bindings(&raw, None);
    assert_eq!(bindings.iter().map(|b| b.uid).collect::<Vec<_>>(), [4, 5]);
    assert!(bindings
        .iter()
        .all(|b| b.endpoint == "relay+https://relay.example"));
    assert_eq!(errors.len(), 1);
    let cfg = GatewayConfig {
        miner_bindings: bindings,
        ..Default::default()
    };
    assert_eq!(cfg.effective_miner_bindings().0.len(), 2);
}
