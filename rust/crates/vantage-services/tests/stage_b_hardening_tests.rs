//! Stage B protocol hardening (Rust parity with `tests/unit/security/test_stage_b_protocol_hardening.py`
//! and `tests/unit/core/test_asymmetric_consensus_integration.py`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Arc;

use chrono::Utc;
use reqwest::Client;
use serde_json::{json, Value};
use tokio::net::TcpListener;

use vantage_core::geo_rtt::{lookup_anchor_coord, RttAttestation};
use vantage_core::pqc::HybridKeypair;
use vantage_core::protocol::{
    canonical_request_payload, compute_evidence_hash, hmac_sha256_hex, payload_digest,
    sign_synapse_hybrid, VantageProbeSynapse, HDR_HOTKEY, HDR_NONCE, HDR_RECEIVER, HDR_SIGNATURE,
    HDR_TIMESTAMP,
};
use vantage_core::reward::{
    compute_epoch_weights, compute_speed_score, normalize_weights, score_response,
    MinerObservation, WEIGHTS_POWER,
};
use vantage_services::canary::{
    canary_router_with_registry, new_slug, per_miner_canary_url, CanaryRegistry,
};
use vantage_services::egress_witness::canonical_rtt_attestation_bytes;
use vantage_services::miner::{
    cheat_schedule_hit, handle_synapse, miner_router, parse_cheat_fraction, MinerConfig,
};
use vantage_services::validator::{
    canary_beacon_token, query_http_miners_per_miner, BaseValidator, MinerDispatch, MAX_LAST_PROBED,
};

const CLEAN_HTML: &str =
    "<html><head><title>Docs</title></head><body><p>Official documentation.</p></body></html>";

async fn spawn(app: axum::Router) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let svc = app.into_make_service_with_connect_info::<SocketAddr>();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, svc).await;
    });
    (port, handle)
}

fn miner_cfg(uid: i64, kp: &Arc<HybridKeypair>, allowed: &BTreeSet<String>) -> MinerConfig {
    MinerConfig {
        uid,
        region: "APAC-ID".to_string(),
        keypair: Some(kp.clone()),
        hotkey: Some(kp.ed25519_hotkey()),
        allow_open: false,
        allowed_hotkeys: Some(allowed.clone()),
        ..Default::default()
    }
}

fn fixture(syn: &mut VantageProbeSynapse, html: &str) {
    syn.payload = json!({"html": html, "status_code": 200});
}

#[tokio::test]
async fn test_wrong_receiver_rejected() {
    let val_kp = HybridKeypair::from_seed([0x31u8; 32]);
    let kp_a = Arc::new(HybridKeypair::from_seed([0x41u8; 32]));
    let kp_b = Arc::new(HybridKeypair::from_seed([0x42u8; 32]));
    let mut allowed = BTreeSet::new();
    allowed.insert(val_kp.ed25519_hotkey());
    let (pa, ha) = spawn(miner_router(miner_cfg(1, &kp_a, &allowed))).await;
    let (pb, hb) = spawn(miner_router(miner_cfg(2, &kp_b, &allowed))).await;
    let ep_a = format!("http://127.0.0.1:{pa}");
    let ep_b = format!("http://127.0.0.1:{pb}");

    let mut val = BaseValidator::new("live_probe", 0.0, None, None, true);
    let mut syn = val.build_challenge_for(
        "https://docs.example/claim",
        "APAC-ID",
        "tier2_browser",
        Some("live_probe"),
        None,
        None,
        Some(1),
        Some(&kp_a.ed25519_hotkey()),
    );
    fixture(&mut syn, CLEAN_HTML);

    // Signed for Miner A (receiver = A) but delivered to Miner B: B rejects the relay.
    let relayed = query_http_miners_per_miner(
        &[MinerDispatch {
            endpoint: ep_b.clone(),
            synapse: syn.clone(),
            expected_uid: None,
            receiver_hotkey: Some(kp_a.ed25519_hotkey()),
        }],
        Some(5.0),
        Some(&val_kp),
        None,
        None,
    )
    .await;
    assert!(
        relayed.is_empty(),
        "Miner B must reject a request signed for Miner A"
    );

    // Rewriting the receiver header breaks the signature (the receiver is signed).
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
        &val_kp.ed25519_hotkey(),
        ts,
        &pd,
        &kp_a.ed25519_hotkey(),
    );
    let sig = val_kp.sign_raw_ed25519_hex(&msg);
    let forged = Client::new()
        .post(format!("{ep_b}/probe"))
        .header(HDR_HOTKEY, val_kp.ed25519_hotkey())
        .header(HDR_SIGNATURE, &sig)
        .header(HDR_TIMESTAMP, ts.to_string())
        .header(HDR_NONCE, &syn.nonce)
        .header(HDR_RECEIVER, kp_b.ed25519_hotkey())
        .json(&syn)
        .send()
        .await
        .unwrap();
    assert_eq!(forged.status(), 401);
    let body: Value = Client::new()
        .post(format!("{ep_b}/probe"))
        .header(HDR_HOTKEY, val_kp.ed25519_hotkey())
        .header(HDR_SIGNATURE, &sig)
        .header(HDR_TIMESTAMP, ts.to_string())
        .header(HDR_NONCE, &syn.nonce)
        .header(HDR_RECEIVER, kp_a.ed25519_hotkey())
        .json(&syn)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(body["detail"]
        .as_str()
        .unwrap_or("")
        .contains("different receiver"));

    // The genuine addressee accepts it.
    let ok = query_http_miners_per_miner(
        &[MinerDispatch {
            endpoint: ep_a.clone(),
            synapse: syn.clone(),
            expected_uid: Some(1),
            receiver_hotkey: Some(kp_a.ed25519_hotkey()),
        }],
        Some(5.0),
        Some(&val_kp),
        None,
        None,
    )
    .await;
    assert_eq!(ok.len(), 1);
    assert_eq!(ok[0].1.miner_uid, Some(1));

    // Receiver is part of the canonical signed payload.
    let a = canonical_request_payload("t", "x", "u", "r", "p", "n", 1, "c", 1, "d", "A");
    let b = canonical_request_payload("t", "x", "u", "r", "p", "n", 1, "c", 1, "d", "B");
    assert_ne!(a, b);
    let parsed: Value = serde_json::from_slice(&a).unwrap();
    assert_eq!(parsed["receiver_hotkey"], "A");

    ha.abort();
    hb.abort();
}

#[tokio::test]
async fn test_answer_from_other_miner_nonce_rejected() {
    let secret = "copy-beacon-secret";
    let kp_a = Arc::new(HybridKeypair::from_seed([0x61u8; 32]));
    let kp_b = Arc::new(HybridKeypair::from_seed([0x62u8; 32]));
    let hk_a = kp_a.ed25519_hotkey();
    let hk_b = kp_b.ed25519_hotkey();
    let mut val = BaseValidator::new("live_probe", 0.0, None, None, true);
    val.observe_uid_hotkey(1, &hk_a);
    val.observe_uid_hotkey(2, &hk_b);

    let mut chal_a = val.build_challenge_for(
        "https://canary.example/a",
        "APAC-ID",
        "tier2_browser",
        Some("canary"),
        None,
        None,
        Some(1),
        Some(&hk_a),
    );
    let mut chal_b = val.build_challenge_for(
        "https://canary.example/b",
        "APAC-ID",
        "tier2_browser",
        Some("canary"),
        None,
        None,
        Some(2),
        Some(&hk_b),
    );
    assert_ne!(chal_a.nonce, chal_b.nonce);
    assert_ne!(chal_a.task_id, chal_b.task_id);
    assert_eq!(chal_a.nonce.len(), 32);

    let tok_a = canary_beacon_token(&chal_a.nonce, "APAC-ID", Some(&hk_a), secret);
    let html_a = format!(
        r#"<html><head><meta name="vantage-beacon" content="{tok_a}"></head><body>Canary</body></html>"#
    );
    fixture(&mut chal_a, &html_a);
    let cfg_a = MinerConfig {
        uid: 1,
        region: "APAC-ID".to_string(),
        keypair: Some(kp_a.clone()),
        hotkey: Some(hk_a.clone()),
        ..Default::default()
    };
    let cfg_b = MinerConfig {
        uid: 2,
        region: "APAC-ID".to_string(),
        keypair: Some(kp_b.clone()),
        hotkey: Some(hk_b.clone()),
        ..Default::default()
    };
    let resp_a = handle_synapse(&cfg_a, chal_a.clone()).await;
    assert_eq!(resp_a.result["beacon_token"], tok_a);
    assert!(val.verify_canary_witness(1, &resp_a, secret));

    // (1) B forwards A's response verbatim.
    assert!(!val.verify_response_with_identity(&resp_a, Some(2), Some(&hk_b), None, None));

    // (2) B re-stamps A's (task_id, nonce) answer with its own UID and signature.
    let mut restamped = resp_a.clone();
    restamped.miner_uid = Some(2);
    restamped.signer_hotkey = Some(hk_b.clone());
    restamped.evidence_hash = Some(compute_evidence_hash(&restamped));
    sign_synapse_hybrid(&mut restamped, &kp_b).unwrap();
    assert!(!val.verify_response_with_identity(&restamped, Some(2), Some(&hk_b), None, None));
    assert!(!val.verify_canary_witness(2, &restamped, secret));

    // (3) B answers its OWN challenge but pastes A's evidence_html / dom_hash / beacon_token.
    fixture(&mut chal_b, &html_a);
    let copied = handle_synapse(&cfg_b, chal_b.clone()).await;
    assert_eq!(copied.result["beacon_token"], tok_a);
    assert!(val.verify_response_with_identity(&copied, Some(2), Some(&hk_b), None, None));
    assert!(!val.verify_canary_witness(2, &copied, secret));
    assert_ne!(
        tok_a,
        canary_beacon_token(&chal_b.nonce, "APAC-ID", Some(&hk_b), secret)
    );

    // (4) B pastes A's evidence_hash onto its own answer.
    let mut pasted = copied.clone();
    pasted.evidence_hash = resp_a.evidence_hash.clone();
    assert!(!val.verify_response_with_identity(&pasted, Some(2), Some(&hk_b), None, None));

    // The fabricated canary claim latches B at the canary reset.
    assert!(val.record_canary_failure(2, Some(&copied)));
    assert!(val.fabrication_penalized_uids().contains(&2));
}

#[tokio::test]
async fn test_new_hotkey_on_uid_resets_score() {
    let dir = std::env::temp_dir().join(format!("vantage_stage_b_{}", uuid::Uuid::new_v4()));
    let state_path = dir.join("validator_state.json");
    let kp_old = Arc::new(HybridKeypair::from_seed([0x71u8; 32]));
    let kp_new = Arc::new(HybridKeypair::from_seed([0x72u8; 32]));

    let mut val = BaseValidator::new("live_probe", 0.0, Some(state_path.clone()), None, false);
    assert!(!val.observe_uid_hotkey(1, &kp_old.ed25519_hotkey()));
    val.verified_regions.insert(1, "APAC-ID".to_string());
    val.region_claim_status
        .insert(1, "canary_beacon_passed".to_string());
    val.ema_scores.insert(1, 0.8);
    val.ema_scores.insert(2, 0.6);
    val.observed_prefixes.insert(1, "pref_1".to_string());
    val.save_state();

    // Persisted and reloaded: the uid -> hotkey binding survives a restart.
    let reloaded = BaseValidator::new("live_probe", 0.0, Some(state_path.clone()), None, false);
    assert_eq!(
        reloaded.miner_hotkeys.get(&1),
        Some(&kp_old.ed25519_hotkey())
    );

    // A new hotkey takes UID 1: EMA AND verified region are reset immediately.
    assert!(val.observe_uid_hotkey(1, &kp_new.ed25519_hotkey()));
    assert!(!val.ema_scores.contains_key(&1));
    assert!(!val.verified_regions.contains_key(&1));
    assert!(!val.region_claim_status.contains_key(&1));
    assert!(!val.observed_prefixes.contains_key(&1));
    assert_eq!(val.ema_scores.get(&2), Some(&0.6));
    assert_eq!(val.miner_hotkeys.get(&1), Some(&kp_new.ed25519_hotkey()));

    // Through scoring: the rotated hotkey earns from zero, with no inherited geo trust.
    let mut syn = val.build_challenge_for(
        "https://docs.example/claim",
        "APAC-ID",
        "tier2_browser",
        Some("live_probe"),
        None,
        None,
        Some(1),
        Some(&kp_new.ed25519_hotkey()),
    );
    fixture(&mut syn, CLEAN_HTML);
    let cfg = MinerConfig {
        uid: 1,
        region: "APAC-ID".to_string(),
        keypair: Some(kp_new.clone()),
        hotkey: Some(kp_new.ed25519_hotkey()),
        ..Default::default()
    };
    let resp = handle_synapse(&cfg, syn).await;
    val.evaluate_step(
        &[resp],
        Some(&[1]),
        Some(&[1, 2]),
        Some(&[900.0]),
        &BTreeSet::new(),
    );
    assert_eq!(val.ema_scores.get(&1).copied().unwrap_or(0.0), 0.0);
    assert!(!val.verified_regions.contains_key(&1));

    // Same hotkey again is a no-op.
    assert!(!val.observe_uid_hotkey(1, &kp_new.ed25519_hotkey()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_fake_latency_ignored() {
    let mut val = BaseValidator::new("live_probe", 0.0, None, Some(b"sec".to_vec()), false);
    val.verified_regions.insert(1, "APAC-ID".to_string());
    let cfg = MinerConfig {
        uid: 1,
        region: "APAC-ID".to_string(),
        hmac_secret: Some(b"sec".to_vec()),
        ..Default::default()
    };
    let mut syn = val.build_challenge_for(
        "https://docs.example/claim",
        "APAC-ID",
        "tier2_browser",
        Some("live_probe"),
        None,
        None,
        Some(1),
        None,
    );
    fixture(&mut syn, CLEAN_HTML);
    let mut resp = handle_synapse(&cfg, syn).await;
    resp.latency_ms = Some(1.0); // the miner claims 1 ms

    let observed = val.default_scorer(&resp, Some(1), Some(4500.0), true);
    assert_eq!(observed.latency_ms, 4500.0);

    let missing = val.default_scorer(&resp, Some(1), None, true);
    assert_eq!(missing.latency_ms, missing.max_latency_ms);
    assert_ne!(missing.latency_ms, 1.0);
    assert_eq!(
        compute_speed_score(missing.latency_ms, 800.0, missing.max_latency_ms),
        0.0
    );
    let fast = val.default_scorer(&resp, Some(1), Some(500.0), true);
    assert!(score_response(&missing, 1.0) < score_response(&fast, 1.0));
    assert!(score_response(&observed, 1.0) < score_response(&fast, 1.0));
}

#[test]
fn test_power_sharpens_against_sybils() {
    assert_eq!(WEIGHTS_POWER, 2.0);
    let honest = MinerObservation {
        uid: 1,
        correctness: 0.95,
        geo_score: 0.95,
        ip_prefix_hash: Some("p_honest".to_string()),
        dom_hash: Some("d".to_string()),
        ..Default::default()
    };
    for n in [2i64, 3, 5, 8] {
        let mut obs = vec![honest.clone()];
        for i in 0..n {
            obs.push(MinerObservation {
                uid: 100 + i,
                correctness: 0.95,
                geo_score: 0.95,
                ip_prefix_hash: Some("p_sybil".to_string()),
                dom_hash: Some("d".to_string()),
                ..Default::default()
            });
        }
        let w = compute_epoch_weights(&obs, None, 0.20).unwrap();
        let combined: f64 = (0..n).map(|i| w[&(100 + i)]).sum();
        assert!(
            combined < w[&1],
            "n={n} combined={combined} honest={}",
            w[&1]
        );
        let ratio = combined / w[&1];
        let expected = (n as f64).powf(1.0 - WEIGHTS_POWER);
        assert!((ratio - expected).abs() <= expected * 1e-3 + 1e-6);
    }
    let mut scores = BTreeMap::new();
    scores.insert(1, 0.8);
    for i in 0..4 {
        scores.insert(100 + i, 0.2);
    }
    let w2 = normalize_weights(&scores, 2.0).unwrap();
    let w15 = normalize_weights(&scores, 1.5).unwrap();
    let s2: f64 = (0..4).map(|i| w2[&(100 + i)]).sum();
    let s15: f64 = (0..4).map(|i| w15[&(100 + i)]).sum();
    assert!(s2 < s15);
}

#[test]
fn test_last_probed_is_lru_bounded_and_cheat_schedule() {
    let mut val = BaseValidator::new("live_probe", 0.0, None, None, false);
    for i in 0..(MAX_LAST_PROBED + 25) {
        val.last_probed
            .insert(format!("host-{i:06}.example"), i as f64);
    }
    assert!(val.can_probe_target("https://fresh.example/", 1e9));
    assert_eq!(val.last_probed.len(), MAX_LAST_PROBED);
    assert!(val.last_probed.contains_key("fresh.example"));
    assert!(!val.last_probed.contains_key("host-000000.example"));

    // Deterministic cheat schedule (parity with Python cheat_schedule_hit).
    let hits: Vec<bool> = (0..6).map(|i| cheat_schedule_hit(i, 0.5)).collect();
    assert_eq!(hits, vec![true, false, true, false, true, false]);
    assert!((0..10).all(|i| !cheat_schedule_hit(i, 0.0)));
    assert!((0..10).all(|i| cheat_schedule_hit(i, 1.0)));
    assert_eq!(parse_cheat_fraction("0.5"), Ok(0.5));
    assert!(parse_cheat_fraction("1.5").is_err());
    assert!(parse_cheat_fraction("abc").is_err());
}

#[tokio::test]
async fn test_cheater_miner_fraction_05_gets_zero_with_headerless_canary() {
    let secret = "rs-cheater-beacon";
    let registry = CanaryRegistry::default();
    let (canary_port, ch) = spawn(canary_router_with_registry(
        Some(secret.to_string()),
        registry.clone(),
    ))
    .await;
    let val_kp = HybridKeypair::from_seed([0x11u8; 32]);
    let mut allowed = BTreeSet::new();
    allowed.insert(val_kp.ed25519_hotkey());
    let kp_h = Arc::new(HybridKeypair::from_seed([0x21u8; 32]));
    let kp_c = Arc::new(HybridKeypair::from_seed([0x22u8; 32]));
    let mut cfg_h = miner_cfg(1, &kp_h, &allowed);
    cfg_h.allow_loopback_ports = vec![canary_port];
    cfg_h.cheat_fraction = 0.0;
    let mut cfg_c = miner_cfg(2, &kp_c, &allowed);
    cfg_c.allow_loopback_ports = vec![canary_port];
    cfg_c.cheat_fraction = 0.5;
    cfg_c.ip_prefix_hash = "pref_cheater".to_string();
    let (ph, hh) = spawn(miner_router(cfg_h)).await;
    let (pc, hc) = spawn(miner_router(cfg_c)).await;
    let eps = [
        (
            1i64,
            format!("http://127.0.0.1:{ph}"),
            kp_h.ed25519_hotkey(),
        ),
        (
            2i64,
            format!("http://127.0.0.1:{pc}"),
            kp_c.ed25519_hotkey(),
        ),
    ];

    let mut val = BaseValidator::new("live_probe", 0.0, None, None, false);
    for (uid, _, hk) in &eps {
        val.observe_uid_hotkey(*uid, hk);
    }
    let mut cheater_ema = Vec::new();
    let mut weights = BTreeMap::new();
    for _round in 0..4 {
        let mut dispatches = Vec::new();
        for (uid, ep, hk) in &eps {
            let slug = new_slug();
            let syn = val.build_challenge_for(
                &per_miner_canary_url(
                    &format!("http://127.0.0.1:{canary_port}/permit2-kit"),
                    &slug,
                ),
                "APAC-ID",
                "tier2_browser",
                Some("canary"),
                None,
                None,
                Some(*uid),
                Some(hk),
            );
            registry.register(&slug, &syn.nonce, "APAC-ID", Some(hk), secret);
            dispatches.push(MinerDispatch {
                endpoint: ep.clone(),
                synapse: syn,
                expected_uid: Some(*uid),
                receiver_hotkey: Some(hk.clone()),
            });
        }
        let resps =
            query_http_miners_per_miner(&dispatches, Some(10.0), Some(&val_kp), None, None).await;
        assert_eq!(resps.len(), 2);
        let mut failed = BTreeSet::new();
        let mut syns = Vec::new();
        let mut uids = Vec::new();
        let mut lats = Vec::new();
        for (idx, resp, lat) in resps {
            let uid = dispatches[idx].expected_uid.unwrap();
            if !val.verify_canary_witness(uid, &resp, secret) {
                failed.insert(uid);
                val.record_canary_failure(uid, Some(&resp));
            }
            syns.push(resp);
            uids.push(uid);
            lats.push(lat);
        }
        weights = val.evaluate_step(&syns, Some(&uids), Some(&[1, 2]), Some(&lats), &failed);
        cheater_ema.push(val.ema_scores.get(&2).copied().unwrap_or(0.0));
    }
    assert!(val.fabrication_penalized_uids().contains(&2));
    assert!(cheater_ema.windows(2).all(|w| w[1] <= w[0]));
    assert_eq!(*cheater_ema.last().unwrap(), 0.0);
    assert_eq!(weights.get(&2).copied().unwrap_or(0.0), 0.0);
    assert!(weights.get(&1).copied().unwrap_or(0.0) > 0.9);
    assert_eq!(
        val.verified_regions.get(&1).map(String::as_str),
        Some("APAC-ID")
    );
    ch.abort();
    hh.abort();
    hc.abort();
}

#[tokio::test]
async fn test_evaluate_step_verified_tlsn_whistleblower_overrides_clean_same_region_peers() {
    const KEY: &str = "02a48f57e87f9daa9022e81e42d45da68c3cd043c63dace7d3a97c0f2514db2001";
    let witness_secret = b"rs-rtt-witness-secret".to_vec();
    let drainer = "<html><head><title>Claim</title></head><body><script>const p='Permit2'; eth_sendTransaction({}); setApprovalForAll(true);</script></body></html>";
    let target = "https://claim.example/airdrop";

    async fn run(
        tlsn_ok: bool,
        witness_secret: &[u8],
        drainer: &str,
        target: &str,
    ) -> (BaseValidator, BTreeMap<i64, f64>) {
        let mut val = BaseValidator::new("live_probe", 0.0, None, None, false);
        val.witness_secret = Some(witness_secret.to_vec());
        val.tlsn_notary_keys = vec![KEY.to_string()];
        let plan: [(i64, &str, bool); 5] = [
            (1, "APAC-ID", true),
            (2, "APAC-ID", false),
            (3, "APAC-ID", false),
            (4, "APAC-ID", false),
            (5, "EU-DE", false),
        ];
        let mut resps = Vec::new();
        for (uid, region, whistle) in plan {
            let kp = Arc::new(HybridKeypair::from_seed([0x80u8 + uid as u8; 32]));
            val.observe_uid_hotkey(uid, &kp.ed25519_hotkey());
            val.verified_regions.insert(uid, region.to_string());
            let mut syn = val.build_challenge_for(
                target,
                region,
                "tier2_browser",
                Some("live_probe"),
                None,
                None,
                Some(uid),
                Some(&kp.ed25519_hotkey()),
            );
            let html = if whistle { drainer } else { CLEAN_HTML };
            fixture(&mut syn, html);
            let cfg = MinerConfig {
                uid,
                region: region.to_string(),
                keypair: Some(kp.clone()),
                hotkey: Some(kp.ed25519_hotkey()),
                ip_prefix_hash: format!("pref_{uid}"),
                ..Default::default()
            };
            let mut resp = handle_synapse(&cfg, syn).await;
            // Signed RTT attestation from the region's anchor (30 ms: inside the light cone).
            let att = RttAttestation {
                anchor_id: lookup_anchor_coord(region).unwrap().anchor_id,
                miner_uid: uid as u64,
                hotkey: Some(kp.ed25519_hotkey()),
                nonce: uuid::Uuid::new_v4().simple().to_string(),
                observed_rtt_ms: 30.0,
                measured_at_ms: Utc::now().timestamp_millis(),
                observed_ip: None,
            };
            let sig =
                hmac_sha256_hex(witness_secret, &canonical_rtt_attestation_bytes(&att)).unwrap();
            resp.result["rtt_attestation"] = json!(att);
            resp.result["rtt_signature"] = json!(sig);
            resp.evidence_hash = Some(compute_evidence_hash(&resp));
            sign_synapse_hybrid(&mut resp, &kp).unwrap();
            if whistle {
                assert_eq!(resp.status_class, "cloaked_malicious");
                resp.result["tlsn_witness"] = json!({"presentation_b64": "AAAA"});
                resp.evidence_hash = Some(compute_evidence_hash(&resp));
                sign_synapse_hybrid(&mut resp, &kp).unwrap();
                let verified = json!({
                    "verified": true,
                    "notary_public_key": KEY,
                    "server_name": "claim.example",
                    "connection_time_unix": Utc::now().timestamp() as u64,
                    "request_revealed": format!("GET /airdrop HTTP/1.1\r\nhost: claim.example\r\nx-vantage-nonce: {}\r\n\r\n", resp.nonce),
                    "response_head": "HTTP/1.1 200 OK\r\ncontent-type: text/html",
                    "response_body_redacted": false,
                    "response_body_sha256": vantage_core::protocol::sha256_hex(drainer.as_bytes()),
                });
                let key = format!("{}:{}", resp.task_id, uid);
                val.tlsn_verified.insert(
                    key,
                    if tlsn_ok {
                        Ok(verified)
                    } else {
                        Err("verification failed".to_string())
                    },
                );
            } else {
                assert_eq!(resp.status_class, "clean");
            }
            resps.push(resp);
        }
        let uids: Vec<i64> = (1..=5).collect();
        let w = val.evaluate_step(
            &resps,
            Some(&uids),
            Some(&uids),
            Some(&[900.0; 5]),
            &BTreeSet::new(),
        );
        (val, w)
    }

    let (val, w) = run(true, &witness_secret, drainer, target).await;
    let summary = val.runtime_metadata["asymmetric_consensus_last_step"].clone();
    assert_eq!(summary[0]["convicted_regions"], json!(["APAC-ID"]));
    assert_eq!(summary[0]["verified_witness_uids"], json!([1]));
    assert_eq!(summary[0]["slashed_liar_uids"], json!([2, 3, 4]));
    assert!(w[&1] > 0.0);
    for liar in [2i64, 3, 4] {
        assert_eq!(w[&liar], 0.0);
        assert!(val.miner_telemetry[&liar]
            .telemetry_flags
            .contains(&"asymmetric_consensus_slashed_liar".to_string()));
    }
    assert!(w[&5] > 0.0, "the EU-DE clean report is not slashed");
    assert!(w[&1] > w[&5]);

    // A forged witness never slashes honest clean peers.
    let (val_f, w_f) = run(false, &witness_secret, drainer, target).await;
    assert!(!val_f
        .runtime_metadata
        .contains_key("asymmetric_consensus_last_step"));
    assert_eq!(w_f[&1], 0.0);
    for uid in [2i64, 3, 4, 5] {
        assert!(w_f[&uid] > 0.0);
    }
}

fn sr25519_miner_cfg(
    uid: i64,
    signer: &Arc<vantage_core::btauth::Sr25519Signer>,
    allowed: &BTreeSet<String>,
) -> MinerConfig {
    MinerConfig {
        uid,
        region: "APAC-ID".to_string(),
        sr25519_signer: Some(signer.clone()),
        allow_open: false,
        allowed_hotkeys: Some(allowed.clone()),
        require_btauth: true,
        ..Default::default()
    }
}

async fn post_btauth(
    port: u16,
    body: &[u8],
    headers: &[(&'static str, String)],
) -> (reqwest::StatusCode, Value) {
    let mut req = Client::new()
        .post(format!("http://127.0.0.1:{port}/probe"))
        .header("Content-Type", "application/json")
        .body(body.to_vec());
    for (k, v) in headers {
        req = req.header(*k, v);
    }
    let resp = req.send().await.expect("send");
    let status = resp.status();
    let json: Value = resp.json().await.unwrap_or(Value::Null);
    (status, json)
}

/// Python Bittensor-mode parity: a Rust miner accepts `btauth/1` (bt.http_auth) requests bound
/// to its SS58 hotkey, signs its answer with sr25519 the way the Python miner does, and rejects
/// relays, replays and legacy-header requests when `require_btauth` is set.
#[tokio::test]
async fn test_rust_miner_btauth_sr25519_receiver_bound_and_replay_safe() {
    use vantage_core::btauth::{sign_headers, verify_sr25519_ss58, Sr25519Signer};
    use vantage_core::protocol::canonical_evidence_payload;

    let validator = Sr25519Signer::from_seed(&[0x71; 32]).expect("validator seed");
    let miner_a = Arc::new(Sr25519Signer::from_seed(&[0x61; 32]).expect("miner a"));
    let miner_b = Arc::new(Sr25519Signer::from_seed(&[0x62; 32]).expect("miner b"));
    let mut allowed = BTreeSet::new();
    allowed.insert(validator.ss58().to_string());
    let (pa, ha) = spawn(miner_router(sr25519_miner_cfg(1, &miner_a, &allowed))).await;
    let (pb, hb) = spawn(miner_router(sr25519_miner_cfg(2, &miner_b, &allowed))).await;

    let mut val = BaseValidator::new("live_probe", 0.0, None, None, true);
    let mut syn = val.build_challenge_for(
        "https://docs.example/claim",
        "APAC-ID",
        "tier2_browser",
        Some("live_probe"),
        None,
        None,
        Some(1),
        Some(miner_a.ss58()),
    );
    fixture(&mut syn, CLEAN_HTML);
    let body = serde_json::to_vec(&syn).expect("body");
    let now_ns = i128::from(Utc::now().timestamp_nanos_opt().expect("ns"));
    let headers = sign_headers(&validator, "POST", "/probe", &body, miner_a.ss58(), now_ns);

    // Accepted by the receiver it was signed for; answer is sr25519-signed by Miner A.
    let (status, resp) = post_btauth(pa, &body, &headers).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{resp}");
    let answer: VantageProbeSynapse = serde_json::from_value(resp).expect("synapse");
    assert_eq!(answer.signer_hotkey.as_deref(), Some(miner_a.ss58()));
    assert_eq!(answer.sig_scheme, "sr25519");
    let sig = hex::decode(answer.signature.as_deref().expect("sig")).expect("hex");
    assert!(verify_sr25519_ss58(
        &canonical_evidence_payload(&answer),
        &sig,
        miner_a.ss58()
    ));

    // Same signed request replayed to Miner A: rejected.
    let (replay, _) = post_btauth(pa, &body, &headers).await;
    assert_eq!(replay, reqwest::StatusCode::UNAUTHORIZED);

    // Relayed to Miner B (signed for A): rejected by receiver binding.
    let fresh = sign_headers(
        &validator,
        "POST",
        "/probe",
        &body,
        miner_a.ss58(),
        now_ns + 1,
    );
    let (relayed, detail) = post_btauth(pb, &body, &fresh).await;
    assert_eq!(relayed, reqwest::StatusCode::UNAUTHORIZED);
    assert!(
        detail.to_string().contains("different receiver"),
        "{detail}"
    );

    // Body swapped after signing: rejected.
    let mut forged = syn.clone();
    forged.target_url = "https://evil.example/drain".to_string();
    let forged_body = serde_json::to_vec(&forged).expect("body");
    let (tampered, _) = post_btauth(pa, &forged_body, &fresh).await;
    assert_eq!(tampered, reqwest::StatusCode::UNAUTHORIZED);

    // An unknown sender with a valid btauth signature: rejected by the allowlist.
    let stranger = Sr25519Signer::from_seed(&[0x7f; 32]).expect("stranger");
    let foreign = sign_headers(
        &stranger,
        "POST",
        "/probe",
        &body,
        miner_a.ss58(),
        now_ns + 2,
    );
    let (unlisted, _) = post_btauth(pa, &body, &foreign).await;
    assert_eq!(unlisted, reqwest::StatusCode::UNAUTHORIZED);

    // Legacy Vantage headers are refused when require_btauth is set.
    let legacy = vec![
        (HDR_HOTKEY, validator.ss58().to_string()),
        (HDR_SIGNATURE, "00".to_string()),
        (HDR_TIMESTAMP, Utc::now().timestamp_millis().to_string()),
        (HDR_NONCE, syn.nonce.clone()),
        (HDR_RECEIVER, miner_a.ss58().to_string()),
    ];
    let (legacy_status, legacy_detail) = post_btauth(pa, &body, &legacy).await;
    assert_eq!(legacy_status, reqwest::StatusCode::UNAUTHORIZED);
    assert!(
        legacy_detail.to_string().contains("btauth/1"),
        "{legacy_detail}"
    );

    ha.abort();
    hb.abort();
}

fn outlier_round(
    val: &mut BaseValidator,
    target: &str,
    miners: &[(i64, &str, bool)],
) -> BTreeMap<i64, f64> {
    let clean_html = "<html><head><title>Safe DeFi Docs</title></head><body><h1>Docs</h1><p>Clean portal.</p></body></html>";
    let rogue_html = "<html><head><title>Claim Now</title></head><body><script>const p='Permit2'; window.ethereum.request({method:'eth_sendTransaction'});</script></body></html>";
    let clean_dom = vantage_core::drainer::analyze_html(clean_html).dom_hash;
    let rogue_dom = vantage_core::drainer::analyze_html(rogue_html).dom_hash;
    let chal = val.build_challenge(
        target,
        "APAC-ID",
        "tier1_fast",
        Some("live_probe"),
        Some(clean_html.to_string()),
        Some(200),
    );
    let mut resps = Vec::new();
    let mut uids = Vec::new();
    for &(uid, ip, is_rogue) in miners {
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
        vantage_core::protocol::sign_synapse(&mut s, b"outlier-sec").unwrap();
        resps.push(s);
        uids.push(uid);
    }
    val.evaluate_step(&resps, Some(&uids), Some(&uids), None, &BTreeSet::new())
}

/// Python parity (`evaluate_step`): with only 2 distinct prefixes, one unattested malicious
/// report against one clean peer is capped; a lone prefix is capped only for a verified DeFi
/// origin, otherwise the lone report keeps its own score.
#[test]
fn test_outlier_cap_applies_to_two_prefix_groups_and_lone_verified_defi_origin() {
    let flag = "consensus_outlier_unattested_malicious".to_string();

    let mut two = BaseValidator::new(
        "live_probe",
        600.0,
        None,
        Some(b"outlier-sec".to_vec()),
        false,
    );
    outlier_round(
        &mut two,
        "https://honest-target.example/",
        &[(1, "1.1.1.10", false), (2, "8.8.8.20", true)],
    );
    let rogue = two.miner_telemetry.get(&2).expect("rogue telemetry");
    assert_eq!(rogue.correctness, Some(0.15));
    assert!(rogue.telemetry_flags.contains(&flag));

    let mut lone = BaseValidator::new(
        "live_probe",
        600.0,
        None,
        Some(b"outlier-sec".to_vec()),
        false,
    );
    outlier_round(
        &mut lone,
        "https://unknown-site.example/",
        &[(3, "9.9.9.30", true)],
    );
    let lone_tel = lone.miner_telemetry.get(&3).expect("lone telemetry");
    assert!(!lone_tel.telemetry_flags.contains(&flag));

    let mut defi = BaseValidator::new(
        "live_probe",
        600.0,
        None,
        Some(b"outlier-sec".to_vec()),
        false,
    );
    outlier_round(
        &mut defi,
        "https://app.uniswap.org/",
        &[(4, "4.2.2.40", true)],
    );
    let defi_tel = defi.miner_telemetry.get(&4).expect("defi telemetry");
    assert_eq!(defi_tel.correctness, Some(0.15));
    assert!(defi_tel.telemetry_flags.contains(&flag));
}

// ---------------------------------------------------------------- mechanism v2
#[test]
fn test_canary_kit_rotation_verdicts_and_axon_refresh_schedule() {
    use vantage_services::canary::{
        canary_expected_verdict, canary_kit_for_round, kit_canary_base, CANARY_KIT_ROTATION,
    };
    use vantage_services::miner::{
        axon_refresh_due, ACTIVITY_CUTOFF_BLOCKS, AXON_REFRESH_INTERVAL_BLOCKS,
    };

    let kits: std::collections::BTreeSet<&str> = (0..CANARY_KIT_ROTATION.len() as u64)
        .map(canary_kit_for_round)
        .collect();
    assert_eq!(kits.len(), 5);
    assert_eq!(
        canary_expected_verdict("metamask-airdrop-claim", "US-DC"),
        Some("phishing_risk")
    );
    assert_eq!(canary_expected_verdict("clean", "APAC-ID"), Some("clean"));
    assert_eq!(
        canary_expected_verdict("app", "APAC-ID"),
        Some("cloaked_malicious")
    );
    assert_eq!(canary_expected_verdict("app", "US-DC"), Some("clean"));
    assert_eq!(canary_expected_verdict("nope", "APAC-ID"), None);
    assert_eq!(
        kit_canary_base("http://h:8090/", "clean"),
        "http://h:8090/clean"
    );
    assert_eq!(kit_canary_base("http://h:8090/", ""), "http://h:8090");

    const { assert!(AXON_REFRESH_INTERVAL_BLOCKS < ACTIVITY_CUTOFF_BLOCKS) };
    assert!(!axon_refresh_due(103_599, 100_000));
    assert!(axon_refresh_due(103_600, 100_000));
    assert!(!axon_refresh_due(5, 10)); // clock went backwards: saturating, never panics
}

#[test]
fn test_rust_miner_reports_reproducible_phishing_lure() {
    use vantage_services::miner::clean_or_phishing;
    let lure = "<html><head><title>MetaMask Wallet Airdrop Claim</title></head><body>verify seed phrase to claim</body></html>";
    assert_eq!(
        clean_or_phishing("http://203.0.113.7:8090/metamask-airdrop-claim/abc", lure),
        "phishing_risk"
    );
    assert_eq!(
        clean_or_phishing(
            "https://app.uniswap.org/",
            "<html><head><title>Uniswap</title></head></html>"
        ),
        "clean"
    );
}

#[tokio::test]
async fn test_canary_hostname_randomization_and_reverse_proxy_client_ip() {
    use axum::http::HeaderMap;
    use vantage_services::canary::{
        canary_router_with_proxy, extract_canary_client_ip, parse_canary_trusted_proxies,
        parse_canary_url_pool, per_miner_canary_url, resolve_canary_base_url,
    };

    assert_eq!(
        resolve_canary_base_url("https://{rand}.edge.example/", Some("cdn-a1b2c3d4")),
        "https://cdn-a1b2c3d4.edge.example"
    );
    assert_eq!(
        resolve_canary_base_url("https://*.portal.example/p?x=1", Some("app-00112233")),
        "https://app-00112233.portal.example/p?x=1"
    );
    let pool = parse_canary_url_pool("https://{rand}.one.example, https://*.two.example ");
    assert_eq!(pool.len(), 2);
    let pm = per_miner_canary_url("https://{rand}.edge.example", "slug99");
    assert!(pm.starts_with("https://") && pm.ends_with(".edge.example/slug99"));
    assert!(!pm.contains("{rand}"));

    let trusted = parse_canary_trusted_proxies("127.0.0.1/32");
    let mut hdrs = HeaderMap::new();
    hdrs.insert(
        "x-forwarded-for",
        "151.101.1.69, 93.184.216.34, 10.0.0.3".parse().unwrap(),
    );
    let trusted_peer: SocketAddr = "127.0.0.1:41234".parse().unwrap();
    let untrusted_peer: SocketAddr = "192.0.2.99:41234".parse().unwrap();

    // Trust disabled -> peer IP only.
    assert_eq!(
        extract_canary_client_ip(&hdrs, Some(trusted_peer), false, &trusted).as_deref(),
        Some("127.0.0.1")
    );
    // Trusted proxy -> rightmost globally routable hop.
    assert_eq!(
        extract_canary_client_ip(&hdrs, Some(trusted_peer), true, &trusted).as_deref(),
        Some("93.184.216.34")
    );
    // Untrusted peer -> XFF ignored.
    assert_eq!(
        extract_canary_client_ip(&hdrs, Some(untrusted_peer), true, &trusted).as_deref(),
        Some("192.0.2.99")
    );

    // End-to-end router check with CanaryRegistry over HTTP.
    let secret = "proxy-canary-secret";
    let reg = CanaryRegistry::default();
    reg.register("s1", "n1", "APAC-ID", Some("hk1"), secret);
    let (port, handle) = spawn(canary_router_with_proxy(
        Some(secret.to_string()),
        reg.clone(),
        false,
        true,
        trusted,
    ))
    .await;
    let resp = Client::new()
        .get(format!("http://127.0.0.1:{port}/s1"))
        .header("x-forwarded-for", "1.1.1.1")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(reg.observed_ip("s1").as_deref(), Some("1.1.1.1"));
    handle.abort();
}

#[tokio::test]
async fn test_rust_strict_tier2_and_non_synthetic_enforcement() {
    let secret = b"rust-strict-secret".to_vec();
    let mut cfg = MinerConfig {
        uid: 1,
        hmac_secret: Some(secret.clone()),
        require_playwright_for_tier2: true,
        disable_synthetic_fixtures: true,
        ..Default::default()
    };
    let mut val = BaseValidator::new("live_probe", 0.0, None, Some(secret.clone()), true);
    val.strict_tier2 = true;
    val.disable_synthetic_evidence = true;
    let mut syn = val.build_challenge_for(
        "https://docs.example/",
        "APAC-ID",
        "tier2_browser",
        Some("live_probe"),
        None,
        None,
        Some(1),
        None,
    );
    syn.payload = json!({"html": CLEAN_HTML, "status_code": 200});
    let out_fixture = handle_synapse(&cfg, syn.clone()).await;
    assert_eq!(out_fixture.status_class, "error");
    assert_eq!(
        out_fixture.result["error"].as_str(),
        Some("synthetic_fixture_disabled")
    );

    cfg.disable_synthetic_fixtures = false;
    syn.payload = json!({});
    let out_no_pw = handle_synapse(&cfg, syn.clone()).await;
    assert_eq!(out_no_pw.status_class, "error");
    assert_eq!(
        out_no_pw.result["error"].as_str(),
        Some("browser_prober_unavailable")
    );

    let chal = syn;

    let make_signed = |sandbox_mode: &str, probe_backend: Option<&str>| {
        let dom_hash = vantage_core::drainer::analyze_html(CLEAN_HTML).dom_hash;
        let mut res = json!({
            "evidence_html": CLEAN_HTML,
            "status_code": 200,
            "sandbox_mode": sandbox_mode,
        });
        if let Some(pb) = probe_backend {
            res.as_object_mut()
                .unwrap()
                .insert("probe_backend".to_string(), json!(pb));
        }
        let mut r = chal.clone();
        r.miner_uid = Some(1);
        r.claimed_region = Some("APAC-ID".to_string());
        r.asn = Some("AS7713".to_string());
        r.asn_tier = "residential".to_string();
        r.ip_prefix_hash = Some("pref1".to_string());
        r.dom_hash = Some(dom_hash);
        r.status_class = "clean".to_string();
        r.drainer_signals = vec![];
        r.cloaking_delta = 0.0;
        r.latency_ms = Some(350.0);
        r.result = res;
        r.evidence_hash = Some(compute_evidence_hash(&r));
        let sig = vantage_core::protocol::sign_synapse(&mut r, &secret).expect("sign");
        r.signature = Some(sig);
        r
    };

    let obs_fallback = val.default_scorer(
        &make_signed("http_direct_fallback", None),
        Some(1),
        Some(350.0),
        true,
    );
    assert!(!obs_fallback.evidence_valid);

    let obs_fixture = val.default_scorer(&make_signed("fixture", None), Some(1), Some(350.0), true);
    assert!(!obs_fixture.evidence_valid);

    let obs_ok = val.default_scorer(
        &make_signed("container_enforced", Some("playwright_chromium")),
        Some(1),
        Some(350.0),
        true,
    );
    assert!(obs_ok.evidence_valid);
    assert!(obs_ok.correctness > 0.0);
}
