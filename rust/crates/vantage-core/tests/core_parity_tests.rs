use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use vantage_core::asn_verifier::{classify_miner_asn_tier, is_datacenter_ip, normalize_asn};
use vantage_core::drainer::{analyze_html, compute_cloaking_delta};
use vantage_core::pqc::{verify_hybrid, HybridKeypair, CTX_EVIDENCE_V1, CTX_WITNESS_V1};
use vantage_core::pricing::{
    get_pricing_telemetry, MODEL_A_BEP_SCANS_MO, MODEL_A_NET_SURPLUS_BEP_MRR_USD,
    OPERATING_BUFFER_MRR_USD,
};
use vantage_core::prober::{
    check_public_ip, has_punycode_label, sanitize_target_url, validate_public_host,
};
use vantage_core::protocol::{
    build_transcript_commitment, build_transcript_leaf_proof, canonical_evidence_payload,
    compute_blinded_prefix_nullifier, compute_evidence_hash, ip_to_prefix_cidr, sign_synapse,
    sign_synapse_hybrid, verify_synapse_hybrid_signature, verify_synapse_signature,
    verify_transcript_leaf_proof, ReplayCache, TranscriptInput, VantageProbeSynapse,
};
use vantage_core::registry::{
    build_registry_commitment, compute_domain_hash, compute_report_id,
    decode_is_domain_flagged_result, encode_anchor_report_call, encode_is_domain_flagged_call,
    keccak256_hex,
};
use vantage_core::reward::{
    compute_consensus_scores, compute_epoch_weights, compute_speed_score, compute_sybil_factors,
    normalise_weight_vector, passes_hard_gate, run_yuma_consensus_simulation, score_response,
    MinerObservation, ValidatorProfile,
};

#[test]
fn test_keccak256_empty_vector() {
    assert_eq!(
        keccak256_hex(b""),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    assert_eq!(
        keccak256_hex(b"abc"),
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    );
}

#[test]
fn test_registry_claim_airdrop_and_anchor_calldata() {
    let ev_hex = "11".repeat(32);
    let c = build_registry_commitment("Claim-Airdrop.Example.", &ev_hex, 0.85, "APAC-ID")
        .expect("commitment");
    assert_eq!(
        c.domain_hash,
        "0x9f4db44b0b37f1918e35c6c14c72344c190df4cf4d5c191d6cc96694bec83235"
    );
    assert_eq!(
        c.evidence_bytes32,
        "0x1111111111111111111111111111111111111111111111111111111111111111"
    );
    assert_eq!(c.cloaking_delta_bps, 8500);
    assert_eq!(
        c.report_id,
        "0x6c61bad7f641d4156a9ca418cb43ca9cc3bc10f0ad1c84a7bb5f51ba1273840a"
    );

    let dh = compute_domain_hash("Claim-Airdrop.Example.").expect("dh");
    let ev = [0x11_u8; 32];
    let call = encode_anchor_report_call(&dh, &ev, 8500, "APAC-ID").expect("anchor call");
    assert_eq!(call.len(), 4 + 32 * 6);
    assert_eq!(call[4 + 32 * 3 + 31], 0x80);

    // Zero evidence must be rejected
    assert!(build_registry_commitment("example.com", &"00".repeat(32), 0.5, "APAC-ID").is_none());
    // Region > 24 bytes rejected
    assert!(build_registry_commitment("example.com", &ev_hex, 0.5, &"A".repeat(25)).is_none());

    // Valid isDomainFlagged decode vs non-canonical padding
    let valid_hex = format!(
        "0x{:064x}{}{:064x}{:064x}",
        1u64,
        "22".repeat(32),
        8500u64,
        1700000000u64
    );
    let decoded = decode_is_domain_flagged_result(&valid_hex).expect("decode");
    assert!(decoded.flagged);
    assert_eq!(decoded.cloaking_delta_bps, 8500);
    assert_eq!(decoded.timestamp, 1700000000);

    let bad_bool = format!(
        "0x{:064x}{}{:064x}{:064x}",
        2u64,
        "22".repeat(32),
        8500u64,
        1700000000u64
    );
    assert!(decode_is_domain_flagged_result(&bad_bool).is_err());
}

#[test]
fn test_registry_domain_hash_report_id_and_calldata() {
    let dh = compute_domain_hash("Example.COM.").expect("domain hash");
    assert_eq!(
        hex::encode(dh),
        "02438d3405cadd648e08dbff51bdbeb415913e642189100dc4a012064c870883"
    );

    let ev = [0xaa_u8; 32];
    let rid = compute_report_id(&dh, &ev, "APAC-ID").expect("report id");
    assert_eq!(
        hex::encode(rid),
        "ced620af174e20763723bab32e2504c37ce2415b722bfb47260d87c24dee756c"
    );

    let calldata = encode_is_domain_flagged_call(&dh);
    assert_eq!(
        hex::encode(calldata),
        "91b644e702438d3405cadd648e08dbff51bdbeb415913e642189100dc4a012064c870883"
    );

    let commitment = build_registry_commitment("example.com", &"a".repeat(64), 0.85, "APAC-ID")
        .expect("commitment");
    assert_eq!(commitment.cloaking_delta_bps, 8500);
    assert_eq!(
        commitment.report_id,
        "0xced620af174e20763723bab32e2504c37ce2415b722bfb47260d87c24dee756c"
    );
}

#[test]
fn test_protocol_canonical_hash_and_hmac_parity() {
    let mut syn = VantageProbeSynapse::new("t1", "live_probe", "https://example.com");
    syn.target_region = "APAC-ID".to_string();
    syn.probe_tier = "tier2_browser".to_string();
    syn.nonce = "n1".to_string();
    syn.deadline_ms = 12000;
    syn.miner_uid = Some(1);
    syn.claimed_region = Some("APAC-ID".to_string());
    syn.asn = Some("AS7713".to_string());
    syn.asn_tier = "residential".to_string();
    syn.ip_prefix_hash = Some("pref1".to_string());
    syn.status_class = "clean".to_string();
    syn.dom_hash = Some("d1".to_string());

    let canon = String::from_utf8(canonical_evidence_payload(&syn)).expect("utf8");
    assert_eq!(
        canon,
        r#"{"asn":"AS7713","asn_tier":"residential","claimed_region":"APAC-ID","cloaking_delta":0.0,"deadline_ms":12000,"dom_hash":"d1","drainer_signals":[],"ip_prefix_hash":"pref1","miner_uid":1,"nonce":"n1","probe_tier":"tier2_browser","result":{},"status_class":"clean","target_region":"APAC-ID","target_url":"https://example.com","task_id":"t1","task_type":"live_probe"}"#
    );

    let ev_hash = compute_evidence_hash(&syn);
    assert_eq!(
        ev_hash,
        "f4a19f0506e589169a4f9a37fcf1bf6fbdf67eb7d211e71bcf5761fcc0dfe2b9"
    );
    syn.evidence_hash = Some(ev_hash);

    let sig = sign_synapse(&mut syn, b"test-secret").expect("sign");
    assert_eq!(
        sig,
        "1dae91f10200f83b8016dc96a4dba08667171563752c5da44123b207fa435d27"
    );

    assert!(verify_synapse_signature(
        &syn,
        Some(b"test-secret"),
        None,
        true
    ));
    assert!(!verify_synapse_signature(
        &syn,
        Some(b"wrong-secret"),
        None,
        true
    ));
    assert!(!verify_synapse_signature(
        &syn,
        Some(b"test-secret"),
        None,
        false
    ));
    assert!(!verify_synapse_signature(
        &syn,
        Some(b"test-secret"),
        Some("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"),
        true
    ));
}

#[test]
fn test_replay_cache_ttl_and_eviction() {
    let cache = ReplayCache::new(1000, 3);
    assert!(cache.check_and_consume("hk1", "n1", 10_000));
    assert!(!cache.check_and_consume("hk1", "n1", 10_500));
    assert!(cache.check_and_consume("hk1", "n1", 11_001));
    assert!(cache.check_and_consume("hk2", "n2", 11_002));
    assert!(cache.check_and_consume("hk3", "n3", 11_003));
    // Cache is now full (3 active entries within TTL): fail-closed on new nonces until expired
    assert!(!cache.check_and_consume("hk4", "n4", 11_004));
    assert!(cache.check_and_consume("hk4", "n4", 12_500));
    assert!(cache.len() <= 3);
}

#[test]
fn test_asn_verifier_known_asns_cidrs_and_override_file() {
    assert_eq!(
        normalize_asn(Some("as16509 Amazon")),
        Some("AS16509".to_string())
    );
    assert_eq!(normalize_asn(Some("24940")), Some("AS24940".to_string()));
    assert!(is_datacenter_ip(Some("138.201.10.5"))); // Hetzner
    assert!(!is_datacenter_ip(Some("127.0.0.1")));

    let (tier_dc, src_dc) =
        classify_miner_asn_tier(Some("127.0.0.1"), Some("AS24940"), "residential", None);
    assert_eq!(tier_dc, "datacenter");
    assert_eq!(src_dc, "datacenter_asn_override");

    let (tier_cidr, src_cidr) =
        classify_miner_asn_tier(Some("54.160.1.1"), Some("AS7713"), "residential", None);
    assert_eq!(tier_cidr, "datacenter");
    assert_eq!(src_cidr, "ip_cidr_override");

    let (tier_res, src_res) =
        classify_miner_asn_tier(Some("127.0.0.1"), Some("AS7713"), "residential", None);
    assert_eq!(tier_res, "residential");
    assert_eq!(src_res, "miner_claimed_unverified");

    let tmp_path =
        std::env::temp_dir().join(format!("vantage_asn_test_{}.json", uuid::Uuid::new_v4()));
    std::fs::write(
        &tmp_path,
        r#"{"asns": {"AS7713": "datacenter"}, "cidrs": {"114.122.0.0/16": "residential", "202.43.160.0/24": "datacenter"}}"#,
    )
    .expect("write");
    let path_str = tmp_path.to_string_lossy().into_owned();
    let (tier_ov, src_ov) =
        classify_miner_asn_tier(None, Some("AS7713"), "residential", Some(&path_str));
    assert_eq!(tier_ov, "datacenter");
    assert_eq!(src_ov, "datacenter_asn_override");

    let (tier_ip_res, src_ip_res) = classify_miner_asn_tier(
        Some("114.122.10.5"),
        Some("AS7713"),
        "datacenter",
        Some(&path_str),
    );
    assert_eq!(tier_ip_res, "datacenter");
    assert_eq!(src_ip_res, "datacenter_asn_override");

    // Non-datacenter claimed_asn in DB allows verified CIDR residential promotion
    let (tier_ip_verified, src_ip_verified) = classify_miner_asn_tier(
        Some("114.122.10.5"),
        Some("AS17974"),
        "datacenter",
        Some(&path_str),
    );
    assert_eq!(tier_ip_verified, "residential");
    assert_eq!(src_ip_verified, "asn_db_ip_verified");

    let (tier_ip_dc, src_ip_dc) = classify_miner_asn_tier(
        Some("202.43.160.12"),
        Some("AS17974"),
        "residential",
        Some(&path_str),
    );
    assert_eq!(tier_ip_dc, "datacenter");
    assert_eq!(src_ip_dc, "asn_db_ip_datacenter");
    let _ = std::fs::remove_file(&tmp_path);

    // Self-reported claimed_asn MUST NEVER promote an unverified IP to 1.0x
    let tmp_spoof =
        std::env::temp_dir().join(format!("vantage_asn_spoof_{}.json", uuid::Uuid::new_v4()));
    std::fs::write(&tmp_spoof, r#"{"asns": {"AS7713": "residential"}}"#).expect("write");
    let spoof_str = tmp_spoof.to_string_lossy().into_owned();
    let (tier_sp1, src_sp1) = classify_miner_asn_tier(
        Some("44.55.66.77"),
        Some("AS7713"),
        "residential",
        Some(&spoof_str),
    );
    assert_eq!(tier_sp1, "residential");
    assert_eq!(src_sp1, "miner_claimed_unverified");
    // Expanded VPS CIDR blocks catch Contabo/LeaseWeb/M247/Scaleway/Alibaba/ColoCrossing/Hostinger/netcup/Datacamp even with claimed_asn=AS7713
    for vps_ip in [
        "161.97.64.5",
        "85.17.10.5",
        "146.70.10.5",
        "51.15.10.5",
        "47.88.10.5",
        "192.227.128.5",
        "147.93.10.5",
        "152.53.10.5",
        "138.199.10.5",
    ] {
        let (tier_vps, src_vps) = classify_miner_asn_tier(
            Some(vps_ip),
            Some("AS7713"),
            "residential",
            Some(&spoof_str),
        );
        assert_eq!(tier_vps, "datacenter", "VPS IP {vps_ip} must be datacenter");
        assert_eq!(src_vps, "ip_cidr_override");
    }
    let _ = std::fs::remove_file(&tmp_spoof);
}

#[test]
fn test_drainer_ignores_benign_prose_and_json_scripts() {
    let benign = r#"<!doctype html>
    <html><head><title>Docs</title></head>
    <body>
      <h1>Permit2 and Seaport security guide</h1>
      <p>Learn about approve(0x095ea7b3), setApprovalForAll(0xa22cb465), eth_sendTransaction, and navigator.webdriver.</p>
      <script type="application/ld+json">{"note":"0x000000000022d473030f116ddee9f6b43ac78ba3"}</script>
      <script type="importmap">{"imports":{"permit2":"https://cdn.example/p2.js"}}</script>
    </body></html>"#;
    let res = analyze_html(benign);
    assert!(!res.is_malicious);
    assert!(res.signals.is_empty());
    assert_eq!(res.classification_basis, "benign_or_prose_only");
    assert_eq!(res.script_count, 0);
}

#[test]
fn test_drainer_detects_all_major_surfaces_and_canary() {
    let html = r#"<!doctype html>
    <html><head><title>Claim</title></head>
    <body>
      <main data-vantage-canary="drainer-sim">
        const a = "Permit2"; const s = "0xfb0f3ee1";
      </main>
      <button onclick="ethereum.request({method:'eth_signTypedData_v4'})">Claim</button>
      <a href="javascript:window.solana.signAllTransactions()">Solana</a>
      <script>
        if (navigator.webdriver) { console.log('bot'); }
        fetch('https://ipapi.co/json');
        const sel = ["0x095ea7b3", "0xa22cb465", "0xd505accf", "0x30f28b7a", "0x3593564c", "0x39509351", "0xac9650d8"];
        const x = "personal_sign 0x1234567890";
        eval(atob("YWxlcnQoMSk="));
      </script>
    </body></html>"#;
    let res = analyze_html(html);
    assert!(res.is_malicious);
    for expected in [
        "Permit2",
        "approve(0x095ea7b3)",
        "setApprovalForAll(0xa22cb465)",
        "permit(0xd505accf)",
        "Seaport(0xfb0f3ee1)",
        "UniversalRouter(0x3593564c)",
        "increaseAllowance(0x39509351)",
        "multicall(0xac9650d8)",
        "eth_signTypedData_v4",
        "eth_sign_phishing",
        "solana_drainer",
        "cloaking:webdriver",
        "cloaking:geo",
        "obfuscation:eval_hex",
    ] {
        assert!(
            res.signals.contains(&expected.to_string()),
            "missing signal {expected}, got {:?}",
            res.signals
        );
    }
    assert!(res.risk_score >= 0.99);
}

#[test]
fn test_cloaking_delta_identical_vs_cloaked() {
    let clean = "<html><head><title>Docs</title></head><body><h1>Protocol Docs</h1><p>Safe text.</p></body></html>";
    let drainer = "<html><head><title>AirDrop</title></head><body><h1>Claim Now</h1><script>const p='Permit2';eth_sendTransaction();</script></body></html>";
    assert_eq!(compute_cloaking_delta(clean, clean, 200, 200), 0.0);
    let delta = compute_cloaking_delta(clean, drainer, 200, 200);
    assert!(delta > 0.50, "expected high delta, got {delta}");
}

#[test]
fn test_prober_url_sanitization_idna_and_ssrf_blocking() {
    let (sanitized, domain, stripped) =
        sanitize_target_url("https://MÜLLER.example:443/claim?token=secret&ref=1#frag")
            .expect("sanitize");
    assert_eq!(domain, "xn--mller-kva.example");
    assert!(has_punycode_label(&domain));
    assert_eq!(sanitized, "https://xn--mller-kva.example/claim?ref=1");
    assert_eq!(stripped, vec!["token".to_string()]);

    for blocked_ip in [
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 5)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6("fc00::1".parse().unwrap()),
        IpAddr::V6("fe80::1".parse().unwrap()),
        IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()),
    ] {
        assert!(
            check_public_ip(blocked_ip).is_err(),
            "expected SSRF block for {blocked_ip}"
        );
    }
    assert!(check_public_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))).is_ok());
}

#[tokio::test]
async fn test_prober_loopback_allowlist_and_blocking() {
    assert!(validate_public_host("http://127.0.0.1:8090/", &[])
        .await
        .is_err());
    let allowed = validate_public_host("http://127.0.0.1:8090/", &[8090])
        .await
        .expect("allowed loopback");
    assert_eq!(allowed, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    assert!(validate_public_host("http://127.0.0.1:8080/", &[8090])
        .await
        .is_err());
}

#[test]
fn test_reward_hard_gate_speed_floor_sybil_and_tiers() {
    assert_eq!(compute_speed_score(100.0, 800.0, 12000.0), 1.0);
    assert_eq!(compute_speed_score(800.0, 800.0, 12000.0), 1.0);
    assert!(compute_speed_score(1500.0, 800.0, 12000.0) < 1.0);

    let res = MinerObservation {
        uid: 1,
        correctness: 0.95,
        geo_score: 0.95,
        consensus_score: 1.0,
        discovery_novelty: 0.80,
        evidence_quality: 1.0,
        latency_ms: 1300.0,
        asn_tier: "residential".to_string(),
        ip_prefix_hash: Some("p1".to_string()),
        dom_hash: Some("d1".to_string()),
        region: Some("APAC-ID".to_string()),
        ..Default::default()
    };
    let dc = MinerObservation {
        uid: 2,
        latency_ms: 150.0,
        asn_tier: "datacenter".to_string(),
        ip_prefix_hash: Some("p2".to_string()),
        ..res.clone()
    };
    let syb1 = MinerObservation {
        uid: 3,
        ip_prefix_hash: Some("shared".to_string()),
        ..res.clone()
    };
    let syb2 = MinerObservation {
        uid: 4,
        ip_prefix_hash: Some("shared".to_string()),
        ..res.clone()
    };
    let failed_geo = MinerObservation {
        uid: 5,
        geo_score: 0.65,
        ip_prefix_hash: Some("p5".to_string()),
        ..res.clone()
    };

    assert!(passes_hard_gate(&res));
    assert!(!passes_hard_gate(&failed_geo));

    let obs = vec![
        res.clone(),
        dc.clone(),
        syb1.clone(),
        syb2.clone(),
        failed_geo.clone(),
    ];
    let sf = compute_sybil_factors(&obs);
    assert_eq!(sf[&1], 1.0);
    assert_eq!(sf[&3], 0.5);
    assert_eq!(sf[&4], 0.5);

    let s_res = score_response(&res, sf[&1]);
    let s_dc = score_response(&dc, sf[&2]);
    assert!(s_res > s_dc * 3.5);
    assert_eq!(score_response(&failed_geo, 1.0), 0.0);

    let weights = compute_epoch_weights(&obs, None, 0.20).expect("weights");
    assert!(weights[&1] > weights[&3]);
    assert!(weights[&1] > weights[&2]);
    assert_eq!(weights[&5], 0.0);

    let ordered: Vec<f64> = vec![
        weights[&1],
        weights[&2],
        weights[&3],
        weights[&4],
        weights[&5],
    ];
    let u16_vec = normalise_weight_vector(&ordered, 65535);
    assert_eq!(u16_vec.iter().map(|&x| x as u32).sum::<u32>(), 65535);
    assert_eq!(u16_vec[4], 0);
}

#[test]
fn test_consensus_equivocation_rejected() {
    let m1 = MinerObservation {
        uid: 1,
        correctness: 0.9,
        ip_prefix_hash: Some("p_same".to_string()),
        dom_hash: Some("dom_a".to_string()),
        region: Some("APAC-SG".to_string()),
        ..Default::default()
    };
    let m2 = MinerObservation {
        uid: 2,
        correctness: 0.9,
        ip_prefix_hash: Some("p_same".to_string()),
        dom_hash: Some("dom_b".to_string()),
        region: Some("APAC-SG".to_string()),
        ..Default::default()
    };
    let scores = compute_consensus_scores(&[m1, m2]);
    assert_eq!(scores[&1], 0.0);
    assert_eq!(scores[&2], 0.0);
}

#[test]
fn test_yuma_consensus_crv3_penalizes_weight_copier() {
    let validators = vec![
        ValidatorProfile {
            uid: 101,
            label: "honest_a".to_string(),
            stake: 4000.0,
            strategy: "honest".to_string(),
            noise_scale: 0.0,
            copy_lag_epochs: 1,
            collude_target_uid: None,
            custom_weights: None,
        },
        ValidatorProfile {
            uid: 102,
            label: "honest_b".to_string(),
            stake: 4000.0,
            strategy: "honest".to_string(),
            noise_scale: 0.0,
            copy_lag_epochs: 1,
            collude_target_uid: None,
            custom_weights: None,
        },
        ValidatorProfile {
            uid: 103,
            label: "copier".to_string(),
            stake: 2000.0,
            strategy: "weight_copier".to_string(),
            noise_scale: 0.0,
            copy_lag_epochs: 1,
            collude_target_uid: None,
            custom_weights: None,
        },
    ];
    let miners = vec![
        MinerObservation {
            uid: 1,
            correctness: 0.96,
            discovery_novelty: 0.85,
            latency_ms: 1200.0,
            ip_prefix_hash: Some("p1".to_string()),
            dom_hash: Some("d1".to_string()),
            region: Some("APAC-ID".to_string()),
            ..Default::default()
        },
        MinerObservation {
            uid: 2,
            correctness: 0.88,
            discovery_novelty: 0.50,
            latency_ms: 1500.0,
            ip_prefix_hash: Some("p2".to_string()),
            dom_hash: Some("d1".to_string()),
            region: Some("APAC-ID".to_string()),
            ..Default::default()
        },
        MinerObservation {
            uid: 3,
            correctness: 0.92,
            discovery_novelty: 0.70,
            latency_ms: 250.0,
            asn_tier: "datacenter".to_string(),
            ip_prefix_hash: Some("p3".to_string()),
            dom_hash: Some("d1".to_string()),
            region: Some("APAC-ID".to_string()),
            ..Default::default()
        },
    ];
    let sim = run_yuma_consensus_simulation(&validators, &miners, 0.50, 0.10, true, 4, true)
        .expect("yuma sim");
    let crv3 = sim.crv3_comparison.expect("crv3 comparison");
    assert!(crv3.copier_penalized_under_crv3);
    assert!(crv3.copier_dividend_reduction[&103] > 0.0);
}

#[test]
fn test_pricing_model_a_reconciled() {
    assert_eq!(MODEL_A_NET_SURPLUS_BEP_MRR_USD, 2250);
    assert_eq!(MODEL_A_BEP_SCANS_MO, 750_000);
    assert_eq!(OPERATING_BUFFER_MRR_USD, 3200);
    let telemetry = get_pricing_telemetry();
    assert_eq!(telemetry["model_a"]["net_surplus_bep_mrr_usd"], 2250);
    assert_eq!(telemetry["model_a"]["bep_scans_mo"], 750_000);
    assert_eq!(
        telemetry["mvp_benchmark_metrics"]["operating_buffer_mrr_usd"],
        3200
    );
}

#[test]
fn test_normalise_weight_vector_edge_cases() {
    assert_eq!(
        normalise_weight_vector(&[0.0, 0.0, 0.0], 65535),
        vec![0, 0, 0]
    );
    let single = normalise_weight_vector(&[1.0], 65535);
    assert_eq!(single, vec![65535]);
    let tiny = normalise_weight_vector(&[0.99999, 0.000001], 65535);
    assert_eq!(tiny, vec![65535, 0]);
}

#[test]
fn test_u16_sum_exact_for_skewed_weights() {
    let w = vec![0.123456, 0.234567, 0.345678, 0.296299];
    let q = normalise_weight_vector(&w, 65535);
    assert_eq!(q.iter().map(|&x| x as u32).sum::<u32>(), 65535);
}

#[test]
fn test_unknown_asn_tier_fails_closed() {
    let obs = MinerObservation {
        uid: 99,
        correctness: 1.0,
        asn_tier: "satellite_magic".to_string(),
        ..Default::default()
    };
    assert_eq!(score_response(&obs, 1.0), 0.0);
}

#[test]
fn test_waf_blocked_partial_score() {
    let obs = MinerObservation {
        uid: 10,
        correctness: 0.0,
        status_class: "waf_blocked".to_string(),
        asn_tier: "residential".to_string(),
        ..Default::default()
    };
    assert!((score_response(&obs, 1.0) - 0.30).abs() < 1e-6);
}

#[test]
fn test_drainer_empty_html() {
    let res = analyze_html("   ");
    assert!(!res.is_malicious);
    assert_eq!(res.risk_score, 0.0);
    assert!(!res.dom_hash.is_empty());
}

#[test]
fn test_protocol_validate_required() {
    let mut syn = VantageProbeSynapse::new("", "live_probe", "https://example.com");
    assert!(syn.validate_required().is_err());
    syn.task_id = "t1".to_string();
    assert!(syn.validate_required().is_ok());
}

#[test]
fn test_prober_sanitize_strips_default_ports_and_sensitive_params() {
    let (u, host, stripped) =
        sanitize_target_url("http://Example.com:80/path?auth=1&wallet=abc&keep=ok")
            .expect("sanitize");
    assert_eq!(u, "http://example.com/path?keep=ok");
    assert_eq!(host, "example.com");
    assert_eq!(stripped, vec!["auth".to_string(), "wallet".to_string()]);
}

#[test]
fn test_asn_ipv6_datacenter_cidr() {
    assert!(is_datacenter_ip(Some("2606:4700:4700::1111"))); // Cloudflare
    assert!(is_datacenter_ip(Some("2a01:4f8:c17:b8f::2"))); // Hetzner
    assert!(!is_datacenter_ip(Some("::1")));
}

#[test]
fn test_prober_blocks_nat64_and_deprecated_ipv6() {
    for ip_str in [
        "::",
        "::1",
        "64:ff9b::1.2.3.4",
        "64:ff9b:1::1",
        "100::1",
        "2001:db8::1",
    ] {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(check_public_ip(ip).is_err(), "expected block for {ip_str}");
    }
}

#[test]
fn test_prober_rejects_control_chars_and_userinfo() {
    assert!(sanitize_target_url("https://user:pass@example.com/").is_err());
    assert!(sanitize_target_url("https://example.com/\x07bad").is_err());
    assert!(sanitize_target_url("ftp://example.com/").is_err());
}

#[test]
fn test_drainer_event_handler_and_javascript_uri() {
    let html = r#"<html><body>
        <a href="javascript:approve(address spender)">Click</a>
        <img src="x" onerror="eth_sendTransaction()">
    </body></html>"#;
    let res = analyze_html(html);
    assert!(res.is_malicious);
    assert!(res.signals.contains(&"eth_sendTransaction".to_string()));
}

#[test]
fn test_delta_to_bps_round_ties_even() {
    use vantage_core::registry::delta_to_bps;
    assert_eq!(delta_to_bps(0.85), 8500);
    assert_eq!(delta_to_bps(f64::NAN), 0);
    assert_eq!(delta_to_bps(1.5), 10000);
    assert_eq!(delta_to_bps(-0.2), 0);
}

#[test]
fn test_prober_expanded_params_trailing_dot_and_ipv6_non_global() {
    let (u, host, stripped) = sanitize_target_url(
        "https://app.example.com./cb?api_key=k1&apikey=k2&code=c&id_token=id&refresh_token=r&secret=s&jwt=j&signature=sig&ok=1",
    )
    .expect("sanitize");
    assert_eq!(host, "app.example.com");
    assert_eq!(u, "https://app.example.com/cb?ok=1");
    for k in [
        "api_key",
        "apikey",
        "code",
        "id_token",
        "refresh_token",
        "secret",
        "jwt",
        "signature",
    ] {
        assert!(
            stripped.contains(&k.to_string()),
            "expected stripped param {k}"
        );
    }
    let (u2, host2, _) = sanitize_target_url("https://Trailing.Example.COM.:443/path").unwrap();
    assert_eq!(host2, "trailing.example.com");
    assert_eq!(u2, "https://trailing.example.com/path");

    for ip_str in [
        "fec0::1",
        "::ffff:127.0.0.1",
        "2001::1",
        "2001:2::1",
        "2002::1",
        "3fff::1",
    ] {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(check_public_ip(ip).is_err(), "expected block for {ip_str}");
    }
}

#[tokio::test]
async fn test_prober_live_redirect_to_loopback_blocked() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use vantage_core::prober::safe_fetch;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf).await;
            let resp = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let allow = [port];
    let err = safe_fetch(
        &format!("http://127.0.0.1:{port}/start"),
        None,
        5.0,
        65536,
        &allow,
    )
    .await
    .expect_err("redirect to unallowed loopback port must fail");
    assert!(
        err.to_string().to_lowercase().contains("blocked") || err.to_string().contains("loopback"),
        "unexpected error: {err}"
    );
    srv.abort();
}

#[test]
fn test_drainer_full_calldata_srcdoc_and_control_char_obfuscation() {
    let html_calldata = r#"<html><body>
        <script>const data = "0x095ea7b3000000000000000000000000deadbeef"; const order = "0xb3a34c4c0000";</script>
        <iframe srcdoc="<script>setApprovalForAll(0x123)</script><a href='java&#x09;script:eth_sendTransaction()'>go</a>"></iframe>
    </body></html>"#;
    let res = analyze_html(html_calldata);
    assert!(res.is_malicious);
    assert!(res.selectors.contains(&"0x095ea7b3".to_string()));
    assert!(res.selectors.contains(&"0xb3a34c4c".to_string()));
    assert!(res.signals.iter().any(|s| s == "Seaport(0xfb0f3ee1)"));
    assert!(res.signals.iter().any(|s| s.contains("setApprovalForAll")));
    assert!(res.signals.iter().any(|s| s == "eth_sendTransaction"));
}

#[test]
fn test_registry_idna_homograph_and_abi_trailing_garbage() {
    use vantage_core::registry::normalize_domain;
    assert_eq!(
        normalize_domain("\u{0430}pple.com").unwrap(),
        "xn--pple-43d.com"
    );

    let mut hex_valid = String::from("0x");
    hex_valid.push_str(&format!("{:064x}", 1u64));
    hex_valid.push_str(&format!("{:064x}", 8500u64));
    hex_valid.push_str(&format!("{:064x}", 1u64));
    hex_valid.push_str(&format!("{:064x}", 1_700_000_000u64));
    assert!(decode_is_domain_flagged_result(&hex_valid).is_ok());

    let mut hex_garbage = hex_valid.clone();
    hex_garbage.push_str("zzzz");
    assert!(decode_is_domain_flagged_result(&hex_garbage).is_err());

    let mut hex_short = hex_valid[..100].to_string();
    hex_short.push_str(&"0".repeat(20));
    assert!(decode_is_domain_flagged_result(&hex_short).is_err());
}

#[test]
fn test_reward_hard_gate_sybil_no_dom_and_unverified_consensus() {
    let err_obs = MinerObservation {
        uid: 1,
        evidence_valid: true,
        canary_passed: true,
        status_class: "error".to_string(),
        ..Default::default()
    };
    assert!(!passes_hard_gate(&err_obs));

    let syb_a = MinerObservation {
        uid: 11,
        ip_prefix_hash: Some("shared_24".to_string()),
        dom_hash: None,
        ..Default::default()
    };
    let syb_b = MinerObservation {
        uid: 12,
        ip_prefix_hash: Some("shared_24".to_string()),
        dom_hash: None,
        ..Default::default()
    };
    let unique_no_dom = MinerObservation {
        uid: 13,
        ip_prefix_hash: Some("unique_24".to_string()),
        dom_hash: None,
        ..Default::default()
    };
    let sf = compute_sybil_factors(&[syb_a, syb_b, unique_no_dom]);
    assert!((sf[&11] - 0.5).abs() < 1e-9);
    assert!((sf[&12] - 0.5).abs() < 1e-9);
    assert!((sf[&13] - 1.0).abs() < 1e-9);

    let unv_a = MinerObservation {
        uid: 21,
        ip_prefix_hash: None,
        dom_hash: Some("dom1".to_string()),
        region: Some("EU-DE".to_string()),
        ..Default::default()
    };
    let unv_b = MinerObservation {
        uid: 22,
        ip_prefix_hash: None,
        dom_hash: Some("dom2".to_string()),
        region: Some("EU-DE".to_string()),
        ..Default::default()
    };
    let cs = compute_consensus_scores(&[unv_a, unv_b]);
    assert_eq!(cs[&21], 0.0);
    assert_eq!(cs[&22], 0.0);

    assert_eq!(
        normalise_weight_vector(&[f64::NAN, 1.0, f64::INFINITY], 65535),
        vec![0, 65535, 0]
    );
    assert_eq!(normalise_weight_vector(&[0.5, 0.5], 3), vec![2, 1]);
}

#[test]
fn test_zktls_transcript_merkle_proof_and_tamper_rejection() {
    let signals = vec!["Permit2".to_string(), "eth_sendTransaction".to_string()];
    let input = TranscriptInput {
        host: "airdrop.example",
        resolved_ip: Some("93.184.216.34"),
        tls_cert_sha256: Some("aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff66667777888899990000"),
        status_code: 200,
        final_url: "https://airdrop.example/claim",
        body_sha256: "1234abcd",
        dom_hash: "deadbeef01234567",
        drainer_signals: &signals,
        task_id: "task-merkle-1",
        nonce: "nonce-merkle-1",
        epoch_id: 42,
        blinded_prefix_nullifier: Some("nullifier-42"),
    };
    let commitment = build_transcript_commitment(&input);

    for idx in 0..4 {
        let proof = build_transcript_leaf_proof(&commitment, idx).expect("proof");
        assert!(
            verify_transcript_leaf_proof(&commitment.transcript_root, &proof),
            "proof failed for leaf index {idx}"
        );
    }

    // Tamper 1 char of tls_cert_sha256 -> leaf_0 and root must change; old proof must fail
    let mut tampered_tls = input.clone();
    tampered_tls.tls_cert_sha256 =
        Some("baaa1111bbbb2222cccc3333dddd4444eeee5555ffff66667777888899990000");
    let tampered_tls_commit = build_transcript_commitment(&tampered_tls);
    assert_ne!(
        tampered_tls_commit.transcript_root,
        commitment.transcript_root
    );
    let old_p0 = build_transcript_leaf_proof(&commitment, 0).unwrap();
    assert!(!verify_transcript_leaf_proof(
        &tampered_tls_commit.transcript_root,
        &old_p0
    ));

    // Tamper 1 char of dom_hash -> leaf_2 and root must change; old proof must fail
    let mut tampered_dom = input;
    tampered_dom.dom_hash = "eeadbeef01234567";
    let tampered_dom_commit = build_transcript_commitment(&tampered_dom);
    assert_ne!(
        tampered_dom_commit.transcript_root,
        commitment.transcript_root
    );
    let old_p2 = build_transcript_leaf_proof(&commitment, 2).unwrap();
    assert!(!verify_transcript_leaf_proof(
        &tampered_dom_commit.transcript_root,
        &old_p2
    ));
}

#[test]
fn test_blinded_epoch_prefix_nullifier_and_synapse_hybrid_pqc() {
    let salt = b"epoch-salt-v1";
    let p1 = ip_to_prefix_cidr("114.124.200.12".parse().unwrap());
    let p2 = ip_to_prefix_cidr("114.124.200.99".parse().unwrap());
    assert_eq!(p1, "114.124.200.0/24");
    assert_eq!(p1, p2);

    let n_a_42 = compute_blinded_prefix_nullifier(salt, &p1, 42).unwrap();
    let n_b_42 = compute_blinded_prefix_nullifier(salt, &p2, 42).unwrap();
    let n_a_43 = compute_blinded_prefix_nullifier(salt, &p1, 43).unwrap();
    assert_eq!(n_a_42, n_b_42);
    assert_ne!(n_a_42, n_a_43);

    let kp = HybridKeypair::from_seed([0x77u8; 32]);
    let pk = kp.public_key();
    let mut syn = VantageProbeSynapse::new("t-pqc", "live_probe", "https://example.com");
    syn.nonce = "npqc".to_string();
    syn.miner_uid = Some(7);
    syn.evidence_hash = Some(compute_evidence_hash(&syn));
    let hsig = sign_synapse_hybrid(&mut syn, &kp).expect("sign hybrid");
    assert!(verify_synapse_hybrid_signature(&syn, &pk));
    assert!(verify_hybrid(
        &pk,
        &canonical_evidence_payload(&syn),
        CTX_EVIDENCE_V1,
        &hsig
    ));
    assert!(!verify_hybrid(
        &pk,
        &canonical_evidence_payload(&syn),
        CTX_WITNESS_V1,
        &hsig
    ));
}

#[test]
fn test_structural_dom_hash_dynamic_invariance_and_drainer_sensitivity() {
    let dyn_a = r#"<!doctype html><html lang="en"><head><meta name="csrf-token" content="tokA1111222233334444555566667777"><script nonce="nonce-alpha-111" src="/app.js?v=17000001&cb=111" integrity="sha384-aaa"></script></head><body data-ray-id="ray-aaa-111" data-request-id="550e8400-e29b-41d4-a716-446655440000"><!-- comment A --><div data-nonce="dn1">Hello DeFi</div></body></html>"#;
    let dyn_b = r#"<!doctype html><html lang="en"><head><meta name="csrf-token" content="tokB9999888877776666555544443333"><script nonce="nonce-beta-222" src="/app.js?v=17000099&cb=222" integrity="sha384-bbb"></script></head><body data-ray-id="ray-bbb-222" data-request-id="6ba7b810-9dad-11d1-80b4-00c04fd430c8"><!-- comment B --><div data-nonce="dn2">Hello DeFi</div></body></html>"#;
    let dyn_cloaked = r#"<!doctype html><html lang="en"><head><script nonce="nonce-gamma-333"></script></head><body><script>const p="Permit2"; eth_sendTransaction();</script></body></html>"#;

    let a = analyze_html(dyn_a);
    let b = analyze_html(dyn_b);
    let c = analyze_html(dyn_cloaked);

    assert_ne!(a.dom_hash, b.dom_hash);
    assert_eq!(a.structural_dom_hash, b.structural_dom_hash);
    assert!(!a.is_malicious);
    assert!(c.is_malicious);
    assert_ne!(a.structural_dom_hash, c.structural_dom_hash);
}

#[test]
fn test_incentive_anti_gaming_asn_ipv6_slash48_sybil_and_cold_start_ema() {
    use vantage_core::asn_verifier::classify_miner_asn_tier;
    use vantage_core::protocol::compute_ip_prefix_hash;
    use vantage_core::reward::{compute_epoch_ema, effective_tier_multiplier, score_response};

    // 1. Expanded VPS ASNs must override residential claims to datacenter
    for asn in [
        "AS51167", "AS60781", "AS28753", "AS9009", "AS12876", "AS45102", "AS37963", "AS36352",
        "AS36007", "AS47583", "AS174", "AS24961", "AS197540", "AS212238",
    ] {
        let (tier, src) = classify_miner_asn_tier(None, Some(asn), "residential", None);
        assert_eq!(tier, "datacenter", "ASN {asn} must be datacenter");
        assert_eq!(src, "datacenter_asn_override");
    }

    // 2. Unverified residential claim penalized to 0.50x vs 1.0x verified
    let verified_obs = MinerObservation {
        uid: 1,
        correctness: 0.90,
        asn_tier: "residential".to_string(),
        asn_verified: true,
        ..Default::default()
    };
    let unverified_obs = MinerObservation {
        uid: 2,
        correctness: 0.90,
        asn_tier: "residential".to_string(),
        asn_verified: false,
        ..Default::default()
    };
    assert!((effective_tier_multiplier("residential", true) - 1.0).abs() < 1e-9);
    assert!((effective_tier_multiplier("residential", false) - 0.50).abs() < 1e-9);
    assert!(
        (score_response(&unverified_obs, 1.0) - 0.5 * score_response(&verified_obs, 1.0)).abs()
            < 1e-5
    );

    // 3. IPv6 /48 Sybil bucketing prevents /64 splitting
    let h1 = compute_ip_prefix_hash("2001:db8:1234:0001::1").unwrap();
    let h2 = compute_ip_prefix_hash("2001:db8:1234:0002::1").unwrap();
    let h3 = compute_ip_prefix_hash("2001:db8:5678:0001::1").unwrap();
    assert_eq!(h1, h2);
    assert_ne!(h1, h3);

    // 4. Missing ip_prefix_hash groups together into __unverified_prefix__ with 1/k decay
    let sf = compute_sybil_factors(&[
        MinerObservation {
            uid: 10,
            ip_prefix_hash: None,
            ..Default::default()
        },
        MinerObservation {
            uid: 11,
            ip_prefix_hash: Some("".to_string()),
            ..Default::default()
        },
        MinerObservation {
            uid: 12,
            ip_prefix_hash: Some("solo".to_string()),
            ..Default::default()
        },
    ]);
    assert!((sf[&10] - 0.5).abs() < 1e-9);
    assert!((sf[&11] - 0.5).abs() < 1e-9);
    assert!((sf[&12] - 1.0).abs() < 1e-9);

    // 5. Cold-start EMA on epoch 2+ uses prior = 0.0 for newly rotated UIDs
    let mut prev = std::collections::BTreeMap::new();
    prev.insert(1, 0.85);
    let obs = vec![
        MinerObservation {
            uid: 1,
            correctness: 0.95,
            ip_prefix_hash: Some("p1".to_string()),
            dom_hash: Some("d1".to_string()),
            region: Some("APAC-ID".to_string()),
            ..Default::default()
        },
        MinerObservation {
            uid: 99,
            correctness: 0.95,
            ip_prefix_hash: Some("p2".to_string()),
            dom_hash: Some("d1".to_string()),
            region: Some("APAC-ID".to_string()),
            ..Default::default()
        },
    ];
    let ema2 = compute_epoch_ema(&obs, Some(&prev), 0.20).unwrap();
    let raw_99 = score_response(&obs[1], 1.0);
    assert!((ema2[&99] - (0.20 * raw_99)).abs() < 1e-6);
}

#[test]
fn test_extract_signal_window_drainer_first_beats_webdriver_padding_evasion() {
    use vantage_core::drainer::{analyze_script_js, extract_signal_window};

    let padding = "const benign = 1;\n".repeat(4800); // ~86,400 bytes
    let payload = format!(
        "if (navigator.webdriver) {{ console.log('ok'); }}\n{}\nconst p = 'Permit2'; window.ethereum.request({{method:'eth_signTypedData_v4'}});",
        padding
    );
    assert!(payload.len() > 85_000);
    let window = extract_signal_window(&payload, 16_384);
    assert!(window.len() <= 16_384);
    assert!(window.contains("Permit2"));
    let analysis = analyze_script_js(&window);
    assert!(analysis.is_malicious);
    assert!(analysis.signals.contains(&"Permit2".to_string()));
    assert!(analysis
        .signals
        .contains(&"eth_signTypedData_v4".to_string()));
}

// ---------------------------------------------------------------- mechanism v2 (parity-locked)

mod mechanism_v2 {
    use std::collections::BTreeMap;

    use vantage_core::drainer::has_volatile_markup;
    use vantage_core::reward::{
        apply_reserve_burn, compute_collusion_clusters, compute_collusion_factors,
        compute_epoch_ema, normalise_weight_vector, normalize_weight_units, score_response,
        MinerObservation, QUALITY_EMISSION_TARGET, RESERVE_BURN_UID, WEIGHTS_POWER, WEIGHT_UNITS,
    };

    fn obs(uid: i64, prefix: &str, region: &str) -> MinerObservation {
        MinerObservation {
            uid,
            correctness: 0.9,
            geo_score: 0.95,
            discovery_novelty: 0.8,
            latency_ms: 1200.0,
            ip_prefix_hash: Some(prefix.to_string()),
            region: Some(region.to_string()),
            ..Default::default()
        }
    }

    fn scores(pairs: &[(i64, f64)]) -> BTreeMap<i64, f64> {
        pairs.iter().copied().collect()
    }

    #[test]
    fn reserve_burn_routes_mediocre_share_to_uid0() {
        let out = apply_reserve_burn(
            &scores(&[(0, 0.0), (1, 0.11), (2, 0.08)]),
            Some(RESERVE_BURN_UID),
            QUALITY_EMISSION_TARGET,
            true,
            WEIGHTS_POWER,
        )
        .unwrap();
        assert!(out.triggered);
        assert_eq!(out.units.values().sum::<i64>(), WEIGHT_UNITS);
        assert_eq!(out.units[&0], 816_667);
        assert!(out.weights[&1] + out.weights[&2] < 0.19);
    }

    #[test]
    fn reserve_burn_is_inert_at_full_quality_and_total_without_hard_gate() {
        let full = apply_reserve_burn(
            &scores(&[(0, 0.0), (1, 0.9), (2, 0.7)]),
            Some(0),
            QUALITY_EMISSION_TARGET,
            true,
            WEIGHTS_POWER,
        )
        .unwrap();
        assert!(!full.triggered);
        assert_eq!(full.units[&0], 0);
        let plain = normalize_weight_units(&scores(&[(1, 0.9), (2, 0.7)]), WEIGHTS_POWER).unwrap();
        assert_eq!(full.units[&1], plain[&1]);
        let none = apply_reserve_burn(
            &scores(&[(0, 0.0), (1, 0.4)]),
            Some(0),
            QUALITY_EMISSION_TARGET,
            false,
            WEIGHTS_POWER,
        )
        .unwrap();
        assert_eq!(none.units[&0], WEIGHT_UNITS);
        assert_eq!(none.reserve_burn_share, 1.0);
    }

    #[test]
    fn fixed_point_tie_break_and_u16_sum_are_exact() {
        let tie: BTreeMap<i64, f64> = (1..=7).map(|u| (u, 0.3)).collect();
        let units = normalize_weight_units(&tie, WEIGHTS_POWER).unwrap();
        assert_eq!(units.values().sum::<i64>(), WEIGHT_UNITS);
        // 1_000_000 / 7 = 142_857 r 1: the single remainder unit goes to the lowest UID.
        assert_eq!(units[&1], 142_858);
        assert!((2..=7).all(|u| units[&u] == 142_857));
        let floats: Vec<f64> = units.values().map(|&c| c as f64 / 1e6).collect();
        let u16v = normalise_weight_vector(&floats, 65535);
        assert_eq!(u16v.iter().map(|&x| u32::from(x)).sum::<u32>(), 65535);
    }

    #[test]
    fn cross_prefix_relay_mirror_is_clustered_and_honest_consensus_is_not() {
        let mut ring = vec![obs(2, "pA", "APAC-ID"), obs(3, "pB", "EU-DE")];
        for o in &mut ring {
            o.dom_hash = Some("sha-shared".into());
            o.baseline_dom_hash = Some("sha-base".into());
            o.volatile_markup = true;
        }
        let mut honest = obs(1, "pH", "LATAM-BR");
        honest.dom_hash = Some("sha-own".into());
        honest.baseline_dom_hash = Some("sha-base".into());
        honest.volatile_markup = true;
        let mut all = vec![honest.clone()];
        all.extend(ring.clone());
        assert_eq!(compute_collusion_clusters(&all), vec![vec![2, 3]]);
        assert_eq!(compute_collusion_factors(&all)[&2], 0.5);
        let ema = compute_epoch_ema(&all, None, 0.2).unwrap();
        assert!(ema[&2] + ema[&3] < ema[&1]);

        // Static page that matches the validator's own baseline: never a mirror.
        for o in &mut all {
            o.dom_hash = Some("static".into());
            o.baseline_dom_hash = Some("static".into());
        }
        assert!(compute_collusion_clusters(&all).is_empty());

        // Same-region pairs across distinct /24 prefixes returning byte-identical volatile HTML
        // differing from baseline MUST also cluster (M-4).
        let mut same_a = obs(10, "pX", "APAC-ID");
        same_a.dom_hash = Some("sha-mirror".into());
        same_a.baseline_dom_hash = Some("sha-base".into());
        same_a.volatile_markup = true;
        let mut same_b = obs(11, "pY", "APAC-ID");
        same_b.dom_hash = Some("sha-mirror".into());
        same_b.baseline_dom_hash = Some("sha-base".into());
        same_b.volatile_markup = true;
        assert_eq!(
            compute_collusion_clusters(&[same_a, same_b]),
            vec![vec![10, 11]]
        );
    }

    #[test]
    fn false_positive_trust_penalty_halves_and_zeroes_detection() {
        let honest = obs(1, "pA", "APAC-ID");
        let mut spam = obs(2, "pB", "APAC-ID");
        spam.correctness = 1.0;
        spam.false_positive = true;
        assert!(score_response(&spam, 1.0) < 0.5 * score_response(&honest, 1.0));
    }

    #[test]
    fn volatile_markup_detector_ignores_static_artifacts() {
        assert!(has_volatile_markup(r#"<script nonce="abc"></script>"#));
        assert!(has_volatile_markup(r#"<a href="/x?cb=12345">x</a>"#));
        assert!(!has_volatile_markup(
            r#"<script integrity="sha384-x" src="/a.js?v=2"></script>"#
        ));
    }
}
