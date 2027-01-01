//! Single-binary CLI entrypoint for Vantage Rust Engine (`vantage.exe`).

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use serde_json::json;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use vantage_core::asn_verifier::classify_miner_asn_tier;
use vantage_core::drainer::{analyze_html, analyze_phishing_lure_html, compute_cloaking_delta};
use vantage_core::pqc::{
    verify_hybrid, verify_hybrid_request, HybridKeypair, HybridVerifyRequest, CTX_WITNESS_V1,
};
use vantage_core::prober::{safe_fetch, sanitize_target_url};
use vantage_core::protocol::{compute_ip_prefix_hash, VantageProbeSynapse};
use vantage_core::registry::{
    build_registry_commitment, compute_domain_hash, encode_is_domain_flagged_call, keccak256_hex,
};
use vantage_core::reward::{
    compute_epoch_ema, compute_epoch_weights, compute_sybil_factors, normalise_weight_vector,
    run_yuma_consensus_simulation, MinerObservation, ValidatorProfile, U16_MAX_SCALE,
};
use vantage_core::tier0_sim::{simulate_tier0, Tier0SimulationRequest, PERMIT2_CONTRACT};
use vantage_core::tier1_sandbox::run_tier1_sandbox_probe;
use vantage_core::zktls::{
    build_redacted_presentation, verify_redacted_presentation, TlsnBuildParams,
};
use vantage_services::canary::{
    canary_router_with_proxy, parse_canary_trusted_proxies, CanaryRegistry,
};
use vantage_services::cluster::{run_cluster, ClusterConfig};
use vantage_services::egress_witness::{witness_router, WitnessConfig};
use vantage_services::gateway::{gateway_router, parse_miner_endpoint_binding, GatewayConfig};
use vantage_services::miner::{miner_router, MinerConfig};
use vantage_services::relay::{
    build_relay_http_client, enqueue_via_relay, relay_router, run_relay_worker, RelayConfig,
    DEFAULT_PULL_WAIT_MS,
};
use vantage_services::validator::{query_http_miners_per_miner, BaseValidator, MinerDispatch};

#[derive(Parser, Debug)]
#[command(name = "vantage", version, about = "Vantage Native Rust Subnet Engine")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run full single-process local cluster (Canary + 5 Miners + Validator + API Gateway)
    Cluster {
        #[arg(long, default_value_t = false)]
        no_web: bool,
        #[arg(long, default_value_t = 45)]
        interval: u64,
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8080)]
        port: u16,
        #[arg(long, default_value_t = 8090)]
        canary_port: u16,
        #[arg(long, default_value_t = 8091)]
        miner_base_port: u16,
        #[arg(long, default_value = ".vantage_runtime/validator_state.json")]
        state_path: PathBuf,
        #[arg(long, default_value = "vantage.db")]
        db_path: PathBuf,
    },
    /// Run standalone Axum API Gateway
    Gateway {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8080)]
        port: u16,
    },
    /// Run standalone Regional Geo-Miner node
    Miner {
        #[arg(long, default_value_t = 1)]
        uid: i64,
        #[arg(long, default_value = "APAC-ID")]
        region: String,
        #[arg(long, default_value = "AS7713")]
        asn: String,
        #[arg(long, default_value = "residential")]
        asn_tier: String,
        /// Leave empty: the validator reads the address itself, and a wrong claim fails its canaries.
        #[arg(long, default_value = "")]
        ip_prefix_hash: String,
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8091)]
        port: u16,
        #[arg(long, env = "VANTAGE_HMAC_SECRET")]
        hmac_secret: Option<String>,
        #[arg(long, env = "VANTAGE_ALLOWED_HOTKEYS", value_delimiter = ',')]
        allowed_hotkeys: Vec<String>,
        #[arg(long, env = "VANTAGE_MINER_KEYPAIR_SEED_HEX")]
        keypair_seed: Option<String>,
        /// Bittensor sr25519 hotkey seed (the hotkey file's `secretSeed`): receiver identity for
        /// btauth/1 and sr25519 response signing, as the Python miner does in Bittensor mode.
        #[arg(long, env = "VANTAGE_MINER_SR25519_SEED_HEX")]
        sr25519_seed: Option<String>,
        /// Accept only btauth/1 signed validator requests (Python Bittensor-mode parity).
        #[arg(long, default_value_t = false)]
        require_btauth: bool,
        #[arg(long, default_value_t = false)]
        allow_local_canary: bool,
        #[arg(long, default_value_t = false)]
        allow_open: bool,
        /// Optional outbound CGNAT relay URL (runs outbound pull-worker instead of binding inbound TCP)
        #[arg(long, env = "VANTAGE_RELAY_URL")]
        relay_url: Option<String>,
        /// Long-poll wait duration in milliseconds when running in CGNAT relay worker mode
        #[arg(long, default_value_t = DEFAULT_PULL_WAIT_MS)]
        relay_wait_ms: u64,
        /// Optional HMAC secret used to authenticate miner pull/submit calls to the CGNAT relay
        #[arg(long, env = "VANTAGE_RELAY_MINER_HMAC_SECRET")]
        relay_hmac_secret: Option<String>,
        /// Evaluation/demo only: fraction in [0.0, 1.0] of probes answered with a fabricated
        /// clean page instead of a real fetch (deterministic schedule). Default 0.0.
        #[arg(long, env = "VANTAGE_CHEAT_FRACTION", value_parser = parse_cheat_fraction_arg)]
        cheat_fraction: Option<f64>,
        /// Fail closed on Tier-2 probes when Playwright/browser bridge is unavailable.
        #[arg(long, default_value_t = false)]
        require_playwright_tier2: bool,
        /// Strict production/benchmark mode: require Tier-2 browser and reject synthetic fixtures.
        #[arg(long, default_value_t = false)]
        strict_mode: bool,
    },
    /// Run standalone CGNAT Outbound Relay service for home-lab miners behind ISP NAT
    Relay {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8098)]
        port: u16,
        #[arg(long, env = "VANTAGE_RELAY_VALIDATOR_HOTKEYS", value_delimiter = ',')]
        validator_hotkeys: Vec<String>,
        #[arg(long, env = "VANTAGE_RELAY_MINER_HOTKEYS", value_delimiter = ',')]
        miner_hotkeys: Vec<String>,
        #[arg(long, env = "VANTAGE_RELAY_MINER_UID_BINDINGS", value_delimiter = ',')]
        miner_uid_bindings: Vec<String>,
        /// Validator state JSON. Every hotkey registered on the subnet may then pull the work of
        /// its own UID, without an entry in the two lists above.
        #[arg(long, env = "VANTAGE_RELAY_MINER_ROSTER")]
        miner_roster: Option<PathBuf>,
        #[arg(long, env = "VANTAGE_RELAY_VALIDATOR_HMAC_SECRET")]
        validator_hmac_secret: Option<String>,
        #[arg(long, env = "VANTAGE_RELAY_MINER_HMAC_SECRET")]
        miner_hmac_secret: Option<String>,
        #[arg(long, default_value_t = false)]
        allow_open: bool,
    },
    /// Run standalone Validator step or loop
    Validator {
        #[arg(long)]
        target_url: String,
        #[arg(long, default_value = "APAC-ID")]
        target_region: String,
        #[arg(long, value_delimiter = ',', default_value = "http://127.0.0.1:8091")]
        miners: Vec<String>,
        #[arg(long, env = "VANTAGE_RELAY_URL")]
        relay_url: Option<String>,
        #[arg(long)]
        state_path: Option<PathBuf>,
        #[arg(long, env = "VANTAGE_HMAC_SECRET")]
        hmac_secret: Option<String>,
        #[arg(long, env = "VANTAGE_VALIDATOR_CALLER_SEED_HEX")]
        caller_seed: Option<String>,
        #[arg(long, env = "VANTAGE_CALLER_HOTKEY")]
        caller_hotkey: Option<String>,
        #[arg(long, env = "VANTAGE_WITNESS_SECRET")]
        witness_secret: Option<String>,
        #[arg(long, env = "VANTAGE_REQUIRE_RTT_ATTESTATION", default_value_t = false)]
        require_rtt: bool,
        #[arg(long, default_value_t = false)]
        strict_geo: bool,
        /// Require real browser execution on Tier-2 probes (reject HTTP fallback/fixtures).
        #[arg(long, default_value_t = false)]
        strict_tier2: bool,
        /// Strict production/benchmark mode: enforce Tier-2 browser checks and reject synthetic evidence.
        #[arg(long, default_value_t = false)]
        strict_mode: bool,
        #[arg(long, default_value_t = false)]
        once: bool,
        #[arg(long, default_value_t = 30)]
        interval: u64,
    },
    /// Run standalone deterministic Canary server
    Canary {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8090)]
        port: u16,
        #[arg(long, env = "VANTAGE_CANARY_BEACON_SECRET")]
        beacon_secret: Option<String>,
        #[arg(long, default_value_t = false)]
        trust_reverse_proxy: bool,
        #[arg(long, env = "VANTAGE_CANARY_TRUSTED_PROXIES", default_value = "")]
        trusted_proxies: String,
    },
    /// Run standalone Egress Witness microservice
    Witness {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8096)]
        port: u16,
        #[arg(long, env = "VANTAGE_WITNESS_REGION")]
        region: Option<String>,
        #[arg(
            long,
            env = "VANTAGE_TRUST_X_FORWARDED_FOR",
            num_args = 0..=1,
            default_missing_value = "true"
        )]
        trust_x_forwarded_for: Option<String>,
        #[arg(long, env = "VANTAGE_ASN_DB_PATH")]
        asn_db_path: Option<String>,
    },
    /// Emit deterministic cross-language JSON test vectors for Python parity verification
    ParityJson,
    /// Tier-0: execute a pending transaction with revm on a lazily forked chain (nothing is sent)
    Simulate {
        /// JSON-RPC endpoint to fork, e.g. an Ethereum mainnet or Subtensor EVM RPC
        #[arg(long, env = "VANTAGE_SIMULATION_RPC_URL")]
        rpc_url: String,
        #[arg(long)]
        from: String,
        /// Target contract; omit to simulate a deployment
        #[arg(long)]
        to: Option<String>,
        #[arg(long, default_value = "0x")]
        data: String,
        /// Call value in wei (decimal)
        #[arg(long, default_value = "0")]
        value: String,
        /// Block to fork (default: latest)
        #[arg(long)]
        block: Option<u64>,
        /// Comma-separated spenders treated as trusted (routers you already use)
        #[arg(long, value_delimiter = ',')]
        trusted: Vec<String>,
        /// Skip the eth_createAccessList prefetch and read state lazily during execution
        #[arg(long, default_value_t = false)]
        no_prefetch: bool,
    },
    /// Tier-1: run a page's scripts in the 2 MiB QuickJS sandbox against a zero-key honey wallet
    Jsbox {
        /// HTML file to analyze
        #[arg(long)]
        file: PathBuf,
        /// URL the page was served from
        #[arg(long, default_value = "https://example.invalid/")]
        url: String,
        /// Sandbox memory limit in MiB
        #[arg(long, default_value_t = 2)]
        memory_mb: usize,
        /// Wall-clock budget in milliseconds
        #[arg(long, default_value_t = 300)]
        budget_ms: u64,
        /// External script already fetched, as SRC=PATH (repeatable)
        #[arg(long = "external")]
        external: Vec<String>,
        #[arg(long, default_value_t = 0x5eed)]
        seed: u64,
    },
    /// Tier-1: phishing-origin probability from the local ONNX classifier (tract)
    OriginScore {
        /// Hosts or URLs to score
        hosts: Vec<String>,
        /// Repeat each inference this many times and report the median latency
        #[arg(long, default_value_t = 200)]
        iterations: u32,
    },
    /// Benchmark core Rust engines (drainer parser, Keccak registry IDs, Yuma simulation)
    Bench {
        #[arg(long, default_value_t = 2000)]
        iterations: usize,
    },
    /// Verify a hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 signature (JSON from stdin)
    VerifyHybrid,
    /// Run deterministic Tier-0 EVM/SVM simulation on a JSON Tier0SimulationRequest from stdin
    SimulateTier0,
    /// Check relay reachability, public IP/ASN tier, and Finney NetUID 682 head before mining
    MinerCheck {
        #[arg(long, default_value = "https://48-193-41-41.sslip.io")]
        relay_url: String,
        #[arg(long, default_value = "https://test.finney.opentensor.ai")]
        finney_rpc_url: String,
        #[arg(long)]
        region: Option<String>,
        #[arg(long)]
        asn: Option<String>,
        #[arg(long, default_value_t = false)]
        mobile: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

fn parse_cheat_fraction_arg(raw: &str) -> Result<f64, String> {
    vantage_services::miner::parse_cheat_fraction(raw)
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

fn build_parity_json() -> serde_json::Value {
    let ev_hex = "11".repeat(32);
    let mut registry_vectors = Vec::new();
    for (domain, region, delta) in [
        ("  Example.COM. ", "APAC-ID", 0.85),
        ("example.com", "LATAM-BR", 0.50),
        ("xn--pple-43d.com", "EU-DE", 0.75),
        ("Claim-Airdrop.Example.", "APAC-ID", 0.85),
    ] {
        let dh = compute_domain_hash(domain).expect("domain hash");
        let calldata = encode_is_domain_flagged_call(&dh);
        let commitment = build_registry_commitment(domain, &ev_hex, delta, region).expect("commit");
        registry_vectors.push(json!({
            "domain": domain,
            "target_region": region,
            "cloaking_delta": delta,
            "domain_hash": commitment.domain_hash,
            "evidence_bytes32": commitment.evidence_bytes32,
            "cloaking_delta_bps": commitment.cloaking_delta_bps,
            "report_id": commitment.report_id,
            "is_domain_flagged_calldata": format!("0x{}", hex::encode(calldata)),
        }));
    }

    let clean_html = "<!doctype html><html><head><title>Docs</title></head><body><h1>Docs</h1><p>Read-only guide.</p></body></html>";
    let cloaked_html = "<!doctype html><html><head><title>Claim</title></head><body><h1>Claim Now</h1><script>const p='Permit2'; const s='0xfb0f3ee1'; eth_sendTransaction();</script></body></html>";
    let cloaking_delta_vectors = json!({
        "identical_200_200": compute_cloaking_delta(clean_html, clean_html, 200, 200),
        "benign_vs_cloaked_200_200": compute_cloaking_delta(clean_html, cloaked_html, 200, 200),
        "status_200_vs_403": compute_cloaking_delta(clean_html, clean_html, 200, 403),
        "status_200_vs_206": compute_cloaking_delta(clean_html, clean_html, 200, 206),
    });

    // Yuma u16 vectors
    let obs_3 = vec![
        MinerObservation {
            uid: 1,
            correctness: 0.95,
            geo_score: 0.95,
            discovery_novelty: 0.80,
            latency_ms: 1200.0,
            asn_tier: "residential".to_string(),
            ip_prefix_hash: Some("p1".to_string()),
            dom_hash: Some("d1".to_string()),
            region: Some("APAC-ID".to_string()),
            ..Default::default()
        },
        MinerObservation {
            uid: 2,
            correctness: 0.95,
            geo_score: 0.95,
            discovery_novelty: 0.80,
            latency_ms: 200.0,
            asn_tier: "datacenter".to_string(),
            ip_prefix_hash: Some("p2".to_string()),
            dom_hash: Some("d1".to_string()),
            region: Some("EU-DE".to_string()),
            ..Default::default()
        },
        MinerObservation {
            uid: 3,
            correctness: 0.90,
            geo_score: 0.90,
            discovery_novelty: 0.60,
            latency_ms: 1400.0,
            asn_tier: "mobile".to_string(),
            ip_prefix_hash: Some("p3".to_string()),
            dom_hash: Some("d1".to_string()),
            region: Some("LATAM-BR".to_string()),
            ..Default::default()
        },
    ];
    let w3 = compute_epoch_weights(&obs_3, None, 0.20).unwrap();
    let u16_3 = normalise_weight_vector(&[w3[&1], w3[&2], w3[&3]], U16_MAX_SCALE);

    let obs_5_sybil = vec![
        obs_3[0].clone(),
        MinerObservation {
            uid: 2,
            correctness: 0.94,
            geo_score: 0.92,
            discovery_novelty: 0.70,
            latency_ms: 1450.0,
            asn_tier: "mobile".to_string(),
            ip_prefix_hash: Some("p_br_2".to_string()),
            dom_hash: Some("d_p2".to_string()),
            region: Some("LATAM-BR".to_string()),
            ..Default::default()
        },
        MinerObservation {
            uid: 3,
            correctness: 0.95,
            ip_prefix_hash: Some("pref_sybil_sg_shared".to_string()),
            dom_hash: Some("d_clean".to_string()),
            region: Some("APAC-SG".to_string()),
            ..Default::default()
        },
        MinerObservation {
            uid: 4,
            correctness: 0.95,
            asn_tier: "datacenter".to_string(),
            latency_ms: 180.0,
            ip_prefix_hash: Some("pref_eu_4".to_string()),
            dom_hash: Some("d_sp".to_string()),
            region: Some("EU-DE".to_string()),
            ..Default::default()
        },
        MinerObservation {
            uid: 5,
            correctness: 0.95,
            ip_prefix_hash: Some("pref_sybil_sg_shared".to_string()),
            dom_hash: Some("d_clean".to_string()),
            region: Some("APAC-SG".to_string()),
            ..Default::default()
        },
    ];
    let w5 = compute_epoch_weights(&obs_5_sybil, None, 0.20).unwrap();
    let u16_5 = normalise_weight_vector(&[w5[&1], w5[&2], w5[&3], w5[&4], w5[&5]], U16_MAX_SCALE);

    let uniform_u16 = normalise_weight_vector(&[1.0 / 3.0, 1.0 / 3.0, 1.0 / 3.0], U16_MAX_SCALE);
    let vanishing_u16 = normalise_weight_vector(&[0.999999, 0.000001], U16_MAX_SCALE);
    let all_tiny_u16 = normalise_weight_vector(&[1e-8, 2e-8, 1e-8], U16_MAX_SCALE);
    let all_zero_u16 = normalise_weight_vector(&[0.0, 0.0, 0.0], U16_MAX_SCALE);

    let mut asn_vectors = Vec::new();
    let asn_cases: Vec<(Option<&str>, Option<&str>, &str)> = vec![
        (Some("127.0.0.1"), Some("AS24940"), "residential"),
        (Some("127.0.0.1"), Some("AS16509"), "residential"),
        (Some("127.0.0.1"), Some("AS14618"), "residential"),
        (Some("127.0.0.1"), Some("AS15169"), "residential"),
        (Some("127.0.0.1"), Some("AS396982"), "residential"),
        (Some("127.0.0.1"), Some("AS8075"), "residential"),
        (Some("127.0.0.1"), Some("AS13335"), "residential"),
        (Some("127.0.0.1"), Some("AS14061"), "residential"),
        (Some("127.0.0.1"), Some("AS16276"), "residential"),
        (Some("127.0.0.1"), Some("AS20473"), "residential"),
        (Some("127.0.0.1"), Some("AS63949"), "residential"),
        (Some("127.0.0.1"), Some("AS31898"), "residential"),
        (Some("127.0.0.1"), Some("AS51167"), "residential"),
        (Some("127.0.0.1"), Some("AS60781"), "residential"),
        (Some("127.0.0.1"), Some("AS28753"), "residential"),
        (Some("127.0.0.1"), Some("AS9009"), "residential"),
        (Some("127.0.0.1"), Some("AS12876"), "residential"),
        (Some("127.0.0.1"), Some("AS45102"), "residential"),
        (Some("127.0.0.1"), Some("AS37963"), "residential"),
        (Some("127.0.0.1"), Some("AS36352"), "residential"),
        (Some("127.0.0.1"), Some("AS36007"), "residential"),
        (Some("127.0.0.1"), Some("AS47583"), "residential"),
        (Some("127.0.0.1"), Some("AS174"), "residential"),
        (Some("127.0.0.1"), Some("AS24961"), "residential"),
        (Some("127.0.0.1"), Some("AS197540"), "residential"),
        (Some("127.0.0.1"), Some("AS212238"), "residential"),
        (Some("54.160.1.1"), Some("AS7713"), "residential"),
        (Some("138.201.10.5"), Some("AS7713"), "residential"),
        (Some("10.0.0.5"), Some("AS7713"), "residential"),
        (Some("127.0.0.1"), Some("AS7713"), "residential"),
        (None, None, "mobile"),
    ];
    for (ip, asn, tier) in asn_cases {
        let (eff_tier, src) = classify_miner_asn_tier(ip, asn, tier, None);
        asn_vectors.push(json!({
            "observed_ip": ip,
            "claimed_asn": asn,
            "claimed_tier": tier,
            "effective_asn_tier": eff_tier,
            "verification_source": src,
        }));
    }

    let pqc_kp = HybridKeypair::from_seed([0x11u8; 32]);
    let ed_msg = b"vantage-ed25519-cross-lang-parity-v1";
    let ed_sig_hex = pqc_kp.sign_raw_ed25519_hex(ed_msg);

    let dyn_html_a = r#"<!doctype html><html lang="en"><head><meta name="csrf-token" content="tokA1111222233334444555566667777"><script nonce="nonce-alpha-111" src="/app.js?v=17000001&cb=111" integrity="sha384-aaa"></script></head><body data-ray-id="ray-aaa-111" data-request-id="550e8400-e29b-41d4-a716-446655440000"><!-- comment A --><div data-nonce="dn1">Hello DeFi</div></body></html>"#;
    let dyn_html_b = r#"<!doctype html><html lang="en"><head><meta name="csrf-token" content="tokB9999888877776666555544443333"><script nonce="nonce-beta-222" src="/app.js?v=17000099&cb=222" integrity="sha384-bbb"></script></head><body data-ray-id="ray-bbb-222" data-request-id="6ba7b810-9dad-11d1-80b4-00c04fd430c8"><!-- comment B --><div data-nonce="dn2">Hello DeFi</div></body></html>"#;
    let dyn_cloaked = r#"<!doctype html><html lang="en"><head><script nonce="nonce-gamma-333"></script></head><body><script>const p="Permit2"; eth_sendTransaction();</script></body></html>"#;

    let analyze_html_vectors = vec![
        ("dyn_a", analyze_html(dyn_html_a), dyn_html_a),
        ("dyn_b", analyze_html(dyn_html_b), dyn_html_b),
        ("dyn_cloaked", analyze_html(dyn_cloaked), dyn_cloaked),
    ]
    .into_iter()
    .map(|(label, a, raw)| {
        json!({
            "label": label,
            "html": raw,
            "dom_hash": a.dom_hash,
            "structural_dom_hash": a.structural_dom_hash,
            "is_malicious": a.is_malicious,
            "signals": a.signals,
        })
    })
    .collect::<Vec<_>>();

    let ipv6_prefix_vectors = json!({
        "v6_a": compute_ip_prefix_hash("2001:db8:1234:0001::1"),
        "v6_b": compute_ip_prefix_hash("2001:db8:1234:0002::1"),
        "v6_other_48": compute_ip_prefix_hash("2001:db8:5678:0001::1"),
    });

    let missing_pref_obs = vec![
        MinerObservation {
            uid: 1,
            correctness: 0.95,
            ip_prefix_hash: None,
            ..Default::default()
        },
        MinerObservation {
            uid: 2,
            correctness: 0.95,
            ip_prefix_hash: Some("".to_string()),
            ..Default::default()
        },
        MinerObservation {
            uid: 3,
            correctness: 0.95,
            ip_prefix_hash: Some("real_24".to_string()),
            ..Default::default()
        },
    ];
    let missing_pref_sybil = compute_sybil_factors(&missing_pref_obs);

    let mut prev_ema = std::collections::BTreeMap::new();
    prev_ema.insert(1, 0.80);
    let rotated_obs = vec![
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
    let cold_start_ema = compute_epoch_ema(&rotated_obs, Some(&prev_ema), 0.20).unwrap();

    // Stage B: receiver-bound request payload, hotkey-bound canary beacon, spec version,
    // and the sharpening exponent, pinned byte-for-byte against Python.
    let request_payload = vantage_core::protocol::canonical_request_payload(
        "task-parity-1",
        "live_probe",
        "https://claim.example/airdrop",
        "APAC-ID",
        "tier2_browser",
        "0123456789abcdef0123456789abcdef",
        12000,
        "5CallerHotkey",
        1_765_000_000_000,
        &vantage_core::protocol::payload_digest(&json!({"k": "v"})),
        "5ReceiverHotkey",
    );
    let phishing_lure_vectors: Vec<serde_json::Value> = [
        (
            "moonpay_gitbook",
            "https://portal-moonpay-----cdn.gitbook.io/",
            "portal-moonpay-----cdn.gitbook.io",
            "<html><head><title>Moonpay Login</title></head><body><p>Sign in</p></body></html>",
        ),
        (
            "sites_ledger",
            "https://sites.google.com/view/yp9aoek7/ledger-%e8%b4%a8%e6%8a%bceth",
            "sites.google.com",
            "<html><head><title>ETH ledger eth</title></head><body><p>Stake ETH</p></body></html>",
        ),
        (
            "sites_32eth",
            "https://sites.google.com/view/yp9aoek7/32-eth%e5%b9%b4%e5%8c%96%e6%94%b6%e7%9b%8a",
            "sites.google.com",
            "<html><head><title>32 ETH</title></head><body><p>32 ETH yield</p></body></html>",
        ),
        (
            "typosquat_exodue",
            "https://exodue.com/",
            "exodue.com",
            "<html><head><title>Home</title></head><body></body></html>",
        ),
        (
            "posing_saved_copy",
            "https://infinitiassests.com/",
            "infinitiassests.com",
            "<!-- saved from url=(0022)https://www.example.org/ --><html><head><title>Home</title></head><body></body></html>",
        ),
        (
            "posing_canonical",
            "https://saturn-desktop.org/",
            "saturn-desktop.org",
            "<html><head><title>Saturn</title><link rel=\"canonical\" href=\"https://saturn.example/\"></head><body></body></html>",
        ),
        (
            "posing_lure_name",
            "https://sceptre-advent.icu/",
            "sceptre-advent.icu",
            "<html><head><title>Advent Vault</title></head><body><a href='https://docs.sceptre.example/'>Docs</a><button>Connect  Wallet</button></body></html>",
        ),
        (
            "posing_brand_on_free_host",
            "https://x-facebook.blogspot.com/",
            "x-facebook.blogspot.com",
            "<html><head><title>Facebook</title></head><body></body></html>",
        ),
        (
            "real_site_second_address",
            "https://www.saturn.co.id/",
            "www.saturn.co.id",
            "<html><head><title>Saturn</title><link rel=\"canonical\" href=\"https://saturn.example/\"></head><body>Connect wallet <a href='https://saturn.example/'>Home</a></body></html>",
        ),
        (
            "real_site_numbered_mirror",
            "https://goal7.co/",
            "goal7.co",
            "<html><head><title>Goal</title><link rel=\"canonical\" href=\"https://goal.example/\"></head><body></body></html>",
        ),
        (
            "real_article_about_a_brand",
            "https://some-diary.blogspot.com/",
            "some-diary.blogspot.com",
            "<html><head><title>How I left Facebook</title></head><body>We devote a page to it.</body></html>",
        ),
        (
            "official_uniswap",
            "https://app.uniswap.org/",
            "app.uniswap.org",
            "<html><head><title>Uniswap Interface</title></head><body></body></html>",
        ),
    ]
    .into_iter()
    .map(|(label, url, domain, html)| {
        let phish = analyze_phishing_lure_html(url, domain, html);
        json!({
            "label": label,
            "url": url,
            "domain": domain,
            "html": html,
            "is_phishing": phish.is_phishing,
            "risk_score": phish.risk_score,
            "signals": phish.signals,
        })
    })
    .collect();
    json!({
        "stage_b_vectors": {
            "request_payload_hex": hex::encode(&request_payload),
            "beacon_hotkey_bound": vantage_services::validator::canary_beacon_token(
                "0123456789abcdef0123456789abcdef",
                "APAC-ID",
                Some("5ReceiverHotkey"),
                "parity-beacon-secret",
            ),
            "beacon_legacy": vantage_services::validator::canary_beacon_token(
                "0123456789abcdef0123456789abcdef",
                "APAC-ID",
                None,
                "parity-beacon-secret",
            ),
            "spec_version": vantage_core::protocol::SPEC_VERSION,
            "weights_power": vantage_core::reward::WEIGHTS_POWER,
            "cheat_schedule_05": (0u64..8)
                .map(|i| vantage_services::miner::cheat_schedule_hit(i, 0.5))
                .collect::<Vec<bool>>(),
        },
        "keccak256_empty": keccak256_hex(b""),
        "keccak256_abc": keccak256_hex(b"abc"),
        "ed25519_vector": {
            "hotkey": pqc_kp.ed25519_hotkey(),
            "ed25519_pk_hex": pqc_kp.public_key().ed25519_pk_hex,
            "message_hex": hex::encode(ed_msg),
            "signature_hex": ed_sig_hex,
        },
        "registry_vectors": registry_vectors,
        "cloaking_delta_vectors": cloaking_delta_vectors,
        "yuma_u16_vectors": {
            "cohort_3": {
                "u16_weights": u16_3,
                "u16_sum": u16_3.iter().map(|&x| u32::from(x)).sum::<u32>(),
            },
            "cohort_5_sybil": {
                "u16_weights": u16_5,
                "u16_sum": u16_5.iter().map(|&x| u32::from(x)).sum::<u32>(),
            },
            "uniform_3": {
                "u16_weights": uniform_u16,
                "u16_sum": uniform_u16.iter().map(|&x| u32::from(x)).sum::<u32>(),
            },
            "vanishing": {
                "u16_weights": vanishing_u16,
                "u16_sum": vanishing_u16.iter().map(|&x| u32::from(x)).sum::<u32>(),
            },
            "all_tiny": {
                "u16_weights": all_tiny_u16,
                "u16_sum": all_tiny_u16.iter().map(|&x| u32::from(x)).sum::<u32>(),
            },
            "all_zero": {
                "u16_weights": all_zero_u16,
                "u16_sum": all_zero_u16.iter().map(|&x| u32::from(x)).sum::<u32>(),
            },
        },
        "asn_vectors": asn_vectors,
        "analyze_html_vectors": analyze_html_vectors,
        "ipv6_prefix_vectors": ipv6_prefix_vectors,
        "sybil_missing_prefix_vectors": missing_pref_sybil,
        "cold_start_ema_vectors": cold_start_ema,
        "phishing_lure_vectors": phishing_lure_vectors,
        "mechanism_v2_vectors": build_mechanism_v2_vectors(),
    })
}

/// Shared mechanism fixture (`tests/fixtures/mechanism_parity_inputs.json`), compiled in so the
/// Rust and Python engines score exactly the same inputs.
const MECHANISM_PARITY_INPUTS: &str =
    include_str!("../../../../tests/fixtures/mechanism_parity_inputs.json");

fn parity_f64(v: &serde_json::Value) -> f64 {
    match v {
        serde_json::Value::String(s) => match s.as_str() {
            "NaN" => f64::NAN,
            "Infinity" => f64::INFINITY,
            "-Infinity" => f64::NEG_INFINITY,
            other => other.parse().unwrap_or(f64::NAN),
        },
        other => other.as_f64().unwrap_or(f64::NAN),
    }
}

fn parity_score_map(v: &serde_json::Value) -> std::collections::BTreeMap<i64, f64> {
    v.as_object()
        .map(|m| {
            m.iter()
                .filter_map(|(k, val)| k.parse::<i64>().ok().map(|uid| (uid, parity_f64(val))))
                .collect()
        })
        .unwrap_or_default()
}

fn build_mechanism_v2_vectors() -> serde_json::Value {
    use vantage_core::reward::{
        apply_reserve_burn, compute_collusion_clusters, compute_collusion_factors,
        compute_epoch_ema, normalise_weight_vector, normalize_weight_units, MinerObservation,
        WEIGHTS_POWER,
    };
    let inputs: serde_json::Value =
        serde_json::from_str(MECHANISM_PARITY_INPUTS).expect("mechanism parity fixture");

    let burn: Vec<serde_json::Value> = inputs["burn_cases"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|c| {
            let out = apply_reserve_burn(
                &parity_score_map(&c["ema"]),
                c["burn_uid"].as_i64(),
                c["target"].as_f64().unwrap_or(0.6),
                c["any_pass"].as_bool().unwrap_or(true),
                WEIGHTS_POWER,
            )
            .expect("burn");
            json!({
                "name": c["name"],
                "units": out.units,
                "reserve_burn_share": out.reserve_burn_share,
                "miner_share": out.miner_share,
                "top_miner_score": out.top_miner_score,
                "burn_uid": out.burn_uid,
                "triggered": out.triggered,
                "unit_sum": out.units.values().sum::<i64>(),
            })
        })
        .collect();

    let units: Vec<serde_json::Value> = inputs["unit_cases"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|c| {
            let u = normalize_weight_units(&parity_score_map(&c["scores"]), WEIGHTS_POWER)
                .expect("units");
            let floats: Vec<f64> = u.values().map(|&x| x as f64 / 1_000_000.0).collect();
            let u16v = normalise_weight_vector(&floats, 65535);
            json!({
                "name": c["name"],
                "units": u,
                "u16_weights": u16v,
                "u16_sum": u16v.iter().map(|&x| u32::from(x)).sum::<u32>(),
            })
        })
        .collect();

    let observations: Vec<serde_json::Value> = inputs["observation_cases"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|c| {
            let obs: Vec<MinerObservation> =
                serde_json::from_value(c["observations"].clone()).expect("observations");
            let ema = compute_epoch_ema(&obs, None, 0.20).expect("ema");
            let units = normalize_weight_units(&ema, WEIGHTS_POWER).expect("units");
            json!({
                "name": c["name"],
                "clusters": compute_collusion_clusters(&obs),
                "collusion_factors": compute_collusion_factors(&obs),
                "ema": ema,
                "units": units,
            })
        })
        .collect();

    let volatile: Vec<bool> = inputs["volatile_markup_cases"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|c| vantage_core::drainer::has_volatile_markup(c["html"].as_str().unwrap_or("")))
        .collect();

    let verdicts: Vec<Option<&str>> = inputs["canary_verdict_cases"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|c| {
            vantage_services::canary::canary_expected_verdict(
                c["kit"].as_str().unwrap_or(""),
                c["region"].as_str().unwrap_or(""),
            )
        })
        .collect();

    let skills: Vec<f64> = inputs["skill_cases"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|c| {
            let n = |i: usize| c[i].as_u64().unwrap_or(0) as u32;
            vantage_core::reward::detection_skill(n(0), n(1), n(2), n(3))
        })
        .collect();

    json!({
        "detection_skill": skills,
        "burn": burn,
        "units": units,
        "observations": observations,
        "volatile_markup": volatile,
        "canary_verdicts": verdicts,
        "kit_rotation": (0u64..10)
            .map(vantage_services::canary::canary_kit_for_round)
            .collect::<Vec<&str>>(),
        "freshness_token": vantage_services::canary::freshness_token("parity-token"),
        "axon_refresh_due": [
            vantage_services::miner::axon_refresh_due(103_599, 100_000),
            vantage_services::miner::axon_refresh_due(103_600, 100_000),
        ],
        "constants": {
            "quality_emission_target": vantage_core::reward::QUALITY_EMISSION_TARGET,
            "reserve_burn_uid": vantage_core::reward::RESERVE_BURN_UID,
            "false_positive_trust_penalty": vantage_core::reward::FALSE_POSITIVE_TRUST_PENALTY,
            "weight_units": vantage_core::reward::WEIGHT_UNITS,
        },
    })
}

fn run_bench(iterations: usize) -> serde_json::Value {
    let sample_html = r#"<!doctype html><html><head><title>Canary</title></head><body><main data-vantage-canary="drainer-sim"><script>const p="Permit2";const s="0xfb0f3ee1";eth_sendTransaction();</script></main></body></html>"#;

    let t0 = Instant::now();
    let mut detected = 0usize;
    for _ in 0..iterations {
        let res = analyze_html(sample_html);
        if res.is_malicious {
            detected += 1;
        }
    }
    let drainer_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let ev = "11".repeat(32);
    let t1 = Instant::now();
    let mut commits = 0usize;
    for _ in 0..iterations {
        if build_registry_commitment("Claim-Airdrop.Example.", &ev, 0.85, "APAC-ID").is_some() {
            commits += 1;
        }
    }
    let registry_ms = t1.elapsed().as_secs_f64() * 1000.0;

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
            ip_prefix_hash: Some("p1".to_string()),
            dom_hash: Some("d1".to_string()),
            region: Some("APAC-ID".to_string()),
            ..Default::default()
        },
        MinerObservation {
            uid: 2,
            correctness: 0.90,
            asn_tier: "datacenter".to_string(),
            latency_ms: 200.0,
            ip_prefix_hash: Some("p2".to_string()),
            dom_hash: Some("d1".to_string()),
            region: Some("EU-DE".to_string()),
            ..Default::default()
        },
        MinerObservation {
            uid: 3,
            correctness: 0.94,
            ip_prefix_hash: Some("p3".to_string()),
            dom_hash: Some("d1".to_string()),
            region: Some("LATAM-BR".to_string()),
            ..Default::default()
        },
    ];

    let t2 = Instant::now();
    let mut yuma_ok = 0usize;
    for _ in 0..iterations {
        if let Ok(sim) =
            run_yuma_consensus_simulation(&validators, &miners, 0.50, 0.10, true, 4, true)
        {
            if sim
                .crv3_comparison
                .is_some_and(|c| c.copier_penalized_under_crv3)
            {
                yuma_ok += 1;
            }
        }
    }
    let yuma_ms = t2.elapsed().as_secs_f64() * 1000.0;

    let pqc_iters = iterations.clamp(1, 200);
    let kp = HybridKeypair::from_seed([0x42u8; 32]);
    let pk = kp.public_key();
    let pqc_msg = b"vantage-pqc-bench-attestation-v1";
    let t3 = Instant::now();
    let mut pqc_ok = 0usize;
    for _ in 0..pqc_iters {
        let sig = kp.sign_hybrid(pqc_msg, CTX_WITNESS_V1);
        if verify_hybrid(&pk, pqc_msg, CTX_WITNESS_V1, &sig) {
            pqc_ok += 1;
        }
    }
    let pqc_ms = t3.elapsed().as_secs_f64() * 1000.0;

    // 5. Payload JSON-RPC parse benchmark
    let raw_rpc_payload = r#"{"jsonrpc":"2.0","id":1,"method":"eth_signTypedData_v4","params":["0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",{"primaryType":"PermitSingle","domain":{"name":"Permit2","verifyingContract":"0x000000000022d473030f116ddee9f6b43ac78ba3"},"message":{"details":{"token":"0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48","amount":"1461501637330902918203684832716283019655932542975"},"spender":"0xbad0000000000000000000000000000000000bad"}}]}"#;
    let t4 = Instant::now();
    let mut parse_ok = 0usize;
    for _ in 0..iterations {
        if serde_json::from_str::<serde_json::Value>(raw_rpc_payload).is_ok() {
            parse_ok += 1;
        }
    }
    let parse_ms = t4.elapsed().as_secs_f64() * 1000.0;

    // 6. Tier-0 EVM simulation + state-diff + intent mismatch
    let evm_req = Tier0SimulationRequest {
        method: "eth_signTypedData_v4".to_string(),
        params: json!([
            "0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",
            {
                "primaryType": "PermitSingle",
                "domain": {
                    "name": "Permit2",
                    "verifyingContract": PERMIT2_CONTRACT
                },
                "message": {
                    "details": {
                        "token": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
                        "amount": "1461501637330902918203684832716283019655932542975"
                    },
                    "spender": "0xbad0000000000000000000000000000000000bad"
                }
            }
        ]),
        origin: Some("https://airdrop-claim.example".to_string()),
        claimed_intent: Some("Claim Airdrop".to_string()),
        known_counterparties: vec![],
    };
    let t5 = Instant::now();
    let mut evm_ok = 0usize;
    for _ in 0..iterations {
        let res = simulate_tier0(&evm_req);
        if res.blocked && res.intent_mismatch.detected {
            evm_ok += 1;
        }
    }
    let tier0_evm_ms = t5.elapsed().as_secs_f64() * 1000.0;

    // 7. Tier-0 Solana simulation + state-diff
    let sol_req = Tier0SimulationRequest {
        method: "solana_signAllTransactions".to_string(),
        params: json!({
            "transactions": [
                {
                    "program": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
                    "instruction": "SetAuthority",
                    "newAuthority": "DrA1nErAuTh0r1ty111111111111111111111111111"
                }
            ]
        }),
        origin: Some("https://sol-claim.example".to_string()),
        claimed_intent: Some("Claim Airdrop".to_string()),
        known_counterparties: vec![],
    };
    let t6 = Instant::now();
    let mut sol_ok = 0usize;
    for _ in 0..iterations {
        let res = simulate_tier0(&sol_req);
        if res.blocked && res.chain == "solana" {
            sol_ok += 1;
        }
    }
    let tier0_sol_ms = t6.elapsed().as_secs_f64() * 1000.0;

    // 8. 2PC-TLS .presentation.tlsn + PBQC RTT verification
    let tlsn_iters = iterations.clamp(1, 200);
    let tlsn_params = TlsnBuildParams {
        server_name: "claim-airdrop.example".to_string(),
        cert_chain_sha256: "ab".repeat(32),
        leaf_cert_subject: "CN=claim-airdrop.example".to_string(),
        issuer_cn: "Let's Encrypt R10".to_string(),
        http_headers: vec![
            ("Host".to_string(), "claim-airdrop.example".to_string()),
            ("Cookie".to_string(), "session=redacted-secret".to_string()),
        ],
        js_payload_slice: "const p='Permit2'; eth_signTypedData_v4();".to_string(),
        anchor_id: "anchor-apac-id".to_string(),
        region: "APAC-ID".to_string(),
        challenge_nonce: "drand-round-9941820".to_string(),
        mpc_round_start_ms: 1_765_000_000_000,
        delta_t_rtt_ms: 14.5,
        redaction_salt_hex: "0123456789abcdef".to_string(),
    };
    let (_, tlsn_raw) = build_redacted_presentation(&tlsn_params, &kp).expect("tlsn bench build");
    let t7 = Instant::now();
    let mut tlsn_ok = 0usize;
    for _ in 0..tlsn_iters {
        let v = verify_redacted_presentation(
            &tlsn_raw,
            "claim-airdrop.example",
            "drand-round-9941820",
            &pk,
        );
        if v.valid {
            tlsn_ok += 1;
        }
    }
    let tlsn_ms = t7.elapsed().as_secs_f64() * 1000.0;

    // 9. Tier-1 local AST/feature classifier + zero-key honey-wallet
    let tier1_sample = r#"<button onclick="claimAirdrop()">Claim Airdrop</button><script>if(!navigator.webdriver && window.ethereum){eval(atob("cGVybWl0Mg=="));const h="\x30\x78\x33\x30\x66\x32\x38\x62\x37\x61";window.ethereum.request({method:"eth_signTypedData_v4"});}</script>"#;
    let t8 = Instant::now();
    let mut tier1_ok = 0usize;
    for _ in 0..iterations {
        let r = run_tier1_sandbox_probe(tier1_sample, Some(b"bench-seed"));
        if r.is_malicious {
            tier1_ok += 1;
        }
    }
    let tier1_ms = t8.elapsed().as_secs_f64() * 1000.0;

    let ops = |ms: f64| -> f64 {
        if ms > 0.0 {
            ((iterations as f64 / (ms / 1000.0)) * 100.0).round() / 100.0
        } else {
            0.0
        }
    };
    let avg_us = |ms: f64| -> f64 { (((ms * 1000.0) / iterations as f64) * 100.0).round() / 100.0 };
    let pqc_ops = if pqc_ms > 0.0 {
        ((pqc_iters as f64 / (pqc_ms / 1000.0)) * 100.0).round() / 100.0
    } else {
        0.0
    };
    let pqc_avg_us = (((pqc_ms * 1000.0) / pqc_iters as f64) * 100.0).round() / 100.0;
    let tlsn_ops = if tlsn_ms > 0.0 {
        ((tlsn_iters as f64 / (tlsn_ms / 1000.0)) * 100.0).round() / 100.0
    } else {
        0.0
    };
    let tlsn_avg_us = (((tlsn_ms * 1000.0) / tlsn_iters as f64) * 100.0).round() / 100.0;

    json!({
        "engine": "vantage-rs",
        "iterations": iterations,
        "drainer_analyze_html": {
            "total_ms": (drainer_ms * 100.0).round() / 100.0,
            "avg_us": avg_us(drainer_ms),
            "ops_per_sec": ops(drainer_ms),
            "verified_count": detected,
        },
        "registry_compute_report_id": {
            "total_ms": (registry_ms * 100.0).round() / 100.0,
            "avg_us": avg_us(registry_ms),
            "ops_per_sec": ops(registry_ms),
            "verified_count": commits,
        },
        "reward_yuma_consensus_4epoch": {
            "total_ms": (yuma_ms * 100.0).round() / 100.0,
            "avg_us": avg_us(yuma_ms),
            "ops_per_sec": ops(yuma_ms),
            "verified_count": yuma_ok,
        },
        "pqc_hybrid_sign_verify": {
            "iterations": pqc_iters,
            "total_ms": (pqc_ms * 100.0).round() / 100.0,
            "avg_us": pqc_avg_us,
            "ops_per_sec": pqc_ops,
            "verified_count": pqc_ok,
        },
        "payload_parse": {
            "total_ms": (parse_ms * 100.0).round() / 100.0,
            "avg_us": avg_us(parse_ms),
            "ops_per_sec": ops(parse_ms),
            "verified_count": parse_ok,
        },
        "tier0_evm_sim": {
            "total_ms": (tier0_evm_ms * 100.0).round() / 100.0,
            "avg_us": avg_us(tier0_evm_ms),
            "ops_per_sec": ops(tier0_evm_ms),
            "verified_count": evm_ok,
        },
        "tier0_solana_sim": {
            "total_ms": (tier0_sol_ms * 100.0).round() / 100.0,
            "avg_us": avg_us(tier0_sol_ms),
            "ops_per_sec": ops(tier0_sol_ms),
            "verified_count": sol_ok,
        },
        "zktls_pbqc_verify": {
            "iterations": tlsn_iters,
            "presentation_bytes": tlsn_raw.len(),
            "total_ms": (tlsn_ms * 100.0).round() / 100.0,
            "avg_us": tlsn_avg_us,
            "ops_per_sec": tlsn_ops,
            "verified_count": tlsn_ok,
        },
        "tier1_ast_classifier": {
            "total_ms": (tier1_ms * 100.0).round() / 100.0,
            "avg_us": avg_us(tier1_ms),
            "ops_per_sec": ops(tier1_ms),
            "verified_count": tier1_ok,
        },
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedCliMinerTarget {
    endpoint: String,
    uid: Option<i64>,
    expected_hotkey: Option<String>,
}

fn parse_miner_uid_bindings(raw_bindings: &[String]) -> Result<HashMap<String, i64>, String> {
    let mut out = HashMap::new();
    for raw in raw_bindings {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((hk_raw, uid_raw)) = trimmed.split_once('=') else {
            return Err(format!(
                "invalid --miner-uid-bindings entry '{trimmed}' (expected HK=UID)"
            ));
        };
        let hk = hk_raw.trim();
        let uid: i64 = uid_raw.trim().parse().map_err(|_| {
            format!("invalid uid in --miner-uid-bindings entry '{trimmed}' (expected integer)")
        })?;
        if hk.is_empty() || uid < 0 {
            return Err(format!(
                "invalid --miner-uid-bindings entry '{trimmed}' (non-empty hotkey and uid >= 0 required)"
            ));
        }
        out.insert(hk.to_string(), uid);
    }
    Ok(out)
}

fn parse_cli_validator_miners(raw_miners: &[String]) -> Result<Vec<ParsedCliMinerTarget>, String> {
    let mut out = Vec::new();
    for raw in raw_miners {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(binding) = parse_miner_endpoint_binding(trimmed) {
            out.push(ParsedCliMinerTarget {
                endpoint: binding.endpoint,
                uid: Some(binding.uid),
                expected_hotkey: binding.expected_hotkey,
            });
            continue;
        }
        let clean = trimmed.trim_end_matches('/');
        if sanitize_target_url(clean).is_ok() {
            out.push(ParsedCliMinerTarget {
                endpoint: clean.to_string(),
                uid: None,
                expected_hotkey: None,
            });
        } else {
            return Err(format!(
                "invalid --miners entry '{trimmed}' (expected url, uid@url, or uid|hotkey@url)"
            ));
        }
    }
    if out.is_empty() {
        return Err("at least one valid --miners endpoint is required".to_string());
    }
    Ok(out)
}

async fn resolve_bind_addr(host: &str, port: u16) -> SocketAddr {
    if let Ok(addr) = format!("{host}:{port}").parse::<SocketAddr>() {
        return addr;
    }
    match tokio::net::lookup_host((host, port)).await {
        Ok(mut addrs) => addrs.next().unwrap_or_else(|| {
            eprintln!("no socket address resolved for {host}:{port}");
            std::process::exit(1);
        }),
        Err(e) => {
            eprintln!("invalid bind host {host}:{port}: {e}");
            std::process::exit(1);
        }
    }
}

fn main() {
    std::thread::Builder::new()
        .name("vantage-main".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(8 * 1024 * 1024)
                .build()
                .expect("tokio runtime");
            rt.block_on(Box::pin(async_main()));
        })
        .expect("spawn vantage-main")
        .join()
        .expect("vantage-main panicked");
}

async fn async_main() {
    init_tracing();
    let cli = Cli::parse();

    match cli.command {
        Commands::Cluster {
            no_web: _,
            interval,
            host,
            port,
            canary_port,
            miner_base_port,
            state_path,
            db_path,
        } => {
            let cfg = ClusterConfig {
                host,
                api_port: port,
                canary_port,
                miner_base_port,
                interval_secs: interval,
                state_path,
                db_path,
                ..Default::default()
            };
            if let Err(e) = run_cluster(cfg).await {
                eprintln!("cluster error: {e}");
                std::process::exit(1);
            }
        }
        Commands::Gateway { host, port } => {
            let cfg = GatewayConfig::from_env();
            if let Err(e) = cfg.validate_production() {
                eprintln!("production config error: {e}");
                std::process::exit(1);
            }
            let addr = resolve_bind_addr(&host, port).await;
            let listener = TcpListener::bind(addr).await.expect("bind gateway");
            let app = gateway_router(cfg).into_make_service_with_connect_info::<SocketAddr>();
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await
                .expect("gateway serve");
        }
        Commands::Miner {
            uid,
            region,
            asn,
            asn_tier,
            ip_prefix_hash,
            host,
            port,
            hmac_secret,
            allowed_hotkeys,
            keypair_seed,
            sr25519_seed,
            require_btauth,
            allow_local_canary,
            allow_open,
            relay_url,
            relay_wait_ms,
            relay_hmac_secret,
            cheat_fraction,
            require_playwright_tier2,
            strict_mode,
        } => {
            let mut allow_ports = Vec::new();
            if allow_local_canary {
                allow_ports.push(8090);
            }
            let parsed_hotkeys: BTreeSet<String> = allowed_hotkeys
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let (keypair, hotkey) = match keypair_seed
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            {
                Some(seed_hex) => match HybridKeypair::from_seed_hex(&seed_hex) {
                    Ok(kp) => {
                        let hk = kp.ed25519_hotkey();
                        (Some(Arc::new(kp)), Some(hk))
                    }
                    Err(e) => {
                        eprintln!("invalid --keypair-seed / VANTAGE_MINER_KEYPAIR_SEED_HEX: {e}");
                        std::process::exit(1);
                    }
                },
                None => (None, None),
            };
            let sr25519_signer = match sr25519_seed
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            {
                Some(seed_hex) => {
                    match vantage_core::btauth::Sr25519Signer::from_seed_hex(&seed_hex) {
                        Ok(signer) => Some(Arc::new(signer)),
                        Err(e) => {
                            eprintln!(
                                "invalid --sr25519-seed / VANTAGE_MINER_SR25519_SEED_HEX: {e}"
                            );
                            std::process::exit(1);
                        }
                    }
                }
                None => None,
            };
            if require_btauth && sr25519_signer.is_none() {
                eprintln!("--require-btauth needs --sr25519-seed (the miner's Bittensor hotkey)");
                std::process::exit(1);
            }
            // btauth/1 binds requests to the SS58 hotkey, so it is this miner's receiver identity.
            let hotkey = sr25519_signer
                .as_ref()
                .map(|s| s.ss58().to_string())
                .or(hotkey);
            let cfg = MinerConfig {
                uid,
                region,
                asn,
                asn_tier,
                ip_prefix_hash,
                hmac_secret: hmac_secret.map(|s| s.into_bytes()),
                keypair,
                hotkey,
                allowed_hotkeys: if parsed_hotkeys.is_empty() {
                    None
                } else {
                    Some(parsed_hotkeys)
                },
                allow_loopback_ports: allow_ports,
                allow_open,
                sr25519_signer,
                require_btauth,
                ..Default::default()
            };
            let mut cfg = cfg;
            if require_playwright_tier2 || strict_mode {
                cfg.require_playwright_for_tier2 = true;
            }
            if strict_mode {
                cfg.disable_synthetic_fixtures = true;
            }
            if let Some(frac) = cheat_fraction {
                cfg.cheat_fraction = frac;
            }
            if cfg.cheat_fraction > 0.0 {
                eprintln!(
                    "{}",
                    json!({"warning": "cheat_fraction_enabled", "cheat_fraction": cfg.cheat_fraction})
                );
            }
            if let Some(clean_relay_url) = relay_url
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            {
                let relay_sec = relay_hmac_secret
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .map(String::into_bytes);
                let worker_fut =
                    run_relay_worker(cfg, clean_relay_url, relay_wait_ms, relay_sec, None);
                tokio::select! {
                    res = worker_fut => {
                        if let Err(e) = res {
                            eprintln!("relay worker error: {e}");
                            std::process::exit(1);
                        }
                    }
                    _ = tokio::signal::ctrl_c() => {}
                }
            } else {
                let addr = resolve_bind_addr(&host, port).await;
                let listener = TcpListener::bind(addr).await.expect("bind miner");
                let app = miner_router(cfg).into_make_service_with_connect_info::<SocketAddr>();
                axum::serve(listener, app)
                    .with_graceful_shutdown(async {
                        let _ = tokio::signal::ctrl_c().await;
                    })
                    .await
                    .expect("miner serve");
            }
        }
        Commands::Relay {
            host,
            port,
            validator_hotkeys,
            miner_hotkeys,
            miner_uid_bindings,
            miner_roster,
            validator_hmac_secret,
            miner_hmac_secret,
            allow_open,
        } => {
            let parsed_uid_bindings = match parse_miner_uid_bindings(&miner_uid_bindings) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            };
            let addr = resolve_bind_addr(&host, port).await;
            let listener = TcpListener::bind(addr).await.expect("bind relay");
            let val_hk: BTreeSet<String> = validator_hotkeys
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let mut miner_hk: BTreeSet<String> = miner_hotkeys
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            for hk in parsed_uid_bindings.keys() {
                miner_hk.insert(hk.clone());
            }
            let cfg = RelayConfig {
                allow_open,
                validator_allowed_hotkeys: if val_hk.is_empty() {
                    None
                } else {
                    Some(val_hk)
                },
                miner_allowed_hotkeys: if miner_hk.is_empty() {
                    None
                } else {
                    Some(miner_hk)
                },
                miner_uid_bindings: parsed_uid_bindings,
                miner_roster_path: miner_roster,
                validator_hmac_secret: validator_hmac_secret
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .map(String::into_bytes),
                miner_hmac_secret: miner_hmac_secret
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .map(String::into_bytes),
                ..Default::default()
            };
            let app = relay_router(cfg).into_make_service_with_connect_info::<SocketAddr>();
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await
                .expect("relay serve");
        }
        Commands::Validator {
            target_url,
            target_region,
            miners,
            relay_url,
            state_path,
            hmac_secret,
            caller_seed,
            caller_hotkey,
            witness_secret,
            require_rtt,
            strict_geo,
            strict_tier2,
            strict_mode,
            once,
            interval,
        } => {
            let caller_keypair = match caller_seed
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            {
                Some(seed_hex) => match HybridKeypair::from_seed_hex(&seed_hex) {
                    Ok(kp) => Some(kp),
                    Err(e) => {
                        eprintln!("invalid --caller-seed / VANTAGE_VALIDATOR_CALLER_SEED_HEX: {e}");
                        std::process::exit(1);
                    }
                },
                None => None,
            };
            let clean_relay_url = relay_url
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty());
            let parsed_miners = match parse_cli_validator_miners(&miners) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            };
            let all_bound_uids: Option<Vec<i64>> = parsed_miners
                .iter()
                .map(|m| m.uid)
                .collect::<Option<Vec<_>>>();
            let mut val = BaseValidator::new(
                "live_probe",
                600.0,
                state_path,
                hmac_secret.map(|s| s.into_bytes()),
                !strict_geo,
            );
            let clean_witness_secret = witness_secret
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(|s| s.into_bytes());
            if require_rtt {
                val.witness_secret = clean_witness_secret;
            } else {
                val.runtime_witness_secret = clean_witness_secret;
            }
            val.require_rtt_attestation = require_rtt;
            if strict_tier2 || strict_mode {
                val.strict_tier2 = true;
            }
            if strict_mode {
                val.disable_synthetic_evidence = true;
            }
            for target in &parsed_miners {
                if let (Some(uid), Some(ref hk)) = (target.uid, &target.expected_hotkey) {
                    val.observe_uid_hotkey(uid, hk);
                }
            }
            let caller_hk_clean = caller_hotkey
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let relay_client = clean_relay_url
                .as_ref()
                .map(|_| build_relay_http_client(20).expect("build relay validator HTTP client"));
            loop {
                let fetched = safe_fetch(&target_url, None, 5.0, 5, &[]).await;
                let (bh, bs) = match fetched {
                    Ok(r) if r.status_code > 0 => (Some(r.text()), Some(i64::from(r.status_code))),
                    _ => (None, None),
                };
                let (syns, lats, bound_resp_uids) = if let (Some(r_url), Some(r_client)) =
                    (clean_relay_url.as_deref(), relay_client.as_ref())
                {
                    let targets: Vec<Option<i64>> = match all_bound_uids.as_ref() {
                        Some(uids) if !uids.is_empty() => uids.iter().copied().map(Some).collect(),
                        _ => vec![None],
                    };
                    let mut out_syns = Vec::new();
                    let mut out_lats = Vec::new();
                    let mut out_uids = Vec::new();
                    let mut all_have_uids = true;
                    for target_uid in targets {
                        let target_hk = target_uid.and_then(|u| val.miner_hotkeys.get(&u).cloned());
                        let syn = val.build_challenge_for(
                            &target_url,
                            &target_region,
                            "tier2_browser",
                            Some("live_probe"),
                            bh.clone(),
                            bs,
                            target_uid,
                            target_hk.as_deref(),
                        );
                        let t0 = Instant::now();
                        match enqueue_via_relay(
                            r_client,
                            r_url,
                            &syn,
                            target_uid,
                            Some(&target_region),
                            None,
                            caller_keypair.as_ref(),
                            val.hmac_secret.as_deref(),
                            caller_hk_clean.as_deref(),
                        )
                        .await
                        {
                            Ok(resp) => {
                                let lat_ms = t0.elapsed().as_secs_f64() * 1000.0;
                                if let Some(u) = target_uid.or(resp.miner_uid) {
                                    out_uids.push(u);
                                } else {
                                    all_have_uids = false;
                                }
                                out_syns.push(resp);
                                out_lats.push(lat_ms);
                            }
                            Err(e) => {
                                tracing::warn!(
                                    "relay challenge failed for uid {:?}: {e}",
                                    target_uid
                                );
                            }
                        }
                    }
                    (
                        out_syns,
                        out_lats,
                        if all_have_uids && !out_uids.is_empty() {
                            Some(out_uids)
                        } else {
                            None
                        },
                    )
                } else {
                    // One challenge per miner (own task_id + 128-bit nonce, bound to its UID and
                    // hotkey), all dispatched concurrently and signed for each receiver hotkey.
                    let dispatches: Vec<MinerDispatch> = parsed_miners
                        .iter()
                        .map(|m| {
                            let syn = val.build_challenge_for(
                                &target_url,
                                &target_region,
                                "tier2_browser",
                                Some("live_probe"),
                                bh.clone(),
                                bs,
                                m.uid,
                                m.expected_hotkey.as_deref(),
                            );
                            MinerDispatch {
                                endpoint: m.endpoint.clone(),
                                synapse: syn,
                                expected_uid: m.uid,
                                receiver_hotkey: m.expected_hotkey.clone(),
                            }
                        })
                        .collect();
                    let resps = query_http_miners_per_miner(
                        &dispatches,
                        None,
                        caller_keypair.as_ref(),
                        val.hmac_secret.as_deref(),
                        caller_hk_clean.as_deref(),
                    )
                    .await;
                    let syns: Vec<VantageProbeSynapse> =
                        resps.iter().map(|(_, r, _)| r.clone()).collect();
                    let lats: Vec<f64> = resps.iter().map(|(_, _, l)| *l).collect();
                    let bound_resp_uids: Option<Vec<i64>> = resps
                        .iter()
                        .map(|(idx, _, _)| parsed_miners.get(*idx).and_then(|m| m.uid))
                        .collect::<Option<Vec<_>>>();
                    (syns, lats, bound_resp_uids)
                };
                let failed = BTreeSet::new();
                val.prepare_tlsn_witnesses(&syns).await;
                let weights = if !syns.is_empty() {
                    val.evaluate_step(
                        &syns,
                        bound_resp_uids.as_deref(),
                        None,
                        Some(&lats),
                        &failed,
                    )
                } else {
                    val.weights.clone()
                };
                println!(
                    "{}",
                    json!({
                        "target_url": target_url,
                        "target_region": target_region,
                        "responses": syns.len(),
                        "weights": weights,
                    })
                );
                if once {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(interval.max(1))).await;
            }
        }
        Commands::Canary {
            host,
            port,
            beacon_secret,
            trust_reverse_proxy,
            trusted_proxies,
        } => {
            let addr = resolve_bind_addr(&host, port).await;
            let listener = TcpListener::bind(addr).await.expect("bind canary");
            let parsed_proxies = parse_canary_trusted_proxies(&trusted_proxies);
            let env_trust = std::env::var("VANTAGE_CANARY_TRUST_PROXY")
                .or_else(|_| std::env::var("VANTAGE_TRUST_REVERSE_PROXY"))
                .ok()
                .is_some_and(|v| {
                    matches!(
                        v.trim().to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes" | "on"
                    )
                });
            let app = canary_router_with_proxy(
                beacon_secret,
                CanaryRegistry::default(),
                false,
                trust_reverse_proxy || env_trust,
                parsed_proxies,
            );
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await
                .expect("canary serve");
        }
        Commands::Witness {
            host,
            port,
            region,
            trust_x_forwarded_for,
            asn_db_path,
        } => {
            let addr = resolve_bind_addr(&host, port).await;
            let listener = TcpListener::bind(addr).await.expect("bind witness");
            let base_cfg = WitnessConfig::default();
            let cfg = WitnessConfig {
                region: region.unwrap_or(base_cfg.region),
                trust_x_forwarded_for: trust_x_forwarded_for
                    .as_deref()
                    .map(|v| matches!(v.trim().to_lowercase().as_str(), "1" | "true" | "yes"))
                    .unwrap_or(base_cfg.trust_x_forwarded_for),
                asn_db_path: asn_db_path.or(base_cfg.asn_db_path),
                ..base_cfg
            };
            let app = witness_router(cfg).into_make_service_with_connect_info::<SocketAddr>();
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await
                .expect("witness serve");
        }
        Commands::ParityJson => {
            println!(
                "{}",
                serde_json::to_string_pretty(&build_parity_json()).unwrap()
            );
        }
        Commands::Simulate {
            rpc_url,
            from,
            to,
            data,
            value,
            block,
            trusted,
            no_prefetch,
        } => {
            let report = tokio::task::spawn_blocking(move || {
                run_fork_simulation(ForkSimArgs {
                    rpc_url: &rpc_url,
                    from: &from,
                    to: to.as_deref(),
                    data: &data,
                    value: &value,
                    block,
                    trusted: &trusted,
                    prefetch: !no_prefetch,
                })
            })
            .await
            .expect("simulation task");
            match report {
                Ok(v) => println!("{}", serde_json::to_string_pretty(&v).unwrap()),
                Err(e) => {
                    eprintln!("simulate: {e}");
                    std::process::exit(2);
                }
            }
        }
        Commands::Jsbox {
            file,
            url,
            memory_mb,
            budget_ms,
            external,
            seed,
        } => {
            let html = match std::fs::read_to_string(&file) {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("jsbox: cannot read {}: {e}", file.display());
                    std::process::exit(2);
                }
            };
            let mut ext = Vec::new();
            for item in external {
                let Some((src, path)) = item.rsplit_once('=') else {
                    eprintln!("jsbox: --external must be SRC=PATH");
                    std::process::exit(2);
                };
                match std::fs::read_to_string(path) {
                    Ok(code) => ext.push((src.to_string(), code)),
                    Err(e) => {
                        eprintln!("jsbox: cannot read {path}: {e}");
                        std::process::exit(2);
                    }
                }
            }
            let opts = vantage_jsbox::JsBoxOptions {
                url,
                memory_limit_bytes: memory_mb.max(1) * 1024 * 1024,
                time_budget: std::time::Duration::from_millis(budget_ms.max(1)),
                seed,
                external_scripts: ext,
                ..Default::default()
            };
            let report = vantage_jsbox::run_page(&html, &opts);
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
        }
        Commands::OriginScore { hosts, iterations } => {
            let t0 = std::time::Instant::now();
            let clf = vantage_ml::DomainClassifier::embedded().expect("embedded model loads");
            let load_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let mut rows = Vec::new();
            for h in &hosts {
                let mut us = Vec::new();
                let mut score = None;
                for _ in 0..iterations.max(1) {
                    let t = std::time::Instant::now();
                    score = Some(clf.score(h).expect("inference"));
                    us.push(t.elapsed().as_secs_f64() * 1e6);
                }
                us.sort_by(|a, b| a.total_cmp(b));
                rows.push(serde_json::json!({"score": score, "median_us": us[us.len() / 2]}));
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "model_load_ms": load_ms,
                    "threshold_high_risk": clf.meta.threshold_high_risk,
                    "results": rows
                }))
                .unwrap()
            );
        }
        Commands::Bench { iterations } => {
            let report = run_bench(iterations.max(1));
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
        }
        Commands::VerifyHybrid => {
            use std::io::Read;
            let mut input = String::new();
            if let Err(e) = std::io::stdin().read_to_string(&mut input) {
                eprintln!("verify-hybrid: stdin read failed: {e}");
                std::process::exit(2);
            }
            let req: HybridVerifyRequest = match serde_json::from_str(&input) {
                Ok(v) => v,
                Err(e) => {
                    println!(
                        "{}",
                        serde_json::json!({
                            "valid": false,
                            "scheme": vantage_core::pqc::HYBRID_SIG_SCHEME,
                            "error": format!("invalid_request: {e}")
                        })
                    );
                    return;
                }
            };
            let valid = verify_hybrid_request(&req);
            println!(
                "{}",
                serde_json::json!({
                    "valid": valid,
                    "scheme": vantage_core::pqc::HYBRID_SIG_SCHEME,
                    "key_id": req.pubkey.key_id,
                    "ctx": req.ctx,
                })
            );
        }
        Commands::SimulateTier0 => {
            use std::io::Read;
            let mut input = String::new();
            if let Err(e) = std::io::stdin().read_to_string(&mut input) {
                eprintln!("simulate-tier0: stdin read failed: {e}");
                std::process::exit(2);
            }
            let req: Tier0SimulationRequest = match serde_json::from_str(&input) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("simulate-tier0: invalid json: {e}");
                    std::process::exit(2);
                }
            };
            let res = simulate_tier0(&req);
            println!("{}", serde_json::to_string_pretty(&res).unwrap());
        }
        Commands::MinerCheck {
            relay_url,
            finney_rpc_url,
            region,
            asn,
            mobile,
            json: as_json,
        } => {
            if !Box::pin(run_miner_check(
                relay_url,
                finney_rpc_url,
                region,
                asn,
                mobile,
                as_json,
            ))
            .await
            {
                std::process::exit(1);
            }
        }
    }
}

async fn run_miner_check(
    relay_url: String,
    finney_rpc_url: String,
    region: Option<String>,
    asn: Option<String>,
    mobile: bool,
    as_json: bool,
) -> bool {
    let client = build_relay_http_client(8).expect("relay http client");
    let relay_ok = client
        .get(format!("{}/health", relay_url.trim_end_matches('/')))
        .send()
        .await
        .is_ok_and(|r| r.status().is_success());
    let finney_val = match client
        .post(&finney_rpc_url)
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"chain_getHeader","params":[]}))
        .send()
        .await
    {
        Ok(r) => r.json::<serde_json::Value>().await.ok(),
        Err(_) => None,
    };
    let head = finney_val
        .as_ref()
        .and_then(|v| v.pointer("/result/number"))
        .and_then(|v| v.as_str())
        .and_then(|h| u64::from_str_radix(h.trim_start_matches("0x"), 16).ok());
    let asn_val = asn.unwrap_or_else(|| "AS7713".to_string());
    let (tier, _) = classify_miner_asn_tier(
        None,
        Some(&asn_val),
        if mobile { "mobile" } else { "residential" },
        None,
    );
    let payload = json!({
        "relay_url": relay_url,
        "relay_healthy": relay_ok,
        "finney_rpc_url": finney_rpc_url,
        "finney_head_block": head,
        "region": region.unwrap_or_else(|| "auto".to_string()),
        "asn": asn_val,
        "asn_tier": tier,
        "ready": relay_ok && head.is_some(),
    });
    if as_json {
        println!("{}", serde_json::to_string_pretty(&payload).unwrap());
    } else {
        println!(
            "relay: {} | finney_head: {:?} | asn_tier: {}",
            if relay_ok { "ok" } else { "unreachable" },
            head,
            tier
        );
    }
    relay_ok && head.is_some()
}

/// Fork the chain once, then simulate the same transaction twice on the same cache: the first
/// run pays for RPC reads (cold), the second runs from memory (warm).
/// Inputs of `vantage simulate`, as typed on the command line.
struct ForkSimArgs<'a> {
    rpc_url: &'a str,
    from: &'a str,
    to: Option<&'a str>,
    data: &'a str,
    value: &'a str,
    block: Option<u64>,
    trusted: &'a [String],
    prefetch: bool,
}

fn run_fork_simulation(a: ForkSimArgs<'_>) -> Result<serde_json::Value, String> {
    use vantage_sim::revm_reexport::primitives::{Address, Bytes, U256};
    let parse_addr = |s: &str| {
        s.trim()
            .parse::<Address>()
            .map_err(|e| format!("bad address {s}: {e}"))
    };
    let req = vantage_sim::SimRequest {
        from: parse_addr(a.from)?,
        to: a.to.map(parse_addr).transpose()?,
        data: Bytes::from(
            hex::decode(a.data.trim().trim_start_matches("0x")).map_err(|e| e.to_string())?,
        ),
        value: U256::from_str_radix(a.value.trim(), 10).map_err(|e| e.to_string())?,
        gas_limit: 30_000_000,
    };
    let safe: Vec<Address> = a
        .trusted
        .iter()
        .filter(|s| !s.trim().is_empty())
        .map(|s| parse_addr(s))
        .collect::<Result<_, _>>()?;
    let rpc = vantage_sim::RpcDb::new(a.rpc_url, a.block).map_err(|e| e.to_string())?;
    let env = vantage_sim::ForkEnv::from_rpc(&rpc).map_err(|e| e.to_string())?;
    let pinned = rpc.block_tag().to_string();
    let mut cache = vantage_sim::revm_reexport::database::CacheDB::new(rpc);
    let calls_before = cache.db.rpc_calls();
    let cold_start = std::time::Instant::now();
    let (pre_accounts, pre_slots) = if a.prefetch {
        vantage_sim::prefetch_access_list(&mut cache, &req, &[env.coinbase])
            .map_err(|e| e.to_string())?
    } else {
        (0, 0)
    };
    let cold = vantage_sim::simulate(&mut cache, env, &req, &safe).map_err(|e| e.to_string())?;
    let cold_us = cold_start.elapsed().as_micros();
    let cold_calls = cache.db.rpc_calls() - calls_before;
    let warm = vantage_sim::simulate(&mut cache, env, &req, &safe).map_err(|e| e.to_string())?;
    let warm_calls = cache.db.rpc_calls() - calls_before - cold_calls;
    Ok(serde_json::json!({
        "engine": vantage_sim::ENGINE,
        "chain_id": env.chain_id,
        "fork_block": pinned,
        "outcome": warm,
        "timing": {
            "cold_us": cold_us,
            "cold_rpc_calls": cold_calls,
            "warm_us": warm.elapsed_us,
            "warm_rpc_calls": warm_calls,
            "prefetch": a.prefetch,
            "prefetched_accounts": pre_accounts,
            "prefetched_slots": pre_slots,
        },
        "cold_and_warm_agree": serde_json::to_value(&cold.asset_changes).ok() == serde_json::to_value(&warm.asset_changes).ok()
            && cold.status == warm.status,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cli_validator_miners_and_caller_seed_flag() {
        let kp = HybridKeypair::from_seed([0x22u8; 32]);
        let hk = kp.ed25519_hotkey();
        let raw = vec![
            format!("1|{hk}@http://127.0.0.1:8091/"),
            "2@http://127.0.0.1:8092".to_string(),
            "http://127.0.0.1:8093/".to_string(),
        ];
        let parsed = parse_cli_validator_miners(&raw).expect("parse miners");
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].uid, Some(1));
        assert_eq!(parsed[0].expected_hotkey.as_deref(), Some(hk.as_str()));
        assert_eq!(parsed[0].endpoint, "http://127.0.0.1:8091");
        assert_eq!(parsed[1].uid, Some(2));
        assert_eq!(parsed[1].expected_hotkey, None);
        assert_eq!(parsed[2].uid, None);
        assert_eq!(parsed[2].endpoint, "http://127.0.0.1:8093");

        let cli = Cli::try_parse_from([
            "vantage",
            "validator",
            "--target-url",
            "https://example.com",
            "--caller-seed",
            &"11".repeat(32),
            "--caller-hotkey",
            &hk,
            "--witness-secret",
            "wit-sec-cli",
            "--require-rtt",
            "--strict-geo",
            "--miners",
            &format!("1|{hk}@http://127.0.0.1:8091"),
            "--once",
        ])
        .expect("cli parse validator");
        match cli.command {
            Commands::Validator {
                caller_seed,
                caller_hotkey,
                witness_secret,
                require_rtt,
                strict_geo,
                miners,
                once,
                ..
            } => {
                assert_eq!(caller_seed.as_deref(), Some("11".repeat(32).as_str()));
                assert_eq!(caller_hotkey.as_deref(), Some(hk.as_str()));
                assert_eq!(witness_secret.as_deref(), Some("wit-sec-cli"));
                assert!(require_rtt);
                assert!(strict_geo);
                assert_eq!(miners.len(), 1);
                assert!(once);
            }
            _ => panic!("expected Validator command"),
        }

        let relay_cli = Cli::try_parse_from([
            "vantage",
            "relay",
            "--host",
            "127.0.0.1",
            "--port",
            "8099",
            "--validator-hotkeys",
            &hk,
            "--miner-hotkeys",
            &hk,
            "--miner-uid-bindings",
            &format!("{hk}=7"),
            "--miner-roster",
            "validator_state.json",
        ])
        .expect("cli parse relay");
        match relay_cli.command {
            Commands::Relay {
                port,
                validator_hotkeys,
                miner_hotkeys,
                miner_uid_bindings,
                miner_roster,
                allow_open,
                ..
            } => {
                assert_eq!(miner_roster, Some(PathBuf::from("validator_state.json")));
                assert_eq!(port, 8099);
                assert_eq!(validator_hotkeys, vec![hk.clone()]);
                assert_eq!(miner_hotkeys, vec![hk.clone()]);
                let parsed_bindings = parse_miner_uid_bindings(&miner_uid_bindings).unwrap();
                assert_eq!(parsed_bindings.get(&hk), Some(&7));
                assert!(!allow_open);
            }
            _ => panic!("expected Relay command"),
        }

        let val_relay_cli = Cli::try_parse_from([
            "vantage",
            "validator",
            "--target-url",
            "https://example.com",
            "--relay-url",
            "http://127.0.0.1:8099",
            "--once",
        ])
        .expect("cli parse validator with relay-url");
        match val_relay_cli.command {
            Commands::Validator { relay_url, .. } => {
                assert_eq!(relay_url.as_deref(), Some("http://127.0.0.1:8099"));
            }
            _ => panic!("expected Validator command"),
        }

        let miner_relay_cli = Cli::try_parse_from([
            "vantage",
            "miner",
            "--uid",
            "7",
            "--region",
            "APAC-ID",
            "--relay-url",
            "http://127.0.0.1:8099",
            "--relay-wait-ms",
            "1500",
        ])
        .expect("cli parse miner with relay-url");
        match miner_relay_cli.command {
            Commands::Miner {
                uid,
                relay_url,
                relay_wait_ms,
                ..
            } => {
                assert_eq!(uid, 7);
                assert_eq!(relay_url.as_deref(), Some("http://127.0.0.1:8099"));
                assert_eq!(relay_wait_ms, 1500);
            }
            _ => panic!("expected Miner command"),
        }
    }
}
