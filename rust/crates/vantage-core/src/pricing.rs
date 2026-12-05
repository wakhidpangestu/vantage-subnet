//! Post-hackathon presentation and unit-economics reference matching `api/pricing.py`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const DEFAULT_DEMO_CREDITS: i64 = 1000;
pub const DEFAULT_RATE_LIMIT_PER_MIN: i64 = 60;
pub const MODEL_A_MAINNET_FIXED_OPS_USD_MO: i64 = 1800;
pub const MODEL_A_NET_SURPLUS_BEP_MRR_USD: i64 = 2250;
pub const MODEL_A_BEP_SCANS_MO: i64 = 750_000;
pub const OPERATING_BUFFER_MRR_USD: i64 = 3200;
pub const OPERATING_BUFFER_SCANS_MO: i64 = 1_100_000;
pub const OPERATING_BUFFER_NET_SURPLUS_USD: i64 = 760;

pub const FROZEN_TRACK1_EXCLUSION_NOTE: &str =
    "FROZEN_TRACK1_EXCLUSION: Post-hackathon commercial economics reference only; excluded from Track 1 Bittensor consensus/technical proof.";

pub const BILLING_DISCLAIMER: &str = "Post-hackathon presentation and unit-economics reference only (not technical consensus proof). Hackathon MVP runs local SQLite credit metering (1000 default credits, VANTAGE_API_KEYS allowlist or open_demo_metering unless VANTAGE_REQUIRE_API_KEY fail-closed is enabled, 60 req/min default; demo_metering_not_billing). Commercial Stripe billing, x402 settlement, and automated dTAO split are post-hackathon roadmap items and are not live.";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PricingTier {
    pub name: String,
    pub monthly_price_usd: i64,
    pub price_label: String,
    pub monthly_scan_quota: Option<i64>,
    pub min_regions: i64,
    pub sla_pct: Option<f64>,
    pub features: Vec<String>,
    pub billing_status: String,
}

pub fn round_4(val: f64) -> f64 {
    if !val.is_finite() {
        return 0.0;
    }
    let r = (val * 10_000.0).round() / 10_000.0;
    if r == 0.0 {
        0.0
    } else {
        r
    }
}

pub fn allocate_revenue_split(net_revenue_usd: f64) -> BTreeMap<String, f64> {
    let mut split = BTreeMap::new();
    split.insert(
        "buyback_lock_dtao_alpha".to_string(),
        round_4(net_revenue_usd * 0.50),
    );
    split.insert(
        "active_pool_bonus".to_string(),
        round_4(net_revenue_usd * 0.30),
    );
    split.insert(
        "protocol_treasury".to_string(),
        round_4(net_revenue_usd * 0.20),
    );
    split
}

/// Return full serializable presentation pricing, gateway limits, and Model A unit economics.
pub fn get_pricing_telemetry() -> Value {
    let presentation_scope_note =
        format!("{FROZEN_TRACK1_EXCLUSION_NOTE} Not live Stripe/x402 billing.");

    json!({
        "module_scope": "post_hackathon_presentation_unit_economics_reference",
        "technical_consensus_proof": false,
        "live_billing_enabled": false,
        "frozen_track1_exclusion": FROZEN_TRACK1_EXCLUSION_NOTE,
        "presentation_scope_note": presentation_scope_note,
        "billing_disclaimer": BILLING_DISCLAIMER,
        "settlement_roadmap": {
            "stripe_subscriptions": "post_hackathon_roadmap_not_live",
            "x402_payg_settlement": "post_hackathon_roadmap_not_live",
            "onchain_revenue_split": "post_hackathon_roadmap_not_live"
        },
        "gateway_demo_limits": {
            "default_api_credits": DEFAULT_DEMO_CREDITS,
            "credits_per_scan": 1,
            "default_rate_limit_per_min": DEFAULT_RATE_LIMIT_PER_MIN,
            "auth_modes": ["allowlist_api_key", "open_demo_metering"],
            "allowlist_env_var": "VANTAGE_API_KEYS",
            "require_api_key_env_var": "VANTAGE_REQUIRE_API_KEY",
            "fail_closed_auth_mode": "VANTAGE_REQUIRE_API_KEY disables open_demo_metering fallback (fail-closed)",
            "disable_synthetic_fallback_env_var": "VANTAGE_DISABLE_SYNTHETIC_FALLBACK",
            "synthetic_fallback_policy": "VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1 disables synthetic_simulation scans, simulated feed items, and synthetic_cohort telemetry fallbacks fail-closed; gateway metering remains demo_metering_not_billing",
            "rate_limit_env_var": "VANTAGE_RATE_LIMIT_PER_MIN",
            "quota_exceeded_http_status": 429,
            "billing_status": "demo_metering_not_billing",
            "metering_mode_note": "demo_metering_not_billing: local SQLite credit metering only; no live Stripe/x402 billing regardless of VANTAGE_DISABLE_SYNTHETIC_FALLBACK",
            "live_billing_enabled": false
        },
        "tiers": {
            "Open Feed": {
                "name": "Open Feed",
                "monthly_price_usd": 0,
                "price_label": "$0/mo",
                "monthly_scan_quota": DEFAULT_DEMO_CREDITS,
                "min_regions": 1,
                "sla_pct": null,
                "features": [
                    "public_cloaked_blocklist_feed",
                    "metered_url_scans_1k_credits",
                    "open_demo_or_allowlist_key_auth"
                ],
                "billing_status": "demo_metering_not_billing"
            },
            "Builder": {
                "name": "Builder",
                "monthly_price_usd": 199,
                "price_label": "$199/mo",
                "monthly_scan_quota": 100_000,
                "min_regions": 3,
                "sla_pct": 99.5,
                "features": [
                    "async_multi_vantage_scans_100k_mo",
                    "webhook_alerts",
                    "cached_verdict_sub_250ms"
                ],
                "billing_status": "post_hackathon_roadmap_not_live"
            },
            "Growth": {
                "name": "Growth",
                "monthly_price_usd": 999,
                "price_label": "$999/mo",
                "monthly_scan_quota": 1_000_000,
                "min_regions": 10,
                "sla_pct": 99.9,
                "features": [
                    "async_multi_vantage_scans_1m_mo",
                    "signed_evidence_hash_and_dom_diff",
                    "cached_verdict_sub_250ms"
                ],
                "billing_status": "post_hackathon_roadmap_not_live"
            },
            "Enterprise": {
                "name": "Enterprise",
                "monthly_price_usd": 3500,
                "price_label": "$3,500+/mo",
                "monthly_scan_quota": null,
                "min_regions": 10,
                "sla_pct": 99.95,
                "features": [
                    "custom_async_discovery_volume",
                    "stix_json_threat_feed",
                    "continuous_brand_lookalike_monitoring"
                ],
                "billing_status": "post_hackathon_roadmap_not_live"
            }
        },
        "revenue_split": {
            "buyback_lock_dtao_alpha": 0.50,
            "active_pool_bonus": 0.30,
            "protocol_treasury": 0.20
        },
        "mvp_benchmark_metrics": {
            "positioning": "async_threat_discovery",
            "cached_verdict_sla_ms": 250,
            "tier1_probe_timeout_ms": 5000,
            "tier2_probe_timeout_ms": 12000,
            "domain_cooldown_s": 600,
            "nodes_per_multi_region_scan": 5,
            "payg_batch_usd_range": [0.0025, 0.005],
            "cogs_per_1k_scans_usd_range": [0.35, 0.65],
            "blended_revenue_per_1k_scans_usd_range": [2.50, 4.00],
            "gross_margin_range": [0.80, 0.85],
            "mainnet_fixed_ops_usd_mo": MODEL_A_MAINNET_FIXED_OPS_USD_MO,
            "mainnet_bep_mrr_usd": OPERATING_BUFFER_MRR_USD,
            "mainnet_bep_scans_mo": OPERATING_BUFFER_SCANS_MO,
            "model_a_net_surplus_bep_mrr_usd": MODEL_A_NET_SURPLUS_BEP_MRR_USD,
            "model_a_bep_scans_mo": MODEL_A_BEP_SCANS_MO,
            "operating_buffer_mrr_usd": OPERATING_BUFFER_MRR_USD,
            "operating_buffer_scans_mo": OPERATING_BUFFER_SCANS_MO,
            "operating_buffer_net_surplus_usd": OPERATING_BUFFER_NET_SURPLUS_USD,
            "hackathon_mvp_burn_usd_range": [55, 85],
            "asn_multipliers": {
                "residential": 1.0,
                "mobile": 1.0,
                "datacenter": 0.25
            }
        },
        "model_a": {
            "name": "net_operating_surplus",
            "description": "COGS and fixed gateway ops are paid first; the 50/30/20 protocol split applies only to net operating surplus. Roadmap policy, not live billing.",
            "fixed_ops_usd_mo": MODEL_A_MAINNET_FIXED_OPS_USD_MO,
            "net_surplus_bep_mrr_usd": MODEL_A_NET_SURPLUS_BEP_MRR_USD,
            "bep_scans_mo": MODEL_A_BEP_SCANS_MO,
            "operating_buffer_mrr_usd": OPERATING_BUFFER_MRR_USD,
            "operating_buffer_net_surplus_usd": OPERATING_BUFFER_NET_SURPLUS_USD,
            "target_net_surplus_split_at_buffer_usd": allocate_revenue_split(OPERATING_BUFFER_NET_SURPLUS_USD as f64)
        }
    })
}
