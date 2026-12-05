"""Post-hackathon presentation and unit-economics reference for Vantage API (not consensus proof or live Stripe/x402 billing).

FROZEN_TRACK1_EXCLUSION: Post-hackathon commercial economics reference only; excluded from Track 1 Bittensor consensus/technical proof.

Hackathon MVP metering in api/server.py only enforces local SQLite credit caps
(DEFAULT_API_CREDITS = 1000, 1 credit per completed POST /v1/scan or cache hit,
bucketed per client host in open_demo_metering) and in-memory rate limits
(VANTAGE_RATE_LIMIT_PER_MIN = 60 default, with per-host caps in open_demo_metering).
Paid tiers, commercial Stripe billing, x402 settlement, and automated on-chain
revenue split are roadmap-only and NOT live.
"""

from dataclasses import asdict, dataclass
import math
from typing import Any, Dict, Optional, Tuple

from subnet.reward import DEFAULT_MAX_LATENCY_MS, VANTAGE_TIER_MULTIPLIERS


DEFAULT_DEMO_CREDITS = 1000
DEFAULT_RATE_LIMIT_PER_MIN = 60

FROZEN_TRACK1_EXCLUSION_NOTE = (
    "FROZEN_TRACK1_EXCLUSION: Post-hackathon commercial economics reference only; "
    "excluded from Track 1 Bittensor consensus/technical proof."
)

PRESENTATION_SCOPE_NOTE = (
    f"{FROZEN_TRACK1_EXCLUSION_NOTE} "
    "Not live Stripe/x402 billing."
)

BILLING_DISCLAIMER = (
    "Post-hackathon presentation and unit-economics reference only (not technical consensus proof). "
    "Hackathon MVP runs local SQLite credit metering (1000 default credits, "
    "VANTAGE_API_KEYS allowlist or open_demo_metering unless VANTAGE_REQUIRE_API_KEY fail-closed is enabled, "
    "60 req/min default; demo_metering_not_billing). "
    "Commercial Stripe billing, x402 settlement, and automated dTAO split "
    "are post-hackathon roadmap items and are not live."
)

SETTLEMENT_ROADMAP: Dict[str, str] = {
    "stripe_subscriptions": "post_hackathon_roadmap_not_live",
    "x402_payg_settlement": "post_hackathon_roadmap_not_live",
    "onchain_revenue_split": "post_hackathon_roadmap_not_live",
}

GATEWAY_DEMO_LIMITS: Dict[str, Any] = {
    "default_api_credits": DEFAULT_DEMO_CREDITS,
    "credits_per_scan": 1,
    "default_rate_limit_per_min": DEFAULT_RATE_LIMIT_PER_MIN,
    "auth_modes": ("allowlist_api_key", "open_demo_metering"),
    "allowlist_env_var": "VANTAGE_API_KEYS",
    "require_api_key_env_var": "VANTAGE_REQUIRE_API_KEY",
    "fail_closed_auth_mode": "VANTAGE_REQUIRE_API_KEY disables open_demo_metering fallback (fail-closed)",
    "disable_synthetic_fallback_env_var": "VANTAGE_DISABLE_SYNTHETIC_FALLBACK",
    "synthetic_fallback_policy": (
        "VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1 disables synthetic_simulation scans, "
        "simulated feed items, and synthetic_cohort telemetry fallbacks fail-closed; "
        "gateway metering remains demo_metering_not_billing"
    ),
    "rate_limit_env_var": "VANTAGE_RATE_LIMIT_PER_MIN",
    "quota_exceeded_http_status": 429,
    "billing_status": "demo_metering_not_billing",
    "metering_mode_note": (
        "demo_metering_not_billing: local SQLite credit metering only; "
        "no live Stripe/x402 billing regardless of VANTAGE_DISABLE_SYNTHETIC_FALLBACK"
    ),
    "live_billing_enabled": False,
}


@dataclass(frozen=True)
class PricingTier:
    """Subscription tier spec for Vantage Async Threat Discovery API."""

    name: str
    monthly_price_usd: int
    price_label: str
    monthly_scan_quota: Optional[int]
    min_regions: int
    sla_pct: Optional[float]
    features: Tuple[str, ...]
    billing_status: str = "post_hackathon_roadmap_not_live"

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("tier name must be non-empty")
        if self.monthly_price_usd < 0:
            raise ValueError("monthly_price_usd must be >= 0")
        if self.monthly_scan_quota is not None and self.monthly_scan_quota <= 0:
            raise ValueError("monthly_scan_quota must be > 0 when set")
        if self.min_regions < 1:
            raise ValueError("min_regions must be >= 1")
        if self.sla_pct is not None and not (0.0 < self.sla_pct <= 100.0):
            raise ValueError("sla_pct must be in (0, 100]")
        if not self.billing_status.strip():
            raise ValueError("billing_status must be non-empty")


PRICING_TIERS: Dict[str, PricingTier] = {
    "Open Feed": PricingTier(
        name="Open Feed",
        monthly_price_usd=0,
        price_label="$0/mo",
        monthly_scan_quota=DEFAULT_DEMO_CREDITS,
        min_regions=1,
        sla_pct=None,
        features=(
            "public_cloaked_blocklist_feed",
            "metered_url_scans_1k_credits",
            "open_demo_or_allowlist_key_auth",
        ),
        billing_status="demo_metering_not_billing",
    ),
    "Builder": PricingTier(
        name="Builder",
        monthly_price_usd=199,
        price_label="$199/mo",
        monthly_scan_quota=100_000,
        min_regions=3,
        sla_pct=99.5,
        features=(
            "async_multi_vantage_scans_100k_mo",
            "webhook_alerts",
            "cached_verdict_sub_250ms",
        ),
        billing_status="post_hackathon_roadmap_not_live",
    ),
    "Growth": PricingTier(
        name="Growth",
        monthly_price_usd=999,
        price_label="$999/mo",
        monthly_scan_quota=1_000_000,
        min_regions=10,
        sla_pct=99.9,
        features=(
            "async_multi_vantage_scans_1m_mo",
            "signed_evidence_hash_and_dom_diff",
            "cached_verdict_sub_250ms",
        ),
        billing_status="post_hackathon_roadmap_not_live",
    ),
    "Enterprise": PricingTier(
        name="Enterprise",
        monthly_price_usd=3500,
        price_label="$3,500+/mo",
        monthly_scan_quota=None,
        min_regions=10,
        sla_pct=99.95,
        features=(
            "custom_async_discovery_volume",
            "stix_json_threat_feed",
            "continuous_brand_lookalike_monitoring",
        ),
        billing_status="post_hackathon_roadmap_not_live",
    ),
}

REVENUE_SPLIT: Dict[str, float] = {
    "buyback_lock_dtao_alpha": 0.50,
    "active_pool_bonus": 0.30,
    "protocol_treasury": 0.20,
}

MVP_BENCHMARK_METRICS: Dict[str, Any] = {
    "positioning": "async_threat_discovery",
    "cached_verdict_sla_ms": 250,
    "tier1_probe_timeout_ms": 5000,
    "tier2_probe_timeout_ms": int(DEFAULT_MAX_LATENCY_MS),
    "domain_cooldown_s": 600,
    "nodes_per_multi_region_scan": 5,
    "payg_batch_usd_range": (0.0025, 0.005),
    "cogs_per_1k_scans_usd_range": (0.35, 0.65),
    "blended_revenue_per_1k_scans_usd_range": (2.50, 4.00),
    "gross_margin_range": (0.80, 0.85),
    "mainnet_fixed_ops_usd_mo": 1800,
    # Legacy keys kept for backward compatibility. They describe the conservative operating
    # buffer, NOT the Model A break-even point (see the model_a_* keys below).
    "mainnet_bep_mrr_usd": 3200,
    "mainnet_bep_scans_mo": 1_100_000,
    # Model A (Net Operating Surplus, docs/economics.md): COGS and fixed ops are paid before the
    # 50/30/20 protocol split, which applies only to the net surplus.
    "model_a_net_surplus_bep_mrr_usd": 2250,
    "model_a_bep_scans_mo": 750_000,
    "operating_buffer_mrr_usd": 3200,
    "operating_buffer_scans_mo": 1_100_000,
    "operating_buffer_net_surplus_usd": 760,
    "hackathon_mvp_burn_usd_range": (55, 85),
    "asn_multipliers": dict(VANTAGE_TIER_MULTIPLIERS),
}

assert abs(sum(REVENUE_SPLIT.values()) - 1.0) < 1e-9
# Model A self-consistency: fixed ops / 80% gross margin = $2,250 MRR break-even, and the $3,200
# operating buffer leaves $760 of net surplus after fixed ops at that same margin.
assert round(MVP_BENCHMARK_METRICS["mainnet_fixed_ops_usd_mo"] / MVP_BENCHMARK_METRICS["gross_margin_range"][0]) == (
    MVP_BENCHMARK_METRICS["model_a_net_surplus_bep_mrr_usd"]
)
assert round(
    MVP_BENCHMARK_METRICS["operating_buffer_mrr_usd"] * MVP_BENCHMARK_METRICS["gross_margin_range"][0]
    - MVP_BENCHMARK_METRICS["mainnet_fixed_ops_usd_mo"]
) == MVP_BENCHMARK_METRICS["operating_buffer_net_surplus_usd"]


def get_pricing_tier(tier_name: str) -> PricingTier:
    """Resolve a pricing tier by name or slug, rejecting invalid inputs."""
    if not isinstance(tier_name, str) or not tier_name.strip():
        raise ValueError("tier_name must be a non-empty string")
    normalized = tier_name.strip().lower().replace("_", " ").replace("-", " ")
    for tier in PRICING_TIERS.values():
        if tier.name.lower() == normalized:
            return tier
    raise ValueError(f"unknown pricing tier: {tier_name!r}")


def allocate_revenue_split(net_revenue_usd: float) -> Dict[str, float]:
    """Compute target 50/30/20 protocol allocation for a non-negative USD amount."""
    if isinstance(net_revenue_usd, bool) or not isinstance(net_revenue_usd, (int, float)):
        raise ValueError("net_revenue_usd must be a finite number >= 0")
    amount = float(net_revenue_usd)
    if not math.isfinite(amount) or amount < 0.0:
        raise ValueError("net_revenue_usd must be a finite number >= 0")
    return {key: round(amount * share, 4) for key, share in REVENUE_SPLIT.items()}


def estimate_scan_economics(tier_name: str, monthly_scans: int) -> Dict[str, Any]:
    """Estimate quota compliance, COGS range, and target split for a tier and scan count.

    ``target_revenue_split_usd`` is the legacy gross split kept for backward compatibility.
    Under Model A the protocol split applies only to ``net_operating_surplus_usd``, which is
    revenue minus the COGS midpoint minus this tier's allocation of fixed gateway ops.
    """
    if isinstance(monthly_scans, bool) or not isinstance(monthly_scans, int) or monthly_scans < 0:
        raise ValueError("monthly_scans must be a non-negative integer")
    tier = get_pricing_tier(tier_name)
    quota = tier.monthly_scan_quota
    within_quota = quota is None or monthly_scans <= quota
    overage_scans = 0 if within_quota or quota is None else monthly_scans - quota

    cogs_low_per_1k, cogs_high_per_1k = MVP_BENCHMARK_METRICS["cogs_per_1k_scans_usd_range"]
    k_scans = monthly_scans / 1000.0
    cogs_usd_range = (round(k_scans * cogs_low_per_1k, 4), round(k_scans * cogs_high_per_1k, 4))
    effective_rev_per_1k = (
        round((tier.monthly_price_usd / monthly_scans) * 1000.0, 4)
        if monthly_scans > 0 and tier.monthly_price_usd > 0
        else 0.0
    )

    cogs_midpoint_usd = round((cogs_usd_range[0] + cogs_usd_range[1]) / 2.0, 4)
    fixed_ops_total = float(MVP_BENCHMARK_METRICS["mainnet_fixed_ops_usd_mo"])
    bep_mrr = float(MVP_BENCHMARK_METRICS["model_a_net_surplus_bep_mrr_usd"])
    # Fixed ops are shared across the break-even MRR, so a tier carries the share of fixed ops its
    # revenue represents, capped at the full monthly fixed cost.
    fixed_ops_allocation_usd = round(fixed_ops_total * min(1.0, float(tier.monthly_price_usd) / bep_mrr), 4)
    net_operating_surplus_usd = round(
        float(tier.monthly_price_usd) - cogs_midpoint_usd - fixed_ops_allocation_usd, 4
    )

    return {
        "tier": tier.name,
        "monthly_price_usd": tier.monthly_price_usd,
        "monthly_scans": monthly_scans,
        "monthly_scan_quota": quota,
        "within_quota": within_quota,
        "overage_scans": overage_scans,
        "cogs_usd_range": cogs_usd_range,
        "effective_revenue_per_1k_scans_usd": effective_rev_per_1k,
        "target_revenue_split_usd": allocate_revenue_split(tier.monthly_price_usd),
        "economics_model": "model_a_net_operating_surplus",
        "cogs_midpoint_usd": cogs_midpoint_usd,
        "fixed_ops_allocation_usd": fixed_ops_allocation_usd,
        "net_operating_surplus_usd": net_operating_surplus_usd,
        # The split only applies to a non-negative net surplus; a loss yields a zero split.
        "target_net_surplus_split_usd": allocate_revenue_split(max(0.0, net_operating_surplus_usd)),
        "billing_status": tier.billing_status,
        "live_billing_enabled": False,
    }


def get_pricing_telemetry() -> Dict[str, Any]:
    """Return serializable presentation pricing, gateway limits, and unit-economics metadata."""
    return {
        "module_scope": "post_hackathon_presentation_unit_economics_reference",
        "technical_consensus_proof": False,
        "live_billing_enabled": False,
        "frozen_track1_exclusion": FROZEN_TRACK1_EXCLUSION_NOTE,
        "presentation_scope_note": PRESENTATION_SCOPE_NOTE,
        "billing_disclaimer": BILLING_DISCLAIMER,
        "settlement_roadmap": dict(SETTLEMENT_ROADMAP),
        "gateway_demo_limits": dict(GATEWAY_DEMO_LIMITS),
        "tiers": {key: asdict(tier) for key, tier in PRICING_TIERS.items()},
        "revenue_split": dict(REVENUE_SPLIT),
        "mvp_benchmark_metrics": dict(MVP_BENCHMARK_METRICS),
        "model_a": {
            "name": "net_operating_surplus",
            "description": (
                "COGS and fixed gateway ops are paid first; the 50/30/20 protocol split applies "
                "only to net operating surplus. Roadmap policy, not live billing."
            ),
            "fixed_ops_usd_mo": MVP_BENCHMARK_METRICS["mainnet_fixed_ops_usd_mo"],
            "net_surplus_bep_mrr_usd": MVP_BENCHMARK_METRICS["model_a_net_surplus_bep_mrr_usd"],
            "bep_scans_mo": MVP_BENCHMARK_METRICS["model_a_bep_scans_mo"],
            "operating_buffer_mrr_usd": MVP_BENCHMARK_METRICS["operating_buffer_mrr_usd"],
            "operating_buffer_net_surplus_usd": MVP_BENCHMARK_METRICS["operating_buffer_net_surplus_usd"],
            "target_net_surplus_split_at_buffer_usd": allocate_revenue_split(
                MVP_BENCHMARK_METRICS["operating_buffer_net_surplus_usd"]
            ),
        },
    }
