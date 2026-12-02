"""Pricing tiers, revenue split, and MVP benchmark telemetry for Vantage API."""

from dataclasses import asdict, dataclass
from typing import Any, Dict, Optional, Tuple


@dataclass(frozen=True)
class PricingTier:
    """Commercial subscription tier for Vantage Async Threat Discovery API."""

    name: str
    monthly_price_usd: int
    price_label: str
    monthly_scan_quota: Optional[int]
    min_regions: int
    sla_pct: Optional[float]
    features: Tuple[str, ...]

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


PRICING_TIERS: Dict[str, PricingTier] = {
    "Open Feed": PricingTier(
        name="Open Feed",
        monthly_price_usd=0,
        price_label="$0/mo",
        monthly_scan_quota=1_000,
        min_regions=1,
        sla_pct=None,
        features=(
            "public_cloaked_blocklist_feed",
            "cached_url_checks_1k_mo",
        ),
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
    "tier2_probe_timeout_ms": 12000,
    "domain_cooldown_s": 600,
    "nodes_per_multi_region_scan": 5,
    "payg_batch_usd_range": (0.0025, 0.005),
    "cogs_per_1k_scans_usd_range": (0.35, 0.65),
    "blended_revenue_per_1k_scans_usd_range": (2.50, 4.00),
    "gross_margin_range": (0.80, 0.85),
    "mainnet_fixed_ops_usd_mo": 1800,
    "mainnet_bep_mrr_usd": 3200,
    "mainnet_bep_scans_mo": 1_100_000,
    "hackathon_mvp_burn_usd_range": (55, 85),
    "asn_multipliers": {"residential": 1.0, "mobile": 1.0, "datacenter": 0.25},
}

assert abs(sum(REVENUE_SPLIT.values()) - 1.0) < 1e-9


def get_pricing_tier(tier_name: str) -> PricingTier:
    """Resolve a pricing tier by name or slug, rejecting invalid inputs."""
    if not isinstance(tier_name, str) or not tier_name.strip():
        raise ValueError("tier_name must be a non-empty string")
    normalized = tier_name.strip().lower().replace("_", " ").replace("-", " ")
    for tier in PRICING_TIERS.values():
        if tier.name.lower() == normalized:
            return tier
    raise ValueError(f"unknown pricing tier: {tier_name!r}")


def get_pricing_telemetry() -> Dict[str, Any]:
    """Return serializable pricing, revenue split, and benchmark telemetry."""
    return {
        "tiers": {key: asdict(tier) for key, tier in PRICING_TIERS.items()},
        "revenue_split": dict(REVENUE_SPLIT),
        "mvp_benchmark_metrics": dict(MVP_BENCHMARK_METRICS),
    }


def test_pricing_invariants() -> None:
    assert tuple(PRICING_TIERS.keys()) == ("Open Feed", "Builder", "Growth", "Enterprise")
    assert abs(sum(REVENUE_SPLIT.values()) - 1.0) < 1e-9
    assert REVENUE_SPLIT["buyback_lock_dtao_alpha"] == 0.50
    assert REVENUE_SPLIT["active_pool_bonus"] == 0.30
    assert REVENUE_SPLIT["protocol_treasury"] == 0.20
    assert get_pricing_tier("open_feed").monthly_price_usd == 0
    assert get_pricing_tier("Enterprise").monthly_price_usd == 3500
    telemetry = get_pricing_telemetry()
    assert telemetry["mvp_benchmark_metrics"]["cached_verdict_sla_ms"] == 250


def test_pricing_trust_boundary_validation() -> None:
    for bad_name in ("", "   ", "Platinum"):
        try:
            get_pricing_tier(bad_name)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected ValueError for {bad_name!r}")

    try:
        PricingTier("Bad", -1, "$-1", 10, 1, 99.0, ())
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for negative price")


if __name__ == "__main__":
    test_pricing_invariants()
    test_pricing_trust_boundary_validation()
