"""Tests for Vantage pricing specs, demo gateway limits, and unit economics."""

from pathlib import Path

from fastapi.testclient import TestClient
import pytest

import api.pricing as pricing_module
from api.pricing import (
    BILLING_DISCLAIMER,
    DEFAULT_DEMO_CREDITS,
    DEFAULT_RATE_LIMIT_PER_MIN,
    FROZEN_TRACK1_EXCLUSION_NOTE,
    GATEWAY_DEMO_LIMITS,
    MVP_BENCHMARK_METRICS,
    PRESENTATION_SCOPE_NOTE,
    PRICING_TIERS,
    REVENUE_SPLIT,
    SETTLEMENT_ROADMAP,
    PricingTier,
    allocate_revenue_split,
    estimate_scan_economics,
    get_pricing_telemetry,
    get_pricing_tier,
)
from api.server import DEFAULT_API_CREDITS, create_app
from subnet.reward import DEFAULT_MAX_LATENCY_MS, VANTAGE_TIER_MULTIPLIERS


def test_pricing_tier_specs_and_billing_disclaimers() -> None:
    doc_first_line = (pricing_module.__doc__ or "").splitlines()[0].lower()
    assert "post-hackathon" in doc_first_line
    assert "presentation" in doc_first_line
    assert "unit-economics" in doc_first_line
    assert "not consensus proof" in doc_first_line
    assert "stripe/x402" in doc_first_line

    expected_exclusion = (
        "FROZEN_TRACK1_EXCLUSION: Post-hackathon commercial economics reference only; "
        "excluded from Track 1 Bittensor consensus/technical proof."
    )
    assert "FROZEN_TRACK1_EXCLUSION" not in (pricing_module.__doc__ or "")
    assert "roadmap-only" in (pricing_module.__doc__ or "").lower()
    assert FROZEN_TRACK1_EXCLUSION_NOTE == expected_exclusion
    assert expected_exclusion in PRESENTATION_SCOPE_NOTE

    assert tuple(PRICING_TIERS.keys()) == ("Open Feed", "Builder", "Growth", "Enterprise")
    assert PRICING_TIERS["Open Feed"].billing_status == "demo_metering_not_billing"
    for paid_tier in ("Builder", "Growth", "Enterprise"):
        assert PRICING_TIERS[paid_tier].billing_status == "post_hackathon_roadmap_not_live"

    assert GATEWAY_DEMO_LIMITS["billing_status"] == "demo_metering_not_billing"
    assert GATEWAY_DEMO_LIMITS["require_api_key_env_var"] == "VANTAGE_REQUIRE_API_KEY"
    assert "VANTAGE_REQUIRE_API_KEY" in GATEWAY_DEMO_LIMITS["fail_closed_auth_mode"]
    assert "fail-closed" in GATEWAY_DEMO_LIMITS["fail_closed_auth_mode"]
    assert GATEWAY_DEMO_LIMITS["disable_synthetic_fallback_env_var"] == "VANTAGE_DISABLE_SYNTHETIC_FALLBACK"
    assert "VANTAGE_DISABLE_SYNTHETIC_FALLBACK" in GATEWAY_DEMO_LIMITS["synthetic_fallback_policy"]
    assert "demo_metering_not_billing" in GATEWAY_DEMO_LIMITS["synthetic_fallback_policy"]
    assert "demo_metering_not_billing" in GATEWAY_DEMO_LIMITS["metering_mode_note"]
    assert "VANTAGE_DISABLE_SYNTHETIC_FALLBACK" in GATEWAY_DEMO_LIMITS["metering_mode_note"]
    assert GATEWAY_DEMO_LIMITS["live_billing_enabled"] is False
    assert SETTLEMENT_ROADMAP["stripe_subscriptions"] == "post_hackathon_roadmap_not_live"
    assert SETTLEMENT_ROADMAP["x402_payg_settlement"] == "post_hackathon_roadmap_not_live"
    assert SETTLEMENT_ROADMAP["onchain_revenue_split"] == "post_hackathon_roadmap_not_live"

    disclaimer_lower = BILLING_DISCLAIMER.lower()
    assert "not technical consensus proof" in disclaimer_lower
    assert "stripe" in disclaimer_lower
    assert "x402" in disclaimer_lower
    assert "not live" in disclaimer_lower

    telemetry = get_pricing_telemetry()
    assert telemetry["module_scope"] == "post_hackathon_presentation_unit_economics_reference"
    assert telemetry["technical_consensus_proof"] is False
    assert telemetry["live_billing_enabled"] is False
    assert telemetry["frozen_track1_exclusion"] == expected_exclusion
    assert telemetry["presentation_scope_note"] == PRESENTATION_SCOPE_NOTE
    assert telemetry["billing_disclaimer"] == BILLING_DISCLAIMER
    assert telemetry["settlement_roadmap"] == SETTLEMENT_ROADMAP
    assert telemetry["gateway_demo_limits"] == GATEWAY_DEMO_LIMITS
    assert telemetry["tiers"]["Open Feed"]["monthly_scan_quota"] == DEFAULT_API_CREDITS
    assert telemetry["tiers"]["Open Feed"]["billing_status"] == "demo_metering_not_billing"


def test_server_and_reward_constant_consistency(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Pricing demo caps must match api/server.py and subnet/reward.py constants.
    assert DEFAULT_DEMO_CREDITS == DEFAULT_API_CREDITS == 1000
    assert PRICING_TIERS["Open Feed"].monthly_scan_quota == DEFAULT_API_CREDITS
    assert GATEWAY_DEMO_LIMITS["default_api_credits"] == DEFAULT_API_CREDITS
    assert GATEWAY_DEMO_LIMITS["default_rate_limit_per_min"] == DEFAULT_RATE_LIMIT_PER_MIN == 60
    assert MVP_BENCHMARK_METRICS["tier2_probe_timeout_ms"] == int(DEFAULT_MAX_LATENCY_MS) == 12000
    assert MVP_BENCHMARK_METRICS["asn_multipliers"] == VANTAGE_TIER_MULTIPLIERS
    assert MVP_BENCHMARK_METRICS["asn_multipliers"] == {
        "residential": 1.0,
        "mobile": 1.0,
        "datacenter": 0.25,
    }

    # Verify open_demo_metering vs VANTAGE_API_KEYS allowlist behavior matches docs/limits.
    monkeypatch.delenv("VANTAGE_API_KEYS", raising=False)
    monkeypatch.delenv("VANTAGE_RATE_LIMIT_PER_MIN", raising=False)
    client = TestClient(create_app(db_path=tmp_path / "demo_pricing.db"))
    demo_res = client.post("/v1/scan", json={"url": "https://docs.example.org/pricing"})
    assert demo_res.status_code == 200
    demo_metering = demo_res.json()["metering"]
    assert demo_metering["auth_mode"] == "open_demo_metering"
    assert demo_metering["credits_charged"] == GATEWAY_DEMO_LIMITS["credits_per_scan"]
    assert demo_metering["credits_remaining"] == DEFAULT_DEMO_CREDITS - 1

    monkeypatch.setenv("VANTAGE_API_KEYS", "allowed-demo-key")
    missing_key_res = client.post("/v1/scan", json={"url": "https://docs.example.org/pricing"})
    assert missing_key_res.status_code == 401
    ok_key_res = client.post(
        "/v1/scan",
        json={"url": "https://docs.example.org/pricing"},
        headers={"X-API-Key": "allowed-demo-key"},
    )
    assert ok_key_res.status_code == 200
    assert ok_key_res.json()["metering"]["auth_mode"] == "allowlist_api_key"


def test_rate_limit_default_60_per_min_consistency(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VANTAGE_API_KEYS", raising=False)
    monkeypatch.delenv("VANTAGE_RATE_LIMIT_PER_MIN", raising=False)
    client = TestClient(create_app(db_path=tmp_path / "ratelimit_pricing.db"))
    headers = {"X-API-Key": "rate-limit-check-key"}

    for _ in range(DEFAULT_RATE_LIMIT_PER_MIN):
        res = client.post("/v1/scan", json={"url": "https://docs.example.org/ok"}, headers=headers)
        assert res.status_code == 200

    blocked = client.post("/v1/scan", json={"url": "https://docs.example.org/ok"}, headers=headers)
    assert blocked.status_code == GATEWAY_DEMO_LIMITS["quota_exceeded_http_status"]


def test_pricing_calculations_and_quota_caps() -> None:
    assert abs(sum(REVENUE_SPLIT.values()) - 1.0) < 1e-9
    split_1000 = allocate_revenue_split(1000.0)
    assert split_1000 == {
        "buyback_lock_dtao_alpha": 500.0,
        "active_pool_bonus": 300.0,
        "protocol_treasury": 200.0,
    }

    open_within = estimate_scan_economics("open_feed", 1000)
    assert open_within["within_quota"] is True
    assert open_within["overage_scans"] == 0
    assert open_within["cogs_usd_range"] == (0.35, 0.65)
    assert open_within["effective_revenue_per_1k_scans_usd"] == 0.0
    assert open_within["billing_status"] == "demo_metering_not_billing"
    assert open_within["live_billing_enabled"] is False

    open_over = estimate_scan_economics("Open Feed", 1250)
    assert open_over["within_quota"] is False
    assert open_over["overage_scans"] == 250

    builder_full = estimate_scan_economics("builder", 100_000)
    assert builder_full["within_quota"] is True
    assert builder_full["effective_revenue_per_1k_scans_usd"] == 1.99
    assert builder_full["cogs_usd_range"] == (35.0, 65.0)
    assert builder_full["target_revenue_split_usd"]["buyback_lock_dtao_alpha"] == 99.5

    enterprise_high = estimate_scan_economics("Enterprise", 5_000_000)
    assert enterprise_high["monthly_scan_quota"] is None
    assert enterprise_high["within_quota"] is True
    assert enterprise_high["overage_scans"] == 0


def test_pricing_trust_boundary_validation() -> None:
    for bad_tier in ("", "   ", "Platinum", 123):
        with pytest.raises(ValueError):
            get_pricing_tier(bad_tier)  # type: ignore[arg-type]

    for bad_amount in (-1, float("nan"), float("inf"), True):
        with pytest.raises(ValueError):
            allocate_revenue_split(bad_amount)  # type: ignore[arg-type]

    for bad_scans in (-1, 10.5, True):
        with pytest.raises(ValueError):
            estimate_scan_economics("Builder", bad_scans)  # type: ignore[arg-type]

    with pytest.raises(ValueError):
        PricingTier("Bad", -1, "$-1", 10, 1, 99.0, ())
    with pytest.raises(ValueError):
        PricingTier("BadQuota", 10, "$10", 0, 1, 99.0, ())
    with pytest.raises(ValueError):
        PricingTier("BadSla", 10, "$10", 10, 1, 101.0, ())
    with pytest.raises(ValueError):
        PricingTier("BadStatus", 10, "$10", 10, 1, 99.0, (), billing_status="   ")


def test_model_a_net_operating_surplus_reconciliation() -> None:
    assert MVP_BENCHMARK_METRICS["mainnet_fixed_ops_usd_mo"] == 1800
    assert MVP_BENCHMARK_METRICS["model_a_net_surplus_bep_mrr_usd"] == 2250
    assert MVP_BENCHMARK_METRICS["model_a_bep_scans_mo"] == 750_000
    assert MVP_BENCHMARK_METRICS["operating_buffer_mrr_usd"] == 3200
    assert MVP_BENCHMARK_METRICS["operating_buffer_scans_mo"] == 1_100_000
    assert MVP_BENCHMARK_METRICS["operating_buffer_net_surplus_usd"] == 760

    telemetry = get_pricing_telemetry()
    model_a = telemetry["model_a"]
    assert model_a["name"] == "net_operating_surplus"
    assert model_a["fixed_ops_usd_mo"] == 1800
    assert model_a["net_surplus_bep_mrr_usd"] == 2250
    assert model_a["bep_scans_mo"] == 750_000
    assert model_a["operating_buffer_mrr_usd"] == 3200
    assert model_a["operating_buffer_net_surplus_usd"] == 760
    assert model_a["target_net_surplus_split_at_buffer_usd"] == allocate_revenue_split(760.0)

    builder_econ = estimate_scan_economics("Builder", 100_000)
    assert builder_econ["economics_model"] == "model_a_net_operating_surplus"
    assert builder_econ["cogs_midpoint_usd"] == 50.0
    assert builder_econ["fixed_ops_allocation_usd"] == round(1800.0 * (199.0 / 2250.0), 4)
    expected_builder_surplus = round(199.0 - 50.0 - builder_econ["fixed_ops_allocation_usd"], 4)
    assert builder_econ["net_operating_surplus_usd"] == expected_builder_surplus
    assert builder_econ["target_net_surplus_split_usd"] == allocate_revenue_split(
        max(0.0, expected_builder_surplus)
    )

    open_econ = estimate_scan_economics("Open Feed", 1000)
    assert open_econ["net_operating_surplus_usd"] < 0.0
    assert open_econ["target_net_surplus_split_usd"] == allocate_revenue_split(0.0)

    enterprise_econ = estimate_scan_economics("Enterprise", 2_000_000)
    assert enterprise_econ["fixed_ops_allocation_usd"] == 1800.0
    assert enterprise_econ["cogs_midpoint_usd"] == 1000.0
    assert enterprise_econ["net_operating_surplus_usd"] == 700.0
    assert enterprise_econ["target_net_surplus_split_usd"] == {
        "buyback_lock_dtao_alpha": 350.0,
        "active_pool_bonus": 210.0,
        "protocol_treasury": 140.0,
    }
