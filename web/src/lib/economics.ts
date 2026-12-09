import { getGatewayUrl } from "./vantage-data";

export interface EconomicsSummary {
  liveBillingEnabled: boolean;
  billingStatus: string;
  fixedOpsUsdMo: number;
  netSurplusBepMrrUsd: number;
  bepScansMo: number;
  operatingBufferMrrUsd: number;
  operatingBufferNetSurplusUsd: number;
  defaultApiCredits: number;
  rateLimitPerMin: number;
  revenueSplit: {
    buybackLockDtaoAlpha: number;
    activePoolBonus: number;
    protocolTreasury: number;
  };
  disclaimer: string;
  source: "live_gateway" | "offline_reference";
}

export const FALLBACK_ECONOMICS: EconomicsSummary = {
  liveBillingEnabled: false,
  billingStatus: "demo_metering_not_billing",
  fixedOpsUsdMo: 1800,
  netSurplusBepMrrUsd: 2250,
  bepScansMo: 750000,
  operatingBufferMrrUsd: 3200,
  operatingBufferNetSurplusUsd: 760,
  defaultApiCredits: 1000,
  rateLimitPerMin: 60,
  revenueSplit: {
    buybackLockDtaoAlpha: 0.5,
    activePoolBonus: 0.3,
    protocolTreasury: 0.2,
  },
  disclaimer:
    "Hackathon MVP runs local SQLite credit metering (demo_metering_not_billing). Commercial Stripe billing, x402 settlement, and automated dTAO splits are post-hackathon roadmap items and are not live.",
  source: "offline_reference",
};

function num(value: unknown, fallback: number): number {
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

export async function fetchEconomicsWithFallback(signal?: AbortSignal): Promise<EconomicsSummary> {
  try {
    const res = await fetch(getGatewayUrl("/v1/economics"), { signal, cache: "no-store" });
    if (!res.ok) return FALLBACK_ECONOMICS;
    const raw = (await res.json()) as Record<string, unknown>;
    if (raw.gateway_reachable === false || raw.execution_mode === "offline_replay") {
      return FALLBACK_ECONOMICS;
    }
    const modelA = (raw.model_a ?? {}) as Record<string, unknown>;
    const limits = (raw.gateway_demo_limits ?? {}) as Record<string, unknown>;
    const split = (raw.revenue_split ?? {}) as Record<string, unknown>;

    return {
      liveBillingEnabled: Boolean(raw.live_billing_enabled ?? false),
      billingStatus:
        typeof limits.billing_status === "string"
          ? limits.billing_status
          : FALLBACK_ECONOMICS.billingStatus,
      fixedOpsUsdMo: num(modelA.fixed_ops_usd_mo, FALLBACK_ECONOMICS.fixedOpsUsdMo),
      netSurplusBepMrrUsd: num(
        modelA.net_surplus_bep_mrr_usd,
        FALLBACK_ECONOMICS.netSurplusBepMrrUsd,
      ),
      bepScansMo: num(modelA.bep_scans_mo, FALLBACK_ECONOMICS.bepScansMo),
      operatingBufferMrrUsd: num(
        modelA.operating_buffer_mrr_usd,
        FALLBACK_ECONOMICS.operatingBufferMrrUsd,
      ),
      operatingBufferNetSurplusUsd: num(
        modelA.operating_buffer_net_surplus_usd,
        FALLBACK_ECONOMICS.operatingBufferNetSurplusUsd,
      ),
      defaultApiCredits: num(limits.default_api_credits, FALLBACK_ECONOMICS.defaultApiCredits),
      rateLimitPerMin: num(limits.default_rate_limit_per_min, FALLBACK_ECONOMICS.rateLimitPerMin),
      revenueSplit: {
        buybackLockDtaoAlpha: num(
          split.buyback_lock_dtao_alpha,
          FALLBACK_ECONOMICS.revenueSplit.buybackLockDtaoAlpha,
        ),
        activePoolBonus: num(
          split.active_pool_bonus,
          FALLBACK_ECONOMICS.revenueSplit.activePoolBonus,
        ),
        protocolTreasury: num(
          split.protocol_treasury,
          FALLBACK_ECONOMICS.revenueSplit.protocolTreasury,
        ),
      },
      disclaimer:
        typeof raw.billing_disclaimer === "string" && raw.billing_disclaimer.trim()
          ? raw.billing_disclaimer.trim()
          : FALLBACK_ECONOMICS.disclaimer,
      source: "live_gateway",
    };
  } catch {
    return FALLBACK_ECONOMICS;
  }
}
