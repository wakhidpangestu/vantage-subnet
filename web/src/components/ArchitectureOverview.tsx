"use client";

import React, { useEffect, useState } from "react";
import { ChevronDown, ChevronUp } from "lucide-react";
import {
  type EconomicsSummary,
  FALLBACK_ECONOMICS,
  fetchEconomicsWithFallback,
} from "@/lib/economics";
import { PipelineGraph } from "@/components/motion/PipelineGraph";
import { BevelCard } from "@/components/rbp/BevelCard";
import { CornerPlus } from "@/components/rbp/CornerPlus";

const RUNTIME_LAYERS = [
  {
    tag: "Rust Core",
    title: "vantage-rs Single-Binary Engine",
    description:
      "Tokio and Axum gateway serving /v1/scan, /v1/telemetry, /v1/feed, /v1/simulate, /v1/rpc, /v1/check, and /v1/economics with SSRF IP pinning, DOM diffing, and sub-millisecond Yuma math.",
  },
  {
    tag: "Python Bridge",
    title: "Bittensor v11 CRv3 Validator",
    description:
      "Handles Bittensor v11 subtensor and metagraph RPC, Commit-Reveal v3 (CRv3) weight submission, and BaseValidator state persistence without blocking the Rust HTTP hot path.",
  },
  {
    tag: "Browser Sandbox",
    title: "Playwright Read-Only Prober",
    description:
      "Runs isolated headless Chromium with a read-only EIP-6963 sentinel (0x000...dEaD), anti-SSRF route filtering, and Permit2 / Seaport calldata extraction.",
  },
];

const DISCLOSURES = [
  {
    id: "billing",
    question: "Is commercial billing or Stripe / x402 settlement live?",
    answer:
      "No. live_billing_enabled is false. The hackathon prototype runs local SQLite credit metering (demo_metering_not_billing, 1,000 default credits, 60 req/min). Commercial subscriptions, x402 pay-as-you-go settlement, and automated dTAO splits are post-hackathon roadmap items.",
  },
  {
    id: "testnet",
    question: "What is required for Phase 3 Bittensor Testnet verification?",
    answer:
      "Phase 3 requires funded tTAO on a registered Testnet NetUID, CRv3 weight commits via bittensor-drand, public bt.ServeAxon announcement, and finalized set_weights inclusion proof exported via scripts/testnet_ops.py.",
  },
  {
    id: "egress",
    question: "How are multi-region residential egress and browser sandboxes verified?",
    answer:
      "Local runs execute 5 regional HTTP miners on loopback with honest provenance labels. Production multi-region verification deploys 2-3 physically separate regional egress hosts running scripts/egress_witness_server.py alongside Docker iptables/ip6tables firewall logs.",
  },
];

export function ArchitectureOverview() {
  const [economics, setEconomics] = useState<EconomicsSummary>(FALLBACK_ECONOMICS);
  const [openFaqId, setOpenFaqId] = useState<string | null>(DISCLOSURES[0].id);

  useEffect(() => {
    const controller = new AbortController();
    void fetchEconomicsWithFallback(controller.signal).then((data) => {
      if (!controller.signal.aborted) setEconomics(data);
    });
    return () => controller.abort();
  }, []);

  return (
    <section id="architecture" className="scroll-mt-24 pb-24 sm:pb-32">
      <div className="mx-auto max-w-[1440px] px-5 sm:px-8 lg:px-10">
        <div className="max-w-2xl">
          <div className="text-[14px] font-medium text-signal-text">
            Architecture, Contract &amp; Economics
          </div>
          <h2 className="mt-2 text-[30px] leading-[1.12] font-normal tracking-[-0.015em] text-foreground sm:text-[42px]">
            Hybrid Rust-first runtime built for{" "}
            <span className="font-semibold">verifiable security</span>
          </h2>
        </div>

        {/* Interactive Option A Hybrid Pipeline Graph */}
        <div className="mt-10">
          <PipelineGraph />
        </div>

        {/* 3 BevelCard Runtime Columns */}
        <div className="mt-8 grid grid-cols-1 gap-5 md:grid-cols-3">
          {RUNTIME_LAYERS.map((layer) => (
            <BevelCard key={layer.title} bevel={34} innerClassName="p-6">
              <div className="font-mono text-[12px] font-medium text-signal-text">{layer.tag}</div>
              <h3 className="mt-2 text-[18px] font-semibold tracking-tight text-foreground">
                {layer.title}
              </h3>
              <p className="mt-3 text-[14px] leading-[1.65] text-muted-foreground">
                {layer.description}
              </p>
            </BevelCard>
          ))}
        </div>

        {/* Incentive Math + Exact Solidity Registry Contract */}
        <div className="mt-8 grid grid-cols-1 gap-6 lg:grid-cols-2">
          <div className="min-w-0 border border-border bg-background p-5 sm:p-6">
            <h3 className="text-[16px] font-semibold tracking-tight text-foreground">
              Hard Gate and 5-Factor Yuma Formula
            </h3>
            <p className="mt-2 text-[13.5px] leading-[1.6] text-muted-foreground">
              Miners failing signature binding, rotating canary beacons,{" "}
              <code className="font-mono text-[12px] text-foreground">geo_score &gt;= 0.70</code>,
              or latency bounds receive 0.000000 immediately.
            </p>
            <pre className="mt-4 max-w-full whitespace-pre-wrap break-words border border-border bg-muted/40 p-4 font-mono text-[12px] leading-relaxed text-foreground">
              <code>{`S_i = (
  0.35 * correctness
+ 0.25 * geo_score
+ 0.20 * (0.60 * consensus_score + 0.40 * discovery_novelty)
+ 0.10 * evidence_quality
+ 0.10 * speed_score   // L_floor = 800ms
) * tier_multiplier    // 1.0x Residential | 0.25x Datacenter
  * sybil_factor       // 1/k inside shared /24 cluster`}</code>
            </pre>
          </div>

          <div className="min-w-0 border border-border bg-background p-5 sm:p-6">
            <h3 className="text-[16px] font-semibold tracking-tight text-foreground">
              VantageThreatRegistry.sol On-Chain Interface
            </h3>
            <p className="mt-2 text-[13.5px] leading-[1.6] text-muted-foreground">
              Corroborated /24 detections commit deterministic report IDs and expose the exact
              4-tuple read interface for wallets and relayers.
            </p>
            <pre className="mt-4 max-w-full whitespace-pre-wrap break-words border border-border bg-muted/40 p-4 font-mono text-[12px] leading-relaxed text-foreground">
              <code>{`struct ThreatReport {
  bytes32 domainHash;       // keccak256(normalizedOrigin)
  bytes32 evidenceHash;     // sha256(sanitized_url + region + domHashes)
  uint16  cloakingDeltaBps; // basis points (0..10_000)
  uint40  timestamp;        // block timestamp anchored
  address attester;         // authorized validator/relayer
  bool    revoked;          // false-positive delisting guard
  string  targetRegion;     // e.g. "APAC-ID" / "LATAM-BR"
}
function isDomainFlagged(bytes32 domainHash)
  external
  view
  returns (bool flagged, bytes32 latestReportId, uint16 cloakingDeltaBps, uint40 timestamp);`}</code>
            </pre>
          </div>
        </div>

        {/* Model A Economics Hairline Cells */}
        <div className="relative mt-8 border border-border bg-background">
          <CornerPlus className="top-0 left-0 -translate-x-1/2 -translate-y-1/2" />
          <CornerPlus className="top-0 right-0 translate-x-1/2 -translate-y-1/2" />
          <CornerPlus className="bottom-0 left-0 -translate-x-1/2 translate-y-1/2" />
          <CornerPlus className="right-0 bottom-0 translate-x-1/2 translate-y-1/2" />

          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-5 py-4">
            <h3 className="text-[16px] font-semibold tracking-tight text-foreground">
              Model A Unit Economics Reference (GET /v1/economics)
            </h3>
            <span className="font-mono text-[12px] text-muted-foreground">
              live_billing_enabled: {String(economics.liveBillingEnabled)} / {economics.billingStatus}
            </span>
          </div>

          <div className="grid grid-cols-1 divide-y divide-border sm:grid-cols-2 lg:grid-cols-4 lg:divide-x lg:divide-y-0">
            <div className="min-w-0 p-5">
              <div className="text-[12px] text-muted-foreground">Fixed Gateway Ops</div>
              <div className="mt-1 font-mono text-[24px] font-semibold text-foreground tabular-nums">
                ${economics.fixedOpsUsdMo.toLocaleString()}/mo
              </div>
              <div className="mt-1 text-[12px] text-muted-foreground">
                Paid first before surplus split
              </div>
            </div>
            <div className="min-w-0 p-5">
              <div className="text-[12px] text-muted-foreground">Model A Break-Even MRR</div>
              <div className="mt-1 font-mono text-[24px] font-semibold text-foreground tabular-nums">
                ${economics.netSurplusBepMrrUsd.toLocaleString()}/mo
              </div>
              <div className="mt-1 font-mono text-[12px] text-muted-foreground tabular-nums">
                {economics.bepScansMo.toLocaleString()} scans/mo
              </div>
            </div>
            <div className="min-w-0 p-5">
              <div className="text-[12px] text-muted-foreground">Net Surplus Split</div>
              <div className="mt-1 font-mono text-[20px] font-semibold text-signal-text tabular-nums">
                {Math.round(economics.revenueSplit.buybackLockDtaoAlpha * 100)}/
                {Math.round(economics.revenueSplit.activePoolBonus * 100)}/
                {Math.round(economics.revenueSplit.protocolTreasury * 100)}
              </div>
              <div className="mt-1 text-[12px] text-muted-foreground">
                dTAO lock / active bonus / treasury
              </div>
            </div>
            <div className="min-w-0 p-5">
              <div className="text-[12px] text-muted-foreground">Local Demo Metering</div>
              <div className="mt-1 font-mono text-[24px] font-semibold text-foreground tabular-nums">
                {economics.defaultApiCredits.toLocaleString()} credits
              </div>
              <div className="mt-1 font-mono text-[12px] text-muted-foreground tabular-nums">
                {economics.rateLimitPerMin} req/min default
              </div>
            </div>
          </div>
        </div>

        {/* Technical Scope & Phase 3 Prerequisites Accordion */}
        <div className="mt-12 grid grid-cols-1 gap-8 lg:grid-cols-12">
          <div className="min-w-0 lg:col-span-4">
            <h3 className="text-[24px] leading-[1.2] font-normal tracking-tight text-foreground">
              Technical scope and{" "}
              <span className="font-semibold">Phase 3 disclosures</span>
            </h3>
            <p className="mt-3 text-[14px] leading-[1.65] text-muted-foreground">
              Clear separation between what executes locally today and external infrastructure
              prerequisites scheduled for Phase 3.
            </p>
          </div>

          <div className="min-w-0 divide-y divide-border border-y border-border lg:col-span-8">
            {DISCLOSURES.map((item) => {
              const isOpen = openFaqId === item.id;
              return (
                <div key={item.id} className="min-w-0">
                  <button
                    type="button"
                    onClick={() => setOpenFaqId(isOpen ? null : item.id)}
                    aria-expanded={isOpen}
                    aria-controls={`disclosure-${item.id}`}
                    className="flex w-full items-center justify-between gap-4 py-5 text-left text-[15px] font-medium text-foreground transition-colors hover:text-signal-text"
                  >
                    <span>{item.question}</span>
                    {isOpen ? (
                      <ChevronUp className="size-4 shrink-0 text-muted-foreground" strokeWidth={1.5} aria-hidden="true" />
                    ) : (
                      <ChevronDown className="size-4 shrink-0 text-muted-foreground" strokeWidth={1.5} aria-hidden="true" />
                    )}
                  </button>
                  {isOpen && (
                    <div
                      id={`disclosure-${item.id}`}
                      className="pb-5 text-[14px] leading-[1.65] text-muted-foreground"
                    >
                      {item.answer}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </section>
  );
}
