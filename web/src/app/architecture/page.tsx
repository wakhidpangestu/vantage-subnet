"use client";

import React from "react";
import { useHealth, useLiveData } from "@/lib/use-live-data";
import { resolveEngineRuntime } from "@/lib/vantage-data";
import { VantageNav } from "@/components/VantageNav";
import { ArchitectureOverview } from "@/components/ArchitectureOverview";
import { VantageFooter } from "@/components/VantageFooter";

const JUMP_PILLS = [
  { href: "#pipeline", label: "Pipeline" },
  { href: "#runtime", label: "Runtime Stack" },
  { href: "#math-registry", label: "Solidity & Math" },
  { href: "#economics", label: "Economics" },
  { href: "#security", label: "Crypto & Security" },
  { href: "#faq", label: "FAQ" },
] as const;

export default function ArchitecturePage() {
  const health = useHealth();
  const { telemetry } = useLiveData(0);

  const runtime = resolveEngineRuntime(health?.engine ?? telemetry?.engine);

  return (
    <div className="relative min-h-screen bg-background text-foreground">
      <VantageNav health={health} engineLabel={runtime.rawEngine} />

      <main id="main-content" className="pt-[81px]">
        {/* Crisp Compact Architecture Header with Quick Jump Pills */}
        <section className="mb-8 border-b border-border bg-muted/20 py-6 sm:py-8">
          <div className="mx-auto max-w-[1440px] px-5 sm:px-8 lg:px-10">
            <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-end">
              <div className="max-w-3xl">
                <div className="font-mono text-[11px] uppercase tracking-[0.08em] text-signal-text">
                  Track 1 Technical Reference
                </div>
                <h1 className="mt-1.5 text-[28px] leading-[1.08] font-normal tracking-[-0.03em] text-foreground/75 sm:text-[36px]">
                  Option A Hybrid Runtime &amp;{" "}
                  <span className="font-semibold text-foreground">Protocol Reference</span>
                </h1>
                <p className="mt-2 max-w-2xl text-[14.5px] leading-[1.6] text-muted-foreground">
                  Deterministic Rust hot path with hybrid PQC (ML-DSA-65 + Ed25519), PBQC-inspired
                  relativistic RTT bounding, zkTLS-ready commitments, Bittensor v11 CRv3, Solidity
                  registry commitments, and honest Phase 4 Mainnet R&amp;D scope.
                </p>
              </div>

              <div className="font-mono text-[12px] text-muted-foreground">
                Runtime: <span className="text-foreground">{runtime.label}</span>
              </div>
            </div>

            <nav aria-label="Architecture sections" className="mt-5 flex flex-wrap gap-2">
              {JUMP_PILLS.map((pill) => (
                <a
                  key={pill.href}
                  href={pill.href}
                  className="border border-border bg-background px-3 py-1.5 font-mono text-[12px] font-medium text-foreground no-underline transition-colors duration-150 hover:border-signal hover:text-signal-text"
                >
                  {pill.label}
                </a>
              ))}
            </nav>
          </div>
        </section>

        <ArchitectureOverview embedded />
      </main>

      <VantageFooter
        engineLabel={runtime.label}
        showCta
        ctaHeadingLead="Test the subnet live"
        ctaHeadingBold="in the workbench"
        ctaDescription="Probe cloaked local kits, inspect miner quorum attestations, stress-test Yuma CRv3 weights, and verify -32000 RPC blocks."
        primaryCtaLabel="Open Live Workbench"
        primaryCtaHref="/workbench"
        secondaryCtaLabel="Back to Overview"
        secondaryCtaHref="/"
      />
    </div>
  );
}
