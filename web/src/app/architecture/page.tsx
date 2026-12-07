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
  { href: "#security", label: "Checkpoint #2 vs Phase 4" },
  { href: "#faq", label: "FAQ" },
] as const;

export default function ArchitecturePage() {
  const health = useHealth();
  const { telemetry } = useLiveData(0);

  const runtime = resolveEngineRuntime(health?.engine ?? telemetry?.engine);

  return (
    <div className="relative min-h-screen bg-background text-foreground">
      <VantageNav health={health} engineLabel={runtime.rawEngine} />

      <main id="main-content" className="pt-16">
        <section className="mb-8 border-b border-border bg-surface py-8 sm:py-10">
          <div className="mx-auto max-w-[1440px] px-5 sm:px-8 lg:px-10">
            <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-end">
              <div className="max-w-[70ch]">
                <h1 className="text-[28px] leading-[1.08] font-bold tracking-[-0.025em] text-foreground sm:text-[36px]">
                  Hybrid Runtime &amp; Protocol Reference
                </h1>
                <p className="mt-3 text-[15px] leading-[1.65] text-muted-foreground">
                  Deterministic Rust hot path with hybrid PQC (Ed25519 + NIST FIPS 204 ML-DSA-65),
                  PBQC-inspired relativistic RTT bounding (200 km/ms), zkTLS-ready 4-leaf Merkle
                  commitments, Bittensor v11 Commit-Reveal v3 on NetUID 682, and Solidity O(1)
                  registry commitments.
                </p>
              </div>

              <div className="rounded-[4px] border border-border bg-background px-3 py-1.5 font-mono text-[12px] text-muted-foreground">
                Runtime: <span className="font-semibold text-foreground">{runtime.label}</span>
              </div>
            </div>

            <nav aria-label="Architecture sections" className="mt-6 flex flex-wrap gap-2">
              {JUMP_PILLS.map((pill) => (
                <a
                  key={pill.href}
                  href={pill.href}
                  className="rounded-[4px] border border-border bg-background px-3 py-1.5 font-mono text-[12px] font-medium text-foreground no-underline transition-colors duration-150 hover:border-signal hover:text-signal-text"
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
        ctaHeading="Test the subnet live in the workbench"
        ctaDescription="Probe cloaked local kits, inspect miner quorum attestations, stress-test Yuma CRv3 weights, and verify -32000 RPC blocks."
        primaryCtaLabel="Open Live Workbench"
        primaryCtaHref="/workbench"
        secondaryCtaLabel="Back to Overview"
        secondaryCtaHref="/"
      />
    </div>
  );
}
