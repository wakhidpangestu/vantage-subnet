"use client";

import React, { useState } from "react";
import { motion, useReducedMotion } from "framer-motion";
import {
  Activity,
  ArrowRight,
  Cpu,
  Globe,
  Layers,
  ShieldAlert,
  SlidersHorizontal,
} from "lucide-react";
import type { FeedPayload, TelemetryPayload, VantageRegion } from "@/lib/types";
import type { HealthReadout } from "@/lib/use-live-data";
import { VANTAGE_PRESETS, resolveEngineRuntime } from "@/lib/vantage-data";
import { VantageMark } from "@/components/brand/VantageLogo";
import { AsciiWaves } from "@/components/motion/AsciiWaves";
import { AsciiIcon } from "@/components/rbp/AsciiIcon";
import { BevelCard } from "@/components/rbp/BevelCard";
import { CornerPlus } from "@/components/rbp/CornerPlus";
import { CutButton } from "@/components/rbp/CutButton";

interface VantageHeroProps {
  telemetry: TelemetryPayload | null;
  feed: FeedPayload | null;
  health: HealthReadout | null | undefined;
  onQuickScan: (url: string, region: VantageRegion) => void;
}

type ConsoleTab = "overview" | "diff" | "miners" | "simulator" | "guard";

const CONSOLE_TABS: { id: ConsoleTab; label: string; icon: React.ComponentType<{ className?: string; strokeWidth?: number }> }[] = [
  { id: "overview", label: "Overview", icon: Activity },
  { id: "diff", label: "Cloaking Diff", icon: Layers },
  { id: "miners", label: "Miners", icon: Globe },
  { id: "simulator", label: "Simulator", icon: SlidersHorizontal },
  { id: "guard", label: "RPC Guard", icon: ShieldAlert },
];

const PRIMITIVES = [
  { label: "Rust vantage-rs", detail: "Tokio / Axum hot path" },
  { label: "Bittensor v11 CRv3", detail: "Commit-Reveal weights" },
  { label: "Playwright Prober", detail: "Read-only EIP-6963" },
  { label: "Pre-Click -32000", detail: "JSON-RPC intercept" },
  { label: "Chrome MV3 Guard", detail: "Unpacked wallet extension" },
];

const PILLARS = [
  {
    icon: "eye" as const,
    title: "Geo-Vantage Detection",
    description:
      "Compare what datacenter crawlers receive against regional residential miners across APAC-ID, APAC-SG, LATAM-BR, and EU-DE before a drainer rotates.",
    footer: "Inspector / POST /v1/scan",
    href: "#inspector",
  },
  {
    icon: "nodes" as const,
    title: "Anti-Sybil Consensus",
    description:
      "Enforce 1/k decay inside shared /24 clusters, 0.25x datacenter tier caps, and instant 0.000000 slashes for miners that miss rotating canary tokens.",
    footer: "Telemetry / Yuma + CRv3",
    href: "#telemetry",
  },
  {
    icon: "shield" as const,
    title: "Pre-Click Protection",
    description:
      "Block Permit2, Seaport, and unlimited ERC-20 approval prompts with deterministic JSON-RPC -32000 responses before a user signs.",
    footer: "Guard / POST /v1/rpc",
    href: "#guard",
  },
];

export function VantageHero({ telemetry, feed, health, onQuickScan }: VantageHeroProps) {
  const [activeTab, setActiveTab] = useState<ConsoleTab>("overview");
  const [quickUrl, setQuickUrl] = useState(VANTAGE_PRESETS[0].url);
  const [quickRegion, setQuickRegion] = useState<VantageRegion>(VANTAGE_PRESETS[0].region);
  const reduced = useReducedMotion();

  const activeMiners = telemetry?.miners.length ?? 0;
  const epochLabel =
    telemetry?.epoch !== null && telemetry?.epoch !== undefined
      ? `Epoch ${telemetry.epoch}`
      : "Epoch --";
  const netuidLabel =
    telemetry?.netuid !== null && telemetry?.netuid !== undefined
      ? `NetUID ${telemetry.netuid}`
      : health?.netuid !== null && health?.netuid !== undefined
        ? `NetUID ${health.netuid}`
        : "NetUID 1";
  const flaggedCount = feed?.items.length ?? 0;
  const runtime = resolveEngineRuntime(health?.engine ?? telemetry?.engine);

  function handleQuickSubmit(event: React.FormEvent) {
    event.preventDefault();
    onQuickScan(quickUrl, quickRegion);
    const target = document.getElementById("inspector");
    if (target) {
      target.scrollIntoView({ behavior: reduced ? "auto" : "smooth" });
    }
  }

  return (
    <section id="top" className="relative isolate overflow-hidden pt-[112px] pb-24 sm:pt-[136px] sm:pb-32">
      <AsciiWaves strength={0.95} />

      <div className="mx-auto max-w-[1440px] px-5 sm:px-8 lg:px-10">
        {/* Editorial Hero Copy */}
        <motion.div
          initial={reduced ? false : { opacity: 0, y: 14 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.55, ease: [0.4, 0, 0.2, 1] }}
          className="mx-auto max-w-4xl text-center"
        >
          <h1 className="text-[36px] leading-[1.08] font-normal tracking-[-0.02em] text-foreground sm:text-[48px] lg:text-[56px]">
            Verify what dApps serve{" "}
            <span className="font-medium tracking-[-0.025em]">every vantage point</span>
          </h1>

          <p className="mx-auto mt-5 max-w-xl text-[15px] leading-[1.65] text-muted-foreground sm:text-[16px]">
            Deterministic Rust-first cloaking detection, regional quorum telemetry, and pre-click
            RPC protection for Web3 security teams.
          </p>

          <div className="mt-7 flex flex-wrap items-center justify-center gap-3">
            <CutButton href="#inspector" variant="solid" size="md">
              Launch Inspector
            </CutButton>
            <CutButton href="#telemetry" variant="outline" size="md">
              View Telemetry
            </CutButton>
          </div>
        </motion.div>

        {/* Embedded Application Console Frame */}
        <div className="mx-auto mt-12 max-w-[1100px] border border-border bg-background shadow-[0_24px_48px_-16px_rgba(0,0,0,0.08)] dark:shadow-[0_24px_48px_-16px_rgba(0,0,0,0.45)]">
          {/* Hairline Console Title Bar */}
          <div className="flex items-center justify-between gap-3 border-b border-border bg-muted/40 px-4 py-2.5">
            <div className="flex min-w-0 items-center gap-2.5">
              <VantageMark size={18} className="text-foreground" />
              <div className="flex items-center gap-1.5" aria-hidden="true">
                <span className="size-2 border border-border bg-background" />
                <span className="size-2 border border-border bg-background" />
                <span className="size-2 border border-signal bg-signal/25" />
              </div>
            </div>
            <span className="truncate font-mono text-[12px] text-muted-foreground">
              vantage-workbench / {activeTab}
            </span>
            <span className="shrink-0 font-mono text-[12px] text-foreground tabular-nums">
              {runtime.rawEngine}
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-[204px_minmax(0,1fr)]">
            {/* Sidebar Workspace Switcher */}
            <aside className="flex gap-1 overflow-x-auto border-b border-border bg-muted/20 p-2 md:flex-col md:border-r md:border-b-0 md:p-3">
              {CONSOLE_TABS.map((tab) => {
                const Icon = tab.icon;
                const active = activeTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setActiveTab(tab.id)}
                    aria-pressed={active}
                    className={`flex shrink-0 items-center gap-2.5 px-3 py-2 text-left text-[13px] font-medium transition-colors duration-150 ${
                      active
                        ? "bg-foreground text-background"
                        : "text-foreground/75 hover:bg-muted hover:text-foreground"
                    }`}
                  >
                    <Icon className="size-4 shrink-0" strokeWidth={1.5} />
                    <span>{tab.label}</span>
                  </button>
                );
              })}

              <div className="mt-auto hidden border-t border-border pt-3 md:block">
                <div className="px-2 font-mono text-[11px] text-muted-foreground">
                  Gateway target
                </div>
                <div className="mt-0.5 truncate px-2 font-mono text-[12px] text-foreground">
                  {process.env.NEXT_PUBLIC_API_URL || "127.0.0.1:8080"}
                </div>
              </div>
            </aside>

            {/* Main Console Body */}
            <div className="min-w-0 p-5 sm:p-6">
              {/* Live KPI Row */}
              <div className="grid grid-cols-2 gap-px bg-border sm:grid-cols-4">
                <div className="min-w-0 bg-background p-3.5">
                  <div className="text-[12px] text-muted-foreground">Active Miners</div>
                  <div className="mt-1 font-mono text-[22px] font-semibold tracking-tight text-foreground tabular-nums">
                    {activeMiners > 0 ? activeMiners : "--"}
                  </div>
                  <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                    4 regional vantages
                  </div>
                </div>
                <div className="min-w-0 bg-background p-3.5">
                  <div className="text-[12px] text-muted-foreground">Epoch / NetUID</div>
                  <div className="mt-1 font-mono text-[22px] font-semibold tracking-tight text-foreground tabular-nums">
                    {epochLabel}
                  </div>
                  <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                    {netuidLabel}
                  </div>
                </div>
                <div className="min-w-0 bg-background p-3.5">
                  <div className="text-[12px] text-muted-foreground">Flagged Targets</div>
                  <div className="mt-1 font-mono text-[22px] font-semibold tracking-tight text-signal-text tabular-nums">
                    {flaggedCount}
                  </div>
                  <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                    {feed?.feedProvenance || "live feed"}
                  </div>
                </div>
                <div className="min-w-0 bg-background p-3.5">
                  <div className="text-[12px] text-muted-foreground">Cluster Engine</div>
                  <div className="mt-1 truncate font-mono text-[18px] leading-[1.35] font-semibold tracking-tight text-foreground">
                    {runtime.isRust ? "vantage-rs" : "python"}
                  </div>
                  <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                    {runtime.label}
                  </div>
                </div>
              </div>

              {/* Active Console Tab Preview */}
              <div className="mt-5 border border-border bg-muted/20 p-4">
                {activeTab === "overview" && (
                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                    <div className="min-w-0">
                      <div className="text-[13px] font-medium text-foreground">
                        Latest quorum detections
                      </div>
                      <div className="mt-2 divide-y divide-border border border-border bg-background">
                        {(feed?.items.slice(0, 3) ?? []).length > 0 ? (
                          feed!.items.slice(0, 3).map((item) => (
                            <button
                              key={item.id}
                              type="button"
                              onClick={() => {
                                onQuickScan(
                                  item.sanitizedUrl || `http://${item.domain}`,
                                  item.targetRegion,
                                );
                                document
                                  .getElementById("inspector")
                                  ?.scrollIntoView({ behavior: reduced ? "auto" : "smooth" });
                              }}
                              className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left text-[12px] transition-colors duration-150 hover:bg-muted"
                            >
                              <span className="truncate font-mono text-foreground">
                                {item.domain}
                              </span>
                              <span className="shrink-0 font-mono text-signal-text tabular-nums">
                                {item.targetRegion} / {(item.cloakingDelta * 100).toFixed(0)}%
                              </span>
                            </button>
                          ))
                        ) : (
                          <div className="px-3 py-3 font-mono text-[12px] text-muted-foreground">
                            Run a scan below to populate regional threat feed detections.
                          </div>
                        )}
                      </div>
                    </div>

                    <div className="min-w-0">
                      <div className="text-[13px] font-medium text-foreground">
                        Active quorum regions
                      </div>
                      <div className="mt-2 grid grid-cols-2 gap-px bg-border border border-border">
                        {(["APAC-ID", "APAC-SG", "LATAM-BR", "EU-DE"] as VantageRegion[]).map(
                          (reg) => {
                            const stat = telemetry?.regions.find((r) => r.region === reg);
                            return (
                              <div key={reg} className="min-w-0 bg-background p-2.5">
                                <div className="font-mono text-[12px] font-medium text-foreground">
                                  {reg}
                                </div>
                                <div className="mt-0.5 font-mono text-[11px] text-muted-foreground tabular-nums">
                                  {stat ? `${stat.activeMiners} miners / ${stat.distinctSlash24} /24` : "Ready"}
                                </div>
                              </div>
                            );
                          },
                        )}
                      </div>
                    </div>
                  </div>
                )}

                {activeTab === "diff" && (
                  <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                    <div className="min-w-0">
                      <div className="text-[14px] font-medium text-foreground">
                        Differential DOM and selector inspection
                      </div>
                      <p className="mt-1 text-[13px] text-muted-foreground">
                        Compare the US datacenter baseline against residential miners in APAC-ID,
                        APAC-SG, LATAM-BR, and EU-DE with copyable SHA-256 registry commitments.
                      </p>
                    </div>
                    <CutButton href="#inspector" variant="outline" size="sm">
                      Open Inspector
                    </CutButton>
                  </div>
                )}

                {activeTab === "miners" && (
                  <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                    <div className="min-w-0">
                      <div className="text-[14px] font-medium text-foreground">
                        Miner quorum and NetworkWitness provenance
                      </div>
                      <p className="mt-1 text-[13px] text-muted-foreground">
                        Inspect /24 Sybil decay multipliers, 0.25x datacenter tier caps, DNS
                        answers, and egress binding metadata for every active UID.
                      </p>
                    </div>
                    <CutButton href="#telemetry" variant="outline" size="sm">
                      Open Telemetry
                    </CutButton>
                  </div>
                )}

                {activeTab === "simulator" && (
                  <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                    <div className="min-w-0">
                      <div className="text-[14px] font-medium text-foreground">
                        Adversarial Yuma + CRv3 weight simulator
                      </div>
                      <p className="mt-1 text-[13px] text-muted-foreground">
                        Test /24 Sybil clone clusters, rotating canary trap slashes, and 0.25x
                        datacenter caps directly against POST /v1/simulate.
                      </p>
                    </div>
                    <CutButton href="#simulator" variant="outline" size="sm">
                      Open Simulator
                    </CutButton>
                  </div>
                )}

                {activeTab === "guard" && (
                  <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                    <div className="min-w-0">
                      <div className="text-[14px] font-medium text-foreground">
                        Pre-click JSON-RPC -32000 wallet guard
                      </div>
                      <p className="mt-1 text-[13px] text-muted-foreground">
                        Evaluate Permit2, Seaport, and ERC-20 approval payloads through POST
                        /v1/rpc and inspect the unpacked Chrome MV3 wallet extension.
                      </p>
                    </div>
                    <CutButton href="#guard" variant="outline" size="sm">
                      Open Guard
                    </CutButton>
                  </div>
                )}
              </div>

              {/* Quick Scan Bar wired to #inspector */}
              <form
                onSubmit={handleQuickSubmit}
                className="mt-4 flex flex-col gap-2 sm:flex-row sm:items-center"
              >
                <label htmlFor="hero-quick-url" className="sr-only">
                  Target dApp URL
                </label>
                <input
                  id="hero-quick-url"
                  type="text"
                  value={quickUrl}
                  onChange={(e) => setQuickUrl(e.target.value)}
                  placeholder="http://127.0.0.1:8090"
                  className="h-10 min-w-0 flex-1 border border-border bg-background px-3 font-mono text-[13px] text-foreground placeholder:text-muted-foreground focus:border-signal focus:outline-none"
                />
                <label htmlFor="hero-quick-region" className="sr-only">
                  Target vantage region
                </label>
                <select
                  id="hero-quick-region"
                  value={quickRegion}
                  onChange={(e) => setQuickRegion(e.target.value as VantageRegion)}
                  className="h-10 border border-border bg-background px-3 font-mono text-[13px] text-foreground focus:border-signal focus:outline-none"
                >
                  <option value="APAC-ID">APAC-ID</option>
                  <option value="APAC-SG">APAC-SG</option>
                  <option value="LATAM-BR">LATAM-BR</option>
                  <option value="EU-DE">EU-DE</option>
                </select>
                <CutButton type="submit" variant="signal" size="md">
                  <span>Quick Probe</span>
                  <ArrowRight className="size-4" strokeWidth={1.5} aria-hidden="true" />
                </CutButton>
              </form>
            </div>
          </div>
        </div>

        {/* Sub-Hero 5-Primitive Architectural Strip */}
        <div className="relative mt-16 border border-border bg-background">
          <CornerPlus className="top-0 left-0 -translate-x-1/2 -translate-y-1/2" />
          <CornerPlus className="top-0 right-0 translate-x-1/2 -translate-y-1/2" />
          <CornerPlus className="bottom-0 left-0 -translate-x-1/2 translate-y-1/2" />
          <CornerPlus className="right-0 bottom-0 translate-x-1/2 translate-y-1/2" />

          <div className="grid grid-cols-1 divide-y divide-border sm:grid-cols-2 sm:divide-y-0 lg:grid-cols-5 lg:divide-x">
            {PRIMITIVES.map((item) => (
              <div
                key={item.label}
                className="flex min-w-0 flex-col justify-center px-5 py-6 text-left sm:border-b sm:border-border lg:border-b-0"
              >
                <div className="flex items-center gap-2 text-[14px] font-medium text-foreground">
                  <Cpu className="size-4 shrink-0 text-signal" strokeWidth={1.5} aria-hidden="true" />
                  <span className="truncate">{item.label}</span>
                </div>
                <div className="mt-1 font-mono text-[12px] text-muted-foreground">
                  {item.detail}
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* 3-Pillar BevelCard Row */}
        <div className="mt-20">
          <div className="max-w-2xl">
            <h2 className="text-[30px] leading-[1.12] font-normal tracking-[-0.015em] text-foreground sm:text-[40px]">
              One subnet that{" "}
              <span className="font-semibold">sees, scores, and blocks</span> cloaked drainers
            </h2>
            <p className="mt-3 text-[15px] leading-[1.65] text-muted-foreground">
              Every layer is deterministic and inspectable, from regional HTTP and Playwright
              probes through Yuma consensus and pre-sign RPC enforcement.
            </p>
          </div>

          <div className="mt-10 grid grid-cols-1 gap-5 md:grid-cols-3">
            {PILLARS.map((pillar) => (
              <BevelCard key={pillar.title} innerClassName="flex flex-col justify-between p-6">
                <div>
                  <h3 className="text-[18px] font-semibold tracking-[-0.02em] text-foreground">
                    {pillar.title}
                  </h3>
                  <div className="my-7 flex items-center justify-center">
                    <AsciiIcon name={pillar.icon} size={99} />
                  </div>
                  <p className="text-[14px] leading-[1.65] text-muted-foreground">
                    {pillar.description}
                  </p>
                </div>

                <a
                  href={pillar.href}
                  className="mt-6 flex items-center justify-between border-t border-border pt-4 text-[13px] font-medium text-foreground no-underline transition-colors duration-150 hover:text-signal-text"
                >
                  <span className="font-mono text-[12px] text-muted-foreground">
                    {pillar.footer}
                  </span>
                  <ArrowRight className="size-4" strokeWidth={1.5} aria-hidden="true" />
                </a>
              </BevelCard>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}
