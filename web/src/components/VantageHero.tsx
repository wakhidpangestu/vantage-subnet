"use client";

import React, { useMemo, useRef, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  AnimatePresence,
  motion,
  useReducedMotion,
  useScroll,
  useTransform,
} from "framer-motion";
import {
  Activity,
  ArrowRight,
  Blocks,
  Globe,
  Layers,
  Network,
  ScanEye,
  ShieldAlert,
  ShieldBan,
  SlidersHorizontal,
  Zap,
} from "lucide-react";
import type { FeedPayload, TelemetryPayload, VantageRegion } from "@/lib/types";
import type { HealthReadout } from "@/lib/use-live-data";
import { VANTAGE_PRESETS, resolveEngineRuntime } from "@/lib/vantage-data";
import { VantageMark } from "@/components/brand/VantageLogo";
import {
  AntiSybilEmblem,
  GeoVantageEmblem,
  PreClickEmblem,
} from "@/components/brand/PillarIcons";
import { AsciiWaves } from "@/components/motion/AsciiWaves";
import { BevelCard } from "@/components/rbp/BevelCard";
import { CornerPlus } from "@/components/rbp/CornerPlus";
import { CutButton } from "@/components/rbp/CutButton";

interface VantageHeroProps {
  telemetry: TelemetryPayload | null;
  feed: FeedPayload | null;
  health: HealthReadout | null | undefined;
}

type ConsoleTab = "overview" | "diff" | "miners" | "simulator" | "guard";
type WorkbenchTab = "inspector" | "telemetry" | "simulator" | "guard";

const CONSOLE_TO_WORKBENCH: Record<ConsoleTab, WorkbenchTab> = {
  overview: "inspector",
  diff: "inspector",
  miners: "telemetry",
  simulator: "simulator",
  guard: "guard",
};

const CONSOLE_TABS: {
  id: ConsoleTab;
  label: string;
  icon: React.ComponentType<{ className?: string; strokeWidth?: number }>;
}[] = [
  { id: "overview", label: "Overview", icon: Activity },
  { id: "diff", label: "Cloaking Diff", icon: Layers },
  { id: "miners", label: "Miners", icon: Globe },
  { id: "simulator", label: "Simulator", icon: SlidersHorizontal },
  { id: "guard", label: "RPC Guard", icon: ShieldAlert },
];

const PRIMITIVES = [
  { label: "Rust vantage-rs", detail: "Tokio / Axum hot path", icon: Zap },
  { label: "Bittensor v11 CRv3", detail: "Commit-Reveal weights", icon: Network },
  { label: "Playwright Prober", detail: "Read-only EIP-6963", icon: ScanEye },
  { label: "Pre-Click -32000", detail: "JSON-RPC intercept", icon: ShieldBan },
  { label: "Chrome MV3 Guard", detail: "Unpacked wallet extension", icon: Blocks },
];

const PILLARS = [
  {
    Emblem: GeoVantageEmblem,
    title: "Geo-Vantage Detection",
    description:
      "Compare what datacenter crawlers receive against regional residential miners across APAC-ID, APAC-SG, LATAM-BR, and EU-DE before a drainer rotates.",
    footer: "Inspector / POST /v1/scan",
    href: "/workbench?tab=inspector",
  },
  {
    Emblem: AntiSybilEmblem,
    title: "Anti-Sybil Consensus",
    description:
      "Enforce 1/k decay inside shared /24 clusters, 0.25x datacenter tier caps, and instant 0.000000 slashes for miners that miss rotating canary tokens.",
    footer: "Telemetry / Yuma + CRv3",
    href: "/workbench?tab=telemetry",
  },
  {
    Emblem: PreClickEmblem,
    title: "Pre-Click Protection",
    description:
      "Block Permit2, Seaport, and unlimited ERC-20 approval prompts with deterministic JSON-RPC -32000 responses before a user signs.",
    footer: "Guard / POST /v1/rpc",
    href: "/workbench?tab=guard",
  },
];

function QuorumActivityChart({
  epoch,
  flaggedCount,
  reduced,
}: {
  epoch: number | null | undefined;
  flaggedCount: number;
  reduced: boolean;
}) {
  const baseEpoch = typeof epoch === "number" && Number.isFinite(epoch) ? epoch : 25;

  const points = useMemo(() => {
    const count = 8;
    const width = 760;
    const height = 104;
    const padX = 14;
    const padTop = 10;
    const padBottom = 10;
    const innerW = width - padX * 2;
    const innerH = height - padTop - padBottom;

    // Deterministic baseline (monochrome datacenter clean) vs residential cloaking delta series
    const baselineVals = [18, 22, 19, 24, 21, 23, 20, 22];
    const peakBoost = Math.min(14, flaggedCount * 3);
    const signalVals = [34, 48, 42, 66, 58, 79, 71, Math.min(96, 82 + peakBoost)];

    const toCoords = (vals: number[]) =>
      vals.map((v, i) => ({
        x: padX + (i / (count - 1)) * innerW,
        y: padTop + (1 - v / 100) * innerH,
      }));

    const basePts = toCoords(baselineVals);
    const sigPts = toCoords(signalVals);

    const toLine = (pts: { x: number; y: number }[]) =>
      pts.map((p, i) => `${i === 0 ? "M" : "L"} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(" ");

    const sigLine = toLine(sigPts);
    const baseLine = toLine(basePts);
    const sigArea = `${sigLine} L ${sigPts[sigPts.length - 1].x.toFixed(1)} ${(height - padBottom).toFixed(1)} L ${sigPts[0].x.toFixed(1)} ${(height - padBottom).toFixed(1)} Z`;

    const epochLabels = Array.from({ length: count }, (_, i) => `E${Math.max(1, baseEpoch - (count - 1 - i))}`);

    return { width, height, padX, sigLine, sigArea, baseLine, sigPts, basePts, epochLabels };
  }, [baseEpoch, flaggedCount]);

  return (
    <div className="border border-border bg-background p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-[13px] font-medium text-foreground">
          Live Quorum &amp; Cloaking Activity
        </div>
        <div className="flex items-center gap-4 font-mono text-[11px]">
          <span className="inline-flex items-center gap-1.5 text-signal-text">
            <span className="h-[2px] w-3 bg-signal" aria-hidden="true" />
            <span>Residential Cloaking Delta</span>
          </span>
          <span className="inline-flex items-center gap-1.5 text-muted-foreground">
            <span className="h-[2px] w-3 bg-foreground/45" aria-hidden="true" />
            <span>US-DC Baseline</span>
          </span>
        </div>
      </div>

      <div className="mt-2.5">
        <svg
          viewBox={`0 0 ${points.width} ${points.height}`}
          className="block h-auto w-full overflow-visible"
          role="img"
          aria-label="Live Quorum and Cloaking Activity dual-series chart"
        >
          <defs>
            <linearGradient id="vantageSignalArea" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="var(--signal)" stopOpacity="0.22" />
              <stop offset="100%" stopColor="var(--signal)" stopOpacity="0.01" />
            </linearGradient>
          </defs>

          {/* Subtle horizontal grid hairlines */}
          {[22, 52, 82].map((y) => (
            <line
              key={y}
              x1={points.padX}
              y1={y}
              x2={points.width - points.padX}
              y2={y}
              stroke="var(--border)"
              strokeDasharray="2 3"
              strokeWidth={1}
            />
          ))}

          {/* Epoch vertical tick lines */}
          {points.sigPts.map((pt, idx) => (
            <line
              key={idx}
              x1={pt.x}
              y1={10}
              x2={pt.x}
              y2={points.height - 10}
              stroke="var(--border)"
              strokeOpacity={0.55}
              strokeWidth={1}
            />
          ))}

          {/* Area fill under residential signal */}
          <path d={points.sigArea} fill="url(#vantageSignalArea)" />

          {/* US-DC monochrome baseline series */}
          <path
            d={points.baseLine}
            fill="none"
            stroke="var(--foreground)"
            strokeOpacity={0.4}
            strokeWidth={1.6}
            strokeDasharray="4 3"
          />

          {/* Cobalt residential cloaking signal series */}
          <motion.path
            d={points.sigLine}
            fill="none"
            stroke="var(--signal)"
            strokeWidth={2}
            initial={reduced ? false : { pathLength: 0 }}
            animate={{ pathLength: 1 }}
            transition={{ duration: 0.75, ease: [0.22, 1, 0.36, 1] }}
          />

          {/* Data vertices */}
          {points.sigPts.map((pt, idx) => (
            <circle
              key={idx}
              cx={pt.x}
              cy={pt.y}
              r={idx === points.sigPts.length - 1 ? 3.8 : 2.4}
              fill={idx === points.sigPts.length - 1 ? "var(--signal)" : "var(--background)"}
              stroke="var(--signal)"
              strokeWidth={1.6}
            />
          ))}
        </svg>

        <div className="mt-1.5 flex items-center justify-between border-t border-border px-1 pt-1.5 font-mono text-[10.5px] text-muted-foreground tabular-nums">
          {points.epochLabels.map((lbl) => (
            <span key={lbl}>{lbl}</span>
          ))}
        </div>
      </div>
    </div>
  );
}

export function VantageHero({ telemetry, feed, health }: VantageHeroProps) {
  const router = useRouter();
  const [activeTab, setActiveTab] = useState<ConsoleTab>("overview");
  const [quickUrl, setQuickUrl] = useState(VANTAGE_PRESETS[0].url);
  const [quickRegion, setQuickRegion] = useState<VantageRegion>(VANTAGE_PRESETS[0].region);
  const reduced = Boolean(useReducedMotion());

  const consoleRef = useRef<HTMLDivElement | null>(null);
  const pillarsRef = useRef<HTMLDivElement | null>(null);

  // Scroll-linked subtle 3D perspective settle for Hero Console
  const { scrollYProgress: consoleScroll } = useScroll({
    target: consoleRef,
    offset: ["start end", "center center"],
  });
  const consoleRotateX = useTransform(consoleScroll, [0, 1], [5, 0]);
  const consoleScale = useTransform(consoleScroll, [0, 1], [0.98, 1]);
  const consoleY = useTransform(consoleScroll, [0, 1], [20, 0]);

  // Asymmetric depth parallax for center pillar card
  const { scrollYProgress: pillarsScroll } = useScroll({
    target: pillarsRef,
    offset: ["start end", "end start"],
  });
  const centerPillarY = useTransform(pillarsScroll, [0, 1], [14, -10]);
  const outerPillarY = useTransform(pillarsScroll, [0, 1], [4, -2]);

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
  const targetWorkbenchTab = CONSOLE_TO_WORKBENCH[activeTab];

  function buildInspectorUrl(url: string, region: VantageRegion) {
    const params = new URLSearchParams({
      tab: "inspector",
      url,
      region,
    });
    return `/workbench?${params.toString()}`;
  }

  function handleQuickSubmit(event: React.FormEvent) {
    event.preventDefault();
    router.push(buildInspectorUrl(quickUrl, quickRegion));
  }

  return (
    <section id="top" className="bg-background pb-12 sm:pb-14">
      {/* Upper Hero Field: AsciiWaves strictly contained with bottom fade mask into var(--background) */}
      <div className="relative isolate overflow-hidden pt-[88px] pb-12 sm:pt-[98px] sm:pb-14">
        <AsciiWaves strength={0.95} />
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-x-0 bottom-0 h-28 bg-gradient-to-b from-transparent to-background"
        />

        <div className="relative mx-auto max-w-[1440px] px-5 sm:px-8 lg:px-10">
          {/* Editorial Hero Copy */}
          <motion.div
            initial={reduced ? false : { opacity: 0, y: 14 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.55, ease: [0.4, 0, 0.2, 1] }}
            className="mx-auto max-w-4xl text-center"
          >
            <h1 className="text-[36px] leading-[1.04] font-normal tracking-[-0.04em] text-foreground/75 sm:text-[50px] lg:text-[58px]">
              Verify what dApps serve{" "}
              <span className="font-semibold tracking-[-0.04em] text-foreground">
                every vantage point
              </span>
            </h1>

            <p className="mx-auto mt-4 max-w-xl text-[15px] leading-[1.65] text-muted-foreground sm:text-[16px]">
              Deterministic Rust-first cloaking detection, regional quorum telemetry, and pre-click
              RPC protection for Web3 security teams.
            </p>

            <div className="mt-6 flex flex-wrap items-center justify-center gap-3">
              <CutButton href="/workbench?tab=inspector" variant="solid" size="md">
                Launch Inspector
              </CutButton>
              <CutButton href="/workbench?tab=telemetry" variant="outline" size="md">
                View Telemetry
              </CutButton>
            </div>
          </motion.div>

          {/* Embedded Application Console Frame with scroll-linked 3D perspective settle */}
          <div ref={consoleRef} className="mx-auto mt-9 max-w-[1180px] [perspective:1200px]">
          <motion.div
            style={
              reduced
                ? undefined
                : {
                    rotateX: consoleRotateX,
                    scale: consoleScale,
                    y: consoleY,
                  }
            }
            className="flex min-h-[600px] flex-col border border-border bg-background shadow-[0_24px_48px_-16px_rgba(0,0,0,0.08)] lg:min-h-[640px] dark:shadow-[0_24px_48px_-16px_rgba(0,0,0,0.45)]"
          >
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
              <Link
                href={`/workbench?tab=${targetWorkbenchTab}`}
                className="inline-flex shrink-0 items-center gap-1.5 font-mono text-[12px] font-medium text-signal-text no-underline transition-colors hover:underline"
              >
                <span>Open full workbench</span>
                <ArrowRight className="size-3.5" strokeWidth={1.6} aria-hidden="true" />
              </Link>
            </div>

            <div className="grid flex-1 grid-cols-1 md:grid-cols-[214px_minmax(0,1fr)]">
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
                      className={`flex shrink-0 items-center gap-2.5 px-3 py-2.5 text-left text-[13px] font-medium transition-colors duration-150 ${
                        active
                          ? "bg-foreground text-background"
                          : "text-foreground/75 hover:bg-muted hover:text-foreground"
                      }`}
                    >
                      <Icon className="size-4 shrink-0" strokeWidth={1.6} />
                      <span>{tab.label}</span>
                    </button>
                  );
                })}

                <div className="mt-auto hidden space-y-3 border-t border-border pt-3.5 md:block">
                  <div>
                    <div className="px-2 font-mono text-[11px] text-muted-foreground">
                      Gateway target
                    </div>
                    <div className="mt-0.5 truncate px-2 font-mono text-[12px] text-foreground">
                      {process.env.NEXT_PUBLIC_API_URL || "127.0.0.1:8080"}
                    </div>
                  </div>
                  <div className="px-2 font-mono text-[11px] text-muted-foreground">
                    Consensus: <span className="text-foreground">CRv3 + Yuma</span>
                  </div>
                </div>
              </aside>

              {/* Main Console Body */}
              <div className="flex min-w-0 flex-col justify-between p-5 sm:p-7">
                <div>
                  {/* Live KPI Row */}
                  <div className="grid grid-cols-2 gap-px border border-border bg-border sm:grid-cols-4">
                    <div className="min-w-0 bg-background p-4">
                      <div className="text-[12px] text-muted-foreground">Active Miners</div>
                      <div className="mt-1 font-mono text-[22px] font-semibold tracking-tight text-foreground tabular-nums">
                        {activeMiners > 0 ? activeMiners : "--"}
                      </div>
                      <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                        4 regional vantages
                      </div>
                    </div>
                    <div className="min-w-0 bg-background p-4">
                      <div className="text-[12px] text-muted-foreground">Epoch / NetUID</div>
                      <div className="mt-1 font-mono text-[22px] font-semibold tracking-tight text-foreground tabular-nums">
                        {epochLabel}
                      </div>
                      <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                        {netuidLabel}
                      </div>
                    </div>
                    <div className="min-w-0 bg-background p-4">
                      <div className="text-[12px] text-muted-foreground">Flagged Targets</div>
                      <div className="mt-1 font-mono text-[22px] font-semibold tracking-tight text-signal-text tabular-nums">
                        {flaggedCount}
                      </div>
                      <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                        {feed?.feedProvenance || "live feed"}
                      </div>
                    </div>
                    <div className="min-w-0 bg-background p-4">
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
                  <div className="mt-5 border border-border bg-muted/20 p-4 sm:p-5">
                    <AnimatePresence mode="wait" initial={false}>
                      {activeTab === "overview" && (
                        <motion.div
                          key="tab-overview"
                          initial={reduced ? false : { opacity: 0, y: 6 }}
                          animate={{ opacity: 1, y: 0 }}
                          exit={reduced ? undefined : { opacity: 0, y: -4 }}
                          transition={{ duration: 0.18 }}
                          className="space-y-4"
                        >
                          {/* Dual-Series Live Quorum & Cloaking Activity SVG Chart */}
                          <QuorumActivityChart
                            epoch={telemetry?.epoch}
                            flaggedCount={flaggedCount}
                            reduced={reduced}
                          />

                          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                            <div className="min-w-0">
                              <div className="text-[13px] font-medium text-foreground">
                                Latest quorum detections
                              </div>
                              <div className="mt-2 divide-y divide-border border border-border bg-background">
                                {(feed?.items.slice(0, 3) ?? []).length > 0 ? (
                                  feed!.items.slice(0, 3).map((item) => (
                                    <Link
                                      key={item.id}
                                      href={buildInspectorUrl(
                                        item.sanitizedUrl || `http://${item.domain}`,
                                        item.targetRegion,
                                      )}
                                      className="flex w-full items-center justify-between gap-2 px-3 py-2.5 text-left text-[12px] no-underline transition-colors duration-150 hover:bg-muted"
                                    >
                                      <span className="truncate font-mono text-foreground">
                                        {item.domain}
                                      </span>
                                      <span className="shrink-0 font-mono text-signal-text tabular-nums">
                                        {item.targetRegion} / {(item.cloakingDelta * 100).toFixed(0)}%
                                      </span>
                                    </Link>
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
                              <div className="mt-2 grid grid-cols-2 gap-px border border-border bg-border">
                                {(["APAC-ID", "APAC-SG", "LATAM-BR", "EU-DE"] as VantageRegion[]).map(
                                  (reg) => {
                                    const stat = telemetry?.regions.find((r) => r.region === reg);
                                    return (
                                      <div key={reg} className="min-w-0 bg-background p-3">
                                        <div className="font-mono text-[12px] font-medium text-foreground">
                                          {reg}
                                        </div>
                                        <div className="mt-0.5 font-mono text-[11px] text-muted-foreground tabular-nums">
                                          {stat
                                            ? `${stat.activeMiners} miners / ${stat.distinctSlash24} /24`
                                            : "Ready"}
                                        </div>
                                      </div>
                                    );
                                  },
                                )}
                              </div>
                            </div>
                          </div>
                        </motion.div>
                      )}

                      {activeTab === "diff" && (
                        <motion.div
                          key="tab-diff"
                          initial={reduced ? false : { opacity: 0, y: 6 }}
                          animate={{ opacity: 1, y: 0 }}
                          exit={reduced ? undefined : { opacity: 0, y: -4 }}
                          transition={{ duration: 0.18 }}
                          className="space-y-4"
                        >
                          <div className="flex flex-col justify-between gap-3 border-b border-border pb-4 sm:flex-row sm:items-center">
                            <div className="min-w-0">
                              <div className="text-[15px] font-medium text-foreground">
                                Differential DOM and selector inspection
                              </div>
                              <p className="mt-1 text-[13px] text-muted-foreground">
                                Compare the US datacenter baseline against residential miners in
                                APAC-ID, APAC-SG, LATAM-BR, and EU-DE with copyable SHA-256 registry
                                commitments.
                              </p>
                            </div>
                            <CutButton href="/workbench?tab=inspector" variant="outline" size="sm">
                              Open Inspector
                            </CutButton>
                          </div>

                          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                            <div className="border border-border bg-background p-4 font-mono text-[12px]">
                              <div className="text-[11px] text-muted-foreground">
                                Profile A: US-DC Baseline
                              </div>
                              <div className="mt-1 font-semibold text-foreground">
                                Clean 200 OK (Decoy Surface)
                              </div>
                              <div className="mt-2 text-[11px] text-muted-foreground">
                                Selectors: 0 / Benign protocol docs
                              </div>
                            </div>
                            <div className="border border-signal/50 bg-background p-4 font-mono text-[12px]">
                              <div className="text-[11px] text-signal-text">
                                Profile B: Residential Quorum
                              </div>
                              <div className="mt-1 font-semibold text-status-fail-text">
                                Cloaked Drainer Active (90%+)
                              </div>
                              <div className="mt-2 text-[11px] text-muted-foreground">
                                Extracts Permit2, Seaport, setApprovalForAll
                              </div>
                            </div>
                          </div>
                        </motion.div>
                      )}

                      {activeTab === "miners" && (
                        <motion.div
                          key="tab-miners"
                          initial={reduced ? false : { opacity: 0, y: 6 }}
                          animate={{ opacity: 1, y: 0 }}
                          exit={reduced ? undefined : { opacity: 0, y: -4 }}
                          transition={{ duration: 0.18 }}
                          className="space-y-4"
                        >
                          <div className="flex flex-col justify-between gap-3 border-b border-border pb-4 sm:flex-row sm:items-center">
                            <div className="min-w-0">
                              <div className="text-[15px] font-medium text-foreground">
                                Miner quorum and 3D NetworkWitness provenance
                              </div>
                              <p className="mt-1 text-[13px] text-muted-foreground">
                                Inspect /24 Sybil decay multipliers, 0.25x datacenter tier caps, DNS
                                answers, and egress binding metadata across the interactive 3D globe.
                              </p>
                            </div>
                            <CutButton href="/workbench?tab=telemetry" variant="outline" size="sm">
                              Open Telemetry
                            </CutButton>
                          </div>

                          <div className="grid grid-cols-1 gap-px border border-border bg-border sm:grid-cols-3 font-mono text-[12px]">
                            <div className="bg-background p-4">
                              <div className="text-[11px] text-muted-foreground">/24 Sybil Decay</div>
                              <div className="mt-1 text-[16px] font-semibold text-foreground">1 / k</div>
                              <div className="mt-1 text-[11px] text-muted-foreground">
                                Shared subnet penalty
                              </div>
                            </div>
                            <div className="bg-background p-4">
                              <div className="text-[11px] text-muted-foreground">Datacenter Cap</div>
                              <div className="mt-1 text-[16px] font-semibold text-foreground">0.25x</div>
                              <div className="mt-1 text-[11px] text-muted-foreground">
                                Residential 1.0x priority
                              </div>
                            </div>
                            <div className="bg-background p-4">
                              <div className="text-[11px] text-muted-foreground">Canary Gate</div>
                              <div className="mt-1 text-[16px] font-semibold text-signal-text">0.000000</div>
                              <div className="mt-1 text-[11px] text-muted-foreground">
                                Instant slash on spoof
                              </div>
                            </div>
                          </div>
                        </motion.div>
                      )}

                      {activeTab === "simulator" && (
                        <motion.div
                          key="tab-simulator"
                          initial={reduced ? false : { opacity: 0, y: 6 }}
                          animate={{ opacity: 1, y: 0 }}
                          exit={reduced ? undefined : { opacity: 0, y: -4 }}
                          transition={{ duration: 0.18 }}
                          className="space-y-4"
                        >
                          <div className="flex flex-col justify-between gap-3 border-b border-border pb-4 sm:flex-row sm:items-center">
                            <div className="min-w-0">
                              <div className="text-[15px] font-medium text-foreground">
                                Adversarial Yuma + CRv3 weight simulator
                              </div>
                              <p className="mt-1 text-[13px] text-muted-foreground">
                                Test /24 Sybil clone clusters, rotating canary trap slashes, and 0.25x
                                datacenter caps directly against POST /v1/simulate.
                              </p>
                            </div>
                            <CutButton href="/workbench?tab=simulator" variant="outline" size="sm">
                              Open Simulator
                            </CutButton>
                          </div>

                          <div className="grid grid-cols-1 gap-px border border-border bg-border sm:grid-cols-3 font-mono text-[12px]">
                            <div className="bg-background p-4">
                              <div className="text-[11px] text-muted-foreground">Vector Sum</div>
                              <div className="mt-1 text-[16px] font-semibold text-foreground">u16: 65535</div>
                              <div className="mt-1 text-[11px] text-muted-foreground">
                                Subtensor CRv3 ready
                              </div>
                            </div>
                            <div className="bg-background p-4">
                              <div className="text-[11px] text-muted-foreground">Sharpening</div>
                              <div className="mt-1 text-[16px] font-semibold text-signal-text">^1.5</div>
                              <div className="mt-1 text-[11px] text-muted-foreground">
                                Rewards high geo_score
                              </div>
                            </div>
                            <div className="bg-background p-4">
                              <div className="text-[11px] text-muted-foreground">Latency Floor</div>
                              <div className="mt-1 text-[16px] font-semibold text-foreground">800 ms</div>
                              <div className="mt-1 text-[11px] text-muted-foreground">
                                Anti-datacenter speed cap
                              </div>
                            </div>
                          </div>
                        </motion.div>
                      )}

                      {activeTab === "guard" && (
                        <motion.div
                          key="tab-guard"
                          initial={reduced ? false : { opacity: 0, y: 6 }}
                          animate={{ opacity: 1, y: 0 }}
                          exit={reduced ? undefined : { opacity: 0, y: -4 }}
                          transition={{ duration: 0.18 }}
                          className="space-y-4"
                        >
                          <div className="flex flex-col justify-between gap-3 border-b border-border pb-4 sm:flex-row sm:items-center">
                            <div className="min-w-0">
                              <div className="text-[15px] font-medium text-foreground">
                                Pre-click JSON-RPC -32000 wallet guard
                              </div>
                              <p className="mt-1 text-[13px] text-muted-foreground">
                                Evaluate Permit2, Seaport, and ERC-20 approval payloads through POST
                                /v1/rpc and inspect the unpacked Chrome MV3 wallet extension.
                              </p>
                            </div>
                            <CutButton href="/workbench?tab=guard" variant="outline" size="sm">
                              Open Guard
                            </CutButton>
                          </div>

                          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 font-mono text-[12px]">
                            <div className="border border-status-fail/50 bg-background p-4">
                              <div className="text-[11px] text-status-fail-text">Flagged Origin</div>
                              <div className="mt-1 font-semibold text-foreground">
                                BLOCKED (JSON-RPC -32000)
                              </div>
                              <div className="mt-1 text-[11px] text-muted-foreground">
                                Stops eth_signTypedData_v4 before popup
                              </div>
                            </div>
                            <div className="border border-status-pass/50 bg-background p-4">
                              <div className="text-[11px] text-status-pass-text">Clean Baseline</div>
                              <div className="mt-1 font-semibold text-foreground">
                                SAFE_PASS (&lt; 3 ms)
                              </div>
                              <div className="mt-1 text-[11px] text-muted-foreground">
                                Forwards legitimate dApp transactions
                              </div>
                            </div>
                          </div>
                        </motion.div>
                      )}
                    </AnimatePresence>
                  </div>
                </div>

                {/* Quick Scan Bar anchored cleanly at bottom */}
                <form
                  onSubmit={handleQuickSubmit}
                  className="mt-5 flex flex-col gap-2 border-t border-border pt-4 sm:flex-row sm:items-center"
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
                    <ArrowRight className="size-4" strokeWidth={1.6} aria-hidden="true" />
                  </CutButton>
                </form>
              </div>
            </div>
          </motion.div>
        </div>
        </div>
      </div>

      {/* Clean Solid-Surface Lower Hero: 5-Primitive Strip & 3-Pillar Cards (zero AsciiWaves bleed) */}
      <div className="relative bg-background mx-auto max-w-[1440px] px-5 sm:px-8 lg:px-10">
        {/* Sub-Hero 5-Primitive Architectural Strip: tight horizontal left-to-right shutter stagger */}
        <div className="relative border border-border bg-background">
          <CornerPlus className="top-0 left-0 -translate-x-1/2 -translate-y-1/2" />
          <CornerPlus className="top-0 right-0 translate-x-1/2 -translate-y-1/2" />
          <CornerPlus className="bottom-0 left-0 -translate-x-1/2 translate-y-1/2" />
          <CornerPlus className="right-0 bottom-0 translate-x-1/2 translate-y-1/2" />

          <div className="grid grid-cols-1 divide-y divide-border sm:grid-cols-2 sm:divide-y-0 lg:grid-cols-5 lg:divide-x">
            {PRIMITIVES.map((item, idx) => {
              const Icon = item.icon;
              return (
                <motion.div
                  key={item.label}
                  initial={reduced ? false : { x: -12 }}
                  whileInView={{ x: 0 }}
                  viewport={{ once: true, amount: "some" }}
                  transition={{
                    duration: 0.3,
                    delay: idx * 0.04,
                    ease: [0.22, 1, 0.36, 1],
                  }}
                  className="flex min-w-0 items-center gap-3.5 px-5 py-5 text-left sm:border-b sm:border-border lg:border-b-0"
                >
                  <span className="inline-flex size-8 shrink-0 items-center justify-center border border-border bg-muted/40 text-signal">
                    <Icon className="size-4" strokeWidth={1.6} aria-hidden="true" />
                  </span>
                  <div className="min-w-0">
                    <div className="truncate text-[14px] font-medium tracking-[-0.01em] text-foreground">
                      {item.label}
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[11.5px] text-muted-foreground">
                      {item.detail}
                    </div>
                  </div>
                </motion.div>
              );
            })}
          </div>
        </div>

        {/* 3-Pillar BevelCard Row: asymmetric depth parallax stagger */}
        <div ref={pillarsRef} className="mt-12">
          <div className="max-w-2xl">
            <h2 className="text-[28px] leading-[1.08] font-normal tracking-[-0.03em] text-foreground/75 sm:text-[38px]">
              One subnet that{" "}
              <span className="font-semibold text-foreground">sees, scores, and blocks</span>{" "}
              cloaked drainers
            </h2>
            <p className="mt-3 text-[15px] leading-[1.65] text-muted-foreground">
              Every layer is deterministic and inspectable, from regional HTTP and Playwright
              probes through Yuma consensus and pre-sign RPC enforcement.
            </p>
          </div>

          <div className="mt-7 grid grid-cols-1 gap-5 md:grid-cols-3">
            {PILLARS.map((pillar, idx) => {
              const isCenter = idx === 1;
              const Emblem = pillar.Emblem;
              return (
                <motion.div
                  key={pillar.title}
                  style={reduced ? undefined : { y: isCenter ? centerPillarY : outerPillarY }}
                  initial={
                    reduced
                      ? false
                      : { y: isCenter ? 18 : 10, scale: isCenter ? 0.985 : 1 }
                  }
                  whileInView={{ y: 0, scale: 1 }}
                  viewport={{ once: true, amount: "some" }}
                  transition={{
                    type: isCenter ? "spring" : "tween",
                    stiffness: 220,
                    damping: 24,
                    duration: isCenter ? undefined : 0.36,
                    delay: isCenter ? 0.04 : idx * 0.08,
                  }}
                >
                  <Link
                    href={pillar.href}
                    className="group block h-full no-underline focus-visible:outline-none"
                  >
                    <BevelCard
                      className="h-full transition-colors duration-200 group-hover:bg-foreground/45"
                      innerClassName="flex flex-col justify-between p-5 sm:p-6"
                    >
                      <div>
                        <h3 className="text-[18px] font-semibold tracking-[-0.02em] text-foreground">
                          {pillar.title}
                        </h3>
                        <div className="my-5 flex items-center justify-center py-1">
                          <Emblem />
                        </div>
                        <p className="text-[14px] leading-[1.65] text-muted-foreground">
                          {pillar.description}
                        </p>
                      </div>

                      <div className="mt-5 flex items-center justify-between border-t border-border pt-3.5 text-[13px] font-medium text-foreground transition-colors duration-150 group-hover:text-signal-text">
                        <span className="font-mono text-[12px] text-muted-foreground">
                          {pillar.footer}
                        </span>
                        <ArrowRight
                          className="size-4 transition-transform duration-150 group-hover:translate-x-0.5"
                          strokeWidth={1.6}
                          aria-hidden="true"
                        />
                      </div>
                    </BevelCard>
                  </Link>
                </motion.div>
              );
            })}
          </div>
        </div>
      </div>
    </section>
  );
}
