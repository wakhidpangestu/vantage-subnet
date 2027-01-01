"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import {
  SfChevronRightIcon,
  SfCopyIcon,
  SfPlayIcon,
  SfXIcon,
} from "@/components/AppleIcons";
import { validateUrlOrDomainInput } from "@/lib/input-validation.mjs";
import type { FeedPayload, ScanVerdict, TelemetryPayload, VantageRegion } from "@/lib/types";
import type { HealthReadout } from "@/lib/use-live-data";
import { useSubnetStatus } from "@/lib/use-live-data";
import {
  REGISTRY_CONTRACT_ADDRESS,
  getFinneyExplorerUrl,
} from "@/lib/testnet-telemetry.mjs";
import {
  ScanUnavailableError,
  VANTAGE_REGIONS,
  runScanWithFallback,
} from "@/lib/vantage-data";
import { REAL_CASE_RECORDS, buildRealCaseScanVerdict } from "@/lib/real-cases";
import { BittensorTauMark, POWERED_BY_CHAINS } from "@/components/brand/BrandStackIcons";
import { VantageMark } from "@/components/brand/VantageLogo";
import { MOTION_MQ, useStage } from "@/components/motion/SmoothScroll";
import { PublicCheckStrip } from "@/components/PublicCheckStrip";
import { SplitViewJudgeCard } from "@/components/SplitViewJudgeCard";
import { VantageSelect } from "@/components/VantageSelect";

interface VantageHeroProps {
  telemetry: TelemetryPayload | null;
  feed: FeedPayload | null;
  health: HealthReadout | null | undefined;
}

interface HeroDispatchPreset {
  id: string;
  label: string;
  url: string;
  region: VantageRegion;
}

const HERO_DISPATCH_PRESETS: HeroDispatchPreset[] = REAL_CASE_RECORDS.map((c) => ({
  id: c.id,
  label: c.shortLabel,
  url: c.url,
  region: c.defaultRegion,
}));

interface WireSpec {
  id: string;
  from: string;
  to: string;
  stroke: string;
  dashed?: boolean;
  pulse?: boolean;
}

const GRAPH_WIRES: WireSpec[] = [
  { id: "g-1", from: "g-scan-baseline", to: "g-quorum-in", stroke: "#8e8e95" },
  { id: "g-2", from: "g-scan-selectors", to: "g-yuma-in", stroke: "#f87171" },
  { id: "g-3", from: "g-quorum-out", to: "g-reg-in", stroke: "#4ade80" },
  { id: "g-4", from: "g-yuma-out", to: "g-reg-in", stroke: "#60a5fa" },
];

export function VantageHero({ telemetry, feed, health }: VantageHeroProps) {
  const defaultHeroCase = REAL_CASE_RECORDS[0];
  const [canvasView, setCanvasView] = useState<"graph" | "scenarios">("scenarios");
  const [urlInput, setUrlInput] = useState(defaultHeroCase.url);
  const [region, setRegion] = useState<VantageRegion>(defaultHeroCase.defaultRegion);
  const [activePresetId, setActivePresetId] = useState<string | null>(defaultHeroCase.id);
  const [verdict, setVerdict] = useState<ScanVerdict | null>(() =>
    buildRealCaseScanVerdict(defaultHeroCase, defaultHeroCase.defaultRegion),
  );
  const [loading, setLoading] = useState(false);
  const [errorDetail, setErrorDetail] = useState<string | null>(null);
  const [checkedUrl, setCheckedUrl] = useState<string | null>(null);
  const seqRef = useRef(0);
  const subnetStatus = useSubnetStatus();
  const testnet = subnetStatus;

  const heroRef = useRef<HTMLElement | null>(null);
  const stageCardRef = useRef<HTMLDivElement | null>(null);
  const stageRef = useRef<HTMLDivElement | null>(null);
  const [wirePaths, setWirePaths] = useState<{ id: string; d: string; spec: WireSpec }[]>([]);
  const [, setUserInteracted] = useState(false);

  const setupHeroExit = useCallback((el: HTMLElement, g: typeof import("gsap").default) => {
    const q = g.utils.selector(el);
    g.timeline({
      scrollTrigger: {
        trigger: el,
        start: "top top",
        end: "bottom top",
        scrub: 0.5,
      },
    })
      .fromTo(q("[data-lp=haze]"), { yPercent: 80 }, { yPercent: -8, ease: "none" }, 0)
      .fromTo(q(".lp-haze-grid"), { backgroundPositionY: "0px" }, { backgroundPositionY: "-320px", ease: "none" }, 0)
      .to(q("[data-lp=hero-body]"), { y: -140, autoAlpha: 0, scale: 0.96, ease: "power1.in" }, 0);
  }, []);

  useStage(heroRef, setupHeroExit, MOTION_MQ);

  const runDispatch = useCallback(async (targetUrl: string, targetRegion: VantageRegion) => {
    if (!targetUrl.trim()) {
      setErrorDetail("Paste a dApp URL or click a demo case below.");
      return;
    }
    const validated = validateUrlOrDomainInput(targetUrl);
    if (!validated.ok) {
      setVerdict(null);
      setErrorDetail(
        validated.error ??
          "Enter a valid domain or URL without spaces (e.g. https://app.uniswap.org or exodue.com).",
      );
      return;
    }
    const seq = ++seqRef.current;
    setLoading(true);
    setErrorDetail(null);
    try {
      const result = await runScanWithFallback(targetUrl, targetRegion, { liveProbe: true });
      if (seq !== seqRef.current) return;
      setVerdict(result);
    } catch (err) {
      if (seq !== seqRef.current) return;
      setVerdict(null);
      if (err instanceof ScanUnavailableError) {
        setErrorDetail(err.detail || err.message);
      } else {
        setErrorDetail(err instanceof Error ? err.message : "Dispatch probe failed");
      }
    } finally {
      if (seq === seqRef.current) setLoading(false);
    }
  }, []);

  const measureWires = useCallback(() => {
    const container = stageRef.current;
    if (!container || canvasView !== "graph" || !window.matchMedia("(min-width: 1024px)").matches) {
      setWirePaths((prev) => (prev.length === 0 ? prev : []));
      return;
    }
    const baseRect = container.getBoundingClientRect();
    const specs = GRAPH_WIRES;
    const computed: { id: string; d: string; spec: WireSpec }[] = [];

    for (const spec of specs) {
      const a = container.querySelector<HTMLElement>(`[data-port="${spec.from}"]`);
      const b = container.querySelector<HTMLElement>(`[data-port="${spec.to}"]`);
      if (!a || !b) continue;
      const ra = a.getBoundingClientRect();
      const rb = b.getBoundingClientRect();
      const x1 = ra.left + ra.width / 2 - baseRect.left;
      const y1 = ra.top + ra.height / 2 - baseRect.top;
      const x2 = rb.left + rb.width / 2 - baseRect.left;
      const y2 = rb.top + rb.height / 2 - baseRect.top;
      const dx = Math.max(48, Math.abs(x2 - x1) * 0.48);
      const d = `M ${x1.toFixed(1)},${y1.toFixed(1)} C ${(x1 + dx).toFixed(1)},${y1.toFixed(1)} ${(x2 - dx).toFixed(1)},${y2.toFixed(1)} ${x2.toFixed(1)},${y2.toFixed(1)}`;
      computed.push({ id: spec.id, d, spec });
    }
    setWirePaths(computed);
  }, [canvasView]);

  useEffect(() => {
    let rafId = window.requestAnimationFrame(measureWires);
    const container = stageRef.current;
    if (!container) return () => window.cancelAnimationFrame(rafId);
    const ro = new ResizeObserver(() => {
      window.cancelAnimationFrame(rafId);
      rafId = window.requestAnimationFrame(measureWires);
    });
    ro.observe(container);
    return () => {
      window.cancelAnimationFrame(rafId);
      ro.disconnect();
    };
  }, [measureWires, verdict, loading, errorDetail]);

  function handlePresetChange(presetId: string) {
    if (!presetId || presetId === "custom") {
      setActivePresetId(null);
      return;
    }
    setUserInteracted(true);
    setCanvasView("scenarios");
    setActivePresetId(presetId);
    const found = HERO_DISPATCH_PRESETS.find((p) => p.id === presetId);
    if (!found) return;
    setCheckedUrl(null);
    setUrlInput(found.url);
    setRegion(found.region);
    void runDispatch(found.url, found.region);
  }

  function handleRunSubmit(e?: React.FormEvent) {
    if (e) e.preventDefault();
    setCheckedUrl(validateUrlOrDomainInput(urlInput).ok ? urlInput.trim() : null);
    void runDispatch(urlInput, region);
  }

  async function handlePasteHeroUrl() {
    if (typeof navigator === "undefined" || !navigator.clipboard?.readText) return;
    try {
      const text = (await navigator.clipboard.readText()).trim();
      if (text) {
        setActivePresetId(null);
        setUrlInput(text);
        setErrorDetail(null);
      }
    } catch {
      // Clipboard read not permitted; user can paste directly
    }
  }

  function handleExportProof() {
    if (!verdict) return;
    const payload = {
      target_url: verdict.targetUrl,
      verdict: verdict.verdict,
      cloaking_delta: verdict.cloakingDelta,
      evidence_hash: verdict.evidenceHash,
      registry_commitment: verdict.registryCommitment,
      baseline: verdict.baseline,
      regional: verdict.regional,
      checked_at: verdict.checkedAt,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `vantage-proof-${region.toLowerCase()}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  const isCloaked = verdict?.verdict === "CLOAKED_DRAINER";
  const gatewayStatus =
    health === undefined ? "connecting" : health === null ? "snapshot" : "online";
  const activeMinersDisplay =
    health && telemetry && telemetry.executionMode !== "offline_demo"
      ? String(telemetry.miners.length)
      : String(subnetStatus?.minersCount ?? 8);
  const liveFinneyBlock =
    testnet?.finney.reachable && testnet.finney.blockNumber !== null
      ? testnet.finney.blockNumber
      : subnetStatus?.blockNumber ?? null;
  const dynamicFinneyExplorerUrl = getFinneyExplorerUrl(liveFinneyBlock);
  const shortRegistry = `${REGISTRY_CONTRACT_ADDRESS.slice(0, 6)}...${REGISTRY_CONTRACT_ADDRESS.slice(-4)}`;

  const workbenchParams = new URLSearchParams({ tab: "inspector" });
  if (urlInput.trim()) {
    workbenchParams.set("url", urlInput.trim());
    workbenchParams.set("region", region);
  }
  const workbenchHref = `/workbench?${workbenchParams.toString()}`;

  return (
    <section
      ref={heroRef}
      id="top"
      data-tone="hero"
      className="relative overflow-hidden"
    >
      <div
        data-lp="hero-body"
        className="relative z-10 mx-auto max-w-[1240px] px-3.5 pt-4 pb-24 sm:px-4 sm:pt-7 sm:pb-12 md:px-6 md:pt-8"
      >
        {/* Top Credential Chips */}
        <div
          className="lh-up flex flex-wrap items-center gap-2"
          style={{ "--d": "0.05s" } as React.CSSProperties}
        >
          <a
            href={dynamicFinneyExplorerUrl}
            target="_blank"
            rel="noopener noreferrer"
            title={`Polkadot.js Finney Explorer · NetUID 682${liveFinneyBlock ? ` · Block #${liveFinneyBlock.toLocaleString()}` : ""}`}
            className="inline-flex h-8 items-center gap-2 rounded-[8px] border border-white/[.08] bg-[#131315] pr-3 pl-1.5 font-mono text-[12px] text-muted no-underline transition-colors hover:border-white/[.16] sm:h-9 sm:gap-2.5 sm:pr-3.5 sm:text-[13px]"
          >
            <span className="grid size-5 place-items-center rounded-[5px] bg-[#0a0a0c] text-white ring-1 ring-white/15 sm:size-6">
              <BittensorTauMark className="lp-breathe size-3 text-white sm:size-3.5" />
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span
                className={`size-1.5 rounded-full ${
                  gatewayStatus === "snapshot"
                    ? "bg-yellow"
                    : "bg-green shadow-[0_0_8px_var(--green)]"
                }`}
                aria-hidden="true"
              />
              <span data-testid="hero-network-status" className="whitespace-nowrap text-fg">
                Bittensor NetUID 682
                <span className="hidden sm:inline"> · Pre-Click Threat Feed</span>
              </span>
            </span>
          </a>

          <a
            href="https://github.com/wakhidpangestu/vantage-subnet"
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex h-8 items-center gap-2 rounded-[8px] border border-white/[.08] bg-[#131315] pr-3 pl-1.5 font-mono text-[12px] text-muted no-underline transition-colors hover:border-white/[.16] sm:h-9 sm:gap-2.5 sm:pr-3.5 sm:text-[13px]"
          >
            <span className="grid size-5 place-items-center rounded-[5px] bg-white text-black sm:size-6">
              <svg viewBox="0 0 16 16" aria-hidden="true" className="size-3.5 sm:size-4" fill="currentColor">
                <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z" />
              </svg>
            </span>
            <span>
              <span className="hidden sm:inline">Open source on </span>
              <span className="text-fg">GitHub</span>
            </span>
          </a>
        </div>

        {/* Hero Typography */}
        <h1
          className="lh-up mt-3 flex items-center gap-3 text-[clamp(22px,2.3vw,32px)] leading-tight font-medium tracking-[-0.02em] text-fg sm:mt-5"
          style={{ "--d": "0.12s" } as React.CSSProperties}
        >
          <span>Decentralized pre-click early warning before you sign.</span>
        </h1>
        <p
          className="lh-up mt-1.5 max-w-[74ch] text-[clamp(14px,1.4vw,18px)] leading-snug text-dim sm:text-[clamp(15px,1.4vw,19px)]"
          style={{ "--d": "0.22s" } as React.CSSProperties}
        >
          89.6% of new MetaMask phishing domains never reach Scam Sniffer, and MetaMask covers only
          27.3% of 466,487 combined domains. Vantage unifies both lists instant pre-click, then
          pays residential Bittensor miners to surface unlisted threats and datacenter-cloaked drainers.
        </p>

        {/* Deterministic Proof Strip Above the Fold */}
        <div
          data-testid="hero-proof-strip"
          className="lh-up mt-3 grid grid-cols-2 gap-2 sm:mt-4 sm:grid-cols-4"
          style={{ "--d": "0.27s" } as React.CSSProperties}
        >
          {[
            { value: "89.6% blind spot", note: "New MetaMask phishing domains never reach Scam Sniffer" },
            { value: "27.3% list reach", note: "MetaMask coverage across 466,487 combined domains" },
            { value: "466,487 domains", note: "Unified pre-click check before wallet prompts open" },
            { value: "0.08% false alarms", note: "Early-warning domain model on 100,000 popular sites" },
          ].map((metric) => (
            <div
              key={metric.value}
              className="min-w-0 rounded-[10px] border border-white/[.08] bg-[#131315]/90 px-3 py-2"
            >
              <div className="truncate font-mono text-[12px] font-medium text-green sm:text-[12.5px]">
                {metric.value}
              </div>
              <div className="mt-0.5 text-[11px] leading-snug text-dim">{metric.note}</div>
            </div>
          ))}
        </div>
        <a
          href="https://github.com/wakhidpangestu/vantage-subnet/blob/main/docs/real-world-evidence.md"
          target="_blank"
          rel="noopener noreferrer"
          className="mt-1.5 inline-block text-[11.5px] text-dim underline underline-offset-2 hover:text-fg"
        >
          Measured on live data (151-day blocklist study + 0.86% datacenter cloaking). Method and limits
        </a>

        {/* Powered by Row (Clean chain strip above the fold; deep stack details live in /docs) */}
        <div
          className="lh-up mt-3 flex flex-wrap items-center gap-x-4 gap-y-2 font-mono text-[11.5px] text-dim sm:mt-4 sm:text-[12px]"
          style={{ "--d": "0.32s" } as React.CSSProperties}
        >
          <div data-testid="powered-by-row" className="flex flex-wrap items-center gap-1.5 sm:gap-2">
            <span className="mr-0.5 shrink-0 text-[11px] sm:mr-1 sm:text-[12px]">Works with</span>
            {POWERED_BY_CHAINS.map((chain) => (
              <a
                key={chain.name}
                href={chain.href}
                target="_blank"
                rel="noopener noreferrer"
                title={chain.roleTooltip}
                aria-label={`${chain.name} - ${chain.roleTooltip}`}
                className="group relative inline-flex size-7 items-center justify-center rounded-[7px] border border-white/[.08] bg-[#131315] text-text no-underline transition-all hover:-translate-y-0.5 hover:border-white/20 hover:text-fg sm:h-auto sm:w-auto sm:gap-1.5 sm:px-2 sm:py-1"
              >
                {chain.render()}
                <span className="hidden sm:inline">{chain.shortLabel}</span>
                <span
                  role="tooltip"
                  className="pointer-events-none absolute bottom-full left-1/2 z-30 mb-1.5 hidden -translate-x-1/2 whitespace-nowrap rounded-md border border-white/15 bg-[#0b0b0d] px-2 py-1 text-[10.5px] text-fg opacity-0 shadow-lg transition-opacity group-hover:opacity-100 sm:block"
                >
                  {chain.roleTooltip}
                </span>
              </a>
            ))}
          </div>
        </div>

        {/* Hero Signature Interactive .dot-grid Stage Frame */}
        <div
          ref={stageCardRef}
          className="lh-up relative mt-4 overflow-hidden rounded-[22px] border border-white/[.08] bg-[#0b0b0d] dot-grid p-3 shadow-[0_30px_80px_-20px_rgba(0,0,0,.9)] sm:mt-7 sm:rounded-[26px] sm:p-6"
          style={{ "--d": "0.35s" } as React.CSSProperties}
        >
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-0 bg-[radial-gradient(45%_55%_at_78%_0%,rgba(255,255,255,.07),transparent_70%)]"
          />
          {/* Subtle .lp-draw top SVG vector trace */}
          <svg
            aria-hidden="true"
            viewBox="0 0 400 2"
            preserveAspectRatio="none"
            className="pointer-events-none absolute inset-x-8 top-0 h-[2px] w-[calc(100%-4rem)]"
          >
            <path
              d="M0 1H400"
              pathLength={1}
              stroke="rgba(255,255,255,0.28)"
              strokeWidth="1.5"
              className="lp-draw"
            />
          </svg>
          {/* Canvas Top Toolbar */}
          <div className="relative z-10 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3.5">
              <div
                role="tablist"
                aria-label="Hero stage mode"
                className="inline-flex rounded-full border border-white/[.08] bg-[#141416] p-0.5 sm:p-1"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={canvasView === "graph"}
                  onClick={() => {
                    setUserInteracted(true);
                    setCanvasView("graph");
                  }}
                  className={`h-7 rounded-full px-3 text-[12px] transition-colors sm:h-8 sm:px-4 sm:text-[13px] ${
                    canvasView === "graph"
                      ? "bg-primary font-medium text-primary-fg"
                      : "text-body hover:text-fg"
                  }`}
                >
                  Graph
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={canvasView === "scenarios"}
                  onClick={() => {
                    setUserInteracted(true);
                    setCanvasView("scenarios");
                  }}
                  className={`h-7 rounded-full px-3 text-[12px] transition-colors sm:h-8 sm:px-4 sm:text-[13px] ${
                    canvasView === "scenarios"
                      ? "bg-primary font-medium text-primary-fg"
                      : "text-body hover:text-fg"
                  }`}
                >
                  Scenarios
                </button>
              </div>

              <span className="hidden font-mono text-[12px] text-dim sm:inline">
                /workbench · {canvasView === "scenarios" ? region : "NetUID 682"}
              </span>
            </div>

            <Link href={workbenchHref} className="group hdr-pill lit shrink-0 no-underline">
              <VantageMark
                size={14}
                className="lp-breathe text-white transition-transform duration-500 group-hover:scale-110 motion-reduce:transition-none"
              />
              <span className="sm:hidden">Workbench</span>
              <span className="hidden sm:inline">Open Workbench</span>
              <SfChevronRightIcon className="size-3 text-dim" aria-hidden="true" />
            </Link>
          </div>

          <PublicCheckStrip url={checkedUrl} className="mt-4" />

          {errorDetail && (
            <div
              role="alert"
              className="mt-4 min-w-0 max-w-full overflow-hidden rounded-inner border border-yellow/35 bg-[#292011] px-4 py-2.5 text-[12.5px] leading-relaxed text-yellow break-words [overflow-wrap:anywhere]"
            >
              {errorDetail}
            </div>
          )}

          {/* Node-Graph Canvas Area */}
          <form onSubmit={handleRunSubmit} className="mt-3.5 sm:mt-6">
            <div ref={stageRef} className="relative">
              {/* Desktop cubic Bezier Wires (computed dynamically between .sock dots) */}
              <svg
                aria-hidden="true"
                className="pointer-events-none absolute inset-0 hidden size-full overflow-visible lg:block"
              >
                {wirePaths.map(({ id, d, spec }) => (
                  <path
                    key={id}
                    d={d}
                    fill="none"
                    stroke={spec.stroke}
                    strokeOpacity={spec.stroke === "#f87171" ? 0.72 : 0.65}
                    strokeWidth={1.25}
                    strokeDasharray={spec.dashed ? "4 4" : undefined}
                    className={spec.pulse ? "wire-pulse" : undefined}
                  />
                ))}
              </svg>

              {canvasView === "scenarios" ? (
                <div className="relative z-10 space-y-4">
                  {/* Compact URL Input + 5 Scenario Chips */}
                  <div className="rounded-card border border-white/[.08] bg-[#131316]/90 p-3.5 sm:p-4">
                    <div className="grid grid-cols-1 gap-2.5 lg:grid-cols-[minmax(0,1fr)_180px_auto] lg:items-end">
                      <div className="min-w-0">
                        <div className="mb-1 flex items-center justify-between gap-2">
                          <label
                            htmlFor="hero-target-url"
                            className="text-[12px] font-medium text-text"
                          >
                            Paste any dApp URL or pick one of the 5 scenarios
                          </label>
                          <button
                            type="button"
                            onClick={() => void handlePasteHeroUrl()}
                            className="inline-flex h-6 items-center gap-1 rounded-full border border-white/[.1] bg-white/[.04] px-2 font-mono text-[10px] text-muted transition-colors hover:border-white/25 hover:text-fg"
                          >
                            <SfCopyIcon className="size-2.5" aria-hidden="true" />
                            <span>Paste</span>
                          </button>
                        </div>
                        <div className="flex min-h-[44px] w-full min-w-0 items-center gap-1.5 rounded-[10px] border border-white/[.12] bg-field px-3 transition-colors focus-within:border-white/35 focus-within:ring-2 focus-within:ring-white/10">
                          <input
                            id="hero-target-url"
                            aria-label="Target URL"
                            type="text"
                            inputMode="url"
                            autoCapitalize="none"
                            autoCorrect="off"
                            spellCheck={false}
                            value={urlInput}
                            placeholder="https://arb-airdrop-claim.xyz/permit2"
                            onChange={(e) => {
                              setActivePresetId(null);
                              setUrlInput(e.target.value);
                              if (errorDetail) setErrorDetail(null);
                            }}
                            className="h-[42px] min-w-0 flex-1 bg-transparent font-mono text-[16px] text-fg placeholder:text-dim focus:outline-none sm:text-[12.5px]"
                          />
                          {urlInput.length > 0 && (
                            <button
                              type="button"
                              onClick={() => {
                                setActivePresetId(null);
                                setUrlInput("");
                                setErrorDetail(null);
                              }}
                              aria-label="Clear target URL"
                              className="inline-flex size-7 shrink-0 items-center justify-center rounded-full text-dim transition-colors hover:bg-white/[.08] hover:text-fg"
                            >
                              <SfXIcon className="size-3.5" aria-hidden="true" />
                            </button>
                          )}
                        </div>
                      </div>

                      <div className="min-w-0">
                        <span className="mb-1 block text-[12px] font-medium text-text">
                          Witness Region
                        </span>
                        <VantageSelect
                          ariaLabel="Residential region"
                          size="sm"
                          className="w-full min-w-0"
                          triggerClassName="min-h-[44px] h-[44px] px-3 text-[12.5px]"
                          value={region}
                          onChange={(val) => {
                            setActivePresetId(null);
                            setRegion(val as VantageRegion);
                          }}
                          options={VANTAGE_REGIONS.map((item) => ({
                            value: item.id,
                            label: item.id,
                          }))}
                        />
                      </div>

                      <button
                        type="submit"
                        disabled={loading}
                        className="inline-flex h-[44px] shrink-0 items-center justify-center gap-2 rounded-full bg-mint px-5 font-medium text-[13px] text-primary-fg shadow-[0_10px_40px_-8px_rgba(134,239,172,.45)] transition-colors hover:bg-[#a7f3c4] disabled:opacity-60"
                      >
                        <SfPlayIcon className="size-3.5" aria-hidden="true" />
                        <span>
                          {loading ? "Probing..." : isCloaked ? "Run · quarantine" : "Run · probe"}
                        </span>
                      </button>
                    </div>

                    {/* 5 Attack & Clean Scenarios */}
                    <div
                      className="mt-3 flex flex-wrap items-center gap-2 border-t border-white/[.06] pt-3"
                      data-testid="hero-quick-samples"
                    >
                      <span className="mr-1 font-mono text-[11px] text-dim">
                        5 scenarios (demo):
                      </span>
                      {HERO_DISPATCH_PRESETS.map((preset) => {
                        const active = activePresetId === preset.id;
                        return (
                          <button
                            key={preset.id}
                            type="button"
                            onClick={() => handlePresetChange(preset.id)}
                            aria-pressed={active}
                            className={`max-w-full rounded-full border px-3.5 py-1.5 font-mono text-[11.5px] leading-snug transition-colors ${
                              active
                                ? "border-transparent bg-primary font-medium text-primary-fg"
                                : "border-white/[.1] bg-[#141416] text-muted hover:border-white/25 hover:text-fg"
                            }`}
                          >
                            {preset.label}
                          </button>
                        );
                      })}
                    </div>
                  </div>

                  {/* Ultra-Visual Side-by-Side Split View + Verdict Card + Expandable Technical Proof */}
                  {verdict && !loading ? (
                    <SplitViewJudgeCard
                      verdict={verdict}
                      onExportProof={handleExportProof}
                      compact
                    />
                  ) : loading ? (
                    <div className="rounded-card border border-white/[.08] bg-[#131316] p-8 text-center font-mono text-[13px] text-muted">
                      Running Vantage differential probe across US-DC and {region}...
                    </div>
                  ) : null}
                </div>
              ) : (
                /* Architecture Graph View */
                <div className="relative z-10 grid grid-cols-1 gap-6 lg:grid-cols-12 lg:items-center">
                  <div className="lab-card lg:col-span-4">
                    <div className="lab-card-head">
                      <span className="kdot" />
                      <b>vantage_scan</b>
                      <span className="lab-badge ok">
                        <i />
                        Pre-Click
                      </span>
                    </div>
                    <div className="lab-body">
                      <div className="lab-inner">
                        <div className="lab-kind">
                          <svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                            <path d="M3 12h11M10 8l4 4-4 4M17 4h3v16h-3" />
                          </svg>
                          <span>Early-Warning Gateway</span>
                        </div>
                        <div className="lab-prow">
                          <span className="lab-pin">
                            <i className="sock" style={{ "--c": "var(--blue)" } as React.CSSProperties} />
                            <em>Pre-sign EVM/SVM simulation</em>
                          </span>
                          <span className="lab-pout">
                            <em>Rust AST parse</em>
                            <i data-port="g-scan-baseline" className="sock on" style={{ "--c": "var(--port)" } as React.CSSProperties} />
                          </span>
                        </div>
                        <div className="lab-prow">
                          <span className="lab-pin">
                            <i className="sock" style={{ "--c": "var(--yellow)" } as React.CSSProperties} />
                            <em>2PC-TLS content witness</em>
                          </span>
                          <span className="lab-pout">
                            <em>Permit2/Seaport/ERC20</em>
                            <i data-port="g-scan-selectors" className="sock on" style={{ "--c": "var(--red)" } as React.CSSProperties} />
                          </span>
                        </div>
                        <div className="lab-prow">
                          <span className="lab-pin">
                            <em className="text-dim">466,487 domain index + cache</em>
                          </span>
                          <span className="lab-pout font-mono text-[11px] text-dim">instant</span>
                        </div>
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-col gap-5 lg:col-span-4">
                    <div className="lab-card">
                      <div className="lab-card-head">
                        <span className="kdot" />
                        <b>witness_quorum[]</b>
                        <span className="lab-badge dim">
                          <i />8 region codes
                        </span>
                      </div>
                      <div className="lab-body">
                        <div className="lab-inner">
                          <div className="lab-prow">
                            <span className="lab-pin">
                              <i data-port="g-quorum-in" className="sock on" style={{ "--c": "var(--blue)" } as React.CSSProperties} />
                              <em>Isolated Browser Sandbox</em>
                            </span>
                            <span className="lab-pout">
                              <em>200 km/ms RTT</em>
                              <i data-port="g-quorum-out" className="sock on" style={{ "--c": "var(--green)" } as React.CSSProperties} />
                            </span>
                          </div>
                          <div className="mt-2 font-mono text-[11.5px] text-dim">
                            APAC-ID/SG/VN · EU-DE/GB · US-DC/EAST · LATAM-BR
                          </div>
                        </div>
                      </div>
                    </div>

                    <div className="lab-card">
                      <div className="lab-card-head">
                        <span className="kdot" />
                        <b>yuma_crv3</b>
                        <span className="lab-badge ok">
                          <i />
                          NetUID 682
                        </span>
                      </div>
                      <div className="lab-body">
                        <div className="lab-inner">
                          <div className="lab-prow">
                            <span className="lab-pin">
                              <i data-port="g-yuma-in" className="sock on" style={{ "--c": "var(--red)" } as React.CSSProperties} />
                              <em>1/k /24 Sybil</em>
                            </span>
                            <span className="lab-pout">
                              <em>u16 65535</em>
                              <i data-port="g-yuma-out" className="sock on" style={{ "--c": "var(--blue)" } as React.CSSProperties} />
                            </span>
                          </div>
                          <div className="mt-2 font-mono text-[11.5px] text-dim">
                            CRv3 + Yuma3 + Early-Warning Discovery Pool
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>

                  <div className="lab-card lg:col-span-4">
                    <div className="lab-card-head">
                      <span className="kdot" />
                      <b>threat_registry</b>
                      <span className="lab-badge dim">
                        <i />
                        O(1) EVM
                      </span>
                    </div>
                    <div className="lab-body">
                      <div className="lab-inner">
                        <div className="lab-prow">
                          <span className="lab-pin">
                            <i data-port="g-reg-in" className="sock on" style={{ "--c": "var(--blue)" } as React.CSSProperties} />
                            <em>32-byte commitment</em>
                          </span>
                        </div>
                        <div className="mt-2 space-y-1 font-mono text-[11.5px] text-dim">
                          <div>VantageThreatRegistry v3 · {shortRegistry} (945)</div>
                          <div>
                            chain 945:{" "}
                            {testnet?.evm.reachable
                              ? `RPC Verified (#${testnet.evm.blockNumber?.toLocaleString() ?? "--"})`
                              : "Testnet Snapshot Verified"}
                          </div>
                          <div>
                            status:{" "}
                            {gatewayStatus === "online"
                              ? `Live Gateway (${activeMinersDisplay} UIDs)`
                              : "Portal Pre-Click Feed Active"}
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </div>
          </form>
        </div>
      </div>

      {/* Perspective Horizon Haze for HeroExit scroll parallax */}
      <div aria-hidden="true" data-lp="haze" className="lp-haze bottom-0 z-20">
        <div className="lp-haze-grid" />
        <div data-lp-bg="" className="lp-haze-mist" />
      </div>
    </section>
  );
}
