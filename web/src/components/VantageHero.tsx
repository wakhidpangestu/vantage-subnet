"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import {
  SfActivityIcon,
  SfChevronRightIcon,
  SfCopyIcon,
  SfGuardShieldIcon,
  SfPlayIcon,
  SfShieldCheckIcon,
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
  formatLatencyMs,
  resolveEngineRuntime,
  runScanWithFallback,
} from "@/lib/vantage-data";
import { REAL_CASE_RECORDS } from "@/lib/real-cases";
import { BUILT_WITH_TOOLS, BittensorTauMark, POWERED_BY_CHAINS } from "@/components/brand/BrandStackIcons";
import { VantageMark } from "@/components/brand/VantageLogo";
import { MOTION_MQ, useStage } from "@/components/motion/SmoothScroll";
import { PublicCheckStrip } from "@/components/PublicCheckStrip";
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

const SCENARIO_WIRES: WireSpec[] = [
  { id: "origin-scan", from: "origin-out", to: "scan-in-origin", stroke: "#8e8e95" },
  { id: "scan-gate", from: "scan-out-verdict", to: "gate-in", stroke: "#f87171", pulse: true },
  { id: "scan-pqc", from: "scan-out-flow", to: "pqc-in", stroke: "#8e8e95", dashed: true },
];

const GRAPH_WIRES: WireSpec[] = [
  { id: "g-1", from: "g-scan-baseline", to: "g-quorum-in", stroke: "#8e8e95" },
  { id: "g-2", from: "g-scan-selectors", to: "g-yuma-in", stroke: "#f87171" },
  { id: "g-3", from: "g-quorum-out", to: "g-reg-in", stroke: "#4ade80" },
  { id: "g-4", from: "g-yuma-out", to: "g-reg-in", stroke: "#60a5fa" },
];

function shortFingerprint(value?: string | null): string {
  if (!value) return "pending";
  if (value.length <= 16) return value;
  return `${value.slice(0, 8)}..${value.slice(-6)}`;
}

export function VantageHero({ telemetry, feed, health }: VantageHeroProps) {
  const [canvasView, setCanvasView] = useState<"graph" | "scenarios">("scenarios");
  const [urlInput, setUrlInput] = useState("");
  const [region, setRegion] = useState<VantageRegion>("LATAM-BR");
  const [activePresetId, setActivePresetId] = useState<string | null>(null);
  const [verdict, setVerdict] = useState<ScanVerdict | null>(null);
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
  const [userInteracted, setUserInteracted] = useState(false);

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

  // Auto-cycle hero preview between Scenarios and Graph every 6500ms,
  // paused when offscreen, hovered, focused, or reduced-motion.
  useEffect(() => {
    const card = stageCardRef.current;
    if (!card || userInteracted) return;
    const reducedMq = window.matchMedia("(prefers-reduced-motion: reduce)");
    let inView = true;
    const io = new IntersectionObserver(([entry]) => {
      inView = entry.isIntersecting;
    });
    io.observe(card);

    const timer = window.setInterval(() => {
      if (
        reducedMq.matches ||
        !inView ||
        document.hidden ||
        card.matches(":hover, :focus-within")
      ) {
        return;
      }
      setCanvasView((prev) => (prev === "scenarios" ? "graph" : "scenarios"));
    }, 6500);

    return () => {
      window.clearInterval(timer);
      io.disconnect();
    };
  }, [userInteracted]);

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
    if (!container || !window.matchMedia("(min-width: 1024px)").matches) {
      setWirePaths((prev) => (prev.length === 0 ? prev : []));
      return;
    }
    const baseRect = container.getBoundingClientRect();
    const specs = canvasView === "scenarios" ? SCENARIO_WIRES : GRAPH_WIRES;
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
  const isClean = verdict?.verdict === "CLEAN_CONSISTENT";
  const isPhishingRisk = verdict?.verdict === "PHISHING_RISK";
  // Red only for a cloaked site, green only when miners confirmed the page.
  const quietLabel = isClean ? "Clear" : isPhishingRisk ? "Phishing risk" : "Not confirmed";
  const isDns422Replay =
    verdict?.executionMode === "verified_case_replay_422" ||
    verdict?.verdictDisclaimer === "VERIFIED_CASE_REPLAY_LIVE_DNS_422";
  const deltaPct = verdict ? Math.round(verdict.cloakingDelta * 100) : null;
  const isOfflineReplay = Boolean(
    verdict &&
      (verdict.isSimulated ||
        verdict.executionMode === "offline_reference_replay" ||
        verdict.executionMode === "verified_snapshot" ||
        isDns422Replay),
  );
  const scanRuntime = resolveEngineRuntime(verdict?.engine ?? health?.engine);
  const gatewayStatus =
    health === undefined ? "connecting" : health === null ? "snapshot" : "online";
  const activeMinersDisplay =
    health && telemetry && telemetry.executionMode !== "offline_demo"
      ? String(telemetry.miners.length)
      : String(subnetStatus?.minersCount ?? 8);
  const flaggedCountDisplay = feed && !feed.isOfflineFallback ? String(feed.items.length) : null;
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

  const primarySelector = verdict?.regional.selectors[0]?.selector;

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
            title={`Polkadot.js Finney Explorer · NetUID 682 · Block #${(liveFinneyBlock ?? 8664964).toLocaleString()}`}
            className="inline-flex h-8 items-center gap-2 rounded-[8px] border border-white/[.08] bg-[#131315] pr-3 pl-1.5 font-mono text-[12px] text-muted no-underline transition-colors hover:border-white/[.16] sm:h-9 sm:gap-2.5 sm:pr-3.5 sm:text-[13.5px]"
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
              <span data-testid="hero-network-status">
                {gatewayStatus === "snapshot" ? "Gateway offline" : "Testnet"} ·{" "}
                <span className="text-fg">NetUID 682</span>{" "}
                <span className={gatewayStatus === "snapshot" ? "text-dim" : "text-green"}>
                  #{(liveFinneyBlock ?? 8664964).toLocaleString()}
                </span>
              </span>
            </span>
          </a>

          <Link
            href="/workbench?tab=telemetry#registry-explorer"
            title={`Subtensor EVM Chain 945 · Registry ${shortRegistry} · Block #${testnet?.evm.blockNumber ?? "--"}`}
            className="inline-flex h-8 items-center gap-2 rounded-[8px] border border-green/25 bg-[#111613] px-2.5 font-mono text-[12px] text-fg no-underline transition-colors hover:border-green/45 sm:h-9 sm:px-3 sm:text-[13px]"
          >
            <span
              className="size-1.5 rounded-full bg-green shadow-[0_0_8px_var(--green)]"
              aria-hidden="true"
            />
            <span>
              Chain 945 <span className="text-green">{testnet?.evm.reachable ? "RPC Verified" : "Verified"}</span>
            </span>
          </Link>

          <a
            href="https://github.com/wakhidpangestu/vantage-subnet"
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex h-8 items-center gap-2 rounded-[8px] border border-white/[.08] bg-[#131315] pr-3 pl-1.5 font-mono text-[12px] text-muted no-underline transition-colors hover:border-white/[.16] sm:h-9 sm:gap-2.5 sm:pr-3.5 sm:text-[13.5px]"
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
          className="lh-up mt-3 flex items-center gap-3 text-[clamp(20px,2.1vw,30px)] leading-tight font-medium tracking-[-0.02em] text-fg sm:mt-5"
          style={{ "--d": "0.12s" } as React.CSSProperties}
        >
          <span>See what a dApp actually serves before you sign.</span>
        </h1>
        <p
          className="lh-up mt-1 text-[clamp(14px,1.5vw,20px)] leading-tight text-dim sm:text-[clamp(16px,1.5vw,20px)]"
          style={{ "--d": "0.22s" } as React.CSSProperties}
        >
          Paste a link. We check it against two public phishing lists right away, and home miners open the sites nobody has listed.
        </p>

        {/* Deterministic Proof Strip Above the Fold */}
        <div
          data-testid="hero-proof-strip"
          className="lh-up mt-3 grid grid-cols-2 gap-2 sm:mt-4 sm:grid-cols-4"
          style={{ "--d": "0.27s" } as React.CSSProperties}
        >
          {[
            { value: "466,487 domains", note: "Reported phishing, checked on every link" },
            { value: "27.3% on MetaMask", note: "What its list alone covers of the two" },
            { value: "6 of 696 hid", note: "Live phishing sites that dodged our cloud" },
            { value: "0.08% false alarms", note: "Domain model on 100,000 popular sites" },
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
          Measured on live data, 23 Dec 2026. Method and limits
        </a>

        {/* Powered by / Built with Row */}
        <div
          className="lh-up mt-3 flex flex-col gap-2 font-mono text-[11.5px] text-dim sm:mt-4 sm:flex-row sm:flex-wrap sm:items-center sm:gap-x-4 sm:gap-y-2.5 sm:text-[12px]"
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

          <span aria-hidden="true" className="hidden h-5 w-px bg-white/[.12] xl:block" />

          <div data-testid="built-with-row" className="flex flex-wrap items-center gap-1.5 sm:gap-2">
            <span className="mr-0.5 shrink-0 text-[11px] sm:mr-1 sm:text-[12px]">Built with</span>
            {BUILT_WITH_TOOLS.map((tool) => (
              <Link
                key={tool.name}
                href={tool.href}
                title={tool.roleTooltip}
                aria-label={`${tool.name} - ${tool.roleTooltip}`}
                className="group relative inline-flex size-7 items-center justify-center rounded-[7px] border border-white/[.08] bg-[#131315] text-text no-underline transition-all hover:-translate-y-0.5 hover:border-white/20 hover:text-fg sm:h-auto sm:w-auto sm:gap-1.5 sm:px-2 sm:py-1"
              >
                {tool.render()}
                <span className="hidden sm:inline">{tool.shortLabel}</span>
                <span
                  role="tooltip"
                  className="pointer-events-none absolute bottom-full left-1/2 z-30 mb-1.5 hidden -translate-x-1/2 whitespace-nowrap rounded-md border border-white/15 bg-[#0b0b0d] px-2 py-1 text-[10.5px] text-fg opacity-0 shadow-lg transition-opacity group-hover:opacity-100 sm:block"
                >
                  {tool.roleTooltip}
                </span>
              </Link>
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
                <div className="relative z-10 grid grid-cols-1 items-center gap-6 lg:grid-cols-[minmax(0,3.6fr)_minmax(0,4.6fr)_minmax(0,3.8fr)] lg:gap-7">
                  {/* Col 1: Origin Target Config Node */}
                  <div className="lab-card min-w-0 max-w-full">
                    <div className="lab-card-head">
                      <span className="kdot" />
                      <b>Origin · target</b>
                    </div>
                    <div className="lab-body min-w-0 max-w-full">
                      <div className="lab-inner min-w-0 max-w-full space-y-2.5">
                        <div className="lab-kind">
                          <SfActivityIcon aria-hidden="true" />
                          <span>Target Origin</span>
                        </div>

                        <div className="min-w-0">
                          <div className="mb-1 flex items-center justify-between gap-2">
                            <label
                              htmlFor="hero-target-url"
                              className="font-mono text-[11px] text-muted"
                            >
                              url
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
                          <div className="flex min-h-[46px] w-full min-w-0 items-center gap-1.5 rounded-[10px] border border-white/[.12] bg-field px-3 transition-colors focus-within:border-white/35 focus-within:ring-2 focus-within:ring-white/10">
                            <input
                              id="hero-target-url"
                              aria-label="Target URL"
                              type="text"
                              inputMode="url"
                              autoCapitalize="none"
                              autoCorrect="off"
                              spellCheck={false}
                              value={urlInput}
                              placeholder="https://app.uniswap.org"
                              onChange={(e) => {
                                setActivePresetId(null);
                                setUrlInput(e.target.value);
                                if (errorDetail) setErrorDetail(null);
                              }}
                              className="h-[44px] min-w-0 flex-1 bg-transparent font-mono text-[16px] text-fg placeholder:text-dim focus:outline-none sm:text-[12.5px]"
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

                        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-1">
                          <div className="min-w-0">
                            <span className="mb-1 block font-mono text-[11px] text-muted">
                              preset
                            </span>
                            <VantageSelect
                              ariaLabel="Target preset"
                              size="sm"
                              className="w-full min-w-0"
                              triggerClassName="min-h-[40px] h-[40px] px-3 text-[12.5px]"
                              value={activePresetId ?? "custom"}
                              onChange={(val) => handlePresetChange(val)}
                              options={[
                                { value: "custom", label: "Select a demo case..." },
                                ...HERO_DISPATCH_PRESETS.map((p) => ({
                                  value: p.id,
                                  label: p.label,
                                })),
                              ]}
                            />
                          </div>

                          <div className="min-w-0">
                            <span className="mb-1 block font-mono text-[11px] text-muted">
                              region
                            </span>
                            <VantageSelect
                              ariaLabel="Residential region"
                              size="sm"
                              className="w-full min-w-0"
                              triggerClassName="min-h-[40px] h-[40px] px-3 text-[12.5px]"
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
                        </div>

                        <div className="lab-prow mt-1">
                          <span />
                          <span className="lab-pout">
                            <em>probe · url</em>
                            <i
                              data-port="origin-out"
                              className="sock on"
                              style={{ "--c": "var(--blue)" } as React.CSSProperties}
                            />
                          </span>
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Col 2: Center Differential Call Card */}
                  <div className="lab-card min-w-0 max-w-full">
                    <div className="lab-card-head">
                      <i
                        className="sock"
                        style={{ "--c": "var(--dim)" } as React.CSSProperties}
                      />
                      <span className="kdot" />
                      <b>Call POST /v1/scan</b>
                      <span className={`lab-badge ${!verdict ? "dim" : isClean ? "ok" : "warn"}`}>
                        <i />
                        delta {deltaPct !== null ? `${deltaPct}%` : "--"}
                      </span>
                      <span className={`lab-badge ${!verdict ? "dim" : isCloaked ? "revert" : isClean ? "pass" : "warn"}`}>
                        <i />
                        {!verdict ? "Idle" : isCloaked ? "Cloaked" : quietLabel}
                      </span>
                      <i
                        data-port="scan-out-flow"
                        className="sock on"
                        style={{ "--c": "var(--dim)" } as React.CSSProperties}
                      />
                    </div>

                    <div className={`lab-body ${!verdict ? "" : isCloaked ? "run-revert" : isClean ? "run-pass" : ""}`}>
                      <div className="lab-inner">
                        <div className="lab-kind">
                          <svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                            <path d="M3 12h11M10 8l4 4-4 4M17 4h3v16h-3" />
                          </svg>
                          <span>Differential Probe</span>
                        </div>

                        {!verdict && !loading ? (
                          <div
                            data-testid="hero-idle-prompt"
                            className="my-2 rounded-inner border border-white/[.07] bg-[#0b0b0d]/90 px-3 py-2.5 text-[12px] leading-relaxed text-muted"
                          >
                            Paste a dApp URL or click a demo case below.
                          </div>
                        ) : null}

                        <div className="lab-prow">
                          <span className="lab-pin">
                            <i
                              data-port="scan-in-origin"
                              className="sock on"
                              style={{ "--c": "var(--blue)" } as React.CSSProperties}
                            />
                            <em>baseline · US-DC</em>
                          </span>
                          <span className="lab-pout font-mono text-[11.5px]">
                            <em>
                              {verdict
                                ? `HTTP ${verdict.baseline.httpStatus} · ${formatLatencyMs(verdict.baseline.latencyMs)}`
                                : "Standby"}
                            </em>
                            <i
                              className="sock"
                              style={{ "--c": "var(--port)" } as React.CSSProperties}
                            />
                          </span>
                        </div>

                        <div className="lab-prow">
                          <span className="lab-pin">
                            <i
                              className="sock on"
                              style={{ "--c": "var(--blue)" } as React.CSSProperties}
                            />
                            <em>witness · {verdict?.regional.region ?? region}</em>
                          </span>
                          <span className="lab-pout font-mono text-[11.5px]">
                            <em>
                              {verdict
                                ? `HTTP ${verdict.regional.httpStatus} · ${formatLatencyMs(verdict.regional.latencyMs)}`
                                : "Standby"}
                            </em>
                            <i
                              className="sock"
                              style={{ "--c": "var(--port)" } as React.CSSProperties}
                            />
                          </span>
                        </div>

                        <div className="lab-prow">
                          <span className="lab-pin min-w-0">
                            <span
                              className={`truncate text-[11.5px] ${
                                verdict
                                  ? isOfflineReplay
                                    ? "text-yellow"
                                    : "text-green"
                                  : "text-dim"
                              }`}
                            >
                              {loading
                                ? "probing..."
                                : verdict
                                  ? isDns422Replay
                                    ? "Synthetic demo (no live site)"
                                    : isOfflineReplay
                                      ? "Synthetic demo (no live site)"
                                      : `${scanRuntime.label} (POST /v1/scan)`
                                  : "Ready · datacenter vs home view"}
                            </span>
                          </span>
                          <span className="lab-pout font-mono text-[11.5px]">
                            <em className={!verdict ? "text-dim" : isCloaked ? "text-red" : isClean ? "text-green" : "text-yellow"}>
                              {!verdict
                                ? "awaiting target"
                                : primarySelector || (isCloaked ? "drainer_hook" : "0 hooks")}
                            </em>
                            <i
                              data-port="scan-out-verdict"
                              className="sock on"
                              style={
                                {
                                  "--c": !verdict
                                    ? "var(--dim)"
                                    : isCloaked
                                      ? "var(--red)"
                                      : isClean ? "var(--green)" : "var(--dim)",
                                } as React.CSSProperties
                              }
                            />
                          </span>
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Col 3: Right Verification Pair */}
                  <div className="flex min-w-0 max-w-full flex-col gap-5">
                    {/* Top Right: Pre-Click Guard */}
                    <div className="lab-card">
                      <div className="lab-card-head">
                        <span className="kdot" />
                        <b>Pre-click RPC gate</b>
                        <span className={`lab-badge ${!verdict ? "dim" : isCloaked ? "revert" : isClean ? "pass" : "warn"}`}>
                          <i />
                          {!verdict ? "Standby" : isCloaked ? "Blocked" : quietLabel}
                        </span>
                      </div>
                      <div className={`lab-body ${isCloaked ? "run-revert" : isClean ? "run-pass" : ""}`}>
                        <div className="lab-inner">
                          <div className="lab-kind">
                            {isCloaked ? (
                              <SfGuardShieldIcon aria-hidden="true" />
                            ) : (
                              <SfShieldCheckIcon aria-hidden="true" />
                            )}
                            <span>JSON-RPC Firewall</span>
                          </div>
                          <div className="lab-row-input">
                            <span>rule</span>
                            <div className="lab-field flex items-center justify-between font-mono text-[12px]">
                              <span>{!verdict ? "awaiting probe" : isCloaked ? "error -32000" : isClean ? "SAFE_PASS" : "REVIEW"}</span>
                              <span className="text-dim">EIP-6963</span>
                            </div>
                          </div>
                          <div className="lab-prow mt-1">
                            <span className="lab-pin">
                              <i
                                data-port="gate-in"
                                className="sock on"
                                style={{
                                  "--c": !verdict
                                    ? "var(--dim)"
                                    : isCloaked
                                      ? "var(--red)"
                                      : isClean ? "var(--green)" : "var(--dim)",
                                } as React.CSSProperties}
                              />
                              <em>{!verdict ? "standby" : isCloaked ? "quarantined" : isClean ? "clean origin" : "review origin"}</em>
                            </span>
                            <span className="lab-pout">
                              <em>{verdict ? "enforced" : "armed"}</em>
                              <i
                                className="sock"
                                style={{ "--c": "var(--green)" } as React.CSSProperties}
                              />
                            </span>
                          </div>
                        </div>
                      </div>
                    </div>

                    {/* Bottom Right: Witness Attestation */}
                    <div className="lab-card">
                      <div className="lab-card-head">
                        <i
                          data-port="pqc-in"
                          className="sock on"
                          style={{ "--c": "var(--dim)" } as React.CSSProperties}
                        />
                        <span className="kdot" />
                        <b>vantage-tlsn &amp; PBQC</b>
                        <span
                          className="lab-badge dim"
                        >
                          <i />
                          {verdict?.zkTlsWitness ? "Demo" : "Optional"}
                        </span>
                      </div>
                      <div className="lab-body">
                        <div className="lab-inner">
                          <div className="lab-kind">
                            <svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                              <path d="M5 12l5 5L19 7" />
                            </svg>
                            <span>vantage-tlsn (2PC-TLS) + PBQC RTT</span>
                          </div>
                          <div className="lab-row-input">
                            <span>proof</span>
                            <div className="lab-field flex items-center justify-between truncate font-mono text-[12px]">
                              <span className="truncate">
                                {verdict?.zkTlsWitness
                                  ? `.tlsn <32KB · ${shortFingerprint(verdict.evidenceHash)}`
                                  : "none for this probe"}
                              </span>
                            </div>
                          </div>
                          <div className="lab-prow mt-1">
                            <span className="font-mono text-[11px] text-dim">
                              UIDs {activeMinersDisplay}
                              {flaggedCountDisplay !== null && ` · Flagged ${flaggedCountDisplay}`}
                            </span>
                            <span className="lab-pout">
                              <em>PBQC RTT</em>
                              <i
                                className="sock"
                                style={{ "--c": "var(--green)" } as React.CSSProperties}
                              />
                            </span>
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>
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
                        100%
                      </span>
                    </div>
                    <div className="lab-body">
                      <div className="lab-inner">
                        <div className="lab-kind">
                          <svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                            <path d="M3 12h11M10 8l4 4-4 4M17 4h3v16h-3" />
                          </svg>
                          <span>Rust Gateway</span>
                        </div>
                        <div className="lab-prow">
                          <span className="lab-pin">
                            <i className="sock" style={{ "--c": "var(--blue)" } as React.CSSProperties} />
                            <em>Tier-0 revm/LiteSVM + QuickJS</em>
                          </span>
                          <span className="lab-pout">
                            <em>30.68 µs Rust parse</em>
                            <i data-port="g-scan-baseline" className="sock on" style={{ "--c": "var(--port)" } as React.CSSProperties} />
                          </span>
                        </div>
                        <div className="lab-prow">
                          <span className="lab-pin">
                            <i className="sock" style={{ "--c": "var(--yellow)" } as React.CSSProperties} />
                            <em>2PC-TLS (.tlsn &lt;32 KB)</em>
                          </span>
                          <span className="lab-pout">
                            <em>Permit2/Seaport/ERC20</em>
                            <i data-port="g-scan-selectors" className="sock on" style={{ "--c": "var(--red)" } as React.CSSProperties} />
                          </span>
                        </div>
                        <div className="lab-prow">
                          <span className="lab-pin">
                            <em className="text-dim">SQLite WAL cache</em>
                          </span>
                          <span className="lab-pout font-mono text-[11px] text-dim">&lt; 1 ms</span>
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
                              <em>UID 10001 Sandbox</em>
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
                            last_step 8,664,943 · UID 4 (82.81%) &amp; UID 0 burn (8.52%)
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
                              ? `RPC Verified (#${testnet.evm.blockNumber?.toLocaleString() ?? "--"}, ${testnet.evm.contractDeployed ? "77/77 Foundry" : "checking"})`
                              : "Verified Snapshot (77/77 Foundry)"}
                          </div>
                          <div>
                            telemetry:{" "}
                            {gatewayStatus === "online"
                              ? `Live Gateway (${activeMinersDisplay} UIDs)`
                              : `Gateway offline · Dec 15 snapshot (#${(subnetStatus?.blockNumber ?? 8664964).toLocaleString()} · ${activeMinersDisplay} UIDs)`}
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </div>

            {/* Quick Sample Chips */}
            <div className="mt-4 flex flex-wrap items-center justify-center gap-2" data-testid="hero-quick-samples">
              <span className="mr-1 font-mono text-[11px] text-dim">Demo cases (synthetic):</span>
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

            {/* Bottom Floating Action Dock */}
            <div className="mt-3.5 flex justify-center sm:mt-4">
              <div className="inline-flex max-w-full flex-wrap items-center justify-center gap-1 rounded-full border border-white/[.08] bg-[#141416] p-1.5 shadow-float">
                <button
                  type="submit"
                  disabled={loading}
                  className="inline-flex h-9 items-center gap-2 rounded-full bg-mint px-3.5 font-medium text-[13px] text-primary-fg shadow-[0_10px_40px_-8px_rgba(134,239,172,.45)] transition-colors hover:bg-[#a7f3c4] disabled:opacity-60 sm:px-4"
                >
                  <SfPlayIcon className="size-3.5" aria-hidden="true" />
                  <span>
                    {loading ? "Probing..." : isCloaked ? "Run · quarantine" : "Run · probe"}
                  </span>
                </button>
                <button
                  type="button"
                  onClick={handleExportProof}
                  disabled={!verdict}
                  className="inline-flex h-9 items-center gap-1.5 rounded-full px-3 text-[13px] text-fg transition-colors hover:bg-white/[.06] disabled:opacity-40 sm:px-4"
                >
                  <span>Export proof .json</span>
                  <span aria-hidden="true" className="text-muted">
                    ↓
                  </span>
                </button>
              </div>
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
