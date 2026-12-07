"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { motion, useReducedMotion } from "framer-motion";
import {
  AlertTriangle,
  ArrowRight,
  Blocks,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type { FeedPayload, ScanVerdict, TelemetryPayload, VantageRegion } from "@/lib/types";
import type { HealthReadout } from "@/lib/use-live-data";
import {
  ScanUnavailableError,
  formatLatencyMs,
  runScanWithFallback,
} from "@/lib/vantage-data";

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

const HERO_DISPATCH_PRESETS: HeroDispatchPreset[] = [
  {
    id: "uniswap",
    label: "Uniswap App",
    url: "https://app.uniswap.org",
    region: "APAC-ID",
  },
  {
    id: "permit2",
    label: "Permit2 Trap",
    url: "http://127.0.0.1:8090/permit2-kit",
    region: "LATAM-BR",
  },
  {
    id: "seaport",
    label: "Seaport Trap",
    url: "http://127.0.0.1:8090/seaport-kit",
    region: "EU-DE",
  },
  {
    id: "canary",
    label: "Local Canary",
    url: "http://127.0.0.1:8090",
    region: "APAC-ID",
  },
];

const NETUID_FACTS = [
  { label: "Subnet", value: "NetUID 682" },
  { label: "Block", value: "8606802" },
  { label: "CRv3 Reveal", value: "34607588" },
  { label: "Witness PQC", value: "ML-DSA-65" },
] as const;

function shortFingerprint(value?: string | null): string {
  if (!value) return "pending";
  if (value.length <= 18) return value;
  return `${value.slice(0, 10)}...${value.slice(-6)}`;
}

export function VantageHero({ telemetry, feed, health }: VantageHeroProps) {
  const reduced = Boolean(useReducedMotion());
  const [urlInput, setUrlInput] = useState(HERO_DISPATCH_PRESETS[0].url);
  const [region, setRegion] = useState<VantageRegion>(HERO_DISPATCH_PRESETS[0].region);
  const [activePresetId, setActivePresetId] = useState<string>(HERO_DISPATCH_PRESETS[0].id);
  const [verdict, setVerdict] = useState<ScanVerdict | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorDetail, setErrorDetail] = useState<string | null>(null);
  const seqRef = useRef(0);

  const runDispatch = useCallback(async (targetUrl: string, targetRegion: VantageRegion) => {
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

  useEffect(() => {
    void runDispatch(HERO_DISPATCH_PRESETS[0].url, HERO_DISPATCH_PRESETS[0].region);
  }, [runDispatch]);

  function handlePreset(preset: HeroDispatchPreset) {
    setActivePresetId(preset.id);
    setUrlInput(preset.url);
    setRegion(preset.region);
    void runDispatch(preset.url, preset.region);
  }

  function handleSubmit(event: React.FormEvent) {
    event.preventDefault();
    setActivePresetId("custom");
    void runDispatch(urlInput, region);
  }

  const isCloaked = verdict?.verdict === "CLOAKED_DRAINER";
  const activeMiners = telemetry?.miners.length ?? 0;
  const flaggedCount = feed?.items.length ?? 0;
  const gatewayOnline = Boolean(health);

  const workbenchHref = `/workbench?${new URLSearchParams({
    tab: "inspector",
    url: urlInput,
    region,
  }).toString()}`;

  return (
    <section
      id="top"
      className="border-b border-border bg-background pt-[88px] pb-12 sm:pt-[104px] sm:pb-16"
    >
      <div className="mx-auto max-w-[1440px] px-5 sm:px-8 lg:px-10">
        <div className="grid grid-cols-1 gap-8 lg:grid-cols-12 lg:items-start lg:gap-10">
          {/* Left Column: Protocol Thesis & NetUID 682 Verified Bar */}
          <motion.div
            initial={reduced ? false : { opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.36, ease: [0.22, 1, 0.36, 1] }}
            className="min-w-0 lg:col-span-5"
          >
            <h1 className="text-[36px] leading-[1.06] font-bold tracking-[-0.03em] text-foreground sm:text-[46px] lg:text-[50px]">
              Catch geo-cloaked drainers before a wallet signs.
            </h1>

            <p className="mt-5 max-w-[65ch] text-[15.5px] leading-[1.65] text-muted-foreground">
              Vantage verifies what a URL actually serves across decentralized residential miners
              in APAC-ID, APAC-SG, LATAM-BR, and EU-DE against a US-DC datacenter baseline. Every
              witness is bound by 200 km/ms relativistic fiber RTT bounds, signed with hybrid PQC
              ML-DSA-65, and settled via Commit-Reveal v3 weights on Bittensor NetUID 682.
            </p>

            {/* NetUID 682 Verified Telemetry Bar */}
            <div className="mt-6 grid grid-cols-2 gap-px border border-border bg-border sm:grid-cols-4 lg:grid-cols-2">
              {NETUID_FACTS.map((fact) => (
                <div key={fact.label} className="min-w-0 bg-surface px-3.5 py-3">
                  <div className="text-[12px] font-medium text-muted-foreground">{fact.label}</div>
                  <div className="mt-0.5 font-mono text-[14px] font-semibold text-foreground tabular-nums">
                    {fact.value}
                  </div>
                </div>
              ))}
            </div>

            <div className="mt-6 flex flex-wrap items-center gap-3">
              <Link
                href={workbenchHref}
                className="inline-flex h-10 items-center gap-2 rounded-[4px] bg-signal-fill px-4 text-[14px] font-semibold text-white no-underline transition-colors duration-150 hover:bg-signal-fill-hover"
              >
                <span>Inspect Live URL</span>
                <ArrowRight className="size-4" strokeWidth={1.8} aria-hidden="true" />
              </Link>
              <Link
                href="/architecture"
                className="inline-flex h-10 items-center gap-2 rounded-[4px] border border-border bg-surface px-4 text-[14px] font-medium text-foreground no-underline transition-colors duration-150 hover:bg-muted"
              >
                <span>Protocol Spec</span>
              </Link>
            </div>

            {/* Live Subnet Quorum Readout */}
            <div className="mt-6 flex flex-wrap items-center gap-x-5 gap-y-1.5 border-t border-border pt-4 font-mono text-[12px] text-muted-foreground tabular-nums">
              <span>
                Gateway:{" "}
                <strong className={gatewayOnline ? "text-status-pass-text" : "text-foreground"}>
                  {gatewayOnline ? "Live" : "Local Standby"}
                </strong>
              </span>
              <span>
                Miners: <strong className="text-foreground">{activeMiners || 5}</strong>
              </span>
              <span>
                Feed Flagged: <strong className="text-signal-text">{flaggedCount}</strong>
              </span>
            </div>
          </motion.div>

          {/* Right Column: Signature Move - Live Two-Vantage Split Dispatch Strip */}
          <motion.div
            initial={reduced ? false : { opacity: 0, y: 14 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.4, delay: 0.06, ease: [0.22, 1, 0.36, 1] }}
            className="min-w-0 lg:col-span-7"
          >
            <div className="rounded-[4px] border border-border bg-surface">
              {/* Dispatch Board Header */}
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-muted/45 px-4 py-3 sm:px-5">
                <div className="text-[13px] font-semibold text-foreground">
                  Two-Vantage Split Dispatch
                </div>
                <div className="flex flex-wrap items-center gap-2 font-mono text-[12px] tabular-nums">
                  <span className="text-muted-foreground">
                    {verdict?.probeSource || (loading ? "probing" : "POST /v1/scan")}
                  </span>
                  {verdict && (
                    <span
                      className={`inline-flex items-center gap-1 rounded-[3px] border px-2 py-0.5 text-[11px] font-semibold ${
                        isCloaked
                          ? "border-status-fail-border bg-status-fail-bg text-status-fail-text"
                          : "border-status-pass-border bg-status-pass-bg text-status-pass-text"
                      }`}
                    >
                      {isCloaked ? (
                        <ShieldAlert className="size-3.5" strokeWidth={1.8} aria-hidden="true" />
                      ) : (
                        <ShieldCheck className="size-3.5" strokeWidth={1.8} aria-hidden="true" />
                      )}
                      <span>
                        {isCloaked
                          ? `QUARANTINE -32000 (${(verdict.cloakingDelta * 100).toFixed(0)}%)`
                          : "CLEAR (0% DELTA)"}
                      </span>
                    </span>
                  )}
                </div>
              </div>

              {/* Controls: Preset Chips + URL Dispatch Form */}
              <div className="border-b border-border p-4 sm:px-5">
                <div className="flex flex-wrap items-center gap-1.5">
                  {HERO_DISPATCH_PRESETS.map((preset) => {
                    const active = activePresetId === preset.id;
                    return (
                      <button
                        key={preset.id}
                        type="button"
                        onClick={() => handlePreset(preset)}
                        aria-pressed={active}
                        className={`rounded-[4px] border px-2.5 py-1 text-[12px] font-medium transition-colors duration-150 ${
                          active
                            ? "border-signal bg-signal-tint text-signal-text"
                            : "border-border bg-background text-foreground hover:bg-muted"
                        }`}
                      >
                        {preset.label}
                      </button>
                    );
                  })}
                </div>

                <form
                  onSubmit={handleSubmit}
                  className="mt-3 flex flex-col gap-2 sm:flex-row sm:items-center"
                >
                  <label htmlFor="hero-dispatch-url" className="sr-only">
                    Target dApp URL
                  </label>
                  <input
                    id="hero-dispatch-url"
                    type="text"
                    value={urlInput}
                    onChange={(e) => {
                      setActivePresetId("custom");
                      setUrlInput(e.target.value);
                    }}
                    placeholder="https://app.uniswap.org"
                    className="h-10 min-w-0 flex-1 rounded-[4px] border border-border bg-background px-3 font-mono text-[13px] text-foreground placeholder:text-muted-foreground focus:border-signal focus:outline-none"
                  />

                  <label htmlFor="hero-dispatch-region" className="sr-only">
                    Residential vantage region
                  </label>
                  <select
                    id="hero-dispatch-region"
                    value={region}
                    onChange={(e) => {
                      setActivePresetId("custom");
                      setRegion(e.target.value as VantageRegion);
                    }}
                    className="h-10 rounded-[4px] border border-border bg-background px-3 font-mono text-[13px] text-foreground focus:border-signal focus:outline-none"
                  >
                    <option value="APAC-ID">APAC-ID</option>
                    <option value="APAC-SG">APAC-SG</option>
                    <option value="LATAM-BR">LATAM-BR</option>
                    <option value="EU-DE">EU-DE</option>
                  </select>

                  <button
                    type="submit"
                    disabled={loading}
                    className="inline-flex h-10 shrink-0 items-center justify-center gap-2 rounded-[4px] bg-signal-fill px-4 text-[13px] font-semibold text-white transition-colors duration-150 hover:bg-signal-fill-hover disabled:opacity-60"
                  >
                    <RefreshCw
                      className={`size-3.5 ${loading ? "spin-slow" : ""}`}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />
                    <span>{loading ? "Probing..." : "Run Dispatch"}</span>
                  </button>
                </form>

                {errorDetail && (
                  <div
                    role="alert"
                    className="mt-3 flex items-start gap-2 rounded-[4px] border border-status-fail-border bg-status-fail-bg px-3 py-2 text-[12px] text-status-fail-text"
                  >
                    <AlertTriangle className="mt-0.5 size-4 shrink-0" strokeWidth={1.7} aria-hidden="true" />
                    <span className="font-mono">{errorDetail}</span>
                  </div>
                )}
              </div>

              {/* Side-by-Side Channel A (US-DC) vs Channel B (Residential) Arrival Ledger */}
              <div className="grid grid-cols-1 divide-y divide-border md:grid-cols-2 md:divide-x md:divide-y-0">
                {/* Channel A: US-DC Datacenter */}
                <div className="min-w-0 p-4 sm:p-5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[12px] font-semibold text-foreground">
                      Channel A &middot; US-DC Datacenter
                    </span>
                    <span className="shrink-0 whitespace-nowrap rounded-[3px] border border-border bg-background px-2 py-0.5 font-mono text-[11px] text-foreground tabular-nums">
                      HTTP {verdict?.baseline.httpStatus ?? 200}
                    </span>
                  </div>

                  <div className="mt-3 grid grid-cols-2 gap-3 font-mono text-[12px] tabular-nums">
                    <div>
                      <div className="font-sans text-[11px] text-muted-foreground">Fiber RTT</div>
                      <div className="mt-0.5 font-semibold text-foreground">
                        {verdict ? formatLatencyMs(verdict.baseline.latencyMs) : "--"}
                      </div>
                    </div>
                    <div>
                      <div className="font-sans text-[11px] text-muted-foreground">TLS / DOM</div>
                      <div
                        className="mt-0.5 truncate text-foreground"
                        title={verdict?.baseline.tlsCertSha256 || verdict?.baseline.domHash}
                      >
                        {shortFingerprint(
                          verdict?.baseline.tlsCertSha256 || verdict?.baseline.domHash,
                        )}
                      </div>
                    </div>
                  </div>

                  <div className="mt-3 rounded-[4px] border border-border bg-background px-3 py-2.5">
                    <div className="text-[12px] font-semibold text-foreground">
                      {verdict ? verdict.baseline.statusLabel : "Awaiting baseline dispatch..."}
                    </div>
                    <p className="mt-1 line-clamp-2 text-[12.5px] leading-[1.5] text-muted-foreground">
                      {verdict
                        ? verdict.baseline.renderedSummary
                        : "Datacenter baseline captures what cloud scanners receive."}
                    </p>
                  </div>

                  <div className="mt-3 font-mono text-[11px] text-muted-foreground">
                    Selectors: {verdict?.baseline.selectors.length ?? 0} &middot; Baseline Tier 0.25x
                  </div>
                </div>

                {/* Channel B: Residential Witness */}
                <div
                  className={`min-w-0 p-4 sm:p-5 ${
                    isCloaked ? "bg-status-fail-bg/50" : "bg-surface"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[12px] font-semibold text-signal-text">
                      Channel B &middot; {verdict?.regional.region || region} Residential
                    </span>
                    <span
                      className={`shrink-0 whitespace-nowrap rounded-[3px] border px-2 py-0.5 font-mono text-[11px] font-medium tabular-nums ${
                        isCloaked
                          ? "border-status-fail-border bg-status-fail-bg text-status-fail-text"
                          : "border-status-pass-border bg-status-pass-bg text-status-pass-text"
                      }`}
                    >
                      HTTP {verdict?.regional.httpStatus ?? 200}
                    </span>
                  </div>

                  <div className="mt-3 grid grid-cols-2 gap-3 font-mono text-[12px] tabular-nums">
                    <div>
                      <div className="font-sans text-[11px] text-muted-foreground">Fiber RTT</div>
                      <div className="mt-0.5 font-semibold text-foreground">
                        {verdict ? formatLatencyMs(verdict.regional.latencyMs) : "--"}
                      </div>
                    </div>
                    <div>
                      <div className="font-sans text-[11px] text-muted-foreground">TLS / DOM</div>
                      <div
                        className="mt-0.5 truncate text-foreground"
                        title={verdict?.regional.tlsCertSha256 || verdict?.regional.domHash}
                      >
                        {shortFingerprint(
                          verdict?.regional.tlsCertSha256 || verdict?.regional.domHash,
                        )}
                      </div>
                    </div>
                  </div>

                  <div
                    className={`mt-3 rounded-[4px] border px-3 py-2.5 ${
                      isCloaked
                        ? "border-status-fail-border bg-surface"
                        : "border-border bg-background"
                    }`}
                  >
                    <div
                      className={`text-[12px] font-semibold ${
                        isCloaked ? "text-status-fail-text" : "text-status-pass-text"
                      }`}
                    >
                      {verdict ? verdict.regional.statusLabel : "Awaiting residential witness..."}
                    </div>
                    <p className="mt-1 line-clamp-2 text-[12.5px] leading-[1.5] text-muted-foreground">
                      {verdict
                        ? verdict.regional.renderedSummary
                        : "Residential miner executes isolated EIP-6963 browser check."}
                    </p>
                  </div>

                  <div className="mt-3 flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                    {verdict && verdict.regional.selectors.length > 0 ? (
                      verdict.regional.selectors.slice(0, 2).map((sig, i) => (
                        <span
                          key={`${sig.selector}-${i}`}
                          className="rounded-[3px] border border-status-fail-border bg-status-fail-bg px-1.5 py-0.5 text-status-fail-text"
                        >
                          {sig.selector}
                        </span>
                      ))
                    ) : (
                      <span className="text-muted-foreground">
                        Witness: ML-DSA-65 &middot; {verdict?.executionMode || "ready"}
                      </span>
                    )}
                  </div>
                </div>
              </div>

              {/* Footer Action Strip */}
              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border bg-background px-4 py-3 text-[13px] sm:px-5">
                <Link
                  href={workbenchHref}
                  className="inline-flex items-center gap-1.5 font-medium text-signal-text no-underline hover:underline"
                >
                  <span>Open full /workbench</span>
                  <ArrowRight className="size-3.5" strokeWidth={1.8} aria-hidden="true" />
                </Link>

                <Link
                  href="/workbench?tab=guard"
                  className="inline-flex items-center gap-1.5 font-medium text-muted-foreground no-underline transition-colors hover:text-foreground"
                >
                  <Blocks className="size-3.5" strokeWidth={1.7} aria-hidden="true" />
                  <span>Load Chrome MV3 Extension</span>
                </Link>
              </div>
            </div>
          </motion.div>
        </div>
      </div>
    </section>
  );
}
