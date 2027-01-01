"use client";

import React, { Suspense, useCallback, useMemo, useState } from "react";
import dynamic from "next/dynamic";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import {
  SfGuardShieldIcon,
  SfInspectorIcon,
  SfSimulatorSlidersIcon,
  SfTelemetryGlobeIcon,
} from "@/components/AppleIcons";
import type { ExternalProbeTarget, ScanVerdict, VantageRegion } from "@/lib/types";
import { useHealth, useLiveData, useSubnetStatus } from "@/lib/use-live-data";
import { resolveEngineRuntime } from "@/lib/vantage-data";
import { parseWorkbenchTabParam } from "@/lib/workbench-tabs.mjs";
import { VantageNav } from "@/components/VantageNav";
import { CloakingInspector } from "@/components/CloakingInspector";
import { VantageFooter } from "@/components/VantageFooter";
import { scrollToY } from "@/components/motion/SmoothScroll";

const TelemetryBoard = dynamic(
  () => import("@/components/TelemetryBoard").then((m) => m.TelemetryBoard),
  { loading: () => <div className="mx-auto max-w-[1240px] min-h-[760px] px-4 md:px-6" /> },
);
const PayloadSandboxPanel = dynamic(
  () => import("@/components/PayloadSandboxPanel").then((m) => m.PayloadSandboxPanel),
  { loading: () => <div className="mx-auto max-w-[1240px] min-h-[760px] px-4 md:px-6" /> },
);
const YumaSimulatorPanel = dynamic(
  () => import("@/components/YumaSimulatorPanel").then((m) => m.YumaSimulatorPanel),
  { loading: () => <div className="mx-auto max-w-[1240px] min-h-[760px] px-4 md:px-6" /> },
);
const PreClickGuardShowcase = dynamic(
  () => import("@/components/PreClickGuardShowcase").then((m) => m.PreClickGuardShowcase),
  { loading: () => <div className="mx-auto max-w-[1240px] min-h-[760px] px-4 md:px-6" /> },
);

type WorkbenchTab = "inspector" | "sandbox" | "telemetry" | "simulator" | "guard";

const VALID_REGIONS: readonly VantageRegion[] = [
  "APAC-ID",
  "APAC-SG",
  "APAC-VN",
  "EU-DE",
  "EU-GB",
  "US-DC",
  "US-EAST",
  "LATAM-BR",
];

const WORKBENCH_TABS: {
  id: WorkbenchTab;
  label: string;
  shortLabel: string;
  endpoint: string;
  icon: React.ComponentType<{ className?: string; strokeWidth?: number }>;
}[] = [
  { id: "inspector", label: "Inspector", shortLabel: "Inspect", endpoint: "POST /v1/scan", icon: SfInspectorIcon },
  { id: "sandbox", label: "Sandbox", shortLabel: "Sandbox", endpoint: "POST /api/sandbox", icon: SfGuardShieldIcon },
  { id: "telemetry", label: "Telemetry", shortLabel: "Telemetry", endpoint: "GET /v1/telemetry", icon: SfTelemetryGlobeIcon },
  { id: "simulator", label: "Simulator", shortLabel: "Sim", endpoint: "POST /v1/simulate", icon: SfSimulatorSlidersIcon },
  { id: "guard", label: "RPC Guard", shortLabel: "Guard", endpoint: "POST /v1/rpc", icon: SfGuardShieldIcon },
];

function parseTabParam(raw: string | null): WorkbenchTab {
  return parseWorkbenchTabParam(raw);
}

function parseRegionParam(raw: string | null): VantageRegion | null {
  if (raw && (VALID_REGIONS as readonly string[]).includes(raw)) {
    return raw as VantageRegion;
  }
  return null;
}

function decodeWorkbenchUrlParam(raw: string | null): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (/^https?:\/\//i.test(trimmed)) {
    return trimmed;
  }
  if (/^https?%3a/i.test(trimmed) || (trimmed.includes("%25") && !trimmed.includes("://"))) {
    try {
      const decoded = decodeURIComponent(trimmed);
      if (/^https?:\/\//i.test(decoded)) {
        return decoded;
      }
    } catch {
      return trimmed;
    }
  }
  return trimmed;
}

function WorkbenchShell() {
  const router = useRouter();
  const searchParams = useSearchParams();

  const activeTab = parseTabParam(searchParams.get("tab"));
  const urlParam = decodeWorkbenchUrlParam(searchParams.get("url"));
  const regionParam = parseRegionParam(searchParams.get("region"));
  const domainParam = searchParams.get("domain");

  const [refreshTrigger, setRefreshTrigger] = useState(0);
  const [externalTarget, setExternalTarget] = useState<ExternalProbeTarget | null>(null);
  const [handledExternalNonce, setHandledExternalNonce] = useState<number | null>(null);
  const [lastScanVerdict, setLastScanVerdict] = useState<ScanVerdict | null>(null);
  const reduced = Boolean(useReducedMotion());

  const health = useHealth();
  const subnetStatus = useSubnetStatus();
  const testnet = subnetStatus;
  const { telemetry, feed, refreshing, reload } = useLiveData(refreshTrigger);

  const runtime = resolveEngineRuntime(health?.engine ?? telemetry?.engine);
  const gatewayStatus =
    health === undefined
      ? "connecting"
      : health === null
        ? subnetStatus?.statusMode === "live_gateway"
          ? "gateway_live"
          : subnetStatus?.statusMode === "live_finney_rpc"
            ? "finney_rpc"
            : "offline"
        : "online";
  const activeMinersDisplay =
    health && telemetry && telemetry.executionMode !== "offline_demo"
      ? String(telemetry.miners.length)
      : subnetStatus?.minersCount
        ? String(subnetStatus.minersCount)
        : "--";
  const resolvedEpoch =
    (telemetry && telemetry.executionMode !== "offline_demo" ? telemetry.epoch : null) ??
    health?.epoch ??
    subnetStatus?.epoch ??
    null;
  const epochLabel = resolvedEpoch !== null ? `Epoch #${resolvedEpoch}` : "Epoch --";
  const flaggedCount = feed && !feed.isOfflineFallback ? feed.items.length : null;

  const inspectorKeySeed = useMemo(() => {
    if (externalTarget) return externalTarget;
    if (urlParam) {
      return {
        url: urlParam,
        region: regionParam ?? "APAC-ID",
        nonce: 0,
      };
    }
    return null;
  }, [externalTarget, urlParam, regionParam]);

  const handleScanCompleted = useCallback(() => {
    setRefreshTrigger((prev) => prev + 1);
  }, []);

  const handleSelectTab = useCallback(
    (nextTab: WorkbenchTab) => {
      const params = new URLSearchParams();
      params.set("tab", nextTab);
      if (nextTab === "inspector" && inspectorKeySeed?.url) {
        params.set("url", inspectorKeySeed.url);
        params.set("region", inspectorKeySeed.region);
      }
      router.replace(`/workbench?${params.toString()}`, { scroll: false });
    },
    [router, inspectorKeySeed],
  );

  const handleInspectThreat = useCallback(
    (url: string, region: VantageRegion) => {
      setLastScanVerdict(null);
      setExternalTarget((prev) => ({
        url,
        region,
        nonce: (prev?.nonce ?? 0) + 1,
      }));
      const params = new URLSearchParams({
        tab: "inspector",
        url,
        region,
      });
      router.replace(`/workbench?${params.toString()}`, { scroll: false });
      if (typeof window !== "undefined") {
        scrollToY(0);
      }
    },
    [router],
  );

  return (
    <div className="relative min-h-screen dot-grid-veil text-fg">
      <VantageNav health={health} engineLabel={runtime.rawEngine} />

      <main id="main-content" data-tone="workbench" className="pb-12 md:pb-16">
        {/* Top App Strip Bar */}
        <section className="border-b border-white/[.07] bg-[#0b0b0d]/90">
          <div className="mx-auto max-w-[1240px] px-4 py-2.5 md:px-6 md:py-3.5">
            <div className="flex flex-col justify-between gap-2.5 lg:flex-row lg:items-center lg:gap-4">
              {/* Left 5-Mode Apple-Style Segmented Control */}
              <div
                role="tablist"
                aria-label="Workbench modules"
                className="grid w-full grid-cols-5 gap-1 rounded-[14px] border border-white/[.08] bg-[#141417] p-1 md:inline-flex md:w-auto md:items-center md:gap-1 md:rounded-full"
              >
                {WORKBENCH_TABS.map((tab) => {
                  const Icon = tab.icon;
                  const selected = activeTab === tab.id;
                  return (
                    <button
                      key={tab.id}
                      id={`workbench-tab-${tab.id}`}
                      type="button"
                      role="tab"
                      title={`${tab.label} (${tab.endpoint})`}
                      aria-selected={selected}
                      aria-controls={`workbench-panel-${tab.id}`}
                      onClick={() => handleSelectTab(tab.id)}
                      className={`flex min-w-0 shrink-0 flex-col items-center justify-center gap-1 whitespace-nowrap rounded-[10px] px-1 py-2 text-[11px] font-medium leading-none tracking-[-0.01em] transition-colors md:flex-row md:gap-1.5 md:rounded-full md:px-3 md:py-1.5 md:text-[13px] ${
                        selected
                          ? "bg-primary text-primary-fg shadow-soft"
                          : "text-muted hover:bg-white/[.04] hover:text-fg"
                      }`}
                    >
                      <Icon className="size-[16px] shrink-0 md:size-[15px]" aria-hidden="true" />
                      <span className="truncate md:hidden">{tab.shortLabel}</span>
                      <span className="hidden whitespace-nowrap md:inline">{tab.label}</span>
                    </button>
                  );
                })}
              </div>

              {/* Right Compact Live Telemetry Status Strip */}
              <div className="flex min-w-0 w-full flex-col gap-1.5 lg:w-auto lg:flex-row lg:flex-wrap lg:items-center lg:justify-end lg:gap-2">
                {testnet?.finney.reachable || testnet?.evm.reachable ? (
                  <div
                    className="flex min-h-8 w-full min-w-0 flex-wrap items-center justify-between gap-x-2 gap-y-1 rounded-full border border-green/25 bg-[#111613]/90 px-3 py-1 font-mono text-[10.5px] tabular-nums min-[390px]:text-[11px] lg:h-9 lg:w-auto lg:flex-nowrap lg:justify-start lg:px-3 lg:py-0 lg:text-[11.5px]"
                    title="Direct read-only RPC status from Bittensor Finney and Subtensor EVM Chain 945"
                  >
                    <span className="inline-flex min-w-0 items-center gap-1.5 text-fg">
                      <span
                        className="size-1.5 shrink-0 rounded-full bg-green shadow-[0_0_8px_var(--green)]"
                        aria-hidden="true"
                      />
                      <span className="truncate">
                        Finney NetUID 682
                        {testnet?.finney.blockNumber !== null && testnet?.finney.blockNumber !== undefined
                          ? ` · #${testnet.finney.blockNumber.toLocaleString()}`
                          : ""}
                      </span>
                    </span>
                    {testnet?.evm.reachable && (
                      <>
                        <span aria-hidden="true" className="text-white/20">
                          ·
                        </span>
                        <span className="shrink-0 text-green">
                          Chain 945
                        </span>
                      </>
                    )}
                  </div>
                ) : null}

                <div className="flex min-h-8 w-full min-w-0 flex-wrap items-center justify-between gap-x-1.5 gap-y-1 rounded-full border border-white/[.08] bg-[#141417]/90 px-3 py-1 font-mono text-[10.5px] tabular-nums min-[390px]:text-[11px] lg:h-9 lg:w-auto lg:flex-nowrap lg:justify-end lg:gap-2 lg:px-3 lg:py-0 lg:text-[11.5px]">
                  <span className="inline-flex min-w-0 items-center gap-1.5">
                    <span
                      className={`size-1.5 shrink-0 rounded-full ${
                        health || gatewayStatus === "gateway_live"
                          ? "animate-pulse bg-green shadow-[0_0_8px_var(--green)]"
                          : gatewayStatus === "finney_rpc"
                            ? "bg-green"
                            : "bg-mint"
                      }`}
                      aria-hidden="true"
                    />
                    <span className="truncate font-medium text-fg md:hidden">
                      {gatewayStatus === "gateway_live"
                        ? "Live #682"
                        : gatewayStatus === "finney_rpc"
                          ? "Finney #682"
                          : gatewayStatus === "offline"
                            ? "Gateway Off"
                            : gatewayStatus === "connecting"
                              ? "Connecting..."
                              : runtime.isRust
                                ? "Rust GW"
                                : runtime.isPython
                                  ? "Python GW"
                                  : "Gateway"}
                    </span>
                    <span className="hidden truncate font-medium text-fg md:inline">
                      {gatewayStatus === "gateway_live"
                        ? subnetStatus?.gateway?.engine || "Live NetUID 682"
                        : gatewayStatus === "finney_rpc"
                          ? "Finney RPC Live"
                          : gatewayStatus === "offline"
                            ? "Gateway Offline"
                            : gatewayStatus === "connecting"
                              ? "Connecting..."
                              : runtime.label}
                    </span>
                  </span>
                  <span aria-hidden="true" className="text-white/20">
                    ·
                  </span>
                  <span className="shrink-0 text-muted">
                    <span className="font-medium text-fg">{activeMinersDisplay}</span>{" "}
                    UIDs
                  </span>
                  <span aria-hidden="true" className="text-white/20">
                    ·
                  </span>
                  <span className="shrink-0 text-muted">{epochLabel}</span>
                  {flaggedCount !== null && (
                    <>
                      <span aria-hidden="true" className="text-white/20">
                        ·
                      </span>
                      <span className="shrink-0 text-muted">
                        <span className={`font-medium ${flaggedCount > 0 ? "text-red" : "text-green"}`}>
                          {flaggedCount}
                        </span>{" "}
                        Flagged
                      </span>
                    </>
                  )}
                  <span aria-hidden="true" className="hidden text-white/20 sm:inline">
                    ·
                  </span>
                  <Link
                    href="/docs#developer-console"
                    className="hidden shrink-0 text-fg no-underline transition-colors hover:text-green sm:inline"
                  >
                    API Keys
                  </Link>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Active Workbench Panel */}
        <div className="pt-5 md:pt-7">
          <AnimatePresence initial={false}>
            <motion.div
              key={activeTab}
              id={`workbench-panel-${activeTab}`}
              role="tabpanel"
              aria-labelledby={`workbench-tab-${activeTab}`}
              initial={reduced ? false : { opacity: 0, y: 4 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.14, ease: [0.22, 1, 0.36, 1] }}
            >
              {activeTab === "inspector" && (
                <CloakingInspector
                  embedded
                  initialUrl={inspectorKeySeed?.url ?? urlParam}
                  initialRegion={inspectorKeySeed?.region ?? regionParam}
                  externalTarget={
                    externalTarget && externalTarget.nonce !== handledExternalNonce
                      ? externalTarget
                      : null
                  }
                  onExternalTargetHandled={setHandledExternalNonce}
                  persistedVerdict={lastScanVerdict}
                  onVerdictChange={setLastScanVerdict}
                  onScanCompleted={handleScanCompleted}
                />
              )}

              {activeTab === "sandbox" && <PayloadSandboxPanel />}

              {activeTab === "telemetry" && (
                <TelemetryBoard
                  embedded
                  telemetry={telemetry}
                  feed={feed}
                  subnetStatus={subnetStatus}
                  refreshing={refreshing}
                  onReload={reload}
                  onInspectThreat={handleInspectThreat}
                  initialMerkleDomain={domainParam}
                />
              )}

              {activeTab === "simulator" && <YumaSimulatorPanel embedded />}

              {activeTab === "guard" && <PreClickGuardShowcase embedded />}
            </motion.div>
          </AnimatePresence>
        </div>
      </main>

      <VantageFooter engineLabel={runtime.label} showCta={false} />
    </div>
  );
}

function WorkbenchFallback() {
  return (
    <div className="relative min-h-screen dot-grid-veil text-fg">
      <VantageNav health={undefined} engineLabel="vantage-rs" />
      <main id="main-content" data-tone="workbench" className="pb-12 md:pb-16">
        <section className="border-b border-white/[.07] bg-[#0b0b0d]/90">
          <div className="mx-auto max-w-[1240px] px-4 py-2.5 md:px-6 md:py-3.5">
            <div className="flex flex-col justify-between gap-2.5 lg:flex-row lg:items-center lg:gap-4">
              <div className="h-[52px] rounded-[14px] bg-[#141417] md:h-[38px] md:w-[440px] md:rounded-full" />
              <div className="h-8 rounded-full bg-[#141417] lg:h-9 lg:w-[420px]" />
            </div>
          </div>
        </section>
        <div className="pt-5 md:pt-7">
          <div className="mx-auto max-w-[1240px] px-4 pb-8 md:px-6">
            <div className="h-[74px]" />
            <div className="mt-6 h-[116px] rounded-card border border-white/[.08] bg-card-grad/60" />
            <div className="mt-5 min-h-[820px] space-y-6">
              <div className="h-[82px] rounded-card border border-white/[.08] bg-card-grad/60" />
              <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
                <div className="h-[580px] rounded-card border border-white/[.06] bg-card-grad/60" />
                <div className="h-[580px] rounded-card border border-white/[.06] bg-card-grad/60" />
              </div>
            </div>
          </div>
        </div>
      </main>
      <VantageFooter engineLabel="Rust Engine (vantage-rs)" showCta={false} />
    </div>
  );
}

export default function WorkbenchPage() {
  return (
    <Suspense fallback={<WorkbenchFallback />}>
      <WorkbenchShell />
    </Suspense>
  );
}
