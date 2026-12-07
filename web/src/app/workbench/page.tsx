"use client";

import React, { Suspense, useCallback, useMemo, useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import { Globe, Layers, ShieldAlert, SlidersHorizontal } from "lucide-react";
import type { ExternalProbeTarget, ScanVerdict, VantageRegion } from "@/lib/types";
import { useHealth, useLiveData } from "@/lib/use-live-data";
import { resolveEngineRuntime } from "@/lib/vantage-data";
import { VantageNav } from "@/components/VantageNav";
import { CloakingInspector } from "@/components/CloakingInspector";
import { TelemetryBoard } from "@/components/TelemetryBoard";
import { YumaSimulatorPanel } from "@/components/YumaSimulatorPanel";
import { PreClickGuardShowcase } from "@/components/PreClickGuardShowcase";
import { VantageFooter } from "@/components/VantageFooter";
import { scrollToY } from "@/components/motion/SmoothScroll";

type WorkbenchTab = "inspector" | "telemetry" | "simulator" | "guard";

const VALID_TABS: readonly WorkbenchTab[] = [
  "inspector",
  "telemetry",
  "simulator",
  "guard",
];

const VALID_REGIONS: readonly VantageRegion[] = [
  "APAC-ID",
  "APAC-SG",
  "LATAM-BR",
  "EU-DE",
];

const WORKBENCH_TABS: {
  id: WorkbenchTab;
  label: string;
  endpoint: string;
  icon: React.ComponentType<{ className?: string; strokeWidth?: number }>;
}[] = [
  { id: "inspector", label: "Inspector", endpoint: "POST /v1/scan", icon: Layers },
  { id: "telemetry", label: "Telemetry", endpoint: "GET /v1/telemetry", icon: Globe },
  { id: "simulator", label: "Simulator", endpoint: "POST /v1/simulate", icon: SlidersHorizontal },
  { id: "guard", label: "RPC Guard", endpoint: "POST /v1/rpc", icon: ShieldAlert },
];

function parseTabParam(raw: string | null): WorkbenchTab {
  if (raw && (VALID_TABS as readonly string[]).includes(raw)) {
    return raw as WorkbenchTab;
  }
  return "inspector";
}

function parseRegionParam(raw: string | null): VantageRegion | null {
  if (raw && (VALID_REGIONS as readonly string[]).includes(raw)) {
    return raw as VantageRegion;
  }
  return null;
}

function WorkbenchShell() {
  const router = useRouter();
  const searchParams = useSearchParams();

  const activeTab = parseTabParam(searchParams.get("tab"));
  const urlParam = searchParams.get("url");
  const regionParam = parseRegionParam(searchParams.get("region"));

  const [refreshTrigger, setRefreshTrigger] = useState(0);
  const [externalTarget, setExternalTarget] = useState<ExternalProbeTarget | null>(null);
  const [handledExternalNonce, setHandledExternalNonce] = useState<number | null>(null);
  const [lastScanVerdict, setLastScanVerdict] = useState<ScanVerdict | null>(null);
  const reduced = Boolean(useReducedMotion());

  const health = useHealth();
  const { telemetry, feed, refreshing, reload } = useLiveData(refreshTrigger);

  const runtime = resolveEngineRuntime(health?.engine ?? telemetry?.engine);
  const activeMiners = telemetry?.miners.length ?? 0;
  const epochLabel =
    telemetry?.epoch !== null && telemetry?.epoch !== undefined
      ? `Epoch #${telemetry.epoch}`
      : "Epoch --";
  const flaggedCount = feed?.items.length ?? 0;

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

      <main id="main-content" data-tone="workbench" className="pb-16">
        {/* LuoraSec /trace-style App Strip Bar */}
        <section className="border-b border-white/[.07] bg-[#0b0b0d]/90">
          <div className="mx-auto max-w-[1240px] px-4 py-4 md:px-6">
            <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
              {/* Left 4-Mode Tactile Pill Bar matching Trace / Atlas / Explore / Exploits */}
              <div
                role="tablist"
                aria-label="Workbench modules"
                className="flex items-center gap-1.5 overflow-x-auto"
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
                      className={`inline-flex shrink-0 items-center gap-2 rounded-tile px-3.5 py-2 text-[13px] transition-colors ${
                        selected
                          ? "bg-primary font-medium text-primary-fg shadow-soft"
                          : "border border-white/[.07] bg-inset text-muted hover:bg-hover hover:text-fg"
                      }`}
                    >
                      <Icon className="size-3.5 shrink-0" strokeWidth={1.8} aria-hidden="true" />
                      <span>{tab.label}</span>
                    </button>
                  );
                })}
              </div>

              {/* Right Live Viewing Telemetry Pills matching LuoraSec top-right app bar */}
              <div className="flex shrink-0 flex-wrap items-center gap-2 font-mono text-[12px] tabular-nums whitespace-nowrap lg:flex-nowrap">
                <span className="hdr-pill sm">
                  <span
                    className={`size-1.5 rounded-full ${
                      health ? "bg-green shadow-[0_0_8px_var(--green)]" : "bg-yellow"
                    }`}
                  />
                  <span className="text-muted">Viewing</span>
                  <span className="text-fg">{runtime.label}</span>
                </span>
                <span className="hdr-pill sm">
                  <span className="text-muted">Miners</span>
                  <span className="text-fg">{activeMiners > 0 ? activeMiners : "--"}</span>
                </span>
                <span className="hdr-pill sm">{epochLabel}</span>
                <span className="hdr-pill sm">
                  <span className="text-muted">Flagged</span>
                  <span className="text-red">{flaggedCount}</span>
                </span>
              </div>
            </div>
          </div>
        </section>

        {/* Active Workbench Panel */}
        <div className="pt-8">
          <AnimatePresence mode="wait" initial={false}>
            <motion.div
              key={activeTab}
              id={`workbench-panel-${activeTab}`}
              role="tabpanel"
              aria-labelledby={`workbench-tab-${activeTab}`}
              initial={reduced ? false : { opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={reduced ? undefined : { opacity: 0, y: -4 }}
              transition={{ duration: 0.16, ease: [0.22, 1, 0.36, 1] }}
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

              {activeTab === "telemetry" && (
                <TelemetryBoard
                  embedded
                  telemetry={telemetry}
                  feed={feed}
                  refreshing={refreshing}
                  onReload={reload}
                  onInspectThreat={handleInspectThreat}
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

export default function WorkbenchPage() {
  return (
    <Suspense
      fallback={
        <div className="min-h-screen dot-grid pt-24 text-center font-mono text-[13px] text-muted">
          Loading Vantage Live Workbench...
        </div>
      }
    >
      <WorkbenchShell />
    </Suspense>
  );
}
