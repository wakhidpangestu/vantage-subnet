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
  { id: "inspector", label: "Cloaking Inspector", endpoint: "POST /v1/scan", icon: Layers },
  { id: "telemetry", label: "Telemetry & Signal Map", endpoint: "GET /v1/telemetry", icon: Globe },
  { id: "simulator", label: "Yuma CRv3 Simulator", endpoint: "POST /v1/simulate", icon: SlidersHorizontal },
  { id: "guard", label: "Pre-Click RPC Guard", endpoint: "POST /v1/rpc", icon: ShieldAlert },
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
        window.scrollTo({ top: 0, behavior: "smooth" });
      }
    },
    [router],
  );

  return (
    <div className="relative min-h-screen bg-background text-foreground">
      <VantageNav health={health} engineLabel={runtime.rawEngine} />

      <main id="main-content" className="pt-[81px]">
        {/* Compact Workbench Command Header + 4-Tab Switcher */}
        <section className="mb-6 border-b border-border bg-muted/20">
          <div className="mx-auto max-w-[1440px] px-5 pt-5 pb-0 sm:px-8 lg:px-10">
            <div className="flex flex-col justify-between gap-3 pb-4 lg:flex-row lg:items-center">
              <div className="min-w-0">
                <div className="font-mono text-[11px] uppercase tracking-[0.08em] text-signal-text">
                  Track 1 Operational Console
                </div>
                <h1 className="mt-1 text-[24px] leading-[1.15] font-semibold tracking-[-0.02em] text-foreground sm:text-[28px]">
                  Vantage Live Workbench
                </h1>
              </div>

              {/* Compact Live Status Strip */}
              <div className="grid grid-cols-2 gap-px border border-border bg-border font-mono text-[12px] tabular-nums sm:flex sm:flex-wrap sm:items-center">
                <div className="bg-background px-3 py-1.5">
                  <span className="text-muted-foreground">Active Miners: </span>
                  <span className="font-semibold text-foreground">
                    {activeMiners > 0 ? activeMiners : "--"}
                  </span>
                </div>
                <div className="bg-background px-3 py-1.5">
                  <span className="font-semibold text-foreground">{epochLabel}</span>
                </div>
                <div className="bg-background px-3 py-1.5">
                  <span className="text-muted-foreground">Flagged Targets: </span>
                  <span className="font-semibold text-signal-text">{flaggedCount}</span>
                </div>
                <div className="bg-background px-3 py-1.5">
                  <span className="font-semibold text-foreground">{runtime.rawEngine}</span>
                </div>
              </div>
            </div>

            {/* Architectural 4-Tab Switcher */}
            <div
              role="tablist"
              aria-label="Workbench modules"
              className="-mb-px flex gap-1 overflow-x-auto"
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
                    aria-selected={selected}
                    aria-controls={`workbench-panel-${tab.id}`}
                    onClick={() => handleSelectTab(tab.id)}
                    className={`relative flex shrink-0 items-center gap-2 border border-b-0 px-4 py-2.5 text-[13px] font-medium transition-colors duration-150 ${
                      selected
                        ? "border-border bg-background text-foreground"
                        : "border-transparent bg-transparent text-muted-foreground hover:bg-muted/60 hover:text-foreground"
                    }`}
                  >
                    {selected && (
                      <span
                        aria-hidden="true"
                        className="absolute inset-x-0 top-0 h-[2px] bg-signal"
                      />
                    )}
                    <Icon
                      className={`size-4 shrink-0 ${selected ? "text-signal" : "text-muted-foreground"}`}
                      strokeWidth={1.6}
                      aria-hidden="true"
                    />
                    <span>{tab.label}</span>
                    <span className="hidden font-mono text-[11px] text-muted-foreground xl:inline">
                      {tab.endpoint}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        </section>

        {/* Active Workbench Panel with smooth AnimatePresence transition */}
        <AnimatePresence mode="wait" initial={false}>
          <motion.div
            key={activeTab}
            id={`workbench-panel-${activeTab}`}
            role="tabpanel"
            aria-labelledby={`workbench-tab-${activeTab}`}
            initial={reduced ? false : { opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            exit={reduced ? undefined : { opacity: 0, y: -6 }}
            transition={{ duration: 0.2, ease: [0.22, 1, 0.36, 1] }}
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
      </main>

      <VantageFooter engineLabel={runtime.label} showCta={false} />
    </div>
  );
}

export default function WorkbenchPage() {
  return (
    <Suspense
      fallback={
        <div className="min-h-screen bg-background pt-[96px] text-center font-mono text-[13px] text-muted-foreground">
          Loading Vantage Live Workbench...
        </div>
      }
    >
      <WorkbenchShell />
    </Suspense>
  );
}
