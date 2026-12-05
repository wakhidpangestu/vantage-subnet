"use client";

import React, { useCallback, useState } from "react";
import type { ExternalProbeTarget, VantageRegion } from "@/lib/types";
import { useHealth, useLiveData } from "@/lib/use-live-data";
import { resolveEngineRuntime } from "@/lib/vantage-data";
import { VantageNav } from "@/components/VantageNav";
import { VantageHero } from "@/components/VantageHero";
import { HowItWorksSection } from "@/components/HowItWorksSection";
import { CloakingInspector } from "@/components/CloakingInspector";
import { TelemetryBoard } from "@/components/TelemetryBoard";
import { YumaSimulatorPanel } from "@/components/YumaSimulatorPanel";
import { PreClickGuardShowcase } from "@/components/PreClickGuardShowcase";
import { ArchitectureOverview } from "@/components/ArchitectureOverview";
import { VantageFooter } from "@/components/VantageFooter";

export default function HomePage() {
  const [refreshTrigger, setRefreshTrigger] = useState(0);
  const [externalTarget, setExternalTarget] = useState<ExternalProbeTarget | null>(null);

  const health = useHealth();
  const { telemetry, feed, refreshing, reload } = useLiveData(refreshTrigger);

  const handleScanCompleted = useCallback(() => {
    setRefreshTrigger((prev) => prev + 1);
  }, []);

  const handleInspectThreat = useCallback((url: string, region: VantageRegion) => {
    setExternalTarget((prev) => ({
      url,
      region,
      nonce: (prev?.nonce ?? 0) + 1,
    }));
  }, []);

  const runtime = resolveEngineRuntime(health?.engine ?? telemetry?.engine);

  return (
    <div className="relative min-h-screen bg-background text-foreground">
      <VantageNav health={health} engineLabel={runtime.rawEngine} />

      <main id="main-content">
        <VantageHero
          telemetry={telemetry}
          feed={feed}
          health={health}
          onQuickScan={handleInspectThreat}
        />

        <HowItWorksSection />

        <CloakingInspector
          externalTarget={externalTarget}
          onScanCompleted={handleScanCompleted}
        />

        <TelemetryBoard
          telemetry={telemetry}
          feed={feed}
          refreshing={refreshing}
          onReload={reload}
          onInspectThreat={handleInspectThreat}
        />

        <YumaSimulatorPanel />

        <PreClickGuardShowcase />

        <ArchitectureOverview />
      </main>

      <VantageFooter engineLabel={runtime.label} />
    </div>
  );
}
