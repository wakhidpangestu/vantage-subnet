"use client";

import React from "react";
import { useHealth, useLiveData } from "@/lib/use-live-data";
import { resolveEngineRuntime } from "@/lib/vantage-data";
import { VantageNav } from "@/components/VantageNav";
import { VantageHero } from "@/components/VantageHero";
import { HowItWorksSection } from "@/components/HowItWorksSection";
import { VantageFooter } from "@/components/VantageFooter";

export default function HomePage() {
  const health = useHealth();
  const { telemetry, feed } = useLiveData(0);

  const runtime = resolveEngineRuntime(health?.engine ?? telemetry?.engine);

  return (
    <div className="relative min-h-screen bg-background text-foreground">
      <VantageNav health={health} engineLabel={runtime.rawEngine} />

      <main id="main-content">
        <VantageHero telemetry={telemetry} feed={feed} health={health} />
        <HowItWorksSection />
      </main>

      <VantageFooter
        engineLabel={runtime.label}
        showCta
        primaryCtaLabel="Open Live Workbench"
        primaryCtaHref="/workbench?tab=inspector"
        secondaryCtaLabel="Read Protocol Spec"
        secondaryCtaHref="/architecture"
      />
    </div>
  );
}
