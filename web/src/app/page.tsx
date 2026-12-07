"use client";

import React from "react";
import dynamic from "next/dynamic";
import { useHealth, useLiveData } from "@/lib/use-live-data";
import { resolveEngineRuntime } from "@/lib/vantage-data";
import { VantageNav } from "@/components/VantageNav";
import { VantageHero } from "@/components/VantageHero";
import { VantageFooter } from "@/components/VantageFooter";

const HowItWorksSection = dynamic(
  () => import("@/components/HowItWorksSection").then((m) => m.HowItWorksSection),
  { ssr: true },
);

export default function HomePage() {
  const health = useHealth();
  const { telemetry, feed } = useLiveData(0);

  const runtime = resolveEngineRuntime(health?.engine ?? telemetry?.engine);

  return (
    <div className="relative min-h-screen text-fg">
      <VantageNav health={health} engineLabel={runtime.rawEngine} />

      <main id="main-content">
        <VantageHero telemetry={telemetry} feed={feed} health={health} />
        <HowItWorksSection telemetry={telemetry} feed={feed} />
      </main>

      <VantageFooter
        engineLabel={runtime.label}
        showCta
        primaryCtaLabel="Open Workbench"
        primaryCtaHref="/workbench?tab=inspector"
        secondaryCtaLabel="View on GitHub"
        secondaryCtaHref="https://github.com/wakhidpangestu/vantage-subnet"
      />
    </div>
  );
}
