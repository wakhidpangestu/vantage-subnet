"use client";

import React from "react";
import type { FeedPayload, TelemetryPayload } from "@/lib/types";
import { ProductHubSection } from "@/components/landing/ProductHubSection";
import { EditorialChaptersSection } from "@/components/landing/EditorialChaptersSection";
import { FourLayersSection } from "@/components/landing/FourLayersSection";
import { FindingsAndComparisonSection } from "@/components/landing/FindingsAndComparisonSection";

interface HowItWorksSectionProps {
  telemetry?: TelemetryPayload | null;
  feed?: FeedPayload | null;
}

export function HowItWorksSection({
  telemetry = null,
  feed = null,
}: HowItWorksSectionProps) {
  return (
    <div>
      <ProductHubSection />
      <EditorialChaptersSection />
      <FourLayersSection />
      <FindingsAndComparisonSection telemetry={telemetry} feed={feed} />
    </div>
  );
}
