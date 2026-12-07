"use client";

import React from "react";
import dynamic from "next/dynamic";
import type { FeedPayload, TelemetryPayload } from "@/lib/types";

const ProductHubSection = dynamic(
  () => import("@/components/landing/ProductHubSection").then((m) => m.ProductHubSection),
  { ssr: true },
);
const EditorialChaptersSection = dynamic(
  () =>
    import("@/components/landing/EditorialChaptersSection").then(
      (m) => m.EditorialChaptersSection,
    ),
  { ssr: true },
);
const FourLayersSection = dynamic(
  () => import("@/components/landing/FourLayersSection").then((m) => m.FourLayersSection),
  { ssr: true },
);
const FindingsAndComparisonSection = dynamic(
  () =>
    import("@/components/landing/FindingsAndComparisonSection").then(
      (m) => m.FindingsAndComparisonSection,
    ),
  { ssr: true },
);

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
