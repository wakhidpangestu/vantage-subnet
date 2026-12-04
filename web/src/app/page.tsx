"use client";

import React, { useState } from "react";
import type { ApiMode } from "@/lib/types";
import { EditorialBackdrop } from "@/components/EditorialBackdrop";
import { TopNav } from "@/components/TopNav";
import { DoublePill } from "@/components/DoublePill";
import { CloakingInspector } from "@/components/CloakingInspector";
import { TelemetryBoard } from "@/components/TelemetryBoard";
import { ArchitectureOverview } from "@/components/ArchitectureOverview";

export default function HomePage() {
  const [inspectorMode, setInspectorMode] = useState<ApiMode>("demo");
  const [telemetryMode, setTelemetryMode] = useState<ApiMode>("demo");

  const apiMode: ApiMode =
    telemetryMode === "subnet" || inspectorMode === "subnet"
      ? "subnet"
      : telemetryMode === "canary" || inspectorMode === "canary"
      ? "canary"
      : "demo";

  return (
    <div className="relative min-h-screen">
      <EditorialBackdrop />
      <TopNav apiMode={apiMode} />

      <main className="mx-auto max-w-6xl px-5 pb-20 sm:px-8">
        {/* Editorial Hero matching the Bittensor Global Hackathon aesthetic */}
        <section className="pt-12 pb-8 sm:pt-16 sm:pb-10">
          <p className="font-mono text-[12px] font-semibold tracking-widest text-[#F97316] uppercase">
            2026 Bittensor Global Hackathon | Track 1 Prototype: Build a Subnet
          </p>

          <h1 className="mt-3 max-w-4xl font-serif text-5xl leading-[1.03] tracking-tight text-[#111113] sm:text-7xl">
            See what scanners miss.{" "}
            <span className="italic">Stop geo-cloaked drainers.</span>
          </h1>

          <p className="mt-5 max-w-2xl text-[16px] leading-relaxed text-[#111113]/78 sm:text-[18px]">
            Vantage is a Track 1 prototype for a decentralized geo-vantage threat hunting subnet.
            Designed for regional residential miners across APAC, LATAM, and EU to expose cloaked
            phishing kits that serve benign decoy pages to US datacenter crawlers, with explicit
            local canary, persisted validator, and on-chain telemetry provenance.
          </p>

          {/* Double-pill capsules matching reference graphic */}
          <div className="mt-7 flex flex-wrap items-center gap-3.5">
            <DoublePill label="Tagline:" value="Geo-Vantage Threat Discovery" />
            <DoublePill label="Vantage Tiers:" value="1.0x Residential | 0.25x DC" mono />
            <DoublePill label="Canary Penalty:" value="0.000000 Instant Slash" mono />
          </div>
        </section>

        <CloakingInspector onModeDetected={setInspectorMode} />
        <TelemetryBoard onModeDetected={setTelemetryMode} />
        <ArchitectureOverview />
      </main>

      <footer className="border-t border-[#111113]/10 bg-[#FAF7F2]/80 py-8">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-5 text-[13px] text-[#111113]/70 sm:px-8">
          <div className="flex items-center gap-3">
            <span className="font-semibold text-[#111113]">Vantage</span>
            <span className="h-3.5 w-px bg-[#111113]/20" aria-hidden="true" />
            <span>Decentralized Geo-Vantage &amp; Anti-Cloaking Verification</span>
          </div>
          <div className="font-mono text-[12px]">
            API Target: {process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8080"}
          </div>
        </div>
      </footer>
    </div>
  );
}
