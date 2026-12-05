"use client";

import React, { useMemo, useState } from "react";
import { motion, useReducedMotion } from "framer-motion";
import {
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  Download,
  ExternalLink,
  RefreshCw,
} from "lucide-react";
import type { FeedPayload, TelemetryPayload, VantageRegion } from "@/lib/types";
import { formatLatencyMs, resolveEngineRuntime } from "@/lib/vantage-data";
import { SignalMap } from "@/components/motion/SignalMap";
import { CornerPlus } from "@/components/rbp/CornerPlus";
import { CutButton } from "@/components/rbp/CutButton";

interface TelemetryBoardProps {
  telemetry: TelemetryPayload | null;
  feed: FeedPayload | null;
  refreshing: boolean;
  onReload: () => Promise<void>;
  onInspectThreat?: (url: string, region: VantageRegion) => void;
  embedded?: boolean;
}

const FILTER_REGIONS: ("All" | VantageRegion)[] = [
  "All",
  "APAC-ID",
  "APAC-SG",
  "LATAM-BR",
  "EU-DE",
];

const INVARIANTS = [
  {
    value: "1/k",
    title: "/24 Sybil Decay",
    detail: "Shared /24 residential clones divide raw score linearly before ^1.5 sharpening.",
  },
  {
    value: "0.25x",
    title: "Datacenter Override",
    detail: "Cloud and VPS ASNs are capped at 0.25x even with sub-200ms round-trip latency.",
  },
  {
    value: "CRv3",
    title: "Epoch Weight Cadence",
    detail: "Commit-Reveal v3 weights hide validator scores until reveal to stop weight copying.",
  },
];

export function TelemetryBoard({
  telemetry,
  feed,
  refreshing,
  onReload,
  onInspectThreat,
  embedded = false,
}: TelemetryBoardProps) {
  const [regionFilter, setRegionFilter] = useState<"All" | VantageRegion>("All");
  const [expandedUid, setExpandedUid] = useState<number | null>(null);
  const reduced = Boolean(useReducedMotion());

  const runtime = resolveEngineRuntime(telemetry?.engine);
  const miners = telemetry?.miners ?? [];

  const filteredFeed = useMemo(() => {
    const items = feed?.items ?? [];
    if (regionFilter === "All") return items;
    return items.filter((item) => item.targetRegion === regionFilter);
  }, [feed, regionFilter]);

  function handleExportJson() {
    const payload = {
      exported_at: new Date().toISOString(),
      region_filter: regionFilter,
      feed_provenance: feed?.feedProvenance ?? "unknown",
      count: filteredFeed.length,
      items: filteredFeed,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `vantage-threat-feed-${regionFilter.toLowerCase()}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  return (
    <section
      id="telemetry"
      className={embedded ? "scroll-mt-24 pb-10 sm:pb-12" : "scroll-mt-24 pb-24 sm:pb-32"}
    >
      <div className="mx-auto max-w-[1440px] px-5 sm:px-8 lg:px-10">
        {/* RBP Stats-Inspired 2-Column Header + 3 Hairline Invariant Cells */}
        <div className={`grid grid-cols-1 ${embedded ? "gap-6" : "gap-10"} lg:grid-cols-12 lg:items-start`}>
          <div className="min-w-0 lg:col-span-5">
            <div className="text-[13px] font-medium text-signal-text">Subnet Telemetry</div>
            <h2
              className={
                embedded
                  ? "mt-1 text-[22px] leading-[1.12] font-normal tracking-[-0.03em] text-foreground/75 sm:text-[26px]"
                  : "mt-2 text-[30px] leading-[1.08] font-normal tracking-[-0.03em] text-foreground/75 sm:text-[42px]"
              }
            >
              Real quorum signals across{" "}
              <span className="font-semibold text-foreground">regional vantage miners</span>
            </h2>
            <p className={`${embedded ? "mt-2.5 text-[14px]" : "mt-4 text-[15px]"} leading-[1.6] text-muted-foreground`}>
              Inspect live hard-gate checks, /24 Sybil decay factors, datacenter tier overrides,
              and per-miner NetworkWitness attestations directly from GET /v1/telemetry.
            </p>

            <div className={`${embedded ? "mt-4" : "mt-6"} flex flex-wrap items-center gap-3`}>
              <CutButton
                variant="outline"
                size="sm"
                onClick={() => void onReload()}
                disabled={refreshing}
              >
                <RefreshCw
                  className={`size-3.5 ${refreshing ? "spin-slow" : ""}`}
                  strokeWidth={1.6}
                  aria-hidden="true"
                />
                <span>{refreshing ? "Refreshing..." : "Refresh Telemetry"}</span>
              </CutButton>
              <span className="font-mono text-[12px] text-muted-foreground tabular-nums">
                {runtime.label} / {telemetry?.executionMode || "loading"}
              </span>
            </div>
          </div>

          <div className="relative min-w-0 border border-border bg-background lg:col-span-7">
            <CornerPlus className="top-0 left-0 -translate-x-1/2 -translate-y-1/2" />
            <CornerPlus className="top-0 right-0 translate-x-1/2 -translate-y-1/2" />
            <CornerPlus className="bottom-0 left-0 -translate-x-1/2 translate-y-1/2" />
            <CornerPlus className="right-0 bottom-0 translate-x-1/2 translate-y-1/2" />

            <div className="divide-y divide-border">
              {INVARIANTS.map((item) => (
                <div
                  key={item.title}
                  className={`grid grid-cols-1 gap-2 sm:grid-cols-[110px_minmax(0,1fr)] sm:items-baseline ${
                    embedded ? "p-4" : "p-5 sm:p-6"
                  }`}
                >
                  <div className="font-mono text-[24px] leading-none font-normal tracking-tight text-foreground tabular-nums sm:text-[26px]">
                    {item.value}
                  </div>
                  <div className="min-w-0">
                    <div className="text-[14px] font-semibold text-foreground">{item.title}</div>
                    <p className="mt-0.5 text-[13px] leading-[1.55] text-muted-foreground">
                      {item.detail}
                    </p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Strict Disabled Error Notice */}
        {telemetry?.executionMode === "strict_disabled" && (
          <div
            role="alert"
            className="mt-8 flex items-start gap-2.5 border border-status-fail bg-background p-4 text-[13px]"
          >
            <AlertTriangle
              className="mt-0.5 size-4 shrink-0 text-status-fail-text"
              strokeWidth={1.6}
              aria-hidden="true"
            />
            <div className="min-w-0">
              <div className="font-medium text-status-fail-text">
                Telemetry unavailable (HTTP 503 strict_disabled)
              </div>
              <p className="mt-0.5 font-mono text-[12px] text-muted-foreground">
                {telemetry.errorDetail ||
                  "VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1 is active without persisted validator state."}
              </p>
            </div>
          </div>
        )}

        {/* Geo-Vantage 3D Signal Globe Frame with scale-in reveal */}
        <motion.div
          initial={reduced ? false : { scale: 0.975 }}
          whileInView={{ scale: 1 }}
          viewport={{ once: true, amount: "some" }}
          transition={{ duration: 0.42, ease: [0.22, 1, 0.36, 1] }}
          className={`relative ${embedded ? "mt-6" : "mt-10"} border border-border bg-background`}
        >
          <CornerPlus className="top-0 left-0 -translate-x-1/2 -translate-y-1/2" />
          <CornerPlus className="top-0 right-0 translate-x-1/2 -translate-y-1/2" />
          <CornerPlus className="bottom-0 left-0 -translate-x-1/2 translate-y-1/2" />
          <CornerPlus className="right-0 bottom-0 translate-x-1/2 translate-y-1/2" />
          <SignalMap
            telemetry={telemetry}
            feed={feed}
            activeRegionFilter={regionFilter}
            onFilterRegion={setRegionFilter}
          />
        </motion.div>

        {/* Live Miner Quorum Table */}
        <div className={`${embedded ? "mt-6" : "mt-10"} border border-border bg-background`}>
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-5 py-4">
            <div>
              <h3 className="text-[16px] font-semibold tracking-tight text-foreground">
                Active Miner Quorum ({miners.length})
              </h3>
              <p className="mt-0.5 font-mono text-[12px] text-muted-foreground tabular-nums">
                NetUID {telemetry?.netuid ?? "--"} / Epoch {telemetry?.epoch ?? "--"} / Block{" "}
                {telemetry?.blockNumber ?? "--"}
              </p>
            </div>
            <span className="font-mono text-[12px] text-muted-foreground">
              Select a row to inspect NetworkWitness provenance
            </span>
          </div>

          <div className="min-w-0 overflow-x-auto">
            <table className="w-full min-w-[760px] text-left text-[13px]">
              <thead className="border-b border-border bg-muted/40 text-[12px] font-medium text-muted-foreground">
                <tr>
                  <th className="px-4 py-3 font-medium">UID / Miner</th>
                  <th className="px-4 py-3 font-medium">Region</th>
                  <th className="px-4 py-3 font-medium">Hard Gate</th>
                  <th className="px-4 py-3 font-medium">ASN Tier</th>
                  <th className="px-4 py-3 font-medium">/24 Decay</th>
                  <th className="px-4 py-3 font-medium">Latency</th>
                  <th className="px-4 py-3 text-right font-medium">Yuma Weight</th>
                  <th className="px-4 py-3 text-right font-medium">Witness</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {miners.map((miner) => {
                  const isOpen = expandedUid === miner.uid;
                  const gatePassed = miner.hardGatePassed !== false;
                  return (
                    <React.Fragment key={miner.uid}>
                      <tr className="transition-colors duration-150 hover:bg-muted/30">
                        <td className="px-4 py-3 font-mono text-[12px] text-foreground tabular-nums">
                          <span className="font-semibold">#{miner.uid}</span>{" "}
                          <span className="text-muted-foreground">{miner.label}</span>
                        </td>
                        <td className="px-4 py-3 font-mono text-[12px] text-foreground">
                          {miner.region}
                        </td>
                        <td className="px-4 py-3 font-mono text-[12px]">
                          <span
                            className={
                              gatePassed ? "text-status-pass-text" : "text-status-fail-text"
                            }
                          >
                            {gatePassed ? "PASS" : "FAIL"}
                          </span>
                          <span className="ml-1.5 text-muted-foreground">
                            {miner.hardGateReason}
                          </span>
                        </td>
                        <td className="px-4 py-3 font-mono text-[12px] tabular-nums">
                          <span
                            className={
                              miner.asnTier === "datacenter"
                                ? "text-status-warn-text"
                                : "text-foreground"
                            }
                          >
                            {miner.asnTier}
                          </span>
                          {miner.tierMultiplier !== null && (
                            <span className="ml-1 text-muted-foreground">
                              ({miner.tierMultiplier.toFixed(2)}x)
                            </span>
                          )}
                        </td>
                        <td className="px-4 py-3 font-mono text-[12px] tabular-nums">
                          <span
                            className={
                              miner.sybilFactor !== null && miner.sybilFactor < 1
                                ? "text-signal-text font-medium"
                                : "text-foreground"
                            }
                          >
                            {miner.sybilFactor !== null ? `${miner.sybilFactor.toFixed(2)}x` : "--"}
                          </span>
                        </td>
                        <td className="px-4 py-3 font-mono text-[12px] text-foreground tabular-nums">
                          {formatLatencyMs(miner.latencyMs)}
                        </td>
                        <td className="px-4 py-3 text-right font-mono text-[12px] font-semibold text-foreground tabular-nums">
                          {miner.yumaWeight.toFixed(4)}
                        </td>
                        <td className="px-4 py-3 text-right">
                          <button
                            type="button"
                            onClick={() => setExpandedUid(isOpen ? null : miner.uid)}
                            aria-expanded={isOpen}
                            aria-controls={`witness-row-${miner.uid}`}
                            className="inline-flex items-center gap-1 border border-border bg-background px-2.5 py-1 font-mono text-[11px] text-foreground transition-colors duration-150 hover:bg-muted"
                          >
                            <span>Witness</span>
                            {isOpen ? (
                              <ChevronUp className="size-3.5" strokeWidth={1.6} aria-hidden="true" />
                            ) : (
                              <ChevronDown className="size-3.5" strokeWidth={1.6} aria-hidden="true" />
                            )}
                          </button>
                        </td>
                      </tr>

                      {isOpen && (
                        <tr id={`witness-row-${miner.uid}`} className="bg-muted/25">
                          <td colSpan={8} className="px-5 py-4">
                            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4 font-mono text-[12px]">
                              <div className="min-w-0">
                                <div className="text-[11px] text-muted-foreground">
                                  Resolved Target IP
                                </div>
                                <div className="mt-0.5 truncate text-foreground">
                                  {miner.networkWitness?.resolvedTargetIp || "Not captured"}
                                </div>
                              </div>
                              <div className="min-w-0">
                                <div className="text-[11px] text-muted-foreground">DNS Answers</div>
                                <div className="mt-0.5 truncate text-foreground">
                                  {miner.networkWitness?.dnsAnswers?.length
                                    ? miner.networkWitness.dnsAnswers.join(", ")
                                    : "None"}
                                </div>
                              </div>
                              <div className="min-w-0">
                                <div className="text-[11px] text-muted-foreground">Sandbox Mode</div>
                                <div className="mt-0.5 truncate text-foreground">
                                  {miner.networkWitness?.sandboxMode || "http_direct"}
                                </div>
                              </div>
                              <div className="min-w-0">
                                <div className="text-[11px] text-muted-foreground">
                                  Egress Binding Basis
                                </div>
                                <div className="mt-0.5 truncate text-foreground">
                                  {miner.networkWitness?.egressBindingBasis ||
                                    "canary_beacon_or_axon_only"}
                                </div>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
                {miners.length === 0 && (
                  <tr>
                    <td
                      colSpan={8}
                      className="px-4 py-8 text-center font-mono text-[12px] text-muted-foreground"
                    >
                      No active miners reported by GET /v1/telemetry.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Verified Cloaked Threat Feed */}
        <div
          id="threat-feed"
          className={`${embedded ? "mt-6" : "mt-10"} scroll-mt-24 border border-border bg-background p-5 sm:p-6`}
        >
          <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
            <div className="min-w-0">
              <h3 className="text-[18px] font-semibold tracking-tight text-foreground">
                Verified Cloaked Threat Feed
              </h3>
              <p className="mt-0.5 font-mono text-[12px] text-muted-foreground">
                Source: {feed?.feedProvenance || "GET /v1/feed"} ({filteredFeed.length} items)
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {FILTER_REGIONS.map((reg) => {
                const active = regionFilter === reg;
                return (
                  <button
                    key={reg}
                    type="button"
                    onClick={() => setRegionFilter(reg)}
                    aria-pressed={active}
                    className={`border px-2.5 py-1 font-mono text-[12px] transition-colors duration-150 ${
                      active
                        ? "border-foreground bg-foreground text-background"
                        : "border-border bg-background text-foreground hover:bg-muted"
                    }`}
                  >
                    {reg}
                  </button>
                );
              })}

              <CutButton variant="outline" size="sm" onClick={handleExportJson}>
                <Download className="size-3.5" strokeWidth={1.6} aria-hidden="true" />
                <span>Export JSON Feed</span>
              </CutButton>
            </div>
          </div>

          <div className="mt-5 grid grid-cols-1 gap-4 md:grid-cols-3">
            {filteredFeed.map((item) => (
              <div
                key={item.id}
                className="flex min-w-0 flex-col justify-between border border-border bg-muted/20 p-4"
              >
                <div className="min-w-0">
                  <div className="flex items-center justify-between gap-2 font-mono text-[12px]">
                    <span className="text-signal-text font-medium">{item.targetRegion}</span>
                    <span className="text-muted-foreground tabular-nums">
                      Delta {(item.cloakingDelta * 100).toFixed(1)}%
                    </span>
                  </div>
                  <div className="mt-2 truncate font-mono text-[14px] font-semibold text-foreground">
                    {item.domain}
                  </div>
                  <div className="mt-1 truncate font-mono text-[12px] text-muted-foreground">
                    {item.primarySelector}
                  </div>
                </div>

                <div className="mt-4 flex items-center justify-between gap-2 border-t border-border pt-3 font-mono text-[11px] text-muted-foreground">
                  <span className="truncate">{item.evidenceHash}</span>
                  {onInspectThreat && (
                    <button
                      type="button"
                      onClick={() => {
                        onInspectThreat(
                          item.sanitizedUrl || `http://${item.domain}`,
                          item.targetRegion,
                        );
                        if (!embedded) {
                          document.getElementById("inspector")?.scrollIntoView({ behavior: "smooth" });
                        }
                      }}
                      className="inline-flex shrink-0 items-center gap-1 font-medium text-foreground transition-colors hover:text-signal-text"
                    >
                      <span>Inspect</span>
                      <ExternalLink className="size-3" strokeWidth={1.6} aria-hidden="true" />
                    </button>
                  )}
                </div>
              </div>
            ))}

            {filteredFeed.length === 0 && (
              <div className="col-span-full border border-border bg-background p-6 text-center font-mono text-[12px] text-muted-foreground">
                No flagged cloaked targets in {regionFilter}.
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
