"use client";

import React, { useMemo, useState } from "react";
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
      className={embedded ? "scroll-mt-24 pb-12 sm:pb-14" : "scroll-mt-24 pb-20 sm:pb-24"}
    >
      <div className="mx-auto max-w-[1440px] px-5 sm:px-8 lg:px-10">
        {/* 2-Column Header + 3 Scoring Invariants Plate */}
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 lg:items-start">
          <div className="min-w-0 lg:col-span-5">
            <h2 className="text-[22px] leading-[1.15] font-bold tracking-[-0.02em] text-foreground sm:text-[26px]">
              Regional miner quorum &amp; scoring telemetry
            </h2>
            <p className="mt-2 text-[14px] leading-[1.6] text-muted-foreground">
              Inspect live hard-gate checks, /24 Sybil decay factors, datacenter tier overrides,
              and per-miner NetworkWitness attestations directly from GET /v1/telemetry.
            </p>

            <div className="mt-4 flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={() => void onReload()}
                disabled={refreshing}
                className="inline-flex h-9 items-center gap-2 rounded-[4px] border border-border bg-surface px-3.5 text-[13px] font-medium text-foreground transition-colors duration-150 hover:border-signal hover:text-signal-text disabled:opacity-60"
              >
                <RefreshCw
                  className={`size-3.5 ${refreshing ? "spin-slow" : ""}`}
                  strokeWidth={1.7}
                  aria-hidden="true"
                />
                <span>{refreshing ? "Refreshing..." : "Refresh Telemetry"}</span>
              </button>
              <span className="font-mono text-[12px] text-muted-foreground tabular-nums">
                {runtime.label} &middot; {telemetry?.executionMode || "standby"}
              </span>
            </div>
          </div>

          <div className="min-w-0 overflow-hidden rounded-[4px] border border-border bg-surface lg:col-span-7">
            <div className="divide-y divide-border">
              {INVARIANTS.map((item) => (
                <div
                  key={item.title}
                  className="grid grid-cols-1 gap-2 p-4 sm:grid-cols-[100px_minmax(0,1fr)] sm:items-baseline"
                >
                  <div className="font-mono text-[22px] leading-none font-semibold tracking-tight text-signal-text tabular-nums">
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
            className="mt-6 flex items-start gap-2.5 rounded-[4px] border border-status-fail-border bg-status-fail-bg p-4 text-[13px]"
          >
            <AlertTriangle
              className="mt-0.5 size-4 shrink-0 text-status-fail-text"
              strokeWidth={1.7}
              aria-hidden="true"
            />
            <div className="min-w-0">
              <div className="font-semibold text-status-fail-text">
                Telemetry unavailable (HTTP 503 strict_disabled)
              </div>
              <p className="mt-0.5 font-mono text-[12px] text-muted-foreground">
                {telemetry.errorDetail ||
                  "VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1 is active without persisted validator state."}
              </p>
            </div>
          </div>
        )}

        {/* Geo-Vantage 3D Signal Globe Plate */}
        <div className="mt-6 overflow-hidden rounded-[4px] border border-border bg-surface">
          <SignalMap
            telemetry={telemetry}
            feed={feed}
            activeRegionFilter={regionFilter}
            onFilterRegion={setRegionFilter}
          />
        </div>

        {/* Live Miner Quorum Table */}
        <div className="mt-6 overflow-hidden rounded-[4px] border border-border bg-surface">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-5 py-4">
            <div>
              <h3 className="text-[16px] font-semibold tracking-tight text-foreground">
                Active Miner Quorum ({miners.length})
              </h3>
              <p className="mt-0.5 font-mono text-[12px] text-muted-foreground tabular-nums">
                NetUID {telemetry?.netuid ?? "--"} &middot; Epoch {telemetry?.epoch ?? "--"} &middot; Block{" "}
                {telemetry?.blockNumber ?? "--"}
              </p>
            </div>
            <span className="font-mono text-[12px] text-muted-foreground">
              Select a row to inspect NetworkWitness provenance
            </span>
          </div>

          <div className="min-w-0 overflow-x-auto">
            <table className="w-full min-w-[760px] text-left text-[13px]">
              <thead className="border-b border-border bg-muted/45 text-[12px] font-medium text-muted-foreground">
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
                      <tr className="transition-colors duration-150 hover:bg-muted/35">
                        <td className="px-4 py-3 font-mono text-[12px] text-foreground tabular-nums">
                          <span className="font-semibold">#{miner.uid}</span>{" "}
                          <span className="text-muted-foreground">{miner.label}</span>
                        </td>
                        <td className="px-4 py-3 font-mono text-[12px] text-foreground">
                          {miner.region}
                        </td>
                        <td className="px-4 py-3 font-mono text-[12px]">
                          <span
                            className={`rounded-[3px] border px-1.5 py-0.5 text-[11px] font-semibold ${
                              gatePassed
                                ? "border-status-pass-border bg-status-pass-bg text-status-pass-text"
                                : "border-status-fail-border bg-status-fail-bg text-status-fail-text"
                            }`}
                          >
                            {gatePassed ? "PASS" : "FAIL"}
                          </span>
                          <span className="ml-2 text-muted-foreground">
                            {miner.hardGateReason}
                          </span>
                        </td>
                        <td className="px-4 py-3 font-mono text-[12px] tabular-nums">
                          <span
                            className={
                              miner.asnTier === "datacenter"
                                ? "text-status-warn-text font-medium"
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
                                ? "font-semibold text-signal-text"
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
                            className="inline-flex items-center gap-1 rounded-[4px] border border-border bg-background px-2.5 py-1 font-mono text-[11px] text-foreground transition-colors duration-150 hover:border-signal hover:text-signal-text"
                          >
                            <span>Witness</span>
                            {isOpen ? (
                              <ChevronUp className="size-3.5" strokeWidth={1.7} aria-hidden="true" />
                            ) : (
                              <ChevronDown className="size-3.5" strokeWidth={1.7} aria-hidden="true" />
                            )}
                          </button>
                        </td>
                      </tr>

                      {isOpen && (
                        <tr id={`witness-row-${miner.uid}`} className="bg-background">
                          <td colSpan={8} className="px-5 py-4">
                            <div className="grid grid-cols-1 gap-4 font-mono text-[12px] sm:grid-cols-2 lg:grid-cols-4">
                              <div className="min-w-0">
                                <div className="font-sans text-[11px] text-muted-foreground">
                                  Resolved Target IP
                                </div>
                                <div className="mt-0.5 truncate text-foreground">
                                  {miner.networkWitness?.resolvedTargetIp || "Not captured"}
                                </div>
                              </div>
                              <div className="min-w-0">
                                <div className="font-sans text-[11px] text-muted-foreground">
                                  DNS Answers
                                </div>
                                <div className="mt-0.5 truncate text-foreground">
                                  {miner.networkWitness?.dnsAnswers?.length
                                    ? miner.networkWitness.dnsAnswers.join(", ")
                                    : "None"}
                                </div>
                              </div>
                              <div className="min-w-0">
                                <div className="font-sans text-[11px] text-muted-foreground">
                                  Sandbox Mode
                                </div>
                                <div className="mt-0.5 truncate text-foreground">
                                  {miner.networkWitness?.sandboxMode || "http_direct"}
                                </div>
                              </div>
                              <div className="min-w-0">
                                <div className="font-sans text-[11px] text-muted-foreground">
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
          className="mt-6 scroll-mt-24 rounded-[4px] border border-border bg-surface p-5 sm:p-6"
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
                    className={`rounded-[4px] border px-2.5 py-1 font-mono text-[12px] transition-colors duration-150 ${
                      active
                        ? "border-signal bg-signal-tint font-medium text-signal-text"
                        : "border-border bg-background text-foreground hover:bg-muted"
                    }`}
                  >
                    {reg}
                  </button>
                );
              })}

              <button
                type="button"
                onClick={handleExportJson}
                className="inline-flex h-8 items-center gap-1.5 rounded-[4px] border border-border bg-background px-3 text-[12px] font-medium text-foreground transition-colors duration-150 hover:border-signal hover:text-signal-text"
              >
                <Download className="size-3.5" strokeWidth={1.7} aria-hidden="true" />
                <span>Export JSON</span>
              </button>
            </div>
          </div>

          <div className="mt-5 grid grid-cols-1 gap-4 md:grid-cols-3">
            {filteredFeed.map((item) => (
              <div
                key={item.id}
                className="flex min-w-0 flex-col justify-between rounded-[4px] border border-border bg-background p-4"
              >
                <div className="min-w-0">
                  <div className="flex items-center justify-between gap-2 font-mono text-[12px]">
                    <span className="font-semibold text-signal-text">{item.targetRegion}</span>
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
                      className="inline-flex shrink-0 items-center gap-1 font-medium text-signal-text transition-colors hover:underline"
                    >
                      <span>Inspect</span>
                      <ExternalLink className="size-3" strokeWidth={1.7} aria-hidden="true" />
                    </button>
                  )}
                </div>
              </div>
            ))}

            {filteredFeed.length === 0 && (
              <div className="col-span-full rounded-[4px] border border-border bg-background p-6 text-center font-mono text-[12px] text-muted-foreground">
                No flagged cloaked targets in {regionFilter}.
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
