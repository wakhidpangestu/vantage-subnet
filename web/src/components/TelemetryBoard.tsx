"use client";

import React, { useMemo, useState } from "react";
import Link from "next/link";
import {
  SfAlertTriangleIcon,
  SfChevronDownIcon,
  SfChevronUpIcon,
  SfDownloadIcon,
  SfExternalLinkIcon,
  SfRadioIcon,
  SfRefreshIcon,
} from "@/components/AppleIcons";
import type { FeedPayload, TelemetryPayload, VantageRegion } from "@/lib/types";
import type { SubnetStatusReadout } from "@/lib/use-live-data";
import { VANTAGE_REGIONS, formatLatencyMs, resolveEngineRuntime } from "@/lib/vantage-data";
import { SignalMap } from "@/components/motion/SignalMap";
import { MerkleRegistryExplorer } from "@/components/MerkleRegistryExplorer";

/** Copied from artifacts/phase3/tier2_tlsnotary_witness.json. */
const TLS_WITNESS_RECEIPTS = [
  { server: "test.chain.opentensor.ai", what: "Chain 945 chain ID", bytes: 10005, totalMs: 2480, bodySha256: "9a5e6d355703a48846ebd371faac73b8222c1ea6d11d67f66946f96778773bbe" },
  { server: "ethereum-rpc.publicnode.com", what: "Ethereum block number", bytes: 10429, totalMs: 1312, bodySha256: "29f14225c15655ad5993ecbee44b1e8ea0ee1b41d861c3f319fdaa5265a8d280" },
  { server: "api.coinbase.com", what: "ETH to USD spot price", bytes: 15105, totalMs: 1298, bodySha256: "e62f302223b01ce354e7b7f268e3dd7807de3d7e17162e7f78fc2e77550f6122" },
  { server: "app.uniswap.org", what: "robots.txt", bytes: 9919, totalMs: 827, bodySha256: "5a1a11fb25bd616072c00a504f7701b9be994e2681df0efb31185f7ea4fcd2ec" },
] as const;

interface TelemetryBoardProps {
  telemetry: TelemetryPayload | null;
  feed: FeedPayload | null;
  subnetStatus?: SubnetStatusReadout | null;
  refreshing: boolean;
  onReload: () => Promise<void>;
  onInspectThreat?: (url: string, region: VantageRegion) => void;
  initialMerkleDomain?: string | null;
  embedded?: boolean;
}

const FILTER_REGIONS: ("All" | VantageRegion)[] = [
  "All",
  ...VANTAGE_REGIONS.map((item) => item.id),
];

const INVARIANTS = [
  {
    value: "0",
    title: "Pay for Not Looking",
    detail: "Hidden test pages measure each miner. One fixed verdict, clean or malicious, earns nothing.",
  },
  {
    value: "1/k",
    title: "/24 Sybil Decay",
    detail: "Shared /24 residential clones divide raw score linearly before ^2 sharpening.",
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

/** A gate that was not observed is neither a pass nor a fail. */
function gateBadge(passed: boolean | null) {
  if (passed === null) return { text: "N/A", tone: "border-white/[.1] bg-white/[.04] text-muted" };
  return passed
    ? { text: "PASS", tone: "border-green/35 bg-[#16261c] text-green" }
    : { text: "FAIL", tone: "border-red/35 bg-[#2a1719] text-red" };
}

export function TelemetryBoard({
  telemetry,
  feed,
  subnetStatus = null,
  refreshing,
  onReload,
  onInspectThreat,
  initialMerkleDomain = null,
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
      className={embedded ? "scroll-mt-24 pb-8" : "scroll-mt-24 pb-16"}
    >
      <div className="mx-auto max-w-[1240px] space-y-6 px-4 md:px-6">
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12 lg:items-start lg:gap-6">
          <div className="min-w-0 lg:col-span-5">
            <h1 className="text-[22px] leading-[1.15] font-medium tracking-[-0.025em] text-fg sm:text-[30px]">
              Regional miner quorum &amp; scoring telemetry
            </h1>
            <p className="mt-1.5 text-[13px] leading-relaxed text-muted sm:text-[14px]">
              Inspect hard-gate checks, /24 Sybil decay factors, datacenter tier overrides,
              and per-miner NetworkWitness attestations directly from GET /v1/telemetry.
            </p>

            <div className="mt-3 flex items-start gap-2 rounded-inner border border-white/[.08] bg-[#131315] px-3 py-2.5 text-[12px] leading-relaxed text-fg/85">
              <SfRadioIcon className="mt-0.5 size-4 shrink-0 text-green" aria-hidden="true" />
              <span>
                Home nodes earn up to 4x what datacenter nodes earn, because cloaked sites show
                datacenters a clean page. One residential region (APAC-ID) has run so far.
              </span>
            </div>

            <div className="mt-4 flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={() => void onReload()}
                disabled={refreshing}
                className="hdr-pill sm disabled:opacity-60"
              >
                <SfRefreshIcon
                  className={`size-3.5 ${refreshing ? "spin-slow" : ""}`}
                  aria-hidden="true"
                />
                <span>{refreshing ? "Refreshing..." : "Refresh Telemetry"}</span>
              </button>
              <Link href="/verify" className="hdr-pill sm no-underline">
                Check the payouts
              </Link>
              <span className="font-mono text-[11.5px] text-dim tabular-nums sm:text-[12px]">
                {telemetry?.executionMode === "live_finney_rpc"
                  ? `Finney NetUID 682 RPC · ${telemetry.blockNumber ? `#${telemetry.blockNumber.toLocaleString("en-US")}` : "--"} · ${miners.length} UIDs`
                  : telemetry?.executionMode === "offline_demo"
                    ? "Offline · Gateway and Finney RPC unreachable"
                    : `${runtime.label} · ${telemetry?.executionMode || "Connecting..."}`}
              </span>
            </div>
          </div>

          <div className="min-w-0 overflow-hidden rounded-card border border-white/[.08] bg-card-grad shadow-soft lg:col-span-7">
            <div className="divide-y divide-white/[.07]">
              {INVARIANTS.map((item) => (
                <div
                  key={item.title}
                  className="grid grid-cols-1 gap-2 p-4 sm:grid-cols-[100px_minmax(0,1fr)] sm:items-baseline"
                >
                  <div className="font-mono text-[20px] leading-none font-semibold tracking-tight text-green tabular-nums">
                    {item.value}
                  </div>
                  <div className="min-w-0">
                    <div className="text-[14px] font-medium text-fg">{item.title}</div>
                    <p className="mt-0.5 text-[13px] leading-relaxed text-muted">
                      {item.detail}
                    </p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>

        {telemetry?.executionMode === "synthetic_cohort" && (
          <div
            role="status"
            className="flex min-w-0 max-w-full items-start gap-2.5 overflow-hidden rounded-inner border border-yellow/35 bg-[#292011] p-4 text-[13px]"
          >
            <SfAlertTriangleIcon className="mt-0.5 size-4 shrink-0 text-yellow" aria-hidden="true" />
            <div className="min-w-0 flex-1">
              <div className="font-medium text-yellow">
                Synthetic Cohort Fallback (No Live External Miners Persisted)
              </div>
              <p className="mt-0.5 break-words font-mono text-[12px] text-muted [overflow-wrap:anywhere]">
                Displaying the 4-miner reference cohort fallback rather than live external miners. Run validator probes against registered miners or connect a persisted validator state feed on the gateway to stream real miner telemetry.
              </p>
            </div>
          </div>
        )}

        {telemetry?.executionMode === "live_finney_rpc" && (
          <div
            role="status"
            className="flex min-w-0 max-w-full items-start gap-2.5 overflow-hidden rounded-inner border border-green/30 bg-[#111914] p-4 text-[13px]"
          >
            <SfRadioIcon className="mt-0.5 size-4 shrink-0 text-green" aria-hidden="true" />
            <div className="min-w-0 flex-1">
              <div className="font-medium text-green">
                Live Finney NetUID 682 Metagraph ({miners.length} UIDs{telemetry.blockNumber ? ` · Block #${telemetry.blockNumber.toLocaleString("en-US")}` : ""})
              </div>
              <p className="mt-0.5 break-words font-mono text-[12px] text-muted [overflow-wrap:anywhere]">
                Streaming live on-chain metagraph neurons, weights, and axons directly from Finney RPC{subnetStatus?.checkedAt ? ` (checked ${subnetStatus.checkedAt})` : ""}.
              </p>
            </div>
          </div>
        )}

        {telemetry?.executionMode === "offline_demo" && (
          <div
            role="status"
            className="flex min-w-0 max-w-full items-start gap-2.5 overflow-hidden rounded-inner border border-yellow/35 bg-[#292011] p-4 text-[13px]"
          >
            <SfAlertTriangleIcon className="mt-0.5 size-4 shrink-0 text-yellow" aria-hidden="true" />
            <div className="min-w-0 flex-1">
              <div className="font-medium text-yellow">
                Gateway and Finney RPC temporarily unreachable
              </div>
              <p className="mt-0.5 break-words font-mono text-[12px] text-muted [overflow-wrap:anywhere]">
                Live miner telemetry could not be loaded right now. Click Refresh Telemetry to retry Finney NetUID 682 and gateway endpoints.
              </p>
            </div>
          </div>
        )}

        {telemetry?.executionMode === "strict_disabled" && (
          <div
            role="alert"
            className="flex min-w-0 max-w-full items-start gap-2.5 overflow-hidden rounded-inner border border-red/35 bg-[#2a1719] p-4 text-[13px]"
          >
            <SfAlertTriangleIcon className="mt-0.5 size-4 shrink-0 text-red" aria-hidden="true" />
            <div className="min-w-0 flex-1">
              <div className="font-medium text-red">
                Telemetry unavailable (HTTP 503 strict_disabled)
              </div>
              <p className="mt-0.5 break-words font-mono text-[12px] text-muted [overflow-wrap:anywhere]">
                {telemetry.errorDetail ||
                  "Strict telemetry mode is active without a persisted validator state feed."}
              </p>
            </div>
          </div>
        )}

        {/* Geo-Vantage 3D Signal Globe */}
        <div className="overflow-hidden rounded-card border border-white/[.08] bg-card-grad shadow-soft">
          <SignalMap
            telemetry={telemetry}
            feed={feed}
            activeRegionFilter={regionFilter}
            onFilterRegion={setRegionFilter}
          />
        </div>

        {/* Live Miner Quorum Table (Mobile Cards + Desktop Table) */}
        <div className="overflow-hidden rounded-card border border-white/[.08] bg-card-grad shadow-soft">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[.07] px-4 py-3.5 sm:gap-3 sm:px-5 sm:py-4">
            <div className="min-w-0">
              <h2 className="text-[16px] font-medium tracking-tight text-fg">
                {telemetry?.executionMode === "live_finney_rpc"
                  ? "Live Finney NetUID 682 Metagraph"
                  : telemetry?.executionMode === "offline_demo"
                    ? "Registered UIDs (Offline)"
                    : "Active Miner Quorum"}{" "}
                ({miners.length})
              </h2>
              <p className="mt-0.5 font-mono text-[11.5px] text-dim tabular-nums sm:text-[12px]">
                NetUID {telemetry?.netuid ?? subnetStatus?.netuid ?? 682} · Epoch{" "}
                {telemetry?.epoch ?? subnetStatus?.epoch ?? "--"} · Block{" "}
                {(telemetry?.blockNumber ?? subnetStatus?.blockNumber)
                  ? `#${(telemetry?.blockNumber ?? subnetStatus?.blockNumber)?.toLocaleString()}`
                  : "--"}
                {subnetStatus?.checkedAt ? ` · Updated ${subnetStatus.checkedAt}` : ""}
              </p>
            </div>
            <span className="font-mono text-[11px] text-dim sm:text-[12px]">
              Tap Witness to inspect provenance
            </span>
          </div>

          {/* Mobile Card Stack (< md) */}
          <div className="divide-y divide-white/[.07] bg-[#131315] md:hidden">
            {miners.map((miner) => {
              const isOpen = expandedUid === miner.uid;
              const gate = gateBadge(miner.hardGatePassed);
              return (
                <div key={miner.uid} className="min-w-0 p-4">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 font-mono text-[12.5px]">
                        <span className="font-semibold text-fg tabular-nums">#{miner.uid}</span>
                        <span className="truncate text-fg">{miner.label}</span>
                      </div>
                      <div className="mt-1 font-mono text-[11px] text-dim">
                        {miner.hardGateReason}
                      </div>
                    </div>
                    <span
                      className={`shrink-0 rounded-chip border px-2 py-0.5 font-mono text-[10.5px] font-medium ${
                        gate.tone
                      }`}
                    >
                      {gate.text}
                    </span>
                  </div>

                  <div className="mt-3 grid grid-cols-2 gap-2 rounded-inner border border-white/[.06] bg-[#0b0b0d] p-2.5 font-mono text-[11.5px] tabular-nums">
                    <div className="min-w-0">
                      <div className="text-[10px] text-dim">Region</div>
                      <div className="mt-0.5 truncate text-fg">{miner.region}</div>
                    </div>
                    <div className="min-w-0">
                      <div className="text-[10px] text-dim">Yuma Weight</div>
                      <div className="mt-0.5 font-semibold text-fg">
                        {miner.yumaWeight.toFixed(4)}
                      </div>
                    </div>
                    <div className="min-w-0">
                      <div className="text-[10px] text-dim">ASN Tier</div>
                      <div
                        className={`mt-0.5 truncate ${
                          miner.asnTier === "datacenter" ? "font-medium text-yellow" : "text-fg"
                        }`}
                      >
                        {miner.asnTier}
                        {miner.tierMultiplier !== null ? ` (${miner.tierMultiplier.toFixed(2)}x)` : ""}
                      </div>
                    </div>
                    <div className="min-w-0">
                      <div className="text-[10px] text-dim">/24 Decay · Latency</div>
                      <div className="mt-0.5 truncate text-fg">
                        <span
                          className={
                            miner.sybilFactor !== null && miner.sybilFactor < 1
                              ? "font-medium text-yellow"
                              : ""
                          }
                        >
                          {miner.sybilFactor !== null ? `${miner.sybilFactor.toFixed(2)}x` : "--"}
                        </span>
                        <span className="text-dim"> · </span>
                        {formatLatencyMs(miner.latencyMs)}
                      </div>
                    </div>
                  </div>

                  <div className="mt-2.5 flex justify-end">
                    <button
                      type="button"
                      onClick={() => setExpandedUid(isOpen ? null : miner.uid)}
                      aria-expanded={isOpen}
                      aria-controls={`witness-card-${miner.uid}`}
                      className="inline-flex items-center gap-1 rounded-chip border border-white/[.08] bg-raised px-3 py-1.5 font-mono text-[11px] text-fg transition-colors hover:border-white/25"
                    >
                      <span>Witness</span>
                      {isOpen ? (
                        <SfChevronUpIcon className="size-3.5 text-dim" aria-hidden="true" />
                      ) : (
                        <SfChevronDownIcon className="size-3.5 text-dim" aria-hidden="true" />
                      )}
                    </button>
                  </div>

                  {isOpen && (
                    <div
                      id={`witness-card-${miner.uid}`}
                      className="mt-3 grid grid-cols-1 gap-2.5 rounded-inner border border-white/[.06] bg-[#0b0b0d] p-3 font-mono text-[11.5px]"
                    >
                      <div className="min-w-0">
                        <div className="font-sans text-[10.5px] text-dim">Resolved Target IP</div>
                        <div className="mt-0.5 break-all text-fg">
                          {miner.networkWitness?.resolvedTargetIp || "Not captured"}
                        </div>
                      </div>
                      <div className="min-w-0">
                        <div className="font-sans text-[10.5px] text-dim">DNS Answers</div>
                        <div className="mt-0.5 break-all text-fg">
                          {miner.networkWitness?.dnsAnswers?.length
                            ? miner.networkWitness.dnsAnswers.join(", ")
                            : "None"}
                        </div>
                      </div>
                      <div className="min-w-0">
                        <div className="font-sans text-[10.5px] text-dim">Sandbox Mode</div>
                        <div className="mt-0.5 break-all text-fg">
                          {miner.networkWitness?.sandboxMode || "http_direct"}
                        </div>
                      </div>
                      <div className="min-w-0">
                        <div className="font-sans text-[10.5px] text-dim">Egress Binding Basis</div>
                        <div className="mt-0.5 break-all text-fg">
                          {miner.networkWitness?.egressBindingBasis || "canary_beacon_or_axon_only"}
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
            {miners.length === 0 && (
              <div className="px-4 py-8 text-center font-mono text-[12px] text-dim">
                No active miners reported by GET /v1/telemetry.
              </div>
            )}
          </div>

          {/* Desktop Table (>= md) */}
          <div className="hidden min-w-0 overflow-x-auto bg-[#131315] md:block">
            <table className="w-full min-w-[760px] text-left text-[13px]">
              <thead className="border-b border-white/[.07] bg-inset text-[12px] text-dim">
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
              <tbody className="divide-y divide-white/[.06]">
                {miners.map((miner) => {
                  const isOpen = expandedUid === miner.uid;
                  const gate = gateBadge(miner.hardGatePassed);
                  return (
                    <React.Fragment key={miner.uid}>
                      <tr className="transition-colors hover:bg-white/[.03]">
                        <td className="px-4 py-3 font-mono text-[12px] text-fg tabular-nums">
                          <span className="font-medium">#{miner.uid}</span>{" "}
                          <span className="text-muted">{miner.label}</span>
                        </td>
                        <td className="px-4 py-3 font-mono text-[12px] text-fg">{miner.region}</td>
                        <td className="px-4 py-3 font-mono text-[12px]">
                          <span
                            className={`rounded-chip border px-2 py-0.5 text-[11px] font-medium ${
                              gate.tone
                            }`}
                          >
                            {gate.text}
                          </span>
                          <span className="ml-2 text-dim">{miner.hardGateReason}</span>
                        </td>
                        <td className="px-4 py-3 font-mono text-[12px] tabular-nums">
                          <span
                            className={
                              miner.asnTier === "datacenter" ? "font-medium text-yellow" : "text-fg"
                            }
                          >
                            {miner.asnTier}
                          </span>
                          {miner.tierMultiplier !== null && (
                            <span className="ml-1 text-dim">
                              ({miner.tierMultiplier.toFixed(2)}x)
                            </span>
                          )}
                        </td>
                        <td className="px-4 py-3 font-mono text-[12px] tabular-nums">
                          <span
                            className={
                              miner.sybilFactor !== null && miner.sybilFactor < 1
                                ? "font-medium text-yellow"
                                : "text-fg"
                            }
                          >
                            {miner.sybilFactor !== null ? `${miner.sybilFactor.toFixed(2)}x` : "--"}
                          </span>
                        </td>
                        <td className="px-4 py-3 font-mono text-[12px] text-fg tabular-nums">
                          {formatLatencyMs(miner.latencyMs)}
                        </td>
                        <td className="px-4 py-3 text-right font-mono text-[12px] font-medium text-fg tabular-nums">
                          {miner.yumaWeight.toFixed(4)}
                        </td>
                        <td className="px-4 py-3 text-right">
                          <button
                            type="button"
                            onClick={() => setExpandedUid(isOpen ? null : miner.uid)}
                            aria-expanded={isOpen}
                            aria-controls={`witness-row-${miner.uid}`}
                            className="inline-flex items-center gap-1 rounded-chip border border-white/[.08] bg-raised px-2.5 py-1 font-mono text-[11px] text-fg transition-colors hover:border-white/25"
                          >
                            <span>Witness</span>
                            {isOpen ? (
                              <SfChevronUpIcon className="size-3.5 text-dim" aria-hidden="true" />
                            ) : (
                              <SfChevronDownIcon className="size-3.5 text-dim" aria-hidden="true" />
                            )}
                          </button>
                        </td>
                      </tr>

                      {isOpen && (
                        <tr id={`witness-row-${miner.uid}`} className="bg-[#0b0b0d]">
                          <td colSpan={8} className="px-5 py-4">
                            <div className="grid grid-cols-1 gap-4 font-mono text-[12px] sm:grid-cols-2 lg:grid-cols-4">
                              <div className="min-w-0">
                                <div className="font-sans text-[11px] text-dim">Resolved Target IP</div>
                                <div className="mt-0.5 truncate text-fg">
                                  {miner.networkWitness?.resolvedTargetIp || "Not captured"}
                                </div>
                              </div>
                              <div className="min-w-0">
                                <div className="font-sans text-[11px] text-dim">DNS Answers</div>
                                <div className="mt-0.5 truncate text-fg">
                                  {miner.networkWitness?.dnsAnswers?.length
                                    ? miner.networkWitness.dnsAnswers.join(", ")
                                    : "None"}
                                </div>
                              </div>
                              <div className="min-w-0">
                                <div className="font-sans text-[11px] text-dim">Sandbox Mode</div>
                                <div className="mt-0.5 truncate text-fg">
                                  {miner.networkWitness?.sandboxMode || "http_direct"}
                                </div>
                              </div>
                              <div className="min-w-0">
                                <div className="font-sans text-[11px] text-dim">Egress Binding Basis</div>
                                <div className="mt-0.5 truncate text-fg">
                                  {miner.networkWitness?.egressBindingBasis || "canary_beacon_or_axon_only"}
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
                    <td colSpan={8} className="px-4 py-8 text-center font-mono text-[12px] text-dim">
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
          className="scroll-mt-24 rounded-card border border-white/[.08] bg-card-grad p-4 shadow-soft sm:p-6"
        >
          <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
            <div className="flex items-start justify-between gap-3 sm:block">
              <div className="min-w-0">
                <h2 className="text-[17px] font-medium tracking-tight text-fg sm:text-[18px]">
                  Cloaked Site Feed
                </h2>
                <p className="mt-0.5 font-mono text-[11.5px] text-dim sm:text-[12px]">
                  {feed?.isOfflineFallback
                    ? "Off while the gateway does not answer"
                    : `Source: ${feed?.feedProvenance || "GET /v1/feed"} (${filteredFeed.length} items)`}
                </p>
              </div>
              <div className="shrink-0 sm:hidden">
                <button type="button" onClick={handleExportJson} className="hdr-pill sm">
                  <SfDownloadIcon className="size-3.5 text-dim" aria-hidden="true" />
                  <span>Export</span>
                </button>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {FILTER_REGIONS.map((reg) => {
                const active = regionFilter === reg;
                return (
                  <button
                    key={reg}
                    type="button"
                    onClick={() => setRegionFilter(reg)}
                    aria-pressed={active}
                    className={`rounded-full border px-3 py-1 font-mono text-[11.5px] transition-colors ${
                      active
                        ? "border-transparent bg-primary font-medium text-primary-fg"
                        : "border-white/[.08] bg-inset text-muted hover:text-fg"
                    }`}
                  >
                    {reg}
                  </button>
                );
              })}

              <div className="ml-1 hidden sm:inline-flex">
                <button type="button" onClick={handleExportJson} className="hdr-pill sm">
                  <SfDownloadIcon className="size-3.5 text-dim" aria-hidden="true" />
                  <span>Export JSON</span>
                </button>
              </div>
            </div>
          </div>

          <div className="mt-4 grid grid-cols-1 gap-3.5 sm:mt-5 sm:grid-cols-2 lg:grid-cols-3 lg:gap-4">
            {filteredFeed.map((item) => (
              <div
                key={item.id}
                className="flex min-w-0 flex-col justify-between rounded-inner border border-white/[.07] bg-inner-grad p-4"
              >
                <div className="min-w-0">
                  <div className="flex items-center justify-between gap-2 font-mono text-[12px]">
                    <span className="inline-flex items-center gap-1.5 font-medium text-green">
                      <span className="size-1.5 rounded-full bg-red" />
                      {item.targetRegion}
                    </span>
                    <span className="text-muted tabular-nums">
                      Delta {(item.cloakingDelta * 100).toFixed(1)}%
                    </span>
                  </div>
                  <div className="mt-2 truncate font-mono text-[14px] font-medium text-fg">
                    {item.domain}
                  </div>
                  <div className="mt-1 truncate font-mono text-[12px] text-muted">
                    {item.primarySelector}
                  </div>
                </div>

                <div className="mt-4 flex items-center justify-between gap-2 border-t border-white/[.07] pt-3 font-mono text-[11px] text-dim">
                  <span className="truncate">{item.evidenceHash}</span>
                  {onInspectThreat && (
                    <button
                      type="button"
                      onClick={() => {
                        onInspectThreat(
                          item.sanitizedUrl || `https://${item.domain}`,
                          item.targetRegion,
                        );
                        if (!embedded) {
                          document.getElementById("inspector")?.scrollIntoView({ behavior: "smooth" });
                        }
                      }}
                      className="inline-flex shrink-0 items-center gap-1 font-medium text-fg transition-colors hover:text-mint"
                    >
                      <span>Inspect</span>
                      <SfExternalLinkIcon className="size-3" aria-hidden="true" />
                    </button>
                  )}
                </div>
              </div>
            ))}

            {filteredFeed.length === 0 && (
              <div className="col-span-full rounded-inner border border-white/[.07] bg-[#0b0b0d] p-6 text-center font-mono text-[12px] text-dim">
                {feed?.isOfflineFallback ? (
                  <>
                    The live feed returns with the miners. On 23 Dec 2026 we found{" "}
                    <a
                      href="https://github.com/wakhidpangestu/vantage-subnet/blob/main/artifacts/real_world/field_study.json"
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-fg underline underline-offset-2"
                    >
                      6 live phishing sites that hid from our cloud machine
                    </a>
                    .
                  </>
                ) : (
                  <>No flagged cloaked targets in {regionFilter}.</>
                )}
              </div>
            )}
          </div>
        </div>

        {/* Recent Redacted 2PC-TLS Witness Attestation Log */}
        <div
          data-testid="zktls-attestation-log"
          className="min-w-0 max-w-full overflow-hidden rounded-card border border-white/[.08] bg-card-grad p-4 shadow-soft sm:p-6"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[.07] pb-3.5">
            <div className="min-w-0">
              <h2 className="text-[16px] font-medium tracking-tight text-fg sm:text-[17px]">
                TLS Witness Proofs, Recorded Dec 13
              </h2>
              <p className="mt-0.5 break-words font-mono text-[11.5px] text-dim [overflow-wrap:anywhere]">
                Made and verified by vantage-tlsn against real public servers, with notary and prover on one
                machine
              </p>
            </div>
            <span className="rounded-chip border border-green/35 bg-[#16261c] px-2.5 py-0.5 font-mono text-[11px] text-green">
              Source: artifacts/phase3
            </span>
          </div>

          <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
            {TLS_WITNESS_RECEIPTS.map((r) => (
              <div
                key={r.server}
                className="min-w-0 rounded-inner border border-white/[.07] bg-[#0b0b0d] p-3.5 font-mono text-[11.5px]"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate font-medium text-fg">{r.server}</span>
                  <span className="shrink-0 text-green">{(r.bytes / 1024).toFixed(1)} KB</span>
                </div>
                <div className="mt-1 flex flex-wrap items-center justify-between gap-2 text-dim">
                  <span>{r.what}</span>
                  <span className="text-fg">proved in {(r.totalMs / 1000).toFixed(2)} s</span>
                </div>
                <div className="mt-1 truncate text-[10.5px] text-muted" title={r.bodySha256}>
                  response SHA-256: {r.bodySha256}
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* On-Chain Threat Registry Explorer (VantageThreatRegistry v3) */}
        <div id="merkle-registry" className="scroll-mt-24">
          <div id="registry-explorer" className="scroll-mt-24">
            <MerkleRegistryExplorer
              subnetStatus={subnetStatus}
              initialDomain={initialMerkleDomain}
              compact
            />
          </div>
        </div>
      </div>
    </section>
  );
}
