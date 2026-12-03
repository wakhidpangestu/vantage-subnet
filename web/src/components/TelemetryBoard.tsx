"use client";

import React, { useEffect, useState } from "react";
import { Activity, AlertTriangle, CheckCircle2, Radio, RefreshCw, ShieldOff, Sparkles } from "lucide-react";
import type { ApiMode, FeedPayload, TelemetryPayload } from "@/lib/types";
import { fetchFeedWithFallback, fetchTelemetryWithFallback } from "@/lib/vantage-data";

interface TelemetryBoardProps {
  onModeDetected?: (mode: ApiMode) => void;
}

export function TelemetryBoard({ onModeDetected }: TelemetryBoardProps) {
  const [telemetry, setTelemetry] = useState<TelemetryPayload | null>(null);
  const [feed, setFeed] = useState<FeedPayload | null>(null);
  const [refreshing, setRefreshing] = useState<boolean>(false);

  async function loadAll() {
    setRefreshing(true);
    const [telData, feedData] = await Promise.all([
      fetchTelemetryWithFallback(),
      fetchFeedWithFallback(),
    ]);
    setTelemetry(telData);
    setFeed(feedData);
    onModeDetected?.(
      telData.mode === "subnet" || feedData.mode === "subnet"
        ? "subnet"
        : telData.mode === "canary" || feedData.mode === "canary"
        ? "canary"
        : "demo"
    );
    setRefreshing(false);
  }

  useEffect(() => {
    void loadAll();
  }, []);

  return (
    <section id="telemetry" className="scroll-mt-20 py-8 sm:py-10">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <span className="font-mono text-[11px] font-semibold tracking-widest text-[#F97316] uppercase">
            Regional Vantage Telemetry &amp; Yuma Consensus
          </span>
          <h2 className="mt-1 font-serif text-3xl tracking-tight text-[#111113] sm:text-4xl">
            {telemetry?.mode === "subnet"
              ? "Live Cohort Coverage & Incentive Weights"
              : "Cohort Coverage & Incentive Weights"}
          </h2>
        </div>

        <div className="flex items-center gap-3">
          {telemetry && (
            <div className="flex flex-wrap items-center gap-2 font-mono text-[12px] text-[#111113]/75">
              <span className="rounded-full border border-[#111113]/15 bg-white/80 px-3 py-1">
                NetUID {telemetry.netuid}
              </span>
              <span className="rounded-full border border-[#111113]/15 bg-white/80 px-3 py-1">
                Epoch #{telemetry.epoch}
              </span>
              <span className="rounded-full border border-[#111113]/15 bg-white/80 px-3 py-1">
                Canary Traffic {telemetry.canaryRatioPct}%
              </span>
            </div>
          )}

          <button
            type="button"
            onClick={() => void loadAll()}
            disabled={refreshing}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-[#111113]/20 bg-white px-3.5 py-1.5 text-[12px] font-semibold text-[#111113] transition-colors hover:border-[#F97316]"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Telemetry honesty callout */}
      {telemetry?.mode === "demo" && (
        <div
          role="status"
          className="mt-5 flex flex-wrap items-center gap-2.5 rounded-2xl border border-amber-500/40 bg-amber-50/90 px-4 py-3 text-[13px] text-amber-950"
        >
          <span className="inline-flex items-center gap-1.5 rounded-full bg-amber-500/20 px-2.5 py-0.5 font-mono text-[11px] font-bold tracking-wide text-amber-950 uppercase">
            <AlertTriangle className="h-3.5 w-3.5 text-amber-700" />
            Non-Live
          </span>
          <span className="font-medium">
            Synthetic Cohort (Non-Live Telemetry): waiting for persisted validator state or live subnet feed
          </span>
        </div>
      )}

      {telemetry?.mode === "subnet" && (
        <div
          role="status"
          className="mt-5 flex flex-wrap items-center gap-2.5 rounded-2xl border border-emerald-700/25 bg-emerald-50/75 px-4 py-3 text-[13px] text-emerald-950"
        >
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-700" />
          <span className="font-mono text-[12px] font-semibold">
            Validator State (Persisted Weights)
          </span>
        </div>
      )}

      {telemetry?.mode === "canary" && (
        <div
          role="status"
          className="mt-5 flex flex-wrap items-center gap-2.5 rounded-2xl border border-sky-700/25 bg-sky-50/75 px-4 py-3 text-[13px] text-sky-950"
        >
          <Radio className="h-4 w-4 shrink-0 text-sky-700" />
          <span className="font-mono text-[12px] font-semibold">
            Canary Gateway Telemetry
          </span>
        </div>
      )}

      {/* Regional coverage cards */}
      <div className="mt-5 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {(telemetry?.regions ?? []).map((reg) => (
          <div
            key={reg.region}
            className="rounded-2xl border border-[#111113]/12 bg-white/80 p-4 shadow-[0_6px_20px_rgba(17,17,19,0.03)]"
          >
            <div className="flex items-center justify-between">
              <span className="font-mono text-[13px] font-bold text-[#111113]">
                {reg.region}
              </span>
              <span className="rounded-full bg-[#FF8A3D]/20 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-[#111113]">
                {telemetry?.mode === "demo"
                  ? "Synthetic Cohort"
                  : `${reg.distinctSlash24} /24 ASNs`}
              </span>
            </div>
            <div className="mt-3 grid grid-cols-2 gap-2 text-[12px]">
              <div>
                <div className="text-[#111113]/55">Active Miners</div>
                <div className="font-mono text-[15px] font-semibold text-[#111113]">
                  {reg.activeMiners}
                </div>
              </div>
              <div>
                <div className="text-[#111113]/55">Median RTT</div>
                <div className="font-mono text-[15px] font-semibold text-[#111113]">
                  {reg.medianLatencyMs}ms
                </div>
              </div>
            </div>
            <div className="mt-3 border-t border-[#111113]/8 pt-2.5 text-[12px] text-[#111113]/75">
              {telemetry?.mode === "subnet" ? "Drainers caught (24h): " : "Synthetic Cohort sample: "}
              <span className="font-mono font-semibold text-[#C2410C]">
                {reg.drainersCaught24h}
              </span>
            </div>
          </div>
        ))}
      </div>

      {/* Yuma Weights Leaderboard */}
      <div className="mt-6 overflow-hidden rounded-3xl border border-[#111113]/12 bg-white/85 shadow-[0_10px_32px_rgba(17,17,19,0.04)]">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#111113]/10 px-5 py-4 sm:px-6">
          <div className="flex items-center gap-2.5">
            <Activity className="h-4 w-4 text-[#F97316]" />
            <h3 className="text-[15px] font-bold tracking-tight text-[#111113]">
              Yuma Miner Leaderboard (Hard Gate, Tier Multiplier &amp; /24 Sybil Decay)
            </h3>
          </div>
          <span className="rounded-full bg-[#FAF7F2] px-3 py-1 font-mono text-[11px] font-semibold text-[#111113]/70">
            GET /v1/telemetry (
            {telemetry?.mode === "subnet"
              ? "Persisted Validator"
              : telemetry?.mode === "canary"
              ? "API Cohort"
              : "Synthetic Cohort"}
            )
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[780px] border-collapse text-left text-[13px]">
            <thead>
              <tr className="border-b border-[#111113]/10 bg-[#FAF7F2] font-mono text-[11px] font-semibold tracking-wider text-[#111113]/65 uppercase">
                <th className="px-5 py-3">UID &amp; Miner</th>
                <th className="px-4 py-3">Region / Tier</th>
                <th className="px-4 py-3">Hard Gate</th>
                <th className="px-4 py-3">/24 Sybil Factor</th>
                <th className="px-4 py-3">Canary</th>
                <th className="px-4 py-3">RTT</th>
                <th className="px-5 py-3 text-right">Yuma Weight</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#111113]/8">
              {(telemetry?.miners ?? []).map((row) => {
                const isSlashed = !row.canaryPassed || row.yumaWeight === 0;
                const isSybil = row.sybilFactor < 1.0;
                const isDatacenter = row.asnTier === "datacenter";

                return (
                  <tr
                    key={row.uid}
                    className={`transition-colors hover:bg-[#FAF7F2]/80 ${
                      isSlashed ? "bg-red-50/45" : ""
                    }`}
                  >
                    <td className="px-5 py-3.5">
                      <div className="flex items-center gap-2.5">
                        <span className="inline-flex h-6 w-6 items-center justify-center rounded-md bg-[#111113] font-mono text-[11px] font-bold text-[#FAF7F2]">
                          {row.uid}
                        </span>
                        <div>
                          <div className="font-mono text-[12.5px] font-semibold text-[#111113]">
                            {row.label}
                          </div>
                          <div className="font-mono text-[11px] text-[#111113]/55">
                            prefix: {row.ipPrefixHash}
                          </div>
                        </div>
                      </div>
                    </td>

                    <td className="px-4 py-3.5">
                      <div className="font-mono text-[12px] font-semibold text-[#111113]">
                        {row.region}
                      </div>
                      <span
                        className={`mt-1 inline-block rounded-full px-2 py-0.5 font-mono text-[10.5px] font-semibold ${
                          isDatacenter
                            ? "border border-[#111113]/20 bg-[#FAF7F2] text-[#111113]/75"
                            : "bg-[#FF8A3D]/25 text-[#111113]"
                        }`}
                      >
                        {row.tierMultiplier.toFixed(2)}x {row.asnTier}
                      </span>
                    </td>

                    <td className="px-4 py-3.5">
                      <span
                        className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 font-mono text-[11px] font-semibold ${
                          row.hardGatePassed
                            ? "bg-emerald-100/80 text-emerald-900"
                            : "bg-red-100 text-red-900"
                        }`}
                      >
                        {row.hardGatePassed ? "PASS" : "FAIL"}
                      </span>
                      <div className="mt-1 text-[11.5px] text-[#111113]/65">
                        {row.hardGateReason}
                      </div>
                    </td>

                    <td className="px-4 py-3.5 font-mono text-[12.5px]">
                      <span
                        className={
                          isSybil
                            ? "rounded-md bg-amber-100 px-2 py-0.5 font-semibold text-amber-950"
                            : "text-[#111113]"
                        }
                      >
                        {row.sybilFactor.toFixed(2)}x
                      </span>
                    </td>

                    <td className="px-4 py-3.5">
                      {row.canaryPassed ? (
                        <span className="font-mono text-[12px] font-medium text-emerald-800">
                          Witness OK
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded-full bg-[#111113] px-2.5 py-0.5 font-mono text-[11px] font-semibold text-[#FF8A3D]">
                          <ShieldOff className="h-3 w-3" />
                          Slashed
                        </span>
                      )}
                    </td>

                    <td className="px-4 py-3.5 font-mono text-[12px] text-[#111113]/75">
                      {row.latencyMs}ms
                    </td>

                    <td className="px-5 py-3.5 text-right font-mono text-[13px] font-bold">
                      <span className={isSlashed ? "text-red-700" : "text-[#111113]"}>
                        {row.yumaWeight.toFixed(6)}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Live Threat Feed Strip */}
      <div className="mt-6 rounded-3xl border border-[#111113]/12 bg-white/80 p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-[#F97316]" />
            <h3 className="text-[15px] font-bold tracking-tight text-[#111113]">
              Verified Cloaked Threat Feed
            </h3>
          </div>
          <span className="font-mono text-[11px] text-[#111113]/60">
            GET /v1/feed (
            {feed?.mode === "subnet"
              ? "Live Subnet"
              : feed?.mode === "canary"
              ? "SQLite Gateway"
              : "Simulated Fallback"}
            )
          </span>
        </div>

        {(feed?.items ?? []).length === 0 ? (
          <div className="mt-4 rounded-2xl border border-dashed border-[#111113]/15 bg-[#FAF7F2] p-5 text-[13px] text-[#111113]/70">
            No live cloaked threats recorded yet in <span className="font-mono">/v1/feed</span>. Run a live scan with{" "}
            <span className="font-mono">live_probe=true</span> or start the local canary server to populate live detections.
          </div>
        ) : (
          <div className="mt-4 grid gap-3 md:grid-cols-3">
            {(feed?.items ?? []).map((item) => (
              <div
                key={item.id}
                className="rounded-2xl border border-[#111113]/10 bg-[#FAF7F2] p-4"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5">
                    <span className="rounded-full bg-[#111113] px-2.5 py-0.5 font-mono text-[11px] font-semibold text-[#FF8A3D]">
                      {item.targetRegion}
                    </span>
                    {item.isSimulated && (
                      <span className="rounded-full border border-[#F97316]/40 bg-[#FF8A3D]/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-[#C2410C]">
                        Simulated
                      </span>
                    )}
                  </div>
                  <span className="font-mono text-[11px] text-[#111113]/60">
                    {item.detectedAgo}
                  </span>
                </div>
                <div className="mt-2.5 truncate font-mono text-[13px] font-semibold text-[#111113]">
                  {item.domain}
                </div>
                <div className="mt-1 truncate font-mono text-[11.5px] text-[#C2410C]">
                  {item.primarySelector}
                </div>
                <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-[#111113]/8 pt-2.5 font-mono text-[11px] text-[#111113]/70">
                  <span>Delta {item.cloakingDelta.toFixed(2)}</span>
                  <span>{item.distinctSlash24} /24 proofs</span>
                  <span className="max-w-[115px] truncate" title={item.evidenceHash}>
                    {item.evidenceHash}
                  </span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </section>
  );
}
