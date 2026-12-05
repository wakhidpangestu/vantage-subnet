"use client";

import React, { useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Cpu,
  Download,
  Lock,
  Radio,
  RefreshCw,
  ShieldCheck,
  ShieldOff,
  Sparkles,
  WifiOff,
} from "lucide-react";
import type {
  ApiMode,
  FeedPayload,
  NetworkWitness,
  TelemetryExecutionMode,
  TelemetryPayload,
  VantageRegion,
} from "@/lib/types";
import {
  fetchFeedWithFallback,
  fetchTelemetryWithFallback,
  formatLatencyMs,
  resolveEngineRuntime,
} from "@/lib/vantage-data";

const FEED_REGION_FILTERS: readonly ("ALL" | VantageRegion)[] = [
  "ALL",
  "APAC-ID",
  "APAC-SG",
  "LATAM-BR",
  "EU-DE",
];

function resolveExecutionMode(
  telemetry: TelemetryPayload | null
): TelemetryExecutionMode {
  const raw = telemetry?.executionMode;
  if (raw === "strict_disabled") return "strict_disabled";
  if (raw === "onchain_verified") return "onchain_verified";
  if (raw === "validator_consensus") return "validator_consensus";
  if (raw === "persisted_local_validator") {
    if (telemetry?.chainVerificationStatus === "unverified_local_metadata") {
      return "local_validator_weight_submitted";
    }
    return "persisted_local_validator";
  }
  if (raw === "local_validator_weight_submitted") {
    return "local_validator_weight_submitted";
  }
  if (raw === "offline_demo") return "offline_demo";
  return "synthetic_cohort";
}

function formatNullableFixed(
  value: number | null | undefined,
  digits: number
): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return "--";
  }
  return value.toFixed(digits);
}

function formatWitnessBasisLabel(witness: NetworkWitness): string {
  if (witness.egressVerifiedSigned) {
    return "Signed Egress";
  }
  if (witness.egressBindingBasis === "validator_external_witness_ip") {
    return "External Witness IP";
  }
  if (witness.egressBindingBasis === "canary_beacon_or_axon_only") {
    return "Beacon / Axon Only";
  }
  return witness.egressBindingBasis ?? "Witness Recorded";
}

interface TelemetryBoardProps {
  onModeDetected?: (mode: ApiMode) => void;
  refreshTrigger?: number;
  onInspectThreat?: (url: string, region: VantageRegion) => void;
}

export function TelemetryBoard({
  onModeDetected,
  refreshTrigger = 0,
  onInspectThreat,
}: TelemetryBoardProps) {
  const [telemetry, setTelemetry] = useState<TelemetryPayload | null>(null);
  const [feed, setFeed] = useState<FeedPayload | null>(null);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [expandedUids, setExpandedUids] = useState<Record<number, boolean>>({});
  const [selectedFeedRegion, setSelectedFeedRegion] = useState<"ALL" | VantageRegion>("ALL");
  const requestSeqRef = useRef<number>(0);

  async function loadAll() {
    const seq = ++requestSeqRef.current;
    setRefreshing(true);
    try {
      const [telData, feedData] = await Promise.all([
        fetchTelemetryWithFallback(),
        fetchFeedWithFallback(),
      ]);
      if (seq !== requestSeqRef.current) return;
      setTelemetry(telData);
      setFeed(feedData);

      const telExecMode = resolveExecutionMode(telData);
      const nextMode: ApiMode =
        telExecMode === "onchain_verified" ||
        telExecMode === "validator_consensus" ||
        telData.mode === "subnet" ||
        feedData.mode === "subnet"
          ? "subnet"
          : telExecMode === "persisted_local_validator" ||
            telExecMode === "local_validator_weight_submitted" ||
            telData.mode === "canary" ||
            (feedData.items.length > 0 && feedData.mode === "canary")
          ? "canary"
          : "demo";
      onModeDetected?.(nextMode);
    } finally {
      if (seq === requestSeqRef.current) {
        setRefreshing(false);
      }
    }
  }

  useEffect(() => {
    void loadAll();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [refreshTrigger]);

  function toggleExpandedUid(uid: number) {
    setExpandedUids((prev) => ({
      ...prev,
      [uid]: !prev[uid],
    }));
  }

  function handleExportFeedJson() {
    const allItems = feed?.items ?? [];
    const filtered =
      selectedFeedRegion === "ALL"
        ? allItems
        : allItems.filter((item) => item.targetRegion === selectedFeedRegion);
    const payload = {
      exported_at: new Date().toISOString(),
      filter_region: selectedFeedRegion,
      feed_provenance: feed?.feedProvenance ?? "unknown",
      count: filtered.length,
      items: filtered.map((item) => ({
        id: item.id,
        domain: item.domain,
        sanitized_url: item.sanitizedUrl ?? null,
        target_region: item.targetRegion,
        cloaking_delta: item.cloakingDelta,
        primary_selector: item.primarySelector,
        evidence_hash: item.fullEvidenceHash ?? item.evidenceHash,
        distinct_slash24: item.distinctSlash24,
        scan_count: item.scanCount,
        detected_ago: item.detectedAgo,
        anchored_on_chain: item.anchoredOnChain,
        is_simulated: Boolean(item.isSimulated),
      })),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `vantage-threat-feed-${selectedFeedRegion.toLowerCase()}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }

  const executionMode = resolveExecutionMode(telemetry);
  const engineRuntime = resolveEngineRuntime(telemetry?.engine);
  const isNonLive =
    executionMode === "synthetic_cohort" ||
    executionMode === "offline_demo" ||
    executionMode === "strict_disabled";
  const allFeedItems = feed?.items ?? [];
  const filteredFeedItems =
    selectedFeedRegion === "ALL"
      ? allFeedItems
      : allFeedItems.filter((it) => it.targetRegion === selectedFeedRegion);

  return (
    <section id="telemetry" className="scroll-mt-24 py-8 sm:py-10">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <span className="font-mono text-[11px] font-semibold tracking-widest text-[#F97316] uppercase">
            Regional Vantage Telemetry &amp; Yuma Consensus
          </span>
          <h2 className="mt-1 font-serif text-3xl tracking-tight text-[#111113] sm:text-4xl">
            {executionMode === "onchain_verified"
              ? "On-Chain Cohort Coverage & Incentive Weights"
              : executionMode === "validator_consensus" ||
                executionMode === "persisted_local_validator" ||
                executionMode === "local_validator_weight_submitted"
              ? "Validator Cohort Coverage & Incentive Weights"
              : executionMode === "strict_disabled"
              ? "Strict Fail-Closed Telemetry Guard"
              : "Cohort Coverage & Incentive Weights"}
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {telemetry && (
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 font-mono text-[11.5px] font-semibold ${
                engineRuntime.isRust
                  ? "border-[#F97316]/45 bg-[#111113] text-[#FAF7F2]"
                  : "border-[#111113]/15 bg-white/80 text-[#111113]/85"
              }`}
              title={`engine: ${engineRuntime.rawEngine}`}
            >
              <Cpu
                className={`h-3.5 w-3.5 ${
                  engineRuntime.isRust ? "text-[#FF8A3D]" : "text-[#111113]/65"
                }`}
              />
              <span className={engineRuntime.isRust ? "text-[#FF8A3D]" : "text-[#111113]"}>
                {engineRuntime.label}
              </span>
            </span>
          )}

          {telemetry && executionMode !== "strict_disabled" && (
            <div className="flex flex-wrap items-center gap-2 font-mono text-[12px] text-[#111113]/75">
              <span className="rounded-full border border-[#111113]/15 bg-white/80 px-3 py-1">
                NetUID {telemetry.netuid ?? "--"}
              </span>
              <span className="rounded-full border border-[#111113]/15 bg-white/80 px-3 py-1">
                Block #{telemetry.blockNumber ?? "--"}
              </span>
              <span className="rounded-full border border-[#111113]/15 bg-white/80 px-3 py-1">
                Epoch #{telemetry.epoch ?? "--"}
              </span>
              <span className="rounded-full border border-[#111113]/15 bg-white/80 px-3 py-1">
                Canary Traffic{" "}
                {telemetry.canaryRatioPct !== null && telemetry.canaryRatioPct !== undefined
                  ? `${telemetry.canaryRatioPct}%`
                  : "--"}
              </span>
              {telemetry.totalApiCreditsUsed !== null &&
                telemetry.totalApiCreditsUsed !== undefined && (
                  <span className="rounded-full border border-[#111113]/15 bg-white/80 px-3 py-1">
                    Metered Credits {telemetry.totalApiCreditsUsed}
                  </span>
                )}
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

      {/* Telemetry honesty callouts (distinct provenance tiers) */}
      {telemetry && executionMode === "strict_disabled" && (
        <div
          role="alert"
          className="mt-5 flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[#F97316] bg-[#FFF8F1] px-4 py-3.5 text-[13px] text-[#111113]"
        >
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="inline-flex items-center gap-1.5 rounded-full bg-[#111113] px-2.5 py-0.5 font-mono text-[11px] font-bold tracking-wide text-[#FF8A3D] uppercase">
              <Lock className="h-3.5 w-3.5 text-[#FF8A3D]" />
              Fail-Closed (HTTP 503)
            </span>
            <span className="font-semibold text-[#111113]">
              Strict Telemetry Policy Active:
            </span>
            <span className="font-mono text-[12px] text-[#111113]/85">
              {telemetry.errorDetail ||
                "Synthetic cohort fallback disabled; configure VANTAGE_VALIDATOR_STATE_PATH"}
            </span>
          </div>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-[#111113]/20 bg-white px-2.5 py-0.5 font-mono text-[11px] font-semibold text-[#111113]">
            Zero Synthetic Substitution
          </span>
        </div>
      )}

      {telemetry && executionMode === "onchain_verified" && (
        <div
          role="status"
          className="mt-5 flex flex-wrap items-center justify-between gap-2.5 rounded-2xl border border-emerald-700/25 bg-emerald-50/75 px-4 py-3 text-[13px] text-emerald-950"
        >
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-600/15 px-2.5 py-0.5 font-mono text-[11px] font-bold tracking-wide text-emerald-900 uppercase">
              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-700" />
              On-Chain
            </span>
            <span className="font-mono text-[12px] font-semibold">
              On-Chain Confirmed Telemetry
            </span>
          </div>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-700/30 bg-white/85 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-emerald-900">
            Chain Synced: YES (Verified Extrinsic)
          </span>
        </div>
      )}

      {telemetry && executionMode === "validator_consensus" && (
        <div
          role="status"
          className="mt-5 flex flex-wrap items-center justify-between gap-2.5 rounded-2xl border border-emerald-700/25 bg-emerald-50/75 px-4 py-3 text-[13px] text-emerald-950"
        >
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-600/15 px-2.5 py-0.5 font-mono text-[11px] font-bold tracking-wide text-emerald-900 uppercase">
              <Radio className="h-3.5 w-3.5 text-emerald-700" />
              Validator Consensus
            </span>
            <span className="font-mono text-[12px] font-semibold">
              Live Multi-Miner Validator Consensus State
            </span>
          </div>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-700/30 bg-white/85 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-emerald-900">
            Chain Synced: {telemetry.chainSynced ? "YES" : "Local Subnet Cluster"}
          </span>
        </div>
      )}

      {telemetry &&
        (executionMode === "persisted_local_validator" ||
          executionMode === "local_validator_weight_submitted") && (
          <div
            role="status"
            className="mt-5 flex flex-wrap items-center justify-between gap-2.5 rounded-2xl border border-sky-700/25 bg-sky-50/75 px-4 py-3 text-[13px] text-sky-950"
          >
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="inline-flex items-center gap-1.5 rounded-full bg-sky-600/15 px-2.5 py-0.5 font-mono text-[11px] font-bold tracking-wide text-sky-900 uppercase">
                <Radio className="h-3.5 w-3.5 text-sky-700" />
                Local Validator
              </span>
              <span className="font-mono text-[12px] font-semibold">
                {executionMode === "local_validator_weight_submitted"
                  ? "Local Validator Weight Submitted (Not Yet Included or Finalized on Chain)"
                  : "Persisted Local Validator State (Live HTTP Miner Cluster)"}
              </span>
            </div>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-sky-700/30 bg-white/85 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-sky-900">
              Chain Synced: NO (
              {executionMode === "local_validator_weight_submitted"
                ? "Submitted Only"
                : "Off-Chain"}
              )
            </span>
          </div>
        )}

      {telemetry && executionMode === "synthetic_cohort" && (
        <div
          role="status"
          className="mt-5 flex flex-wrap items-center justify-between gap-2.5 rounded-2xl border border-amber-500/40 bg-amber-50/90 px-4 py-3 text-[13px] text-amber-950"
        >
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="inline-flex items-center gap-1.5 rounded-full bg-amber-500/20 px-2.5 py-0.5 font-mono text-[11px] font-bold tracking-wide text-amber-950 uppercase">
              <AlertTriangle className="h-3.5 w-3.5 text-amber-700" />
              Non-Live
            </span>
            <span className="font-medium">
              Synthetic Cohort (Non-Live Telemetry): waiting for persisted validator state or
              confirmed on-chain weights
            </span>
          </div>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-600/30 bg-white/85 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-amber-950">
            Chain Synced: NO (Off-Chain)
          </span>
        </div>
      )}

      {telemetry && executionMode === "offline_demo" && (
        <div
          role="status"
          className="mt-5 flex flex-wrap items-center justify-between gap-2.5 rounded-2xl border border-red-700/25 bg-[#FEF2F2] px-4 py-3 text-[13px] text-[#7F1D1D]"
        >
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="inline-flex items-center gap-1.5 rounded-full bg-red-700/15 px-2.5 py-0.5 font-mono text-[11px] font-bold tracking-wide text-[#991B1B] uppercase">
              <WifiOff className="h-3.5 w-3.5 text-red-700" />
              Offline
            </span>
            <span className="font-medium">
              API Offline (Showing Local Sample): could not reach /v1/telemetry on the configured
              gateway
            </span>
          </div>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-red-700/25 bg-white/85 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-[#991B1B]">
            API Unreachable (Local Sample)
          </span>
        </div>
      )}

      {/* Regional coverage cards */}
      {telemetry && telemetry.regions.length === 0 ? (
        <div
          role="status"
          className="mt-5 rounded-2xl border border-dashed border-[#111113]/15 bg-white/75 p-5 text-[13px] text-[#111113]/75"
        >
          {executionMode === "strict_disabled"
            ? "Regional miner coverage withheld under fail-closed strict policy until VANTAGE_VALIDATOR_STATE_PATH is populated."
            : "No regional miner coverage or live region scans recorded yet."}
        </div>
      ) : (
        <div className="mt-5 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {(telemetry?.regions ?? []).map((reg) => (
            <div
              key={reg.region}
              className="rounded-2xl border border-[#111113]/12 bg-white/80 p-4 shadow-[0_6px_20px_rgba(17,17,19,0.03)]"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[13px] font-bold text-[#111113]">
                  {reg.region}
                </span>
                <span className="rounded-full bg-[#FF8A3D]/20 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-[#111113]">
                  {executionMode === "offline_demo"
                    ? "Local Sample"
                    : executionMode === "synthetic_cohort"
                    ? "Synthetic Cohort"
                    : `${reg.distinctSlash24 ?? 0} /24 ${
                        reg.distinctSlash24 === 1 ? "prefix" : "prefixes"
                      }`}
                </span>
              </div>
              <div className="mt-3 grid grid-cols-2 gap-2 text-[12px]">
                <div>
                  <div className="text-[#111113]/55">Active Miners</div>
                  <div className="font-mono text-[15px] font-semibold text-[#111113]">
                    {reg.activeMiners ?? "--"}
                  </div>
                </div>
                <div>
                  <div className="text-[#111113]/55">Median RTT</div>
                  <div className="font-mono text-[15px] font-semibold text-[#111113]">
                    {formatLatencyMs(reg.medianLatencyMs)}
                  </div>
                </div>
              </div>
              <div className="mt-3 border-t border-[#111113]/8 pt-2.5 text-[12px] text-[#111113]/75">
                {isNonLive ? "Sample cloaked URLs: " : "Cloaked URLs observed: "}
                <span className="font-mono font-semibold text-[#C2410C]">
                  {reg.cloakedObserved ?? 0}
                </span>
              </div>
            </div>
          ))}
        </div>
      )}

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
            {executionMode === "onchain_verified"
              ? "On-Chain Confirmed Telemetry"
              : executionMode === "validator_consensus"
              ? "Validator Consensus"
              : executionMode === "local_validator_weight_submitted"
              ? "Local Validator Weight Submitted"
              : executionMode === "persisted_local_validator"
              ? "Persisted Local Validator State"
              : executionMode === "strict_disabled"
              ? "Fail-Closed HTTP 503"
              : executionMode === "offline_demo"
              ? "API Offline (Local Sample)"
              : "Synthetic Cohort (Non-Live Telemetry)"}
            )
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[960px] border-collapse text-left text-[13px]">
            <thead>
              <tr className="border-b border-[#111113]/10 bg-[#FAF7F2] font-mono text-[11px] font-semibold tracking-wider text-[#111113]/65 uppercase">
                <th className="px-5 py-3">UID &amp; Miner</th>
                <th className="px-4 py-3">Region / Tier</th>
                <th className="px-4 py-3">Hard Gate</th>
                <th className="px-4 py-3">/24 Sybil Factor</th>
                <th className="px-4 py-3">Canary / Witness</th>
                <th className="px-4 py-3">RTT</th>
                <th className="px-4 py-3">Correctness</th>
                <th className="px-4 py-3">Geo</th>
                <th className="px-5 py-3 text-right">Yuma Weight</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#111113]/8">
              {telemetry && telemetry.miners.length === 0 ? (
                <tr>
                  <td colSpan={9} className="px-5 py-6 text-center text-[13px] text-[#111113]/65">
                    {executionMode === "strict_disabled"
                      ? "Zero rows displayed: gateway returned HTTP 503 (synthetic fallback disabled without persisted validator state)."
                      : "No miner telemetry rows recorded yet for this epoch."}
                  </td>
                </tr>
              ) : (
                (telemetry?.miners ?? []).map((row) => {
                  const tierStr = String(row.asnTier ?? "unobserved").trim() || "unobserved";
                  const isUnobserved = tierStr === "unobserved" || tierStr === "unknown";
                  const isDatacenter = tierStr === "datacenter";
                  const isSlashed =
                    row.canaryPassed === false ||
                    row.hardGatePassed === false ||
                    row.statusClass === "canary_slashed";
                  const isSybil =
                    row.sybilFactor !== null &&
                    row.sybilFactor !== undefined &&
                    Number.isFinite(row.sybilFactor) &&
                    row.sybilFactor < 1.0;
                  const witness = row.networkWitness ?? null;
                  const isExpanded = Boolean(expandedUids[row.uid]);

                  return (
                    <React.Fragment key={row.uid}>
                      <tr
                        className={`transition-colors hover:bg-[#FAF7F2]/80 ${
                          isSlashed ? "bg-red-50/45" : ""
                        }`}
                      >
                        <td className="px-5 py-3.5">
                          <div className="flex items-center gap-2.5">
                            <span className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-md bg-[#111113] font-mono text-[11px] font-bold text-[#FAF7F2]">
                              {row.uid}
                            </span>
                            <div>
                              <div className="font-mono text-[12.5px] font-semibold text-[#111113]">
                                {row.label || "--"}
                              </div>
                              <div className="font-mono text-[11px] text-[#111113]/55">
                                prefix: {row.ipPrefixHash || "--"}
                              </div>
                            </div>
                          </div>
                        </td>

                        <td className="px-4 py-3.5">
                          <div className="font-mono text-[12px] font-semibold text-[#111113]">
                            {row.region || "--"}
                          </div>
                          <span
                            className={`mt-1 inline-block rounded-full px-2 py-0.5 font-mono text-[10.5px] font-semibold ${
                              isUnobserved
                                ? "border border-dashed border-[#111113]/25 bg-[#FAF7F2] text-[#111113]/60"
                                : isDatacenter
                                ? "border border-[#111113]/20 bg-[#FAF7F2] text-[#111113]/75"
                                : "bg-[#FF8A3D]/25 text-[#111113]"
                            }`}
                          >
                            {isUnobserved
                              ? "unobserved"
                              : `${formatNullableFixed(row.tierMultiplier, 2)}x ${tierStr}`}
                          </span>
                        </td>

                        <td className="px-4 py-3.5">
                          {row.hardGatePassed === true ? (
                            <span className="inline-flex items-center gap-1 rounded-full bg-emerald-100/80 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-emerald-900">
                              PASS
                            </span>
                          ) : row.hardGatePassed === false ? (
                            <span className="inline-flex items-center gap-1 rounded-full bg-red-100 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-red-900">
                              FAIL
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 rounded-full border border-dashed border-[#111113]/25 bg-[#FAF7F2] px-2.5 py-0.5 font-mono text-[11px] font-semibold text-[#111113]/65">
                              Unobserved
                            </span>
                          )}
                          <div className="mt-1 text-[11.5px] text-[#111113]/65">
                            {row.hardGateReason || "--"}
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
                            {row.sybilFactor !== null &&
                            row.sybilFactor !== undefined &&
                            Number.isFinite(row.sybilFactor)
                              ? `${row.sybilFactor.toFixed(2)}x`
                              : "--"}
                          </span>
                        </td>

                        <td className="px-4 py-3.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            {row.canaryPassed === true ? (
                              <span className="font-mono text-[12px] font-medium text-emerald-800">
                                Witness OK
                              </span>
                            ) : row.canaryPassed === false ? (
                              <span className="inline-flex items-center gap-1 rounded-full bg-[#111113] px-2.5 py-0.5 font-mono text-[11px] font-semibold text-[#FF8A3D]">
                                <ShieldOff className="h-3 w-3" />
                                Slashed
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 rounded-full border border-dashed border-[#111113]/25 bg-[#FAF7F2] px-2.5 py-0.5 font-mono text-[11px] font-semibold text-[#111113]/65">
                                Unobserved
                              </span>
                            )}

                            <button
                              type="button"
                              onClick={() => toggleExpandedUid(row.uid)}
                              aria-expanded={isExpanded}
                              className="inline-flex cursor-pointer items-center gap-1 rounded-full border border-[#111113]/18 bg-white px-2 py-0.5 font-mono text-[10px] font-semibold text-[#111113] transition-colors hover:border-[#F97316]"
                            >
                              <span>Witness</span>
                              {isExpanded ? (
                                <ChevronUp className="h-3 w-3 text-[#F97316]" />
                              ) : (
                                <ChevronDown className="h-3 w-3 text-[#111113]/65" />
                              )}
                            </button>
                          </div>

                          {witness && (
                            <div className="mt-1 flex flex-wrap items-center gap-1">
                              <span
                                className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold ${
                                  witness.egressVerifiedSigned
                                    ? "border border-emerald-700/25 bg-emerald-50 text-emerald-900"
                                    : "border border-[#111113]/15 bg-[#FAF7F2] text-[#111113]/75"
                                }`}
                              >
                                {witness.egressVerifiedSigned && (
                                  <ShieldCheck className="h-3 w-3 text-emerald-700" />
                                )}
                                {formatWitnessBasisLabel(witness)}
                              </span>
                            </div>
                          )}
                        </td>

                        <td className="px-4 py-3.5 font-mono text-[12px] text-[#111113]/75">
                          {formatLatencyMs(row.latencyMs)}
                        </td>

                        <td className="px-4 py-3.5 font-mono text-[12px] text-[#111113]/75">
                          {formatNullableFixed(row.correctness, 2)}
                        </td>

                        <td className="px-4 py-3.5 font-mono text-[12px] text-[#111113]/75">
                          {formatNullableFixed(row.geoScore, 2)}
                        </td>

                        <td className="px-5 py-3.5 text-right font-mono text-[13px] font-bold">
                          <span className={isSlashed ? "text-red-700" : "text-[#111113]"}>
                            {formatNullableFixed(row.yumaWeight, 6)}
                          </span>
                        </td>
                      </tr>

                      {/* Expandable NetworkWitness provenance drawer */}
                      {isExpanded && (
                        <tr className="bg-[#F7F4EE]/90">
                          <td colSpan={9} className="px-5 py-4 sm:px-6">
                            {witness ? (
                              <div>
                                <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5">
                                  <span className="font-mono text-[11px] font-bold tracking-wider text-[#111113]/70 uppercase">
                                    UID {row.uid} Network Witness &amp; Egress Provenance
                                  </span>
                                  <span
                                    className={`rounded-full px-2.5 py-0.5 font-mono text-[10.5px] font-semibold ${
                                      witness.egressVerifiedSigned
                                        ? "bg-emerald-100 text-emerald-950"
                                        : "border border-[#111113]/15 bg-white text-[#111113]/80"
                                    }`}
                                  >
                                    Signed Attestation: {witness.egressVerifiedSigned ? "YES" : "NO"}
                                  </span>
                                </div>

                                <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
                                  <div className="rounded-xl border border-[#111113]/10 bg-white px-3 py-2">
                                    <div className="text-[10.5px] font-semibold text-[#111113]/55 uppercase">
                                      Axon Observed IP
                                    </div>
                                    <div className="mt-0.5 font-mono text-[12px] text-[#111113]">
                                      {witness.axonObservedIp ?? "unobserved"}
                                    </div>
                                  </div>

                                  <div className="rounded-xl border border-[#111113]/10 bg-white px-3 py-2">
                                    <div className="text-[10.5px] font-semibold text-[#111113]/55 uppercase">
                                      External Witness Egress IP
                                    </div>
                                    <div className="mt-0.5 font-mono text-[12px] text-[#111113]">
                                      {witness.externalWitnessEgressIp ?? "unobserved"}
                                    </div>
                                  </div>

                                  <div className="rounded-xl border border-[#111113]/10 bg-white px-3 py-2">
                                    <div className="text-[10.5px] font-semibold text-[#111113]/55 uppercase">
                                      Binding Basis / Axon Match
                                    </div>
                                    <div className="mt-0.5 font-mono text-[12px] text-[#111113]">
                                      {witness.egressBindingBasis ?? "unobserved"} | Match:{" "}
                                      {witness.axonMatchesEgress === null
                                        ? "unobserved"
                                        : witness.axonMatchesEgress
                                        ? "YES"
                                        : "MISMATCH"}
                                    </div>
                                  </div>

                                  <div className="rounded-xl border border-[#111113]/10 bg-white px-3 py-2">
                                    <div className="text-[10.5px] font-semibold text-[#111113]/55 uppercase">
                                      Resolved Target IP
                                    </div>
                                    <div className="mt-0.5 font-mono text-[12px] text-[#111113]">
                                      {witness.resolvedTargetIp ?? "unobserved"}
                                    </div>
                                  </div>

                                  <div className="rounded-xl border border-[#111113]/10 bg-white px-3 py-2">
                                    <div className="text-[10.5px] font-semibold text-[#111113]/55 uppercase">
                                      DNS Answers
                                    </div>
                                    <div
                                      className="mt-0.5 truncate font-mono text-[12px] text-[#111113]"
                                      title={witness.dnsAnswers.join(", ")}
                                    >
                                      {witness.dnsAnswers.length > 0
                                        ? witness.dnsAnswers.join(", ")
                                        : "unobserved"}
                                    </div>
                                  </div>

                                  <div className="rounded-xl border border-[#111113]/10 bg-white px-3 py-2">
                                    <div className="text-[10.5px] font-semibold text-[#111113]/55 uppercase">
                                      TLS Cert SHA-256
                                    </div>
                                    <div
                                      className="mt-0.5 truncate font-mono text-[12px] text-[#111113]"
                                      title={witness.tlsCertSha256 ?? undefined}
                                    >
                                      {witness.tlsCertSha256 ?? "none (plain HTTP or unobserved)"}
                                    </div>
                                  </div>

                                  <div className="rounded-xl border border-[#111113]/10 bg-white px-3 py-2 sm:col-span-2">
                                    <div className="text-[10.5px] font-semibold text-[#111113]/55 uppercase">
                                      Probe Timestamp UTC
                                    </div>
                                    <div className="mt-0.5 font-mono text-[12px] text-[#111113]">
                                      {witness.probeTimestampUtc ?? "unobserved"}
                                    </div>
                                  </div>

                                  <div className="rounded-xl border border-[#111113]/10 bg-white px-3 py-2">
                                    <div className="text-[10.5px] font-semibold text-[#111113]/55 uppercase">
                                      Sandbox Runtime Mode
                                    </div>
                                    <div className="mt-0.5 font-mono text-[12px] text-[#111113]">
                                      {witness.sandboxMode ?? "unobserved"}
                                    </div>
                                  </div>
                                </div>
                              </div>
                            ) : (
                              <div className="font-mono text-[12px] text-[#111113]/70">
                                No network_witness record attached to UID {row.uid} in current{" "}
                                {executionMode} snapshot. Run live validator challenges to populate
                                probe-time DNS/IP/TLS/sandbox witness provenance.
                              </div>
                            )}
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Live Threat Feed Strip */}
      <div className="mt-6 rounded-3xl border border-[#111113]/12 bg-white/85 p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Sparkles className="h-4 w-4 text-[#F97316]" />
            <h3 className="text-[15px] font-bold tracking-tight text-[#111113]">
              Verified Cloaked Threat Feed
            </h3>
            <span className="font-mono text-[11px] text-[#111113]/60">
              GET /v1/feed (
              {feed?.isStrictDisabled
                ? "Strict Policy"
                : feed?.isOfflineFallback
                ? "API Offline (Local Sample)"
                : feed?.mode === "subnet"
                ? "Validator Consensus"
                : allFeedItems.length === 0
                ? "SQLite Gateway (0 live items)"
                : feed?.mode === "canary"
                ? "SQLite Gateway"
                : "Simulated Items"}
              )
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex flex-wrap items-center gap-1.5">
              {FEED_REGION_FILTERS.map((regFilter) => {
                const active = selectedFeedRegion === regFilter;
                return (
                  <button
                    key={regFilter}
                    type="button"
                    onClick={() => setSelectedFeedRegion(regFilter)}
                    className={`cursor-pointer rounded-full border px-2.5 py-1 font-mono text-[11px] font-semibold transition-colors ${
                      active
                        ? "border-[#111113] bg-[#111113] text-[#FAF7F2]"
                        : "border-[#111113]/15 bg-[#FAF7F2] text-[#111113]/80 hover:border-[#F97316]"
                    }`}
                  >
                    {regFilter === "ALL" ? "All" : regFilter}
                  </button>
                );
              })}
            </div>

            <button
              type="button"
              onClick={handleExportFeedJson}
              disabled={filteredFeedItems.length === 0}
              className="inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-[#111113]/20 bg-white px-3 py-1 text-[12px] font-semibold text-[#111113] transition-colors hover:border-[#F97316] disabled:cursor-not-allowed disabled:opacity-45"
            >
              <Download className="h-3.5 w-3.5 text-[#F97316]" />
              <span>Export JSON Feed</span>
            </button>
          </div>
        </div>

        {filteredFeedItems.length === 0 ? (
          <div className="mt-4 rounded-2xl border border-dashed border-[#111113]/15 bg-[#FAF7F2] p-5 text-[13px] text-[#111113]/70">
            {allFeedItems.length === 0 ? (
              <>
                No live cloaked threats recorded yet in <span className="font-mono">/v1/feed</span>.
                Run a live scan above with <span className="font-mono">Live HTTP Probe</span>{" "}
                enabled against a canary kit to populate verified detections.
              </>
            ) : (
              <>
                Zero feed entries match region filter{" "}
                <span className="font-mono font-semibold text-[#111113]">{selectedFeedRegion}</span>.
                Switch back to <span className="font-mono font-semibold">All</span> or probe a target
                in {selectedFeedRegion}.
              </>
            )}
          </div>
        ) : (
          <div className="mt-4 grid gap-3 md:grid-cols-3">
            {filteredFeedItems.map((item) => {
              const targetToInspect = item.sanitizedUrl || item.domain;
              return (
                <div
                  key={item.id}
                  className="flex flex-col justify-between rounded-2xl border border-[#111113]/10 bg-[#FAF7F2] p-4 transition-colors hover:border-[#F97316]/60"
                >
                  <div>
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
                    <div
                      className="mt-2.5 truncate font-mono text-[13px] font-semibold text-[#111113]"
                      title={targetToInspect}
                    >
                      {item.domain}
                    </div>
                    <div className="mt-1 truncate font-mono text-[11.5px] text-[#C2410C]">
                      {item.primarySelector}
                    </div>
                  </div>

                  <div>
                    <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-[#111113]/8 pt-2.5 font-mono text-[11px] text-[#111113]/70">
                      <span>Delta {formatNullableFixed(item.cloakingDelta, 2)}</span>
                      <span>
                        {item.distinctSlash24 !== null
                          ? `${item.distinctSlash24} /24 proofs`
                          : item.scanCount !== null
                          ? `${item.scanCount} ${item.scanCount === 1 ? "scan" : "scans"}`
                          : "--"}
                      </span>
                      <span
                        className="max-w-[110px] truncate"
                        title={item.fullEvidenceHash ?? item.evidenceHash}
                      >
                        {item.evidenceHash || "--"}
                      </span>
                    </div>

                    <button
                      type="button"
                      onClick={() => onInspectThreat?.(targetToInspect, item.targetRegion)}
                      className="mt-3 inline-flex w-full cursor-pointer items-center justify-center gap-1.5 rounded-xl border border-[#111113]/15 bg-white px-3 py-1.5 text-[12px] font-semibold text-[#111113] transition-colors hover:border-[#F97316] hover:bg-[#FFF8F1]"
                    >
                      <span>Inspect in Diff</span>
                      <ArrowUpRight className="h-3.5 w-3.5 text-[#F97316]" />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </section>
  );
}
