"use client";

import React, { useCallback, useMemo, useRef, useState } from "react";
import { motion, useReducedMotion } from "framer-motion";
import { SfPlayIcon, SfRefreshIcon, SfSimulatorSlidersIcon } from "@/components/AppleIcons";
import {
  QUALITY_EMISSION_TARGET,
  RESERVE_BURN_UID,
  SIMULATOR_PRESETS,
  type SimAsnTier,
  applyReserveBurn,
  buildScenarioCohort,
  computeCohortMirror,
} from "@/lib/yuma-mirror";
import { type LiveSimulation, postSimulate } from "@/lib/simulate";
import { resolveEngineRuntime } from "@/lib/vantage-data";
import { VantageSelect } from "@/components/VantageSelect";

export function YumaSimulatorPanel({ embedded = false }: { embedded?: boolean }) {
  const [presetId, setPresetId] = useState<string | null>(null);
  const [sybilClones, setSybilClones] = useState(SIMULATOR_PRESETS[0].sybilClones);
  const [subjectTier, setSubjectTier] = useState<SimAsnTier>(SIMULATOR_PRESETS[0].subjectTier);
  const [canaryPassed, setCanaryPassed] = useState(SIMULATOR_PRESETS[0].subjectCanaryPassed);
  const [wafBlocked, setWafBlocked] = useState(SIMULATOR_PRESETS[0].subjectWafBlocked);
  const [latencyMs, setLatencyMs] = useState(SIMULATOR_PRESETS[0].subjectLatencyMs);
  const [geoScore, setGeoScore] = useState(SIMULATOR_PRESETS[0].subjectGeoScore);

  const [hasSimulated, setHasSimulated] = useState(false);
  const [liveSim, setLiveSim] = useState<LiveSimulation | null>(null);
  const [simLoading, setSimLoading] = useState(false);
  const abortRef = useRef<AbortController | null>(null);
  const reduced = Boolean(useReducedMotion());

  const cohort = useMemo(
    () =>
      buildScenarioCohort({
        sybilClones,
        subjectTier,
        subjectCanaryPassed: canaryPassed,
        subjectWafBlocked: wafBlocked,
        subjectLatencyMs: latencyMs,
        subjectGeoScore: geoScore,
      }),
    [sybilClones, subjectTier, canaryPassed, wafBlocked, latencyMs, geoScore],
  );

  const mirrorResults = useMemo(() => computeCohortMirror(cohort), [cohort]);
  // Quality-floored reserve burn over the mirror's epoch scores (first epoch: EMA = raw score).
  const reserveBurn = useMemo(() => {
    const ema: Record<number, number> = { [RESERVE_BURN_UID]: 0 };
    for (const row of mirrorResults) ema[row.uid] = row.rawScore;
    return applyReserveBurn(ema, {
      burnUid: RESERVE_BURN_UID,
      anyHardGatePass: mirrorResults.some((row) => row.hardGatePassed),
    });
  }, [mirrorResults]);

  const executeSimulation = useCallback(
    (params: {
      sybilClones: number;
      subjectTier: SimAsnTier;
      canaryPassed: boolean;
      wafBlocked: boolean;
      latencyMs: number;
      geoScore: number;
    }) => {
      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;
      setHasSimulated(true);
      setSimLoading(true);
      const nextCohort = buildScenarioCohort({
        sybilClones: params.sybilClones,
        subjectTier: params.subjectTier,
        subjectCanaryPassed: params.canaryPassed,
        subjectWafBlocked: params.wafBlocked,
        subjectLatencyMs: params.latencyMs,
        subjectGeoScore: params.geoScore,
      });
      const body = {
        miners: nextCohort.map((m) => ({
          uid: m.uid,
          label: m.label,
          region: m.region,
          asn_tier: m.asnTier,
          ip_prefix_hash: m.ipPrefixHash,
          dom_hash: m.domHash,
          correctness: m.correctness,
          geo_score: m.geoScore,
          discovery_novelty: m.discoveryNovelty,
          evidence_quality: m.evidenceQuality,
          latency_ms: m.latencyMs,
          max_latency_ms: m.maxLatencyMs,
          evidence_valid: m.evidenceValid,
          canary_passed: m.canaryPassed,
          status_class: m.statusClass,
        })),
      };
      const orderedUids = nextCohort.map((m) => m.uid);
      void postSimulate(body, orderedUids, controller.signal)
        .then((parsed) => {
          if (!controller.signal.aborted) {
            setLiveSim(parsed);
          }
        })
        .catch(() => {
          if (!controller.signal.aborted) {
            setLiveSim(null);
          }
        })
        .finally(() => {
          if (!controller.signal.aborted) {
            setSimLoading(false);
          }
        });
    },
    [],
  );

  function applyPreset(id: string) {
    const preset = SIMULATOR_PRESETS.find((p) => p.id === id);
    if (!preset) return;
    setPresetId(preset.id);
    setSybilClones(preset.sybilClones);
    setSubjectTier(preset.subjectTier);
    setCanaryPassed(preset.subjectCanaryPassed);
    setWafBlocked(preset.subjectWafBlocked);
    setLatencyMs(preset.subjectLatencyMs);
    setGeoScore(preset.subjectGeoScore);
    executeSimulation({
      sybilClones: preset.sybilClones,
      subjectTier: preset.subjectTier,
      canaryPassed: preset.subjectCanaryPassed,
      wafBlocked: preset.subjectWafBlocked,
      latencyMs: preset.subjectLatencyMs,
      geoScore: preset.subjectGeoScore,
    });
  }

  function handleRunSimulation() {
    executeSimulation({
      sybilClones,
      subjectTier,
      canaryPassed,
      wafBlocked,
      latencyMs,
      geoScore,
    });
  }

  const activePreset = SIMULATOR_PRESETS.find((p) => p.id === presetId) ?? null;

  const mergedRows = useMemo(() => {
    return mirrorResults.map((row) => {
      const liveWeight = liveSim?.weights[row.uid];
      const liveU16 = liveSim?.u16[row.uid];
      const liveHardGate = liveSim?.hardGatePassed[row.uid];
      const liveSybil = liveSim?.sybilFactors[row.uid];
      const effectiveHardGatePassed =
        liveHardGate !== undefined ? liveHardGate : row.hardGatePassed;
      const effectiveSybilFactor = liveSybil !== undefined ? liveSybil : row.sybilFactor;
      const effectiveHardGateReason =
        liveHardGate !== undefined
          ? !liveHardGate
            ? row.hardGatePassed
              ? "Hard gate failed (/v1/simulate)"
              : row.hardGateReason
            : effectiveSybilFactor < 1
              ? `Shared /24 (${effectiveSybilFactor.toFixed(2)}x)`
              : row.statusClass === "waf_blocked"
                ? "WAF partial (0.30x)"
                : row.tierMultiplier < 1
                  ? `${row.tierMultiplier.toFixed(2)}x datacenter cap`
                  : "All 4 gates passed"
          : row.hardGateReason;
      return {
        ...row,
        effectiveWeight: liveWeight !== undefined ? liveWeight : row.yumaWeight,
        effectiveU16: liveU16 !== undefined ? liveU16 : row.u16Weight,
        effectiveHardGatePassed,
        effectiveSybilFactor,
        effectiveHardGateReason,
      };
    });
  }, [mirrorResults, liveSim]);

  const u16Sum =
    liveSim?.u16Sum ?? mergedRows.reduce((acc, r) => acc + r.effectiveU16, 0);

  const simRuntime = resolveEngineRuntime(liveSim?.engine);
  const engineAttribution = !hasSimulated
    ? "Standby"
    : liveSim
      ? simRuntime.isRust || simRuntime.isPython
        ? `${simRuntime.label} (/v1/simulate)`
        : "Live Gateway (/v1/simulate)"
      : "Local Math Mirror";

  const subjectRow = mergedRows.find((r) => r.isSubject);
  const outcomeSummary = !subjectRow
    ? activePreset?.summary ?? "Adjust parameters or choose a Quick Sample scenario and click Run Simulation."
    : !subjectRow.effectiveHardGatePassed
      ? `What happens: Subject node is slashed to 0% (${subjectRow.effectiveHardGateReason}) so spoofed or failed probes earn zero rewards.`
      : subjectRow.effectiveSybilFactor < 1
        ? `What happens: Running ${sybilClones} clones in one /24 subnet splits each node's reward by 1/${sybilClones} (${subjectRow.effectiveSybilFactor.toFixed(2)}x), wiping out Sybil profits.`
        : subjectRow.tierMultiplier < 1
          ? `What happens: Datacenter / VPS nodes are capped at 0.25x (${(subjectRow.effectiveWeight * 100).toFixed(1)}% weight) so real home nodes earn the lion's share.`
          : wafBlocked
            ? `What happens: WAF challenge pages get 0.30x partial credit (${(subjectRow.effectiveWeight * 100).toFixed(1)}% weight) instead of a false penalty or full payout.`
            : `What happens: Honest residential nodes pass all 4 hard gates and earn full 1.00x reward weight (${(subjectRow.effectiveWeight * 100).toFixed(1)}%).`;

  return (
    <section
      id="simulator"
      className={embedded ? "scroll-mt-24 pb-8" : "scroll-mt-24 pb-16"}
    >
      <div className="mx-auto max-w-[1240px] px-4 md:px-6">
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 lg:items-start lg:gap-7">
          {/* Left Column: Controls & Scenarios */}
          <div className="min-w-0 lg:col-span-5">
            <h1 className="text-[22px] leading-[1.15] font-medium tracking-[-0.025em] text-fg sm:text-[30px]">
              Stress-test Yuma CRv3 weight math live
            </h1>
            <p className="mt-1.5 text-[13px] leading-relaxed text-muted sm:text-[14px]">
              {activePreset
                ? activePreset.summary
                : "Select a Quick Sample scenario below or adjust adversary parameters and click Run Simulation."}
            </p>

            {/* 4 Scenario Presets */}
            <div className="mt-4 grid grid-cols-2 gap-2">
              {SIMULATOR_PRESETS.map((preset) => {
                const active = presetId === preset.id;
                return (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => applyPreset(preset.id)}
                    aria-pressed={active}
                    className={`min-w-0 rounded-inner border px-3 py-2.5 text-left transition-colors ${
                      active
                        ? "border-white/25 bg-card-grad text-fg shadow-soft"
                        : "border-white/[.07] bg-inset text-muted hover:border-white/[.14] hover:text-fg"
                    }`}
                  >
                    <div className="truncate text-[12.5px] font-medium sm:text-[13px]">
                      {preset.label}
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[10.5px] text-dim sm:text-[11px]">
                      {preset.tag}
                    </div>
                  </button>
                );
              })}
            </div>

            {/* Interactive Controls */}
            <div className="lab-card mt-4 sm:mt-5">
              <div className="lab-body">
                <div className="lab-inner space-y-4">
                  <div className="flex items-center gap-2 text-[13px] font-medium text-fg">
                    <SfSimulatorSlidersIcon className="size-4 shrink-0 text-green" aria-hidden="true" />
                    <span>Adversary Parameters (Subject UID #5+)</span>
                  </div>

                  <div>
                    <div className="flex flex-wrap items-center justify-between gap-1 text-[12px]">
                      <label htmlFor="sim-clones" className="text-muted">
                        Shared /24 Sybil clones
                      </label>
                      <span className="font-mono font-medium text-fg tabular-nums">
                        {sybilClones} UID{sybilClones > 1 ? "s" : ""} (1/{sybilClones} ={" "}
                        {(1 / sybilClones).toFixed(2)}x)
                      </span>
                    </div>
                    <input
                      id="sim-clones"
                      type="range"
                      min={1}
                      max={5}
                      step={1}
                      value={sybilClones}
                      onChange={(e) => {
                        setPresetId("custom");
                        setSybilClones(Number(e.target.value));
                      }}
                      className="mt-2 h-6 w-full cursor-pointer accent-[#4ade80]"
                    />
                  </div>

                  <div>
                    <div className="flex flex-wrap items-center justify-between gap-1 text-[12px]">
                      <label htmlFor="sim-latency" className="text-muted">
                        Subject probe latency
                      </label>
                      <span className="font-mono font-medium text-fg tabular-nums">
                        {latencyMs} ms (floor 800 ms)
                      </span>
                    </div>
                    <input
                      id="sim-latency"
                      type="range"
                      min={150}
                      max={6000}
                      step={50}
                      value={latencyMs}
                      onChange={(e) => {
                        setPresetId("custom");
                        setLatencyMs(Number(e.target.value));
                      }}
                      className="mt-2 h-6 w-full cursor-pointer accent-[#4ade80]"
                    />
                  </div>

                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-[1.45fr_1fr_1fr]">
                    <VantageSelect
                      ariaLabel="Subject ASN tier"
                      value={subjectTier}
                      onChange={(val) => {
                        setPresetId("custom");
                        setSubjectTier(val as SimAsnTier);
                      }}
                      triggerClassName="min-h-[46px] h-[46px] rounded-tile bg-field px-3 text-[16px] sm:min-h-[42px] sm:h-[42px] sm:px-2.5 sm:text-[12px]"
                      options={[
                        { value: "residential", label: "residential (1.0x)" },
                        { value: "mobile", label: "mobile (1.0x)" },
                        { value: "datacenter", label: "datacenter (0.25x)" },
                      ]}
                    />

                    <div className="grid grid-cols-2 gap-2 sm:contents">
                      <button
                        type="button"
                        onClick={() => {
                          setPresetId("custom");
                          setCanaryPassed((prev) => !prev);
                        }}
                        aria-pressed={!canaryPassed}
                        className={`min-h-[46px] rounded-tile border px-2.5 font-mono text-[12px] font-medium transition-colors sm:min-h-[42px] ${
                          canaryPassed
                            ? "border-white/[.08] bg-field text-fg hover:bg-hover"
                            : "border-red/50 bg-[#2a1719] text-red"
                        }`}
                      >
                        Canary: {canaryPassed ? "PASS" : "SLASH 0"}
                      </button>

                      <button
                        type="button"
                        onClick={() => {
                          setPresetId("custom");
                          setWafBlocked((prev) => !prev);
                        }}
                        aria-pressed={wafBlocked}
                        className={`min-h-[46px] rounded-tile border px-2.5 font-mono text-[12px] font-medium transition-colors sm:min-h-[42px] ${
                          wafBlocked
                            ? "border-yellow/45 bg-yellow/[.1] text-yellow"
                            : "border-white/[.08] bg-field text-fg hover:bg-hover"
                        }`}
                      >
                        WAF: {wafBlocked ? "0.30x" : "200 OK"}
                      </button>
                    </div>
                  </div>

                  <button
                    type="button"
                    data-testid="run-yuma-simulation-btn"
                    onClick={handleRunSimulation}
                    disabled={simLoading}
                    className="inline-flex h-11 w-full items-center justify-center gap-2 rounded-full bg-mint px-5 text-[13.5px] font-medium text-primary-fg shadow-[0_10px_30px_-8px_rgba(134,239,172,.4)] transition-colors hover:bg-[#a7f3c4] disabled:opacity-60"
                  >
                    {simLoading ? (
                      <SfRefreshIcon className="size-4 spin-slow" aria-hidden="true" />
                    ) : (
                      <SfPlayIcon className="size-3.5" aria-hidden="true" />
                    )}
                    <span>{simLoading ? "Simulating..." : "Run Simulation"}</span>
                  </button>
                </div>
              </div>
            </div>
          </div>

          {/* Right Column: Weight Distribution Card */}
          <div className="min-w-0 max-w-full lg:col-span-7">
            <div className="min-w-0 max-w-full overflow-hidden rounded-card border border-white/[.08] bg-card-grad p-4 shadow-soft sm:p-6">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[.07] pb-4">
                <div className="min-w-0">
                  <h2 className="text-[17px] font-medium tracking-tight text-fg sm:text-[18px]">
                    Normalized Epoch Weight Distribution
                  </h2>
                  <div className="mt-1 font-mono text-[12px] text-dim tabular-nums">
                    u16_sum: {hasSimulated ? u16Sum : "--"} · sharpening: ^2
                  </div>
                </div>
                <span
                  data-testid="simulator-engine-badge"
                  className={`hdr-pill sm font-mono ${hasSimulated && liveSim ? "go" : ""}`}
                >
                  {simLoading ? "Syncing /v1/simulate..." : engineAttribution}
                </span>
              </div>

              {!hasSimulated ? (
                <div
                  data-testid="simulator-empty-state"
                  className="mt-5 rounded-inner border border-dashed border-white/[.12] bg-[#0b0b0d] px-5 py-12 text-center"
                >
                  <div className="text-[14.5px] font-medium text-fg">
                    Select a Quick Sample scenario or adjust parameters and click Run Simulation
                  </div>
                  <p className="mx-auto mt-1.5 max-w-md text-[12.5px] leading-relaxed text-dim">
                    Compare how 1/k shared /24 Sybil decay, 0.25x datacenter caps, WAF partial
                    credit, and rotating canary slashing shape normalized u16 epoch weights.
                  </p>
                </div>
              ) : (
                <>
                  <div className="mt-4 min-w-0 max-w-full overflow-hidden rounded-inner border border-white/[.08] bg-[#131315] px-3.5 py-2.5 text-[12.5px] leading-relaxed text-fg/90 break-words [overflow-wrap:anywhere]">
                    {outcomeSummary}
                  </div>
                  <div
                    data-testid="simulator-reserve-burn"
                    className="mt-2 min-w-0 max-w-full overflow-hidden rounded-inner border border-white/[.08] bg-[#0b0b0d] px-3.5 py-2 text-[12px] leading-relaxed text-muted break-words [overflow-wrap:anywhere]"
                  >
                    Reserve burn to UID {RESERVE_BURN_UID}:{" "}
                    <span className="font-mono text-fg">{(reserveBurn.reserveBurnShare * 100).toFixed(2)}%</span>{" "}
                    of epoch weight (miner pool {(reserveBurn.minerShare * 100).toFixed(2)}%, top score{" "}
                    {reserveBurn.topMinerScore.toFixed(3)} vs quality target {QUALITY_EMISSION_TARGET.toFixed(2)}).
                    {reserveBurn.triggered
                      ? " Mediocre or unverified miners cannot be normalized up to 100% of emissions."
                      : " Full-quality miners keep the whole miner pool."}
                  </div>

                  <div className="mt-4 space-y-3 sm:mt-5 sm:space-y-4">
                    {mergedRows.map((row) => {
                      const pct = Math.max(0, Math.min(100, row.effectiveWeight * 100));
                      const isPenalized =
                        row.isSubject &&
                        (!row.effectiveHardGatePassed ||
                          row.effectiveSybilFactor < 1 ||
                          row.tierMultiplier < 1 ||
                          row.statusClass === "waf_blocked");
                      const barColor = !row.effectiveHardGatePassed
                        ? "bg-red"
                        : isPenalized
                          ? "bg-yellow"
                          : "bg-green";
                      return (
                        <div key={row.uid} className="min-w-0 rounded-inner border border-white/[.06] bg-[#0b0b0d] p-3.5">
                          <div className="flex flex-wrap items-baseline justify-between gap-2 text-[12px]">
                            <div className="flex min-w-0 items-center gap-2 font-mono">
                              <span className="font-semibold text-fg tabular-nums">UID #{row.uid}</span>
                              <span className="truncate text-fg">{row.label}</span>
                              <span className="text-dim">({row.region})</span>
                            </div>
                            <div className="flex shrink-0 items-center gap-3 font-mono tabular-nums">
                              <span className="text-dim">u16 {row.effectiveU16}</span>
                              <span className="w-[58px] text-right font-semibold text-fg">
                                {pct.toFixed(2)}%
                              </span>
                            </div>
                          </div>

                          <div className="mt-2 h-2 w-full overflow-hidden rounded-full bg-raised">
                            <motion.div
                              className={`h-full rounded-full ${barColor}`}
                              initial={reduced ? false : { width: 0 }}
                              animate={{ width: `${pct}%` }}
                              transition={
                                reduced
                                  ? { duration: 0 }
                                  : { type: "spring", stiffness: 260, damping: 28 }
                              }
                            />
                          </div>

                          <div className="mt-2 flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-dim">
                            <span>
                              <span
                                className={
                                  row.effectiveHardGatePassed
                                    ? "font-medium text-green"
                                    : "font-medium text-red"
                                }
                              >
                                {row.effectiveHardGatePassed ? "GATE PASS" : "GATE FAIL"}
                              </span>
                              {" · "}
                              {row.effectiveHardGateReason}
                            </span>
                            <span>
                              tier {row.tierMultiplier.toFixed(2)}x · sybil{" "}
                              {row.effectiveSybilFactor.toFixed(2)}x
                            </span>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </>
              )}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
