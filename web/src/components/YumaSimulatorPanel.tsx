"use client";

import React, { useEffect, useMemo, useState } from "react";
import { motion, useReducedMotion } from "framer-motion";
import { SlidersHorizontal } from "lucide-react";
import {
  SIMULATOR_PRESETS,
  type SimAsnTier,
  buildScenarioCohort,
  computeCohortMirror,
} from "@/lib/yuma-mirror";
import { type LiveSimulation, postSimulate } from "@/lib/simulate";

export function YumaSimulatorPanel({ embedded = false }: { embedded?: boolean }) {
  const [presetId, setPresetId] = useState(SIMULATOR_PRESETS[0].id);
  const [sybilClones, setSybilClones] = useState(SIMULATOR_PRESETS[0].sybilClones);
  const [subjectTier, setSubjectTier] = useState<SimAsnTier>(SIMULATOR_PRESETS[0].subjectTier);
  const [canaryPassed, setCanaryPassed] = useState(SIMULATOR_PRESETS[0].subjectCanaryPassed);
  const [wafBlocked, setWafBlocked] = useState(SIMULATOR_PRESETS[0].subjectWafBlocked);
  const [latencyMs, setLatencyMs] = useState(SIMULATOR_PRESETS[0].subjectLatencyMs);
  const [geoScore, setGeoScore] = useState(SIMULATOR_PRESETS[0].subjectGeoScore);

  const [liveSim, setLiveSim] = useState<LiveSimulation | null>(null);
  const [simLoading, setSimLoading] = useState(false);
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

  useEffect(() => {
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      setSimLoading(true);
      const body = {
        miners: cohort.map((m) => ({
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
      const orderedUids = cohort.map((m) => m.uid);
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
    }, 120);

    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [cohort]);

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
  }

  const activePreset = SIMULATOR_PRESETS.find((p) => p.id === presetId) ?? SIMULATOR_PRESETS[0];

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

  const engineAttribution = liveSim
    ? liveSim.engine === "vantage-rs"
      ? "Live Rust Engine (vantage-rs)"
      : "Live Gateway Engine (/v1/simulate)"
    : "Local Math Mirror";

  return (
    <section
      id="simulator"
      className={embedded ? "scroll-mt-24 pb-12 sm:pb-14" : "scroll-mt-24 pb-20 sm:pb-24"}
    >
      <div className="mx-auto max-w-[1440px] px-5 sm:px-8 lg:px-10">
        <div className="grid grid-cols-1 gap-7 lg:grid-cols-12 lg:items-start">
          {/* Left Column: Controls & Scenarios */}
          <div className="min-w-0 lg:col-span-5">
            <h2 className="text-[22px] leading-[1.15] font-bold tracking-[-0.02em] text-foreground sm:text-[26px]">
              Stress-test Yuma CRv3 weight math live
            </h2>
            <p className="mt-2 text-[14px] leading-[1.6] text-muted-foreground">
              {activePreset.summary}
            </p>

            {/* 4 Scenario Presets */}
            <div className="mt-4 grid grid-cols-1 gap-2 sm:grid-cols-2">
              {SIMULATOR_PRESETS.map((preset) => {
                const active = presetId === preset.id;
                return (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => applyPreset(preset.id)}
                    aria-pressed={active}
                    className={`rounded-[4px] border px-3.5 py-2.5 text-left transition-colors duration-150 ${
                      active
                        ? "border-signal bg-signal-tint text-signal-text"
                        : "border-border bg-surface text-foreground hover:bg-muted"
                    }`}
                  >
                    <div className="text-[13px] font-semibold">{preset.label}</div>
                    <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                      {preset.tag}
                    </div>
                  </button>
                );
              })}
            </div>

            {/* Interactive Controls */}
            <div className="mt-5 space-y-4 rounded-[4px] border border-border bg-surface p-4 sm:p-5">
              <div className="flex items-center gap-2 text-[13px] font-semibold text-foreground">
                <SlidersHorizontal className="size-4 text-signal-text" strokeWidth={1.7} aria-hidden="true" />
                <span>Adversary Parameters (Subject UID #5+)</span>
              </div>

              <div>
                <div className="flex items-center justify-between text-[12px]">
                  <label htmlFor="sim-clones" className="text-muted-foreground">
                    Shared /24 Sybil clones
                  </label>
                  <span className="font-mono font-medium text-foreground tabular-nums">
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
                  className="mt-2 w-full accent-[var(--signal)]"
                />
              </div>

              <div>
                <div className="flex items-center justify-between text-[12px]">
                  <label htmlFor="sim-latency" className="text-muted-foreground">
                    Subject probe latency
                  </label>
                  <span className="font-mono font-medium text-foreground tabular-nums">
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
                  className="mt-2 w-full accent-[var(--signal)]"
                />
              </div>

              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                <select
                  aria-label="Subject ASN tier"
                  value={subjectTier}
                  onChange={(e) => {
                    setPresetId("custom");
                    setSubjectTier(e.target.value as SimAsnTier);
                  }}
                  className="h-9 rounded-[4px] border border-border bg-background px-2.5 font-mono text-[12px] text-foreground"
                >
                  <option value="residential">residential (1.0x)</option>
                  <option value="mobile">mobile (1.0x)</option>
                  <option value="datacenter">datacenter (0.25x)</option>
                </select>

                <button
                  type="button"
                  onClick={() => {
                    setPresetId("custom");
                    setCanaryPassed((prev) => !prev);
                  }}
                  aria-pressed={!canaryPassed}
                  className={`h-9 rounded-[4px] border px-2.5 font-mono text-[12px] font-medium transition-colors ${
                    canaryPassed
                      ? "border-border bg-background text-foreground hover:bg-muted"
                      : "border-status-fail bg-status-fail text-white"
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
                  className={`h-9 rounded-[4px] border px-2.5 font-mono text-[12px] font-medium transition-colors ${
                    wafBlocked
                      ? "border-signal bg-signal-fill text-white"
                      : "border-border bg-background text-foreground hover:bg-muted"
                  }`}
                >
                  WAF: {wafBlocked ? "0.30x" : "200 OK"}
                </button>
              </div>
            </div>
          </div>

          {/* Right Column: Weight Distribution Plate */}
          <div className="min-w-0 lg:col-span-7">
            <div className="rounded-[4px] border border-border bg-surface p-5 sm:p-7">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-4">
                <div className="min-w-0">
                  <h3 className="text-[18px] font-semibold tracking-tight text-foreground">
                    Normalized Epoch Weight Distribution
                  </h3>
                  <div className="mt-1 font-mono text-[12px] text-muted-foreground tabular-nums">
                    u16_sum: {u16Sum} &middot; sharpening: ^1.5
                  </div>
                </div>
                <span
                  data-testid="simulator-engine-badge"
                  className={`rounded-[4px] border px-2.5 py-1 font-mono text-[12px] ${
                    liveSim
                      ? "border-signal bg-signal-tint text-signal-text"
                      : "border-border bg-background text-muted-foreground"
                  }`}
                >
                  {simLoading ? "Syncing /v1/simulate..." : engineAttribution}
                </span>
              </div>

              {/* Horizontal Weight Bar Chart */}
              <div className="mt-6 space-y-4">
                {mergedRows.map((row) => {
                  const pct = Math.max(0, Math.min(100, row.effectiveWeight * 100));
                  const isPenalized =
                    row.isSubject &&
                    (!row.effectiveHardGatePassed ||
                      row.effectiveSybilFactor < 1 ||
                      row.tierMultiplier < 1 ||
                      row.statusClass === "waf_blocked");
                  const barColor = !row.effectiveHardGatePassed
                    ? "bg-status-fail"
                    : isPenalized
                      ? "bg-status-warn"
                      : "bg-signal";
                  return (
                    <div key={row.uid} className="min-w-0">
                      <div className="flex flex-wrap items-baseline justify-between gap-2 text-[12px]">
                        <div className="flex min-w-0 items-center gap-2 font-mono">
                          <span className="font-semibold text-foreground tabular-nums">
                            UID #{row.uid}
                          </span>
                          <span className="truncate text-foreground">{row.label}</span>
                          <span className="text-muted-foreground">({row.region})</span>
                        </div>
                        <div className="flex shrink-0 items-center gap-3 font-mono tabular-nums">
                          <span className="text-muted-foreground">u16 {row.effectiveU16}</span>
                          <span className="w-[58px] text-right font-semibold text-foreground">
                            {pct.toFixed(2)}%
                          </span>
                        </div>
                      </div>

                      <div className="mt-1.5 h-2.5 w-full overflow-hidden rounded-[2px] bg-muted">
                        <motion.div
                          className={`h-full ${barColor}`}
                          initial={reduced ? false : { width: 0 }}
                          animate={{ width: `${pct}%` }}
                          transition={
                            reduced
                              ? { duration: 0 }
                              : { type: "spring", stiffness: 260, damping: 28 }
                          }
                        />
                      </div>

                      <div className="mt-1 flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-muted-foreground">
                        <span>
                          <span
                            className={
                              row.effectiveHardGatePassed
                                ? "font-medium text-status-pass-text"
                                : "font-medium text-status-fail-text"
                            }
                          >
                            {row.effectiveHardGatePassed ? "GATE PASS" : "GATE FAIL"}
                          </span>
                          {" · "}
                          {row.effectiveHardGateReason}
                        </span>
                        <span>
                          tier {row.tierMultiplier.toFixed(2)}x &middot; sybil{" "}
                          {row.effectiveSybilFactor.toFixed(2)}x
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
