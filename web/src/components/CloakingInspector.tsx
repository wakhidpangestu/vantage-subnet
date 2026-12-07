"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Check,
  Copy,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type {
  ApiMode,
  ExternalProbeTarget,
  ScanVerdict,
  VantageRegion,
  VantageSideSnapshot,
} from "@/lib/types";
import {
  ScanUnavailableError,
  VANTAGE_PRESETS,
  VANTAGE_REGIONS,
  formatLatencyMs,
  resolveEngineRuntime,
  runScanWithFallback,
} from "@/lib/vantage-data";
import { BevelCard } from "@/components/rbp/BevelCard";
import { CornerPlus } from "@/components/rbp/CornerPlus";
import { CutButton } from "@/components/rbp/CutButton";

interface CloakingInspectorProps {
  onModeDetected?: (mode: ApiMode) => void;
  externalTarget?: ExternalProbeTarget | null;
  onExternalTargetHandled?: (nonce: number) => void;
  persistedVerdict?: ScanVerdict | null;
  onVerdictChange?: (verdict: ScanVerdict | null) => void;
  initialUrl?: string | null;
  initialRegion?: VantageRegion | null;
  onScanCompleted?: () => void;
  embedded?: boolean;
}

function SnapshotPane({
  side,
  heading,
  highlight = false,
}: {
  side: VantageSideSnapshot;
  heading: string;
  highlight?: boolean;
}) {
  return (
    <div className="min-w-0 bg-background p-5 sm:p-6">
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-border pb-4">
        <div className="min-w-0">
          <div className="text-[12px] font-medium text-muted-foreground">{heading}</div>
          <h3 className="mt-0.5 text-[16px] font-semibold tracking-tight text-foreground">
            {side.region}
          </h3>
        </div>
        <div className="flex flex-wrap items-center gap-2 font-mono text-[12px] tabular-nums">
          <span className="border border-border bg-muted px-2 py-0.5 text-foreground">
            HTTP {side.httpStatus || 200}
          </span>
          <span className="border border-border bg-background px-2 py-0.5 text-muted-foreground">
            {formatLatencyMs(side.latencyMs)}
          </span>
        </div>
      </div>

      <dl className="mt-4 grid grid-cols-2 gap-x-4 gap-y-2.5 text-[12px]">
        <div className="min-w-0">
          <dt className="text-muted-foreground">Status</dt>
          <dd
            className={`mt-0.5 truncate font-mono font-medium ${
              highlight ? "text-status-fail-text" : "text-foreground"
            }`}
          >
            {side.statusLabel}
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="text-muted-foreground">ASN Tier</dt>
          <dd className="mt-0.5 truncate font-mono text-foreground">
            {side.asnTier}
            {side.asnLabel ? ` (${side.asnLabel})` : ""}
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="text-muted-foreground">Page Title</dt>
          <dd className="mt-0.5 truncate text-foreground">{side.pageTitle}</dd>
        </div>
        <div className="min-w-0">
          <dt className="text-muted-foreground">DOM Hash</dt>
          <dd className="mt-0.5 truncate font-mono text-foreground" title={side.domHash}>
            {side.domHash}
          </dd>
        </div>
      </dl>

      <p className="mt-4 text-[13px] leading-[1.6] text-muted-foreground">
        {side.renderedSummary}
      </p>

      <div className="mt-4 min-w-0">
        <div className="mb-1.5 font-mono text-[11px] text-muted-foreground">
          Captured DOM surface
        </div>
        <pre className="max-w-full overflow-x-auto border border-border bg-muted/40 p-3 font-mono text-[12px] leading-relaxed text-foreground">
          <code>{side.domSnippet}</code>
        </pre>
      </div>

      <div className="mt-4 min-w-0">
        <div className="mb-1.5 font-mono text-[11px] text-muted-foreground">
          Decoded drainer signals ({side.selectors.length})
        </div>
        {side.selectors.length === 0 ? (
          <div className="border border-border bg-background px-3 py-2 font-mono text-[12px] text-muted-foreground">
            No drainer selectors detected on this surface.
          </div>
        ) : (
          <ul className="divide-y divide-border border border-border bg-background">
            {side.selectors.map((sig, idx) => (
              <li key={`${sig.selector}-${idx}`} className="min-w-0 px-3 py-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="truncate font-mono text-[12px] font-medium text-foreground">
                    {sig.selector}
                  </span>
                  <span
                    className={`font-mono text-[11px] font-medium ${
                      sig.risk === "critical" ? "text-status-fail-text" : "text-status-warn-text"
                    }`}
                  >
                    {sig.risk}
                  </span>
                </div>
                <div className="mt-1 truncate font-mono text-[11px] text-muted-foreground">
                  {sig.note}
                </div>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

export function CloakingInspector({
  onModeDetected,
  externalTarget,
  onExternalTargetHandled,
  persistedVerdict = null,
  onVerdictChange,
  initialUrl,
  initialRegion,
  onScanCompleted,
  embedded = false,
}: CloakingInspectorProps) {
  const seedUrl = initialUrl?.trim() || persistedVerdict?.targetUrl || VANTAGE_PRESETS[0].url;
  const seedRegion =
    initialRegion ||
    (persistedVerdict?.regional.region as VantageRegion | undefined) ||
    VANTAGE_PRESETS[0].region;
  const matchedSeed = VANTAGE_PRESETS.find(
    (p) => p.url === seedUrl && p.region === seedRegion,
  );

  const [urlInput, setUrlInput] = useState(seedUrl);
  const [region, setRegion] = useState<VantageRegion>(seedRegion);
  const [activePresetId, setActivePresetId] = useState<string>(
    matchedSeed ? matchedSeed.id : initialUrl || persistedVerdict ? "custom" : VANTAGE_PRESETS[0].id,
  );
  const [verdict, setVerdict] = useState<ScanVerdict | null>(persistedVerdict);
  const [loading, setLoading] = useState(false);
  const [errorState, setErrorState] = useState<{ status: number | null; detail: string } | null>(
    null,
  );
  const [copied, setCopied] = useState(false);
  const seqRef = useRef(0);
  const lastHandledNonceRef = useRef<number | null>(null);
  const initialSeedRef = useRef({ url: seedUrl, region: seedRegion, hasPersisted: Boolean(persistedVerdict) });

  const executeScan = useCallback(
    async (targetUrl: string, targetRegion: VantageRegion) => {
      const seq = ++seqRef.current;
      setLoading(true);
      setErrorState(null);
      try {
        const res = await runScanWithFallback(targetUrl, targetRegion, {
          liveProbe: true,
        });
        if (seq !== seqRef.current) return;
        setVerdict(res);
        onVerdictChange?.(res);
        onModeDetected?.(res.mode);
        onScanCompleted?.();
      } catch (err) {
        if (seq !== seqRef.current) return;
        setVerdict(null);
        onVerdictChange?.(null);
        if (err instanceof ScanUnavailableError) {
          setErrorState({
            status: err.httpStatus ?? null,
            detail: err.detail ?? err.message,
          });
        } else {
          setErrorState({
            status: null,
            detail: err instanceof Error ? err.message : "Probe request failed",
          });
        }
      } finally {
        if (seq === seqRef.current) setLoading(false);
      }
    },
    [onModeDetected, onScanCompleted, onVerdictChange],
  );

  // Initial probe on mount (skipped if a persisted verdict already exists across tab switches)
  useEffect(() => {
    if (externalTarget || initialSeedRef.current.hasPersisted) return;
    void executeScan(initialSeedRef.current.url, initialSeedRef.current.region);
  }, [executeScan, externalTarget]);

  // External trigger from Telemetry threat feed or URL param updates
  useEffect(() => {
    if (!externalTarget) return;
    if (lastHandledNonceRef.current === externalTarget.nonce) return;
    lastHandledNonceRef.current = externalTarget.nonce;
    onExternalTargetHandled?.(externalTarget.nonce);
    setUrlInput(externalTarget.url);
    setRegion(externalTarget.region);
    const matched = VANTAGE_PRESETS.find(
      (p) => p.url === externalTarget.url && p.region === externalTarget.region,
    );
    setActivePresetId(matched ? matched.id : "custom");
    void executeScan(externalTarget.url, externalTarget.region);
  }, [externalTarget, executeScan, onExternalTargetHandled]);

  function handlePresetClick(presetId: string) {
    const preset = VANTAGE_PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    setActivePresetId(preset.id);
    setUrlInput(preset.url);
    setRegion(preset.region);
    void executeScan(preset.url, preset.region);
  }

  function handleSubmit(event: React.FormEvent) {
    event.preventDefault();
    setActivePresetId("custom");
    void executeScan(urlInput, region);
  }

  async function handleCopyEvidence() {
    if (!verdict) return;
    const bundle = {
      target_url: verdict.targetUrl,
      verdict: verdict.verdict,
      cloaking_delta: verdict.cloakingDelta,
      evidence_hash: verdict.evidenceHash,
      registry_commitment: verdict.registryCommitment,
      probe_source: verdict.probeSource,
      engine: verdict.engine,
      checked_at: verdict.checkedAt,
    };
    try {
      await navigator.clipboard.writeText(JSON.stringify(bundle, null, 2));
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  }

  const runtime = resolveEngineRuntime(verdict?.engine);
  const isCloaked = verdict?.verdict === "CLOAKED_DRAINER";
  const commitmentHash = verdict
    ? verdict.registryCommitment?.reportId ||
      verdict.registryCommitment?.evidenceHash ||
      verdict.evidenceHash
    : "--";

  return (
    <section
      id="inspector"
      className={embedded ? "scroll-mt-24 pb-10 sm:pb-12" : "scroll-mt-24 pb-24 sm:pb-32"}
    >
      <div className="mx-auto max-w-[1440px] px-5 sm:px-8 lg:px-10">
        {/* Section Header */}
        <div className="flex flex-col justify-between gap-3 lg:flex-row lg:items-end">
          <div className="max-w-2xl">
            <div className="text-[13px] font-medium text-signal-text">Live Cloaking Inspector</div>
            <h2
              className={
                embedded
                  ? "mt-1 text-[22px] leading-[1.12] font-normal tracking-[-0.03em] text-foreground/75 sm:text-[26px]"
                  : "mt-2 text-[30px] leading-[1.08] font-normal tracking-[-0.03em] text-foreground/75 sm:text-[42px]"
              }
            >
              Catch what changes between{" "}
              <span className="font-semibold text-foreground">datacenter and residential</span> views
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-2 font-mono text-[12px]">
            <span className="border border-border bg-muted px-2.5 py-1 text-foreground">
              {runtime.label}
            </span>
            <span className="border border-border bg-background px-2.5 py-1 text-muted-foreground">
              {verdict?.probeSource || verdict?.executionMode || (loading ? "probing" : "live_probe")}
            </span>
          </div>
        </div>

        {/* Preset Tabs + Query Bar */}
        <div className={`${embedded ? "mt-5" : "mt-8"} border border-border bg-background p-4 sm:p-5`}>
          <div className="flex flex-wrap items-center gap-2">
            {VANTAGE_PRESETS.map((preset) => {
              const active = activePresetId === preset.id;
              return (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => handlePresetClick(preset.id)}
                  aria-pressed={active}
                  className={`border px-3 py-1.5 text-[13px] font-medium transition-colors duration-150 ${
                    active
                      ? "border-foreground bg-foreground text-background"
                      : "border-border bg-background text-foreground hover:bg-muted"
                  }`}
                >
                  {preset.label}
                </button>
              );
            })}
          </div>

          <form
            onSubmit={handleSubmit}
            className="mt-4 flex flex-col gap-2.5 sm:flex-row sm:items-center"
          >
            <label htmlFor="inspector-url" className="sr-only">
              Target URL to probe
            </label>
            <input
              id="inspector-url"
              type="text"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="http://127.0.0.1:8090"
              className="h-10 min-w-0 flex-1 border border-border bg-background px-3.5 font-mono text-[13px] text-foreground placeholder:text-muted-foreground focus:border-signal focus:outline-none"
            />
            <label htmlFor="inspector-region" className="sr-only">
              Target residential region
            </label>
            <select
              id="inspector-region"
              value={region}
              onChange={(e) => setRegion(e.target.value as VantageRegion)}
              className="h-10 border border-border bg-background px-3 font-mono text-[13px] text-foreground focus:border-signal focus:outline-none"
            >
              {VANTAGE_REGIONS.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.label}
                </option>
              ))}
            </select>
            <CutButton type="submit" variant="solid" size="md" disabled={loading}>
              <RefreshCw
                className={`size-4 ${loading ? "spin-slow" : ""}`}
                strokeWidth={1.6}
                aria-hidden="true"
              />
              <span>{loading ? "Probing..." : "Run Vantage Probe"}</span>
            </CutButton>
          </form>

          {errorState && (
            <div
              role="alert"
              className="mt-4 flex items-start gap-2.5 border border-status-fail bg-background p-3.5 text-[13px] text-foreground"
            >
              <AlertTriangle
                className="mt-0.5 size-4 shrink-0 text-status-fail-text"
                strokeWidth={1.6}
                aria-hidden="true"
              />
              <div className="min-w-0">
                <div className="font-medium text-status-fail-text">
                  {errorState.status === 503
                    ? "Fail-closed 503 (strict_disabled): live probe restricted"
                    : `Probe request error${errorState.status ? ` (HTTP ${errorState.status})` : ""}`}
                </div>
                <p className="mt-0.5 font-mono text-[12px] text-muted-foreground">
                  {errorState.detail}
                </p>
              </div>
            </div>
          )}
        </div>

        {/* Verdict Summary Bar, Diff Panes, and Registry Footer */}
        {verdict ? (
          <>
            <div className="relative mt-5 border border-border bg-background">
              <CornerPlus className="top-0 left-0 -translate-x-1/2 -translate-y-1/2" />
              <CornerPlus className="top-0 right-0 translate-x-1/2 -translate-y-1/2" />

              <div className="grid grid-cols-2 divide-y divide-border lg:grid-cols-5 lg:divide-x lg:divide-y-0">
                <div className="min-w-0 p-4">
                  <div className="text-[12px] text-muted-foreground">Verdict</div>
                  <div className="mt-1 flex items-center gap-1.5 font-mono text-[14px] font-semibold">
                    {isCloaked ? (
                      <ShieldAlert
                        className="size-4 shrink-0 text-status-fail-text"
                        strokeWidth={1.6}
                        aria-hidden="true"
                      />
                    ) : (
                      <ShieldCheck
                        className="size-4 shrink-0 text-status-pass-text"
                        strokeWidth={1.6}
                        aria-hidden="true"
                      />
                    )}
                    <span className={isCloaked ? "text-status-fail-text" : "text-status-pass-text"}>
                      {isCloaked ? "CLOAKED" : "CLEAN"}
                    </span>
                  </div>
                </div>

                <div className="min-w-0 p-4">
                  <div className="text-[12px] text-muted-foreground">Cloaking Delta</div>
                  <div className="mt-1 font-mono text-[18px] font-semibold text-foreground tabular-nums">
                    {(verdict.cloakingDelta * 100).toFixed(2)}%
                  </div>
                </div>

                <div className="min-w-0 p-4">
                  <div className="text-[12px] text-muted-foreground">Distinct /24 Quorum</div>
                  <div className="mt-1 font-mono text-[18px] font-semibold text-foreground tabular-nums">
                    {verdict.consensusSlash24Count ?? "--"}
                  </div>
                </div>

                <div className="min-w-0 p-4">
                  <div className="text-[12px] text-muted-foreground">Probe Cache</div>
                  <div className="mt-1 font-mono text-[14px] font-medium text-foreground">
                    {verdict.cached ? "Cached (<1ms)" : "Fresh Probe"}
                  </div>
                </div>

                <div className="col-span-2 min-w-0 p-4 lg:col-span-1">
                  <div className="text-[12px] text-muted-foreground">Engine Runtime</div>
                  <div className="mt-1 truncate font-mono text-[14px] font-medium text-signal-text">
                    {runtime.label}
                  </div>
                </div>
              </div>
            </div>

            {/* Side-by-Side Diff Panes */}
            <div className="mt-5 grid grid-cols-1 gap-px bg-border border border-border lg:grid-cols-2">
              <SnapshotPane
                side={verdict.baseline}
                heading="Validator Baseline (US Datacenter)"
              />
              <SnapshotPane
                side={verdict.regional}
                heading="Residential Quorum Vantage"
                highlight={isCloaked}
              />
            </div>

            {/* Registry Commitment Footer Strip */}
            <BevelCard bevel={22} className="mt-5" innerClassName="p-4 sm:p-5">
              <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
                <div className="min-w-0">
                  <div className="text-[12px] font-medium text-muted-foreground">
                    Deterministic registry commitment (SHA-256 / Keccak-256)
                  </div>
                  <div
                    className="mt-1 truncate font-mono text-[13px] text-foreground tabular-nums"
                    title={commitmentHash}
                  >
                    {commitmentHash}
                  </div>
                </div>
                <div className="shrink-0">
                  <CutButton variant="outline" size="sm" onClick={handleCopyEvidence}>
                    {copied ? (
                      <>
                        <Check className="size-3.5 text-status-pass-text" strokeWidth={1.75} aria-hidden="true" />
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="size-3.5" strokeWidth={1.6} aria-hidden="true" />
                        <span>Copy Evidence</span>
                      </>
                    )}
                  </CutButton>
                </div>
              </div>
            </BevelCard>
          </>
        ) : loading ? (
          <div className="mt-5 border border-border bg-background p-8 text-center font-mono text-[13px] text-muted-foreground">
            Running live Vantage probe across validator baseline and {region}...
          </div>
        ) : null}
      </div>
    </section>
  );
}
