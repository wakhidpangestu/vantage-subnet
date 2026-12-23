"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import {
  SfAlertTriangleIcon,
  SfCheckIcon,
  SfCopyIcon,
  SfExternalLinkIcon,
  SfGuardShieldIcon,
  SfPlayIcon,
  SfRefreshIcon,
  SfShieldCheckIcon,
  SfTelemetryGlobeIcon,
  SfXIcon,
} from "@/components/AppleIcons";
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
import { findRealCaseByUrl } from "@/lib/real-cases";
import { NOT_OPENED_BY_MINERS } from "@/lib/vantage-contracts.mjs";
import { validateUrlOrDomainInput } from "@/lib/input-validation.mjs";
import { PublicCheckStrip } from "@/components/PublicCheckStrip";
import { VantageSelect } from "@/components/VantageSelect";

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
  tone,
}: {
  side: VantageSideSnapshot;
  heading: string;
  highlight?: boolean;
  tone?: "green" | "amber" | "red";
}) {
  const effectiveTone = tone ?? (highlight ? "red" : "green");
  const isRed = effectiveTone === "red";
  const isAmber = effectiveTone === "amber";
  return (
    <div className="lab-card min-w-0 max-w-full">
      <div className="lab-card-head">
        <span
          className={`kdot ${isRed ? "!bg-red" : isAmber ? "!bg-yellow" : "!bg-green"}`}
        />
        <b>{heading}</b>
        <span
          className={`lab-badge ${isRed ? "revert" : isAmber ? "border-yellow/35 bg-[#292011] text-yellow" : "pass"}`}
        >
          <i />
          HTTP {side.httpStatus || 200}
        </span>
        <span className="lab-badge dim">{formatLatencyMs(side.latencyMs)}</span>
      </div>

      <div className={`lab-body min-w-0 max-w-full ${isRed ? "run-revert" : ""}`}>
        <div className="lab-inner min-w-0 max-w-full space-y-4 overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[.06] pb-3">
            <h2 className="text-[16px] font-medium tracking-[-0.015em] text-fg">{side.region}</h2>
            <span className="font-mono text-[12px] text-dim">{side.asnTier}</span>
          </div>

          <dl className="grid grid-cols-2 gap-x-4 gap-y-2.5 text-[12px]">
            <div className="min-w-0">
              <dt className="text-dim">Status</dt>
              <dd
                className={`mt-0.5 truncate font-mono font-medium ${
                  isRed ? "text-red" : isAmber ? "text-yellow" : "text-fg"
                }`}
              >
                {side.statusLabel}
              </dd>
            </div>
            <div className="min-w-0">
              <dt className="text-dim">ASN</dt>
              <dd className="mt-0.5 truncate font-mono text-text">
                {side.asnLabel || side.asnTier}
              </dd>
            </div>
            <div className="min-w-0">
              <dt className="text-dim">Page Title</dt>
              <dd className="mt-0.5 truncate text-fg">{side.pageTitle}</dd>
            </div>
            <div className="min-w-0">
              <dt className="text-dim">DOM Hash</dt>
              <dd className="mt-0.5 truncate font-mono text-text" title={side.domHash}>
                {side.domHash}
              </dd>
              {side.structuralDomHash && (
                <div
                  className="mt-0.5 truncate font-mono text-[10.5px] text-dim"
                  title={`Structural DOM Hash: ${side.structuralDomHash}`}
                >
                  struct: {side.structuralDomHash.slice(0, 14)}...
                </div>
              )}
            </div>
          </dl>

          <p className="min-w-0 break-words text-[13.5px] leading-relaxed text-muted [overflow-wrap:anywhere]">
            {side.renderedSummary}
          </p>

          <div className="min-w-0">
            <div className="mb-1.5 text-[12px] text-dim">Captured DOM surface</div>
            <pre className="max-w-full overflow-x-auto rounded-inner border border-white/[.06] bg-[#0b0b0d] p-3 font-mono text-[12px] leading-relaxed text-fg">
              <code>{side.domSnippet}</code>
            </pre>
          </div>

          <div className="min-w-0">
            <div className="mb-1.5 text-[12px] text-dim">
              Decoded drainer signals ({side.selectors.length})
            </div>
            {side.selectors.length === 0 ? (
              <div className="rounded-inner border border-white/[.06] bg-[#0b0b0d] px-3 py-2.5 font-mono text-[12px] text-dim">
                No drainer selectors detected on this surface.
              </div>
            ) : (
              <ul className="divide-y divide-white/[.06] rounded-inner border border-white/[.07] bg-[#0b0b0d]">
                {side.selectors.map((sig, idx) => (
                  <li key={`${sig.selector}-${idx}`} className="min-w-0 px-3 py-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="min-w-0 break-words font-mono text-[12px] font-medium text-fg [overflow-wrap:anywhere]">
                        {sig.selector}
                      </span>
                      <span
                        className={`shrink-0 rounded-chip px-2 py-0.5 font-mono text-[11px] font-medium ${
                          sig.risk === "critical"
                            ? "border border-red/35 bg-[#2a1719] text-red"
                            : "border border-yellow/35 bg-yellow/[.08] text-yellow"
                        }`}
                      >
                        {sig.risk}
                      </span>
                    </div>
                    <div className="mt-1 min-w-0 break-words font-mono text-[11px] text-dim [overflow-wrap:anywhere]">
                      {sig.note}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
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
  const explicitInitialUrl = initialUrl?.trim() || "";
  const seedUrl = explicitInitialUrl || persistedVerdict?.targetUrl || "";
  const seedRegion =
    initialRegion ||
    (persistedVerdict?.regional.region as VantageRegion | undefined) ||
    "LATAM-BR";
  const matchedSeed = seedUrl
    ? VANTAGE_PRESETS.find((p) => p.url === seedUrl && p.region === seedRegion)
    : undefined;

  const [urlInput, setUrlInput] = useState(seedUrl);
  const [region, setRegion] = useState<VantageRegion>(seedRegion);
  const [activePresetId, setActivePresetId] = useState<string | null>(
    matchedSeed ? matchedSeed.id : seedUrl ? "custom" : null,
  );
  const [verdict, setVerdict] = useState<ScanVerdict | null>(persistedVerdict);
  const [loading, setLoading] = useState(false);
  const [errorState, setErrorState] = useState<{ status: number | null; detail: string } | null>(
    null,
  );
  const [checkedUrl, setCheckedUrl] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const seqRef = useRef(0);
  const lastHandledNonceRef = useRef<number | null>(null);
  const initialSeedRef = useRef({
    url: explicitInitialUrl,
    region: seedRegion,
    hasPersisted: Boolean(persistedVerdict),
  });

  const executeScan = useCallback(
    async (targetUrl: string, targetRegion: VantageRegion) => {
      if (!targetUrl.trim()) {
        setErrorState({
          status: null,
          detail: "Enter a dApp URL or click a demo case below to run a differential probe.",
        });
        return;
      }
      const validated = validateUrlOrDomainInput(targetUrl);
      if (!validated.ok) {
        setVerdict(null);
        onVerdictChange?.(null);
        setErrorState({
          status: null,
          detail: validated.error ?? "Enter a valid domain or URL without spaces.",
        });
        return;
      }
      // Demo cases are recorded replays, so only a site the visitor typed is looked up.
      setCheckedUrl(findRealCaseByUrl(targetUrl) ? null : targetUrl.trim());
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

  useEffect(() => {
    if (externalTarget || initialSeedRef.current.hasPersisted || !initialSeedRef.current.url) {
      return;
    }
    void executeScan(initialSeedRef.current.url, initialSeedRef.current.region);
  }, [executeScan, externalTarget]);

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

  async function handlePasteUrl() {
    if (typeof navigator === "undefined" || !navigator.clipboard?.readText) return;
    try {
      const text = (await navigator.clipboard.readText()).trim();
      if (text) {
        setActivePresetId(null);
        setUrlInput(text);
        setErrorState(null);
      }
    } catch {
      // Clipboard read not permitted; user can paste directly
    }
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

  // 200 means the gateway is off and the public-list answer above is all there is.
  const errorIsNotice = [null, 200, 422].includes(errorState?.status ?? null);
  const runtime = resolveEngineRuntime(verdict?.engine);
  const isCloaked = verdict?.verdict === "CLOAKED_DRAINER";
  const isPhishingRisk =
    !isCloaked &&
    Boolean(
      verdict &&
        (verdict.verdict === "PHISHING_RISK" ||
          verdict.statusClass === "phishing_risk" ||
          verdict.statusClass === "brand_impersonation"),
    );
  const isClean = verdict?.verdict === "CLEAN_CONSISTENT";
  // Both fetches came from the gateway's own server, with the headers of each region.
  const isSingleHost = verdict?.executionMode === "single_host_canary";
  const hasRawNonceJitter = Boolean(
    verdict &&
      verdict.cloakingDelta === 0 &&
      verdict.baseline.domHash &&
      verdict.regional.domHash &&
      verdict.baseline.domHash !== "--" &&
      verdict.regional.domHash !== "--" &&
      verdict.baseline.domHash !== verdict.regional.domHash,
  );
  let evidenceHostname = "";
  if (verdict?.targetUrl) {
    try {
      evidenceHostname = new URL(verdict.targetUrl).hostname.toLowerCase();
    } catch {
      evidenceHostname = "";
    }
  }
  const merkleRegistryHref = `/workbench?tab=telemetry${
    evidenceHostname ? `&domain=${encodeURIComponent(evidenceHostname)}` : ""
  }#merkle-registry`;
  const isDns422Replay =
    verdict?.executionMode === "verified_case_replay_422" ||
    verdict?.verdictDisclaimer === "VERIFIED_CASE_REPLAY_LIVE_DNS_422";
  const isOfflineReplay = Boolean(
    verdict &&
      (verdict.isSimulated ||
        verdict.executionMode === "offline_reference_replay" ||
        verdict.executionMode === "verified_snapshot" ||
        isDns422Replay),
  );
  const sourceBadgeLabel = !verdict
    ? loading
      ? "Probing..."
      : "Standby"
    : isDns422Replay
      ? "Synthetic demo (no live site)"
      : isOfflineReplay
        ? "Synthetic demo (no live site)"
        : `${runtime.label} (POST /v1/scan)`;
  const matchedCase = verdict ? findRealCaseByUrl(verdict.targetUrl) : null;
  const effectiveStateDiff = verdict?.stateDiff ?? matchedCase?.stateDiff ?? null;
  const effectiveZkTls = verdict?.zkTlsWitness ?? matchedCase?.zkTlsWitness ?? null;
  const commitmentHash = verdict
    ? verdict.registryCommitment?.reportId ||
      verdict.registryCommitment?.evidenceHash ||
      verdict.evidenceHash
    : "--";

  return (
    <section
      id="inspector"
      className={embedded ? "scroll-mt-24 pb-8" : "scroll-mt-24 pb-16"}
    >
      <div className="mx-auto max-w-[1240px] px-4 md:px-6">
        <div className="flex flex-col justify-between gap-2 lg:flex-row lg:items-end lg:gap-4">
          <div className="max-w-2xl">
            <h1 className="text-[22px] leading-[1.15] font-medium tracking-[-0.025em] text-fg sm:text-[30px]">
              Differential datacenter vs residential inspection
            </h1>
            <p className="mt-1.5 text-[13px] leading-relaxed text-muted sm:text-[14px]">
              Compare US-DC baseline fetches against regional residential witnesses and inspect
              decoded Permit2, Seaport BulkOrder, ERC20.transfer, and Solana signAllTransactions traps.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-dim lg:shrink-0 lg:justify-end lg:text-[12px]">
            <span
              data-testid="inspector-source-badge"
              className={`rounded-chip border px-2.5 py-0.5 text-[11px] font-medium ${
                !verdict
                  ? "border-white/[.08] bg-[#141416] text-dim"
                  : isOfflineReplay
                    ? "border-yellow/35 bg-[#292011] text-yellow"
                    : "border-green/35 bg-[#16261c] text-green"
              }`}
            >
              {sourceBadgeLabel}
            </span>
          </div>
        </div>

        {/* User-First URL Scanner Card + Quick Sample Cases */}
        <div className="mt-4 min-w-0 max-w-full overflow-hidden rounded-card border border-white/[.08] bg-card-grad p-4 shadow-soft sm:mt-5 sm:p-5">
          {/* Compact 3-Step Micro-Flow Cue */}
          <div className="mb-3 flex flex-wrap items-center gap-x-2 gap-y-1 text-[11.5px] text-dim">
            <span className="inline-flex items-center gap-1.5 text-text">
              <span className="grid size-4 place-items-center rounded-full bg-white/[.09] font-mono text-[10px] text-fg">
                1
              </span>
              <span>Paste link</span>
            </span>
            <span aria-hidden="true" className="text-white/25">/</span>
            <span className="inline-flex items-center gap-1.5 text-text">
              <span className="grid size-4 place-items-center rounded-full bg-white/[.09] font-mono text-[10px] text-fg">
                2
              </span>
              <span>Pick region</span>
            </span>
            <span aria-hidden="true" className="text-white/25">/</span>
            <span className="inline-flex items-center gap-1.5 text-text">
              <span className="grid size-4 place-items-center rounded-full bg-white/[.09] font-mono text-[10px] text-fg">
                3
              </span>
              <span>Compare views</span>
            </span>
          </div>

          <form
            onSubmit={handleSubmit}
            className="grid grid-cols-1 gap-3 lg:grid-cols-[minmax(0,1fr)_270px_auto] lg:items-end"
          >
            <div className="min-w-0">
              <div className="mb-1.5 flex items-center justify-between gap-2">
                <label
                  htmlFor="inspector-url"
                  className="block text-[12px] font-medium text-text"
                >
                  Target URL to inspect
                </label>
                <button
                  type="button"
                  onClick={() => void handlePasteUrl()}
                  className="inline-flex h-6 items-center gap-1 rounded-full border border-white/[.1] bg-white/[.04] px-2 font-mono text-[10.5px] text-muted transition-colors hover:border-white/25 hover:text-fg"
                >
                  <SfCopyIcon className="size-3" aria-hidden="true" />
                  <span>Paste</span>
                </button>
              </div>
              <div className="flex min-h-[48px] w-full min-w-0 items-center gap-2 rounded-tile border border-white/[.12] bg-field px-3.5 transition-colors focus-within:border-white/35 focus-within:ring-2 focus-within:ring-white/10">
                <SfTelemetryGlobeIcon className="size-4 shrink-0 text-dim" aria-hidden="true" />
                <input
                  id="inspector-url"
                  type="text"
                  inputMode="url"
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  value={urlInput}
                  onChange={(e) => {
                    setActivePresetId(null);
                    setUrlInput(e.target.value);
                    if (errorState) setErrorState(null);
                  }}
                  placeholder="https://app.uniswap.org"
                  className="h-12 min-w-0 flex-1 bg-transparent font-mono text-[16px] text-fg placeholder:text-dim focus:outline-none sm:text-[13.5px]"
                />
                {urlInput.length > 0 && (
                  <button
                    type="button"
                    onClick={() => {
                      setActivePresetId(null);
                      setUrlInput("");
                      setErrorState(null);
                    }}
                    aria-label="Clear target URL"
                    className="inline-flex size-8 shrink-0 items-center justify-center rounded-full text-dim transition-colors hover:bg-white/[.08] hover:text-fg"
                  >
                    <SfXIcon className="size-3.5" aria-hidden="true" />
                  </button>
                )}
              </div>
            </div>

            <div className="min-w-0">
              <label
                htmlFor="inspector-region"
                className="mb-1.5 block text-[12px] font-medium text-text"
              >
                Witness Region
              </label>
              <VantageSelect
                id="inspector-region"
                ariaLabel="Witness Region"
                value={region}
                onChange={(val) => setRegion(val as VantageRegion)}
                options={VANTAGE_REGIONS.map((item) => ({
                  value: item.id,
                  label: item.label,
                }))}
              />
            </div>

            <button
              type="submit"
              disabled={loading}
              className="inline-flex h-12 w-full shrink-0 items-center justify-center gap-2 rounded-full bg-mint px-6 text-[14px] font-medium text-primary-fg shadow-[0_10px_30px_-8px_rgba(134,239,172,.4)] transition-colors hover:bg-[#a7f3c4] disabled:opacity-60 lg:w-auto lg:text-[13px]"
            >
              {loading ? (
                <SfRefreshIcon className="size-4 spin-slow" aria-hidden="true" />
              ) : (
                <SfPlayIcon className="size-3.5" aria-hidden="true" />
              )}
              <span>{loading ? "Probing..." : "Run Vantage Probe"}</span>
            </button>
          </form>

          <div className="mt-4 border-t border-white/[.07] pt-3.5">
            <div className="mb-2 flex items-center justify-between gap-2 text-[11.5px] text-dim">
              <span className="font-medium">Demo cases (synthetic pages, not live sites)</span>
            </div>
            <div
              data-testid="inspector-quick-samples"
              className="flex flex-wrap items-center gap-2"
            >
              {VANTAGE_PRESETS.map((preset) => {
                const active = activePresetId === preset.id;
                return (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => handlePresetClick(preset.id)}
                    aria-pressed={active}
                    className={`max-w-full rounded-full border px-3.5 py-1.5 text-[12px] leading-snug transition-colors ${
                      active
                        ? "border-transparent bg-primary font-medium text-primary-fg"
                        : "border-white/[.08] bg-inset text-muted hover:border-white/[.16] hover:text-fg"
                    }`}
                  >
                    {preset.label}
                  </button>
                );
              })}
            </div>
          </div>

          <PublicCheckStrip url={checkedUrl} className="mt-4" />

          {errorState && (
            <div
              role="alert"
              className={`mt-4 flex min-w-0 max-w-full items-start gap-2.5 overflow-hidden rounded-inner border p-3.5 text-[13px] text-fg ${
                errorIsNotice
                  ? "border-yellow/35 bg-[#292011]"
                  : "border-red/35 bg-[#2a1719]"
              }`}
            >
              <SfAlertTriangleIcon
                className={`mt-0.5 size-4 shrink-0 ${
                  errorIsNotice ? "text-yellow" : "text-red"
                }`}
                aria-hidden="true"
              />
              <div className="min-w-0 flex-1">
                <div
                  className={`font-medium break-words ${
                    errorIsNotice ? "text-yellow" : "text-red"
                  }`}
                >
                  {errorState.status === 503
                    ? "Fail-closed 503 (strict_disabled): live probe restricted"
                    : errorState.status === 422
                      ? "Domain could not be probed live (unresolvable DNS or SSRF policy block)"
                      : errorState.status === null
                        ? "Invalid target URL"
                        : errorState.status === 200
                          ? "Not opened by miners yet"
                          : `Probe request error (HTTP ${errorState.status})`}
                </div>
                <p className="mt-0.5 break-words font-mono text-[12px] leading-relaxed text-muted [overflow-wrap:anywhere]">
                  {errorState.detail}
                </p>
              </div>
            </div>
          )}
        </div>

        {/* Plain-English Verdict Summary + Telemetry Plate + Side-by-Side Diff Graph Panes */}
        {verdict ? (
          <>
            <div
              data-testid="inspector-plain-summary"
              className={`mt-5 flex min-w-0 max-w-full items-start gap-3 overflow-hidden rounded-card border p-3.5 sm:px-5 sm:py-4 ${
                isCloaked
                  ? "border-red/35 bg-[#241316]"
                  : isPhishingRisk
                    ? "border-yellow/40 bg-[#292011]"
                    : isClean
                      ? "border-green/30 bg-[#122118]"
                      : "border-white/[.12] bg-inset"
              }`}
            >
              {isCloaked ? (
                <SfGuardShieldIcon className="mt-0.5 size-5 shrink-0 text-red" aria-hidden="true" />
              ) : isPhishingRisk ? (
                <SfAlertTriangleIcon className="mt-0.5 size-5 shrink-0 text-yellow" aria-hidden="true" />
              ) : isClean ? (
                <SfShieldCheckIcon className="mt-0.5 size-5 shrink-0 text-green" aria-hidden="true" />
              ) : (
                <SfAlertTriangleIcon className="mt-0.5 size-5 shrink-0 text-muted" aria-hidden="true" />
              )}
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <div
                    className={`text-[13.5px] font-medium sm:text-[14px] ${
                      isCloaked ? "text-red" : isPhishingRisk ? "text-yellow" : isClean ? "text-green" : "text-fg"
                    }`}
                  >
                    {isCloaked
                      ? "Safe for bots, dangerous for real users."
                      : isPhishingRisk
                        ? "PHISHING RISK DETECTED"
                        : isClean
                          ? "Consistent view across datacenter and residential nodes."
                          : "Nothing suspicious found, but not confirmed safe."}
                  </div>
                  <span
                    className={`max-w-full rounded-chip border px-2 py-0.5 font-mono text-[10.5px] font-medium break-words ${
                      isOfflineReplay
                        ? "border-yellow/35 bg-[#292011] text-yellow"
                        : "border-green/35 bg-[#16261c] text-green"
                    }`}
                  >
                    {sourceBadgeLabel}
                  </span>
                </div>
                <p className="mt-0.5 break-words text-[12.5px] leading-relaxed text-fg/85 [overflow-wrap:anywhere] sm:text-[13px]">
                  {isCloaked
                    ? `This site hides a ${
                        verdict.regional.selectors[0]?.selector
                          ? `${verdict.regional.selectors[0].selector.split(".")[0]} `
                          : ""
                      }wallet-drain prompt from datacenter scanners and only shows it in ${verdict.regional.region}.`
                    : isPhishingRisk
                      ? `0.00% geo-cloaking does not mean safe when brand impersonation, typosquatting, or free-host phishing indicators fired (risk ${Math.round(
                          verdict.confidence * 100,
                        )}%${
                          verdict.regional.selectors.length > 0
                            ? `: ${verdict.regional.selectors.map((s) => s.selector).slice(0, 3).join(", ")}`
                            : ""
                        }).`
                      : isClean
                        ? `No hidden wallet-drain prompts or cloaked scripts were found when visiting from ${verdict.regional.region}.`
                        : verdict.verdict === "WAF_CHALLENGE"
                          ? "The site answered with a bot check, so its real page was not seen."
                          : `Only our cloud server opened this page. ${NOT_OPENED_BY_MINERS}`}
                </p>
              </div>
            </div>

            <div className="mt-4 overflow-hidden rounded-card border border-white/[.08] bg-card-grad shadow-soft">
              <div className="grid grid-cols-2 gap-px bg-white/[.07] lg:grid-cols-5">
                <div className="min-w-0 bg-[#19191c] p-3.5 sm:p-4">
                  <div className="text-[11.5px] text-dim">Verdict</div>
                  <div className="mt-1 flex items-center gap-1.5 font-mono text-[14px] font-semibold">
                    {isCloaked ? (
                      <SfGuardShieldIcon className="size-4 shrink-0 text-red" aria-hidden="true" />
                    ) : isPhishingRisk ? (
                      <SfAlertTriangleIcon className="size-4 shrink-0 text-yellow" aria-hidden="true" />
                    ) : isClean ? (
                      <SfShieldCheckIcon className="size-4 shrink-0 text-green" aria-hidden="true" />
                    ) : (
                      <SfAlertTriangleIcon className="size-4 shrink-0 text-muted" aria-hidden="true" />
                    )}
                    <span
                      className={
                        isCloaked ? "text-red" : isPhishingRisk ? "text-yellow" : isClean ? "text-green" : "text-muted"
                      }
                    >
                      {isCloaked ? "CLOAKED" : isPhishingRisk ? "PHISHING RISK" : isClean ? "CLEAN" : "NOT CONFIRMED"}
                    </span>
                  </div>
                </div>

                <div className="min-w-0 bg-[#19191c] p-3.5 sm:p-4">
                  <div className="text-[11.5px] text-dim">Cloaking Delta</div>
                  <div className="mt-1 font-mono text-[17px] font-semibold text-fg tabular-nums sm:text-[18px]">
                    {(verdict.cloakingDelta * 100).toFixed(2)}%
                  </div>
                  <div className="mt-1.5 h-1 w-full overflow-hidden rounded-full bg-white/[.08]">
                    <div
                      className={`h-full rounded-full ${isCloaked ? "bg-red" : isPhishingRisk ? "bg-yellow" : isClean ? "bg-green" : "bg-white/30"}`}
                      style={{
                        width: `${Math.max(4, Math.min(100, verdict.cloakingDelta * 100))}%`,
                      }}
                    />
                  </div>
                </div>

                <div className="min-w-0 bg-[#19191c] p-3.5 sm:p-4">
                  <div className="text-[11.5px] text-dim">Distinct /24 Quorum</div>
                  <div className="mt-1 font-mono text-[17px] font-semibold text-fg tabular-nums sm:text-[18px]">
                    {verdict.consensusSlash24Count ?? "--"}
                  </div>
                </div>

                <div className="min-w-0 bg-[#19191c] p-3.5 sm:p-4">
                  <div className="text-[11.5px] text-dim">Probe Cache</div>
                  <div className="mt-1 font-mono text-[13.5px] font-medium text-fg sm:text-[14px]">
                    {isOfflineReplay ? "Not probed (demo)" : verdict.cached ? "Cached (<1ms)" : "Fresh Probe"}
                  </div>
                </div>

                <div className="col-span-2 min-w-0 bg-[#19191c] p-3.5 sm:p-4 lg:col-span-1">
                  <div className="text-[11.5px] text-dim">Engine Runtime</div>
                  <div
                    className={`mt-1 truncate font-mono text-[13.5px] font-medium sm:text-[14px] ${
                      isOfflineReplay ? "text-yellow" : "text-green"
                    }`}
                  >
                    {isOfflineReplay ? "None (demo)" : runtime.label}
                  </div>
                </div>
              </div>
            </div>

            <div className="mt-5 grid grid-cols-1 gap-5 lg:mt-6 lg:grid-cols-2 lg:gap-6">
              <SnapshotPane
                side={verdict.baseline}
                heading={isSingleHost ? "Our server, as a US visitor" : "Validator Baseline (US Datacenter)"}
                tone={isPhishingRisk ? "amber" : "green"}
              />
              <SnapshotPane
                side={verdict.regional}
                heading={
                  isSingleHost ? `Our server, as a ${verdict.regional.region} visitor` : "Residential Quorum Vantage"
                }
                highlight={isCloaked}
                tone={isCloaked ? "red" : isPhishingRisk ? "amber" : "green"}
              />
            </div>
            {hasRawNonceJitter && (
              <p
                data-testid="hash-clarity-caption"
                className="mt-2.5 min-w-0 max-w-full overflow-hidden rounded-inner border border-white/[.07] bg-[#131315] px-3.5 py-2 font-mono text-[11.5px] text-muted break-words [overflow-wrap:anywhere]"
              >
                Structural DOM matched (0.00%): raw SHA-256 differs only on dynamic nonces/timestamps.
              </p>
            )}

            {/* Tier-0 State-Diff & Intent Mismatch Card */}
            {effectiveStateDiff && (
              <div
                data-testid="inspector-state-diff-card"
                className={`mt-5 min-w-0 max-w-full overflow-hidden rounded-card border p-4 shadow-soft sm:p-5 ${
                  effectiveStateDiff.mismatchSeverity === "CRITICAL_MISMATCH"
                    ? "border-red/35 bg-[#1b1114]"
                    : "border-green/30 bg-[#111c15]"
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[.07] pb-3">
                  <div className="flex min-w-0 flex-wrap items-center gap-2">
                    <span
                      className={`size-2 shrink-0 rounded-full ${
                        effectiveStateDiff.mismatchSeverity === "CRITICAL_MISMATCH"
                          ? "bg-red"
                          : "bg-green"
                      }`}
                      aria-hidden="true"
                    />
                    <span className="text-[13.5px] font-medium text-fg">
                      Tier-0 State-Diff &amp; Intent Mismatch
                    </span>
                    <span className="font-mono text-[11px] text-dim break-words">
                      ({effectiveStateDiff.engine})
                    </span>
                  </div>
                  <span
                    className={`rounded-chip border px-2.5 py-0.5 font-mono text-[10.5px] font-semibold ${
                      effectiveStateDiff.mismatchSeverity === "CRITICAL_MISMATCH"
                        ? "border-red/40 bg-red/10 text-red"
                        : "border-green/35 bg-green/10 text-green"
                    }`}
                  >
                    {effectiveStateDiff.mismatchSeverity === "CRITICAL_MISMATCH"
                      ? "INTENT MISMATCH · -32000"
                      : "VERIFIED INTENT MATCH"}
                  </span>
                </div>

                <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="min-w-0 rounded-inner border border-white/[.06] bg-[#0b0b0d] p-3">
                    <div className="font-mono text-[10.5px] text-dim uppercase">
                      Claimed UI Intent
                    </div>
                    <div className="mt-1 break-words font-mono text-[12.5px] text-fg [overflow-wrap:anywhere]">
                      {effectiveStateDiff.claimedUiIntent}
                    </div>
                  </div>
                  <div className="min-w-0 rounded-inner border border-white/[.06] bg-[#0b0b0d] p-3">
                    <div className="font-mono text-[10.5px] text-dim uppercase">
                      Simulated Pre-Sign Asset Delta
                    </div>
                    <div
                      className={`mt-1 break-words font-mono text-[12.5px] font-medium [overflow-wrap:anywhere] ${
                        effectiveStateDiff.mismatchSeverity === "CRITICAL_MISMATCH"
                          ? "text-red"
                          : "text-green"
                      }`}
                    >
                      {effectiveStateDiff.simulatedDelta}
                    </div>
                  </div>
                </div>
              </div>
            )}

            {/* 2PC-TLS Witness Attestation + Registry Commitment Card */}
            <div
              data-testid="inspector-zktls-card"
              className="mt-5 min-w-0 max-w-full overflow-hidden rounded-card border border-white/[.08] bg-card-grad p-4 shadow-soft sm:mt-6 sm:p-5"
            >
              <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-[13px] font-medium text-fg">
                      2PC-TLS Witness Attestation
                    </span>
                    <span className="rounded-chip border border-green/35 bg-[#16261c] px-2 py-0.5 font-mono text-[10.5px] text-green">
                      {effectiveZkTls
                        ? `${(effectiveZkTls.presentationBytes / 1024).toFixed(1)} KB < 32 KB .tlsn`
                        : "< 32 KB .presentation.tlsn"}
                    </span>
                  </div>
                  <div className="mt-1 text-[11.5px] text-dim">
                    Deterministic registry commitment (Keccak-256 · vantage-tlsn 2PC-TLS + PBQC RTT)
                  </div>
                  <div
                    className="mt-1 break-all font-mono text-[12px] text-fg tabular-nums sm:truncate sm:text-[13px]"
                    title={commitmentHash}
                  >
                    {commitmentHash}
                  </div>
                  {effectiveZkTls && (
                    <div className="mt-2 grid grid-cols-1 gap-2 rounded-inner border border-white/[.06] bg-[#0b0b0d] p-3 font-mono text-[11px] sm:grid-cols-2 lg:grid-cols-4">
                      <div className="min-w-0">
                        <div className="text-dim">Presentation (.tlsn)</div>
                        <div className="mt-0.5 truncate text-fg" title={effectiveZkTls.presentationFile}>
                          {effectiveZkTls.presentationFile}
                        </div>
                      </div>
                      <div className="min-w-0">
                        <div className="text-dim">Witness Region &amp; ASN</div>
                        <div className="mt-0.5 truncate text-fg">
                          {effectiveZkTls.witnessRegion} · {effectiveZkTls.residentialAsn}
                        </div>
                      </div>
                      <div className="min-w-0">
                        <div className="text-dim">PBQC RTT (200 km/ms)</div>
                        <div className="mt-0.5 text-green">
                          {effectiveZkTls.pbqcRttMs.toFixed(1)} ms &lt;= {effectiveZkTls.pbqcFiberBoundMs} ms
                        </div>
                      </div>
                      <div className="min-w-0">
                        <div className="text-dim">Inter-Node PQC</div>
                        <div className="mt-0.5 truncate text-fg">{effectiveZkTls.pqcInterNodeSig}</div>
                      </div>
                    </div>
                  )}
                  {matchedCase && (
                    <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 font-mono text-[11px] text-muted">
                      <span className="break-all">Contract: {matchedCase.contractAddress}</span>
                      {matchedCase.spenderAddress && (
                        <span className="break-all text-red">Spender: {matchedCase.spenderAddress}</span>
                      )}
                    </div>
                  )}
                </div>
                <div className="flex shrink-0 flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={handleCopyEvidence}
                    className="hdr-pill sm"
                  >
                    {copied ? (
                      <>
                        <SfCheckIcon className="size-3.5 text-green" aria-hidden="true" />
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <SfCopyIcon className="size-3.5 text-dim" aria-hidden="true" />
                        <span>Copy Evidence</span>
                      </>
                    )}
                  </button>
                  <Link
                    href={merkleRegistryHref}
                    data-testid="verify-in-merkle-registry"
                    className="hdr-pill sm no-underline"
                  >
                    <SfExternalLinkIcon className="size-3.5 text-green" aria-hidden="true" />
                    <span>Verify in Merkle Registry</span>
                  </Link>
                </div>
              </div>

              {matchedCase && verdict.isSimulated === true ? (
                <div className="mt-4 border-t border-white/[.07] pt-3.5">
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-1 text-[11.5px] text-dim">
                    <span>Example round-trip times by region (demo)</span>
                    <span className="font-mono">US-DC baseline vs residential witnesses</span>
                  </div>
                  <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-8">
                    {VANTAGE_REGIONS.map((reg) => {
                      const sample = matchedCase.regionalRtts[reg.id];
                      const isSelected = reg.id === verdict.regional.region;
                      return (
                        <div
                          key={reg.id}
                          className={`rounded-inner border px-2.5 py-2 font-mono text-[11px] ${
                            isSelected
                              ? "border-white/25 bg-white/[.06]"
                              : "border-white/[.06] bg-[#0b0b0d]"
                          }`}
                        >
                          <div className="flex items-center justify-between gap-1 text-fg">
                            <span className="font-medium">{reg.id}</span>
                            <span className="text-dim">{sample.rttMs}ms</span>
                          </div>
                          <div className="mt-0.5 truncate text-[10px] text-dim">
                            {sample.asnLabel.split(" ")[0]}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              ) : !verdict.isSimulated ? (
                <div className="mt-4 border-t border-white/[.07] pt-3.5">
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-1 text-[11.5px] text-dim">
                    <span>Live Probe Witness Latency</span>
                    <span className="font-mono">
                      {verdict.executionMode || "gateway_live"} · {verdict.probeSource || "http_prober"}
                    </span>
                  </div>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    <div className="rounded-inner border border-white/[.06] bg-[#0b0b0d] px-3 py-2 font-mono text-[11px]">
                      <div className="flex items-center justify-between gap-2 text-fg">
                        <span className="font-medium">{verdict.baseline.region} (Baseline)</span>
                        <span className="text-dim">{formatLatencyMs(verdict.baseline.latencyMs)}</span>
                      </div>
                      <div className="mt-0.5 truncate text-[10px] text-dim">
                        {verdict.baseline.asnLabel} · HTTP {verdict.baseline.httpStatus}
                      </div>
                    </div>
                    <div className="rounded-inner border border-white/25 bg-white/[.06] px-3 py-2 font-mono text-[11px]">
                      <div className="flex items-center justify-between gap-2 text-fg">
                        <span className="font-medium">{verdict.regional.region} (Target)</span>
                        <span className="text-dim">{formatLatencyMs(verdict.regional.latencyMs)}</span>
                      </div>
                      <div className="mt-0.5 truncate text-[10px] text-dim">
                        {verdict.regional.asnLabel} · HTTP {verdict.regional.httpStatus}
                      </div>
                    </div>
                  </div>
                </div>
              ) : (
          <div
            data-testid="inspector-empty-state"
            className="mt-5 rounded-card border border-dashed border-white/[.12] bg-[#111114] p-8 text-center"
          >
            <div className="mx-auto inline-flex size-10 items-center justify-center rounded-full border border-white/[.1] bg-white/[.04] text-muted">
              <SfTelemetryGlobeIcon className="size-5" aria-hidden="true" />
            </div>
            <div className="mt-3 text-[15px] font-medium text-fg">
              Ready to compare US-DC baseline vs residential witnesses
            </div>
            <p className="mx-auto mt-1.5 max-w-lg text-[13px] leading-relaxed text-dim">
              Paste any dApp URL above or click one of the demo cases to see what a
              cloaked page looks like.
            </p>
          </div>
        )}
            </div>
          </>
        ) : loading ? (
          <div className="mt-5 min-h-[820px] space-y-6">
            <div className="rounded-card border border-white/[.08] bg-card-grad p-8 text-center font-mono text-[13px] text-muted">
              Running live Vantage probe across validator baseline and {region}...
            </div>
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-2" aria-hidden="true">
              <div className="h-[580px] rounded-card border border-white/[.06] bg-card-grad/60" />
              <div className="h-[580px] rounded-card border border-white/[.06] bg-card-grad/60" />
            </div>
          </div>
        ) : (
          <div
            data-testid="inspector-empty-state"
            className="mt-5 rounded-card border border-dashed border-white/[.12] bg-[#111114] p-8 text-center"
          >
            <div className="mx-auto inline-flex size-10 items-center justify-center rounded-full border border-white/[.1] bg-white/[.04] text-muted">
              <SfTelemetryGlobeIcon className="size-5" aria-hidden="true" />
            </div>
            <div className="mt-3 text-[15px] font-medium text-fg">
              Ready to compare US-DC baseline vs residential witnesses
            </div>
            <p className="mx-auto mt-1.5 max-w-lg text-[13px] leading-relaxed text-dim">
              Paste any dApp URL above or click one of the demo cases to see what a
              cloaked page looks like.
            </p>
          </div>
        )}
      </div>
    </section>
  );
}
