"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  SfAlertTriangleIcon,
  SfCopyIcon,
  SfPlayIcon,
  SfRefreshIcon,
  SfTelemetryGlobeIcon,
  SfXIcon,
} from "@/components/AppleIcons";
import type {
  ApiMode,
  ExternalProbeTarget,
  ScanVerdict,
  VantageRegion,
} from "@/lib/types";
import {
  ScanUnavailableError,
  VANTAGE_PRESETS,
  VANTAGE_REGIONS,
  resolveEngineRuntime,
  runScanWithFallback,
} from "@/lib/vantage-data";
import { REAL_CASE_RECORDS, buildRealCaseScanVerdict, findRealCaseByUrl } from "@/lib/real-cases";
import { validateUrlOrDomainInput } from "@/lib/input-validation.mjs";
import { PublicCheckStrip } from "@/components/PublicCheckStrip";
import { SplitViewJudgeCard } from "@/components/SplitViewJudgeCard";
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
  const defaultCase = REAL_CASE_RECORDS[0];
  const explicitInitialUrl = initialUrl?.trim() || "";
  const defaultVerdict =
    persistedVerdict ??
    (!explicitInitialUrl
      ? buildRealCaseScanVerdict(defaultCase, defaultCase.defaultRegion)
      : null);
  const seedUrl = explicitInitialUrl || defaultVerdict?.targetUrl || "";
  const seedRegion =
    initialRegion ||
    (defaultVerdict?.regional.region as VantageRegion | undefined) ||
    defaultCase.defaultRegion;
  const matchedSeed = seedUrl
    ? VANTAGE_PRESETS.find((p) => p.url === seedUrl && p.region === seedRegion)
    : undefined;

  const [urlInput, setUrlInput] = useState(seedUrl);
  const [region, setRegion] = useState<VantageRegion>(seedRegion);
  const [activePresetId, setActivePresetId] = useState<string | null>(
    matchedSeed ? matchedSeed.id : seedUrl ? "custom" : null,
  );
  const [verdict, setVerdict] = useState<ScanVerdict | null>(defaultVerdict);
  const [loading, setLoading] = useState(false);
  const [errorState, setErrorState] = useState<{ status: number | null; detail: string } | null>(
    null,
  );
  const [checkedUrl, setCheckedUrl] = useState<string | null>(null);
  const [residentialRelay, setResidentialRelay] = useState(false);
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
          residentialRelay,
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
    [onModeDetected, onScanCompleted, onVerdictChange, residentialRelay],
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
    : isOfflineReplay
      ? "Synthetic demo (no live site)"
      : `${runtime.label} (POST /v1/scan)`;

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

          <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-white/[.07] pt-3.5">
            <div className="text-[11.5px] text-dim">
              <span className="font-medium">Demo cases (synthetic pages, not live sites)</span>
            </div>
            <label className="inline-flex cursor-pointer items-center gap-2 rounded-full border border-white/[.1] bg-[#141417] px-3 py-1 text-[11.5px] text-muted transition-colors hover:border-white/25 hover:text-fg">
              <input
                type="checkbox"
                checked={residentialRelay}
                onChange={(e) => setResidentialRelay(e.target.checked)}
                data-testid="residential-relay-toggle"
                className="size-3.5 accent-[#86efac]"
              />
              <span>Opt-in residential relay comparison</span>
            </label>
          </div>
          <div
            data-testid="inspector-quick-samples"
            className="mt-2 flex flex-wrap items-center gap-2"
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

          <PublicCheckStrip
            url={checkedUrl}
            residential={residentialRelay}
            region={region}
            className="mt-4"
          />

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

        {/* Plain-English Verdict Card + Side-by-Side Split View + Expandable Technical Proof */}
        {verdict ? (
          <div className="mt-5">
            <SplitViewJudgeCard
              verdict={verdict}
              onCopyEvidence={() => void handleCopyEvidence()}
              copied={copied}
              merkleRegistryHref={merkleRegistryHref}
            />
          </div>
        ) : loading ? (
          <div className="mt-5 min-h-[420px] space-y-5">
            <div className="rounded-card border border-white/[.08] bg-card-grad p-8 text-center font-mono text-[13px] text-muted">
              Running live Vantage probe across validator baseline and {region}...
            </div>
            <div className="grid grid-cols-1 gap-5 lg:grid-cols-2" aria-hidden="true">
              <div className="h-[260px] rounded-card border border-white/[.06] bg-card-grad/60" />
              <div className="h-[260px] rounded-card border border-white/[.06] bg-card-grad/60" />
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
              Paste any dApp URL above or click one of the 5 demo cases to see what a
              cloaked page looks like.
            </p>
          </div>
        )}
      </div>
    </section>
  );
}
