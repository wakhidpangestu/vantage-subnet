"use client";

import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Fingerprint,
  Globe2,
  Loader2,
  Radio,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import type { ApiMode, ScanVerdict, VantageRegion, VantageSideSnapshot } from "@/lib/types";
import {
  API_BASE_URL,
  VANTAGE_PRESETS,
  VANTAGE_REGIONS,
  buildDemoScan,
  runScanWithFallback,
} from "@/lib/vantage-data";

interface CloakingInspectorProps {
  onModeDetected?: (mode: ApiMode) => void;
}

type VerdictWithProbeSource = ScanVerdict & {
  probe_source?: string;
  probeSource?: string;
  probe_backend?: string;
  probeBackend?: string;
  verdictDisclaimer?: string | null;
  verdict_disclaimer?: string | null;
  baseline: ScanVerdict["baseline"] & {
    probe_source?: string;
    probeSource?: string;
    probe_backend?: string;
    probeBackend?: string;
  };
  regional: ScanVerdict["regional"] & {
    probe_source?: string;
    probeSource?: string;
    probe_backend?: string;
    probeBackend?: string;
  };
};

type SnapshotWithWitnessMeta = VantageSideSnapshot & {
  resolvedTargetIp?: string | null;
  resolved_target_ip?: string | null;
  probeTimestampUtc?: string | null;
  probe_timestamp_utc?: string | null;
};

function formatNullableMs(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return "--";
  }
  return `${Math.round(value)}ms`;
}

function formatNullableScore(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return "--";
  }
  return value.toFixed(2);
}

function resolveProbeRuntime(verdict: ScanVerdict): {
  label: string;
  isPlaywright: boolean;
  source: string;
} {
  const payload = verdict as VerdictWithProbeSource;
  const rawSource = String(
    payload.probe_source ??
      payload.probeSource ??
      payload.probe_backend ??
      payload.probeBackend ??
      payload.regional?.probe_source ??
      payload.regional?.probeSource ??
      payload.regional?.probe_backend ??
      payload.regional?.probeBackend ??
      payload.baseline?.probe_source ??
      payload.baseline?.probeSource ??
      payload.baseline?.probe_backend ??
      payload.baseline?.probeBackend ??
      ""
  ).trim();

  const isPlaywright = rawSource.toLowerCase().includes("playwright");

  return {
    label: isPlaywright
      ? "Playwright Chromium (Read-Only EIP-6963)"
      : "Static HTML + Anti-SSRF Prober",
    isPlaywright,
    source: rawSource,
  };
}

function VantageCard({
  snapshot,
  isThreatSide,
  isThreatDetected,
}: {
  snapshot: VantageSideSnapshot;
  isThreatSide: boolean;
  isThreatDetected: boolean;
}) {
  const showAlert = isThreatSide && isThreatDetected;

  const selectors = snapshot.selectors ?? [];
  const snapshotMeta = snapshot as SnapshotWithWitnessMeta;
  const resolvedIp = String(
    snapshotMeta.resolvedTargetIp ?? snapshotMeta.resolved_target_ip ?? ""
  ).trim();
  const probeUtc = String(
    snapshotMeta.probeTimestampUtc ?? snapshotMeta.probe_timestamp_utc ?? ""
  ).trim();

  return (
    <div
      className={`flex flex-col justify-between rounded-2xl border p-5 transition-colors sm:p-6 ${
        showAlert
          ? "border-[#F97316] bg-[#FFF8F1] shadow-[0_10px_30px_rgba(249,115,22,0.08)]"
          : "border-[#111113]/12 bg-white/85 shadow-[0_6px_24px_rgba(17,17,19,0.04)]"
      }`}
    >
      <div>
        {/* Card header */}
        <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#111113]/10 pb-4">
          <div>
            <div className="flex items-center gap-2">
              {isThreatSide ? (
                <Globe2 className="h-4 w-4 text-[#F97316]" />
              ) : (
                <Server className="h-4 w-4 text-[#111113]/70" />
              )}
              <span className="font-mono text-[11px] font-semibold tracking-wider text-[#111113]/65 uppercase">
                {snapshot.profile}
              </span>
            </div>
            <h3 className="mt-1.5 text-lg font-semibold tracking-tight text-[#111113]">
              {snapshot.region}
            </h3>
            <p className="mt-0.5 font-mono text-[12px] text-[#111113]/65">
              {snapshot.asnLabel} ({snapshot.asnTier})
            </p>
          </div>

          <span
            className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-[12px] font-semibold ${
              showAlert
                ? "bg-[#111113] text-[#FF8A3D]"
                : "border border-[#111113]/15 bg-[#FAF7F2] text-[#111113]"
            }`}
          >
            {showAlert ? (
              <ShieldAlert className="h-3.5 w-3.5 text-[#FF8A3D]" />
            ) : (
              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-700" />
            )}
            {snapshot.statusLabel}
          </span>
        </div>

        {/* Metrics row */}
        <div className="mt-4 grid grid-cols-3 gap-2.5">
          <div className="rounded-xl border border-[#111113]/8 bg-[#FAF7F2] px-3 py-2">
            <div className="text-[11px] font-medium text-[#111113]/55">HTTP / RTT</div>
            <div className="mt-0.5 font-mono text-[13px] font-semibold text-[#111113]">
              {snapshot.httpStatus ?? "--"} / {formatNullableMs(snapshot.latencyMs)}
            </div>
          </div>
          <div className="rounded-xl border border-[#111113]/8 bg-[#FAF7F2] px-3 py-2">
            <div className="text-[11px] font-medium text-[#111113]/55">Wallet Mock</div>
            <div className="mt-0.5 font-mono text-[13px] font-semibold text-[#111113]">
              {snapshot.walletMocked ? "EIP-6963 RO" : "None"}
            </div>
          </div>
          <div className="rounded-xl border border-[#111113]/8 bg-[#FAF7F2] px-3 py-2">
            <div className="text-[11px] font-medium text-[#111113]/55">DOM Hash</div>
            <div className="mt-0.5 truncate font-mono text-[12px] font-semibold text-[#111113]">
              {snapshot.domHash}
            </div>
            {(resolvedIp || probeUtc) && (
              <div className="mt-1 space-y-0.5 font-mono text-[10px] leading-tight text-[#111113]/60">
                {resolvedIp && (
                  <div className="truncate" title={`Resolved Target IP: ${resolvedIp}`}>
                    IP: {resolvedIp}
                  </div>
                )}
                {probeUtc && (
                  <div className="truncate" title={`Probe Timestamp UTC: ${probeUtc}`}>
                    UTC: {probeUtc}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>

        {/* Rendered observation */}
        <div className="mt-4">
          <div className="text-[11px] font-semibold tracking-wider text-[#111113]/55 uppercase">
            Observed Payload ({snapshot.pageTitle})
          </div>
          <p className="mt-1.5 text-[14px] leading-relaxed text-[#111113]/85">
            {snapshot.renderedSummary}
          </p>
          <pre className="mt-3 overflow-x-auto rounded-xl border border-[#111113]/10 bg-[#111113] p-3 font-mono text-[11.5px] leading-relaxed text-[#FAF7F2]/90">
            <code>{snapshot.domSnippet}</code>
          </pre>
        </div>
      </div>

      {/* Decoded drainer selectors */}
      <div className="mt-5 border-t border-[#111113]/10 pt-4">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-semibold tracking-wider text-[#111113]/60 uppercase">
            Decoded EVM Drainer Selectors
          </span>
          <span className="font-mono text-[11px] font-semibold text-[#111113]/70">
            {selectors.length} detected
          </span>
        </div>

        {selectors.length === 0 ? (
          <div className="mt-2.5 flex items-center gap-2 rounded-xl border border-[#111113]/10 bg-[#FAF7F2] px-3.5 py-2.5 text-[13px] text-[#111113]/70">
            <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-700" />
            <span>Zero suspicious approval or Permit2 selectors found.</span>
          </div>
        ) : (
          <ul className="mt-2.5 space-y-2">
            {selectors.map((sel) => (
              <li
                key={sel.selector}
                className="rounded-xl border border-[#F97316]/35 bg-white px-3.5 py-2.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <code className="font-mono text-[12px] font-semibold text-[#C2410C]">
                    {sel.selector}
                  </code>
                  <span className="rounded-full bg-[#111113] px-2 py-0.5 font-mono text-[10px] font-semibold text-[#FF8A3D] uppercase">
                    {sel.risk}
                  </span>
                </div>
                <div className="mt-1 truncate font-mono text-[11px] text-[#111113]/80">
                  {sel.signature}
                </div>
                <p className="mt-1 text-[12px] text-[#111113]/70">{sel.note}</p>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

export function CloakingInspector({ onModeDetected }: CloakingInspectorProps) {
  const [targetUrl, setTargetUrl] = useState<string>(VANTAGE_PRESETS[0].url);
  const [region, setRegion] = useState<VantageRegion>(VANTAGE_PRESETS[0].region);
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [scanError, setScanError] = useState<string | null>(null);
  // Starts empty: showing a synthetic verdict before any probe runs would be the same
  // false-success problem as falling back silently. The placeholder is only shown once the
  // user explicitly asks for a sample.
  const [verdict, setVerdict] = useState<ScanVerdict | null>(null);

  async function handleProbe(nextUrl = targetUrl, nextRegion = region) {
    setIsScanning(true);
    setScanError(null);
    try {
      // A live scan never substitutes a synthetic result. If the API is unreachable the user
      // sees an error, because a fabricated verdict is worse than an honest failure.
      const result = await runScanWithFallback(nextUrl, nextRegion);
      setVerdict(result);
      onModeDetected?.(result.mode);
    } catch (err) {
      setVerdict(null);
      setScanError(
        err instanceof Error
          ? err.message
          : "Scan failed: no verdict was produced. Check that the probe API is running."
      );
    } finally {
      setIsScanning(false);
    }
  }

  /** Explicit opt-in to the synthetic sample. Never automatic. */
  function loadSample() {
    setScanError(null);
    setVerdict(buildDemoScan(targetUrl, region));
    onModeDetected?.("demo");
  }

  useEffect(() => {
    void handleProbe(VANTAGE_PRESETS[0].url, VANTAGE_PRESETS[0].region);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function selectPreset(url: string, presetRegion: VantageRegion) {
    setTargetUrl(url);
    setRegion(presetRegion);
    void handleProbe(url, presetRegion);
  }

  // No verdict yet and not scanning: either the very first probe is in flight, or it failed.
  // Render that state explicitly instead of a fabricated result.
  if (!verdict) {
    return (
      <section className="flex flex-col gap-4 rounded-xl border border-white/10 bg-black/40 p-6">
        <header className="flex items-center justify-between">
          <h2 className="text-sm uppercase tracking-[0.2em] text-white/60">Cloaking Inspector</h2>
          <span className="text-xs text-white/40">
            {isScanning ? "Scanning…" : "No verdict"}
          </span>
        </header>

        {scanError ? (
          <div
            role="alert"
            className="rounded-lg border border-[#FF4D4D]/40 bg-[#FF4D4D]/10 p-4 text-sm text-[#FFB3B3]"
          >
            <p className="font-medium">Scan failed</p>
            <p className="mt-1 text-white/70">{scanError}</p>
            <p className="mt-2 text-xs text-white/40">
              No verdict was produced. A synthetic sample is available below, labelled as a sample.
            </p>
          </div>
        ) : (
          <p className="text-sm text-white/50">
            {isScanning ? "Probing target…" : "Run a probe to see a verdict."}
          </p>
        )}

        <div className="flex flex-wrap gap-3">
          <button
            type="button"
            onClick={() => void handleProbe()}
            disabled={isScanning}
            className="rounded-md border border-white/20 px-4 py-2 text-sm text-white/80 disabled:opacity-40"
          >
            {isScanning ? "Scanning…" : "Retry scan"}
          </button>
          <button
            type="button"
            onClick={loadSample}
            className="rounded-md border border-[#FF8A3D]/40 px-4 py-2 text-sm text-[#FF8A3D]"
          >
            Load synthetic sample
          </button>
        </div>
      </section>
    );
  }

  const isThreat = verdict.verdict === "CLOAKED_DRAINER";
  const probeRuntime = resolveProbeRuntime(verdict);
  const verdictMeta = verdict as VerdictWithProbeSource;
  const verdictDisclaimer = String(
    verdictMeta.verdictDisclaimer ?? verdictMeta.verdict_disclaimer ?? ""
  ).trim();
  const isSyntheticDemo =
    verdict.mode === "demo" || verdictDisclaimer.startsWith("SYNTHETIC_DEMO");
  // A canary/single-host result compares two requests from the same machine. It cannot prove
  // regional cloaking, so the headline must not claim cross-region confirmation.
  const isSingleHost = verdict.mode === "canary";

  return (
    <section id="inspector" className="scroll-mt-20 py-8 sm:py-10">
      <div className="rounded-3xl border border-[#111113]/12 bg-white/80 p-5 shadow-[0_14px_45px_rgba(17,17,19,0.05)] backdrop-blur-sm sm:p-8">
        {/* Section header + API mode pill */}
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <span className="font-mono text-[11px] font-semibold tracking-widest text-[#F97316] uppercase">
              Interactive Geo-Vantage Cloaking Inspector
            </span>
            <h2 className="mt-1 font-serif text-3xl tracking-tight text-[#111113] sm:text-4xl">
              Compare US Datacenter vs. Regional Residential Vantage
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div
              className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-[11.5px] font-medium ${
                probeRuntime.isPlaywright
                  ? "border-[#F97316]/40 bg-[#FFF8F1] text-[#111113]"
                  : "border-[#111113]/12 bg-[#FAF7F2] text-[#111113]/85"
              }`}
              title={probeRuntime.source ? `probe_source: ${probeRuntime.source}` : "Active probe runtime"}
            >
              <Terminal
                className={`h-3.5 w-3.5 ${
                  probeRuntime.isPlaywright ? "text-[#F97316]" : "text-[#111113]/65"
                }`}
              />
              <span className="font-mono text-[10.5px] font-semibold tracking-wider text-[#111113]/55 uppercase">
                Prober
              </span>
              <span className="font-mono text-[11.5px] font-semibold text-[#111113]">
                {probeRuntime.label}
              </span>
            </div>

            <div className="flex items-center gap-2 rounded-full border border-[#111113]/12 bg-[#FAF7F2] px-3.5 py-1.5 text-[12px]">
              <Radio
                className={`h-3.5 w-3.5 ${
                  verdict.mode === "subnet"
                    ? "text-emerald-600"
                    : verdict.mode === "canary"
                    ? "text-sky-600"
                    : "text-[#F97316]"
                }`}
              />
              <span className="font-semibold text-[#111113]">
                {verdict.mode === "subnet"
                  ? "Live Subnet Miners"
                  : verdict.mode === "canary"
                  ? "Single-Host Canary Probe"
                  : "Simulated Fallback"}
              </span>
              <span className="hidden font-mono text-[11px] text-[#111113]/55 sm:inline">
                {verdict.mode === "subnet"
                  ? `(${API_BASE_URL})`
                  : `(${API_BASE_URL} | Single-host fetch or synthetic fallback; not yet distributed geo-egress)`}
              </span>
            </div>
          </div>
        </div>

        {/* Presets */}
        <div className="mt-5 flex flex-wrap items-center gap-2">
          <span className="mr-1 text-[12px] font-semibold text-[#111113]/60">
            Canary &amp; Presets:
          </span>
          {VANTAGE_PRESETS.map((preset) => {
            const active = targetUrl === preset.url && region === preset.region;
            return (
              <button
                key={preset.id}
                type="button"
                onClick={() => selectPreset(preset.url, preset.region)}
                className={`inline-flex cursor-pointer items-center gap-2 rounded-full border px-3 py-1.5 text-[12px] font-medium transition-all ${
                  active
                    ? "border-[#111113] bg-[#111113] text-[#FAF7F2]"
                    : "border-[#111113]/15 bg-[#FAF7F2] text-[#111113] hover:border-[#F97316]"
                }`}
              >
                <span>{preset.label}</span>
                <span
                  className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold ${
                    active ? "bg-[#FF8A3D] text-[#111113]" : "bg-[#111113]/8 text-[#111113]/75"
                  }`}
                >
                  {preset.tag}
                </span>
              </button>
            );
          })}
        </div>

        {/* URL & Region form */}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void handleProbe();
          }}
          className="mt-4 grid gap-3 md:grid-cols-[1fr_230px_auto]"
        >
          <div className="relative">
            <Search className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-[#111113]/45" />
            <input
              type="url"
              required
              aria-label="Target URL to probe"
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="http://127.0.0.1:8090 or https://suspicious-dapp.example"
              className="w-full rounded-xl border border-[#111113]/18 bg-[#FAF7F2] py-3 pr-4 pl-10 font-mono text-[13px] text-[#111113] outline-none transition-colors focus:border-[#F97316] focus:bg-white"
            />
          </div>

          <select
            aria-label="Target Residential Vantage Region"
            value={region}
            onChange={(e) => setRegion(e.target.value as VantageRegion)}
            className="rounded-xl border border-[#111113]/18 bg-[#FAF7F2] px-3.5 py-3 text-[13px] font-medium text-[#111113] outline-none transition-colors focus:border-[#F97316] focus:bg-white"
          >
            {VANTAGE_REGIONS.map((item) => (
              <option key={item.id} value={item.id}>
                {item.label}
              </option>
            ))}
          </select>

          <button
            type="submit"
            disabled={isScanning}
            className="inline-flex cursor-pointer items-center justify-center gap-2 rounded-xl bg-[#111113] px-5 py-3 text-[13px] font-semibold text-[#FAF7F2] shadow-sm transition-all hover:bg-[#F97316] hover:text-[#111113] disabled:cursor-not-allowed disabled:opacity-60"
          >
            {isScanning ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" />
                <span>Probing Cohort...</span>
              </>
            ) : (
              <span>Run Multi-Vantage Probe</span>
            )}
          </button>
        </form>

        {/* Verdict summary banner */}
        <div
          className={`mt-6 flex flex-wrap items-center justify-between gap-4 rounded-2xl border px-4 py-3.5 sm:px-5 ${
            isThreat
              ? "border-[#F97316] bg-[#FF8A3D]/15"
              : "border-emerald-700/25 bg-emerald-50/70"
          }`}
        >
          <div className="flex items-center gap-3">
            {isThreat ? (
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-[#111113] text-[#FF8A3D]">
                <AlertTriangle className="h-4 w-4" />
              </div>
            ) : (
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-emerald-700 text-white">
                <ShieldCheck className="h-4 w-4" />
              </div>
            )}
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-[14px] font-bold tracking-tight text-[#111113]">
                  {isThreat
                    ? isSingleHost
                      // A single-host probe cannot confirm cross-region cloaking: the same host
                      // sent both requests. Say what was actually observed.
                      ? `Drainer Signals Observed (Single-Host Probe): ${verdict.regional.region}`
                      : `Cloaking Confirmed: ${verdict.regional.region} Residential Sees Permit2 Drainer`
                    : isSingleHost
                      ? "Consistent Surface: No Drainer Signals (Single-Host Probe)"
                      : "Consistent Surface: No Regional Geo-Cloaking Detected"}
                </span>
                {isSyntheticDemo && (
                  <span className="inline-flex items-center gap-1 rounded-full border border-amber-700/35 bg-amber-100 px-2.5 py-0.5 font-mono text-[10.5px] font-bold tracking-wide text-amber-950 uppercase">
                    <AlertTriangle className="h-3 w-3 text-amber-800" />
                    SYNTHETIC DEMO (NOT A LIVE SECURITY AUDIT)
                  </span>
                )}
                {isSingleHost && !isSyntheticDemo && (
                  <span className="inline-flex items-center gap-1 rounded-full border border-sky-700/35 bg-sky-100 px-2.5 py-0.5 font-mono text-[10.5px] font-bold tracking-wide text-sky-950 uppercase">
                    SINGLE-HOST PROBE (NOT MULTI-REGION)
                  </span>
                )}
              </div>
              <div className="mt-0.5 flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11.5px] text-[#111113]/75">
                <span>Target: {verdict.targetUrl}</span>
                {/* The field counts distinct /24 prefixes, not ASNs. Saying "ASNs" overstated it. */}
                <span>
                  Distinct /24 prefixes: {verdict.consensusSlash24Count ?? "--"}
                  {isSingleHost ? " (single host, not independent egress)" : ""}
                </span>
                <span>Nonce: {verdict.challengeNonce || "--"}</span>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div className="rounded-full bg-[#111113] px-3.5 py-1.5 font-mono text-[12px] font-semibold text-[#FAF7F2]">
              Cloaking Delta:{" "}
              <span className="text-[#FF8A3D]">{formatNullableScore(verdict.cloakingDelta)}</span>
            </div>
            <div className="inline-flex items-center gap-1.5 rounded-full border border-[#111113]/15 bg-white px-3 py-1.5 font-mono text-[11.5px] font-medium text-[#111113]">
              <Fingerprint className="h-3.5 w-3.5 text-[#F97316]" />
              <span>
                Evidence: {verdict.evidenceHash}{" "}
                <span className="text-[#111113]/55">
                  ({verdict.registryTxHash ? `EVM ${verdict.registryTxHash}` : "Off-chain digest (optional EVM anchor)"})
                </span>
              </span>
            </div>
          </div>
        </div>

        {/* Split-screen comparison */}
        <div className="mt-5 grid gap-5 lg:grid-cols-2">
          <VantageCard
            snapshot={verdict.baseline}
            isThreatSide={false}
            isThreatDetected={isThreat}
          />
          <VantageCard
            snapshot={verdict.regional}
            isThreatSide={true}
            isThreatDetected={isThreat}
          />
        </div>
      </div>
    </section>
  );
}
