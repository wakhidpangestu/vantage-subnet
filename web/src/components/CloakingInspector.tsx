"use client";

import React, { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Blocks,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Fingerprint,
  Globe2,
  Loader2,
  Radio,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Zap,
} from "lucide-react";
import type {
  ApiMode,
  ExternalProbeTarget,
  ScanVerdict,
  VantageRegion,
  VantageSideSnapshot,
} from "@/lib/types";
import {
  API_BASE_URL,
  ScanUnavailableError,
  VANTAGE_PRESETS,
  VANTAGE_REGIONS,
  buildDemoScan,
  formatLatencyMs,
  normalizeTargetUrlInput,
  resolveEngineRuntime,
  runScanWithFallback,
} from "@/lib/vantage-data";

interface CloakingInspectorProps {
  onModeDetected?: (mode: ApiMode) => void;
  externalTarget?: ExternalProbeTarget | null;
  onScanCompleted?: () => void;
}

interface ScanErrorState {
  httpStatus?: number;
  detail: string;
}

function formatNullableScore(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return "--";
  }
  return value.toFixed(2);
}

function compactHex(value: string | null | undefined, head = 10, tail = 8): string {
  const clean = (value ?? "").trim();
  if (!clean || clean === "--") return "--";
  if (clean.length <= head + tail + 3) return clean;
  return `${clean.slice(0, head)}...${clean.slice(-tail)}`;
}

function resolveProbeRuntime(verdict: ScanVerdict | null): {
  label: string;
  isPlaywright: boolean;
  source: string;
} {
  const rawSource = String(verdict?.probeSource ?? "").trim();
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
  const resolvedIp = (snapshot.resolvedTargetIp ?? "").trim();
  const probeUtc = (snapshot.probeTimestampUtc ?? "").trim();
  const tlsSha = (snapshot.tlsCertSha256 ?? "").trim();
  const dnsAnswers = snapshot.dnsAnswers ?? [];
  const hasWitnessMeta = Boolean(resolvedIp || probeUtc || tlsSha || dnsAnswers.length > 0);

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
              {snapshot.asnLabel ?? "--"} ({snapshot.asnTier})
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
              {snapshot.httpStatus || "--"} / {formatLatencyMs(snapshot.latencyMs)}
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
            <div
              className="mt-0.5 truncate font-mono text-[12px] font-semibold text-[#111113]"
              title={snapshot.domHash}
            >
              {snapshot.domHash}
            </div>
            {hasWitnessMeta && (
              <div className="mt-1 space-y-0.5 font-mono text-[10px] leading-tight text-[#111113]/65">
                {resolvedIp && (
                  <div className="truncate" title={`Resolved Target IP: ${resolvedIp}`}>
                    IP: {resolvedIp}
                  </div>
                )}
                {dnsAnswers.length > 0 && (
                  <div className="truncate" title={`DNS Answers: ${dnsAnswers.join(", ")}`}>
                    DNS: {dnsAnswers.join(", ")}
                  </div>
                )}
                {tlsSha && (
                  <div className="truncate" title={`TLS Cert SHA-256: ${tlsSha}`}>
                    TLS: {tlsSha.length > 14 ? `${tlsSha.slice(0, 14)}...` : tlsSha}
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
            <span>Zero suspicious approval or drainer selectors found.</span>
          </div>
        ) : (
          <ul className="mt-2.5 space-y-2">
            {selectors.map((sel, idx) => (
              <li
                key={`${sel.selector}-${idx}`}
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

export function CloakingInspector({
  onModeDetected,
  externalTarget,
  onScanCompleted,
}: CloakingInspectorProps) {
  const [targetUrl, setTargetUrl] = useState<string>(VANTAGE_PRESETS[0].url);
  const [region, setRegion] = useState<VantageRegion>(VANTAGE_PRESETS[0].region);
  const [liveProbe, setLiveProbe] = useState<boolean>(true);
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [scanError, setScanError] = useState<ScanErrorState | null>(null);
  const [verdict, setVerdict] = useState<ScanVerdict | null>(null);
  const [copiedHash, setCopiedHash] = useState<boolean>(false);
  const requestSeqRef = useRef<number>(0);
  const lastExternalNonceRef = useRef<number | null>(null);

  async function handleProbe(
    rawUrl = targetUrl,
    nextRegion = region,
    nextLiveProbe = liveProbe
  ) {
    const normalizedUrl = normalizeTargetUrlInput(rawUrl);
    if (!normalizedUrl) return;
    setTargetUrl(normalizedUrl);

    const seq = ++requestSeqRef.current;
    setIsScanning(true);
    setScanError(null);
    setCopiedHash(false);
    try {
      const result = await runScanWithFallback(normalizedUrl, nextRegion, {
        liveProbe: nextLiveProbe,
      });
      if (seq !== requestSeqRef.current) return;
      setVerdict(result);
      onModeDetected?.(result.mode);
      if (!result.isSimulated && result.mode !== "demo") {
        onScanCompleted?.();
      }
    } catch (err) {
      if (seq !== requestSeqRef.current) return;
      setVerdict(null);
      if (err instanceof ScanUnavailableError) {
        setScanError({
          httpStatus: err.httpStatus,
          detail: err.detail ?? err.message,
        });
      } else {
        setScanError({
          detail:
            err instanceof Error
              ? err.message
              : "Scan failed: no verdict was produced. Check that the probe API is running.",
        });
      }
    } finally {
      if (seq === requestSeqRef.current) {
        setIsScanning(false);
      }
    }
  }

  /** Explicit opt-in to the local synthetic sample. Never automatic. */
  function loadSample() {
    const normalized = normalizeTargetUrlInput(targetUrl) || VANTAGE_PRESETS[0].url;
    setTargetUrl(normalized);
    requestSeqRef.current += 1;
    setIsScanning(false);
    setScanError(null);
    setCopiedHash(false);
    setVerdict(buildDemoScan(normalized, region));
    onModeDetected?.("demo");
  }

  async function copyEvidenceHash() {
    if (!verdict?.evidenceHash || verdict.evidenceHash === "--") return;
    try {
      await navigator.clipboard.writeText(verdict.evidenceHash);
      setCopiedHash(true);
      window.setTimeout(() => setCopiedHash(false), 2000);
    } catch {
      // Clipboard API unavailable in non-secure context
    }
  }

  useEffect(() => {
    void handleProbe(VANTAGE_PRESETS[0].url, VANTAGE_PRESETS[0].region, true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!externalTarget || externalTarget.nonce === lastExternalNonceRef.current) {
      return;
    }
    lastExternalNonceRef.current = externalTarget.nonce;
    const normalized = normalizeTargetUrlInput(externalTarget.url);
    if (!normalized) return;
    setTargetUrl(normalized);
    setRegion(externalTarget.region);
    const el = document.getElementById("inspector");
    if (el) {
      el.scrollIntoView({ behavior: "smooth", block: "start" });
    }
    void handleProbe(normalized, externalTarget.region, true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [externalTarget]);

  function selectPreset(url: string, presetRegion: VantageRegion) {
    setTargetUrl(url);
    setRegion(presetRegion);
    void handleProbe(url, presetRegion, liveProbe);
  }

  const probeRuntime = resolveProbeRuntime(verdict);
  const engineRuntime = resolveEngineRuntime(verdict?.engine);
  const isThreat = verdict?.verdict === "CLOAKED_DRAINER";
  const verdictDisclaimer = (verdict?.verdictDisclaimer ?? "").trim();
  const isSyntheticDemo =
    verdict !== null &&
    (verdict.mode === "demo" ||
      verdict.isSimulated === true ||
      verdictDisclaimer.startsWith("SYNTHETIC_DEMO"));
  const isSingleHost = verdict !== null && verdict.mode === "canary" && !isSyntheticDemo;
  const isSubnetConsensus = verdict !== null && verdict.mode === "subnet" && !isSyntheticDemo;
  const primarySignalLabel =
    verdict?.regional.selectors[0]?.selector || "DOM Divergence";
  const strippedParams = verdict?.strippedParams ?? [];
  const registryCommitment = verdict?.registryCommitment ?? null;

  function buildVerdictHeadline(): string {
    if (!verdict) return "";
    if (isSyntheticDemo) {
      return isThreat
        ? `Simulated Sample: ${verdict.regional.region} Shows ${primarySignalLabel} Signal`
        : "Simulated Sample: Consistent Surface (No Cloaking Signals)";
    }
    if (isThreat) {
      if (isSubnetConsensus) {
        return `Subnet Consensus Confirmed: ${verdict.regional.region} Miners Observed ${primarySignalLabel}`;
      }
      if (isSingleHost) {
        return `Drainer Signals Observed (Single-Host Probe): ${verdict.regional.region} (${primarySignalLabel})`;
      }
      return `Cloaking Confirmed: ${verdict.regional.region} Residential Sees ${primarySignalLabel}`;
    }
    return isSingleHost
      ? "Consistent Surface: No Drainer Signals (Single-Host Probe)"
      : "Consistent Surface: No Regional Geo-Cloaking Detected";
  }

  return (
    <section id="inspector" className="scroll-mt-24 py-8 sm:py-10">
      <div className="rounded-3xl border border-[#111113]/12 bg-white/85 p-5 shadow-[0_14px_45px_rgba(17,17,19,0.05)] sm:p-8">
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
                engineRuntime.isRust
                  ? "border-[#F97316]/45 bg-[#111113] text-[#FAF7F2]"
                  : "border-[#111113]/12 bg-[#FAF7F2] text-[#111113]/85"
              }`}
              title={`engine: ${engineRuntime.rawEngine}`}
            >
              <Cpu
                className={`h-3.5 w-3.5 ${
                  engineRuntime.isRust ? "text-[#FF8A3D]" : "text-[#111113]/65"
                }`}
              />
              <span
                className={`font-mono text-[10.5px] font-semibold tracking-wider uppercase ${
                  engineRuntime.isRust ? "text-[#FAF7F2]/65" : "text-[#111113]/55"
                }`}
              >
                Engine
              </span>
              <span
                className={`font-mono text-[11.5px] font-semibold ${
                  engineRuntime.isRust ? "text-[#FF8A3D]" : "text-[#111113]"
                }`}
              >
                {engineRuntime.label}
              </span>
            </div>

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
                  verdict?.mode === "subnet"
                    ? "text-emerald-600"
                    : verdict?.mode === "canary"
                    ? "text-sky-600"
                    : "text-[#F97316]"
                }`}
              />
              <span className="font-semibold text-[#111113]">
                {verdict?.mode === "subnet"
                  ? "Live Subnet Miners"
                  : verdict?.mode === "canary"
                  ? "Single-Host Canary Probe"
                  : verdict
                  ? "Simulated Sample"
                  : isScanning
                  ? "Probing..."
                  : "Awaiting Probe"}
              </span>
              <span className="hidden font-mono text-[11px] text-[#111113]/55 sm:inline">
                ({API_BASE_URL})
              </span>
            </div>
          </div>
        </div>

        {/* Presets + Live HTTP Probe toggle */}
        <div className="mt-5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <span className="mr-1 text-[12px] font-semibold text-[#111113]/60">
              Live Canary Kits:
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

          <div className="flex flex-wrap items-center gap-2">
            <label className="inline-flex cursor-pointer items-center gap-2 rounded-full border border-[#111113]/15 bg-[#FAF7F2] px-3 py-1.5 text-[12px] font-medium text-[#111113]">
              <input
                type="checkbox"
                checked={liveProbe}
                onChange={(e) => setLiveProbe(e.target.checked)}
                className="h-3.5 w-3.5 accent-[#F97316]"
              />
              <span>Live HTTP Probe</span>
            </label>
            <button
              type="button"
              onClick={() => void handleProbe(targetUrl, region, false)}
              disabled={isScanning}
              className="cursor-pointer rounded-full border border-[#111113]/15 bg-white px-3 py-1.5 text-[12px] font-semibold text-[#111113]/80 transition-colors hover:border-[#F97316] hover:text-[#111113] disabled:cursor-not-allowed disabled:opacity-50"
            >
              Run Demo Simulation
            </button>
          </div>
        </div>

        {/* URL & Region form (type="text" with bare domain auto-normalization) */}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void handleProbe(targetUrl, region, liveProbe);
          }}
          className="mt-4 grid gap-3 md:grid-cols-[1fr_230px_auto]"
        >
          <div className="relative">
            <Search className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-[#111113]/45" />
            <input
              type="text"
              required
              aria-label="Target URL or domain to probe"
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="http://127.0.0.1:8090/permit2-kit or app.uniswap.org"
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
                <span>Probing Target...</span>
              </>
            ) : (
              <span>Run Vantage Probe</span>
            )}
          </button>
        </form>

        {/* Warm-paper inline error alert (never unmounts controls) */}
        {scanError && (
          <div
            role="alert"
            className="mt-6 rounded-2xl border border-red-700/25 bg-[#FEF2F2] p-4 text-[#111113] sm:p-5"
          >
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="flex items-start gap-3">
                <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-red-700 text-white">
                  <AlertTriangle className="h-4 w-4" />
                </div>
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-[14px] font-bold text-[#991B1B]">
                      Probe Failed (No Verdict Produced)
                    </span>
                    {scanError.httpStatus !== undefined && (
                      <span className="rounded-full border border-red-700/25 bg-white px-2.5 py-0.5 font-mono text-[11px] font-semibold text-[#991B1B]">
                        HTTP {scanError.httpStatus}
                      </span>
                    )}
                  </div>
                  <p className="mt-1 font-mono text-[12.5px] leading-relaxed text-[#111113]/85">
                    {scanError.detail}
                  </p>
                  <p className="mt-1.5 text-[12px] text-[#57534E]">
                    Failed probes never fabricate a live verdict. Adjust the URL, toggle Live HTTP
                    Probe, or explicitly load a labelled synthetic sample below.
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => void handleProbe(targetUrl, region, liveProbe)}
                  disabled={isScanning}
                  className="cursor-pointer rounded-full border border-[#111113]/20 bg-white px-3.5 py-1.5 text-[12px] font-semibold text-[#111113] transition-colors hover:border-[#F97316] disabled:opacity-50"
                >
                  Retry Probe
                </button>
                <button
                  type="button"
                  onClick={loadSample}
                  className="cursor-pointer rounded-full bg-[#111113] px-3.5 py-1.5 text-[12px] font-semibold text-[#FAF7F2] transition-colors hover:bg-[#F97316] hover:text-[#111113]"
                >
                  Load Synthetic Sample
                </button>
              </div>
            </div>
          </div>
        )}

        {/* Loading state before first verdict arrives */}
        {!verdict && !scanError && (
          <div className="mt-6 flex items-center gap-3 rounded-2xl border border-dashed border-[#111113]/15 bg-[#FAF7F2] px-5 py-6 text-[13px] text-[#111113]/75">
            {isScanning ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin text-[#F97316]" />
                <span>
                  Running {liveProbe ? "live HTTP probe" : "demo simulation"} against{" "}
                  <span className="font-mono font-semibold text-[#111113]">{targetUrl}</span>...
                </span>
              </>
            ) : (
              <span>Select a preset or submit a URL above to run a Vantage probe.</span>
            )}
          </div>
        )}

        {/* Verdict summary banner + split-screen comparison */}
        {verdict && (
          <>
            <div
              className={`mt-6 flex flex-col gap-3 rounded-2xl border px-4 py-3.5 sm:px-5 ${
                isThreat
                  ? "border-[#F97316] bg-[#FF8A3D]/15"
                  : "border-emerald-700/25 bg-emerald-50/70"
              }`}
            >
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="flex items-start gap-3">
                  {isThreat ? (
                    <div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-[#111113] text-[#FF8A3D]">
                      <AlertTriangle className="h-4 w-4" />
                    </div>
                  ) : (
                    <div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-emerald-700 text-white">
                      <ShieldCheck className="h-4 w-4" />
                    </div>
                  )}
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-[14px] font-bold tracking-tight text-[#111113]">
                        {buildVerdictHeadline()}
                      </span>
                      {isSyntheticDemo && (
                        <span className="inline-flex items-center gap-1 rounded-full border border-amber-700/35 bg-amber-100 px-2.5 py-0.5 font-mono text-[10.5px] font-bold tracking-wide text-amber-950 uppercase">
                          <AlertTriangle className="h-3 w-3 text-amber-800" />
                          SYNTHETIC DEMO (NOT A LIVE SECURITY AUDIT)
                        </span>
                      )}
                      {isSingleHost && (
                        <span className="inline-flex items-center gap-1 rounded-full border border-sky-700/35 bg-sky-100 px-2.5 py-0.5 font-mono text-[10.5px] font-bold tracking-wide text-sky-950 uppercase">
                          SINGLE-HOST PROBE (NOT MULTI-REGION)
                        </span>
                      )}
                      {isSubnetConsensus && (
                        <span className="inline-flex items-center gap-1 rounded-full border border-emerald-700/35 bg-emerald-100 px-2.5 py-0.5 font-mono text-[10.5px] font-bold tracking-wide text-emerald-950 uppercase">
                          VALIDATOR CONSENSUS
                        </span>
                      )}
                      {!isSyntheticDemo && (
                        <span
                          className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-mono text-[10.5px] font-semibold ${
                            verdict.cached
                              ? "border-[#111113]/20 bg-white text-[#111113]"
                              : "border-[#F97316]/35 bg-[#FFF8F1] text-[#C2410C]"
                          }`}
                        >
                          <Zap className="h-3 w-3" />
                          {verdict.cached ? "Cached (<1ms)" : "Fresh Probe"}
                        </span>
                      )}
                      {strippedParams.length > 0 && (
                        <span
                          className="inline-flex items-center gap-1 rounded-full border border-[#111113]/20 bg-white px-2.5 py-0.5 font-mono text-[10.5px] font-semibold text-[#111113]"
                          title={`Sanitized sensitive query params: ${strippedParams.join(", ")}`}
                        >
                          Stripped Params: {strippedParams.join(", ")}
                        </span>
                      )}
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11.5px] text-[#111113]/75">
                      <span className="max-w-full truncate">Target: {verdict.targetUrl}</span>
                      <span>
                        Distinct /24 prefixes: {verdict.consensusSlash24Count ?? "--"}
                        {isSingleHost ? " (single host, not independent egress)" : ""}
                      </span>
                      <span>Nonce: {verdict.challengeNonce ?? "--"}</span>
                      {verdict.creditsRemaining !== null &&
                        verdict.creditsRemaining !== undefined && (
                          <span>Credits left: {verdict.creditsRemaining}</span>
                        )}
                    </div>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <div className="rounded-full bg-[#111113] px-3.5 py-1.5 font-mono text-[12px] font-semibold text-[#FAF7F2]">
                    Cloaking Delta:{" "}
                    <span className="text-[#FF8A3D]">
                      {formatNullableScore(verdict.cloakingDelta)}
                    </span>
                  </div>

                  <div className="inline-flex max-w-full items-center gap-1.5 rounded-full border border-[#111113]/15 bg-white px-3 py-1.5 font-mono text-[11.5px] font-medium text-[#111113]">
                    <Fingerprint className="h-3.5 w-3.5 shrink-0 text-[#F97316]" />
                    <span className="truncate" title={verdict.evidenceHash}>
                      Evidence: {compactHex(verdict.evidenceHash, 10, 8)}
                    </span>
                    {verdict.evidenceHash && verdict.evidenceHash !== "--" && (
                      <button
                        type="button"
                        onClick={() => void copyEvidenceHash()}
                        aria-label="Copy full evidence hash"
                        title="Copy full evidence hash"
                        className="ml-1 inline-flex shrink-0 cursor-pointer items-center gap-1 rounded-full border border-[#111113]/15 bg-[#FAF7F2] px-2 py-0.5 text-[10.5px] font-semibold text-[#111113] transition-colors hover:border-[#F97316]"
                      >
                        {copiedHash ? (
                          <>
                            <Check className="h-3 w-3 text-emerald-700" />
                            <span>Copied</span>
                          </>
                        ) : (
                          <>
                            <Copy className="h-3 w-3 text-[#111113]/70" />
                            <span>Copy</span>
                          </>
                        )}
                      </button>
                    )}
                  </div>
                </div>
              </div>

              {/* Optional Registry Commitment preview */}
              {(registryCommitment || verdict.registryTxHash) && (
                <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#111113]/10 pt-2.5 font-mono text-[11px] text-[#111113]/75">
                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
                    <span className="inline-flex items-center gap-1.5 font-semibold text-[#111113]">
                      <Blocks className="h-3.5 w-3.5 text-[#F97316]" />
                      Registry Commitment:
                    </span>
                    {registryCommitment?.domainHash && (
                      <span title={registryCommitment.domainHash}>
                        Domain Hash: {compactHex(registryCommitment.domainHash, 10, 8)}
                      </span>
                    )}
                    {registryCommitment?.reportId && (
                      <span title={registryCommitment.reportId}>
                        Report ID: {compactHex(registryCommitment.reportId, 10, 8)}
                      </span>
                    )}
                  </div>
                  <span className="text-[#111113]/65">
                    {verdict.registryTxHash
                      ? `Anchored Tx: ${compactHex(verdict.registryTxHash, 10, 8)}`
                      : "Deterministic off-chain digest (ready for VantageThreatRegistry.sol)"}
                  </span>
                </div>
              )}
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
          </>
        )}
      </div>
    </section>
  );
}
