"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  SfCheckIcon,
  SfGuardShieldIcon,
  SfPlayIcon,
  SfRefreshIcon,
  SfShieldCheckIcon,
  SfTelemetryGlobeIcon,
  SfXIcon,
} from "@/components/AppleIcons";
import type { VantageRegion } from "@/lib/types";
import {
  GUARD_PRESETS,
  type GuardEvaluationResult,
  RPC_METHODS,
  evaluateGuard,
} from "@/lib/guard";
import { VANTAGE_REGIONS, formatLatencyMs } from "@/lib/vantage-data";
import { findRealCaseByUrl } from "@/lib/real-cases";
import { VantageLogo } from "@/components/brand/VantageLogo";
import { CircuitFlash } from "@/components/motion/CircuitFlash";

export function PreClickGuardShowcase({ embedded = false }: { embedded?: boolean }) {
  const [presetId, setPresetId] = useState(GUARD_PRESETS[0].id);
  const [originUrl, setOriginUrl] = useState(GUARD_PRESETS[0].originUrl);
  const [region, setRegion] = useState<VantageRegion>(GUARD_PRESETS[0].region);
  const [method, setMethod] = useState(GUARD_PRESETS[0].method);
  const [params, setParams] = useState<unknown[]>(GUARD_PRESETS[0].params);
  const [result, setResult] = useState<GuardEvaluationResult | null>(null);
  const [loading, setLoading] = useState(false);
  const seqRef = useRef(0);

  const runCheck = useCallback(
    async (
      targetOrigin: string,
      targetRegion: VantageRegion,
      rpcMethod: string,
      rpcParams: unknown[],
    ) => {
      const seq = ++seqRef.current;
      setLoading(true);
      try {
        const res = await evaluateGuard(targetOrigin, targetRegion, rpcMethod, rpcParams);
        if (seq !== seqRef.current) return;
        setResult(res);
      } finally {
        if (seq === seqRef.current) setLoading(false);
      }
    },
    [],
  );

  useEffect(() => {
    void runCheck(
      GUARD_PRESETS[0].originUrl,
      GUARD_PRESETS[0].region,
      GUARD_PRESETS[0].method,
      GUARD_PRESETS[0].params,
    );
  }, [runCheck]);

  function handlePresetSelect(id: string) {
    const preset = GUARD_PRESETS.find((p) => p.id === id);
    if (!preset) return;
    setPresetId(preset.id);
    setOriginUrl(preset.originUrl);
    setRegion(preset.region);
    setMethod(preset.method);
    setParams(preset.params);
    void runCheck(preset.originUrl, preset.region, preset.method, preset.params);
  }

  function handleSubmit(event: React.FormEvent) {
    event.preventDefault();
    void runCheck(originUrl, region, method, params);
  }

  return (
    <section
      id="guard"
      className={embedded ? "scroll-mt-24 pb-8" : "scroll-mt-24 pb-16"}
    >
      <div className="mx-auto max-w-[1240px] px-4 md:px-6">
        <div className="max-w-2xl">
          <h1 className="text-[22px] leading-[1.15] font-medium tracking-[-0.025em] text-fg sm:text-[30px]">
            Intercept cloaked signatures before the wallet prompt
          </h1>
          <p className="mt-1.5 text-[13px] leading-relaxed text-muted sm:text-[14px]">
            Test POST /v1/rpc and GET /v1/check with Permit2, Seaport, ERC-20 approval, Solana
            signing, and verified clean payloads. Dangerous signing calls on flagged or unverified
            origins return deterministic JSON-RPC -32000 blocks.
          </p>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-5 sm:mt-6 lg:grid-cols-12 lg:gap-6">
          {/* Left Column: User-First Interactive RPC Tester */}
          <div className="min-w-0 rounded-card border border-white/[.08] bg-card-grad p-4 shadow-soft sm:p-6 lg:col-span-7">
            <p className="mb-3.5 text-[12.5px] leading-relaxed text-dim">
              Test how Vantage blocks a malicious wallet prompt before MetaMask or Phantom ever pops up.
            </p>
            <form onSubmit={handleSubmit} className="space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="min-w-0 sm:col-span-2">
                  <label htmlFor="guard-origin" className="block text-[12px] font-medium text-text">
                    dApp Origin URL
                  </label>
                  <div className="mt-1.5 flex h-12 min-w-0 items-center gap-2 rounded-tile border border-white/[.1] bg-field px-3.5 transition-colors focus-within:border-white/35 focus-within:ring-2 focus-within:ring-white/10">
                    <SfTelemetryGlobeIcon className="size-4 shrink-0 text-dim" aria-hidden="true" />
                    <input
                      id="guard-origin"
                      type="text"
                      inputMode="url"
                      autoCapitalize="none"
                      autoCorrect="off"
                      spellCheck={false}
                      value={originUrl}
                      onChange={(e) => {
                        setPresetId("custom");
                        setOriginUrl(e.target.value);
                      }}
                      placeholder="https://app.uniswap.org"
                      className="h-full min-w-0 flex-1 bg-transparent font-mono text-[16px] text-fg placeholder:text-dim focus:outline-none sm:text-[13px]"
                    />
                    {originUrl.length > 0 && (
                      <button
                        type="button"
                        onClick={() => {
                          setPresetId("custom");
                          setOriginUrl("");
                        }}
                        aria-label="Clear origin URL"
                        className="inline-flex size-7 shrink-0 items-center justify-center rounded-full text-dim transition-colors hover:bg-white/[.08] hover:text-fg"
                      >
                        <SfXIcon className="size-3.5" aria-hidden="true" />
                      </button>
                    )}
                  </div>
                </div>
                <div className="min-w-0">
                  <label htmlFor="guard-region" className="block text-[12px] font-medium text-text">
                    Vantage Region
                  </label>
                  <select
                    id="guard-region"
                    value={region}
                    onChange={(e) => {
                      setPresetId("custom");
                      setRegion(e.target.value as VantageRegion);
                    }}
                    className="select-caret mt-1.5 h-12 w-full rounded-tile border border-white/[.1] bg-inset px-3 font-mono text-[16px] text-fg focus:border-white/35 focus:outline-none sm:text-[13px]"
                  >
                    {VANTAGE_REGIONS.map((item) => (
                      <option key={item.id} value={item.id}>
                        {item.id}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
                <div className="min-w-0 flex-1">
                  <label htmlFor="guard-method" className="block text-[12px] font-medium text-text">
                    JSON-RPC Method
                  </label>
                  <select
                    id="guard-method"
                    value={method}
                    onChange={(e) => {
                      setPresetId("custom");
                      setMethod(e.target.value);
                    }}
                    className="select-caret mt-1.5 h-12 w-full rounded-tile border border-white/[.1] bg-inset px-3 font-mono text-[16px] text-fg focus:border-white/35 focus:outline-none sm:text-[13px]"
                  >
                    {RPC_METHODS.map((m) => (
                      <option key={m} value={m}>
                        {m}
                      </option>
                    ))}
                  </select>
                </div>
                <button
                  type="submit"
                  disabled={loading}
                  className="inline-flex h-12 w-full shrink-0 items-center justify-center gap-2 rounded-full bg-mint px-6 text-[14px] font-medium text-primary-fg shadow-[0_10px_30px_-8px_rgba(134,239,172,.4)] transition-colors hover:bg-[#a7f3c4] disabled:opacity-60 sm:w-auto sm:text-[13px]"
                >
                  {loading ? (
                    <SfRefreshIcon className="size-4 spin-slow" aria-hidden="true" />
                  ) : (
                    <SfPlayIcon className="size-3.5" aria-hidden="true" />
                  )}
                  <span>{loading ? "Checking..." : "Evaluate Guard"}</span>
                </button>
              </div>
            </form>

            <div className="mt-4 border-t border-white/[.07] pt-3.5">
              <div className="mb-2 flex items-center justify-between gap-2 text-[11.5px] text-dim">
                <span className="font-medium">Quick sample payloads</span>
                <span className="font-mono text-[10.5px] sm:hidden">Swipe presets</span>
              </div>
              <div className="-mx-1 flex items-center gap-1.5 overflow-x-auto px-1 pb-1 sm:mx-0 sm:flex-wrap sm:overflow-visible sm:px-0 sm:pb-0">
                {GUARD_PRESETS.map((preset) => {
                  const active = presetId === preset.id;
                  return (
                    <button
                      key={preset.id}
                      type="button"
                      onClick={() => handlePresetSelect(preset.id)}
                      aria-pressed={active}
                      className={`shrink-0 whitespace-nowrap rounded-full border px-3.5 py-1.5 text-[12px] transition-colors ${
                        active
                          ? "border-transparent bg-primary font-medium text-primary-fg"
                          : "border-white/[.08] bg-inset text-muted hover:text-fg"
                      }`}
                    >
                      {preset.label}
                    </button>
                  );
                })}
              </div>
            </div>

            {result && (
              <div className="mt-5 min-w-0 space-y-4">
                <div
                  className={`flex flex-wrap items-center justify-between gap-3 rounded-inner border p-3.5 sm:p-4 ${
                    result.blocked
                      ? "border-red/40 bg-[#2a1719]"
                      : "border-green/35 bg-[#16261c]"
                  }`}
                >
                  <div className="flex min-w-0 items-start gap-2.5">
                    {result.blocked ? (
                      <SfGuardShieldIcon className="mt-0.5 size-5 shrink-0 text-red" aria-hidden="true" />
                    ) : (
                      <SfShieldCheckIcon className="mt-0.5 size-5 shrink-0 text-green" aria-hidden="true" />
                    )}
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className={`text-[14px] font-medium ${result.blocked ? "text-red" : "text-green"}`}>
                          {result.blocked
                            ? "Blocked before wallet popup opened"
                            : result.verdict === "WARNING"
                              ? "Flagged for manual review"
                              : "Allowed: safe origin verified"}
                        </span>
                        <span
                          data-testid="guard-verdict"
                          className={`rounded-chip border px-2 py-0.5 font-mono text-[11px] font-semibold ${
                            result.blocked
                              ? "border-red/40 bg-red/10 text-red"
                              : "border-green/35 bg-green/10 text-green"
                          }`}
                        >
                          {result.blocked
                            ? "BLOCKED (-32000)"
                            : result.verdict === "WARNING"
                              ? "WARNING"
                              : "SAFE_PASS"}
                        </span>
                      </div>
                      <div className="mt-1 break-words text-[12.5px] text-fg/85">
                        {result.check.reason}
                      </div>
                    </div>
                  </div>
                  <div
                    className={`font-mono text-[11.5px] tabular-nums sm:text-[12px] ${
                      result.source === "live_rpc_gateway" ? "text-green" : "text-yellow"
                    }`}
                  >
                    {result.source === "live_rpc_gateway"
                      ? "Live Rust Gateway (POST /v1/rpc)"
                      : result.source === "scan_backed_mirror"
                        ? "Live Gateway Scan (POST /v1/scan)"
                        : "Offline Reference Replay (Gateway Unreachable)"}{" "}
                    · {formatLatencyMs(result.latencyMs)}
                  </div>
                </div>

                <div className="min-w-0">
                  <div className="mb-1.5 text-[12px] text-dim">
                    JSON-RPC response payload (POST /v1/rpc)
                  </div>
                  <pre className="max-w-full overflow-x-auto rounded-inner border border-white/[.07] bg-[#0b0b0d] p-3 font-mono text-[11.5px] leading-relaxed text-fg sm:p-3.5 sm:text-[12px]">
                    <code>{JSON.stringify(result.rpcResponse, null, 2)}</code>
                  </pre>
                </div>
              </div>
            )}
          </div>

          {/* Right Column: Chrome MV3 Extension Panel */}
          <div className="min-w-0 lg:col-span-5">
            <div className="flex h-full flex-col justify-between rounded-card border border-white/[.08] bg-card-grad p-4 shadow-soft sm:p-6">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <VantageLogo size={22} badge="MV3" />
                  <span className="font-mono text-[11.5px] text-green">
                    Chrome / Brave Extension
                  </span>
                </div>

                <h2 className="mt-4 text-[19px] font-medium tracking-[-0.015em] text-fg">
                  Unpacked Wallet Guard Extension
                </h2>

                <CircuitFlash
                  className="mt-4"
                  verdictMode={result ? (result.blocked ? "blocked" : "safe") : "idle"}
                  targetLabel={originUrl}
                  region={result?.check.targetRegion ?? region}
                  deltaBps={
                    result?.check.cloakingDeltaBps ||
                    (result?.blocked
                      ? Math.round((findRealCaseByUrl(originUrl)?.cloakingDelta ?? 0.895) * 10000)
                      : 0)
                  }
                  method={method}
                />

                <p className="mt-4 text-[14px] leading-relaxed text-muted">
                  Wraps EIP-1193, EIP-6963, and Solana wallet providers in the browser before
                  signing prompts appear, routing mutating calls through your configured Vantage gateway.
                </p>

                <ul className="mt-5 space-y-2.5 border-t border-white/[.07] pt-4 text-[13px] text-fg">
                  <li className="flex items-start gap-2.5">
                    <SfCheckIcon className="mt-0.5 size-4 shrink-0 text-green" aria-hidden="true" />
                    <span>
                      Open <code className="font-mono text-[12px]">chrome://extensions</code> and
                      enable Developer Mode.
                    </span>
                  </li>
                  <li className="flex items-start gap-2.5">
                    <SfCheckIcon className="mt-0.5 size-4 shrink-0 text-green" aria-hidden="true" />
                    <span>
                      Select Load Unpacked and choose the{" "}
                      <code className="font-mono text-[12px]">extension/</code> folder in this
                      repository.
                    </span>
                  </li>
                  <li className="flex items-start gap-2.5">
                    <SfCheckIcon className="mt-0.5 size-4 shrink-0 text-green" aria-hidden="true" />
                    <span>
                      Keep default{" "}
                      <code className="break-words font-mono text-[12px]">
                        http://127.0.0.1:8080
                      </code>{" "}
                      for local vantage cluster testing (or enter your deployed HTTPS gateway URL)
                      and toggle Strict Fail-Closed Mode when needed.
                    </span>
                  </li>
                </ul>
              </div>

              <div className="mt-5 rounded-inner border border-white/[.07] bg-[#0b0b0d] p-4 font-mono text-[12px]">
                <div
                  className={`flex items-center justify-between ${
                    result && !result.blocked ? "text-green" : "text-red"
                  }`}
                >
                  <span className="font-semibold">
                    {result && !result.blocked ? "VANTAGE CLEAR" : "VANTAGE INTERCEPT"}
                  </span>
                  <span>{result && !result.blocked ? "SAFE_PASS" : "code -32000"}</span>
                </div>
                <div className="mt-1.5 truncate text-fg">
                  {result && !result.blocked
                    ? `${method} cleared on verified baseline`
                    : `${method} blocked on flagged origin`}
                </div>
                <div className="mt-1 truncate text-[11px] text-dim">
                  {result?.check.reason ||
                    "Permit2.PermitSingle spender mismatch matched residential quorum evidence"}
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
