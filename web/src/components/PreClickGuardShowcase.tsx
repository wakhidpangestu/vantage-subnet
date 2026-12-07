"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import { Check, RefreshCw, ShieldAlert, ShieldCheck } from "lucide-react";
import type { VantageRegion } from "@/lib/types";
import {
  GUARD_PRESETS,
  type GuardEvaluationResult,
  RPC_METHODS,
  evaluateGuard,
} from "@/lib/guard";
import { VANTAGE_REGIONS, formatLatencyMs } from "@/lib/vantage-data";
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
      className={embedded ? "scroll-mt-24 pb-12 sm:pb-14" : "scroll-mt-24 pb-20 sm:pb-24"}
    >
      <div className="mx-auto max-w-[1440px] px-5 sm:px-8 lg:px-10">
        <div className="max-w-2xl">
          <h2 className="text-[22px] leading-[1.15] font-bold tracking-[-0.02em] text-foreground sm:text-[26px]">
            Intercept cloaked signatures before the wallet prompt
          </h2>
          <p className="mt-2 text-[14px] leading-[1.6] text-muted-foreground">
            Test POST /v1/rpc and GET /v1/check with Permit2, Seaport, ERC-20 approval, and
            verified clean payloads. Dangerous signing calls on flagged origins return deterministic
            JSON-RPC -32000 blocks.
          </p>
        </div>

        <div className="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-12">
          {/* Left Column: Interactive RPC Tester */}
          <div className="min-w-0 rounded-[4px] border border-border bg-surface p-5 sm:p-6 lg:col-span-7">
            <div className="flex flex-wrap gap-2">
              {GUARD_PRESETS.map((preset) => {
                const active = presetId === preset.id;
                return (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => handlePresetSelect(preset.id)}
                    aria-pressed={active}
                    className={`rounded-[4px] border px-3 py-1.5 text-[13px] font-medium transition-colors duration-150 ${
                      active
                        ? "border-signal bg-signal-tint text-signal-text"
                        : "border-border bg-background text-foreground hover:bg-muted"
                    }`}
                  >
                    {preset.label}
                  </button>
                );
              })}
            </div>

            <form onSubmit={handleSubmit} className="mt-4 space-y-3">
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                <div className="min-w-0 sm:col-span-2">
                  <label htmlFor="guard-origin" className="block text-[12px] font-medium text-muted-foreground">
                    dApp Origin URL
                  </label>
                  <input
                    id="guard-origin"
                    type="text"
                    value={originUrl}
                    onChange={(e) => {
                      setPresetId("custom");
                      setOriginUrl(e.target.value);
                    }}
                    className="mt-1 h-10 w-full rounded-[4px] border border-border bg-background px-3 font-mono text-[13px] text-foreground focus:border-signal focus:outline-none"
                  />
                </div>
                <div className="min-w-0">
                  <label htmlFor="guard-region" className="block text-[12px] font-medium text-muted-foreground">
                    Vantage Region
                  </label>
                  <select
                    id="guard-region"
                    value={region}
                    onChange={(e) => {
                      setPresetId("custom");
                      setRegion(e.target.value as VantageRegion);
                    }}
                    className="mt-1 h-10 w-full rounded-[4px] border border-border bg-background px-2.5 font-mono text-[13px] text-foreground focus:border-signal focus:outline-none"
                  >
                    {VANTAGE_REGIONS.map((item) => (
                      <option key={item.id} value={item.id}>
                        {item.id}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="flex flex-col gap-2.5 sm:flex-row sm:items-end">
                <div className="min-w-0 flex-1">
                  <label htmlFor="guard-method" className="block text-[12px] font-medium text-muted-foreground">
                    JSON-RPC Method
                  </label>
                  <select
                    id="guard-method"
                    value={method}
                    onChange={(e) => {
                      setPresetId("custom");
                      setMethod(e.target.value);
                    }}
                    className="mt-1 h-10 w-full rounded-[4px] border border-border bg-background px-3 font-mono text-[13px] text-foreground focus:border-signal focus:outline-none"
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
                  className="inline-flex h-10 shrink-0 items-center justify-center gap-2 rounded-[4px] bg-signal-fill px-4 text-[13px] font-semibold text-white transition-colors duration-150 hover:bg-signal-fill-hover disabled:opacity-60"
                >
                  <RefreshCw
                    className={`size-4 ${loading ? "spin-slow" : ""}`}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                  <span>{loading ? "Checking..." : "Evaluate Pre-Click Guard"}</span>
                </button>
              </div>
            </form>

            {/* Live Verdict Banner */}
            {result && (
              <div className="mt-5 min-w-0 space-y-4">
                <div
                  className={`flex flex-wrap items-center justify-between gap-3 rounded-[4px] border p-4 ${
                    result.blocked
                      ? "border-status-fail-border bg-status-fail-bg"
                      : "border-status-pass-border bg-status-pass-bg"
                  }`}
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    {result.blocked ? (
                      <ShieldAlert
                        className="size-5 shrink-0 text-status-fail-text"
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    ) : (
                      <ShieldCheck
                        className="size-5 shrink-0 text-status-pass-text"
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    )}
                    <div className="min-w-0">
                      <div
                        data-testid="guard-verdict"
                        className={`font-mono text-[14px] font-semibold ${
                          result.blocked ? "text-status-fail-text" : "text-status-pass-text"
                        }`}
                      >
                        {result.blocked ? "BLOCKED (-32000)" : "SAFE_PASS"}
                      </div>
                      <div className="mt-0.5 text-[12.5px] text-foreground/85">
                        {result.check.reason}
                      </div>
                    </div>
                  </div>
                  <div className="font-mono text-[12px] text-muted-foreground tabular-nums">
                    {result.source} &middot; {formatLatencyMs(result.latencyMs)}
                  </div>
                </div>

                <div className="min-w-0">
                  <div className="mb-1.5 text-[12px] font-medium text-muted-foreground">
                    JSON-RPC response payload (POST /v1/rpc)
                  </div>
                  <pre className="max-w-full overflow-x-auto rounded-[4px] border border-border bg-background p-3.5 font-mono text-[12px] leading-relaxed text-foreground">
                    <code>{JSON.stringify(result.rpcResponse, null, 2)}</code>
                  </pre>
                </div>
              </div>
            )}
          </div>

          {/* Right Column: Chrome MV3 Extension Panel */}
          <div className="min-w-0 lg:col-span-5">
            <div className="flex h-full flex-col justify-between rounded-[4px] border border-border bg-surface p-5 sm:p-6">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <VantageLogo size={22} badge="MV3" />
                  <span className="font-mono text-[11px] font-medium text-signal-text">
                    Chrome / Brave Extension
                  </span>
                </div>

                <h3 className="mt-4 text-[19px] font-bold tracking-[-0.015em] text-foreground">
                  Unpacked Wallet Guard Extension
                </h3>

                <CircuitFlash
                  className="mt-4"
                  verdictMode={result ? (result.blocked ? "blocked" : "safe") : "idle"}
                  targetLabel={originUrl}
                  region={result?.check.targetRegion ?? region}
                  deltaBps={result?.check.cloakingDeltaBps ?? (result?.blocked ? 9400 : 0)}
                  method={method}
                />

                <p className="mt-4 text-[14px] leading-[1.6] text-muted-foreground">
                  Wraps EIP-1193 and EIP-6963 wallet providers in the browser before signing
                  prompts appear, routing mutating calls through your local Vantage gateway.
                </p>

                <ul className="mt-5 space-y-2.5 border-t border-border pt-4 text-[13px] text-foreground">
                  <li className="flex items-start gap-2.5">
                    <Check className="mt-0.5 size-4 shrink-0 text-signal-text" strokeWidth={2} aria-hidden="true" />
                    <span>
                      Open <code className="font-mono text-[12px]">chrome://extensions</code> and
                      enable Developer Mode.
                    </span>
                  </li>
                  <li className="flex items-start gap-2.5">
                    <Check className="mt-0.5 size-4 shrink-0 text-signal-text" strokeWidth={2} aria-hidden="true" />
                    <span>
                      Select Load Unpacked and choose the{" "}
                      <code className="font-mono text-[12px]">extension/</code> folder in this
                      repository.
                    </span>
                  </li>
                  <li className="flex items-start gap-2.5">
                    <Check className="mt-0.5 size-4 shrink-0 text-signal-text" strokeWidth={2} aria-hidden="true" />
                    <span>
                      Point the popup gateway URL to{" "}
                      <code className="font-mono text-[12px]">http://127.0.0.1:8080</code> and test
                      against any local canary kit.
                    </span>
                  </li>
                </ul>
              </div>

              {/* Compact Extension Intercept Readout */}
              <div className="mt-5 rounded-[4px] border border-border bg-background p-4 font-mono text-[12px]">
                <div
                  className={`flex items-center justify-between ${
                    result && !result.blocked ? "text-status-pass-text" : "text-status-fail-text"
                  }`}
                >
                  <span className="font-semibold">
                    {result && !result.blocked ? "VANTAGE CLEAR" : "VANTAGE INTERCEPT"}
                  </span>
                  <span>{result && !result.blocked ? "SAFE_PASS" : "code -32000"}</span>
                </div>
                <div className="mt-1.5 truncate text-foreground">
                  {result && !result.blocked
                    ? `${method} cleared on verified baseline`
                    : `${method} blocked on flagged origin`}
                </div>
                <div className="mt-1 truncate text-[11px] text-muted-foreground">
                  {result?.check.reason ||
                    "Permit2.permitTransferFrom matched residential quorum evidence"}
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
