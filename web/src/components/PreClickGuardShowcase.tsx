"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import { motion, useReducedMotion } from "framer-motion";
import { RefreshCw, ShieldAlert, ShieldCheck } from "lucide-react";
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
import { BevelCard } from "@/components/rbp/BevelCard";
import { CutButton } from "@/components/rbp/CutButton";

export function PreClickGuardShowcase({ embedded = false }: { embedded?: boolean }) {
  const [presetId, setPresetId] = useState(GUARD_PRESETS[0].id);
  const [originUrl, setOriginUrl] = useState(GUARD_PRESETS[0].originUrl);
  const [region, setRegion] = useState<VantageRegion>(GUARD_PRESETS[0].region);
  const [method, setMethod] = useState(GUARD_PRESETS[0].method);
  const [params, setParams] = useState<unknown[]>(GUARD_PRESETS[0].params);
  const [result, setResult] = useState<GuardEvaluationResult | null>(null);
  const [loading, setLoading] = useState(false);
  const seqRef = useRef(0);
  const reduced = Boolean(useReducedMotion());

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
      className={embedded ? "scroll-mt-24 pb-10 sm:pb-12" : "scroll-mt-24 pb-24 sm:pb-32"}
    >
      <div className="mx-auto max-w-[1440px] px-5 sm:px-8 lg:px-10">
        <div className="max-w-2xl">
          <div className="text-[13px] font-medium text-signal-text">
            Pre-Click Wallet RPC Guard
          </div>
          <h2
            className={
              embedded
                ? "mt-1 text-[22px] leading-[1.12] font-normal tracking-[-0.03em] text-foreground/75 sm:text-[26px]"
                : "mt-2 text-[30px] leading-[1.08] font-normal tracking-[-0.03em] text-foreground/75 sm:text-[42px]"
            }
          >
            Intercept cloaked signatures{" "}
            <span className="font-semibold text-foreground">before the wallet prompt</span>
          </h2>
          <p className={`${embedded ? "mt-2 text-[14px]" : "mt-3 text-[15px]"} leading-[1.6] text-muted-foreground`}>
            Test POST /v1/rpc and GET /v1/check with real Permit2, Seaport, ERC-20 approval, and
            verified clean payloads. Dangerous signing calls on flagged origins return deterministic
            JSON-RPC -32000 blocks.
          </p>
        </div>

        <div className={`${embedded ? "mt-6" : "mt-10"} grid grid-cols-1 gap-6 lg:grid-cols-12`}>
          {/* Left Column: Interactive RPC Tester */}
          <div className="min-w-0 border border-border bg-background p-5 sm:p-6 lg:col-span-7">
            <div className="flex flex-wrap gap-2">
              {GUARD_PRESETS.map((preset) => {
                const active = presetId === preset.id;
                return (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => handlePresetSelect(preset.id)}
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

            <form onSubmit={handleSubmit} className="mt-4 space-y-3">
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                <div className="min-w-0 sm:col-span-2">
                  <label htmlFor="guard-origin" className="block text-[12px] text-muted-foreground">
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
                    className="mt-1 h-10 w-full border border-border bg-background px-3 font-mono text-[13px] text-foreground focus:border-signal focus:outline-none"
                  />
                </div>
                <div className="min-w-0">
                  <label htmlFor="guard-region" className="block text-[12px] text-muted-foreground">
                    Vantage Region
                  </label>
                  <select
                    id="guard-region"
                    value={region}
                    onChange={(e) => {
                      setPresetId("custom");
                      setRegion(e.target.value as VantageRegion);
                    }}
                    className="mt-1 h-10 w-full border border-border bg-background px-2.5 font-mono text-[13px] text-foreground focus:border-signal focus:outline-none"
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
                  <label htmlFor="guard-method" className="block text-[12px] text-muted-foreground">
                    JSON-RPC Method
                  </label>
                  <select
                    id="guard-method"
                    value={method}
                    onChange={(e) => {
                      setPresetId("custom");
                      setMethod(e.target.value);
                    }}
                    className="mt-1 h-10 w-full border border-border bg-background px-3 font-mono text-[13px] text-foreground focus:border-signal focus:outline-none"
                  >
                    {RPC_METHODS.map((m) => (
                      <option key={m} value={m}>
                        {m}
                      </option>
                    ))}
                  </select>
                </div>
                <CutButton type="submit" variant="solid" size="md" disabled={loading}>
                  <RefreshCw
                    className={`size-4 ${loading ? "spin-slow" : ""}`}
                    strokeWidth={1.6}
                    aria-hidden="true"
                  />
                  <span>{loading ? "Checking..." : "Evaluate Pre-Click Guard"}</span>
                </CutButton>
              </div>
            </form>

            {/* Live Verdict Banner */}
            {result && (
              <div className="mt-5 min-w-0 space-y-4">
                <div
                  className={`flex flex-wrap items-center justify-between gap-3 border p-4 ${
                    result.blocked
                      ? "border-status-fail bg-background"
                      : "border-status-pass bg-background"
                  }`}
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    {result.blocked ? (
                      <ShieldAlert
                        className="size-5 shrink-0 text-status-fail-text"
                        strokeWidth={1.6}
                        aria-hidden="true"
                      />
                    ) : (
                      <ShieldCheck
                        className="size-5 shrink-0 text-status-pass-text"
                        strokeWidth={1.6}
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
                      <div className="mt-0.5 text-[12px] text-muted-foreground">
                        {result.check.reason}
                      </div>
                    </div>
                  </div>
                  <div className="font-mono text-[12px] text-muted-foreground tabular-nums">
                    {result.source} / {formatLatencyMs(result.latencyMs)}
                  </div>
                </div>

                <div className="min-w-0">
                  <div className="mb-1.5 font-mono text-[11px] text-muted-foreground">
                    JSON-RPC response payload (POST /v1/rpc)
                  </div>
                  <pre className="max-w-full overflow-x-auto border border-border bg-muted/40 p-3.5 font-mono text-[12px] leading-relaxed text-foreground">
                    <code>{JSON.stringify(result.rpcResponse, null, 2)}</code>
                  </pre>
                </div>
              </div>
            )}
          </div>

          {/* Right Column: Highlighted Cobalt BevelCard for Chrome MV3 Extension */}
          <div className="min-w-0 lg:col-span-5">
            <BevelCard highlight bevel={34} innerClassName="flex flex-col justify-between p-6 sm:p-7">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <VantageLogo size={22} badge="MV3" />
                  <span className="font-mono text-[11px] font-medium text-signal-text">
                    Chrome / Brave Extension
                  </span>
                </div>

                <h3 className="mt-4 text-[20px] font-semibold tracking-tight text-foreground">
                  Unpacked Wallet Guard Extension
                </h3>

                {/* Live Dot-Matrix Radar Header synced to RPC Guard verdict */}
                <motion.div
                  initial={reduced ? false : { scale: 0.97 }}
                  whileInView={{ scale: 1 }}
                  viewport={{ once: true, amount: "some" }}
                  transition={{ duration: 0.38, ease: [0.22, 1, 0.36, 1] }}
                >
                  <CircuitFlash
                    className="mt-4"
                    verdictMode={result ? (result.blocked ? "blocked" : "safe") : "idle"}
                    targetLabel={originUrl}
                    region={result?.check.targetRegion ?? region}
                    deltaBps={result?.check.cloakingDeltaBps ?? (result?.blocked ? 9400 : 0)}
                    method={method}
                  />
                </motion.div>

                <p className="mt-4 text-[14px] leading-[1.65] text-muted-foreground">
                  Wraps EIP-1193 and EIP-6963 wallet providers in the browser before signing
                  prompts appear, routing mutating calls through your local Vantage gateway.
                </p>

                <ol className="mt-5 space-y-3 border-t border-border pt-5 text-[13px] text-foreground">
                  <li className="flex gap-3">
                    <span className="font-mono text-signal-text">01</span>
                    <span>
                      Open <code className="font-mono text-[12px]">chrome://extensions</code> and
                      enable Developer Mode.
                    </span>
                  </li>
                  <li className="flex gap-3">
                    <span className="font-mono text-signal-text">02</span>
                    <span>
                      Select Load Unpacked and choose the{" "}
                      <code className="font-mono text-[12px]">extension/</code> folder in this
                      repository.
                    </span>
                  </li>
                  <li className="flex gap-3">
                    <span className="font-mono text-signal-text">03</span>
                    <span>
                      Point the popup gateway URL to{" "}
                      <code className="font-mono text-[12px]">http://127.0.0.1:8080</code> and test
                      against any local canary kit.
                    </span>
                  </li>
                </ol>
              </div>

              {/* Compact Extension Intercept Schematic */}
              <div className="mt-6 border border-border bg-muted/30 p-4 font-mono text-[12px]">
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
                <div className="mt-2 truncate text-foreground">
                  {result && !result.blocked
                    ? `${method} cleared on verified baseline`
                    : `${method} blocked on flagged origin`}
                </div>
                <div className="mt-1 truncate text-[11px] text-muted-foreground">
                  {result?.check.reason ||
                    "Permit2.permitTransferFrom matched residential quorum evidence"}
                </div>
              </div>
            </BevelCard>
          </div>
        </div>
      </div>
    </section>
  );
}
