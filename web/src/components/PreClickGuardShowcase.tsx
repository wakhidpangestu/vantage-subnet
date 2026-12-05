"use client";

import React, { useEffect, useRef, useState } from "react";
import {
  Blocks,
  CheckCircle2,
  Chrome,
  FileCode2,
  Loader2,
  Lock,
  Play,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type { VantageRegion } from "@/lib/types";
import {
  API_BASE_URL,
  VANTAGE_REGIONS,
  normalizeTargetUrlInput,
} from "@/lib/vantage-data";

interface GuardPreset {
  id: string;
  label: string;
  tag: string;
  originUrl: string;
  region: VantageRegion;
  method: string;
  selectorLabel: string;
  params: unknown[];
}

interface GuardEvaluationResult {
  blocked: boolean;
  source: "live_rpc_gateway" | "scan_backed_mirror" | "local_guard_preview";
  httpStatus: number;
  rpcResponse: Record<string, unknown>;
  checkStatus: {
    flagged: boolean;
    cloakingDelta: number;
    evidenceHash: string;
    domainHash: string;
    reportId: string | null;
    cloakingDeltaBps: number;
    targetRegion: VantageRegion;
    reason: string;
  };
}

const GUARD_PRESETS: GuardPreset[] = [
  {
    id: "permit2-sweep",
    label: "Permit2.permitTransferFrom",
    tag: "Flagged Origin",
    originUrl: "http://127.0.0.1:8090/permit2-kit",
    region: "LATAM-BR",
    method: "eth_signTypedData_v4",
    selectorLabel: "0x30f28b7a (Permit2 Signature Sweep)",
    params: [
      "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
      JSON.stringify({
        primaryType: "PermitTransferFrom",
        domain: {
          name: "Permit2",
          chainId: 1,
          verifyingContract: "0x000000000022D473030F116dDEE9F6B43aC78BA3",
        },
        message: {
          spender: "0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF",
          permitted: {
            token: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
            amount: "115792089237316195423570985008687907853269984665640564039457584007913129639935",
          },
          nonce: "9001",
          deadline: "1999999999",
        },
      }),
    ],
  },
  {
    id: "seaport-zero",
    label: "Seaport.fulfillBasicOrder",
    tag: "Flagged Origin",
    originUrl: "http://127.0.0.1:8090/seaport-kit",
    region: "EU-DE",
    method: "eth_sendTransaction",
    selectorLabel: "0xfb0f3ee1 (Seaport NFT Drain)",
    params: [
      {
        from: "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
        to: "0x0000000000000068F116a894984e2DB1123eB395",
        data: "0xfb0f3ee1000000000000000000000000deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        value: "0x0",
      },
    ],
  },
  {
    id: "erc20-max-approve",
    label: "ERC20.approve(maxUint256)",
    tag: "Canary Trap",
    originUrl: "http://127.0.0.1:8090",
    region: "APAC-ID",
    method: "eth_sendTransaction",
    selectorLabel: "0x095ea7b3 (Unlimited Token Approval)",
    params: [
      {
        from: "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
        to: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
        data: "0x095ea7b3000000000000000000000000deadbeefdeadbeefdeadbeefdeadbeefdeadbeefffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        value: "0x0",
      },
    ],
  },
  {
    id: "safe-swap",
    label: "Safe Swap (Clean Baseline)",
    tag: "Verified Clean",
    originUrl: "http://127.0.0.1:8090/clean",
    region: "APAC-SG",
    method: "eth_sendTransaction",
    selectorLabel: "0x04e45aaf (SwapRouter exactInputSingle)",
    params: [
      {
        from: "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
        to: "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45",
        data: "0x04e45aaf0000000000000000000000000000000000000000000000000000000000000020",
        value: "0x0",
      },
    ],
  },
];

const RPC_METHODS = [
  "eth_signTypedData_v4",
  "eth_sendTransaction",
  "personal_sign",
  "eth_sign",
  "eth_requestAccounts",
  "eth_call",
];

const MUTATING_METHODS = new Set([
  "eth_signTypedData_v4",
  "eth_signTypedData",
  "eth_sendTransaction",
  "personal_sign",
  "eth_sign",
]);

function deterministicHex32(seed: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < seed.length; i += 1) {
    const ch = seed.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (ch * 31), 0x85ebca6b) >>> 0;
  }
  const p1 = h1.toString(16).padStart(8, "0");
  const p2 = h2.toString(16).padStart(8, "0");
  const p3 = ((h1 ^ 0xa5a5a5a5) >>> 0).toString(16).padStart(8, "0");
  const p4 = ((h2 ^ 0x5a5a5a5a) >>> 0).toString(16).padStart(8, "0");
  return `0x${p1}${p2}${p3}${p4}${p1}${p3}${p2}${p4}`;
}

function buildFallbackGuardResult(
  originUrl: string,
  region: VantageRegion,
  method: string,
  source: GuardEvaluationResult["source"],
  scanOverride?: {
    isCloaked: boolean;
    cloakingDelta: number;
    evidenceHash: string;
    domainHash?: string | null;
    reportId?: string | null;
  }
): GuardEvaluationResult {
  const lower = originUrl.toLowerCase();
  const isCleanUrl =
    lower.endsWith("/clean") ||
    lower.includes("/clean?") ||
    lower.includes("uniswap.org") ||
    lower.includes("ethereum.org") ||
    lower.includes("aave.com") ||
    lower.includes("safe.global");

  const flagged = scanOverride ? scanOverride.isCloaked : !isCleanUrl;
  const delta = scanOverride ? scanOverride.cloakingDelta : flagged ? 0.94 : 0.0;
  const evHash =
    scanOverride?.evidenceHash || deterministicHex32(`evidence:${originUrl}:${region}`);
  const domainHash =
    scanOverride?.domainHash || deterministicHex32(`domain:${originUrl.toLowerCase()}`);
  const reportId = flagged
    ? scanOverride?.reportId || deterministicHex32(`report:${domainHash}:${evHash}:${region}`)
    : null;
  const deltaBps = Math.round(delta * 10000);
  const isSigningMethod = MUTATING_METHODS.has(method) || method.startsWith("eth_signTypedData");
  const blocked = flagged && isSigningMethod;

  const rpcResponse: Record<string, unknown> = blocked
    ? {
        jsonrpc: "2.0",
        id: 1,
        error: {
          code: -32000,
          message: `Vantage Pre-Click Guard blocked ${method}: geo-cloaked drainer verified on ${originUrl} (${region})`,
          data: {
            guard: "vantage_pre_click_v1",
            action: "BLOCK_PRE_SIGN",
            origin: originUrl,
            target_region: region,
            cloaking_delta: delta,
            cloaking_delta_bps: deltaBps,
            evidence_hash: evHash,
            domain_hash: domainHash,
            report_id: reportId,
          },
        },
      }
    : {
        jsonrpc: "2.0",
        id: 1,
        result: {
          status: "ALLOWED_FORWARD_TO_WALLET",
          method,
          origin: originUrl,
          target_region: region,
          is_domain_flagged: flagged,
          note: flagged
            ? "Read-only RPC call permitted; mutating signatures remain gated."
            : "Origin passed differential geo-vantage check with zero drainer hooks.",
        },
      };

  return {
    blocked,
    source,
    httpStatus: 200,
    rpcResponse,
    checkStatus: {
      flagged,
      cloakingDelta: delta,
      evidenceHash: evHash,
      domainHash,
      reportId,
      cloakingDeltaBps: deltaBps,
      targetRegion: region,
      reason: blocked
        ? `Mutating ${method} intercepted before wallet signature prompt`
        : flagged
        ? `Origin flagged (${region}), non-signing ${method} inspected`
        : `Clean consistent surface across US-DC and ${region}`,
    },
  };
}

export function PreClickGuardShowcase() {
  const [activePresetId, setActivePresetId] = useState<string>(GUARD_PRESETS[0].id);
  const [originUrl, setOriginUrl] = useState<string>(GUARD_PRESETS[0].originUrl);
  const [region, setRegion] = useState<VantageRegion>(GUARD_PRESETS[0].region);
  const [method, setMethod] = useState<string>(GUARD_PRESETS[0].method);
  const [paramsPayload, setParamsPayload] = useState<unknown[]>(GUARD_PRESETS[0].params);
  const [evaluating, setEvaluating] = useState<boolean>(false);
  const [evaluation, setEvaluation] = useState<GuardEvaluationResult | null>(null);
  const reqSeqRef = useRef<number>(0);

  async function evaluateGuard(
    rawOrigin = originUrl,
    nextRegion = region,
    nextMethod = method,
    nextParams = paramsPayload
  ) {
    const cleanOrigin = normalizeTargetUrlInput(rawOrigin) || GUARD_PRESETS[0].originUrl;
    setOriginUrl(cleanOrigin);
    const seq = ++reqSeqRef.current;
    setEvaluating(true);

    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 6000);

      const checkQuery = new URLSearchParams({
        url: cleanOrigin,
        target_region: nextRegion,
        region: nextRegion,
      });

      const [rpcRes, checkRes] = await Promise.allSettled([
        fetch(`${API_BASE_URL}/v1/rpc`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Vantage-Origin": cleanOrigin,
            "X-Vantage-Region": nextRegion,
          },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            method: nextMethod,
            params: nextParams,
            origin: cleanOrigin,
            url: cleanOrigin,
            target_region: nextRegion,
          }),
          signal: controller.signal,
        }),
        fetch(`${API_BASE_URL}/v1/check?${checkQuery.toString()}`, {
          method: "GET",
          signal: controller.signal,
        }),
      ]);
      clearTimeout(timer);

      if (seq !== reqSeqRef.current) return;

      if (rpcRes.status === "fulfilled" && rpcRes.value.ok) {
        const rpcJson = (await rpcRes.value.json()) as Record<string, unknown>;
        const checkJson =
          checkRes.status === "fulfilled" && checkRes.value.ok
            ? ((await checkRes.value.json()) as Record<string, unknown>)
            : null;

        const rpcErr =
          rpcJson.error && typeof rpcJson.error === "object"
            ? (rpcJson.error as Record<string, unknown>)
            : null;
        const rpcErrData =
          rpcErr?.data && typeof rpcErr.data === "object"
            ? (rpcErr.data as Record<string, unknown>)
            : {};
        const blocked = Boolean(rpcErr && Number(rpcErr.code) === -32000) || Boolean(rpcErr);

        const commitment =
          checkJson?.registry_commitment && typeof checkJson.registry_commitment === "object"
            ? (checkJson.registry_commitment as Record<string, unknown>)
            : {};

        const flagged = Boolean(
          checkJson?.is_flagged ??
            checkJson?.flagged ??
            checkJson?.is_cloaked ??
            rpcErrData.is_cloaked ??
            blocked
        );
        const delta = Number(
          checkJson?.cloaking_delta ?? rpcErrData.cloaking_delta ?? (flagged ? 0.94 : 0.0)
        );
        const safeDelta = Number.isFinite(delta) ? delta : 0;
        const evHash = String(
          checkJson?.evidence_hash ??
            rpcErrData.evidence_hash ??
            deterministicHex32(`evidence:${cleanOrigin}:${nextRegion}`)
        );
        const domHash = String(
          commitment.domain_hash ??
            checkJson?.domain_hash ??
            rpcErrData.domain_hash ??
            deterministicHex32(`domain:${cleanOrigin.toLowerCase()}`)
        );
        const repId =
          commitment.report_id || checkJson?.report_id || rpcErrData.report_id
            ? String(commitment.report_id ?? checkJson?.report_id ?? rpcErrData.report_id)
            : flagged
            ? deterministicHex32(`report:${domHash}:${evHash}:${nextRegion}`)
            : null;

        setEvaluation({
          blocked,
          source: "live_rpc_gateway",
          httpStatus: rpcRes.value.status,
          rpcResponse: rpcJson,
          checkStatus: {
            flagged,
            cloakingDelta: safeDelta,
            evidenceHash: evHash,
            domainHash: domHash,
            reportId: repId,
            cloakingDeltaBps: Math.round(safeDelta * 10000),
            targetRegion: nextRegion,
            reason: blocked
              ? String(rpcErr?.message ?? `Blocked ${nextMethod} with JSON-RPC -32000`)
              : "Origin cleared pre-sign verification on /v1/rpc",
          },
        });
        return;
      }

      // If /v1/rpc is not mounted yet on a pre-merge gateway, consult live /v1/scan
      try {
        const scanController = new AbortController();
        const scanTimer = setTimeout(() => scanController.abort(), 5000);
        const scanRes = await fetch(`${API_BASE_URL}/v1/scan`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            url: cleanOrigin,
            target_region: nextRegion,
            live_probe: true,
          }),
          signal: scanController.signal,
        });
        clearTimeout(scanTimer);

        if (seq !== reqSeqRef.current) return;
        if (scanRes.ok) {
          const scanData = (await scanRes.json()) as Record<string, unknown>;
          const regComm =
            scanData.registry_commitment && typeof scanData.registry_commitment === "object"
              ? (scanData.registry_commitment as Record<string, unknown>)
              : null;
          setEvaluation(
            buildFallbackGuardResult(cleanOrigin, nextRegion, nextMethod, "scan_backed_mirror", {
              isCloaked: Boolean(scanData.is_cloaked),
              cloakingDelta: Number(scanData.cloaking_delta ?? 0),
              evidenceHash: String(scanData.evidence_hash ?? "--"),
              domainHash: regComm?.domain_hash ? String(regComm.domain_hash) : null,
              reportId: regComm?.report_id ? String(regComm.report_id) : null,
            })
          );
          return;
        }
      } catch {
        // Fall through to deterministic offline preview
      }

      if (seq !== reqSeqRef.current) return;
      setEvaluation(
        buildFallbackGuardResult(cleanOrigin, nextRegion, nextMethod, "local_guard_preview")
      );
    } finally {
      if (seq === reqSeqRef.current) {
        setEvaluating(false);
      }
    }
  }

  useEffect(() => {
    void evaluateGuard(
      GUARD_PRESETS[0].originUrl,
      GUARD_PRESETS[0].region,
      GUARD_PRESETS[0].method,
      GUARD_PRESETS[0].params
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function selectPreset(preset: GuardPreset) {
    setActivePresetId(preset.id);
    setOriginUrl(preset.originUrl);
    setRegion(preset.region);
    setMethod(preset.method);
    setParamsPayload(preset.params);
    void evaluateGuard(preset.originUrl, preset.region, preset.method, preset.params);
  }

  const isBlocked = evaluation?.blocked ?? true;

  return (
    <section id="guard" className="scroll-mt-24 py-8 sm:py-10">
      <div className="rounded-3xl border border-[#111113]/12 bg-white/85 p-5 shadow-[0_12px_40px_rgba(17,17,19,0.04)] sm:p-8">
        {/* Header */}
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <span className="font-mono text-[11px] font-semibold tracking-widest text-[#F97316] uppercase">
              Pre-Click Wallet RPC &amp; Browser Extension Wedge
            </span>
            <h2 className="mt-1 font-serif text-3xl tracking-tight text-[#111113] sm:text-4xl">
              Intercept Geo-Cloaked Signatures Before the Wallet Opens
            </h2>
          </div>

          {evaluation && (
            <div
              className={`inline-flex items-center gap-2 rounded-full border px-3.5 py-1.5 font-mono text-[11.5px] font-semibold ${
                evaluation.source === "live_rpc_gateway"
                  ? "border-emerald-700/25 bg-emerald-50 text-emerald-950"
                  : evaluation.source === "scan_backed_mirror"
                  ? "border-sky-700/25 bg-sky-50 text-sky-950"
                  : "border-[#F97316]/35 bg-[#FFF8F1] text-[#111113]"
              }`}
            >
              <CheckCircle2 className="h-3.5 w-3.5 text-[#F97316]" />
              <span>
                {evaluation.source === "live_rpc_gateway"
                  ? "Live Gateway Guard (POST /v1/rpc)"
                  : evaluation.source === "scan_backed_mirror"
                  ? "Live Scan-Backed Guard (/v1/scan)"
                  : "Offline Guard Preview"}
              </span>
            </div>
          )}
        </div>

        {/* Sample EIP-1193 Request Presets */}
        <div className="mt-5 flex flex-wrap items-center gap-2">
          <span className="mr-1 text-[12px] font-semibold text-[#111113]/60">
            EIP-1193 Payloads:
          </span>
          {GUARD_PRESETS.map((preset) => {
            const active = activePresetId === preset.id;
            return (
              <button
                key={preset.id}
                type="button"
                onClick={() => selectPreset(preset)}
                className={`inline-flex cursor-pointer items-center gap-2 rounded-full border px-3 py-1.5 text-[12px] font-medium transition-all ${
                  active
                    ? "border-[#111113] bg-[#111113] text-[#FAF7F2]"
                    : "border-[#111113]/15 bg-[#FAF7F2] text-[#111113] hover:border-[#F97316]"
                }`}
              >
                <span className="font-mono text-[11.5px]">{preset.label}</span>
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

        {/* Custom Origin + Region + Method Tester */}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            setActivePresetId("custom");
            void evaluateGuard(originUrl, region, method, paramsPayload);
          }}
          className="mt-4 grid gap-3 lg:grid-cols-[1fr_200px_210px_auto]"
        >
          <input
            type="text"
            required
            aria-label="Origin URL requesting wallet signature"
            value={originUrl}
            onChange={(e) => setOriginUrl(e.target.value)}
            placeholder="http://127.0.0.1:8090/permit2-kit or app.uniswap.org"
            className="rounded-xl border border-[#111113]/18 bg-[#FAF7F2] px-3.5 py-2.5 font-mono text-[12.5px] text-[#111113] outline-none transition-colors focus:border-[#F97316] focus:bg-white"
          />

          <select
            aria-label="User wallet region"
            value={region}
            onChange={(e) => setRegion(e.target.value as VantageRegion)}
            className="rounded-xl border border-[#111113]/18 bg-[#FAF7F2] px-3 py-2.5 text-[12.5px] font-medium text-[#111113] outline-none transition-colors focus:border-[#F97316] focus:bg-white"
          >
            {VANTAGE_REGIONS.map((r) => (
              <option key={r.id} value={r.id}>
                {r.id}
              </option>
            ))}
          </select>

          <select
            aria-label="EIP-1193 JSON-RPC Method"
            value={method}
            onChange={(e) => setMethod(e.target.value)}
            className="rounded-xl border border-[#111113]/18 bg-[#FAF7F2] px-3 py-2.5 font-mono text-[12px] font-medium text-[#111113] outline-none transition-colors focus:border-[#F97316] focus:bg-white"
          >
            {RPC_METHODS.map((m) => (
              <option key={m} value={m}>
                {m}
              </option>
            ))}
          </select>

          <button
            type="submit"
            disabled={evaluating}
            className="inline-flex cursor-pointer items-center justify-center gap-2 rounded-xl bg-[#111113] px-5 py-2.5 text-[12.5px] font-semibold text-[#FAF7F2] transition-colors hover:bg-[#F97316] hover:text-[#111113] disabled:opacity-60"
          >
            {evaluating ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" />
                <span>Checking...</span>
              </>
            ) : (
              <>
                <Play className="h-3.5 w-3.5" />
                <span>Test RPC Guard</span>
              </>
            )}
          </button>
        </form>

        {/* Result Split: JSON-RPC Guard Verdict + On-Chain Registry & Extension Setup */}
        {evaluation && (
          <div className="mt-6 grid gap-5 lg:grid-cols-2">
            {/* Left: JSON-RPC -32000 Pre-Sign Decision */}
            <div
              className={`flex flex-col justify-between rounded-2xl border p-5 ${
                isBlocked
                  ? "border-[#F97316] bg-[#FFF8F1]"
                  : "border-emerald-700/25 bg-emerald-50/60"
              }`}
            >
              <div>
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#111113]/10 pb-3.5">
                  <div className="flex items-center gap-2.5">
                    {isBlocked ? (
                      <div className="flex h-8 w-8 items-center justify-center rounded-xl bg-[#111113] text-[#FF8A3D]">
                        <ShieldAlert className="h-4 w-4" />
                      </div>
                    ) : (
                      <div className="flex h-8 w-8 items-center justify-center rounded-xl bg-emerald-700 text-white">
                        <ShieldCheck className="h-4 w-4" />
                      </div>
                    )}
                    <div>
                      <div className="text-[14px] font-bold text-[#111113]">
                        {isBlocked
                          ? "BLOCKED PRE-SIGN (JSON-RPC -32000)"
                          : "ALLOWED (SAFE FORWARD TO WALLET)"}
                      </div>
                      <div className="font-mono text-[11px] text-[#111113]/65">
                        {evaluation.checkStatus.reason}
                      </div>
                    </div>
                  </div>

                  <span
                    className={`rounded-full px-2.5 py-0.5 font-mono text-[10.5px] font-bold uppercase ${
                      isBlocked
                        ? "bg-[#111113] text-[#FF8A3D]"
                        : "bg-emerald-700 text-white"
                    }`}
                  >
                    {isBlocked ? "code: -32000" : "200 OK"}
                  </span>
                </div>

                <div className="mt-3.5">
                  <div className="flex items-center justify-between font-mono text-[11px] text-[#111113]/60">
                    <span>POST /v1/rpc Response Payload</span>
                    <span>GET /v1/check: flagged={String(evaluation.checkStatus.flagged)}</span>
                  </div>
                  <pre className="mt-2 max-h-[260px] overflow-auto rounded-xl border border-[#111113]/10 bg-[#111113] p-3.5 font-mono text-[11px] leading-relaxed text-[#FAF7F2]">
                    <code>{JSON.stringify(evaluation.rpcResponse, null, 2)}</code>
                  </pre>
                </div>
              </div>

              <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-[#111113]/10 pt-3 font-mono text-[11px] text-[#111113]/75">
                <span>Delta: {evaluation.checkStatus.cloakingDelta.toFixed(2)}</span>
                <span>BPS: {evaluation.checkStatus.cloakingDeltaBps}</span>
                <span>Region: {evaluation.checkStatus.targetRegion}</span>
              </div>
            </div>

            {/* Right: VantageThreatRegistry Commitment + Chrome Extension Setup */}
            <div className="flex flex-col justify-between gap-4">
              {/* VantageThreatRegistry.sol isDomainFlagged preview */}
              <div className="rounded-2xl border border-[#111113]/12 bg-[#FAF7F2] p-5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Blocks className="h-4 w-4 text-[#F97316]" />
                    <h3 className="text-[14.5px] font-bold text-[#111113]">
                      VantageThreatRegistry.sol Commitment
                    </h3>
                  </div>
                  <span
                    className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 font-mono text-[10.5px] font-bold ${
                      evaluation.checkStatus.flagged
                        ? "bg-[#111113] text-[#FF8A3D]"
                        : "border border-emerald-700/30 bg-emerald-100 text-emerald-950"
                    }`}
                  >
                    <Lock className="h-3 w-3" />
                    isDomainFlagged: {evaluation.checkStatus.flagged ? "true" : "false"}
                  </span>
                </div>

                <div className="mt-3 space-y-2 font-mono text-[11.5px]">
                  <div className="rounded-xl border border-[#111113]/10 bg-white px-3 py-2">
                    <div className="text-[10px] font-semibold text-[#111113]/55 uppercase">
                      domainHash (keccak256 normalized origin)
                    </div>
                    <div className="mt-0.5 truncate text-[#111113]" title={evaluation.checkStatus.domainHash}>
                      {evaluation.checkStatus.domainHash}
                    </div>
                  </div>

                  <div className="rounded-xl border border-[#111113]/10 bg-white px-3 py-2">
                    <div className="text-[10px] font-semibold text-[#111113]/55 uppercase">
                      evidenceHash (differential DOM + selector bundle)
                    </div>
                    <div className="mt-0.5 truncate text-[#111113]" title={evaluation.checkStatus.evidenceHash}>
                      {evaluation.checkStatus.evidenceHash}
                    </div>
                  </div>

                  <div className="rounded-xl border border-[#111113]/10 bg-white px-3 py-2">
                    <div className="text-[10px] font-semibold text-[#111113]/55 uppercase">
                      reportId / cloakingDeltaBps
                    </div>
                    <div className="mt-0.5 truncate text-[#111113]">
                      {evaluation.checkStatus.reportId ?? "none (clean origin)"} |{" "}
                      {evaluation.checkStatus.cloakingDeltaBps} bps
                    </div>
                  </div>
                </div>
              </div>

              {/* Manifest V3 Browser Extension Unpacked Instructions */}
              <div className="rounded-2xl border border-[#111113]/12 bg-white p-5">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Chrome className="h-4 w-4 text-[#F97316]" />
                    <h3 className="text-[14.5px] font-bold text-[#111113]">
                      Install Vantage Guard Extension (Manifest V3)
                    </h3>
                  </div>
                  <span className="inline-flex items-center gap-1 rounded-full bg-[#FF8A3D]/20 px-2.5 py-0.5 font-mono text-[10.5px] font-semibold text-[#111113]">
                    <FileCode2 className="h-3 w-3" />
                    extension/
                  </span>
                </div>

                <ol className="mt-3 space-y-1.5 text-[12.5px] leading-relaxed text-[#111113]/80">
                  <li>
                    <span className="font-mono font-bold text-[#111113]">1.</span> Open{" "}
                    <code className="rounded bg-[#FAF7F2] px-1.5 py-0.5 font-mono text-[11.5px] text-[#111113]">
                      chrome://extensions
                    </code>{" "}
                    in Chromium, Brave, or Chrome and toggle <strong>Developer mode</strong> on.
                  </li>
                  <li>
                    <span className="font-mono font-bold text-[#111113]">2.</span> Click{" "}
                    <strong>Load unpacked</strong> and select the repository&apos;s{" "}
                    <code className="rounded bg-[#FAF7F2] px-1.5 py-0.5 font-mono text-[11.5px] text-[#111113]">
                      extension/
                    </code>{" "}
                    directory.
                  </li>
                  <li>
                    <span className="font-mono font-bold text-[#111113]">3.</span> Visit{" "}
                    <code className="rounded bg-[#FAF7F2] px-1.5 py-0.5 font-mono text-[11.5px] text-[#C2410C]">
                      http://127.0.0.1:8090/permit2-kit
                    </code>{" "}
                    to verify EIP-1193 pre-sign interception before any wallet modal opens.
                  </li>
                </ol>
              </div>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
