"use client";

import React, { useCallback, useRef, useState } from "react";
import {
  SfCheckIcon,
  SfGuardShieldIcon,
  SfLockIcon,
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
import { useHealth } from "@/lib/use-live-data";
import { VANTAGE_REGIONS, formatLatencyMs, resolveEngineRuntime } from "@/lib/vantage-data";
import { VantageLogo } from "@/components/brand/VantageLogo";
import { CircuitFlash } from "@/components/motion/CircuitFlash";
import { VantageSelect } from "@/components/VantageSelect";

interface Eip6963WalletInfo {
  name: string;
  rdns: string;
  icon?: string;
  simulated: boolean;
}

export function PreClickGuardShowcase({ embedded = false }: { embedded?: boolean }) {
  const health = useHealth();
  const [presetId, setPresetId] = useState<string | null>(null);
  const [originUrl, setOriginUrl] = useState("");
  const [region, setRegion] = useState<VantageRegion>("LATAM-BR");
  const [method, setMethod] = useState(RPC_METHODS[0]);
  const [paramsText, setParamsText] = useState("");
  const [result, setResult] = useState<GuardEvaluationResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [inputHint, setInputHint] = useState<string | null>(null);
  const [walletTestLoading, setWalletTestLoading] = useState(false);
  const [walletStatus, setWalletStatus] = useState<{
    wallet: Eip6963WalletInfo;
    intercepted: boolean;
    code: number | null;
    summary: string;
  } | null>(null);
  const seqRef = useRef(0);

  function parseParamsText(raw: string): unknown[] {
    const trimmed = raw.trim();
    if (!trimmed) return [];
    try {
      const parsed = JSON.parse(trimmed);
      return Array.isArray(parsed) ? parsed : [parsed];
    } catch {
      return [trimmed];
    }
  }

  const runCheck = useCallback(
    async (
      targetOrigin: string,
      targetRegion: VantageRegion,
      rpcMethod: string,
      rpcParams: unknown[],
    ) => {
      if (!targetOrigin.trim()) {
        setInputHint("Enter a dApp origin URL or click a Quick Sample payload below first.");
        return;
      }
      setInputHint(null);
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

  function handlePresetSelect(id: string) {
    const preset = GUARD_PRESETS.find((p) => p.id === id);
    if (!preset) return;
    setPresetId(preset.id);
    setOriginUrl(preset.originUrl);
    setRegion(preset.region);
    setMethod(preset.method);
    setParamsText(JSON.stringify(preset.params));
    void runCheck(preset.originUrl, preset.region, preset.method, preset.params);
  }

  function handleSubmit(event: React.FormEvent) {
    event.preventDefault();
    void runCheck(originUrl, region, method, parseParamsText(paramsText));
  }

  async function handleTestWithMyWallet() {
    setWalletTestLoading(true);
    try {
      const discovered: Eip6963WalletInfo[] = [];
      if (typeof window !== "undefined") {
        const onAnnounce = (ev: Event) => {
          const custom = ev as CustomEvent<{
            info?: { name?: string; rdns?: string; icon?: string };
          }>;
          const info = custom.detail?.info;
          if (info?.name) {
            discovered.push({
              name: info.name,
              rdns: info.rdns || "eip6963.wallet",
              icon: info.icon,
              simulated: false,
            });
          }
        };
        window.addEventListener("eip6963:announceProvider", onAnnounce);
        window.dispatchEvent(new Event("eip6963:requestProvider"));
        await new Promise((resolve) => window.setTimeout(resolve, 260));
        window.removeEventListener("eip6963:announceProvider", onAnnounce);

        if (discovered.length === 0) {
          const winEth = (window as unknown as { ethereum?: { isMetaMask?: boolean; isRabby?: boolean } }).ethereum;
          if (winEth) {
            discovered.push({
              name: winEth.isRabby ? "Rabby Wallet (EIP-1193)" : winEth.isMetaMask ? "MetaMask (EIP-1193)" : "Injected EVM Provider",
              rdns: "window.ethereum",
              simulated: false,
            });
          }
        }
      }

      const activeWallet: Eip6963WalletInfo = discovered[0] ?? {
        name: "Simulated EIP-6963 Provider (No browser wallet detected)",
        rdns: "eip6963.vantage.sim",
        simulated: true,
      };

      // Safe non-destructive pre-sign intercept simulation: evaluates POST /v1/rpc BEFORE touching provider.request
      const targetOrigin = originUrl.trim() || GUARD_PRESETS[0].originUrl;
      const targetParams = originUrl.trim() ? parseParamsText(paramsText) : GUARD_PRESETS[0].params;
      if (!originUrl.trim()) {
        setPresetId(GUARD_PRESETS[0].id);
        setOriginUrl(GUARD_PRESETS[0].originUrl);
        setRegion(GUARD_PRESETS[0].region);
        setMethod(GUARD_PRESETS[0].method);
        setParamsText(JSON.stringify(GUARD_PRESETS[0].params));
      }
      const guardRes = await evaluateGuard(targetOrigin, region, method, targetParams);
      setResult(guardRes);
      setWalletStatus({
        wallet: activeWallet,
        intercepted: guardRes.blocked,
        code: guardRes.blocked ? -32000 : null,
        summary: guardRes.blocked
          ? `Vantage intercepted ${method} before ${activeWallet.name} opened any signing prompt (JSON-RPC -32000).`
          : `Origin cleared pre-sign firewall; ${method} is safe to forward to ${activeWallet.name}.`,
      });
    } finally {
      setWalletTestLoading(false);
    }
  }

  const guardRuntime = resolveEngineRuntime(result?.engine ?? health?.engine);
  const liveRpcEngineLabel =
    guardRuntime.isRust || guardRuntime.isPython
      ? `${guardRuntime.label} (POST /v1/rpc)`
      : "Live Gateway (POST /v1/rpc)";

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
                        setPresetId(null);
                        setOriginUrl(e.target.value);
                        setInputHint(null);
                      }}
                      placeholder="https://app.uniswap.org"
                      className="h-full min-w-0 flex-1 bg-transparent font-mono text-[16px] text-fg placeholder:text-dim focus:outline-none sm:text-[13px]"
                    />
                    {originUrl.length > 0 && (
                      <button
                        type="button"
                        onClick={() => {
                          setPresetId(null);
                          setOriginUrl("");
                          setParamsText("");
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
                  <VantageSelect
                    id="guard-region"
                    ariaLabel="Vantage Region"
                    className="mt-1.5"
                    value={region}
                    onChange={(val) => {
                      setPresetId(null);
                      setRegion(val as VantageRegion);
                    }}
                    options={VANTAGE_REGIONS.map((item) => ({
                      value: item.id,
                      label: item.id,
                      badge: item.asnExample.split(" ")[0],
                    }))}
                  />
                </div>
              </div>

              <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
                <div className="min-w-0 flex-1">
                  <label htmlFor="guard-method" className="block text-[12px] font-medium text-text">
                    JSON-RPC Method
                  </label>
                  <VantageSelect
                    id="guard-method"
                    ariaLabel="JSON-RPC Method"
                    className="mt-1.5"
                    value={method}
                    onChange={(val) => {
                      setPresetId(null);
                      setMethod(val);
                    }}
                    options={RPC_METHODS.map((m) => ({
                      value: m,
                      label: m,
                    }))}
                  />
                </div>
                <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
                  <button
                    type="submit"
                    disabled={loading}
                    className="inline-flex h-12 w-full shrink-0 items-center justify-center gap-2 rounded-full bg-mint px-5 text-[14px] font-medium text-primary-fg shadow-[0_10px_30px_-8px_rgba(134,239,172,.4)] transition-colors hover:bg-[#a7f3c4] disabled:opacity-60 sm:w-auto sm:text-[13px]"
                  >
                    {loading ? (
                      <SfRefreshIcon className="size-4 spin-slow" aria-hidden="true" />
                    ) : (
                      <SfPlayIcon className="size-3.5" aria-hidden="true" />
                    )}
                    <span>{loading ? "Checking..." : "Evaluate Guard"}</span>
                  </button>
                  <button
                    type="button"
                    data-testid="test-eip6963-wallet-btn"
                    onClick={() => void handleTestWithMyWallet()}
                    disabled={walletTestLoading}
                    className="inline-flex h-12 w-full shrink-0 items-center justify-center gap-2 rounded-full border border-white/[.14] bg-[#131315] px-4 text-[13px] font-medium text-fg transition-colors hover:border-white/30 hover:bg-white/[.06] disabled:opacity-60 sm:w-auto"
                  >
                    <SfLockIcon className="size-3.5 text-green" aria-hidden="true" />
                    <span>
                      {walletTestLoading ? "Discovering..." : "Test With My Wallet (EIP-6963)"}
                    </span>
                  </button>
                </div>
              </div>
              <div className="min-w-0">
                <label htmlFor="guard-params" className="block text-[12px] font-medium text-text">
                  JSON-RPC Params (optional JSON array)
                </label>
                <input
                  id="guard-params"
                  type="text"
                  spellCheck={false}
                  value={paramsText}
                  onChange={(e) => {
                    setPresetId(null);
                    setParamsText(e.target.value);
                  }}
                  placeholder='[{"to":"0x...","data":"0x095ea7b3..."}]'
                  className="mt-1.5 h-10 w-full rounded-tile border border-white/[.1] bg-field px-3.5 font-mono text-[12.5px] text-fg placeholder:text-dim focus:border-white/35 focus:outline-none"
                />
              </div>

              {inputHint && (
                <div className="rounded-inner border border-yellow/35 bg-[#292011] px-3.5 py-2 font-mono text-[12px] text-yellow">
                  {inputHint}
                </div>
              )}
            </form>

            {walletStatus && (
              <div
                data-testid="eip6963-wallet-result"
                className={`mt-4 flex items-start gap-3 rounded-inner border p-3.5 text-[12.5px] ${
                  walletStatus.intercepted
                    ? "border-red/35 bg-[#241316]"
                    : "border-green/35 bg-[#122118]"
                }`}
              >
                {walletStatus.wallet.icon ? (
                  <img
                    src={walletStatus.wallet.icon}
                    alt=""
                    width={20}
                    height={20}
                    className="mt-0.5 size-5 shrink-0 rounded"
                  />
                ) : (
                  <SfGuardShieldIcon
                    className={`mt-0.5 size-4 shrink-0 ${
                      walletStatus.intercepted ? "text-red" : "text-green"
                    }`}
                    aria-hidden="true"
                  />
                )}
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2 font-mono text-[11.5px]">
                    <span className="font-medium text-fg">{walletStatus.wallet.name}</span>
                    <span className="text-dim">({walletStatus.wallet.rdns})</span>
                    {walletStatus.code !== null && (
                      <span className="rounded-chip border border-red/40 bg-red/10 px-2 py-0.5 text-[10.5px] text-red">
                        JSON-RPC {walletStatus.code}
                      </span>
                    )}
                  </div>
                  <p className="mt-1 text-fg/85">{walletStatus.summary}</p>
                </div>
              </div>
            )}

            <div className="mt-4 border-t border-white/[.07] pt-3.5">
              <div className="mb-2 flex items-center justify-between gap-2 text-[11.5px] text-dim">
                <span className="font-medium">Quick sample payloads</span>
                <span className="font-mono text-[10.5px] sm:hidden">Swipe presets</span>
              </div>
              <div className="-mx-1 flex items-center gap-1.5 overflow-x-auto px-1 pb-1 sm:mx-0 sm:flex-wrap sm:overflow-visible sm:px-0 sm:pb-0">
                {GUARD_PRESETS.map((preset) => {
                  const active = presetId === preset.id;
                  const guardRuntime = resolveEngineRuntime(result?.engine ?? health?.engine);
  const liveRpcEngineLabel =
    guardRuntime.isRust || guardRuntime.isPython
      ? `${guardRuntime.label} (POST /v1/rpc)`
      : "Live Gateway (POST /v1/rpc)";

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
                      result.source === "live_rpc_gateway" ? "text-green" : "text-green"
                    }`}
                  >
                    {result.source === "live_rpc_gateway"
                      ? liveRpcEngineLabel
                      : result.source === "scan_backed_mirror"
                        ? "Live Gateway Scan (POST /v1/scan)"
                        : "Deterministic Policy Engine · NetUID 682"}{" "}
                    · {formatLatencyMs(result.latencyMs)}
                  </div>
                </div>

                {/* Tier-0 State-Diff & Intent Mismatch + Calldata/Graph Firewall */}
                <div
                  data-testid="guard-state-diff-panel"
                  className="rounded-inner border border-white/[.08] bg-[#131315] p-3.5 sm:p-4"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[.07] pb-2.5">
                    <span className="font-mono text-[11.5px] font-medium text-fg">
                      {result.stateDiff.engine}
                    </span>
                    <span className="rounded-chip border border-green/35 bg-[#16261c] px-2 py-0.5 font-mono text-[10.5px] text-green">
                      {result.domainlessFirewall?.address_poisoning_detected
                        ? "Address Poisoning Detected"
                        : result.tierExecuted
                          ? `Tier: ${result.tierExecuted}`
                          : "Calldata / Graph Firewall: Active"}
                    </span>
                  </div>
                  <div className="mt-2.5 grid grid-cols-1 gap-2.5 sm:grid-cols-2 font-mono text-[11.5px]">
                    <div className="rounded-[8px] border border-white/[.06] bg-[#0b0b0d] p-2.5">
                      <div className="text-[10px] text-dim uppercase">Claimed UI Intent</div>
                      <div className="mt-0.5 text-fg">{result.stateDiff.claimedUiIntent}</div>
                    </div>
                    <div className="rounded-[8px] border border-white/[.06] bg-[#0b0b0d] p-2.5">
                      <div className="text-[10px] text-dim uppercase">Simulated Asset Delta</div>
                      <div
                        className={`mt-0.5 font-medium ${
                          result.stateDiff.mismatchSeverity === "CRITICAL_MISMATCH"
                            ? "text-red"
                            : "text-green"
                        }`}
                      >
                        {result.stateDiff.simulatedDelta}
                      </div>
                    </div>
                  </div>
                  <div className="mt-2 font-mono text-[11px] text-dim">
                    Asset: <span className="text-text">{result.stateDiff.assetSymbol}</span>
                    {result.stateDiff.source === "live_gateway"
                      ? " · Live gateway state_diff preserved"
                      : " · Domain-less raw RPC requests are still inspected by the Calldata & Graph Firewall."}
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

            {!result && !loading && (
              <div
                data-testid="guard-empty-state"
                className="mt-5 rounded-inner border border-dashed border-white/[.12] bg-[#0b0b0d] p-6 text-center"
              >
                <div className="text-[14px] font-medium text-fg">
                  Pre-Click RPC Firewall Standing By
                </div>
                <p className="mx-auto mt-1 max-w-md text-[12.5px] leading-relaxed text-dim">
                  Enter a dApp origin URL or click any Quick Sample payload above to inspect live
                  Tier-0 state-diff, intent mismatch, and JSON-RPC -32000 enforcement.
                </p>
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
                  targetLabel={originUrl || "awaiting-origin"}
                  region={result?.check.targetRegion ?? region}
                  deltaBps={result?.check.cloakingDeltaBps ?? 0}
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
                      <code className="font-mono text-[12px]">clients/extension/</code> folder in this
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
                    !result ? "text-dim" : result.blocked ? "text-red" : "text-green"
                  }`}
                >
                  <span className="font-semibold">
                    {!result ? "VANTAGE ARMED" : result.blocked ? "VANTAGE INTERCEPT" : "VANTAGE CLEAR"}
                  </span>
                  <span>
                    {!result ? "STANDBY" : result.blocked ? "code -32000" : "SAFE_PASS"}
                  </span>
                </div>
                <div className="mt-1.5 truncate text-fg">
                  {!result
                    ? "Select a Quick Sample or submit an origin to evaluate"
                    : result.blocked
                      ? `${method} blocked on flagged origin`
                      : `${method} cleared on verified baseline`}
                </div>
                <div className="mt-1 truncate text-[11px] text-dim">
                  {result?.check.reason ||
                    "EIP-6963, window.ethereum, and Solana signing firewall ready."}
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
