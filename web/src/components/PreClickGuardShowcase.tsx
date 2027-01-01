"use client";

import React, { useCallback, useRef, useState } from "react";
import {
  SfAlertTriangleIcon,
  SfCheckIcon,
  SfCopyIcon,
  SfGuardShieldIcon,
  SfLockIcon,
  SfPlayIcon,
  SfRefreshIcon,
  SfShieldCheckIcon,
  SfTelemetryGlobeIcon,
  SfXIcon,
} from "@/components/AppleIcons";
import type { VantageRegion } from "@/lib/types";
import { validateUrlOrDomainInput } from "@/lib/input-validation.mjs";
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
    cleared: boolean;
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
      const validated = validateUrlOrDomainInput(targetOrigin);
      if (!validated.ok) {
        setInputHint(
          validated.error ??
            "Enter a valid domain or URL without spaces (e.g. https://app.uniswap.org or exodue.com).",
        );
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

  async function handlePasteOrigin() {
    if (typeof navigator === "undefined" || !navigator.clipboard?.readText) return;
    try {
      const text = (await navigator.clipboard.readText()).trim();
      if (text) {
        setPresetId(null);
        setOriginUrl(text);
        setInputHint(null);
      }
    } catch {
      // Clipboard read not permitted; user can paste directly
    }
  }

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
        cleared: guardRes.verdict.startsWith("SAFE_PASS"),
        summary: guardRes.blocked
          ? `Vantage would stop ${guardRes.rpcRequest.method} before ${activeWallet.name} opens a signing prompt (JSON-RPC -32000). Nothing was sent to the wallet.`
          : guardRes.verdict.startsWith("SAFE_PASS")
            ? `The check found nothing wrong, so ${guardRes.rpcRequest.method} would go on to ${activeWallet.name}. Nothing was sent to the wallet.`
            : `${guardRes.check.reason} Nothing was sent to the wallet.`,
      });
    } finally {
      setWalletTestLoading(false);
    }
  }

  const cleared = Boolean(result && !result.blocked && result.verdict.startsWith("SAFE_PASS"));
  const verdictTone = !result
    ? "text-dim"
    : result.blocked
      ? "text-red"
      : cleared
        ? "text-green"
        : "text-yellow";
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
            signing, and clean demo payloads. A running gateway answers dangerous signing calls with
            JSON-RPC -32000. While it is off, a site you type is checked against the two public
            phishing lists only.
          </p>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-5 sm:mt-6 lg:grid-cols-12 lg:gap-6">
          {/* Left Column: User-First Interactive RPC Tester */}
          <div className="min-w-0 max-w-full overflow-hidden rounded-card border border-white/[.08] bg-card-grad p-4 shadow-soft sm:p-6 lg:col-span-7">
            <p className="mb-3.5 text-[12.5px] leading-relaxed text-dim">
              Test how Vantage blocks a malicious wallet prompt before MetaMask or Phantom ever pops up.
            </p>
            <form onSubmit={handleSubmit} className="space-y-3.5">
              <div className="min-w-0">
                <div className="flex items-center justify-between gap-2">
                  <label htmlFor="guard-origin" className="block text-[12px] font-medium text-text">
                    dApp Origin URL
                  </label>
                  <button
                    type="button"
                    onClick={() => void handlePasteOrigin()}
                    className="inline-flex h-6 items-center gap-1 rounded-full border border-white/[.1] bg-white/[.04] px-2 font-mono text-[10.5px] text-muted transition-colors hover:border-white/25 hover:text-fg"
                  >
                    <SfCopyIcon className="size-3" aria-hidden="true" />
                    <span>Paste</span>
                  </button>
                </div>
                <div className="mt-1.5 flex min-h-[48px] w-full min-w-0 items-center gap-2 rounded-tile border border-white/[.12] bg-field px-3.5 transition-colors focus-within:border-white/35 focus-within:ring-2 focus-within:ring-white/10">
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
                    className="h-12 min-w-0 flex-1 bg-transparent font-mono text-[16px] text-fg placeholder:text-dim focus:outline-none sm:text-[13px]"
                  />
                  {originUrl.length > 0 && (
                    <button
                      type="button"
                      onClick={() => {
                        setPresetId(null);
                        setOriginUrl("");
                        setParamsText("");
                        setInputHint(null);
                      }}
                      aria-label="Clear origin URL"
                      className="inline-flex size-8 shrink-0 items-center justify-center rounded-full text-dim transition-colors hover:bg-white/[.08] hover:text-fg"
                    >
                      <SfXIcon className="size-3.5" aria-hidden="true" />
                    </button>
                  )}
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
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
                <div className="min-w-0">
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
              </div>

              <div className="min-w-0">
                <div className="flex items-center justify-between gap-2">
                  <label htmlFor="guard-params" className="block text-[12px] font-medium text-text">
                    JSON-RPC Params / Calldata (optional JSON array)
                  </label>
                  {paramsText.length > 0 && (
                    <button
                      type="button"
                      onClick={() => {
                        setPresetId(null);
                        setParamsText("");
                      }}
                      aria-label="Clear JSON-RPC params"
                      className="inline-flex h-6 items-center gap-1 rounded-full border border-white/[.1] bg-white/[.04] px-2 font-mono text-[10.5px] text-muted transition-colors hover:border-white/25 hover:text-fg"
                    >
                      <SfXIcon className="size-3" aria-hidden="true" />
                      <span>Clear</span>
                    </button>
                  )}
                </div>
                <textarea
                  id="guard-params"
                  rows={2}
                  spellCheck={false}
                  autoCapitalize="none"
                  autoCorrect="off"
                  value={paramsText}
                  onChange={(e) => {
                    setPresetId(null);
                    setParamsText(e.target.value);
                  }}
                  placeholder='[{"to":"0x...","data":"0x095ea7b3..."}]'
                  className="mt-1.5 min-h-[76px] w-full min-w-0 resize-y rounded-tile border border-white/[.12] bg-field px-3.5 py-2.5 font-mono text-[16px] leading-relaxed text-fg placeholder:text-dim transition-colors focus:border-white/35 focus:outline-none focus:ring-2 focus:ring-white/10 sm:text-[12.5px]"
                />
              </div>

              <div className="flex flex-col gap-2.5 sm:flex-row sm:flex-wrap sm:items-center">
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
                <button
                  type="button"
                  data-testid="test-eip6963-wallet-btn"
                  onClick={() => void handleTestWithMyWallet()}
                  disabled={walletTestLoading}
                  className="inline-flex h-12 w-full shrink-0 items-center justify-center gap-2 rounded-full border border-white/[.14] bg-[#131315] px-5 text-[13px] font-medium text-fg transition-colors hover:border-white/30 hover:bg-white/[.06] disabled:opacity-60 sm:w-auto"
                >
                  <SfLockIcon className="size-3.5 shrink-0 text-green" aria-hidden="true" />
                  <span>
                    {walletTestLoading ? "Discovering..." : "Test With My Wallet (EIP-6963)"}
                  </span>
                </button>
              </div>

              {inputHint && (
                <div
                  role="alert"
                  className="min-w-0 max-w-full overflow-hidden rounded-inner border border-yellow/35 bg-[#292011] px-3.5 py-2.5 font-mono text-[12px] leading-relaxed text-yellow break-words [overflow-wrap:anywhere]"
                >
                  {inputHint}
                </div>
              )}
            </form>

            {walletStatus && (
              <div
                data-testid="eip6963-wallet-result"
                className={`mt-4 flex min-w-0 max-w-full items-start gap-3 overflow-hidden rounded-inner border p-3.5 text-[12.5px] ${
                  walletStatus.intercepted
                    ? "border-red/35 bg-[#241316]"
                    : walletStatus.cleared
                      ? "border-green/35 bg-[#122118]"
                      : "border-yellow/35 bg-[#292011]"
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
                      walletStatus.intercepted
                        ? "text-red"
                        : walletStatus.cleared
                          ? "text-green"
                          : "text-yellow"
                    }`}
                    aria-hidden="true"
                  />
                )}
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2 font-mono text-[11.5px]">
                    <span className="break-words font-medium text-fg [overflow-wrap:anywhere]">
                      {walletStatus.wallet.name}
                    </span>
                    <span className="break-words text-dim [overflow-wrap:anywhere]">
                      ({walletStatus.wallet.rdns})
                    </span>
                    {walletStatus.code !== null && (
                      <span className="rounded-chip border border-red/40 bg-red/10 px-2 py-0.5 text-[10.5px] text-red">
                        JSON-RPC {walletStatus.code}
                      </span>
                    )}
                  </div>
                  <p className="mt-1 break-words text-fg/85 [overflow-wrap:anywhere]">
                    {walletStatus.summary}
                  </p>
                </div>
              </div>
            )}

            <div className="mt-4 border-t border-white/[.07] pt-3.5">
              <div className="mb-2 flex items-center justify-between gap-2 text-[11.5px] text-dim">
                <span className="font-medium">Demo payloads (synthetic, no live site)</span>
              </div>
              <div
                data-testid="guard-quick-samples"
                className="flex flex-wrap items-center gap-2"
              >
                {GUARD_PRESETS.map((preset) => {
                  const active = presetId === preset.id;
                  return (
                    <button
                      key={preset.id}
                      type="button"
                      onClick={() => handlePresetSelect(preset.id)}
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

            {result && (
              <div className="mt-5 min-w-0 max-w-full space-y-4">
                <div
                  className={`flex min-w-0 max-w-full flex-wrap items-center justify-between gap-3 overflow-hidden rounded-inner border p-3.5 sm:p-4 ${
                    result.blocked
                      ? "border-red/40 bg-[#2a1719]"
                      : cleared
                        ? "border-green/35 bg-[#16261c]"
                        : "border-yellow/35 bg-[#292011]"
                  }`}
                >
                  <div className="flex min-w-0 flex-1 items-start gap-2.5">
                    {result.blocked ? (
                      <SfGuardShieldIcon className="mt-0.5 size-5 shrink-0 text-red" aria-hidden="true" />
                    ) : cleared ? (
                      <SfShieldCheckIcon className="mt-0.5 size-5 shrink-0 text-green" aria-hidden="true" />
                    ) : (
                      <SfAlertTriangleIcon className="mt-0.5 size-5 shrink-0 text-yellow" aria-hidden="true" />
                    )}
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className={`text-[14px] font-medium ${verdictTone}`}>
                          {result.blocked
                            ? "Blocked before the wallet popup"
                            : cleared
                              ? "Allowed: no risk found"
                              : result.verdict === "NOT_CHECKED"
                                ? "Not checked by miners"
                                : "Check this site yourself first"}
                        </span>
                        <span
                          data-testid="guard-verdict"
                          className={`rounded-chip border px-2 py-0.5 font-mono text-[11px] font-semibold ${
                            result.blocked
                              ? "border-red/40 bg-red/10 text-red"
                              : cleared
                                ? "border-green/35 bg-green/10 text-green"
                                : "border-yellow/35 bg-yellow/[.08] text-yellow"
                          }`}
                        >
                          {result.blocked ? "BLOCKED (-32000)" : result.verdict}
                        </span>
                      </div>
                      <div className="mt-1 break-words text-[12.5px] text-fg/85 [overflow-wrap:anywhere]">
                        {result.check.reason}
                      </div>
                    </div>
                  </div>
                  <div
                    data-testid="guard-source"
                    className={`min-w-0 break-words font-mono text-[11.5px] tabular-nums [overflow-wrap:anywhere] sm:text-[12px] ${
                      result.source === "live_rpc_gateway" ? "text-green" : "text-yellow"
                    }`}
                  >
                    {result.source === "live_rpc_gateway"
                      ? `${liveRpcEngineLabel} · ${formatLatencyMs(result.latencyMs)}`
                      : result.source === "synthetic_demo"
                        ? "Synthetic demo (no live site)"
                        : "Public lists only, gateway off"}
                  </div>
                </div>

                {/* Tier-0 State-Diff & Intent Mismatch + Calldata/Graph Firewall */}
                {result.stateDiff && (
                <div
                  data-testid="guard-state-diff-panel"
                  className="min-w-0 max-w-full overflow-hidden rounded-inner border border-white/[.08] bg-[#131315] p-3.5 sm:p-4"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[.07] pb-2.5">
                    <span className="min-w-0 break-words font-mono text-[11.5px] font-medium text-fg [overflow-wrap:anywhere]">
                      {result.stateDiff.engine}
                    </span>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span
                        data-testid="guard-deterministic-proof-badge"
                        className={`rounded-chip border px-2 py-0.5 font-mono text-[10.5px] font-semibold ${
                          result.stateDiff.mismatchSeverity === "CRITICAL_MISMATCH" || result.blocked
                            ? "border-red/35 bg-red/10 text-red"
                            : "border-green/35 bg-[#16261c] text-green"
                        }`}
                      >
                        {method.toLowerCase().startsWith("solana") ? "LiteSVM" : "revm EVM"} State-Diff:{" "}
                        {result.blocked ? "BLOCK" : "ALLOW"}
                      </span>
                      <span className="max-w-full rounded-chip border border-green/35 bg-[#16261c] px-2 py-0.5 font-mono text-[10.5px] text-green break-words">
                        {result.domainlessFirewall?.address_poisoning_detected
                          ? "Address Poisoning Detected"
                          : result.tierExecuted
                            ? `Tier: ${result.tierExecuted}`
                            : result.source === "synthetic_demo"
                              ? "Synthetic demo"
                              : "Calldata / Graph Firewall: Active"}
                      </span>
                    </div>
                  </div>
                  <div className="mt-2.5 grid grid-cols-1 gap-2.5 font-mono text-[11.5px] sm:grid-cols-2">
                    <div className="min-w-0 rounded-[8px] border border-white/[.06] bg-[#0b0b0d] p-2.5">
                      <div className="text-[10px] text-dim uppercase">Claimed UI Intent</div>
                      <div className="mt-0.5 break-words text-fg [overflow-wrap:anywhere]">
                        {result.stateDiff.claimedUiIntent}
                      </div>
                    </div>
                    <div className="min-w-0 rounded-[8px] border border-white/[.06] bg-[#0b0b0d] p-2.5">
                      <div className="text-[10px] text-dim uppercase">Simulated Asset Delta</div>
                      <div
                        className={`mt-0.5 break-words font-medium [overflow-wrap:anywhere] ${
                          result.stateDiff.mismatchSeverity === "CRITICAL_MISMATCH"
                            ? "text-red"
                            : "text-green"
                        }`}
                      >
                        {result.stateDiff.simulatedDelta}
                      </div>
                    </div>
                  </div>
                  <div className="mt-2 break-words font-mono text-[11px] text-dim [overflow-wrap:anywhere]">
                    Asset: <span className="text-text">{result.stateDiff.assetSymbol}</span>
                    {result.stateDiff.source === "live_gateway"
                      ? " · Live gateway state_diff preserved"
                      : " · Example values written for this demo, not a simulation run."}
                  </div>
                </div>
                )}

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
          <div className="min-w-0 max-w-full lg:col-span-5">
            <div className="flex h-full min-w-0 max-w-full flex-col justify-between overflow-hidden rounded-card border border-white/[.08] bg-card-grad p-4 shadow-soft sm:p-6">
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
                  verdictMode={result?.blocked ? "blocked" : cleared ? "safe" : "idle"}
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
                      Enter{" "}
                      <code className="break-all font-mono text-[12px]">
                        https://48-193-41-41.sslip.io
                      </code>{" "}
                      (testnet, or your self-hosted HTTPS gateway URL) in the extension popup and toggle
                      Strict Fail-Closed Mode when needed.
                    </span>
                  </li>
                </ul>
              </div>

              <div className="mt-5 rounded-inner border border-white/[.07] bg-[#0b0b0d] p-4 font-mono text-[12px]">
                <div
                  className={`flex items-center justify-between ${
                    verdictTone
                  }`}
                >
                  <span className="font-semibold">
                    {!result
                      ? "VANTAGE ARMED"
                      : result.blocked
                        ? "VANTAGE INTERCEPT"
                        : cleared
                          ? "VANTAGE CLEAR"
                          : "VANTAGE UNSURE"}
                  </span>
                  <span>
                    {!result ? "STANDBY" : result.blocked ? "code -32000" : result.verdict}
                  </span>
                </div>
                <div className="mt-1.5 truncate text-fg">
                  {!result
                    ? "Select a Quick Sample or submit an origin to evaluate"
                    : result.blocked
                      ? `${method} blocked`
                      : cleared
                        ? `${method} would be forwarded to the wallet`
                        : `${method}: no miner answer for this site`}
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
