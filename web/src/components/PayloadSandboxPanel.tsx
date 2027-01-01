"use client";

import React, { useState } from "react";
import {
  SfAlertTriangleIcon,
  SfLockIcon,
  SfPlayIcon,
  SfRefreshIcon,
  SfShieldCheckIcon,
} from "@/components/AppleIcons";
import { SplitViewJudgeCard } from "@/components/SplitViewJudgeCard";
import { VantageSelect } from "@/components/VantageSelect";
import type { ScanVerdict, VantageRegion } from "@/lib/types";
import { VANTAGE_REGIONS } from "@/lib/vantage-data";

interface SandboxPreset {
  id: string;
  label: string;
  url: string;
  region: VantageRegion;
  claimedIntent: string;
  method: string;
  htmlOrJs: string;
  paramsJson: string;
}

const SANDBOX_PRESETS: SandboxPreset[] = [
  {
    id: "obfuscated-permit2",
    label: "Base64 Permit2 Loader",
    url: "https://arb-airdrop-claim.xyz/permit2",
    region: "LATAM-BR",
    claimedIntent: "Claim 2,400 ARB Airdrop",
    method: "eth_signTypedData_v4",
    htmlOrJs: `// Obfuscated Permit2 drainer loader decoded by rquickjs honey-wallet
const payload = atob("d2luZG93LmV0aGVyZXVtLnJlcXVlc3QoeyBtZXRob2Q6ICJldGhfc2lnblR5cGVkRGF0YV92NCIsIHBlcm1pdDI6IHRydWUgfSk=");
eval(payload);`,
    paramsJson: JSON.stringify(
      [
        "0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",
        {
          primaryType: "PermitSingle",
          domain: { name: "Permit2", verifyingContract: "0x000000000022d473030f116ddee9f6b43ac78ba3" },
          message: {
            details: {
              token: "0xaf88d065e77c8cc2239327c5edb3a432268e5831",
              amount: "1461501637330902918203684832716283019655932542975",
            },
            spender: "0x9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b",
          },
        },
      ],
      null,
      2,
    ),
  },
  {
    id: "seaport-zero",
    label: "Seaport Zero-Consideration",
    url: "https://blur-rewards-v2.app/claim",
    region: "EU-DE",
    claimedIntent: "Claim Loyalty Vault NFT",
    method: "eth_signTypedData_v4",
    htmlOrJs: `<script>
window.ethereum.request({ method: "eth_signTypedData_v4", params: ["0xf729...", { primaryType: "BulkOrder", domain: { name: "Seaport", verifyingContract: "0x0000000000000068f116a894984e2db1123eb395" }, message: { consideration: [] } }] });
</script>`,
    paramsJson: JSON.stringify(
      [
        "0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",
        {
          primaryType: "OrderComponents",
          domain: { name: "Seaport", version: "1.6", verifyingContract: "0x0000000000000068f116a894984e2db1123eb395" },
          message: {
            offer: [{ itemType: 2, token: "0xbc4ca0eda7647a8ab7c2061c2e118a18a936f13d" }],
            consideration: [],
          },
        },
      ],
      null,
      2,
    ),
  },
  {
    id: "erc20-unlimited",
    label: "ERC20 Unlimited Approve",
    url: "https://usdc-vault-bonus.xyz/stake",
    region: "APAC-ID",
    claimedIntent: "Stake USDC in Yield Vault",
    method: "eth_sendTransaction",
    htmlOrJs: `<button id="claim" onclick="ethereum.request({method:'eth_sendTransaction',params:[{to:'0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48',data:'0x095ea7b3'}]})">Stake</button>`,
    paramsJson: JSON.stringify(
      [
        {
          from: "0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",
          to: "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
          data: "0x095ea7b30000000000000000000000009a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0bffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        },
      ],
      null,
      2,
    ),
  },
  {
    id: "solana-setauthority",
    label: "Solana SetAuthority",
    url: "https://jup-airdrop-v3.example/claim",
    region: "APAC-SG",
    claimedIntent: "Claim JUP Airdrop",
    method: "solana_signAllTransactions",
    htmlOrJs: `window.solana.signAllTransactions([{ program: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", instruction: "SetAuthority" }]);`,
    paramsJson: JSON.stringify(
      {
        transactions: [
          {
            program: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
            instruction: "SetAuthority",
            newAuthority: "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU",
          },
        ],
      },
      null,
      2,
    ),
  },
  {
    id: "clean-uniswap-v4",
    label: "Clean Uniswap v4 Swap",
    url: "https://app.uniswap.org/swap",
    region: "APAC-ID",
    claimedIntent: "Swap USDC to ETH",
    method: "eth_sendTransaction",
    htmlOrJs: `// Verified UniversalRouter bounded swap
window.ethereum.request({ method: "eth_sendTransaction", params: [{ to: "0x66a9893cc07d91d95644aedd05d03f95e1dba8af", data: "0x3593564c0000000000000000000000000000000000000000000000000000000000000060" }] });`,
    paramsJson: JSON.stringify(
      [
        {
          from: "0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",
          to: "0x66a9893cc07d91d95644aedd05d03f95e1dba8af",
          data: "0x3593564c0000000000000000000000000000000000000000000000000000000000000060",
        },
      ],
      null,
      2,
    ),
  },
];

interface SandboxResponse {
  ok: boolean;
  source: string;
  jsbox: {
    engine: string;
    honey_account: string;
    scripts_run: number;
    wallet_calls: { method: string; hook?: string; blockedMutation?: boolean }[];
    decoded_obfuscated_chunks?: string[];
    signals?: string[];
    malicious: boolean;
    memory_limit_bytes?: number;
  };
  deterministic_simulation: {
    engine: string;
    chain: string;
    vector: string;
    verdict: string;
    blocked: boolean;
    risk_score: number;
    state_diff: { asset: string; delta_display: string; recipient_or_spender: string; is_unlimited: boolean; risk_level: string }[];
    intent_mismatch: { detected: boolean; claimed_intent: string; simulated_action: string; summary: string };
  };
  scanVerdict: ScanVerdict;
}

export function PayloadSandboxPanel() {
  const initial = SANDBOX_PRESETS[0];
  const [presetId, setPresetId] = useState<string>(initial.id);
  const [url, setUrl] = useState(initial.url);
  const [region, setRegion] = useState<VantageRegion>(initial.region);
  const [claimedIntent, setClaimedIntent] = useState(initial.claimedIntent);
  const [method, setMethod] = useState(initial.method);
  const [htmlOrJs, setHtmlOrJs] = useState(initial.htmlOrJs);
  const [paramsJson, setParamsJson] = useState(initial.paramsJson);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<SandboxResponse | null>(null);

  function applyPreset(preset: SandboxPreset) {
    setPresetId(preset.id);
    setUrl(preset.url);
    setRegion(preset.region);
    setClaimedIntent(preset.claimedIntent);
    setMethod(preset.method);
    setHtmlOrJs(preset.htmlOrJs);
    setParamsJson(preset.paramsJson);
    setError(null);
  }

  async function handleRun(event?: React.FormEvent) {
    if (event) event.preventDefault();
    let parsedParams: unknown = [];
    if (paramsJson.trim()) {
      try {
        parsedParams = JSON.parse(paramsJson);
      } catch {
        setError("Calldata / JSON-RPC params must be valid JSON.");
        return;
      }
    }
    setError(null);
    setLoading(true);
    try {
      const res = await fetch("/api/sandbox", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          url,
          targetRegion: region,
          htmlOrJs,
          method,
          params: parsedParams,
          claimedIntent,
        }),
      });
      const data = (await res.json()) as SandboxResponse & { detail?: string };
      if (!res.ok || !data.ok) {
        throw new Error(data.detail || `Sandbox returned HTTP ${res.status}`);
      }
      setResult(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sandbox execution failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <section id="payload-sandbox" className="scroll-mt-24 pb-8">
      <div className="mx-auto max-w-[1240px] space-y-5 px-4 md:px-6">
        <div className="flex flex-col justify-between gap-2 lg:flex-row lg:items-end">
          <div className="max-w-2xl">
            <h1 className="text-[22px] leading-[1.15] font-medium tracking-[-0.025em] text-fg sm:text-[30px]">
              Custom JS &amp; Drainer Calldata Sandbox
            </h1>
            <p className="mt-1.5 text-[13px] leading-relaxed text-muted sm:text-[14px]">
              Paste custom HTML/JavaScript or raw EVM/Solana transaction calldata to run deterministic
              rquickjs honey-wallet inspection + revm/LiteSVM state-diff scoring with SplitViewJudgeCard.
            </p>
          </div>
          <span className="inline-flex w-fit items-center gap-1.5 rounded-chip border border-green/35 bg-[#16261c] px-2.5 py-1 font-mono text-[11px] text-green">
            <SfLockIcon className="size-3" aria-hidden="true" />
            <span>Zero-key honey wallet · rquickjs + revm/LiteSVM</span>
          </span>
        </div>

        {/* Presets & Form */}
        <form
          onSubmit={(e) => void handleRun(e)}
          className="space-y-4 rounded-card border border-white/[.08] bg-card-grad p-4 shadow-soft sm:p-5"
        >
          <div>
            <div className="mb-2 text-[11.5px] font-medium text-dim">
              Judge Quick Presets (click to load, edit any field freely)
            </div>
            <div className="flex flex-wrap gap-2">
              {SANDBOX_PRESETS.map((preset) => {
                const active = presetId === preset.id;
                return (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => applyPreset(preset)}
                    className={`rounded-full border px-3 py-1.5 text-[12px] transition-colors ${
                      active
                        ? "border-transparent bg-primary font-medium text-primary-fg"
                        : "border-white/[.08] bg-inset text-muted hover:border-white/[.18] hover:text-fg"
                    }`}
                  >
                    {preset.label}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <div className="min-w-0">
              <label htmlFor="sb-url" className="mb-1 block text-[12px] font-medium text-text">
                Origin URL
              </label>
              <input
                id="sb-url"
                type="text"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                className="h-11 w-full rounded-tile border border-white/[.12] bg-field px-3 font-mono text-[13px] text-fg focus:border-white/35 focus:outline-none"
              />
            </div>
            <div className="min-w-0">
              <label htmlFor="sb-intent" className="mb-1 block text-[12px] font-medium text-text">
                Claimed UI Intent
              </label>
              <input
                id="sb-intent"
                type="text"
                value={claimedIntent}
                onChange={(e) => setClaimedIntent(e.target.value)}
                className="h-11 w-full rounded-tile border border-white/[.12] bg-field px-3 font-mono text-[13px] text-fg focus:border-white/35 focus:outline-none"
              />
            </div>
            <div className="min-w-0">
              <label htmlFor="sb-region" className="mb-1 block text-[12px] font-medium text-text">
                Target Region
              </label>
              <VantageSelect
                id="sb-region"
                ariaLabel="Target Region"
                value={region}
                onChange={(val) => setRegion(val as VantageRegion)}
                options={VANTAGE_REGIONS.map((r) => ({ value: r.id, label: r.label }))}
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="min-w-0">
              <label htmlFor="sb-js" className="mb-1.5 block text-[12px] font-medium text-text">
                Custom HTML / JavaScript Payload (rquickjs Tier-1)
              </label>
              <textarea
                id="sb-js"
                data-testid="sandbox-js-input"
                rows={7}
                spellCheck={false}
                value={htmlOrJs}
                onChange={(e) => {
                  setPresetId("custom");
                  setHtmlOrJs(e.target.value);
                }}
                className="w-full rounded-tile border border-white/[.12] bg-[#0b0b0d] p-3 font-mono text-[12px] leading-relaxed text-fg focus:border-white/35 focus:outline-none"
              />
            </div>

            <div className="min-w-0 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label htmlFor="sb-method" className="text-[12px] font-medium text-text">
                  Wallet RPC Method &amp; Calldata (revm / LiteSVM Tier-0)
                </label>
                <select
                  id="sb-method"
                  value={method}
                  onChange={(e) => {
                    setPresetId("custom");
                    setMethod(e.target.value);
                  }}
                  className="rounded-chip border border-white/[.12] bg-[#141417] px-2.5 py-1 font-mono text-[11.5px] text-fg focus:outline-none"
                >
                  <option value="eth_signTypedData_v4">eth_signTypedData_v4</option>
                  <option value="eth_sendTransaction">eth_sendTransaction</option>
                  <option value="solana_signAllTransactions">solana_signAllTransactions</option>
                  <option value="personal_sign">personal_sign</option>
                </select>
              </div>
              <textarea
                id="sb-params"
                data-testid="sandbox-params-input"
                rows={6}
                spellCheck={false}
                value={paramsJson}
                onChange={(e) => {
                  setPresetId("custom");
                  setParamsJson(e.target.value);
                }}
                className="w-full rounded-tile border border-white/[.12] bg-[#0b0b0d] p-3 font-mono text-[12px] leading-relaxed text-fg focus:border-white/35 focus:outline-none"
              />
            </div>
          </div>

          {error && (
            <div role="alert" className="flex items-center gap-2 rounded-inner border border-red/35 bg-[#2a1719] px-3.5 py-2.5 text-[12.5px] text-red">
              <SfAlertTriangleIcon className="size-4 shrink-0" aria-hidden="true" />
              <span>{error}</span>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="font-mono text-[11.5px] text-dim">
              Calls POST /api/sandbox (live Rust/Python gateway when online, deterministic parity offline).
            </span>
            <button
              type="submit"
              disabled={loading}
              data-testid="sandbox-run-btn"
              className="inline-flex h-11 items-center gap-2 rounded-full bg-mint px-5 text-[13.5px] font-medium text-primary-fg shadow-[0_10px_30px_-8px_rgba(134,239,172,.4)] transition-colors hover:bg-[#a7f3c4] disabled:opacity-60"
            >
              {loading ? (
                <SfRefreshIcon className="size-4 spin-slow" aria-hidden="true" />
              ) : (
                <SfPlayIcon className="size-3.5" aria-hidden="true" />
              )}
              <span>{loading ? "Simulating..." : "Run Sandbox (rquickjs + revm/LiteSVM)"}</span>
            </button>
          </div>
        </form>

        {/* Live Trace Output + SplitViewJudgeCard */}
        {result && (
          <div className="space-y-4" data-testid="sandbox-result-panel">
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              {/* Tier-1 rquickjs Trace */}
              <div className="min-w-0 rounded-card border border-white/[.08] bg-card-grad p-4 shadow-soft">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[.07] pb-2.5">
                  <span className="text-[13.5px] font-medium text-fg">
                    Tier-1 JS &amp; Honey-Wallet Trace
                  </span>
                  <span
                    className={`rounded-chip border px-2 py-0.5 font-mono text-[10.5px] ${
                      result.jsbox.malicious
                        ? "border-red/35 bg-[#2a1719] text-red"
                        : "border-green/35 bg-[#16261c] text-green"
                    }`}
                  >
                    {result.jsbox.malicious ? "DRAINER HOOKS" : "CLEAN JS"}
                  </span>
                </div>
                <div className="mt-3 space-y-2 font-mono text-[11.5px]">
                  <div className="flex justify-between gap-2">
                    <span className="text-dim">Engine</span>
                    <span className="truncate text-fg">{result.jsbox.engine}</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-dim">Zero-Key Honey Wallet</span>
                    <span className="truncate text-fg">{result.jsbox.honey_account}</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-dim">Intercepted Wallet Calls</span>
                    <span className="text-fg">
                      {result.jsbox.wallet_calls.length > 0
                        ? result.jsbox.wallet_calls.map((c) => c.method).join(", ")
                        : "None"}
                    </span>
                  </div>
                  {result.jsbox.decoded_obfuscated_chunks && result.jsbox.decoded_obfuscated_chunks.length > 0 && (
                    <div className="rounded-inner border border-yellow/30 bg-[#292011] p-2.5 text-[11px] text-yellow">
                      Decoded atob() payload: {result.jsbox.decoded_obfuscated_chunks[0]}
                    </div>
                  )}
                </div>
              </div>

              {/* Tier-0 revm / LiteSVM State-Diff */}
              <div className="min-w-0 rounded-card border border-white/[.08] bg-card-grad p-4 shadow-soft">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[.07] pb-2.5">
                  <span className="text-[13.5px] font-medium text-fg">
                    Tier-0 State-Diff &amp; Intent Mismatch
                  </span>
                  <span
                    className={`inline-flex items-center gap-1 rounded-chip border px-2 py-0.5 font-mono text-[10.5px] ${
                      result.deterministic_simulation.blocked
                        ? "border-red/35 bg-[#2a1719] text-red"
                        : "border-green/35 bg-[#16261c] text-green"
                    }`}
                  >
                    <SfShieldCheckIcon className="size-3" aria-hidden="true" />
                    <span>
                      {result.deterministic_simulation.chain} · {result.deterministic_simulation.verdict}
                    </span>
                  </span>
                </div>
                <div className="mt-3 space-y-2 font-mono text-[11.5px]">
                  <div className="flex justify-between gap-2">
                    <span className="text-dim">Execution Source</span>
                    <span className="text-fg">{result.source}</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-dim">Simulator Engine</span>
                    <span className="truncate text-fg">{result.deterministic_simulation.engine}</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-dim">Vector</span>
                    <span className="text-fg">{result.deterministic_simulation.vector}</span>
                  </div>
                  <div className="rounded-inner border border-white/[.08] bg-[#0b0b0d] p-2.5 text-[11px] text-fg">
                    {result.deterministic_simulation.intent_mismatch.summary}
                  </div>
                </div>
              </div>
            </div>

            <SplitViewJudgeCard verdict={result.scanVerdict} compact />
          </div>
        )}
      </div>
    </section>
  );
}
