"use client";

import React, { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  SfCheckIcon,
  SfCopyIcon,
  SfGuardShieldIcon,
  SfLockIcon,
  SfShieldCheckIcon,
  SfXIcon,
} from "@/components/AppleIcons";
import { getGatewayUrl } from "@/lib/vantage-data";

type IntegrationTab = "dex" | "backend" | "extension" | "telegram";

interface IssuedKeyState {
  apiKey: string;
  keyLabel: string;
  credits: number;
  authMode: "issued_demo_key" | "offline_preview" | "allowlist_api_key";
  billingNote: string;
  isOfflinePreview: boolean;
}

const TAB_SPECS: { id: IntegrationTab; label: string; shortLabel: string }[] = [
  { id: "dex", label: "DEX / dApp (viem & wagmi)", shortLabel: "DEX / dApp" },
  { id: "backend", label: "Backend / CLI (curl / Node / Py)", shortLabel: "Backend / CLI" },
  { id: "extension", label: "Wallet Extension (MV3)", shortLabel: "Extension" },
  { id: "telegram", label: "Telegram Guard Bot", shortLabel: "Telegram Bot" },
];

export function DeveloperConsolePanel({
  showRpcExplainer = true,
}: {
  showRpcExplainer?: boolean;
}) {
  const [labelInput, setLabelInput] = useState("");
  const [issuing, setIssuing] = useState(false);
  const [issuedKey, setIssuedKey] = useState<IssuedKeyState | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState(false);
  const [copiedCode, setCopiedCode] = useState(false);
  const [activeTab, setActiveTab] = useState<IntegrationTab>("dex");

  useEffect(() => {
    if (typeof window === "undefined") return;
    const syncTelegramHash = () => {
      if (window.location.hash === "#telegram-bot") {
        setActiveTab("telegram");
      }
    };
    syncTelegramHash();
    window.addEventListener("hashchange", syncTelegramHash);
    return () => window.removeEventListener("hashchange", syncTelegramHash);
  }, []);

  const activeKey = issuedKey?.apiKey ?? "vtk_demo_your_key_here";

  async function handleGenerateKey(e: React.FormEvent) {
    e.preventDefault();
    setIssuing(true);
    setErrorMsg(null);
    setCopiedKey(false);
    try {
      const res = await fetch(getGatewayUrl("/v1/keys"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ label: labelInput.trim() || "demo-app" }),
      });
      const data = (await res.json()) as Record<string, unknown>;
      if (!res.ok) {
        setErrorMsg(typeof data.detail === "string" ? data.detail : `HTTP ${res.status}`);
        return;
      }
      const rawKey = typeof data.api_key === "string" ? data.api_key : "";
      if (!rawKey) {
        setErrorMsg("Key endpoint returned an empty key.");
        return;
      }
      const modeRaw = typeof data.auth_mode === "string" ? data.auth_mode : "offline_preview";
      const authMode =
        modeRaw === "issued_demo_key" || modeRaw === "allowlist_api_key"
          ? modeRaw
          : "offline_preview";
      const isOfflinePreview =
        authMode === "offline_preview" ||
        data.gateway_reachable === false ||
        data.execution_mode === "offline_replay";

      setIssuedKey({
        apiKey: rawKey,
        keyLabel: typeof data.key_label === "string" ? data.key_label : "demo-app",
        credits: typeof data.credits === "number" ? data.credits : 1000,
        authMode,
        billingNote:
          typeof data.billing_note === "string"
            ? data.billing_note
            : "demo_metering_not_billing",
        isOfflinePreview,
      });
    } catch {
      setErrorMsg("Could not reach /api/gateway/v1/keys.");
    } finally {
      setIssuing(false);
    }
  }

  function handleCopyKey() {
    if (!issuedKey?.apiKey || typeof navigator === "undefined" || !navigator.clipboard) return;
    void navigator.clipboard.writeText(issuedKey.apiKey).then(() => {
      setCopiedKey(true);
      window.setTimeout(() => setCopiedKey(false), 1800);
    });
  }

  const activeSnippet = useMemo(() => {
    if (activeTab === "dex") {
      return {
        title: "TypeScript (viem / wagmi / ethers.js)",
        caption:
          "Run GET /v1/check on page load and POST /v1/rpc right before writeContract or signTypedData. /v1/check reads the public phishing lists now. /v1/rpc needs the gateway, which is off until 5 Jan 2027.",
        code: `// 1. Check the origin & guard wallet writes before signing (Next.js / React / viem)
const VANTAGE_API_KEY = "${activeKey}";
const VANTAGE_GATEWAY = "https://vantage-subnet.vercel.app/api/gateway";

export async function guardedWriteContract(walletClient: any, txParams: { to: string; data: string }) {
  // Fast pre-click URL check (optional: run once on dApp mount)
  const checkRes = await fetch(
    \`\${VANTAGE_GATEWAY}/v1/check?url=\${encodeURIComponent(window.location.origin)}&region=APAC-SG\`,
    { headers: { "X-API-Key": VANTAGE_API_KEY } }
  );
  const preCheck = await checkRes.json();
  if (preCheck.blocked) {
    throw new Error(\`Vantage blocked risky origin (delta \${preCheck.cloaking_delta})\`);
  }

  // Pre-sign RPC firewall check BEFORE MetaMask / Phantom / Rabby popup opens
  const rpcRes = await fetch(\`\${VANTAGE_GATEWAY}/v1/rpc\`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-API-Key": VANTAGE_API_KEY,
      "X-Vantage-Origin": window.location.origin,
      "X-Vantage-Region": "APAC-SG",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "eth_sendTransaction",
      params: [txParams],
    }),
  });
  const guard = await rpcRes.json();
  if (guard.blocked || guard.error?.code === -32000) {
    throw new Error(guard.error?.message || "Blocked by Vantage Pre-Sign Guard (-32000)");
  }
  if (guard.gateway_reachable === false || !rpcRes.ok) {
    throw new Error("Vantage could not check this transaction. Ask the user before continuing.");
  }

  return walletClient.sendTransaction(txParams);
}`,
      };
    }

    if (activeTab === "backend") {
      return {
        title: "curl · Node.js · Python (X-API-Key)",
        caption:
          "Send X-API-Key on /v1/scan, /v1/check, and /v1/keys/me against your Rust or Python gateway. The hosted gateway below is off until 5 Jan 2027.",
        code: `# 1. Terminal cURL scan + key quota check
curl -sS -X POST "https://48-193-41-41.sslip.io/v1/scan" \\
  -H "Content-Type: application/json" \\
  -H "X-API-Key: ${activeKey}" \\
  -d '{"url":"https://app.uniswap.org","target_region":"APAC-SG","live_probe":true}'

curl -sS "https://48-193-41-41.sslip.io/v1/keys/me" -H "X-API-Key: ${activeKey}"

# 2. Python httpx middleware
import httpx
res = httpx.post(
    "https://48-193-41-41.sslip.io/v1/scan",
    headers={"X-API-Key": "${activeKey}"},
    json={"url": "https://claim-airdrop.example", "target_region": "APAC-ID", "live_probe": True},
)
print(res.json()["verdict"], res.json().get("metering"))`,
      };
    }

    if (activeTab === "extension") {
      return {
        title: "Chrome MV3 Extension (clients/extension/)",
        caption:
          "How clients/extension/inpage.js protects MetaMask, Rabby, OKX, Coinbase, Phantom, and Solana today.",
        code: `// How clients/extension/inpage.js guards wallets in MAIN world:
// 1. Wraps window.ethereum, ethereum.providers[], EIP-6963 announcements, Rabby, OKX,
//    Coinbase Wallet, Phantom, window.solana, and Solflare at document_start.
// 2. Intercepts EVM signing calls (eth_sendTransaction, eth_signTypedData_v4, personal_sign,
//    wallet_sendCalls) AND Solana calls (signTransaction, signAllTransactions, signMessage).
// 3. Snapshots args synchronously and asks background.js -> POST /v1/rpc BEFORE wallet UI opens.

// Setup steps (current limits):
// - Load clients/extension/ unpacked via chrome://extensions (Developer Mode).
// - Open the Vantage Guard popup and set:
//     Gateway URL : https://48-193-41-41.sslip.io  (off until 5 Jan 2027, or your self-host gateway)
//     API Key     : ${activeKey}
// - Note: Non-loopback plaintext http:// gateways are rejected for X-API-Key transport security.`,
      };
    }

    return {
      title: "Telegram Link-Checker Bot (@vantage_subnet_bot)",
      caption:
        "Chat live with @vantage_subnet_bot (https://t.me/vantage_subnet_bot) via Vercel webhook (/api/telegram) or clients/telegram/bot.py.",
      code: `# Public Bot: https://t.me/vantage_subnet_bot (@vantage_subnet_bot)
# Option 1: Vercel Serverless Webhook (/api/telegram)
# Set TELEGRAM_BOT_TOKEN (from @BotFather) + TELEGRAM_WEBHOOK_SECRET in Vercel env, then run:
curl -X POST "https://api.telegram.org/bot<YOUR_BOT_TOKEN>/setWebhook" \\
  -H "Content-Type: application/json" \\
  -d '{"url":"https://vantage-subnet.vercel.app/api/telegram","secret_token":"<YOUR_SECRET>"}'

# Option 2: Standalone Python Polling Bot (works on VPS or local self-host)
export TELEGRAM_BOT_TOKEN="<YOUR_BOT_TOKEN>"
export VANTAGE_GATEWAY_URL="https://48-193-41-41.sslip.io"
export VANTAGE_API_KEY="${activeKey}"
python clients/telegram/bot.py

# In Telegram chat (@vantage_subnet_bot):
# /scan https://claim-airdrop.example
# /telemetry
# /checktx 0x30f28b7a`,
    };
  }, [activeTab, activeKey]);

  function handleCopyCode() {
    if (typeof navigator === "undefined" || !navigator.clipboard) return;
    void navigator.clipboard.writeText(activeSnippet.code).then(() => {
      setCopiedCode(true);
      window.setTimeout(() => setCopiedCode(false), 1800);
    });
  }

  return (
    <div className="space-y-5" data-testid="developer-console">
      {showRpcExplainer && (
        <div className="rounded-card border border-border bg-[#0b0b0d] p-5 shadow-float">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="inline-flex items-center gap-2 text-[13.5px] font-medium text-fg">
              <SfGuardShieldIcon className="size-4 text-green" aria-hidden="true" />
              <span>What is RPC &amp; Pre-Sign Guard? (Plain English)</span>
            </div>
            <span className="rounded-chip border border-white/[.08] bg-white/[.04] px-2.5 py-0.5 font-mono text-[11px] text-muted">
              Phone-to-Bank Analogy
            </span>
          </div>

          <div className="mt-3.5 grid gap-3 sm:grid-cols-2">
            <div className="rounded-inner border border-white/[.06] bg-[#131315] p-3.5">
              <div className="font-mono text-[11px] text-dim uppercase">
                Blockchain Node RPC (Alchemy / Infura)
              </div>
              <p className="mt-1.5 text-[13.5px] leading-relaxed text-body">
                Think of a regular RPC node as the phone line from your browser to the blockchain
                bank. Whatever transfer a dApp asks MetaMask or Phantom to send, the phone line
                simply delivers it.
              </p>
            </div>
            <div className="rounded-inner border border-green/25 bg-[#111613] p-3.5">
              <div className="font-mono text-[11px] text-green uppercase">
                Vantage Pre-Sign Guard (POST /v1/rpc)
              </div>
              <p className="mt-1.5 text-[13.5px] leading-relaxed text-body">
                Vantage sits BEFORE the phone call is placed. It compares what home users see vs
                cloud scanners, decodes Permit2/Seaport/Solana traps, and returns error{" "}
                <code className="font-mono text-fg">-32000</code> before any wallet popup opens.
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Demo API Key Generator */}
      <div className="min-w-0 max-w-full overflow-hidden rounded-card border border-border bg-[#0b0b0d] p-5 shadow-float">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="inline-flex items-center gap-2 text-[14px] font-medium text-fg">
              <SfLockIcon className="size-4 shrink-0 text-fg" aria-hidden="true" />
              <span>Demo API Key Console (POST /v1/keys)</span>
            </div>
            <p className="mt-1 text-[13px] leading-relaxed text-dim">
              Issue a 1,000-credit demo key hashed with SHA-256 in SQLite. The gateway is off until 5 Jan
              2027. Until then you get a preview key that only fills in the snippets below.
            </p>
          </div>
          <Link
            href="/workbench?tab=guard"
            className="inline-flex shrink-0 items-center gap-1.5 rounded-full border border-white/[.1] bg-white/[.04] px-3 py-1.5 text-[12px] text-fg no-underline transition-colors hover:border-white/[.2]"
          >
            <SfShieldCheckIcon className="size-3.5 text-green" aria-hidden="true" />
            <span>Try RPC Guard</span>
          </Link>
        </div>

        <form onSubmit={handleGenerateKey} className="mt-4 flex flex-col gap-2.5 sm:flex-row sm:items-center">
          <div className="flex min-h-[48px] w-full min-w-0 flex-1 items-center gap-2 rounded-tile border border-white/[.12] bg-[#131315] px-3.5 transition-colors focus-within:border-white/35 focus-within:ring-2 focus-within:ring-white/10">
            <input
              type="text"
              value={labelInput}
              onChange={(e) => setLabelInput(e.target.value)}
              maxLength={48}
              aria-label="App or DEX label"
              placeholder="App or DEX label (e.g. Uniswap Integration)"
              className="h-12 min-w-0 flex-1 bg-transparent font-mono text-[16px] text-fg placeholder:text-dim focus:outline-none sm:text-[13px]"
            />
            {labelInput.length > 0 && (
              <button
                type="button"
                onClick={() => setLabelInput("")}
                aria-label="Clear app label"
                className="inline-flex size-7 shrink-0 items-center justify-center rounded-full text-dim transition-colors hover:bg-white/[.08] hover:text-fg"
              >
                <SfXIcon className="size-3.5" aria-hidden="true" />
              </button>
            )}
          </div>
          <button
            type="submit"
            disabled={issuing}
            data-testid="generate-demo-key"
            className="inline-flex h-12 w-full shrink-0 cursor-pointer items-center justify-center gap-2 rounded-tile bg-mint px-5 text-[13.5px] font-medium text-primary-fg transition-colors hover:bg-[#a7f3c4] disabled:opacity-60 sm:w-auto sm:text-[13px]"
          >
            {issuing ? "Generating..." : "Generate Demo API Key"}
          </button>
        </form>

        {errorMsg && (
          <div
            role="alert"
            className="mt-3 min-w-0 max-w-full overflow-hidden rounded-inner border border-red/35 bg-[#2a1719] px-3.5 py-2.5 font-mono text-[12px] text-red break-words [overflow-wrap:anywhere]"
          >
            {errorMsg}
          </div>
        )}

        {issuedKey && (
          <div
            data-testid="issued-key-banner"
            className="mt-3.5 min-w-0 max-w-full overflow-hidden rounded-inner border border-white/[.09] bg-[#131315] p-3.5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span
                className={`inline-flex items-center gap-1.5 rounded-chip px-2 py-0.5 font-mono text-[11px] ${
                  issuedKey.isOfflinePreview
                    ? "border border-yellow/35 bg-yellow/[.08] text-yellow"
                    : "border border-green/35 bg-[#16261c] text-green"
                }`}
              >
                {issuedKey.isOfflinePreview
                  ? "Preview key: no gateway accepts it"
                  : "Live Issued Demo Key (SHA-256 Hashed in SQLite)"}
              </span>
              <span className="font-mono text-[11.5px] text-dim">
                {issuedKey.credits.toLocaleString()} credits · {issuedKey.billingNote}
              </span>
            </div>

            <div className="mt-2.5 flex items-center gap-2">
              <code
                data-testid="issued-key-value"
                className="min-w-0 flex-1 overflow-x-auto rounded-[8px] border border-white/[.06] bg-[#0b0b0d] px-3 py-2 font-mono text-[12.5px] text-fg"
              >
                {issuedKey.apiKey}
              </code>
              <button
                type="button"
                onClick={handleCopyKey}
                className="inline-flex h-9 shrink-0 cursor-pointer items-center gap-1.5 rounded-[8px] border border-white/[.1] bg-white/[.04] px-3 text-[12px] text-fg transition-colors hover:border-white/[.2]"
              >
                {copiedKey ? (
                  <>
                    <SfCheckIcon className="size-3.5 text-green" aria-hidden="true" />
                    <span>Copied</span>
                  </>
                ) : (
                  <>
                    <SfCopyIcon className="size-3.5 text-muted" aria-hidden="true" />
                    <span>Copy</span>
                  </>
                )}
              </button>
            </div>
          </div>
        )}
      </div>

      {/* 4 Integration Tabs populated live with activeKey */}
      <div
        id="telegram-bot"
        className="scroll-mt-24 overflow-hidden rounded-card border border-border bg-[#0b0b0d] shadow-float"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-3 py-2.5 sm:px-4">
          <div role="tablist" aria-label="Integration guides" className="flex flex-wrap gap-1">
            {TAB_SPECS.map((tab) => {
              const selected = tab.id === activeTab;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  onClick={() => {
                    setActiveTab(tab.id);
                    setCopiedCode(false);
                  }}
                  className={`cursor-pointer rounded-full px-3 py-1.5 text-[12px] transition-colors ${
                    selected
                      ? "bg-primary font-medium text-primary-fg"
                      : "text-muted hover:bg-white/[.05] hover:text-fg"
                  }`}
                >
                  <span className="sm:hidden">{tab.shortLabel}</span>
                  <span className="hidden sm:inline">{tab.label}</span>
                </button>
              );
            })}
          </div>

          <button
            type="button"
            onClick={handleCopyCode}
            className="inline-flex h-8 shrink-0 cursor-pointer items-center gap-1.5 rounded-full border border-white/[.1] bg-white/[.04] px-3 text-[11.5px] text-fg transition-colors hover:border-white/[.2]"
          >
            {copiedCode ? (
              <>
                <SfCheckIcon className="size-3.5 text-green" aria-hidden="true" />
                <span>Copied snippet</span>
              </>
            ) : (
              <>
                <SfCopyIcon className="size-3.5 text-muted" aria-hidden="true" />
                <span>Copy snippet</span>
              </>
            )}
          </button>
        </div>

        <div className="border-b border-border/70 px-4 py-2 font-mono text-[11.5px] text-dim">
          {activeSnippet.title}
        </div>
        <pre
          data-testid="integration-code-snippet"
          className="max-w-full overflow-x-auto p-4 font-mono text-[12px] leading-[1.65] text-body"
        >
          <code>{activeSnippet.code}</code>
        </pre>
        <div className="border-t border-border px-4 py-2.5 text-[12.5px] text-dim">
          {activeSnippet.caption}
        </div>
      </div>
    </div>
  );
}
