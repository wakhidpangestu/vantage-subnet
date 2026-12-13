"use client";

import React, { useState } from "react";
import Link from "next/link";
import {
  SfCheckIcon,
  SfCopyIcon,
  SfDownloadIcon,
  SfGuardShieldIcon,
  SfSparklesIcon,
} from "@/components/AppleIcons";

const CLAUDE_MCP_JSON = `{
  "mcpServers": {
    "vantage-guard": {
      "command": "python",
      "args": ["-m", "api.mcp_server"],
      "env": {
        "PYTHONPATH": "/path/to/vantage-subnet"
      }
    }
  }
}`;

const CLAUDE_CLI_CMD = `claude mcp add vantage-guard -e PYTHONPATH=/path/to/vantage-subnet -- python -m api.mcp_server`;

const CURSOR_MCP_JSON = `{
  "mcpServers": {
    "vantage-guard": {
      "command": "python",
      "args": ["-m", "api.mcp_server"],
      "env": {
        "PYTHONPATH": "/path/to/vantage-subnet"
      }
    }
  }
}`;

export function ExtensionAndMcpPanel({ highlighted = false }: { highlighted?: boolean }) {
  const [mcpClient, setMcpClient] = useState<"claude" | "cursor">("claude");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  async function copyText(key: string, text: string) {
    if (typeof navigator === "undefined" || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      setCopiedKey(null);
    }
  }

  const activeMcpSnippet = mcpClient === "claude" ? CLAUDE_MCP_JSON : CURSOR_MCP_JSON;

  return (
    <div
      id="chrome-mv3-rpc-guard-install"
      data-testid="mv3-mcp-install-panel"
      className={`space-y-5 scroll-mt-24 rounded-card border bg-[#0b0b0d] p-5 shadow-float transition-colors ${
        highlighted
          ? "border-[#FF5A33]/60 ring-1 ring-[#FF5A33]/30"
          : "border-border"
      }`}
    >
      {/* MV3 3-Step Install + Direct .zip Download */}
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-white/[.07] pb-4">
        <div className="flex items-center gap-3">
          <span className="grid size-9 shrink-0 place-items-center rounded-[10px] border border-white/[.10] bg-white/[.05]">
            <img
              src="/logos/tools/chrome.svg"
              alt=""
              width={20}
              height={20}
              aria-hidden="true"
              className="size-5"
            />
          </span>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-[15.5px] font-medium text-fg">
                Chrome / Brave MV3 Extension Install (3 Steps)
              </h3>
              <span className="rounded-chip border border-green/35 bg-[#16261c] px-2 py-0.5 font-mono text-[10.5px] text-green">
                vantage-guard-mv3.zip
              </span>
            </div>
            <p className="mt-0.5 text-[12.5px] text-dim">
              Guards EVM (Permit2, Seaport, ERC20.transfer) and Solana (signAllTransactions) before wallet popups open.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <a
            href="/vantage-guard-mv3.zip"
            download="vantage-guard-mv3.zip"
            data-testid="download-mv3-zip"
            className="hdr-pill hdr-pill-orange font-medium no-underline"
          >
            <SfDownloadIcon className="size-3.5 shrink-0" aria-hidden="true" />
            <span>Download MV3 .zip</span>
          </a>
          <Link href="/workbench?tab=guard" className="hdr-pill sm no-underline">
            <SfGuardShieldIcon className="size-3.5 text-green" aria-hidden="true" />
            <span>Test in RPC Guard</span>
          </Link>
        </div>
      </div>

      <ol className="grid gap-3 sm:grid-cols-3">
        <li className="rounded-inner border border-white/[.07] bg-[#131315] p-3.5 text-[12.5px] leading-relaxed text-body">
          <div className="mb-1.5 flex items-center gap-2 font-mono text-[11px] text-green">
            <span className="grid size-5 place-items-center rounded-full bg-green/15 font-semibold">
              1
            </span>
            <span>Download &amp; Unzip</span>
          </div>
          Download <code className="rounded bg-white/[.07] px-1 py-0.5 font-mono text-[11px] text-fg">vantage-guard-mv3.zip</code> and extract it (or point directly at <code className="rounded bg-white/[.07] px-1 py-0.5 font-mono text-[11px] text-fg">extension/</code>).
        </li>

        <li className="rounded-inner border border-white/[.07] bg-[#131315] p-3.5 text-[12.5px] leading-relaxed text-body">
          <div className="mb-1.5 flex items-center justify-between gap-2 font-mono text-[11px] text-green">
            <span className="inline-flex items-center gap-2">
              <span className="grid size-5 place-items-center rounded-full bg-green/15 font-semibold">
                2
              </span>
              <span>Open Extensions</span>
            </span>
            <button
              type="button"
              onClick={() => void copyText("chrome_url", "chrome://extensions")}
              className="inline-flex items-center gap-1 rounded-full border border-white/[.1] bg-white/[.04] px-2 py-0.5 text-[10.5px] text-fg hover:border-white/25"
            >
              {copiedKey === "chrome_url" ? (
                <>
                  <SfCheckIcon className="size-3 text-green" aria-hidden="true" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <SfCopyIcon className="size-3 text-dim" aria-hidden="true" />
                  <span>Copy URL</span>
                </>
              )}
            </button>
          </div>
          Visit <code className="rounded bg-white/[.07] px-1 py-0.5 font-mono text-[11px] text-fg">chrome://extensions</code> (or <code className="font-mono text-[11px]">brave://extensions</code>) and toggle <strong className="font-medium text-fg">Developer mode</strong>.
        </li>

        <li className="rounded-inner border border-white/[.07] bg-[#131315] p-3.5 text-[12.5px] leading-relaxed text-body">
          <div className="mb-1.5 flex items-center gap-2 font-mono text-[11px] text-green">
            <span className="grid size-5 place-items-center rounded-full bg-green/15 font-semibold">
              3
            </span>
            <span>Load Unpacked</span>
          </div>
          Click <strong className="font-medium text-fg">Load unpacked</strong>, select the extracted folder, and pick any of the 8 witness regions in the popup.
        </li>
      </ol>

      {/* 1-Click MCP Server (vantage_verify_tx) Config */}
      <div className="rounded-inner border border-white/[.08] bg-[#131315] p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <SfSparklesIcon className="size-4 text-green" aria-hidden="true" />
            <span className="text-[13.5px] font-medium text-fg">
              1-Click MCP Server Config (<code className="font-mono text-green">vantage_verify_tx</code>)
            </span>
          </div>
          <div className="flex items-center gap-1 rounded-full border border-white/[.08] bg-[#0b0b0d] p-0.5">
            <button
              type="button"
              onClick={() => setMcpClient("claude")}
              className={`rounded-full px-3 py-1 font-mono text-[11px] transition-colors ${
                mcpClient === "claude"
                  ? "bg-primary font-medium text-primary-fg"
                  : "text-muted hover:text-fg"
              }`}
            >
              Claude Code
            </button>
            <button
              type="button"
              onClick={() => setMcpClient("cursor")}
              className={`rounded-full px-3 py-1 font-mono text-[11px] transition-colors ${
                mcpClient === "cursor"
                  ? "bg-primary font-medium text-primary-fg"
                  : "text-muted hover:text-fg"
              }`}
            >
              Cursor
            </button>
          </div>
        </div>

        <p className="mt-1.5 text-[12.5px] leading-relaxed text-dim">
          Let autonomous coding and trading agents invoke <code className="font-mono text-fg">vantage_verify_tx</code> before signing EVM or Solana transactions.
        </p>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-white/[.06] bg-[#0b0b0d] px-3 py-2 font-mono text-[11.5px] text-fg">
          <span className="truncate">
            {mcpClient === "claude" ? CLAUDE_CLI_CMD : "Path: .cursor/mcp.json"}
          </span>
          <div className="flex shrink-0 items-center gap-1.5">
            {mcpClient === "claude" && (
              <button
                type="button"
                onClick={() => void copyText("mcp_cli", CLAUDE_CLI_CMD)}
                className="inline-flex items-center gap-1 rounded-chip border border-white/[.1] bg-white/[.04] px-2.5 py-1 text-[11px] text-fg hover:border-white/25"
              >
                {copiedKey === "mcp_cli" ? (
                  <>
                    <SfCheckIcon className="size-3 text-green" aria-hidden="true" />
                    <span>Copied CLI</span>
                  </>
                ) : (
                  <>
                    <SfCopyIcon className="size-3 text-dim" aria-hidden="true" />
                    <span>Copy CLI</span>
                  </>
                )}
              </button>
            )}
            <button
              type="button"
              onClick={() => void copyText("mcp_json", activeMcpSnippet)}
              data-testid="copy-mcp-config"
              className="inline-flex items-center gap-1 rounded-chip border border-green/35 bg-[#16261c] px-2.5 py-1 text-[11px] text-green hover:border-green/60"
            >
              {copiedKey === "mcp_json" ? (
                <>
                  <SfCheckIcon className="size-3" aria-hidden="true" />
                  <span>Copied JSON</span>
                </>
              ) : (
                <>
                  <SfCopyIcon className="size-3" aria-hidden="true" />
                  <span>Copy {mcpClient === "claude" ? ".mcp.json" : "mcp.json"}</span>
                </>
              )}
            </button>
          </div>
        </div>

        <pre className="mt-2.5 max-w-full overflow-x-auto rounded-[8px] border border-white/[.06] bg-[#0b0b0d] p-3 font-mono text-[11.5px] leading-relaxed text-body">
          <code>{activeMcpSnippet}</code>
        </pre>
      </div>
    </div>
  );
}
