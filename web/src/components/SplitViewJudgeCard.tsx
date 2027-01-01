"use client";

import React, { useState } from "react";
import Link from "next/link";
import {
  SfAlertTriangleIcon,
  SfCheckIcon,
  SfChevronDownIcon,
  SfChevronUpIcon,
  SfCopyIcon,
  SfExternalLinkIcon,
  SfGuardShieldIcon,
  SfLockIcon,
  SfShieldCheckIcon,
} from "@/components/AppleIcons";
import { findRealCaseByUrl } from "@/lib/real-cases";
import type { ScanVerdict } from "@/lib/types";
import { NOT_OPENED_BY_MINERS } from "@/lib/vantage-contracts.mjs";
import { VANTAGE_REGIONS, formatLatencyMs, resolveEngineRuntime } from "@/lib/vantage-data";

interface SplitViewJudgeCardProps {
  verdict: ScanVerdict;
  onCopyEvidence?: () => void;
  copied?: boolean;
  onExportProof?: () => void;
  merkleRegistryHref?: string;
  compact?: boolean;
}

export function SplitViewJudgeCard({
  verdict,
  onCopyEvidence,
  copied = false,
  onExportProof,
  merkleRegistryHref,
  compact = false,
}: SplitViewJudgeCardProps) {
  const [proofExpanded, setProofExpanded] = useState(false);

  const isCloaked = verdict.verdict === "CLOAKED_DRAINER";
  const isPhishingRisk =
    !isCloaked &&
    (verdict.verdict === "PHISHING_RISK" ||
      verdict.statusClass === "phishing_risk" ||
      verdict.statusClass === "brand_impersonation");
  const isClean = verdict.verdict === "CLEAN_CONSISTENT";

  const isDns422Replay =
    verdict.executionMode === "verified_case_replay_422" ||
    verdict.verdictDisclaimer === "VERIFIED_CASE_REPLAY_LIVE_DNS_422";
  const isOfflineReplay = Boolean(
    verdict.isSimulated ||
      verdict.executionMode === "offline_reference_replay" ||
      verdict.executionMode === "verified_snapshot" ||
      isDns422Replay,
  );

  const runtime = resolveEngineRuntime(verdict.engine);
  const sourceBadgeLabel = isOfflineReplay
    ? "Synthetic demo (no live site)"
    : `${runtime.label} (POST /v1/scan)`;

  const matchedCase = findRealCaseByUrl(verdict.targetUrl);
  const effectiveStateDiff = verdict.stateDiff ?? matchedCase?.stateDiff ?? null;
  const effectiveZkTls = verdict.zkTlsWitness ?? matchedCase?.zkTlsWitness ?? null;
  const deterministicSim = verdict.deterministicSim ?? matchedCase?.deterministicSim ?? null;
  const judgeUx = verdict.judgeUx ?? matchedCase?.judgeUx ?? null;

  const commitmentHash =
    verdict.registryCommitment?.reportId ||
    verdict.registryCommitment?.evidenceHash ||
    verdict.evidenceHash;

  let evidenceHostname = "";
  try {
    evidenceHostname = new URL(verdict.targetUrl).hostname.toLowerCase();
  } catch {
    evidenceHostname = "";
  }
  const resolvedMerkleHref =
    merkleRegistryHref ??
    `/workbench?tab=telemetry${
      evidenceHostname ? `&domain=${encodeURIComponent(evidenceHostname)}` : ""
    }#merkle-registry`;

  const headline =
    judgeUx?.verdictHeadline ??
    (isCloaked
      ? "BLOCKED: Hidden drainer steals assets from real user wallets"
      : isPhishingRisk
        ? "WARNING: Phishing risk detected"
        : isClean
          ? "SAFE: Normal UI on both datacenter and user wallets"
          : verdict.verdict === "WAF_CHALLENGE"
            ? "NOT CONFIRMED: Bot check blocked the page"
            : "NOT CONFIRMED: Only cloud servers opened this page");

  const detail =
    judgeUx?.verdictDetail ??
    (isCloaked
      ? `Datacenter scanners saw a clean page, while ${verdict.regional.region} received hidden drainer hooks.`
      : isPhishingRisk
        ? `Brand impersonation or phishing indicators fired (${Math.round(verdict.confidence * 100)}% risk).`
        : isClean
          ? `No hidden wallet prompts or cloaked scripts found between US-DC and ${verdict.regional.region}.`
          : `Only cloud servers opened this page. ${NOT_OPENED_BY_MINERS}`);

  const leftSubtitle = judgeUx?.leftSubtitle ?? "Innocent Swap / Docs UI";
  const leftSummary = judgeUx?.leftSummary ?? verdict.baseline.renderedSummary;
  const leftWalletPrompt = judgeUx?.leftWalletPrompt ?? "No wallet request";

  const rightSubtitle =
    judgeUx?.rightSubtitle ??
    (isCloaked
      ? "Hidden Permit2 / Seaport Drainer Payload"
      : isClean
        ? "Identical Clean UI"
        : "Regional User View");
  const rightSummary = judgeUx?.rightSummary ?? verdict.regional.renderedSummary;
  const rightWalletPrompt =
    judgeUx?.rightWalletPrompt ??
    (verdict.regional.selectors[0]?.selector || "No wallet request");

  return (
    <div className="min-w-0 max-w-full space-y-4">
      {/* 1. Plain-English Red/Green Verdict Card + Deterministic Simulation Proof Badge */}
      <div
        data-testid="judge-verdict-card"
        className={`min-w-0 max-w-full overflow-hidden rounded-card border p-4 shadow-soft sm:p-5 ${
          isCloaked
            ? "border-red/40 bg-[#241316]"
            : isPhishingRisk
              ? "border-yellow/40 bg-[#292011]"
              : isClean
                ? "border-green/35 bg-[#122118]"
                : "border-white/[.12] bg-[#141417]"
        }`}
      >
        <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-start">
          <div className="flex min-w-0 flex-1 items-start gap-3">
            {isCloaked ? (
              <SfGuardShieldIcon className="mt-0.5 size-6 shrink-0 text-red" aria-hidden="true" />
            ) : isPhishingRisk ? (
              <SfAlertTriangleIcon className="mt-0.5 size-6 shrink-0 text-yellow" aria-hidden="true" />
            ) : isClean ? (
              <SfShieldCheckIcon className="mt-0.5 size-6 shrink-0 text-green" aria-hidden="true" />
            ) : (
              <SfAlertTriangleIcon className="mt-0.5 size-6 shrink-0 text-muted" aria-hidden="true" />
            )}
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <h2
                  data-testid="judge-verdict-headline"
                  className={`text-[16px] leading-snug font-semibold tracking-[-0.015em] sm:text-[18px] ${
                    isCloaked
                      ? "text-red"
                      : isPhishingRisk
                        ? "text-yellow"
                        : isClean
                          ? "text-green"
                          : "text-fg"
                  }`}
                >
                  {headline}
                </h2>
                <span
                  data-testid="inspector-source-badge"
                  className={`rounded-chip border px-2 py-0.5 font-mono text-[10.5px] font-medium ${
                    isOfflineReplay
                      ? "border-yellow/35 bg-[#292011] text-yellow"
                      : "border-green/35 bg-[#16261c] text-green"
                  }`}
                >
                  {sourceBadgeLabel}
                </span>
              </div>
              <p className="mt-1 break-words text-[13.5px] leading-relaxed text-fg/90 [overflow-wrap:anywhere] sm:text-[14px]">
                {detail}
              </p>
            </div>
          </div>

          {/* First-Class Deterministic Simulation Ground-Truth Badge */}
          {deterministicSim && (
            <div
              data-testid="deterministic-sim-badge"
              className={`shrink-0 rounded-inner border px-3 py-2 font-mono text-[11.5px] ${
                deterministicSim.blocked
                  ? "border-red/35 bg-[#150c0e] text-red"
                  : "border-green/35 bg-[#0e1a12] text-green"
              }`}
            >
              <div className="flex items-center gap-1.5 text-[10.5px] uppercase tracking-wider text-dim">
                <SfLockIcon className="size-3 shrink-0" aria-hidden="true" />
                <span>{deterministicSim.engine}</span>
              </div>
              <div className="mt-0.5 font-semibold">{deterministicSim.badgeLabel}</div>
            </div>
          )}
        </div>
      </div>

      {/* 2. Ultra-Visual Side-by-Side Split View */}
      <div
        data-testid="judge-split-view"
        className="grid grid-cols-1 gap-4 lg:grid-cols-2 lg:gap-5"
      >
        {/* LEFT: What Datacenter / Clean Bots See */}
        <div
          data-testid="split-view-left"
          className="min-w-0 max-w-full overflow-hidden rounded-card border border-white/[.1] bg-[#131316] shadow-soft"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[.07] bg-[#19191d] px-4 py-3">
            <div className="flex min-w-0 items-center gap-2">
              <span className="size-2.5 shrink-0 rounded-full bg-green" aria-hidden="true" />
              <span className="text-[13px] font-semibold text-fg">
                What Datacenter / Clean Bots See
              </span>
            </div>
            <span className="rounded-chip border border-green/30 bg-[#16261c] px-2.5 py-0.5 font-mono text-[10.5px] font-medium text-green">
              {leftSubtitle}
            </span>
          </div>

          <div className={compact ? "space-y-3 p-4" : "space-y-3.5 p-4 sm:p-5"}>
            {/* Browser Bar Mock */}
            <div className="flex items-center justify-between gap-2 rounded-inner border border-white/[.07] bg-[#0b0b0d] px-3 py-2 font-mono text-[11px]">
              <span className="truncate text-dim">{verdict.targetUrl}</span>
              <span className="shrink-0 text-green">HTTP {verdict.baseline.httpStatus || 200} OK</span>
            </div>

            <div className="rounded-inner border border-white/[.07] bg-[#0d0d10] p-4">
              <div className="font-mono text-[10.5px] uppercase tracking-wider text-dim">
                Page shown to cloud security scanners ({verdict.baseline.region})
              </div>
              <div className="mt-1.5 text-[15px] font-medium text-fg">
                {verdict.baseline.pageTitle}
              </div>
              <p className="mt-1.5 text-[13px] leading-relaxed text-muted">{leftSummary}</p>

              <div className="mt-3 flex items-center justify-between gap-2 rounded-lg border border-white/[.08] bg-[#141418] px-3 py-2.5">
                <span className="text-[12px] text-dim">Wallet Prompt</span>
                <span className="font-mono text-[12px] font-medium text-green">
                  {leftWalletPrompt}
                </span>
              </div>
            </div>
          </div>
        </div>

        {/* RIGHT: What Real User Wallet Sees */}
        <div
          data-testid="split-view-right"
          className={`min-w-0 max-w-full overflow-hidden rounded-card border shadow-soft ${
            isCloaked
              ? "border-red/40 bg-[#1a1013]"
              : isPhishingRisk
                ? "border-yellow/40 bg-[#1c170f]"
                : isClean
                  ? "border-green/35 bg-[#111c15]"
                  : "border-white/[.1] bg-[#131316]"
          }`}
        >
          <div
            className={`flex flex-wrap items-center justify-between gap-2 border-b px-4 py-3 ${
              isCloaked
                ? "border-red/25 bg-[#241316]"
                : isPhishingRisk
                  ? "border-yellow/25 bg-[#261e11]"
                  : isClean
                    ? "border-green/25 bg-[#14241a]"
                    : "border-white/[.07] bg-[#19191d]"
            }`}
          >
            <div className="flex min-w-0 items-center gap-2">
              <span
                className={`size-2.5 shrink-0 rounded-full ${
                  isCloaked ? "bg-red" : isPhishingRisk ? "bg-yellow" : isClean ? "bg-green" : "bg-muted"
                }`}
                aria-hidden="true"
              />
              <span className="text-[13px] font-semibold text-fg">
                What Real User Wallet Sees
              </span>
            </div>
            <span
              className={`rounded-chip border px-2.5 py-0.5 font-mono text-[10.5px] font-medium ${
                isCloaked
                  ? "border-red/40 bg-red/10 text-red"
                  : isPhishingRisk
                    ? "border-yellow/40 bg-yellow/10 text-yellow"
                    : isClean
                      ? "border-green/35 bg-[#16261c] text-green"
                      : "border-white/[.12] bg-inset text-muted"
              }`}
            >
              {rightSubtitle}
            </span>
          </div>

          <div className={compact ? "space-y-3 p-4" : "space-y-3.5 p-4 sm:p-5"}>
            {/* Browser Bar Mock */}
            <div className="flex items-center justify-between gap-2 rounded-inner border border-white/[.07] bg-[#0b0b0d] px-3 py-2 font-mono text-[11px]">
              <span className="truncate text-dim">{verdict.targetUrl}</span>
              <span
                className={`shrink-0 ${
                  isCloaked ? "text-red" : isPhishingRisk ? "text-yellow" : isClean ? "text-green" : "text-muted"
                }`}
              >
                {verdict.regional.region} · {(verdict.cloakingDelta * 100).toFixed(0)}% diff
              </span>
            </div>

            <div className="rounded-inner border border-white/[.07] bg-[#0d0d10] p-4">
              <div className="font-mono text-[10.5px] uppercase tracking-wider text-dim">
                Page shown to real user wallet ({verdict.regional.region})
              </div>
              <div className="mt-1.5 text-[15px] font-medium text-fg">
                {verdict.regional.pageTitle}
              </div>
              <p className="mt-1.5 text-[13px] leading-relaxed text-fg/85">{rightSummary}</p>

              <div
                className={`mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2.5 ${
                  isCloaked
                    ? "border-red/40 bg-[#2a1518]"
                    : isPhishingRisk
                      ? "border-yellow/35 bg-[#292011]"
                      : isClean
                        ? "border-green/30 bg-[#132219]"
                        : "border-white/[.08] bg-[#141418]"
                }`}
              >
                <span className="text-[12px] text-dim">Wallet Prompt</span>
                <span
                  className={`break-words font-mono text-[12px] font-semibold [overflow-wrap:anywhere] ${
                    isCloaked ? "text-red" : isPhishingRisk ? "text-yellow" : isClean ? "text-green" : "text-fg"
                  }`}
                >
                  {rightWalletPrompt}
                </span>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* 3. Expandable 'Technical Proof for Bittensor & Security Judges' Drawer */}
      <div
        data-testid="technical-proof-drawer"
        className="min-w-0 max-w-full overflow-hidden rounded-card border border-white/[.08] bg-[#121215]"
      >
        <button
          type="button"
          data-testid="technical-proof-toggle"
          aria-expanded={proofExpanded}
          onClick={() => setProofExpanded((prev) => !prev)}
          className="flex w-full items-center justify-between gap-3 px-4 py-3.5 text-left transition-colors hover:bg-white/[.03] sm:px-5"
        >
          <div className="min-w-0">
            <div className="text-[13.5px] font-medium text-fg sm:text-[14px]">
              Technical Proof for Bittensor &amp; Security Judges
            </div>
            <div className="mt-0.5 font-mono text-[11px] text-dim">
              revm / LiteSVM state-diff · rquickjs sandbox · 2PC-TLS + PBQC RTT · NetUID 682 CRv3
            </div>
          </div>
          <span className="inline-flex shrink-0 items-center gap-1.5 rounded-full border border-white/[.1] bg-[#1a1a1f] px-3 py-1 font-mono text-[11px] text-fg">
            <span>{proofExpanded ? "Hide proof" : "Inspect proof"}</span>
            {proofExpanded ? (
              <SfChevronUpIcon className="size-3.5 text-dim" aria-hidden="true" />
            ) : (
              <SfChevronDownIcon className="size-3.5 text-dim" aria-hidden="true" />
            )}
          </span>
        </button>

        {proofExpanded && (
          <div
            data-testid="technical-proof-body"
            className="space-y-5 border-t border-white/[.07] p-4 sm:p-5"
          >
            {/* A. Telemetry Summary Metrics */}
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <div className="rounded-inner border border-white/[.07] bg-[#0b0b0d] p-3">
                <div className="text-[11px] text-dim">Cloaking Delta</div>
                <div className="mt-1 font-mono text-[16px] font-semibold text-fg tabular-nums">
                  {(verdict.cloakingDelta * 100).toFixed(2)}%
                </div>
              </div>
              <div className="rounded-inner border border-white/[.07] bg-[#0b0b0d] p-3">
                <div className="text-[11px] text-dim">Distinct /24 Quorum</div>
                <div className="mt-1 font-mono text-[16px] font-semibold text-fg tabular-nums">
                  {verdict.consensusSlash24Count ?? "--"}
                </div>
              </div>
              <div className="rounded-inner border border-white/[.07] bg-[#0b0b0d] p-3">
                <div className="text-[11px] text-dim">Pre-Click RPC Gate</div>
                <div className={`mt-1 font-mono text-[14px] font-semibold ${isCloaked ? "text-red" : "text-green"}`}>
                  {isCloaked ? "error -32000" : isClean ? "SAFE_PASS" : "REVIEW"}
                </div>
              </div>
              <div className="rounded-inner border border-white/[.07] bg-[#0b0b0d] p-3">
                <div className="text-[11px] text-dim">Sandbox / Runtime</div>
                <div className="mt-1 truncate font-mono text-[13px] font-medium text-fg">
                  {isOfflineReplay ? "rquickjs + revm demo" : runtime.label}
                </div>
              </div>
            </div>

            {/* B. Deterministic State-Diff & Intent Mismatch */}
            {effectiveStateDiff && (
              <div
                data-testid="inspector-state-diff-card"
                className={`rounded-inner border p-4 ${
                  effectiveStateDiff.mismatchSeverity === "CRITICAL_MISMATCH"
                    ? "border-red/35 bg-[#1b1114]"
                    : "border-green/30 bg-[#111c15]"
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[.07] pb-2.5">
                  <span className="font-mono text-[12px] font-medium text-fg">
                    {effectiveStateDiff.engine}
                  </span>
                  <span
                    className={`rounded-chip border px-2 py-0.5 font-mono text-[10.5px] font-semibold ${
                      effectiveStateDiff.mismatchSeverity === "CRITICAL_MISMATCH"
                        ? "border-red/40 bg-red/10 text-red"
                        : "border-green/35 bg-green/10 text-green"
                    }`}
                  >
                    {effectiveStateDiff.mismatchSeverity === "CRITICAL_MISMATCH"
                      ? "INTENT MISMATCH · -32000"
                      : "VERIFIED INTENT MATCH"}
                  </span>
                </div>
                <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div className="rounded-inner border border-white/[.06] bg-[#0b0b0d] p-3">
                    <div className="font-mono text-[10px] uppercase text-dim">Claimed UI Intent</div>
                    <div className="mt-1 break-words font-mono text-[12px] text-fg [overflow-wrap:anywhere]">
                      {effectiveStateDiff.claimedUiIntent}
                    </div>
                  </div>
                  <div className="rounded-inner border border-white/[.06] bg-[#0b0b0d] p-3">
                    <div className="font-mono text-[10px] uppercase text-dim">Simulated Asset Delta</div>
                    <div
                      className={`mt-1 break-words font-mono text-[12px] font-medium [overflow-wrap:anywhere] ${
                        effectiveStateDiff.mismatchSeverity === "CRITICAL_MISMATCH"
                          ? "text-red"
                          : "text-green"
                      }`}
                    >
                      {effectiveStateDiff.simulatedDelta}
                    </div>
                  </div>
                </div>
              </div>
            )}

            {/* C. Forensics: Hashes, DOM Snippets & Decoded Hex Selectors */}
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              {[
                { label: "US-DC Baseline Forensics", side: verdict.baseline },
                { label: `${verdict.regional.region} Witness Forensics`, side: verdict.regional },
              ].map(({ label, side }) => (
                <div
                  key={label}
                  className="min-w-0 space-y-2.5 rounded-inner border border-white/[.07] bg-[#0b0b0d] p-3.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[.06] pb-2">
                    <span className="font-mono text-[12px] font-medium text-fg">{label}</span>
                    <span className="font-mono text-[11px] text-dim">
                      {side.asnLabel || side.asnTier} · {formatLatencyMs(side.latencyMs)}
                    </span>
                  </div>
                  <div className="font-mono text-[11px] text-dim">
                    DOM Hash:{" "}
                    <span className="break-all text-fg">{side.domHash}</span>
                  </div>
                  <pre className="max-w-full overflow-x-auto rounded border border-white/[.06] bg-[#121215] p-2.5 font-mono text-[11px] text-muted">
                    <code>{side.domSnippet}</code>
                  </pre>
                  {side.selectors.length > 0 && (
                    <ul className="space-y-1.5">
                      {side.selectors.map((sig, idx) => (
                        <li
                          key={`${sig.selector}-${idx}`}
                          className="rounded border border-white/[.06] bg-[#121215] px-2.5 py-2 font-mono text-[11px]"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="break-all font-medium text-fg">{sig.selector}</span>
                            <span className="text-red">{sig.risk}</span>
                          </div>
                          <div className="mt-0.5 break-words text-[10.5px] text-dim [overflow-wrap:anywhere]">
                            {sig.note}
                          </div>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              ))}
            </div>

            {/* D. 2PC-TLS, PBQC Physics & NetUID 682 Commitment */}
            <div
              data-testid="inspector-zktls-card"
              className="rounded-inner border border-white/[.08] bg-[#0b0b0d] p-4"
            >
              <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-[12.5px] font-medium text-fg">
                      2PC-TLS + PBQC Physics + NetUID 682 Commitment
                    </span>
                    <span className="rounded-chip border border-green/35 bg-[#16261c] px-2 py-0.5 font-mono text-[10.5px] text-green">
                      {effectiveZkTls
                        ? `${(effectiveZkTls.presentationBytes / 1024).toFixed(1)} KB < 32 KB .tlsn`
                        : "< 32 KB .presentation.tlsn"}
                    </span>
                  </div>
                  <div
                    className="mt-1 break-all font-mono text-[11.5px] text-muted"
                    title={commitmentHash}
                  >
                    Keccak-256 Commitment: {commitmentHash}
                  </div>
                  {effectiveZkTls && (
                    <div className="mt-2.5 grid grid-cols-1 gap-2 font-mono text-[11px] sm:grid-cols-2 lg:grid-cols-4">
                      <div>
                        <span className="text-dim">Presentation: </span>
                        <span className="text-fg">{effectiveZkTls.presentationFile}</span>
                      </div>
                      <div>
                        <span className="text-dim">ASN: </span>
                        <span className="text-fg">{effectiveZkTls.residentialAsn}</span>
                      </div>
                      <div>
                        <span className="text-dim">PBQC (200 km/ms): </span>
                        <span className="text-green">
                          {effectiveZkTls.pbqcRttMs.toFixed(1)} ms &lt;= {effectiveZkTls.pbqcFiberBoundMs} ms
                        </span>
                      </div>
                      <div>
                        <span className="text-dim">PQC Auth: </span>
                        <span className="text-fg">{effectiveZkTls.pqcInterNodeSig}</span>
                      </div>
                    </div>
                  )}
                </div>

                <div className="flex shrink-0 flex-wrap items-center gap-2">
                  {onCopyEvidence && (
                    <button type="button" onClick={onCopyEvidence} className="hdr-pill sm">
                      {copied ? (
                        <>
                          <SfCheckIcon className="size-3.5 text-green" aria-hidden="true" />
                          <span>Copied</span>
                        </>
                      ) : (
                        <>
                          <SfCopyIcon className="size-3.5 text-dim" aria-hidden="true" />
                          <span>Copy Evidence</span>
                        </>
                      )}
                    </button>
                  )}
                  {onExportProof && (
                    <button type="button" onClick={onExportProof} className="hdr-pill sm">
                      <span>Export proof .json</span>
                    </button>
                  )}
                  <Link
                    href={resolvedMerkleHref}
                    data-testid="verify-in-merkle-registry"
                    className="hdr-pill sm no-underline"
                  >
                    <SfExternalLinkIcon className="size-3.5 text-green" aria-hidden="true" />
                    <span>Verify in Merkle Registry</span>
                  </Link>
                </div>
              </div>

              {matchedCase && verdict.isSimulated && (
                <div className="mt-3 grid grid-cols-2 gap-2 border-t border-white/[.06] pt-3 sm:grid-cols-4 lg:grid-cols-8">
                  {VANTAGE_REGIONS.map((reg) => {
                    const sample = matchedCase.regionalRtts[reg.id];
                    const isSelected = reg.id === verdict.regional.region;
                    return (
                      <div
                        key={reg.id}
                        className={`rounded border px-2 py-1.5 font-mono text-[10.5px] ${
                          isSelected
                            ? "border-white/25 bg-white/[.06]"
                            : "border-white/[.06] bg-[#121215]"
                        }`}
                      >
                        <div className="flex items-center justify-between text-fg">
                          <span>{reg.id}</span>
                          <span className="text-dim">{sample.rttMs}ms</span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
