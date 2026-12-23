"use client";

import React, { useEffect, useRef, useState } from "react";
import { useReducedMotion } from "framer-motion";
import { SfPauseIcon, SfPlayIcon } from "@/components/AppleIcons";

interface PipelineStage {
  code: string;
  testId: string;
  id: string;
  title: string;
  endpoint: string;
  summary: string;
  crateModule: string;
  latencyBudget: string;
  guarantee: string;
}

const STAGES: PipelineStage[] = [
  {
    code: "S1",
    testId: "01",
    id: "target-url",
    title: "Tier-0 State-Diff",
    endpoint: "POST /v1/rpc",
    summary: "revm 43.0.3 + LiteSVM 0.18.4",
    crateModule: "vantage-sim + vantage-svm",
    latencyBudget: "30 us warm EVM run · ~0.5 s first fork",
    guarantee: "Simulates EVM (revm 43.0.3) & Solana (LiteSVM 0.18.4) asset deltas, rejects RFC1918/homograph IDNA, and flags intent mismatch.",
  },
  {
    code: "S2",
    testId: "02",
    id: "safe-fetch",
    title: "Tier-1 QuickJS & ONNX",
    endpoint: "vantage-jsbox",
    summary: "rquickjs 0.15 (2 MiB) + tract-onnx 0.23",
    crateModule: "vantage-jsbox + vantage-ml",
    latencyBudget: "1.7 ms inline JS · 348 us ONNX",
    guarantee: "Pins DNS A/AAAA, runs rquickjs 0.15 (2 MiB) sandbox with zero-key EIP-6963 honey-wallet, and scores tract-onnx 0.23 origin signal.",
  },
  {
    code: "S3",
    testId: "03",
    id: "regional-quorum",
    title: "Tier-2 Two-View Check",
    endpoint: "8 Regions",
    summary: "Permit2/Seaport/ERC20/Solana",
    crateModule: "subnet/relay.py + UID 10001",
    latencyBudget: "361 ms p50 BrowserPool (-53.5% RAM)",
    guarantee:
      "Hardened UID 10001 Playwright BrowserPool (Lightpanda CDP-compatible) compares a US-DC baseline with home regions via CGNAT relay. Built for 7 home regions, one (APAC-ID) has run.",
  },
  {
    code: "S4",
    testId: "04",
    id: "yuma-crv3",
    title: "vantage-tlsn & PBQC",
    endpoint: "reward.rs",
    summary: "2PC-TLS + PBQC RTT + CRv3",
    crateModule: "vantage-tlsn + geo_rtt.rs + reward.rs",
    latencyBudget: "TLS cap <= 25 ms · geo-RTT + 45 ms",
    guarantee: "vantage-tlsn (tlsn 0.1.0-beta.1) 2PC-TLS witness presentations, 200 km/ms PBQC RTT, 1/k /24 Sybil decay, and drand CRv3.",
  },
  {
    code: "S5",
    testId: "05",
    id: "preclick-chain",
    title: "Pre-Click & Merkle v3",
    endpoint: "-32000 Guard",
    summary: "VantageThreatRegistry v3",
    crateModule: "clients/extension/ + mcp/ + contracts/",
    latencyBudget: "Local cache, then JSON-RPC gate",
    guarantee: "Deterministic -32000 intercept in MV3 wallets + MCP tool + per-epoch OZ Merkle root (77/77 Foundry tests).",
  },
];

export function PipelineGraph() {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const reduced = useReducedMotion();
  const [activeIndex, setActiveIndex] = useState(0);
  const [autoPlay, setAutoPlay] = useState(true);
  const [hovered, setHovered] = useState(false);
  const [inView, setInView] = useState(true);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const observer = new IntersectionObserver(
      (entries) => {
        setInView(entries.some((entry) => entry.isIntersecting));
      },
      { threshold: 0.1 },
    );
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    if (reduced || !autoPlay || hovered || !inView) return;
    const timer = window.setInterval(() => {
      setActiveIndex((prev) => (prev + 1) % STAGES.length);
    }, 2400);
    return () => window.clearInterval(timer);
  }, [reduced, autoPlay, hovered, inView]);

  const activeStage = STAGES[activeIndex];

  function handleSelectStage(idx: number) {
    setActiveIndex(idx);
    setAutoPlay(false);
  }

  return (
    <div
      ref={containerRef}
      data-testid="pipeline-graph"
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
      className="min-w-0 overflow-hidden rounded-card border border-white/[.08] bg-[#0b0b0d] shadow-soft"
    >
      {/* Pipeline Header Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[.07] bg-[#131315] px-5 py-3.5">
        <div className="min-w-0">
          <div className="text-[14px] font-medium text-fg">
            Hybrid Rust-First Execution Pipeline
          </div>
          <div className="mt-0.5 text-[12px] text-dim">
            Select any stage to inspect crate module, latency budget, and cryptographic guarantee
          </div>
        </div>

        <button
          type="button"
          onClick={() => setAutoPlay((prev) => !prev)}
          aria-pressed={autoPlay}
          className="hdr-pill sm font-mono text-[11px]"
        >
          {autoPlay ? (
            <>
              <SfPauseIcon className="size-3 text-green" aria-hidden="true" />
              <span>Auto-step</span>
            </>
          ) : (
            <>
              <SfPlayIcon className="size-3 text-green" aria-hidden="true" />
              <span>Paused</span>
            </>
          )}
        </button>
      </div>

      {/* Desktop Horizontal Node Flow */}
      <div className="hidden dot-grid p-6 lg:block">
        <div className="relative">
          <svg
            aria-hidden="true"
            viewBox="0 0 1000 32"
            preserveAspectRatio="none"
            className="pointer-events-none absolute top-[34px] right-[10%] left-[10%] h-8 w-[80%]"
          >
            <line
              x1="0"
              y1="16"
              x2="1000"
              y2="16"
              stroke="rgba(255,255,255,0.12)"
              strokeWidth="1.5"
            />
            <line
              x1="0"
              y1="16"
              x2={(activeIndex / (STAGES.length - 1)) * 1000}
              y2="16"
              stroke="#4ade80"
              strokeWidth="2"
            />
            <circle
              cx={(activeIndex / (STAGES.length - 1)) * 1000}
              cy="16"
              r="3.5"
              fill="#4ade80"
            />
          </svg>

          <div className="relative z-10 grid grid-cols-5 gap-3">
            {STAGES.map((stage, idx) => {
              const isActive = idx === activeIndex;
              const isVisited = idx < activeIndex;
              return (
                <button
                  key={stage.id}
                  type="button"
                  data-testid={`pipeline-stage-${stage.testId}`}
                  aria-pressed={isActive}
                  onClick={() => handleSelectStage(idx)}
                  className={`flex min-w-0 flex-col justify-between rounded-inner border p-3.5 text-left transition-all ${
                    isActive
                      ? "border-green/50 bg-[#16261c] shadow-[0_14px_34px_-12px_rgba(74,222,128,.35)]"
                      : isVisited
                        ? "border-white/20 bg-card-grad hover:border-white/30"
                        : "border-white/[.08] bg-card-grad hover:border-white/20"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`inline-flex h-6 items-center justify-center rounded-chip border px-2 font-mono text-[11px] font-semibold tabular-nums ${
                        isActive
                          ? "border-transparent bg-primary text-primary-fg"
                          : isVisited
                            ? "border-green/35 bg-[#16261c] text-green"
                            : "border-white/[.08] bg-inset text-muted"
                      }`}
                    >
                      {stage.code}
                    </span>
                    <span className="truncate font-mono text-[11px] text-green">
                      {stage.endpoint}
                    </span>
                  </div>

                  <div className="mt-3 min-w-0">
                    <div className="truncate text-[14px] font-medium tracking-tight text-fg">
                      {stage.title}
                    </div>
                    <div className="mt-1 truncate font-mono text-[11px] text-dim">
                      {stage.summary}
                    </div>
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Mobile & Tablet Vertical Flow */}
      <div className="dot-grid p-4 sm:p-5 lg:hidden">
        <div className="relative space-y-2.5 pl-6">
          <div aria-hidden="true" className="absolute top-4 bottom-4 left-[9px] w-px bg-white/[.12]" />

          {STAGES.map((stage, idx) => {
            const isActive = idx === activeIndex;
            const isVisited = idx < activeIndex;
            return (
              <div key={stage.id} className="relative min-w-0">
                <span
                  aria-hidden="true"
                  className={`absolute top-4 -left-6 size-[18px] rounded-[4px] border transition-colors ${
                    isActive
                      ? "border-green bg-green"
                      : isVisited
                        ? "border-green/50 bg-[#16261c]"
                        : "border-white/[.14] bg-raised"
                  }`}
                />
                <button
                  type="button"
                  data-testid={`pipeline-stage-mobile-${stage.testId}`}
                  aria-pressed={isActive}
                  onClick={() => handleSelectStage(idx)}
                  className={`flex w-full min-w-0 items-center justify-between gap-3 rounded-inner border px-3.5 py-3 text-left transition-colors ${
                    isActive
                      ? "border-green/45 bg-[#16261c]"
                      : "border-white/[.08] bg-card-grad hover:border-white/20"
                  }`}
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[11px] font-semibold text-green tabular-nums">
                        {stage.code}
                      </span>
                      <span className="truncate text-[14px] font-medium text-fg">
                        {stage.title}
                      </span>
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[11px] text-dim">
                      {stage.summary}
                    </div>
                  </div>
                  <span className="shrink-0 font-mono text-[11px] text-green">
                    {stage.endpoint}
                  </span>
                </button>
              </div>
            );
          })}
        </div>
      </div>

      {/* Stage-Inspector Footer Strip */}
      <div
        data-testid="pipeline-inspector-footer"
        className="grid grid-cols-1 divide-y divide-white/[.07] border-t border-white/[.07] bg-[#131315] sm:grid-cols-3 sm:divide-x sm:divide-y-0"
      >
        <div className="min-w-0 px-5 py-3.5">
          <div className="text-[11px] text-dim">Active Stage &amp; Crate</div>
          <div className="mt-0.5 truncate font-mono text-[12px] font-medium text-fg">
            {activeStage.code} {activeStage.title} ({activeStage.crateModule})
          </div>
        </div>
        <div className="min-w-0 px-5 py-3.5">
          <div className="text-[11px] text-dim">Latency Budget</div>
          <div className="mt-0.5 truncate font-mono text-[12px] font-medium text-green tabular-nums">
            {activeStage.latencyBudget}
          </div>
        </div>
        <div className="min-w-0 px-5 py-3.5">
          <div className="text-[11px] text-dim">Cryptographic Guarantee</div>
          <div className="mt-0.5 text-[12.5px] leading-snug text-body">
            {activeStage.guarantee}
          </div>
        </div>
      </div>
    </div>
  );
}
