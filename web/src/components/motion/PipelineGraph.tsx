"use client";

import React, { useEffect, useRef, useState } from "react";
import { motion, useReducedMotion } from "framer-motion";
import { Pause, Play } from "lucide-react";

interface PipelineStage {
  step: string;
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
    step: "01",
    id: "target-url",
    title: "Target URL",
    endpoint: "POST /v1/scan",
    summary: "IDNA + SSRF Guard",
    crateModule: "vantage-gateway / src/scan.rs",
    latencyBudget: "< 2 ms parse & normalize",
    guarantee: "Rejects RFC1918, loopback spoofing, and homograph IDNA labels before egress.",
  },
  {
    step: "02",
    id: "safe-fetch",
    title: "Safe Fetch",
    endpoint: "vantage-core",
    summary: "DNS Pin + TLS SHA-256",
    crateModule: "vantage-core / src/prober.rs",
    latencyBudget: "180 - 250 ms US-DC baseline",
    guarantee: "Pins resolved A/AAAA records and records TLS SPKI/leaf SHA-256 against DNS rebinding.",
  },
  {
    step: "03",
    id: "regional-quorum",
    title: "Regional Quorum",
    endpoint: "5 Miners",
    summary: "APAC-ID/SG, LATAM-BR, EU-DE",
    crateModule: "subnet/miner.py + playwright",
    latencyBudget: "900 - 1,800 ms residential RTT",
    guarantee: "Read-only EIP-6963 sentinel (0x000...dEaD) extracts Permit2 & Seaport calldata diffs.",
  },
  {
    step: "04",
    id: "yuma-crv3",
    title: "Yuma + CRv3",
    endpoint: "reward.rs",
    summary: "/24 Sybil Decay + 0.25x DC Cap",
    crateModule: "vantage-core / src/reward.rs",
    latencyBudget: "< 1 ms u16 (65535) vector",
    guarantee: "1/k shared /24 decay, 0.25x datacenter cap, 0.000000 canary slash, drand CRv3 hide.",
  },
  {
    step: "05",
    id: "preclick-chain",
    title: "Pre-Click & Chain",
    endpoint: "-32000 Guard",
    summary: "VantageThreatRegistry.sol",
    crateModule: "extension/ + contracts/",
    latencyBudget: "< 3 ms cached JSON-RPC gate",
    guarantee: "Deterministic -32000 intercept in MV3 wallets + Keccak-256/SHA-256 reportId anchor.",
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
      className="min-w-0 overflow-hidden border border-border bg-background"
    >
      {/* Pipeline Header Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border bg-muted/30 px-5 py-3.5">
        <div className="min-w-0">
          <div className="text-[13px] font-semibold text-foreground">
            Option A Hybrid Execution Pipeline
          </div>
          <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">
            Click any stage to inspect crate module, latency budget, and cryptographic guarantee
          </div>
        </div>

        <button
          type="button"
          onClick={() => setAutoPlay((prev) => !prev)}
          aria-pressed={autoPlay}
          className="inline-flex items-center gap-1.5 border border-border bg-background px-2.5 py-1 font-mono text-[11px] text-foreground transition-colors duration-150 hover:bg-muted"
        >
          {autoPlay ? (
            <>
              <Pause className="size-3 text-signal" strokeWidth={1.6} aria-hidden="true" />
              <span>Auto-step</span>
            </>
          ) : (
            <>
              <Play className="size-3 text-signal" strokeWidth={1.6} aria-hidden="true" />
              <span>Paused</span>
            </>
          )}
        </button>
      </div>

      {/* Desktop Horizontal Flow (lg+) */}
      <div className="hidden p-6 lg:block">
        <div className="relative">
          {/* Orthogonal SVG Connector Track Layer behind nodes */}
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
              stroke="var(--border)"
              strokeWidth="1.5"
            />
            <line
              x1="0"
              y1="16"
              x2={(activeIndex / (STAGES.length - 1)) * 1000}
              y2="16"
              stroke="var(--signal)"
              strokeWidth="2"
              className="transition-[stroke-dashoffset] duration-300"
            />
            {STAGES.map((_, idx) => {
              if (idx === STAGES.length - 1) return null;
              const segStart = (idx / (STAGES.length - 1)) * 1000;
              const segEnd = ((idx + 1) / (STAGES.length - 1)) * 1000;
              const isSegActive = idx === activeIndex || idx + 1 === activeIndex;
              return (
                <g key={idx}>
                  <circle
                    cx={isSegActive ? (segStart + segEnd) / 2 : segStart}
                    cy="16"
                    r={isSegActive ? 3.5 : 2}
                    fill={idx < activeIndex ? "var(--signal)" : "var(--border)"}
                  />
                </g>
              );
            })}
            {/* Active traveling signal pulse */}
            <circle
              cx={(activeIndex / (STAGES.length - 1)) * 1000}
              cy="16"
              r="5"
              fill="var(--signal)"
              fillOpacity="0.28"
            />
            <circle
              cx={(activeIndex / (STAGES.length - 1)) * 1000}
              cy="16"
              r="2.75"
              fill="var(--signal)"
            />
          </svg>

          <div className="relative z-10 grid grid-cols-5 gap-3">
            {STAGES.map((stage, idx) => {
              const isActive = idx === activeIndex;
              const isVisited = idx < activeIndex;
              return (
                <motion.button
                  key={stage.id}
                  type="button"
                  data-testid={`pipeline-stage-${stage.step}`}
                  aria-pressed={isActive}
                  onClick={() => handleSelectStage(idx)}
                  initial={reduced ? false : { y: 10 }}
                  whileInView={{ y: 0 }}
                  viewport={{ once: true, amount: "some" }}
                  transition={{
                    duration: 0.34,
                    delay: idx * 0.08,
                    ease: [0.22, 1, 0.36, 1],
                  }}
                  className={`flex min-w-0 flex-col justify-between border p-3.5 text-left transition-colors duration-150 ${
                    isActive
                      ? "border-signal bg-background ring-1 ring-signal"
                      : isVisited
                        ? "border-foreground/30 bg-background hover:border-signal/60"
                        : "border-border bg-background hover:border-foreground/30 hover:bg-muted/20"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`inline-flex size-6 items-center justify-center border font-mono text-[11px] font-semibold tabular-nums ${
                        isActive
                          ? "border-signal bg-signal-fill text-white"
                          : isVisited
                            ? "border-signal/50 bg-signal-tint text-signal-text"
                            : "border-border bg-muted text-muted-foreground"
                      }`}
                    >
                      {stage.step}
                    </span>
                    <span className="truncate font-mono text-[11px] text-signal-text">
                      {stage.endpoint}
                    </span>
                  </div>

                  <div className="mt-3 min-w-0">
                    <div className="truncate text-[14px] font-semibold tracking-tight text-foreground">
                      {stage.title}
                    </div>
                    <div className="mt-1 truncate font-mono text-[11px] text-muted-foreground">
                      {stage.summary}
                    </div>
                  </div>
                </motion.button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Mobile & Tablet Vertical Connected Timeline (< lg) */}
      <div className="p-4 sm:p-5 lg:hidden">
        <div className="relative space-y-2.5 pl-6">
          {/* Vertical hairline track */}
          <div
            aria-hidden="true"
            className="absolute top-4 bottom-4 left-[9px] w-px bg-border"
          />

          {STAGES.map((stage, idx) => {
            const isActive = idx === activeIndex;
            const isVisited = idx < activeIndex;
            return (
              <div key={stage.id} className="relative min-w-0">
                <span
                  aria-hidden="true"
                  className={`absolute top-4 -left-6 size-[18px] border transition-colors ${
                    isActive
                      ? "border-signal bg-signal-fill"
                      : isVisited
                        ? "border-signal bg-signal-tint"
                        : "border-border bg-background"
                  }`}
                />
                <button
                  type="button"
                  data-testid={`pipeline-stage-mobile-${stage.step}`}
                  aria-pressed={isActive}
                  onClick={() => handleSelectStage(idx)}
                  className={`flex w-full min-w-0 items-center justify-between gap-3 border px-3.5 py-3 text-left transition-colors duration-150 ${
                    isActive
                      ? "border-signal bg-signal-tint/30"
                      : "border-border bg-background hover:bg-muted/30"
                  }`}
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[11px] font-semibold text-signal-text tabular-nums">
                        {stage.step}
                      </span>
                      <span className="truncate text-[14px] font-semibold text-foreground">
                        {stage.title}
                      </span>
                    </div>
                    <div className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground">
                      {stage.summary}
                    </div>
                  </div>
                  <span className="shrink-0 font-mono text-[11px] text-signal-text">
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
        className="grid grid-cols-1 divide-y divide-border border-t border-border bg-muted/25 sm:grid-cols-3 sm:divide-x sm:divide-y-0"
      >
        <div className="min-w-0 px-5 py-3.5">
          <div className="text-[11px] text-muted-foreground">Active Stage &amp; Crate</div>
          <div className="mt-0.5 truncate font-mono text-[12px] font-semibold text-foreground">
            {activeStage.step} {activeStage.title} ({activeStage.crateModule})
          </div>
        </div>
        <div className="min-w-0 px-5 py-3.5">
          <div className="text-[11px] text-muted-foreground">Latency Budget</div>
          <div className="mt-0.5 truncate font-mono text-[12px] font-medium text-signal-text tabular-nums">
            {activeStage.latencyBudget}
          </div>
        </div>
        <div className="min-w-0 px-5 py-3.5">
          <div className="text-[11px] text-muted-foreground">Cryptographic Guarantee</div>
          <div className="mt-0.5 text-[12px] leading-[1.45] text-foreground">
            {activeStage.guarantee}
          </div>
        </div>
      </div>
    </div>
  );
}
