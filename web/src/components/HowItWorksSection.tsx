"use client";

import React, { useState } from "react";
import Link from "next/link";
import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import { ArrowRight, Building2, Check, Cpu, ShieldCheck } from "lucide-react";

type RoleId = "operators" | "wallets" | "extension";

interface RoleWorkflow {
  id: RoleId;
  label: string;
  summary: string;
  icon: React.ComponentType<{ className?: string; strokeWidth?: number }>;
  ctaLabel: string;
  ctaHref: string;
  items: { title: string; command: string; detail: string }[];
}

const PIPELINE_LAYERS = [
  {
    stage: "Layer A",
    title: "Datacenter Baseline",
    metric: "US-DC · 180-250 ms",
    detail:
      "Validator fetches the target URL from a datacenter ASN with SSRF IP pinning, capturing the clean decoy HTML and TLS leaf SHA-256 certificate.",
  },
  {
    stage: "Layer B",
    title: "Residential Witness + 200 km/ms RTT",
    metric: "APAC-ID · SG · BR · DE",
    detail:
      "Home miners inspect the exact URL inside isolated UID 10001 read-only EIP-6963 browser sandboxes while relativistic fiber RTT bounds reject proxy spoofing.",
  },
  {
    stage: "Layer C",
    title: "Yuma CRv3 + ML-DSA-65 + -32000",
    metric: "< 1 ms Block · NetUID 682",
    detail:
      "Hybrid PQC signatures and 1/k /24 Sybil decay settle weights via Commit-Reveal v3 on Subtensor while the Rust gateway enforces -32000 pre-click RPC blocks.",
  },
];

const ROLE_WORKFLOWS: RoleWorkflow[] = [
  {
    id: "operators",
    label: "Bittensor Operators & Validators",
    summary:
      "Run zero-GPU residential miners or NetUID 682 validators with deterministic Rust scoring and CRv3 weight commitments.",
    icon: Cpu,
    ctaLabel: "Open Telemetry & Yuma Simulator",
    ctaHref: "/workbench?tab=telemetry",
    items: [
      {
        title: "Single-binary Rust cluster",
        command: "vantage cluster --port 8080",
        detail:
          "Serves /v1/scan, /v1/telemetry, /v1/simulate, and /v1/rpc with sub-millisecond SQLite WAL caching.",
      },
      {
        title: "Anti-Sybil & canary gates",
        command: "tier: 1.0x res | 0.25x dc",
        detail:
          "Shared /24 subnets divide linearly by 1/k, failed rotating canaries slash to 0.000000, and 800 ms latency floors remove datacenter speed bias.",
      },
      {
        title: "NetUID 682 CRv3 settlement",
        command: "reveal_round 34607588",
        detail:
          "Python v11 bridge submits timelocked Commit-Reveal v3 u16 vectors (sum 65535) to prevent validator weight copying.",
      },
    ],
  },
  {
    id: "wallets",
    label: "Wallets & RPC Security Teams",
    summary:
      "Stop geo-cloaked origins upstream before a wallet connects or runs post-click transaction simulation.",
    icon: Building2,
    ctaLabel: "Test Pre-Click RPC Guard",
    ctaHref: "/workbench?tab=guard",
    items: [
      {
        title: "Sub-millisecond origin lookup",
        command: "GET /v1/check?url=...&region=APAC-ID",
        detail:
          "Check cached consensus verdicts and cloaking deltas before loading a dApp session or RPC provider.",
      },
      {
        title: "Deterministic JSON-RPC intercept",
        command: "POST /v1/rpc -> error -32000",
        detail:
          "Blocks Permit2, Seaport fulfillBasicOrder, and setApprovalForAll signing requests on flagged origins.",
      },
      {
        title: "32-byte registry commitments",
        command: "VantageThreatRegistry.sol",
        detail:
          "Anchors compact domainHash and evidenceHash commitments on EVM for verifiable abuse takedowns.",
      },
    ],
  },
  {
    id: "extension",
    label: "Chrome Extension Users",
    summary:
      "Protect MetaMask, Rabby, and EIP-6963 browser wallets passively with the unpacked MV3 extension.",
    icon: ShieldCheck,
    ctaLabel: "View Extension Setup",
    ctaHref: "/workbench?tab=guard",
    items: [
      {
        title: "Load unpacked MV3 guard",
        command: "chrome://extensions -> extension/",
        detail:
          "Runs inpage EIP-1193/6963 wrapper at document_start across main and child frames.",
      },
      {
        title: "Live regional badge & risk delta",
        command: "APAC-ID | APAC-SG | LATAM-BR | EU-DE",
        detail:
          "Displays active tab clearance, cloaking delta, and detected drainer selectors in the unified popup.",
      },
      {
        title: "Pre-sign quarantine",
        command: "eth_signTypedData_v4 blocked",
        detail:
          "Rejects dangerous signature prompts locally before the wallet confirmation dialog opens.",
      },
    ],
  },
];

const BENCHMARK_ROWS = [
  {
    subsystem: "HTML / Drainer Selector Parser",
    rust: "6.6x faster",
    detail: "Deterministic zero-copy selector & Permit2/Seaport extraction in vantage-core.",
  },
  {
    subsystem: "Keccak-256 Registry Hashing",
    rust: "553x faster",
    detail: "Pure-Rust tiny-keccak domainHash and reportId commitment derivation.",
  },
  {
    subsystem: "Yuma CRv3 Weight Vector Math",
    rust: "13.3x faster",
    detail: "5-factor scoring, 1/k /24 Sybil decay, and u16 normalization to 65535.",
  },
  {
    subsystem: "Hybrid PQC (Ed25519 + ML-DSA-65)",
    rust: "3.17 ms sign+verify",
    detail: "Pure-Rust NIST FIPS 204 fips204 witness attestations on every regional probe.",
  },
];

const SECURITY_COMPARISON = [
  {
    layer: "Vantage (NetUID 682)",
    stage: "Pre-click origin truth",
    coverage:
      "Decentralized residential witnesses + 200 km/ms RTT physics + sub-ms -32000 RPC firewall.",
    highlight: true,
  },
  {
    layer: "Blockaid / Blowfish",
    stage: "Post-click tx simulation",
    coverage:
      "Simulates transaction state diffs after wallet connection. Vantage complements them upstream before a cloaked origin ever prompts.",
    highlight: false,
  },
  {
    layer: "ScamSniffer / Cloud Blocklists",
    stage: "Centralized crawler lists",
    coverage:
      "Relies on cloud/proxy IPs that geo-cloaked drainer kits actively fingerprint and serve clean decoy pages to.",
    highlight: false,
  },
];

export function HowItWorksSection() {
  const [activeRole, setActiveRole] = useState<RoleId>("operators");
  const reduced = Boolean(useReducedMotion());

  const currentRole =
    ROLE_WORKFLOWS.find((role) => role.id === activeRole) ?? ROLE_WORKFLOWS[0];

  return (
    <section id="how-it-works" className="scroll-mt-24 bg-background py-14 sm:py-16">
      <div className="mx-auto max-w-[1440px] space-y-14 px-5 sm:px-8 lg:px-10">
        {/* Progressive Verification Pipeline Strip (3-Column Architectural Ledger) */}
        <div>
          <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-end">
            <h2 className="text-[26px] leading-[1.12] font-bold tracking-[-0.025em] text-foreground sm:text-[32px]">
              Progressive verification pipeline
            </h2>
            <span className="font-mono text-[12px] text-muted-foreground">
              Baseline &rarr; Regional Witness &rarr; Consensus &amp; Block
            </span>
          </div>

          <div className="mt-5 grid grid-cols-1 gap-px border border-border bg-border lg:grid-cols-3">
            {PIPELINE_LAYERS.map((layer) => (
              <div key={layer.stage} className="min-w-0 bg-surface p-6">
                <div className="flex items-center justify-between gap-2 font-mono text-[12px]">
                  <span className="font-semibold text-signal-text">{layer.stage}</span>
                  <span className="text-muted-foreground tabular-nums">{layer.metric}</span>
                </div>
                <h3 className="mt-3 text-[18px] font-semibold tracking-[-0.015em] text-foreground">
                  {layer.title}
                </h3>
                <p className="mt-2 max-w-[65ch] text-[14px] leading-[1.6] text-muted-foreground">
                  {layer.detail}
                </p>
              </div>
            ))}
          </div>
        </div>

        {/* Operator Role Matrix Tabs */}
        <div>
          <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-end">
            <h2 className="text-[26px] leading-[1.12] font-bold tracking-[-0.025em] text-foreground sm:text-[32px]">
              Workflows by operator role
            </h2>
            <span className="text-[13px] text-muted-foreground">
              Select a role to inspect exact endpoints and integration paths
            </span>
          </div>

          <div className="mt-5 rounded-[4px] border border-border bg-surface p-5 sm:p-6">
            <div
              role="tablist"
              aria-label="Operator workflows"
              className="flex flex-wrap gap-2 border-b border-border pb-4"
            >
              {ROLE_WORKFLOWS.map((role) => {
                const Icon = role.icon;
                const selected = role.id === activeRole;
                return (
                  <button
                    key={role.id}
                    id={`role-tab-${role.id}`}
                    type="button"
                    role="tab"
                    aria-selected={selected}
                    aria-controls={`role-panel-${role.id}`}
                    onClick={() => setActiveRole(role.id)}
                    className={`inline-flex items-center gap-2 rounded-[4px] border px-3.5 py-2 text-[13px] font-medium transition-colors duration-150 ${
                      selected
                        ? "border-signal bg-signal-fill text-white"
                        : "border-border bg-background text-foreground hover:bg-muted"
                    }`}
                  >
                    <Icon className="size-4 shrink-0" strokeWidth={1.7} aria-hidden="true" />
                    <span>{role.label}</span>
                  </button>
                );
              })}
            </div>

            <AnimatePresence mode="wait" initial={false}>
              <motion.div
                key={currentRole.id}
                id={`role-panel-${currentRole.id}`}
                role="tabpanel"
                aria-labelledby={`role-tab-${currentRole.id}`}
                initial={reduced ? false : { opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0 }}
                exit={reduced ? undefined : { opacity: 0, y: -4 }}
                transition={{ duration: 0.16 }}
                className="mt-5"
              >
                <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
                  <p className="max-w-[70ch] text-[14.5px] leading-[1.6] text-muted-foreground">
                    {currentRole.summary}
                  </p>
                  <Link
                    href={currentRole.ctaHref}
                    className="inline-flex h-9 shrink-0 items-center gap-1.5 self-start rounded-[4px] border border-border bg-background px-3.5 text-[13px] font-medium text-foreground no-underline transition-colors hover:border-signal hover:text-signal-text sm:self-center"
                  >
                    <span>{currentRole.ctaLabel}</span>
                    <ArrowRight className="size-3.5" strokeWidth={1.8} aria-hidden="true" />
                  </Link>
                </div>

                <div className="mt-5 grid grid-cols-1 gap-px border border-border bg-border md:grid-cols-3">
                  {currentRole.items.map((item) => (
                    <div key={item.title} className="min-w-0 bg-background p-4 sm:p-5">
                      <div className="flex items-center gap-2 text-[15px] font-semibold text-foreground">
                        <Check
                          className="size-4 shrink-0 text-signal-text"
                          strokeWidth={2}
                          aria-hidden="true"
                        />
                        <span>{item.title}</span>
                      </div>
                      <div className="mt-2 truncate rounded-[3px] border border-border bg-surface px-2.5 py-1 font-mono text-[12px] text-signal-text">
                        {item.command}
                      </div>
                      <p className="mt-2.5 text-[13.5px] leading-[1.55] text-muted-foreground">
                        {item.detail}
                      </p>
                    </div>
                  ))}
                </div>
              </motion.div>
            </AnimatePresence>
          </div>
        </div>

        {/* Measured Rust vs Python Benchmark & Security Comparison Ledger */}
        <div className="grid grid-cols-1 gap-8 lg:grid-cols-12">
          <div className="min-w-0 lg:col-span-6">
            <h2 className="text-[22px] leading-[1.15] font-bold tracking-[-0.02em] text-foreground sm:text-[26px]">
              Measured Rust hot-path throughput
            </h2>
            <p className="mt-2 text-[14px] leading-[1.6] text-muted-foreground">
              Benchmarked locally on the single-binary vantage-rs engine against the Python edge
              reference implementation.
            </p>

            <div className="mt-4 overflow-x-auto rounded-[4px] border border-border bg-surface">
              <table className="w-full text-left text-[13px]">
                <thead>
                  <tr className="border-b border-border bg-muted/45 text-[12px] font-medium text-muted-foreground">
                    <th className="px-4 py-3 font-medium">Subsystem</th>
                    <th className="px-4 py-3 text-right font-mono font-medium">Measured</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {BENCHMARK_ROWS.map((row) => (
                    <tr key={row.subsystem}>
                      <td className="px-4 py-3 align-top">
                        <div className="font-semibold text-foreground">{row.subsystem}</div>
                        <div className="mt-0.5 text-[12.5px] leading-[1.5] text-muted-foreground">
                          {row.detail}
                        </div>
                      </td>
                      <td className="px-4 py-3 text-right align-top font-mono text-[13px] font-semibold whitespace-nowrap text-signal-text tabular-nums">
                        {row.rust}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="min-w-0 lg:col-span-6">
            <h2 className="text-[22px] leading-[1.15] font-bold tracking-[-0.02em] text-foreground sm:text-[26px]">
              Where Vantage sits in the Web3 stack
            </h2>
            <p className="mt-2 text-[14px] leading-[1.6] text-muted-foreground">
              Pre-click residential verification closes the geo-cloaking blind spot upstream of
              transaction simulators and cloud blocklists.
            </p>

            <div className="mt-4 overflow-x-auto rounded-[4px] border border-border bg-surface">
              <table className="w-full text-left text-[13px]">
                <thead>
                  <tr className="border-b border-border bg-muted/45 text-[12px] font-medium text-muted-foreground">
                    <th className="px-4 py-3 font-medium">Security Layer</th>
                    <th className="px-4 py-3 font-medium">Coverage</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {SECURITY_COMPARISON.map((row) => (
                    <tr
                      key={row.layer}
                      className={row.highlight ? "bg-signal-tint/40" : "bg-surface"}
                    >
                      <td className="px-4 py-3 align-top whitespace-nowrap">
                        <div
                          className={`font-semibold ${
                            row.highlight ? "text-signal-text" : "text-foreground"
                          }`}
                        >
                          {row.layer}
                        </div>
                        <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                          {row.stage}
                        </div>
                      </td>
                      <td className="px-4 py-3 align-top text-[13px] leading-[1.55] text-muted-foreground">
                        {row.coverage}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
