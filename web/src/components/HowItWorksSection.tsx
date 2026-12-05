"use client";

import React, { useState } from "react";
import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import {
  ArrowRight,
  Building2,
  CheckCircle2,
  Cpu,
  Globe,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
} from "lucide-react";
import { BevelCard } from "@/components/rbp/BevelCard";
import { CornerPlus } from "@/components/rbp/CornerPlus";
import { CutButton } from "@/components/rbp/CutButton";

type RoleId = "user" | "wallet" | "miner";

interface RoleFlow {
  id: RoleId;
  label: string;
  shortLabel: string;
  summary: string;
  icon: React.ComponentType<{ className?: string; strokeWidth?: number }>;
  steps: { number: string; title: string; detail: string }[];
  actionLabel: string;
  targetHref: string;
}

const FOUR_STEPS = [
  {
    step: "01",
    title: "Suspicious Link Appears",
    description:
      "A user, wallet, or brand SOC submits a dApp URL (or a Chrome user visits it).",
  },
  {
    step: "02",
    title: "Home Nodes Check Together",
    description:
      "Everyday residential miners in Indonesia, Singapore, Brazil, and Germany safely fetch the page in read-only sandboxes and compare it with a US datacenter view.",
  },
  {
    step: "03",
    title: "Validators Verify & Score",
    description:
      "Bittensor validators independently re-check raw HTML, inject secret canary traps, downgrade fake VPS nodes (0.25x), and write verified consensus weights to Subtensor.",
  },
  {
    step: "04",
    title: "Blocked Before You Click Sign",
    description:
      "The Rust gateway and Chrome extension block the drainer (-32000) in under 1 ms before your wallet signing popup ever opens.",
  },
];

const ROLE_FLOWS: RoleFlow[] = [
  {
    id: "user",
    label: "Everyday Crypto User",
    shortLabel: "Crypto User",
    summary: "Stay protected passively while browsing dApps with your existing browser wallet.",
    icon: UserCheck,
    steps: [
      {
        number: "01",
        title: "Install Chrome MV3 extension",
        detail: "Load the lightweight unpacked guard from extension/ in Chrome.",
      },
      {
        number: "02",
        title: "Browse dApps normally",
        detail: "Origins are checked silently in the background against verified subnet detections.",
      },
      {
        number: "03",
        title: "Auto-block before signing",
        detail:
          "Blocks cloaked drainers and dangerous Permit2 or Seaport approvals before MetaMask or Phantom asks you to sign.",
      },
    ],
    actionLabel: "Inspect Pre-Click Guard",
    targetHref: "/workbench?tab=guard",
  },
  {
    id: "wallet",
    label: "Wallets, RPCs & Exchanges",
    shortLabel: "Wallets & RPCs",
    summary: "Stop geo-cloaked origins before transaction simulation or user wallet connection.",
    icon: Building2,
    steps: [
      {
        number: "01",
        title: "Pull threat feed or sub-ms check",
        detail:
          "Sync the free verified threat feed (GET /v1/feed) or query sub-ms GET /v1/check on every navigation.",
      },
      {
        number: "02",
        title: "Wire POST /v1/rpc guard",
        detail:
          "Intercept risky eth_sendTransaction and eth_signTypedData_v4 calls with deterministic -32000 rejections.",
      },
      {
        number: "03",
        title: "Export signed regional proofs",
        detail:
          "Download cryptographic regional diff proofs (evidence_hash) for registrar abuse reports and takedowns.",
      },
    ],
    actionLabel: "Open Cloaking Inspector",
    targetHref: "/workbench?tab=inspector",
  },
  {
    id: "miner",
    label: "Home Miners & Validators (Bittensor)",
    shortLabel: "Miners & Validators",
    summary: "Contribute authentic residential vantage points with zero GPU hardware required.",
    icon: Cpu,
    steps: [
      {
        number: "01",
        title: "Run zero-GPU home miner",
        detail:
          "Operate a lightweight miner on residential internet (1.0x multiplier vs 0.25x VPS datacenter cap).",
      },
      {
        number: "02",
        title: "Return signed read-only probes",
        detail:
          "Fetch target origins inside isolated read-only sandboxes and return signed HTML and DOM telemetry.",
      },
      {
        number: "03",
        title: "Earn Yuma Consensus weights",
        detail:
          "Pass validator canary traps and independent HTML re-checks to earn TAO and dTAO emissions on Bittensor.",
      },
    ],
    actionLabel: "View Live Telemetry",
    targetHref: "/workbench?tab=telemetry",
  },
];

const POSITIONING_ROWS = [
  {
    layer: "Vantage (Track 1 Subnet)",
    role: "Pre-click geo-cloaking discovery",
    detail:
      "Pre-click geo-cloaking discovery via decentralized home nodes + sub-ms -32000 firewall.",
    highlight: true,
  },
  {
    layer: "Blockaid / Blowfish",
    role: "Post-click transaction simulation",
    detail:
      "Post-click transaction simulation after a user connects a wallet (Vantage works before them to stop cloaked origins early).",
    highlight: false,
  },
  {
    layer: "ScamSniffer / Centralized Crawlers",
    role: "Cloud/proxy blocklists",
    detail:
      "Cloud/proxy blocklists that modern geo-cloaked drainer kits actively fingerprint and evade.",
    highlight: false,
  },
];

export function HowItWorksSection() {
  const [activeRole, setActiveRole] = useState<RoleId>("user");
  const reduced = Boolean(useReducedMotion());

  const currentRole = ROLE_FLOWS.find((role) => role.id === activeRole) ?? ROLE_FLOWS[0];

  return (
    <section id="how-it-works" className="scroll-mt-24 pb-12 sm:pb-14">
      <div className="mx-auto max-w-[1440px] px-5 sm:px-8 lg:px-10">
        {/* Section Header */}
        <div className="max-w-2xl">
          <div className="text-[14px] font-medium text-signal-text">
            Plain-English Overview
          </div>
          <h2 className="mt-2 text-[28px] leading-[1.08] font-normal tracking-[-0.03em] text-foreground/75 sm:text-[38px]">
            How Vantage stops two-faced scams in{" "}
            <span className="font-semibold text-foreground">four steps</span>
          </h2>
          <p className="mt-2.5 text-[15px] leading-[1.65] text-muted-foreground">
            No subnet jargon needed. See why traditional scanners miss geo-cloaked wallet drainers,
            how everyday home nodes catch them, and where you fit in.
          </p>
        </div>

        {/* Part 1: The Two-Faced Scam Problem (opposing horizontal split convergence) */}
        <div className="mt-6">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-[17px] font-semibold tracking-tight text-foreground">
              1. The Two-Faced Scam Problem
            </h3>
            <span className="font-mono text-[12px] text-muted-foreground">
              Same URL / Two completely different websites
            </span>
          </div>

          <div className="relative overflow-hidden border border-border bg-background">
            <CornerPlus className="top-0 left-0 -translate-x-1/2 -translate-y-1/2" />
            <CornerPlus className="top-0 right-0 translate-x-1/2 -translate-y-1/2" />
            <CornerPlus className="bottom-0 left-0 -translate-x-1/2 translate-y-1/2" />
            <CornerPlus className="right-0 bottom-0 translate-x-1/2 translate-y-1/2" />

            <div className="grid grid-cols-1 divide-y divide-border lg:grid-cols-2 lg:divide-x lg:divide-y-0">
              {/* Left Card: US Cloud Scanner View (enters from x: -24) */}
              <motion.div
                initial={reduced ? false : { x: -24 }}
                whileInView={{ x: 0 }}
                viewport={{ once: true, amount: "some" }}
                transition={{ duration: 0.4, ease: [0.22, 1, 0.36, 1] }}
                className="min-w-0 p-5 sm:p-6"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-2 font-mono text-[12px] text-muted-foreground">
                    <Globe className="size-3.5 text-muted-foreground" strokeWidth={1.6} aria-hidden="true" />
                    US Cloud Scanner View
                  </span>
                  <span className="inline-flex items-center gap-1.5 border border-border bg-muted px-2.5 py-0.5 font-mono text-[11px] font-medium text-status-pass-text">
                    <ShieldCheck className="size-3.5" strokeWidth={1.6} aria-hidden="true" />
                    HTTP 200 / Clean decoy
                  </span>
                </div>

                <h4 className="mt-3 text-[20px] font-semibold tracking-tight text-foreground">
                  &ldquo;Looks completely safe&rdquo;
                </h4>
                <p className="mt-2 text-[14px] leading-[1.6] text-muted-foreground">
                  Modern wallet drainers check every visitor&apos;s IP address and datacenter ASN.
                  When a centralized security scanner or cloud crawler visits from AWS or GCP, the
                  site serves a harmless blog or docs page so blocklists mark it safe.
                </p>

                <div className="mt-4 border border-border bg-muted/40 px-3.5 py-2 font-mono text-[12px] text-muted-foreground">
                  Visitor: US Datacenter ASN -&gt; Serves benign static HTML
                </div>
              </motion.div>

              {/* Right Card: Home User View (enters from x: +24) */}
              <motion.div
                initial={reduced ? false : { x: 24 }}
                whileInView={{ x: 0 }}
                viewport={{ once: true, amount: "some" }}
                transition={{ duration: 0.4, ease: [0.22, 1, 0.36, 1] }}
                className="relative min-w-0 bg-signal-tint/25 p-5 sm:p-6 dark:bg-signal-tint/20"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-2 font-mono text-[12px] text-signal-text">
                    <ShieldAlert className="size-3.5 text-signal-text" strokeWidth={1.6} aria-hidden="true" />
                    Home User View: Jakarta, Sao Paulo, Berlin
                  </span>
                  <span className="inline-flex items-center gap-1.5 border border-signal bg-background px-2.5 py-0.5 font-mono text-[11px] font-medium text-status-fail-text">
                    Cloaked Drainer Active
                  </span>
                </div>

                <h4 className="mt-3 text-[20px] font-semibold tracking-tight text-foreground">
                  &ldquo;Wallet drainer activates&rdquo;
                </h4>
                <p className="mt-2 text-[14px] leading-[1.6] text-foreground/85">
                  When a real user opens the exact same link from home or mobile internet with
                  MetaMask or Phantom installed, hidden JavaScript swaps in malicious{" "}
                  <code className="font-mono text-[12.5px] text-foreground">Permit2</code> or{" "}
                  <code className="font-mono text-[12.5px] text-foreground">Seaport</code>{" "}
                  approvals designed to empty the wallet on a single signature.
                </p>

                <div className="mt-4 border border-signal/40 bg-background px-3.5 py-2 font-mono text-[12px] text-signal-text">
                  Visitor: Residential ISP + Wallet -&gt; Injects Permit2 / Seaport drain
                </div>
              </motion.div>
            </div>
          </div>
        </div>

        {/* Part 2: How Vantage Protects You in 4 Simple Steps (animated Cobalt progress sweep) */}
        <div className="mt-7">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-[17px] font-semibold tracking-tight text-foreground">
              2. How Vantage Protects You in 4 Simple Steps
            </h3>
            <span className="font-mono text-[12px] text-muted-foreground">
              Submit -&gt; Probe -&gt; Verify -&gt; Block (&lt; 1 ms)
            </span>
          </div>

          <div className="relative border border-border bg-background">
            <CornerPlus className="top-0 left-0 -translate-x-1/2 -translate-y-1/2" />
            <CornerPlus className="top-0 right-0 translate-x-1/2 -translate-y-1/2" />
            <CornerPlus className="bottom-0 left-0 -translate-x-1/2 translate-y-1/2" />
            <CornerPlus className="right-0 bottom-0 translate-x-1/2 translate-y-1/2" />

            {/* Sweeping Electric Cobalt top progress line */}
            <motion.div
              aria-hidden="true"
              className="h-[2px] w-full origin-left bg-signal"
              initial={reduced ? false : { scaleX: 0 }}
              whileInView={{ scaleX: 1 }}
              viewport={{ once: true, amount: "some" }}
              transition={{ duration: 0.7, ease: [0.22, 1, 0.36, 1] }}
            />

            <div className="grid grid-cols-1 divide-y divide-border sm:grid-cols-2 lg:grid-cols-4 lg:divide-x lg:divide-y-0">
              {FOUR_STEPS.map((item, idx) => (
                <motion.div
                  key={item.step}
                  initial={reduced ? false : { y: 12 }}
                  whileInView={{ y: 0 }}
                  viewport={{ once: true, amount: "some" }}
                  transition={{
                    duration: 0.32,
                    delay: idx * 0.08,
                    ease: [0.22, 1, 0.36, 1],
                  }}
                  className={`min-w-0 p-5 ${
                    idx < 2 ? "sm:border-b sm:border-border lg:border-b-0" : ""
                  } ${idx % 2 === 0 ? "sm:border-r sm:border-border lg:border-r-0" : ""}`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[12px] font-semibold text-signal-text tabular-nums">
                      STEP {item.step}
                    </span>
                    <span className="h-px flex-1 bg-border" aria-hidden="true" />
                  </div>
                  <h4 className="mt-2.5 text-[15.5px] font-semibold tracking-tight text-foreground">
                    {item.step} · {item.title}
                  </h4>
                  <p className="mt-2 text-[13.5px] leading-[1.6] text-muted-foreground">
                    {item.description}
                  </p>
                </motion.div>
              ))}
            </div>
          </div>
        </div>

        {/* Part 3: Interactive 3-Role User Flow Switcher (layoutId pill + crossfade) */}
        <div className="mt-7">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-[17px] font-semibold tracking-tight text-foreground">
              3. Choose Your Role
            </h3>
            <span className="font-mono text-[12px] text-muted-foreground">
              Interactive workflow by participant
            </span>
          </div>

          <BevelCard bevel={28} innerClassName="p-5 sm:p-6">
            <div
              role="tablist"
              aria-label="Choose your Vantage role"
              className="flex flex-wrap gap-2 border-b border-border pb-4"
            >
              {ROLE_FLOWS.map((role) => {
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
                    className={`relative inline-flex items-center gap-2 border px-3.5 py-2 text-[13px] font-medium transition-colors duration-150 ${
                      selected
                        ? "border-signal text-white"
                        : "border-border bg-background text-foreground/80 hover:bg-muted hover:text-foreground"
                    }`}
                  >
                    {selected && (
                      <motion.span
                        layoutId="role-active-pill"
                        aria-hidden="true"
                        transition={{ type: "spring", stiffness: 360, damping: 32 }}
                        className="absolute inset-0 bg-signal-fill"
                      />
                    )}
                    <Icon className="relative z-10 size-4 shrink-0" strokeWidth={1.6} aria-hidden="true" />
                    <span className="relative z-10">{role.label}</span>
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
                initial={reduced ? false : { opacity: 0, y: 8 }}
                animate={{ opacity: 1, y: 0 }}
                exit={reduced ? undefined : { opacity: 0, y: -6 }}
                transition={{ duration: 0.2 }}
                className="mt-5"
              >
                <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
                  <div className="min-w-0">
                    <div className="font-mono text-[12px] text-signal-text">
                      {currentRole.label}
                    </div>
                    <p className="mt-1 text-[14.5px] leading-[1.6] text-muted-foreground">
                      {currentRole.summary}
                    </p>
                  </div>

                  <CutButton
                    href={currentRole.targetHref}
                    variant="outline"
                    size="sm"
                    className="shrink-0 self-start sm:self-center"
                  >
                    <span>{currentRole.actionLabel}</span>
                    <ArrowRight className="size-3.5" strokeWidth={1.6} aria-hidden="true" />
                  </CutButton>
                </div>

                <div className="mt-4 grid grid-cols-1 gap-px border border-border bg-border md:grid-cols-3">
                  {currentRole.steps.map((step) => (
                    <div key={step.number} className="min-w-0 bg-background p-4 sm:p-5">
                      <div className="flex items-center gap-2 font-mono text-[12px] text-signal-text">
                        <CheckCircle2 className="size-3.5 shrink-0" strokeWidth={1.6} aria-hidden="true" />
                        <span>Step {step.number}</span>
                      </div>
                      <div className="mt-2 text-[15px] font-semibold tracking-tight text-foreground">
                        {step.title}
                      </div>
                      <p className="mt-1 text-[13.5px] leading-[1.55] text-muted-foreground">
                        {step.detail}
                      </p>
                    </div>
                  ))}
                </div>
              </motion.div>
            </AnimatePresence>
          </BevelCard>
        </div>

        {/* Part 4: Clean Positioning Matrix with staggered row reveals */}
        <div className="mt-7">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-[17px] font-semibold tracking-tight text-foreground">
              4. How Vantage Complements Existing Web3 Security
            </h3>
            <span className="font-mono text-[12px] text-muted-foreground">
              Pre-click origin truth + post-click simulation
            </span>
          </div>

          <div className="min-w-0 overflow-x-auto border border-border bg-background">
            <table className="w-full min-w-0 text-left text-[13.5px]">
              <thead>
                <tr className="border-b border-border bg-muted/40 font-mono text-[12px] text-muted-foreground">
                  <th className="px-4 py-3 font-medium sm:px-5">Security Layer</th>
                  <th className="hidden px-5 py-3 font-medium sm:table-cell">Stage</th>
                  <th className="px-4 py-3 font-medium sm:px-5">
                    What It Does &amp; How They Fit Together
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {POSITIONING_ROWS.map((row, idx) => (
                  <motion.tr
                    key={row.layer}
                    initial={reduced ? false : { x: -10 }}
                    whileInView={{ x: 0 }}
                    viewport={{ once: true, amount: "some" }}
                    transition={{
                      duration: 0.3,
                      delay: idx * 0.06,
                      ease: [0.22, 1, 0.36, 1],
                    }}
                    className={row.highlight ? "bg-signal-tint/20 dark:bg-signal-tint/15" : "bg-background"}
                  >
                    <td className="px-4 py-3 align-top font-semibold text-foreground sm:px-5 sm:py-3.5 sm:whitespace-nowrap">
                      <span className={row.highlight ? "text-signal-text" : "text-foreground"}>
                        {row.layer}
                      </span>
                      <div className="mt-1 font-mono text-[11px] font-normal text-muted-foreground sm:hidden">
                        {row.role}
                      </div>
                    </td>
                    <td className="hidden px-5 py-3.5 align-top font-mono text-[12px] text-muted-foreground sm:table-cell sm:whitespace-nowrap">
                      {row.role}
                    </td>
                    <td className="px-4 py-3 align-top leading-[1.55] text-muted-foreground sm:px-5 sm:py-3.5">
                      {row.detail}
                    </td>
                  </motion.tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </section>
  );
}
