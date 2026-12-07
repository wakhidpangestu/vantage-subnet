"use client";

import React, { useEffect, useState } from "react";
import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import { CheckCircle2, ChevronDown, ChevronUp, Clock, ShieldCheck } from "lucide-react";
import {
  type EconomicsSummary,
  FALLBACK_ECONOMICS,
  fetchEconomicsWithFallback,
} from "@/lib/economics";
import { PipelineGraph } from "@/components/motion/PipelineGraph";
import { BevelCard } from "@/components/rbp/BevelCard";
import { CornerPlus } from "@/components/rbp/CornerPlus";

const RUNTIME_LAYERS = [
  {
    tag: "Rust Core",
    title: "vantage-rs Single-Binary Engine",
    description:
      "Tokio and Axum gateway serving /v1/scan, /v1/telemetry, /v1/feed, /v1/simulate, /v1/rpc, /v1/check, and /v1/economics with SSRF IP pinning, DOM diffing, and sub-millisecond Yuma math.",
  },
  {
    tag: "Python Bridge",
    title: "Bittensor v11 CRv3 Validator",
    description:
      "Handles Bittensor v11 subtensor and metagraph RPC, Commit-Reveal v3 (CRv3) weight submission, and BaseValidator state persistence without blocking the Rust HTTP hot path.",
  },
  {
    tag: "Browser Sandbox",
    title: "Playwright Read-Only Prober",
    description:
      "Runs isolated headless Chromium with a read-only EIP-6963 sentinel (0x000...dEaD), anti-SSRF route filtering, and Permit2 / Seaport calldata extraction.",
  },
];

const VERIFIED_LIVE_ITEMS = [
  "Hybrid PQC Signatures (Ed25519 + NIST FIPS 204 ML-DSA-65 via pure-Rust fips204) on egress witness health/attestations and VantageProbeSynapse.",
  "PBQC-Inspired Multi-Anchor Relativistic RTT Bounding (200 km/ms fiber speed, 1.35 meander factor, 45 ms jitter) with 2-step /rtt-challenge/init + /complete gating geo_score below 0.70 on superluminal or proxy-relay violations.",
  "zkTLS-Ready Commitments: TLS peer-cert SHA-256 capture (reqwest::tls::TlsInfo), 4-leaf domain-separated Transcript Merkle (tls, http, dom, context), and Blinded Epoch Prefix Nullifier.",
  "Live Bittensor Testnet NetUID 682 CRv3 (block 8606802, Yuma3 active) + Hardened Docker Playwright UID 10001 Sandbox (14 IPv4 + 6 IPv6 DROP rules) + 6/6 CI.",
];

const PHASE3_REMAINING_ITEMS = [
  "Selective MPC-TLSNotary (tlsn) escalation for disputed high-value cloaking verdicts (Phase 4 Mainnet R&D, not claimed live today).",
  "zkVM STARK proofs (SP1 / RISC Zero) + Noir /24 set-membership proofs for verifiable off-chain consensus.",
  "Permissionless ZK VantageThreatRegistryV2.sol on-chain verifier contract removing trusted relayer assumptions.",
  "Hardware TEE enclaves, long-term QPV research bounds, plus external Phase 3 VPS multi-region witness ring and public HTTPS dashboard deployment.",
];

const DISCLOSURES = [
  {
    id: "plain-english",
    question:
      "What is Vantage in plain English, and why is it Track 1 (Build a Subnet) instead of Track 2 (Tools)?",
    answer:
      "Vantage catches two-faced Web3 scam links that look like harmless blogs or normal dApps to US cloud security scanners while serving Permit2 or Seaport wallet drainers to real users at home in Asia, Latin America, or Europe. No centralized security company can sustainably buy, maintain, and prevent attackers from blocking authentic residential home IPs in every country. Track 1 Subnet economics solve this directly: decentralized home miners earn Yuma Consensus weights for honest regional probes, while the web workbench and Chrome MV3 extension act as the consumer interface.",
  },
  {
    id: "user-roles",
    question: "How do everyday users, wallets, and node operators actually use Vantage?",
    answer:
      "Everyday crypto users install the unpacked Chrome MV3 extension from extension/ and browse normally while Vantage silently blocks cloaked drainers before MetaMask or Phantom opens a signing prompt. Wallets, RPC providers, and exchange security teams pull the free verified feed (GET /v1/feed), query sub-millisecond GET /v1/check or POST /v1/rpc for -32000 pre-click blocks, and export signed regional evidence hashes for domain takedowns. Home node operators run a lightweight zero-GPU miner on residential internet to earn TAO and dTAO rewards.",
  },
  {
    id: "positioning",
    question: "How is Vantage different from Blockaid, Blowfish, or ScamSniffer?",
    answer:
      "Blockaid and Blowfish focus on post-click transaction simulation after a user connects a wallet and triggers a payload, while ScamSniffer relies heavily on centralized cloud crawlers and blocklists that modern geo-cloaked drainer kits actively fingerprint and evade. Vantage works upstream to close the pre-click geo-cloaking blind spot using decentralized residential vantage points, feeding fresh origin intelligence to wallets and security teams before users ever reach a signing screen.",
  },
  {
    id: "bittensor-chain",
    question:
      "How does the Bittensor blockchain work in Vantage? Is website HTML stored on-chain?",
    answer:
      "No raw website HTML or heavy scan payloads are stored on-chain. Raw HTML snapshots, DOM diff caches, and rate metering remain off-chain in local SQLite WAL storage for sub-millisecond reads. Bittensor Subtensor stores the Metagraph participant directory and Commit-Reveal v3 (CRv3) encrypted validator weights (0..65535), and Yuma Consensus distributes TAO and dTAO emissions to honest miners and validators. Optional VantageThreatRegistry.sol contracts anchor only compact 32-byte domain and evidence hashes on EVM.",
  },
  {
    id: "testnet-readiness",
    question:
      "Is Vantage 100% live on Bittensor Testnet right now, and what is still missing for full production?",
    answer:
      "The Rust gateway cluster, 5-factor Yuma + /24 Sybil math, SSRF/HMAC/MV3 security controls, Playwright read-only EIP-6963 sentinel, Solidity registry contract, and 6/6 CI test suites are verified and running locally today. Remaining Phase 3 external infrastructure tasks (Dec 7-18) are funded tTAO Testnet NetUID registration with live CRv3 set_weights block proofs, 2-3 physically separate regional egress hosts, live Linux Docker iptables/ip6tables sandbox logs, and public Base Sepolia contract deployment.",
  },
  {
    id: "anti-cheat",
    question:
      "How do we know validators and miners are 100% valid and cannot cheat the system?",
    answer:
      "Every miner response faces strict deterministic checks: missing sr25519/HMAC signatures, failed rotating secret canary traps, or invalid latency bounds trigger an immediate 0.000000 Hard Gate slash. Validators independently re-parse raw evidence_html instead of trusting miner self-reports, automatically cap datacenter/cloud ASNs at 0.25x compared to 1.0x residential nodes, apply 1/k Sybil decay inside shared /24 IP clusters, enforce an 800 ms latency floor, and use CRv3 timelocks to prevent weight copying.",
  },
  {
    id: "billing",
    question: "Is commercial billing or Stripe / x402 settlement live?",
    answer:
      "No. live_billing_enabled is false. The hackathon prototype runs local SQLite credit metering (demo_metering_not_billing, 1,000 default credits, 60 req/min). Commercial SLA tiers, x402 pay-as-you-go settlement, and automated 50/30/20 surplus policy execution are post-hackathon roadmap items.",
  },
  {
    id: "egress",
    question: "How are multi-region residential egress and browser sandboxes verified?",
    answer:
      "Local runs execute 5 regional HTTP miners on loopback with honest provenance labels. Production multi-region verification deploys 2-3 physically separate regional egress hosts running scripts/egress_witness_server.py alongside deploy/sandbox-entrypoint.sh IPv4/IPv6 iptables rules that drop privileges to UID 10001.",
  },
];

export function ArchitectureOverview({ embedded = false }: { embedded?: boolean }) {
  const [economics, setEconomics] = useState<EconomicsSummary>(FALLBACK_ECONOMICS);
  const [openFaqId, setOpenFaqId] = useState<string | null>(DISCLOSURES[0].id);
  const reduced = Boolean(useReducedMotion());

  useEffect(() => {
    const controller = new AbortController();
    void fetchEconomicsWithFallback(controller.signal).then((data) => {
      if (!controller.signal.aborted) setEconomics(data);
    });
    return () => controller.abort();
  }, []);

  return (
    <section
      id="architecture"
      className={embedded ? "scroll-mt-24 pb-14 sm:pb-16" : "scroll-mt-24 pb-24 sm:pb-32"}
    >
      <div className="mx-auto max-w-[1440px] px-5 sm:px-8 lg:px-10">
        {!embedded && (
          <div className="mb-10 max-w-2xl">
            <div className="text-[14px] font-medium text-signal-text">
              Architecture, Contract &amp; Economics
            </div>
            <h2 className="mt-2 text-[30px] leading-[1.12] font-normal tracking-[-0.015em] text-foreground sm:text-[42px]">
              Hybrid Rust-first runtime built for{" "}
              <span className="font-semibold">verifiable security</span>
            </h2>
          </div>
        )}

        {/* Interactive Option A Hybrid Pipeline Graph */}
        <div id="pipeline" className="scroll-mt-24">
          <PipelineGraph />
        </div>

        {/* 3 BevelCard Runtime Columns */}
        <div id="runtime" className="mt-8 scroll-mt-24 grid grid-cols-1 gap-5 md:grid-cols-3">
          {RUNTIME_LAYERS.map((layer) => (
            <BevelCard key={layer.title} bevel={34} innerClassName="p-6">
              <div className="font-mono text-[12px] font-medium text-signal-text">{layer.tag}</div>
              <h3 className="mt-2 text-[18px] font-semibold tracking-tight text-foreground">
                {layer.title}
              </h3>
              <p className="mt-3 text-[14px] leading-[1.65] text-muted-foreground">
                {layer.description}
              </p>
            </BevelCard>
          ))}
        </div>

        {/* Incentive Math + Exact Solidity Registry Contract (opposing left/right entrance) */}
        <div id="math-registry" className="mt-8 scroll-mt-24 grid grid-cols-1 gap-6 overflow-hidden lg:grid-cols-2">
          <motion.div
            initial={reduced ? false : { x: -20 }}
            whileInView={{ x: 0 }}
            viewport={{ once: true, amount: "some" }}
            transition={{ duration: 0.38, ease: [0.22, 1, 0.36, 1] }}
            className="min-w-0 border border-border bg-background p-5 sm:p-6"
          >
            <h3 className="text-[16px] font-semibold tracking-tight text-foreground">
              Hard Gate and 5-Factor Yuma Formula
            </h3>
            <p className="mt-2 text-[13.5px] leading-[1.6] text-muted-foreground">
              Miners failing signature binding, rotating canary beacons,{" "}
              <code className="font-mono text-[12px] text-foreground">geo_score &gt;= 0.70</code>,
              or latency bounds receive 0.000000 immediately.
            </p>
            <pre className="mt-4 max-w-full whitespace-pre-wrap break-words border border-border bg-muted/40 p-4 font-mono text-[12px] leading-relaxed text-foreground">
              <code>{`S_i = (
  0.35 * correctness
+ 0.25 * geo_score
+ 0.20 * (0.60 * consensus_score + 0.40 * discovery_novelty)
+ 0.10 * evidence_quality
+ 0.10 * speed_score   // L_floor = 800ms
) * tier_multiplier    // 1.0x Residential | 0.25x Datacenter
  * sybil_factor       // 1/k inside shared /24 cluster`}</code>
            </pre>
          </motion.div>

          <motion.div
            initial={reduced ? false : { x: 20 }}
            whileInView={{ x: 0 }}
            viewport={{ once: true, amount: "some" }}
            transition={{ duration: 0.38, ease: [0.22, 1, 0.36, 1] }}
            className="min-w-0 border border-border bg-background p-5 sm:p-6"
          >
            <h3 className="text-[16px] font-semibold tracking-tight text-foreground">
              VantageThreatRegistry.sol On-Chain Interface
            </h3>
            <p className="mt-2 text-[13.5px] leading-[1.6] text-muted-foreground">
              Corroborated /24 detections commit deterministic report IDs and expose the exact
              4-tuple read interface for wallets and relayers.
            </p>
            <pre className="mt-4 max-w-full whitespace-pre-wrap break-words border border-border bg-muted/40 p-4 font-mono text-[12px] leading-relaxed text-foreground">
              <code>{`struct ThreatReport {
  bytes32 domainHash;       // keccak256(normalizedOrigin)
  bytes32 evidenceHash;     // sha256(sanitized_url + region + domHashes)
  uint16  cloakingDeltaBps; // basis points (0..10_000)
  uint40  timestamp;        // block timestamp anchored
  address attester;         // authorized validator/relayer
  bool    revoked;          // false-positive delisting guard
  string  targetRegion;     // e.g. "APAC-ID" / "LATAM-BR"
}
function isDomainFlagged(bytes32 domainHash)
  external
  view
  returns (bool flagged, bytes32 latestReportId, uint16 cloakingDeltaBps, uint40 timestamp);`}</code>
            </pre>
          </motion.div>
        </div>

        {/* Model A Economics Hairline Cells (numeric scale-pop) */}
        <div id="economics" className="relative mt-8 scroll-mt-24 border border-border bg-background">
          <CornerPlus className="top-0 left-0 -translate-x-1/2 -translate-y-1/2" />
          <CornerPlus className="top-0 right-0 translate-x-1/2 -translate-y-1/2" />
          <CornerPlus className="bottom-0 left-0 -translate-x-1/2 translate-y-1/2" />
          <CornerPlus className="right-0 bottom-0 translate-x-1/2 translate-y-1/2" />

          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-5 py-4">
            <h3 className="text-[16px] font-semibold tracking-tight text-foreground">
              Model A Unit Economics Reference (GET /v1/economics)
            </h3>
            <span className="font-mono text-[12px] text-muted-foreground">
              live_billing_enabled: {String(economics.liveBillingEnabled)} / {economics.billingStatus}
            </span>
          </div>

          <div className="grid grid-cols-1 divide-y divide-border sm:grid-cols-2 lg:grid-cols-4 lg:divide-x lg:divide-y-0">
            <motion.div
              initial={reduced ? false : { scale: 0.96 }}
              whileInView={{ scale: 1 }}
              viewport={{ once: true, amount: "some" }}
              transition={{ duration: 0.32, delay: 0.0, ease: [0.22, 1, 0.36, 1] }}
              className="min-w-0 p-5"
            >
              <div className="text-[12px] text-muted-foreground">Fixed Gateway Ops</div>
              <div className="mt-1 font-mono text-[24px] font-semibold text-foreground tabular-nums">
                ${economics.fixedOpsUsdMo.toLocaleString()}/mo
              </div>
              <div className="mt-1 text-[12px] text-muted-foreground">
                Paid first before surplus split
              </div>
            </motion.div>
            <motion.div
              initial={reduced ? false : { scale: 0.96 }}
              whileInView={{ scale: 1 }}
              viewport={{ once: true, amount: "some" }}
              transition={{ duration: 0.32, delay: 0.06, ease: [0.22, 1, 0.36, 1] }}
              className="min-w-0 p-5"
            >
              <div className="text-[12px] text-muted-foreground">Model A Break-Even MRR</div>
              <div className="mt-1 font-mono text-[24px] font-semibold text-foreground tabular-nums">
                ${economics.netSurplusBepMrrUsd.toLocaleString()}/mo
              </div>
              <div className="mt-1 font-mono text-[12px] text-muted-foreground tabular-nums">
                {economics.bepScansMo.toLocaleString()} scans/mo
              </div>
            </motion.div>
            <motion.div
              initial={reduced ? false : { scale: 0.96 }}
              whileInView={{ scale: 1 }}
              viewport={{ once: true, amount: "some" }}
              transition={{ duration: 0.32, delay: 0.12, ease: [0.22, 1, 0.36, 1] }}
              className="min-w-0 p-5"
            >
              <div className="text-[12px] text-muted-foreground">Net Surplus Split</div>
              <div className="mt-1 font-mono text-[20px] font-semibold text-signal-text tabular-nums">
                {Math.round(economics.revenueSplit.buybackLockDtaoAlpha * 100)}/
                {Math.round(economics.revenueSplit.activePoolBonus * 100)}/
                {Math.round(economics.revenueSplit.protocolTreasury * 100)}
              </div>
              <div className="mt-1 text-[12px] text-muted-foreground">
                dTAO lock / active bonus / treasury
              </div>
            </motion.div>
            <motion.div
              initial={reduced ? false : { scale: 0.96 }}
              whileInView={{ scale: 1 }}
              viewport={{ once: true, amount: "some" }}
              transition={{ duration: 0.32, delay: 0.18, ease: [0.22, 1, 0.36, 1] }}
              className="min-w-0 p-5"
            >
              <div className="text-[12px] text-muted-foreground">Local Demo Metering</div>
              <div className="mt-1 font-mono text-[24px] font-semibold text-foreground tabular-nums">
                {economics.defaultApiCredits.toLocaleString()} credits
              </div>
              <div className="mt-1 font-mono text-[12px] text-muted-foreground tabular-nums">
                {economics.rateLimitPerMin} req/min default
              </div>
            </motion.div>
          </div>
        </div>

        {/* Security & Validator Integrity Verification Block (opposing split reveal) */}
        <div id="security" className="mt-12 scroll-mt-24">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldCheck className="size-4 text-signal-text" strokeWidth={1.6} aria-hidden="true" />
              <h3 className="text-[18px] font-semibold tracking-tight text-foreground">
                Security &amp; Validator Integrity Verification
              </h3>
            </div>
            <span className="font-mono text-[12px] text-muted-foreground">
              Live in Checkpoint #2 Prototype vs. Phase 4 Mainnet R&amp;D Roadmap
            </span>
          </div>

          <div className="relative overflow-hidden border border-border bg-background">
            <CornerPlus className="top-0 left-0 -translate-x-1/2 -translate-y-1/2" />
            <CornerPlus className="top-0 right-0 translate-x-1/2 -translate-y-1/2" />
            <CornerPlus className="bottom-0 left-0 -translate-x-1/2 translate-y-1/2" />
            <CornerPlus className="right-0 bottom-0 translate-x-1/2 translate-y-1/2" />

            <div className="grid grid-cols-1 divide-y divide-border lg:grid-cols-2 lg:divide-x lg:divide-y-0">
              <motion.div
                initial={reduced ? false : { x: -20 }}
                whileInView={{ x: 0 }}
                viewport={{ once: true, amount: "some" }}
                transition={{ duration: 0.38, ease: [0.22, 1, 0.36, 1] }}
                className="min-w-0 p-6 sm:p-7"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-3.5">
                  <span className="text-[15px] font-semibold text-foreground">
                    Live in Checkpoint #2 Prototype (Verified Today)
                  </span>
                  <span className="border border-border bg-muted px-2 py-0.5 font-mono text-[11px] font-medium text-status-pass-text">
                    VERIFIED
                  </span>
                </div>
                <ul className="mt-4 space-y-3 text-[13.5px] leading-[1.6] text-muted-foreground">
                  {VERIFIED_LIVE_ITEMS.map((item) => (
                    <li key={item} className="flex items-start gap-2.5">
                      <CheckCircle2
                        className="mt-0.5 size-4 shrink-0 text-status-pass-text"
                        strokeWidth={1.6}
                        aria-hidden="true"
                      />
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
              </motion.div>

              <motion.div
                initial={reduced ? false : { x: 20 }}
                whileInView={{ x: 0 }}
                viewport={{ once: true, amount: "some" }}
                transition={{ duration: 0.38, ease: [0.22, 1, 0.36, 1] }}
                className="min-w-0 p-6 sm:p-7"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-3.5">
                  <span className="text-[15px] font-semibold text-foreground">
                    Phase 4 Mainnet R&amp;D Roadmap (Future / Not Claimed Live Yet)
                  </span>
                  <span className="border border-border bg-muted px-2 py-0.5 font-mono text-[11px] font-medium text-status-warn-text">
                    ROADMAP
                  </span>
                </div>
                <ul className="mt-4 space-y-3 text-[13.5px] leading-[1.6] text-muted-foreground">
                  {PHASE3_REMAINING_ITEMS.map((item) => (
                    <li key={item} className="flex items-start gap-2.5">
                      <Clock
                        className="mt-0.5 size-4 shrink-0 text-status-warn-text"
                        strokeWidth={1.6}
                        aria-hidden="true"
                      />
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
              </motion.div>
            </div>
          </div>
        </div>

        {/* Technical Scope & Judge FAQ Accordion with smooth height/opacity transitions */}
        <div id="faq" className="mt-12 scroll-mt-24 grid grid-cols-1 gap-8 lg:grid-cols-12">
          <div className="min-w-0 lg:col-span-4">
            <h3 className="text-[24px] leading-[1.15] font-normal tracking-[-0.03em] text-foreground/75">
              Plain-English &amp;{" "}
              <span className="font-semibold text-foreground">Judge FAQ</span>
            </h3>
            <p className="mt-3 text-[14px] leading-[1.65] text-muted-foreground">
              Clear answers on Track 1 subnet design, everyday workflows, validator anti-cheat
              guarantees, and honest Phase 3 production scope.
            </p>
          </div>

          <div className="min-w-0 divide-y divide-border border-y border-border lg:col-span-8">
            {DISCLOSURES.map((item) => {
              const isOpen = openFaqId === item.id;
              return (
                <div key={item.id} className="min-w-0">
                  <button
                    type="button"
                    onClick={() => setOpenFaqId(isOpen ? null : item.id)}
                    aria-expanded={isOpen}
                    aria-controls={`disclosure-${item.id}`}
                    className="flex w-full items-center justify-between gap-4 py-5 text-left text-[15px] font-medium text-foreground transition-colors hover:text-signal-text"
                  >
                    <span>{item.question}</span>
                    {isOpen ? (
                      <ChevronUp className="size-4 shrink-0 text-muted-foreground" strokeWidth={1.6} aria-hidden="true" />
                    ) : (
                      <ChevronDown className="size-4 shrink-0 text-muted-foreground" strokeWidth={1.6} aria-hidden="true" />
                    )}
                  </button>
                  <AnimatePresence initial={false}>
                    {isOpen && (
                      <motion.div
                        id={`disclosure-${item.id}`}
                        initial={reduced ? false : { height: 0, opacity: 0 }}
                        animate={{ height: "auto", opacity: 1 }}
                        exit={reduced ? undefined : { height: 0, opacity: 0 }}
                        transition={{ duration: 0.22, ease: [0.22, 1, 0.36, 1] }}
                        className="overflow-hidden"
                      >
                        <div className="pb-5 text-[14px] leading-[1.65] text-muted-foreground">
                          {item.answer}
                        </div>
                      </motion.div>
                    )}
                  </AnimatePresence>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </section>
  );
}
