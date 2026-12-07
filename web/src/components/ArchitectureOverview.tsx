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
import { Reveal } from "@/components/motion/SmoothScroll";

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
      "Handles Bittensor v11 subtensor and metagraph RPC, Commit-Reveal v3 (CRv3) weight submission on NetUID 682, and BaseValidator state persistence without blocking the Rust HTTP hot path.",
  },
  {
    tag: "Browser Sandbox",
    title: "Playwright Read-Only Prober",
    description:
      "Runs isolated headless Chromium under UID 10001 with 14 IPv4 and 6 IPv6 DROP rules, a read-only EIP-6963 sentinel (0x000...dEaD), and Permit2 / Seaport calldata extraction.",
  },
];

const VERIFIED_LIVE_ITEMS = [
  "Hybrid PQC Signatures (Ed25519 + NIST FIPS 204 ML-DSA-65 via pure-Rust fips204) on egress witness health/attestations and VantageProbeSynapse.",
  "PBQC-Inspired Multi-Anchor Relativistic RTT Bounding (200 km/ms fiber speed, 1.35 meander factor, 45 ms jitter) with 2-step /rtt-challenge/init + /complete gating geo_score below 0.70 on superluminal or proxy-relay violations.",
  "zkTLS-Ready Commitments: TLS peer-cert SHA-256 capture (reqwest::tls::TlsInfo), 4-leaf domain-separated Transcript Merkle (tls, http, dom, context), and Blinded Epoch Prefix Nullifier.",
  "Live Bittensor Testnet NetUID 682 CRv3 (block 8606802, extrinsic 8606802-0006, reveal_round 34607588) + Hardened Docker Playwright UID 10001 Sandbox + 6/6 CI green.",
];

const PHASE4_ROADMAP_ITEMS = [
  "Selective MPC-TLSNotary (tlsn) escalation for disputed high-value cloaking verdicts (Phase 4 Mainnet R&D, not claimed live today).",
  "zkVM STARK proofs (SP1 / RISC Zero) + Noir /24 set-membership proofs for verifiable off-chain consensus.",
  "Permissionless ZK VantageThreatRegistryV2.sol on-chain verifier contract removing trusted relayer assumptions.",
  "Hardware TEE enclaves, long-term QPV research bounds, plus external physical multi-region VPS witness ring and public HTTPS dashboard deployment.",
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
      "No raw website HTML or heavy scan payloads are stored on-chain. Raw HTML snapshots, DOM diff caches, and rate metering remain off-chain in local SQLite WAL storage for sub-millisecond reads. Bittensor Subtensor stores the Metagraph participant directory and Commit-Reveal v3 (CRv3) encrypted validator weights (0..65535) on NetUID 682, and Yuma Consensus distributes TAO and dTAO emissions to honest miners and validators. Optional VantageThreatRegistry.sol contracts anchor only compact 32-byte domain and evidence hashes on EVM.",
  },
  {
    id: "testnet-readiness",
    question:
      "What is live on Bittensor Testnet today, and what remains on the Phase 4 Mainnet roadmap?",
    answer:
      "NetUID 682 on Bittensor Testnet is live with verified CRv3 weight submission (block 8606802, extrinsic 8606802-0006, reveal_round 34607588), alongside the pure-Rust vantage-rs cluster, Hybrid PQC ML-DSA-65 attestations, 200 km/ms relativistic RTT bounding, hardened Docker UID 10001 Playwright sandbox, Solidity fuzz/invariant tests, and 6/6 CI. Pending items are external physical multi-region VPS witness provisioning (Gate 3), public HTTPS Vercel deployment (Gate 4), and Phase 4 Mainnet R&D (MPC-TLSNotary, zkVM STARK proofs, permissionless ZK registry).",
  },
  {
    id: "anti-cheat",
    question:
      "How do we know validators and miners are valid and cannot spoof locations or cheat?",
    answer:
      "Every miner response faces strict deterministic checks: missing sr25519/HMAC or ML-DSA-65 signatures, failed rotating secret canary traps, or relativistic fiber RTT violations (200 km/ms) trigger an immediate 0.000000 Hard Gate slash. Validators independently re-parse raw evidence_html instead of trusting miner self-reports, cap datacenter/cloud ASNs at 0.25x compared to 1.0x residential nodes, apply 1/k Sybil decay inside shared /24 IP clusters, enforce an 800 ms latency floor, and use CRv3 timelocks to prevent weight copying.",
  },
  {
    id: "billing",
    question: "Is commercial billing or Stripe / x402 settlement live?",
    answer:
      "No. live_billing_enabled is false. The hackathon prototype runs local SQLite credit metering (demo_metering_not_billing, 1,000 default credits, 60 req/min). Commercial SLA tiers, x402 pay-as-you-go settlement, and automated 50/30/20 surplus policy execution are post-hackathon roadmap items.",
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
    <div id="architecture" className={embedded ? "space-y-10" : "space-y-10 pb-16"}>
      <div id="pipeline" className="scroll-mt-24">
        <PipelineGraph />
      </div>

      {/* 3 Runtime Layer Cards */}
      <Reveal>
        <div id="runtime" className="grid scroll-mt-24 grid-cols-1 gap-4 md:grid-cols-3">
          {RUNTIME_LAYERS.map((layer) => (
            <div
              key={layer.title}
              className="min-w-0 rounded-card border border-white/[.08] bg-card-grad p-5 shadow-soft"
            >
              <div className="font-mono text-[12px] font-medium text-green">{layer.tag}</div>
              <h2 className="mt-2 text-[17px] font-medium tracking-[-0.015em] text-fg">
                {layer.title}
              </h2>
              <p className="mt-2.5 text-[13.5px] leading-relaxed text-muted">{layer.description}</p>
            </div>
          ))}
        </div>
      </Reveal>

      {/* Incentive Math + Solidity Registry */}
      <Reveal>
        <div id="math-registry" className="grid scroll-mt-24 grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="min-w-0 rounded-card border border-white/[.08] bg-card-grad p-5 shadow-soft sm:p-6">
          <h2 className="text-[17px] font-medium tracking-tight text-fg">
            Hard Gate and 5-Factor Yuma Formula
          </h2>
          <p className="mt-2 text-[13.5px] leading-relaxed text-muted">
            Miners failing signature binding, rotating canary beacons,{" "}
            <code className="font-mono text-[12px] text-fg">geo_score &gt;= 0.70</code>, or
            relativistic RTT bounds receive 0.000000 immediately.
          </p>
          <pre className="mt-4 max-w-full overflow-x-auto rounded-inner border border-white/[.07] bg-[#0b0b0d] p-4 font-mono text-[12px] leading-relaxed text-body">
            <code>{`S_i = (
  0.35 * correctness
+ 0.25 * geo_score
+ 0.20 * (0.60 * consensus_score + 0.40 * discovery_novelty)
+ 0.10 * evidence_quality
+ 0.10 * speed_score   // L_floor = 800ms
) * tier_multiplier    // 1.0x Residential | 0.25x Datacenter
  * sybil_factor       // 1/k inside shared /24 cluster`}</code>
          </pre>
        </div>

        <div className="min-w-0 rounded-card border border-white/[.08] bg-card-grad p-5 shadow-soft sm:p-6">
          <h2 className="text-[17px] font-medium tracking-tight text-fg">
            VantageThreatRegistry.sol O(1) Interface
          </h2>
          <p className="mt-2 text-[13.5px] leading-relaxed text-muted">
            Corroborated /24 detections commit deterministic 32-byte report IDs and expose a
            compact 4-tuple read interface for wallets and relayers.
          </p>
          <pre className="mt-4 max-w-full overflow-x-auto rounded-inner border border-white/[.07] bg-[#0b0b0d] p-4 font-mono text-[12px] leading-relaxed text-body">
            <code>{`struct ThreatReport {
  bytes32 domainHash;       // keccak256(normalizedOrigin)
  bytes32 evidenceHash;     // sha256(url + region + domHashes)
  uint16  cloakingDeltaBps; // basis points (0..10_000)
  uint40  timestamp;        // block timestamp anchored
  address attester;         // authorized validator/relayer
  bool    revoked;          // false-positive delisting guard
  string  targetRegion;     // e.g. "APAC-ID" / "LATAM-BR"
}
function isDomainFlagged(bytes32 domainHash)
  external view
  returns (bool flagged, bytes32 latestReportId, uint16 cloakingDeltaBps, uint40 timestamp);`}</code>
          </pre>
        </div>
        </div>
      </Reveal>

      {/* Model A Unit Economics */}
      <Reveal>
        <div
          id="economics"
          className="scroll-mt-24 overflow-hidden rounded-card border border-white/[.08] bg-card-grad shadow-soft"
        >
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[.07] px-5 py-4">
          <h2 className="text-[16px] font-medium tracking-tight text-fg">
            Model A Unit Economics Reference (GET /v1/economics)
          </h2>
          <span className="font-mono text-[12px] text-dim">
            live_billing_enabled: {String(economics.liveBillingEnabled)} ·{" "}
            {economics.billingStatus}
          </span>
        </div>

        <div className="grid grid-cols-1 divide-y divide-white/[.07] sm:grid-cols-2 lg:grid-cols-4 lg:divide-x lg:divide-y-0">
          <div className="min-w-0 p-5">
            <div className="text-[12px] text-dim">Fixed Gateway Ops</div>
            <div className="mt-1 font-mono text-[22px] font-semibold text-fg tabular-nums">
              ${economics.fixedOpsUsdMo.toLocaleString()}/mo
            </div>
            <div className="mt-1 text-[12px] text-muted">Paid first before surplus split</div>
          </div>

          <div className="min-w-0 p-5">
            <div className="text-[12px] text-dim">Model A Break-Even MRR</div>
            <div className="mt-1 font-mono text-[22px] font-semibold text-fg tabular-nums">
              ${economics.netSurplusBepMrrUsd.toLocaleString()}/mo
            </div>
            <div className="mt-1 font-mono text-[12px] text-muted tabular-nums">
              {economics.bepScansMo.toLocaleString()} scans/mo
            </div>
          </div>

          <div className="min-w-0 p-5">
            <div className="text-[12px] text-dim">Net Surplus Split</div>
            <div className="mt-1 font-mono text-[22px] font-semibold text-green tabular-nums">
              {Math.round(economics.revenueSplit.buybackLockDtaoAlpha * 100)}/
              {Math.round(economics.revenueSplit.activePoolBonus * 100)}/
              {Math.round(economics.revenueSplit.protocolTreasury * 100)}
            </div>
            <div className="mt-1 text-[12px] text-muted">dTAO lock / active bonus / treasury</div>
          </div>

          <div className="min-w-0 p-5">
            <div className="text-[12px] text-dim">Local Demo Metering</div>
            <div className="mt-1 font-mono text-[22px] font-semibold text-fg tabular-nums">
              {economics.defaultApiCredits.toLocaleString()} credits
            </div>
            <div className="mt-1 font-mono text-[12px] text-muted tabular-nums">
              {economics.rateLimitPerMin} req/min default
            </div>
          </div>
        </div>
        </div>
      </Reveal>

      {/* Checkpoint #2 vs Phase 4 Integrity Matrix */}
      <Reveal>
        <div id="security" className="scroll-mt-24">
        <div className="mb-4 flex items-center gap-2">
          <ShieldCheck className="size-4 text-green" aria-hidden="true" />
          <h2 className="text-[18px] font-medium tracking-tight text-fg">
            Live in Checkpoint #2 Prototype vs. Phase 4 Mainnet R&amp;D Roadmap
          </h2>
        </div>

        <div className="overflow-hidden rounded-card border border-white/[.08] bg-card-grad shadow-soft">
          <div className="grid grid-cols-1 divide-y divide-white/[.07] lg:grid-cols-2 lg:divide-x lg:divide-y-0">
            <div className="min-w-0 p-6">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[.07] pb-3.5">
                <span className="text-[15px] font-medium text-fg">
                  Live in Checkpoint #2 Prototype (Verified Today)
                </span>
                <span className="rounded-chip border border-green/35 bg-[#16261c] px-2 py-0.5 font-mono text-[11px] font-medium text-green">
                  VERIFIED
                </span>
              </div>
              <ul className="mt-4 space-y-3 text-[13.5px] leading-relaxed text-body">
                {VERIFIED_LIVE_ITEMS.map((item) => (
                  <li key={item} className="flex items-start gap-2.5">
                    <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-green" aria-hidden="true" />
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="min-w-0 p-6">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[.07] pb-3.5">
                <span className="text-[15px] font-medium text-fg">
                  Phase 4 Mainnet R&amp;D Roadmap (Not Claimed Live Yet)
                </span>
                <span className="rounded-chip border border-yellow/35 bg-yellow/[.08] px-2 py-0.5 font-mono text-[11px] font-medium text-yellow">
                  ROADMAP
                </span>
              </div>
              <ul className="mt-4 space-y-3 text-[13.5px] leading-relaxed text-muted">
                {PHASE4_ROADMAP_ITEMS.map((item) => (
                  <li key={item} className="flex items-start gap-2.5">
                    <Clock className="mt-0.5 size-4 shrink-0 text-yellow" aria-hidden="true" />
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
        </div>
      </Reveal>

      {/* FAQ Accordion */}
      <Reveal>
        <div id="faq" className="scroll-mt-24 space-y-3">
        <h2 className="text-[22px] font-medium tracking-[-0.02em] text-fg">
          Protocol &amp; Evaluator FAQ
        </h2>
        <div className="space-y-2.5">
          {DISCLOSURES.map((item) => {
            const isOpen = openFaqId === item.id;
            return (
              <div
                key={item.id}
                className="min-w-0 rounded-[16px] border border-white/[.07] bg-gradient-to-b from-[#151517] to-[#0f0f11] px-5 transition-colors hover:border-white/[.12]"
              >
                <button
                  type="button"
                  onClick={() => setOpenFaqId(isOpen ? null : item.id)}
                  aria-expanded={isOpen}
                  aria-controls={`disclosure-${item.id}`}
                  className="flex w-full items-center justify-between gap-4 py-4 text-left text-[15px] text-fg transition-colors hover:text-white"
                >
                  <span>{item.question}</span>
                  <span className="grid size-8 flex-none place-items-center rounded-full border border-white/[.1] bg-white/[.03] text-muted">
                    {isOpen ? (
                      <ChevronUp className="size-3.5" aria-hidden="true" />
                    ) : (
                      <ChevronDown className="size-3.5" aria-hidden="true" />
                    )}
                  </span>
                </button>
                <AnimatePresence initial={false}>
                  {isOpen && (
                    <motion.div
                      id={`disclosure-${item.id}`}
                      initial={reduced ? false : { height: 0, opacity: 0 }}
                      animate={{ height: "auto", opacity: 1 }}
                      exit={reduced ? undefined : { height: 0, opacity: 0 }}
                      transition={{ duration: 0.2, ease: [0.22, 1, 0.36, 1] }}
                      className="overflow-hidden"
                    >
                      <div className="pb-4 text-[14px] leading-relaxed text-muted">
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
      </Reveal>
    </div>
  );
}
