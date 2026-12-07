"use client";

import React, { useMemo, useState } from "react";
import Link from "next/link";
import { ChevronDown, ShieldCheck, Sparkles } from "lucide-react";
import type { FeedPayload, TelemetryPayload } from "@/lib/types";

interface VectorCard {
  id: string;
  severity: "Critical" | "High" | "Medium";
  tag: string;
  title: string;
  meta: string;
  description: string;
  rotClass: string;
}

const VECTOR_CARDS: VectorCard[] = [
  {
    id: "V-01",
    severity: "Critical",
    tag: "Calldata",
    title: "Permit2 signature sweep",
    meta: "0x30f28b7a · LATAM-BR",
    description:
      "Geo-fenced off-chain permitTransferFrom signatures draining ERC-20 allowances silently.",
    rotClass: "md:-rotate-[12deg] md:translate-y-7",
  },
  {
    id: "V-02",
    severity: "Critical",
    tag: "Seaport",
    title: "Zero-consideration order",
    meta: "0xfb0f3ee1 · EU-DE",
    description:
      "Hidden Seaport fulfillBasicOrder payloads served only when residential cookies and IPs match.",
    rotClass: "md:-rotate-[6deg] md:translate-y-2",
  },
  {
    id: "V-03",
    severity: "High",
    tag: "Approval",
    title: "setApprovalForAll hijack",
    meta: "0xa22cb465 · APAC-ID",
    description:
      "Collection-wide NFT and ERC-1155 operator approvals injected after fake airdrop checks.",
    rotClass: "md:rotate-0 md:-translate-y-1",
  },
  {
    id: "V-04",
    severity: "High",
    tag: "Cloaking",
    title: "Datacenter ASN evasion",
    meta: "AS16509 decoy · 94% delta",
    description:
      "Serves harmless documentation pages to cloud security bots while attacking home ISP users.",
    rotClass: "md:rotate-[6deg] md:translate-y-2",
  },
  {
    id: "V-05",
    severity: "Medium",
    tag: "Physics",
    title: "Proxy relay RTT spoof",
    meta: "200 km/ms · geo_score",
    description:
      "Catches miners tunneling through centralized proxies via superluminal fiber round-trip checks.",
    rotClass: "md:rotate-[12deg] md:translate-y-7",
  },
];

const ROLE_CARDS = [
  {
    id: "validators",
    head: "Validators · NetUID 682",
    code: [
      "cargo run --release -- cluster \\",
      "  --port 8080 --interval 20",
      "python scripts/testnet_ops.py",
    ],
    footLeft: "CRv3 weights",
    footRight: "block 8606802",
    title: "What validators verify automatically",
    checklist: [
      "Ed25519 + NIST FIPS 204 ML-DSA-65 witness signatures",
      "Rotating canary beacon trap with zero tolerance slash",
      "Linear 1/k /24 Sybil division + 0.25x datacenter override",
      "Relativistic 200 km/ms RTT light-cone bounds",
    ],
    rightLabel: "Verified gates",
    rightBadge: "NetUID 682",
    rightSummary: "Commit-Reveal v3 reveal_round 34607588 live",
  },
  {
    id: "wallets",
    head: "Wallets & RPC · POST /v1/rpc",
    code: [
      'curl -X POST localhost:8080/v1/rpc \\',
      '  -d \'{"method":"eth_sendTransaction"}\'',
      '// -> {"error":{"code":-32000}}',
    ],
    footLeft: "JSON-RPC gate",
    footRight: "< 3 ms",
    title: "What should Wallets check via /v1/check?",
    checklist: [
      "Pre-connection origin clearance via GET /v1/check?region=APAC-ID",
      "Calldata decodedPermit2 / Seaport / approve selector screening",
      "Up-to-date GET /v1/feed verified /24 quorum threat list",
      "Deterministic 32-byte keccak256 VantageThreatRegistry commitments",
    ],
    rightLabel: "Open detections",
    rightBadge: "Block",
    rightSummary: "V-01 Permit2 off-chain sweep -> -32000",
  },
  {
    id: "extension",
    head: "Chrome MV3 · EIP-6963",
    code: [
      "inpage.js (MAIN) -> MessageChannel",
      "content.js (ISOLATED) -> background.js",
      "rejects rpc (-32000) before popup",
    ],
    footLeft: "Browser Shield",
    footRight: "extension/",
    title: "How Chrome MV3 protects every signing tab",
    checklist: [
      "MessageChannel private port immunity against postMessage spoofing",
      "Snapshot of request args eliminates async TOCTOU getter traps",
      "Sensitive query params and hash fragments stripped before egress",
      "Strict fail-closed -32000 fallback for mutating RPC methods",
    ],
    rightLabel: "Hardened bridge",
    rightBadge: "MV3",
    rightSummary: "Wraps MetaMask, Rabby, and all EIP-6963 wallets",
  },
] as const;

const COMPARE_ITEMS = [
  {
    id: "01",
    tab: "Cloaked Origins",
    title: "Catch what cloud scanners miss",
    oldLine: "Automated US-East cloud crawlers receive a clean whitepaper landing page.",
    newLine:
      "Four decentralized residential hubs witness the real Permit2 payload and block it at -32000.",
    rawText: [
      "$ curl -s https://airdrop-claim.example/",
      "<title>Protocol Governance Docs v2</title>",
      "HTTP/1.1 200 OK · AS16509 Cloud IP",
      "No malicious scripts detected.",
    ].join("\n"),
    cardTag: "Verdict",
    cardMeta: "APAC-ID + LATAM-BR",
    rows: [
      { badge: "Cloaked", name: "Permit2.permitTransferFrom", detail: "delta 94%" },
      { badge: "PQC", name: "Ed25519 + ML-DSA-65", detail: "verified" },
      { badge: "Gate", name: "JSON-RPC error -32000", detail: "blocked" },
    ],
  },
  {
    id: "02",
    tab: "Pre-Click Truth",
    title: "Stop threats before a prompt opens",
    oldLine: "Post-click simulators run only after connecting a wallet and signing.",
    newLine:
      "Origin verification and selector firewalls reject malicious providers before UI interaction.",
    rawText: [
      "wallet.connect() -> approve session",
      "eth_signTypedData_v4 -> prompt opened",
      "post-click tx simulator triggered late",
    ].join("\n"),
    cardTag: "RPC Gate",
    cardMeta: "EIP-6963",
    rows: [
      { badge: "Intercept", name: "MessageChannel MAIN/ISOLATED", detail: "< 3 ms" },
      { badge: "Strip", name: "Query & JWT redaction", detail: "active" },
      { badge: "Proof", name: "VantageThreatRegistry.sol", detail: "32B hash" },
    ],
  },
  {
    id: "03",
    tab: "Residential Quorum",
    title: "Uncensorable home-edge physics",
    oldLine: "Shared proxy vendors and VPS IPs are trivially blocklisted by drainer kits.",
    newLine:
      "200 km/ms RTT physics + 1/k /24 decay + 0.25x datacenter cap reward real home nodes.",
    rawText: [
      "miner 1..5 in datacenter cluster /24",
      "reported clean 120ms synthetic RTT",
      "weight farming undetected",
    ].join("\n"),
    cardTag: "Consensus",
    cardMeta: "NetUID 682",
    rows: [
      { badge: "Sybil", name: "Shared /24 cluster decay", detail: "1/k factor" },
      { badge: "Physics", name: "Superluminal proxy check", detail: "geo < 0.7" },
      { badge: "Chain", name: "Commit-Reveal v3", detail: "u16 65535" },
    ],
  },
] as const;

const FAQ_ITEMS = [
  {
    cat: "subnet",
    q: "Why is Vantage on Bittensor Track 1 (Build a Subnet) instead of a centralized API?",
    a: "Geo-cloaked drainer kits actively fingerprint and block cloud/datacenter scanner IPs. No centralized vendor can sustainably maintain authentic residential viewpoints across Asia, Latin America, and Europe without miners getting blocklisted or gaming self-reports. Track 1 Yuma Consensus aligns incentives for decentralized home nodes while our gateway serves sub-ms -32000 protection.",
  },
  {
    cat: "subnet",
    q: "Is raw website HTML stored on Bittensor or Ethereum?",
    a: "Never. Raw HTML snapshots and DOM caches stay off-chain in SQLite WAL for sub-millisecond reads. Subtensor stores only Metagraph participants and encrypted Commit-Reveal v3 (CRv3) weights on NetUID 682, while EVM VantageThreatRegistry.sol stores compact 32-byte keccak256 domain and evidence hashes.",
  },
  {
    cat: "security",
    q: "How do validators prevent miners from spoofing residential locations?",
    a: "Every witness probe enforces multi-anchor relativistic RTT physics (200 km/ms fiber optics speed, 1.35 meander factor) with /rtt-challenge/init + /complete, rotating secret canary traps, Ed25519 + NIST FIPS 204 ML-DSA-65 signatures, 0.25x datacenter caps, and 1/k /24 Sybil decay.",
  },
  {
    cat: "security",
    q: "What is live today in Checkpoint #2 vs what stays on the Phase 4 roadmap?",
    a: "Verified live today: Bittensor Testnet NetUID 682 CRv3 (block 8606802, reveal_round 34607588), pure-Rust vantage-rs cluster, Hybrid PQC ML-DSA-65, 200 km/ms RTT bounds, Docker UID 10001 sandbox, Solidity 24/24 fuzz tests, and 6/6 CI. Pending external gates: physical multi-region VPS hosts (Gate 3), public Vercel HTTPS (Gate 4), and Phase 4 MPC-TLSNotary / zkVM STARK proofs.",
  },
  {
    cat: "integration",
    q: "How do everyday crypto users and wallets connect to Vantage?",
    a: "Users load the unpacked MV3 Chrome extension from extension/ (supporting MetaMask, Rabby, and all EIP-6963 wallets). Wallet providers and dApp gateways query GET /v1/check, POST /v1/rpc (-32000 gate), or GET /v1/feed directly from the Rust gateway.",
  },
  {
    cat: "integration",
    q: "Is commercial billing or x402 live?",
    a: "No. live_billing_enabled is false. The prototype runs local SQLite credit metering (1,000 default credits, 60 req/min). Commercial SLA billing and x402 settlement are post-hackathon roadmap items.",
  },
] as const;

export function FindingsAndComparisonSection({
  telemetry,
  feed,
}: {
  telemetry: TelemetryPayload | null;
  feed: FeedPayload | null;
}) {
  const [selectedVectorIdx, setSelectedVectorIdx] = useState(0);
  const [selectedRoleIdx, setSelectedRoleIdx] = useState(1);
  const [cmpIdx, setCmpIdx] = useState(0);
  const [seamPct, setSeamPct] = useState(42);
  const [faqCat, setFaqCat] = useState<"all" | "subnet" | "security" | "integration">("all");

  const activeVector = VECTOR_CARDS[selectedVectorIdx];
  const activeRole = ROLE_CARDS[selectedRoleIdx];
  const activeCmp = COMPARE_ITEMS[cmpIdx];

  const livePillsRow1 = useMemo(() => {
    const base = [
      "NetUID 682 · Live CRv3",
      "block 8606802 · verified",
      "ML-DSA-65 · NIST FIPS 204",
      "UID 10001 · 20 iptables rules",
      "200 km/ms · RTT physics",
    ];
    if (feed?.items?.length) {
      return [
        ...feed.items.slice(0, 3).map((it) => `${it.domain} · ${it.targetRegion}`),
        ...base.slice(0, 3),
      ];
    }
    return base;
  }, [feed]);

  const livePillsRow2 = useMemo(() => {
    const miners = telemetry?.miners ?? [];
    if (miners.length > 0) {
      return miners.slice(0, 5).map((m) => `#${m.uid} ${m.label} · ${m.region}`);
    }
    return [
      "APAC-ID · AS7713 Telkom",
      "APAC-SG · AS9506 Singtel",
      "LATAM-BR · AS28573 Claro",
      "EU-DE · AS3320 DTAG",
      "Keccak-256 · 553x Rust",
    ];
  }, [telemetry]);

  const visibleFaq = FAQ_ITEMS.filter((item) => faqCat === "all" || item.cat === faqCat);

  function handleCmpPointerMove(e: React.PointerEvent<HTMLDivElement>) {
    if (e.buttons !== 1 && e.type === "pointermove") return;
    const rect = e.currentTarget.getBoundingClientRect();
    const next = Math.max(18, Math.min(82, ((e.clientX - rect.left) / rect.width) * 100));
    setSeamPct(next);
  }

  return (
    <>
      {/* SECTION 6: Fanned Drainer Vector Arc + Telemetry Pill Marquee (matching desktop_vp_19_y15200.png & 21) */}
      <section id="findings" className="scroll-mt-24 overflow-hidden py-24 md:py-32">
        <div className="mx-auto max-w-[1240px] px-4 text-center md:px-6">
          <p className="inline-flex items-center justify-center gap-2 text-[13px] text-text">
            <span className="size-1.5 rounded-full bg-red" />
            <span>{VECTOR_CARDS.length} cloaking vectors verified</span>
          </p>
          <h2 className="mt-4 text-[clamp(30px,4vw,50px)] leading-[1.04] font-medium tracking-[-0.03em] text-fg">
            Every cloaking trick,
            <br />
            <span className="text-white/45">one deterministic block.</span>
          </h2>

          {/* Fanned 5-Card Arc */}
          <div className="mx-auto mt-14 grid max-w-[1200px] grid-cols-1 gap-3 md:flex md:items-center md:justify-center md:gap-2">
            {VECTOR_CARDS.map((card, idx) => {
              const selected = idx === selectedVectorIdx;
              return (
                <button
                  key={card.id}
                  type="button"
                  onMouseEnter={() => setSelectedVectorIdx(idx)}
                  onClick={() => setSelectedVectorIdx(idx)}
                  aria-pressed={selected}
                  className={`flex h-[196px] w-full flex-col gap-2.5 rounded-card border bg-card-grad p-4 text-left shadow-soft transition-all duration-300 md:w-[235px] ${
                    selected
                      ? "z-10 border-white/25 md:-translate-y-2"
                      : "border-white/[.07] hover:border-white/[.15]"
                  } ${card.rotClass}`}
                >
                  <span className="flex items-center gap-1.5">
                    <span className="inline-flex h-6 items-center gap-1.5 rounded-chip bg-raised px-2 text-[12px] text-text">
                      <span
                        className={`size-1.5 rounded-full ${
                          card.severity === "Critical"
                            ? "bg-red"
                            : card.severity === "High"
                              ? "bg-yellow"
                              : "bg-muted"
                        }`}
                      />
                      {card.severity}
                    </span>
                    <span className="inline-flex h-6 items-center rounded-chip bg-raised px-2 text-[12px] text-muted">
                      {card.tag}
                    </span>
                  </span>
                  <span className="text-[15px] leading-snug text-fg">
                    <span className="font-mono text-[13px] text-dim">{card.id}</span> {card.title}
                  </span>
                  <span className="mt-auto truncate font-mono text-[12px] text-dim">
                    {card.meta}
                  </span>
                </button>
              );
            })}
          </div>

          <div className="mx-auto mt-12 max-w-[540px]">
            <div className="text-[12px] text-dim">Hover or tap a card to inspect</div>
            <p className="mt-1.5 text-[14.5px] leading-relaxed text-body">
              <strong className="font-medium text-fg">
                {activeVector.id} {activeVector.title}.
              </strong>{" "}
              <span className="text-muted">{activeVector.description}</span>
            </p>
          </div>
        </div>

        {/* 2-Row Verified Gate & Telemetry Pill Strip */}
        <div className="mx-auto mt-20 max-w-[1240px] px-4 md:px-6">
          <p className="mb-5 text-center font-mono text-[12px] text-dim">
            verified gates running on Bittensor NetUID 682
          </p>
          <div className="flex flex-wrap justify-center gap-2.5">
            {livePillsRow1.map((item) => (
              <span
                key={item}
                className="inline-flex h-9 items-center gap-2 rounded-full border border-white/[.08] bg-[#141416] px-4 font-mono text-[12.5px] text-fg shadow-soft"
              >
                <span className="size-1.5 rounded-full bg-green" />
                {item}
              </span>
            ))}
          </div>
          <div className="mt-2.5 flex flex-wrap justify-center gap-2.5">
            {livePillsRow2.map((item) => (
              <span
                key={item}
                className="inline-flex h-9 items-center gap-2 rounded-full border border-white/[.07] bg-[#121214] px-4 font-mono text-[12px] text-muted"
              >
                <span className="size-1.5 rounded-full bg-white/45" />
                {item}
              </span>
            ))}
          </div>
        </div>
      </section>

      {/* SECTION 7: Operator & Integrator Focus Deck (matching desktop_vp_23_y18400.png) */}
      <section className="relative mx-auto max-w-[1240px] px-4 py-20 md:px-6 md:py-28">
        <div className="grid gap-4 md:grid-cols-2 md:items-end md:gap-8">
          <h2 className="text-[clamp(30px,4vw,52px)] leading-[1.04] font-medium tracking-[-0.03em] text-fg">
            Integrate the endpoint,
            <br />
            <span className="text-white/45">not a heavy SDK.</span>
          </h2>
          <p className="max-w-[460px] text-[14.5px] leading-relaxed text-muted md:justify-self-end">
            Pick an integration surface and Vantage enforces pre-click security: miner scoring,
            JSON-RPC -32000 gateway calls, or zero-config MV3 browser shields.
          </p>
        </div>

        {/* 3 Stepped Focus Cards */}
        <div className="mt-10 grid grid-cols-1 gap-4 lg:grid-cols-3">
          {ROLE_CARDS.map((card, idx) => {
            const active = idx === selectedRoleIdx;
            return (
              <button
                key={card.id}
                type="button"
                onClick={() => setSelectedRoleIdx(idx)}
                aria-pressed={active}
                className={`rounded-card border bg-card-grad p-3 text-left transition-all duration-300 ${
                  active
                    ? "border-white/20 shadow-float lg:-translate-y-2"
                    : "border-white/[.07] opacity-75 hover:opacity-100"
                }`}
              >
                <div className="flex items-center justify-between px-2.5 pt-1 pb-2.5">
                  <span className="inline-flex items-center gap-2 font-mono text-[12px] text-fg">
                    <span className={`size-1.5 rounded-full ${active ? "bg-green" : "bg-white/60"}`} />
                    {card.head}
                  </span>
                </div>
                <div className="rounded-inner border border-white/[.06] bg-[#0b0b0d] p-3.5 font-mono text-[11.5px] leading-[1.8] text-body">
                  {card.code.map((line, i) => (
                    <div key={i} className="truncate">
                      {line}
                    </div>
                  ))}
                </div>
                <div className="flex items-center justify-between px-2.5 pt-2.5 pb-1 font-mono text-[11px] text-dim">
                  <span>{card.footLeft}</span>
                  <span>{card.footRight}</span>
                </div>
              </button>
            );
          })}
        </div>

        {/* Interactive Bottom Integration Prompt Box */}
        <div className="mx-auto mt-6 max-w-[780px] rounded-card border border-white/[.08] bg-card-grad p-5 shadow-float sm:p-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h3 className="text-[19px] font-medium tracking-[-0.015em] text-fg sm:text-[22px]">
              {activeRole.title}
            </h3>
            <div className="flex flex-wrap gap-1.5">
              {ROLE_CARDS.map((role, idx) => {
                const active = idx === selectedRoleIdx;
                return (
                  <button
                    key={role.id}
                    type="button"
                    onClick={() => setSelectedRoleIdx(idx)}
                    className={`inline-flex h-8 items-center gap-1.5 rounded-full px-3.5 text-[12.5px] transition-colors ${
                      active
                        ? "bg-primary font-medium text-primary-fg"
                        : "bg-raised text-muted hover:text-fg"
                    }`}
                  >
                    {active && <Sparkles className="size-3.5" aria-hidden="true" />}
                    <span>
                      {role.id === "validators"
                        ? "Validators"
                        : role.id === "wallets"
                          ? "Wallets & RPC"
                          : "MV3 Guard"}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="mt-5 grid grid-cols-1 gap-5 border-t border-white/[.07] pt-4 md:grid-cols-2">
            <div>
              <div className="text-[12px] font-medium text-dim">Checks enforced</div>
              <ul className="mt-2 space-y-1.5 text-[13px] text-body">
                {activeRole.checklist.map((line) => (
                  <li key={line} className="flex items-start gap-2">
                    <span className="mt-[7px] size-1 shrink-0 rounded-full bg-dim" />
                    <span>{line}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div>
              <div className="text-[12px] font-medium text-dim">{activeRole.rightLabel}</div>
              <div className="mt-2 flex items-center gap-2.5 rounded-tile border border-white/[.08] bg-inset p-3 text-[13px] text-fg">
                <span className="rounded-chip border border-red/35 bg-[#2a1719] px-2 py-0.5 font-mono text-[11px] text-red">
                  {activeRole.rightBadge}
                </span>
                <span className="truncate">{activeRole.rightSummary}</span>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* SECTION 8: Glowing Scanner Seam Comparison (matching desktop_vp_25_y20000.png & 27) */}
      <section className="mx-auto max-w-[1240px] px-4 py-20 md:px-6 md:py-28">
        <h2 className="text-[clamp(36px,5.8vw,84px)] leading-[0.95] font-light tracking-[-0.045em] text-fg">
          Cloud scanners see decoys.
          <br />
          <span className="text-white/45">Vantage sees the trap.</span>
        </h2>

        <div className="mt-10 grid grid-cols-1 items-center gap-8 lg:grid-cols-12">
          {/* Left Scenario Switcher */}
          <div className="space-y-4 lg:col-span-5">
            <div className="flex items-center gap-2 font-mono text-[12px]">
              {COMPARE_ITEMS.map((item, idx) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setCmpIdx(idx)}
                  className={`rounded-full border px-3 py-1 transition-colors ${
                    idx === cmpIdx
                      ? "border-white/25 bg-raised text-fg"
                      : "border-white/[.07] text-dim hover:text-fg"
                  }`}
                >
                  {item.id}
                </button>
              ))}
              <span className="ml-2 text-dim">/ 03</span>
            </div>

            <h3 className="text-[22px] font-medium tracking-[-0.015em] text-fg lg:text-[26px]">
              {activeCmp.title}
            </h3>

            <p className="flex items-start gap-2.5 text-[14.5px] leading-snug text-dim">
              <span className="mt-1.5 size-2.5 shrink-0 rounded-full border border-white/25" />
              <span>{activeCmp.oldLine}</span>
            </p>
            <p className="flex items-start gap-2.5 text-[15.5px] leading-snug text-fg">
              <span className="mt-1.5 grid size-3 shrink-0 place-items-center rounded-full border border-white/45">
                <span className="size-1.5 rounded-full bg-fg" />
              </span>
              <span>{activeCmp.newLine}</span>
            </p>
          </div>

          {/* Right Interactive .lp-cmp-world Wiper */}
          <div className="lg:col-span-7">
            <div
              onPointerDown={handleCmpPointerMove}
              onPointerMove={handleCmpPointerMove}
              className="lp-cmp-world h-[300px] cursor-ew-resize select-none"
              title="Drag horizontally to compare decoy log vs structured Vantage verdict"
            >
              {/* Left Background Raw CLI Log */}
              <div className="lp-cmp-raw absolute inset-0 p-6 sm:p-7">
                {activeCmp.rawText}
              </div>

              {/* Right Masked Structured Verdict Card */}
              <div
                className="lp-cmp-read absolute inset-y-2.5 right-2.5 flex flex-col justify-center overflow-hidden p-5"
                style={{ left: `${Math.max(24, seamPct)}%` }}
              >
                <div className="mb-3 flex items-center justify-between text-[13px] text-fg">
                  <span className="inline-flex items-center gap-2">
                    <span className="size-1.5 rounded-full bg-white" />
                    {activeCmp.cardTag}
                  </span>
                  <span className="font-mono text-[11.5px] text-dim">{activeCmp.cardMeta}</span>
                </div>
                <div className="space-y-1.5 rounded-inner border border-white/[.07] bg-inner-grad p-3">
                  {activeCmp.rows.map((r) => (
                    <div
                      key={r.name}
                      className="flex items-center justify-between gap-2 py-1 font-mono text-[12px]"
                    >
                      <span className="rounded-[5px] border border-green/35 bg-green/[.08] px-2 py-0.5 text-[10.5px] text-green">
                        {r.badge}
                      </span>
                      <span className="min-w-0 flex-1 truncate text-fg">{r.name}</span>
                      <span className="text-dim">{r.detail}</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Glowing Vertical Scanner Beam Seam */}
              <div
                aria-hidden="true"
                className="lp-cmp-seam"
                style={{ left: `${Math.max(24, seamPct)}%` }}
              />
            </div>
          </div>
        </div>
      </section>

      {/* SECTION 9: Categorized FAQ & Disclosures (matching desktop_vp_30_y24000.png) */}
      <section id="faq" className="mx-auto max-w-[1240px] scroll-mt-24 px-4 pb-24 md:px-6 md:pb-32">
        <div className="grid gap-5 md:grid-cols-2 md:items-end md:gap-10">
          <div>
            <p className="mb-5 inline-flex items-center gap-2 rounded-full border border-white/[.08] bg-white/[.04] px-3 py-1 text-[12px] text-muted">
              <span className="size-1.5 rounded-full bg-white/60" />
              <span>FAQ</span>
            </p>
            <h2 className="max-w-[560px] text-[clamp(30px,3.4vw,46px)] leading-[1.12] font-normal tracking-[-0.025em] text-fg">
              Answers to the questions judges ask most.
            </h2>
          </div>
          <p className="max-w-[400px] text-[15px] leading-relaxed text-muted md:justify-self-end">
            How Vantage scores regional miners, proves probe origin physics, and enforces pre-sign
            RPC blocks.
          </p>
        </div>

        <div className="mt-10 grid gap-3 md:mt-14 md:grid-cols-[260px_minmax(0,1fr)] md:grid-rows-[auto_1fr] md:gap-4">
          {/* Category Filter Stack */}
          <fieldset className="grid grid-cols-2 gap-1 rounded-[16px] border border-white/[.07] bg-[#0e0e10] p-1.5 md:flex md:flex-col">
            <legend className="sr-only">Filter questions</legend>
            {[
              { id: "all", label: "All questions" },
              { id: "subnet", label: "Subnet & Chain" },
              { id: "security", label: "Security & PQC" },
              { id: "integration", label: "Integration" },
            ].map((cat) => (
              <label
                key={cat.id}
                className="flex h-10 cursor-pointer items-center justify-center rounded-[11px] px-3 text-[13.5px] text-muted transition-colors hover:text-fg has-[:checked]:bg-gradient-to-b has-[:checked]:from-white/[.09] has-[:checked]:to-white/[.04] has-[:checked]:text-fg has-[:checked]:shadow-[inset_0_1px_0_rgba(255,255,255,.08)]"
              >
                <input
                  type="radio"
                  className="sr-only"
                  name="faq-cat"
                  value={cat.id}
                  checked={faqCat === cat.id}
                  onChange={() => setFaqCat(cat.id as typeof faqCat)}
                />
                {cat.label}
              </label>
            ))}
          </fieldset>

          {/* Expandable Questions */}
          <div className="space-y-2.5 md:col-start-2 md:row-span-2 md:row-start-1">
            {visibleFaq.map((item) => (
              <details
                key={item.q}
                className="group rounded-[16px] border border-white/[.07] bg-gradient-to-b from-[#151517] to-[#0f0f11] px-5 transition-colors hover:border-white/[.12] open:border-white/[.12] md:px-6 [&amp;_summary::-webkit-details-marker]:hidden"
              >
                <summary className="flex min-h-[62px] cursor-pointer list-none items-center justify-between gap-6 py-3 text-[15px] text-fg md:text-[16px]">
                  <span>{item.q}</span>
                  <span className="grid size-8 flex-none place-items-center rounded-full border border-white/[.1] bg-white/[.03] text-muted transition-transform duration-300 group-open:rotate-180">
                    <ChevronDown className="size-3.5" aria-hidden="true" />
                  </span>
                </summary>
                <p className="max-w-[640px] pb-5 text-[14px] leading-relaxed text-muted">{item.a}</p>
              </details>
            ))}
          </div>

          {/* Left Bottom Deep Reference Box */}
          <div className="rounded-[16px] border border-white/[.07] bg-[#0e0e10] p-5 md:col-start-1 md:row-start-2 md:self-end">
            <p className="flex items-center gap-2 text-[17px] text-fg">
              <ShieldCheck className="size-4 text-green" aria-hidden="true" />
              Need protocol specs?
            </p>
            <p className="mt-2 text-[13.5px] leading-relaxed text-muted">
              Read the Rust benchmark, Yuma CRv3 math, and Foundry commitment reference.
            </p>
            <Link
              href="/architecture"
              className="mt-4 inline-flex items-center gap-1.5 text-[13.5px] text-fg no-underline transition-colors hover:text-white"
            >
              <span>Read Architecture Docs</span>
              <span aria-hidden="true">-&gt;</span>
            </Link>
          </div>
        </div>
      </section>
    </>
  );
}
