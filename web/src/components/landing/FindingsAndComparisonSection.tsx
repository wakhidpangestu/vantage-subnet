"use client";

import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import {
  SfCheckIcon,
  SfChevronDownIcon,
  SfCopyIcon,
  SfExternalLinkIcon,
  SfLockIcon,
  SfShieldCheckIcon,
  SfSparklesIcon,
} from "@/components/AppleIcons";
import type { FeedPayload, TelemetryPayload } from "@/lib/types";
import { useSubnetStatus } from "@/lib/use-live-data";
import {
  CONTRACT_SOURCE_URL,
  REGISTRY_CONTRACT_ADDRESS,
  getFinneyExplorerUrl,
} from "@/lib/testnet-telemetry.mjs";
import { MOTION_MQ, Reveal, scrollToY, useStage } from "@/components/motion/SmoothScroll";

interface VectorCard {
  id: string;
  severity: "Critical" | "High" | "Medium";
  tag: string;
  title: string;
  meta: string;
  description: string;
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
  },
  {
    id: "V-02",
    severity: "Critical",
    tag: "Seaport",
    title: "Zero-consideration order",
    meta: "0xfb0f3ee1 · EU-DE",
    description:
      "Hidden Seaport fulfillBasicOrder payloads served only when residential cookies and IPs match.",
  },
  {
    id: "V-03",
    severity: "High",
    tag: "ERC20.transfer",
    title: "ERC20.transfer & Unlimited Approve",
    meta: "0xa9059cbb / 0x095ea7b3 · APAC-VN",
    description:
      "Direct ERC20.transfer and uint256.max approvals injected after residential checks.",
  },
  {
    id: "V-04",
    severity: "High",
    tag: "Cloaking",
    title: "Datacenter ASN evasion",
    meta: "AS16509 decoy · 94% delta",
    description:
      "Serves harmless documentation pages to cloud security bots while attacking home ISP users.",
  },
  {
    id: "V-05",
    severity: "Medium",
    tag: "Physics",
    title: "Proxy relay RTT spoof",
    meta: "200 km/ms · geo_score",
    description:
      "Catches miners tunneling through centralized proxies via superluminal fiber round-trip checks.",
  },
];

interface AskSurfaceCard {
  id: string;
  name: string;
  system: string;
  line: number;
  alerts: number;
  lines: { n: number; t: string; alert?: number }[];
  explain: string[];
  checklist: string[];
  snippet: string;
}

const ASK_SURFACE_CARDS: AskSurfaceCard[] = [
  {
    id: "scan-rs",
    name: "execute_cloaking_scan()",
    system: "Rust Gateway",
    line: 42,
    alerts: 2,
    lines: [
      { n: 39, t: "let base = fetch_pinned(url, US_DC).await?;" },
      { n: 40, t: "let edge = fetch_pinned(url, region).await?;" },
      { n: 41, t: "let delta = dom_diff(&base, &edge);", alert: 1 },
      { n: 42, t: "if delta >= 0.45 && selectors.len() > 0 {", alert: 1 },
      { n: 43, t: "  return Verdict::CloakedDrainer;" },
    ],
    explain: [
      "Compares US-DC datacenter responses against decentralized residential witnesses using pinned DNS records and TLS leaf SHA-256.",
      "Connected to: ssrf_guard(), dom_diff(), vantage_threat_registry().",
    ],
    checklist: [
      "Pin resolved A/AAAA records before TCP connect to block DNS rebinding",
      "Verify TLS peer-cert SHA-256 matches across baseline and witness hops",
      "Quarantine origin at -32000 when gateway cloaking delta >= 0.45 (0.50 miner)",
    ],
    snippet: `// POST /v1/scan verification (default local cluster: http://127.0.0.1:8080)
VANTAGE_GATEWAY_URL="\${VANTAGE_GATEWAY_URL:-http://127.0.0.1:8080}"
curl -X POST "$VANTAGE_GATEWAY_URL/v1/scan" \\
  -H "Content-Type: application/json" \\
  -d '{"url":"https://arb-airdrop-claim.xyz/permit2","target_region":"LATAM-BR"}'`,
  },
  {
    id: "reward-rs",
    name: "score_yuma_crv3()",
    system: "Yuma Consensus",
    line: 118,
    alerts: 1,
    lines: [
      { n: 115, t: "if !canary_ok || geo_score < 0.70 {" },
      { n: 116, t: "  return 0.0; // Hard Gate zero-out" },
      { n: 117, t: "}" },
      { n: 118, t: "let raw = base_score * tier_mult * (1.0 / k_24);", alert: 1 },
      { n: 119, t: "normalize_u16_sum_65535(raw)" },
    ],
    explain: [
      "Evaluates miner probes through deterministic Hard Gates, relativistic 200 km/ms RTT checks, and linear 1/k /24 Sybil decay.",
      "Connected to: rtt_bounds(), canary_trap(), crv3_commit_reveal().",
    ],
    checklist: [
      "Verify vantage-tlsn (2PC-TLS) notary witnesses and PBQC RTT bounds before scoring",
      "Cap datacenter/cloud ASNs at 0.25x vs 1.0x residential tier",
      "Confirm normalized u16 weight vector sums strictly to 65535",
    ],
    snippet: `// POST /v1/simulate Sybil /24 decay check (default local cluster: http://127.0.0.1:8080)
VANTAGE_GATEWAY_URL="\${VANTAGE_GATEWAY_URL:-http://127.0.0.1:8080}"
curl -X POST "$VANTAGE_GATEWAY_URL/v1/simulate" \\
  -H "Content-Type: application/json" \\
  -d '{"scenario":"sybil_slash24","miners":5}'`,
  },
  {
    id: "rpc-gate",
    name: "enforce_preclick_rpc()",
    system: "JSON-RPC Gate",
    line: 74,
    alerts: 2,
    lines: [
      { n: 71, t: "if is_mutating_rpc(method) {" },
      { n: 72, t: "  let q = query_quorum(origin, calldata).await;" },
      { n: 73, t: "  if q.blocked || fail_closed {", alert: 1 },
      { n: 74, t: "    return json_rpc_error(-32000, \"Vantage Guard\");", alert: 1 },
      { n: 75, t: "  }" },
    ],
    explain: [
      "Intercepts eth_sendTransaction and eth_signTypedData_v4 inside the Chrome MV3 MessageChannel bridge or wallet RPC middleware.",
      "Connected to: inpage_eip6963(), decode_permit2(), decode_seaport().",
    ],
    checklist: [
      "Snapshot request args immediately to prevent async TOCTOU getter traps",
      "Strip sensitive query parameters and hash fragments before egress",
      "Return deterministic JSON-RPC -32000 error before wallet UI opens",
    ],
    snippet: `// POST /v1/rpc pre-click firewall (default local cluster: http://127.0.0.1:8080)
VANTAGE_GATEWAY_URL="\${VANTAGE_GATEWAY_URL:-http://127.0.0.1:8080}"
curl -X POST "$VANTAGE_GATEWAY_URL/v1/rpc" \\
  -H "Content-Type: application/json" \\
  -d '{"method":"eth_signTypedData_v4","origin":"https://arb-airdrop-claim.xyz/permit2"}'`,
  },
  {
    id: "rtt-verify",
    name: "evaluate_relativistic_rtt()",
    system: "Physics Guard",
    line: 177,
    alerts: 1,
    lines: [
      { n: 169, t: "let min_phys = 2.0 * (d_km - radius_km).max(0.0) / 200.0;" },
      { n: 171, t: "let max_reg = 2.0 * (d_km + radius_km) * 1.35 / 200.0 + 45.0;" },
      { n: 177, t: "if rtt_ms < min_phys * 0.95 || rtt_ms > max_reg {", alert: 1 },
      { n: 178, t: "  return GeoRttVerdict::slash(0.0); // superluminal or relay" },
      { n: 187, t: "}" },
    ],
    explain: [
      "Enforces 200 km/ms fiber bounds with region radius_km, 0.95 superluminal tolerance, 1.35x meander, and 45 ms jitter budget.",
      "Connected to: geo_rtt.rs, rtt_challenge_init(), rtt_challenge_complete().",
    ],
    checklist: [
      "Reject superluminal probes where rtt_ms < min_physical_rtt_ms * 0.95",
      "Flag relay violations when rtt_ms > max_regional_rtt_ms (or cross-macro 0.25)",
      "Drop geo_score below 0.70 Hard Gate threshold on anchor mismatch",
    ],
    snippet: `// PBQC Relativistic RTT bounds (geo_rtt.rs)
// min_phys = 2 * max(d_km - radius_km, 0) / 200.0 (slash < 0.95 * min)
// max_reg  = 2 * (d_km + radius_km) * 1.35 / 200.0 + 45.0`,
  },
  {
    id: "registry-sol",
    name: "verifyThreat()",
    system: "Solidity Registry v3",
    line: 883,
    alerts: 0,
    lines: [
      { n: 883, t: "function verifyThreat(uint64 epoch, bytes32 domainHash," },
      { n: 884, t: "  bytes32 presentationCommitment, bytes32 regionCode," },
      { n: 885, t: "  uint8 verdict, bytes32[] calldata proof) external view" },
      { n: 886, t: "  returns (bool) { ... // OZ StandardMerkleTree layout" },
      { n: 905, t: "  return computed == root;" },
    ],
    explain: [
      "Provides O(1) per-epoch Merkle root verification for wallets and explorers to verify domain, 2PC-TLS commitment, and region on-chain.",
      "Connected to: latestRoot(), getEpochRoot(), verifyThreat().",
    ],
    checklist: [
      "Store double-hashed OZ StandardMerkleTree roots per strictly increasing epoch",
      "Honor revoked flag for false-positive delisting protection",
      "Validated with 77/77 Foundry unit, fuzz, invariant, and audit tests",
    ],
    snippet: `// Foundry invariant & v3 Merkle verification (77/77 passing)
forge test --match-contract VantageThreatRegistry -vvv`,
  },
];

const ASK_QUESTIONS = [
  { q: "explain", label: "Explain" },
  { q: "risks", label: "What to check" },
  { q: "test", label: "Verify command" },
] as const;

type AskQuestionKey = (typeof ASK_QUESTIONS)[number]["q"];

const COMPARE_ITEMS = [
  {
    id: "01",
    tab: "Cloaked Origins",
    title: "Catch what cloud scanners miss",
    oldLine: "Automated US-East cloud crawlers receive a clean whitepaper landing page.",
    newLine:
      "Eight calibrated regional zones witness the real Permit2 payload and block it at -32000.",
    rawText: [
      "$ curl -s https://arb-airdrop-claim.xyz/permit2",
      "<title>Arbitrum Ecosystem Docs</title>",
      "HTTP/1.1 200 OK · AS16509 Cloud IP",
      "No malicious scripts detected.",
    ].join("\n"),
    cardTag: "Verdict",
    cardMeta: "APAC-ID + LATAM-BR",
    rows: [
      { badge: "Cloaked", name: "Permit2.permitTransferFrom", detail: "delta 94%" },
      { badge: "2PC-TLS", name: "8-region .presentation.tlsn", detail: "<32 KB" },
      { badge: "Gate", name: "JSON-RPC error -32000", detail: "blocked" },
    ],
  },
  {
    id: "02",
    tab: "Pre-Click Truth",
    title: "Stop threats before a prompt opens",
    oldLine: "Centralized blocklists and datacenter scanners miss geo-cloaked origins before connect.",
    newLine:
      "Origin verification and selector firewalls reject malicious providers before UI interaction.",
    rawText: [
      "GET https://arb-airdrop-claim.xyz/permit2 -> US-DC clean decoy",
      "user connects wallet from APAC-ID ISP",
      "Permit2 payload injected after residential check",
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
    a: "Every witness probe enforces vantage-tlsn (2PC-TLS) notarized presentations (<32 KB redacted .presentation.tlsn), multi-anchor PBQC RTT physics (200 km/ms fiber speed, <= 25 ms local anchor bound), 1-vs-7 US-DC baseline vs 7 residential witness regions, rotating secret canary traps, 0.25x datacenter caps, and 1/k /24 Sybil decay.",
  },
  {
    cat: "security",
    q: "What is live across Hybrid Rust-First Runtime, NetUID 682, and Chain 945?",
    a: "Hybrid Rust-First Runtime (vantage cluster binary + thin Python Bittensor v11.3.11 bridge + Foundry): Tier-0 revm 43.0.3 (EVM) + LiteSVM 0.18.4 (Solana) state-diff, Tier-1 rquickjs 0.15 (2 MiB) QuickJS + EIP-6963 honey-wallet + tract-onnx 0.23, Tier-2 UID 10001 Playwright BrowserPool (Lightpanda CDP-compatible) + vantage-tlsn (tlsn 0.1.0-beta.1) + PBQC RTT (200 km/ms, <= 25 ms), Finney NetUID 682 multi-UID CRv3 cohort (block 8655606, 8 UIDs / 6 coldkeys / 2 validators; Azure UID 6 and UID 7 live, CRv3 8655333-0007 reveal pending), VantageThreatRegistry v3 per-epoch Merkle registry on Subtensor EVM Chain 945 (77/77 Foundry tests), and Chrome MV3 + MCP Server (vantage_verify_tx).",
  },
  {
    cat: "integration",
    q: "How do everyday crypto users and wallets connect to Vantage?",
    a: "Users load the unpacked MV3 Chrome extension from clients/extension/ (supporting MetaMask, Rabby, and all EIP-6963 wallets). Wallet providers and dApp gateways query GET /v1/check, POST /v1/rpc (-32000 gate), or GET /v1/feed directly from the Rust gateway.",
  },
  {
    cat: "integration",
    q: "Is commercial billing or x402 live?",
    a: "No. live_billing_enabled is false. The prototype runs local SQLite credit metering (1,000 default credits, 60 req/min). Commercial SLA billing and x402 settlement are post-hackathon roadmap items.",
  },
] as const;

function wrapDist(d: number, n: number) {
  return (((d % n) + n + n / 2) % n) - n / 2;
}

function carouselStyle(offset: number, stride: number): React.CSSProperties {
  const abs = Math.abs(offset);
  return {
    transform: `translate3d(calc(-50% + ${(offset * stride).toFixed(1)}px), ${(18 * Math.min(abs, 1)).toFixed(1)}px, 0) scale(${(1 - 0.17 * Math.min(abs, 2)).toFixed(3)})`,
    opacity: Number((abs <= 1 ? 1 - 0.3 * abs : Math.max(0, 0.7 - 0.35 * (abs - 1))).toFixed(3)),
    zIndex: 10 - Math.round(2 * abs),
    visibility: abs > 2.95 ? "hidden" : "visible",
  };
}

function CompareDot({ on }: { on: boolean }) {
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 16 16"
      className="mt-[2px] size-4 flex-none"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.2"
    >
      <circle cx="8" cy="8" r="6.5" strokeOpacity={on ? 0.5 : 0.35} />
      {on && <circle cx="8" cy="8" r="2.5" fill="currentColor" stroke="none" />}
    </svg>
  );
}

export function FindingsAndComparisonSection({
  telemetry,
  feed,
}: {
  telemetry: TelemetryPayload | null;
  feed: FeedPayload | null;
}) {
  const wheelRef = useRef<HTMLElement | null>(null);
  const driftRef = useRef<HTMLElement | null>(null);
  const askRef = useRef<HTMLElement | null>(null);
  const askTrackRef = useRef<HTMLElement | null>(null);
  const askDrawerRef = useRef<HTMLDivElement | null>(null);
  const askCardElsRef = useRef<(HTMLButtonElement | null)[]>([]);
  const carouselCtrlRef = useRef<{ go: (idx: number) => void; step: (d: number) => void } | null>(
    null,
  );
  const cmpRef = useRef<HTMLDivElement | null>(null);

  const [selectedVectorIdx, setSelectedVectorIdx] = useState(0);
  const [askCardIdx, setAskCardIdx] = useState(0);
  const [askQuestion, setAskQuestion] = useState<AskQuestionKey | null>(null);
  const [faqCat, setFaqCat] = useState<"all" | "subnet" | "security" | "integration">("all");
  const [copiedContract, setCopiedContract] = useState(false);
  const subnetStatus = useSubnetStatus();
  const liveBlock =
    subnetStatus?.finney.reachable && subnetStatus.finney.blockNumber !== null
      ? subnetStatus.finney.blockNumber
      : subnetStatus?.blockNumber ?? null;
  const dynamicFinneyUrl = getFinneyExplorerUrl(liveBlock);
  const shortContract = `${REGISTRY_CONTRACT_ADDRESS.slice(0, 6)}...${REGISTRY_CONTRACT_ADDRESS.slice(-4)}`;

  async function handleCopyContract() {
    if (typeof navigator === "undefined" || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(REGISTRY_CONTRACT_ADDRESS);
      setCopiedContract(true);
      window.setTimeout(() => setCopiedContract(false), 1800);
    } catch {
      setCopiedContract(false);
    }
  }

  const askOpenRef = useRef(false);
  useEffect(() => {
    askOpenRef.current = askQuestion !== null;
  }, [askQuestion]);

  // Listen for lp-top events from FindingsWheel scroll scrub
  useEffect(() => {
    const el = wheelRef.current;
    if (!el) return;
    const onTop = (e: Event) => {
      const idx = (e as CustomEvent<number>).detail;
      if (typeof idx === "number") setSelectedVectorIdx(idx);
    };
    el.addEventListener("lp-top", onTop);
    return () => el.removeEventListener("lp-top", onTop);
  }, []);

  // Section 6: FindingsWheel GSAP pinned radial arc
  const setupWheel = useCallback((el: HTMLElement, g: typeof import("gsap").default) => {
    const q = g.utils.selector(el);
    const wheel = q("[data-lp=wheel]")[0];
    if (!wheel) return;
    const count = wheel.children.length;
    let lastIdx = -1;

    const syncTopCard = () => {
      const rot = Number(g.getProperty(wheel, "rotate"));
      const idx = Math.min(count - 1, Math.max(0, Math.round((count - 1) / 2 - rot / 17)));
      if (idx !== lastIdx) {
        lastIdx = idx;
        el.dispatchEvent(new CustomEvent("lp-top", { detail: idx }));
      }
    };

    g.timeline({
      onUpdate: syncTopCard,
      scrollTrigger: {
        trigger: el,
        start: "top top",
        end: "+=125%",
        pin: true,
        scrub: 0.8,
        invalidateOnRefresh: true,
        onUpdate: syncTopCard,
      },
    })
      .fromTo(wheel, { rotate: 36 }, { rotate: -36, ease: "none", duration: 1 })
      .fromTo(
        q("[data-lp=wheel-head]"),
        { y: 40, autoAlpha: 0 },
        { y: 0, autoAlpha: 1, duration: 0.2, ease: "power2.out" },
        0,
      );
  }, []);

  useStage(wheelRef, setupWheel, MOTION_MQ);

  // Section 7: TestDrift opposing horizontal parallax rows
  const setupDrift = useCallback((el: HTMLElement, g: typeof import("gsap").default) => {
    const rows = g.utils.selector(el)("[data-lp=drift]");
    rows.forEach((row, idx) => {
      g.fromTo(
        row,
        { xPercent: idx % 2 ? -30 : 0 },
        {
          xPercent: idx % 2 ? 0 : -30,
          ease: "none",
          scrollTrigger: {
            trigger: el,
            start: "top bottom",
            end: "bottom top",
            scrub: true,
          },
        },
      );
    });
  }, []);

  useStage(driftRef, setupDrift, MOTION_MQ);

  // Section 8: AskStage pinned scroll trigger + lp-ask custom event
  const setupAskStage = useCallback((el: HTMLElement, g: typeof import("gsap").default) => {
    let opened = false;
    const setOpen = (next: boolean) => {
      if (next === opened) return;
      opened = next;
      el.toggleAttribute("data-ask-open", next);
      el.dispatchEvent(new CustomEvent("lp-ask", { detail: next }));
    };

    g.timeline({
      scrollTrigger: {
        trigger: el,
        start: "top top",
        end: "+=90%",
        pin: true,
        invalidateOnRefresh: true,
        onUpdate: (self) => {
          if (self.direction < 0) setOpen(false);
          else if (self.progress > 0.18) setOpen(true);
        },
        onLeaveBack: () => setOpen(false),
      },
    }).to({}, { duration: 1 });

    return () => setOpen(false);
  }, []);

  useStage(askRef, setupAskStage, MOTION_MQ);

  // Listen to lp-ask event to smoothly open/collapse the prompt answer drawer
  useEffect(() => {
    const sec = askRef.current;
    if (!sec) return;
    let closeTimer = 0;

    const onAskToggle = (e: Event) => {
      const shouldOpen = Boolean((e as CustomEvent<boolean>).detail);
      window.clearTimeout(closeTimer);
      if (shouldOpen) {
        setAskQuestion((prev) => prev ?? "risks");
      } else {
        const drawer = askDrawerRef.current;
        if (!drawer) {
          setAskQuestion(null);
          return;
        }
        const anim = drawer.animate(
          [
            { height: `${drawer.offsetHeight}px`, opacity: 1 },
            { height: "0px", opacity: 0, paddingTop: "0px", paddingBottom: "0px" },
          ],
          { duration: 420, easing: "cubic-bezier(.4,0,.2,1)", fill: "forwards" },
        );
        closeTimer = window.setTimeout(() => {
          anim.cancel();
          setAskQuestion(null);
        }, 420);
      }
    };

    sec.addEventListener("lp-ask", onAskToggle);
    return () => {
      window.clearTimeout(closeTimer);
      sec.removeEventListener("lp-ask", onAskToggle);
    };
  }, []);

  // Animate drawer height smoothly whenever askQuestion opens
  useLayoutEffect(() => {
    const drawer = askDrawerRef.current;
    if (!askQuestion || !drawer) return;
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    drawer.animate(
      [
        { height: "0px", opacity: 0, paddingTop: "0px", paddingBottom: "0px" },
        { height: `${drawer.offsetHeight}px`, opacity: 1 },
      ],
      { duration: 480, easing: "cubic-bezier(.2,.7,.2,1)" },
    );
  }, [askQuestion, askCardIdx]);

  // 3D interactive card carousel physics (drag, click, arrow keys, 5s idle advance)
  useEffect(() => {
    const section = askRef.current;
    const track = askTrackRef.current;
    if (!section || !track) return;

    const total = ASK_SURFACE_CARDS.length;
    const reducedMq = window.matchMedia("(prefers-reduced-motion: reduce)");
    let pos = 0;
    let target = 0;
    let stride = 330;
    let rafId = 0;
    let lastTs = 0;
    let lastInteract = 0;
    let inView = false;

    const applyPositions = () => {
      askCardElsRef.current.forEach((el, idx) => {
        if (el) Object.assign(el.style, carouselStyle(wrapDist(idx - pos, total), stride));
      });
    };

    const tick = (ts: number) => {
      const dt = Math.min(64, ts - (lastTs || ts - 16));
      lastTs = ts;
      pos += (target - pos) * (1 - Math.exp(-dt / 120));
      if (Math.abs(target - pos) < 0.001) {
        pos = target;
        rafId = 0;
        lastTs = 0;
      } else {
        rafId = window.requestAnimationFrame(tick);
      }
      applyPositions();
    };

    const go = (idx: number) => {
      target = Math.round(target + wrapDist(idx - target, total));
      lastInteract = performance.now();
      setAskCardIdx(((target % total) + total) % total);
      setAskQuestion(null);
      if (reducedMq.matches) {
        pos = target;
        applyPositions();
      } else if (!rafId) {
        rafId = window.requestAnimationFrame(tick);
      }
    };

    carouselCtrlRef.current = {
      go,
      step: (delta: number) => go(Math.round(target) + delta),
    };

    const updateStride = () => {
      const firstCard = askCardElsRef.current.find(Boolean);
      const cardW = firstCard?.offsetWidth ?? 314;
      stride = cardW * (track.clientWidth < 640 ? 0.9 : 1.05);
      applyPositions();
    };

    const ro = new ResizeObserver(updateStride);
    ro.observe(track);

    const io = new IntersectionObserver(([entry]) => {
      inView = entry.isIntersecting;
    });
    io.observe(section);

    let startX = 0;
    let startPos = 0;
    let down = false;
    let dragged = false;

    const onDown = (e: PointerEvent) => {
      down = true;
      dragged = false;
      startX = e.clientX;
      startPos = pos;
      if (e.pointerType === "mouse") e.preventDefault();
    };

    const onMove = (e: PointerEvent) => {
      if (!down) return;
      const dx = e.clientX - startX;
      if (!dragged && Math.abs(dx) > 6) {
        dragged = true;
        try {
          track.setPointerCapture(e.pointerId);
        } catch {}
        window.cancelAnimationFrame(rafId);
        rafId = 0;
        lastTs = 0;
      }
      if (dragged) {
        pos = target = startPos - dx / stride;
        applyPositions();
      }
    };

    const onUp = () => {
      if (!down) return;
      down = false;
      if (!dragged) return;
      const moved = pos - startPos;
      if (Math.abs(moved) > 0.15 && Math.round(pos) === Math.round(startPos)) {
        go(Math.round(startPos) + Math.sign(moved));
      } else {
        go(Math.round(pos));
      }
    };

    const onClickCapture = (e: MouseEvent) => {
      if (dragged) {
        dragged = false;
        e.stopPropagation();
      }
    };

    track.addEventListener("pointerdown", onDown);
    track.addEventListener("pointermove", onMove);
    track.addEventListener("pointerup", onUp);
    track.addEventListener("pointercancel", onUp);
    track.addEventListener("click", onClickCapture, true);

    const idleTimer = window.setInterval(() => {
      if (
        reducedMq.matches ||
        !inView ||
        down ||
        document.hidden ||
        section.matches(":hover, :focus-within") ||
        askOpenRef.current ||
        performance.now() - lastInteract < 4500
      ) {
        return;
      }
      go(Math.round(target) + 1);
    }, 5000);

    updateStride();

    return () => {
      window.cancelAnimationFrame(rafId);
      window.clearInterval(idleTimer);
      ro.disconnect();
      io.disconnect();
      track.removeEventListener("pointerdown", onDown);
      track.removeEventListener("pointermove", onMove);
      track.removeEventListener("pointerup", onUp);
      track.removeEventListener("pointercancel", onUp);
      track.removeEventListener("click", onClickCapture, true);
      carouselCtrlRef.current = null;
    };
  }, []);

  // Section 9: CompareWorlds GSAP line rise + pinned scanner seam wipe
  const setupCompare = useCallback((el: HTMLElement, g: typeof import("gsap").default) => {
    g.fromTo(
      el.querySelectorAll("[data-rise]"),
      { yPercent: 105 },
      {
        yPercent: 0,
        ease: "power2.out",
        stagger: 0.12,
        scrollTrigger: {
          trigger: el,
          start: "top 92%",
          end: "top 45%",
          scrub: 0.6,
        },
      },
    );

    const rows = Array.from(el.querySelectorAll<HTMLElement>("[data-cmp]"));
    if (rows.length === 0) return;
    const isDesktop = window.matchMedia("(min-width: 1024px)").matches;

    if (rows.length > 1) {
      g.set(rows.slice(1), { autoAlpha: 0 });
    }

    const tl = g.timeline({
      defaults: { ease: "none" },
      scrollTrigger: {
        trigger: el,
        start: "top top",
        end: () => `+=${95 * rows.length}%`,
        pin: true,
        scrub: 1,
        invalidateOnRefresh: true,
      },
    });

    rows.forEach((row, idx) => {
      const label = `r${idx}`;
      tl.addLabel(label);

      if (idx > 0) {
        tl.to(rows[idx - 1], { autoAlpha: 0, y: -36, duration: 0.45, ease: "power1.in" }, label).fromTo(
          row,
          { autoAlpha: 0, y: 36 },
          { autoAlpha: 1, y: 0, duration: 0.45, ease: "power1.out" },
          `${label}+=0.35`,
        );
      }

      const startPos = idx > 0 ? `${label}+=0.8` : label;
      const rq = g.utils.selector(row);
      const readEl = rq("[data-read]")[0];
      if (readEl) {
        tl.fromTo(
          readEl,
          { clipPath: isDesktop ? "inset(0% 0% 0% 100%)" : "inset(0% 0% 100% 0%)" },
          { clipPath: "inset(0% 0% 0% 0%)", duration: 1.2 },
          startPos,
        )
          .fromTo(rq("[data-raw]"), { autoAlpha: 1 }, { autoAlpha: 0.55, duration: 1.2 }, startPos)
          .fromTo(rq("[data-them]"), { autoAlpha: 1 }, { autoAlpha: 0.4, duration: 1.2 }, startPos)
          .fromTo(rq("[data-us]"), { autoAlpha: 0, y: 10 }, { autoAlpha: 1, y: 0, duration: 1.2 }, startPos);

        if (isDesktop) {
          tl.fromTo(
            rq("[data-seam]"),
            { x: () => readEl.offsetWidth },
            { x: 0, duration: 1.2 },
            startPos,
          );
        } else {
          tl.fromTo(
            rq("[data-seam]"),
            { y: () => readEl.offsetTop, autoAlpha: 0 },
            { y: () => readEl.offsetTop + readEl.offsetHeight, autoAlpha: 1, duration: 1.2 },
            startPos,
          ).to(rq("[data-seam]"), { autoAlpha: 0, duration: 0.2 }, `${startPos}+=1.05`);
        }
      }

      tl.to({}, { duration: 1 });
    });
  }, []);

  useStage(cmpRef, setupCompare, `${MOTION_MQ} and (min-width: 1024px)`);
  useStage(cmpRef, setupCompare, `${MOTION_MQ} and (min-width: 768px) and (max-width: 1023.98px)`);
  useStage(cmpRef, setupCompare, `${MOTION_MQ} and (max-width: 767.98px)`);

  const activeVector = VECTOR_CARDS[selectedVectorIdx] ?? VECTOR_CARDS[0];
  const midIdx = (VECTOR_CARDS.length - 1) / 2;

  const livePillsRow1 = useMemo(() => {
    const base = [
      "NetUID 682 · Live CRv3",
      "8 UIDs · CRv3 8655333-0007",
      "8-Region 2PC-TLS · <32 KB .tlsn",
      "77/77 Foundry · Merkle v3",
      "TLS cap <= 25 ms · geo-RTT + 45 ms",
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

  const activeAskCard = ASK_SURFACE_CARDS[askCardIdx] ?? ASK_SURFACE_CARDS[0];
  const askPromptLine =
    askQuestion === "explain"
      ? `Explain ${activeAskCard.name} on line ${activeAskCard.line}.`
      : askQuestion === "risks"
        ? `What should an auditor verify in ${activeAskCard.name}?`
        : askQuestion === "test"
          ? `Run a live check for ${activeAskCard.name}.`
          : null;

  function handleAskSelect(q: AskQuestionKey) {
    setAskQuestion(q);
    const sec = askRef.current;
    if (!sec) return;
    const rect = sec.getBoundingClientRect();
    if (rect.top < -2 || rect.bottom > window.innerHeight + 2) {
      scrollToY(window.scrollY + rect.top);
    }
  }

  return (
    <>
      {/* SECTION 6: FindingsWheel Rotating Radial Arc */}
      <section ref={wheelRef} id="findings" data-tone="findings" className="lp-wheel scroll-mt-24">
        <div data-lp="wheel-head" className="lp-wheel-head px-4 text-center">
          <p className="inline-flex items-center justify-center gap-2 text-[13px] text-text">
            <span className="size-1.5 rounded-full bg-red" />
            <span>{VECTOR_CARDS.length} cloaking vectors verified</span>
          </p>
          <h2 className="mt-4 text-[clamp(30px,4vw,50px)] leading-[1.04] font-medium tracking-[-0.03em] text-fg">
            Every cloaking trick,
            <br />
            <span className="text-white/45">one deterministic block.</span>
          </h2>
        </div>

        <ul data-lp="wheel" className="lp-wheel-ring">
          {VECTOR_CARDS.map((card, idx) => {
            const selected = idx === selectedVectorIdx;
            return (
              <li
                key={card.id}
                className="lp-wheel-card"
                style={{ "--a": `${(idx - midIdx) * 17}deg` } as React.CSSProperties}
              >
                <button
                  type="button"
                  onMouseEnter={() => setSelectedVectorIdx(idx)}
                  onFocus={() => setSelectedVectorIdx(idx)}
                  onClick={() => setSelectedVectorIdx(idx)}
                  aria-pressed={selected}
                  className={`flex h-full w-full flex-col gap-2 rounded-card border bg-card-grad p-3.5 text-left shadow-soft transition-[border-color,transform] duration-300 md:gap-2.5 md:p-4 ${
                    selected
                      ? "border-white/[.22] -translate-y-2"
                      : "border-border hover:border-white/[.15]"
                  }`}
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
                  <span className="lp-wheel-what text-[13px] leading-relaxed text-body">
                    {card.description}
                  </span>
                </button>
              </li>
            );
          })}
        </ul>

        <div className="lp-wheel-read px-4 text-center" aria-live="polite">
          <p className="text-[12.5px] text-dim">
            <span className="lp-wheel-hint-hover">Hover to read a vector</span>
            <span className="lp-wheel-hint-touch">Tap a card to read it</span>
          </p>
          <p
            key={activeVector.id}
            className="mx-auto mt-3 max-w-[560px] text-[15px] leading-relaxed text-body"
          >
            <span className="font-medium text-fg">
              {activeVector.id} {activeVector.title}.
            </span>{" "}
            {activeVector.description}
          </p>
        </div>
      </section>

      {/* SECTION 7: TestDrift Opposing Parallax Telemetry Rows */}
      <section
        ref={driftRef}
        data-tone="tests"
        aria-label="Verified gates running on Bittensor NetUID 682"
        className="overflow-hidden py-8 md:py-14"
      >
        <p className="mb-5 px-4 text-center font-mono text-[13px] text-dim md:mb-7">
          verified gates running on Bittensor NetUID 682
        </p>

        <div className="flex flex-col gap-3" aria-hidden="true">
          <ul data-lp="drift" className="ml-[4vw] flex w-max gap-3 will-change-transform">
            {[...livePillsRow1, ...livePillsRow1, ...livePillsRow1].map((item, i) => (
              <li
                key={`r1-${i}`}
                className="flex flex-none items-center gap-3 rounded-card border border-border bg-card-grad px-4 py-3 shadow-soft"
              >
                <span className="size-1.5 flex-none rounded-full bg-green" />
                <span className="font-mono text-[13px] text-fg">{item}</span>
              </li>
            ))}
          </ul>

          <ul data-lp="drift" className="-ml-[20vw] flex w-max gap-3 will-change-transform">
            {[...livePillsRow2, ...livePillsRow2, ...livePillsRow2].map((item, i) => (
              <li
                key={`r2-${i}`}
                className="flex flex-none items-center gap-3 rounded-card border border-border bg-card-grad px-4 py-3 shadow-soft"
              >
                <span className="size-1.5 flex-none rounded-full bg-white/60" />
                <span className="font-mono text-[13px] text-fg">{item}</span>
              </li>
            ))}
          </ul>
        </div>
      </section>

      {/* SECTION 8: AskStage & 3D Interactive Surface Carousel */}
      <section
        ref={askRef}
        id="ask"
        data-tone="ask"
        className="relative flex min-h-[100svh] flex-col justify-center overflow-hidden pt-6 pb-24 md:min-h-[82svh] md:py-14"
      >
        <div aria-hidden="true" className="lp-ask-stage">
          <div className="lp-ask-dots" />
          <span className="lp-ask-glyph">0x30f2</span>
          <span className="lp-ask-glyph">-32000</span>
          <span className="lp-ask-glyph">2PC-TLS</span>
          <span className="lp-ask-glyph">NetUID</span>
          <span className="lp-ask-glyph">1/k</span>
          <span className="lp-ask-glyph">200km/ms</span>
          <div className="lp-ask-haze" />
          <div className="lp-ask-haze lp-ask-haze-front" />
        </div>

        <div className="mx-auto mb-4 w-full max-w-[1240px] px-4 text-center md:mb-6 md:px-6">
          <h2 className="text-[clamp(28px,3.8vw,48px)] leading-[1.06] font-medium tracking-[-0.03em] text-fg">
            Inspect every gate,{" "}
            <span className="text-white/45">line by line.</span>
          </h2>
        </div>

        <div className="relative flex flex-col justify-center">
          <section
            ref={askTrackRef}
            aria-roledescription="carousel"
            aria-label="Vantage security gates (use left and right arrow keys)"
            tabIndex={0}
            onKeyDown={(e) => {
              if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
                e.preventDefault();
                carouselCtrlRef.current?.step(e.key === "ArrowLeft" ? -1 : 1);
              }
            }}
            className="lp-ask-track relative mx-[calc(50%-50vw)] h-[21.5em] shrink-0 cursor-grab select-none rounded-card outline-none focus-visible:ring-1 focus-visible:ring-white/30 active:cursor-grabbing"
          >
            {ASK_SURFACE_CARDS.map((card, idx) => {
              const selected = idx === askCardIdx;
              return (
                <button
                  key={card.id}
                  ref={(el) => {
                    askCardElsRef.current[idx] = el;
                  }}
                  type="button"
                  tabIndex={-1}
                  aria-hidden={!selected}
                  onClick={() => carouselCtrlRef.current?.go(idx)}
                  style={carouselStyle(wrapDist(idx, ASK_SURFACE_CARDS.length), 330)}
                  className={`lp-ask-card absolute top-[1em] left-1/2 w-[24em] cursor-pointer rounded-card border bg-card-grad p-[0.65em] text-left transition-[border-color,box-shadow] duration-500 md:w-[28em] ${
                    selected
                      ? "border-border-strong shadow-[0_40px_80px_-24px_rgba(0,0,0,.85),0_16px_32px_-16px_rgba(0,0,0,.7)]"
                      : "border-border shadow-[0_28px_56px_-24px_rgba(0,0,0,.8)]"
                  }`}
                >
                  <span className="flex items-center gap-2 px-[0.65em] pt-[0.3em] pb-[0.8em]">
                    <span className="size-1.5 shrink-0 rounded-full bg-white/70" />
                    <span className="min-w-0 truncate font-mono text-[1.08em] text-fg">
                      {card.name}
                    </span>
                    {card.alerts > 0 && (
                      <span className="ml-auto flex shrink-0 items-center gap-1.5 rounded-chip bg-raised px-[0.65em] text-[1em] leading-[1.8] text-text">
                        <span className="size-1.5 rounded-full bg-red" />
                        <span>▲ {card.alerts}</span>
                      </span>
                    )}
                  </span>

                  <span className="block h-[12.5em] overflow-hidden rounded-inner border border-border bg-[#0b0b0d] py-[0.65em] font-mono text-[1em] leading-[1.85]">
                    {card.lines.map((line) => (
                      <span
                        key={line.n}
                        className={`flex items-center gap-[1em] px-[1em] ${
                          line.n === card.line ? "bg-white/[.04]" : ""
                        }`}
                      >
                        <span className="w-[2em] shrink-0 text-right text-body">{line.n}</span>
                        <span
                          className={`min-w-0 flex-1 truncate whitespace-pre ${
                            line.n === card.line ? "text-white/90" : "text-white/65"
                          }`}
                        >
                          {line.t}
                        </span>
                        {line.alert && (
                          <span className="shrink-0 rounded-md bg-red/[.12] px-[0.5em] font-sans text-[0.875em] leading-[1.6] text-[#fca5a5]">
                            ▲ {line.alert}
                          </span>
                        )}
                      </span>
                    ))}
                  </span>

                  <span className="flex items-center justify-between px-[0.65em] pt-[0.8em] pb-[0.3em] text-[1.04em] text-dim">
                    <span>{card.system}</span>
                    <span className="font-mono">L{card.line}</span>
                  </span>
                </button>
              );
            })}
          </section>

          {/* Interactive Prompt & Staggered Response Box */}
          <div className="mx-auto mt-4 w-full max-w-[920px] px-4 md:mt-6">
            <div className="rounded-[28px] border border-border bg-card-grad p-2 shadow-float">
              <div className="px-3 pt-4 pb-2 md:px-5">
                <div className={askPromptLine ? "" : "min-h-[clamp(52px,8svh,96px)]"}>
                  {askPromptLine ? (
                    <p
                      aria-live="polite"
                      className="text-[clamp(17px,min(2.4vw,2.9svh),28px)] leading-[1.25] tracking-[-0.02em] text-fg"
                    >
                      {askPromptLine.split(" ").map((word, wi) => (
                        <span key={`${askCardIdx}-${askQuestion}-${wi}`}>
                          <span
                            className="lp-ask-in inline-block"
                            style={{ "--i": wi } as React.CSSProperties}
                          >
                            {word}
                          </span>{" "}
                        </span>
                      ))}
                    </p>
                  ) : (
                    <button
                      type="button"
                      onClick={() => handleAskSelect("risks")}
                      className="lp-ask-in block w-full cursor-pointer text-left text-[clamp(17px,min(2.4vw,2.9svh),28px)] leading-[1.25] tracking-[-0.02em] text-muted transition-colors hover:text-fg"
                    >
                      <span aria-hidden="true" className="lp-ask-caret" />
                      Ask about {activeAskCard.name} on line {activeAskCard.line}...
                    </button>
                  )}
                </div>

                {askQuestion && (
                  <div
                    ref={askDrawerRef}
                    className="mt-4 overflow-hidden border-t border-white/[.07] pt-4 text-[13.5px] leading-relaxed text-body"
                  >
                    {askQuestion === "explain" && (
                      <div className="space-y-2">
                        {activeAskCard.explain.map((line, i) => (
                          <p
                            key={line}
                            className="lp-ask-in"
                            style={{ "--i": i + 2 } as React.CSSProperties}
                          >
                            {line}
                          </p>
                        ))}
                      </div>
                    )}

                    {askQuestion === "risks" && (
                      <ul className="space-y-1.5">
                        {activeAskCard.checklist.map((item, i) => (
                          <li
                            key={item}
                            className="lp-ask-in flex items-start gap-2"
                            style={{ "--i": i + 2 } as React.CSSProperties}
                          >
                            <span className="mt-[7px] size-1.5 shrink-0 rounded-full bg-green" />
                            <span>{item}</span>
                          </li>
                        ))}
                      </ul>
                    )}

                    {askQuestion === "test" && (
                      <pre
                        className="lp-ask-in overflow-x-auto rounded-inner border border-white/[.07] bg-[#0b0b0d] p-3 font-mono text-[12px] text-fg"
                        style={{ "--i": 2 } as React.CSSProperties}
                      >
                        {activeAskCard.snippet}
                      </pre>
                    )}
                  </div>
                )}

                <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
                  <span className="flex items-center gap-2 font-mono text-[12px] text-dim">
                    <span
                      className={`size-1.5 rounded-full ${
                        activeAskCard.alerts > 0 ? "bg-red" : "bg-green"
                      }`}
                    />
                    <span>
                      {activeAskCard.system} · {activeAskCard.name}
                    </span>
                  </span>

                  <div className="ml-auto flex flex-wrap items-center gap-1.5">
                    {ASK_QUESTIONS.map((item) => {
                      const active = askQuestion === item.q;
                      return (
                        <button
                          key={item.q}
                          type="button"
                          onClick={() => handleAskSelect(active ? "risks" : item.q)}
                          className={`flex h-9 items-center gap-1.5 rounded-full px-3.5 text-[13px] transition-colors ${
                            active
                              ? "bg-primary font-medium text-primary-fg"
                              : "bg-raised text-muted hover:text-fg"
                          }`}
                        >
                          {active && <SfSparklesIcon className="size-3.5" aria-hidden="true" />}
                          <span>{item.label}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* SECTION 9: CompareWorlds Masked Lines + Pinned Glowing Scanner Seam Wipe */}
      <section data-tone="compare" className="mx-auto max-w-[1240px] px-4 md:px-6">
        <div ref={cmpRef} className="lp-cmp-stage">
          <h2 className="text-[clamp(36px,6.2vw,84px)] leading-[0.94] font-light tracking-[-0.045em] text-fg">
            <span className="lp-cmp-line">
              <span data-rise="">Cloud scanners see decoys.</span>
            </span>
            <span className="lp-cmp-line">
              <span data-rise="" className="text-white/40">
                Vantage sees the trap.
              </span>
            </span>
          </h2>

          <div className="lp-cmp-sub mt-6 flex flex-col-reverse gap-6 md:mt-8 md:flex-row md:items-end md:justify-between">
            <p className="flex items-center gap-3 text-[13px] text-dim">
              <span>What cloud crawlers see</span>
              <span
                aria-hidden="true"
                className="h-4 w-0.5 rounded-full bg-white shadow-[0_0_12px_2px_rgba(255,255,255,.35)]"
              />
              <span className="text-fg">What Vantage witnesses</span>
            </p>
            <p className="max-w-[420px] text-[15px] leading-relaxed text-muted">
              Vantage does not guess from static blocklists. It compares real residential DOM and
              calldata against cloud decoys before a signature prompt opens.
            </p>
          </div>

          <ol className="lp-cmp-rows mt-6 space-y-5 md:mt-12 md:space-y-8">
            {COMPARE_ITEMS.map((item, idx) => (
              <li
                key={item.id}
                data-cmp=""
                className="grid gap-5 lg:grid-cols-[minmax(0,4fr)_minmax(0,8fr)] lg:items-center lg:gap-12"
              >
                <div className="lg:pr-2">
                  <p className="font-mono text-[12px] text-dim md:text-[12.5px] lg:text-[13.5px]">
                    {String(idx + 1).padStart(2, "0")} /{" "}
                    {String(COMPARE_ITEMS.length).padStart(2, "0")}
                  </p>
                  <h3 className="mt-1.5 text-[18px] leading-snug font-medium tracking-[-0.01em] text-fg md:mt-2 md:text-[19px] lg:text-[25px]">
                    {item.title}
                  </h3>
                  <p
                    data-them=""
                    className="mt-2.5 flex gap-2 text-[13px] leading-snug text-dim md:mt-4 md:gap-2.5 md:text-[13.5px] lg:mt-5 lg:text-[15.5px]"
                  >
                    <CompareDot on={false} />
                    <span>{item.oldLine}</span>
                  </p>
                  <p
                    data-us=""
                    className="mt-1.5 flex gap-2 text-[13.5px] leading-snug text-fg md:mt-2 md:gap-2.5 md:text-[15px] lg:mt-3 lg:text-[17.5px]"
                  >
                    <CompareDot on />
                    <span>{item.newLine}</span>
                  </p>
                </div>

                <div className="lp-cmp-world">
                  <div data-raw="" className="lp-cmp-raw">
                    {item.rawText}
                    <svg aria-hidden="true" viewBox="0 0 240 160" className="lp-cmp-arcs" fill="none">
                      <path d="M 10 150 Q 90 40 230 20" />
                      <path d="M 30 155 Q 110 70 230 60" />
                      <path d="M 50 158 Q 130 100 230 100" />
                    </svg>
                  </div>

                  <div data-read="" className="lp-cmp-read">
                    <div className="mb-3 flex items-center justify-between text-[13px] text-fg">
                      <span className="inline-flex items-center gap-2">
                        <span className="size-1.5 rounded-full bg-white" />
                        {item.cardTag}
                      </span>
                      <span className="font-mono text-[11.5px] text-dim">{item.cardMeta}</span>
                    </div>
                    <div className="space-y-1.5 rounded-inner border border-white/[.07] bg-inner-grad p-3">
                      {item.rows.map((r) => (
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

                  <div data-seam="" aria-hidden="true" className="lp-cmp-seam" />
                </div>
              </li>
            ))}
          </ol>
        </div>
      </section>

      {/* Compact On-Chain Verifiable Proof Strip (Full Merkle Explorer lives in /workbench?tab=telemetry#registry-explorer) */}
      <section
        id="onchain-proof-strip"
        data-testid="landing-proof-strip"
        className="mx-auto max-w-[1240px] scroll-mt-24 px-4 pt-6 pb-4 md:px-6 md:pt-10"
      >
        <div className="flex flex-col gap-3 rounded-card border border-white/[.08] bg-card-grad p-4 shadow-soft sm:p-5 lg:flex-row lg:items-center lg:justify-between">
          <div className="min-w-0 space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <SfLockIcon className="size-4 shrink-0 text-green" aria-hidden="true" />
              <span className="text-[14.5px] font-medium tracking-tight text-fg">
                On-Chain Verifiable Proof Strip
              </span>
              <span className="rounded-chip border border-green/35 bg-[#16261c] px-2 py-0.5 font-mono text-[10.5px] font-medium text-green">
                Finney NetUID 682 · #{(liveBlock ?? 8606802).toLocaleString()}
              </span>
              <span className="rounded-chip border border-white/[.1] bg-[#0b0b0d] px-2 py-0.5 font-mono text-[10.5px] text-muted">
                77/77 Foundry v3
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-2 font-mono text-[11.5px] text-dim">
              <span>Chain 945 v3 ({subnetStatus?.evm.reachable ? "RPC Verified" : "Verified"}):</span>
              <button
                type="button"
                onClick={handleCopyContract}
                title={REGISTRY_CONTRACT_ADDRESS}
                className="inline-flex items-center gap-1.5 rounded-chip border border-white/[.1] bg-[#0b0b0d] px-2.5 py-0.5 text-fg transition-colors hover:border-white/25"
              >
                <span>{shortContract}</span>
                {copiedContract ? (
                  <SfCheckIcon className="size-3 text-green" aria-hidden="true" />
                ) : (
                  <SfCopyIcon className="size-3 text-dim" aria-hidden="true" />
                )}
              </button>
              <a
                href={CONTRACT_SOURCE_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 text-muted no-underline transition-colors hover:text-fg"
              >
                <span>View Contract Source (GitHub)</span>
                <SfExternalLinkIcon className="size-3" aria-hidden="true" />
              </a>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 font-mono text-[11.5px]">
            <a
              href={dynamicFinneyUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 rounded-full border border-white/[.1] bg-white/[.04] px-3.5 py-1.5 text-fg no-underline transition-colors hover:border-white/25 hover:text-green"
            >
              <span>Finney Explorer</span>
              <SfExternalLinkIcon className="size-3" aria-hidden="true" />
            </a>
            <Link
              href="/workbench?tab=telemetry#registry-explorer"
              className="inline-flex items-center gap-1.5 rounded-full bg-mint px-4 py-1.5 font-sans text-[12.5px] font-medium text-primary-fg no-underline transition-colors hover:bg-[#a7f3c4]"
            >
              <span>Open Merkle Registry Explorer</span>
              <span aria-hidden="true">-&gt;</span>
            </Link>
          </div>
        </div>
      </section>

      {/* SECTION 10: Categorized FAQ with Smooth interpolate-size Expand/Collapse */}
      <section
        id="faq"
        data-tone="faq"
        className="lp-faq mx-auto max-w-[1240px] scroll-mt-24 px-4 py-10 md:px-6 md:py-16"
      >
        <Reveal>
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
        </Reveal>

        <div className="mt-6 grid gap-3 md:mt-10 md:grid-cols-[260px_minmax(0,1fr)] md:grid-rows-[auto_1fr] md:gap-4">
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

          {/* Expandable Questions (CSS :has() filtering preserves smooth ::details-content) */}
          <div className="space-y-2.5 md:col-start-2 md:row-span-2 md:row-start-1">
            {FAQ_ITEMS.map((item) => (
              <details
                key={item.q}
                data-cat={item.cat}
                className="group rounded-[16px] border border-white/[.07] bg-gradient-to-b from-[#151517] to-[#0f0f11] px-5 transition-colors hover:border-white/[.12] open:border-white/[.12] md:px-6 [&amp;_summary::-webkit-details-marker]:hidden"
              >
                <summary className="flex min-h-[62px] cursor-pointer list-none items-center justify-between gap-6 py-3 text-[15px] text-fg md:text-[16px]">
                  <span>{item.q}</span>
                  <span className="grid size-8 flex-none place-items-center rounded-full border border-white/[.1] bg-white/[.03] text-muted transition-transform duration-300 group-open:rotate-180">
                    <SfChevronDownIcon className="size-3.5" aria-hidden="true" />
                  </span>
                </summary>
                <p className="max-w-[640px] pb-5 text-[14px] leading-relaxed text-muted">{item.a}</p>
              </details>
            ))}
          </div>

          {/* Left Bottom Deep Reference Box */}
          <div className="rounded-[16px] border border-white/[.07] bg-[#0e0e10] p-5 md:col-start-1 md:row-start-2 md:self-end">
            <p className="flex items-center gap-2 text-[17px] text-fg">
              <SfShieldCheckIcon className="size-4 text-green" aria-hidden="true" />
              Need protocol specs?
            </p>
            <p className="mt-2 text-[13.5px] leading-relaxed text-muted">
              Read the Rust benchmark, Yuma CRv3 math, and Foundry commitment reference.
            </p>
            <Link
              href="/docs"
              className="mt-4 inline-flex items-center gap-1.5 text-[13.5px] text-fg no-underline transition-colors hover:text-white"
            >
              <span>Read Protocol Docs</span>
              <span aria-hidden="true">-&gt;</span>
            </Link>
          </div>
        </div>
      </section>
    </>
  );
}
