export interface DocCodeBlock {
  title: string;
  language: string;
  code: string;
  caption: string;
}

export interface DocMetricRow {
  label: string;
  value: string;
  note: string;
  tone?: "green" | "yellow" | "red" | "default";
}

export interface DocSectionBlock {
  heading?: string;
  paragraphs?: string[];
  bullets?: { lead?: string; text: string }[];
  codeBlock?: DocCodeBlock;
  metrics?: { caption: string; rows: DocMetricRow[] };
  figureKind?: "pipeline" | "economics" | "comparison";
}

export interface DocPageSpec {
  id: string;
  group: "Start here" | "Core Protocol" | "Runtime & Tools";
  title: string;
  lead: string;
  aliases?: string[];
  blocks: DocSectionBlock[];
}

export const DOC_GROUPS: readonly DocPageSpec["group"][] = [
  "Start here",
  "Core Protocol",
  "Runtime & Tools",
];

export const DOC_PAGES: readonly DocPageSpec[] = [
  {
    id: "overview",
    group: "Start here",
    title: "What is Vantage?",
    lead: "A one-minute overview: what Vantage catches, why Bittensor Track 1 solves geo-cloaking, and when wallets integrate it.",
    aliases: ["faq"],
    blocks: [
      {
        paragraphs: [
          "Vantage is a decentralized geo-cloaking detection and pre-click EIP-1193 RPC guard subnet built for Bittensor Track 1 (NetUID 682). Modern wallet drainers inspect visitor IP reputation and autonomous system numbers: US datacenter security crawlers receive a harmless documentation page, while real users in residential ISPs across Asia, Latin America, and Europe receive Permit2 or Seaport signature traps.",
        ],
        figureKind: "pipeline",
      },
      {
        heading: "When to use Vantage",
        bullets: [
          {
            text: "A dApp or airdrop claim looks clean from a cloud server, and you want deterministic DOM, JS AST, and calldata diffs from residential vantage points.",
          },
          {
            text: "You want a pre-click JSON-RPC firewall returning error -32000 inside MetaMask, Rabby, or EIP-6963 wallets before any signing dialog opens.",
          },
          {
            text: "You need cryptographic witness transcripts signed with hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 keys and anchored as 32-byte keccak256 commitments.",
          },
        ],
      },
      {
        heading: "What Vantage is not",
        bullets: [
          {
            lead: "Not a centralized cloud scanner.",
            text: "Centralized security APIs run from datacenter ASNs that drainer kits trivially fingerprint and evade. Track 1 Yuma Consensus aligns incentives for authentic residential miners.",
          },
          {
            lead: "Not an on-chain HTML dump.",
            text: "Raw DOM snapshots remain off-chain in local SQLite WAL storage for sub-millisecond reads. Subtensor stores only Metagraph state and encrypted CRv3 weights on NetUID 682.",
          },
          {
            lead: "Not an unverified claim set.",
            text: "Checkpoint #2 delivers live Finney NetUID 682 bootstrap CRv3 proof (neuron_count: 1), pure-Rust vantage-rs execution, FIPS 204 ML-DSA-65 + PBQC RTT verification in vantage-services, Docker UID 10001 sandbox, and 31/31 Foundry tests. Unwired primitives (TranscriptCommitment Merkle, Blinded Epoch Nullifier) and Phase 4 items (MPC-TLSNotary, zkVM STARKs, x402 billing) remain separated on the roadmap.",
          },
        ],
      },
    ],
  },
  {
    id: "quick-start",
    group: "Start here",
    title: "Quick start",
    lead: "Boot the local Rust cluster, probe a geo-cloaked drainer kit, and load the Chrome MV3 RPC guard in under two minutes.",
    blocks: [
      {
        heading: "1. Start the local Vantage cluster",
        paragraphs: [
          "The single-binary Rust engine (vantage-rs) serves the HTTP gateway, cloaking inspector API, Yuma CRv3 simulator, and SQLite WAL cache on port 8080.",
        ],
        codeBlock: {
          title: "Terminal · Run Rust cluster",
          language: "bash",
          code: `cargo run --manifest-path rust/Cargo.toml --bin vantage -- cluster --host 127.0.0.1 --port 8080`,
          caption: "Boots the Axum gateway, telemetry feed, and simulator endpoints on 127.0.0.1:8080.",
        },
      },
      {
        heading: "2. Run a differential probe",
        paragraphs: [
          "Dispatch POST /v1/scan against the local Permit2 cloaking canary or any public origin. The validator compares the US-DC datacenter baseline against regional residential witness snapshots.",
        ],
        codeBlock: {
          title: "POST /v1/scan",
          language: "bash",
          code: `curl -X POST http://127.0.0.1:8080/v1/scan \\
  -H "Content-Type: application/json" \\
  -d '{"target_url":"http://127.0.0.1:8090/permit2-kit","target_region":"LATAM-BR"}'`,
          caption: "Returns cloaking_delta, decoded EVM selectors, evidence_hash, and quarantine verdict.",
        },
      },
      {
        heading: "3. Load the Chrome MV3 extension",
        paragraphs: [
          "Open chrome://extensions, enable Developer Mode, and click Load unpacked pointing at the extension/ directory. Any eth_sendTransaction or eth_signTypedData_v4 call on a flagged origin is blocked with JSON-RPC error -32000 before the wallet prompt opens.",
        ],
      },
    ],
  },
  {
    id: "pipeline",
    group: "Start here",
    title: "Architecture overview",
    lead: "End-to-end execution from SSRF-pinned origin fetch to Yuma CRv3 weights and EVM registry commitments.",
    blocks: [
      {
        paragraphs: [
          "Every probe passes through five deterministic stages designed so neither malicious dApp servers nor Sybil miners can spoof verdicts.",
        ],
        figureKind: "pipeline",
      },
      {
        heading: "Five-stage data flow",
        bullets: [
          {
            lead: "S1 Target Normalization & SSRF Guard.",
            text: "Normalizes IDNA hostnames, blocks RFC1918/loopback spoofing, and strips sensitive URL parameters or session tokens before egress.",
          },
          {
            lead: "S2 DNS Pinning & TLS Leaf SHA-256.",
            text: "Pins resolved A/AAAA records prior to TCP connect and captures peer certificate SHA-256 fingerprints across baseline and witness hops.",
          },
          {
            lead: "S3 Regional Residential Quorum.",
            text: "Dispatches isolated Playwright UID 10001 probes across APAC-ID, APAC-SG, LATAM-BR, and EU-DE with a read-only EIP-6963 sentinel (0x000...dEaD).",
          },
          {
            lead: "S4 Relativistic RTT, PQC & Yuma CRv3.",
            text: "Enforces 200 km/ms fiber RTT physics, hybrid ML-DSA-65 + Ed25519 witness signatures, 1/k /24 Sybil decay, and Commit-Reveal v3 weights.",
          },
          {
            lead: "S5 Pre-Click -32000 Gate & EVM Anchor.",
            text: "Quarantines cloaked origins inside the wallet RPC firewall and commits 32-byte keccak256 domain and evidence hashes to VantageThreatRegistry.sol.",
          },
        ],
      },
    ],
  },
  {
    id: "probing",
    group: "Core Protocol",
    title: "Residential vs Decoy Probing",
    lead: "How differential DOM, JS AST, and EIP-712 calldata comparison exposes ASN-fenced wallet drainers.",
    blocks: [
      {
        paragraphs: [
          "Geo-cloaked drainer kits behave like benign landing pages when queried from AS16509 (AWS) or AS15169 (Google Cloud), while injecting wallet-draining Permit2 or Seaport payloads when accessed from residential broadband ASNs such as AS7713 (Telkom Indonesia) or AS28573 (Claro Brasil).",
        ],
        metrics: {
          caption: "Differential signal comparison between US-DC baseline and regional residential exits.",
          rows: [
            { label: "US-DC Baseline (AS16509)", value: "HTTP 200 · 184 ms", note: "Clean governance docs decoy", tone: "green" },
            { label: "APAC-ID Witness (AS7713)", value: "94% DOM Delta", note: "Permit2.permitTransferFrom 0x30f28b7a", tone: "red" },
            { label: "EU-DE Witness (AS3320)", value: "Seaport Hook", note: "fulfillBasicOrder 0xfb0f3ee1", tone: "red" },
            { label: "WAF / Challenge Page", value: "0.30x Partial", note: "Distinguished cleanly from false positives", tone: "yellow" },
          ],
        },
      },
      {
        heading: "Hardened UID 10001 Sandbox",
        paragraphs: [
          "Playwright miners execute inside an unprivileged container (UID 10001) hardened with 14 IPv4 and 6 IPv6 iptables DROP rules, blocking cloud metadata endpoints (169.254.169.254) and internal RFC1918 networks. A read-only EIP-6963 provider sentinel captures calldata without signing authority.",
        ],
      },
    ],
  },
  {
    id: "security",
    group: "Core Protocol",
    title: "Relativistic RTT & PQC ML-DSA-65",
    lead: "Cryptographic witness attestation and physical speed-of-light bounds preventing proxy spoofing, plus Checkpoint #2 integrity.",
    blocks: [
      {
        paragraphs: [
          "To prevent a miner sitting in a single datacenter from renting residential SOCKS proxies across regions, Vantage validates multi-anchor fiber round-trip times alongside post-quantum witness signatures.",
        ],
        codeBlock: {
          title: "PBQC Relativistic RTT Bound",
          language: "rust",
          code: `// 200 km/ms speed of light in optical fiber, 1.35x routing meander, 45ms jitter tolerance
let min_rtt_ms = 2.0 * great_circle_km / 200.0;
let max_rtt_ms = (2.0 * great_circle_km * 1.35 / 200.0) + 45.0;
if observed_rtt_ms < min_rtt_ms || observed_rtt_ms > max_rtt_ms {
    geo_score = 0.0; // Superluminal or cross-continent relay violation -> Hard Gate slash
}`,
          caption: "2-step /rtt-challenge/init + /complete protocol gates geo_score >= 0.70.",
        },
      },
      {
        heading: "Hybrid Post-Quantum Witnessing & Core Primitives",
        paragraphs: [
          "Egress witness attestations support hybrid Ed25519 + pure-Rust NIST FIPS 204 ML-DSA-65 (fips204 crate) signatures alongside PBQC relativistic RTT challenges in vantage-services. The 4-leaf TranscriptCommitment Merkle tree and Blinded Epoch Prefix Nullifier are implemented and unit-tested in vantage-core, scheduled for Phase 4 end-to-end runtime wire-up.",
        ],
      },
      {
        heading: "Checkpoint #2 Live Status vs Phase 4 Roadmap",
        figureKind: "comparison",
      },
    ],
  },
  {
    id: "yuma",
    group: "Core Protocol",
    title: "Yuma CRv3 Consensus",
    lead: "Deterministic Hard Gates, 1/k shared /24 Sybil decay, 0.25x datacenter caps, and Commit-Reveal v3 weight submission.",
    blocks: [
      {
        paragraphs: [
          "Validators never trust miner self-reported verdicts. Every witness payload undergoes independent HTML re-parsing, rotating secret canary verification, and 5-factor Yuma scoring before encrypted CRv3 submission to Bittensor NetUID 682.",
        ],
        codeBlock: {
          title: "vantage-core / reward.rs",
          language: "rust",
          code: `S_i = (
  0.35 * correctness
+ 0.25 * geo_score
+ 0.20 * (0.60 * consensus_score + 0.40 * discovery_novelty)
+ 0.10 * evidence_quality
+ 0.10 * speed_score   // L_floor = 800ms
) * tier_multiplier    // 1.0x Residential | 0.25x Datacenter
  * sybil_factor       // 1/k inside shared /24 IP cluster`,
          caption: "Normalized u16 weight vectors sum strictly to 65535 and settle via drand CRv3.",
        },
      },
      {
        heading: "Verified NetUID 682 Testnet Proof",
        metrics: {
          caption: "Live Bittensor Testnet Commit-Reveal v3 evidence anchored in Checkpoint #2.",
          rows: [
            { label: "Subnet NetUID", value: "682", note: "Bittensor Testnet active", tone: "green" },
            { label: "CRv3 Block / Extrinsic", value: "8606802-0006", note: "reveal_round 34607588", tone: "green" },
            { label: "Datacenter Cap", value: "0.25x", note: "1.00x reserved for residential ASNs", tone: "yellow" },
            { label: "Canary / RTT Failure", value: "0.000000", note: "Immediate Hard Gate zero-out", tone: "red" },
          ],
        },
      },
    ],
  },
  {
    id: "math-registry",
    group: "Core Protocol",
    title: "On-chain Threat Registry",
    lead: "Compact 32-byte keccak256 commitments in VantageThreatRegistry.sol with O(1) lookups and false-positive revocation.",
    aliases: ["economics"],
    blocks: [
      {
        paragraphs: [
          "When a /24 residential quorum corroborates cloaking above threshold, validators emit a deterministic 32-byte reportId and anchor compact hashes on EVM via VantageThreatRegistry.sol. Wallets verify domain status in O(1) gas without fetching HTML blobs.",
        ],
        codeBlock: {
          title: "contracts/src/VantageThreatRegistry.sol",
          language: "solidity",
          code: `struct ThreatReport {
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
  returns (bool flagged, bytes32 latestReportId, uint16 cloakingDeltaBps, uint40 timestamp);`,
          caption: "Validated with 31/31 Foundry unit, fuzz, and invariant tests.",
        },
      },
      {
        heading: "Model A Unit Economics Reference",
        figureKind: "economics",
      },
    ],
  },
  {
    id: "runtime",
    group: "Runtime & Tools",
    title: "Rust Cluster & API",
    lead: "Single-binary Tokio + Axum gateway architecture, SSRF-safe proxy allowlist, and SQLite WAL hot paths.",
    blocks: [
      {
        paragraphs: [
          "Vantage isolates Bittensor v11 Python RPC and Playwright browser work from the latency-critical Rust HTTP gateway. The Next.js /api/gateway proxy strictly allowlists 8 (method, path) pairs with a 256 KiB body cap, manual redirects, and server-side credential injection.",
        ],
        metrics: {
          caption: "Gateway endpoints served by vantage-rs on port 8080.",
          rows: [
            { label: "POST /v1/scan", value: "Differential Probe", note: "Baseline US-DC vs residential witness diff", tone: "green" },
            { label: "POST /v1/rpc", value: "Pre-Click Gate", note: "Returns JSON-RPC -32000 on flagged origins", tone: "red" },
            { label: "GET /v1/telemetry", value: "Quorum & RTT", note: "Per-miner weights, /24 decay, ML-DSA-65 state" },
            { label: "POST /v1/simulate", value: "Yuma CRv3 Lab", note: "Live Sybil/canary/RTT stress testing" },
          ],
        },
      },
    ],
  },
  {
    id: "rpc-guard",
    group: "Runtime & Tools",
    title: "Chrome MV3 RPC Guard",
    lead: "MAIN/ISOLATED MessageChannel bridge protecting MetaMask, Rabby, and EIP-6963 providers before a signature prompt renders.",
    blocks: [
      {
        paragraphs: [
          "The Chrome MV3 extension injects a lightweight EIP-1193/EIP-6963 wrapper that snapshots request arguments synchronously to defeat async TOCTOU property-getter traps before forwarding mutating methods over a private MessageChannel.",
        ],
        codeBlock: {
          title: "JSON-RPC -32000 Enforcement",
          language: "json",
          code: `{
  "jsonrpc": "2.0",
  "error": {
    "code": -32000,
    "message": "Vantage Guard blocked Permit2.permitTransferFrom on cloaked origin"
  },
  "blocked": true,
  "cloaking_delta": 0.94
}`,
          caption: "Fails closed in < 3 ms on cached origins before wallet confirmation dialogs open.",
        },
      },
    ],
  },
  {
    id: "benchmarks",
    group: "Runtime & Tools",
    title: "Benchmarks & Security",
    lead: "Measured Rust vs Python speedups from vantage.exe bench and adversarial security guarantees.",
    blocks: [
      {
        paragraphs: [
          "Moving hot-path ABI Keccak-256 hashing, HTML selector parsing, and Yuma CRv3 weight normalization into pure Rust removes Python GIL bottlenecks from the validation loop.",
        ],
        metrics: {
          caption: "Verified vantage-rs hot-path benchmark speedups vs Python baseline.",
          rows: [
            { label: "Keccak-256 Registry ABI", value: "553x faster", note: "Zero-allocation Rust tiny-keccak vs pure-Python Keccak-256", tone: "green" },
            { label: "Yuma CRv3 Weight Math", value: "13.3x faster", note: "Sub-ms u16 65535 normalization across cohort", tone: "green" },
            { label: "HTML Drainer Parser", value: "6.6x faster", note: "Deterministic AST + selector extraction", tone: "green" },
            { label: "Hybrid PQC Sign + Verify", value: "3.17 ms", note: "Pure-Rust FIPS 204 ML-DSA-65 + Ed25519", tone: "default" },
          ],
        },
      },
    ],
  },
];
