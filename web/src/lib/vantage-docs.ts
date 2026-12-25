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
  figureKind?: "pipeline" | "economics" | "comparison" | "developer_console" | "extension_mcp";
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
          "Vantage is a decentralized geo-cloaking detection and pre-click wallet firewall subnet built for Bittensor Track 1 (NetUID 682) on a Hybrid Rust-First Runtime (vantage cluster binary + thin Python Bittensor v11.3.11 bridge + Foundry + Next.js 16 + Chrome MV3 + MCP Server). Some wallet drainers check where a visitor connects from: a security crawler in a datacenter receives a harmless page, while a home user receives Permit2, Seaport OrderComponents / BulkOrder, ERC20.transfer, or Solana signAllTransactions signature traps.",
        ],
        figureKind: "pipeline",
      },
      {
        heading: "When to use Vantage",
        bullets: [
          {
            text: "A dApp or airdrop claim looks clean from a cloud server, and you want deterministic DOM, JS AST, and calldata diffs across 8 region codes (APAC-ID, APAC-SG, APAC-VN, EU-DE, EU-GB, US-DC, US-EAST, LATAM-BR).",
          },
          {
            text: "You want a pre-click JSON-RPC firewall returning error -32000 inside MetaMask, Rabby, Phantom, OKX, Coinbase, Solflare, and EIP-6963 wallets before any signing dialog opens.",
          },
          {
            text: "You need vantage-tlsn (2PC-TLS, tlsn 0.1.0-beta.1) witness attestations (<32 KB redacted .presentation.tlsn) with a redacted TLS presentation cap (<= 25 ms) and geo-RTT physics (2(d+r)*1.35/200 km/ms + 45 ms jitter budget), a design that compares one US-DC baseline with 7 home regions (one has run so far), and 32-byte keccak256 commitments.",
          },
        ],
      },
      {
        heading: "What Vantage is not",
        bullets: [
          {
            lead: "Not a centralized cloud scanner.",
            text: "Centralized security APIs run from datacenter ASNs that drainer kits trivially fingerprint and evade. Track 1 Yuma Consensus aligns incentives for authentic residential miners, including home-lab nodes behind CGNAT via our outbound pull relay.",
          },
          {
            lead: "Not an on-chain HTML dump.",
            text: "Raw DOM snapshots remain off-chain in local SQLite WAL storage for sub-millisecond reads. Subtensor stores only Metagraph state and encrypted CRv3 weights on NetUID 682.",
          },
          {
            lead: "Not an unverified claim set.",
            text: "Hybrid Rust-First Runtime delivers the Dec 15, 2026 Finney NetUID 682 Mechanism v2 + Residential CGNAT settlement (last_step 8,664,943, head_block 8,664,964, LiquidAlphaOn=True, CommitReveal=True [period=1], Yuma=3, WeightsVersion=2010, neuron_count: 8 across 6 coldkeys / 8 hotkeys; Residential CGNAT UID 4 [AS142319, outbound vantage relay, 1.0x] = 0.828061 [82.81%, 122.2236 TAO-alpha], Validator #1 + reserve_burn_uid UID 0 = 0.085161 [8.52% reserve burn, div=1.0, 160.1710 TAO-alpha], Azure Indonesia UID 6 [48.193.41.41:8091, AS8075, 0.25x] = 0.083528 [12.3296 TAO-alpha], Azure HK UID 7 [20.205.40.66:8092, AS8075, 0.25x] = 0.003220 [0.4774 TAO-alpha]; CRv3 commits 8664293-0009, 8664432-0006, 8664541-0006, reveals 8,664,588 & 8,664,589, 9 live blind canaries, Epoch 43 80.33% reserve-burn fallback), live Subtensor EVM Testnet VantageThreatRegistry.sol v3 deployment (Chain ID 945, 0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F), Mechanism v2 (Single-Mech + Liquid Alpha, quality-floored Reserve Burn to UID 0, 5-kit blind canary rotation, cross-prefix collusion 1/N decay, 0.50 false-positive penalty, non-cloaked phishing_risk detection, 3-way Python/Rust/TypeScript fixed-point parity), pure-Rust Tier-0 revm 43.0.3 / LiteSVM 0.18.4 + Tier-1 rquickjs 0.15 (2 MiB) & tract-onnx 0.23 + Tier-2 UID 10001 Playwright BrowserPool (Lightpanda CDP-compatible) + vantage-tlsn (tlsn 0.1.0-beta.1, <32 KB .presentation.tlsn) + redacted TLS presentation cap (<= 25 ms) and geo-RTT (2(d+r)*1.35/200 km/ms + 45 ms jitter budget), CGNAT outbound relay, 77/77 Foundry tests, 854 CI tests, Chrome MV3 extension, Telegram Guard (@vantage_subnet_bot via the Try dropdown), zero-dep Python/JS integrator quickstarts, and MCP server (vantage_verify_tx). Videos: https://youtu.be/QcQGquOzdqk (Pitch 01:12) and https://youtu.be/C5SYoOmjCgY (Demo 01:07).",
          },
        ],
      },
      {
        heading: "Try It: RPC Guide, Demo API Key & Integrations",
        paragraphs: [
          "Generate a scoped 1,000-credit demo API key below and copy live integration snippets for your DEX, backend service, Chrome MV3 wallet extension, or Telegram group bot.",
        ],
        figureKind: "developer_console",
      },
    ],
  },
  {
    id: "rpc-explainer",
    group: "Start here",
    title: "What is RPC & Pre-Sign Guard?",
    lead: "A plain-English guide to how JSON-RPC calls work and how Vantage stops wallet drainers before a signature popup ever opens.",
    aliases: ["rpc"],
    blocks: [
      {
        paragraphs: [
          "Every Web3 website uses an RPC (Remote Procedure Call) connection to ask your wallet or blockchain node to read balances and send transactions. Think of node providers like Alchemy, Infura, or Helius as the phone line to your bank: they faithfully deliver whatever signing request the dApp puts in front of you.",
          "Vantage is NOT a replacement blockchain node. Instead, Vantage adds a security bouncer right in front of your wallet signing screen using GET /v1/check (page load) and POST /v1/rpc (pre-sign check), returning JSON-RPC error -32000 whenever a site hides Permit2, Seaport, or Solana drainer prompts behind residential-only geo-cloaking.",
        ],
      },
      {
        heading: "Three-step pre-sign verification",
        bullets: [
          {
            lead: "1. Spot geo-cloaked sites:",
            text: "Cloud crawlers often see a harmless blog while home ISPs receive wallet drainer scripts. Residential Bittensor NetUID 682 miners compare both views.",
          },
          {
            lead: "2. Decode what the contract really asks:",
            text: "Before MetaMask, Rabby, or Phantom asks you to approve, Vantage inspects ERC-20 approve, Permit2, Seaport zero-consideration orders, and Solana signAllTransactions payloads.",
          },
          {
            lead: "3. Block before click:",
            text: "Wallets and dApp frontends halt dangerous prompts with error -32000 so users never sign away assets by mistake.",
          },
        ],
      },
    ],
  },
  {
    id: "developer-console",
    group: "Start here",
    title: "API Keys & Integrations",
    lead: "Generate a demo API key (POST /v1/keys) and wire Vantage into DEX frontends, backends, Chrome MV3, or Telegram.",
    aliases: ["keys", "integrations", "telegram-bot"],
    blocks: [
      {
        paragraphs: [
          "Self-service demo keys (vtk_demo_...) start with 1,000 local metering credits (demo_metering_not_billing). Only the SHA-256 hash of each key is persisted in SQLite WAL; raw keys are returned once at creation. When VANTAGE_API_BASE is unset on Vercel, the console issues an explicitly labeled offline_preview key so you can still test snippets cleanly.",
        ],
        figureKind: "developer_console",
      },
      {
        heading: "API Key Endpoints",
        metrics: {
          caption: "Parity-implemented across Python (api/server.py) and Rust (vantage-services).",
          rows: [
            { label: "POST /v1/keys", value: "vtk_demo_...", note: "Issues SHA-256 hashed 1,000-credit demo key with per-IP rate limiting", tone: "green" },
            { label: "GET /v1/keys/me", value: "X-API-Key", note: "Returns remaining credits and auth_mode (401 on invalid/missing key)", tone: "default" },
            { label: "POST /api/telegram", value: "@vantage_subnet_bot", note: "Live at https://t.me/vantage_subnet_bot · Vercel /api/telegram & clients/telegram/bot.py", tone: "default" },
          ],
        },
      },
    ],
  },
  {
    id: "quick-start",
    group: "Start here",
    title: "Quick start",
    lead: "Boot the local Rust cluster, probe a geo-cloaked drainer kit, and load the upgraded Chrome MV3 RPC guard in under two minutes.",
    blocks: [
      {
        heading: "1. Connect or boot the Vantage gateway",
        paragraphs: [
          "Configure your Next.js / Vercel dashboard via VANTAGE_GATEWAY_URL (e.g. https://48-193-41-41.sslip.io for the public testnet gateway, or your self-hosted HTTPS gateway endpoint), and optionally boot the single-binary Rust engine (vantage-rs) via vantage cluster to serve the HTTP gateway, cloaking inspector API, Yuma CRv3 simulator, and SQLite WAL cache.",
        ],
        codeBlock: {
          title: "Terminal · Run Rust cluster",
          language: "bash",
          code: `cargo run --manifest-path rust/Cargo.toml -p vantage-cli -- cluster`,
          caption: "Boots the Axum gateway, telemetry feed, canary, miners, and simulator endpoints on port 8080.",
        },
      },
      {
        heading: "2. Run a differential probe",
        paragraphs: [
          "Dispatch POST /v1/scan against any public origin. A gateway with miners configured compares its datacenter view with what the miners saw. On the public testnet gateway two cloud miners (UID 6 and UID 7) open the page since Dec 24, 2026. No home miner does, so the portal marks a quiet result as not confirmed (canonical field \"url\"; \"target_url\" is also accepted as an alias).",
        ],
        codeBlock: {
          title: "POST /v1/scan",
          language: "bash",
          code: `# Local cluster from step 1. The public testnet gateway is https://48-193-41-41.sslip.io
curl -X POST "http://127.0.0.1:8080/v1/scan" \\
  -H "Content-Type: application/json" \\
  -d '{"url":"https://app.uniswap.org","target_region":"APAC-ID"}'`,
          caption: "Returns cloaking_delta (quarantines at >= 0.45 gateway / 0.50 miner), decoded EVM selectors, evidence_hash, and verdict.",
        },
      },
      {
        heading: "3. Load & configure the Chrome MV3 extension",
        paragraphs: [
          "Open chrome://extensions, enable Developer Mode, and click Load unpacked pointing at clients/extension/ (or unzip vantage-guard-mv3.zip). Configure Gateway URL to https://48-193-41-41.sslip.io (or a local self-host loopback cluster with advisory fail-open), add an optional X-API-Key (HTTPS or loopback only), enable Strict Fail-Closed Mode if desired, and select any of the 8 canonical regions.",
        ],
      },
    ],
  },
  {
    id: "pipeline",
    group: "Start here",
    title: "Architecture overview",
    lead: "End-to-end execution from SSRF-pinned origin fetch and CGNAT pull relay to Yuma CRv3 weights and EVM registry commitments.",
    aliases: ["architecture"],
    blocks: [
      {
        paragraphs: [
          "Every probe passes through five deterministic stages designed so neither malicious dApp servers nor Sybil miners can spoof verdicts. Home-lab miners behind ISP CGNAT pull challenges outbound through our authenticated relay without exposing inbound router ports.",
        ],
        figureKind: "pipeline",
      },
      {
        heading: "Five-stage data flow",
        bullets: [
          {
            lead: "S1 Tier-0 State-Diff & SSRF Guard.",
            text: "Runs local EVM (revm 43.0.3) & Solana (LiteSVM 0.18.4) pre-sign state-diff + intent mismatch detection, normalizes IDNA hostnames, and blocks RFC1918/loopback spoofing.",
          },
          {
            lead: "S2 Tier-1 rquickjs 0.15 (2 MiB) & tract-onnx 0.23.",
            text: "Pins resolved A/AAAA records prior to TCP connect and evaluates scripts in an rquickjs 0.15 (2 MiB) QuickJS sandbox with randomized zero-key EIP-6963 honey-wallet injection + tract-onnx 0.23 origin risk signal.",
          },
          {
            lead: "S3 Tier-2 Two-View Check & CGNAT Relay.",
            text: "Escalates to hardened UID 10001 Playwright BrowserPool (Lightpanda CDP-compatible) comparing 1 US-DC datacenter baseline against 7 planned home regions (APAC-ID, APAC-SG, APAC-VN, EU-DE, EU-GB, US-EAST, LATAM-BR). One home region (APAC-ID) has run so far. The comparison exposes Permit2, Seaport OrderComponents / BulkOrder, ERC20.transfer, and Solana signAllTransactions cloaking diffs.",
          },
          {
            lead: "S4 vantage-tlsn (2PC-TLS), PBQC RTT & Yuma CRv3.",
            text: "Verifies <32 KB redacted .presentation.tlsn witnesses (tlsn 0.1.0-beta.1), redacted TLS presentation cap (<= 25 ms) plus geo-RTT physics (2(d+r)*1.35/200 km/ms + 45 ms jitter budget), asymmetric consensus between the two views, 1/k /24 Sybil decay, and Commit-Reveal v3 weights.",
          },
          {
            lead: "S5 Pre-Click -32000 Gate & Merkle v3 Anchor.",
            text: "Quarantines cloaked origins inside the Chrome MV3 RPC guard and MCP server (vantage_verify_tx), and anchors per-epoch OZ StandardMerkleTree roots on VantageThreatRegistry.sol (77/77 Foundry tests).",
          },
        ],
      },
      {
        heading: "CGNAT Outbound Pull Relay",
        paragraphs: [
          "Most residential ISPs (IndiHome, Biznet, mobile 4G/5G) place home nodes behind Carrier-Grade NAT where inbound bt.ServeAxon ports are unreachable. Vantage ships an authenticated outbound pull relay in Rust (rust/crates/vantage-services/src/relay.rs, vantage relay, vantage miner --relay-url, vantage validator --relay-url) and Python (subnet/relay.py RelayPullWorker).",
        ],
        bullets: [
          {
            lead: "Strict UID-Hotkey Binding:",
            text: "Relay brokers enforce miner_uid_bindings so a hotkey can pull and submit only for its bound UID, blocking cross-UID impersonation.",
          },
          {
            lead: "Bounded Queues & E2E Proof:",
            text: "Per-miner challenge queues enforce bounded capacity and TTL eviction; E2E tests verify validator -> /relay/enqueue -> worker /relay/pull -> /relay/submit scores geo_score = 1.0.",
          },
        ],
      },
    ],
  },
  {
    id: "probing",
    group: "Core Protocol",
    title: "Residential vs Decoy Probing",
    lead: "How differential DOM, JS AST, and EIP-712 calldata comparison exposes ASN-fenced wallet drainers inside a UID 10001 BrowserPool.",
    blocks: [
      {
        paragraphs: [
          "A geo-cloaked drainer kit behaves like a benign landing page when queried from a cloud network such as AS16509 (AWS) or AS15169 (Google Cloud), and serves a Permit2 or Seaport payload to home connections. On Dec 23, 2026, 6 of 696 live listed phishing sites (0.86%) hid from our cloud machine. The protocol has 8 region codes: APAC-ID, APAC-SG, APAC-VN, EU-DE, EU-GB, US-DC, US-EAST, and LATAM-BR. One home region (APAC-ID) has run so far.",
        ],
        metrics: {
          caption: "Example of a cloaked site, written for illustration. The threshold and WAF rows are the real policy (gateway >= 0.45, miner >= 0.50).",
          rows: [
            { label: "US-DC Baseline (AS16509)", value: "HTTP 200 (example)", note: "Clean governance docs decoy", tone: "green" },
            { label: "APAC-ID Witness (AS7713)", value: "94% DOM delta (example)", note: "Permit2.permitTransferFrom 0x30f28b7a", tone: "red" },
            { label: "EU-DE Witness (AS3320)", value: "Seaport hook (example)", note: "fulfillBasicOrder 0xfb0f3ee1", tone: "red" },
            { label: "Cloaking Threshold", value: "0.45 GW / 0.50 Miner", note: "Deterministic delta cutoff in scan.rs & miner.py", tone: "default" },
            { label: "WAF / Challenge Page", value: "0.30x Partial", note: "403/429/503 verified via dom_hash without FP", tone: "yellow" },
          ],
        },
      },
      {
        heading: "Hardened UID 10001 Docker Sandbox (Dec 7, 2026)",
        paragraphs: [
          "The sandbox image runs Playwright inside an unprivileged Docker Engine 29.9.2 container (UID 10001) hardened with 18 iptables + 16 ip6tables OUTPUT lines (17 IPv4 + 15 IPv6 active DROP rules), blocking cloud metadata (169.254.169.254), RFC1918 private ranges, ::ffff:0.0.0.0/96, NAT64 (64:ff9b::/96 & 64:ff9b:1::/48), Teredo (2001::/32), and 6to4 (2002::/16). A randomized per-session zero-key EIP-6963 sentinel (e.g. 0xf729269Db8F6A2D16C954E07F574C7C04c2cC24B, stealth_globals_hidden: true, no_real_keys: true) and Solana stub capture RPC calls without signing authority. This was verified in Docker; the live testnet miners do not run in this container yet.",
        ],
      },
      {
        heading: "Playwright BrowserPool Benchmark (24 Probes @ Concurrency 4)",
        metrics: {
          caption: "Measured BrowserPool (recycle_after=32) vs cold single-launch Chromium baseline (artifacts/phase3/browser_pool_benchmark.json).",
          rows: [
            { label: "Probe Throughput", value: "6.81 vs 2.87 probes/s", note: "2.38x higher throughput at concurrency 4", tone: "green" },
            { label: "p50 Probe Latency", value: "360.94 ms vs 1,346.45 ms", note: "3.73x lower median probe time", tone: "green" },
            { label: "Peak Memory (RSS)", value: "607.23 MB vs 1,305.32 MB", note: "-53.5% (-53.48%) peak RSS reduction", tone: "green" },
            { label: "Context Leaks & Accuracy", value: "0 leaks · 100% acc", note: "12/12 drainer + 12/12 benign clean", tone: "green" },
          ],
        },
      },
    ],
  },
  {
    id: "security",
    group: "Core Protocol",
    title: "vantage-tlsn (2PC-TLS) & PBQC RTT",
    lead: "Redacted <32 KB vantage-tlsn (tlsn 0.1.0-beta.1) witness attestations with a <= 25 ms presentation cap and geo-RTT physics (2(d+r)*1.35/200 km/ms + 45 ms jitter budget), with internal fips204 inter-node signing.",
    blocks: [
      {
        paragraphs: [
          "To prevent a miner sitting in a single datacenter from renting residential SOCKS proxies across regions, Vantage validates vantage-tlsn (2PC-TLS, tlsn 0.1.0-beta.1) witness attestations (<32 KB redacted .presentation.tlsn) against multi-anchor PBQC RTT bounds (200 km/ms fiber optics speed, <= 25 ms local anchor check) and asymmetric consensus (a US-DC baseline against home regions, designed for 7, one run so far). Internally between miners, relays, and validators, messages are additionally signed with Ed25519 + pure-Rust NIST FIPS 204 ML-DSA-65 (fips204) as an internal inter-node PQC detail.",
        ],
        codeBlock: {
          title: "PBQC Relativistic RTT Bound (rust/crates/vantage-core/src/geo_rtt.rs)",
          language: "rust",
          code: `// c_fiber = 200 km/ms, meander = 1.35, residential jitter = 45 ms, superluminal tol = 0.95
let min_physical_rtt_ms = 2.0 * (d_km - radius_km).max(0.0) / 200.0;
let max_regional_rtt_ms = 2.0 * (d_km + radius_km) * 1.35 / 200.0 + 45.0;
if rtt_ms < min_physical_rtt_ms * 0.95 {
    // Superluminal violation -> geo_score = 0.0 (Hard Gate slash)
}
if (same_macro || d_km <= 3500.0) && rtt_ms > max_regional_rtt_ms {
    // Relay violation -> relay_suspected = true, confidence = 0.40 (< 0.70 gate)
} // Cross-macro anchor without same-macro match -> rejected at 0.25 confidence`,
          caption: "2-step POST /rtt-challenge/init + /complete protocol gates geo_score >= 0.70 across all 8 canonical regions.",
        },
      },
      {
        heading: "vantage-tlsn (2PC-TLS) Witnesses & Internal Inter-Node Signing",
        paragraphs: [
          "Rust miners run vantage-tlsn (tlsn 0.1.0-beta.1) to produce redacted <32 KB .presentation.tlsn 2PC-TLS proofs binding the exact regional HTTPS response and nonce served by the target origin (verifiable via POST /v1/witness/tlsn/verify and scored by the Rust validator). As an internal inter-node transport detail between miners, relays, and validators, envelopes are signed with Ed25519 + pure-Rust NIST FIPS 204 ML-DSA-65 (fips204 crate, CTX_WITNESS_V1 / CTX_EVIDENCE_V1) alongside epoch-scoped blinded_prefix_nullifier tokens (HMAC-SHA256 over prefix_cidr|epoch_id).",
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
    title: "Yuma CRv3 Consensus & Mechanism v2",
    lead: "Single-Mechanism + Liquid Alpha, Reserve Burn to UID 0, 5-kit blind canaries, 1/k Sybil & cross-prefix collusion decay, 0.50 false-positive penalty, and 3-way fixed-point parity.",
    blocks: [
      {
        paragraphs: [
          "Validators never trust miner self-reported verdicts. Every witness payload undergoes independent HTML re-parsing, 5-kit blind canary verification (geo-cloaked Permit2, Permit2 sweep, MetaMask airdrop phishing lure, clean decoy, nonce-seeded freshness trap), and 5-factor Yuma scoring before encrypted CRv3 submission to Bittensor NetUID 682. Vantage intentionally keeps all 256 UID slots in one cohesive mechanism with Liquid Alpha ON (liquid_alpha_enabled = True) and quality-floored Reserve Burn to UID 0 (QUALITY_EMISSION_TARGET = 0.60) rather than splitting capacity across a 2x128 dual-mechanism layout, preserving cross-region /24 quorum density while preventing mediocre or datacenter-only cohorts from capturing 100% of emissions.",
        ],
        codeBlock: {
          title: "vantage-core/src/reward.rs == subnet/reward.py == web/src/lib/yuma-mirror.ts",
          language: "rust",
          code: `S_i = (
  0.35 * correctness
+ 0.25 * geo_score
+ 0.20 * (0.60 * consensus_score + 0.40 * discovery_novelty)
+ 0.10 * evidence_quality
+ 0.10 * speed_score   // L_floor = 800ms
) * tier_multiplier    // 1.0x Residential | 0.50x Unverified | 0.25x Datacenter
  * sybil_factor       // 1/k inside shared /24 IP cluster
  * collusion_factor   // 1/N for cross-prefix relay mirrors (before ^2)
  * fp_trust_factor    // 0.50x + C_detect=0 on verified false positives
// Reserve burn: miner_units = trunc(clamp(top_ema / 0.60, 0, 1) * 1_000_000)
// remainder -> UID 0 (100% burn when zero miners pass Hard Gate)`,
          caption: "Zero-drift 3-way fixed-point parity (0 / 1,000,000 drift; u16 sum == 65535); verify offline with make prove-mechanism.",
        },
      },
      {
        heading: "Verified NetUID 682 Testnet Proof (Gate 2)",
        metrics: {
          caption: "Live Bittensor Finney Testnet Commit-Reveal v3 evidence anchored in artifacts/phase3/testnet_proof.json.",
          rows: [
            { label: "Subnet NetUID & Start", value: "682 · block 8606594", note: "Registered blk 8606585; CRv3 + Yuma3 active", tone: "green" },
            { label: "Multi-UID Cohort & Stakes", value: "neuron_count: 8 · 6 coldkeys", note: "UID 4 Residential CGNAT (1.0x via vantage relay), UID 0 Validator #1 + reserve_burn_uid, Azure Indonesia UID 6 & Azure HK UID 7 (0.25x AS8075) on separate coldkeys, all run by the team", tone: "green" },
            { label: "Dec 15 Settled CRv3 State", value: "last_step 8,664,943 · UID 4 82.81%", note: "CRv3 8664293-0009, 8664432-0006, 8664541-0006 (reveals 8,664,588 & 8,664,589): UID 4 0.828061 (122.2236 alpha), UID 0 reserve burn 0.085161 (160.1710 alpha), UID 6 0.083528, UID 7 0.003220; 9 blind canaries; Epoch 43 80.33% reserve-burn fallback", tone: "green" },
            { label: "Datacenter Cap & Gate", value: "0.25x / 0.000000", note: "1.00x residential vs 0.25x DC; 0.0 on canary/RTT fail", tone: "yellow" },
          ],
        },
      },
    ],
  },
  {
    id: "math-registry",
    group: "Core Protocol",
    title: "On-chain Threat Registry (v3)",
    lead: "Per-epoch OpenZeppelin StandardMerkleTree roots in VantageThreatRegistry.sol v3 with O(1) verifyThreat() and 77/77 Foundry tests.",
    aliases: ["economics"],
    blocks: [
      {
        paragraphs: [
          "One epoch is anchored so far, with 14 clean sites and no threats. By design, when a /24 residential quorum corroborates cloaking above threshold, a validator publishes one Merkle root per strictly increasing epoch (at most 256 epochs ahead) on Subtensor EVM Testnet (Chain ID 945, contract 0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F) via VantageThreatRegistry.sol v3, using python -m scripts.ops.publish_epoch_root, which builds the batch from verified scans, sends publishRoot (or publishRootQuorum with M-of-N signatures) and checks every leaf with verifyThreat afterwards. Wallets, DEXs, and explorers check inclusion via latestRoot(), getEpochRoot(uint64), and free eth_call verifyThreat(...) using the OpenZeppelin StandardMerkleTree double-hash layout.",
        ],
        codeBlock: {
          title: "contracts/src/VantageThreatRegistry.sol (v3 Per-Epoch Merkle)",
          language: "solidity",
          code: `struct EpochRoot {
  bytes32 root;        // sorted-pair Merkle root over double-hashed leaves
  uint32  leafCount;   // number of leaves in the epoch batch
  uint40  publishedAt; // block timestamp of publication
  uint16  signers;     // 1 or M-of-N EIP-712 quorum signer count
  bool    revoked;     // false-positive / emergency invalidation guard
  address publisher;   // validator or relayer address
}

function latestRoot() external view returns (uint64 epoch, EpochRoot memory data);
function getEpochRoot(uint64 epoch) external view returns (EpochRoot memory data);
function verifyThreat(
  uint64 epoch, bytes32 domainHash, bytes32 presentationCommitment,
  bytes32 regionCode, uint8 verdict, bytes32[] calldata proof
) external view returns (bool);`,
          caption: "Validated with 77/77 Foundry unit, fuzz, invariant, and 3-pass security audit tests (0 skips).",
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
    lead: "Single-binary Tokio + Axum gateway architecture, CGNAT relay CLI, SSRF-safe proxy allowlist, and SQLite WAL hot paths.",
    blocks: [
      {
        paragraphs: [
          "Hybrid Rust-First Runtime isolates Bittensor v11.3.11 Python RPC and Tier-2 browser work from the latency-critical Rust HTTP gateway (vantage cluster binary), paired with Foundry contracts, Next.js 16 web UI, Chrome MV3 extension, and MCP server (vantage_verify_tx). The Next.js /api/gateway proxy strictly allowlists 15 (method, path) pairs (including /v1/merkle/latest, /v1/merkle/proof, /v1/witness/tlsn/verify, and /mcp) with a 256 KiB body cap, manual redirects, and server-side credential injection.",
        ],
        metrics: {
          caption: "Gateway endpoints served by vantage-rs on port 8080 plus CGNAT relay endpoints.",
          rows: [
            { label: "POST /v1/scan", value: "Differential Probe", note: "Baseline US-DC vs witness diff (cloaked at delta >= 0.45)", tone: "green" },
            { label: "GET /v1/check & POST /v1/rpc", value: "Pre-Click Gate", note: "Zero-credit check + JSON-RPC -32000 calldata firewall", tone: "red" },
            { label: "GET /v1/telemetry & /v1/feed", value: "Quorum & Threat Feed", note: "Per-miner weights, /24 decay, vantage-tlsn, live is_simulated=0", tone: "default" },
            { label: "GET /v1/merkle/latest & POST /v1/merkle/proof", value: "v3 Merkle Explorer", note: "OZ StandardMerkleTree roots, proofs & verifyThreat calldata", tone: "green" },
            { label: "POST /v1/witness/tlsn/verify & /mcp", value: "2PC-TLS & MCP", note: "Verify .presentation.tlsn proofs + JSON-RPC 2.0 MCP tools", tone: "default" },
            { label: "POST /v1/simulate & /v1/economics", value: "Yuma CRv3 Lab", note: "Sybil/canary/RTT stress testing + Model A BEP ($2,250 MRR)", tone: "default" },
            { label: "POST /relay/enqueue | /pull | /submit", value: "CGNAT Pull Relay", note: "vantage relay & miner --relay-url with miner_uid_bindings", tone: "green" },
          ],
        },
      },
    ],
  },
  {
    id: "chrome-mv3-rpc-guard",
    group: "Runtime & Tools",
    title: "Chrome MV3 & MCP Guard",
    lead: "3-step Chrome/Brave MV3 installation, direct .zip download, and 1-click MCP Server (vantage_verify_tx) setup for AI agents.",
    aliases: ["rpc-guard", "extension", "mcp"],
    blocks: [
      {
        heading: "Install Chrome MV3 Extension & MCP Server",
        paragraphs: [
          "Download vantage-guard-mv3.zip below to protect MetaMask, Rabby, Phantom, OKX, Coinbase, Solflare, and EIP-6963 wallets in 3 steps, or copy the 1-click MCP Server config (vantage_verify_tx) for Stdio MCP and Cursor agents.",
        ],
        figureKind: "extension_mcp",
      },
      {
        paragraphs: [
          "The upgraded Chrome MV3 extension injects a MAIN-world wrapper (inpage.js) across window.ethereum, window.ethereum.providers[], EIP-6963 providers, Phantom, Rabby, OKX, Coinbase, and Solana providers (window.solana, window.phantom.solana, window.solflare). Arguments are snapshotted synchronously to defeat TOCTOU getter traps and routed over MessageChannel (or strict bridgeSecret-authenticated postMessage fallback) to content.js and background.js.",
        ],
        codeBlock: {
          title: "JSON-RPC -32000 Enforcement (POST /v1/rpc)",
          language: "json",
          code: `{
  "jsonrpc": "2.0",
  "error": {
    "code": -32000,
    "message": "Vantage Guard blocked Permit2 / Seaport zero-consideration drain on cloaked origin"
  },
  "blocked": true,
  "cloaking_delta": 0.94
}`,
          caption: "Example response. The extension waits for this answer before the wallet dialog opens.",
        },
      },
      {
        heading: "Pre-Sign /v1/rpc Calldata & Typed-Data Guard Matrix",
        metrics: {
          caption: "Signatures and typed-data structures decoded in rust/crates/vantage-services/src/gateway/guard.rs.",
          rows: [
            { label: "ERC-20 Approve & Transfer", value: "0x095ea7b3 / 0xa9059cbb", note: "Unlimited uint256.max / non-canonical spender + unexpected ERC20.transfer", tone: "red" },
            { label: "NFT Operator & EIP-2612", value: "0xa22cb465 / 0xd505accf", note: "setApprovalForAll(true) + permit() non-canonical spender checks", tone: "red" },
            { label: "Permit2 Signatures", value: "0x30f28b7a + EIP-712", note: "PermitSingle / PermitBatch / PermitTransferFrom / Witness", tone: "red" },
            { label: "Seaport Orders & BulkOrder", value: "0xfb0f3ee1 + OrderComponents", note: "Seaport 1.5/1.6 OrderComponents & BulkOrder zero-consideration guard", tone: "red" },
            { label: "Routers & Preflight eth_call", value: "0x3593564c / 0x5ae401dc", note: "Non-canonical UniversalRouter/SwapRouter02 + optional eth_call sim", tone: "yellow" },
            { label: "Solana Pre-Sign RPC Guard", value: "signAllTransactions+", note: "Blocks unverified signAllTransactions/signAndSendTransaction + SetAuthority/Assign/CloseAccount cues; passes verified jup.ag/raydium.io/orca.so/marinade.finance/tensor.trade/magiceden.io", tone: "red" },
          ],
        },
      },
      {
        heading: "Upgraded MV3 Extension Controls & Hardening",
        bullets: [
          {
            lead: "Multi-Wallet EVM + Solana Interception:",
            text: "Intercepts eth_sendTransaction, eth_signTypedData_v4, eth_sign, personal_sign, wallet_sendCalls, wallet_requestPermissions, wallet_addEthereumChain, wallet_watchAsset, plus Solana signTransaction, signAllTransactions, signAndSendTransaction, and signMessage.",
          },
          {
            lead: "8 Regions, Health Pill & Fail-Closed Policy:",
            text: "Popup configures Gateway URL (public HTTPS gateway https://48-193-41-41.sslip.io, or local self-host loopback), all 8 canonical regions, live Gateway Health pill (GET /health), advisory Fail-Open default with 1-click Strict Fail-Closed toggle, persisted 20-entry Guard History with Clear button, and X-API-Key HTTPS transport protection (refuses plaintext non-loopback http://).",
          },
          {
            lead: "Top-Frame Isolation, Decoded Banner & Popup-Only 5m Override:",
            text: "Top-frame-only GET /v1/check (window === window.top), DOM createElement + textContent warning banner (zero innerHTML), popup-only 5-minute origin override (rejecting sender.tab), deterministic vantage-guard-mv3.zip SHA-256 sync check, and live Chromium E2E test (tests/e2e/test_extension_e2e.py).",
          },
        ],
      },
    ],
  },
  {
    id: "benchmarks",
    group: "Runtime & Tools",
    title: "Benchmarks, Corpus & CI",
    lead: "Measured Rust timings, Playwright BrowserPool RAM, Live Top-20 DeFi + 20 synthetic drainer patterns, offline 16-attack prover, and 854 unique CI tests.",
    blocks: [
      {
        paragraphs: [
          "Moving hot-path ABI Keccak-256 hashing, HTML selector parsing, and Yuma CRv3 weight normalization into pure Rust removes Python GIL bottlenecks, while Playwright BrowserPool slashes browser probe RSS by 53.5%.",
        ],
        metrics: {
          caption: "Verified vantage bench release timings (2,000 iters, Linux CI vs Windows baseline).",
          rows: [
            { label: "Drainer HTML Parse", value: "30.68 us (CI) / 51.58 us (Win)", note: "32,592 ops/s on Linux CI", tone: "green" },
            { label: "Keccak-256 Report ID", value: "2.37 us (CI) / 3.65 us (Win)", note: "421,775 ops/s zero-allocation tiny-keccak", tone: "green" },
            { label: "4-Epoch Yuma CRv3 Math", value: "95.86 us (CI) / 204.85 us (Win)", note: "10,432 ops/s normalized u16 sum=65535", tone: "green" },
            { label: "Hybrid PQC Sign + Verify", value: "1,645.64 us (607.67 ops/s)", note: "Pure-Rust FIPS 204 ML-DSA-65 + Ed25519", tone: "default" },
          ],
        },
      },
      {
        heading: "Empirical Accuracy & Live Corpus (artifacts/phase3/wild_corpus_benchmark.json)",
        metrics: {
          caption: "73-case synthetic benchmark + Live Top-20 DeFi fetch (110 external JS) + 30-case held-out synthetic drainer-pattern corpus.",
          rows: [
            { label: "73-Case DeFi / Drainer Suite", value: "73/73 · F1 = 1.0", note: "FPR = 0.0, Recall = 1.0 across benign & cloaked kits", tone: "green" },
            { label: "Live Top-20 DeFi Reachability", value: "20/20 HTTP 200 · 0 WAF", note: "110 external JS bundles; 240.40 ms p50 / 2,609.96 ms p95 parse", tone: "green" },
            { label: "Live DeFi False Positives", value: "0/20 (0.0% FPR)", note: "0% live DeFi FPR (9/20 raw Web3 signal sites cleared pre-diff)", tone: "green" },
            { label: "30-Case Held-Out Synthetic Corpus", value: "20/20 Recall · 0/10 FP · F1 = 1.0", note: "Synthetic snippets modeled on public kit write-ups, not live pages", tone: "green" },
          ],
        },
      },
      {
        heading: "6-Job Zero-Skip GitHub Actions CI Matrix (854 Unique Automated Tests)",
        metrics: {
          caption: "Authoritative 6-job CI matrix (truth-locked 2026-12-25) with 0 skipped enforced on rust/parity, bittensor-v11, browser-prober, and foundry.",
          rows: [
            { label: "rust", value: "202/202 Cargo + 19/19 parity", note: "79 core + 90 services + 1 cli + 8 revm 43.0.3 + 15 rquickjs 0.15 + 7 LiteSVM 0.18.4 + 2 tract-onnx 0.23 + fmt + clippy + bench + prove_mechanism.py --require-rust", tone: "green" },
            { label: "python", value: "513 unique (494 job + 19 parity)", note: "494 non-parity + 19 parity (12 core + 7 mechanism v2; 27 of the non-parity tests run zero-skip in dedicated jobs) + 16-attack red-team + quickstart + zero em-dash", tone: "green" },
            { label: "bittensor-v11", value: "38/38 (0 skip)", note: "Real bittensor==11.3.11 SDK, CRv3 bittensor-drand, btauth/1, and Subtensor weight proofs", tone: "green" },
            { label: "browser-prober", value: "18/18 (0 skip)", note: "16 BrowserPool/sandbox tests + 2 live Chrome MV3 Chromium E2E tests", tone: "green" },
            { label: "foundry", value: "77/77 (0 skip)", note: "77 unit, fuzz, invariant & 3-pass security audit tests on VantageThreatRegistry.sol v3 (CI forge prints 76: two Roots invariants reported as one run)", tone: "green" },
            { label: "web", value: "62/62 + tsc + next build", note: "pnpm --frozen-lockfile, 62/62 proxy (15 routes), integrator quickstarts, Yuma v2 mirror parity, Merkle, Telegram @vantage_subnet_bot, and UI validation tests", tone: "green" },
          ],
        },
      },
    ],
  },
];
