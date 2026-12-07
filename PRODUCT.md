# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

- **Primary audience:** Protocol & Bittensor operators, subnet evaluators, and security engineers inspecting NetUID 682, Yuma CRv3 anti-collusion weights, Hybrid PQC (`Ed25519 + NIST FIPS 204 ML-DSA-65`), PBQC-inspired relativistic RTT bounds, and zkTLS-ready evidence commitments.
- **Secondary users:** Web3 dApp users and wallet security teams using the Chrome MV3 Pre-Click Firewall extension (`extension/`) and the `/workbench` live differential inspector.

## Product Purpose

Vantage is a Bittensor Track 1 subnet and pre-click security firewall that catches geo-cloaked Web3 wallet drainers before a user signs. Datacenter scanners see clean decoy pages while residential users in APAC, LATAM, and EU receive malicious Permit2, Seaport, or approval drainers. Vantage coordinates multi-region residential miners in isolated browser sandboxes, scores probes with `/24` Sybil decay and relativistic fiber RTT limits, and turns consensus into sub-millisecond `-32000` JSON-RPC blocks and 32-byte EVM registry commitments.

## Positioning

Unlike post-click transaction simulators (Blockaid, Blowfish) or centralized cloud scanners that geo-cloaked drainer kits fingerprint and evade, Vantage verifies what a URL actually serves from decentralized residential vantage points, proves witness integrity with Hybrid PQC (`Ed25519 + ML-DSA-65`), enforces `200 km/ms` fiber RTT physics against proxy spoofing, and settles miner weights on Bittensor (`NetUID 682`) via Commit-Reveal v3.

## Operating Context

- **Web routes (Next.js 16):** `/` (Persuade + protocol command surface), `/workbench` (Operate: Live Cloaking Inspector, Telemetry & 3D Signal Map, Yuma CRv3 Simulator, Pre-Click RPC Guard), `/architecture` (Read: Hybrid Rust-First Runtime, PQC/PBQC-RTT/zkTLS-Ready specs, `VantageThreatRegistry.sol`, Tokenomics).
- **Browser Extension (Chrome MV3):** Unpacked extension popup (`extension/popup.html`, 340px+ compact viewport) + inpage/content/background pre-sign firewall enforcing `-32000` blocks and syncing visually with the Web app.
- **Backend runtime:** Single-binary Rust `vantage-rs` cluster (`:8080` gateway, `:8090` canary, `:8091..:8095` miners) plus thin Python edge for Bittensor v11 CRv3 and Playwright Docker sandbox.

## Capabilities and Constraints

- **Must preserve:** `VantageMark` swept chevron V-logo (`web/src/components/brand/VantageLogo.tsx`), light and dark theme support, all 3 routes (`/`, `/workbench`, `/architecture`), all live gateway API endpoints (`/health`, `/v1/scan`, `/v1/check`, `/v1/rpc`, `/v1/feed`, `/v1/telemetry`, `/v1/simulate`, `/v1/economics`) via `/api/gateway/[...path]`, Chrome MV3 runtime & security guarantees, and 6-job zero-skip CI (`python`, `bittensor-v11`, `browser-prober`, `web`, `foundry`, `rust`).
- **Must replace:** Discard the old RBP template copycat aesthetic (`BevelCard` cut corners, `CornerPlus` crosshairs, `AsciiWaves` dot-matrix noise, `STEP 01-04` eyebrows/kickers, generic equal icon cards, hardcoded fake chart numbers, and the mismatched warm-cream/orange Chrome extension popup).
- **Copy hygiene:** Strictly zero em-dashes (`\u2014`) across all code, UI, docs, and tests.
- **Honest claims:** Never fabricate live Gate 3 (2-3 external physical VPS witnesses) or Gate 4 (public Vercel URL) before provisioning; distinguish live Checkpoint #2 features (`NetUID 682` CRv3, `ML-DSA-65`, `geo_rtt`, `tls_cert_sha256` 4-leaf Merkle, UID `10001` Docker sandbox) from Phase 4 Mainnet R&D (MPC-TLSNotary, SP1/RISC Zero zkVM, permissionless ZK registry).

## Brand Commitments

- **Logo:** Swept chevron V-mark (`VantageMark`, inspired by the 2026 Bittensor Hackathon radial V blade) paired with crisp `Vantage` wordmark.
- **Surface integrity:** No AI-slop templates, no generic purple/indigo neon gradients, no warm-cream/beige extension surfaces, and complete visual unity between the Web application and Chrome MV3 Extension.

## Evidence on Hand

- Live Bittensor Testnet `NetUID 682` (`artifacts/phase3/testnet_proof.json`): block `8606802`, CRv3 extrinsic `8606802-0006`, `reveal_round 34607588`.
- Live Docker Browser Sandbox (`artifacts/phase3/docker_sandbox_proof.json`): UID `10001`, 14 `iptables` + 6 `ip6tables` DROP rules, EIP-6963 sentinel verified.
- Pure-Rust engine (`rust/target/release/vantage.exe`): 60/60 Cargo tests, 24/24 Foundry fuzz+invariant tests, 256+5 Pytest, 4/4 Web tests, 6/6 CI green (`e9b652f`).
- Absences: Gate 3 physical multi-region VPS witnesses and Gate 4 public Vercel URL remain pending external VPS provisioning.

## Product Principles

1. **Instrument truth over marketing theater:** Show real gateway states, real Rust/Testnet telemetry, and honest simulation/mainnet labels.
2. **Protocol authority first:** Lead immediately with NetUID 682, PQC ML-DSA-65, relativistic RTT physics, and Yuma CRv3 guarantees without fluffy filler.
3. **One unified design language:** Web routes and the Chrome MV3 Extension share one deliberate typographic, tonal, and semantic system.
4. **Speed and restraint on Operate surfaces:** `/workbench` and the extension popup optimize for rapid inspection, exact tabular numerals, and clear blocked/safe states.
5. **Accessible craft:** AA+ contrast across light and dark modes, zero undersized functional text below 11px, full keyboard focus, and reduced-motion support.
