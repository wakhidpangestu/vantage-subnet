# Vantage - Track 1 & Bitstarter Pitch Deck (10 Slides)

**Project:** Vantage (`wakhidpangestu/vantage-subnet`)  
**Track:** Track 1 - Build a Subnet ($11,000 Pool + Bitstarter Incubation Slot)  
**Tagline:** *"See what scanners miss. Stop geo-cloaked drainers."*

---

## Slide 1: Title & Thesis
- **Vantage:** Decentralized Geo-Cloaking Web3 Drainer Detection Subnet on Bittensor.
- **Core Wedge:** Closing the **pre-click blind spot** before a user ever connects a wallet or sees a signature prompt.
- **Built Today:** Working Bittensor v11 (`11.3.7`) subnet, ASN verifier, Playwright IPv4/IPv6 sandbox, Yuma CRv3 simulator, `validator_consensus` gateway (`/v1/scan`, `/v1/check`, `/v1/rpc`), Chrome MV3 extension, optional Solidity registry, Next.js 15 dashboard, and 5-job zero-skip CI.

---

## Slide 2: The Problem - Geo-Cloaked Drainers Beat Centralized Scanners
- Modern Drainer-as-a-Service kits inspect **GeoIP, ASN, and browser/wallet fingerprints** before serving payloads.
- **What US Datacenter Scanners See:** Clean protocol docs, art galleries, or harmless 200/404 decoys.
- **What Residential Users in APAC, LATAM & EU See:** Active `Permit2`, `Seaport`, `UniversalRouter`, `setApprovalForAll`, blind `eth_sign`, and Solana `signAllTransactions` drainers.
- **Why Post-Connect Simulators Aren't Enough:** Tools like Blockaid and Blowfish run *after* the user lands on the site and triggers a signing prompt. Centralized proxy pools are rapidly fingerprinted and blacklisted.

---

## Slide 3: The Solution - Decentralized Multi-Vantage Discovery + Pre-Click Guard
- **Layer 1 (Async Bittensor Subnet):** Validators dispatch nonced, sr25519-signed probes across globally distributed residential/mobile miners, comparing a US-DC baseline against regional DOM and runtime RPC witnesses.
- **Layer 2 (Sub-250ms Pre-Click Consumer Wedge):**
  - `GET /v1/check`: Zero-credit cached blocklist + punycode homograph (`xn--`) detection.
  - `POST /v1/rpc`: EIP-1193 pre-sign guard blocking `Permit2`, `Seaport`, `uint256.max` approvals, blind `eth_sign`, and flagged origins with JSON-RPC `-32000`.
  - **Chrome MV3 Extension (`extension/`):** Intercepts `window.ethereum` and `eip6963` in real time.

---

## Slide 4: Multi-Region Cloaking Verification & Sandbox Security
- **Prose-Safe Static + Dynamic Detection:** `drainer_parser.py` + ephemeral Playwright Chromium (`browser_prober.py`) with a read-only EIP-1193/EIP-6963 (`0x000...dEaD`) and Solana stub, zero private keys, and `page.route` SSRF/method blocking.
- **Container Egress Firewall:** `deploy/sandbox-entrypoint.sh` enforces IPv4 `iptables` + IPv6 `ip6tables` rules (`VANTAGE_REQUIRE_BROWSER_SANDBOX=1` -> `VANTAGE_SANDBOX_VERIFIED=1`) before dropping to UID `10001`.
- **Cryptographic Witnesses:** `sign_runtime_witness` / `verify_runtime_witness` and `scripts/egress_witness_server.py` bind `(uid, hotkey, nonce, egress_ip)` and separate `canary_beacon_passed` from physical `egress_verified`.

---

## Slide 5: Incentive Design & Yuma CRv3 Anti-Gaming (`30%` Weight)
- **Fail-Closed Hard Gate (`subnet/reward.py`):** `0.0` immediately on invalid evidence, failed canary, `geo_score < 0.70`, or bounded latency breach (`5000ms` Tier-1 / `12000ms` Tier-2).
- **5-Factor Formula + Tier Multipliers:** `residential` / `mobile` earn **`1.0x`**; `datacenter` earns **`0.25x`** (automatically overridden via `subnet/asn_verifier.py` on AWS/GCP/Azure/Hetzner/OVH ASNs & CIDRs); unknown tiers fail closed to `0.0`.
- **Sybil & Weight-Copying Defenses:** Prefix-level `/24` Sybil `1/k` decay regardless of `dom_hash`, equivocation rejection (`0.0`), cross-`/24` consensus (`1.0` vs `0.50`), `800ms` latency floor, canary EMA reset (`0.0`), `u16` quantization (`sum == 65535`), and **Commit-Reveal v3 (`CRv3`)** modeled in `simulator/yuma_sim.py`.

---

## Slide 6: Pre-Click MV3 Extension, RPC Guard & Optional EVM Registry
- **MV3 Extension (`extension/`):** `MAIN` world `inpage.js` wraps EIP-1193/EIP-6963 providers, `content.js` relays to `background.js`, calling `GET /v1/check` and `POST /v1/rpc`.
- **Deterministic On-Chain Commitment (`contracts/src/VantageThreatRegistry.sol` + `api/registry_bridge.py`):**
  - Pure-Python `Keccak-256` matches Solidity `anchorReport(domainHash, evidenceHash, cloakingDeltaBps, targetRegion)` for O(1) `isDomainFlagged` consumer checks.
  - Bittensor Subtensor remains the sole source of truth for miner/validator consensus and weight setting.

---

## Slide 7: Reconciled Unit Economics (Model A - Net Operating Surplus)
- **Async Caching Advantage:** `600s` domain cooldown + `<250ms` cache hits compress probe COGS to **`$0.35 - $0.65 / 1,000 scans`** vs **`$2.50 - $4.00`** blended revenue (**`80% - 85%`** gross margin).
- **Model A Break-Even Reconciliation (`/v1/economics`):**
  - Fixed gateway & baseline cluster ops (`$1,800/mo`) and variable COGS are paid first.
  - **Model A BEP:** **`$2,250 MRR`** (vs `$11,250 MRR` under alternative Model B if ops relied solely on a 20% treasury slice).
  - **Conservative Target (`$3,200 MRR`):** Covers `$1,800/mo` ops + **`$760/mo` net surplus** allocated `50%` Buyback & Lock dTAO Alpha / `30%` Active Pool Bonus / `20%` Treasury (`live_billing_enabled: false` in Hackathon MVP).
- **Residential Miner ROI:** Zero-GPU node (`$5 - $15/mo`) earns `4x` per unit score over VPS (`0.25x`).

---

## Slide 8: Live Telemetry, Local Cluster & Demo Flow
- **One-Command Reproducibility (`scripts/run_local_cluster.py` / `START.bat`):**
  - Launches canary server (`:8090`: `/`, `/permit2-kit`, `/seaport-kit`, `/clean`), 5 regional miners (`APAC-ID`, `LATAM-BR`, `APAC-SG` Sybil pair, `EU-DE` `AS24940`), validator loop, FastAPI `:8080`, and Next.js 15 `:3000`.
- **Live Inspector Panels (`web/`):**
  1. `CloakingInspector`: Side-by-side US-DC clean baseline vs regional drainer payload + `registry_commitment`.
  2. `TelemetryBoard`: Live `tier_comparison` (`1.0x` vs `0.25x`), `/24` Sybil decay, and 3-tier chain verification honesty.
  3. `YumaSimulatorPanel`: Interactive `POST /v1/simulate` (`u16_sum == 65535`) & Model A breakdown.
  4. `PreClickGuardShowcase`: Live `/v1/check` & `/v1/rpc` `-32000` blocking demo.

---

## Slide 9: Go-To-Market & Official Hackathon Roadmap
- **Two-Sided Flywheel:**
  - **Supply:** Zero-GPU Docker miner + `1.0x` residential scarcity rewards across APAC/LATAM/EU.
  - **Demand:** Free `Open Feed` (`GET /v1/feed`, `GET /v1/check`) + MV3 wedge -> 3-5 wallet/RPC design partners -> `Builder` (`$199/mo`), `Growth` (`$999/mo`), `Enterprise` (`$3,500+/mo`) post-Mainnet.
- **Official Schedule (`UTC+8` / `WIB`):**
  - **Checkpoint #1 (Dec 6, 2026 23:59 UTC+8 / 22:59 WIB):** Proposal (`xCL8Loac`).
  - **Phase 3 (Dec 7 - Dec 18, 2026 23:59 UTC+8):** Funded `tTAO` Testnet NetUID + CRv3, 2-3 physical egress hosts running `egress_witness_server.py`, live Docker sandbox logs.
  - **Checkpoint #2 (Dec 22, 2026 23:59 UTC+8 / 22:59 WIB):** Working Prototype (`tUCKuQgw`).
  - **Phase 4 & Final (Jan 2 - Jan 12, 2027 23:59 UTC+8 / 22:59 WIB):** 72h Testnet burn-in, demo video, final submission (Announcement: **Jan 19, 2027 UTC+8**).

---

## Slide 10: Verification & Bitstarter Ask
- **Engineering Verification Today:** 5-job zero-skip GitHub Actions CI (`python`, `bittensor-v11`, `browser-prober`, `web`, `foundry`) + end-to-end cluster integration suite (`tests/test_wave7_e2e_cluster.py`).
- **Transparent Phase 3 External Tasks:** Public `tTAO` NetUID + CRv3 registration, 2-3 physical multi-region egress hosts, and live Docker daemon `iptables`/`ip6tables` logs.
- **Bitstarter & Track 1 Ask:** Track 1 1st-place support & Bitstarter incubation to fund Mainnet NetUID registration, onboard 25+ residential miners across APAC/LATAM/EU, and convert 3-5 wallet/RPC design partners onto the pre-click feed.
