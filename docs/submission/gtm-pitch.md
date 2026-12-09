# Go-To-Market (GTM) & Pitch Strategy (10% Judging Weight)

## 1. Positioning & Core Wedge

- **Project:** **Vantage** (Geo-Cloaking Web3 Drainer Detection Subnet on Bittensor Track 1)
- **Tagline:** *"See what scanners miss. Stop geo-cloaked drainers."*
- **Core Problem:** Modern Web3 wallet drainers and phishing kits inspect visitor IP, ASN, and browser/wallet fingerprints, serving benign pages to centralized US datacenter security scanners while delivering active drainer payloads (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `Seaport`, `UniversalRouter`, `increaseAllowance`, `multicall`, `eth_sendTransaction`, `eth_signTypedData_v4`, `eth_sign`, Solana `signAllTransactions`) to residential users in APAC, LATAM, and EU.
- **Complementary Decentralized Geo-Cloaking Detection Layer & Open Feed:** Existing transaction simulation engines (such as Blockaid and Blowfish) protect wallets by simulating transaction calldata and state changes during signing flows, while centralized threat feeds crawl primarily from datacenter ASNs. Vantage acts as a **complementary decentralized geo-cloaking detection layer and open threat feed** that wallets, RPC providers, and simulation engines can ingest before and during navigation, powered by the **right runtime for each boundary**:
  1. **Sub-ms Rust Pre-Click Wallet Firewall (`vantage` binary: `GET /v1/check`, `POST /v1/rpc`, Chrome MV3 `extension/`):** Executes sub-millisecond local/in-process `/v1/check` and `/v1/rpc` firewall inspection (Linux CI release `vantage bench`: `30.68 us` drainer parsing, `2.37 us` Keccak report ID, `95.86 us` 4-epoch Yuma), blocking punycode homographs, cached cloaked domains, dangerous calldata selectors (`Permit2`, `Seaport`, `approve` `uint256.max`), and blind `eth_sign` requests with JSON-RPC `-32000` before any signing prompt reaches the user's wallet.
  2. **Async Bittensor v11 CRv3 Discovery Subnet (Thin Python + Playwright):** Multi-region residential miners perform 5 to 12 second asynchronous probes and corroborate cloaking diffs and `evidence_hash` commitments on Subtensor.
- **Primary Buyers:**
  1. **Web3 Wallets & Security Blocklist Maintainers** needing pre-navigation coverage in APAC/LATAM/EU (`GET /v1/check`, `GET /v1/feed`).
  2. **RPC Providers & DEX Frontends** protecting regional users via `POST /v1/rpc` and optional `VantageThreatRegistry.sol` O(1) lookups (`isDomainFlagged`).
  3. **Regional Exchanges & DeFi Protocols (Brand SOC)** needing verifiable multi-region evidence (`evidence_hash` + regional DOM diff) to accelerate domain registrar and hosting takedowns.

---

## 2. Two-Sided Network Bootstrapping Strategy

A Bittensor geo-vantage subnet succeeds only when **supply** (geographically diverse residential miners + credible validators) and **demand** (security consumers pulling the threat feed) reinforce each other.

### Side A: Supply Bootstrapping (Miners)
1. **Low-Friction Residential Miner Kit (Zero-GPU Entry):**
   - A Vantage miner runs on a lightweight Linux host, mini-PC, or home-lab node using the single `vantage-rs` / `vantage.exe` binary (`vantage cluster`) or `deploy/docker-compose.browser-sandbox.yml` (IPv4/IPv6 egress firewall via `deploy/sandbox-entrypoint.sh`).
   - Hardware barrier is under `$15/mo` in incremental power/bandwidth, enabling broad regional community onboarding.
2. **Region Scarcity & 4x Residential Advantage:**
   - `VANTAGE_TIER_MULTIPLIERS` pays **`1.0x`** for residential/mobile ASNs vs **`0.25x`** for datacenter/VPS nodes (enforced by `subnet/asn_verifier.py`), while prefix-level `/24` Sybil decay (`1/k` regardless of `dom_hash`) blocks VPS farms from diluting honest operators.
   - Regional consensus (`>= 2` distinct `/24` prefixes for `1.0`, `0.50` lone discovery credit) rewards early miners bringing fresh prefixes online in **APAC-ID, APAC-SG, APAC-VN, LATAM-BR, EU**.
3. **Community Distribution Channels:**
   - Bittensor miner communities (Discord/Telegram), regional Web3 security guilds in Southeast Asia and LATAM, and DePIN/home-lab operators.
4. **CGNAT / Home-Lab Outbound Relay Architecture (Implemented in Rust + Python):**
   - Most consumer residential ISPs (IndiHome, Biznet, mobile 4G/5G) operate behind Carrier-Grade NAT (CGNAT) where raw inbound `bt.ServeAxon` ports are unreachable. Vantage ships a working authenticated outbound pull-worker relay in both Rust (`vantage relay` / `vantage miner --relay-url`, `rust/crates/vantage-services/src/relay.rs`) and Python (`subnet/relay.py` `RelayPullWorker`), allowing home-lab miners to long-poll `POST /relay/pull` over outbound HTTPS and return signed `VantageProbeSynapse` evidence to `POST /relay/submit` with zero open inbound router ports (E2E verified scoring `geo_score == 1.0`).

### Side B: Validator Onboarding
1. **Target Validator Personas:**
   - **Web3 Security Research Labs & Audit Firms:** Monitor drainer campaigns and inject newly observed phishing URLs into rotating validator queues (`vantage-validator --targets-file`) while earning Yuma dividends.
   - **RPC Providers & Wallet Security Teams:** Direct, zero-markup access to verified multi-region threat telemetry plus custom private canary verification.
2. **Operational Guardrails:**
   - `600s` global domain cooldown, fail-closed `CallerGuard` auth, CRv3 (`bittensor-drand`) anti-weight-copying hyperparameters, `subnet/asn_verifier.py` overrides, and `scripts/servers/egress_witness_server.py` attestations.

### Side C: Demand Funnel (Free Open Feed & MV3 Wedge -> Design Partners -> SLA API)
1. **Top of Funnel - Free Public Feed & Chrome MV3 Guard (`GET /v1/feed`, `GET /v1/check`, `extension/`):**
   - Any wallet maintainer or community researcher can ingest live confirmed geo-cloaked drainer records (`is_simulated = 0`) and test the Chrome MV3 Pre-Click Guard at `$0/mo` (`Open Feed` tier).
2. **Mid Funnel - Wallet & RPC Design Partner Pilots (3-5 Partners Post-Hackathon):**
   - 90-day pilot API keys (`POST /v1/scan`, `POST /v1/rpc`, webhook alerts) for regional wallets, DeFi frontends, and APAC/LATAM exchanges in exchange for false-positive feedback.
3. **Conversion - Paid Commercial SLA Tiers (Post-Mainnet):**
   - Convert high-volume pilots into `Builder` (`$199/mo`), `Growth` (`$999/mo`), and `Enterprise` (`$3,500+/mo`) tiers for guaranteed cache SLAs, `10+` region coverage, signed DOM diffs, and STIX/JSON feeds (`live_billing_enabled: false` during Hackathon MVP).

---

## 3. Path from Hackathon Testnet to Bitstarter & Mainnet

| Stage | Window | Key GTM & Network Milestones |
| :--- | :--- | :--- |
| **Stage 1: Checkpoint #1 & Testnet Launch** | Nov 30 - Dec 9, 2026 | Submit Proposal (`docs/submission/proposal-checkpoint-1.md`, due Dec 9, 2026 23:59 UTC+8 / 22:59 WIB), register public Bittensor Testnet NetUID + CRv3 (`scripts/ops/testnet_ops.py`), deploy 1 Validator + 2-3 physically separate regional egress hosts running `egress_witness_server.py`, and capture live Docker sandbox logs. |
| **Stage 2: Checkpoint #2 & Final Hackathon Demo** | Dec 13, 2026 - Jan 12, 2027 | Submit Checkpoint #2 Working Prototype (`docs/submission/proposal-checkpoint-2.md`, due Dec 22, 2026 23:59 UTC+8 / 22:59 WIB), monitor Holiday Break (Dec 23, 2026 - Jan 3, 2027), run 72-hour Testnet burn-in (Phase 4 Jan 4 - Jan 11, 2027), and deliver 2-3 minute demo video + 10-slide pitch (`docs/submission/pitch-deck.md`) by Jan 12, 2027 23:59 UTC+8 / 22:59 WIB. |
| **Stage 3: Bitstarter Incubation / Mainnet Prep** | Q1 - Q2 2027 | Apply Track 1 1st-place Bitstarter incubation (Reward Announcement Jan 16, 2027 UTC+8) to fund Mainnet NetUID registration; onboard 25+ residential miners across 10+ APAC/LATAM/EU ASNs and 3-5 security-lab validators. |
| **Stage 4: Commercial Flywheel** | Q3 2027+ | Convert 5+ wallet/RPC/exchange design partners onto commercial SLA feeds, pass `$2,250 - $3,200 MRR` operating break-even (`750,000` scans/mo BEP under Model A in `docs/economics.md`), and activate the 50/30/20 net-surplus dTAO buyback/active-pool/treasury policy. |

---

## 4. Scope Honesty Snapshot (Codebase Verified vs External Prerequisites)

### Implemented Architecture
- **Option A Rust-First Hot Path (`rust/`):** `vantage-core`, `vantage-services`, `vantage-cli` (`vantage-rs` / `vantage.exe` single binary `vantage cluster`, `vantage relay`, `vantage miner --relay-url`, `tokio`, `axum`, `reqwest`+`rustls` DNS-pinned SSRF prober, `rusqlite` WAL `BEGIN IMMEDIATE`, `tiny-keccak` commitment parity, `subtle` constant-time HMAC, Hard Gate + Yuma math).
- **Python Bittensor v11 CRv3 Bridge, Sandbox & Wedge (`subnet/`, `deploy/`, `simulator/`, `api/`, `extension/`, `contracts/`, `web/`, `scripts/`):** `CallerGuard` fail-closed auth; `subnet/relay.py` CGNAT `RelayPullWorker`; `asn_verifier.py` datacenter overrides (26 cloud/VPS ASNs); modern EVM + Solana drainer parser + `structural_dom_hash` dynamic consensus; pooled read-only Playwright Profile B EIP-6963 `BrowserPool` (`2.38x` throughput, `-53.5%` peak RAM in `artifacts/phase3/browser_pool_benchmark.json`) + IPv4/IPv6 `sandbox-entrypoint.sh`; `egress_witness_server.py`; `testnet_ops.py`; Yuma + CRv3 simulator; `validator_consensus` gateway + `/v1/check` + 1:1 EVM & Solana `/v1/rpc` + `/v1/simulate`; `73`-case DeFi/drainer benchmark (`FPR = 0.0`, `Recall = 1.0`, `F1 = 1.0`) + live Top-20 DeFi (`20/20 HTTP 200`, `240.40 ms` p50 / `2,609.96 ms` p95 parse across 110 external JS bundles, `0/20` [`0.0%`] live DeFi FPR) & `30`-case held-out wild drainer benchmark (`artifacts/phase3/wild_corpus_benchmark.json`, `20/20` wild drainer recall, `0/10` benign FP, `F1 = 1.0`); upgraded Chrome MV3 extension (8 canonical regions, multi-wallet EVM + Solana, `X-API-Key` HTTPS guard, Gateway Health pill, Fail-Closed toggle, Guard History, popup-only 5m override) verified live in Chromium (`tests/e2e/test_extension_e2e.py`); Foundry-tested `VantageThreatRegistry.sol` (`31/31`); 4-route Next.js 16 App Router UI (`/`, `/workbench`, `/architecture`, `/docs` + `/api/gateway/[...path]`); and a 6-job CI matrix (`443` total automated tests: `97/97` Cargo tests [41 core + 55 services + 1 cli] + `11/11` parity, `311` unique Python tests collected [`300` in `python` job + `11` parity], `36` `bittensor-v11`, `17` `browser-prober`, `4/4` `web`, and `31/31` `foundry`).

### Phase 3/4 External Gate Status (`3/4` Verified, `1/4` Pending External)
1. **Verified - Gate 1 Live Docker Sandbox Runtime (`artifacts/phase3/docker_sandbox_proof.json`):** Non-root `UID 10001`, `18 iptables + 16 ip6tables` `OUTPUT` lines, and Playwright EIP-6963 sentinel (`0xf729269Db8F6A2D16C954E07F574C7C04c2cC24B`) verified on live Docker Engine.
2. **Verified - Gate 2 Finney Testnet NetUID 682 Multi-UID Dual-Validator CRv3 (`artifacts/phase3/testnet_proof.json`):** Registered `NetUID 682`, enabled CRv3 + Yuma3 (`block 8616539`, `neuron_count: 6` across `4` coldkeys / `6` hotkeys [UIDs 0, 2, 3 share owner coldkey], `0.4 tTAO` Validator #2 stake, Validator #2 `8616333-0008` revealed on-chain at round `34645029`, Validator #1 `8616375-0006` committed for round `34646471`) + Subtensor EVM Testnet `VantageThreatRegistry` (`0x44B01f2A29Ad7a0c7396686bBD56aB25c3346C42`).
3. **Pending External - Gate 3 Physical Multi-Region Egress Hosts:** 2-3 physically separate VPS/residential hosts running `egress_witness_server.py` (`egress_verified=true`, `multi_region_independent=true`) and public relay endpoint for home-lab CGNAT miners.
4. **Verified - Gate 4 Public Web Dashboard & Gateway URL:** Public HTTPS portal deployed at `https://vantage-subnet.vercel.app` (`web/` Next.js 16 App Router UI + `/api/gateway/[...path]` proxy).
