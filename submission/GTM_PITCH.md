# Go-To-Market (GTM), Market Sizing & Pitch Strategy (10% Judging Weight)

## 1. Positioning & Core Wedge

- **Project:** **Vantage** (Geo-Cloaking Web3 Drainer Detection Subnet on Bittensor Track 1, Finney **NetUID 682**)
- **Tagline:** *"See what scanners miss. Stop geo-cloaked drainers."*
- **Core Problem:** Some Web3 wallet drainers and phishing kits inspect visitor IP, ASN, and browser/wallet fingerprints, serving benign pages to centralized US datacenter security scanners while delivering active drainer payloads (`Permit`, `Permit2`, `EIP-7702`, `setApprovalForAll`, `approve`, `Seaport`, `UniversalRouter`, `increaseAllowance`, `multicall`, `eth_sendTransaction`, `eth_signTypedData_v4`, `eth_sign`, Solana `signAllTransactions`) to residential users in APAC, LATAM, and EU.
- **Complementary Decentralized Geo-Cloaking Detection Layer & Open Feed:** Existing transaction simulation engines (such as Blockaid and Blowfish) protect wallets by simulating transaction calldata and state changes during signing flows, while centralized threat feeds crawl primarily from datacenter ASNs. Vantage acts as a **complementary decentralized geo-cloaking detection layer and open threat feed** that wallets, RPC providers, exchanges, and autonomous AI agents can ingest before and during navigation, powered by the **right runtime for each boundary**:
  1. **Sub-ms Rust Pre-Click Wallet Firewall (`vantage` binary: Tier-0 `revm 43` + `LiteSVM`, Tier-1 `QuickJS` + `tract-onnx`, `GET /v1/check`, `POST /v1/rpc`, Chrome MV3 `clients/extension/`):** Executes sub-millisecond local/in-process `/v1/check` and `/v1/rpc` firewall inspection (`0.97 us` payload parse, `2.07 us` calldata pre-filter, `28.58 us` static HTML drainer parse), blocking punycode homographs, cached cloaked domains, dangerous calldata selectors (`Permit2`, `Seaport`, `approve` `uint256.max`), and blind `eth_sign` requests with JSON-RPC `-32000` before any signing prompt reaches the user's wallet.
  2. **Async Bittensor v11 CRv3 Discovery Subnet (Thin Python + Playwright + `vantage-tlsn` MPC-TLS):** Multi-region residential miners perform 5 to 12 second asynchronous probes across 8 canonical regions and corroborate cloaking diffs, `vantage-tlsn` presentations, and `evidence_hash` commitments on Subtensor + Chain 945 `VantageThreatRegistry` v3 (`0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`).

---

## 2. Concrete First 3 Target Customer Cohorts & Ideal Customer Profiles (ICP)

| Cohort | Representative Targets | Economic Buyer | Acute Pain Point | Pilot Success KPI | Target Commercial Tier |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Consumer Self-Custody Browser Wallets** | EVM + Solana extension wallets (e.g., Rabby Wallet, Backpack, regional APAC self-custody wallets) | Head of Security / Extension Engineering Lead | Centralized datacenter simulators miss residential/ASN-cloaked drainers (`Permit2`, `Seaport`, `EIP-7702`, `signAllTransactions`) until after user click | Pre-click `-32000` interception rate & `< 25 ms` cached edge latency (`GET /v1/check`, `POST /v1/rpc`) | `$999/mo Growth` -> `$3,500+/mo Enterprise` |
| **2. Web3 RPC & Transaction Security Infrastructure Providers** | RPC gateways & wallet-security APIs (e.g., Alchemy, QuickNode, Ankr security teams, or complementary pre-click intelligence for Blockaid/Blowfish pipelines) | VP Infrastructure / Threat Intelligence Lead | Datacenter crawler IPs get fingerprinted by Inferno/Angel-style drainer kits, leaving APAC/LATAM geo-cloaked blind spots | Net-new geo-cloaked drainer catch rate backed by `vantage-tlsn` MPC-TLS + Chain 945 `VantageThreatRegistry` v3 Merkle proofs | `$3,500+/mo Enterprise` metered (`$1.00 - $3.00 / 1k` dynamic probes) |
| **3. Regional Licensed Exchanges & Bittensor Autonomous Agent Subnets** | APAC/global regulated exchanges (e.g., Indodax, Pintu Brand-Protection SOC) and autonomous DeFi agent teams integrating Vantage MCP (`vantage_verify_tx`, `vantage_check_origin`) prior to agent wallet signing | CISO / Agent Protocol Lead | Geo-targeted brand phishing domains evade US takedown crawlers; autonomous agents blindly sign malicious approvals | Geo-targeted brand phishing takedown lead time & zero malicious agent approvals via MCP JSON-RPC 2.0 | `$199/mo Builder` -> `$999/mo Growth` |

---

## 3. Verified Sourced Market Sizing (TAM / SAM / SOM) & Competitive TCO

### Verified Industry Citations
- **Grand View Research (Blockchain Security Market Report):** Global blockchain security market valued at **`$6.37B` (`$6,369.7M`) in 2025**, **`$7.6B` est. 2026**, projected to reach **`$31.3B` by 2033 (`22.4% CAGR`)**, with Asia Pacific highlighted as the fastest-growing region ([report page](https://www.grandviewresearch.com/industry-analysis/blockchain-security-market-report)).
- **Chainalysis 2026 Crypto Crime Report (2025 full-year data):** On-chain crypto scams received at least **`$14B`** (projected **`$17B+`** after attribution lag) with a **`+1,400%` YoY growth in impersonation scams**, alongside **`>$3.4B` in direct crypto hacks/thefts** ([Chainalysis testimony to the US Senate, Jan 14, 2026](https://www.aging.senate.gov/download/testimony_burns-koven-011426pdf?download=1) for scams, [The Block](https://www.theblock.co/post/382477/crypto-hack-2025-chainalysis) for hacks).
- **Scam Sniffer 2025 Annual Web3 Phishing Report:** **`$83.85M`** stolen across **`106,106` EVM victims in 2025** (following **`$494M`** across **`332k+` addresses in 2024**), with **`Permit` / `Permit2` signatures behind `38%` of the losses in cases `>$1M`** and **`EIP-7702`** account-abstraction signatures emerging post-Pectra (`https://drops.scamsniffer.io/scam-sniffer-2025-crypto-phishing-losses-fall-83-to-84m-as-permit-signatures-dominate/`).

### Bottom-Up TAM -> SAM -> SOM Derivation

| Layer | Scope & Bottom-Up Formula | Quantified Size |
| :--- | :--- | :--- |
| **TAM (Total Addressable Market)** | Global Blockchain Security Market (Grand View Research: `$6.37B` in 2025, `$7.6B` est. 2026, `$31.3B` by 2033 at `22.4% CAGR`), defending against `$14B - $17B+` annual crypto scams & `>$3.4B` hacks (Chainalysis) | **`$7.6B`** (2026 est.) -> **`$31.3B`** (2033) |
| **SAM (Serviceable Addressable Market)** | Runtime Web3 Wallet, RPC, Exchange Brand-SOC & AI-Agent Pre-Click / Transaction Security APIs (our assumption: ~`5% - 8%` of global blockchain security spend across ~`1,200` wallets, RPC providers, exchanges, and DeFi security teams at `$12k - $60k` ACV) | **`$380M - $600M / yr`** |
| **SOM (Year-1 Serviceable Obtainable Market)** | Bottom-up Year-1 B2B conversion aligned directly to [`docs/economics.md`](../docs/economics.md): **Milestone 1 (Operating BEP):** `2 Growth ($999) + 1 Builder ($199) + $53 PAYG = $2,250 MRR` (`$27k ARR`, `750,000` scans/mo); **Milestone 2 (Year-1 Target / Emission-Offset Scale):** `4 Enterprise ($3,500) + 8 Growth ($999) + 15 Builder ($199) = ~$24,977 MRR` (`~$300k ARR`, matching the `$15k - $25k MRR` emission-offset threshold in `docs/economics.md`) | **`$27k ARR` (BEP)** -> **`$180k - $300k ARR` (Year 1)** |

### Competitive Pricing & TCO Matrix

| Solution | Pricing Model | Indicative Monthly Cost / Rate | Geo-Cloaking Detection | Pre-Click `-32000` Guard | Verifiable On-Chain Proofs |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **DIY Commercial Residential Proxy + Browser Fleet** | Commercial residential bandwidth + Playwright fleet + SRE | `$2,500 - $6,000+/mo` TCO (our estimate) | Fingerprinted shared proxy pools | Custom build required | None (centralized) |
| **Blockaid / Blowfish** | Publicly noted custom sales-led enterprise B2B contracts | Custom enterprise contracts | Post-connect calldata simulation focus | Post-connect signing prompt | Proprietary SaaS |
| **Netcraft** | Sales-led enterprise takedown and threat intelligence | Custom enterprise contracts | [250+ residential nodes](https://www.netcraft.com/blog/detecting-cloaking-geofencing-evasion), operated privately | No public wallet RPC guard found | Closed service |
| **Vantage (NetUID 682)** | Transparent self-serve + metered (`$1.00 - $3.00 / 1k` dynamic probes vs `$0.35 - $0.65 / 1k` miner COGS) | **`$0` Open Feed** / **`$199/mo` Builder** / **`$999/mo` Growth** / **`$3,500+/mo` Enterprise** | Residential vs US-DC differential consensus (8 region codes, 1 residential region live) | Yes (`GET /v1/check`, `POST /v1/rpc`, Chrome MV3, MCP) | Yes (`vantage-tlsn` MPC-TLS + Chain 945 Merkle v3) |

---

## 4. Two-Sided Network Bootstrapping Strategy

A Bittensor geo-vantage subnet succeeds only when **supply** (geographically diverse residential miners + credible validators) and **demand** (security consumers pulling the threat feed) reinforce each other.

### Side A: Supply Bootstrapping (Miners)
1. **Low-Friction Residential Miner Kit (Zero-GPU Entry):** Single `vantage-rs` binary (`vantage cluster` / `vantage miner`) or `scripts/deploy/docker-compose.browser-sandbox.yml` (`UID 10001` IPv4/IPv6 firewall). Incremental hardware/power/bandwidth cost is `$5 - $15/mo`.
2. **Region Scarcity & 4x Residential Advantage:** `VANTAGE_TIER_MULTIPLIERS` pays **`1.0x`** for verified residential/mobile ASNs vs **`0.25x`** for datacenter/VPS nodes (`subnet/asn_verifier.py`), while `/24` IPv4 & `/48` IPv6 Sybil decay (`1/k` before `^2` sharpening) prevents VPS farms from diluting honest operators.
3. **CGNAT Outbound Pull Relay (Implemented in Rust + Python):** Consumer ISPs (IndiHome, Biznet, 4G/5G CGNAT) block inbound `bt.ServeAxon` ports. Vantage ships an authenticated outbound pull-worker relay (`vantage relay` / `vantage miner --relay-url`, `subnet/relay.py` `RelayPullWorker`), allowing home-lab miners to long-poll `POST /relay/pull` over outbound HTTPS with zero open router ports.
4. **Community Distribution Channels:** Bittensor miner communities (Discord/Telegram), APAC/LATAM Web3 security guilds, and DePIN/home-lab operators.

### Side B: Validator Onboarding
1. **Target Validator Personas:** Web3 security research labs, audit firms, RPC providers, and wallet security teams that inject newly observed phishing URLs (`vantage-validator --targets-file`) while earning `41%` validator-pool dTAO dividends.
2. **Operational Guardrails:** `600s` global domain cooldown, fail-closed `CallerGuard` auth, CRv3 (`bittensor-drand`) anti-weight-copying, `subnet/asn_verifier.py` overrides, and `vantage-tlsn` notary verification.

### Side C: Demand Funnel (Open Feed, Quickstarts & MV3/Telegram/MCP Wedge -> Design Partners -> SLA API)
1. **Top of Funnel - Free Public Feed, Zero-Dep Integrator Quickstarts, Chrome MV3, Telegram Guard (`@vantage_subnet_bot`) & MCP Server (`$0/mo` Open Feed):** Any wallet maintainer, exchange SOC, or AI agent developer can ingest confirmed geo-cloaked drainer records (`GET /v1/feed`), drop in zero-dependency [`examples/integrator_quickstart.py`](../examples/integrator_quickstart.py) or [`examples/integrator_quickstart.mjs`](../examples/integrator_quickstart.mjs) (`/v1/check`, `/v1/rpc` `-32000`, Chain 945 `isDomainFlagged(bytes32)`), test Chrome MV3 / `@vantage_subnet_bot` via the web navbar **Try** dropdown, or wire `python -m api.mcp_server` at `$0/mo`.
2. **Mid Funnel - 90-Day Design Partner Pilots (3-5 Partners Post-Hackathon):** Free pilot keys (`POST /v1/scan`, `POST /v1/rpc`, webhook alerts) across Cohorts 1-3 in exchange for false-positive telemetry and case studies.
3. **Conversion - Paid Commercial SLA Tiers (Post-Mainnet):** Convert pilots to `Builder` (`$199/mo`), `Growth` (`$999/mo`), and `Enterprise` (`$3,500+/mo`) tiers (`live_billing_enabled: false` during Hackathon MVP).

---

## 5. Path from Hackathon Testnet to Bitstarter & Mainnet

- **Live Mainnet NetUID Registration Burn Cost (Finney):** **`192.0563 TAO`** (`tau 192.056259498`, queried live on Finney 2026-12-13 via `btcli query subnet-registration-cost -n finney`), planned to be funded via Track 1 1st-place Bitstarter incubation + ecosystem grant rather than hackathon testnet spend.

| Stage | Window | Key GTM & Network Milestones |
| :--- | :--- | :--- |
| **Stage 1: Checkpoint #1 & Testnet Launch (Completed)** | Nov 30 - Dec 9, 2026 | Submitted Proposal (`submission/PROPOSAL_CHECKPOINT_1.md`), registered Finney Testnet `NetUID 682` + CRv3 + Yuma3 (`artifacts/phase3/testnet_proof.json`), verified Docker UID `10001` sandbox (`artifacts/phase3/docker_sandbox_proof.json`), and deployed Chain 945 `VantageThreatRegistry` v3 (`0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`). |
| **Stage 2: Checkpoint #2 & Final Submission (Active)** | Dec 13, 2026 - Jan 19, 2027 | Submit Checkpoint #2 Working Prototype (`submission/PROPOSAL_CHECKPOINT_2.md`, submitted Dec 23, 2026), keep the testnet running without a break since Dec 23, 2026, and deliver Final Submission + demo video (01:07) + 10-slide pitch (`submission/PITCH_DECK.md`) by **Jan 19, 2027 23:59 UTC+8 (22:59 WIB)** (internal pre-submit target **12:00 WIB**; keep live NetUID 682 neurons running continuously **Jan 19 - Jan 23, 2027**). |
| **Stage 3: Bitstarter Incubation / Mainnet Prep** | Q1 - Q2 2027 | Apply Track 1 1st-place Bitstarter incubation (Reward Announcement **Jan 23, 2027 UTC+8**) to fund Mainnet NetUID registration (`192.0563 TAO` live Finney benchmark); onboard 25+ residential miners across 10+ APAC/LATAM/EU ASNs and 3-5 security-lab validators. |
| **Stage 4: Commercial Flywheel** | Q3 2027+ | Convert 5+ wallet/RPC/exchange design partners onto commercial SLA feeds, pass `$2,250 MRR` Model A operating break-even (`750,000` scans/mo in [`docs/economics.md`](../docs/economics.md)), scale toward `$15k - $25k MRR` emission-offset threshold, and activate the 50/30/20 net-surplus dTAO buyback/active-pool/treasury policy. |

---

## 6. Scope Honesty Snapshot (`854` CI Tests, Dec 15 Residential CGNAT + Mechanism v2 Live On-Chain)

- **Verified Codebase & CI Matrix (`854` Unique Automated Tests across 6 CI Jobs, Truth-Locked 2026-12-25):** `202` Cargo (`79` core + `90` services + `1` cli + `8` revm sim + `15` QuickJS sandbox + `7` LiteSVM + `2` ONNX classifier) + `513` unique Python (`494` non-parity + `19` Rust-Python parity [`12` core + `7` mechanism v2]; `38` `bittensor-v11` + `18` `browser-prober` + `4` release-binary pentest/TLSN zero-skip in dedicated CI jobs) + `77/77` Foundry (`VantageThreatRegistry` v3) + `62/62` Web tests (incl. integrator quickstarts and Yuma v2 mirror), plus `0/20` (`0.0%`) live Top-20 DeFi FPR, `20/20` synthetic kit-pattern recall (`F1 = 1.0`), and offline `make prove-mechanism` (`16/16` attacks neutralized, `0 / 1,000,000` Py/Rust/TS drift).
- **Published Videos:** [Pitch Video (01:12)](https://youtu.be/QcQGquOzdqk) and [Demo Video (01:07)](https://youtu.be/C5SYoOmjCgY).
- **Phase 3/4 External Gate Status (`3/4` Verified; Gate 3 Single-Region Residential CGNAT Proven Live On-Chain):**
  1. **Gate 1 (`VERIFIED`):** Live Docker Sandbox (`UID 10001`, `18 iptables + 16 ip6tables` `OUTPUT` lines, `artifacts/phase3/docker_sandbox_proof.json`).
  2. **Gate 2 (`VERIFIED`):** Finney Testnet `NetUID 682` (`8` UIDs across `6` coldkeys / `8` hotkeys, `LiquidAlphaOn=True`, `CommitReveal=True (period=1)`, `Yuma=3`, `WeightsVersion=2010`, Dec 15 settlement at `last_step = 8,664,943` / `head_block = 8,664,964`: Residential CGNAT `UID 4` `1.0x` = `0.828061` [`122.2236` TAO-alpha], `UID 0` reserve burn = `0.085161` [`160.1710` TAO-alpha], Azure Indonesia `UID 6` `0.25x` = `0.083528`, Azure HK `UID 7` `0.25x` = `0.003220`; CRv3 `8664293-0009`, `8664432-0006`, `8664541-0006`, `9` live blind canaries, Epoch 43 reserve-burn fallback `80.33%` to `UID 0`, `artifacts/phase3/testnet_proof.json`) + Subtensor EVM Chain 945 `VantageThreatRegistry` v3 (`0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`, `77/77` Foundry verified in `artifacts/phase3/evm_registry_v3_proof.json`).
  3. **Gate 3 (`SINGLE-REGION LIVE ON-CHAIN; MULTI-REGION PLANNED`):** Single-region Residential CGNAT (`APAC-ID`, `UID 4`, `AS142319`, `1.0x` via outbound `vantage relay`) vs Datacenter (`UID 6`/`7`, `0.25x`) is proven live on-chain; multi-region expansion to independent community residential/mobile operators across additional regions (`LATAM-BR`, `EU-DE`, etc.) remains planned for the Dec 23 - Jan 23 continuous window and post-hackathon rollout.
  4. **Gate 4 (`VERIFIED`):** Public HTTPS web portal live 24/7 at `https://vantage-subnet.vercel.app` (`live_finney_rpc` + Dec 15 fallback snapshot mode whenever the Azure gateway does not answer).
