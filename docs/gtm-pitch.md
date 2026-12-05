# Go-To-Market (GTM) & Pitch Strategy (10% Judging Weight)

## 1. Positioning & Core Wedge

- **Project:** **Vantage** (Geo-Cloaking Web3 Drainer Detection Subnet on Bittensor Track 1)
- **Tagline:** *"See what scanners miss. Stop geo-cloaked drainers."*
- **Core Problem:** Modern Web3 wallet drainers and phishing kits inspect visitor IP, ASN, and browser/wallet fingerprints, serving benign pages to centralized US datacenter security scanners while delivering active drainer payloads (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `Seaport`, `UniversalRouter`, `increaseAllowance`, `multicall`, `eth_sendTransaction`, `eth_signTypedData_v4`, `eth_sign`, Solana `signAllTransactions`) to residential users in APAC, LATAM, and EU.
- **Pre-Click Complement to Wallet Simulators:** Transaction simulators (such as Blockaid and Blowfish) inspect calldata *after* a victim visits a site, connects a wallet, and opens a signing prompt. Vantage closes the **pre-click blind spot** with two tightly integrated layers:
  1. **Sub-250ms Pre-Click Consumer Wedge (`GET /v1/check`, `POST /v1/rpc`, Chrome MV3 `extension/`):** Intercepts punycode homographs, cached cloaked domains, dangerous calldata selectors (`Permit2`, `Seaport`, `approve` `uint256.max`), and blind `eth_sign` requests before any signing prompt reaches the user's wallet.
  2. **Asynchronous Bittensor Subnet Discovery (`subnet/`, `validator_consensus`):** Multi-region residential miners continuously corroborate cloaking diffs and `evidence_hash` commitments on Subtensor.
- **Primary Buyers:**
  1. **Web3 Wallets & Security Blocklist Maintainers** needing pre-navigation coverage in APAC/LATAM/EU (`GET /v1/check`, `GET /v1/feed`).
  2. **RPC Providers & DEX Frontends** protecting regional users via `POST /v1/rpc` and optional `VantageThreatRegistry.sol` O(1) lookups (`isDomainFlagged`).
  3. **Regional Exchanges & DeFi Protocols (Brand SOC)** needing verifiable multi-region evidence (`evidence_hash` + regional DOM diff) to accelerate domain registrar and hosting takedowns.

---

## 2. Two-Sided Network Bootstrapping Strategy

A Bittensor geo-vantage subnet succeeds only when **supply** (geographically diverse residential miners + credible validators) and **demand** (security consumers pulling the threat feed) reinforce each other.

### Side A: Supply Bootstrapping (Miners)
1. **Low-Friction Residential Miner Kit (Zero-GPU Entry):**
   - A Vantage miner runs on a lightweight Linux host, mini-PC, or home-lab node using `deploy/docker-compose.browser-sandbox.yml` (IPv4/IPv6 egress firewall via `deploy/sandbox-entrypoint.sh`).
   - Hardware barrier is under `$15/mo` in incremental power/bandwidth, enabling broad regional community onboarding.
2. **Region Scarcity & 4x Residential Advantage:**
   - `VANTAGE_TIER_MULTIPLIERS` pays **`1.0x`** for residential/mobile ASNs vs **`0.25x`** for datacenter/VPS nodes (enforced by `subnet/asn_verifier.py`), while prefix-level `/24` Sybil decay (`1/k` regardless of `dom_hash`) blocks VPS farms from diluting honest operators.
   - Regional consensus (`>= 2` distinct `/24` prefixes for `1.0`, `0.50` lone discovery credit) rewards early miners bringing fresh prefixes online in **APAC-ID, APAC-SG, APAC-VN, LATAM-BR, EU**.
3. **Community Distribution Channels:**
   - Bittensor miner communities (Discord/Telegram), regional Web3 security guilds in Southeast Asia and LATAM, and DePIN/home-lab operators.

### Side B: Validator Onboarding
1. **Target Validator Personas:**
   - **Web3 Security Research Labs & Audit Firms:** Monitor drainer campaigns and inject newly observed phishing URLs into rotating validator queues (`vantage-validator --targets-file`) while earning Yuma dividends.
   - **RPC Providers & Wallet Security Teams:** Direct, zero-markup access to verified multi-region threat telemetry plus custom private canary verification.
2. **Operational Guardrails:**
   - `600s` global domain cooldown, fail-closed `CallerGuard` auth, CRv3 anti-weight-copying hyperparameters, `subnet/asn_verifier.py` overrides, and `scripts/egress_witness_server.py` attestations.

### Side C: Demand Funnel (Free Open Feed & MV3 Wedge -> Design Partners -> SLA API)
1. **Top of Funnel - Free Public Feed & Chrome MV3 Guard (`GET /v1/feed`, `GET /v1/check`, `extension/`):**
   - Any wallet maintainer or community researcher can ingest live confirmed geo-cloaked drainer records (`is_simulated = 0`) and test the Chrome MV3 Pre-Click Guard at `$0/mo` (`Open Feed` tier).
2. **Mid Funnel - Wallet & RPC Design Partner Pilots (3-5 Partners Post-Hackathon):**
   - 90-day pilot API keys (`POST /v1/scan`, `POST /v1/rpc`, webhook alerts) for regional wallets, DeFi frontends, and APAC/LATAM exchanges in exchange for false-positive feedback.
3. **Conversion - Paid Commercial SLA Tiers (Post-Mainnet):**
   - Convert high-volume pilots into `Builder` (`$199/mo`), `Growth` (`$999/mo`), and `Enterprise` (`$3,500+/mo`) tiers for guaranteed `<250ms` cache SLAs, `10+` region coverage, signed DOM diffs, and STIX/JSON feeds (`live_billing_enabled: false` during Hackathon MVP).

---

## 3. Path from Hackathon Testnet to Bitstarter & Mainnet

| Stage | Window | Key GTM & Network Milestones |
| :--- | :--- | :--- |
| **Stage 1: Checkpoint #1 & Testnet Launch** | Dec 2026 | Submit Proposal (`docs/proposal-checkpoint-1.md`), register public Bittensor Testnet NetUID + CRv3 (`scripts/testnet_ops.py`), deploy 1 Validator + 2-3 physically separate regional egress hosts running `egress_witness_server.py`, and capture live Docker sandbox logs. |
| **Stage 2: Checkpoint #2 & Final Hackathon Demo** | Dec 22, 2026 - Jan 12, 2027 | Submit Checkpoint #2 Working Prototype (`docs/proposal-checkpoint-2.md`), run 72-hour Testnet burn-in, publish reproducible multi-region cloaking diff proofs, and deliver 2-3 minute demo video + 10-slide pitch (`docs/pitch-deck.md`). |
| **Stage 3: Bitstarter Incubation / Mainnet Prep** | Q1 - Q2 2027 | Apply Track 1 1st-place Bitstarter incubation to fund Mainnet NetUID registration; onboard 25+ residential miners across 10+ APAC/LATAM/EU ASNs and 3-5 security-lab validators. |
| **Stage 4: Commercial Flywheel** | Q3 2027+ | Convert 5+ wallet/RPC/exchange design partners onto commercial SLA feeds, pass `$2,250 - $3,200 MRR` operating break-even (Model A in `docs/economics.md`), and activate the 50/30/20 net-surplus dTAO buyback/active-pool/treasury policy. |

---

## 4. Scope Honesty Snapshot (Waves 1-7 Verified vs External Prerequisites)

### Verified in `main` Repository
- **Protocol, ASN Verifier, Sandbox & Probers (`subnet/`, `deploy/`, `simulator/`):** `CallerGuard` fail-closed auth; `asn_verifier.py` datacenter overrides; modern EVM + Solana drainer parser; anti-SSRF IP-pinned `http_prober.py` (with IDNA normalization); read-only Playwright `browser_prober.py` + IPv4/IPv6 `sandbox-entrypoint.sh`; rotating `vantage-validator` CLI; `egress_witness_server.py`; `testnet_ops.py`; and multi-validator Yuma + CRv3 simulator.
- **Gateway, Pre-Click MV3 Guard, Optional Registry & UI (`api/`, `extension/`, `contracts/`, `web/`, `scripts/`):** `validator_consensus` bridge (`VANTAGE_MINER_ENDPOINTS`), `GET /v1/check`, `POST /v1/rpc`, `POST /v1/simulate`, `GET /v1/economics` (Model A), `GET /v1/feed`, `GET /v1/telemetry`, Chrome MV3 extension, Foundry-tested `VantageThreatRegistry.sol`, overhauled Next.js 15 dashboard, `scripts/run_local_cluster.py`, and 5-job zero-skip CI.

### Remaining External Prerequisites (Not Yet Live on Public Infra)
1. **Funded Public Bittensor Testnet (`tTAO`) NetUID + Included `set_weights` Proof** (`onchain_verified`, `chain_synced=true`).
2. **2-3 Physically Separate Geographic Egress Hosts** running `egress_witness_server.py` (`egress_verified=true`, `multi_region_independent=true`).
3. **Live Docker Sandbox Runtime Execution** executing `deploy/sandbox-entrypoint.sh` on a live Docker host.
