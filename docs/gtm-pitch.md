# Go-To-Market (GTM) & Pitch Strategy (10% Judging Weight)

## 1. Positioning & Core Wedge

- **Project:** **Vantage** (Geo-Cloaking Web3 Drainer Detection Subnet on Bittensor Track 1)
- **Tagline:** *"See what scanners miss. Stop geo-cloaked drainers."*
- **Core Problem:** Modern Web3 wallet drainers and phishing kits inspect visitor IP, ASN, and browser/wallet fingerprints, serving benign pages to centralized US datacenter security scanners while delivering active drainer payloads (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `eth_sendTransaction`, `eth_signTypedData_v4`) to residential users in APAC, LATAM, and EU.
- **Pre-Click Complement to Wallet Simulators:** Transaction simulators (such as Blockaid and Blowfish) inspect calldata *after* a victim visits a site, connects a wallet, and opens a signing prompt. Vantage addresses the **pre-click blind spot**: asynchronous multi-region probing populates a cached threat feed (`GET /v1/feed`, `POST /v1/scan`) with verifiable regional DOM diffs, `evidence_hash` commitments, and `network_witness` metadata so wallets, RPC gateways, and brand SOC teams block cloaked domains before any signing prompt appears.
- **Primary Buyers:**
  1. **Web3 Wallets & Security Blocklist Maintainers** (Metamask/Rabby/Phantom/OKX-class blocklist pipelines needing pre-navigation coverage in APAC/LATAM/EU).
  2. **RPC Providers & DEX Frontends** protecting regional users from hijacked ad links and lookalike domains.
  3. **Regional Exchanges & DeFi Protocols (Brand SOC)** needing verifiable multi-region evidence (`evidence_hash` + regional DOM diff) to accelerate domain registrar and hosting takedowns.

---

## 2. Two-Sided Network Bootstrapping Strategy

A Bittensor geo-vantage subnet succeeds only when both **supply** (geographically diverse residential miners + credible validators) and **demand** (security consumers pulling the threat feed) reinforce each other.

### Side A: Supply Bootstrapping (Miners)
1. **Low-Friction Residential Miner Kit (Zero-GPU Entry):**
   - Unlike AI inference subnets that require expensive H100/A100 clusters, a Vantage miner runs on a lightweight Linux host, mini-PC, or home-lab node using `deploy/docker-compose.browser-sandbox.yml` (verified IPv4/IPv6 egress firewall via `deploy/sandbox-entrypoint.sh`).
   - Hardware barrier is under `$15/mo` in incremental power/bandwidth, enabling broad retail and regional community onboarding.
2. **Region Scarcity & 4x Residential Advantage:**
   - `VANTAGE_TIER_MULTIPLIERS` pays **`1.0x`** for residential/mobile ASNs vs **`0.25x`** for datacenter/VPS nodes, while prefix-level `/24` Sybil decay (`1/k` regardless of `dom_hash`) blocks VPS farms from diluting honest operators.
   - Regional consensus (`>= 2` distinct `/24` prefixes for `1.0`, `0.50` lone discovery credit) rewards early miners who bring fresh residential prefixes online in underserved regions (**APAC-ID, APAC-SG, APAC-VN, LATAM-BR, EU**).
3. **Community Distribution Channels:**
   - Target Bittensor miner communities (Discord/Telegram), regional Web3 security guilds in Southeast Asia and LATAM, and DePIN/home-lab operators who already run lightweight residential nodes.

### Side B: Validator Onboarding
1. **Target Validator Personas:**
   - **Web3 Security Research Labs & Audit Firms:** Already monitor drainer campaigns and can inject private newly observed phishing URLs into their validator challenge queues while earning Yuma dividends.
   - **RPC Providers & Wallet Security Teams:** Running a validator gives zero-markup, direct access to verified multi-region threat telemetry plus custom private canary verification.
2. **Operational Guardrails:**
   - Built-in `600s` global domain cooldown, fail-closed `CallerGuard` auth, CRv3 anti-weight-copying hyperparameters (Phase 3), and structured `network_witness` verification make validator operation safe and auditable.

### Side C: Demand Funnel (Free Open Feed -> Design Partners -> SLA API)
1. **Top of Funnel - Free Public Threat Feed (`GET /v1/feed`):**
   - Publish a live, verifiable feed of confirmed geo-cloaked Web3 drainer domains (`is_simulated = 0`, with `evidence_hash` and `network_witness` metadata) that any wallet maintainer, community Discord bot, or security researcher can ingest at `$0/mo` (`Open Feed` tier).
   - Every published catch acts as public proof-of-work ("caught in APAC-ID 4 hours before US scanners saw it"), driving inbound developer trust.
2. **Mid Funnel - Wallet & RPC Design Partner Pilots (3-5 Partners Post-Hackathon):**
   - Offer 90-day pilot API keys (`POST /v1/scan` + regional webhook alerts) to mid-sized regional wallets, DeFi frontends, and APAC/LATAM exchanges in exchange for false-positive feedback and benchmark attribution.
   - Use partner-submitted suspicious URLs (brand lookalikes, paid-ad landing pages) to increase real-world discovery volume on the subnet.
3. **Conversion - Paid Commercial SLA Tiers (Post-Mainnet):**
   - Convert high-volume pilots into `Builder` (`$199/mo`), `Growth` (`$999/mo`), and `Enterprise` (`$3,500+/mo`) tiers for guaranteed `<250ms` cache SLAs, `10+` region coverage, signed DOM diffs, and STIX/JSON feeds (commercial billing is post-hackathon roadmap; `api/pricing.py` is frozen outside Track 1 scope).

---

## 3. Path from Hackathon Testnet to Bitstarter & Mainnet

| Stage | Window | Key GTM & Network Milestones |
| :--- | :--- | :--- |
| **Stage 1: Checkpoint #1 & Testnet Launch** | Dec 2026 | Lock spec (`docs/proposal-checkpoint-1.md`), register public Bittensor Testnet NetUID, deploy 1 Validator + 2-3 physically separate regional egress hosts, validate `egress_verified` and live `set_weights` inclusion. |
| **Stage 2: Final Hackathon Demo** | Jan 2027 | Complete 72-hour Testnet burn-in, publish reproducible cloaking diff proofs, open public `GET /v1/feed` preview, deliver 2-3 minute demo video and Track 1 pitch. |
| **Stage 3: Bitstarter Incubation / Mainnet Prep** | Q1 - Q2 2027 | Apply Track 1 1st-place Bitstarter incubation (or community-backed registration) to fund Mainnet NetUID registration; onboard 25+ residential miners across 10+ APAC/LATAM/EU ASNs and 3-5 security-lab validators; integrate validator-side BGP/ASN verification and CRv3. |
| **Stage 4: Commercial Flywheel** | Q3 2027+ | Convert 5+ wallet/RPC/exchange design partners onto commercial SLA feeds, pass `$2,250 - $3,200 MRR` operating break-even (Model A in `docs/economics.md`), and activate the 50/30/20 net-surplus dTAO buyback/active-pool/treasury policy. |

---

## 4. Scope Honesty Snapshot (Wave 6 Verified vs External Prerequisites)

### Verified in Wave 6 Repository
- **Probing, Witness & Sandbox (`subnet/prober/`, `subnet/detector/`, `deploy/`):** Anti-SSRF IP-pinned `http_prober.py`; read-only EIP-1193/EIP-6963 `browser_prober.py` (`0x000...dEaD`) with `page.route` SSRF/method blocking and IPv4+IPv6 `deploy/sandbox-entrypoint.sh` firewall (`VANTAGE_REQUIRE_BROWSER_SANDBOX=1` -> `VANTAGE_SANDBOX_VERIFIED=1`); prose-safe `drainer_parser.py` and `compute_cloaking_delta`.
- **Auth, Consensus & Bittensor v11 Transport (`subnet/`):** Fail-closed `CallerGuard` (`subnet/auth.py`, sr25519 signature, `payload_digest`, replay nonce protection, per-caller rate budgets, dynamic metagraph verifier support); `VantageProbeSynapse` with `bt.sp_core.Keypair` (`allow_hmac=False` in Bittensor mode), `bt.ServeAxon`, `bt.metagraph.fetch`, `bt.set_weights`; validator-side `evidence_html` re-parsing, signed runtime/egress witness verification, equivocation rejection (`0.0`), cross-`/24` consensus (`1.0` vs `0.50`), prefix-level `/24` Sybil `1/k` decay, and EMA/u16 weight quantization.
- **Gateway & Inspector (`api/server.py`, `web/`):** SQLite WAL gateway (`POST /v1/scan`, `GET /v1/feed`, `GET /v1/telemetry`), `X-API-Key` (`VANTAGE_REQUIRE_API_KEY`), `VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1` fail-closed mode, explicit 3-tier telemetry provenance (`onchain_verified`, `persisted_local_validator`, `synthetic_cohort`), and Next.js 15 split-screen inspector.

### Local Canary & External Prerequisites (Not Yet Live on Public Infra)
- **Local Canary Demo (`scripts/canary_server.py`, `scripts/run_local_demo.py`):** Demonstrates `US-DC` clean baseline vs `APAC-ID`/`LATAM-BR` synthetic drainer payloads on `127.0.0.1:8090` (`single_host_canary`, `canary_beacon_passed` only).
- **Remaining External Blockers (Scheduled for Phase 3/4):**
  1. **Funded Public Bittensor Testnet (`tTAO`) NetUID + Included `set_weights` Proof** (`onchain_verified`, `chain_synced=true`).
  2. **2-3 Physically Separate Geographic Egress Hosts** + independent external egress witness verification (`egress_verified=true`, `multi_region_independent=true`).
  3. **Live Docker Sandbox Runtime Verification** executing `deploy/sandbox-entrypoint.sh` on a live Docker host.

### Frozen / Excluded from Track 1 Submission Scope
- `extension/` (`extension/README.md`), `contracts/` (`contracts/src/VantageThreatRegistry.sol`), and `api/pricing.py` (conceptual commercial constants; no live Stripe/x402 billing).
