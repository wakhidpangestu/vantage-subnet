# Economic Sustainability & Tokenomics (10% Judging Weight)

Cross-references: [README](../README.md) | [Mechanism](mechanism.md) | [GTM & Market Sizing](../submission/GTM_PITCH.md) | [Operations](operations.md)

> **Scope Honesty Notice:** `api/pricing.py` (and `vantage-services` `GET /v1/economics`) exposes reconciled Model A commercial tier, unit-economics, and net-surplus protocol-split telemetry (`live_billing_enabled: false`). There is **no live Stripe billing, no x402 settlement, and no automated on-chain revenue-split contract** in the Hackathon MVP. Today, the Rust/Python gateway enforces local SQLite WAL (`BEGIN IMMEDIATE`) credit metering (`1000` default credits, `demo_metering_not_billing`) and sliding-window rate limits (`60 req/min` default).

---

## 1. Async Threat Discovery Positioning & Revenue Architecture

Multi-region browser probing takes 5 to 12 seconds and is never executed synchronously in the path of a user wallet click. Vantage is structured as an **Async Threat Discovery & Pre-Click Intelligence** network using the right runtime for each boundary: an Option A Rust-first hot path (`vantage-services` on `tokio`/`axum`/`rusqlite`) for sub-millisecond local/in-process `/v1/check` and `/v1/rpc` wallet firewalling plus a thin Python Bittensor v11 CRv3 & Playwright bridge:

- **Implemented in Hackathon MVP (`vantage-services`, `api/server.py`, `clients/extension/`, `subnet/`):**
  - `POST /v1/scan` sanitizes URLs, checks the SQLite WAL cache, and serves cached verdicts cleanly (backed by `28.58 us` drainer parsing and `2.13 us` Keccak report ID hashing in Linux CI `vantage bench`), or runs `validator_consensus` across `VANTAGE_MINER_ENDPOINTS` on cache misses.
  - `GET /v1/check` provides zero-credit cached pre-click & punycode lookalike verdicts for the Chrome MV3 Pre-Click Guard (`clients/extension/`).
  - `POST /v1/rpc` provides real-time EIP-1193 calldata & typed-data inspection (`Permit2`, `Seaport`, `uint256.max` approvals, blind `eth_sign`, flagged origins) returning JSON-RPC `-32000`.
  - `GET /v1/feed` serves stored live cloaked domain records (`is_simulated = 0` by default) with `evidence_hash` and `network_witness` metadata.
- **Post-Mainnet Commercial Roadmap (Not Live Today):**
  - Managed asynchronous discovery queue on cache misses across 3 to 10+ regions, webhook alerts, STIX 2.1 export, commercial Stripe / x402 pay-as-you-go billing (`$0.0025 - $0.005` per multi-region verification batch), and automated protocol revenue distribution.

### Reference Commercial Subscription Tiers (`PRICING_TIERS` in `api/pricing.py`)

| **Tier** | **Target Price** | **Monthly Quota** | **List Rate at 100% Quota** | **Coverage & SLA** | **Current MVP Status** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Open Feed** | `$0/mo` | `1,000` demo credits | `$0.00/1k` | `1+` region, best-effort | Active local SQLite WAL demo metering (`demo_metering_not_billing`) |
| **Builder** | `$199/mo` | `100,000` scans/mo | `$1.99/1k` | `3+` regions, `99.5%` SLA | Post-hackathon roadmap (not live) |
| **Growth** | `$999/mo` | `1,000,000` scans/mo | `$1.00/1k` | `10+` regions, `99.9%` SLA | Post-hackathon roadmap (not live) |
| **Enterprise** | `$3,500+/mo` | Custom volume | Custom | `10+` regions, `99.95%` SLA | Post-hackathon roadmap (not live) |
| **PAYG Verification Batches** | `$0.0025 - $0.005`/batch | Per 5-node batch | `$2.50 - $5.00/1k` | On-demand async consensus | Post-hackathon roadmap (not live) |

### Tier List Rate vs. Effective Blended Revenue (`$2.50 - $4.00/1k`, `$3.00` Baseline)
B2B security API buyers subscribe for peak capacity guarantees and SLA coverage, typically executing **`30% - 40%`** of their committed monthly scan quota (for example, `2.1M` committed quota at `35.7%` utilization yields `750,000` executed scans for `$2,250 MRR`, or an exact **`$3.00/1k`** realized rate). Blended across `Builder`/`Growth` utilization, `Enterprise` contracts, and `$2.50 - $5.00/1k` PAYG batches, effective realized revenue is modeled at **`$2.50 - $4.00/1k`** (`$3.00/1k` baseline).

---

## 2. Reconciled Unit Economics & Break-Even Math (`GET /v1/economics`)

Because multiple wallets and RPC providers frequently query the same trending airdrop/drainer domains within minutes, SQLite WAL cache-hit amortization and `600s` global domain cooldown deduplication compress upstream probe cost per billed API call, while the compiled Rust `axum`/`rusqlite` gateway minimizes per-request compute overhead (GitHub Actions Ubuntu Linux CI release `vantage bench`, 2,000 iters, Dec 25, 2026, commit `82ba9f5` / run `51738676042`: `28.58 us` / `34,990.59 ops/s` `drainer_analyze_html`, `2.13 us` / `468,973.53 ops/s` `registry_compute_report_id`, `75.60 us` / `13,228.10 ops/s` 4-epoch Yuma simulation):

- **Bottom-Up Variable Probe COGS (`$0.35 - $0.65` per 1,000 scans, `$0.60` baseline):**
  - Fresh 5-region probe batch (cache miss): `~$2.00 - $2.50` per `1,000` fresh probes (egress bandwidth + validator orchestration + Tier-2 Playwright fraction).
  - Cached SQLite WAL hit (`600s` global domain cooldown + native Rust `/v1/check` and `/v1/scan` lookup): `~$0.02` per `1,000` hits.
  - Blended at a realistic **`75% - 85%`** cache-hit ratio:
    - `85%` cache hit: `0.85 * $0.02 + 0.15 * $2.20 = $0.35/1k` (`88.3%` gross margin at `$3.00/1k`)
    - `75%` cache hit: `0.75 * $0.02 + 0.25 * $2.34 = $0.60/1k` (**exact `80.0%` baseline gross margin** at `$3.00/1k`; `$0.45/1k` = `85.0%` GM; `$0.65/1k` at `~72%` hit rate = `78.3%` GM)
- **Target Blended API Revenue:** `$2.50 - $4.00` per 1,000 scans (`$3.00` modeled baseline).
- **Modeled Gross Margin:** **`80% - 85%`** (`80.0%` baseline at `$3.00` revenue and `$0.60` COGS per 1,000 scans).
- **Itemized Mainnet Fixed Gateway & Cluster Operations (`$1,800/mo` exact):**
  - HA API Gateway + Load Balancer + Replicated SQLite WAL storage (2 regions): `$450/mo`
  - Validator Baseline Nodes + Dedicated Egress Witness Endpoints (4-6 regions): `$600/mo`
  - Telemetry, Monitoring, Alerting, Backups & Edge WAF/DDoS: `$300/mo`
  - Canary Corpus Hosting, Security Patching & On-Call Ops Reserve: `$450/mo`
  - **Total Fixed Ops:** `$450 + $600 + $300 + $450 =` **`$1,800/mo`**

### Explicit Pre-Split vs. Post-Split Break-Even Reconciliation

1. **Chosen Model A - Net Operating Surplus (Fixed Ops Deducted Before Protocol Split):**
   - Variable COGS (`20%` of revenue at `$0.60/$3.00`) and fixed gateway ops (`$1,800/mo`) are paid first; the `50 / 30 / 20` protocol allocation applies strictly to **net commercial profit** after break-even.
   - **Break-Even Point (`model_a.net_surplus_bep_mrr_usd` at `80.0%` gross margin):** `$1,800 / 0.80 =` **`$2,250 MRR`** (**`750,000` executed scans/mo** at `$3.00/1k`, e.g., `2 Growth [$1,998] + 1 Builder [$199] + $53 PAYG overage = $2,250 MRR`; note `2 Growth + 2 Builder = $2,396 MRR` already exceeds break-even by `$146/mo`). P&L: `$2,250` rev - `$450` COGS = `$1,800` gross profit - `$1,800` fixed ops = **`$0` net surplus**.
   - **Operating Buffer (`model_a.operating_buffer_mrr_usd`):** At **`$3,200 MRR`** (`~1.07M` scans/mo at `$3.00/1k`, modeled as `1,100,000` scans/mo / `$2.91/1k` in `GET /v1/economics` `operating_buffer_scans_mo`), revenue `$3,200` - variable COGS `$640` (`20%`) = gross profit **`$2,560/mo`** (`80.0%` GM), covering `$1,800/mo` fixed ops plus **`$760/mo` net operating surplus** (`$380` dTAO Alpha buyback/lock, `$228` active pool bonus, `$152` protocol treasury; `$380 + $228 + $152 = $760` exact).
2. **Alternative Model B - Gross-Margin Split (If Fixed Ops Were Funded Solely by the 20% Treasury Slice):**
   - If `50%` buyback and `30%` active-pool bonus were distributed before covering fixed ops, only `20%` of gross profit (`0.20 * 0.80 = 16%` of MRR) would fund `$1,800/mo` ops.
   - That would require `$1,800 / 0.16 =` **`$11,250 MRR`** (**`3,750,000` scans/mo** at `$3.00/1k`: `$11,250` rev - `$2,250` COGS = `$9,000` gross profit -> `20%` treasury = `$1,800` exact) to reach treasury self-sufficiency.
   - **Why Model A is chosen:** Deducting audited infrastructure COGS and fixed cluster ops before applying the `50 / 30 / 20` net-surplus split keeps gateway operations solvent from `$2,250 MRR` onward and avoids subsidizing buybacks with unsustainable burn.

### Net Protocol Surplus Split (`REVENUE_SPLIT` in `api/pricing.py`, Post-Mainnet)
- **50% Buyback & Lock dTAO Alpha:** Aligns commercial API demand with subnet Alpha liquidity.
- **30% Active Pool Bonus:** Incentivizes validators serving paid queries and miners supplying scarce residential ASNs (APAC, LATAM, EU) and first-discovery cloaking hits.
- **20% Protocol Treasury:** Reserves for independent security audits, threat-research bounties, and regional egress witness expansion.

---

## 3. Miner & Validator dTAO Unit-Economics, Finney Registration Burn & Alpha Sensitivity

### Live Mainnet Subnet Registration Burn Cost (Finney)
- **Live Queried Finney Burn Cost (2026-12-13):** **`192.0563 TAO`** (`tau 192.056259498`, queried live on Finney via `btcli query subnet-registration-cost -n finney`). The price moves with every registration, so query it again before relying on it. Mainnet subnet registration is budgeted for Bitstarter incubation / post-hackathon launch rather than the `$55 - $85` hackathon testnet burn.

### Miner Economics (Residential `1.0x` vs Datacenter `0.25x`) & Alpha Price Sensitivity
- **Residential / Home-Lab Operator (APAC/LATAM/EU):** Incremental cost `$5 - $15/mo` (no GPU needed; single lightweight `vantage-rs` binary + optional Playwright sandbox). Earns **`1.0x`** tier multiplier plus cross-`/24` consensus and novelty bonuses (`4x` score per unit over datacenter VPS).
- **Datacenter / VPS Operator (`0.25x` Tier):** Cloud VPS cost `$12 - $24/mo`, penalized by `0.25x` tier multiplier (enforced by `subnet/asn_verifier.py` even if spoofing `residential`), `800ms` latency floor, and `1/k` `/24` Sybil decay.
- **Illustrative Monthly Miner ROI Sensitivity (41% Miner Emission Pool, ~1,200 Alpha/mo earned by an active top-quartile single-prefix residential UID vs ~300 Alpha/mo for a `0.25x` VPS UID):**

| Subnet Alpha Price | Residential Miner (`1.0x`, `$10/mo` OpEx) | Residential Net Margin / mo | Datacenter VPS (`0.25x`, `$18/mo` OpEx) | VPS Net Margin / mo |
| :--- | :--- | :--- | :--- | :--- |
| **Bear (`$0.05` / Alpha)** | `$60/mo` gross | **`+$50/mo`** (profitable) | `$15/mo` gross | **`-$3/mo`** (unprofitable) |
| **Base (`$0.15` / Alpha)** | `$180/mo` gross | **`+$170/mo`** (strong ROI) | `$45/mo` gross | `+$27/mo` (marginal; collapses under `1/k` Sybil) |
| **Bull (`$0.40` / Alpha)** | `$480/mo` gross | **`+$470/mo`** (high ROI) | `$120/mo` gross | `+$102/mo` (`4x` inferior to residential) |

### Competitive Pricing & TCO Matrix (Per 1M Scans / Monthly Deployment)

| Solution | Pricing Model | Monthly Cost / Rate | Geo-Cloaking Detection | Pre-Click `-32000` Guard | Verifiable On-Chain Proofs |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **DIY Commercial Residential Proxy + Browser Fleet** | Bandwidth (`$3 - $8/GB`) + Playwright workers + engineering ops | `$2,500 - $6,000+/mo` TCO (our estimate) | Fingerprinted shared proxy pools | Custom build required | None (centralized) |
| **Blockaid / Blowfish (Enterprise B2B)** | Publicly noted custom sales-led enterprise contracts | Custom enterprise pricing, not published | Post-connect simulation focus | Post-connect signing prompt | Proprietary SaaS |
| **Netcraft (Enterprise)** | Sales-led takedown and threat intelligence | Custom enterprise pricing | [250+ residential nodes](https://www.netcraft.com/blog/detecting-cloaking-geofencing-evasion), operated privately | No public wallet RPC guard found | Closed service |
| **Vantage (Open Feed / Builder / Growth / Enterprise)** | Self-serve tiered + metered (`$1.00 - $3.00 / 1k` probes vs `$0.35 - $0.65 / 1k` miner COGS) | `$0` Open Feed / `$199` Builder / `$999` Growth / `$3,500+` Enterprise | Residential vs US-DC diff (8 region codes, 1 residential region live) | Yes (`GET /v1/check`, `POST /v1/rpc`, MV3) | Yes (`vantage-tlsn` + Chain 945 Merkle v3) |

### Validator Economics
- **Infrastructure Cost:** `$80 - $180/mo` per validator (baseline probe host + external egress witness endpoints + `vantage-tlsn` notary + Rust/Python gateway).
- **Revenue Alignment:** Validators earn Bittensor validator dividends (`41%` emission pool) via Yuma3 Consensus (with CRv3 / `bittensor-drand`) and can monetize verified pre-click threat feeds via `POST /v1/scan`, `GET /v1/check`, `POST /v1/rpc`, and `GET /v1/feed`.

---

## 4. Transparent Hackathon MVP Budget (Nov 27, 2026 - Jan 19, 2027 23:59 UTC+8 / 22:59 WIB, 1.5 Billed VM-Months)

The window runs about 8 weeks, but the VMs were off Dec 15 - Dec 23, so `1.5` billed months is an upper estimate through the end of judging (Jan 23, 2027).

- 1x US-DC Validator + API Gateway + Inspector (`4 vCPU, 8 GB RAM`): `$18 - $24/mo` x `1.5 mo` = **`$27.00 - $36.00`**
- 3x Physically Separate Regional Miner / Egress Hosts (APAC, EU/LATAM, secondary): `$15 - $25/mo` total x `1.5 mo` = **`$22.50 - $37.50`**
- Domain + Cloudflare Free SSL: **`$3.00 - $12.00`** one-time (Bittensor Testnet `tTAO` via faucet: `$0`)
- **Exact Line-Item Sum:** `$52.50 - $85.50`, rounded cleanly to **`$55 - $85` total** (matching `hackathon_mvp_burn_usd_range: [55, 85]` in `api/pricing.py` and `rust/crates/vantage-core/src/pricing.rs`)

---

## 5. Honesty & Sensitivity Note

- **Cloud Infrastructure Only (`$1,800/mo`):** The Model A `$1,800/mo` fixed operating figure covers cloud gateway, witness endpoints, monitoring, and canary hosting infrastructure only. It explicitly excludes engineering salaries, daily threat-intel curation ops, external security audits, and the live Finney Mainnet NetUID registration burn (`192.0563 TAO` queried 2026-12-13).
- **Emission Reliance & B2B Scale Threshold:** Early-stage miner and validator participation relies primarily on Bittensor dTAO Alpha emissions until recurring commercial B2B API revenue scales past **`$15,000 - $25,000/mo` MRR** (`5M - 8.3M` scans/mo at `$3.00/1k`) to sustain engineering operations and materially offset emission sell pressure.
