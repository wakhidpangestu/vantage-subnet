# Economic Sustainability & Tokenomics (10% Judging Weight)

> **Scope Honesty Notice:** `api/pricing.py` is **Frozen / Excluded from Track 1 Submission Scope**. It holds static commercial tier, unit-economics, and revenue-split reference constants (`PRICING_TIERS`, `REVENUE_SPLIT`, `MVP_BENCHMARK_METRICS`) for business modeling only. There is **no live Stripe billing, no x402 settlement, and no automated on-chain revenue-split contract** in the Hackathon MVP. Today, `api/server.py` enforces local SQLite credit metering (`1000` default credits, `demo_metering_not_billing`) and sliding-window rate limits (`60 req/min` default).

---

## 1. Async Threat Discovery Positioning & Revenue Architecture

Multi-region browser probing takes 5 to 12 seconds and is never executed synchronously in the path of a user wallet click. Vantage is structured as an **Async Threat Discovery & Pre-Click Intelligence** network:

- **Implemented in Hackathon MVP (`api/server.py`, `subnet/`):**
  - `POST /v1/scan` sanitizes URLs, checks the SQLite WAL cache, and serves cached verdicts in `<250ms`.
  - `GET /v1/feed` serves stored cloaked domain records in JSON (`is_simulated = 0` by default) with `evidence_hash` and `network_witness` metadata.
  - Live probes use passive async `http_prober` (`httpx`, `<= 5000ms` Tier-1 bound) and optional isolated `browser_prober` (Playwright headless Chromium, `<= 12000ms` Tier-2 bound), bounded by a validator-side global per-domain cooldown (`domain_cooldown_s = 600.0s`).
- **Phase 2 / Post-Mainnet Commercial Roadmap (Not Live Today):**
  - Managed asynchronous discovery queue on cache misses (non-blocking worker dispatch across 3 to 10+ regions), webhook alerts, STIX 2.1 threat-feed export, commercial Stripe / x402 pay-as-you-go billing (`$0.0025 - $0.005` per multi-region verification batch), and automated protocol revenue distribution.

### Reference Commercial Subscription Tiers (`PRICING_TIERS` in `api/pricing.py`)

| Tier | Target Price | Monthly Quota | Coverage & SLA | Target Capabilities (Post-Mainnet) | Current MVP Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Open Feed** | `$0/mo` | `1,000` checks/mo | `1+` region, best-effort | Public confirmed cloaked blocklist (`GET /v1/feed`) + metered cached checks | Local SQLite demo metering (`demo_metering_not_billing`) |
| **Builder** | `$199/mo` | `100,000` scans/mo | `3+` regions, `99.5%` SLA | Async multi-vantage discovery queue, webhook alerts, `<250ms` cache hits | Post-hackathon roadmap (not live) |
| **Growth** | `$999/mo` | `1,000,000` scans/mo | `10+` regions, `99.9%` SLA | Signed `evidence_hash` + DOM diff payloads, priority async discovery | Post-hackathon roadmap (not live) |
| **Enterprise** | `$3,500+/mo` | Custom volume | `10+` regions, `99.95%` SLA | STIX/JSON feed, continuous brand/lookalike discovery, dedicated support | Post-hackathon roadmap (not live) |

---

## 2. Reconciled Unit Economics & Break-Even Math

Because multiple wallets and RPC providers frequently query the same trending airdrop/drainer domains within minutes, cache-hit amortization (`<250ms` lookup) and `600s` global domain cooldown deduplication compress upstream probe cost per billed API call:

- **Variable Probe COGS (5 regional nodes/fresh probe, amortized with cache hits):** `$0.35 - $0.65` per 1,000 scans (`$0.00035 - $0.00065` per scan).
- **Target Blended API Revenue:** `$2.50 - $4.00` per 1,000 scans.
- **Modeled Gross Margin:** **`80% - 85%`** (e.g., at `$3.00` blended revenue and `$0.60` COGS per 1,000 scans, gross profit is `$2.40` per 1,000 scans = `80%` gross margin).
- **Mainnet Fixed Gateway & Cluster Operations:** **`$1,800/mo`** (HA API gateway, validator baseline nodes, external egress witness endpoints, monitoring, and security maintenance).

### Explicit Pre-Split vs. Post-Split Break-Even Reconciliation

A common flaw in crypto-SaaS models is applying a protocol token split to *gross* revenue while also paying fixed fiat ops from a small treasury slice. Vantage explicitly adopts the **Net Operating Surplus Model (Model A)**, and shows both calculations transparently for judges:

1. **Chosen Model A - Net Operating Surplus (Fixed Ops Deducted Before Protocol Split):**
   - Variable COGS (`~20%` of revenue) and fixed gateway ops (`$1,800/mo`) are paid first; the `50 / 30 / 20` protocol allocation applies strictly to **net commercial profit** after break-even.
   - **Break-Even Point (at `80%` gross margin):** `$1,800 / 0.80 =` **`$2,250 MRR`** (approx. `750,000` scans/mo at `$3.00/1k`, or `2 Growth + 2 Builder` accounts).
   - **Conservative Operating Buffer (matching `MVP_BENCHMARK_METRICS`):** At **`$3,200 MRR`** (~`1.1M` scans/mo), gross profit is `$2,560/mo`, covering `$1,800/mo` fixed ops plus `$760/mo` net surplus for buyback/active-pool/treasury allocation.
2. **Alternative Model B - Gross-Margin Split (If Fixed Ops Were Funded Solely by the 20% Treasury Slice):**
   - If `50%` buyback and `30%` active-pool bonus were distributed before covering fixed ops, only `20%` of gross profit (`0.20 * 0.80 = 16%` of MRR) would fund `$1,800/mo` ops.
   - That would require `$1,800 / 0.16 =` **`$11,250 MRR`** (~`3.75M` scans/mo, or ~`3 Enterprise` + `1 Growth` accounts) to reach treasury self-sufficiency.
   - **Why Model A is chosen:** Deducting audited infrastructure COGS and fixed cluster ops before applying the `50 / 30 / 20` net-surplus split keeps gateway operations solvent from `$2,250 MRR` onward and avoids subsidizing buybacks with unsustainable burn.

### Net Protocol Surplus Split (`REVENUE_SPLIT` in `api/pricing.py`, Post-Mainnet)
Applied to **net commercial operating surplus** above break-even (roadmap policy, not live on testnet):
- **50% Buyback & Lock dTAO Alpha:** Programmatic buyback/lock target to align long-term commercial API demand with subnet Alpha liquidity.
- **30% Active Pool Bonus:** Incentivizes validators serving paid queries and miners supplying scarce residential ASNs (APAC, LATAM, EU) and first-discovery cloaking hits.
- **20% Protocol Treasury:** Reserves for independent security audits, threat-research bounties, and regional egress witness expansion.

---

## 3. Miner & Validator dTAO Unit-Economics Assumptions

For a Bittensor subnet to sustain genuine residential diversity, honest mining and validating must be economically rational under Dynamic TAO (dTAO) emissions:

### Miner Economics (Residential `1.0x` vs Datacenter `0.25x`)
- **Residential / Home-Lab Operator (e.g., Raspberry Pi / Mini-PC / Idle Linux Box in APAC/LATAM/EU):**
  - Incremental hardware + power + bandwidth cost: **`$5 - $15/mo`** (lightweight Tier-1 `httpx` + bounded ephemeral Chromium probes under `600s` domain cooldown).
  - Earns **`1.0x`** Vantage Tier Multiplier plus cross-`/24` consensus and discovery novelty bonuses.
  - Because residential miners share low fixed overhead and earn `4x` per unit score over datacenter nodes, even modest subnet Alpha emissions (`$40 - $120/mo` per active UID at early mainnet scale) yield positive net margin without requiring GPUs.
- **Datacenter / VPS Operator (`0.25x` Tier):**
  - Cloud VPS cost (`2 vCPU, 4 GB RAM`): **`$12 - $24/mo`**.
  - Earns only **`0.25x`** multiplier and gets zero latency advantage below `800ms`. Spinning up `k` clones inside the same `/24` further decays reward by `1 / k` regardless of `dom_hash`.
  - **Economic Equilibrium:** Datacenter Sybil farming is structurally unprofitable relative to operating distributed residential/mobile nodes across distinct `/24` prefixes.

### Validator Economics
- **Infrastructure Cost (Baseline Probe Host + Witness Verification + API Gateway):** **`$80 - $180/mo`** per validator (4-8 vCPU, 8-16 GB RAM, static US-DC baseline IP, optional managed egress witness endpoints).
- **Revenue Alignment:** Validators earn standard Bittensor validator dividends via Yuma Consensus (with CRv3 anti-weight-copying) and can monetize verified threat feeds directly via the FastAPI gateway (`POST /v1/scan`, `GET /v1/feed`) to B2B consumers, creating an external fiat/USDC revenue loop independent of pure token emissions.

---

## 4. Transparent Hackathon MVP Budget (6 Weeks: Nov 27, 2026 - Jan 12, 2027)

- 1x Validator (US Datacenter Baseline + API Gateway + Inspector, 4 vCPU, 8 GB RAM): `$18 - $24/mo`
- 3x Physically Separate Regional Miner / Egress Hosts (APAC, EU/LATAM, secondary region): `$15 - $25/mo`
- Domain + Cloudflare Free SSL: `$3 - $12` (Bittensor Testnet `tTAO` via faucet: `$0`)
- **Total Hackathon Infrastructure Burn (~6 weeks):** **`$55 - $90` total**
