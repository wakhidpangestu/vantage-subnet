# Economic Sustainability & Tokenomics (10% Judging Weight)

> **Scope Honesty Notice:** `api/pricing.py` (and `vantage-services` `GET /v1/economics`) exposes reconciled Model A commercial tier, unit-economics, and net-surplus protocol-split telemetry (`live_billing_enabled: false`). There is **no live Stripe billing, no x402 settlement, and no automated on-chain revenue-split contract** in the Hackathon MVP. Today, the Rust/Python gateway enforces local SQLite WAL (`BEGIN IMMEDIATE`) credit metering (`1000` default credits, `demo_metering_not_billing`) and sliding-window rate limits (`60 req/min` default).

---

## 1. Async Threat Discovery Positioning & Revenue Architecture

Multi-region browser probing takes 5 to 12 seconds and is never executed synchronously in the path of a user wallet click. Vantage is structured as an **Async Threat Discovery & Pre-Click Intelligence** network using the right runtime for each boundary: an Option A Rust-first hot path (`vantage-services` on `tokio`/`axum`/`rusqlite`) for sub-millisecond local/in-process `/v1/check` and `/v1/rpc` wallet firewalling plus a thin Python Bittensor v11 CRv3 & Playwright bridge:

- **Implemented in Hackathon MVP (`vantage-services`, `api/server.py`, `extension/`, `subnet/`):**
  - `POST /v1/scan` sanitizes URLs, checks the SQLite WAL cache, and serves cached verdicts cleanly (backed by `56.37 us` drainer parsing and `3.57 us` Keccak report ID hashing in `vantage.exe bench`), or runs `validator_consensus` across `VANTAGE_MINER_ENDPOINTS` on cache misses.
  - `GET /v1/check` provides zero-credit cached pre-click & punycode lookalike verdicts for the Chrome MV3 Pre-Click Guard (`extension/`).
  - `POST /v1/rpc` provides real-time EIP-1193 calldata & typed-data inspection (`Permit2`, `Seaport`, `uint256.max` approvals, blind `eth_sign`, flagged origins) returning JSON-RPC `-32000`.
  - `GET /v1/feed` serves stored live cloaked domain records (`is_simulated = 0` by default) with `evidence_hash` and `network_witness` metadata.
- **Post-Mainnet Commercial Roadmap (Not Live Today):**
  - Managed asynchronous discovery queue on cache misses across 3 to 10+ regions, webhook alerts, STIX 2.1 export, commercial Stripe / x402 pay-as-you-go billing (`$0.0025 - $0.005` per multi-region verification batch), and automated protocol revenue distribution.

### Reference Commercial Subscription Tiers (`PRICING_TIERS` in `api/pricing.py`)

| Tier | Target Price | Monthly Quota | Coverage & SLA | Target Capabilities (Post-Mainnet) | Current MVP Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Open Feed** | `$0/mo` | `1,000` checks/mo | `1+` region, best-effort | Public confirmed cloaked blocklist (`GET /v1/feed`, `GET /v1/check`) | Local SQLite WAL demo metering (`demo_metering_not_billing`) |
| **Builder** | `$199/mo` | `100,000` scans/mo | `3+` regions, `99.5%` SLA | Async multi-vantage discovery queue, webhook alerts, fast cache hits | Post-hackathon roadmap (not live) |
| **Growth** | `$999/mo` | `1,000,000` scans/mo | `10+` regions, `99.9%` SLA | Signed `evidence_hash` + DOM diff payloads, priority async discovery | Post-hackathon roadmap (not live) |
| **Enterprise** | `$3,500+/mo` | Custom volume | `10+` regions, `99.95%` SLA | STIX/JSON feed, continuous brand/lookalike discovery, dedicated support | Post-hackathon roadmap (not live) |

---

## 2. Reconciled Unit Economics & Break-Even Math (`GET /v1/economics`)

Because multiple wallets and RPC providers frequently query the same trending airdrop/drainer domains within minutes, SQLite WAL cache-hit amortization and `600s` global domain cooldown deduplication compress upstream probe cost per billed API call, while the compiled Rust `axum`/`rusqlite` gateway minimizes per-request compute overhead (`vantage.exe bench` release timings: `56.37 us` / `17,738.99 ops/s` `drainer_analyze_html`, `3.57 us` / `280,331.91 ops/s` `registry_compute_report_id`, `206.89 us` / `4,833.45 ops/s` 4-epoch Yuma simulation):

- **Variable Probe COGS (5 regional nodes/fresh probe, amortized with cache hits):** `$0.35 - $0.65` per 1,000 scans (`$0.00035 - $0.00065` per scan).
- **Target Blended API Revenue:** `$2.50 - $4.00` per 1,000 scans (`$3.00` modeled baseline).
- **Modeled Gross Margin:** **`80% - 85%`** (`80%` baseline at `$3.00` revenue and `$0.60` COGS per 1,000 scans).
- **Mainnet Fixed Gateway & Cluster Operations:** **`$1,800/mo`** (HA API gateway, validator baseline nodes, external egress witness endpoints, monitoring, and security maintenance).

### Explicit Pre-Split vs. Post-Split Break-Even Reconciliation

1. **Chosen Model A - Net Operating Surplus (Fixed Ops Deducted Before Protocol Split):**
   - Variable COGS (`~20%` of revenue) and fixed gateway ops (`$1,800/mo`) are paid first; the `50 / 30 / 20` protocol allocation applies strictly to **net commercial profit** after break-even.
   - **Break-Even Point (`model_a.net_surplus_bep_mrr_usd` at `80%` gross margin):** `$1,800 / 0.80 =` **`$2,250 MRR`** (**`750,000` scans/mo** at `$3.00/1k`, or `2 Growth + 2 Builder` accounts).
   - **Conservative Operating Buffer (`model_a.conservative_target_mrr_usd`):** At **`$3,200 MRR`** (~`1.1M` scans/mo), gross profit is `$2,560/mo`, covering `$1,800/mo` fixed ops plus **`$760/mo` net surplus** (`$380` buyback/lock, `$228` active pool, `$152` treasury).
2. **Alternative Model B - Gross-Margin Split (If Fixed Ops Were Funded Solely by the 20% Treasury Slice):**
   - If `50%` buyback and `30%` active-pool bonus were distributed before covering fixed ops, only `20%` of gross profit (`0.20 * 0.80 = 16%` of MRR) would fund `$1,800/mo` ops.
   - That would require `$1,800 / 0.16 =` **`$11,250 MRR`** (~`3.75M` scans/mo) to reach treasury self-sufficiency.
   - **Why Model A is chosen:** Deducting audited infrastructure COGS and fixed cluster ops before applying the `50 / 30 / 20` net-surplus split keeps gateway operations solvent from `$2,250 MRR` onward and avoids subsidizing buybacks with unsustainable burn.

### Net Protocol Surplus Split (`REVENUE_SPLIT` in `api/pricing.py`, Post-Mainnet)
- **50% Buyback & Lock dTAO Alpha:** Aligns commercial API demand with subnet Alpha liquidity.
- **30% Active Pool Bonus:** Incentivizes validators serving paid queries and miners supplying scarce residential ASNs (APAC, LATAM, EU) and first-discovery cloaking hits.
- **20% Protocol Treasury:** Reserves for independent security audits, threat-research bounties, and regional egress witness expansion.

---

## 3. Miner & Validator dTAO Unit-Economics Assumptions

### Miner Economics (Residential `1.0x` vs Datacenter `0.25x`)
- **Residential / Home-Lab Operator (APAC/LATAM/EU):** Incremental cost `$5 - $15/mo` (no GPU needed; single lightweight `vantage-rs` binary + optional Playwright sandbox). Earns **`1.0x`** tier multiplier plus cross-`/24` consensus and novelty bonuses, yielding positive net margin even at early mainnet emission levels (`$40 - $120/mo` per active UID).
- **Datacenter / VPS Operator (`0.25x` Tier):** Cloud VPS cost `$12 - $24/mo`, penalized by `0.25x` tier multiplier (enforced by `subnet/asn_verifier.py` even if spoofing `residential`), `800ms` latency floor, and `1/k` `/24` Sybil decay.

### Validator Economics
- **Infrastructure Cost:** `$80 - $180/mo` per validator (baseline probe host + external egress witness endpoints + Rust/Python gateway).
- **Revenue Alignment:** Validators earn Bittensor validator dividends via Yuma Consensus (with CRv3 / `bittensor-drand`) and can monetize verified pre-click threat feeds via `POST /v1/scan`, `GET /v1/check`, `POST /v1/rpc`, and `GET /v1/feed`.

---

## 4. Transparent Hackathon MVP Budget (Nov 27, 2026 - Jan 12, 2027 UTC+8)

- 1x Validator (US Datacenter Baseline + API Gateway + Inspector, 4 vCPU, 8 GB RAM): `$18 - $24/mo`
- 3x Physically Separate Regional Miner / Egress Hosts (APAC, EU/LATAM, secondary region): `$15 - $25/mo`
- Domain + Cloudflare Free SSL: `$3 - $12` (Bittensor Testnet `tTAO` via faucet: `$0`)
- **Total Hackathon Infrastructure Burn (~6 weeks):** **`$55 - $90` total**
