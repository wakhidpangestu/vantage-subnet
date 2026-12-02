# Economic Sustainability & Tokenomics (10% Judging Weight)

Single source of truth in code: `api/pricing.py` (`PricingTier`, `PRICING_TIERS`, `REVENUE_SPLIT`, `MVP_BENCHMARK_METRICS`).

## 1. Async Threat Discovery Positioning & Revenue Model

Vantage does **not** run blocking multi-region browser probes synchronously on every user click. Instead, Vantage operates as an **Async Threat Discovery & Pre-Click Intelligence** network:

- **Fast Cache & Pre-Click Feed (`<250ms`):** `POST /v1/scan` serves `<250ms` cached verdicts on cache hits, while `GET /v1/feed` streams verified geo-cloaked blocklists (`JSON`/`STIX`).
- **Async Live Discovery Queue:** Cache misses enqueue non-blocking multi-region probes (Tier-1 `curl_cffi` `<= 5000ms`, Tier-2 isolated `playwright` `<= 12000ms`) bounded by a global per-domain cooldown (`domain_cooldown_s = 600`) to prevent target flooding and redundant spend.
- **Pay-As-You-Go (Post-MVP Target):** `$0.0025 - $0.005` per multi-region async verification batch.
- **Subscriptions (`PRICING_TIERS` in `api/pricing.py`):**

| Tier | Price | Monthly Quota | Coverage & SLA | Core Capabilities |
| :--- | :--- | :--- | :--- | :--- |
| **Open Feed** | `$0/mo` | `1,000` checks/mo | `1+` region, best-effort | Public confirmed cloaked blocklist (`GET /v1/feed`) + cached URL checks |
| **Builder** | `$199/mo` | `100,000` scans/mo | `3+` regions, `99.5%` SLA | Async multi-vantage discovery queue, webhook alerts, `<250ms` cache hits |
| **Growth** | `$999/mo` | `1,000,000` scans/mo | `10+` regions, `99.9%` SLA | Signed `evidence_hash` + DOM diff payloads, priority async discovery |
| **Enterprise** | `$3,500+/mo` | Custom volume | `10+` regions, `99.95%` SLA | STIX/JSON feed, continuous brand/lookalike discovery, dedicated support |

- **Miner Tier Multiplier (Implemented in `subnet/reward.py`):** Residential/mobile nodes earn **`1.0x`** vs **`0.25x`** for datacenter/VPS nodes, creating natural economic pressure for real residential ASN diversity while keeping testnet VPS validation transparent. Incentive security relies on Bittensor Yuma Consensus, CRv3, and Hard Gate scoring rather than an unbuilt custom collateral-slashing contract.

### Net Protocol Revenue Split (`REVENUE_SPLIT` in `api/pricing.py`)
Target post-mainnet commercial allocation policy (modeled in `api/pricing.py`; automated on-chain distribution is post-hackathon roadmap, not live on testnet MVP):
- **50% Buyback & Lock dTAO Alpha:** Programmatic buyback/lock target from net commercial API revenue to offset miner sell pressure.
- **30% Active Pool Bonus:** Rewards validators serving paid API queries and miners contributing novel zero-day cloaking discoveries in scarce regions (APAC/LATAM/EU).
- **20% Protocol Treasury:** Funds gateway HA infrastructure, security audits, and threat-research bounties.

## 2. Unit Economics & Benchmark Telemetry (`MVP_BENCHMARK_METRICS`)

Cache-hit amortization (`<250ms` lookup) and `600s` domain cooldown deduplication keep upstream multi-region probe COGS low across repeated B2B queries:

- **COGS per 1,000 Multi-Region Scans (5 nodes/scan):** `$0.35 - $0.65` (`$0.00035 - $0.00065` per scan)
- **Blended Revenue Target:** `$2.50 - $4.00` per 1,000 scans (`80% - 85%` modeled gross margin)
- **Mainnet Break-Even Target:** ~`$1,800/mo` fixed cluster ops -> BEP at ~`$3,200 MRR` (~`1.1M` scans/mo)

## 3. Transparent Hackathon MVP Budget (6 Weeks to Jan 12, 2027)

- 1x Validator (US Datacenter Baseline + API + Dashboard, 4 vCPU, 8 GB RAM): `$18 - $24/mo`
- 3x Geo-Tagged Testnet Miner Nodes (`0.25x` VPS tier + optional local residential node at `1.0x`): `$15 - $20/mo`
- Domain + Cloudflare Free SSL: `$3 - $12` (Testnet TAO via faucet: `$0`)
- **Total Hackathon Burn (~6 weeks):** **`$55 - $85` total**
