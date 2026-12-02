# Economic Sustainability & Tokenomics (10% Judging Weight)

## 1. Non-Emission Revenue Model & 50/30/20 Flywheel

Beyond TAO subnet emissions, Vantage generates recurring B2B SaaS and API revenue via `api/`:

- **Pay-As-You-Go:** `$0.0025 - $0.005` per multi-region probe (5 vantage nodes).
- **Subscriptions:** Open (`$0`), Builder (`$199/mo`), Growth (`$999/mo`), Enterprise SOC (`$3,500+/mo`).
- **Miner Collateral & Slashing:** Mainnet miners lock alpha stake / collateral equivalent (`$150 - $500` per UID) so Sybil cloning costs exceed expected rewards. Repeated invalid evidence, nonce replay, or datacenter spoofing incurs immediate `0.0` score and collateral slash (`5%` routed to Treasury/Validator pool).

### Net Protocol Revenue Split
- **50% Buyback & Burn / Lock dTAO Alpha:** Absorbs miner sell pressure via programmatic market buybacks.
- **30% Active Pool Bonus:** Rewards validators serving paid API traffic and miners providing high-novelty signals in scarce regions (APAC/LATAM/EU).
- **20% Protocol Treasury:** Funds gateway HA ops, security audits, and emerging-market node subsidies.

## 2. Unit Economics Toward Mainnet

- **COGS per 1,000 Multi-Region Scans (5 nodes/scan):**
  - Bandwidth / residential egress & compute: `$0.30 - $0.60`
  - Validator verification & cache/hash storage: `$0.05`
  - **Total COGS:** `$0.35 - $0.65` per 1,000 scans (`$0.00035 - $0.00065` per scan)
- **Blended Revenue:** `$2.50 - $4.00` per 1,000 scans
- **Gross Margin:** `80% - 85%` prior to protocol split
- **Mainnet Break-Even:** ~`$1,800/mo` fixed cluster ops -> BEP at ~`$3,200 MRR` (~1.1M scans/mo).

## 3. Hackathon MVP Infrastructure Budget (6 Weeks to Jan 12, 2027)

- 1x Validator + API + Dashboard VPS (4 vCPU, 8 GB RAM): `$18 - $24/mo`
- 4x Micro Geo-Miners (SG/ID, BR, DE, US @ 1-2 vCPU, 2 GB RAM): `$5 x 4 = $20/mo`
- Residential Egress Pool (3-5 GB pay-as-you-go for live anti-cloaking demo): `$10 - $15` one-off
- Domain + Cloudflare Free SSL: `$3 - $12` (Testnet TAO via faucet: `$0`)
- **Total Hackathon Burn (~6 weeks):** **`$70 - $95` total**
