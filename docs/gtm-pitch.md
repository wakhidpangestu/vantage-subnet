# Go-To-Market (GTM) & Pitch Strategy

## Positioning & Tagline

- **Project:** **Vantage** (Adversarial Geo-Vantage Cybersecurity Subnet on Bittensor)
- **Tagline:** *"See what scanners miss. Stop geo-cloaked drainers."*
- **Core Hook:** Many modern Web3 drainer and phishing kits inspect visitor IP/ASN and serve clean pages to centralized US datacenter scanners while activating drainer payloads for residential users in APAC, LATAM, and EU. Centralizing diverse residential infrastructure is expensive and trivial to fingerprint; Bittensor turns distributed residential ASN diversity + zero-day discovery into a verifiable threat intelligence moat.

## Where Vantage Wins (Complementing Wallet Simulators)

On-chain transaction simulators (such as Blockaid or Blowfish) protect users *after* they interact with a dApp and trigger a transaction prompt. Vantage solves the blind spot **before the click**:

- **Pre-Navigation Domain Blocklists** for wallets & browsers (preventing users from landing on geo-cloaked drainer kits)
- **Brand & Lookalike Protection** for DEX frontends, RPC gateways, and regional exchanges
- **Ad-Network & Social-Link Verification** verifying destination URLs from real residential IPs in APAC/LATAM/EU

## Ideal Customer Profiles & Pricing Tiers

1. **ICP #1 (Months 1-3 Beachhead):** Wallet Blocklist Maintainers, Security Extensions & Browser Guard Feeds
2. **ICP #2 (Months 3-6):** DEX Frontends, RPC Providers & Link Aggregators
3. **ICP #3 (Months 6-12):** Regional Crypto Exchanges & FinTech SOC Teams

| Tier | Price | Quota & Features | Target Buyer |
| :--- | :--- | :--- | :--- |
| **Open Threat Feed** | `$0/mo` | Public confirmed cloaked blocklist + 1,000 URL checks/mo | Community, open-source wallets |
| **Builder** | `$199/mo` | 100k multi-vantage scans/mo, 3 regions, webhooks, 99.5% SLA | dApps, DEX frontends, indie tools |
| **Growth / Wallet Pro** | `$999/mo` | 1M scans/mo, 10+ regions, signed `evidence_hash` + DOM diff, `<250ms` cache, 99.9% SLA | Wallets, RPC providers, exchanges |
| **Enterprise SOC** | `$3,500+/mo` | Custom volume, STIX/JSON feed, brand monitoring, 99.95% SLA | Large exchanges, FinTech SOCs |

## Acquisition Wedge & Community Prize Strategy

- **Live Pre-Click Feed (`Missed by US Scanners`):** Contribute verified geo-cloaked detections to open blocklists (such as `eth-phishing-detect` format feeds) and publish split-screen evidence at Checkpoint #1 (Dec 6) and Checkpoint #2 (Dec 22).
- **Zero-Friction Web Demo:** Pre-loaded clickable geo-cloaked canary demos in `web/` so HackQuest judges and community voters can inspect `US Datacenter vs APAC Residential` diffs directly in-browser.
