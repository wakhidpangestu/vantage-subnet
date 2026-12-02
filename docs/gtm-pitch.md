# Go-To-Market (GTM) & Pitch Strategy

## Positioning & Tagline

- **Project:** **Vantage** (Asynchronous Geo-Vantage Threat Discovery & Anti-Cloaking Subnet on Bittensor)
- **Tagline:** *"See what scanners miss. Stop geo-cloaked drainers."*
- **Core Hook:** Many modern Web3 drainer and phishing kits inspect visitor IP/ASN and serve clean pages to centralized US datacenter scanners while activating drainer payloads (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `eth_sendTransaction`) for residential users in APAC, LATAM, and EU. Because multi-region probing takes 5-12 seconds and cannot run synchronously inline on every user click, Vantage operates as an **Asynchronous Geo-Vantage Threat Discovery & Anti-Cloaking Subnet**: distributed miners continuously probe suspect domains across global ASNs, verify regional diffs via Hard Gate consensus, and populate cached pre-click threat feeds (`<250ms` lookup target) and webhook alerts.

## Where Vantage Wins (Complementing Wallet Simulators)

On-chain transaction simulators (such as Blockaid or Blowfish) protect users *after* they interact with a dApp and trigger a transaction prompt. Vantage solves the blind spot **before the click** through asynchronous discovery and cached threat feeds:

- **Asynchronous Pre-Navigation Blocklists & Threat Feeds:** `GET /v1/feed` and `POST /v1/scan` (`<250ms` cache hits, async probe queue on misses) for wallet blocklist maintainers, RPC gateways, and security teams
- **Brand & Lookalike Protection:** Scheduled and webhook-triggered regional probing for DEX frontends, RPC providers, and regional exchanges
- **Ad-Network & Social-Link Verification:** Asynchronous destination verification from residential IPs in APAC/LATAM/EU

## Scope Honesty: Wave 1 Active vs Post-Hackathon Roadmap

- **Active in Wave 1 Build:**
  - `subnet/`: `VantageProbeSynapse`, `BaseValidator` (`600.0s` per-domain cooldown), `BaseMiner` (nonced SHA-256 `evidence_hash`), Hard Gate + `/24` Sybil + `1.0x`/`0.25x` Vantage Tier reward engine (`subnet/reward.py`), safe async read-only `http_prober` (`httpx` + strict anti-SSRF), and static `drainer_parser` (`beautifulsoup4` + Cloaking Delta)
  - `scripts/` & `simulator/`: Controlled local `canary_server.py`, `run_local_demo.py`, and offline `simulator/yuma_sim.py`
  - `api/`, `web/`, & `contracts/`: FastAPI gateway + GTM pricing model (`api/pricing.py`), Next.js split-screen `CloakingInspector` dashboard (`web/`), and `VantageThreatRegistry.sol` (`contracts/`)
- **Post-Hackathon Roadmap / Phase 2 Optional (Not Active in Wave 1):**
  - **`extension/` (`Vantage Guard`):** Browser extension and MetaMask Snap pre-navigation wedge (`extension/README.md`) consuming `POST /v1/scan` and `GET /v1/feed`
  - **Phase 2 Deep Infra:** Isolated Playwright headless Chromium container with runtime mock `window.ethereum` / EIP-6963 and `pHash`, `curl_cffi`, full `eth-abi` decoding, SQLite WAL persistence, live Subtensor Testnet/Mainnet daemon, and commercial billing enforcement

## Ideal Customer Profiles & Target Pricing Tiers (`api/pricing.py`)

Single source of truth for commercial modeling lives in `api/pricing.py` (`PRICING_TIERS`, `REVENUE_SPLIT`; target mainnet/post-hackathon commercialization model, not active billing in Wave 1):

1. **ICP #1 (Months 1-3 Beachhead):** Wallet Blocklist Maintainers & Threat-Feed Aggregators
2. **ICP #2 (Months 3-6):** DEX Frontends, RPC Providers & Link Aggregators
3. **ICP #3 (Months 6-12):** Regional Crypto Exchanges & FinTech SOC Teams

| Tier | Price | Monthly Quota | Coverage & SLA | Target Buyer |
| :--- | :--- | :--- | :--- | :--- |
| **Open Feed** | `$0/mo` | `1,000` checks/mo | `1+` region, best-effort | Community, open-source wallets |
| **Builder** | `$199/mo` | `100,000` scans/mo | `3+` regions, `99.5%` SLA | dApps, DEX frontends, indie tools |
| **Growth** | `$999/mo` | `1,000,000` scans/mo | `10+` regions, `99.9%` SLA | Wallets, RPC providers, exchanges |
| **Enterprise** | `$3,500+/mo` | Custom volume | `10+` regions, `99.95%` SLA | Large exchanges, FinTech SOCs |

Target net protocol revenue split (`REVENUE_SPLIT` in `api/pricing.py`): **50% Buyback & Lock dTAO Alpha / 30% Active Pool Bonus / 20% Protocol Treasury**.

## Acquisition Wedge & Community Prize Strategy

- **Live Pre-Click Feed (`Missed by US Scanners`):** Contribute verified geo-cloaked detections to open blocklist formats (such as `eth-phishing-detect` style feeds) backed by nonced `evidence_hash` and `VantageThreatRegistry.sol` records.
- **Zero-Friction Local Canary & Split-Screen Inspector (`web/` + `scripts/canary_server.py`):** Let HackQuest judges and community voters inspect `US Datacenter` vs `APAC/LATAM Residential` diffs directly in `web/` against controlled local canary targets (`scripts/run_local_demo.py`), while positioning `extension/` clearly on the post-hackathon roadmap.
