# Go-To-Market (GTM) & Pitch Strategy

## Positioning & Tagline

- **Project:** **Vantage** (Asynchronous Geo-Vantage Threat Discovery & Anti-Cloaking Subnet on Bittensor)
- **Tagline:** *"See what scanners miss. Stop geo-cloaked drainers."*
- **Core Hook:** Many Web3 drainer and phishing kits inspect visitor IP and ASN metadata, serving clean documentation pages to centralized US datacenter scanners while activating wallet drainers (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `eth_sendTransaction`, `eth_signTypedData_v4`) for residential users in APAC, LATAM, and EU. Because multi-region probing requires 5 to 12 seconds (`5000ms` Tier-1 and `12000ms` Tier-2 challenge deadlines), wallet integrations cannot block inline on live probes. Vantage targets an **Asynchronous Geo-Vantage Threat Discovery & Anti-Cloaking Subnet** where distributed miners surface regional DOM diffs into a cached SQLite WAL threat feed (`250ms` cached SLA target in `api/pricing.py`) and optional EVM attestations.

## Where Vantage Wins (Complementing Wallet Simulators)

On-chain transaction simulators such as Blockaid and Blowfish inspect calldata *after* a user connects a wallet and triggers a signing prompt. Vantage targets the **pre-click blind spot** before a user visits or connects to a cloaked domain:

- **Pre-Navigation Threat Feeds & Cached Lookups:** `GET /v1/feed` and `POST /v1/scan` operate today against a SQLite WAL cache with `is_simulated` and `execution_mode` transparency flags. On a cache miss today, `POST /v1/scan` runs an inline probe (`_run_diff_probe`); asynchronous background probe queues and webhook alerts are planned for Post-Hackathon.
- **Brand & Lookalike Protection (Target ICP):** Scheduled regional probing for DEX frontends, RPC providers, and regional exchanges once distributed residential miners are live.
- **Ad-Network & Social-Link Verification (Target ICP):** Destination verification from residential ASNs in APAC, LATAM, and EU to catch geo-fenced phishing ads.

## Scope Honesty: Implemented Now vs Canary / Local Demo vs Planned / Post-Hackathon

### Implemented Now

- **`subnet/` (Bittensor v11 Core):** `VantageProbeSynapse` HTTP JSON protocol, `bt.sp_core.Keypair` hotkey signing and verification (`subnet/protocol.py`), FastAPI HTTP axon + `bt.ServeAxon` announcement (`subnet/miner.py`), `BaseValidator` with `600.0s` per-domain cooldown, `bt.metagraph.fetch` discovery, strict hotkey verification (`allow_hmac=False`), and `bt.set_weights` submission (`subnet/validator.py`).
- **`subnet/prober/`, `subnet/detector/`, & `subnet/reward.py`:** Safe async `httpx` prober (`http_prober.py`) with DNS pre-resolution, IP pinning, manual redirect limits, and anti-SSRF private-range blocking; static `BeautifulSoup` + regex drainer and cloaking parser (`drainer_parser.py`); Hard Gate + `/24` Sybil clustering + `1.0x`/`0.25x` tier multipliers + EMA and `^1.5` sharpening (`reward.py`).
- **`api/` & `contracts/` & `web/`:** FastAPI gateway with SQLite WAL persistence (`vantage.db`), URL query-param sanitization, `X-API-Key` credit metering, per-minute rate limiting (`api/server.py`), commercial tier definitions (`api/pricing.py`), optional `VantageThreatRegistry.sol` Foundry registry (`contracts/`), and Next.js split-screen diff inspector (`web/`).

### Canary / Local Demo

- **Controlled Local Canary (`scripts/canary_server.py`, `scripts/run_local_demo.py`):** Deterministic canary server on `127.0.0.1:8090` serving clean HTML to `US-DC` and safe drainer-simulation payloads (`Permit2`, `setApprovalForAll(0xa22cb465)`, `eth_signTypedData_v4`) to `APAC-ID` and `LATAM-BR` via `X-Vantage-Region`.
- **Single-Host Gateway Modes (`api/server.py`):** `POST /v1/scan` runs `synthetic_simulation` when `live_probe=False` and `single_host_canary` (`multi_region_independent=False`, `geo_verified=False`) when `live_probe=True`. `GET /v1/telemetry` pairs a synthetic 4-miner cohort (`is_simulated=True`) with live SQLite scan totals.
- **Local Subnet & Simulation Loops:** `subnet/cli.py` `--mode http` local endpoint testing (with `--hmac-secret` or `--allow-unsigned`) and offline adversarial epoch simulations in `simulator/yuma_sim.py` (`scripts/run_local_sim.py`).

### Planned / Post-Hackathon

- **Playwright Browser Probing & `curl_cffi`:** Containerized headless Chromium contexts injecting read-only `window.ethereum` and EIP-6963 mock providers, `pHash` visual diffing, `curl_cffi` TLS impersonation, and full `eth-abi` calldata decoding.
- **Live Distributed Residential Fleet:** Independent geo-verified miners deployed across real APAC, LATAM, and EU residential/mobile ASNs on Bittensor Testnet and Mainnet.
- **Commercial Infra & Wedge:** Async background scan queue, webhook delivery, STIX feeds, paid subscription billing enforcement, and the `extension/` (`Vantage Guard` browser extension and MetaMask Snap).

## Ideal Customer Profiles & Target Pricing Tiers (`api/pricing.py`)

`api/pricing.py` (`PRICING_TIERS`, `REVENUE_SPLIT`) defines the post-hackathon commercial model. Today `api_metering` tracks integer credits locally in SQLite without payment collection or Stripe billing.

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

## Acquisition Wedge & Hackathon Verification Path

- **Open Pre-Click Feed (`GET /v1/feed`):** Export verified cloaked domains with `evidence_hash` commitments and optional `VantageThreatRegistry.sol` EVM audit records for open wallet blocklists.
- **Zero-Friction Local Canary & Split-Screen Inspector (`web/` + `scripts/canary_server.py`):** Judges and community reviewers can inspect `US-DC` vs `APAC-ID` / `LATAM-BR` diffs locally in `web/` using `scripts/run_local_demo.py`, with simulated vs single-host canary flags surfaced directly in the API payloads and `extension/` scoped to Post-Hackathon.
