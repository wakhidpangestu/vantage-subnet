# Go-To-Market (GTM) & Pitch Strategy

## Positioning & Core Wedge

- **Project:** **Vantage** (Geo-Vantage Threat Discovery & Anti-Cloaking Subnet on Bittensor)
- **Tagline:** *"See what scanners miss. Stop geo-cloaked drainers."*
- **Core Problem:** Web3 drainer and phishing kits inspect visitor IP and ASN metadata, serving benign pages to centralized US datacenter scanners while activating wallet drainers (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `eth_sendTransaction`, `eth_signTypedData_v4`) for residential users in APAC, LATAM, and EU.
- **Pre-Click Complement to Wallet Simulators:** On-chain simulators (such as Blockaid and Blowfish) inspect calldata *after* a user connects a wallet and triggers a signing prompt. Vantage targets the **pre-click blind spot** by surfacing regional DOM and runtime EIP-6963 drainer diffs into a cached SQLite WAL threat feed (`GET /v1/feed`, `POST /v1/scan`) with strict live vs synthetic separation flags (`is_simulated`, `execution_mode`, `multi_region_independent`, `geo_verified`).
- **Target Buyers:** Wallet blocklist maintainers, DEX frontends, RPC providers, and regional exchanges needing pre-navigation verification of brand lookalikes and geo-fenced ad destinations.

## Scope Honesty

### Implemented Now

- **Probing & Detection (`subnet/prober/`, `subnet/detector/`):** Anti-SSRF `http_prober.py` (DNS pre-resolution, private/loopback/CGNAT blocking, IP pinning), isolated headless Chromium with a read-only EIP-6963 spy (`browser_prober.py`), and `BeautifulSoup` + RPC `drainer_parser.py` with `compute_cloaking_delta`.
- **Bittensor v11 Protocol & Consensus (`subnet/`):** `VantageProbeSynapse` HTTP protocol with `bt.sp_core.Keypair` signing (`allow_hmac=False` in Bittensor mode), `bt.ServeAxon` announcement, `BaseValidator` (`600.0s` per-domain cooldown, `bt.metagraph.fetch`, `bt.set_weights` codepath verified read-only against testnet RPC and unit-tested; on-chain NetUID registration pending funded `tTAO`), plus Yuma Hard Gate, `/24` Sybil clustering, and EMA consensus (`subnet/reward.py`, `simulator/yuma_sim.py`).
- **Gateway & Inspector (`api/server.py`, `web/`):** FastAPI gateway over SQLite WAL (`vantage.db`) with URL sanitization, `X-API-Key` credit metering, rate limiting, and explicit live vs synthetic separation, paired with the Next.js split-screen inspector (`web/`).

### Canary / Local Demo

- **Controlled Canary (`scripts/canary_server.py`, `scripts/run_local_demo.py`):** Local server on `127.0.0.1:8090` serving clean HTML to `US-DC` and safe synthetic drainer payloads to `APAC-ID` and `LATAM-BR` via `X-Vantage-Region`.
- **Strict Separation in Gateway & Simulators:** `POST /v1/scan` runs `synthetic_simulation` (`live_probe=False`) or `single_host_canary` (`live_probe=True`, `multi_region_independent=False`, `geo_verified=False`), `GET /v1/telemetry` combines a synthetic 4-miner cohort (`is_simulated=True`) with SQLite aggregates, and `scripts/run_local_sim.py` runs offline adversarial epochs.

### Remaining External Prerequisites

- **Independent Geographic Egress Nodes (2-3 nodes):** Physical residential/mobile miners across distinct geographic ASNs to replace single-host canary probing.
- **Funded Testnet NetUID & `set_weights` Proof:** `tTAO` funding to register a live testnet NetUID and produce a real on-chain `set_weights` extrinsic hash.

### Optional / Out-of-Scope

- **`contracts/` (`VantageThreatRegistry.sol`):** Optional zero-dependency Foundry audit-trail registry, tested locally and undeployed.
- **`api/pricing.py`:** Reference economics model (`PRICING_TIERS`, `REVENUE_SPLIT`, `MVP_BENCHMARK_METRICS`) only; not live billing or payment enforcement.
- **`extension/`:** Deferred placeholder (`extension/README.md`).

## Verification Path for Reviewers

- **Open Threat Feed (`GET /v1/feed`):** Exposes stored cloaked domain entries (`include_simulated=False` by default) with `evidence_hash` commitments.
- **Local End-to-End Canary (`scripts/run_local_demo.py` + `web/`):** Demonstrates `US-DC` vs `APAC-ID` / `LATAM-BR` cloaking diffs locally in the split-screen inspector with explicit simulation and geo-verification flags surfaced in every API response.
