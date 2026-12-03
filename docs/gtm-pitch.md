# Go-To-Market (GTM) & Pitch Strategy

## Positioning & Core Wedge

- **Project:** **Vantage** (Geo-Vantage Threat Discovery & Anti-Cloaking Subnet on Bittensor)
- **Tagline:** *"See what scanners miss. Stop geo-cloaked drainers."*
- **Core Problem:** Web3 drainer and phishing kits inspect visitor IP and ASN metadata, serving benign pages to centralized US datacenter scanners while activating wallet drainers (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `eth_sendTransaction`, `eth_signTypedData_v4`) for residential users in APAC, LATAM, and EU.
- **Pre-Click Complement to Wallet Simulators:** On-chain simulators (such as Blockaid and Blowfish) inspect calldata *after* a user connects a wallet and triggers a signing prompt. Vantage targets the **pre-click blind spot** by surfacing regional DOM and runtime EIP-6963 drainer diffs into a cached SQLite WAL threat feed (`GET /v1/feed`, `POST /v1/scan`) with strict provenance separation across `is_simulated`, `execution_mode`, `multi_region_independent`, `geo_verified`, and 3-tier telemetry (`onchain_verified`, `persisted_local_validator`, `synthetic_cohort`).
- **Target Buyers:** Wallet blocklist maintainers, DEX frontends, RPC providers, and regional exchanges needing pre-navigation verification of brand lookalikes and geo-fenced ad destinations.

## Scope Honesty

### Implemented Now

- **Probing & Defense-in-Depth Sandbox (`subnet/prober/`, `subnet/detector/`, `deploy/Dockerfile.browser-sandbox`):** Anti-SSRF `http_prober.py` (DNS pre-resolution, private/loopback/CGNAT blocking, IP pinning); isolated headless Chromium (`browser_prober.py`) combining app-layer `page.route` SSRF filtering, read-only EIP-1193 / EIP-6963 side-effect blocking (`0x000...dEaD`, zero keys), and a `deploy/Dockerfile.browser-sandbox` container network egress firewall; plus `drainer_parser.py` and `compute_cloaking_delta`.
- **Independent Validator Verification & Consensus Integrity (`subnet/`):** `VantageProbeSynapse` HTTP protocol with `bt.sp_core.Keypair` signing (`allow_hmac=False` in Bittensor mode), `bt.ServeAxon` announcement, and `BaseValidator` (`600.0s` per-domain cooldown, `bt.metagraph.fetch`, `bt.set_weights` codepath verified read-only against testnet RPC and unit-tested; on-chain NetUID registration pending funded `tTAO`). The validator independently re-computes `drainer_parser` over miner-submitted `evidence_html` instead of trusting miner claims, enforces prefix equivocation defense (1 verdict per `(region, prefix)` per challenge), weights uncorroborated lone minorities at `0.50` vs corroborated multi-`/24` (`>= 2` prefixes) at `1.0`, applies `/24` Sybil clustering and EMA consensus (`subnet/reward.py`, `simulator/yuma_sim.py`), and separates `canary_beacon_passed` (no secret in challenge payload) from external physical `egress_verified`.
- **Gateway & Inspector (`api/server.py`, `web/`):** FastAPI gateway over SQLite WAL (`vantage.db`) with URL sanitization, `X-API-Key` credit metering, rate limiting, and explicit 3-tier telemetry separation (`onchain_verified`, `persisted_local_validator`, `synthetic_cohort`), paired with the Next.js split-screen inspector (`web/`).

### Canary / Local Demo

- **Controlled Canary (`scripts/canary_server.py`, `scripts/run_local_demo.py`):** Local server on `127.0.0.1:8090` serving clean HTML to `US-DC` and safe synthetic drainer payloads to `APAC-ID` and `LATAM-BR` via `X-Vantage-Region`.
- **Strict Separation in Gateway & Simulators:** `POST /v1/scan` runs `synthetic_simulation` (`live_probe=False`) or `single_host_canary` (`live_probe=True`, `multi_region_independent=False`, `geo_verified=False`), `GET /v1/telemetry` separates `onchain_verified`, `persisted_local_validator`, and `synthetic_cohort` (`is_simulated=True` 4-miner cohort) alongside SQLite aggregates, and `scripts/run_local_sim.py` runs offline adversarial epochs.

### Remaining External Prerequisites

- **Independent Geographic Egress Nodes (2-3 nodes):** Physical residential/mobile miners across distinct geographic ASNs to establish external physical `egress_verified` (beyond local `canary_beacon_passed` and single-host canary headers).
- **Funded Testnet NetUID & `set_weights` Proof:** `tTAO` funding to register a live testnet NetUID and produce a real on-chain `set_weights` extrinsic hash (`onchain_verified`).

### Optional / Out-of-Scope

- **`contracts/` (`VantageThreatRegistry.sol`):** Optional zero-dependency Foundry audit-trail registry, tested locally and undeployed.
- **`api/pricing.py`:** Reference economics model (`PRICING_TIERS`, `REVENUE_SPLIT`, `MVP_BENCHMARK_METRICS`) only; not live billing or payment enforcement.
- **`extension/`:** Deferred placeholder (`extension/README.md`).

## Verification Path for Reviewers

- **Open Threat Feed (`GET /v1/feed`):** Exposes stored cloaked domain entries (`include_simulated=False` by default) with `evidence_hash` commitments.
- **3-Tier Telemetry Provenance (`GET /v1/telemetry`):** Separates `onchain_verified`, `persisted_local_validator`, and `synthetic_cohort` states alongside explicit `canary_beacon_passed` vs physical `egress_verified` reporting.
- **Local End-to-End Canary (`scripts/run_local_demo.py` + `web/`):** Demonstrates `US-DC` vs `APAC-ID` / `LATAM-BR` cloaking diffs locally in the split-screen inspector with explicit simulation and geo-verification flags surfaced in every API response.
