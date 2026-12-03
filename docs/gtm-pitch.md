# Go-To-Market (GTM) & Pitch Strategy

## Positioning & Core Wedge

- **Project:** **Vantage** (Geo-Vantage Threat Discovery & Anti-Cloaking Subnet on Bittensor Track 1)
- **Tagline:** *"See what scanners miss. Stop geo-cloaked drainers."*
- **Core Problem:** Web3 drainer and phishing kits inspect visitor IP and ASN metadata, serving benign pages to centralized US datacenter scanners while activating wallet drainers (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `eth_sendTransaction`, `eth_signTypedData_v4`) for residential users in APAC, LATAM, and EU.
- **Pre-Click Complement to Wallet Simulators:** On-chain simulators (such as Blockaid and Blowfish) inspect calldata *after* a user connects a wallet and triggers a signing prompt. Vantage targets the **pre-click blind spot** by surfacing verifiable regional DOM, network witness metadata (`probe_timestamp_utc`, `dns_answers`, `resolved_target_ip`, `tls_cert_sha256`), and runtime EIP-6963 drainer diffs into a cached SQLite WAL threat feed (`GET /v1/feed`, `POST /v1/scan`) with strict provenance separation across `is_simulated`, `execution_mode`, `multi_region_independent`, `geo_verified`, `chain_synced`, and 3-tier telemetry (`onchain_verified`, `persisted_local_validator`, `synthetic_cohort`).
- **Target Buyers:** Wallet blocklist maintainers, DEX frontends, RPC providers, and regional exchanges needing pre-navigation verification of brand lookalikes and geo-fenced ad destinations.

## Scope Honesty (Wave 5 Track 1 Focus)

### Implemented Now

- **Probing, Network Witness & Mandatory Container Sandbox (`subnet/prober/`, `subnet/detector/`, `deploy/`):** Anti-SSRF `http_prober.py` (DNS pre-resolution, private/loopback/CGNAT blocking, IP pinning) emitting structured network witness metadata (`probe_timestamp_utc`, `dns_answers`, `resolved_target_ip`, `tls_cert_sha256`); isolated headless Chromium (`browser_prober.py`) combining app-layer `page.route` SSRF filtering, read-only EIP-1193 / EIP-6963 side-effect blocking (`0x000...dEaD`, zero keys), and mandatory container sandbox orchestration (`deploy/docker-compose.browser-sandbox.yml` + `deploy/Dockerfile.browser-sandbox`, fail-closed via `VANTAGE_REQUIRE_BROWSER_SANDBOX=1`); plus static, prose-safe `drainer_parser.py` (excluding non-JS `<a href>` links and doc prose from active malicious triggers) and `compute_cloaking_delta`.
- **Validator Re-Verification, Equivocation Rejection & Consensus Integrity (`subnet/`):** `VantageProbeSynapse` HTTP protocol with `bt.sp_core.Keypair` signing (`allow_hmac=False` in Bittensor mode), `bt.ServeAxon` announcement, and `BaseValidator` (`600.0s` per-domain cooldown, `bt.metagraph.fetch`, `bt.set_weights` codepath verified read-only against testnet RPC and unit-tested; on-chain NetUID registration pending funded `tTAO`). The validator independently re-computes `drainer_parser` over miner-submitted `evidence_html` instead of trusting miner claims, enforces equivocation rejection (1 verdict per `(region, prefix)` per challenge; conflicting DOM hashes receive `0.0`), weights uncorroborated lone minorities at `0.50` vs corroborated multi-`/24` (`>= 2` prefixes) at `1.0`, applies `/24` Sybil clustering and EMA consensus (`subnet/reward.py`, `simulator/yuma_sim.py`), and separates `canary_beacon_passed` (no secret in challenge payload) from external physical `egress_verified`.
- **Strict No-Synthetic Gateway & Inspector (`api/server.py`, `web/`):** FastAPI gateway over SQLite WAL (`vantage.db`) with URL sanitization, `X-API-Key` credit metering, rate limiting, `VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1` strict no-synthetic enforcement, explicit `chain_synced` state, and 3-tier telemetry separation (`onchain_verified`, `persisted_local_validator`, `synthetic_cohort`), paired with the Next.js split-screen inspector (`web/`).

### Canary / Local Demo

- **Controlled Canary (`scripts/canary_server.py`, `scripts/run_local_demo.py`):** Local server on `127.0.0.1:8090` serving clean HTML to `US-DC` and safe synthetic drainer payloads to `APAC-ID` and `LATAM-BR` via `X-Vantage-Region`.
- **Strict Separation in Gateway & Simulators:** `POST /v1/scan` runs `synthetic_simulation` (`live_probe=False`) or `single_host_canary` (`live_probe=True`, `multi_region_independent=False`, `geo_verified=False`), `GET /v1/telemetry` separates `onchain_verified`, `persisted_local_validator`, and `synthetic_cohort` (`is_simulated=True` 4-miner cohort) alongside SQLite aggregates and `chain_synced` status, `VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1` blocks synthetic fallback paths fail-closed, and `scripts/run_local_sim.py` runs offline adversarial epochs.

### Remaining External Prerequisites

- **Independent Geographic Egress Nodes (2-3 nodes):** Physical residential/mobile miners across distinct geographic ASNs to establish external physical `egress_verified` (beyond local `canary_beacon_passed` and single-host canary headers).
- **Funded Testnet NetUID & `set_weights` Proof:** `tTAO` funding to register a live testnet NetUID and produce a real on-chain `set_weights` extrinsic hash (`onchain_verified`, `chain_synced=true`).

### Frozen / Excluded from Track 1 Submission Scope

To keep Track 1 evaluation strictly focused on the Bittensor subnet architecture, probing security, and consensus integrity, the following non-core modules are **Frozen / Excluded from Track 1 Submission Scope**:

- **`extension/`:** Frozen / Excluded from Track 1 Submission Scope (deferred placeholder in `extension/README.md`).
- **`contracts/` (`contracts/src/VantageThreatRegistry.sol`):** Frozen / Excluded from Track 1 Submission Scope (optional undeployed EVM contract experiment).
- **`api/pricing.py`:** Frozen / Excluded from Track 1 Submission Scope (static reference constants only, not live billing or Track 1 execution).

## Verification Path for Reviewers

- **Open Threat Feed (`GET /v1/feed`):** Exposes stored cloaked domain entries (`include_simulated=False` by default) with `evidence_hash` and network witness commitments (`probe_timestamp_utc`, `dns_answers`, `resolved_target_ip`, `tls_cert_sha256`).
- **3-Tier Telemetry Provenance (`GET /v1/telemetry`):** Separates `onchain_verified`, `persisted_local_validator`, and `synthetic_cohort` states alongside `chain_synced`, `VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1` enforcement, and explicit `canary_beacon_passed` vs physical `egress_verified` reporting.
- **Local End-to-End Canary & Sandbox (`scripts/run_local_demo.py`, `deploy/docker-compose.browser-sandbox.yml`, `web/`):** Demonstrates `US-DC` vs `APAC-ID` / `LATAM-BR` cloaking diffs locally in the split-screen inspector with explicit simulation, sandbox, and geo-verification flags surfaced in every API response.
