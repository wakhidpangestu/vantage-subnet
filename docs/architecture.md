# Architecture

## Overview

Vantage separates Bittensor v11 subnet consensus (`subnet/`), offline adversarial simulation (`simulator/`), a SQLite WAL threat-feed API gateway (`api/`), a split-screen inspection UI (`web/`), and local canary scripts (`scripts/`).

## Implementation Status

### Implemented Now

- **`subnet/prober/http_prober.py`:** Async `httpx` fetcher (`safe_fetch`) with DNS pre-resolution (`validate_public_host`), blocking of private, loopback, link-local, CGNAT, IPv4-mapped IPv6, and `.localhost`/`.local`/`.internal` targets, IP pinning (`_pin_url`) with explicit `Host` headers and TLS `sni_hostname`, manual redirect validation (up to `5` hops), `5.0s` default timeout, and a `2 MiB` response cap (`MAX_BODY_BYTES`).
- **`subnet/prober/browser_prober.py` & `deploy/Dockerfile.browser-sandbox`:** Defense-in-depth isolated headless Chromium runtime: (1) app-layer `page.route` interception validating every navigation and subresource via `validate_public_host`, (2) read-only EIP-1193 / EIP-6963 sentinel wallet (`0x000...dEaD`, zero keys) blocking mutating RPC side effects (`eth_sendTransaction`, `eth_sign`, `personal_sign`, `eth_signTypedData_v4`) while recording activation attempts, and (3) `deploy/Dockerfile.browser-sandbox` container network egress firewall isolating browser execution from host and internal networks.
- **`subnet/detector/drainer_parser.py`:** `BeautifulSoup` (`html.parser`), regex, and RPC payload parser detecting `Permit2` (`0x000000000022d473030f116ddee9f6b43ac78ba3`), `approve(0x095ea7b3)`, `setApprovalForAll(0xa22cb465)`, `permit(0xd505accf)`, `eth_sendTransaction`, `eth_signTypedData_v4`, `cloaking:webdriver`, and `cloaking:geo`, plus `compute_cloaking_delta` (`0.55 * text_diff + 0.30 * struct_diff + 0.15 * status_diff + signal_boost`). The validator independently re-computes `drainer_parser` over miner-submitted `evidence_html` rather than trusting miner-reported claims.
- **`subnet/protocol.py`, `subnet/miner.py`, `subnet/validator.py`, `subnet/cli.py` (Bittensor v11 Codepath):** `VantageProbeSynapse` canonical JSON serialization and SHA-256 `evidence_hash` binding signed via `bt.sp_core.Keypair` (`allow_hmac=False` in `bittensor` mode); FastAPI HTTP axon (`/health`, `/probe`, `/VantageProbeSynapse`) with `bt.ServeAxon` registration; `BaseValidator` with IDNA normalization, `600.0s` per-domain cooldown, `5000ms`/`12000ms` challenge bounds, validator-side `drainer_parser` re-computation over `evidence_html`, `canary_beacon_passed` verification (with no secret sent inside the challenge payload) kept distinct from external physical `egress_verified`, `bt.metagraph.fetch`, and `bt.set_weights`. Verified read-only against Bittensor testnet RPC and unit-tested; live on-chain NetUID registration is pending funded `tTAO`.
- **`subnet/reward.py` & `simulator/yuma_sim.py`:** Implements `passes_hard_gate` (`evidence_valid`, `canary_passed`, `geo_score >= 0.70`, `0 <= latency_ms <= max_latency_ms`), 5-factor `score_response`, `VANTAGE_TIER_MULTIPLIERS` (`1.0` residential/mobile, `0.25` datacenter), prefix equivocation defense (enforcing 1 verdict per `(region, prefix)` per challenge), `/24` Sybil clustering (`1/k` decay on shared `(ip_prefix_hash, dom_hash)` clones), regional cross-`/24` consensus scoring (uncorroborated lone minority capped at `0.50` vs corroborated multi-`/24` with `>= 2` distinct prefixes scoring `1.0`), EMA (`alpha=0.20`), and `^1.5` sharpening (`normalize_weights` over `1_000_000` integer units).
- **`api/server.py` & `web/`:** FastAPI gateway backed by SQLite WAL (`vantage.db`: `scans` and `api_metering`) with URL query sanitization, `X-API-Key` credit metering, per-minute rate limiting, strict live vs synthetic feed filtering (`GET /v1/feed` defaults to `include_simulated=False`), and 3-tier telemetry provenance separation (`onchain_verified`, `persisted_local_validator`, `synthetic_cohort`), paired with the Next.js split-screen inspector (`web/`).

### Canary / Local Demo

- **`scripts/canary_server.py` & `scripts/run_local_demo.py`:** Local canary server on `127.0.0.1:8090` serving benign HTML for `US-DC` and safe synthetic drainer payloads (`Permit2`, `setApprovalForAll(0xa22cb465)`, `eth_signTypedData_v4`) for `APAC-ID` and `LATAM-BR` via `X-Vantage-Region`.
- **Gateway scan & telemetry separation (`api/server.py`):** `POST /v1/scan` runs `synthetic_simulation` (`live_probe=False`, `is_simulated=True`) or `single_host_canary` (`live_probe=True`, `multi_region_independent=False`, `geo_verified=False`), with `VANTAGE_ALLOW_LOCAL_CANARY=1` allowing loopback port `8090`. `GET /v1/telemetry` enforces 3-tier separation across `onchain_verified`, `persisted_local_validator`, and `synthetic_cohort` (`is_simulated=True` 4-miner cohort fallback) alongside live SQLite scan counts.
- **Local HTTP & simulation loops:** `subnet/cli.py --mode http` supports local endpoint runs, and `scripts/run_local_sim.py` / `simulator/yuma_sim.py` execute multi-epoch Sybil simulations offline.

### Remaining External Prerequisites

- **Independent Geographic Egress Nodes (2-3 nodes):** Running independent miners on physical residential/mobile ASNs across target regions to achieve physical `egress_verified` (beyond local `canary_beacon_passed` and single-host canary headers).
- **Funded Testnet NetUID & `set_weights` Proof:** Acquiring `tTAO` to register a live Bittensor testnet NetUID and record an on-chain `set_weights` extrinsic hash (`onchain_verified`).

### Optional / Out-of-Scope

- **`contracts/src/VantageThreatRegistry.sol`:** Optional zero-dependency Solidity `^0.8.24` audit-trail contract (`owner`/`attesters` role gating, deterministic `reportId`, basis-point bounds), covered by Foundry tests (`contracts/test/VantageThreatRegistry.t.sol`), undeployed.
- **`api/pricing.py`:** Reference commercial economics model (`PRICING_TIERS`, `REVENUE_SPLIT`, `MVP_BENCHMARK_METRICS`) only; not wired to live billing.
- **`extension/`:** Deferred placeholder (`extension/README.md`); out of scope for the current runtime.

## Differential Probing Design

1. **Profile A (Validator Baseline):** `run_validator_step` fetches baseline HTML from the validator host via `safe_fetch`, or `api/server.py` builds a `US-DC` baseline.
2. **Profile B (Geo-Miner Probe):** `BaseMiner.default_probe` runs anti-SSRF HTTP probing (`http_prober.py`) and/or isolated headless Chromium (`browser_prober.py`) under defense-in-depth containment (`page.route` SSRF filtering, read-only EIP-6963 side-effect blocking, and `deploy/Dockerfile.browser-sandbox` container network egress firewall), returning `evidence_html` inside a signed `VantageProbeSynapse` payload. Physical `egress_verified` ASN diversity requires external regional egress nodes.
3. **Profile C (Independent Validator Analysis):** The validator independently re-computes `subnet/detector/drainer_parser.py` (`Permit2`, `approve`, `setApprovalForAll`, `permit`, `eth_sendTransaction`, `eth_signTypedData_v4`, `cloaking:webdriver`, `cloaking:geo`) and `compute_cloaking_delta` directly over `evidence_html` against the Profile A baseline instead of trusting miner claims.

## Bittensor v11 Protocol & Consensus Flow

1. **Axon Announcement:** Each miner serves a FastAPI HTTP endpoint (`/probe`, `/VantageProbeSynapse`) and registers its IP and port on Subtensor using `bt.ServeAxon`.
2. **Challenge Dispatch:** The validator builds a nonced `VantageProbeSynapse` (with zero beacon secret inside the challenge payload), fetches active neuron endpoints via `bt.metagraph.fetch(subtensor, netuid)`, and posts challenges over HTTP (`query_http_miners`), measuring validator-side latency.
3. **Cryptographic Evidence Binding & Re-Computation:** The miner computes `evidence_hash` over `canonical_evidence_payload` (challenge bounds, `miner_uid`, `claimed_region`, `asn_tier`, `dom_hash`, `drainer_signals`, `cloaking_delta`, `result`), signs with its `bt.sp_core.Keypair` hotkey, and returns `evidence_html`. The validator verifies the signature and independently re-runs `drainer_parser` over `evidence_html`.
4. **Hard Gate, Equivocation Defense & Weight Setting:** `BaseValidator` rejects invalid signatures (`allow_hmac=False` in Bittensor mode), enforces `canary_beacon_passed` checks (distinct from external `egress_verified`) and `geo_score >= 0.70`, enforces prefix equivocation defense (1 verdict per `(region, prefix)` per challenge), caps uncorroborated lone minorities at `0.50` vs `1.0` for corroborated multi-`/24` (`>= 2` prefixes), applies `/24` Sybil clustering (`compute_sybil_factors`) and tier multipliers (`1.0x` residential/mobile, `0.25x` datacenter), updates EMA (`alpha=0.20`), sharpens (`^1.5`), and commits normalized weights with `bt.set_weights`.
