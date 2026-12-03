# Architecture

## Overview

Vantage separates Bittensor v11 subnet consensus (`subnet/`), offline adversarial simulation (`simulator/`), a SQLite WAL threat-feed API gateway (`api/`), a split-screen inspection UI (`web/`), and local canary scripts (`scripts/`).

## Implementation Status

### Implemented Now

- **`subnet/prober/http_prober.py`:** Async `httpx` fetcher (`safe_fetch`) with DNS pre-resolution (`validate_public_host`), blocking of private, loopback, link-local, CGNAT, IPv4-mapped IPv6, and `.localhost`/`.local`/`.internal` targets, IP pinning (`_pin_url`) with explicit `Host` headers and TLS `sni_hostname`, manual redirect validation (up to `5` hops), `5.0s` default timeout, and a `2 MiB` response cap (`MAX_BODY_BYTES`).
- **`subnet/prober/browser_prober.py`:** Isolated headless Chromium probe runtime with a read-only EIP-6963 and `window.ethereum` spy to capture client-side drainer activation without signing or submitting transactions.
- **`subnet/detector/drainer_parser.py`:** `BeautifulSoup` (`html.parser`), regex, and RPC payload parser detecting `Permit2` (`0x000000000022d473030f116ddee9f6b43ac78ba3`), `approve(0x095ea7b3)`, `setApprovalForAll(0xa22cb465)`, `permit(0xd505accf)`, `eth_sendTransaction`, `eth_signTypedData_v4`, `cloaking:webdriver`, and `cloaking:geo`, plus `compute_cloaking_delta` (`0.55 * text_diff + 0.30 * struct_diff + 0.15 * status_diff + signal_boost`).
- **`subnet/protocol.py`, `subnet/miner.py`, `subnet/validator.py`, `subnet/cli.py` (Bittensor v11 Codepath):** `VantageProbeSynapse` canonical JSON serialization and SHA-256 `evidence_hash` binding signed via `bt.sp_core.Keypair` (`allow_hmac=False` in `bittensor` mode); FastAPI HTTP axon (`/health`, `/probe`, `/VantageProbeSynapse`) with `bt.ServeAxon` registration; `BaseValidator` with IDNA normalization, `600.0s` per-domain cooldown, `5000ms`/`12000ms` challenge bounds, canary witness verification, `bt.metagraph.fetch`, and `bt.set_weights`. Verified read-only against Bittensor testnet RPC and unit-tested; live on-chain NetUID registration is pending funded `tTAO`.
- **`subnet/reward.py` & `simulator/yuma_sim.py`:** Implements `passes_hard_gate` (`evidence_valid`, `canary_passed`, `geo_score >= 0.70`, `0 <= latency_ms <= max_latency_ms`), 5-factor `score_response`, `VANTAGE_TIER_MULTIPLIERS` (`1.0` residential/mobile, `0.25` datacenter), `/24` Sybil clustering (`1/k` decay on shared `(ip_prefix_hash, dom_hash)` clones), regional cross-`/24` DOM consensus, EMA (`alpha=0.20`), and `^1.5` sharpening (`normalize_weights` over `1_000_000` integer units).
- **`api/server.py` & `web/`:** FastAPI gateway backed by SQLite WAL (`vantage.db`: `scans` and `api_metering`) with URL query sanitization, `X-API-Key` credit metering, per-minute rate limiting, and strict live vs synthetic separation (`execution_mode`, `is_simulated`, `multi_region_independent`, `geo_verified`; `GET /v1/feed` defaults to `include_simulated=False`), paired with the Next.js split-screen inspector (`web/`).

### Canary / Local Demo

- **`scripts/canary_server.py` & `scripts/run_local_demo.py`:** Local canary server on `127.0.0.1:8090` serving benign HTML for `US-DC` and safe synthetic drainer payloads (`Permit2`, `setApprovalForAll(0xa22cb465)`, `eth_signTypedData_v4`) for `APAC-ID` and `LATAM-BR` via `X-Vantage-Region`.
- **Gateway scan & telemetry separation (`api/server.py`):** `POST /v1/scan` runs `synthetic_simulation` (`live_probe=False`, `is_simulated=True`) or `single_host_canary` (`live_probe=True`, `multi_region_independent=False`, `geo_verified=False`), with `VANTAGE_ALLOW_LOCAL_CANARY=1` allowing loopback port `8090`. `GET /v1/telemetry` evaluates Yuma weights on a fixed 4-miner synthetic cohort (`is_simulated=True`) alongside live SQLite scan counts.
- **Local HTTP & simulation loops:** `subnet/cli.py --mode http` supports local endpoint runs, and `scripts/run_local_sim.py` / `simulator/yuma_sim.py` execute multi-epoch Sybil simulations offline.

### Remaining External Prerequisites

- **Independent Geographic Egress Nodes (2-3 nodes):** Running independent miners on physical residential/mobile ASNs across target regions to replace single-host canary headers.
- **Funded Testnet NetUID & `set_weights` Proof:** Acquiring `tTAO` to register a live Bittensor testnet NetUID and record an on-chain `set_weights` extrinsic hash.

### Optional / Out-of-Scope

- **`contracts/src/VantageThreatRegistry.sol`:** Optional zero-dependency Solidity `^0.8.24` audit-trail contract (`owner`/`attesters` role gating, deterministic `reportId`, basis-point bounds), covered by Foundry tests (`contracts/test/VantageThreatRegistry.t.sol`), undeployed.
- **`api/pricing.py`:** Reference commercial economics model (`PRICING_TIERS`, `REVENUE_SPLIT`, `MVP_BENCHMARK_METRICS`) only; not wired to live billing.
- **`extension/`:** Deferred placeholder (`extension/README.md`); out of scope for the current runtime.

## Differential Probing Design

1. **Profile A (Validator Baseline):** `run_validator_step` fetches baseline HTML from the validator host via `safe_fetch`, or `api/server.py` builds a `US-DC` baseline.
2. **Profile B (Geo-Miner Probe):** `BaseMiner.default_probe` runs anti-SSRF HTTP probing (`http_prober.py`) and/or isolated headless Chromium with a read-only EIP-6963 spy (`browser_prober.py`), returning a signed `VantageProbeSynapse` payload. Physical ASN diversity requires external regional egress nodes.
3. **Profile C (Drainer & Cloaking Analysis):** `subnet/detector/drainer_parser.py` extracts static HTML/JS and RPC drainer signals (`Permit2`, `approve`, `setApprovalForAll`, `permit`, `eth_sendTransaction`, `eth_signTypedData_v4`, `cloaking:webdriver`, `cloaking:geo`) and computes `compute_cloaking_delta`.

## Bittensor v11 Protocol & Consensus Flow

1. **Axon Announcement:** Each miner serves a FastAPI HTTP endpoint (`/probe`, `/VantageProbeSynapse`) and registers its IP and port on Subtensor using `bt.ServeAxon`.
2. **Challenge Dispatch:** The validator builds a nonced `VantageProbeSynapse`, fetches active neuron endpoints via `bt.metagraph.fetch(subtensor, netuid)`, and posts challenges over HTTP (`query_http_miners`), measuring validator-side latency.
3. **Cryptographic Evidence Binding:** The miner computes `evidence_hash` over `canonical_evidence_payload` (challenge bounds, `miner_uid`, `claimed_region`, `asn_tier`, `dom_hash`, `drainer_signals`, `cloaking_delta`, `result`) and signs with its `bt.sp_core.Keypair` hotkey.
4. **Hard Gate, Sybil Clustering & Weight Setting:** `BaseValidator` rejects invalid signatures (`allow_hmac=False` in Bittensor mode), enforces canary witness checks and `geo_score >= 0.70`, applies `/24` Sybil clustering (`compute_sybil_factors`) and tier multipliers (`1.0x` residential/mobile, `0.25x` datacenter), updates EMA (`alpha=0.20`), sharpens (`^1.5`), and commits normalized weights with `bt.set_weights`.
