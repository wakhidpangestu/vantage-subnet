# Architecture

## Overview

Vantage separates Bittensor v11 subnet consensus (`subnet/`), offline adversarial simulation (`simulator/`), a SQLite WAL threat-feed API gateway (`api/`), a split-screen inspection UI (`web/`), an optional EVM attestation registry (`contracts/`), and local canary demo scripts (`scripts/`).

## Implementation Status

### Implemented Now

- **`subnet/protocol.py`:** Defines the `VantageProbeSynapse` dataclass (with `ChallengeSynapse` alias), canonical JSON serialization (`canonical_evidence_payload`), SHA-256 `compute_evidence_hash`, and `sign_synapse` / `verify_synapse_signature`. Supports Bittensor v11 `bt.sp_core.Keypair` asymmetric hotkey verification (`signer_hotkey` / `expected_hotkey`) and optional HMAC signing restricted to local demo mode.
- **`subnet/miner.py` & `subnet/cli.py` (`vantage-miner`):** `BaseMiner` runs `default_probe` (payload fixture or live HTTP fetch via `fetch_url_compat`), invokes static drainer analysis, binds `miner_uid`, `claimed_region`, `asn`, `asn_tier`, `ip_prefix_hash`, `dom_hash`, and `evidence_hash`, and signs the response. `create_miner_app` exposes a FastAPI HTTP axon (`GET /health`, `POST /probe`, `POST /VantageProbeSynapse`) served by Uvicorn. In `bittensor` mode, `run_miner_server` announces the HTTP endpoint on Subtensor via `subtensor.execute(bt.ServeAxon(netuid=..., ip=..., port=...), wallet)`.
- **`subnet/validator.py` & `subnet/cli.py` (`vantage-validator`):** `BaseValidator` enforces IDNA host normalization (`normalize_target_host`), global per-domain cooldowns (`600.0s` default in `can_probe_target`), nonced challenge bounds (`5000ms` for `tier1_fast`, `12000ms` for `tier2_browser`), atomic JSON state persistence, fail-closed signature and challenge checks (`verify_response`), canary witness checks (`verify_canary_witness` with `beacon_token`), and EMA pruning/zeroing for missed or deregistered UIDs. `run_validator_step` fetches baseline HTML, queries miners over HTTP (`query_http_miners`), and in `bittensor` mode reads neuron endpoints from `bt.metagraph.fetch(subtensor, netuid)`, requires strict Keypair signatures (`allow_hmac=False`), and submits nonzero weights with `bt.set_weights(...)`.
- **`subnet/prober/http_prober.py`:** Async `httpx` fetcher (`safe_fetch`) with DNS pre-resolution (`validate_public_host`), blocking of private, loopback, link-local, CGNAT, IPv4-mapped IPv6, and `.localhost`/`.local`/`.internal` targets, IP pinning (`_pin_url`) with explicit `Host` headers and TLS `sni_hostname`, manual redirect validation (up to `5` hops), `5.0s` default timeout, and a `2 MiB` response cap (`MAX_BODY_BYTES`).
- **`subnet/detector/drainer_parser.py`:** Static HTML and inline script parser built on `BeautifulSoup` (`html.parser`) and compiled regexes. Detects `Permit2` (`0x000000000022d473030f116ddee9f6b43ac78ba3`), `approve(0x095ea7b3)`, `setApprovalForAll(0xa22cb465)`, `permit(0xd505accf)`, `eth_sendTransaction`, `eth_signTypedData_v4`, `cloaking:webdriver`, and `cloaking:geo`, and computes `compute_cloaking_delta` (`0.55 * text_diff + 0.30 * struct_diff + 0.15 * status_diff + signal_boost`).
- **`subnet/reward.py` & `simulator/yuma_sim.py`:** Implements `passes_hard_gate` (`evidence_valid`, `canary_passed`, `geo_score >= 0.70`, `0 <= latency_ms <= max_latency_ms`), 5-factor `score_response`, `VANTAGE_TIER_MULTIPLIERS` (`1.0` for `residential`/`mobile`, `0.25` for `datacenter`), `/24` Sybil clustering (`1/k` decay on shared `(ip_prefix_hash, dom_hash)` clones), regional cross-`/24` DOM consensus (`compute_consensus_scores`), EMA (`alpha=0.20`), and `^1.5` sharpening (`normalize_weights` over `1_000_000` integer units).
- **`api/server.py` & `api/pricing.py`:** FastAPI gateway backed by SQLite WAL (`vantage.db`, `scans` and `api_metering` tables). `POST /v1/scan` sanitizes URLs (stripping sensitive query parameters), meters `X-API-Key` credits (supporting `VANTAGE_API_KEYS` allowlist or `open_demo_metering`), enforces per-minute rate limits, and caches results in SQLite. `GET /v1/feed` serves stored cloaked entries (defaulting to `include_simulated=False`). `GET /v1/telemetry` combines cohort weights with SQLite scan aggregates. `api/pricing.py` defines target `PRICING_TIERS`, `REVENUE_SPLIT`, and `MVP_BENCHMARK_METRICS`.
- **`contracts/src/VantageThreatRegistry.sol`:** Optional zero-dependency Solidity `^0.8.24` registry with `owner` and `attesters` role gating, deterministic `reportId`, basis-point bounds (`0..10_000`), and report revocation, covered by Foundry tests (`contracts/test/VantageThreatRegistry.t.sol`).
- **`web/`:** Next.js split-screen inspector (`CloakingInspector`, `TelemetryBoard`, `ArchitectureOverview`) displaying baseline vs regional diffs and weight tables.

### Canary / Local Demo

- **`scripts/canary_server.py` & `scripts/run_local_demo.py`:** Local FastAPI canary server on `127.0.0.1:8090` returning benign HTML for `US-DC` (default) and synthetic safe drainer-simulation HTML (`Permit2`, `setApprovalForAll(0xa22cb465)`, `eth_signTypedData_v4`) for `APAC-ID` and `LATAM-BR` via the `X-Vantage-Region` header.
- **Gateway scan modes (`api/server.py`):** `POST /v1/scan` defaults to `live_probe=False` (`execution_mode="synthetic_simulation"`, `is_simulated=True`). When `live_probe=True`, the gateway executes `safe_fetch` from its single host using regional headers (`execution_mode="single_host_canary"`, `multi_region_independent=False`, `geo_verified=False`), with optional `VANTAGE_ALLOW_LOCAL_CANARY=1` permitting loopback port `8090`.
- **Telemetry cohort (`GET /v1/telemetry`):** Evaluates Yuma weights on a fixed 4-miner `_TELEMETRY_COHORT` (`execution_mode="synthetic_cohort"`, `is_simulated=True`) alongside live SQLite `region_stats` and `total_api_credits_used`.
- **Local HTTP subnet runs & offline simulation:** `subnet/cli.py` supports `--mode http` with `--hmac-secret` or `--allow-unsigned` for local endpoint testing, and `scripts/run_local_sim.py` / `simulator/yuma_sim.py` run multi-epoch Sybil scenarios offline.

### Planned / Post-Hackathon

- **Playwright Browser Probes (Tier-2 Runtime):** Isolated containerized Chromium contexts injecting read-only `window.ethereum` and EIP-6963 mock providers, runtime JS execution, and perceptual hashing (`pHash`).
- **`curl_cffi` TLS Impersonation (Tier-1 Prober):** Browser TLS fingerprint impersonation inside `subnet/prober/` to complement `httpx`.
- **Full `eth-abi` Calldata Decoding:** Decoding ABI-encoded drainer parameters dynamically beyond static regex selector matching.
- **Live Distributed Residential Fleet:** Operating independent geo-verified `vantage-miner` nodes across real APAC, LATAM, and EU residential/mobile ASNs on live Bittensor Testnet and Mainnet, replacing single-host canary headers.
- **Async Background Probe Queue & Commercial Billing:** Decoupled background scan workers, webhook alert delivery, STIX feeds, paid tier quota enforcement, and the `extension/` (`Vantage Guard`) browser extension and MetaMask Snap.

## Differential Probing Design (Current vs Target)

1. **Profile A (Validator Baseline):** `run_validator_step` fetches the target URL from the validator host via `fetch_url_compat` (`safe_fetch`), or `api/server.py` constructs a baseline fixture/fetch from `US-DC`.
2. **Profile B (Geo-Miner HTTP Probe):** `BaseMiner.default_probe` fetches the target via `safe_fetch` (`httpx` with anti-SSRF IP pinning) and sends the signed `VantageProbeSynapse` JSON payload back over HTTP. True multi-region ASN diversity depends on deploying distributed regional miners post-hackathon.
3. **Profile C (Drainer & Cloaking Analysis):** Today, `subnet/detector/drainer_parser.py` runs static `BeautifulSoup` and regex extraction over returned HTML/scripts and computes `compute_cloaking_delta`. Headless Playwright execution with injected mock `window.ethereum` and EIP-6963 providers is planned for Post-Hackathon.

## Bittensor v11 Protocol & Consensus Flow

1. **Axon Announcement:** Each miner serves a FastAPI HTTP endpoint (`/probe`, `/VantageProbeSynapse`) and registers its IP and port on Subtensor using `bt.ServeAxon`.
2. **Challenge Dispatch:** The validator builds a nonced `VantageProbeSynapse`, fetches active neuron endpoints via `bt.metagraph.fetch(subtensor, netuid)`, and posts challenges over HTTP (`query_http_miners`), measuring validator-side latency.
3. **Cryptographic Evidence Binding:** The miner computes `evidence_hash` over `canonical_evidence_payload` (challenge bounds, `miner_uid`, `claimed_region`, `asn_tier`, `dom_hash`, `drainer_signals`, `cloaking_delta`, `result`) and signs with its `bt.sp_core.Keypair` hotkey.
4. **Hard Gate, Sybil Clustering & Weight Setting:** `BaseValidator` rejects invalid signatures (`allow_hmac=False` in Bittensor mode), enforces canary witness checks and `geo_score >= 0.70`, applies `/24` Sybil clustering (`compute_sybil_factors`) and tier multipliers (`1.0x` residential/mobile, `0.25x` datacenter), updates EMA (`alpha=0.20`), sharpens (`^1.5`), and commits normalized weights with `bt.set_weights`.
