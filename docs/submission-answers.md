# HackQuest Ready-to-Use Submission Answers (Vantage)

Copy-paste pack for both **Checkpoint #1 (Proposal, due Dec 6, 2026)** and the **Final Submission Form (due Jan 12, 2027, 22:59 WIB)**.

---

## Part 1: Final Submission Form Fields (`<= 300` chars where capped)

- **Which Prize Track Do You Belong To\*:** `Build a Subnet`
- **Selected Track\*:** `Build a subnet`
- **Custom Track:** `Build a Subnet`
- **Your Name\*:** `Wakhid Pangestu`
- **Project Name\*:** `Vantage`
- **Telegram Account\*:** `[FILL: @your_telegram]`
- **E-mail Address\*:** `[FILL: your_email]`
- **GitHub Repository Link\*:** `https://github.com/wakhidpangestu/vantage-subnet`
- **Project Description\* (276 / 300 chars):**
  `Vantage is a Bittensor Track 1 subnet detecting geo-cloaked Web3 drainers missed by datacenter scanners. Miners run signed challenges in an isolated Playwright sandbox; validators re-verify evidence_html, DNS/IP/TLS witness, and regional drainer demos via Hard Gate consensus.`
- **Project URL\*:** `[FILL AFTER DEPLOY: live web dashboard URL]`
- **Wallet Address\*:** `[FILL: non-custodial USDC wallet address]`
- **Anything else you'd like us to know? (Optional) (291 / 300 chars):**
  `Track 1 focus only (extension/, Solidity contracts/, pricing.py frozen). Includes Bittensor v11.3.7 signed protocol, browser sandbox compose (VANTAGE_REQUIRE_BROWSER_SANDBOX=1), run_subtensor_localnet_proof.py, prove_bittensor_runtime.py. Blockers: funded tTAO NetUID & 2-3 geo egress hosts.`
- **Testnet NetUID:** `[FILL AFTER LIVE TESTNET NETUID REGISTRATION, SERVEAXON & SET_WEIGHTS TX]`
- **Demo & Pitch Video Link\*:** `[FILL AFTER VIDEO RECORDING]`

---

## Part 2: Checkpoint #1 & Wave 5 Submission Copy-Paste

### Project Overview & Tagline
**Vantage** (*"Live subnet consensus, signed challenge proof, and regional drainer detection."*) is a **Geo-Cloaking Web3 Drainer Detection Subnet** on Bittensor Track 1. Modern Web3 wallet drainers and phishing kits use geo-cloaking, datacenter ASN blacklists, and header/referrer/browser fingerprinting to serve clean pages to US datacenter security scanners while delivering active drainer payloads (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `eth_sendTransaction`, `eth_signTypedData_v4`) to residential users in APAC, LATAM, and EU. Vantage pairs a **Signed Challenge Protocol**, **Validator-Verified Evidence** (`evidence_html`, network DNS/IP/TLS witness, and Canary beacon checks), and an **Isolated Playwright Chromium Sandbox** (`deploy/docker-compose.browser-sandbox.yml`, `VANTAGE_REQUIRE_BROWSER_SANDBOX=1`) to power a live regional drainer demo and pre-click threat feed.

### Why Bittensor
Centralized security vendors cannot economically maintain unblockable residential vantage infrastructure across hundreds of regional ISPs, as static proxy IPs are quickly fingerprinted and blacklisted. Bittensor provides natural ASN diversity across independent global miners, cryptographic hotkey accountability on every probe challenge, and Yuma consensus to verify multi-region differences without a central point of failure.

### Technical Architecture & Implementation Status (Honesty Breakdown)

#### 1. Core Track 1 Implementation
- **Signed Challenge Protocol (`subnet/protocol.py`, `subnet/miner.py`, `subnet/validator.py`, `subnet/cli.py`):**
  - `VantageProbeSynapse` dataclass payload exchanged over FastAPI HTTP endpoints (`GET /health`, `POST /probe`, `POST /VantageProbeSynapse`), replacing legacy Bittensor v8 `bt.axon` / `bt.dendrite` / `bt.Synapse` RPC patterns.
  - Bittensor v11 (`11.3.7`) chain operations use `bt.Wallet`, `bt.Subtensor`, `bt.ServeAxon` (miner endpoint announcement), `bt.metagraph.fetch` (validator neuron/axon discovery), `bt.set_weights` (on-chain weight setting), and `bt.sp_core.Keypair` signing/verification bound to canonical SHA-256 `evidence_hash` and `signer_hotkey` (`allow_hmac=False` enforced in Bittensor mode).
  - `BaseValidator` and `run_validator_step` enforce IDNA-normalized per-domain cooldowns (`600.0s`), immutable challenge bounds (`task_id`, `nonce`, `target_url`, `target_region`, `probe_tier`, `deadline_ms`), atomic JSON state persistence, off-metagraph UID pruning, and missed-UID EMA decay.
  - CLI entrypoints `vantage-miner` and `vantage-validator` support `--mode auto|http|bittensor` and `--probe-tier tier1_fast|tier2_browser|playwright_readonly`.
- **Validator-Verified Evidence & Network Witness (`subnet/validator.py`, `subnet/prober/http_prober.py`, `subnet/detector/drainer_parser.py`):**
  - `default_scorer` re-computes and re-validates `evidence_html`, DOM hash, and drainer signals on the validator rather than trusting miner claims blindly.
  - Async read-only (`GET`/`HEAD`) `http_prober` (`httpx`) enforces DNS pre-resolution, IP pinning, manual redirect validation (max 5 hops), 2 MiB body cap, and strict anti-SSRF CIDR/hostname blocking.
  - Network DNS/IP/TLS witness checks and secret-free server-side Canary `<meta name="vantage-beacon">` checks (`canary_beacon_passed` vs external `egress_verified`) verify regional vantage claims.
  - Static HTML/JS parser (`beautifulsoup4`) detects EVM drainer selectors/calls and `navigator.webdriver`/GeoIP cloaking indicators, plus `compute_cloaking_delta`.
- **Isolated Playwright Chromium Sandbox (`subnet/prober/browser_prober.py`, `deploy/Dockerfile.browser-sandbox`, `deploy/docker-compose.browser-sandbox.yml`):**
  - Playwright headless Chromium + read-only EIP-6963 spy (`--probe-tier playwright_readonly`, `[browser]` extra) is isolated inside an OS/container egress firewall (`deploy/Dockerfile.browser-sandbox`, `deploy/docker-compose.browser-sandbox.yml`) and gated by `VANTAGE_REQUIRE_BROWSER_SANDBOX=1` for fail-closed SPA drainer probing.
- **FastAPI Gateway & Regional Drainer Demo Inspector (`api/server.py`, `web/`):**
  - SQLite WAL gateway (`api/server.py`) with URL sanitization, sensitive query param stripping, `X-API-Key` metering, rate limits, `POST /v1/scan`, `GET /v1/feed`, and `GET /v1/telemetry` with explicit 3-tier telemetry honesty (`onchain_verified` vs `persisted_local_validator` vs `synthetic_cohort`) and disclosure flags (`execution_mode`, `is_simulated`, `multi_region_independent`, `canary_beacon_passed` vs `egress_verified`).
  - Next.js 15 split-screen `CloakingInspector` and `TelemetryBoard` (`web/`) demonstrating the 1 regional drainer demo.

#### 2. Regional Drainer Demo, Localnet Proof & Runtime Checks
- **1 Regional Drainer Demo / Local Canary (`scripts/canary_server.py`, `scripts/run_local_demo.py`):** Deterministic FastAPI canary server on `127.0.0.1:8090` returning benign protocol docs for default / `US-DC` requests and active synthetic drainer markers with a server-side Canary `<meta name="vantage-beacon">` tag for `APAC-ID` and `LATAM-BR` (`X-Vantage-Region`), without leaking the beacon secret to miners. Setting `VANTAGE_ALLOW_LOCAL_CANARY=1` allows `api/server.py` (`live_probe=true`) to probe the local canary in `single_host_canary` mode. `"canary_beacon_passed"` proves a local challenge witness only and is explicitly distinguished from physical multi-region `"egress_verified"`.
- **Local Subtensor Proof & Read-Only Public Testnet Check (`scripts/run_subtensor_localnet_proof.py`, `scripts/prove_bittensor_runtime.py`):**
  - `scripts/run_subtensor_localnet_proof.py`: End-to-end local Subtensor (`localnet`) proof exercising NetUID registration, `ServeAxon`, signed challenge probing, validator evidence verification, and `set_weights` without requiring public `tTAO`. Localnet proof validates chain workflow locally and does NOT substitute for public Bittensor Testnet.
  - `scripts/prove_bittensor_runtime.py`: Read-only Bittensor `11.3.7` public testnet block/metagraph connectivity check only (NOT a public testnet NetUID registration, `ServeAxon`, or `set_weights` proof).
- **Offline Incentive Simulator (`scripts/run_local_sim.py`, `simulator/yuma_sim.py`):** Local epoch simulation verifying Hard Gate slashing, `/24` Sybil decay, WAF partial credit, and residential vs datacenter weight allocation.
- **Demo Fallbacks & Local Dev Flags:** `POST /v1/scan` defaults to `synthetic_simulation` (`is_simulated: true`) when `live_probe=false`; `GET /v1/telemetry` uses 3-tier honesty (`onchain_verified` vs `persisted_local_validator` vs `synthetic_cohort` fallback from `_TELEMETRY_COHORT` with `is_simulated: true`); and local HTTP mode supports shared HMAC (`VANTAGE_HMAC_SECRET`) plus `--allow-unverified-geo` for offline testing.

#### 3. Missing for Live Public Testnet Proof (Honest External Blockers)
1. **Funded Bittensor Testnet (`tTAO`) NetUID + Live Public Testnet Loop:** Public testnet NetUID registration, live `ServeAxon`, and an on-chain `set_weights` transaction hash on Bittensor Testnet (`scripts/run_subtensor_localnet_proof.py` targets local subtensor only; `scripts/prove_bittensor_runtime.py` is read-only on public testnet).
2. **2-3 Physically Separate Geographic Egress Hosts:** Independent multi-region egress hosts (`"canary_beacon_passed"` on a local host is a local challenge witness only, not physical multi-region `"egress_verified"` proof).

### Incentive Mechanism & Anti-Gaming (`subnet/reward.py`)
- **Hard Gate & Evidence Re-Computation (`passes_hard_gate`, `default_scorer`):** Validator `default_scorer` re-computes and re-validates `evidence_html`, DOM hash, and drainer signals rather than trusting miner claims blindly. Invalid `evidence_valid` or `canary_passed == False`, `geo_score < 0.70`, or latency outside `[0.0, max_latency_ms]` (`5000ms` Tier-1, `12000ms` Tier-2) scores `0.0` immediately.
- **5-Factor Weighted Score (`score_response`):** `(0.35 * correctness + 0.25 * geo_score + 0.20 * (0.60 * consensus + 0.40 * discovery_novelty) + 0.10 * evidence_quality + 0.10 * speed_score) * tier_multiplier * sybil_factor`.
- **Vantage Tier Multiplier:** Residential/Mobile ASNs earn `1.0x` vs `0.25x` for Datacenter/VPS nodes (unknown tiers fail closed to `0.0`), giving real residential nodes a 4x economic edge while keeping testnet VPS validation transparent.
- **Cross-`/24` Consensus, Minority Discovery & Equivocation Defense (`compute_consensus_scores`, `compute_sybil_factors`):** Corroborated multi-prefix consensus (`>=2` distinct `/24` prefixes) earns `1.0`, a lone non-conflicted minority prefix earns `0.50` uncorroborated anomaly discovery credit, and single-prefix conflicting DOM equivocation scores `0.0`. Duplicate `(ip_prefix_hash, dom_hash)` clones sharing the same `/24` prefix decay by `1/k`.
- **Anti-Weight-Copying & Zero-Weight Safety:** `800.0ms` latency floor, WAF partial credit (`0.30 * tier_multiplier * sybil_factor`), EMA (`alpha = 0.20`, canary failure reset to `0.0`), `^1.5` sharpening over `1_000_000` integer units, and safe `normalize_weights` returning `0.0` if all miners fail.

### Local Verification & Quickstart Commands
```bash
# Core test suite + isolated Playwright browser prober extra
pip install -e ".[dev]"
pip install -e .[browser]
playwright install chromium
pytest -v

# Isolated Playwright Chromium sandbox (compose + fail-closed env guard)
docker compose -f deploy/docker-compose.browser-sandbox.yml up --build -d
VANTAGE_REQUIRE_BROWSER_SANDBOX=1 vantage-validator --target-url http://127.0.0.1:8090 --miners http://127.0.0.1:8091 --mode http --probe-tier playwright_readonly --hmac-secret demo-secret --allow-unverified-geo --once

# Local Subtensor (localnet) proof + read-only public testnet check
python -m scripts.run_subtensor_localnet_proof
python -m scripts.prove_bittensor_runtime

# FastAPI gateway (SQLite WAL) + Next.js web inspector
uvicorn api.server:app --host 127.0.0.1 --port 8080
cd web && npm install && npm run dev
```

### Archived / Excluded from Track 1 Scope
The following non-core components are **frozen and excluded from Track 1 consensus proof** to keep the submission focused on the live subnet, signed challenge protocol, isolated browser sandbox, and regional drainer demo:
- `extension/` (`extension/README.md`): Unbuilt browser / MetaMask Snap placeholder.
- `contracts/` (`contracts/src/VantageThreatRegistry.sol` + Foundry tests): Optional Solidity EVM attestation registry contract.
- `api/pricing.py`: Informational SaaS commercial tier and revenue-split constants (`PRICING_TIERS`, `REVENUE_SPLIT`, `MVP_BENCHMARK_METRICS`); no live billing rails.
