# Vantage

**Asynchronous Geo-Vantage Threat Discovery & Anti-Cloaking Subnet on Bittensor (Track 1: Build a Subnet)**  
*"See what scanners miss. Stop geo-cloaked drainers."*

## Why Vantage

Modern Web3 drainers and phishing kits frequently use **geo-cloaking**, **datacenter ASN blacklists**, and **header/referrer/wallet fingerprinting**. They serve benign pages to centralized US datacenter scanners while delivering active drainer payloads (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `eth_sendTransaction`, `eth_signTypedData_v4`) to residential users in APAC, LATAM, and EU.

Because multi-region probing cannot run synchronously on every user click without blocking UX, Vantage operates as an **Asynchronous Geo-Vantage Threat Discovery & Anti-Cloaking Subnet**: distributed miners probe suspect URLs across regional vantage profiles, validators verify differential DOM/payload evidence via Hard Gate consensus, and the gateway serves cached **pre-click threat feeds and verdicts** before a user clicks a link or signs a transaction.

## Implementation Status (Wave 4 Hardening Sync)

### 1. Implemented Now

- **Bittensor v11 (11.3.7) Protocol & Node Transport (`subnet/protocol.py`, `subnet/miner.py`, `subnet/validator.py`, `subnet/cli.py`):**
  - `VantageProbeSynapse` dataclass payload exchanged over FastAPI HTTP endpoints (`GET /health`, `POST /probe`, `POST /VantageProbeSynapse`) rather than legacy Bittensor v8 `bt.axon` / `bt.dendrite` / `bt.Synapse` RPC classes.
  - Bittensor v11 (`bittensor>=11.0.0,<12.0.0`, target 11.3.7) chain integration via `bt.Wallet`, `bt.subtensor`, `bt.ServeAxon` (miner endpoint announcement), `bt.metagraph.fetch` (validator neuron/axon discovery), `bt.set_weights` (epoch weight submission), and `bt.sp_core.Keypair` signature creation/verification bound to canonical SHA-256 `evidence_hash` and `signer_hotkey` (`allow_hmac=False` enforced in Bittensor mode).
  - `BaseValidator` and `run_validator_step` enforce IDNA-normalized global per-domain cooldowns (`600.0s`), immutable challenge bounds, validator-side evidence re-computation in `default_scorer` (re-validating `evidence_html`, DOM hash, and drainer signals rather than trusting miner claims blindly), secret-free server-side Canary `<meta name="vantage-beacon">` verification (`canary_beacon_passed`), atomic JSON state persistence, off-metagraph UID pruning, and missed-UID EMA decay.
  - CLI entrypoints `vantage-miner` and `vantage-validator` supporting `--mode auto|http|bittensor` and `--probe-tier tier1_fast|tier2_browser|playwright_readonly`.
- **Hard Gate & Anti-Gaming Incentive Engine (`subnet/reward.py`):**
  - `passes_hard_gate` fails closed (`0.0`) on invalid `evidence_valid`, `canary_passed == False`, `geo_score < 0.70`, or latency outside `[0.0, max_latency_ms]` (`5000ms` Tier-1, `12000ms` Tier-2).
  - 5-factor `score_response`: `0.35 * correctness + 0.25 * geo_score + 0.20 * (0.60 * consensus_score + 0.40 * discovery_novelty) + 0.10 * evidence_quality + 0.10 * speed_score`, scaled by `VANTAGE_TIER_MULTIPLIERS` (`1.0x` residential/mobile, `0.25x` datacenter; unknown tiers fail closed to `0.0`) and `sybil_factor`.
  - Anti-gaming controls: `800.0ms` latency floor, cross-`/24` regional consensus (`compute_consensus_scores`: `1.0` for corroborated multi-prefix `>=2` distinct `/24`, `0.50` uncorroborated anomaly discovery credit for a lone non-conflicted minority prefix, and `0.0` for single-prefix conflicting DOM equivocation), `/24` `(ip_prefix_hash, dom_hash)` Sybil decay (`1/k`), `0.30` WAF partial credit, EMA (`alpha = 0.20`, canary failure reset to `0.0`), `^1.5` sharpening over `1_000_000` integer weight units, and zero-total safety.
- **Safe Read-Only Prober, Headless Browser Prober & Drainer Parser (`subnet/prober/http_prober.py`, `subnet/prober/browser_prober.py`, `subnet/detector/drainer_parser.py`):**
  - `http_prober.py`: `safe_fetch` async read-only (`GET`/`HEAD`) `httpx` prober with DNS pre-resolution, IP pinning, manual redirect validation (max 5 hops), 2 MiB body cap, and strict anti-SSRF CIDR/hostname blocking.
  - `browser_prober.py`: Playwright headless Chromium + read-only EIP-6963 spy packaged under the `[browser]` optional extra (`pip install -e .[browser]`), wired into `--probe-tier playwright_readonly`, gated in CI by a dedicated `browser-prober` Chromium job (0 skips), and hardened with an OS/container egress firewall (`deploy/Dockerfile.browser-sandbox`) for isolated SPA execution (local/sandboxed implementation only, not live on testnet).
  - `drainer_parser.py`: Static HTML/JS parser (`beautifulsoup4`) detecting EVM drainer selectors/calls (`Permit2`, `approve(0x095ea7b3)`, `setApprovalForAll(0xa22cb465)`, `permit(0xd505accf)`, `eth_sendTransaction`, `eth_signTypedData_v4`), `navigator.webdriver`/GeoIP cloaking checks, and `compute_cloaking_delta`.
- **FastAPI Threat & Telemetry Gateway (`api/server.py`) & Web Inspector (`web/`):**
  - SQLite WAL gateway (`scans` and `api_metering` tables) exposing `GET /health`, `POST /v1/scan` (URL sanitization, sensitive query param stripping, `X-API-Key` metering, per-key/host rate limiting), `GET /v1/feed`, and `GET /v1/telemetry`.
  - Explicit 3-tier telemetry honesty (`onchain_verified` vs `persisted_local_validator` vs `synthetic_cohort`) and disclosure flags (`execution_mode`, `is_simulated`, `multi_region_independent: false`, `canary_beacon_passed` vs `egress_verified: false`).
  - Next.js 15 / React 19 UI (`CloakingInspector`, `TelemetryBoard`) backed by the FastAPI gateway.

### 2. Canary / Local Demo & Runtime Connectivity

- **Controlled Local Canary (`scripts/canary_server.py`, `scripts/run_local_demo.py`):**
  - Local HTTP canary server (`127.0.0.1:8090`) returning benign protocol docs for default / `US-DC` headers and safe synthetic drainer markers with a server-side Canary `<meta name="vantage-beacon">` tag for `APAC-ID` and `LATAM-BR` (`X-Vantage-Region`), without leaking the beacon secret to miners.
  - Passing `"canary_beacon_passed"` proves a local challenge witness only and is explicitly distinguished from physical multi-region `"egress_verified"` (which remains an external prerequisite).
  - When `VANTAGE_ALLOW_LOCAL_CANARY=1` is set on `api/server.py` and `live_probe=true`, `POST /v1/scan` probes the local canary over HTTP (`execution_mode: "single_host_canary"`).
- **Read-Only Bittensor Runtime Connectivity (`scripts/prove_bittensor_runtime.py`):**
  - Verifies read-only Bittensor `11.3.7` testnet block/metagraph connectivity only; this is NOT an on-chain NetUID registration, `ServeAxon`, or `set_weights` proof.
- **Offline Incentive Simulator (`scripts/run_local_sim.py`, `simulator/yuma_sim.py`):**
  - Deterministic multi-miner epoch simulation verifying Hard Gate slashing, `/24` Sybil decay, WAF partial credit, and residential vs datacenter weight ratios.
- **Demo Fallbacks & Dev Flags:**
  - `POST /v1/scan` defaults to `synthetic_simulation` (`is_simulated: true`) unless `live_probe=true` reaches a live target via `http_prober`.
  - `GET /v1/telemetry` uses 3-tier honesty (`onchain_verified` when backed by verified on-chain NetUID/weight tx metadata, `persisted_local_validator` when backed by local validator state without live chain proof, or `synthetic_cohort` when falling back to `_TELEMETRY_COHORT` with `is_simulated: true`).
  - Shared HMAC signing (`allow_hmac=True` / `VANTAGE_HMAC_SECRET`) and `--allow-unverified-geo` are strictly for local HTTP/demo runs.

### 3. Missing for Live Track 1 Proof (Honest Blockers)

The following two external prerequisites are **not yet live** and remain missing for full live Track 1 verification (target 85-90/100):
1. **Funded Bittensor Testnet (`tTAO`) NetUID + Live On-Chain Loop:** NetUID registration, live `ServeAxon`, and an on-chain `set_weights` transaction hash on Bittensor Testnet (only read-only Bittensor `11.3.7` testnet block/metagraph connectivity via `scripts/prove_bittensor_runtime.py` is proven so far).
2. **2-3 Physically Separate Geographic Egress Hosts:** Independent multi-region egress servers (`"canary_beacon_passed"` on a local host is a challenge witness only, not physical multi-region `"egress_verified"` proof).

### 4. Optional / Out-of-Scope Footnotes

- `contracts/` (`contracts/src/VantageThreatRegistry.sol` + Foundry tests): Optional EVM attestation registry contract; out of scope for core Bittensor Track 1 subnet scoring.
- `extension/` (`extension/README.md`): Unbuilt placeholder for a future browser/MetaMask Snap wedge; out of scope.
- `api/pricing.py`: Non-billing commercial tier/split constants (`PRICING_TIERS`, `REVENUE_SPLIT`, `MVP_BENCHMARK_METRICS`); informational only, no live billing rails.

## Quick Start

### 1. Python Setup & Test Suite (`pytest`)

```bash
pip install -e ".[dev]"
# Optional: install Playwright headless Chromium prober extra (required for --probe-tier playwright_readonly)
pip install -e .[browser]
playwright install chromium
# Optional: install Bittensor v11 (11.3.7) for chain mode
pip install "bittensor==11.3.7"

pytest -v
# CI also enforces a dedicated `browser-prober` Chromium job (0 skips) and OS/container egress firewall via deploy/Dockerfile.browser-sandbox
```

### 2. Local Canary, Runtime Check & Incentive Simulation

```bash
# Offline adversarial incentive simulation
python -m scripts.run_local_sim

# Controlled local geo-cloaking canary checks
python -m scripts.run_local_demo

# Read-only Bittensor 11.3.7 testnet block/metagraph connectivity check (no NetUID)
python -m scripts.prove_bittensor_runtime

# Optional: run standalone canary HTTP server on 127.0.0.1:8090
python -m scripts.canary_server
```

### 3. FastAPI Threat & Telemetry Gateway (`api.server`)

```bash
# Standard gateway on http://127.0.0.1:8080 (SQLite WAL in ./vantage.db)
uvicorn api.server:app --host 127.0.0.1 --port 8080

# Enable single-host live probing against local canary server (port 8090)
# Linux/macOS:
VANTAGE_ALLOW_LOCAL_CANARY=1 uvicorn api.server:app --host 127.0.0.1 --port 8080
# PowerShell:
$env:VANTAGE_ALLOW_LOCAL_CANARY="1"; uvicorn api.server:app --host 127.0.0.1 --port 8080
```

### 4. Web Cloaking Inspector (`web/`)

```bash
cd web
npm install
npm run dev
# Opens Next.js UI on http://localhost:3000 (uses NEXT_PUBLIC_API_URL, default http://127.0.0.1:8080)
```

### 5. Local HTTP Miner & Validator CLI (`subnet/cli.py`)

```bash
# Terminal 1: start local HTTP miner (HMAC demo mode)
vantage-miner --uid 1 --region APAC-ID --port 8091 --mode http --hmac-secret demo-secret

# Terminal 2: run one validator step against the HTTP miner (supports --probe-tier tier1_fast|tier2_browser|playwright_readonly)
vantage-validator --target-url http://127.0.0.1:8090 --miners http://127.0.0.1:8091 --mode http --hmac-secret demo-secret --allow-unverified-geo --once

# Optional: run isolated headless browser tier via CLI
vantage-validator --target-url http://127.0.0.1:8090 --miners http://127.0.0.1:8091 --mode http --probe-tier playwright_readonly --hmac-secret demo-secret --allow-unverified-geo --once
```

## Monorepo Structure

```text
Bittensor-Hackathon/
├── subnet/              # Bittensor v11 FastAPI miner/validator, Hard Gate reward, prober & detector
│   ├── protocol.py      # VantageProbeSynapse schema, canonical evidence_hash, bt.sp_core.Keypair/HMAC signing
│   ├── reward.py        # Hard Gate, 5-factor score_response, /24 Sybil decay, EMA & weight normalization
│   ├── validator.py     # Cooldowns, canary witness, bt.metagraph.fetch & bt.set_weights
│   ├── miner.py         # FastAPI /probe & /VantageProbeSynapse server + bt.ServeAxon
│   ├── cli.py           # vantage-miner & vantage-validator CLI entrypoints
│   ├── prober/          # http_prober.py (httpx + anti-SSRF) & browser_prober.py (Playwright + EIP-6963 spy)
│   └── detector/        # Static drainer_parser (beautifulsoup4 + Cloaking Delta)
├── simulator/           # Adversarial Hard Gate, /24 Sybil & tier multiplier simulator
│   └── yuma_sim.py
├── api/                 # FastAPI gateway (SQLite WAL); pricing.py is a non-billing reference footnote
│   ├── server.py
│   └── pricing.py
├── web/                 # Next.js 15 split-screen cloaking inspector & telemetry UI
├── contracts/           # Optional/out-of-scope Solidity VantageThreatRegistry.sol + Foundry tests
├── extension/           # Out-of-scope unbuilt browser/Snap placeholder
├── scripts/             # Controlled canary, local demo, offline simulator & read-only runtime check
│   ├── canary_server.py
│   ├── prove_bittensor_runtime.py
│   ├── run_local_demo.py
│   └── run_local_sim.py
├── deploy/              # Containerized OS/egress firewall sandbox (Dockerfile.browser-sandbox)
├── tests/               # Unit, API gateway, prober, detector, and validator/miner tests
├── docs/                # Architecture, incentive, submission & background planning notes
├── LICENSE              # MIT License
├── SECURITY.md          # Defensive probing AUP, anti-SSRF rules & advisory disclaimer
└── pyproject.toml
```

## Documentation

- [Architecture](docs/architecture.md) : Validator US-DC baseline vs regional differential probing design
- [Incentive Design](docs/incentive-design.md) : Hard Gate `passes_hard_gate`, 5-factor `score_response`, `1.0x`/`0.25x` Vantage Tier Multiplier, `/24` Sybil clustering, and zero-weight safety
- [User Flows & Demo Script](docs/user-flows.md) : Miner, Validator, and Judge Dashboard flows
- [Security & AUP](SECURITY.md) : Read-only probing rules, validator global cooldown, anti-SSRF CIDRs, query sanitization, and legal disclaimer
- [Submission Checklist](docs/submission-checklist.md) : Saved HackQuest submission form fields
- [Submission Answers](docs/submission-answers.md) : Honest Wave 4 copy-paste answers for Checkpoint #1 Proposal and Final Form
- Background footnotes (non-core / planning only): [Master Blueprint](docs/BLUEPRINT.md), [Economics & Tokenomics](docs/economics.md), [GTM & Pitch Strategy](docs/gtm-pitch.md), [Execution Roadmap](docs/roadmap.md)
