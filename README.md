# Vantage

**Asynchronous Geo-Vantage Threat Discovery & Anti-Cloaking Subnet on Bittensor (Track 1: Build a Subnet)**  
*"See what scanners miss. Stop geo-cloaked drainers."*

## Why Vantage

Modern Web3 drainers and phishing kits frequently use **geo-cloaking**, **datacenter ASN blacklists**, and **header/referrer/wallet fingerprinting**. They serve benign pages to centralized US datacenter scanners while delivering active drainer payloads (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `eth_sendTransaction`, `eth_signTypedData_v4`) to residential users in APAC, LATAM, and EU.

Because multi-region probing cannot run synchronously on every user click without blocking UX, Vantage operates as an **Asynchronous Geo-Vantage Threat Discovery & Anti-Cloaking Subnet**: distributed miners probe suspect URLs across regional vantage profiles, validators verify differential DOM/payload evidence via Hard Gate consensus, and the gateway serves cached **pre-click threat feeds and verdicts** before a user clicks a link or signs a transaction.

## Implementation Status (Wave 2 Honesty Sync)

### 1. Implemented Now

- **Bittensor v11 (11.3.7) Protocol & Node Transport (`subnet/protocol.py`, `subnet/miner.py`, `subnet/validator.py`, `subnet/cli.py`):**
  - `VantageProbeSynapse` dataclass payload exchanged over FastAPI HTTP endpoints (`GET /health`, `POST /probe`, `POST /VantageProbeSynapse`) rather than legacy Bittensor v8 `bt.axon` / `bt.dendrite` / `bt.Synapse` RPC classes.
  - Bittensor v11 (`bittensor>=11.0.0,<12.0.0`, target 11.3.7) chain integration via `bt.Wallet`, `bt.subtensor`, `bt.ServeAxon` (miner endpoint announcement), `bt.metagraph.fetch` (validator neuron/axon discovery), `bt.set_weights` (epoch weight submission), and `bt.sp_core.Keypair` signature creation/verification bound to canonical SHA-256 `evidence_hash` and `signer_hotkey` (`allow_hmac=False` enforced in Bittensor mode).
  - `BaseValidator` and `run_validator_step` enforce IDNA-normalized global per-domain cooldowns (`600.0s`), immutable challenge bounds, canary witness verification (`verify_canary_witness`), atomic JSON state persistence, off-metagraph UID pruning, and missed-UID EMA decay.
  - CLI entrypoints `vantage-miner` and `vantage-validator` supporting `--mode auto|http|bittensor`.
- **Hard Gate & Anti-Gaming Incentive Engine (`subnet/reward.py`):**
  - `passes_hard_gate` fails closed (`0.0`) on invalid `evidence_valid`, `canary_passed == False`, `geo_score < 0.70`, or latency outside `[0.0, max_latency_ms]` (`5000ms` Tier-1, `12000ms` Tier-2).
  - 5-factor `score_response`: `0.35 * correctness + 0.25 * geo_score + 0.20 * (0.60 * consensus_score + 0.40 * discovery_novelty) + 0.10 * evidence_quality + 0.10 * speed_score`, scaled by `VANTAGE_TIER_MULTIPLIERS` (`1.0x` residential/mobile, `0.25x` datacenter; unknown tiers fail closed to `0.0`) and `sybil_factor`.
  - Anti-gaming controls: `800.0ms` latency floor, cross-`/24` regional consensus (`compute_consensus_scores`), `/24` `(ip_prefix_hash, dom_hash)` Sybil decay (`1/k`), `0.30` WAF partial credit, EMA (`alpha = 0.20`, canary failure reset to `0.0`), `^1.5` sharpening over `1_000_000` integer weight units, and zero-total safety.
- **Safe Read-Only Prober & Static Drainer Parser (`subnet/prober/http_prober.py`, `subnet/detector/drainer_parser.py`):**
  - `safe_fetch` async read-only (`GET`/`HEAD`) `httpx` prober with DNS pre-resolution, IP pinning, manual redirect validation (max 5 hops), 2 MiB body cap, and strict anti-SSRF CIDR/hostname blocking.
  - Static HTML/JS parser (`beautifulsoup4`) detecting EVM drainer selectors/calls (`Permit2`, `approve(0x095ea7b3)`, `setApprovalForAll(0xa22cb465)`, `permit(0xd505accf)`, `eth_sendTransaction`, `eth_signTypedData_v4`), `navigator.webdriver`/GeoIP cloaking checks, and `compute_cloaking_delta`.
- **FastAPI Threat & Telemetry Gateway (`api/server.py`, `api/pricing.py`):**
  - SQLite WAL gateway (`scans` and `api_metering` tables) exposing `GET /health`, `POST /v1/scan` (URL sanitization, sensitive query param stripping, `X-API-Key` metering, per-key/host rate limiting), `GET /v1/feed`, and `GET /v1/telemetry`.
  - Explicit honesty metadata on responses (`execution_mode`, `is_simulated`, `multi_region_independent: false`, `geo_verified: false`).
  - `api/pricing.py`: Non-billing commercial tier definitions (`PRICING_TIERS`), `REVENUE_SPLIT` (50/30/20), and `MVP_BENCHMARK_METRICS`.
- **Web Inspector (`web/`) & EVM Registry Contract (`contracts/`):**
  - Next.js 15 / React 19 UI (`CloakingInspector`, `TelemetryBoard`) backed by the FastAPI gateway.
  - `contracts/src/VantageThreatRegistry.sol` (Solidity `^0.8.24`) and Foundry tests (`contracts/test/VantageThreatRegistry.t.sol`) recording `domainHash`, `evidenceHash`, `cloakingDeltaBps`, `timestamp`, `attester`, `revoked`, and `targetRegion` (zero PII).

### 2. Canary / Local Demo

- **Controlled Local Canary (`scripts/canary_server.py`, `scripts/run_local_demo.py`):**
  - Local HTTP canary server (`127.0.0.1:8090`) returning benign protocol docs for default / `US-DC` headers and safe synthetic drainer markers for `APAC-ID` and `LATAM-BR` (`X-Vantage-Region`).
  - When `VANTAGE_ALLOW_LOCAL_CANARY=1` is set on `api/server.py` and `live_probe=true`, `POST /v1/scan` probes the local canary over HTTP (`execution_mode: "single_host_canary"`).
- **Offline Incentive Simulator (`scripts/run_local_sim.py`, `simulator/yuma_sim.py`):**
  - Deterministic multi-miner epoch simulation verifying Hard Gate slashing, `/24` Sybil decay, WAF partial credit, and residential vs datacenter weight ratios.
- **Demo Fallbacks & Dev Flags:**
  - `POST /v1/scan` defaults to `synthetic_simulation` (`is_simulated: true`) unless `live_probe=true` reaches a live target via `http_prober`.
  - `GET /v1/telemetry` returns a synthetic miner cohort (`_TELEMETRY_COHORT`, `execution_mode: "synthetic_cohort"`, `is_simulated: true`) combined with live SQLite scan aggregates.
  - Shared HMAC signing (`allow_hmac=True` / `VANTAGE_HMAC_SECRET`) and `--allow-unverified-geo` are available strictly for local HTTP/demo runs.

### 3. Planned / Post-Hackathon

- **Testnet UID Registration & Live Distributed Multi-Region Deployment:**
  - Bittensor Testnet UID registration (`NetUID`), live multi-region validator/miner deployment across independent residential/mobile ISPs, and continuous on-chain Subtensor burn-in are the next post-localnet / upcoming hackathon milestone (not claimed live until verified on-chain).
- **Headless Browser & TLS Impersonation (Not Active in Wave 2):**
  - Isolated Playwright headless Chromium rendering containers with runtime mock `window.ethereum` / EIP-6963 and screenshot `pHash` are deferred post-Wave 2.
  - `curl_cffi` TLS/HTTP2 fingerprint impersonation and full binary `eth-abi` calldata decoding.
- **Commercial Production & End-User Wedge:**
  - `extension/` (`extension/README.md` placeholder): `Vantage Guard` browser extension and MetaMask Snap pre-navigation wedge.
  - Live billing/payment rails, commercial STIX/webhook delivery, automated EVM relayer anchoring to `VantageThreatRegistry.sol`, and MPC-TLS / TEE / Firecracker isolation.

## Quick Start

### 1. Python Setup & Test Suite (`pytest`)

```bash
pip install -e ".[dev]"
# Optional: install Bittensor v11 (11.3.7) for chain mode
pip install "bittensor==11.3.7"

pytest -v
```

### 2. Local Canary & Incentive Simulation

```bash
# Offline adversarial incentive simulation
python -m scripts.run_local_sim

# Controlled local geo-cloaking canary checks
python -m scripts.run_local_demo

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

### 5. Solidity Contract Tests (`foundry forge test`)

```bash
cd contracts
forge test -vv
```

### 6. Local HTTP Miner & Validator CLI (`subnet/cli.py`)

```bash
# Terminal 1: start local HTTP miner (HMAC demo mode)
vantage-miner --uid 1 --region APAC-ID --port 8091 --mode http --hmac-secret demo-secret

# Terminal 2: run one validator step against the HTTP miner
vantage-validator --target-url http://127.0.0.1:8090 --miners http://127.0.0.1:8091 --mode http --hmac-secret demo-secret --allow-unverified-geo --once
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
│   ├── prober/          # Safe async read-only http_prober (httpx + anti-SSRF)
│   └── detector/        # Static drainer_parser (beautifulsoup4 + Cloaking Delta)
├── simulator/           # Adversarial Hard Gate, /24 Sybil & tier multiplier simulator
│   └── yuma_sim.py
├── api/                 # FastAPI gateway (SQLite WAL) & non-billing GTM pricing model
│   ├── server.py
│   └── pricing.py
├── web/                 # Next.js 15 split-screen cloaking inspector & telemetry UI
├── contracts/           # Solidity VantageThreatRegistry.sol + Foundry tests
├── extension/           # Planned post-hackathon placeholder (Vantage Guard browser/Snap wedge)
├── scripts/             # Controlled canary server, local demo, and offline simulator scripts
│   ├── canary_server.py
│   ├── run_local_demo.py
│   └── run_local_sim.py
├── tests/               # Unit, API gateway, prober, detector, and validator/miner tests
├── docs/                # Blueprint, architecture, incentive, GTM, roadmap & submission docs
├── LICENSE              # MIT License
├── SECURITY.md          # Defensive probing AUP, anti-SSRF rules & advisory disclaimer
└── pyproject.toml
```

## Documentation & Blueprint

- [Master Blueprint](docs/BLUEPRINT.md) : Synthesis of concept, architecture, Hard Gate math, security, GTM model, and roadmap
- [Architecture](docs/architecture.md) : Validator US-DC baseline vs regional differential probing design
- [Incentive Design](docs/incentive-design.md) : Hard Gate `passes_hard_gate`, 5-factor `score_response`, `1.0x`/`0.25x` Vantage Tier Multiplier, `/24` Sybil clustering, and zero-weight safety
- [User Flows & Demo Script](docs/user-flows.md) : Miner, Validator, Pre-Click B2B Consumer, and Judge Dashboard flows
- [Economics & Tokenomics](docs/economics.md) : Async threat discovery pricing (`api/pricing.py`), 50/30/20 split target, and unit economics
- [GTM & Pitch Strategy](docs/gtm-pitch.md) : Asynchronous threat-feed positioning, brand protection, and pricing tiers
- [Execution Roadmap](docs/roadmap.md) : Schedule aligned with HackQuest Checkpoints (#1 Dec 6, #2 Dec 22, Final Jan 12, 2027)
- [Security & AUP](SECURITY.md) : Read-only probing rules, validator global cooldown, anti-SSRF CIDRs, query sanitization, and legal disclaimer
- [Submission Checklist](docs/submission-checklist.md) : Saved HackQuest submission form fields
- [Submission Answers](docs/submission-answers.md) : Honest Wave 2 copy-paste answers for Checkpoint #1 Proposal and Final Form
