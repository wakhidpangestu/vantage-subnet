# Vantage

**Geo-Cloaking Web3 Drainer Detection Subnet on Bittensor (Track 1: Build a Subnet)**  
*"Live subnet consensus, signed challenge proof, and regional drainer detection."*

## Why Vantage

Modern Web3 drainers and phishing kits use **geo-cloaking**, **datacenter ASN blacklists**, and **header/referrer/browser fingerprinting**. They serve benign pages to US datacenter scanners while delivering active drainer payloads (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `eth_sendTransaction`, `eth_signTypedData_v4`) to residential users in APAC, LATAM, and EU.

Because multi-region browser probing takes 5-12 seconds and cannot block every user click synchronously, Vantage runs as a dedicated **Geo-Cloaking Web3 Drainer Detection Subnet** on Bittensor Track 1:
- **Signed Challenge Protocol:** Validators issue bounded challenges and verify cryptographic miner responses (`evidence_hash`, `signer_hotkey`).
- **Validator-Verified Evidence:** Validators re-parse `evidence_html`, inspect network DNS/IP/TLS witness metadata, and verify Canary beacons rather than trusting miner labels.
- **Isolated Playwright Chromium Sandbox:** Headless browser drainer detection runs inside a hardened egress-firewalled sandbox (`deploy/docker-compose.browser-sandbox.yml`, `VANTAGE_REQUIRE_BROWSER_SANDBOX=1`).
- **1 Regional Drainer Demo & Pre-Click Feed:** Differential verdicts populate a cached threat feed and split-screen inspector (`api/server.py`, `web/`) so wallets and RPC gateways block cloaked drainers before signature prompts appear.

## Implementation Status (Wave 5 Track 1 Focus)

### 1. Core Track 1 Subnet Components

- **Signed Challenge Protocol & Bittensor v11 Transport (`subnet/protocol.py`, `subnet/miner.py`, `subnet/validator.py`, `subnet/cli.py`):**
  - `VantageProbeSynapse` challenge/response payload served over FastAPI HTTP endpoints (`GET /health`, `POST /probe`, `POST /VantageProbeSynapse`) for Bittensor v11 (`bittensor>=11.0.0,<12.0.0`, target `11.3.7`), using `bt.Wallet`, `bt.Subtensor`, `bt.ServeAxon`, `bt.metagraph.fetch`, and `bt.set_weights`.
  - Canonical SHA-256 `evidence_hash` bound to challenge constraints (`task_id`, `task_type`, `target_url`, `target_region`, `probe_tier`, `nonce`, `deadline_ms`) and signed with `bt.sp_core.Keypair` / `signer_hotkey` (`allow_hmac=False` enforced in Bittensor mode).
  - `BaseValidator` and `run_validator_step` enforce IDNA-normalized per-domain cooldowns (`600.0s`), immutable challenge bounds, atomic JSON state persistence, off-metagraph UID pruning, and missed-UID EMA decay.
  - CLI entrypoints `vantage-miner` and `vantage-validator` support `--mode auto|http|bittensor` and `--probe-tier tier1_fast|tier2_browser|playwright_readonly`.
- **Validator-Verified Evidence & Witness Pipeline (`subnet/validator.py`, `subnet/prober/http_prober.py`, `subnet/detector/drainer_parser.py`):**
  - `default_scorer` re-computes and re-validates `evidence_html`, DOM hash, and drainer signals on the validator side rather than trusting miner-reported verdicts blindly.
  - `http_prober.py` runs async read-only (`GET`/`HEAD`) `httpx` fetches with DNS pre-resolution, IP pinning, manual redirect validation (max 5 hops), 2 MiB body cap, and strict anti-SSRF CIDR/hostname blocking.
  - Network DNS/IP/TLS witness checks and secret-free server-side Canary `<meta name="vantage-beacon">` verification (`canary_beacon_passed` vs external `egress_verified`) gate geographic claims.
  - `drainer_parser.py` (`beautifulsoup4`) detects EVM drainer selectors/calls (`Permit2`, `approve(0x095ea7b3)`, `setApprovalForAll(0xa22cb465)`, `permit(0xd505accf)`, `eth_sendTransaction`, `eth_signTypedData_v4`), `navigator.webdriver`/GeoIP cloaking checks, and `compute_cloaking_delta`.
- **Isolated Playwright Chromium Sandbox (`subnet/prober/browser_prober.py`, `deploy/Dockerfile.browser-sandbox`, `deploy/docker-compose.browser-sandbox.yml`):**
  - Playwright headless Chromium + read-only EIP-6963 spy packaged under `[browser]` (`pip install -e .[browser]`), selectable via `--probe-tier playwright_readonly`, and enforced in CI by a dedicated `browser-prober` Chromium job.
  - Containerized isolation via `deploy/Dockerfile.browser-sandbox` and `deploy/docker-compose.browser-sandbox.yml` with an OS/container egress firewall and `VANTAGE_REQUIRE_BROWSER_SANDBOX=1` enforcement so untrusted SPA drainers never touch private networks or host state.
- **Hard Gate & Anti-Gaming Incentive Engine (`subnet/reward.py`):**
  - `passes_hard_gate` fails closed (`0.0`) on invalid `evidence_valid`, `canary_passed == False`, `geo_score < 0.70`, or latency outside `[0.0, max_latency_ms]` (`5000ms` Tier-1, `12000ms` Tier-2).
  - 5-factor `score_response`: `0.35 * correctness + 0.25 * geo_score + 0.20 * (0.60 * consensus_score + 0.40 * discovery_novelty) + 0.10 * evidence_quality + 0.10 * speed_score`, scaled by `VANTAGE_TIER_MULTIPLIERS` (`1.0x` residential/mobile, `0.25x` datacenter; unknown tiers fail closed to `0.0`) and `sybil_factor`.
  - Anti-gaming controls: `800.0ms` latency floor, cross-`/24` regional consensus (`compute_consensus_scores`: `1.0` for corroborated multi-prefix `>=2` distinct `/24`, `0.50` uncorroborated anomaly discovery credit for a lone non-conflicted minority prefix, `0.0` for single-prefix conflicting DOM equivocation), `/24` `(ip_prefix_hash, dom_hash)` Sybil decay (`1/k`), `0.30` WAF partial credit, EMA (`alpha = 0.20`, canary failure reset to `0.0`), `^1.5` sharpening over `1_000_000` integer weight units, and zero-total safety.
- **FastAPI Threat Gateway & Regional Drainer Inspector (`api/server.py`, `web/`):**
  - SQLite WAL gateway (`scans` and `api_metering` tables) exposing `GET /health`, `POST /v1/scan` (URL sanitization, sensitive query param stripping, `X-API-Key` metering, per-key/host rate limiting), `GET /v1/feed`, and `GET /v1/telemetry`.
  - Explicit 3-tier telemetry honesty (`onchain_verified` vs `persisted_local_validator` vs `synthetic_cohort`) and disclosure flags (`execution_mode`, `is_simulated`, `multi_region_independent`, `canary_beacon_passed` vs `egress_verified`).
  - Next.js 15 / React 19 UI (`CloakingInspector`, `TelemetryBoard`) displaying the side-by-side US-DC clean baseline vs regional drainer demo.

### 2. Regional Drainer Demo, Localnet Proof & Runtime Verification

- **1 Regional Drainer Demo / Controlled Local Canary (`scripts/canary_server.py`, `scripts/run_local_demo.py`):**
  - Deterministic HTTP canary server (`127.0.0.1:8090`) returning benign protocol docs for default / `US-DC` headers and synthetic drainer payloads + a server-side `<meta name="vantage-beacon">` tag for `APAC-ID` and `LATAM-BR` (`X-Vantage-Region`), without exposing the beacon secret to miners.
  - Passing `"canary_beacon_passed"` proves a local challenge witness only and is explicitly distinguished from physical multi-region `"egress_verified"` (which remains an external prerequisite).
  - Setting `VANTAGE_ALLOW_LOCAL_CANARY=1` lets `api/server.py` (`live_probe=true`) probe the local canary in `single_host_canary` mode.
- **Local Subtensor Proof & Read-Only Public Testnet Check (`scripts/run_subtensor_localnet_proof.py`, `scripts/prove_bittensor_runtime.py`):**
  - `scripts/run_subtensor_localnet_proof.py`: Exercises a local Subtensor (`localnet`) end-to-end subnet loop (subnet/NetUID registration, `ServeAxon`, signed challenge probing, validator evidence verification, and `set_weights`) without needing public `tTAO`. Localnet execution proves chain protocol mechanics locally and does NOT replace public Bittensor Testnet proof.
  - `scripts/prove_bittensor_runtime.py`: Verifies read-only Bittensor `11.3.7` public testnet block/metagraph connectivity only; this is NOT a public testnet NetUID registration, `ServeAxon`, or `set_weights` proof.
- **Offline Incentive Simulator (`scripts/run_local_sim.py`, `simulator/yuma_sim.py`):**
  - Deterministic multi-miner epoch simulation verifying Hard Gate slashing, `/24` Sybil decay, WAF partial credit, and residential vs datacenter weight ratios.
- **Demo Fallbacks & Dev Flags:**
  - `POST /v1/scan` defaults to `synthetic_simulation` (`is_simulated: true`) unless `live_probe=true` reaches a live target via `http_prober`.
  - `GET /v1/telemetry` uses 3-tier honesty (`onchain_verified`, `persisted_local_validator`, or `synthetic_cohort` fallback from `_TELEMETRY_COHORT` with `is_simulated: true`).
  - Shared HMAC signing (`allow_hmac=True` / `VANTAGE_HMAC_SECRET`) and `--allow-unverified-geo` are strictly for local HTTP/demo runs.

### 3. Missing for Live Public Testnet Proof (Honest External Blockers)

The following two external prerequisites remain **not yet live** on public infrastructure:
1. **Funded Bittensor Testnet (`tTAO`) NetUID + Live Public Testnet Loop:** Public testnet NetUID registration, live `ServeAxon`, and an on-chain `set_weights` transaction hash on Bittensor Testnet (`scripts/run_subtensor_localnet_proof.py` covers local subtensor only; `scripts/prove_bittensor_runtime.py` covers read-only public testnet connectivity only).
2. **2-3 Physically Separate Geographic Egress Hosts:** Independent multi-region egress servers (`"canary_beacon_passed"` on a local host is a challenge witness only, not physical multi-region `"egress_verified"` proof).

### 4. Archived / Excluded from Track 1 Scope

To keep the Track 1 subnet submission tightly focused on live subnet consensus, signed challenge proof, and regional drainer detection, the following non-core items are **frozen and excluded from Track 1 consensus proof**:
- `extension/` (`extension/README.md`): Unbuilt browser / MetaMask Snap placeholder.
- `contracts/` (`contracts/src/VantageThreatRegistry.sol` + Foundry tests): Optional Solidity EVM attestation registry.
- `api/pricing.py`: Informational SaaS commercial tier and revenue-split constants (`PRICING_TIERS`, `REVENUE_SPLIT`, `MVP_BENCHMARK_METRICS`); no live billing rails.

## Quick Start

### 1. Python Setup, Sandbox & Test Suite (`pytest`)

```bash
pip install -e ".[dev]"
# Install Playwright headless Chromium prober extra (required for --probe-tier playwright_readonly)
pip install -e .[browser]
playwright install chromium
# Install Bittensor v11 (11.3.7) for chain mode and localnet/testnet proofs
pip install "bittensor==11.3.7"

pytest -v
```

### 2. Isolated Playwright Chromium Sandbox (`VANTAGE_REQUIRE_BROWSER_SANDBOX=1`)

```bash
# Build and launch the egress-firewalled Playwright Chromium sandbox
docker compose -f deploy/docker-compose.browser-sandbox.yml up --build -d

# Enforce sandboxed browser execution for playwright_readonly probes
# Linux/macOS:
VANTAGE_REQUIRE_BROWSER_SANDBOX=1 vantage-miner --uid 1 --region APAC-ID --port 8091 --mode http --hmac-secret demo-secret
# PowerShell:
$env:VANTAGE_REQUIRE_BROWSER_SANDBOX="1"; vantage-miner --uid 1 --region APAC-ID --port 8091 --mode http --hmac-secret demo-secret
```

### 3. Regional Drainer Demo, Localnet Proof & Runtime Check

```bash
# Offline adversarial incentive simulation
python -m scripts.run_local_sim

# Controlled 1-target regional geo-cloaking drainer demo (local canary)
python -m scripts.run_local_demo

# Local Subtensor (localnet) end-to-end NetUID + ServeAxon + set_weights proof
python -m scripts.run_subtensor_localnet_proof

# Read-only Bittensor 11.3.7 public testnet block/metagraph connectivity check (no NetUID)
python -m scripts.prove_bittensor_runtime

# Optional: run standalone canary HTTP server on 127.0.0.1:8090
python -m scripts.canary_server
```

### 4. FastAPI Threat & Telemetry Gateway (`api.server`)

```bash
# Standard gateway on http://127.0.0.1:8080 (SQLite WAL in ./vantage.db)
uvicorn api.server:app --host 127.0.0.1 --port 8080

# Enable single-host live probing against local canary server (port 8090)
# Linux/macOS:
VANTAGE_ALLOW_LOCAL_CANARY=1 uvicorn api.server:app --host 127.0.0.1 --port 8080
# PowerShell:
$env:VANTAGE_ALLOW_LOCAL_CANARY="1"; uvicorn api.server:app --host 127.0.0.1 --port 8080
```

### 5. Web Cloaking Inspector (`web/`)

```bash
cd web
npm install
npm run dev
# Opens Next.js UI on http://localhost:3000 (uses NEXT_PUBLIC_API_URL, default http://127.0.0.1:8080)
```

### 6. Local HTTP Miner & Validator CLI (`subnet/cli.py`)

```bash
# Terminal 1: start local HTTP miner (HMAC demo mode)
vantage-miner --uid 1 --region APAC-ID --port 8091 --mode http --hmac-secret demo-secret

# Terminal 2: run one validator step against the regional drainer canary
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
│   ├── validator.py     # Cooldowns, witness checks, default_scorer evidence re-check, bt.metagraph.fetch & bt.set_weights
│   ├── miner.py         # FastAPI /probe & /VantageProbeSynapse server + bt.ServeAxon
│   ├── cli.py           # vantage-miner & vantage-validator CLI entrypoints
│   ├── prober/          # http_prober.py (httpx + anti-SSRF) & browser_prober.py (Playwright + EIP-6963 spy)
│   └── detector/        # Static drainer_parser (beautifulsoup4 + Cloaking Delta)
├── simulator/           # Adversarial Hard Gate, /24 Sybil & tier multiplier simulator
│   └── yuma_sim.py
├── api/                 # FastAPI gateway (SQLite WAL); api/pricing.py is archived/excluded from Track 1
│   ├── server.py
│   └── pricing.py       # Archived / Excluded from Track 1 Scope (non-billing SaaS constants)
├── web/                 # Next.js 15 split-screen cloaking inspector & telemetry UI
├── deploy/              # Isolated Playwright Chromium sandbox (Dockerfile.browser-sandbox, docker-compose.browser-sandbox.yml)
├── scripts/             # Regional canary demo, localnet subtensor proof, read-only testnet check & simulator
│   ├── canary_server.py
│   ├── prove_bittensor_runtime.py
│   ├── run_local_demo.py
│   ├── run_local_sim.py
│   └── run_subtensor_localnet_proof.py
├── contracts/           # Archived / Excluded from Track 1 Scope (optional Solidity registry)
├── extension/           # Archived / Excluded from Track 1 Scope (unbuilt browser/Snap placeholder)
├── tests/               # Unit, API gateway, prober, detector, and validator/miner tests
├── docs/                # Architecture, incentive, submission & archived planning notes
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
- [Submission Answers](docs/submission-answers.md) : Wave 5 Track 1 copy-paste answers for Checkpoint #1 Proposal and Final Form
- Archived / non-core planning notes (excluded from Track 1 scope): [Master Blueprint](docs/BLUEPRINT.md), [Economics & Tokenomics](docs/economics.md), [GTM & Pitch Strategy](docs/gtm-pitch.md), [Execution Roadmap](docs/roadmap.md)
