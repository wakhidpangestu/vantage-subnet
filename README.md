# Vantage

**Geo-Cloaking Web3 Drainer Detection Subnet on Bittensor (Track 1: Build a Subnet)**  
*"See what scanners miss. Stop geo-cloaked drainers."*

## Why Vantage

Modern Web3 drainers and phishing kits use **geo-cloaking**, **datacenter ASN blacklists**, and **header/referrer/browser fingerprinting**. They serve benign pages to US datacenter scanners while delivering active drainer payloads (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `eth_sendTransaction`, `eth_signTypedData_v4`) to residential users in APAC, LATAM, and EU.

Because multi-region browser probing takes 5-12 seconds and cannot block every user click synchronously, Vantage runs as an asynchronous **Geo-Cloaking Web3 Drainer Detection Subnet** on Bittensor Track 1:
- **Fail-Closed Signed Challenge Protocol:** Validators sign outbound challenges with their sr25519 hotkey (`subnet/auth.py` `CallerGuard`); miners authenticate callers and sign canonical `evidence_hash` responses (`signer_hotkey`).
- **Validator-Verified Evidence:** Validators independently re-parse `evidence_html`, inspect network DNS/IP/TLS witness metadata, verify signed runtime/egress witnesses, and check rotating Canary beacons rather than trusting miner labels.
- **Isolated Playwright Chromium Sandbox:** Headless browser drainer detection runs inside a hardened IPv4+IPv6 egress-firewalled sandbox (`deploy/docker-compose.browser-sandbox.yml`, `deploy/sandbox-entrypoint.sh`, `VANTAGE_REQUIRE_BROWSER_SANDBOX=1` -> `VANTAGE_SANDBOX_VERIFIED=1`).
- **Regional Drainer Demo & Pre-Click Feed:** Differential verdicts populate a cached threat feed and split-screen inspector (`api/server.py`, `web/`) so wallets and RPC gateways block cloaked drainers before signature prompts appear.

## Implementation Status (Wave 6 Track 1 Focus)

### 1. Core Track 1 Subnet Components

- **Fail-Closed Auth, Signed Challenge Protocol & Bittensor v11 Transport (`subnet/auth.py`, `subnet/protocol.py`, `subnet/miner.py`, `subnet/validator.py`, `subnet/cli.py`):**
  - `CallerGuard` + `CallerPolicy` (`subnet/auth.py`) enforce fail-closed sr25519 validator request authentication on `POST /probe` and `POST /VantageProbeSynapse` (`payload_digest` binding, `60s` clock skew, consumed-nonce replay defense, per-caller rate/target budgets returning `429`, and dynamic metagraph validator verifier support; `--allow-open` is required explicitly for local HTTP demos).
  - `VantageProbeSynapse` challenge/response payload served over FastAPI HTTP endpoints (`GET /health`, `POST /probe`, `POST /VantageProbeSynapse`) for Bittensor v11 (`bittensor>=11.0.0,<12.0.0`, tested on `11.3.7`), using `bt.Wallet`, `bt.Subtensor`, `bt.ServeAxon` (failing closed on loopback/TEST-NET IPs in non-local modes), `bt.metagraph.fetch`, and `bt.set_weights` (separating `submitted`, `included`, and `finalized`).
  - Canonical SHA-256 `evidence_hash` bound to challenge constraints (`task_id`, `task_type`, `target_url`, `target_region`, `probe_tier`, `nonce`, `deadline_ms`) and signed with `bt.sp_core.Keypair` / `signer_hotkey` (`allow_hmac=False` enforced in Bittensor mode).
  - `BaseValidator` and `run_validator_step` enforce IDNA-normalized per-domain cooldowns (`600.0s`), immutable challenge bounds, bounded payload sizes/depth, atomic JSON state persistence, off-metagraph UID pruning, missed-UID EMA decay, and normalized `u16` weight quantization.
  - CLI entrypoints `vantage-miner` and `vantage-validator` support `--mode auto|http|bittensor` and `--probe-tier tier1_fast|tier2_browser|playwright_readonly`.
- **Validator-Verified Evidence & Witness Pipeline (`subnet/validator.py`, `subnet/prober/http_prober.py`, `subnet/detector/drainer_parser.py`):**
  - `default_scorer` independently re-computes `drainer_parser` and `compute_cloaking_delta` on `evidence_html`, verifies WAF `403`/`429`/`503` + `dom_hash` integrity, and requires cryptographic `runtime_witness` / `egress_witness` attestations (unattested `rpc_calls` are recorded as untrusted metadata and never scored).
  - `http_prober.py` runs async read-only (`GET`/`HEAD`) `httpx` fetches with DNS pre-resolution, IP pinning (`Host` + TLS `sni_hostname`), manual redirect validation (max 5 hops), 2 MiB body cap, and strict anti-SSRF CIDR/hostname blocking.
  - Network DNS/IP/TLS witness checks and secret-free server-side Canary `<meta name="vantage-beacon">` verification (`canary_beacon_passed` vs external `egress_verified`) gate geographic claims.
  - Prose-safe `drainer_parser.py` (`beautifulsoup4`) detects EVM drainer selectors/calls (`Permit2`, `approve(0x095ea7b3)`, `setApprovalForAll(0xa22cb465)`, `permit(0xd505accf)`, `eth_sendTransaction`, `eth_signTypedData_v4`) and `navigator.webdriver`/GeoIP cloaking markers while excluding benign documentation prose and plain `<a href>` links.
- **Isolated Playwright Chromium Sandbox (`subnet/prober/browser_prober.py`, `deploy/Dockerfile.browser-sandbox`, `deploy/docker-compose.browser-sandbox.yml`, `deploy/sandbox-entrypoint.sh`):**
  - Playwright headless Chromium + read-only EIP-1193/EIP-6963 sentinel (`0x000...dEaD`, zero keys, mutating RPCs and non-`GET`/`HEAD`/`OPTIONS` HTTP methods aborted via `page.route`), packaged under `[browser]` (`pip install -e ".[browser]"`), selectable via `--probe-tier playwright_readonly`, and enforced in CI by a dedicated `browser-prober` Chromium job (0 skips enforced).
  - Containerized isolation via `deploy/sandbox-entrypoint.sh` applies IPv4 `iptables` and IPv6 `ip6tables` egress drops (metadata, RFC1918, CGNAT, loopback, IPv6 ULA/link-local, non-DNS UDP), verifies rules via `iptables -S OUTPUT`, writes the sandbox marker, exports `VANTAGE_SANDBOX_VERIFIED=1`, and drops privileges to UID `10001` via `gosu vantage`.
- **Hard Gate & Anti-Gaming Incentive Engine (`subnet/reward.py`):**
  - `passes_hard_gate` fails closed (`0.0`) on invalid `evidence_valid`, `canary_passed == False`, `geo_score < 0.70`, or latency outside `[0.0, max_latency_ms]` (`5000ms` Tier-1, `12000ms` Tier-2).
  - 5-factor `score_response`: `0.35 * correctness + 0.25 * geo_score + 0.20 * (0.60 * consensus_score + 0.40 * discovery_novelty) + 0.10 * evidence_quality + 0.10 * speed_score`, scaled by `VANTAGE_TIER_MULTIPLIERS` (`1.0x` residential/mobile, `0.25x` datacenter; unknown tiers fail closed to `0.0`) and `sybil_factor`.
  - Anti-gaming controls: `800.0ms` latency floor, cross-`/24` regional consensus (`compute_consensus_scores`: `1.0` for corroborated multi-prefix `>=2` distinct `/24`, `0.50` uncorroborated anomaly discovery credit for a lone non-conflicted minority prefix, `0.0` for single-prefix conflicting DOM equivocation), prefix-level `/24` Sybil decay (`1/k` across all submissions sharing `ip_prefix_hash` regardless of `dom_hash`), `0.30 * tier_multiplier * sybil_factor` WAF partial credit, EMA (`alpha = 0.20`, canary failure reset to `0.0`), `^1.5` sharpening over `1_000_000` integer weight units, and zero-total safety.
- **FastAPI Threat Gateway & Regional Drainer Inspector (`api/server.py`, `web/`):**
  - SQLite WAL gateway (`scans` and `api_metering` tables, atomic schema migrations with backup) exposing `GET /health`, `POST /v1/scan` (URL sanitization, sensitive query param stripping, `X-API-Key` allowlist + `VANTAGE_REQUIRE_API_KEY`, credit metering, per-key/host rate limiting), `GET /v1/feed`, and `GET /v1/telemetry`.
  - Strict `VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1` fail-closed mode across scan/telemetry/feed, explicit 3-tier telemetry honesty (`onchain_verified` with `rpc_verified`, `persisted_local_validator` with `unverified_local_metadata` or `offchain_local_state`, and `synthetic_cohort`), and disclosure flags (`execution_mode`, `is_simulated`, `multi_region_independent`, `canary_beacon_passed` vs `egress_verified`).
  - Next.js 15 / React 19 UI (`CloakingInspector`, `TelemetryBoard`) displaying the side-by-side US-DC clean baseline vs regional drainer demo, plus one-click Windows launchers (`START.bat` / `STOP.bat`).

### 2. Regional Drainer Demo, Localnet Proof & Runtime Verification

- **Controlled Local Canary (`scripts/canary_server.py`, `scripts/run_local_demo.py`):**
  - Deterministic HTTP canary server (`127.0.0.1:8090`) returning benign protocol docs for default / `US-DC` headers and synthetic drainer payloads + a server-side `<meta name="vantage-beacon">` tag for `APAC-ID` and `LATAM-BR` (`X-Vantage-Region`), without exposing the beacon secret to miners.
  - Passing `"canary_beacon_passed"` proves a local challenge witness only and is explicitly distinguished from physical multi-region `"egress_verified"` (which remains an external prerequisite).
  - Setting `VANTAGE_ALLOW_LOCAL_CANARY=1` lets `api/server.py` (`live_probe=true`) probe the local canary in `single_host_canary` mode.
- **Local Subtensor Proof & Read-Only Public Testnet Check (`scripts/run_subtensor_localnet_proof.py`, `scripts/prove_bittensor_runtime.py`):**
  - `scripts/run_subtensor_localnet_proof.py`: Exercises a local Subtensor (`localnet`) end-to-end subnet loop (subnet/NetUID registration, `ServeAxon`, authenticated `CallerPolicy` challenge probing, validator evidence verification, and `set_weights` inclusion check) without needing public `tTAO`. Localnet execution proves chain protocol mechanics locally and does NOT replace public Bittensor Testnet proof.
  - `scripts/prove_bittensor_runtime.py`: Verifies read-only Bittensor `11.3.7` public testnet block/metagraph connectivity only; this is NOT a public testnet NetUID registration, `ServeAxon`, or `set_weights` proof.
- **Offline Incentive Simulator (`scripts/run_local_sim.py`, `simulator/yuma_sim.py`):**
  - Deterministic multi-miner epoch simulation verifying Hard Gate slashing, `/24` Sybil decay, WAF partial credit, and residential vs datacenter weight ratios.

### 3. Missing for Live Public Testnet Proof (Honest External Blockers)

The following external prerequisites remain **not yet live** on public infrastructure (scheduled for Phase 3/4, Dec 6, 2026 - Jan 11, 2027):
1. **Funded Bittensor Testnet (`tTAO`) NetUID + Live Public Testnet Loop:** Public testnet NetUID registration, public routable `ServeAxon`, CRv3 hyperparameters, and an included/finalized `set_weights` extrinsic hash on Bittensor Testnet.
2. **2-3 Physically Separate Geographic Egress Hosts:** Independent multi-region egress servers + external egress witness endpoint (`"canary_beacon_passed"` on a local host is a challenge witness only, not physical multi-region `"egress_verified"` proof).
3. **Live Docker Sandbox Runtime Execution:** Executing `deploy/docker-compose.browser-sandbox.yml` and `deploy/sandbox-entrypoint.sh` on a live Docker host and archiving `iptables`/`ip6tables` verification logs.

### 4. Frozen / Excluded from Track 1 Scope

To keep the Track 1 subnet submission tightly focused on live subnet consensus, signed challenge proof, and regional drainer detection, the following non-core items are **frozen and excluded from Track 1 consensus proof**:
- `extension/` (`extension/README.md`): Unbuilt browser / MetaMask Snap placeholder.
- `contracts/` (`contracts/src/VantageThreatRegistry.sol` + Foundry tests): Optional Solidity EVM attestation registry.
- `api/pricing.py`: Informational SaaS commercial tier and revenue-split constants (`PRICING_TIERS`, `REVENUE_SPLIT`, `MVP_BENCHMARK_METRICS`); no live billing rails.

## Quick Start

### 1. Python Setup & Test Suite (`pytest`)

```bash
pip install -e ".[dev]"
# Install Playwright headless Chromium prober extra (required for --probe-tier playwright_readonly)
pip install -e ".[browser]"
playwright install chromium
# Install Bittensor v11 (11.3.7) for chain mode and localnet/testnet proofs
pip install "bittensor==11.3.7"

pytest -v
```

### 2. Isolated Playwright Chromium Sandbox (Docker)

`VANTAGE_REQUIRE_BROWSER_SANDBOX=1` is enforced inside the hardened container, where `deploy/sandbox-entrypoint.sh` installs and verifies IPv4+IPv6 `iptables`/`ip6tables` rules and sets `VANTAGE_SANDBOX_VERIFIED=1` before dropping to UID `10001`. Do **not** set `VANTAGE_REQUIRE_BROWSER_SANDBOX=1` on a bare host miner (it will intentionally fail closed without verified container firewall isolation).

```bash
# Build and launch the egress-firewalled Playwright Chromium sandbox container (port 8091)
docker compose -f deploy/docker-compose.browser-sandbox.yml up --build -d
```

### 3. Regional Drainer Demo, Localnet Proof & Runtime Check

```bash
# Offline adversarial incentive simulation
python -m scripts.run_local_sim

# Controlled 1-target regional geo-cloaking drainer demo (local canary)
python -m scripts.run_local_demo

# Local Subtensor (localnet) end-to-end NetUID + ServeAxon + set_weights inclusion proof
python -m scripts.run_subtensor_localnet_proof

# Read-only Bittensor 11.3.7 public testnet block/metagraph connectivity check (no NetUID)
python -m scripts.prove_bittensor_runtime

# Optional: run standalone canary HTTP server on 127.0.0.1:8090
python -m scripts.canary_server
```

### 4. FastAPI Threat Gateway & Web Cloaking Inspector (`api.server`, `web/`)

**Windows One-Click Launch:** Double-click `START.bat` to start both the FastAPI gateway (`http://127.0.0.1:8080`) and the Next.js UI (`http://localhost:3000`), and run `STOP.bat` to stop both process trees cleanly.

**Manual Start (Linux/macOS/Windows):**

```bash
# Terminal 1: FastAPI gateway on http://127.0.0.1:8080 (SQLite WAL in ./vantage.db)
uvicorn api.server:app --host 127.0.0.1 --port 8080

# Or enable single-host live probing against local canary server (port 8090):
# Linux/macOS:
VANTAGE_ALLOW_LOCAL_CANARY=1 uvicorn api.server:app --host 127.0.0.1 --port 8080
# PowerShell:
$env:VANTAGE_ALLOW_LOCAL_CANARY="1"; uvicorn api.server:app --host 127.0.0.1 --port 8080

# Terminal 2: Next.js 15 Cloaking Inspector on http://localhost:3000
cd web
pnpm install
pnpm dev
```

### 5. Local HTTP Miner & Validator CLI (`subnet/cli.py`)

For local HTTP demos without a Bittensor validator keypair allowlist, pass `--allow-open` (explicitly opting out of fail-closed `CallerGuard` auth) and `--allow-local-canary` (explicitly unlocking loopback port `8090`):

```bash
# Terminal 1: start standalone canary server on 127.0.0.1:8090
python -m scripts.canary_server

# Terminal 2: start local HTTP miner (demo mode)
vantage-miner --uid 1 --region APAC-ID --port 8091 --mode http --hmac-secret demo-secret --allow-open --allow-local-canary

# Terminal 3: run one validator step against the regional drainer canary
vantage-validator --target-url http://127.0.0.1:8090 --miners http://127.0.0.1:8091 --mode http --hmac-secret demo-secret --allow-unverified-geo --once

# Optional: run headless browser tier via CLI (against a bare local miner without VANTAGE_REQUIRE_BROWSER_SANDBOX=1)
vantage-validator --target-url http://127.0.0.1:8090 --miners http://127.0.0.1:8091 --mode http --probe-tier playwright_readonly --hmac-secret demo-secret --allow-unverified-geo --once
```

## Monorepo Structure

```text
Bittensor-Hackathon/
├── subnet/              # Bittensor v11 FastAPI miner/validator, fail-closed auth, Hard Gate reward, prober & detector
│   ├── auth.py          # Fail-closed CallerGuard/CallerPolicy (sr25519 sig, payload_digest, replay nonce, budgets, metagraph auth)
│   ├── protocol.py      # VantageProbeSynapse schema, canonical evidence_hash, bt.sp_core.Keypair/HMAC signing
│   ├── reward.py        # Hard Gate, 5-factor score_response, prefix-level /24 Sybil decay, EMA & weight normalization
│   ├── validator.py     # Cooldowns, signed witness checks, default_scorer evidence re-check, bt.metagraph.fetch & bt.set_weights
│   ├── miner.py         # FastAPI /probe & /VantageProbeSynapse server + bt.ServeAxon
│   ├── cli.py           # vantage-miner & vantage-validator CLI entrypoints
│   ├── prober/          # http_prober.py (httpx + anti-SSRF) & browser_prober.py (Playwright + read-only EIP-6963 spy)
│   └── detector/        # Prose-safe static drainer_parser (beautifulsoup4 + Cloaking Delta)
├── simulator/           # Adversarial Hard Gate, /24 Sybil & tier multiplier simulator
│   └── yuma_sim.py
├── api/                 # FastAPI gateway (SQLite WAL); api/pricing.py is frozen/excluded from Track 1
│   ├── server.py
│   └── pricing.py       # Frozen / Excluded from Track 1 Scope (non-billing SaaS constants)
├── web/                 # Next.js 15 split-screen cloaking inspector & telemetry UI (pnpm)
├── deploy/              # Hardened Playwright Chromium sandbox
│   ├── Dockerfile.browser-sandbox
│   ├── docker-compose.browser-sandbox.yml
│   └── sandbox-entrypoint.sh  # IPv4+IPv6 iptables/ip6tables egress enforcement + verification + gosu drop
├── scripts/             # Regional canary demo, localnet subtensor proof, read-only testnet check & simulator
│   ├── canary_server.py
│   ├── prove_bittensor_runtime.py
│   ├── run_local_demo.py
│   ├── run_local_sim.py
│   └── run_subtensor_localnet_proof.py
├── contracts/           # Frozen / Excluded from Track 1 Scope (optional Solidity registry)
├── extension/           # Frozen / Excluded from Track 1 Scope (unbuilt browser/Snap placeholder)
├── tests/               # Unit, API gateway, prober, detector, audit regression & validator/miner tests
├── docs/                # Proposal, architecture, incentive, economics, GTM, roadmap, compliance & submission pack
│   ├── proposal-checkpoint-1.md       # Flagship Checkpoint #1 Project Proposal (7 Typeform fields + rubric matrix)
│   ├── compliance-and-disclosures.md  # Privacy, SSRF, telemetry disclosure standards & licensing
│   └── ...
├── START.bat / STOP.bat # One-click Windows launcher & process-tree stopper for API + Web UI
├── AUDIT_223977c.md     # Historical independent audit snapshot (remediated items tracked in FIXES.md)
├── FIXES.md             # Transparent Wave 6 audit remediation & open external blocker ledger
├── LICENSE              # MIT License
├── SECURITY.md          # Defensive probing AUP, anti-SSRF rules & advisory disclaimer
└── pyproject.toml
```

## Documentation

- [Checkpoint #1 Project Proposal](docs/proposal-checkpoint-1.md) : Ready-to-submit 7-field proposal (`xCL8Loac`) + Track 1 rubric coverage matrix
- [Architecture](docs/architecture.md) : Wave 6 differential probing, fail-closed auth, sandbox, and Bittensor v11 consensus architecture
- [Incentive Design](docs/incentive-design.md) : Hard Gate, 5-factor `score_response`, `1.0x`/`0.25x` multipliers, prefix-level `/24` Sybil decay, equivocation rejection, and Threat Model
- [Execution Roadmap](docs/roadmap.md) : Official UTC+8 / WIB schedule (Nov 26, 2026 - Jan 19, 2027), Wave 6 completion status, and Phase 3/4 Testnet milestones
- [Economics & Tokenomics](docs/economics.md) : Reconciled pre-split vs post-split BEP math, miner/validator dTAO assumptions, and frozen `api/pricing.py` notice
- [GTM & Pitch Strategy](docs/gtm-pitch.md) : Two-sided supply/validator/demand funnel and Testnet -> Bitstarter / Mainnet path
- [User Flows & Demo Script](docs/user-flows.md) : Current MVP vs Target Phase 3/4 Miner, Validator, Consumer, and Dashboard flows
- [Security & AUP](SECURITY.md) & [Compliance & Disclosures](docs/compliance-and-disclosures.md) : Read-only probing rules, anti-SSRF, IPv4+IPv6 firewall, telemetry provenance, and legal disclaimer
- [Audit Ledger (`FIXES.md`)](FIXES.md) & [Historical Audit (`AUDIT_223977c.md`)](AUDIT_223977c.md) : Transparent remediation record and open external infrastructure prerequisites
- [Submission Checklist](docs/submission-checklist.md) & [Submission Answers](docs/submission-answers.md) : Official Typeform URLs, UTC+8/WIB deadlines, and copy-paste answers
- Archived planning note: [Master Blueprint (ARCHIVED)](docs/BLUEPRINT.md)
