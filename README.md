# Vantage

**Geo-Cloaking Web3 Drainer Detection Subnet on Bittensor (Track 1: Build a Subnet)**  
*"See what scanners miss. Stop geo-cloaked drainers."*

Vantage is a Bittensor Track 1 subnet pairing decentralized residential geo-vantage consensus with a single-binary Rust pre-click firewall to stop geo-cloaked Web3 wallet drainers before a signing prompt ever appears.

## Why Vantage

Modern Web3 drainers and phishing kits use **geo-cloaking**, **datacenter ASN blacklists**, and **header/referrer/browser fingerprinting**. They serve benign pages to US datacenter scanners while delivering active drainer payloads (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `Seaport`, `UniversalRouter`, `increaseAllowance`, `multicall`, `eth_sendTransaction`, `eth_signTypedData_v4`, `eth_sign`, Solana `signAllTransactions`) to residential users in APAC, LATAM, and EU.

Because async multi-region browser discovery takes 5 to 12 seconds and cannot block every user click synchronously, Vantage uses the **right runtime for each boundary** under **Option A: Hybrid Rust-First Runtime** (`vantage-rs` / `vantage.exe` + thin Python Bittensor v11 CRv3 & Playwright bridge):
- **Hot Path in Native Rust (`rust/crates/vantage-core`, `vantage-services`, `vantage-cli`):** Powered by `tokio 1.54.1`, `axum 0.8.9`, `reqwest 0.12.28`+`rustls`, `rusqlite 0.43.0` (`bundled`), `tiny-keccak 2.0.2`, and `subtle 2.6.1`. The single-binary `vantage` cluster executes sub-millisecond local/in-process `/v1/check` and `/v1/rpc` pre-click wallet firewalling (GitHub Actions Linux CI release `vantage bench`, 2,000 iters, commit `3069bbb` / run `47533770650`: `drainer_analyze_html` `30.68 us` / `32,592.25 ops/s`, `registry_compute_report_id` `2.37 us` / `421,775.42 ops/s`, `reward_yuma_consensus_4epoch` `95.86 us` / `10,431.64 ops/s`; local Windows release baseline `51.58 us` / `3.65 us` / `204.85 us`), parallel anti-SSRF miner probing with DNS pinning, `subtle` constant-time HMAC verification, `rusqlite` WAL `BEGIN IMMEDIATE` persistence, `tiny-keccak` Keccak-256 parity with `VantageThreatRegistry.sol`, drainer parsing, ASN/CIDR enforcement, and Hard Gate + `/24` Sybil scoring.
- **Chain & Browser Edge in Thin Python (`subnet/`, `deploy/`):** Preserves first-party SDK fidelity for `bittensor==11.3.8` (`bt.Wallet`, `bt.Subtensor`, `bt.ServeAxon`, `bt.metagraph.fetch`, `bt.set_weights`, Commit-Reveal v3 via `bittensor-drand`, sr25519 `CallerGuard`), validator-side ASN/CIDR overrides (`subnet/asn_verifier.py`), and the isolated Playwright Chromium EIP-6963/EIP-1193 browser sandbox (`deploy/docker-compose.browser-sandbox.yml`, `deploy/sandbox-entrypoint.sh`).
- **Pre-Click Consumer Wedge, MV3 Guard & Optional EVM Registry (`api/`, `extension/`, `contracts/`, `web/`):** Differential verdicts populate a cached threat feed (`GET /v1/feed`), zero-credit local/in-process pre-click lookup (`GET /v1/check`), EIP-1193 RPC guard (`POST /v1/rpc` blocking with `-32000`), 4-route Next.js 16 App Router UI (`/` overview, `/workbench` 4-tab live security workspace, `/architecture` pipeline & FAQ, `/docs` documentation hub, plus desktop `Install extension` MV3 `.zip` modal) backed by a traversal-hardened `/api/gateway/[...path]` proxy, Chrome MV3 extension (`extension/`), and optional `VantageThreatRegistry.sol` (`contracts/`).

## Hybrid Architecture & Implementation Status

### 1. Native Rust Hot Path (`rust/`, `vantage` / `vantage.exe`)

- **`rust/crates/vantage-core`:**
  - Pure-Rust domain types, Hard Gate (`passes_hard_gate`), 5-factor `score_response`, `VANTAGE_TIER_MULTIPLIERS` (`1.0x` residential/mobile, `0.25x` datacenter, `0.0` unknown), ASN/CIDR override logic, prefix-level `/24` Sybil `1/k` decay, equivocation rejection (`0.0`), EMA (`alpha = 0.20`), `^1.5` sharpening, and `u16` weight quantization (`sum == 65535`).
  - Prose-safe static drainer parser (`Permit2`, `approve`, `setApprovalForAll`, `permit`, `Seaport`, `UniversalRouter`, `increaseAllowance`, `multicall`, `eth_sendTransaction`, `eth_signTypedData_v4`, `eth_sign_phishing`, `solana_drainer`, `obfuscation:eval_hex`) and `tiny-keccak` Keccak-256 domain/evidence commitment hashing matching `contracts/src/VantageThreatRegistry.sol`.
- **`rust/crates/vantage-services`:**
  - `axum` + `tokio` pre-click wallet firewall and subnet gateway serving `GET /health`, `POST /v1/scan`, `GET /v1/check`, `POST /v1/rpc`, `POST /v1/simulate`, `GET /v1/economics`, `GET /v1/feed`, and `GET /v1/telemetry`.
  - Anti-SSRF `reqwest`+`rustls` prober with IDNA punycode normalization, DNS pre-resolution, IP pinning, manual redirect validation, and 2 MiB body cap.
  - `subtle` constant-time HMAC / API-key verification and `rusqlite` (`bundled`) WAL persistence using `BEGIN IMMEDIATE` transactions.
- **`rust/crates/vantage-cli` (`vantage` / `vantage.exe`):**
  - Single-binary CLI orchestrator supporting `vantage cluster` (canary + regional miners + validator consensus + API gateway), `vantage validator` (with `--caller-seed` Ed25519 caller auth and `uid|hotkey@url` bindings), and `vantage bench` (verified 2,000-iteration Linux CI release timings: `30.68 us` drainer parse, `2.37 us` Keccak report ID, `95.86 us` 4-epoch Yuma CRv3; `82/82` Cargo tests [40 core + 41 services + 1 cli] + `9/9` Python-Rust parity tests).

### 2. Thin Python Bittensor v11 CRv3 & Playwright Sandbox Bridge

- **Fail-Closed Auth, Protocol & Bittensor v11 Transport (`subnet/auth.py`, `subnet/protocol.py`, `subnet/miner.py`, `subnet/validator.py`, `subnet/cli.py`):**
  - `CallerGuard` + `CallerPolicy` enforce fail-closed sr25519 validator request authentication on `POST /probe` and `POST /VantageProbeSynapse` (`payload_digest` binding, `60s` clock skew, consumed-nonce replay defense, per-caller rate/target budgets returning `429`, and dynamic metagraph validator verifier support; `--allow-open` required explicitly for local HTTP demos).
  - `VantageProbeSynapse` integrates with Bittensor v11 (`bittensor>=11.3.8,<12.0.0`, tested on `11.3.8`) using `bt.Wallet`, `bt.Subtensor`, `bt.ServeAxon` (failing closed on loopback/TEST-NET IPs in non-local modes), `bt.metagraph.fetch`, and `bt.set_weights` with Commit-Reveal v3 (`CRv3` / `bittensor-drand`), explicitly tracking `submitted`, `included`, and `finalized` status.
  - `BaseValidator` enforces IDNA-normalized per-domain cooldowns (`600.0s`), immutable challenge bounds, atomic JSON state persistence, optional `VANTAGE_DB_PATH` SQLite `scans` sync via `BEGIN IMMEDIATE`, off-metagraph UID pruning, missed-UID EMA decay, and normalized `u16` weight quantization.
- **ASN Verifier, Witness Attestations & Simulator (`subnet/asn_verifier.py`, `simulator/yuma_sim.py`):**
  - `subnet/asn_verifier.py` enforces validator-side datacenter ASN (`DATACENTER_ASNS`: AWS, GCP, Azure, Cloudflare, DigitalOcean, Hetzner, OVH, Vultr, Linode, Oracle) and CIDR (`DATACENTER_CIDRS`) overrides plus pluggable `VANTAGE_ASN_DB_PATH` JSON rules (`0.25x` even if a miner claims `residential`).
  - `simulator/yuma_sim.py` models multi-validator Yuma clipping, Commit-Reveal v3 (`CRv3`) anti-weight-copying penalties, and reproducibility reports.
- **Isolated Playwright Chromium EIP-6963 Sandbox (`subnet/prober/browser_prober.py`, `deploy/`):**
  - Headless Chromium injects a read-only EIP-1193 / EIP-6963 sentinel (`0x000...dEaD`, zero keys) and Solana stub (`window.solana`, `window.phantom.solana`), logging and aborting mutating RPCs while aborting non-`GET`/`HEAD`/`OPTIONS` HTTP methods and `navigator.sendBeacon` via `page.route`.
  - Container isolation via `deploy/sandbox-entrypoint.sh` applies IPv4 `iptables` and IPv6 `ip6tables` egress drops, verifies rules via `iptables -S OUTPUT`, exports `VANTAGE_SANDBOX_VERIFIED=1`, and drops privileges to UID `10001` via `gosu vantage`.

### 3. Pre-Click Consumer Wedge, Registry, Web UI & 6-Job CI Matrix

- **Reference Gateway, MV3 Guard & EVM Registry (`api/`, `extension/`, `contracts/`):**
  - `api/server.py` (parity contract with Rust `vantage-services`), `api/pricing.py` (reconciled Model A `$2,250 MRR` BEP at `80%` gross margin, `live_billing_enabled: false`), `api/registry_bridge.py`, Chrome MV3 extension (`extension/`: `manifest.json`, `inpage.js`, `content.js`, `background.js`, `popup.html`), and Foundry-tested `contracts/src/VantageThreatRegistry.sol`.
- **Next.js 16 / React 19 4-Route App Router UI (`web/`):**
  - `/` (tight overview, expanded Hero workbench with dual-series Quorum Activity chart, geometric pillar emblems, plain-English 4-step `How It Works` flow, 3-role guide, and Blockaid/Blowfish/ScamSniffer matrix), `/workbench` (4-tab live security workspace synced via `?tab=`: Cloaking Diff Inspector, Dotted 3D Signal Globe + Telemetry + Threat Feed, Yuma CRv3 Simulator, and Pre-Click RPC Guard + CircuitFlash radar), `/architecture` (interactive 5-stage `PipelineGraph`, Option A stack, wrapped 4-tuple `VantageThreatRegistry.sol`, Model A Unit Economics, live-vs-Phase3 matrix, and 8-question FAQ), and `/docs` (interactive documentation hub), plus desktop `Install extension` MV3 `.zip` modal, backed by the traversal-hardened `/api/gateway/[...path]` proxy.
- **6-Job GitHub Actions CI Matrix (`.github/workflows/ci.yml`):**
  - 6-job CI matrix (0 skipped enforced on dedicated `rust`/parity, `bittensor-v11`, `browser-prober`, and `foundry` jobs): `rust` (`cargo fmt --check`, `cargo clippy -- -D warnings`, `82/82` `cargo test --workspace` [40 core + 41 services + 1 cli], `vantage bench`, and `9/9` `tests/test_rust_parity.py` with `0` skips), `python` (`285` Python tests collected across core + dedicated jobs [`276` in `python` job + `9` parity], `64`-case DeFi/drainer benchmark [`FPR = 0.0`, `Recall = 1.0`, `F1 = 1.0`], demo/sim/audit export, and zero em-dash check), `bittensor-v11` (`34` passed on `bittensor==11.3.8`, `0` skips enforced), `browser-prober` (`13` passed on Playwright `1.65.3` Chromium, `0` skips enforced), `web` (`pnpm --frozen-lockfile`, `4/4` `pnpm test`, `tsc --noEmit` + `next build`), and `foundry` (`31` passed [30 unit/fuzz + 1 invariant] on `forge build && forge test` including EIP-712 M-of-N quorum, quorum-locked config governance, Merkle inclusion, and revision history, `0` skips).

### 4. Phase 3/4 External Deployment Status (`2/4` Verified, `2/4` Remaining)

Two of four external Phase 3 gates are now **VERIFIED** (`scripts/checkpoint2_readiness.py`: `VERIFIED_LOCAL: VERIFIED`, `PHASE3_EXTERNAL: 2/4 verified, 2 pending, 0 failed`):
1. **Gate 1 - Live Docker Sandbox Runtime (`VERIFIED`, re-captured Dec 7, 2026 `19:32 UTC`):** `deploy/docker-compose.browser-sandbox.yml` + `deploy/sandbox-entrypoint.sh` verified live on Docker Engine `29.9.2` via `scripts/capture_docker_sandbox_proof.py` ([`artifacts/phase3/docker_sandbox_proof.json`](artifacts/phase3/docker_sandbox_proof.json)): non-root `UID 10001`, `18` `iptables` + `16` `ip6tables` `OUTPUT` lines (17 IPv4 + 15 IPv6 active rules including IPv4-mapped `::ffff:0.0.0.0/96`, NAT64 `64:ff9b::/96` + `64:ff9b:1::/48`, Teredo `2001::/32`, 6to4 `2002::/16`, ULA `fc00::/7`, link-local `fe80::/10`, multicast `ff00::/8`, and DNS/UDP drops), blocked metadata/RFC1918 egress (`169.254.169.254:80`, `10.0.0.1:80`, `192.168.1.1:80`), and hardened Playwright Profile B EIP-6963 sentinel (`stealth_globals_hidden: true`, `eip6963_announced: true`, `no_real_keys: true`, `rpc_calls_observed: 1`, `selected_address: "0xf729269Db8F6A2D16C954E07F574C7C04c2cC24B"`).
2. **Gate 2 - Live Public Bittensor Testnet (`VERIFIED`):** Registered `NetUID 682` (`Vantage`) on `wss://test.finney.opentensor.ai:443` (`block 8606585`, extrinsic `8606585-0006`), on-chain identity (`8606593-0005`), subnet started with `commit_reveal_weights_enabled: true` + `yuma3_enabled: true` (`8606594-0007`), `0.2 tTAO` stake to UID `0` (`8606609-0007`), and live CRv3 `set_weights` (`block 8606802`, extrinsic `8606802-0006`, `reveal_round: 34607588`, `weight_finalized: true`, `neuron_count: 1` bootstrap validator self-weight, metagraph `last_update: [8606802]`, archived in [`artifacts/phase3/testnet_proof.json`](artifacts/phase3/testnet_proof.json); multi-miner expansion pending Gate 3 physical VPS provisioning).
3. **Gate 3 - 2-3 Physically Separate Geographic Egress Hosts (`PENDING_EXTERNAL`):** Deploying `scripts/egress_witness_server.py` and regional miners on 2-3 physically distributed VPS/residential hosts (`"canary_beacon_passed"` on loopback is a challenge witness only, not physical multi-region `"egress_verified"` proof).
4. **Gate 4 - Public Web Dashboard & Gateway URL (`PENDING_EXTERNAL`):** Deploying `web/` + gateway publicly over HTTPS and passing `--dashboard-url https://...` to `scripts/checkpoint2_readiness.py`.

## Quick Start

### 1. Rust Hybrid Engine Build, Tests & Single-Binary Cluster (`rust/`)

```bash
# Run Rust workspace unit & integration tests
cargo test --workspace

# Launch the full local cluster via the single Rust binary (vantage.exe on Windows)
cargo run --manifest-path rust/Cargo.toml -p vantage-cli -- cluster
# Or once installed/built in release mode:
vantage cluster

# Run deterministic Rust hot-path benchmark (2,000 iterations)
# Linux CI release (commit 3069bbb): 30.68 us drainer parse, 2.37 us Keccak report ID, 95.86 us 4-epoch Yuma
# Local Windows release baseline: 51.58 us drainer parse, 3.65 us Keccak report ID, 204.85 us 4-epoch Yuma
vantage bench
```

### 2. Python Bittensor v11 Bridge & Test Suite (`pytest`)

```bash
pip install -e ".[dev]"
pip install -e ".[browser]"
playwright install chromium
pip install "bittensor==11.3.8"

pytest -v
```

### 3. Next.js 16 Dashboard & Windows One-Click Launch

```bash
# Start Next.js 16 Web UI
pnpm --dir web install --frozen-lockfile
pnpm --dir web dev
```

**Windows One-Click Launch:** Double-click the one-click Windows cluster launcher `START.bat` to launch the local subnet cluster (`rust\target\release\vantage.exe cluster --no-web` by default, or `START.bat --python` for legacy Python; canary `:8090`, 5 regional miners `:8091..8095`, validator state loop, API gateway `:8080`, and Next.js `:3000`) and automatically install missing `web/node_modules`, then run `STOP.bat` to stop all processes cleanly. Cross-platform Python launcher: `python scripts/run_local_cluster.py` (or `--no-web`).

### 4. Deployment Targets (Vercel, VPS / Docker, Testnet & Chrome MV3)

- **Vercel Web Dashboard (`web/`):** Import the repo with **Root Directory** set to `web` (`web/vercel.json` and `web/.vercelignore` included). Configure server-only `VANTAGE_GATEWAY_URL=https://<your-gateway-host>` (and optional `VANTAGE_API_KEY`); all browser requests route through `/api/gateway/[...path]` (`maxDuration = 30`).
- **VPS Rust Gateway + Caddy TLS (`deploy/vps/`):** Provision an Ubuntu 24.04 VM and run `deploy/vps/bootstrap-ubuntu.sh --mode gateway` (`deploy/vps/docker-compose.gateway.yml` + `Caddyfile`).
- **Regional Egress Witnesses (`deploy/egress-witness/`):** Deploy across 2-3 physically separate VPS hosts (`deploy/vps/bootstrap-ubuntu.sh --mode witness --region APAC-SG ...` or `docker compose -f deploy/egress-witness/docker-compose.yml up -d --build`) and verify with `python -m scripts.verify_multi_region_egress`.
- **Isolated Browser Sandbox (`deploy/`):** `docker compose -f deploy/docker-compose.browser-sandbox.yml up --build -d` (IPv4+IPv6 `iptables`/`ip6tables`, UID `10001`).
- **Bittensor Testnet (`NetUID 682`):** `python -m scripts.testnet_ops check-env --network test` (local proof helpers: `run_local_sim`, `run_local_demo`, `export_audit_bundle`, `run_subtensor_localnet_proof`, `prove_bittensor_runtime`).
- **Chrome MV3 Extension (`extension/`):** Load `extension/` unpacked via `chrome://extensions` (Developer mode) and point it to your local or public gateway URL.

## Monorepo Structure

```text
Bittensor-Hackathon/
├── rust/                # Option A Rust-first engine (crates/vantage-core, vantage-services, vantage-cli)
├── subnet/              # Thin Python Bittensor v11 CRv3 bridge, ASN verifier, CallerGuard, probers, detector
├── simulator/           # Multi-validator Yuma + CRv3 consensus & adversarial Hard Gate simulator
├── api/                 # FastAPI reference gateway & Model A economics contract (SQLite WAL)
├── web/                 # Next.js 16 App Router UI (/, /workbench, /architecture, /docs) + Vercel config
├── extension/           # Chrome MV3 Pre-Click Guard (MAIN/ISOLATED content scripts, background SW, popup)
├── contracts/           # Optional VantageThreatRegistry.sol + self-contained Foundry tests
├── deploy/              # Hardened browser sandbox, multi-region egress witness, and VPS gateway + Caddy kit
├── scripts/             # run_local_cluster, canary_server, egress_witness_server, testnet_ops, audit/proof scripts
├── tests/               # Core, prober, API gateway, audit regression, protocol & E2E cluster tests
├── docs/                # Checkpoint #1 & #2 proposals, pitch deck, architecture, incentive, economics, GTM, roadmap
├── .github/workflows/   # 6-job CI matrix (rust, python, bittensor-v11, browser-prober, web, foundry)
├── START.bat / STOP.bat # Windows cluster launchers
├── DESIGN.md            # Dark Tactile Node-Graph design system tokens & brand assets
├── SECURITY.md          # Defensive probing AUP, Rust/Python anti-SSRF rules & advisory disclaimer
├── .env.example         # Documented environment variables for local, VPS, witness, testnet, and Vercel
└── pyproject.toml       # Python package & pytest configuration
```

## Documentation

- [Checkpoint #1 Project Proposal](docs/proposal-checkpoint-1.md) : Q7 Doc Link proposal (`xCL8Loac`, due Dec 6, 2026 23:59 UTC+8 / 22:59 WIB) & [PDF Edition](docs/Vantage_Checkpoint_1_Proposal.pdf)
- [Checkpoint #2 Working Prototype Dossier](docs/proposal-checkpoint-2.md) : Comprehensive Track 1 prototype dossier (`tUCKuQgw`, due Dec 22, 2026 23:59 UTC+8 / 22:59 WIB) & [PDF Edition](docs/Vantage_Checkpoint_2_Prototype.pdf)
- [Track 1 + Bitstarter Pitch Deck](docs/pitch-deck.md) : 10-slide presentation deck
- [Architecture](docs/architecture.md) : Option A Rust-first hybrid runtime, crate topology, Playwright EIP-6963 sandbox & Bittensor v11 CRv3 bridge
- [Incentive Design](docs/incentive-design.md) : Hard Gate, 5-factor `score_response`, `1.0x`/`0.25x` multipliers, prefix-level `/24` Sybil decay, Yuma CRv3 & Threat Model
- [Execution Roadmap](docs/roadmap.md) : Official UTC+8 / WIB schedule (Nov 27, 2026 - Jan 19, 2027) and Phase 3/4 Testnet milestones
- [Economics & Tokenomics](docs/economics.md) : Reconciled Model A (`$2,250 MRR` / `750,000` scans BEP) vs Model B (`$11,250 MRR`) unit economics and dTAO assumptions
- [GTM & Pitch Strategy](docs/gtm-pitch.md) : Two-sided supply/validator/demand funnel and Testnet -> Bitstarter / Mainnet path
- [User Flows & Demo Script](docs/user-flows.md) : Miner, Validator, Consumer, MV3 Pre-Click Guard & [Checkpoint #2 Demo Script](docs/checkpoint2-demo-script.md)
- [Security & AUP](SECURITY.md) & [Compliance & Disclosures](docs/compliance-and-disclosures.md) : Read-only probing, Rust/Python anti-SSRF, telemetry provenance & licensing
- [Design System (`DESIGN.md`)](DESIGN.md) & [VPS Runbook](deploy/vps/README.md) : Visual tokens and multi-region VPS + Vercel deployment runbook
- [Submission Checklist](docs/submission-checklist.md) & [Submission Answers](docs/submission-answers.md) : Official Typeform URLs, UTC+8/WIB deadlines, and copy-paste answers

## Pre-Existing vs. Hackathon Code Disclosure

In accordance with the **2026 Bittensor Global Hackathon (HackQuest) Submission Rules**:

- **100% Net-New Hackathon Codebase:** All application source code in this repository (`rust/`, `subnet/`, `simulator/`, `api/`, `web/`, `extension/`, `contracts/`, `deploy/`, `scripts/`, `tests/`, and `docs/`) is **100% net-new codebase authored during the 2026 Bittensor Global Hackathon** (starting Nov 27, 2026 00:00 UTC+8) specifically for Track 1 (Build a Subnet). Zero pre-existing proprietary templates, legacy subnet forks, or recycled codebases were imported.
- **Standard Open-Source Libraries & Toolchains Only:** External dependencies consist exclusively of standard public open-source packages pinned via `rust/Cargo.lock`, `requirements.lock`, and `web/pnpm-lock.yaml`:
  - **Rust crates:** `tokio`, `axum`, `tower-http`, `reqwest` + `rustls`, `rusqlite` (`bundled`), `serde` / `serde_json`, `clap`, `hmac`, `sha2`, `tiny-keccak`, `ed25519-dalek`, `fips204` (NIST FIPS 204 ML-DSA-65), `subtle`, `ipnet`, `idna`, `regex`, `chrono`, `uuid`, `tracing`.
  - **Python packages:** `bittensor==11.3.8` (`bittensor-drand`), `fastapi`, `uvicorn`, `pydantic`, `httpx`, `playwright==1.65.3`, `pytest`.
  - **Web & Smart Contract toolchains:** `next` (Next.js 16), `react` (React 19), `tailwindcss`, `lucide-react`, `recharts`, `three` / `cobe`, Foundry (`forge`), and standard Solidity `0.8.x`.
- **License:** Released under the MIT License (`LICENSE`).
