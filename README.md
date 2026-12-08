<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/readme/vantage-logo-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/assets/readme/vantage-logo-light.png" />
    <img alt="Vantage: Geo-Cloaking Web3 Drainer Detection Subnet on Bittensor NetUID 682" src="./docs/assets/readme/vantage-logo-light.png" width="380" />
  </picture>
</p>

<h3 align="center">See what scanners miss. Stop geo-cloaked drainers.</h3>

<p align="center">
  Decentralized residential geo-vantage consensus on <strong>Bittensor NetUID 682</strong> paired with a sub-millisecond single-binary Rust pre-click wallet firewall and Chrome MV3 guard.
</p>

<p align="center">
  <a href="https://github.com/wakhidpangestu/vantage-subnet/actions/workflows/ci.yml"><img src="https://img.shields.io/badge/Bittensor-NetUID%20682%20(CRv3%20%2B%20Yuma3)-FF451A?style=flat-square" alt="Bittensor NetUID 682" /></a>
  <img src="https://img.shields.io/badge/Engine-Rust%20%2B%20Python%20Option%20A-18181B?style=flat-square" alt="Option A Rust + Python" />
  <img src="https://img.shields.io/badge/CI%20Tests-443%20Passing%20(6%20Jobs)-16A34A?style=flat-square" alt="443 CI Tests" />
  <img src="https://img.shields.io/badge/PQC-Ed25519%20%2B%20ML--DSA--65-2563EB?style=flat-square" alt="Hybrid PQC ML-DSA-65" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-6B7280?style=flat-square" alt="MIT License" /></a>
</p>

<p align="center">
  <a href="#why-vantage">Why Vantage</a> ·
  <a href="#screen-by-screen-tour">Screen Tour</a> ·
  <a href="#system-architecture--frontier-security">Architecture</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#api--cli-reference">API &amp; CLI</a> ·
  <a href="#verification--benchmarks">Verification</a> ·
  <a href="#documentation-index">Docs</a>
</p>

---

## Why Vantage

Modern Web3 drainers and phishing kits defeat conventional security scanners using **geo-cloaking**, **datacenter ASN blacklists**, and **header/referrer/browser fingerprinting**. When a security crawler probes a suspicious dApp from a US cloud IP, the server returns a clean documentation page or decoy frontend. When a real user visits from a residential ISP in **APAC, LATAM, or Europe**, the exact same URL serves an active wallet drainer (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `ERC20.transfer`, `Seaport` `OrderComponents`/`BulkOrder`, `UniversalRouter`, `SwapRouter02`, `increaseAllowance`, `multicall`, `eth_sendTransaction`, `eth_signTypedData_v4`, `eth_sign`, or Solana `signAllTransactions`).

Because multi-region browser discovery takes 5 to 12 seconds and cannot block every user click synchronously, Vantage separates **asynchronous decentralized discovery** from **sub-millisecond pre-click enforcement** under **Option A: Hybrid Rust-First Runtime**:

- **Async Geo-Vantage Discovery (Bittensor Track 1):** Validators dispatch authenticated challenges to geographically distributed residential and mobile miners across **8 canonical regions** (`APAC-ID`, `APAC-SG`, `APAC-VN`, `EU-DE`, `EU-GB`, `US-DC`, `US-EAST`, `LATAM-BR`), including home-lab nodes behind ISP CGNAT via an outbound pull relay.
- **Pre-Click Firewall & MV3 Guard (Consumer Wedge):** Verified cloaking diffs (`cloaking_delta >= 0.45` in the gateway, `>= 0.50` in miners) populate a local SQLite WAL feed (`GET /v1/check`, `POST /v1/rpc`) that blocks dangerous EVM and Solana signing calls with deterministic JSON-RPC `-32000` errors before the wallet popup ever opens.

### How Vantage Compares

| Capability | Vantage (NetUID 682) | Blockaid / Blowfish | ScamSniffer |
| :--- | :--- | :--- | :--- |
| **Catches geo-cloaked & ASN-fenced drainers** | Multi-region residential vs US-DC diff probing | Post-connect calldata simulation only | Centralized crawler + blocklist feeds |
| **Intercept timing** | Pre-click (`GET /v1/check` + `POST /v1/rpc` `-32000`) | After wallet connection / signing trigger | Domain blocklist + post-load scripts |
| **EVM + Solana RPC coverage** | Permit2, Seaport 1.6, UniversalRouter, `eth_sign`, Solana `signAllTransactions` / `signMessage` | Broad EVM + Solana simulation | EVM phishing + signature heuristics |
| **Sybil & datacenter spoofing defense** | `/24` prefix `1/k` decay, ASN/CIDR `0.25x` override, PBQC RTT bounds, PQC `ML-DSA-65` | Centralized telemetry | Centralized heuristics |
| **Open & verifiable consensus** | Bittensor v11 CRv3 + Yuma3 + optional `VantageThreatRegistry.sol` | Proprietary SaaS | Proprietary SaaS |

---

## Screen-by-Screen Tour

Every interactive surface in Vantage (`web/` Next.js 16 App Router UI and `extension/` Chrome MV3 popup) connects live to the native Rust gateway (`vantage-services` on `:8080`).

### 1. Overview & Live Probe Pipeline (`/`)

<p align="center">
  <img src="./docs/assets/readme/screen-overview.png" alt="Vantage Overview Landing Screen" width="100%" />
</p>

- **Route:** `/` (`web/src/app/page.tsx`)
- **What it shows:** The live hero workbench tracing a target origin (`Permit2 Trap`, `Seaport Trap`, `Local Canary`, or `Uniswap Clean`) through `POST /v1/scan`, comparing the `US-DC` datacenter baseline against the regional residential witness, computing the `cloaking_delta`, enforcing JSON-RPC `-32000` pre-click blocking, and displaying the `ML-DSA-65` witness attestation alongside live `Quorum Activity` and `Powered by` / `Built with` stacks.

### 2. Workbench: Cloaking Diff Inspector (`/workbench?tab=inspector`)

<p align="center">
  <img src="./docs/assets/readme/screen-workbench-inspector.png" alt="Vantage Cloaking Diff Inspector" width="100%" />
</p>

- **Route:** `/workbench?tab=inspector` (`web/src/components/CloakingInspector.tsx`)
- **What it shows:** Side-by-side differential inspection between the **Validator Baseline (US Datacenter)** (`HTTP 200`, clean decoy DOM, `0` drainer signals) and the **Residential Quorum Vantage** (`APAC-ID`, `cloaking_delta 89.54%`, `CLOAKED` verdict). Displays HTTP status, probe latency, ASN tier, page title, canonical SHA-256 DOM hash, captured HTML DOM surface, and decoded drainer selectors (`Permit2`, `setApprovalForAll`, `eth_signTypedData_v4`).

### 3. Workbench: Telemetry & 3D Signal Globe (`/workbench?tab=telemetry`)

<p align="center">
  <img src="./docs/assets/readme/screen-workbench-telemetry.png" alt="Vantage Telemetry and 3D Signal Globe" width="100%" />
</p>

- **Route:** `/workbench?tab=telemetry` (`web/src/components/TelemetryBoard.tsx`)
- **What it shows:** Live `GET /v1/telemetry` and `GET /v1/feed` operations console featuring the interactive 3D dotted **Geo-Vantage Signal Globe** across all 8 canonical regions (`US-DC`, `US-EAST`, `APAC-ID`, `APAC-SG`, `APAC-VN`, `EU-DE`, `EU-GB`, `LATAM-BR`), `/24` Sybil `1/k` decay cards, `0.25x` datacenter overrides, CRv3 cadence, per-miner `NetworkWitness` scores, and exportable JSON threat feed items.

### 4. Workbench: Yuma CRv3 Consensus Simulator (`/workbench?tab=simulator`)

<p align="center">
  <img src="./docs/assets/readme/screen-workbench-yuma.png" alt="Vantage Yuma CRv3 Simulator" width="100%" />
</p>

- **Route:** `/workbench?tab=simulator` (`web/src/components/YumaSimulatorPanel.tsx`)
- **What it shows:** Interactive live stress-tester backed by `POST /v1/simulate` on the Rust `vantage-rs` engine. Lets operators inject `/24` Sybil clones, toggle canary trap spoofing (`0.000000` slash), adjust probe latency against the `800 ms` latency floor, and verify normalized `u16` epoch weight quantization (`u16_sum: 65535`, `^1.5` sharpening, and `0.25x` datacenter tier caps).

### 5. Workbench: Pre-Click RPC Guard (`/workbench?tab=guard`)

<p align="center">
  <img src="./docs/assets/readme/screen-workbench-guard.png" alt="Vantage Pre-Click RPC Guard" width="100%" />
</p>

- **Route:** `/workbench?tab=guard` (`web/src/components/PreClickGuardShowcase.tsx`)
- **What it shows:** Interactive tester for `POST /v1/rpc` and `GET /v1/check` paired with the live **EIP-6963 Radar** (`DENY -32000` visualization). Evaluates `Permit2.permitTransferFrom`, `Seaport.fulfillBasicOrder` (`OrderComponents`/`BulkOrder`), `Canary Trap Approval`, `Solana.signAllTransactions`, and `Safe Swap (Clean Baseline)`, returning exact JSON-RPC `-32000` payloads and Chrome MV3 unpack instructions.

### 6. Architecture & Pipeline Explorer (`/architecture`)

<p align="center">
  <img src="./docs/assets/readme/screen-architecture.png" alt="Vantage Architecture Overview" width="100%" />
</p>

- **Route:** `/architecture` (`web/src/app/architecture/page.tsx`)
- **What it shows:** Interactive 5-stage `PipelineGraph` (`S1 Target URL` -> `S2 Safe Fetch` -> `S3 Regional Quorum` -> `S4 Yuma + CRv3` -> `S5 Pre-Click & Commitments`), Option A crate topology, `VantageThreatRegistry.sol` commitment schema, Model A Unit Economics, Verified-vs-Phase 4 capability matrix, and technical FAQ.

### 7. Interactive Documentation Hub (`/docs`)

<p align="center">
  <img src="./docs/assets/readme/screen-docs.png" alt="Vantage Documentation Hub" width="100%" />
</p>

- **Route:** `/docs` (`web/src/app/docs/page.tsx`)
- **What it shows:** Searchable (`Cmd/Ctrl+K`) protocol manual covering quick start, residential vs decoy probing, PBQC relativistic RTT & hybrid PQC `ML-DSA-65`, Yuma CRv3 consensus, Rust cluster & API reference, Chrome MV3 RPC guard, and benchmark/CI receipts.

### 8. Chrome MV3 Pre-Click Guard Popup (`extension/popup.html`)

<p align="center">
  <img src="./docs/assets/readme/screen-extension-popup.png" alt="Vantage Chrome MV3 Wallet Guard Popup" width="540" />
</p>

- **Surface:** `extension/popup.html` (synced with `web/public/vantage-guard-mv3.zip`)
- **What it shows:** Toolbar wallet firewall displaying live Gateway Health (`GW: vantage-rs 1ms`), active tab risk status (`RISK` / `SAFE` / `UNSCANNED`), risk score, cloaking delta, decoded signal chips (`Permit2`, `eth_sendTransaction`), `-32000` pre-sign RPC intercepts across EVM and Solana, persisted `Recent Activity`, 8-region selector, `X-API-Key` HTTPS/loopback guard, Fail-Closed toggle, and popup-only 5-minute origin override.

---

## System Architecture & Frontier Security

```mermaid
flowchart LR
    subgraph PreClick["Pre-Click Consumer Path (< 1 ms local / in-process)"]
        U["User Browser + Chrome MV3 Guard<br/>(MAIN inpage.js + ISOLATED content.js)"] -->|GET /v1/check & POST /v1/rpc| GW["Rust Axum Gateway<br/>(vantage-services + rusqlite WAL)"]
        GW -->|"-32000 Block or SAFE_PASS"| U
    end

    subgraph AsyncDiscovery["Async Geo-Vantage Discovery Path (5 to 12 s)"]
        VAL["Validator Loop<br/>(vantage-validator + Bittensor v11 CRv3)"] -->|"sr25519 / HMAC Challenge"| RELAY["CGNAT Outbound Pull Relay<br/>(/relay/enqueue, /pull, /submit)"]
        VAL -->|"Direct HTTPS Probe"| MINERS["8 Regional Miners<br/>(APAC / EU / US / LATAM)"]
        RELAY -->|"Zero-Port Pull"| MINERS
        MINERS -->|"Tier-1 HTTP + UID 10001 Playwright EIP-6963"| TARGET["Target dApp Origin"]
        MINERS -->|"PQC ML-DSA-65 + PBQC-RTT + Blinded Nullifier"| VAL
        VAL -->|"Hard Gate + /24 Sybil 1/k + Yuma3 CRv3"| CHAIN["Bittensor NetUID 682<br/>(Finney Testnet)"]
        VAL -->|"Keccak-256 Commitments"| GW
        GW -.->|"Optional O(1) Audit Anchor"| REG["VantageThreatRegistry.sol"]
    end
```

### Core Technical Layers

1. **Native Rust Hot Path (`rust/crates/vantage-core`, `vantage-services`, `vantage-cli`):**
   - Built on `tokio 1.54.1`, `axum 0.8.9`, `reqwest 0.12.28` + `rustls`, `rusqlite 0.43.0` (`bundled`), `tiny-keccak 2.0.2`, `ed25519-dalek`, `fips204`, and `subtle 2.6.1`.
   - Executes sub-millisecond local/in-process `/v1/check` and `/v1/rpc` pre-click wallet firewalling, parallel anti-SSRF probing with DNS pre-resolution and IP pinning (manual redirect checks up to 5 hops, 2 MiB cap), `BEGIN IMMEDIATE` SQLite WAL persistence, prose-safe static drainer parsing, Keccak-256 commitment hashing matching `VantageThreatRegistry.sol`, and deterministic Hard Gate + `/24` Sybil + Yuma weight quantization (`u16_sum == 65535`).
   - Includes the authenticated **CGNAT Outbound Pull Relay** (`POST /relay/enqueue`, `POST /relay/pull`, `POST /relay/submit` in `rust/crates/vantage-services/src/relay.rs` + Python `RelayPullWorker` in `subnet/relay.py`) so residential nodes behind ISP CGNAT participate with zero open inbound TCP ports.
2. **Frontier Cryptography & Relativistic Physics (`vantage-core`, `vantage-services`, `egress_witness_server.py`):**
   - **Hybrid Post-Quantum Attestations (`pqc.rs`):** Combines `Ed25519` with pure-Rust **NIST FIPS 204 ML-DSA-65** (`fips204` crate, `CTX_WITNESS_V1` / `CTX_EVIDENCE_V1`; `vantage bench` measures `1,645.64 us` / `607.67 ops/s` full sign+verify).
   - **PBQC Relativistic RTT Bounding (`geo_rtt.rs`):** Enforces fiber physics (`c_fiber = 200 km/ms`, `1.35` meander factor, `45 ms` residential jitter budget) across 2-step `POST /rtt-challenge/init` + `POST /rtt-challenge/complete` challenges, gating validator `geo_score` below `0.70` on superluminal or proxy-relay anomalies.
   - **zkTLS-Ready Witness & Blinded Epoch Nullifiers:** TLS peer-certificate SHA-256 witness binding and epoch-scoped `blinded_prefix_nullifier` (`HMAC-SHA256(prefix_cidr|epoch_id)`) are wired and parity-tested across Rust and Python; the 4-leaf `TranscriptCommitment` Merkle tree is unit-tested in `vantage-core` and scheduled for Phase 4 runtime wire-up.
3. **Thin Python Bittensor v11 Bridge & Hardened Browser Sandbox (`subnet/`, `deploy/`, `simulator/`):**
   - Integrates directly with official `bittensor==11.3.8` (`bt.Wallet`, `bt.Subtensor`, `bt.ServeAxon`, `bt.metagraph.fetch`, `bt.set_weights` with Commit-Reveal v3 via `bittensor-drand`), `CallerGuard` fail-closed sr25519 request authentication (`60s` clock skew, nonce replay defense, per-caller rate limits), and `subnet/asn_verifier.py` datacenter ASN/CIDR `0.25x` overrides.
   - Isolated Playwright Chromium `BrowserPool` (`max_concurrency = 4`, automatic recycle after `32` contexts) injects a read-only zero-key EIP-6963/EIP-1193 sentinel and Solana stub inside a non-root **UID `10001`** Docker container with `18` `iptables` + `16` `ip6tables` `OUTPUT` firewall lines blocking metadata and RFC1918 egress.
4. **Chrome MV3 Extension & Optional EVM Registry (`extension/`, `contracts/`, `web/`):**
   - `extension/` intercepts EVM (`eth_sendTransaction`, `eth_signTypedData_v4`, `eth_sign`, `personal_sign`, `wallet_sendCalls`, `wallet_requestPermissions`, `wallet_addEthereumChain`, `wallet_watchAsset`) and Solana (`signTransaction`, `signAllTransactions`, `signAndSendTransaction`, `signMessage`) across `EIP-6963`, `window.ethereum`, Phantom, Rabby, OKX, Coinbase, and Solflare via `MessageChannel` + `bridgeSecret`-verified `postMessage`.
   - `contracts/src/VantageThreatRegistry.sol` is deployed live on **Subtensor EVM Testnet (`Chain ID 945`, `https://test.chain.opentensor.ai`)** at `0x44B01f2A29Ad7a0c7396686bBD56aB25c3346C42` (deploy tx `0x429acecff3e434f04052891735445d948cdcfd7518ebb5f337c477ca6c2f0c58`, block `8616296`; `anchorReport` tx `0x260c98375b2be5307445af68dec9b6c6d3b6b9f62b3452a3694fd63ba4757c65`, block `8616299`; verified via `cast call isDomainFlagged` and `EvmRegistryClient` in [`artifacts/phase3/evm_registry_proof.json`](artifacts/phase3/evm_registry_proof.json)) while Bittensor Subtensor remains the sole source of consensus truth.

---

## Quick Start

### Prerequisites

- **Rust** (`cargo >= 1.85` / tested on `1.100.1`), **Python** (`>= 3.11`), **Node.js** (`>= 20`) + **pnpm** (`>= 10`), and optionally **Docker** + **Foundry** (`forge`).

### 1. Single-Binary Rust Cluster & Benchmark (`rust/`)

```bash
# Run Rust workspace unit & integration tests (97/97)
cargo test --manifest-path rust/Cargo.toml --workspace

# Launch the full local cluster (canary :8090, 5 miners :8091..8095, validator loop, gateway :8080, web :3000)
cargo run --manifest-path rust/Cargo.toml -p vantage-cli -- cluster
# Or using the compiled release binary:
vantage cluster

# Run deterministic 2,000-iteration Rust hot-path benchmark
cargo run --release --manifest-path rust/Cargo.toml -p vantage-cli -- bench
```

### 2. Next.js 16 Web Dashboard (`web/`)

```bash
pnpm --dir web install --frozen-lockfile
pnpm --dir web dev
# Open http://127.0.0.1:3000 (or /workbench, /architecture, /docs)
```

For production/Vercel deployments, set the Root Directory to `web` (`web/vercel.json` included) and configure server-only `VANTAGE_GATEWAY_URL=https://<your-gateway-host>` (with optional `VANTAGE_API_KEY`); all browser requests proxy safely through `/api/gateway/[...path]`.

### 3. Python Bittensor v11 Bridge & Test Suite (`pytest`)

```bash
pip install -e ".[dev]"
pip install -e ".[browser]"
playwright install chromium
pip install "bittensor==11.3.8"

pytest -v
```

### 4. Isolated Docker Sandbox, VPS & Chrome MV3 Extension

- **Isolated UID `10001` Browser Sandbox (`deploy/`):**
  ```bash
  docker compose -f deploy/docker-compose.browser-sandbox.yml up --build -d
  ```
- **VPS Rust Gateway + Caddy TLS (`deploy/vps/`):**
  Provision Ubuntu 24.04 and run `deploy/vps/bootstrap-ubuntu.sh --mode gateway` (`deploy/vps/docker-compose.gateway.yml` + `Caddyfile`).
- **Regional Egress Witnesses (`deploy/egress-witness/`):**
  Deploy across 2 to 3 physically separate hosts (`deploy/vps/bootstrap-ubuntu.sh --mode witness --region APAC-SG ...` or `docker compose -f deploy/egress-witness/docker-compose.yml up -d --build`) and verify via `python -m scripts.ops.verify_multi_region_egress`.
- **Chrome MV3 Extension (`extension/`):**
  Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select `extension/` (or unzip [`web/public/vantage-guard-mv3.zip`](web/public/vantage-guard-mv3.zip)). Confirm the green `GW` health pill for `http://127.0.0.1:8080`, optionally add an `X-API-Key` (HTTPS or loopback only), and pick any of the 8 canonical regions.

---

## API & CLI Reference

### Gateway HTTP Endpoints (`vantage-services` & `api/server.py`)

| Method & Path | Purpose | Latency / Contract |
| :--- | :--- | :--- |
| `GET /health` | Gateway readiness, engine (`vantage-rs`), and SQLite WAL status | `< 1 ms` |
| `GET /v1/check?url=...&region=...` | Zero-credit cached origin lookup + punycode homograph check | Sub-ms local/in-process |
| `POST /v1/rpc` | Pre-click EVM & Solana RPC firewall (`-32000` JSON-RPC block on traps) | Sub-ms local/in-process |
| `POST /v1/scan` | Multi-region differential probe (`US-DC` baseline vs residential quorum) | `5 to 12 s` async / `< 2 ms` local canary |
| `GET /v1/feed` | Verified cloaked threat feed synced from SQLite WAL (`BEGIN IMMEDIATE`) | `< 2 ms` |
| `GET /v1/telemetry` | Live miner quorum, `/24` Sybil factors, EMA, and `epoch` telemetry | `< 2 ms` |
| `POST /v1/simulate` | Live Yuma + CRv3 weight & Sybil adversary simulator (`u16_sum == 65535`) | `< 1 ms` |
| `GET /v1/economics` | Model A unit-economics & metering status (`live_billing_enabled: false`) | `< 1 ms` |

### `vantage` Single-Binary CLI (`rust/crates/vantage-cli`)

| Command | Role |
| :--- | :--- |
| `vantage cluster` | Orchestrates canary (`:8090`), 5 regional miners (`:8091..8095`), validator consensus, gateway (`:8080`), and web UI (`:3000`) |
| `vantage relay` | Authenticated CGNAT outbound pull-worker broker with `--miner-uid-bindings` |
| `vantage miner --relay-url <url>` | Residential miner operating behind CGNAT with zero open inbound TCP ports |
| `vantage validator --caller-seed <hex>` | Validator probing `uid\|hotkey@url` targets or `--relay-url` with Ed25519 / sr25519 auth |
| `vantage bench` | Runs 2,000-iteration deterministic Rust hot-path & hybrid PQC benchmarks |

---

## Monorepo Layout

```text
vantage-subnet/
├── rust/                # Option A Rust-first engine (crates/vantage-core, vantage-services, vantage-cli)
├── subnet/              # Thin Python Bittensor v11 CRv3 bridge, ASN verifier, CallerGuard, probers, detector
├── simulator/           # Multi-validator Yuma + CRv3 consensus & adversarial Hard Gate simulator
├── api/                 # FastAPI reference gateway & Model A economics contract (SQLite WAL)
├── web/                 # Next.js 16 App Router UI (/, /workbench, /architecture, /docs) & DESIGN.md
├── extension/           # Chrome MV3 Pre-Click Guard (MAIN/ISOLATED content scripts, background SW, popup)
├── contracts/           # Optional VantageThreatRegistry.sol + self-contained Foundry tests
├── deploy/              # Hardened UID 10001 browser sandbox, multi-region egress witness, VPS + Caddy kit
├── scripts/             # benchmarks/, ops/ (testnet_ops, checkpoint2_readiness, proofs), and servers/
├── tests/               # core/, gateway/, security/, and e2e/ test suites
├── docs/                # Architecture, incentive design, economics, demo script, screenshots & Checkpoint #2 PDF
│   └── submission/      # Checkpoint #1/#2 dossiers, compliance, pitch deck, GTM & roadmap
├── .github/workflows/   # 6-job CI matrix (rust, python, bittensor-v11, browser-prober, web, foundry)
├── SECURITY.md          # Defensive probing AUP, Rust/Python anti-SSRF rules & advisory disclaimer
├── .env.example         # Documented env vars for local, VPS, witness, testnet, and Vercel
└── pyproject.toml       # Python package & pytest configuration
```

---

## Verification & Benchmarks

### 6-Job GitHub Actions CI Matrix (`443` Total Automated Tests)

| CI Job | Scope & Commands | Verified Count |
| :--- | :--- | :--- |
| **`rust`** | `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test --workspace` (`41` core + `55` services + `1` cli), `vantage bench`, `tests/core/test_rust_parity.py` (`0` skips) | `97` Cargo + `11` Parity |
| **`python`** | `pytest -v --ignore=tests/core/test_rust_parity.py` (`300` collected; `2` `bittensor-v11` + `browser-prober` tests run zero-skip in dedicated jobs; `311` unique Python tests total incl. parity), zero em-dash & drift guards | `311` Unique Python |
| **`bittensor-v11`** | `test_detector_and_chain.py -k bittensor` (`2`) + `test_wave7_protocol_and_yuma.py` (`34`) on `bittensor==11.3.7` / `11.3.8` (`0` skips enforced) | `36` Passed (`0` skips) |
| **`browser-prober`** | `test_browser_prober.py` (`16`) + live Chrome MV3 Chromium E2E `test_extension_e2e.py` (`1`) on Playwright `1.65.3` (`0` skips enforced) | `17` Passed (`0` skips) |
| **`web`** | `pnpm --dir web install --frozen-lockfile`, `pnpm test`, `tsc --noEmit`, `next build` | `4/4` Passed |
| **`foundry`** | `forge build && forge test -vv --gas-report` (`30` unit/fuzz + `1` invariant) | `31/31` Passed |

### Empirical Benchmarks & Receipts

- **Rust Release Hot Path (`vantage bench`, 2,000 iterations, Linux CI commit `3069bbb` / run `47533770650`):** `drainer_analyze_html` `30.68 us` (`32,592.25 ops/s`), `registry_compute_report_id` `2.37 us` (`421,775.42 ops/s`), `reward_yuma_consensus_4epoch` `95.86 us` (`10,431.64 ops/s`), `pqc_hybrid_sign_verify` `1,645.64 us` (`607.67 ops/s`). Local Windows release baseline: `51.58 us` / `3.65 us` / `204.85 us`.
- **Playwright `BrowserPool` ([`artifacts/phase3/browser_pool_benchmark.json`](artifacts/phase3/browser_pool_benchmark.json)):** `2.38x` throughput (`6.81` vs `2.87 probes/s`), `3.73x` lower p50 latency (`360.94 ms` vs `1,346.45 ms`), `53.5%` lower peak RAM (`607.23 MB` vs `1,305.32 MB`), `0` context leaks, `100%` accuracy across 24 concurrent probes.
- **Live Top-20 DeFi + Held-Out Wild Drainer Corpus ([`artifacts/phase3/wild_corpus_benchmark.json`](artifacts/phase3/wild_corpus_benchmark.json)):** `20/20` Top-20 DeFi HTTP 200 fetches (`0` WAF blocks, `110` external JS bundles, `240.40 ms` p50 / `2,609.96 ms` p95 parse, **`0/20` (`0.0%`) live DeFi false positives**, `9/20` raw Web3 signal sites before multi-region diff-cloaking), paired with `20/20` (`100%`) held-out wild drainer recall, `0/10` benign FP, and `F1 = 1.0` (plus `73`-case DeFi/drainer benchmark `F1 = 1.0`).

---

## Honest Phase 3 / Phase 4 Deployment Status (`2/4` Verified, `2/4` Pending External)

Tracked via `scripts/ops/checkpoint2_readiness.py` (`VERIFIED_LOCAL: VERIFIED`, `PHASE3_EXTERNAL: 2/4 verified, 2 pending, 0 failed`):

1. **Gate 1 - Live Docker Sandbox Runtime (`VERIFIED`, Dec 7, 2026 `19:32 UTC`):** Non-root `UID 10001`, `18` `iptables` + `16` `ip6tables` `OUTPUT` lines (`17` IPv4 + `15` IPv6 active rules blocking metadata, RFC1918, NAT64, Teredo, 6to4, ULA, and UDP/DNS), and hardened Profile B EIP-6963 sentinel (`0xf729269Db8F6A2D16C954E07F574C7C04c2cC24B`, zero keys) verified in [`artifacts/phase3/docker_sandbox_proof.json`](artifacts/phase3/docker_sandbox_proof.json).
2. **Gate 2 - Live Bittensor Finney Testnet `NetUID 682` (`VERIFIED`):** Registered `NetUID 682` (`Vantage`) on `wss://test.finney.opentensor.ai:443` (`block 8606585` / `8606585-0006`), on-chain identity (`8606593-0005`), enabled CRv3 + Yuma3 (`8606594-0007`), scaled to **`6` active neurons (`4` distinct coldkeys, `6` distinct hotkeys; `UID 0` & `UID 1` both holding `validator_permit: true` after `0.40 tTAO` Validator #2 stake `8616238-0006`)**, and finalized **dual-validator differentiated CRv3 commits** over `UID 2, 3, 4` (with adversary `UID 5 = 0.0`): Validator #1 `UID 0` (`8616375-0006`, `block 8616375`, `reveal_round: 34646471`) and Validator #2 `UID 1` (`8616333-0008`, `block 8616333`, `reveal_round: 34645029`), archived in [`artifacts/phase3/testnet_proof.json`](artifacts/phase3/testnet_proof.json), alongside live `VantageThreatRegistry.sol` deployment on **Subtensor EVM Testnet (`Chain ID 945`)** at `0x44B01f2A29Ad7a0c7396686bBD56aB25c3346C42` ([`artifacts/phase3/evm_registry_proof.json`](artifacts/phase3/evm_registry_proof.json)).
3. **Gate 3 - 2-3 Physically Separate Geographic Egress Hosts (`PENDING_EXTERNAL`):** Provisioning 2 to 3 physically distinct VPS/residential hosts running `scripts/servers/egress_witness_server.py` and regional miners (`egress_verified = true`, `multi_region_independent = true`).
4. **Gate 4 - Public Web Dashboard & Gateway URL (`PENDING_EXTERNAL`):** Hosting `web/` and the Rust gateway over public HTTPS and validating with `--dashboard-url https://...`.

*Roadmap primitives scheduled for Phase 4:* 4-leaf `TranscriptCommitment` runtime wire-up (currently unit-tested in `vantage-core`), selective MPC-TLSNotary (`tlsn`) dispute escalation, zkVM STARK / Noir `/24` proofs, permissionless `VantageThreatRegistryV2.sol`, and live Stripe/x402 commercial billing (`live_billing_enabled: false`).

---

## Documentation Index

- [Architecture](docs/architecture.md) : Option A Rust-first hybrid runtime, crate topology, Playwright EIP-6963 sandbox & Bittensor v11 CRv3 bridge
- [Incentive Design](docs/incentive-design.md) : Hard Gate, 5-factor `score_response`, `1.0x`/`0.25x` multipliers, prefix-level `/24` Sybil decay, Yuma CRv3 & Threat Model
- [Economics & Tokenomics](docs/economics.md) : Reconciled Model A (`$2,250 MRR` / `750,000` scans BEP) unit economics and dTAO assumptions
- [Checkpoint #2 Working Prototype Dossier](docs/submission/proposal-checkpoint-2.md) : Comprehensive Track 1 prototype dossier (`tUCKuQgw`, due Dec 22, 2026 23:59 UTC+8 / 22:59 WIB) & [PDF Edition](docs/Vantage_Checkpoint_2_Prototype.pdf)
- [Checkpoint #2 Demo Script](docs/checkpoint2-demo-script.md) : 2m 45s shot-by-shot recording script & live verification commands
- [Extension Guide (`extension/README.md`)](extension/README.md) : Chrome MV3 wallet guard architecture & unpacked install instructions
- [Security & AUP](SECURITY.md) & [Compliance & Disclosures](docs/submission/compliance-and-disclosures.md) : Read-only probing, Rust/Python anti-SSRF, telemetry provenance & licensing
- [Design System (`web/DESIGN.md`)](web/DESIGN.md) & [VPS Runbook](deploy/vps/README.md) : Visual tokens and multi-region VPS + Vercel deployment runbook
- **Hackathon Submission Archive (`docs/submission/`):** [Checkpoint #1 Proposal](docs/submission/proposal-checkpoint-1.md) ([PDF Edition](docs/submission/Vantage_Checkpoint_1_Proposal.pdf)), [Pitch Deck](docs/submission/pitch-deck.md), [GTM Strategy](docs/submission/gtm-pitch.md), [Roadmap](docs/submission/roadmap.md), [User Flows](docs/submission/user-flows.md), [Submission Checklist](docs/submission/submission-checklist.md), [Submission Answers](docs/submission/submission-answers.md)

---

## Pre-Existing vs. Hackathon Code Disclosure

In accordance with the **2026 Bittensor Global Hackathon (HackQuest) Submission Rules**:

- **100% Net-New Hackathon Codebase:** All application source code in this repository (`rust/`, `subnet/`, `simulator/`, `api/`, `web/`, `extension/`, `contracts/`, `deploy/`, `scripts/`, `tests/`, and `docs/`) is **100% net-new codebase authored during the 2026 Bittensor Global Hackathon** (starting Nov 27, 2026 00:00 UTC+8) specifically for Track 1 (Build a Subnet). Zero pre-existing proprietary templates, legacy subnet forks, or recycled codebases were imported.
- **Standard Open-Source Libraries & Toolchains Only:** External dependencies consist exclusively of standard public open-source packages pinned via `rust/Cargo.lock`, `requirements.lock`, and `web/pnpm-lock.yaml`:
  - **Rust crates:** `tokio`, `axum`, `tower-http`, `reqwest` + `rustls`, `rusqlite` (`bundled`), `serde` / `serde_json`, `clap`, `hmac`, `sha2`, `tiny-keccak`, `ed25519-dalek`, `fips204` (NIST FIPS 204 ML-DSA-65), `subtle`, `ipnet`, `idna`, `regex`, `chrono`, `uuid`, `tracing`.
  - **Python packages:** `bittensor==11.3.8` (`bittensor-drand`), `fastapi`, `uvicorn`, `pydantic`, `httpx`, `playwright==1.65.3`, `pytest`.
  - **Web & Smart Contract toolchains:** `next` (Next.js 16), `react` (React 19), `tailwindcss`, `lucide-react`, `recharts`, `three` / `cobe`, Foundry (`forge`), and standard Solidity `0.8.x`.
- **License:** Released under the MIT License ([`LICENSE`](LICENSE)).
