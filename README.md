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
  <img src="https://img.shields.io/badge/Engine-Hybrid%20Rust--First%203--Tier-18181B?style=flat-square" alt="Hybrid Rust-First 3-Tier Runtime" />
  <img src="https://img.shields.io/badge/CI%20Tests-624%20Passing%20(6%20Jobs)-16A34A?style=flat-square" alt="624 CI Tests" />
  <img src="https://img.shields.io/badge/Foundry-77%2F77%20v3%20Merkle-0EA5E9?style=flat-square" alt="Foundry 77/77" />
  <img src="https://img.shields.io/badge/Witness-vantage--tlsn%20(2PC--TLS)%20%2B%20PBQC%20RTT-2563EB?style=flat-square" alt="vantage-tlsn 2PC-TLS + PBQC RTT" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-6B7280?style=flat-square" alt="MIT License" /></a>
</p>

<p align="center">
  <a href="#measured-benchmarks--verification-overview">Benchmarks</a> ·
  <a href="#why-vantage">Why Vantage</a> ·
  <a href="#screen-by-screen-tour">Screen Tour</a> ·
  <a href="#system-architecture--frontier-security">Architecture</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#monorepo-layout--track-1-master-repo-mapping">Layout</a> ·
  <a href="#live-testnet-netuid-682-identities--phase-34-status">NetUID 682</a> ·
  <a href="#documentation-index">Docs</a>
</p>

---

## Measured Benchmarks & Verification Overview

Every timing and test count below is measured directly on the merged codebase via `python scripts/benchmarks/bench_frontier_runtime.py`, `cargo test`, `forge test`, `pytest`, and `pnpm --dir web test`:

| Runtime Component | Engine / Scope | Measured Avg Latency | Throughput / Verification |
| :--- | :--- | :--- | :--- |
| **Payload Parse Hot Path** | Rust release (`vantage bench`, 2,000 iters) | `1.80 us` | `554,415.92 ops/s` |
| **Registry Report ID (Keccak-256)** | Rust release (`vantage bench`, 2,000 iters) | `2.30 us` | `435,634.94 ops/s` |
| **Tier-0 revm execution on a live fork** | `revm 43` via `vantage simulate` (`vantage-sim`), Ethereum mainnet, 6 wallet transactions x 3 runs | warm `30 us` median / cold `503 ms` median (2 RPC requests) | 6/6 verdicts as expected, 6/6 identical to the node's own `eth_call` ([`tier0_revm_mainnet_fork.json`](artifacts/phase3/tier0_revm_mainnet_fork.json)) |
| **Tier-0 calldata pre-filter** | Rust release (`tier0_sim.rs`, static decoder, 2,000 iters) | `3.19 us` | `313,194.90 ops/s` (`Permit2`, `ERC-20`, `Seaport`, address poisoning; no execution) |
| **Tier-0 Solana execution on a live fork** | `LiteSVM 0.18` via `vantage-svm`, mainnet USDC holder, real `p-token` program, 7 wallet transactions | warm `7.9 ms` median (incl. VM boot) / cold `194 ms` median (1 RPC request) | 7/7 verdicts as expected, 6/6 identical to the node's own `simulateTransaction` ([`tier0_solana_litesvm_mainnet_fork.json`](artifacts/phase3/tier0_solana_litesvm_mainnet_fork.json)) |
| **Tier-0 Solana instruction pre-filter** | Rust release (`tier0_sim.rs`, static decoder, 2,000 iters) | `3.20 us` | `312,509.77 ops/s` (`SetAuthority`, binary SPL drain; no execution) |
| **Tier-1 QuickJS sandbox** | QuickJS via `rquickjs 0.15` (`vantage-jsbox`), 2 MiB limit, zero-key EIP-6963 honey wallet | `1.7 ms` p50 inline scripts / `19 ms` p50 with full bundles | F1 `1.000` on 28 functional kits vs `0.778` for the static parser; `0` FP on live top-20 DeFi ([`tier1_quickjs_benchmark.json`](artifacts/phase3/tier1_quickjs_benchmark.json)) |
| **Tier-1 ML origin classifier** | ONNX logistic regression over hashed host n-grams, run in Rust with `tract-onnx 0.23` (`vantage-ml`) | `347.7 us` per host | Held-out (121,646 MetaMask-blacklist phishing vs 125,423 Tranco + DefiLlama hosts): AUC `0.967`, precision `0.9708`, recall `0.8231`; false positives `5.1%` on DeFi hosts, `12.5%` on crypto-keyword hosts, `3/20` live DeFi frontends. Risk signal only, never a block reason ([`tier1_domain_classifier.json`](artifacts/phase3/tier1_domain_classifier.json)) |
| **Tier-1 static lexer pre-filter** | Rust release (`tier1_sandbox.rs`, 2,000 iters) | `4.54 us` | `220,337.12 ops/s` (no execution) |
| **Static HTML Drainer Analysis** | Rust release (`drainer.rs`, 2,000 iters) | `37.97 us` | `26,338.49 ops/s` |
| **4-Epoch Yuma + CRv3 Consensus** | Rust release (`consensus.rs`, 2,000 iters) | `110.28 us` | `9,067.86 ops/s` (`u16_sum == 65535`) |
| **Tier-2 TLSNotary witness (MPC-TLS)** | `tlsn v0.1.0-beta.1` via `vantage-tlsn` (`rust/tlsn-witness`), notary and prover as separate processes, real public HTTPS servers | `1.3 s` median notarization (16 KiB limit), `18.8 s` at 160 KiB; `2 ms` verify | 7/8 servers notarized and verified (Subtensor chain 945 RPC, Ethereum and Solana RPC, Coinbase, Uniswap, Lido, Aave); flipped byte and untrusted notary rejected, also through the gateway's `/v1/witness/tlsn/verify` ([`tier2_tlsnotary_witness.json`](artifacts/phase3/tier2_tlsnotary_witness.json)) |
| **zkTLS + PBQC RTT Verification** | Rust release (`zktls.rs`, 12,023 B `< 32 KB`, `<= 25 ms` RTT) | `235.79 us` | `4,241.10 ops/s` (`200 km/ms` fiber bound) |
| **Hybrid PQC (`Ed25519 + ML-DSA-65`)** | Rust release (`pqc.rs`, 200 iters) | `730.16 us` | `1,369.56 ops/s` (NIST FIPS 204 inter-node signing) |
| **Python Tier-0 EVM Sim & MCP RPC** | Python (`api/tier0_guard.py`, `api/mcp_server.py`, 1,000 iters) | `366.74 us` / `383.26 us` | JSON-RPC 2.0 `vantage_verify_tx` & Merkle proof tools |
| **Python zkTLS + PBQC Verify** | Python (`subnet/zktls_bridge.py`, 1,401 B `< 32 KB`, 100 iters) | `3,785.21 us` | Full Ed25519 notary + Merkle redaction + RTT check |
| **Automated Test Suite (6 CI Jobs)** | Cargo `160` + Parity `11` + Python `360` + Foundry `77` + Web `16` | **624 Unique Tests** | `0` failures, `0` em-dashes across tracked files |

### 1-Command Local Verification Suite (For Judges)

Reproduce every Rust, Solidity, Python, Web, MCP, and benchmark receipt locally via the root [`Makefile`](Makefile) or direct commands:

```bash
git clone https://github.com/wakhidpangestu/vantage-subnet.git && cd vantage-subnet
make install && make test && make e2e
make test-foundry   # optional: runs 77/77 Foundry tests when forge is installed
```

Or run the full verification sequence explicitly:

```bash
# Linux / macOS (or run line-by-line in PowerShell)
cargo test --manifest-path rust/Cargo.toml --workspace --all-targets && \
cargo build --manifest-path rust/Cargo.toml --release --workspace && \
(cd contracts && forge test -vv) && \
pytest -v && \
python scripts/benchmarks/bench_frontier_runtime.py && \
echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | python -m api.mcp_server && \
pnpm --dir web test && pnpm --dir web build
```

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

Every interactive surface in Vantage (`web/` Next.js 16 App Router UI and `clients/extension/` Chrome MV3 popup) connects live to the native Rust gateway (`vantage-services` on `:8080`).

### 1. Overview & Live Probe Pipeline (`/`)

<p align="center">
  <img src="./docs/assets/readme/screen-overview.png" alt="Vantage Overview Landing Screen" width="100%" />
</p>

- **Route:** `/` (`web/src/app/page.tsx`)
- **What it shows:** The live hero workbench tracing a target origin (`Permit2 Trap`, `Seaport Trap`, `ERC-20 Approval`, `Solana Drain`, or `Uniswap Clean`) through `POST /v1/scan`, comparing the `US-DC` datacenter baseline against the regional residential witness, computing the `cloaking_delta`, enforcing JSON-RPC `-32000` pre-click blocking, and displaying the `vantage-tlsn (2PC-TLS) + PBQC RTT` witness attestation alongside live `Quorum Activity` and `Powered by` (including Solana) / `Built with` stacks.

### 2. Workbench: Cloaking Diff Inspector (`/workbench?tab=inspector`)

<p align="center">
  <img src="./docs/assets/readme/screen-workbench-inspector.png" alt="Vantage Cloaking Diff Inspector" width="100%" />
</p>

- **Route:** `/workbench?tab=inspector` (`web/src/components/CloakingInspector.tsx`)
- **What it shows:** Defaults to the `Permit2 Geo-Cloak` incident with 5 interactive presets (including `ERC20.transfer` approval drain) and side-by-side differential inspection between the **Validator Baseline (US Datacenter)** (`HTTP 200`, clean decoy DOM, `0` drainer signals) and the **Residential Quorum Vantage** (`APAC-ID`, `cloaking_delta 89.54%`, `CLOAKED` verdict). Displays HTTP status, probe latency, ASN tier, page title, canonical SHA-256 DOM hash, captured HTML DOM surface, and decoded drainer selectors (`Permit2`, `setApprovalForAll`, `ERC20.transfer`, `eth_signTypedData_v4`).

### 3. Workbench: Telemetry, 3D Signal Globe & v3 Merkle Explorer (`/workbench?tab=telemetry`)

<p align="center">
  <img src="./docs/assets/readme/screen-workbench-telemetry.png" alt="Vantage Telemetry and 3D Signal Globe" width="100%" />
</p>

- **Route:** `/workbench?tab=telemetry` (`web/src/components/TelemetryBoard.tsx`, `web/src/components/MerkleRegistryExplorer.tsx`)
- **What it shows:** Live `GET /v1/telemetry`, `GET /v1/feed`, and `/api/subnet-status` (live Finney NetUID 682 + Subtensor EVM Chain 945 v3 fallback) console featuring the interactive 3D dotted **Geo-Vantage Signal Globe** across all 8 canonical regions (`US-DC`, `US-EAST`, `APAC-ID`, `APAC-SG`, `APAC-VN`, `EU-DE`, `EU-GB`, `LATAM-BR`), `/24` Sybil `1/k` decay cards, `0.25x` datacenter overrides, CRv3 cadence, per-miner `NetworkWitness` scores, and the **OpenZeppelin `StandardMerkleTree` v3 Registry Explorer** (`0x29dD...944F`, `77/77` Foundry tests).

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
- **What it shows:** Interactive tester for `POST /v1/rpc` and `GET /v1/check` paired with the live **EIP-6963 Radar** (`DENY -32000` visualization), **State-Diff** preview, and `Test With My Wallet (EIP-6963)` flow. Evaluates `Permit2.permitTransferFrom`, `Seaport.fulfillBasicOrder` (`OrderComponents`/`BulkOrder`), `ERC-20 Approval` (`ERC20.transfer` / unlimited `approve`), `Canary Trap Approval`, `Solana.signAllTransactions`, and `Safe Swap (Clean Baseline)`, returning exact JSON-RPC `-32000` payloads and Chrome MV3 unpack instructions.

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

### 8. Chrome MV3 Pre-Click Guard Popup (`clients/extension/popup.html`)

<p align="center">
  <img src="./docs/assets/readme/screen-extension-popup.png" alt="Vantage Chrome MV3 Wallet Guard Popup" width="540" />
</p>

- **Surface:** `clients/extension/popup.html` (synced with `web/public/vantage-guard-mv3.zip`)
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

### Core 4-Module Architecture

1. **Native Rust 3-Tier Runtime & Frontier Crypto (`rust/crates/vantage-core`, `vantage-services`, `vantage-cli`):**
   - **3-Tier Pre-Click & Discovery Engine:** Tier 0 executes the pending transaction in **revm 43** on a lazily forked chain (`vantage-sim`: `eth_createAccessList` prefetch, asset impact decoded from the contracts' own `Transfer` / `Approval` / `ApprovalForAll` / Permit2 events; used by the Rust gateway's `/v1/guard` when `VANTAGE_SIMULATION_RPC_URL` is set), behind the `tier0_sim.rs` calldata pre-filter (`3.19 us`). Tier 1 runs the page's scripts in **QuickJS** under a 2 MiB limit against a zero-key EIP-6963 honey wallet (`vantage-jsbox`, run by every Rust miner probe) behind the `tier1_sandbox.rs` lexer pre-filter. Solana transactions are executed in **LiteSVM** with the real SPL Token / p-token, Token-2022 and ATA programs over accounts forked from an RPC (`vantage-svm`; used by `/v1/guard` for `solana_sign*` requests when `VANTAGE_SOLANA_SIMULATION_RPC_URL` is set). The QuickJS honey wallet serializes the transactions a page asks it to sign, so Tier 1 hands them straight to Tier 0. A local ONNX classifier (`vantage-ml`, tract) scores the requesting origin in every guard response (`origin_ml`); it is reported as a risk signal, not used to block, because a lexical model cannot tell a brand's real domain from its imitations. In parallel, `vantage-services` executes anti-SSRF probing with DNS pre-resolution, IP pinning (manual redirects up to 5 hops, 2 MiB cap), and `BEGIN IMMEDIATE` SQLite WAL persistence.
   - **Physics-Bound zkTLS + PBQC RTT & Inter-Node PQC:** `zktls.rs` verifies redacted TLS presentations strictly bounded to `< 32 KB` (`235.79 us` on `12,023 B`) paired with `geo_rtt.rs` PBQC relativistic RTT physics (`<= 25 ms` / `c_fiber = 200 km/ms`, `1.35` meander factor) and `pqc.rs` hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65` inter-node signing (`730.16 us`).
     *Scope note:* real MPC-TLS witnesses are part of the miner and validator protocol. With `VANTAGE_TLSN_BIN` and `VANTAGE_TLSN_NOTARY_ADDR` set, a Rust miner notarizes every https target with the validator's TLSNotary notary (`rust/tlsn-witness`, `tlsn` v0.1.0-beta.1, TLS 1.2 servers only), with the challenge nonce in a revealed `X-Vantage-Nonce` request header, and signs the presentation into `result.tlsn_witness`. A validator with `VANTAGE_TLSN_NOTARY_KEYS`, Rust or Python, verifies it, checks notary key, host, path, nonce and a 10-minute freshness window (`vantage_core::tlsn_witness` and `subnet/tlsn_witness.py`, pinned to the same 20 vectors in `tests/fixtures/tlsn_witness_vectors.json`), and scores Q_evid 1.0 for a matching witness, 0.5 for none, and fails the response for a forged or mismatched one ([`tier2_tlsnotary_protocol_e2e.json`](artifacts/phase3/tier2_tlsnotary_protocol_e2e.json)). The Python miner does not produce witnesses yet, the older notary-signed zkTLS artifact remains for http targets, and neither is a zero-knowledge proof. The gateway also verifies presentations at `POST /v1/witness/tlsn/verify`.
   - **Asymmetric Consensus & CGNAT Relay:** `asymmetric_consensus.rs` enforces 1-vs-7 geo-cloaking dominance with same-region liar slashing alongside deterministic `/24` Sybil `1/k` decay and Yuma weight quantization (`u16_sum == 65535`). `relay.rs` enables zero-open-port residential miners behind ISP CGNAT via authenticated outbound pull queues.
2. **Bittensor v11 Subnet Bridge, Mutator & Tier-2 Browser Sandbox (`subnet/`, `scripts/deploy/`, `simulator/`):**
   - Integrates with `bittensor==11.3.8` (`bt.Wallet`, `bt.Subtensor`, `bt.ServeAxon`, `bt.metagraph.fetch`, `bt.set_weights` with Commit-Reveal v3 via `bittensor-drand`), `CallerGuard` fail-closed sr25519/Ed25519 authentication, `subnet/asymmetric_consensus.py` (1-vs-7 + same-region liar slashing), `subnet/zktls_bridge.py` (`< 32 KB` redacted proofs + PBQC RTT), and `subnet/asn_verifier.py` datacenter `0.25x` overrides.
   - **24/7 Synthetic Drainer Mutator (`subnet/mutator.py`):** Deterministic polymorphic generator covering all 8 regions and drainer vectors (`Permit2`, `Seaport`, `ERC20.transfer`, `Solana SetAuthority`, address poisoning) for continuous adversarial validator testing.
   - **Tier-2 Hardened Browser Backend (`subnet/browser_backend.py`, `scripts/deploy/`):** Runs the isolated Playwright Chromium `BrowserPool` (Lightpanda CDP-compatible, `max_concurrency = 4`, recycle after `32` contexts) inside a non-root **UID `10001`** Docker container with `18` `iptables` + `16` `ip6tables` `OUTPUT` rules and zero-key EIP-6963/Solana sentinels.
3. **Per-Epoch v3 Merkle Threat Registry (`contracts/src/VantageThreatRegistry.sol`, `api/threat_merkle.py`, `subnet/registry_client.py`, `evm_registry.rs`):**
   - `VantageThreatRegistry.sol` v3 implements a 3-pass audit-hardened, per-epoch OpenZeppelin `StandardMerkleTree`-compatible threat registry (`publishEpochRoot`, strict monotonic epoch progression, quorum governance with replay protection, and `77/77` passing Foundry unit, fuzz, audit, and invariant tests).
   - Deployed live on **Subtensor EVM Testnet (`Chain ID 945`, `https://test.chain.opentensor.ai`)** at `0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F` (post-audit v3 build, deploy tx `0xfff052a7...cb142f6f`, block `8649830`; [`VantageThreatRegistry.sol`](contracts/src/VantageThreatRegistry.sol), `77/77` Foundry verified in [`artifacts/phase3/evm_registry_v3_proof.json`](artifacts/phase3/evm_registry_v3_proof.json)), with exact leaf/digest parity across Solidity, Python (`api/threat_merkle.py`), Rust (`evm_registry.rs`), and TypeScript (`web/src/lib/threat-merkle.mjs`), while Bittensor Subtensor remains the sole source of consensus truth.
4. **Web App, Chrome MV3 Extension & MCP Agent Firewall (`web/`, `clients/extension/`, `api/mcp_server.py`):**
   - `web/` (Next.js 16 App Router) connects live to the Rust gateway with automatic `/api/subnet-status` Finney NetUID 682 + Chain 945 v3 fallback, interactive **OZ StandardMerkleTree Explorer**, 5-preset Cloaking Diff Inspector, 5-chip RPC Guard (`Permit2`, `Seaport`, `ERC-20 Approval`, `Canary`, `Solana`) with `Test With My Wallet (EIP-6963)` + State-Diff, and `/docs#chrome-mv3-rpc-guard` with 1-click MCP configuration.
   - `clients/extension/` (synced with [`web/public/vantage-guard-mv3.zip`](web/public/vantage-guard-mv3.zip)) intercepts EVM and Solana signing calls across `EIP-6963`, `window.ethereum`, Phantom, Rabby, OKX, Coinbase, and Solflare via `MessageChannel` + `bridgeSecret`.
   - `api/mcp_server.py` & `POST /mcp` expose a JSON-RPC 2.0 **Model Context Protocol (MCP)** server (`vantage_verify_tx`, `vantage_check_origin`, `vantage_verify_merkle_threat`) over stdio and HTTP so AI wallet agents can verify transactions, origins, and v3 Merkle proofs in `< 1 ms`.

---

## Quick Start

### Prerequisites

- **Rust** (`cargo >= 1.85` / tested on `1.100.1`), **Python** (`>= 3.10`, matching `pyproject.toml:11`), **Node.js** (`>= 20`) + **pnpm** (`>= 10`), and optionally **Docker** + **Foundry** (`forge`).

### 0. One-Command Track 1 Quickstart (`Makefile`)

```bash
git clone https://github.com/wakhidpangestu/vantage-subnet.git && cd vantage-subnet
make install && make test && make e2e
```

Run `make help` to inspect all localnet, cluster, testnet, and verification targets (`test-rust`, `test-py`, `test-foundry`, `test-web`, `hygiene`, `e2e`, `localnet`, `miners`, `validator`, `testnet-deploy`).

### 1. Single-Binary Rust Cluster & Benchmark (`rust/`)

```bash
# Run Rust workspace unit & integration tests (160/160)
cargo test --manifest-path rust/Cargo.toml --workspace --all-targets

# Launch the full local cluster (canary :8090, 5 miners :8091..8095, validator loop, gateway :8080, web :3000)
cargo run --manifest-path rust/Cargo.toml -p vantage-cli -- cluster
# Or using the compiled release binary:
vantage cluster

# Run deterministic 2,000-iteration Rust + Python frontier runtime benchmarks
cargo build --manifest-path rust/Cargo.toml --release --workspace
python scripts/benchmarks/bench_frontier_runtime.py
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

- **Isolated UID `10001` Browser Sandbox (`scripts/deploy/`):**
  ```bash
  docker compose -f scripts/deploy/docker-compose.browser-sandbox.yml up --build -d
  ```
- **VPS Rust Gateway + Caddy TLS (`scripts/deploy/vps/`):**
  Provision Ubuntu 24.04 and run `scripts/deploy/vps/bootstrap-ubuntu.sh --mode gateway` (`scripts/deploy/vps/docker-compose.gateway.yml` + `Caddyfile`).
- **Regional Egress Witnesses (`scripts/deploy/egress-witness/`):**
  Deploy across 2 to 3 physically separate hosts (`scripts/deploy/vps/bootstrap-ubuntu.sh --mode witness --region APAC-SG ...` or `docker compose -f scripts/deploy/egress-witness/docker-compose.yml up -d --build`) and verify via `python -m scripts.ops.verify_multi_region_egress`.
- **Chrome MV3 Extension (`clients/extension/`):**
  Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select `clients/extension/` (or unzip [`web/public/vantage-guard-mv3.zip`](web/public/vantage-guard-mv3.zip)). Confirm the green `GW` health pill for `http://127.0.0.1:8080`, optionally add an `X-API-Key` (HTTPS or loopback only), and pick any of the 8 canonical regions.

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
| `GET /v1/merkle/latest?epoch=N` | Per-epoch `StandardMerkleTree` v3 threat root over verified (non-simulated) scans | `< 1 ms` |
| `POST /v1/merkle/proof` | Build an epoch batch (from `records` or verified scans) and return the inclusion proof plus `verifyThreat` calldata, or verify a caller-supplied `root` + `proof` | `< 1 ms` |
| `POST /mcp` (Python gateway only; with the Rust gateway, run `python -m api.mcp_server` over stdio) | JSON-RPC 2.0 MCP server (`vantage_verify_tx`, `vantage_check_origin`, `vantage_verify_merkle_threat`) | `< 1 ms` (`383.26 us` avg) |

### `vantage` Single-Binary CLI (`rust/crates/vantage-cli`)

| Command | Role |
| :--- | :--- |
| `vantage cluster` | Orchestrates canary (`:8090`), 5 regional miners (`:8091..8095`), validator consensus, gateway (`:8080`), and web UI (`:3000`) |
| `vantage relay` | Authenticated CGNAT outbound pull-worker broker with `--miner-uid-bindings` |
| `vantage miner --relay-url <url>` | Residential miner operating behind CGNAT with zero open inbound TCP ports |
| `vantage validator --caller-seed <hex>` | Validator probing `uid\|hotkey@url` targets or `--relay-url` with Ed25519 / sr25519 auth |
| `vantage bench` | Runs 2,000-iteration deterministic Rust hot-path & hybrid PQC benchmarks |

---

## Monorepo Layout & Track 1 Master Repo Mapping

```text
vantage-subnet/
├── .env.example          # Documented env vars for local, VPS, witness, testnet, and Vercel
├── .github/              # SECURITY.md (probing AUP, anti-SSRF) & 6-job CI workflows
├── LICENSE               # MIT License
├── Makefile              # Standard Track 1 targets (install, test, e2e, localnet, miners, validator, testnet-*)
├── README.md             # Project overview, architecture, quickstart & verification receipts
├── pyproject.toml        # Python >= 3.10 package, pytest config & e2e marker
├── requirements.txt      # Runtime Python dependencies synced with pyproject.toml
├── requirements-dev.txt  # Dev/test Python dependencies synced with pyproject.toml
├── requirements.lock     # Pinned deterministic CI lockfile (Python 3.12)
├── api/                  # FastAPI reference gateway, MCP server, threat Merkle & Model A economics (SQLite WAL)
├── artifacts/            # phase3/ verified proofs & roots/ published Merkle epoch batches
├── clients/              # User-facing clients: extension/ (Chrome MV3 Guard) & telegram/ (Telegram Guard bot)
├── contracts/            # Optional VantageThreatRegistry.sol v3 (Chain 945) + 77 Foundry tests
├── docs/                 # Technical protocol docs (mechanism.md, architecture.md, incentive-design.md, economics.md, operations.md, configuration.md)
├── rust/                 # Option A Rust-first 3-tier engine (vantage-core, vantage-services, vantage-cli, vantage-sim, vantage-jsbox, vantage-svm, vantage-ml, tlsn-witness)
├── scripts/              # benchmarks/, deploy/ (sandbox, witness, VPS + Caddy), ml/, ops/, and servers/
├── simulator/            # Multi-validator Yuma + CRv3 consensus & adversarial Hard Gate simulator
├── submission/           # Track 1 Master Repo submission dossier (SUBMISSION_CHECKLIST, README_DISCLOSURE, DEMO_VIDEO_SCRIPT, GTM_PITCH, PITCH_DECK, ROADMAP, SUBMISSION_ANSWERS)
├── subnet/               # Thin Python Bittensor v11 CRv3 bridge, ASN verifier, CallerGuard, probers, detector
├── tests/                # unit/{core,gateway,security}/, e2e/ (-m e2e enabled), and fixtures/
└── web/                  # Next.js 16 App Router UI (/, /workbench, /architecture, /docs) & DESIGN.md
```

### 1:1 Mapping to Track 1 Master Repo Structure

| Track 1 Master Repo Convention | Vantage Monorepo Location | Purpose |
| :--- | :--- | :--- |
| `core/` | `subnet/` + `rust/crates/vantage-core` | Protocol synapse, Hard Gate, 5-factor scoring, `/24` & `/48` Sybil decay, ASN verifier, drainer parser, Merkle & PQC crypto |
| `examples/` | `subnet/` + `simulator/` + `scripts/ops/run_local_demo.py` | Runnable miner/validator nodes, CGNAT pull relay, Yuma3 CRv3 collusion & Sybil simulations |
| `submission/` | `submission/` | Checklist, disclosure, demo video script, GTM pitch, 10-slide deck, roadmap, submission answers, Checkpoint #1 & #2 dossiers |
| `docs/` | `docs/` | Formal mechanism spec (`docs/mechanism.md`), architecture, incentive design, economics, operations & configuration |
| `scripts/` | `scripts/{ops,benchmarks,deploy,servers,ml}/` | Testnet lifecycle ops, epoch root publisher, browser sandbox & VPS deploy kits, canary/witness servers, runtime benchmarks |
| `tests/` | `tests/{unit/{core,security,gateway},e2e,fixtures}/` | Unit, adversarial security, gateway, Rust-Python parity, and E2E suites (`pytest -q -m e2e tests/e2e`) |
| `Makefile` + `requirements*.txt` | Root `Makefile`, `requirements.txt`, `requirements-dev.txt` | One-command `make install && make test && make e2e` verification and localnet/testnet operator workflows |

---

## Verification & Benchmarks

### 6-Job GitHub Actions CI Matrix (`624` Total Unique Automated Tests)

| CI Job | Scope & Commands | Verified Count |
| :--- | :--- | :--- |
| **`rust`** | `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test --workspace --all-targets` (`63` core + `67` services + `1` cli + `8` revm sim + `12` QuickJS sandbox + `7` LiteSVM + `2` ONNX classifier), `vantage bench`, `tests/unit/core/test_rust_parity.py` (`0` skips) | `160` Cargo + `11` Parity |
| **`python`** | `pytest -v --ignore=tests/unit/core/test_rust_parity.py` (`360` collected incl. frontier systems, MCP/Merkle API, `api/threat_merkle.py` and the epoch-root publisher; `2` `bittensor-v11` + `browser-prober` tests run zero-skip in dedicated jobs; `371` unique Python tests total incl. parity), zero em-dash & repo hygiene guards | `371` Unique Python |
| **`bittensor-v11`** | `test_detector_and_chain.py -k bittensor` (`2`) + `test_wave7_protocol_and_yuma.py` (`34`) on `bittensor==11.3.8` (`0` skips enforced) | `36` Passed (`0` skips) |
| **`browser-prober`** | `test_browser_prober.py` (`16`) + live Chrome MV3 Chromium E2E `test_extension_e2e.py` (`1`) on Playwright `1.65.3` (`0` skips enforced) | `17` Passed (`0` skips) |
| **`web`** | `pnpm --dir web install --frozen-lockfile`, `pnpm test` (`16/16` incl. Finney NetUID 682 + Chain 945 v3 Merkle parity + Telegram parity), `tsc --noEmit`, `next build` | `16/16` Passed |
| **`foundry`** | `forge build && forge test -vv --gas-report` (`30` core + `1` core invariant + `27` Merkle roots + `2` roots invariants + `16` 3-pass audit + `1` deploy script) | `77/77` Passed |

### Empirical Benchmarks & Receipts

- **Frontier Runtime Suite (`python scripts/benchmarks/bench_frontier_runtime.py`, compiled `vantage` release binary):**
  - **Rust release (`2,000` iters):** `payload_parse` `1.80 us` (`554,415.92 ops/s`), `registry_compute_report_id` `2.30 us` (`435,634.94 ops/s`), `tier0_evm_sim` `3.19 us` (`313,194.90 ops/s`), `tier0_solana_sim` `3.20 us` (`312,509.77 ops/s`), `tier1_ast_classifier` `4.54 us` (`220,337.12 ops/s`), `drainer_analyze_html` `37.97 us` (`26,338.49 ops/s`), `reward_yuma_consensus_4epoch` `110.28 us` (`9,067.86 ops/s`), `zktls_pbqc_verify` (`12,023 B < 32 KB`, `200` iters) `235.79 us` (`4,241.10 ops/s`), `pqc_hybrid_sign_verify` (`200` iters) `730.16 us` (`1,369.56 ops/s`).
  - **Python runtime:** `tier0_evm_sim` `366.74 us` (`1,000` iters), `mcp_verify_tx` `383.26 us` (`1,000` iters), `zktls_pbqc_verify` (`1,401 B < 32 KB`, `100` iters) `3,785.21 us`.
- **Playwright `BrowserPool` ([`artifacts/phase3/browser_pool_benchmark.json`](artifacts/phase3/browser_pool_benchmark.json)):** `2.38x` throughput (`6.81` vs `2.87 probes/s`), `3.73x` lower p50 latency (`360.94 ms` vs `1,346.45 ms`), `53.5%` lower peak RAM (`607.23 MB` vs `1,305.32 MB`), `0` context leaks, `100%` accuracy across 24 concurrent probes.
- **Live Top-20 DeFi + Held-Out Wild Drainer Corpus ([`artifacts/phase3/wild_corpus_benchmark.json`](artifacts/phase3/wild_corpus_benchmark.json)):** `20/20` Top-20 DeFi HTTP 200 fetches (`0` WAF blocks, `110` external JS bundles, `240.40 ms` p50 / `2,609.96 ms` p95 parse, **`0/20` (`0.0%`) live DeFi false positives**, `9/20` raw Web3 signal sites before multi-region diff-cloaking), paired with `20/20` (`100%`) held-out wild drainer recall, `0/10` benign FP, and `F1 = 1.0` (plus `73`-case DeFi/drainer benchmark `F1 = 1.0`).

---

## Live Testnet NetUID 682 Identities & Phase 3/4 Status (`3/4` Verified, `1/4` Pending External)

### Verified Finney Testnet `NetUID 682` Neuron Roster (`artifacts/phase3/testnet_proof.json`, Block `8616539`)

| UID | Role | SS58 Hotkey | SS58 Coldkey | Validator Permit / Weight Note |
| :-: | :--- | :--- | :--- | :--- |
| **`0`** | Owner / Validator #1 | `5FqQGQrk2Ym631Sgu59kNb44UosYJW5iG86rahHkcsxmGyMq` | `5FWWN9pvuSCcta7a9HtuFNWPvD7JTCmqU3nfoyZeNVq8yzxQ` | `validator_permit: true`, CRv3 commit `8616375-0006` (reveal `34646471`) |
| **`1`** | Validator #2 (Independent) | `5GqHkNazZZYh9QGKGwsryciCMACgXPFmUBx6cyGQepQP1B82` | `5Ca1uHkUFSAf8pxeCEnMa84PsSDtSx5U5Rbxg51zRKrmCT3u` | `validator_permit: true`, CRv3 revealed `8616333-0008` (round `34645029`, `0.40 tTAO` stake) |
| **`2`** | APAC-ID Residential Miner | `5HDku9dz9En1C3E9EdmhAEta2gopQzF3Q89DE3EGdF4Q1gjL` | `5FWWN9pvuSCcta7a9HtuFNWPvD7JTCmqU3nfoyZeNVq8yzxQ` | Weighted (`65535` u16 on Val #2); shares owner coldkey* |
| **`3`** | EU-DE Residential Miner | `5HgBmYKmAVtxAzgikW1YW1zyHbbv7ZbNgzkZR5FL6eNhy1g3` | `5FWWN9pvuSCcta7a9HtuFNWPvD7JTCmqU3nfoyZeNVq8yzxQ` | Weighted (`65535` u16 on Val #2); shares owner coldkey* |
| **`4`** | LATAM-BR Residential Miner | `5FvErcTzsCnD16NZZFGFwnV1mBWYLeJH5KVecSAPhN3fpwf9` | `5EfJTPSeYFCSbqPU25Hxn1T2gbUWBit1qG13bwLwy27sTfS1` | Weighted (`64856` u16 on Val #2); independent coldkey |
| **`5`** | US-DC Canary-Failing Adversary | `5G6ttbtwr3mWDtgE1QJTgBgmYEX9mmviwzYmCQZXoeGQkP22` | `5GNNDknvaE4kCASvmV2hribP6KvSTHZ6qAkXz4CxGukZKnf6` | Slashed to `0.0` weight by both validators; independent coldkey |

*\*Stage B operational milestones prior to final judging (`Jan 12 - Jan 16, 2027`): enable `liquid_alpha_enabled=True` on NetUID 682, re-register `UID 2` and `UID 3` onto independent coldkeys so all 6 neurons span 6 distinct coldkeys, and maintain continuous `bt.ServeAxon` + CRv3 weight-setting liveness throughout the judging window.*

### External Deployment Gates (`3/4` Verified, `1/4` Pending External)

Tracked via `scripts/ops/checkpoint2_readiness.py` (`VERIFIED_LOCAL: VERIFIED`, `PHASE3_EXTERNAL: 3/4 verified, 1 pending, 0 failed`):

1. **Gate 1 - Live Docker Sandbox Runtime (`VERIFIED`, Dec 7, 2026 `19:32 UTC`):** Non-root `UID 10001`, `18` `iptables` + `16` `ip6tables` `OUTPUT` lines (`17` IPv4 + `15` IPv6 active rules blocking metadata, RFC1918, NAT64, Teredo, 6to4, ULA, and UDP/DNS), and hardened Profile B EIP-6963 sentinel (`0xf729269Db8F6A2D16C954E07F574C7C04c2cC24B`, zero keys) verified in [`artifacts/phase3/docker_sandbox_proof.json`](artifacts/phase3/docker_sandbox_proof.json).
2. **Gate 2 - Live Bittensor Finney Testnet `NetUID 682` (`VERIFIED`):** Registered `NetUID 682` (`Vantage`) on `wss://test.finney.opentensor.ai:443` ([Polkadot.js Finney Explorer](https://polkadot.js.org/apps/?rpc=wss%3A%2F%2Ftest.finney.opentensor.ai%3A443#/explorer/query/8606802), `block 8606585` / `8606585-0006`), on-chain identity (`8606593-0005`), enabled CRv3 + Yuma3 (`8606594-0007`), scaled to **`6` active neurons (`4` distinct coldkeys, `6` distinct hotkeys; `UID 0` & `UID 1` both holding `validator_permit: true` after `0.40 tTAO` Validator #2 stake `8616238-0006`)**, and finalized **dual-validator differentiated CRv3 commits** over `UID 2, 3, 4` (with adversary `UID 5 = 0.0`): Validator #1 `UID 0` (`8616375-0006`, `block 8616375`, `reveal_round: 34646471`) and Validator #2 `UID 1` (`8616333-0008`, `block 8616333`, `reveal_round: 34645029`), archived in [`artifacts/phase3/testnet_proof.json`](artifacts/phase3/testnet_proof.json), alongside live [`VantageThreatRegistry.sol`](contracts/src/VantageThreatRegistry.sol) v3 deployment on **Subtensor EVM Testnet (`Chain ID 945`)** at `0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F` (`77/77` Foundry verified in [`artifacts/phase3/evm_registry_v3_proof.json`](artifacts/phase3/evm_registry_v3_proof.json)).
3. **Gate 3 - 2-3 Physically Separate Geographic Egress Hosts (`PENDING_EXTERNAL`):** Provisioning 2 to 3 physically distinct VPS/residential hosts running `scripts/servers/egress_witness_server.py` and regional miners (`egress_verified = true`, `multi_region_independent = true`).
4. **Gate 4 - Public Web Dashboard & Gateway URL (`VERIFIED`):** Live HTTPS portal deployed at [`https://vantage-subnet.vercel.app`](https://vantage-subnet.vercel.app) (`web/` Next.js 16 App Router UI + `/api/gateway/[...path]` proxy + live `/api/subnet-status` Finney NetUID 682 and Chain 945 v3 telemetry).

*Roadmap primitives scheduled for Phase 4:* 4-leaf `TranscriptCommitment` runtime wire-up (currently unit-tested in `vantage-core`), TLSNotary witnesses from the Python miner (Rust miners produce them; Rust and Python validators verify and score them), zkVM STARK / Noir `/24` proofs, permissionless ZK verifier extension for `VantageThreatRegistry.sol`, and live Stripe/x402 commercial billing (`live_billing_enabled: false`).

---

## Documentation Index

- [Formal Mechanism Specification](docs/mechanism.md) : Verifier-vs-solver asymmetric cost proof, Hard Gate & scoring math, 13-row red-team Attack -> Defense -> Test matrix, `18% / 41% / 41%` emission split & Yuma3 collusion proof
- [Operations Runbook](docs/operations.md) : Run the stack, deploy the registry to chain 945, publish epoch roots, move to quorum governance, pre-deployment checklist
- [Configuration Reference](docs/configuration.md) : Every environment variable the code reads, with defaults and which component uses it
- [Smart Contract](contracts/README.md) & [Security Review](contracts/audit/2026-12-13-solidity-auditor.md) : `VantageThreatRegistry` v3 API, governance model, live chain 945 deployment (`0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`, `77/77` Foundry) and 3-pass audit report
- [Architecture](docs/architecture.md) : Option A Rust-first hybrid runtime, crate topology, Playwright EIP-6963 sandbox & Bittensor v11 CRv3 bridge
- [Incentive Design](docs/incentive-design.md) : Hard Gate, 5-factor `score_response`, `1.0x`/`0.25x` multipliers, prefix-level `/24` & `/48` Sybil decay, Yuma CRv3 & Threat Model
- [Economics & Tokenomics](docs/economics.md) : Reconciled Model A (`$2,250 MRR` / `750,000` scans BEP), Finney `192.0563 TAO` registration burn, competitive TCO & Alpha ROI sensitivity
- [Extension Guide (`clients/extension/README.md`)](clients/extension/README.md) : Chrome MV3 wallet guard architecture & unpacked install instructions
- [Security & AUP](.github/SECURITY.md) & [Compliance & Disclosures](submission/COMPLIANCE_AND_DISCLOSURES.md) : Read-only probing, Rust/Python anti-SSRF, telemetry provenance & licensing
- [Design System (`web/DESIGN.md`)](web/DESIGN.md) & [VPS Runbook](scripts/deploy/vps/README.md) : Visual tokens and multi-region VPS + Vercel deployment runbook
- **Track 1 Submission Dossier (`submission/`):** [Submission Checklist](submission/SUBMISSION_CHECKLIST.md), [Hackathon Disclosure](submission/README_DISCLOSURE.md), [Demo Video Script](submission/DEMO_VIDEO_SCRIPT.md), [GTM & Market Sizing](submission/GTM_PITCH.md), [Pitch Deck (10 Slides)](submission/PITCH_DECK.md), [Execution Roadmap](submission/ROADMAP.md), [Submission Answers](submission/SUBMISSION_ANSWERS.md), [User Flows](submission/USER_FLOWS.md), [Checkpoint #2 Prototype Dossier](submission/PROPOSAL_CHECKPOINT_2.md) ([PDF Edition](submission/Vantage_Checkpoint_2_Prototype.pdf)), [Checkpoint #1 Proposal](submission/PROPOSAL_CHECKPOINT_1.md) ([PDF Edition](submission/Vantage_Checkpoint_1_Proposal.pdf))

---

## Hackathon disclosure

In accordance with the **2026 Bittensor Global Hackathon (HackQuest) Submission Rules** (mirrored verbatim in [`submission/README_DISCLOSURE.md`](submission/README_DISCLOSURE.md) and [`submission/SUBMISSION_ANSWERS.md`](submission/SUBMISSION_ANSWERS.md)):

- **Track:** Track 1 (Build a Subnet)
- **Timeline:** November 27, 2026 00:00 UTC+8 through January 12, 2027 15:59 UTC+8 (14:59 WIB)
- **Prior work:** None. All application source code in this repository (`rust/`, `subnet/`, `simulator/`, `api/`, `web/`, `clients/`, `contracts/`, `scripts/`, `tests/`, `docs/`, and `submission/`) is **100% net-new codebase authored during the 2026 Bittensor Global Hackathon** specifically for Track 1 (Build a Subnet). Zero pre-existing proprietary templates, legacy subnet forks, or recycled codebases were imported.
- **Pre-existing third-party FOSS libraries only:** External dependencies consist exclusively of standard public open-source libraries, crates, and toolchains pinned in `rust/Cargo.lock`, `requirements.lock`, and `web/pnpm-lock.yaml`:
  - **Rust crates:** `tokio`, `axum`, `tower-http`, `reqwest` + `rustls`, `rusqlite` (`bundled`), `revm` (`43.0.3`), `rquickjs` (`0.15`), `litesvm`, `tract-onnx`, `tlsn` (`v0.1.0-beta.1` in `rust/tlsn-witness`), `serde` / `serde_json`, `clap`, `hmac`, `sha2`, `tiny-keccak`, `ed25519-dalek`, `fips204` (NIST FIPS 204 ML-DSA-65), `subtle`, `ipnet`, `idna`, `regex`, `chrono`, `uuid`, `tracing`.
  - **Python packages:** `bittensor>=11.3.8,<12.0.0` (`bittensor-drand`), `fastapi`, `uvicorn`, `pydantic`, `httpx`, `beautifulsoup4`, `playwright>=1.65.3`, `pytest`.
  - **Web & smart contract toolchains:** `next` (Next.js 16), `react` (React 19), `tailwindcss`, `lucide-react`, `recharts`, `three` / `cobe`, Foundry (`forge`), OpenZeppelin `StandardMerkleTree` leaf parity, and Solidity `0.8.24`.
- **License:** Released under the MIT License ([`LICENSE`](LICENSE)).
