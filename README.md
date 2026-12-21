<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/readme/vantage-logo-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/assets/readme/vantage-logo-light.png" />
    <img alt="Vantage: Geo-Cloaking Web3 Drainer Detection Subnet on Bittensor NetUID 682" src="./docs/assets/readme/vantage-logo-light.png" width="380" />
  </picture>
</p>

<h3 align="center">See what scanners miss. Stop geo-cloaked drainers.</h3>

<p align="center">
  Decentralized residential geo-vantage consensus on <strong>Bittensor NetUID 682</strong> paired with a sub-millisecond single-binary Rust 3-tier pre-click wallet firewall, Chrome MV3 guard, Telegram Guard, and AI Agent MCP server.
</p>

<p align="center">
  <a href="https://github.com/wakhidpangestu/vantage-subnet/actions/workflows/ci.yml"><img src="https://img.shields.io/badge/Bittensor-NetUID%20682%20(CRv3%20%2B%20Yuma3%20%2B%20Liquid%20Alpha)-FF451A?style=flat-square" alt="Bittensor NetUID 682" /></a>
  <img src="https://img.shields.io/badge/Engine-Hybrid%20Rust--First%203--Tier-18181B?style=flat-square" alt="Hybrid Rust-First 3-Tier Runtime" />
  <img src="https://img.shields.io/badge/CI%20Tests-770%20Passing%20(6%20Jobs)-16A34A?style=flat-square" alt="770 CI Tests" />
  <img src="https://img.shields.io/badge/Foundry-77%2F77%20v3%20Merkle-0EA5E9?style=flat-square" alt="Foundry 77/77" />
  <img src="https://img.shields.io/badge/Witness-vantage--tlsn%20(2PC--TLS)%20%2B%20PBQC%20RTT-2563EB?style=flat-square" alt="vantage-tlsn 2PC-TLS + PBQC RTT" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-6B7280?style=flat-square" alt="MIT License" /></a>
</p>

<p align="center">
  <a href="#60-second-track-1-judge-brief">Judge Brief</a> ·
  <a href="#measured-benchmarks--verification-overview">Benchmarks</a> ·
  <a href="#why-vantage">Why Vantage</a> ·
  <a href="#incentive-mechanism--red-team-summary">Incentive Math</a> ·
  <a href="#market--go-to-market">Market &amp; GTM</a> ·
  <a href="#visual-showcase-gallery">Visual Gallery</a> ·
  <a href="#system-architecture--frontier-security">Architecture</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#live-testnet-netuid-682-identities--phase-34-status">NetUID 682</a> ·
  <a href="#documentation-index">Docs</a>
</p>

<p align="center">
  <img src="./docs/assets/readme/vantage_hero_banner.png" alt="Vantage: Geo-Cloaking Web3 Drainer Detection Subnet Flagship Banner" width="100%" />
</p>

---

## 60-Second Track 1 Judge Brief

Built for the **2026 Bittensor Global Hackathon (Track 1: Build a Subnet)** ([Final Cutoff: Jan 12, 2027 15:59 UTC+8 / 14:59 WIB](submission/SUBMISSION_CHECKLIST.md); live Finney NetUID 682 neurons maintained **Jan 12 - Jan 16, 2027**). Videos: **[Pitch Video (01:14)](https://youtu.be/jQbbuxBjKwk)** · **[Live Demo Video (02:33)](https://youtu.be/bHSW1bOWP6M)** · **[Live Portal](https://vantage-subnet.vercel.app)**.

### Verify Everything in 60 Seconds (Live On-Chain Proof Summary)

| Check | Verified Dec 15, 2026 Result | Reproducible Evidence |
| :--- | :--- | :--- |
| **Live NetUID 682 Hyperparameters** | **ONLY Track 1 subnet** (among the 22 queried at Finney block `8,703,021`, 2026-12-20) with `liquid_alpha_enabled=True` (`8652966-0009`) + `weights_version=2010` (`8652969-0007`) + `commit_reveal_weights_enabled=True` (`period=1`) + `yuma_version=3` | [`artifacts/phase3/testnet_proof.json`](artifacts/phase3/testnet_proof.json), [`finney_block_8703021_comparison.json`](artifacts/phase3/finney_block_8703021_comparison.json) |
| **Live `1.0x` Residential CGNAT vs `0.25x` Cloud** | Settled at **`last_step = 8,664,943`** (verified `head_block = 8,664,964`): **`UID 4`** (`103.26.188.5`, `AS142319`, outbound `vantage relay`, `1.0x`) = **`0.828061` (`82.81%`, `122.2236` TAO-alpha)** vs Azure SG **`UID 6`** (`0.25x`) = **`0.083528` (`8.35%`)** and Azure HK **`UID 7`** (`0.25x`) = **`0.003220` (`0.32%`)** | CRv3 `8664293-0009`, `8664432-0006`, `8664541-0006`; reveals `8,664,588` & `8,664,589` |
| **Live Reserve Burn (`UID 0`) & Blind Canaries** | Settled **`UID 0` = `0.085161` (`8.52%` on-chain reserve burn, `div=1.0`, `160.1710` TAO-alpha)**; **`9` live blind canaries** (`07:33:17Z` `weights={4: 0.916874, 6: 0.081323, 7: 0.001803, 0: 0.0}`); when `UID 4` later idled, Epoch 43 burned `80.33%` to `UID 0` (`ONCHAIN_WEIGHTS_UID0: [(0, 65535), (6, 9749), (7, 6296)]`) | [`submission/README_DISCLOSURE.md`](submission/README_DISCLOSURE.md), [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) |
| **15-Attack Prover & 3-Way Parity** | **`15/15` attacks PASS**, `0 / 1,000,000` drift across Python / Rust / TypeScript | `make prove-mechanism` |
| **CI Matrix, Registry v3 & Open License** | **`770` automated tests across `6/6` CI jobs**, **`77/77` Foundry** on Chain 945 `0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`, `0` em-dashes, **MIT License** | [`.github/workflows/ci.yml`](.github/workflows/ci.yml), [`LICENSE`](LICENSE) |

| Track 1 Rubric Pillar | Weight | Verified Implementation on `main` (Plus Honest On-Chain Boundary) | Primary Evidence |
| :--- | :---: | :--- | :--- |
| **Incentive Mechanism** | **30%** | Single-mechanism (all 256 UIDs) + Liquid Alpha ON + Mechanism v2: fail-closed Hard Gate (`0.0`), 5-factor `score_response`, quality-floored Reserve Burn to `UID 0` (`QUALITY_EMISSION_TARGET = 0.60`), automated `1.0x` residential vs `0.25x` datacenter ASN/CIDR override (`0.50x` unverified), `/24` IPv4 & `/48` IPv6 Sybil `1/k` decay + cross-prefix mirror/relay collusion `1/N` decay before `^2` sharpening (`WEIGHTS_POWER = 2.0`), asymmetric false-positive trust penalty (`0.50`), always-on 5-kit blind canary rotation, `800 ms` latency floor, PBQC RTT physics (redacted TLS presentation cap `<= 25 ms`; geo-RTT `2(d+r) x 1.35 / 200 km/ms + 45 ms` jitter budget), `vantage-tlsn` 2PC-TLS `Q_evid` (`1.0` / `0.5` / fail-closed), 3-way Py/Rust/TS fixed-point parity (`0 / 1,000,000` drift), Yuma3 + CRv3 (`bittensor-drand`), `18% / 41% / 41%` emission split. **Live on NetUID 682:** `commit_reveal_weights_enabled=True`, `commit_reveal_period=1`, `yuma3_enabled=True`, `liquid_alpha_enabled=True`, `weights_version=2010`, `immunity_period=5000`. | [`docs/mechanism.md`](docs/mechanism.md), [`subnet/reward.py`](subnet/reward.py), [`scripts/ops/prove_mechanism.py`](scripts/ops/prove_mechanism.py) |
| **Technical Execution** | **25%** | **Option A Hybrid Rust-First 3-Tier Runtime:** Tier 0 `revm 43` EVM + `LiteSVM 0.18` Solana; Tier 1 `rquickjs 0.15` 2 MiB honey wallet + `tract-onnx 0.23` origin classifier; Tier 2 `UID 10001` isolated Chromium (`18` `iptables` + `16` `ip6tables` rules) + `vantage-tlsn` 2PC-TLS (`tlsn v0.1.0-beta.1`); non-cloaked phishing detector (`phishing_risk`); Chrome MV3 `-32000` firewall; AI Agent MCP server; Telegram Guard (`@vantage_subnet_bot`, navbar **Try** dropdown); zero-dep Python/JS integrator quickstarts (`examples/`); Subtensor EVM Chain 945 v3 (`0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`, `77/77` Foundry). Zero legacy Bittensor v10 APIs (`bittensor>=11.3.11,<12.0.0` v11 only), zero secrets, **`770` CI tests** across 6/6 green jobs. | [`Makefile`](Makefile), [`.github/workflows/ci.yml`](.github/workflows/ci.yml), [`docs/architecture.md`](docs/architecture.md) |
| **Market & Bittensor Fit** | **15% + 10%** | **Chainalysis 2026:** `$14B - $17B+` scams (`+1,400%` YoY AI impersonation), `>$3.4B` hacks. **Scam Sniffer:** `$494M` (2024) / `$83.85M` (2025, `106,106` victims, `38%` Permit/Permit2 `>$1M`). **Grand View Research:** `$6.37B` (2025) -> `$31.3B` (2033, `22.4% CAGR`). Geo-cloaking requires unblockable residential/mobile ASNs that centralized cloud crawlers cannot sustain; outbound CGNAT pull relay unlocks global home-lab supply. | [`submission/GTM_PITCH.md`](submission/GTM_PITCH.md), [`rust/crates/vantage-services/src/relay.rs`](rust/crates/vantage-services/src/relay.rs) |
| **Sustainability & GTM** | **10% + 10%** | **First 3 Target Customers:** (1) Consumer Self-Custody Browser Wallets, (2) Web3 RPC & Security Infra, (3) Regional Licensed Exchanges & Bittensor Agent Subnets (via MCP). Reconciled Model A: `$0.35 - $0.65 / 1k` COGS vs `$2.50 - $4.00 / 1k` revenue (`80% - 85%` GM), `$1,800/mo` fixed ops, **`$2,250 MRR` BEP** (`live_billing_enabled: false`), **`192.0563 TAO`** live Finney registration benchmark, and **`50 / 30 / 20`** net-surplus dTAO Alpha flywheel. | [`docs/economics.md`](docs/economics.md), [`submission/ROADMAP.md`](submission/ROADMAP.md), [`submission/PITCH_DECK.md`](submission/PITCH_DECK.md) |

### Limitations & 15-Attack Proof (Read First)

Candid boundaries live in [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) and [`submission/README_DISCLOSURE.md`](submission/README_DISCLOSURE.md): single-region Residential CGNAT (`APAC-ID`, `UID 4`, `103.26.188.5`, `AS142319`, `1.0x`) vs Azure datacenter (`UID 6`/`UID 7`, `AS8075`, `0.25x`) and `UID 0` reserve burn are now proven live on-chain at `last_step = 8,664,943`; multi-region community residential expansion (`LATAM-BR`, `EU-DE`, etc.) remains planned for the Jan 5 - Jan 16 window; `UID 6` runs `app_layer_only` and `UID 7` / `UID 4` `http_direct_fallback`; Azure VMs are parked (`VM deallocated`) between Dec 15 and Jan 5, 2027 to conserve Azure Student credits while `https://vantage-subnet.vercel.app` runs 24/7 in `live_finney_rpc` + Dec 15 fallback snapshot mode; a missing `vantage-tlsn` witness scores `Q_evid = 0.5` (tampered = `0.0`); and the gateway SQLite Merkle root runs ahead of operator-anchored Chain 945 epoch roots. Reproduce every row below offline with `make prove-mechanism` (or `python scripts/ops/prove_mechanism.py --json`).

| # | Attack | Defense | Outcome |
| :-: | :--- | :--- | :--- |
| 1 | Sybil `/24` split (4 hotkeys) | `1/k` prefix decay + `^2` sharpening | `1/N` decay, gain `0.0000` |
| 2 | Cross-IP proxy-relay collusion | collusion cluster `1/N` before `^2` | `1/N` decay, gain `0.0000` |
| 3 | False-positive spam on clean DeFi | validator re-runs analyzer, `0.50` penalty | `C_detect 0.0000` |
| 4 | Blind canary failure | Hard Gate + EMA reset | EMA `0.0000` |
| 5 | Notary forgery / host swap | `check_witness` fail closed | `0.0000` |
| 6 | Stale-cache / RTT nonce replay | single-use nonces, `600 s` max age | `0.0000` |
| 7 | Geo-RTT physics violation | `200 km/ms` floor, geo gate `0.70` | `0.0000` |
| 8 | SSRF loopback redirect + metadata | per-hop `safe_fetch` validation | `0` internal requests |
| 9 | 65 KiB evidence DoS bloat | `65536` char cap | `0.0000` |
| 10 | NaN / Inf / bool injection | `_finite01` guards | `0.0000` |
| 11 | Residential claim from a cloud IP | ASN/CIDR override + reserve burn | burn `0.6098` -> `UID 0` |
| 12 | Missing miner signature | signature required | `0.0000` |
| 13 | Non-cloaked brand-phishing miss | reproducible `phishing_risk` recall | `C_detect 0.0000` |
| 14 | All-subpar cohort | `100%` reserve burn | burn `1.0000` -> `UID 0` |
| 15 | Post-slash hotkey rotation | `observe_uid_hotkey` reset | EMA `0.0000` |

Parity: Python `subnet/reward.py` == Rust `vantage parity-json` == TS `yuma-mirror.ts`, `0` unit drift out of `1,000,000`. Integrators: [`examples/integrator_quickstart.py`](examples/integrator_quickstart.py) and [`.mjs`](examples/integrator_quickstart.mjs) (`/v1/check`, `/v1/rpc` `-32000`, `isDomainFlagged(bytes32)`).

---

## Measured Benchmarks & Verification Overview

Every timing and test count below is measured directly on the merged codebase via `python scripts/benchmarks/bench_frontier_runtime.py`, `cargo test`, `forge test`, `pytest`, and `pnpm --dir web test`:

| Runtime Component | Engine / Scope | Measured Avg Latency | Throughput / Verification |
| :--- | :--- | :--- | :--- |
| **Payload Parse Hot Path** | Rust release (`vantage bench`, 2,000 iters) | `1.80 us` | `554,415.92 ops/s` |
| **Registry Report ID (Keccak-256)** | Rust release (`vantage bench`, 2,000 iters) | `2.30 us` | `435,634.94 ops/s` |
| **Tier-0 `revm` execution on a live fork** | `revm 43` via `vantage simulate` (`vantage-sim`), Ethereum mainnet, 6 wallet txs x 3 runs | warm `30 us` median / cold `503 ms` median (2 RPC reqs) | `6/6` verdicts as expected, `6/6` identical to node `eth_call` ([`tier0_revm_mainnet_fork.json`](artifacts/phase3/tier0_revm_mainnet_fork.json)) |
| **Tier-0 calldata pre-filter** | Rust release (`tier0_sim.rs`, static decoder, 2,000 iters) | `3.19 us` | `313,194.90 ops/s` (`Permit2`, `ERC-20`, `Seaport`, address poisoning; no execution) |
| **Tier-0 Solana execution on a live fork** | `LiteSVM 0.18` via `vantage-svm`, mainnet USDC holder, real `p-token` program, 7 txs | warm `7.9 ms` median (incl. VM boot) / cold `194 ms` median (1 RPC req) | `7/7` verdicts as expected, `6/6` identical to node `simulateTransaction` ([`tier0_solana_litesvm_mainnet_fork.json`](artifacts/phase3/tier0_solana_litesvm_mainnet_fork.json)) |
| **Tier-0 Solana instruction pre-filter** | Rust release (`tier0_sim.rs`, static decoder, 2,000 iters) | `3.20 us` | `312,509.77 ops/s` (`SetAuthority`, binary SPL drain; no execution) |
| **Tier-1 QuickJS sandbox** | QuickJS via `rquickjs 0.15` (`vantage-jsbox`), 2 MiB limit, zero-key EIP-6963 honey wallet | `1.7 ms` p50 inline scripts / `19 ms` p50 full bundles | `F1 = 1.000` on 28 functional kits vs `0.778` static parser; `0` FP on live top-20 DeFi ([`tier1_quickjs_benchmark.json`](artifacts/phase3/tier1_quickjs_benchmark.json)) |
| **Tier-1 ML origin classifier** | ONNX logistic regression over hashed host n-grams, `tract-onnx 0.23` (`vantage-ml`) | `347.7 us` per host | Held-out (121,646 MetaMask-blacklist phishing vs 125,423 Tranco + DefiLlama): AUC `0.967`, precision `0.9708`, recall `0.8231`; FP `5.1%` DeFi, `12.5%` crypto-keyword, `3/20` live DeFi. Risk signal only, never blocks alone ([`tier1_domain_classifier.json`](artifacts/phase3/tier1_domain_classifier.json)) |
| **Tier-1 static lexer pre-filter** | Rust release (`tier1_sandbox.rs`, 2,000 iters) | `4.54 us` | `220,337.12 ops/s` (no execution) |
| **Static HTML Drainer Analysis** | Rust release (`drainer.rs`, 2,000 iters) | `37.97 us` | `26,338.49 ops/s` |
| **4-Epoch Yuma + CRv3 Consensus** | Rust release (`consensus.rs`, 2,000 iters) | `110.28 us` | `9,067.86 ops/s` (`u16_sum == 65535`) |
| **Tier-2 `vantage-tlsn` Witness (2PC-TLS)** | `tlsn v0.1.0-beta.1` (`rust/tlsn-witness`), separate notary & prover processes, live HTTPS servers | `1.3 s` median notarization (16 KiB), `18.8 s` at 160 KiB; `2 ms` verify | `7/8` servers notarized & verified (Subtensor Chain 945 RPC, ETH/SOL RPC, Coinbase, Uniswap, Lido, Aave); tampered & untrusted rejected via `/v1/witness/tlsn/verify` ([`tier2_tlsnotary_witness.json`](artifacts/phase3/tier2_tlsnotary_witness.json)) |
| **Redacted TLS & PBQC RTT Bounds** | Rust release (`12,023 B < 32 KB`, redacted TLS presentation cap `<= 25 ms`, `200` iters) | `235.79 us` | `4,241.10 ops/s` (`200 km/ms` fiber bound) |
| **Egress Witness Attestation** | Rust release (Ed25519 witness attestation layer, `200` iters; separate from Bittensor sr25519 auth) | `730.16 us` | `1,369.56 ops/s` (cryptographic egress IP witness) |
| **Python Tier-0 EVM Sim & MCP RPC** | Python (`api/tier0_guard.py`, `api/mcp_server.py`, 1,000 iters) | `366.74 us` / `383.26 us` | JSON-RPC 2.0 `vantage_verify_tx` & Merkle proof tools |
| **Python Redacted TLS + PBQC Verify** | Python (`1,401 B < 32 KB`, 100 iters) | `3,785.21 us` | Ed25519 notary + Merkle redaction + RTT check |
| **Automated Test Suite (6 CI Jobs)** | Cargo `194` + Python `462` (`444` + `18` Parity) + Foundry `77` + Web `37` | **770 Unique Tests** | `0` failures, `0` em-dashes across tracked files |

### 1-Command Local Verification Suite (For Judges)

Reproduce every Rust, Solidity, Python, Web, MCP, mechanism prover, and benchmark receipt locally via the root [`Makefile`](Makefile):

```bash
git clone https://github.com/wakhidpangestu/vantage-subnet.git && cd vantage-subnet
make install && make test && make e2e && make prove-mechanism
make test-foundry   # optional: runs 77/77 Foundry tests when forge is installed
```

---

## Why Vantage

Modern Web3 drainers and phishing kits defeat conventional security scanners using **geo-cloaking**, **datacenter ASN blacklists**, and **header/referrer/browser fingerprinting**. When a security crawler probes a suspicious dApp from a US cloud IP, the server returns a clean documentation page or decoy frontend. When a real user visits from a residential ISP in **APAC, LATAM, or Europe**, the exact same URL serves an active wallet drainer (`Permit`, `Permit2`, `EIP-7702`, `setApprovalForAll`, `approve`, `ERC20.transfer`, `Seaport` `OrderComponents`/`BulkOrder`, `UniversalRouter`, `SwapRouter02`, `increaseAllowance`, `multicall`, `eth_sendTransaction`, `eth_signTypedData_v4`, `eth_sign`, or Solana `signAllTransactions`).

Because multi-region browser discovery takes 5 to 12 seconds and cannot block every user click synchronously, Vantage separates **asynchronous decentralized discovery** from **sub-millisecond pre-click enforcement** under **Option A: Hybrid Rust-First Runtime**:

- **Async Geo-Vantage Discovery (Bittensor Track 1):** Validators dispatch authenticated challenges to geographically distributed residential and mobile miners across **8 canonical regions** (`APAC-ID`, `APAC-SG`, `APAC-VN`, `EU-DE`, `EU-GB`, `US-DC`, `US-EAST`, `LATAM-BR`), including home-lab nodes behind ISP CGNAT via an outbound pull relay.
- **Pre-Click Firewall & MV3 Guard (Consumer Wedge):** Verified cloaking diffs (`cloaking_delta >= 0.45` in the gateway, `>= 0.50` in miners) populate a local SQLite WAL feed (`GET /v1/check`, `POST /v1/rpc`) that blocks dangerous EVM and Solana signing calls with deterministic JSON-RPC `-32000` errors before the wallet popup ever opens.

### How Vantage Compares

| Capability | Vantage (NetUID 682) | Blockaid / Blowfish | ScamSniffer |
| :--- | :--- | :--- | :--- |
| **Catches geo-cloaked & ASN-fenced drainers** | Multi-region residential vs US-DC diff probing | Post-connect calldata simulation only | Centralized crawler + blocklist feeds |
| **Intercept timing** | Pre-click (`GET /v1/check` + `POST /v1/rpc` `-32000`) | After wallet connection / signing trigger | Domain blocklist + post-load scripts |
| **EVM + Solana RPC coverage** | `Permit2`, `Seaport` 1.6, `UniversalRouter`, `eth_sign`, Solana `signAllTransactions` / `signMessage` | Broad EVM + Solana simulation | EVM phishing + signature heuristics |
| **Sybil & datacenter spoofing defense** | `/24` & `/48` `1/k` decay, ASN/CIDR `0.25x` override, PBQC RTT bounds, `vantage-tlsn` 2PC-TLS | Centralized telemetry | Centralized heuristics |
| **Open & verifiable consensus** | Bittensor v11 CRv3 + Yuma3 + Chain 945 `VantageThreatRegistry` v3 | Proprietary SaaS | Proprietary SaaS |

---

## Incentive Mechanism & Red-Team Summary (`30%` Judging Weight)

All scoring math is parity-implemented in [`rust/crates/vantage-core/src/reward.rs`](rust/crates/vantage-core/src/reward.rs) and [`subnet/reward.py`](subnet/reward.py) (full formal proof, mechanism v2 reserve burn / anti-collusion / false-positive rules, and 15-row matrix in [`docs/mechanism.md`](docs/mechanism.md)).

<p align="center">
  <img src="./docs/assets/readme/diagram_pbqc_consensus.png" alt="Vantage Physics-Bounded Quorum Consensus, 1-vs-7 Asymmetric Override, WEIGHTS_POWER = 2.0 Sybil Curve, and Cheater EMA Decay" width="100%" />
</p>

- **Fail-Closed Hard Gate (`passes_hard_gate`):** Scores **`0.0`** unless `evidence_valid == True` (signature, immutable challenge binding, bounded payload `<= 512 KiB`, re-parsed `dom_hash`, valid `vantage-tlsn` witness if present), `canary_passed == True` (canary fail also resets `EMA = 0.0`), `status_class in ("ok", "waf_blocked")`, `geo_score >= 0.70`, and `0.0 <= latency_ms <= max_latency_ms` (`NaN`, `Inf`, and `bool` fail closed to `0.0`).
- **5-Factor Weighted Score + ASN/Sybil Controls:**
  `S_i = clamp01((0.35 * C_detect + 0.25 * S_geo + 0.20 * (0.60 * S_consensus + 0.40 * N_discovery) + 0.10 * Q_evid + 0.10 * L_speed) * M_tier * F_sybil)`
  where `M_tier` is `1.0x` verified residential/mobile, `0.50x` unverified claim, or `0.25x` automated datacenter override across 26 cloud/VPS ASNs & CIDRs (`subnet/asn_verifier.py`); `F_sybil = 1/k` per `/24` IPv4 & `/48` IPv6 prefix (missing prefix bucketed into `"__unverified_prefix__"`); `LATENCY_FLOOR_MS = 800.0 ms`; `EMA_i(t) = 0.20 * S_i(t) + 0.80 * EMA_i(t-1)` with `prior = 0.0` for newcomers; `^2` sharpening; and `u16_sum == 65535` quantization under **Yuma3 + Commit-Reveal v3 (`CRv3`)**.
- **`18% / 41% / 41%` dTAO Emission Split:** `41%` Miners (compensating low-OpEx residential edge nodes with `4x` tier advantage over VPS farms), `41%` Validators (funding US-DC baseline probes, egress witnesses, and `vantage-tlsn` notary infra), `18%` Owner (protocol R&D, drainer signatures, canary rotation, and audits).

| Attack Vector | Defense & Implementation Status | Verified Evidence (`main`) |
| :--- | :--- | :--- |
| **Unauthenticated `/probe` & Cross-Receiver Relay** | `[VERIFIED]` `CallerGuard` sr25519/Ed25519 + `payload_digest` + `MAX_SEEN_NONCES = 8192`, signed `receiver_hotkey` (miners reject requests signed for another hotkey), and Bittensor v11 `btauth/1` (`bt.http_auth.sign`/`verify`, sr25519 pinned) in Bittensor mode. | `tests/unit/security/test_stage_b_protocol_hardening.py:60,121,178`; Rust `stage_b_hardening_tests.rs:65`; `test_p1_consensus_integrity.py:562` |
| **Cross-Miner Answer Copying / Nonce Theft** | `[VERIFIED]` One `(task_id, 128-bit nonce)` per `(round, miner_uid, hotkey)`, bound to that miner; parallel `httpx.AsyncClient` + `asyncio.gather` fan-out (no retries); hotkey-bound canary beacon. | `tests/unit/security/test_stage_b_protocol_hardening.py:215`; Rust `stage_b_hardening_tests.rs:185`; `test_adversarial_matrix.py:163` |
| **Datacenter / VPS Spoofing & Relay Lag** | `[VERIFIED]` `classify_miner_asn_tier` 26-ASN/CIDR `0.25x` override + PBQC relativistic geo-RTT physics (`2(d+r) x 1.35 / 200 km/ms + 45 ms` jitter budget; redacted TLS presentation cap `<= 25 ms`). | `tests/e2e/test_wave7_protocol_and_yuma.py:67,95,144,1429` |
| **Single-Prefix `/24` & `/48` Sybil Cloning** | `[VERIFIED]` `compute_sybil_factors` `1/k` decay regardless of `dom_hash` + `__unverified_prefix__` bucketing + `^2` sharpening (`N` Sybils earn `1/N` of one honest miner). | `tests/unit/security/test_stage_b_protocol_hardening.py:373`; Rust `stage_b_hardening_tests.rs:383`; `tests/unit/core/test_incentive.py:27`, `test_reward_audit.py:267,624,824` |
| **Same-Prefix Equivocation & 1-vs-7 Poisoning** | `[VERIFIED]` Conflicting `(region, prefix)` DOM hashes score `0.0`; `evaluate_asymmetric_consensus` is wired into `evaluate_step`: a verified TLSN + RTT whistleblower overrides and slashes same-region clean liars. | `tests/unit/core/test_asymmetric_consensus_integration.py:107,157`; Rust `stage_b_hardening_tests.rs:552`; `test_reward_audit.py:694` |
| **Canary Evasion & Fabricated `rpc_calls` / WAF** | `[VERIFIED]` Re-parse `evidence_html`, `verify_runtime_witness`, strict `403`/`429`/`503` WAF check, canary EMA reset to `0.0`, fabrication latch, header-less canaries at the organic `probe_tier`, and `--cheat-fraction` (Python + Rust miners). | `tests/e2e/test_cheater_miner_e2e.py:78` (cheater `0.000`, honest `> 0.9`); Rust `stage_b_hardening_tests.rs:451`; `test_adversarial_matrix.py:373,398,458` |
| **Post-Slash UID Rotation / Hotkey Recycling** | `[VERIFIED]` Cold-start `prior = 0.0` on epoch 2+, departed UID pruning, and immediate EMA + geo-trust + witness reset when a new hotkey takes a UID (`uid_hotkeys` persisted). | `tests/unit/security/test_stage_b_protocol_hardening.py:281`; Rust `stage_b_hardening_tests.rs:276`; `test_adversarial_matrix.py:313` |
| **Fake Low Latency Self-Reporting** | `[VERIFIED]` `LATENCY_FLOOR_MS = 800.0` + validator-side RTT; missing `observed_latency_ms` pins latency to the deadline (zero speed credit), never the miner's claim. | `tests/unit/security/test_stage_b_protocol_hardening.py:341`; Rust `stage_b_hardening_tests.rs:344`; `tests/unit/core/test_incentive.py:101` |
| **Validator Weight Copying & Minority Collusion** | `[VERIFIED]` Live CRv3 (`bittensor-drand`, `commit_reveal_period=1`) + Yuma3 `kappa = 0.50` clipping (`W_bar_ij = min(W_ij, W_c_j)`) + `liquid_alpha_enabled=True` + `immunity_period=5000`; weights via `bt.SetWeights` / `bt.CommitWeights` with `version_key=2010`. | `tests/e2e/test_wave7_protocol_and_yuma.py:688,724` |
| **`NaN`/`Inf`/Bool Poisoning & Validator DoS** | `[Verified]` `_finite01` fail-closed + `512 KiB` streaming body, `65536` HTML char, depth `<= 8`, `MAX_SEEN_NONCES = 8192` bounds. | `tests/unit/core/test_reward_audit.py:33,468`, `test_adversarial_matrix.py:398,559`, `test_stage_b_protocol_hardening.py:395` (LRU `MAX_LAST_PROBED`) |

---

## Market & Go-To-Market (`15%` + `10%` Judging Weight)

- **Sourced Market Opportunity ([`submission/GTM_PITCH.md`](submission/GTM_PITCH.md)):**
  - **Grand View Research:** Global blockchain security market valued at **`$6.37B` (2025)** / **`$7.6B` est. (2026)**, reaching **`$31.3B` by 2033 (`22.4% CAGR`)** with APAC fastest-growing -> **`$380M - $600M/yr` SAM** for runtime Web3 wallet, RPC, SOC, and AI-agent security APIs.
  - **Chainalysis 2026 Crypto Crime Report:** **`$14B - $17B+`** received by on-chain crypto scams (`+1,400%` YoY AI-enabled impersonation) + **`>$3.4B`** in direct crypto hacks.
  - **Scam Sniffer Annual Reports:** **`$494M`** stolen across `332k+` addresses in 2024 and **`$83.85M`** across **`106,106` EVM victims in 2025**, with `Permit`/`Permit2` comprising **`38%` of incidents `>$1M`** and `EIP-7702` rising post-Pectra.
- **First 3 Target Customer Cohorts:**
  1. **Consumer Self-Custody Browser Wallets** (Rabby Wallet, Backpack, regional APAC wallets) -> `$999/mo Growth` to `$3,500+/mo Enterprise`.
  2. **Web3 RPC & Transaction Security Infra** (Alchemy, QuickNode, Ankr, complementary geo-cloaking feeds for Blockaid/Blowfish) -> `$3,500+/mo Enterprise` (`$1.00 - $3.00 / 1k` probes).
  3. **Regional Licensed Exchanges & Bittensor Agent Subnets** (Indodax, Pintu Brand-SOC, autonomous DeFi agents integrating Vantage MCP) -> `$199/mo Builder` to `$999/mo Growth`.
- **Reconciled Model A Economics & 50/30/20 Alpha Flywheel ([`docs/economics.md`](docs/economics.md)):**
  - `$0.35 - $0.65 / 1k` blended COGS (`75% - 85%` SQLite WAL cache hit rate) vs `$2.50 - $4.00 / 1k` revenue (**`80% - 85%` gross margin**), `$1,800/mo` fixed infra ops -> **Model A operating break-even = `$2,250 MRR` (`750,000` scans/mo)** (`live_billing_enabled: false` in Hackathon MVP; live Finney registration burn = **`192.0563 TAO`** queried 2026-12-13).
  - Post-BEP net surplus splits **`50%` dTAO Alpha buyback & lock / `30%` active pool bonus / `20%` protocol treasury**, scaling toward **`$15k - $25k MRR`** emission-offset scale through Q1-Q3 2027 ([`submission/ROADMAP.md`](submission/ROADMAP.md)).

---

## Visual Showcase Gallery

Every interactive surface in Vantage (`web/` Next.js 16 App Router UI, `clients/extension/` Chrome MV3 popup, `clients/telegram/` Guard bot, and `api/mcp_server.py`) connects live to the single-binary Rust gateway (`vantage-services` on `:8080`).

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="./docs/assets/readme/01_vantage_overview_3tier.png">
        <img src="./docs/assets/readme/01_vantage_overview_3tier.png" alt="Vantage Differential Geo-Cloaking Oracle" width="100%" />
      </a>
      <br />
      <strong>1. Differential Geo-Cloaking Oracle (<code>/</code> &amp; <code>/workbench?tab=inspector</code>)</strong><br />
      Compares US-DC datacenter decoy responses against residential <code>vantage-tlsn</code> 2PC-TLS witnesses (<code>89.5%</code> divergence) and enforces pre-popup <code>JSON-RPC -32000</code> blocks.
    </td>
    <td width="50%" valign="top">
      <a href="./docs/assets/readme/02_vantage_cloaking_inspector.png">
        <img src="./docs/assets/readme/02_vantage_cloaking_inspector.png" alt="Vantage 3-Tier Rust Execution Stack" width="100%" />
      </a>
      <br />
      <strong>2. 3-Tier Rust Execution Pipeline (<code>rust/crates/*</code>)</strong><br />
      <code>Tier 0</code> (<code>revm 43</code> <code>30 us</code> / <code>LiteSVM 0.18</code> <code>7.9 ms</code>) &#8594; <code>Tier 1</code> (<code>rquickjs 0.15</code> <code>1.7 ms</code> / <code>tract-onnx</code> <code>347.7 us</code>) &#8594; <code>Tier 2</code> (<code>UID 10001</code> Chromium + <code>vantage-tlsn</code> <code>1.3 s</code> / <code>2 ms</code> verify). The file keeps its original <code>02_vantage_cloaking_inspector.png</code> name so HackQuest Pack links stay valid; the image shows the 3-tier execution pipeline.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="./docs/assets/readme/03_vantage_preclick_rpc_guard.png">
        <img src="./docs/assets/readme/03_vantage_preclick_rpc_guard.png" alt="Vantage Decentralized Geo-Vantage Consensus" width="100%" />
      </a>
      <br />
      <strong>3. Decentralized Geo-Vantage Consensus (<code>/workbench?tab=telemetry</code>)</strong><br />
      Consensus globe over the canonical 8-region mesh (APAC-ID, APAC-SG, APAC-VN, EU-DE, EU-GB, US-DC, US-EAST, LATAM-BR; not all 8 physically live yet) with <code>btauth/1</code> receiver binding, per-miner 128-bit nonces, <code>(uid, hotkey)</code> reset, <code>WEIGHTS_POWER = 2.0</code>, a redacted TLS presentation cap (<code>&lt;= 25 ms</code>) kept separate from the geo-RTT ceiling <code>2(d+r) x 1.35 / 200 km/ms + 45 ms</code> jitter budget, and live NetUID 682 Liquid Alpha ON. The file keeps its original <code>03_vantage_preclick_rpc_guard.png</code> name so HackQuest Pack links stay valid.
    </td>
    <td width="50%" valign="top">
      <a href="./docs/assets/readme/04_vantage_telemetry_merkle_v3.png">
        <img src="./docs/assets/readme/04_vantage_telemetry_merkle_v3.png" alt="Vantage Pre-Click Protection and Chain 945 v3 Anchor" width="100%" />
      </a>
      <br />
      <strong>4. Pre-Click Guard &amp; Chain 945 v3 Anchor (<code>/workbench?tab=guard</code>)</strong><br />
      Chrome MV3 Extension (<code>-32000</code>), Telegram Guard (<code>@vantage_subnet_bot</code>), AI Agent MCP Server (<code>383 us</code>), and <code>VantageThreatRegistry.sol</code> v3 on Subtensor EVM Chain 945 (<code>0x29dD...944F</code>, <code>77/77</code> Foundry, <code>770</code> CI tests).
    </td>
  </tr>
</table>

- **Web Portal Routes (`web/`):** `/` (Live 5-stage Probe Graph), `/workbench` (Cloaking Diff Inspector, 3D Signal Globe &amp; Merkle Explorer, Yuma CRv3 Simulator, EIP-6963 Pre-Click Guard), `/architecture`, and `/docs` (`Cmd/Ctrl+K` manual).
- **Chrome MV3 Extension (`clients/extension/`, [`vantage-guard-mv3.zip`](web/public/vantage-guard-mv3.zip)):** Toolbar wallet firewall intercepting `EIP-6963`, `window.ethereum`, Phantom, Rabby, OKX, Coinbase, and Solflare calls pre-popup via `MessageChannel` + `bridgeSecret`.

---

## System Architecture & Frontier Security

<p align="center">
  <img src="./docs/assets/readme/diagram_architecture_3tier.png" alt="Vantage End-to-End 3-Tier Rust Core, Bittensor Validator, and Chain 945 v3 Settlement Architecture" width="100%" />
</p>

### Core 4-Module Architecture

1. **Native Rust 3-Tier Runtime (`rust/crates/*`, `rust/tlsn-witness`):**
   - **Tier 0 Execution:** Executes pending EVM transactions in **revm 43** (`vantage-sim` over `eth_createAccessList` fork) behind `tier0_sim.rs` (`3.19 us`) and Solana transactions in **LiteSVM 0.18** (`vantage-svm` over SPL Token / p-token / Token-2022 / ATA accounts). Used by `/v1/guard` when `VANTAGE_SIMULATION_RPC_URL` / `VANTAGE_SOLANA_SIMULATION_RPC_URL` is configured.
   - **Tier 1 Script & Origin Sandbox:** Executes page scripts in **QuickJS** (`rquickjs 0.15`, `vantage-jsbox`, 2 MiB limit) against a zero-key EIP-6963 honey wallet (`1.7 ms` p50 inline / `19 ms` p50 full bundle) and scores origin URLs with **tract-onnx 0.23** (`vantage-ml`, `347.7 us`, advisory signal only, never blocks alone). `vantage-services` runs anti-SSRF probing with DNS pre-resolution, IP pinning (max 5 manual redirects, 2 MiB cap), and `BEGIN IMMEDIATE` SQLite WAL persistence.
   - **Tier 2 `vantage-tlsn` (2PC-TLS) & Witness Layer:** With `VANTAGE_TLSN_BIN` and `VANTAGE_TLSN_NOTARY_ADDR` set, Rust miners notarize `https://` targets via `rust/tlsn-witness` (`tlsn v0.1.0-beta.1`, TLS 1.2 servers, challenge nonce revealed in `X-Vantage-Nonce`). Both Rust and Python validators (`vantage_core::tlsn_witness` and `subnet/tlsn_witness.py`, pinned to `tests/fixtures/tlsn_witness_vectors.json`) verify notary key, host, path, nonce, and 10-minute freshness, scoring `Q_evid = 1.0` (verified), `0.5` (missing), or failing closed on tampering ([`tier2_tlsnotary_protocol_e2e.json`](artifacts/phase3/tier2_tlsnotary_protocol_e2e.json)). Egress witness attestations bind regional IP provenance with Ed25519 + PBQC relativistic RTT bounds: a superluminal floor of `2(d-r) / 200 km/ms` and a regional ceiling of `2(d+r) x 1.35 / 200 km/ms + 45 ms` residential jitter (`RESIDENTIAL_JITTER_BUDGET_MS = 45.0`, `subnet/validator.py:91`, `rust/crates/vantage-core/src/geo_rtt.rs:8`). Redacted 2PC-TLS presentations are separately capped at `<= 25 ms` RTT (`PBQC_MAX_REGIONAL_RTT_MS`, `subnet/zktls_bridge.py`).
   - **Standalone Asymmetric Consensus & CGNAT Relay:** `asymmetric_consensus.rs` (`subnet/asymmetric_consensus.py`) implements 1-vs-7 dominance with same-region liar slashing, wired into `BaseValidator.evaluate_step` and the Rust validator (`tests/unit/core/test_asymmetric_consensus_integration.py`, `stage_b_hardening_tests.rs`). `relay.rs` enables zero-open-port home-lab miners behind CGNAT.
2. **Bittensor v11 Subnet Bridge, Mutator & Tier-2 Browser Sandbox (`subnet/`, `scripts/deploy/`, `simulator/`):**
   - Uses **Bittensor v11 only** (`bittensor>=11.3.11,<12.0.0`, tested on `11.3.11`; zero v10 APIs) for `bt.Wallet`, `bt.Subtensor`, `bt.ServeAxon`, `bt.metagraph.fetch`, `bt.http_auth` (`btauth/1`), and `bt.SetWeights` / `bt.CommitWeights` with `version_key=SPEC_VERSION` (`CRv3` / `bittensor-drand`), paired with `CallerGuard` sr25519/Ed25519 auth, `subnet/asn_verifier.py` datacenter `0.25x` overrides, `subnet/mutator.py` polymorphic drainer generator, and isolated `UID 10001` Playwright Chromium (`BrowserPool`, `18` `iptables` + `16` `ip6tables` `OUTPUT` rules, Lightpanda CDP-compatible).
3. **Per-Epoch v3 Merkle Threat Registry (`contracts/src/VantageThreatRegistry.sol`, `api/threat_merkle.py`, `evm_registry.rs`):**
   - Deployed live on **Subtensor EVM Testnet (`Chain ID 945`, `https://test.chain.opentensor.ai`)** at `0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F` (post-audit v3 build, deploy tx `0xfff052a7...cb142f6f`, block `8649830`; [`evm_registry_v3_proof.json`](artifacts/phase3/evm_registry_v3_proof.json), `77/77` Foundry tests), anchoring OpenZeppelin `StandardMerkleTree` per-epoch threat roots with byte-for-byte parity across Solidity, Rust, Python, and TypeScript while Bittensor Subtensor remains the sole consensus source of truth.
4. **Web App, Chrome MV3 Extension, Telegram Guard & MCP Server (`web/`, `clients/`, `api/mcp_server.py`):**
   - `web/` (Next.js 16 App Router) connects live to the Rust gateway with `/api/subnet-status` Finney NetUID 682 + Chain 945 v3 telemetry, interactive Merkle Explorer, 5-preset Cloaking Diff Inspector, and EIP-6963 Pre-Click Guard.
   - `clients/extension/` intercepts EVM and Solana signing calls across `EIP-6963`, `window.ethereum`, Phantom, Rabby, OKX, Coinbase, and Solflare via `MessageChannel` + `bridgeSecret` (synced with [`web/public/vantage-guard-mv3.zip`](web/public/vantage-guard-mv3.zip)).
   - `clients/telegram/bot.py` & `web/src/app/api/telegram` deliver `/check`, `/scan`, `/tx`, `/merkle`, `/status`, and `/region` interactive Telegram protection.
   - `api/mcp_server.py` & `POST /mcp` expose JSON-RPC 2.0 **Model Context Protocol (MCP)** tools (`vantage_verify_tx`, `vantage_check_origin`, `vantage_verify_merkle_threat`) for AI wallet agents in `< 1 ms`.

---

## Quick Start

### Prerequisites

- **Rust** (`cargo >= 1.85` / tested on `1.100.1`), **Python** (`>= 3.10`, matching `pyproject.toml`), **Node.js** (`>= 20`) + **pnpm** (`>= 10`), and optionally **Docker** + **Foundry** (`forge`).

### 0. One-Command Track 1 Quickstart (`Makefile`)

```bash
git clone https://github.com/wakhidpangestu/vantage-subnet.git && cd vantage-subnet
make install && make test && make e2e && make prove-mechanism
```

Run `make help` to inspect all targets (`test-rust`, `test-py`, `test-foundry`, `test-web`, `hygiene`, `e2e`, `prove-mechanism`, `localnet`, `miners`, `validator`, `testnet-deploy`).

### 1. Single-Binary Rust Cluster & Benchmark (`rust/`)

```bash
cargo test --manifest-path rust/Cargo.toml --workspace --all-targets
cargo run --manifest-path rust/Cargo.toml -p vantage-cli -- cluster
# Or release benchmarks:
cargo build --manifest-path rust/Cargo.toml --release --workspace
python scripts/benchmarks/bench_frontier_runtime.py
```

### 2. Next.js 16 Web Dashboard (`web/`)

```bash
pnpm --dir web install --frozen-lockfile
pnpm --dir web dev
# Open http://127.0.0.1:3000 (/, /workbench, /architecture, /docs)
```

For Vercel deployments, set Root Directory to `web` (`web/vercel.json`) and server-only `VANTAGE_GATEWAY_URL=https://<your-gateway-host>` (optional `VANTAGE_API_KEY`); browser traffic proxies safely via `/api/gateway/[...path]`.

### 3. Python Bittensor v11 Bridge & Test Suite (`pytest`)

```bash
pip install -e ".[dev]"
pip install -e ".[browser]"
playwright install chromium
pip install "bittensor==11.3.11"

pytest -v
```

### 4. Isolated Docker Sandbox, VPS, Chrome MV3 & Telegram Guard

- **Isolated UID `10001` Browser Sandbox (`scripts/deploy/`):**
  ```bash
  docker compose -f scripts/deploy/docker-compose.browser-sandbox.yml up --build -d
  ```
- **VPS Rust Gateway + Caddy TLS (`scripts/deploy/vps/`):**
  Provision Ubuntu 24.04 and run `scripts/deploy/vps/bootstrap-ubuntu.sh --mode gateway` (`scripts/deploy/vps/docker-compose.gateway.yml` + `Caddyfile`).
- **Regional Egress Witnesses (`scripts/deploy/egress-witness/`):**
  Deploy across 2-3 physically separate hosts (`scripts/deploy/vps/bootstrap-ubuntu.sh --mode witness --region APAC-SG ...` or `docker compose -f scripts/deploy/egress-witness/docker-compose.yml up -d --build`) and verify via `python -m scripts.ops.verify_multi_region_egress`.
- **Chrome MV3 Extension (`clients/extension/`):**
  Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select `clients/extension/` (or unzip [`web/public/vantage-guard-mv3.zip`](web/public/vantage-guard-mv3.zip)).
- **Telegram Guard (`clients/telegram/`):**
  Run `python clients/telegram/bot.py` or configure `/api/telegram` webhook (see [`clients/telegram/README.md`](clients/telegram/README.md)).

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
| `POST /v1/merkle/proof` | Build an epoch batch (from `records` or verified scans) and return proof + `verifyThreat` calldata, or verify `root` + `proof` | `< 1 ms` |
| `POST /v1/witness/tlsn/verify` | Verify `vantage-tlsn` 2PC-TLS presentation against trusted notary keys | `~2 ms` |
| `POST /mcp` (Python gateway; Rust users run `python -m api.mcp_server`) | JSON-RPC 2.0 MCP server (`vantage_verify_tx`, `vantage_check_origin`, `vantage_verify_merkle_threat`) | `< 1 ms` (`383.26 us` avg) |

### `vantage` Single-Binary CLI (`rust/crates/vantage-cli`)

| Command | Role |
| :--- | :--- |
| `vantage cluster` | Orchestrates canary (`:8090`), 5 regional miners (`:8091..8095`), validator consensus, gateway (`:8080`), and web UI (`:3000`) |
| `vantage relay` | Authenticated CGNAT outbound pull-worker broker with `--miner-uid-bindings` |
| `vantage miner --relay-url <url>` | Residential miner operating behind CGNAT with zero open inbound TCP ports |
| `vantage validator --caller-seed <hex>` | Validator probing `uid\|hotkey@url` targets or `--relay-url` with Ed25519 / sr25519 auth |
| `vantage bench` | Runs 2,000-iteration deterministic Rust hot-path benchmarks |

---

## Monorepo Layout & Track 1 Master Repo Mapping

```text
vantage-subnet/
├── .env.example          # Documented env vars for local, VPS, witness, testnet, and Vercel
├── .github/              # SECURITY.md (probing AUP, anti-SSRF) & 6-job CI workflows
├── LICENSE               # MIT License
├── Makefile              # Standard Track 1 targets (install, test, e2e, localnet, miners, validator, testnet-*)
├── README.md             # Judge-first overview, benchmarks, architecture, quickstart & verification receipts
├── pyproject.toml        # Python >= 3.10 package, pytest config & e2e marker
├── requirements.txt      # Runtime Python dependencies synced with pyproject.toml
├── requirements-dev.txt  # Dev/test Python dependencies synced with pyproject.toml
├── requirements.lock     # Pinned deterministic CI lockfile (Python 3.12)
├── api/                  # FastAPI reference gateway, MCP server, threat Merkle & Model A economics (SQLite WAL)
├── artifacts/            # phase3/ verified proofs & roots/ published Merkle epoch batches
├── clients/              # User-facing clients: clients/extension/ (Chrome MV3 Guard) & clients/telegram/ (Guard bot)
├── contracts/            # Optional VantageThreatRegistry.sol v3 (Chain 945) + 77 Foundry tests
├── docs/                 # Technical protocol docs (mechanism.md, architecture.md, LIMITATIONS.md, incentive-design.md, economics.md, operations.md, configuration.md)
├── examples/             # Zero-dep Python & JS integrator quickstarts (/v1/check, /v1/rpc -32000, Chain 945 isDomainFlagged)
├── rust/                 # Option A Rust-first 3-tier engine (vantage-core, vantage-services, vantage-cli, vantage-sim, vantage-jsbox, vantage-svm, vantage-ml, tlsn-witness)
├── scripts/              # benchmarks/, deploy/ (sandbox, witness, VPS + Caddy), ml/, ops/, and servers/
├── simulator/            # Multi-validator Yuma + CRv3 consensus & adversarial Hard Gate simulator
├── submission/           # Track 1 submission dossier (SUBMISSION_CHECKLIST, README_DISCLOSURE, DEMO_VIDEO_SCRIPT, GTM_PITCH, PITCH_DECK, ROADMAP, SUBMISSION_ANSWERS)
├── subnet/               # Thin Python Bittensor v11 CRv3 bridge, ASN verifier, CallerGuard, probers, detector
├── tests/                # tests/unit/{core,gateway,security}/, tests/e2e/ (-m e2e enabled), and tests/fixtures/
└── web/                  # Next.js 16 App Router UI (/, /workbench, /architecture, /docs) & DESIGN.md
```

### 1:1 Mapping to Track 1 Master Repo Structure

| Track 1 Master Repo Convention | Vantage Monorepo Location | Purpose |
| :--- | :--- | :--- |
| `core/` | `subnet/` + `rust/crates/vantage-core` | Protocol synapse, Hard Gate, 5-factor scoring, `/24` & `/48` Sybil decay, ASN verifier, drainer parser, Merkle & witness verification |
| `examples/` | `examples/` + `subnet/` + `simulator/` + `scripts/ops/prove_mechanism.py` | Zero-dep Python/JS integrator quickstarts, offline 15-attack prover, runnable miner/validator nodes, CGNAT pull relay, Yuma3 CRv3 simulations |
| `submission/` | `submission/` | Checklist, disclosure, demo video script, GTM pitch, 10-slide deck, roadmap, submission answers, Checkpoint #1 & #2 dossiers |
| `docs/` | `docs/` | Formal mechanism spec (`docs/mechanism.md`), architecture, incentive design, economics, operations & configuration |
| `scripts/` | `scripts/{ops,benchmarks,deploy,servers,ml}/` | Testnet lifecycle ops, epoch root publisher, browser sandbox & VPS deploy kits, canary/witness servers, runtime benchmarks |
| `tests/` | `tests/{unit/{core,security,gateway},e2e,fixtures}/` | Unit, adversarial security, gateway, Rust-Python parity, and E2E suites (`pytest -q -m e2e tests/e2e`) |
| `Makefile` + `requirements*.txt` | Root `Makefile`, `requirements.txt`, `requirements-dev.txt` | One-command `make install && make test && make e2e` verification and localnet/testnet operator workflows |

---

## Verification & Benchmarks

### 6-Job GitHub Actions CI Matrix (`770` Total Unique Automated Tests)

| CI Job | Scope & Commands | Verified Count |
| :--- | :--- | :--- |
| **`rust`** | `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test --workspace --all-targets` (`78` core + `83` services + `1` cli + `8` revm sim + `15` QuickJS sandbox + `7` LiteSVM + `2` ONNX classifier), `vantage bench`, `18/18` cross-language parity (`12` `test_rust_parity.py` + `6` `test_mechanism_v2_parity.py`), `python scripts/ops/prove_mechanism.py --require-rust`, plus the `4` release-binary pytest (`3` live-gateway pentests + real `vantage-tlsn` TLSNotary verifier) (`0` skips) | `194` Cargo + `18` Parity |
| **`python`** | `pytest -v --ignore=tests/unit/core/test_rust_parity.py --ignore=tests/unit/core/test_mechanism_v2_parity.py` (`444` collected incl. Mechanism v2 red-team 15-attack suite, `test_prove_mechanism.py`, `test_integrator_quickstart.py`, gateway audit hardening, frontier systems, MCP/Merkle API, `api/threat_merkle.py`, epoch-root publisher, Stage B protocol hardening and the `--cheat-fraction 0.5` cheater E2E; `17` env-gated tests run zero-skip in `bittensor-v11`, `browser-prober` and `rust`; `462` unique Python tests total incl. `18` parity), zero em-dash & repo hygiene guards | `444` Python + `18` Parity = `462` |
| **`bittensor-v11`** | `tests/unit/core/test_detector_and_chain.py -k bittensor` (`2`) + `tests/e2e/test_wave7_protocol_and_yuma.py` (`34`) + `tests/unit/security/test_stage_b_protocol_hardening.py -k bittensor` (`1`, real `btauth/1`) + `tests/unit/security/test_judge_audit_validator_wiring.py -k bittensor` (`1`, Rust sr25519 signature verified by the SDK) on `bittensor==11.3.11` (`0` skips enforced) | `38` Passed (`0` skips) |
| **`browser-prober`** | `tests/e2e/test_browser_prober.py` (`16`) + live Chrome MV3 Chromium E2E `tests/e2e/test_extension_e2e.py` (`1`) on Playwright `1.65.3` (`0` skips enforced) | `17` Passed (`0` skips) |
| **`web`** | `pnpm --dir web install --frozen-lockfile`, `pnpm test` (`37/37` incl. integrator quickstarts, Yuma v2 mirror parity, Finney NetUID 682 + Chain 945 v3 Merkle parity, Telegram `@vantage_subnet_bot` guard, gateway proxy hardening, and UI input validation), `tsc --noEmit`, `next build` | `37/37` Passed |
| **`foundry`** | `forge build && forge test -vv --gas-report` (`30` core + `1` core invariant + `27` Merkle roots + `2` roots invariants + `16` 3-pass audit + `1` deploy script, unchanged; the CI `forge` build prints `76 tests passed` because it reports the two `VantageThreatRegistryRootsInvariantTest` invariants as one invariant run, both `[PASS]` in the log) | `77/77` Passed |

### Empirical Benchmarks & Receipts

- **Frontier Runtime Suite (`python scripts/benchmarks/bench_frontier_runtime.py`, compiled `vantage` release binary):**
  - **Rust release (`2,000` iters):** `payload_parse` `1.80 us` (`554,415.92 ops/s`), `registry_compute_report_id` `2.30 us` (`435,634.94 ops/s`), `tier0_evm_sim` `3.19 us` (`313,194.90 ops/s`), `tier0_solana_sim` `3.20 us` (`312,509.77 ops/s`), `tier1_ast_classifier` `4.54 us` (`220,337.12 ops/s`), `drainer_analyze_html` `37.97 us` (`26,338.49 ops/s`), `reward_yuma_consensus_4epoch` `110.28 us` (`9,067.86 ops/s`), `pbqc_redacted_tls_verify` (`12,023 B < 32 KB`, `200` iters) `235.79 us` (`4,241.10 ops/s`), `egress_witness_sign_verify` (`200` iters) `730.16 us` (`1,369.56 ops/s`).
  - **Python runtime:** `tier0_evm_sim` `366.74 us` (`1,000` iters), `mcp_verify_tx` `383.26 us` (`1,000` iters), `pbqc_redacted_tls_verify` (`1,401 B < 32 KB`, `100` iters) `3,785.21 us`.
- **Playwright `BrowserPool` ([`artifacts/phase3/browser_pool_benchmark.json`](artifacts/phase3/browser_pool_benchmark.json)):** `2.38x` throughput (`6.81` vs `2.87 probes/s`), `3.73x` lower p50 latency (`360.94 ms` vs `1,346.45 ms`), `53.5%` lower peak RAM (`607.23 MB` vs `1,305.32 MB`), `0` context leaks, `100%` accuracy across 24 concurrent probes.
- **Live Top-20 DeFi + Held-Out Wild Drainer Corpus ([`artifacts/phase3/wild_corpus_benchmark.json`](artifacts/phase3/wild_corpus_benchmark.json)):** `20/20` Top-20 DeFi HTTP 200 fetches (`0` WAF blocks, `110` external JS bundles, `240.40 ms` p50 / `2,609.96 ms` p95 parse, **`0/20` (`0.0%`) live DeFi false positives**, `9/20` raw Web3 signal sites before multi-region diff-cloaking), paired with `20/20` (`100%`) held-out wild drainer recall, `0/10` benign FP, and `F1 = 1.0` (plus `73`-case DeFi/drainer benchmark `F1 = 1.0`).

---

## Live Testnet NetUID 682 Identities & Phase 3/4 Status (Dec 15 Mechanism v2 + Residential CGNAT Live Settlement)

### Live Finney Testnet `NetUID 682` Neuron Roster (`8` UIDs, Settled `last_step = 8,664,943`, Verified `head_block = 8,664,964`)

| UID | Role | SS58 Hotkey | SS58 Coldkey | Axon / Live Post-Reveal Status (Dec 15) |
| :-: | :--- | :--- | :--- | :--- |
| **`0`** | **Owner / Validator #1 + `reserve_burn_uid = 0`** (Mechanism v2, CRv3) | `5FqQGQrk2Ym631Sgu59kNb44UosYJW5iG86rahHkcsxmGyMq` | `5FWWN9pvuSCcta7a9HtuFNWPvD7JTCmqU3nfoyZeNVq8yzxQ` | `validator_permit: true`, `active: true`, `div = 1.000000`, **on-chain incentive `0.085161` (`8.52%` reserve burn, `5581 / 65535`, `160.1710` TAO-alpha)**; CRv3 commits `8664293-0009`, `8664432-0006`, `8664541-0006` (reveals `8,664,588` & `8,664,589`, settled `last_step = 8,664,943`) |
| **`1`** | Validator #2 (Independent) | `5GqHkNazZZYh9QGKGwsryciCMACgXPFmUBx6cyGQepQP1B82` | `5Ca1uHkUFSAf8pxeCEnMa84PsSDtSx5U5Rbxg51zRKrmCT3u` | `validator_permit: true`, inactive; historical CRv3 reveal `8616333-0008` (round `34645029`, `0.40 tTAO` stake) |
| **`2`** | Legacy APAC-ID Miner | `5HDku9dz9En1C3E9EdmhAEta2gopQzF3Q89DE3EGdF4Q1gjL` | `5FWWN9pvuSCcta7a9HtuFNWPvD7JTCmqU3nfoyZeNVq8yzxQ` | No axon, inactive; settled incentive **`0.0000`**; shares owner coldkey* |
| **`3`** | Legacy EU-DE Miner | `5HgBmYKmAVtxAzgikW1YW1zyHbbv7ZbNgzkZR5FL6eNhy1g3` | `5FWWN9pvuSCcta7a9HtuFNWPvD7JTCmqU3nfoyZeNVq8yzxQ` | No axon, inactive; settled incentive **`0.0000`**; shares owner coldkey* |
| **`4`** | **APAC-ID Residential CGNAT Miner** (`103.26.188.5`, `AS142319`, outbound `vantage relay`) | `5FvErcTzsCnD16NZZFGFwnV1mBWYLeJH5KVecSAPhN3fpwf9` | `5EfJTPSeYFCSbqPU25Hxn1T2gbUWBit1qG13bwLwy27sTfS1` | **Outbound CGNAT relay (`1.0x` residential tier)** on independent coldkey; **settled on-chain incentive `0.828061` (`82.81%`, `54267 / 65535`, `122.2236` TAO-alpha)** |
| **`5`** | Legacy US-DC Canary-Failing Adversary | `5G6ttbtwr3mWDtgE1QJTgBgmYEX9mmviwzYmCQZXoeGQkP22` | `5GNNDknvaE4kCASvmV2hribP6KvSTHZ6qAkXz4CxGukZKnf6` | No axon, inactive; settled incentive **`0.0000`** (slashed by canary trap) |
| **`6`** | **APAC-ID Datacenter Miner** (Azure SG, `AS8075`) | `5ELXZ6TuUGKVPUwfyBH837oaSBaGfJbQw1pBRELFMqipu9AG` | `5EPJ5dPUzkAc6eJYCbPTgEjpouzaCWdhxTNyU8DGH79SrmaY` | **`48.193.41.41:8091`**, `btauth/1`, `0.25x` datacenter cap on independent coldkey; **settled on-chain incentive `0.083528` (`8.35%`, `5474 / 65535`, `12.3296` TAO-alpha)** |
| **`7`** | **APAC-SG Datacenter Miner** (Azure HK, `AS8075`) | `5DRmpwMAYY7heW5f5E6dYprPAbJfVtMm3JKY9MwscubWb4mU` | `5HKoJ7Bqr3nkaX5DMG3VLTgZZD7Hsn6f1Ho9noBu6oSVkBES` | **`20.205.40.66:8092`**, `btauth/1`, `0.25x` datacenter cap on independent coldkey; **settled on-chain incentive `0.003220` (`0.32%`, `211 / 65535`, `0.4774` TAO-alpha)** |

*Verified Dec 15 Mechanism v2 + Residential CGNAT Settlement (`last_step = 8,664,943`, verified at `head_block = 8,664,964`, archived in [`artifacts/phase3/testnet_proof.json`](artifacts/phase3/testnet_proof.json)): Validator #1 (`UID 0`) submitted CRv3 commits `8664293-0009`, `8664432-0006`, and `8664541-0006` (`sdk_version = 11.3.11`, `spec_version = 2010`), revealed on-chain at blocks `8,664,588` (`[(0, 20519), (4, 65535), (6, 8017), (7, 546)]`) and `8,664,589` (`[(0, 6740), (4, 65535), (6, 6611), (7, 256)]`). At `last_step = 8,664,943`, Residential CGNAT `UID 4` (`103.26.188.5`, `AS142319`, `1.0x`) earned **`0.828061` (`82.81%`, `122.2236` TAO-alpha)**, Mechanism v2 `reserve_burn_uid = 0` earned **`0.085161` (`8.52%`, `div = 1.0`, `160.1710` TAO-alpha)**, Azure SG `UID 6` (`0.25x`) earned **`0.083528` (`8.35%`, `12.3296` TAO-alpha)**, and Azure HK `UID 7` (`0.25x`) earned **`0.003220` (`0.32%`, `0.4774` TAO-alpha)**. Across `9` live blind canary challenges (`canary_challenges_total = 9`, `false_positive_total = 0`), the `07:33:17Z` blind canary round produced `weights = {4: 0.916874, 6: 0.081323, 7: 0.001803, 0: 0.0}` as `UID 4` cleared the `0.60` quality target. When local WSL `UID 4` later idled, Epoch 43 explicitly proved the reserve-burn fallback on-chain (`ONCHAIN_WEIGHTS_UID0: [(0, 65535), (6, 9749), (7, 6296)]`, `reserve_burn_share = 0.80332`). On-chain hyperparameters are LIVE (`LiquidAlphaOn = True` [`8652966-0009`], `CommitReveal = True (period=1)`, `Yuma = 3`, `WeightsVersion = 2010` [`8652969-0007`], `immunity_period = 5000`).*

*\*Remaining operator step before final judging (`Jan 12 - Jan 16, 2027`): retire or re-register legacy `UID 2` and `UID 3` onto independent coldkeys. Note: Azure VMs (`48.193.41.41` and `20.205.40.66`) are parked (`VM deallocated`) between Dec 15 and Jan 5, 2027 to conserve Azure Student credits ahead of the continuous Jan 12 - Jan 16 judging window, while [`https://vantage-subnet.vercel.app`](https://vantage-subnet.vercel.app) stays online 24/7 in `live_finney_rpc` + updated Dec 15 fallback snapshot mode.*

### External Deployment Gates (`3/4` Verified, Gate 3 Single-Region Residential CGNAT Proven Live On-Chain)

Tracked via `scripts/ops/checkpoint2_readiness.py` (`VERIFIED_LOCAL: VERIFIED`; Gate 1, Gate 2, and Gate 4 verified; Gate 3 single-region Residential CGNAT proven live on-chain, multi-region expansion planned):

1. **Gate 1 - Live Docker Sandbox Runtime (`VERIFIED`, Dec 7, 2026 `19:32 UTC`):** Non-root `UID 10001`, `18` `iptables` + `16` `ip6tables` `OUTPUT` lines (`17` IPv4 + `15` IPv6 active rules blocking metadata, RFC1918, NAT64, Teredo, 6to4, ULA, and UDP/DNS), and hardened Profile B EIP-6963 sentinel (`0xf729269Db8F6A2D16C954E07F574C7C04c2cC24B`, zero keys) verified in [`artifacts/phase3/docker_sandbox_proof.json`](artifacts/phase3/docker_sandbox_proof.json).
2. **Gate 2 - Live Bittensor Finney Testnet `NetUID 682` (`VERIFIED`):** Registered `NetUID 682` (`Vantage`) on `wss://test.finney.opentensor.ai:443` ([Polkadot.js Finney Explorer](https://polkadot.js.org/apps/?rpc=wss%3A%2F%2Ftest.finney.opentensor.ai%3A443#/explorer/query/8664964), `block 8606585` / `8606585-0006`), on-chain identity (`8606593-0005`), enabled CRv3 (`period=1`) + Yuma3 + Liquid Alpha (`8652966-0009`) + `weights_version=2010` (`8652969-0007`), scaled to **`8` neurons (`6` distinct coldkeys, `8` distinct hotkeys)**, and settled Dec 15 Mechanism v2 + Residential CGNAT emissions at `last_step = 8,664,943` (verified `head_block = 8,664,964`, [`artifacts/phase3/testnet_proof.json`](artifacts/phase3/testnet_proof.json)): `UID 4` (`1.0x` residential CGNAT = `0.828061` / `122.2236` TAO-alpha), `UID 0` (`reserve_burn_uid = 0` = `0.085161` / `160.1710` TAO-alpha), Azure SG `UID 6` (`0.25x` = `0.083528`), Azure HK `UID 7` (`0.25x` = `0.003220`), plus live [`VantageThreatRegistry.sol`](contracts/src/VantageThreatRegistry.sol) v3 on **Subtensor EVM Testnet (`Chain ID 945`)** at `0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F` (`77/77` Foundry verified in [`artifacts/phase3/evm_registry_v3_proof.json`](artifacts/phase3/evm_registry_v3_proof.json)).
3. **Gate 3 - Residential Egress & Multi-Region Expansion (`SINGLE-REGION LIVE ON-CHAIN; MULTI-REGION PLANNED`):** Single-region Residential CGNAT (`APAC-ID`, `UID 4`, `103.26.188.5`, `AS142319`, `1.0x` via outbound `vantage relay`) vs Datacenter (`UID 6` Azure SG + `UID 7` Azure HK, `AS8075`, `0.25x`) is **NOW PROVEN LIVE ON-CHAIN** at `last_step = 8,664,943`. Multi-region expansion to independent community residential/mobile operators across additional regions (`LATAM-BR`, `EU-DE`, etc.) + signed multi-host `egress_proof.json` remains planned for the Jan 5 - Jan 16 continuous window and post-hackathon rollout.
4. **Gate 4 - Public Web Dashboard & Gateway URL (`VERIFIED`):** Live HTTPS portal deployed at [`https://vantage-subnet.vercel.app`](https://vantage-subnet.vercel.app) running 24/7 in `live_finney_rpc` + Dec 15 fallback snapshot mode (`8,664,943` / `8,664,964`) while Azure VMs are parked (`VM deallocated`) between Dec 15 and Jan 5, 2027, and switching automatically to `live_gateway` (`/api/gateway/health` -> `https://48-193-41-41.sslip.io`) whenever the Azure gateway host is online.

*Roadmap primitives scheduled for Phase 4:* 4-leaf `TranscriptCommitment` runtime wire-up (currently unit-tested in `vantage-core`), `vantage-tlsn` 2PC-TLS witness proving from the Python miner (Rust miners produce them; Rust and Python validators verify and score them), zkVM STARK / Noir `/24` proofs, permissionless ZK verifier extension for `VantageThreatRegistry.sol`, and live Stripe/x402 commercial billing (`live_billing_enabled: false`).

---

## Documentation Index

- [Known Limitations & Honest Boundaries](docs/LIMITATIONS.md) : Candid operational boundaries (AS8075 datacenter cap, `app_layer_only` vs `http_direct_fallback`, `vantage-tlsn` fallback, Merkle cadence, Single-Mech + Liquid Alpha trade-off, canary port `:8090`, VM parking schedule)
- [Formal Mechanism Specification](docs/mechanism.md) : Verifier-vs-solver asymmetric cost proof, Hard Gate & scoring math, 15-row red-team Attack -> Defense -> Test matrix, mechanism v2 (UID 0 reserve burn, blind canaries, cross-prefix collusion, false-positive penalty), Single-Mech + Liquid Alpha rationale, 3-way parity, `18% / 41% / 41%` emission split & Yuma3 collusion proof
- [Integrator Quickstarts (`examples/`)](examples/integrator_quickstart.py) : Zero-dependency Python ([`integrator_quickstart.py`](examples/integrator_quickstart.py)) and JavaScript ([`integrator_quickstart.mjs`](examples/integrator_quickstart.mjs)) examples for `/v1/check`, `/v1/rpc` `-32000`, and Chain 945 `isDomainFlagged(bytes32)`
- [Operations Runbook](docs/operations.md) : Run the stack, deploy the registry to chain 945, publish epoch roots, move to quorum governance, pre-deployment checklist
- [Configuration Reference](docs/configuration.md) : Every environment variable the code reads, with defaults and which component uses it
- [Smart Contract](contracts/README.md) & [Security Review](contracts/audit/2026-12-13-solidity-auditor.md) : `VantageThreatRegistry` v3 API, governance model, live chain 945 deployment (`0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`, `77/77` Foundry) and 3-pass audit report
- [Architecture](docs/architecture.md) : Option A Rust-first hybrid runtime, crate topology, Playwright EIP-6963 sandbox & Bittensor v11 CRv3 bridge
- [Incentive Design](docs/incentive-design.md) : Hard Gate, 5-factor `score_response`, `1.0x`/`0.25x` multipliers, prefix-level `/24` & `/48` Sybil decay, Yuma CRv3 & Threat Model
- [Economics & Tokenomics](docs/economics.md) : Reconciled Model A (`$2,250 MRR` / `750,000` scans BEP), Finney `192.0563 TAO` registration burn, competitive TCO & Alpha ROI sensitivity
- [Extension Guide (`clients/extension/README.md`)](clients/extension/README.md) & [Telegram Guard (`clients/telegram/README.md`)](clients/telegram/README.md) : Chrome MV3 wallet guard & Telegram bot setup
- [Security & AUP](.github/SECURITY.md) & [Compliance & Disclosures](submission/COMPLIANCE_AND_DISCLOSURES.md) : Read-only probing, Rust/Python anti-SSRF, telemetry provenance & licensing
- [Design System (`web/DESIGN.md`)](web/DESIGN.md) & [VPS Runbook](scripts/deploy/vps/README.md) : Visual tokens and multi-region VPS + Vercel deployment runbook
- **Track 1 Submission Dossier (`submission/`):** [Submission Checklist](submission/SUBMISSION_CHECKLIST.md), [Hackathon Disclosure](submission/README_DISCLOSURE.md), [Demo Video Script](submission/DEMO_VIDEO_SCRIPT.md) ([Pitch Video 01:14](https://youtu.be/jQbbuxBjKwk), [Live Demo Video 02:33](https://youtu.be/bHSW1bOWP6M)), [GTM & Market Sizing](submission/GTM_PITCH.md), [Pitch Deck (10 Slides)](submission/PITCH_DECK.md), [Execution Roadmap](submission/ROADMAP.md), [Submission Answers](submission/SUBMISSION_ANSWERS.md), [User Flows](submission/USER_FLOWS.md), [Checkpoint #2 Prototype Dossier](submission/PROPOSAL_CHECKPOINT_2.md) ([PDF Edition](submission/Vantage_Checkpoint_2_Prototype.pdf)), [Checkpoint #1 Proposal](submission/PROPOSAL_CHECKPOINT_1.md) ([PDF Edition](submission/Vantage_Checkpoint_1_Proposal.pdf))

---

## Hackathon disclosure

In accordance with the **2026 Bittensor Global Hackathon (HackQuest) Submission Rules** (mirrored verbatim in [`submission/README_DISCLOSURE.md`](submission/README_DISCLOSURE.md) and [`submission/SUBMISSION_ANSWERS.md`](submission/SUBMISSION_ANSWERS.md)):

- **Track:** Track 1 (Build a Subnet)
- **Timeline:** November 27, 2026 00:00 UTC+8 through January 12, 2027 15:59 UTC+8 (14:59 WIB)
- **Prior work & AI-assisted development disclosure:** None. All application source code in this repository (`rust/`, `subnet/`, `simulator/`, `api/`, `web/`, `clients/`, `contracts/`, `scripts/`, `tests/`, `docs/`, and `submission/`) is **100% net-new codebase authored during the 2026 Bittensor Global Hackathon** (work began **2026-12-02**, zero pre-existing prior code) specifically for Track 1 (Build a Subnet). AI coding and security-review assistants were used during development and audit hardening; see the full disclosure in [`submission/README_DISCLOSURE.md`](submission/README_DISCLOSURE.md) and [`submission/COMPLIANCE_AND_DISCLOSURES.md`](submission/COMPLIANCE_AND_DISCLOSURES.md).
- **Pre-existing third-party FOSS libraries only:** External dependencies consist exclusively of standard public open-source libraries, crates, and toolchains pinned in `rust/Cargo.lock`, `requirements.lock`, and `web/pnpm-lock.yaml`:
  - **Rust crates:** `tokio`, `axum`, `tower-http`, `reqwest` + `rustls`, `rusqlite` (`bundled`), `revm` (`43.0.3`), `rquickjs` (`0.15`), `litesvm`, `tract-onnx`, `tlsn` (`v0.1.0-beta.1` in `rust/tlsn-witness`), `serde` / `serde_json`, `clap`, `hmac`, `sha2`, `tiny-keccak`, `ed25519-dalek`, `subtle`, `ipnet`, `idna`, `regex`, `chrono`, `uuid`, `tracing`.
  - **Python packages:** `bittensor>=11.3.11,<12.0.0` (`bittensor-drand`), `fastapi`, `uvicorn`, `pydantic`, `httpx`, `beautifulsoup4`, `playwright>=1.65.3`, `pytest`.
  - **Web & smart contract toolchains:** `next` (Next.js 16), `react` (React 19), `tailwindcss`, `lucide-react`, `recharts`, `three` / `cobe`, Foundry (`forge`), OpenZeppelin `StandardMerkleTree` leaf parity, and Solidity `0.8.24`.
- **License:** Released under the MIT License ([`LICENSE`](LICENSE)).
