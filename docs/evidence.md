# Evidence and Receipts

Cross-references: [README](../README.md) | [Mechanism](mechanism.md) | [Limitations](LIMITATIONS.md) | [Operations](operations.md)

The detailed proof behind the README: on-chain receipts, benchmarks, the attack matrix, the API and CLI reference, the repository map, the CI matrix and the testnet roster. On-chain scores are the settled Dec 15, 2026 values unless a row says otherwise, not a live feed. The newest reading, from Dec 25, is under the [roster](#live-testnet-netuid-682-identities--phase-34-status-dec-15-mechanism-v2--residential-cgnat-live-settlement).

## On-chain proof summary and rubric map

Built for the **2026 Bittensor Global Hackathon (Track 1: Build a Subnet)** ([Final Cutoff: Jan 19, 2027 23:59 UTC+8 / 22:59 WIB](../submission/SUBMISSION_CHECKLIST.md); Finney NetUID 682 neurons running since **Dec 23, 2026**, planned to **Jan 23, 2027**). Videos: **[Pitch Video (01:12)](https://youtu.be/QcQGquOzdqk)** · **[Demo Video (01:07)](https://youtu.be/C5SYoOmjCgY)** · **[Live Portal](https://vantage-subnet.vercel.app)**.

### Verify Everything in 60 Seconds (Live On-Chain Proof Summary)

| Check | Verified Dec 15, 2026 Result | Reproducible Evidence |
| :--- | :--- | :--- |
| **Live NetUID 682 Hyperparameters** | Live on-chain settings: `liquid_alpha_enabled=True` (`8652966-0009`) + `weights_version=2010` (`8652969-0007`) + `commit_reveal_weights_enabled=True` (`period=1`) + `yuma_version=3` | [`artifacts/phase3/testnet_proof.json`](../artifacts/phase3/testnet_proof.json), [`finney_block_8703021_comparison.json`](../artifacts/phase3/finney_block_8703021_comparison.json) |
| **Live `1.0x` Residential CGNAT vs `0.25x` Cloud** | Settled at **`last_step = 8,664,943`** (verified `head_block = 8,664,964`): **`UID 4`** (`AS142319`, outbound `vantage relay`, `1.0x`) = **`0.828061` (`82.81%`, `122.2236` TAO-alpha)** vs Azure Indonesia **`UID 6`** (`0.25x`) = **`0.083528` (`8.35%`)** and Azure HK **`UID 7`** (`0.25x`) = **`0.003220` (`0.32%`)** | CRv3 `8664293-0009`, `8664432-0006`, `8664541-0006`; reveals `8,664,588` & `8,664,589` |
| **Live Reserve Burn (`UID 0`) & Blind Canaries** | Settled **`UID 0` = `0.085161` (`8.52%` on-chain reserve burn, `div=1.0`, `160.1710` TAO-alpha)**; **`9` live blind canaries** (`07:33:17Z` `weights={4: 0.916874, 6: 0.081323, 7: 0.001803, 0: 0.0}`); when `UID 4` later idled, Epoch 43 burned `80.33%` to `UID 0` (`ONCHAIN_WEIGHTS_UID0: [(0, 65535), (6, 9749), (7, 6296)]`) | [`submission/README_DISCLOSURE.md`](../submission/README_DISCLOSURE.md), [`docs/LIMITATIONS.md`](LIMITATIONS.md) |
| **16-Attack Prover & 3-Way Parity** | **`16/16` attacks PASS**, `0 / 1,000,000` drift across Python / Rust / TypeScript | `make prove-mechanism` |
| **CI Matrix, Registry v3 & Open License** | **`854` automated tests across `6/6` CI jobs**, **`77/77` Foundry** on Chain 945 `0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`, `0` em-dashes, **MIT License** | [`.github/workflows/ci.yml`](../.github/workflows/ci.yml), [`LICENSE`](../LICENSE) |

| Track 1 Rubric Pillar | Weight | Verified Implementation on `main` (Plus Honest On-Chain Boundary) | Primary Evidence |
| :--- | :---: | :--- | :--- |
| **Incentive Mechanism** | **30%** | Single-mechanism (all 256 UIDs) + Liquid Alpha ON + Mechanism v2: fail-closed Hard Gate (`0.0`), 5-factor `score_response`, quality-floored Reserve Burn to `UID 0` (`QUALITY_EMISSION_TARGET = 0.60`), automated `1.0x` residential vs `0.25x` datacenter ASN/CIDR override (`0.50x` unverified), `/24` IPv4 & `/48` IPv6 Sybil `1/k` decay + cross-prefix mirror/relay collusion `1/N` decay before `^2` sharpening (`WEIGHTS_POWER = 2.0`), asymmetric false-positive trust penalty (`0.50`), always-on 5-kit blind canary rotation, `800 ms` latency floor, PBQC RTT physics (redacted TLS presentation cap `<= 25 ms`; geo-RTT `2(d+r) x 1.35 / 200 km/ms + 45 ms` jitter budget), `vantage-tlsn` 2PC-TLS `Q_evid` (`1.0` / `0.5` / fail-closed), 3-way Py/Rust/TS fixed-point parity (`0 / 1,000,000` drift), Yuma3 + CRv3 (`bittensor-drand`), `18% / 41% / 41%` emission split. **Live on NetUID 682:** `commit_reveal_weights_enabled=True`, `commit_reveal_period=1`, `yuma3_enabled=True`, `liquid_alpha_enabled=True`, `weights_version=2010`, `immunity_period=5000`. | [`docs/mechanism.md`](mechanism.md), [`subnet/reward.py`](../subnet/reward.py), [`scripts/ops/prove_mechanism.py`](../scripts/ops/prove_mechanism.py) |
| **Technical Execution** | **25%** | **Option A Hybrid Rust-First 3-Tier Runtime:** Tier 0 `revm 43` EVM + `LiteSVM 0.18` Solana; Tier 1 `rquickjs 0.15` 2 MiB honey wallet + `tract-onnx 0.23` origin classifier; Tier 2 `UID 10001` isolated Chromium (`18` `iptables` + `16` `ip6tables` rules) + `vantage-tlsn` 2PC-TLS (`tlsn v0.1.0-beta.1`); non-cloaked phishing detector (`phishing_risk`); Chrome MV3 `-32000` firewall; AI Agent MCP server; Telegram Guard (`@vantage_subnet_bot`, navbar **Try** dropdown); zero-dep Python/JS integrator quickstarts (`examples/`); Subtensor EVM Chain 945 v3 (`0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`, `77/77` Foundry). Zero legacy Bittensor v10 APIs (`bittensor>=11.3.11,<12.0.0` v11 only), zero secrets, **`854` CI tests** across 6/6 green jobs. | [`Makefile`](../Makefile), [`.github/workflows/ci.yml`](../.github/workflows/ci.yml), [`docs/architecture.md`](architecture.md) |
| **Market & Bittensor Fit** | **15% + 10%** | **Chainalysis 2026:** `$14B - $17B+` scams (impersonation scams `+1,400%` YoY), `>$3.4B` hacks. **Scam Sniffer:** `$494M` (2024) / `$83.85M` (2025, `106,106` victims, Permit/Permit2 `38%` of losses in cases `>$1M`). **Grand View Research:** `$6.37B` (2025) -> `$31.3B` (2033, `22.4% CAGR`). Geo-cloaking requires unblockable residential/mobile ASNs that cloud-only crawlers lack; outbound CGNAT pull relay unlocks global home-lab supply. | [`submission/GTM_PITCH.md`](../submission/GTM_PITCH.md), [`rust/crates/vantage-services/src/relay.rs`](../rust/crates/vantage-services/src/relay.rs) |
| **Sustainability & GTM** | **10% + 10%** | **First 3 Target Customers:** (1) Consumer Self-Custody Browser Wallets, (2) Web3 RPC & Security Infra, (3) Regional Licensed Exchanges & Bittensor Agent Subnets (via MCP). Reconciled Model A: `$0.35 - $0.65 / 1k` COGS vs `$2.50 - $4.00 / 1k` revenue (`80% - 85%` GM), `$1,800/mo` fixed ops, **`$2,250 MRR` BEP** (`live_billing_enabled: false`), **`192.0563 TAO`** live Finney registration benchmark, and **`50 / 30 / 20`** net-surplus dTAO Alpha flywheel. | [`docs/economics.md`](economics.md), [`submission/ROADMAP.md`](../submission/ROADMAP.md), [`submission/PITCH_DECK.md`](../submission/PITCH_DECK.md) |

### Limitations & 16-Attack Proof (Read First)

Candid boundaries live in [`docs/LIMITATIONS.md`](LIMITATIONS.md) and [`submission/README_DISCLOSURE.md`](../submission/README_DISCLOSURE.md): single-region Residential CGNAT (`APAC-ID`, `UID 4`, `AS142319`, `1.0x`) vs Azure datacenter (`UID 6`/`UID 7`, `AS8075`, `0.25x`) and `UID 0` reserve burn are now proven live on-chain at `last_step = 8,664,943`; multi-region community residential expansion (`LATAM-BR`, `EU-DE`, etc.) remains planned for the Dec 23 - Jan 23 window; `UID 6` runs `app_layer_only` and `UID 7` / `UID 4` `http_direct_fallback`; Azure VMs were off (`VM deallocated`) from Dec 15 to Dec 23, 2026 to save Azure Student credits. They have run since then and are planned to run to Jan 23, 2027 while `https://vantage-subnet.vercel.app` runs 24/7 in `live_finney_rpc` + Dec 15 fallback snapshot mode; a missing `vantage-tlsn` witness scores `Q_evid = 0.5` (tampered = `0.0`); and the gateway SQLite Merkle root runs ahead of operator-anchored Chain 945 epoch roots. Reproduce every row below offline with `make prove-mechanism` (or `python scripts/ops/prove_mechanism.py --json`).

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
| 16 | Fixed verdict without looking | `detection_skill` on blind canaries | skill `0.0000` |

Parity: Python `subnet/reward.py` == Rust `vantage parity-json` == TS `yuma-mirror.ts`, `0` unit drift out of `1,000,000`. Integrators: [`examples/integrator_quickstart.py`](../examples/integrator_quickstart.py) and [`.mjs`](../examples/integrator_quickstart.mjs) (`/v1/check`, `/v1/rpc` `-32000`, `isDomainFlagged(bytes32)`).

---

## Measured Benchmarks & Verification Overview

The `vantage bench` timings are from [CI run 51738676042](https://github.com/wakhidpangestu/vantage-subnet/actions/runs/51738676042) (Dec 25, 2026); Python timings are from a 4-core Linux machine the same day. Timings vary by machine. Commands: `python scripts/benchmarks/bench_frontier_runtime.py`, `cargo test`, `forge test`, `pytest`, and `pnpm --dir web test`:

| Runtime Component | Engine / Scope | Measured Avg Latency | Throughput / Verification |
| :--- | :--- | :--- | :--- |
| **Payload Parse Hot Path** | Rust release (`vantage bench`, 2,000 iters) | `0.97 us` | `1,028,127.51 ops/s` |
| **Registry Report ID (Keccak-256)** | Rust release (`vantage bench`, 2,000 iters) | `2.13 us` | `468,973.53 ops/s` |
| **Tier-0 `revm` execution on a live fork** | `revm 43` via `vantage simulate` (`vantage-sim`), Ethereum mainnet, 6 wallet txs x 3 runs | warm `30 us` median / cold `503 ms` median (2 RPC reqs) | `6/6` verdicts as expected, `6/6` identical to node `eth_call` ([`tier0_revm_mainnet_fork.json`](../artifacts/phase3/tier0_revm_mainnet_fork.json)) |
| **Tier-0 calldata pre-filter** | Rust release (`tier0_sim.rs`, static decoder, 2,000 iters) | `2.07 us` | `484,166.54 ops/s` (`Permit2`, `ERC-20`, `Seaport`, address poisoning; no execution) |
| **Tier-0 Solana execution on a live fork** | `LiteSVM 0.18` via `vantage-svm`, mainnet USDC holder, real `p-token` program, 7 txs | warm `7.9 ms` median (incl. VM boot) / cold `194 ms` median (1 RPC req) | `7/7` verdicts as expected, `6/6` identical to node `simulateTransaction` ([`tier0_solana_litesvm_mainnet_fork.json`](../artifacts/phase3/tier0_solana_litesvm_mainnet_fork.json)) |
| **Tier-0 Solana instruction pre-filter** | Rust release (`tier0_sim.rs`, static decoder, 2,000 iters) | `1.72 us` | `581,460.26 ops/s` (`SetAuthority`, binary SPL drain; no execution) |
| **Tier-1 QuickJS sandbox** | QuickJS via `rquickjs 0.15` (`vantage-jsbox`), 2 MiB limit, zero-key EIP-6963 honey wallet | `1.7 ms` p50 inline scripts / `19 ms` p50 full bundles | `F1 = 1.000` on 28 functional kits vs `0.778` static parser; `0` FP on live top-20 DeFi ([`tier1_quickjs_benchmark.json`](../artifacts/phase3/tier1_quickjs_benchmark.json)) |
| **Tier-1 ML origin classifier** | ONNX logistic regression over hashed host n-grams, `tract-onnx 0.23` (`vantage-ml`) | `347.7 us` per host | Trained on lists up to 13 December, tested on later domains: flags `51.9%` of `4,147` new MetaMask and `13.5%` of `2,064` new Scam Sniffer domains, `1.5%` of `650` crypto sites and `0.08%` of `100,000` popular sites wrongly. Flags `11/20` leading DeFi sites on name alone, so known sites are checked first. Risk signal only, never blocks alone ([`origin_model.json`](../artifacts/real_world/origin_model.json)) |
| **Tier-1 static lexer pre-filter** | Rust release (`tier1_sandbox.rs`, 2,000 iters) | `3.33 us` | `300,106.27 ops/s` (no execution) |
| **Static HTML Drainer Analysis** | Rust release (`drainer.rs`, 2,000 iters) | `28.58 us` | `34,990.59 ops/s` |
| **4-Epoch Yuma + CRv3 Consensus** | Rust release (`consensus.rs`, 2,000 iters) | `75.60 us` | `13,228.10 ops/s` (`u16_sum == 65535`) |
| **Tier-2 `vantage-tlsn` Witness (2PC-TLS)** | `tlsn v0.1.0-beta.1` (`rust/tlsn-witness`), separate notary & prover processes, live HTTPS servers | `1.3 s` median notarization (16 KiB), `18.8 s` at 160 KiB; `2 ms` verify | `7/8` servers notarized & verified (Subtensor Chain 945 RPC, ETH/SOL RPC, Coinbase, Uniswap, Lido, Aave); tampered & untrusted rejected via `/v1/witness/tlsn/verify` ([`tier2_tlsnotary_witness.json`](../artifacts/phase3/tier2_tlsnotary_witness.json)) |
| **Redacted TLS & PBQC RTT Bounds** | Rust release (`12,023 B < 32 KB`, redacted TLS presentation cap `<= 25 ms`, `200` iters) | `232.05 us` | `4,309.50 ops/s` (`200 km/ms` fiber bound) |
| **Egress Witness Attestation** | Rust release (Ed25519 witness attestation layer, `200` iters; separate from Bittensor sr25519 auth) | `775.06 us` | `1,290.22 ops/s` (cryptographic egress IP witness) |
| **Python Tier-0 EVM Sim & MCP RPC** | Python (`api/tier0_guard.py`, `api/mcp_server.py`, 1,000 iters) | `351.28 us` / `323.33 us` | JSON-RPC 2.0 `vantage_verify_tx` & Merkle proof tools |
| **Python Redacted TLS + PBQC Verify** | Python (`1,401 B < 32 KB`, 100 iters) | `3,476.60 us` | Ed25519 notary + Merkle redaction + RTT check |
| **Automated Test Suite (6 CI Jobs)** | Cargo `202` + Python `513` (`494` + `19` Parity) + Foundry `77` + Web `62` | **854 Unique Tests** | `0` failures, `0` em-dashes across tracked files |

### 1-Command Local Verification Suite (For Judges)

Reproduce every Rust, Solidity, Python, Web, MCP, mechanism prover, and benchmark receipt locally via the root [`Makefile`](../Makefile):

```bash
git clone https://github.com/wakhidpangestu/vantage-subnet.git && cd vantage-subnet
make install && make test && make e2e && make prove-mechanism
make test-foundry   # optional: runs 77/77 Foundry tests when forge is installed
```

---

## Incentive Mechanism & Red-Team Summary (`30%` Judging Weight)

All scoring math is parity-implemented in [`rust/crates/vantage-core/src/reward.rs`](../rust/crates/vantage-core/src/reward.rs) and [`subnet/reward.py`](../subnet/reward.py) (full formal proof, mechanism v2 reserve burn / anti-collusion / false-positive rules, and 16-row matrix in [`docs/mechanism.md`](mechanism.md)).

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
| **Fixed Verdict Without Looking** | `[VERIFIED]` `detection_skill` multiplies pay by recall plus specificity minus one on blind canaries, so a miner that always answers "clean" or always "malicious" has a skill of `0`. | `tests/e2e/test_detection_skill_e2e.py`, `tests/unit/core/test_mechanism_v2_parity.py` |

---

## System Architecture & Frontier Security

Diagram: [architecture overview](architecture.md#overview).

### Core 4-Module Architecture

1. **Native Rust 3-Tier Runtime (`rust/crates/*`, `rust/tlsn-witness`):**
   - **Tier 0 Execution:** Executes pending EVM transactions in **revm 43** (`vantage-sim` over `eth_createAccessList` fork) behind `tier0_sim.rs` (`2.07 us`) and Solana transactions in **LiteSVM 0.18** (`vantage-svm` over SPL Token / p-token / Token-2022 / ATA accounts). Used by `/v1/guard` when `VANTAGE_SIMULATION_RPC_URL` / `VANTAGE_SOLANA_SIMULATION_RPC_URL` is configured.
   - **Tier 1 Script & Origin Sandbox:** Executes page scripts in **QuickJS** (`rquickjs 0.15`, `vantage-jsbox`, 2 MiB limit) against a zero-key EIP-6963 honey wallet (`1.7 ms` p50 inline / `19 ms` p50 full bundle) and scores origin URLs with **tract-onnx 0.23** (`vantage-ml`, `347.7 us`, advisory signal only, never blocks alone). `vantage-services` runs anti-SSRF probing with DNS pre-resolution, IP pinning (max 5 manual redirects, 2 MiB cap), and `BEGIN IMMEDIATE` SQLite WAL persistence.
   - **Tier 2 `vantage-tlsn` (2PC-TLS) & Witness Layer:** With `VANTAGE_TLSN_BIN` and `VANTAGE_TLSN_NOTARY_ADDR` set, Rust miners notarize `https://` targets via `rust/tlsn-witness` (`tlsn v0.1.0-beta.1`, TLS 1.2 servers, challenge nonce revealed in `X-Vantage-Nonce`). Both Rust and Python validators (`vantage_core::tlsn_witness` and `subnet/tlsn_witness.py`, pinned to `tests/fixtures/tlsn_witness_vectors.json`) verify notary key, host, path, nonce, and 10-minute freshness, scoring `Q_evid = 1.0` (verified), `0.5` (missing), or failing closed on tampering ([`tier2_tlsnotary_protocol_e2e.json`](../artifacts/phase3/tier2_tlsnotary_protocol_e2e.json)). Egress witness attestations bind regional IP provenance with Ed25519 + PBQC relativistic RTT bounds: a superluminal floor of `2(d-r) / 200 km/ms` and a regional ceiling of `2(d+r) x 1.35 / 200 km/ms + 45 ms` residential jitter (`RESIDENTIAL_JITTER_BUDGET_MS = 45.0`, `subnet/validator.py:93`, `rust/crates/vantage-core/src/geo_rtt.rs:8`). Redacted 2PC-TLS presentations are separately capped at `<= 25 ms` RTT (`PBQC_MAX_REGIONAL_RTT_MS`, `subnet/zktls_bridge.py`).
   - **Standalone Asymmetric Consensus & CGNAT Relay:** `asymmetric_consensus.rs` (`subnet/asymmetric_consensus.py`) implements 1-vs-7 dominance with same-region liar slashing, wired into `BaseValidator.evaluate_step` and the Rust validator (`tests/unit/core/test_asymmetric_consensus_integration.py`, `stage_b_hardening_tests.rs`). `relay.rs` enables zero-open-port home-lab miners behind CGNAT.
2. **Bittensor v11 Subnet Bridge, Mutator & Tier-2 Browser Sandbox (`subnet/`, `scripts/deploy/`, `simulator/`):**
   - Uses **Bittensor v11 only** (`bittensor>=11.3.11,<12.0.0`, tested on `11.3.11`; zero v10 APIs) for `bt.Wallet`, `bt.Subtensor`, `bt.ServeAxon`, `bt.metagraph.fetch`, `bt.http_auth` (`btauth/1`), and `bt.SetWeights` / `bt.CommitWeights` with `version_key=SPEC_VERSION` (`CRv3` / `bittensor-drand`), paired with `CallerGuard` sr25519/Ed25519 auth, `subnet/asn_verifier.py` datacenter `0.25x` overrides, `subnet/mutator.py` polymorphic drainer generator, and isolated `UID 10001` Playwright Chromium (`BrowserPool`, `18` `iptables` + `16` `ip6tables` `OUTPUT` rules, Lightpanda CDP-compatible).
3. **Per-Epoch v3 Merkle Threat Registry (`contracts/src/VantageThreatRegistry.sol`, `api/threat_merkle.py`, `evm_registry.rs`):**
   - Deployed live on **Subtensor EVM Testnet (`Chain ID 945`, `https://test.chain.opentensor.ai`)** at `0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F` (post-audit v3 build, deploy tx `0xfff052a7...cb142f6f`, block `8649830`; [`evm_registry_v3_proof.json`](../artifacts/phase3/evm_registry_v3_proof.json), `77/77` Foundry tests), anchoring OpenZeppelin `StandardMerkleTree` per-epoch threat roots with byte-for-byte parity across Solidity, Rust, Python, and TypeScript while Bittensor Subtensor remains the sole consensus source of truth.
4. **Web App, Chrome MV3 Extension, Telegram Guard & MCP Server (`web/`, `clients/`, `api/mcp_server.py`):**
   - `web/` (Next.js 16 App Router) connects live to the Rust gateway with `/api/subnet-status` Finney NetUID 682 + Chain 945 v3 telemetry, interactive Merkle Explorer, 5-preset Cloaking Diff Inspector, and EIP-6963 Pre-Click Guard.
   - `clients/extension/` intercepts EVM and Solana signing calls across `EIP-6963`, `window.ethereum`, Phantom, Rabby, OKX, Coinbase, and Solflare via `MessageChannel` + `bridgeSecret` (synced with [`web/public/vantage-guard-mv3.zip`](../web/public/vantage-guard-mv3.zip)).
   - `clients/telegram/bot.py` & `web/src/app/api/telegram` deliver `/check`, `/scan`, `/tx`, `/merkle`, `/status`, and `/region` interactive Telegram protection.
   - `api/mcp_server.py` & `POST /mcp` expose JSON-RPC 2.0 **Model Context Protocol (MCP)** tools (`vantage_verify_tx`, `vantage_check_origin`, `vantage_verify_merkle_threat`) for AI wallet agents in `< 1 ms`.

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
| `POST /mcp` (Python gateway; Rust users run `python -m api.mcp_server`) | JSON-RPC 2.0 MCP server (`vantage_verify_tx`, `vantage_check_origin`, `vantage_verify_merkle_threat`) | `< 1 ms` (`323.33 us` avg) |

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
├── artifacts/            # phase3/ verified proofs, real_world/ study data & roots/ published Merkle epoch batches
├── clients/              # User-facing clients: clients/extension/ (Chrome MV3 Guard) & clients/telegram/ (Guard bot)
├── contracts/            # Optional VantageThreatRegistry.sol v3 (Chain 945) + 77 Foundry tests
├── docs/                 # Technical protocol docs (mechanism, incentive-design, early-warning, real-world-evidence, evidence, architecture, miner-guide, operations, configuration, economics, LIMITATIONS)
├── examples/             # Zero-dep Python & JS integrator quickstarts (/v1/check, /v1/rpc -32000, Chain 945 isDomainFlagged)
├── rust/                 # Option A Rust-first 3-tier engine (vantage-core, vantage-services, vantage-cli, vantage-sim, vantage-jsbox, vantage-svm, vantage-ml, tlsn-witness)
├── scripts/              # benchmarks/, deploy/ (sandbox, witness, VPS + Caddy), ml/, ops/, and servers/
├── simulator/            # Multi-validator Yuma + CRv3 consensus & adversarial Hard Gate simulator
├── submission/           # Track 1 submission dossier (SUBMISSION_CHECKLIST, README_DISCLOSURE, DEMO_VIDEO_SCRIPT, GTM_PITCH, PITCH_DECK, ROADMAP, SUBMISSION_ANSWERS)
├── subnet/               # Python Bittensor v11 miner, validator and vantage-join: scoring, ASN verifier, probers, detector, target feed, early-warning pool
├── tests/                # tests/unit/{core,gateway,security}/, tests/e2e/ (-m e2e enabled), and tests/fixtures/
└── web/                  # Next.js 16 App Router UI (/, /workbench, /verify, /architecture, /docs) & DESIGN.md
```

### 1:1 Mapping to Track 1 Master Repo Structure

| Track 1 Master Repo Convention | Vantage Monorepo Location | Purpose |
| :--- | :--- | :--- |
| `core/` | `subnet/` + `rust/crates/vantage-core` | Signed HTTP protocol (`btauth/1`, no v10 Synapse), Hard Gate, 5-factor scoring, `/24` & `/48` Sybil decay, ASN verifier, drainer parser, Merkle & witness verification |
| `template/` + `examples/` | `examples/` + `subnet/` + `simulator/` + `scripts/ops/prove_mechanism.py` | Zero-dep Python/JS integrator quickstarts, offline 16-attack prover, runnable miner/validator nodes, CGNAT pull relay, Yuma3 CRv3 simulations |
| `submission/` | `submission/` | Checklist, disclosure, demo video script, GTM pitch, 10-slide deck, roadmap, submission answers, Checkpoint #1 & #2 dossiers |
| `docs/` | `docs/` | Formal mechanism spec (`docs/mechanism.md`), architecture, incentive design, economics, operations & configuration |
| `scripts/` | `scripts/{ops,benchmarks,deploy,servers,ml}/` | Testnet lifecycle ops, epoch root publisher, browser sandbox & VPS deploy kits, canary/witness servers, runtime benchmarks |
| `tests/` | `tests/{unit/{core,security,gateway},e2e,fixtures}/` | Unit, adversarial security, gateway, Rust-Python parity, and E2E suites (`pytest -q -m e2e tests/e2e`) |
| `Makefile` + `requirements*.txt` | Root `Makefile`, `requirements.txt`, `requirements-dev.txt` | One-command `make install && make test && make e2e` verification and localnet/testnet operator workflows |

---

## Verification & Benchmarks

### 6-Job GitHub Actions CI Matrix (`854` Total Unique Automated Tests)

| CI Job | Scope & Commands | Verified Count |
| :--- | :--- | :--- |
| **`rust`** | `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test --workspace --all-targets` (`79` core + `90` services + `1` cli + `8` revm sim + `15` QuickJS sandbox + `7` LiteSVM + `2` ONNX classifier), `vantage bench`, `19/19` cross-language parity (`12` `test_rust_parity.py` + `7` `test_mechanism_v2_parity.py`), `python scripts/ops/prove_mechanism.py --require-rust`, plus the `4` release-binary pytest (`3` live-gateway pentests + real `vantage-tlsn` TLSNotary verifier) (`0` skips) | `202` Cargo + `19` Parity |
| **`python`** | `pytest -v --ignore=tests/unit/core/test_rust_parity.py --ignore=tests/unit/core/test_mechanism_v2_parity.py` (`494` collected incl. Mechanism v2 red-team 16-attack suite, `test_prove_mechanism.py`, `test_integrator_quickstart.py`, gateway audit hardening, frontier systems, MCP/Merkle API, `api/threat_merkle.py`, epoch-root publisher, Stage B protocol hardening and the `--cheat-fraction 0.5` cheater E2E; `467` of them run in this job and the other `27` run zero-skip in `bittensor-v11`, `browser-prober` and `rust`; `513` unique Python tests total incl. `19` parity), zero em-dash & repo hygiene guards | `494` Python + `19` Parity = `513` |
| **`bittensor-v11`** | `tests/unit/core/test_detector_and_chain.py -k bittensor` (`2`) + `tests/e2e/test_wave7_protocol_and_yuma.py` (`34`) + `tests/unit/security/test_stage_b_protocol_hardening.py -k bittensor` (`1`, real `btauth/1`) + `tests/unit/security/test_judge_audit_validator_wiring.py -k bittensor` (`1`, Rust sr25519 signature verified by the SDK) on `bittensor==11.3.11` (`0` skips enforced) | `38` Passed (`0` skips) |
| **`browser-prober`** | `tests/e2e/test_browser_prober.py` (`16`) + live Chrome MV3 Chromium E2E `tests/e2e/test_extension_e2e.py` (`2`) on Playwright `1.65.3` (`0` skips enforced) | `18` Passed (`0` skips) |
| **`web`** | `pnpm --dir web install --frozen-lockfile`, `pnpm test` (`62/62` incl. integrator quickstarts, Yuma v2 mirror parity, Finney NetUID 682 + Chain 945 v3 Merkle parity, Telegram `@vantage_subnet_bot` guard, gateway proxy hardening, and UI input validation), `tsc --noEmit`, `next build` | `62/62` Passed |
| **`foundry`** | `forge build && forge test -vv --gas-report` (`30` core + `1` core invariant + `27` Merkle roots + `2` roots invariants + `16` 3-pass audit + `1` deploy script, unchanged; the CI `forge` build prints `76 tests passed` because it reports the two `VantageThreatRegistryRootsInvariantTest` invariants as one invariant run, both `[PASS]` in the log) | `77/77` Passed |

### Empirical Benchmarks & Receipts

- **Frontier Runtime Suite (`python scripts/benchmarks/bench_frontier_runtime.py`, compiled `vantage` release binary):**
  - **Rust release (`2,000` iters):** `payload_parse` `0.97 us` (`1,028,127.51 ops/s`), `registry_compute_report_id` `2.13 us` (`468,973.53 ops/s`), `tier0_evm_sim` `2.07 us` (`484,166.54 ops/s`), `tier0_solana_sim` `1.72 us` (`581,460.26 ops/s`), `tier1_ast_classifier` `3.33 us` (`300,106.27 ops/s`), `drainer_analyze_html` `28.58 us` (`34,990.59 ops/s`), `reward_yuma_consensus_4epoch` `75.60 us` (`13,228.10 ops/s`), `pbqc_redacted_tls_verify` (`12,023 B < 32 KB`, `200` iters) `232.05 us` (`4,309.50 ops/s`), `egress_witness_sign_verify` (`200` iters) `775.06 us` (`1,290.22 ops/s`).
  - **Python runtime:** `tier0_evm_sim` `351.28 us` (`1,000` iters), `mcp_verify_tx` `323.33 us` (`1,000` iters), `pbqc_redacted_tls_verify` (`1,401 B < 32 KB`, `100` iters) `3,476.60 us`.
- **Playwright `BrowserPool` ([`artifacts/phase3/browser_pool_benchmark.json`](../artifacts/phase3/browser_pool_benchmark.json)):** `2.38x` throughput (`6.81` vs `2.87 probes/s`), `3.73x` lower p50 latency (`360.94 ms` vs `1,346.45 ms`), `53.5%` lower peak RAM (`607.23 MB` vs `1,305.32 MB`), `0` context leaks, `100%` accuracy across 24 concurrent probes.
- **Live Top-20 DeFi + Held-Out Synthetic Drainer Corpus ([`artifacts/phase3/wild_corpus_benchmark.json`](../artifacts/phase3/wild_corpus_benchmark.json)):** `20/20` Top-20 DeFi HTTP 200 fetches (`0` WAF blocks, `110` external JS bundles, `240.40 ms` p50 / `2,609.96 ms` p95 parse, **`0/20` (`0.0%`) live DeFi false positives**, `9/20` raw Web3 signal sites before multi-region diff-cloaking), paired with `20/20` (`100%`) held-out synthetic kit-pattern recall (of short synthetic snippets modeled on public kit write-ups, not captured live pages; the QuickJS sandbox, which only counts what a script really asks the wallet to sign, detected `0/20` of the same snippets), `0/10` benign FP, and `F1 = 1.0` (plus `73`-case DeFi/drainer benchmark `F1 = 1.0`).

---

## Live Testnet NetUID 682 Identities & Phase 3/4 Status (Dec 15 Mechanism v2 + Residential CGNAT Live Settlement)

### Live Finney Testnet `NetUID 682` Neuron Roster (`8` UIDs, Settled `last_step = 8,664,943`, Verified `head_block = 8,664,964`)

| UID | Role | SS58 Hotkey | SS58 Coldkey | Axon / Live Post-Reveal Status (Dec 15) |
| :-: | :--- | :--- | :--- | :--- |
| **`0`** | **Owner / Validator #1 + `reserve_burn_uid = 0`** (Mechanism v2, CRv3) | `5FqQGQrk2Ym631Sgu59kNb44UosYJW5iG86rahHkcsxmGyMq` | `5FWWN9pvuSCcta7a9HtuFNWPvD7JTCmqU3nfoyZeNVq8yzxQ` | `validator_permit: true`, `active: true`, `div = 1.000000`, **on-chain incentive `0.085161` (`8.52%` reserve burn, `5581 / 65535`, `160.1710` TAO-alpha)**; CRv3 commits `8664293-0009`, `8664432-0006`, `8664541-0006` (reveals `8,664,588` & `8,664,589`, settled `last_step = 8,664,943`) |
| **`1`** | Validator #2 (separate coldkey) | `5GqHkNazZZYh9QGKGwsryciCMACgXPFmUBx6cyGQepQP1B82` | `5Ca1uHkUFSAf8pxeCEnMa84PsSDtSx5U5Rbxg51zRKrmCT3u` | `validator_permit: true`, inactive; historical CRv3 reveal `8616333-0008` (round `34645029`, `0.40 tTAO` stake) |
| **`2`** | Legacy APAC-ID Miner | `5HDku9dz9En1C3E9EdmhAEta2gopQzF3Q89DE3EGdF4Q1gjL` | `5FWWN9pvuSCcta7a9HtuFNWPvD7JTCmqU3nfoyZeNVq8yzxQ` | No axon, inactive; settled incentive **`0.0000`**; shares owner coldkey* |
| **`3`** | Legacy EU-DE Miner | `5HgBmYKmAVtxAzgikW1YW1zyHbbv7ZbNgzkZR5FL6eNhy1g3` | `5FWWN9pvuSCcta7a9HtuFNWPvD7JTCmqU3nfoyZeNVq8yzxQ` | No axon, inactive; settled incentive **`0.0000`**; shares owner coldkey* |
| **`4`** | **APAC-ID Residential CGNAT Miner** (`AS142319`, outbound `vantage relay`) | `5FvErcTzsCnD16NZZFGFwnV1mBWYLeJH5KVecSAPhN3fpwf9` | `5EfJTPSeYFCSbqPU25Hxn1T2gbUWBit1qG13bwLwy27sTfS1` | **Outbound CGNAT relay (`1.0x` residential tier)** on a separate coldkey run by the project; **settled on-chain incentive `0.828061` (`82.81%`, `54267 / 65535`, `122.2236` TAO-alpha)** |
| **`5`** | Legacy US-DC Canary-Failing Adversary | `5G6ttbtwr3mWDtgE1QJTgBgmYEX9mmviwzYmCQZXoeGQkP22` | `5GNNDknvaE4kCASvmV2hribP6KvSTHZ6qAkXz4CxGukZKnf6` | No axon, inactive; settled incentive **`0.0000`** (slashed by canary trap) |
| **`6`** | **APAC-ID Datacenter Miner** (Azure Indonesia, `AS8075`) | `5ELXZ6TuUGKVPUwfyBH837oaSBaGfJbQw1pBRELFMqipu9AG` | `5EPJ5dPUzkAc6eJYCbPTgEjpouzaCWdhxTNyU8DGH79SrmaY` | **`48.193.41.41:8091`**, `btauth/1`, `0.25x` datacenter cap on a separate coldkey run by the project; **settled on-chain incentive `0.083528` (`8.35%`, `5474 / 65535`, `12.3296` TAO-alpha)** |
| **`7`** | **APAC-SG Datacenter Miner** (Azure HK, `AS8075`) | `5DRmpwMAYY7heW5f5E6dYprPAbJfVtMm3JKY9MwscubWb4mU` | `5HKoJ7Bqr3nkaX5DMG3VLTgZZD7Hsn6f1Ho9noBu6oSVkBES` | **`20.205.40.66:8092`**, `btauth/1`, `0.25x` datacenter cap on a separate coldkey run by the project; **settled on-chain incentive `0.003220` (`0.32%`, `211 / 65535`, `0.4774` TAO-alpha)** |

**Later reading, Dec 25, 2026** (`last_step = 8,736,583`, read from the chain with `btcli query metagraph --netuid 682 -n test`):

| UID | Role | Incentive |
| :-: | :--- | ---: |
| `0` | Validator, reserve burn | `62.46%` |
| `4` | Home miner (Indonesia) | `26.56%` |
| `6` | Datacenter miner (Azure Indonesia) | `5.72%` |
| `7` | Datacenter miner (Azure Hong Kong) | `5.26%` |
| `1`, `2`, `3`, `5` | Inactive | `0%` |

These match the weights of round 154 (`0.266` / `0.057` / `0.053`, [mechanism, section 3.8](mechanism.md#38-detection-skill-looking-is-the-job)), so the chain runs several rounds behind the validator. The burn was high because the miners had not yet been graded on enough hidden pages, and because `UID 4` shared a connection with our `UID 5` attack test, which halved its score. In round 163 the validator's own weights were `0.844` / `0.078` / `0.079` with no burn; the chain had not settled that round when this was read.

*Verified Dec 15 Mechanism v2 + Residential CGNAT Settlement (`last_step = 8,664,943`, verified at `head_block = 8,664,964`, archived in [`artifacts/phase3/testnet_proof.json`](../artifacts/phase3/testnet_proof.json)): Validator #1 (`UID 0`) submitted CRv3 commits `8664293-0009`, `8664432-0006`, and `8664541-0006` (`sdk_version = 11.3.11`, `spec_version = 2010`), revealed on-chain at blocks `8,664,588` (`[(0, 20519), (4, 65535), (6, 8017), (7, 546)]`) and `8,664,589` (`[(0, 6740), (4, 65535), (6, 6611), (7, 256)]`). At `last_step = 8,664,943`, Residential CGNAT `UID 4` (`AS142319`, `1.0x`) earned **`0.828061` (`82.81%`, `122.2236` TAO-alpha)**, Mechanism v2 `reserve_burn_uid = 0` earned **`0.085161` (`8.52%`, `div = 1.0`, `160.1710` TAO-alpha)**, Azure Indonesia `UID 6` (`0.25x`) earned **`0.083528` (`8.35%`, `12.3296` TAO-alpha)**, and Azure HK `UID 7` (`0.25x`) earned **`0.003220` (`0.32%`, `0.4774` TAO-alpha)**. Across `9` live blind canary challenges (`canary_challenges_total = 9`, `false_positive_total = 0`), the `07:33:17Z` blind canary round produced `weights = {4: 0.916874, 6: 0.081323, 7: 0.001803, 0: 0.0}` as `UID 4` cleared the `0.60` quality target. When local WSL `UID 4` later idled, Epoch 43 explicitly proved the reserve-burn fallback on-chain (`ONCHAIN_WEIGHTS_UID0: [(0, 65535), (6, 9749), (7, 6296)]`, `reserve_burn_share = 0.80332`). On-chain hyperparameters are LIVE (`LiquidAlphaOn = True` [`8652966-0009`], `CommitReveal = True (period=1)`, `Yuma = 3`, `WeightsVersion = 2010` [`8652969-0007`], `immunity_period = 5000`).*

*\*Remaining operator step before final judging (`Jan 19 - Jan 23, 2027`): retire legacy `UID 2` and `UID 3`, which share the owner coldkey. Note: Azure VMs (`48.193.41.41` and `20.205.40.66`) were off (`VM deallocated`) from Dec 15 to Dec 23, 2026 to save Azure Student credits. They have run since then and are planned to run to Jan 23, 2027, while [`https://vantage-subnet.vercel.app`](https://vantage-subnet.vercel.app) stays online 24/7 in `live_finney_rpc` + updated Dec 15 fallback snapshot mode.*

### External Deployment Gates (`3/4` Verified, Gate 3 Single-Region Residential CGNAT Proven Live On-Chain)

Tracked via `scripts/ops/checkpoint2_readiness.py` (`VERIFIED_LOCAL: VERIFIED`; Gate 1, Gate 2, and Gate 4 verified; Gate 3 single-region Residential CGNAT proven live on-chain, multi-region expansion planned):

1. **Gate 1 - Live Docker Sandbox Runtime (`VERIFIED`, Dec 7, 2026 `19:32 UTC`):** Non-root `UID 10001`, `18` `iptables` + `16` `ip6tables` `OUTPUT` lines (`17` IPv4 + `15` IPv6 active rules blocking metadata, RFC1918, NAT64, Teredo, 6to4, ULA, and UDP/DNS), and hardened Profile B EIP-6963 sentinel (`0xf729269Db8F6A2D16C954E07F574C7C04c2cC24B`, zero keys) verified in [`artifacts/phase3/docker_sandbox_proof.json`](../artifacts/phase3/docker_sandbox_proof.json).
2. **Gate 2 - Live Bittensor Finney Testnet `NetUID 682` (`VERIFIED`):** Registered `NetUID 682` (`Vantage`) on `wss://test.finney.opentensor.ai:443` ([Polkadot.js Finney Explorer](https://polkadot.js.org/apps/?rpc=wss%3A%2F%2Ftest.finney.opentensor.ai%3A443#/explorer/query/8664964), `block 8606585` / `8606585-0006`), on-chain identity (`8606593-0005`), enabled CRv3 (`period=1`) + Yuma3 + Liquid Alpha (`8652966-0009`) + `weights_version=2010` (`8652969-0007`), scaled to **`8` neurons (`6` distinct coldkeys, `8` distinct hotkeys)**, and settled Dec 15 Mechanism v2 + Residential CGNAT emissions at `last_step = 8,664,943` (verified `head_block = 8,664,964`, [`artifacts/phase3/testnet_proof.json`](../artifacts/phase3/testnet_proof.json)): `UID 4` (`1.0x` residential CGNAT = `0.828061` / `122.2236` TAO-alpha), `UID 0` (`reserve_burn_uid = 0` = `0.085161` / `160.1710` TAO-alpha), Azure Indonesia `UID 6` (`0.25x` = `0.083528`), Azure HK `UID 7` (`0.25x` = `0.003220`), plus live [`VantageThreatRegistry.sol`](../contracts/src/VantageThreatRegistry.sol) v3 on **Subtensor EVM Testnet (`Chain ID 945`)** at `0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F` (`77/77` Foundry verified in [`artifacts/phase3/evm_registry_v3_proof.json`](../artifacts/phase3/evm_registry_v3_proof.json)).
3. **Gate 3 - Residential Egress & Multi-Region Expansion (`SINGLE-REGION LIVE ON-CHAIN; MULTI-REGION PLANNED`):** Single-region Residential CGNAT (`APAC-ID`, `UID 4`, `AS142319`, `1.0x` via outbound `vantage relay`) vs Datacenter (`UID 6` Azure Indonesia + `UID 7` Azure HK, `AS8075`, `0.25x`) settled live on-chain at `last_step = 8,664,943`. Multi-region expansion to independent community residential/mobile operators across additional regions (`LATAM-BR`, `EU-DE`, etc.) + signed multi-host `egress_proof.json` remains planned for the Dec 23 - Jan 23 continuous window and post-hackathon rollout.
4. **Gate 4 - Public Web Dashboard & Gateway URL (`VERIFIED`):** Live HTTPS portal deployed at [`https://vantage-subnet.vercel.app`](https://vantage-subnet.vercel.app) running 24/7 in `live_finney_rpc` + Dec 15 fallback snapshot mode (`8,664,943` / `8,664,964`) whenever the Azure gateway does not answer, and switching automatically to `live_gateway` (`/api/gateway/health` -> `https://48-193-41-41.sslip.io`) whenever the Azure gateway host is online.

*Roadmap primitives scheduled for Phase 4:* 4-leaf `TranscriptCommitment` runtime wire-up (currently unit-tested in `vantage-core`), `vantage-tlsn` 2PC-TLS witness proving from the Python miner (Rust miners produce them; Rust and Python validators verify and score them), zkVM STARK / Noir `/24` proofs, permissionless ZK verifier extension for `VantageThreatRegistry.sol`, and live Stripe/x402 commercial billing (`live_billing_enabled: false`).
