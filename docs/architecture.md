# Architecture

## Overview

Vantage is a Bittensor Track 1 subnet for asynchronous geo-vantage threat discovery and anti-cloaking detection, paired with a pre-click consumer gateway and MV3 wallet guard. Under the owner-approved **Option A: Hybrid Rust-First Runtime**, Vantage splits responsibilities across two cleanly bounded execution layers:

1. **High-Throughput Native Rust Hot Path (`rust/`, single binary `vantage-rs` / `vantage.exe`):**
   - Built with `tokio`, `axum`, `reqwest`+`rustls`, `rusqlite` (`bundled`), `tiny-keccak`, and `subtle` across three crates (`rust/crates/vantage-core`, `rust/crates/vantage-services`, `rust/crates/vantage-cli`).
   - Owns the single-binary `vantage cluster` launcher, deterministic `vantage bench` harness (measured 2,000-iteration Linux CI release, commit `3069bbb`: `30.68 us` / `32,592.25 ops/s` `drainer_analyze_html`, `2.37 us` / `421,775.42 ops/s` `registry_compute_report_id`, `95.86 us` / `10,431.64 ops/s` `reward_yuma_consensus_4epoch`; local Windows release baseline `51.58 us` / `3.65 us` / `204.85 us`), sub-millisecond local/in-process `/v1/check` and `/v1/rpc` pre-click wallet firewall inspection, parallel anti-SSRF miner probing with DNS pinning, constant-time HMAC/API-key verification, `rusqlite` WAL `BEGIN IMMEDIATE` persistence, Keccak-256 commitment parity with `VantageThreatRegistry.sol`, drainer parsing, ASN/CIDR enforcement, and deterministic Hard Gate + `/24` Sybil + Yuma scoring math.
2. **Thin Python Bittensor v11 CRv3 & Playwright Browser Sandbox Bridge (`subnet/`, `api/`, `simulator/`, `deploy/`, `scripts/`):**
   - Owns Bittensor v11 (`11.3.8`) chain transport (`bt.Wallet`, `bt.Subtensor`, `bt.ServeAxon`, `bt.metagraph.fetch`, `bt.set_weights`, Commit-Reveal v3 via `bittensor-drand`, sr25519 `CallerGuard`), validator-side ASN/CIDR enforcement (`subnet/asn_verifier.py`), multi-validator Yuma CRv3 simulation (`simulator/yuma_sim.py`), and the isolated Playwright Chromium Profile B EIP-6963/EIP-1193 browser sandbox (`subnet/prober/browser_prober.py` + `deploy/`).
3. **Consumer Pre-Click Wedge, Registry & Dashboard (`extension/`, `contracts/`, `web/`):**
   - Chrome MV3 Pre-Click Guard (`extension/`), optional `VantageThreatRegistry.sol` EVM audit trail (`contracts/`, `31` Foundry tests [30 unit/fuzz + 1 invariant]), and 4-route Next.js 16 / React 19 App Router UI (`/` overview, `/workbench` 4-tab live security workspace, `/architecture` interactive pipeline & FAQ, `/docs` documentation hub) backed by `/api/gateway/[...path]` (`web/`, `4/4` web tests).

---

## Option A Rust Crate Topology (`rust/`)

| Crate / Binary | Role | Key Dependencies & Security Guarantees |
| :--- | :--- | :--- |
| **`rust/crates/vantage-core`** | Pure domain logic, scoring & commitment hashing | Hard Gate (`passes_hard_gate`), 5-factor `score_response`, `1.0x`/`0.25x` tier multipliers, `/24` Sybil `1/k` decay, equivocation rejection (`0.0`), EMA (`alpha = 0.20`), `^1.5` sharpening, `u16` quantization (`sum == 65535`), prose-safe drainer parser, URL sanitizer, and `tiny-keccak` (`Keccak::v256`) commitment hashing matching `VantageThreatRegistry.sol`. |
| **`rust/crates/vantage-services`** | Async firewall, prober, auth & WAL persistence | `tokio` + `axum` endpoints (`/health`, `/v1/scan`, sub-ms local/in-process `/v1/check` & `/v1/rpc`, `/v1/simulate`, `/v1/economics`, `/v1/feed`, `/v1/telemetry`), parallel miner challenge dispatch, anti-SSRF `reqwest`+`rustls` HTTP prober with DNS pre-resolution and IP pinning, `subtle` constant-time HMAC & API-key verification, and `rusqlite` (`bundled`) WAL persistence using `BEGIN IMMEDIATE`. |
| **`rust/crates/vantage-cli`** (`vantage` / `vantage.exe`) | Single-binary operator & dev entrypoint | `vantage cluster` launches canary, regional miners, validator consensus loop, and API gateway cleanly; `vantage bench` measures hot-path drainer parsing (`30.68 us` Linux CI / `51.58 us` Windows), Keccak registry IDs (`2.37 us` / `3.65 us`), and 4-epoch Yuma (`95.86 us` / `204.85 us`); verified with `85/85` Cargo tests (`40` core + `44` services + `1` cli) + `11/11` Python-Rust parity tests. |

### Rust-to-Python Boundary Contract

- **Rust handles speed, concurrency, and SQLite contention:** Pre-click consumer traffic (`GET /v1/check`, `POST /v1/rpc`), parallel regional Tier-1 HTTP probing (`reqwest`+`rustls`), constant-time HMAC auth (`subtle`), `rusqlite` WAL `BEGIN IMMEDIATE` reads/writes, `tiny-keccak` commitment hashing, and Yuma/Hard Gate math execute in native compiled Rust without GIL contention.
- **Python handles Bittensor SDK & Playwright Chromium:** Bittensor v11 Subtensor RPCs (`bt.Wallet`, `bt.Subtensor`, `bt.ServeAxon`, `bt.metagraph.fetch`, `bt.set_weights` with `bittensor-drand` CRv3), sr25519 `bt.sp_core.Keypair` signing (`allow_hmac=False`), `subnet/asn_verifier.py`, and Playwright Chromium Profile B EIP-6963 browser execution (`browser_prober.py`) remain in the thin Python bridge so Vantage stays 100% compatible with official `bittensor==11.3.8` releases and Playwright's Python driver.

---

## Implemented Modules & Security Controls

- **Fail-Closed Miner Authentication (`subnet/auth.py`, `subnet/miner.py`, `vantage-services`):**
  - `POST /probe` and `POST /VantageProbeSynapse` are gated by `CallerGuard` + `CallerPolicy`.
  - Enforces sr25519 validator hotkey signatures (`X-Vantage-Hotkey`, `X-Vantage-Signature`, `X-Vantage-Timestamp`, `X-Vantage-Nonce`), canonical `payload_digest` binding, `60s` clock-skew bounds, consumed-nonce replay defense, per-caller request and distinct-target budgets (`429`), and dynamic metagraph validator authorization support. On HMAC-authenticated local/gateway paths, Rust uses `subtle::ConstantTimeEq` and Python uses `hmac.compare_digest`.
  - Fails closed by default (`401` on anonymous, invalid, tampered, or replayed requests); local demos require an explicit `--allow-open` opt-in.
- **Validator-Side ASN & CIDR Verifier (`subnet/asn_verifier.py`):**
  - Classifies `observed_ip` and `claimed_asn` against `DATACENTER_ASNS` (AWS, GCP, Azure, Cloudflare, DigitalOcean, Hetzner, OVH, Vultr, Linode, Oracle), `DATACENTER_CIDRS`, and pluggable `VANTAGE_ASN_DB_PATH` JSON overrides.
  - Overrides spoofed `residential`/`mobile` claims from datacenter hosts to `"datacenter"` (`0.25x` multiplier) in `default_scorer`, `evaluate_step`, and `get_miner_telemetry_snapshot`.
- **Anti-SSRF HTTP Prober & Network Witness (`vantage-services`, `subnet/prober/http_prober.py`):**
  - Read-only (`GET`/`HEAD`) fetcher (`reqwest`+`rustls` in Rust; `httpx` in Python) with IDNA punycode normalization, default port stripping, and DNS pre-resolution (`validate_public_host`), blocking private, loopback, link-local, cloud metadata, CGNAT, IPv4-mapped IPv6, IPv6 zone IDs, and `.localhost`/`.local`/`.internal` targets.
  - Pins the validated IP per request (`resolve` / `_pin_url`) while preserving `Host` and TLS `sni_hostname`, validates every manual redirect hop (max `5`), enforces `5.0s` default timeout and `2 MiB` body cap, and emits `network_witness` metadata (`probe_timestamp_utc`, `dns_answers`, `resolved_target_ip`, `tls_cert_sha256`).
- **Isolated Playwright Chromium Profile B Sandbox (`subnet/prober/browser_prober.py`, `deploy/`):**
  - Ephemeral Chromium contexts (`probe_tier="playwright_readonly"`) combine:
    1. App-layer `page.route` interception aborting non-`GET`/`HEAD`/`OPTIONS` HTTP methods and `navigator.sendBeacon` before validating every navigation/subresource URL via `validate_public_host`.
    2. Read-only EIP-1193 / EIP-6963 sentinel account (randomized per-session address by default, e.g. `0xf729269Db8F6A2D16C954E07F574C7C04c2cC24B` in `docker_sandbox_proof.json`, zero private keys) and Solana wallet stub (`window.solana`, `window.phantom.solana`) recording and aborting mutating RPC calls (`eth_sendTransaction`, `eth_sign`, `personal_sign`, `eth_signTypedData_v4`, Solana `signTransaction` / `signAllTransactions` / `signAndSendTransaction`), with `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`.
    3. Container-level IPv4 `iptables` and IPv6 `ip6tables` egress firewall in `deploy/sandbox-entrypoint.sh` (`deploy/Dockerfile.browser-sandbox`, `deploy/docker-compose.browser-sandbox.yml`), verified via `iptables -S OUTPUT` before writing the root-owned sandbox marker (`/run/vantage-sandbox-active` / `/tmp/.vantage-sandbox-active`), exporting `VANTAGE_SANDBOX_ACTIVE=1`, and dropping privileges to UID `10001` via `gosu vantage`. Setting `VANTAGE_REQUIRE_BROWSER_SANDBOX=1` fails closed unless both `VANTAGE_SANDBOX_ACTIVE=1` and the root-owned marker file are present.
- **Prose-Safe Modern Drainer Parser (`vantage-core`, `subnet/detector/drainer_parser.py`):**
  - Detects `Permit2`, `approve(0x095ea7b3)`, `setApprovalForAll(0xa22cb465)`, `permit(0xd505accf)`, `Seaport(0xfb0f3ee1)`, `UniversalRouter(0x3593564c)`, `increaseAllowance(0x39509351)`, `multicall(0xac9650d8 / 0x5ae401dc)`, `eth_sendTransaction`, `eth_signTypedData_v4`, `eth_sign_phishing`, `solana_drainer`, `obfuscation:eval_hex`, `cloaking:webdriver`, and `cloaking:geo`, plus `compute_cloaking_delta` (`69`-case DeFi/drainer benchmark: `FPR = 0.0`, `Recall = 1.0`, `F1 = 1.0`).
  - Active malicious triggers are scoped to executable `<script>` / `on*` / `javascript:` / `[data-vantage-canary="drainer-sim"]` surfaces so benign documentation prose and plain `<a href>` links do not trigger false positives.
- **Bittensor v11 Transport, Validator Re-Verification & SQLite WAL Sync (`subnet/protocol.py`, `subnet/validator.py`, `subnet/cli.py`, `vantage-services`):**
  - `VantageProbeSynapse` canonical SHA-256 `evidence_hash` signed via `bt.sp_core.Keypair` (`allow_hmac=False` in `bittensor` mode); `bt.ServeAxon` refuses loopback and RFC 5737 TEST-NET IPs in non-local modes.
  - `BaseValidator` enforces IDNA-normalized `600.0s` per-domain cooldown, immutable challenge bounds, bounded response sizes/depth, independent `drainer_parser` re-computation on `evidence_html`, WAF verification (`403`/`429`/`503` + matching non-malicious `dom_hash`), cryptographic `runtime_witness` and `egress_witness` verification, `epoch_count` + `canary_ratio_pct` runtime metrics, SQLite WAL `BEGIN IMMEDIATE` feed sync (`VANTAGE_DB_PATH` / `rusqlite`), normalized `u16` weight quantization, and explicit `submitted` vs `included` vs `finalized` status tracking.
  - `vantage-validator` CLI (`subnet/cli.py`) supports `--targets-file`, `--regions`, `--canary-url`, `--canary-ratio`, and `--cohort-uids`.
- **Hard Gate, Anti-Gaming Reward Engine & Yuma CRv3 Simulator (`vantage-core`, `subnet/reward.py`, `simulator/yuma_sim.py`):**
  - `passes_hard_gate`, 5-factor `score_response`, `VANTAGE_TIER_MULTIPLIERS` (`1.0x` residential/mobile, `0.25x` datacenter, `0.0` unknown), prefix-level `/24` Sybil `1/k` decay regardless of `dom_hash`, prefix equivocation rejection (`0.0`), cross-`/24` consensus (`1.0` vs `0.50`), `0.30` WAF partial credit, `800ms` latency floor, EMA (`alpha = 0.20`, canary reset `0.0`), `^1.5` sharpening, and multi-validator Yuma + Commit-Reveal v3 (`CRv3` / `bittensor-drand`) weight-copying resistance.
- **Consensus Gateway, Pre-Click MV3 Guard, Optional Registry & Next.js UI (`vantage-services`, `api/`, `extension/`, `contracts/`, `web/`):**
  - Exposes `validator_consensus` mode (`VANTAGE_MINER_ENDPOINTS`), zero-credit local/in-process `GET /v1/check` (cached verdict + punycode homograph detection, sub-ms local Rust/Axum hot path), `POST /v1/rpc` (blocking Permit2/Seaport/max-approve/eth_sign/flagged origins with JSON-RPC `-32000`), `POST /v1/simulate` (`u16_sum == 65535`), `GET /v1/economics` (reconciled Model A metrics, `live_billing_enabled: false`), `GET /v1/feed`, and `GET /v1/telemetry`.
  - `extension/` provides an unpackable Chrome MV3 Pre-Click Guard (`inpage.js` MAIN world + `content.js` ISOLATED world + `background.js` + `popup.html`).
  - `VantageThreatRegistry.sol` (with self-contained Foundry tests in `contracts/test/VantageThreatRegistry.t.sol`) anchors deterministic Keccak-256 commitments (`domainHash`, `evidenceHash`, `cloakingDeltaBps`, `targetRegion`) matching Rust `tiny-keccak` (`vantage-core`) and Python (`api/registry_bridge.py`) for O(1) `isDomainFlagged` EVM consumer verification, while Subtensor remains the sole source of truth for subnet consensus.
  - `web/` delivers the 4-route Next.js 16 / React 19 App Router UI: `/` (tight overview, expanded Hero workbench with dual-series Quorum Activity chart, geometric pillar emblems, plain-English 4-step `How It Works` flow, 3-role guide, and security comparison), `/workbench` (4-tab live workspace synced via `?tab=`: Cloaking Diff Inspector, Dotted 3D Signal Globe + Telemetry + Threat Feed, Yuma CRv3 Simulator, and Pre-Click RPC Guard + CircuitFlash radar), `/architecture` (interactive 5-stage `PipelineGraph`, Option A stack, wrapped 4-tuple `VantageThreatRegistry.sol`, Model A Unit Economics, live-vs-Phase3 matrix, and 8-question FAQ), and `/docs` (interactive documentation hub), backed by the traversal-hardened `/api/gateway/[...path]` proxy.

### Local Cluster, Egress Witness & Testnet Ops Harnesses (`vantage-cli`, `scripts/`)

- **`vantage cluster` (`rust/crates/vantage-cli`):** One-command 5-miner cluster orchestration (`canary :8090`, 5 miners `:8091..8095`, validator loop, API `:8080`, web `:3000`).
- **`scripts/canary_server.py`:** Deterministic canary (`/`, `/permit2-kit`, `/seaport-kit`, `/clean` across `US-DC`, `APAC-ID`, `APAC-SG`, `LATAM-BR`, `EU-DE`).
- **`scripts/egress_witness_server.py`:** Standalone regional egress witness microservice issuing replay-protected cryptographic egress IP attestations (`POST /witness`).
- **`scripts/testnet_ops.py`, `scripts/run_subtensor_localnet_proof.py`, `scripts/prove_bittensor_runtime.py`:** Operational CLIs for Testnet preflight, wallet creation, NetUID registration, CRv3 configuration, and proof export (failing closed when unreachable or unfunded).

### Phase 3 / Phase 4 External Gate Status (`2/4` Verified, `2/4` Pending External)

1. **Verified - Gate 1 Live Docker Sandbox Execution (`artifacts/phase3/docker_sandbox_proof.json`):** `deploy/docker-compose.browser-sandbox.yml` + `deploy/sandbox-entrypoint.sh` verified with non-root `UID 10001`, `18` `iptables` + `16` `ip6tables` `OUTPUT` lines, blocked metadata/RFC1918 egress, and Playwright EIP-6963 sentinel (`0xf729269Db8F6A2D16C954E07F574C7C04c2cC24B`).
2. **Verified - Gate 2 Finney Testnet NetUID 682 Bootstrap (`artifacts/phase3/testnet_proof.json`):** Registered `NetUID 682` (`Vantage`), enabled CRv3 (`commit_reveal_weights_enabled: true`, `yuma3_enabled: true`), and finalized bootstrap `set_weights` (`block 8606802`, extrinsic `8606802-0006`, `neuron_count: 1` bootstrap validator self-weight).
3. **Pending External - Gate 3 Physical Multi-Region Egress Hosts:** Deploying `scripts/egress_witness_server.py` and regional miners across 2-3 physically separate VPS/residential hosts (`egress_verified = true`, `multi_region_independent = true`) and expanding NetUID 682 beyond `neuron_count: 1`.
4. **Pending External - Gate 4 Public Web Dashboard & Gateway URL:** Deploying `web/` + gateway over public HTTPS.
5. **Core Library Primitives (Unit-Tested, Phase 4 Wire-Up):** `TranscriptCommitment` (4-leaf Transcript Merkle) and `compute_blinded_prefix_nullifier` are unit-tested in `vantage-core` and scheduled for Phase 4 runtime wire-up alongside MPC-TLSNotary / zkVM STARK escalation.

---

## Differential Probing & Consensus Flow

1. **Profile A (Validator US-DC Baseline):** `vantage-services` (Rust `reqwest`+`rustls` with DNS pinning) or `BaseValidator` (`safe_fetch`) fetches baseline HTML from the validator/gateway host, enforcing `600s` IDNA domain cooldown.
2. **Authenticated Challenge Dispatch:** The validator builds a nonced `VantageProbeSynapse` (zero beacon secret in challenge payload), signs the HTTP request with its sr25519 hotkey (`subnet/auth.py` or `subtle` HMAC for local bridge), and dispatches in parallel via `tokio` / async HTTP to active miners discovered via `bt.metagraph.fetch` (or `VANTAGE_MINER_ENDPOINTS` / `--miners`), measuring validator-side RTT.
3. **Profile B (Sandboxed Regional Probe & Evidence Binding):** Miners authenticate the validator via `CallerGuard`, execute anti-SSRF Tier-1 HTTP probing (`vantage-services` / `http_prober.py`) or isolated Profile B Playwright Chromium (`browser_prober.py` with read-only EIP-6963/1193 sentinel), attach `network_witness` and optional `runtime_witness_attestation`, bind canonical `evidence_hash`, and sign with their sr25519 hotkey.
4. **Profile C (Independent Verification, Weight Commit & Pre-Click Feed):** The validator verifies the miner signature, applies `subnet/asn_verifier.py` datacenter overrides, checks witness attestations, re-runs `drainer_parser` and `compute_cloaking_delta`, runs `vantage-core` Hard Gate, equivocation rejection, cross-`/24` consensus, `/24` Sybil decay, EMA, `u16` quantization (`bt.set_weights` under CRv3), computes Keccak-256 commitments via `tiny-keccak`, and commits updates via `rusqlite` WAL `BEGIN IMMEDIATE` for `GET /v1/check`, `POST /v1/rpc`, and `GET /v1/feed`.
