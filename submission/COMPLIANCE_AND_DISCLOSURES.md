# Vantage Compliance, Privacy, SSRF & Licensing Disclosures

This document records the compliance posture, security guardrails, telemetry disclosure standards, and open-source licensing boundaries verified across Vantage's Option A hybrid runtime (`vantage-rs` Rust workspace + Python Bittensor v11 CRv3 / Playwright bridge). It complements [.github/SECURITY.md](../.github/SECURITY.md) for hackathon judges, integrators, and node operators.

## 1. Data Minimization & Privacy Controls

Vantage enforces strict input sanitization and credential minimization at both the Rust (`vantage-services`) and Python (`api/server.py`) gateway boundaries and across subnet telemetry:

- **Sensitive Query-String & Credential Stripping (`sanitize_target_url`):**
  Before caching, logging, hashing, or dispatching any probe, `vantage-core`/`vantage-services` and `api/server.py` (plus `subnet/validator.py` SQLite feed sync) parse target URLs, normalize IDNA punycode hostnames, strip default `:80`/`:443` ports, remove fragments (`#...`), reject embedded credentials (`user:pass@host`) with HTTP `422`, and strip case-insensitive query parameters listed in `SENSITIVE_QUERY_PARAMS`:
  `token`, `auth`, `session`, `email`, `wallet`, `access_token`, `auth_token`, `session_id`.
- **Fail-Closed API Key Auth & No Raw Key Persistence (`_validate_api_key` & `api_metering`):**
  Incoming `X-API-Key` headers are validated for control characters and length (max 128 chars), compared in constant time (`subtle::ConstantTimeEq` in Rust, `hmac.compare_digest` in Python) when `VANTAGE_API_KEYS` is configured, and hashed immediately via SHA-256. Setting **`VANTAGE_REQUIRE_API_KEY=1`** disables `open_demo_metering` fail-closed (HTTP `503` if `VANTAGE_API_KEYS` is unset; HTTP `401` on missing/invalid keys). SQLite WAL `api_metering` (`rusqlite` `BEGIN IMMEDIATE` in Rust) stores only `api_key_hash` and a truncated `key_label`, never raw API keys. `GET /v1/check` performs zero-credit pre-click lookups without charging `api_metering`.
- **Rate Limiting & Abuse Prevention:**
  The gateway enforces sliding-window rate limits for writes (`VANTAGE_RATE_LIMIT_PER_MIN`, default `60` req/min), demo hosts (`VANTAGE_DEMO_HOST_RATE_LIMIT_PER_MIN`), and reads (`VANTAGE_READ_RATE_LIMIT_PER_MIN`, default `180` req/min), alongside SQLite credit metering (`DEFAULT_API_CREDITS = 1000`, HTTP `429` on exhaustion). `BaseValidator` (`subnet/validator.py`) additionally enforces a `600.0`-second per-domain global cooldown (`domain_cooldown_s`) across normalized IDNA hosts.
- **Node & On-Chain Anonymization:**
  Telemetry outputs expose `ip_prefix_hash`, region codes, and `asn_tier` categories rather than raw residential miner IP addresses. `contracts/src/VantageThreatRegistry.sol` anchors only `domainHash`, `evidenceHash`, `cloakingDeltaBps`, `timestamp`, `attester`, `revoked`, and `targetRegion` (computed deterministically via `tiny-keccak` in Rust and Keccak-256 in Python, with zero PII and zero raw HTML on-chain). Off-chain scan diff responses retain a bounded 220-character `dom_snippet`, and CORS (`VANTAGE_CORS_ORIGINS`, defaulting to `*` with `allow_credentials=False` for local demos) should be restricted in production.

## 2. SSRF & Responsible Canary Probing Guardrails

Live HTTP inspection in both Rust (`vantage-services` via `reqwest`+`rustls`) and Python (`subnet/prober/http_prober.py` via `httpx`) is passive, read-only (`GET`/`HEAD` only), and hardened against Server-Side Request Forgery (SSRF) and DNS rebinding:

- **Scheme, Host & Credential Validation:**
  Only `http` and `https` schemes (`ALLOWED_SCHEMES`) are permitted. Control characters, embedded credentials, empty hosts, `localhost`, and `.localhost`, `.local`, `.internal` suffixes (`_BLOCKED_SUFFIXES`) are rejected with `SSRFBlockedError` / HTTP `422`. Cloud metadata hosts (`169.254.169.254`, `metadata.google.internal`) are blocked before probe dispatch.
- **Pre-Resolution IP Filtering & DNS Rebinding Defense:**
  DNS pre-resolution validates all `A`/`AAAA` records before any socket connection and rejects the entire target if any returned address falls into RFC1918, loopback, link-local, metadata, CGNAT, unspecified `0.0.0.0/8`, IPv6 ULA, IPv6 zone IDs (`%`), or IPv4-mapped IPv6 (`::ffff:0:0/96`).
- **IP Pinning & Manual Redirect Re-Validation:**
  Both probers pin the validated IP (`reqwest::ClientBuilder::resolve` / `_pin_url`) while preserving `Host` and TLS `sni_hostname`, disable ambient proxy env vars (`no_proxy` / `trust_env=False`), validate manual redirects up to `5` hops, and enforce `5.0s` timeout and `2 MiB` body cap.
- **Scoped Loopback Opt-In & Canary Nomenclature:**
  Loopback access is blocked by default (`allow_loopback_ports=()`). Local testing against `scripts/servers/canary_server.py` requires explicit opt-in via `VANTAGE_ALLOW_LOCAL_CANARY=1` (port `8090`, plus optional `VANTAGE_ALLOW_LOOPBACK_PORTS`). Unlisted loopback ports fail closed with HTTP `422`. `canary_beacon_passed` proves challenge-fetch integrity only, NOT physical residential geolocation unless backed by independent external egress verification (`egress_verified`) via `scripts/servers/egress_witness_server.py` and distinct-prefix corroboration.
- **Static & Read-Only Browser Drainer Analysis:**
  `vantage-core` and `subnet/detector/drainer_parser.py` inspect executable `<script>`, `on*`, `javascript:`, and `[data-vantage-canary="drainer-sim"]` surfaces statically without executing scripts or performing live wallet signing, and classify plain Web3 doc pages safely.

### 2.1 Isolated Playwright Chromium Profile B Sandbox (`subnet/prober/browser_prober.py`)

- **Read-Only EIP-1193 / EIP-6963 & Solana Sentinel:**
  Injects a read-only mock EVM provider (randomized per-session address by default, e.g. `0xf729269Db8F6A2D16C954E07F574C7C04c2cC24B` in `artifacts/phase3/docker_sandbox_proof.json`) and read-only Solana provider stub (`window.solana`, `window.phantom.solana`) with **zero private keys**. All mutating EVM and Solana RPCs are logged and aborted in-page.
- **Default Read-Only Side-Effect Blocking & WebRTC Mitigation:**
  Non-`GET`/`HEAD`/`OPTIONS` HTTP methods, `navigator.sendBeacon`, popups, dialogs, downloads, form submissions, and unexpected cross-origin navigations are aborted; `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` disables non-proxied UDP leaks.
- **SSRF Subresource Interception & IPv4+IPv6 Container Egress Firewall:**
  `page.route` validates every navigation and subresource via `validate_public_host`. `scripts/deploy/sandbox-entrypoint.sh` installs IPv4 `iptables` and IPv6 `ip6tables` `OUTPUT` drops, verifies with `iptables -S OUTPUT`, writes root-owned sandbox marker files (`/run/vantage-sandbox-active` and `/tmp/.vantage-sandbox-active`), exports `VANTAGE_SANDBOX_ACTIVE=1`, and drops to UID `10001` via `gosu vantage` (`browser_prober.py` strictly requires both `VANTAGE_SANDBOX_ACTIVE=1` and the root-owned marker file).
- **6-Job CI Matrix (`rust`, `python`, `bittensor-v11`, `browser-prober`, `web`, `foundry`, `644` unique automated tests):**
  The 6-job CI pipeline pairs `rust` (`cargo fmt --check`, `cargo clippy -- -D warnings`, `168/168` `cargo test --workspace --all-targets` [`63` core + `75` services + `1` cli + `8` revm sim + `12` QuickJS sandbox + `7` LiteSVM + `2` ONNX classifier], `vantage bench`, and `12/12` `tests/unit/core/test_rust_parity.py` with `0` skips) with `python` (`383` unique Python tests collected [`371` in `python` job + `12` parity], `73`-case DeFi/drainer benchmark [`FPR = 0.0`, `Recall = 1.0`, `F1 = 1.0`] + `30`-case held-out wild drainer corpus [`20/20` wild recall, `0/10` benign FP, `F1 = 1.0`], demo/sim/audit export, and zero em-dash check), `bittensor-v11` (`37` passed on `bittensor==11.3.11` incl. real `btauth/1`, `0` skips enforced), `browser-prober` (`17` passed on Playwright `1.65.3` Chromium [`16` BrowserPool/sandbox + `1` live Chrome MV3 Chromium E2E], `0` skips enforced), `web` (4-route Next.js 16 App Router UI `/`, `/workbench`, `/architecture`, `/docs` + `/api/gateway/[...path]`, `16/16` `pnpm test`, `tsc --noEmit` + `next build`), and `foundry` (`77/77` passed [30 core + 1 core invariant + 27 Merkle roots + 2 roots invariants + 16 3-pass audit + 1 deploy script], `0` skips).
- **Official Schedule Reference:** Final Submission Cutoff **Jan 12, 2027 15:59 UTC+8 (14:59 WIB)** (live testnet neurons kept running Jan 12 - Jan 16, 2027; Reward Announcement: **Jan 16, 2027 UTC+8**).

## 3. Synthetic/Simulation vs. Live Telemetry Disclosure Standards

Every API payload and UI surface carries explicit provenance flags:

| Endpoint / Surface | Mode / Execution Path | `execution_mode` Flag | `is_simulated` / Chain Status | `multi_region_independent` / `geo_verified` | Provenance Meaning |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `POST /v1/scan` (`live_probe=false`) | Deterministic Simulation (`400` if `VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1`) | `synthetic_simulation` | `is_simulated: true` | `false` / `false` | Local simulation with `verdict_disclaimer: "SYNTHETIC_DEMO_VERDICT_NOT_SECURITY_AUDIT"`. |
| `POST /v1/scan` (`live_probe=true`, no miners) | Single-Host Live Probe | `single_host_canary` | `is_simulated: false` | `false` / `false` | Single-host HTTP fetch with `verdict_disclaimer: "HEURISTIC_SINGLE_HOST_SIGNAL_NOT_CONSENSUS"`. |
| `POST /v1/scan` (`live_probe=true` + `VANTAGE_MINER_ENDPOINTS`) | Validator Consensus Bridge | `validator_consensus` | `is_simulated: false` | `true` only when `>=2` `/24` prefixes on non-loopback endpoints / `egress_verified` | Live `BaseValidator` + `asn_verifier` consensus with `challenge_nonce`, `consensus_slash24_count`, `registry_commitment`, and `verdict_disclaimer: "VALIDATOR_CONSENSUS_SIGNAL"`. |
| `GET /v1/feed` | Live-Only by Default | `sqlite_gateway` | `feed_provenance` (`validator_consensus`, `single_host_canary`, `synthetic_simulation`, `mixed`) | N/A | Filters `is_simulated = 0` unless `include_simulated=true` is passed; WAF `403`/`429`/`503` and clean scans are excluded. |
| `GET /v1/telemetry` | Validator State or Unconfigured Fallback | `onchain_verified`, `persisted_local_validator`, or `synthetic_cohort` (only when `VANTAGE_VALIDATOR_STATE_PATH` is unset) | `rpc_verified` (`chain_synced: true`), `unverified_local_metadata` / `offchain_local_state` (`chain_synced: false`), or `synthetic_non_live` (refused if `VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1`) | N/A | Distinguishes confirmed included/finalized on-chain weights from local-only validator state and unconfigured local fallback. |

### 3.1 External Operational Prerequisites (`3/4` Verified, `1/4` Remaining Phase 3 Gate)

1. **Live Docker Sandbox Runtime Execution (`VERIFIED`):** Executed `scripts/deploy/docker-compose.browser-sandbox.yml` and `scripts/deploy/sandbox-entrypoint.sh` live on Docker Engine `29.9.2` (`artifacts/phase3/docker_sandbox_proof.json`, re-captured Dec 7, 2026 `19:32 UTC`), verifying non-root `UID 10001`, `18` `iptables` + `16` `ip6tables` `OUTPUT` lines, blocked metadata/RFC1918 egress, and hardened Playwright Profile B EIP-6963 sentinel (`stealth_globals_hidden: true`, `no_real_keys: true`).
2. **Funded Bittensor `tTAO` Public Testnet NetUID + Dual-Validator CRv3 + Chain 945 v3 (`VERIFIED`):** Registered `NetUID 682` (`Vantage`) on `wss://test.finney.opentensor.ai:443` with CRv3 (`bittensor-drand`) + Yuma3 active (`block 8616539`, `neuron_count: 6` across `4` coldkeys / `6` hotkeys [UIDs 0, 2, 3 share owner coldkey]; Validator #2 `8616333-0008` revealed on-chain at round `34645029`, Validator #1 `8616375-0006` committed for round `34646471`, archived in `artifacts/phase3/testnet_proof.json`) plus Subtensor EVM Testnet `VantageThreatRegistry.sol` v3 (`0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`, `77/77` Foundry verified in `artifacts/phase3/evm_registry_v3_proof.json`).
3. **2-3 Physically Separate Multi-Region Egress Hosts (`PENDING_EXTERNAL`):** Deploying regional miners and `scripts/servers/egress_witness_server.py` (or native Rust `vantage witness`) on physical hosts across distinct ASNs (`multi_region_independent = true`, `geo_verified = true`).
4. **Public Web Dashboard & Gateway HTTPS URL (`VERIFIED`):** Live HTTPS portal deployed at `https://vantage-subnet.vercel.app` (`web/` Next.js 16 App Router UI + `/api/gateway/[...path]` proxy integration).

## 4. Open-Source License, Hackathon Code Provenance & Scope Boundary

- **Pre-Existing vs. Hackathon Code Disclosure (HackQuest Submission Rules):** All application source code in this repository (`rust/`, `subnet/`, `simulator/`, `api/`, `web/`, `clients/extension/`, `clients/`, `contracts/`, `scripts/deploy/`, `scripts/`, `tests/`, `docs/`, and `submission/`) is **100% net-new codebase authored during the 2026 Bittensor Global Hackathon** (Nov 27, 2026 - Jan 12, 2027), using only standard public open-source libraries and crates pinned in `rust/Cargo.lock`, `requirements.lock`, and `web/pnpm-lock.yaml`. See [`submission/README_DISCLOSURE.md`](README_DISCLOSURE.md).

- **MIT License:** Repository root `LICENSE` (`MIT`), `pyproject.toml`, `rust/Cargo.toml`, and `contracts/src/VantageThreatRegistry.sol` (`SPDX-License-Identifier: MIT`); `web/package.json` is `"private": true` governed by the root MIT `LICENSE`.
- **Track 1 Consensus vs Consumer Wedge Boundary:** Bittensor Subtensor (`bt.metagraph.fetch` + `bt.SetWeights` / `bt.CommitWeights` + CRv3 `bittensor-drand`) is the sole source of truth for miner/validator consensus, Yuma weights, and TAO/alpha emissions. The Rust `vantage-rs` engine executes the hot-path gateway, probing, WAL storage, and Yuma math; `clients/extension/` (Chrome MV3 Pre-Click Guard), `contracts/src/VantageThreatRegistry.sol` (optional EVM audit trail), and `api/pricing.py` (Model A reference constants with `live_billing_enabled: false`) serve the pre-click consumer wedge and business modeling without altering Subtensor consensus.
- **Advisory Disclaimer ("AS IS"):** Threat scores, cloaking deltas, and commitment hashes are heuristic signals provided "AS IS" without warranty.
