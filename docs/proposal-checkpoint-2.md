# Vantage - Checkpoint #2 Working Prototype Dossier (Track 1: Build a Subnet)

**Hackathon:** 2026 Bittensor Global Hackathon (Nov 27, 2026 00:00 UTC+8 - Jan 12, 2027 23:59 UTC+8 | Nov 26 23:00 - Jan 12 22:59 WIB)  
**Checkpoint #2 Submission Window:** Dec 13, 2026 - **Dec 22, 2026 23:59 UTC+8 (22:59 WIB)**  
**Official Typeform URL:** `https://xsxo494365r.typeform.com/to/tUCKuQgw`  
**Selected Track:** Track 1 - Build a Subnet ($11,000 Prize Pool: $7,000 1st + Bitstarter Incubation Slot, $2,000 2nd, $1,000 3rd, 10x $100 Community)  
**Repository:** `https://github.com/wakhidpangestu/vantage-subnet`

---

## 1. Executive Prototype Summary

**Vantage** (*"See what scanners miss. Stop geo-cloaked drainers."*) is a Bittensor Track 1 subnet prototype plus pre-click wallet defense stack built on an **Option A Hybrid Rust-First Runtime** (`vantage-rs` / `vantage.exe`) paired with a **Thin Python Bittensor v11 CRv3 & Playwright Profile B EIP-6963 Bridge**.

Unlike post-connect transaction simulators (Blockaid, Blowfish) that only inspect calldata after a victim connects a wallet, Vantage executes asynchronous multi-region differential probing (5 to 12 seconds) and surfaces verified cloaking diffs through a sub-millisecond local/in-process Rust/Axum + SQLite WAL pre-click wallet firewall (`POST /v1/scan`, `GET /v1/check`, `POST /v1/rpc`, `GET /v1/feed`, `GET /v1/telemetry`), a Chrome MV3 Pre-Click Guard extension (`extension/`), an optional Solidity commitment registry (`contracts/src/VantageThreatRegistry.sol`), and a 4-route Next.js 16 App Router UI (`/`, `/workbench`, `/architecture`, `/docs`) backed by `/api/gateway/[...path]` (`web/`).

---

## 2. Working Prototype Inventory

### 2.1 Option A Rust-First Hot Path (`rust/crates/*`, `vantage-rs` / `vantage.exe`)
- **`rust/crates/vantage-core`:** Pure-Rust Hard Gate (`passes_hard_gate`), 5-factor `score_response`, `1.0x`/`0.25x` tier multipliers, `/24` Sybil `1/k` decay, equivocation rejection (`0.0`), EMA (`alpha = 0.20`), `^1.5` sharpening, `u16` quantization (`sum == 65535`), prose-safe `OnceLock`-compiled drainer parser, `Arc`-cached ASN verifier, URL sanitizer, `tiny-keccak` (`Keccak::v256`) commitment hashing matching `VantageThreatRegistry.sol`, plus three pure-Rust frontier cryptography modules (`pqc.rs` Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65`, `geo_rtt.rs` PBQC-inspired relativistic RTT bounding, and `prober.rs`/`protocol.rs` zkTLS-ready TLS peer-cert SHA-256 + 4-leaf Transcript Merkle + Blinded Epoch Prefix Nullifier).
- **`rust/crates/vantage-services`:** Modularized `gateway/` (`mod.rs`, `db.rs`, `auth.rs`, `scan.rs`, `guard.rs`, `telemetry.rs`) and `validator/` (`mod.rs`, `client.rs`, `state.rs`, `sqlite_sync.rs`), `tokio` + `axum` pre-click firewall, `egress_witness` (`GET /health`, `POST /witness`, `POST /rtt-challenge/init`, `POST /rtt-challenge/complete`) with hybrid PQC + blinded epoch nullifier support, parallel miner probing via `reqwest`+`rustls`, `subtle` constant-time HMAC / API-key verification, and `rusqlite` (`bundled`) WAL persistence via `BEGIN IMMEDIATE`.
- **`rust/crates/vantage-cli` (`vantage` / `vantage.exe`):** Single-binary launcher (`vantage cluster`) and benchmark tool (`vantage bench` covering `drainer_analyze_html`, `registry_compute_report_id`, `reward_yuma_consensus_4epoch`, and `pqc_hybrid_sign_verify`).

### 2.2 Thin Python Bittensor v11 CRv3 Bridge, ASN Verifier & Playwright Sandbox (`subnet/`, `deploy/`)
- **Fail-Closed Auth (`subnet/auth.py`, `subnet/miner.py`):** `CallerGuard` + `CallerPolicy` enforce sr25519 validator hotkey signatures, canonical `payload_digest` binding, `60s` clock skew bounds, consumed-nonce replay defense, per-caller rate/target budgets (`429`), and dynamic metagraph validator verifier support (`--allow-open` required explicitly for local HTTP demos).
- **Validator-Side ASN & CIDR Verifier (`subnet/asn_verifier.py`):** Enforces `DATACENTER_ASNS` (AWS, GCP, Azure, Cloudflare, DigitalOcean, Hetzner, OVH, Vultr, Linode, Oracle), `DATACENTER_CIDRS`, and pluggable `VANTAGE_ASN_DB_PATH` overrides so datacenter nodes claiming `residential`/`mobile` are downgraded to `datacenter` (`0.25x`).
- **SSRF-Hardened Probers & Modern Drainer Detector (`subnet/prober/`, `subnet/detector/`):**
  - `http_prober.py`: Async `GET`/`HEAD` `httpx` fetcher with IDNA punycode normalization, default port stripping, DNS pre-resolution, IP pinning (`Host` + TLS `sni_hostname`), manual `<=5` redirect validation, `2 MiB` body cap, and `network_witness` capture.
  - `browser_prober.py` + `deploy/`: Ephemeral Playwright Chromium Profile B (`playwright_readonly`) with read-only EIP-1193/EIP-6963 sentinel (randomized per-session address by default, e.g. `0xf729269Db8F6A2D16C954E07F574C7C04c2cC24B` in `docker_sandbox_proof.json`) and Solana wallet stub (`window.solana`, `window.phantom.solana`), `page.route` blocking non-`GET`/`HEAD`/`OPTIONS` and `sendBeacon`, paired with IPv4+IPv6 `deploy/sandbox-entrypoint.sh` firewall (`VANTAGE_REQUIRE_BROWSER_SANDBOX=1` requires `VANTAGE_SANDBOX_ACTIVE=1` + root-owned `/run/vantage-sandbox-active` / `/tmp/.vantage-sandbox-active` marker file, dropping to UID `10001`).
  - `drainer_parser.py`: Prose-safe detection of `Permit2`, `approve(0x095ea7b3)`, `setApprovalForAll(0xa22cb465)`, `permit(0xd505accf)`, `Seaport(0xfb0f3ee1)`, `UniversalRouter(0x3593564c)`, `increaseAllowance(0x39509351)`, `multicall(0xac9650d8 / 0x5ae401dc)`, `eth_sendTransaction`, `eth_signTypedData_v4`, `eth_sign_phishing`, `solana_drainer`, `obfuscation:eval_hex`, and `navigator.webdriver`/GeoIP cloaking markers.
- **Validator Core & Bittensor v11 CRv3 Transport (`subnet/validator.py`, `subnet/cli.py`, `simulator/yuma_sim.py`):** Independent `evidence_html` re-parsing, WAF `403`/`429`/`503` + `dom_hash` verification, cryptographic `runtime_witness` and `egress_witness` verification, `VANTAGE_DB_PATH` SQLite feed sync via `BEGIN IMMEDIATE`, normalized `u16` weight quantization, Commit-Reveal v3 (`CRv3` / `bittensor-drand`) weight-copying resistance (`simulator/yuma_sim.py`), and rotating `--targets-file`/`--regions`/`--canary-ratio` validator CLI.

### 2.3 Gateway, Pre-Click MV3 Guard, EVM Registry & Dashboard (`api/`, `extension/`, `contracts/`, `web/`)
- **Gateway Endpoints (`vantage-services`, `api/server.py`, `api/pricing.py`, `api/registry_bridge.py`):**
  - `POST /v1/scan` (`validator_consensus` mode via `VANTAGE_MINER_ENDPOINTS`, returning `consensus_slash24_count`, `multi_region_independent`, `challenge_nonce`, and `registry_commitment`).
  - `GET /v1/check` (zero-credit cached verdict + punycode homograph check, sub-ms local/in-process Rust lookup).
  - `POST /v1/rpc` (EIP-1193 pre-sign guard returning JSON-RPC `-32000` on `Permit2`, `Seaport`, `uint256.max` / `uint160.max` approvals, blind `eth_sign`, flagged origins, and verified-origin DNS/CDN hijack vectors including non-canonical `setApprovalForAll`, `permit`/`permitTransferFrom`, `transferFrom`/`safeTransferFrom`, and bare native ETH sweeps, plus optional SSRF-checked `VANTAGE_SIMULATION_RPC_URL` `eth_call` preflight simulation hook).
  - `POST /v1/simulate` (live reward + `u16` weight vector summing to `65535`).
  - `GET /v1/economics` (reconciled Model A: `$2,250 MRR` / `750,000` scans BEP at `80%` gross margin vs `$11,250` under Model B; `live_billing_enabled: false`).
  - `GET /v1/feed` & `GET /v1/telemetry` (3-tier provenance: `onchain_verified`, `persisted_local_validator`, `synthetic_cohort`).
- **Chrome MV3 Extension (`extension/`):** `manifest.json` (`MAIN` world `inpage.js` EIP-1193/EIP-6963 hook + `ISOLATED` world `content.js` + `background.js` calling `/v1/check` & `/v1/rpc` + `popup.html`).
- **Solidity Registry (`contracts/src/VantageThreatRegistry.sol`):** Anchors deterministic Keccak-256 commitments (`anchorReport`, `revokeReport`, `isDomainFlagged`, two-step ownership) matching Rust `tiny-keccak` and `api/registry_bridge.py`, verified by self-contained Foundry tests. Subtensor remains the sole consensus source of truth.
- **Next.js 16 4-Route App Router UI (`web/`):** `/` (tight overview, expanded Hero workbench with dual-series Quorum Activity chart, geometric pillar emblems, plain-English 4-step `How It Works` flow, 3-role guide, and Blockaid/Blowfish/ScamSniffer matrix), `/workbench` (4-tab live security workspace synced via `?tab=`: Cloaking Diff Inspector, Dotted 3D Signal Globe + Telemetry + Threat Feed, Yuma CRv3 Simulator, and Pre-Click RPC Guard + CircuitFlash radar), `/architecture` (interactive 5-stage `PipelineGraph`, Option A stack, wrapped 4-tuple `VantageThreatRegistry.sol`, Model A Unit Economics, live-vs-Phase3 matrix, and 8-question FAQ), and `/docs` (interactive documentation hub), plus desktop `Install extension` MV3 `.zip` modal, backed by the traversal-hardened `/api/gateway/[...path]` proxy.

### 2.4 Local 5-Miner Cluster, Witness Microservice & Testnet Ops (`vantage-cli`, `scripts/`)
- `vantage cluster` (`rust/crates/vantage-cli`), `vantage validator` (with `--caller-seed` Ed25519 caller auth and `uid|hotkey@url` miner bindings), and the one-click Windows cluster launcher `START.bat` / `STOP.bat` (+ automatic `web/node_modules` install): Boots `canary_server` (`:8090` with `/`, `/permit2-kit`, `/seaport-kit`, `/clean`), 5 regional miners (`:8091..8095` across `APAC-ID`, `LATAM-BR`, `APAC-SG` Sybil pair, `EU-DE` `AS24940`), validator loop, gateway `:8080`, and Next.js `:3000`.
- `scripts/egress_witness_server.py`: Replay-protected sr25519/Ed25519/HMAC egress IP attestation service (`POST /witness` with `blinded_prefix_nullifier`, plus `POST /rtt-challenge/init` and `POST /rtt-challenge/complete` PBQC RTT parity; NIST FIPS 204 ML-DSA-65 hybrid PQC signing runs in native Rust `vantage witness`).
- `scripts/testnet_ops.py`: Fail-closed Testnet CLI (`check-env`, `create-wallets`, `check-balances`, `register-subnet`, `configure-crv3`, `export-testnet-proof`).

---

## 3. Track 1 Rubric Alignment

| Criterion | Weight | Prototype Evidence |
| :--- | :---: | :--- |
| **Incentive Mechanism Design** | **30%** | `vantage-core`, `subnet/reward.py`, `subnet/asn_verifier.py`, `simulator/yuma_sim.py`, `/v1/simulate` (`u16_sum == 65535`), Hard Gate + `/24` Sybil + equivocation + Yuma CRv3 (`bittensor-drand`) tests |
| **Technical Execution** | **25%** | Option A Rust-first engine (`vantage` binary: `85/85` Cargo tests [40 core + 44 services + 1 cli], `11/11` parity tests, `vantage bench` `pqc_hybrid_sign_verify` `1645.64 us` / `607.67 ops/s`, Linux CI `30.68 us` / `2.37 us` / `95.86 us`) + thin Python Bittensor v11 / Playwright bridge (`291` collected Python tests [`280` core/suite + `11` parity], `69`-case DeFi/drainer benchmark [`FPR = 0.0`, `Recall = 1.0`, `F1 = 1.0`], `36` `bittensor-v11`, `13` `browser-prober`), 6-job CI matrix (`411` total automated tests; 0 skipped enforced on `rust`/parity, `bittensor-v11`, `browser-prober`, and `foundry`), 4-route Next.js 16 App Router UI (`/`, `/workbench`, `/architecture`, `/docs` + `/api/gateway/[...path]`, `4/4` web tests), MV3 `extension/`, `VantageThreatRegistry.sol` (`31/31` Foundry tests [30 unit/fuzz + 1 invariant]) |
| **Market Relevance** | **15%** | Pre-click blind-spot closure via `GET /v1/check`, `POST /v1/rpc`, Chrome MV3 guard, and `GET /v1/feed` |
| **Suitability for Bittensor** | **10%** | Organic residential ASN diversity + cryptographic multi-party `/24` corroboration impossible to sustain with centralized datacenter crawlers |
| **Scalability & Economics** | **10%** | Reconciled Model A (`$2,250 MRR` / `750,000` scans BEP at `80%` margin) in `docs/economics.md` & `/v1/economics` + `600s` domain cooldown deduplication |
| **Go-To-Market Strategy** | **10%** | Free `Open Feed` + MV3 wedge -> wallet/RPC design partners -> SLA tiers & Testnet -> Bitstarter / Mainnet (`docs/submission/gtm-pitch.md`) |

---

## 4. Phase 3/4 External Deployment Checklist (`2/4` Verified, `2/4` Remaining)

Before Checkpoint #2 (`Dec 22, 2026 23:59 UTC+8 / 22:59 WIB`) and Final Submission (`Jan 12, 2027 23:59 UTC+8 / 22:59 WIB`), two of four external Phase 3 gates are now **VERIFIED**, and two remain open:
1. **Gate 1 - Live Docker Sandbox Execution (`VERIFIED`, re-captured Dec 7, 2026 `19:32 UTC`):** Executed `deploy/docker-compose.browser-sandbox.yml` and `deploy/sandbox-entrypoint.sh` live on Docker Engine `29.9.2` via `scripts/capture_docker_sandbox_proof.py` (`artifacts/phase3/docker_sandbox_proof.json`). Verified non-root `runtime_uid = 10001`, `/tmp/.vantage-sandbox-active` marker, `18` `iptables` + `16` `ip6tables` `OUTPUT` lines (`firewall_check.ok: true`, including IPv4-mapped `::ffff:0.0.0.0/96`, NAT64 `64:ff9b::/96` + `64:ff9b:1::/48`, Teredo `2001::/32`, 6to4 `2002::/16`, ULA `fc00::/7`, link-local `fe80::/10`, multicast `ff00::/8`, and DNS/UDP drops), blocked internal/metadata egress (`169.254.169.254:80`, `10.0.0.1:80`, `192.168.1.1:80`), and hardened Playwright Profile B EIP-6963 sentinel (`stealth_globals_hidden: true`, `selected_address: "0xf729269Db8F6A2D16C954E07F574C7C04c2cC24B"`, `eip6963_announced: true`, `rpc_calls_observed: 1`, `no_real_keys: true`).
2. **Gate 2 - Funded Bittensor Testnet (`tTAO`) NetUID + Live CRv3 (`VERIFIED`):** Registered live subnet `NetUID 682` (`Vantage`) on `wss://test.finney.opentensor.ai:443` (`block 8606585`, extrinsic `8606585-0006`), set on-chain identity (`block 8606593`, extrinsic `8606593-0005`), started subnet with `commit_reveal_weights_enabled: true` and `yuma3_enabled: true` (`block 8606594`, extrinsic `8606594-0007`), staked `0.2 tTAO` to `dev_hotkey` UID `0` (`block 8606609`, extrinsic `8606609-0007`), and executed live CRv3 `set_weights` (`uids=[0]`, `weights=[1.0]`, `block 8606802`, extrinsic `8606802-0006`, `reveal_round: 34607588`, metagraph `last_update: [8606802]`, archived in `artifacts/phase3/testnet_proof.json`).
3. **Gate 3 - 2-3 Physical Multi-Region Egress Hosts (`PENDING_EXTERNAL`):** Deploy `scripts/egress_witness_server.py` and regional miners on physically separate hosts and capture `scripts/verify_multi_region_egress.py` proof so `egress_verified = true` and `multi_region_independent = true`.
4. **Gate 4 - Public Web Dashboard & Gateway URL (`PENDING_EXTERNAL`):** Deploy `web/` + gateway publicly over HTTPS and verify via `scripts/checkpoint2_readiness.py --dashboard-url https://...`.

---

## 5. Honest Cryptography & Security Boundary

| Live in Checkpoint #2 Prototype (Verified Today) | Phase 4 Mainnet R&D Roadmap (Future / Not Claimed Live Yet) |
| :--- | :--- |
| **Hybrid PQC (`Ed25519 + NIST FIPS 204 ML-DSA-65`):** Pure safe Rust via `fips204` (`CTX_WITNESS_V1` / `CTX_EVIDENCE_V1`), `GET /health` public key advertisement, `POST /witness` hybrid signatures, and `vantage bench` metric `pqc_hybrid_sign_verify`. | **Selective MPC-TLSNotary (`tlsn`) Escalation:** Multi-party TLS notarization invoked selectively on high-value or disputed cloaking reports. |
| **PBQC-Inspired Multi-Anchor Relativistic RTT Bounding:** Fiber physics (`200 km/ms`, `1.35` meander factor, `45 ms` residential jitter budget), 2-step `POST /rtt-challenge/init` + `/complete`, and validator `geo_score` gating below `0.70` on superluminal or relay violations. | **zkVM STARK & Noir Membership Proofs:** Off-chain execution proofs via SP1 / RISC Zero paired with Noir `/24` set-membership circuits. |
| **zkTLS-Ready Commitments & Privacy:** Real TLS peer-cert SHA-256 (`reqwest::tls::TlsInfo`), 4-leaf domain-separated Transcript Merkle (`tls`, `http`, `dom`, `context`), and epoch-scoped Blinded Prefix Nullifier (`HMAC-SHA256(epoch_salt, prefix_cidr\|epoch_id)`). | **Permissionless ZK `VantageThreatRegistryV2.sol`:** On-chain SNARK/STARK verifier contract removing trusted relayer assumptions. |
| **Live NetUID 682 CRv3 + Hardened Docker Sandbox:** Bittensor Finney Testnet `NetUID 682` (`block 8606802`, CRv3 `reveal_round: 34607588`, Yuma3 active) and non-root UID `10001` Playwright sandbox (`18` `iptables` + `16` `ip6tables` `OUTPUT` lines with Teredo/6to4/NAT64/IPv4-mapped drops and `stealth_globals_hidden: true`). | **Hardware TEE Enclaves & Long-Term QPV Bounds:** Confidential compute attestation and quantum position verification (QPV) research primitives. |
