# User Flows & Demo Storyboard

This document separates the **Option A Hybrid Local Cluster & Sandbox Flow** (Rust `vantage cluster` single-binary launcher + thin Python Bittensor v11 / Playwright bridge, runnable end-to-end) from the **Target Phase 3/4 Live Testnet & B2B Flow** (requiring funded `tTAO`, 2-3 physical regional egress hosts, and live Docker host execution).

---

## 1. Miner Flow (Geo-Vantage Node)

### Current Hybrid Implementation (`vantage-services` + `subnet/`)
1. **Launch & Caller Auth (Direct or CGNAT Outbound Relay):** Operator launches the miner node (`vantage cluster` for local cluster, `vantage miner --relay-url <url>` / `subnet/relay.py` `RelayPullWorker` for home-lab nodes behind ISP CGNAT with zero open inbound ports and strict `miner_uid_bindings` hotkey-to-UID verification, `vantage-miner`, or `scripts/deploy/docker-compose.browser-sandbox.yml`, where `scripts/deploy/sandbox-entrypoint.sh` installs and verifies IPv4+IPv6 `iptables`/`ip6tables` egress rules, writes root-owned marker files `/run/vantage-sandbox-active` and `/tmp/.vantage-sandbox-active`, exports `VANTAGE_SANDBOX_ACTIVE=1`, and drops to UID `10001` via `gosu vantage`). In Bittensor mode, `CallerGuard` (`subnet/auth.py`) rejects unauthenticated requests (`401`) unless signed by an allowlisted or metagraph-verified validator hotkey; Rust gateway/miner HMAC checks use `subtle::ConstantTimeEq`. Local HTTP demos require explicit `--allow-open` (and `--allow-local-canary` to target `127.0.0.1:8090`).
2. **Challenge Receipt (Push or Outbound Pull):** Receives an authenticated `VantageProbeSynapse` (`task_id`, `task_type`, `target_url`, `target_region`, `probe_tier`, `nonce`, `deadline_ms`) via `POST /VantageProbeSynapse` or outbound `POST /relay/pull`.
3. **Read-Only Sandboxed Probe:** Executes anti-SSRF Tier-1 HTTP probing (`reqwest`+`rustls` with DNS pre-resolution & IP pinning in `vantage-services`, or `http_prober.py`) or isolated Profile B Playwright Chromium (`browser_prober.py` `playwright_readonly` with read-only EIP-1193/EIP-6963 sentinel using a randomized per-session address by default, e.g. `0xf729269Db8F6A2D16C954E07F574C7C04c2cC24B` in `docker_sandbox_proof.json`, and Solana wallet stub, zero private keys, and `page.route` SSRF/method blocking).
4. **Evidence Binding & Signing:** Packages `evidence_html`, `dom_hash`, `drainer_signals`, `cloaking_delta`, `network_witness`, and optional `runtime_witness_attestation`, computes canonical SHA-256 `evidence_hash`, and signs with its sr25519 hotkey (`bt.sp_core.Keypair`).

### Target Phase 3/4 Live Testnet Addition
- Miner announces a public routable IP via `bt.ServeAxon` on the live Testnet NetUID (loopback/TEST-NET IPs fail closed) and obtains cryptographic external egress witness attestations from `scripts/servers/egress_witness_server.py` so `egress_verified = true`.

---

## 2. Validator Flow (Baseline + ASN Verifier + Weight Setter)

### Current Hybrid Implementation (`vantage-core` / `vantage-services` + `subnet/`)
1. **Baseline & Cooldown:** Validator enforces IDNA-normalized per-domain cooldown (`domain_cooldown_s = 600.0s`) and fetches **Profile A (Baseline)** locally via anti-SSRF IP-pinned `GET` (`reqwest`+`rustls` or `safe_fetch`).
2. **Parallel Signed Challenge Dispatch:** Signs each `VantageProbeSynapse` request with the validator hotkey (`sign_request` in `subnet/auth.py`, binding `payload_digest` and `nonce`) and dispatches parallel miner probes over async HTTP (`tokio` / `query_http_miners`) while measuring validator-side RTT. Rotating multi-target (`--targets-file`), multi-region (`--regions`), and `--canary-ratio` scheduling is built into `subnet/cli.py`.
3. **Independent Re-Verification, ASN Enforcement & Rust Scoring (`vantage-core`):**
   - Rejects invalid signatures (`allow_hmac=False` in Bittensor mode), oversized/deeply-nested payloads, and spoofed `waf_blocked` claims (`403`/`429`/`503` + matching non-malicious `dom_hash` required).
   - Enforces `subnet/asn_verifier.py` (`DATACENTER_ASNS`, `DATACENTER_CIDRS`, `VANTAGE_ASN_DB_PATH`) so datacenter nodes claiming `residential` are downgraded to `datacenter` (`0.25x`).
   - Independently re-runs prose-safe `drainer_parser` and `compute_cloaking_delta` on `evidence_html`; ignores unattested `rpc_calls` unless backed by cryptographic `runtime_witness` signatures.
   - Evaluates Hard Gate (`passes_hard_gate`), prefix equivocation rejection (`0.0`), cross-`/24` consensus (`1.0` corroborated vs `0.50` lone minority), prefix-level `/24` Sybil `1/k` decay (regardless of `dom_hash`), `1.0x`/`0.25x` Vantage Tier Multipliers, EMA (`alpha = 0.20`, canary reset `0.0`), `^2` sharpening, and normalized `u16` quantization (`sum == 65535`).
4. **WAL Sync & Weight Commit:** Commits verified cloaked findings into SQLite WAL via `BEGIN IMMEDIATE` (`rusqlite` `bundled` in `vantage-services` / `VANTAGE_DB_PATH` sync), derives deterministic Keccak-256 commitments via `tiny-keccak`, and calls `bt.SetWeights` / `bt.CommitWeights` in Bittensor mode, recording explicit `submitted` vs `included` vs `finalized` status.

### Target Phase 3/4 Live Testnet Addition
- Pulls active neurons from live public Testnet via `bt.metagraph.fetch`, mixes rotating neutral-origin canaries into challenge batches, resolves witnessed egress IPs via `scripts/servers/egress_witness_server.py`, and commits weights under Commit-Reveal v3 (`CRv3` / `bittensor-drand`) configured via `scripts/ops/testnet_ops.py configure-crv3`.

---

## 3. Consumer, MV3 Pre-Click Guard & API Integrator Flow (`vantage-services`, `api/`, `clients/extension/`)

### Current Hybrid Implementation
1. **Constant-Time Auth & Metering:** Caller sends `X-API-Key` (mandatory when `VANTAGE_API_KEYS` or `VANTAGE_REQUIRE_API_KEY=1` is set; verified in constant time via `subtle::ConstantTimeEq` in Rust or `hmac.compare_digest` in Python; SQLite WAL `api_metering` enforces `1000` default credits and sliding-window `60 req/min` rate limits).
2. **Local/In-Process Pre-Click Firewall & Consensus Endpoints (Linux CI release `vantage bench`: `30.68 us` drainer parsing, `2.37 us` Keccak report ID, `95.86 us` 4-epoch Yuma; Windows baseline `51.58 us` / `3.65 us` / `204.85 us`):**
   - `POST /v1/scan` sanitizes URLs, checks SQLite WAL cache, and when `live_probe=true` + `VANTAGE_MINER_ENDPOINTS` is configured runs **`validator_consensus`** across live regional miners (5 to 12 seconds async discovery, returning `consensus_slash24_count`, `multi_region_independent`, `challenge_nonce`, and `tiny-keccak` `registry_commitment`), falling back to `single_host_canary` only when no verified consensus miner responds.
   - `GET /v1/check` executes sub-millisecond local/in-process cache & punycode homograph checks (`BLOCKED_CLOAKED_DRAINER`, `SAFE_PASS`, `UNKNOWN_UNSCANNED`, or `BLOCKED_PUNYCODE_HOMOGRAPH`) with **zero credit deduction**.
   - `POST /v1/rpc` executes sub-millisecond local/in-process EIP-1193 inspection (`eth_sendTransaction`, `eth_signTypedData_v4`, `eth_sign`, `personal_sign`, `wallet_sendCalls`, `wallet_requestPermissions`) for dangerous selectors (`0x095ea7b3`, `0xa9059cbb` `ERC20.transfer`, `0xa22cb465`, `0xd505accf`, `0x30f28b7a`, `0xfb0f3ee1`, `0x3593564c`, `0x5ae401dc` `SwapRouter02`), `uint256.max` approvals, Permit2 typed data, Seaport `OrderComponents`/`BulkOrder` zero-consideration orders, optional `eth_call` simulation, and flagged origins, blocking malicious calls with JSON-RPC `-32000`.
   - `POST /v1/simulate` and `GET /v1/economics` power live incentive & Model A unit-economics exploration.
   - `GET /v1/feed` returns confirmed live (`is_simulated = 0`) cloaked records; `GET /v1/telemetry` surfaces 3-tier provenance (`onchain_verified`, `persisted_local_validator`, or `synthetic_cohort` local fallback when `VANTAGE_VALIDATOR_STATE_PATH` is unset, refused if `VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1`).
3. **Chrome MV3 Extension (`clients/extension/`):** `inpage.js` (MAIN world) wraps `window.ethereum`, `window.ethereum.providers[]`, `eip6963:announceProvider`, wallet globals (Phantom, Rabby, OKX, Coinbase), and Solana providers (`window.solana`, `window.phantom?.solana`, `window.solflare`). `content.js` (ISOLATED world) enforces top-frame isolation (`window === window.top`), strict `bridgeSecret` verification, and DOM `createElement`/`textContent` warning banners (zero `innerHTML`), forwarding RPC payloads over `MessageChannel` to `background.js`. `background.js` enforces `X-API-Key` HTTPS protection (blocking plaintext non-loopback `http://`), queries `GET /health`, `GET /v1/check`, `POST /v1/rpc`, and `POST /v1/scan`, manages the 8-region selector, Fail-Closed toggle, persisted 20-entry Guard History, and popup-only 5-minute origin override (rejecting `sender.tab`).

---

## 4. Judge Demo Dashboard Flow (`web/`) & 2.5-Minute Video Storyboard

> **Quick Launch:** Run `vantage cluster` (or `cargo run --manifest-path rust/Cargo.toml -p vantage-cli -- cluster`) + `pnpm --dir web dev` to start the canary (`:8090`), 5 regional miners (`:8091..8095`), validator loop, gateway (`:8080`), and 5-route Next.js 16 App Router UI (`:3000`: `/`, `/workbench`, `/architecture`, `/docs`, `/verify`). Press `Ctrl+C` to stop cleanly.

1. **0:00 - 0:30 Problem & Overview (`/`):** Show a geo-cloaked target (`/permit2-kit` or `/seaport-kit`) returning benign docs from the Validator US-DC Baseline (Profile A), anchored by the `/` Hero workbench (dual-series Quorum Activity chart), 4-step `How It Works` flow, and Blockaid/Blowfish/ScamSniffer matrix.
2. **0:30 - 1:10 Regional Differential Inspection (`/workbench?tab=inspector`):** Trigger live `validator_consensus` scans across `/`, `/permit2-kit`, `/seaport-kit`, and `/clean`, showing `cloaking_delta`, `evidence_hash`, `consensus_slash24_count`, `tiny-keccak` `registry_commitment`, and explicit mode badges.
3. **1:10 - 1:55 Incentive & Yuma CRv3 Proof (`/workbench?tab=telemetry` + `/workbench?tab=yuma` + `/architecture`):** Demonstrate the Dotted 3D Signal Globe, Threat Feed, Hard Gate slashing (`0.0` on canary failure), `subnet/asn_verifier.py` overriding `AS24940` datacenter spoofing to `0.25x`, `/24` Sybil `1/k` decay on the `APAC-SG` pair, `u16` weights (`sum == 65535`), Model A `$2,250` BEP MRR, Yuma CRv3 weight-copying resistance, and the `/architecture` 5-stage `PipelineGraph` + FAQ.
4. **1:55 - 2:30 Pre-Click Security Payoff (`/workbench?tab=guard` + MV3 Extension):** Test `GET /v1/check` (including punycode `xn--...`), `POST /v1/rpc` blocking `Permit2`/`Seaport`/`uint256.max` (`-32000`) while passing a clean token transfer, and the CircuitFlash radar, demonstrating how wallets stop cloaked drainers before signature prompts appear.
