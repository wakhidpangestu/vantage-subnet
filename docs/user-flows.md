# User Flows & Demo Storyboard

This document separates the **Verified Waves 1-7 Local Cluster & Sandbox Flow** (runnable end-to-end today via `scripts/run_local_cluster.py` and `START.bat`) from the **Target Phase 3/4 Live Testnet & B2B Flow** (requiring funded `tTAO`, 2-3 physical regional egress hosts, and live Docker host execution).

---

## 1. Miner Flow (Geo-Vantage Node)

### Current Waves 1-7 Implementation
1. **Launch & Caller Auth:** Operator starts `vantage-miner` (or `deploy/docker-compose.browser-sandbox.yml`, where `deploy/sandbox-entrypoint.sh` installs and verifies IPv4+IPv6 `iptables`/`ip6tables` egress rules, sets `VANTAGE_SANDBOX_VERIFIED=1`, and drops to UID `10001` via `gosu vantage`). In production/Bittensor mode, `CallerGuard` (`subnet/auth.py`) rejects unauthenticated requests (`401`) unless signed by an allowlisted or metagraph-verified validator hotkey. Local HTTP demos require explicit `--allow-open` (and `--allow-local-canary` to target `127.0.0.1:8090`).
2. **Challenge Receipt:** Receives an authenticated `VantageProbeSynapse` (`task_id`, `task_type`, `target_url`, `target_region`, `probe_tier`, `nonce`, `deadline_ms`).
3. **Read-Only Sandboxed Probe:** Executes anti-SSRF `http_prober.py` (`httpx` GET/HEAD, IDNA normalization, DNS pre-resolution, IP pinning, `<=5` redirects, `2 MiB` cap) or isolated `browser_prober.py` (`playwright_readonly` ephemeral Chromium with read-only EIP-1193/EIP-6963 sentinel `0x000...dEaD` and Solana wallet stub, zero private keys, and `page.route` SSRF/method blocking).
4. **Evidence Binding & Signing:** Packages `evidence_html`, `dom_hash`, `drainer_signals`, `cloaking_delta`, `network_witness`, and optional `runtime_witness_attestation`, computes canonical SHA-256 `evidence_hash`, and signs with its sr25519 hotkey (`bt.sp_core.Keypair`).

### Target Phase 3/4 Live Testnet Addition
- Miner announces a public routable IP via `bt.ServeAxon` on the live Testnet NetUID (loopback/TEST-NET IPs fail closed) and obtains cryptographic external egress witness attestations from `scripts/egress_witness_server.py` so `egress_verified = true`.

---

## 2. Validator Flow (Baseline + ASN Verifier + Weight Setter)

### Current Waves 1-7 Implementation
1. **Baseline & Cooldown:** `BaseValidator` (`subnet/validator.py`) enforces IDNA-normalized per-domain cooldown (`domain_cooldown_s = 600.0s`) and fetches **Profile A (Baseline)** locally via `safe_fetch`.
2. **Signed Challenge Dispatch:** Signs each `VantageProbeSynapse` request with the validator hotkey (`sign_request` in `subnet/auth.py`, binding `payload_digest` and `nonce`) and queries miners over HTTP (`query_http_miners`) while measuring validator-side RTT. Rotating multi-target (`--targets-file`), multi-region (`--regions`), and `--canary-ratio` scheduling is built into `subnet/cli.py`.
3. **Independent Re-Verification, ASN Enforcement & Scoring:**
   - Rejects invalid signatures (`allow_hmac=False` in Bittensor mode), oversized/deeply-nested payloads, and spoofed `waf_blocked` claims (`403`/`429`/`503` + matching non-malicious `dom_hash` required).
   - Enforces `subnet/asn_verifier.py` (`DATACENTER_ASNS`, `DATACENTER_CIDRS`, `VANTAGE_ASN_DB_PATH`) so datacenter nodes claiming `residential` are downgraded to `datacenter` (`0.25x`).
   - Independently re-runs prose-safe `drainer_parser` and `compute_cloaking_delta` on `evidence_html`; ignores unattested `rpc_calls` unless backed by cryptographic `runtime_witness` signatures.
   - Applies Hard Gate (`passes_hard_gate`), prefix equivocation rejection (`0.0`), cross-`/24` consensus (`1.0` corroborated vs `0.50` lone minority), prefix-level `/24` Sybil `1/k` decay (regardless of `dom_hash`), `1.0x`/`0.25x` Vantage Tier Multipliers, EMA (`alpha = 0.20`, canary reset `0.0`), `^1.5` sharpening, and normalized `u16` quantization.
4. **State Persistence, SQLite Feed Sync & Weight Commit:** Persists atomic JSON validator state (`ema_scores`, `weights`, `epoch_count`, `canary_ratio_pct`, `runtime_metadata`), optionally syncs verified cloaked findings into `VANTAGE_DB_PATH` via `BEGIN IMMEDIATE`, and calls `bt.set_weights` in Bittensor mode, recording explicit `submitted` vs `included` vs `finalized` status.

### Target Phase 3/4 Live Testnet Addition
- Pulls active neurons from live public Testnet via `bt.metagraph.fetch`, mixes rotating neutral-origin canaries into challenge batches, resolves witnessed egress IPs via `scripts/egress_witness_server.py`, and commits weights under Commit-Reveal Weights (CRv3) configured via `scripts/testnet_ops.py configure-crv3`.

---

## 3. Consumer, MV3 Pre-Click Guard & API Integrator Flow (`api/server.py`, `extension/`)

### Current Waves 1-7 Implementation
1. **Authentication & Metering:** Caller sends `X-API-Key` (mandatory when `VANTAGE_API_KEYS` or `VANTAGE_REQUIRE_API_KEY=1` is set; local SQLite `api_metering` enforces `1000` default credits and sliding-window `60 req/min` rate limits).
2. **Validator-Consensus & Pre-Click Endpoints:**
   - `POST /v1/scan` sanitizes URLs, checks SQLite cache, and when `live_probe=true` + `VANTAGE_MINER_ENDPOINTS` is configured runs **`validator_consensus`** across live regional miners (returning `consensus_slash24_count`, `multi_region_independent`, `challenge_nonce`, and `registry_commitment`), falling back to `single_host_canary` only when no verified consensus miner responds.
   - `GET /v1/check` returns cached `BLOCKED_CLOAKED_DRAINER`, `SAFE_PASS`, `UNKNOWN_UNSCANNED`, or `BLOCKED_PUNYCODE_HOMOGRAPH` verdicts with **zero credit deduction**.
   - `POST /v1/rpc` inspects EIP-1193 requests (`eth_sendTransaction`, `eth_signTypedData_v4`, `eth_sign`) for dangerous selectors (`0x095ea7b3`, `0xa22cb465`, `0xd505accf`, `0x30f28b7a`, `0xfb0f3ee1`, `0x3593564c`), `uint256.max` approvals, Permit2 typed data, and flagged origins, blocking malicious calls with JSON-RPC `-32000`.
   - `POST /v1/simulate` and `GET /v1/economics` power live incentive & Model A unit-economics exploration.
   - `GET /v1/feed` returns confirmed live (`is_simulated = 0`) cloaked records; `GET /v1/telemetry` surfaces 3-tier provenance (`onchain_verified`, `persisted_local_validator`, `synthetic_cohort`).
3. **Chrome MV3 Extension (`extension/`):** `inpage.js` (MAIN world) wraps `window.ethereum` and `eip6963:announceProvider`, forwards RPC payloads through `content.js` (ISOLATED world) to `background.js`, which queries `GET /v1/check` and `POST /v1/rpc` before wallet confirmation prompts appear.

---

## 4. Judge Demo Dashboard Flow (`web/`) & 2.5-Minute Video Storyboard

> **Quick Launch:** Run `START.bat` (Windows) or `python scripts/run_local_cluster.py` (cross-platform) to start the canary (`:8090`), 5 regional miners (`:8091..8095`), validator loop, FastAPI gateway (`:8080`), and Next.js 15 UI (`:3000`). Run `STOP.bat` or `Ctrl+C` to stop cleanly.

1. **0:00 - 0:30 Problem Proof:** Show a geo-cloaked target (`/permit2-kit` or `/seaport-kit`) returning benign docs from the Validator US-DC Baseline (Profile A).
2. **0:30 - 1:10 Regional Differential Inspection (`CloakingInspector`):** Trigger live `validator_consensus` scans across `/`, `/permit2-kit`, `/seaport-kit`, and `/clean`, showing `cloaking_delta`, `evidence_hash`, `consensus_slash24_count`, `registry_commitment`, and explicit mode badges.
3. **1:10 - 1:55 Incentive & Yuma CRv3 Proof (`TelemetryBoard` + `YumaSimulatorPanel`):** Demonstrate Hard Gate slashing (`0.0` on canary failure), `subnet/asn_verifier.py` overriding `AS24940` datacenter spoofing to `0.25x`, `/24` Sybil `1/k` decay on the `APAC-SG` pair, `u16` weights (`sum == 65535`), Model A `$2,250` BEP MRR, and Yuma CRv3 weight-copying resistance.
4. **1:55 - 2:30 Pre-Click Security Payoff (`PreClickGuardShowcase` + MV3 Extension):** Test `GET /v1/check` (including punycode `xn--...`) and `POST /v1/rpc` blocking `Permit2`/`Seaport`/`uint256.max` (`-32000`) while passing a clean token transfer, demonstrating how wallets stop cloaked drainers before signature prompts appear.
