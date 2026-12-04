# User Flows & Demo Storyboard

This document distinguishes clearly between the **Current Wave 6 Local/Testnet MVP Flow** (implemented and runnable today) and the **Target Phase 3/4 Live Testnet & B2B Flow** (requiring funded `tTAO`, 2-3 physical regional egress hosts, and post-hackathon async queue automation).

---

## 1. Miner Flow (Geo-Vantage Node)

### Current Wave 6 Implementation
1. **Launch & Caller Auth:** Operator starts `vantage-miner` (or the hardened container `deploy/docker-compose.browser-sandbox.yml`, where `deploy/sandbox-entrypoint.sh` installs and verifies IPv4+IPv6 `iptables`/`ip6tables` egress rules, sets `VANTAGE_SANDBOX_VERIFIED=1`, and drops to UID `10001` via `gosu vantage`). In production/Bittensor mode, `CallerGuard` (`subnet/auth.py`) rejects unauthenticated requests (`401`) unless signed by an allowlisted or metagraph-verified validator hotkey. Local HTTP demos require explicit `--allow-open` (and `--allow-local-canary` to target `127.0.0.1:8090`).
2. **Challenge Receipt:** Receives an authenticated `VantageProbeSynapse` (`task_id`, `task_type`, `target_url`, `target_region`, `probe_tier`, `nonce`, `deadline_ms`).
3. **Read-Only Sandboxed Probe:** Executes anti-SSRF `http_prober.py` (`httpx` GET/HEAD, DNS pre-resolution, IP pinning, `<=5` redirects, `2 MiB` cap) or isolated `browser_prober.py` (`playwright_readonly` ephemeral Chromium with read-only EIP-1193/EIP-6963 sentinel `0x000...dEaD`, zero private keys, and `page.route` SSRF/method blocking).
4. **Evidence Binding & Signing:** Packages `evidence_html`, `dom_hash`, `drainer_signals`, `cloaking_delta`, and `network_witness` (`probe_timestamp_utc`, `dns_answers`, `resolved_target_ip`, `tls_cert_sha256`), computes canonical SHA-256 `evidence_hash`, and signs with its sr25519 hotkey (`bt.sp_core.Keypair`).

### Target Phase 3/4 Live Testnet Addition
- Miner announces a public routable IP via `bt.ServeAxon` on the live Testnet NetUID (loopback/TEST-NET IPs fail closed) and obtains cryptographic external egress witness attestations from validator-controlled regional witness endpoints so `egress_verified = true`.

---

## 2. Validator Flow (Baseline + Verifier + Weight Setter)

### Current Wave 6 Implementation
1. **Baseline & Cooldown:** `BaseValidator` (`subnet/validator.py`) enforces IDNA-normalized per-domain cooldown (`domain_cooldown_s = 600.0s`) and fetches **Profile A (Baseline)** locally via `safe_fetch`.
2. **Signed Challenge Dispatch:** Signs each `VantageProbeSynapse` request with the validator hotkey (`sign_request` in `subnet/auth.py`, binding `payload_digest` and `nonce`) and queries miners over HTTP (`query_http_miners`) while measuring validator-side RTT.
3. **Independent Re-Verification & Scoring:**
   - Rejects invalid signatures (`allow_hmac=False` in Bittensor mode), oversized/deeply-nested payloads, and spoofed `waf_blocked` claims (`403`/`429`/`503` + matching non-malicious `dom_hash` required).
   - Independently re-runs prose-safe `drainer_parser` and `compute_cloaking_delta` on `evidence_html`; ignores unattested `rpc_calls` unless backed by cryptographic `runtime_witness` signatures.
   - Applies Hard Gate (`passes_hard_gate`), prefix equivocation rejection (`0.0`), cross-`/24` consensus (`1.0` corroborated vs `0.50` lone minority), prefix-level `/24` Sybil `1/k` decay (regardless of `dom_hash`), `1.0x`/`0.25x` Vantage Tier Multipliers, EMA (`alpha = 0.20`, canary reset `0.0`), `^1.5` sharpening, and zero-total-safe normalized `u16` quantization.
4. **State Persistence & Weight Commit:** Persists atomic JSON validator state (`ema_scores`, `weights`, `runtime_metadata`) and calls `bt.set_weights` in Bittensor mode, recording explicit `submitted` vs `included` vs `finalized` status.

### Target Phase 3/4 Live Testnet Addition
- Pulls active neurons from live public Testnet via `bt.metagraph.fetch`, mixes rotating neutral-origin canaries into challenge batches, resolves validator-side ASN ownership against witnessed egress IPs, and commits weights under Commit-Reveal Weights (CRv3).

---

## 3. API Consumer & Security Integrator Flow (`api/server.py`)

### Current Wave 6 Implementation
1. **Authentication & Metering:** Caller sends `X-API-Key` (mandatory when `VANTAGE_API_KEYS` or `VANTAGE_REQUIRE_API_KEY=1` is set; local SQLite `api_metering` enforces `1000` default credits and sliding-window `60 req/min` rate limits).
2. **Pre-Click Lookup (`POST /v1/scan` & `GET /v1/feed`):**
   - `POST /v1/scan` sanitizes URLs (strips sensitive query params, fragments, and credentials), blocks SSRF targets (`422`), and returns cached verdicts or runs `single_host_canary` live probing (`live_probe=true`) vs explicit `synthetic_simulation` (`live_probe=false`, disabled fail-closed with HTTP `400`/`503` when `VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1`).
   - `GET /v1/feed` returns live (`is_simulated = 0`) confirmed cloaked records with `evidence_hash` and `network_witness` metadata.
   - `GET /v1/telemetry` surfaces explicit 3-tier provenance (`onchain_verified`, `persisted_local_validator`, or `synthetic_cohort`) alongside `chain_synced` and `chain_verification_status`.

### Target Post-Hackathon Commercial Flow (Roadmap)
- On cache misses, `POST /v1/scan` enqueues a non-blocking multi-region discovery job across 3-10+ residential ASNs while returning cached intelligence in `<250ms` and pushing confirmed cloaking alerts via webhooks or STIX/JSON feeds.

---

## 4. Judge Demo Dashboard Flow (`web/`) & 2.5-Minute Video Storyboard

> **Quick Windows Launch:** Run `START.bat` (starts FastAPI gateway on `127.0.0.1:8080` and Next.js UI on `http://localhost:3000`) and `STOP.bat` to cleanly terminate both process trees.

1. **0:00 - 0:30 Problem Proof:** Show a geo-cloaked target returning a clean benign landing page from the Validator US-DC Baseline (Profile A).
2. **0:30 - 1:15 Regional Differential Inspection (`CloakingInspector`):** Run a live probe contrasting Profile A (`US-DC: Clean 200 OK`) against Profile B/C (`APAC-ID / LATAM-BR: Permit2 / setApprovalForAll Drainer Detected`), displaying `cloaking_delta`, `evidence_hash`, `network_witness`, and explicit mode badges (`single_host_canary` today; live multi-region `egress_verified` in Phase 3/4).
3. **1:15 - 2:00 Incentive & Anti-Gaming Proof (`TelemetryBoard` + `scripts/run_local_sim.py`):** Demonstrate Hard Gate slashing (`0.0` on canary failure), cross-`/24` residential consensus (`1.0x`) beating datacenter nodes (`0.25x`) and same-`/24` Sybil clusters (`1/k` decay), and live `onchain_verified` Testnet NetUID weight inclusion (Phase 3/4 target).
4. **2:00 - 2:30 Pre-Click Security Payoff:** Query `GET /v1/feed` and `POST /v1/scan` showing `<250ms` cached verdict delivery with `evidence_hash` so wallets and RPC gateways block the domain before any signature prompt appears.
