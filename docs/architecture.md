# Architecture

## Overview

Vantage is a Bittensor Track 1 subnet for asynchronous geo-vantage threat discovery and anti-cloaking detection. The Wave 6 runtime separates Bittensor v11 subnet consensus and fail-closed caller auth (`subnet/`), offline adversarial simulation (`simulator/`), hardened IPv4+IPv6 browser sandbox orchestration (`deploy/`), a SQLite WAL threat-feed API gateway (`api/server.py`), a split-screen inspection UI (`web/`), and local canary + localnet proof harnesses (`scripts/`).

---

## Implementation Status

### Implemented Now (Wave 6 Track 1 Core)

- **Fail-Closed Miner Authentication (`subnet/auth.py`, `subnet/miner.py`):**
  - `POST /probe` and `POST /VantageProbeSynapse` are gated by `CallerGuard` + `CallerPolicy`.
  - Enforces sr25519 validator hotkey signatures (`X-Vantage-Hotkey`, `X-Vantage-Signature`, `X-Vantage-Timestamp`, `X-Vantage-Nonce`), canonical `payload_digest` binding, `60s` clock-skew bounds, consumed-nonce replay defense, per-caller request and distinct-target budgets (`429`), and dynamic metagraph validator authorization support.
  - Fails closed by default (`401` on anonymous, invalid, tampered, or replayed requests); local demos require an explicit `--allow-open` opt-in.
- **Anti-SSRF HTTP Prober & Network Witness (`subnet/prober/http_prober.py`):**
  - Async read-only (`GET`/`HEAD`) `httpx` fetcher (`safe_fetch`) with DNS pre-resolution (`validate_public_host`), blocking private, loopback, link-local, cloud metadata, CGNAT, IPv4-mapped IPv6, IPv6 zone IDs, and `.localhost`/`.local`/`.internal` targets.
  - Pins the validated IP per request (`_pin_url`) while preserving `Host` and TLS `sni_hostname`, validates every manual redirect hop (max `5`), enforces `5.0s` default timeout and `2 MiB` body cap, and emits `network_witness` metadata (`probe_timestamp_utc`, `dns_answers`, `resolved_target_ip`, `tls_cert_sha256`).
- **Isolated Playwright Chromium Sandbox (`subnet/prober/browser_prober.py`, `deploy/`):**
  - Ephemeral Chromium contexts (`probe_tier="playwright_readonly"`) combine:
    1. App-layer `page.route` interception aborting non-`GET`/`HEAD`/`OPTIONS` HTTP methods and `navigator.sendBeacon` before validating every navigation/subresource URL via `validate_public_host`.
    2. Read-only EIP-1193 / EIP-6963 sentinel account (`0x000...dEaD`, zero private keys) recording and aborting mutating RPC calls (`eth_sendTransaction`, `eth_sign`, `personal_sign`, `eth_signTypedData_v4`), with `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`.
    3. Container-level IPv4 `iptables` and IPv6 `ip6tables` egress firewall in `deploy/sandbox-entrypoint.sh` (`deploy/Dockerfile.browser-sandbox`, `deploy/docker-compose.browser-sandbox.yml`), verified via `iptables -S OUTPUT` before writing the sandbox marker, exporting `VANTAGE_SANDBOX_VERIFIED=1`, and dropping privileges to UID `10001` via `gosu vantage`. Setting `VANTAGE_REQUIRE_BROWSER_SANDBOX=1` fails closed unless sandbox verification passes.
- **Prose-Safe Static Drainer Parser (`subnet/detector/drainer_parser.py`):**
  - `BeautifulSoup` (`html.parser`) and regex analyzer detecting `Permit2` (`0x000000000022d473030f116ddee9f6b43ac78ba3`), `approve(0x095ea7b3)`, `setApprovalForAll(0xa22cb465)`, `permit(0xd505accf)`, `eth_sendTransaction`, `eth_signTypedData_v4`, `cloaking:webdriver`, and `cloaking:geo`, plus `compute_cloaking_delta`.
  - Active malicious triggers are scoped to executable `<script>` / `on*` / `javascript:` / `[data-vantage-canary="drainer-sim"]` surfaces so benign documentation prose and plain `<a href>` links do not trigger false positives.
- **Bittensor v11 Transport, Validator Re-Verification & Signed Witnesses (`subnet/protocol.py`, `subnet/validator.py`, `subnet/cli.py`):**
  - `VantageProbeSynapse` canonical SHA-256 `evidence_hash` signed via `bt.sp_core.Keypair` (`allow_hmac=False` in `bittensor` mode); `bt.ServeAxon` refuses loopback and RFC 5737 TEST-NET IPs in non-local modes.
  - `BaseValidator` enforces IDNA-normalized `600.0s` per-domain cooldown, immutable challenge bounds, bounded response sizes/depth (`MAX_MINER_HTTP_BODY_BYTES = 512 KiB`, `MAX_EVIDENCE_HTML_CHARS = 65536`, nested depth <= `8`), independent validator-side `drainer_parser` re-computation on `evidence_html`, WAF verification (`403`/`429`/`503` + matching non-malicious `dom_hash`), cryptographic `sign_runtime_witness` / `verify_runtime_witness` and `sign_egress_witness` / `verify_egress_witness` checks (unattested `rpc_calls` are never scored), `canary_beacon_passed` (zero beacon secret in challenge payload) kept distinct from external `egress_verified`, normalized `u16` weight quantization (`_normalise_weight_vector`), and explicit `submitted` vs `included` vs `finalized` weight status tracking via `bt.metagraph.fetch` and `bt.set_weights`.
- **Hard Gate & Anti-Gaming Reward Engine (`subnet/reward.py`, `simulator/yuma_sim.py`):**
  - `passes_hard_gate` fails closed (`0.0`) on invalid `evidence_valid`, `canary_passed == False`, `geo_score < 0.70`, or out-of-bounds latency.
  - 5-factor `score_response`, `VANTAGE_TIER_MULTIPLIERS` (`1.0x` residential/mobile, `0.25x` datacenter, `0.0` unknown), prefix-level `/24` Sybil decay (`1/k` on shared `ip_prefix_hash` regardless of `dom_hash`), prefix equivocation rejection (`0.0`), cross-`/24` regional consensus (`1.0` for `>= 2` corroborated prefixes vs `0.50` lone uncorroborated minority), `0.30` WAF partial credit, `800ms` latency floor, EMA (`alpha = 0.20`, canary reset to `0.0`), and `^1.5` sharpening over `1_000_000` integer units.
- **Threat Gateway & Split-Screen Inspector (`api/server.py`, `web/`):**
  - FastAPI + SQLite WAL (`scans` and `api_metering`) with URL sanitization, `X-API-Key` allowlist (`VANTAGE_REQUIRE_API_KEY`), sliding-window rate limits, `GET /v1/feed` (`is_simulated = 0` by default), `VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1` fail-closed mode across scan/telemetry/feed, and explicit 3-tier telemetry provenance (`onchain_verified` with `chain_verification_status: "rpc_verified"`, `persisted_local_validator` with `"unverified_local_metadata"` or `"offchain_local_state"`, and `synthetic_cohort`), paired with the Next.js 15 inspector (`web/`).

### Controlled Canary & Localnet Proof Harnesses

- **`scripts/canary_server.py` & `scripts/run_local_demo.py`:** Deterministic local canary (`127.0.0.1:8090`) returning benign HTML to `US-DC` and safe synthetic drainer payloads + server-side `<meta name="vantage-beacon">` tags to `APAC-ID` and `LATAM-BR` (`X-Vantage-Region`). `VANTAGE_ALLOW_LOCAL_CANARY=1` unlocks loopback port `8090` for `single_host_canary` gateway scans.
- **`scripts/run_subtensor_localnet_proof.py` & `scripts/prove_bittensor_runtime.py`:** Local Subtensor end-to-end proof harness (fails closed when RPC is unreachable and requires `included` weight status) and read-only public testnet connectivity probe.
- **`scripts/run_local_sim.py`:** Deterministic multi-epoch adversarial incentive simulator.

### Target Phase 3 / Phase 4 Architecture Milestones (Not Yet Live)

1. **Public Bittensor Testnet (`tTAO`) NetUID & CRv3:** Live public Testnet NetUID registration, routable public `ServeAxon`, CRv3 anti-weight-copying hyperparameters, and included/finalized `set_weights` extrinsics.
2. **2-3 Physically Separate Regional Egress Hosts & External Egress Witness:** Distributed residential/regional nodes paired with validator-controlled external egress witness endpoints and validator-side BGP/ASN verification (`egress_verified = true`, `multi_region_independent = true`).
3. **Live Docker Sandbox Execution Proof:** Running `deploy/docker-compose.browser-sandbox.yml` and `deploy/sandbox-entrypoint.sh` on a live Docker host with captured `iptables`/`ip6tables` verification logs.
4. **Automated Async Discovery Queue (Post-Hackathon / Phase 2 Commercial):** Background worker queue dispatching multi-region probes automatically on B2B `POST /v1/scan` cache misses and emitting webhook/STIX notifications.

### Frozen / Excluded from Track 1 Submission Scope

- `extension/` (`extension/README.md`), `contracts/` (`contracts/src/VantageThreatRegistry.sol`), and `api/pricing.py` (static commercial reference constants only).

---

## Differential Probing & Consensus Flow

1. **Profile A (Validator US-DC Baseline):** `run_validator_step` fetches baseline HTML from the validator host via `safe_fetch` (`http_prober.py`), enforcing `600s` IDNA domain cooldown.
2. **Authenticated Challenge Dispatch:** The validator builds a nonced `VantageProbeSynapse` (zero beacon secret in challenge payload), signs the HTTP request with its sr25519 hotkey (`subnet/auth.py`), and dispatches to active miners discovered via `bt.metagraph.fetch` (or explicit `--miners` in HTTP mode), measuring validator-side RTT.
3. **Profile B (Sandboxed Regional Probe & Evidence Binding):** Miners authenticate the validator via `CallerGuard`, execute `http_prober.py` (Tier-1) or isolated `browser_prober.py` (Tier-2 / `playwright_readonly`), attach `network_witness` fields, bind canonical `evidence_hash`, and sign the response with their sr25519 hotkey.
4. **Profile C (Independent Validator Verification & Weight Commit):** The validator verifies the miner signature, checks payload bounds and witness attestations, independently re-runs `drainer_parser` and `compute_cloaking_delta` on `evidence_html`, applies Hard Gate, equivocation rejection, cross-`/24` consensus, prefix-level `/24` Sybil `1/k` decay, `1.0x`/`0.25x` tier multipliers, EMA (`alpha = 0.20`, canary reset `0.0`), `^1.5` sharpening, and normalized `u16` weight quantization before calling `bt.set_weights`.
