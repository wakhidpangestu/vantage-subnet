# Architecture

## Overview

Vantage is a Bittensor Track 1 subnet for asynchronous geo-vantage threat discovery and anti-cloaking detection, paired with a pre-click consumer gateway and MV3 wallet guard. The Wave 7 runtime integrates:
- Bittensor v11 subnet consensus, fail-closed caller auth, validator-side ASN/CIDR verification, and SQLite feed sync (`subnet/`),
- Multi-validator Yuma + Commit-Reveal v3 (`CRv3`) consensus simulator (`simulator/`),
- Hardened IPv4+IPv6 browser sandbox orchestration (`deploy/`),
- SQLite WAL threat-feed & `validator_consensus` gateway (`api/server.py`, `api/registry_bridge.py`, `api/pricing.py`),
- Chrome MV3 Pre-Click Guard (`extension/`) and optional `VantageThreatRegistry.sol` EVM audit registry (`contracts/`),
- Next.js 15 / React 19 split-screen inspector, Yuma simulator, and pre-click showcase (`web/`),
- Local 5-miner cluster supervisor, canary kits, egress witness server, and Testnet ops CLI (`scripts/`).

---

## Implementation Status

### Implemented Now (Waves 1-7 on `main`)

- **Fail-Closed Miner Authentication (`subnet/auth.py`, `subnet/miner.py`):**
  - `POST /probe` and `POST /VantageProbeSynapse` are gated by `CallerGuard` + `CallerPolicy`.
  - Enforces sr25519 validator hotkey signatures (`X-Vantage-Hotkey`, `X-Vantage-Signature`, `X-Vantage-Timestamp`, `X-Vantage-Nonce`), canonical `payload_digest` binding, `60s` clock-skew bounds, consumed-nonce replay defense, per-caller request and distinct-target budgets (`429`), and dynamic metagraph validator authorization support.
  - Fails closed by default (`401` on anonymous, invalid, tampered, or replayed requests); local demos require an explicit `--allow-open` opt-in.
- **Validator-Side ASN & CIDR Verifier (`subnet/asn_verifier.py`):**
  - Classifies `observed_ip` and `claimed_asn` against `DATACENTER_ASNS` (AWS, GCP, Azure, Cloudflare, DigitalOcean, Hetzner, OVH, Vultr, Linode, Oracle), `DATACENTER_CIDRS`, and pluggable `VANTAGE_ASN_DB_PATH` JSON overrides.
  - Overrides spoofed `residential`/`mobile` claims from datacenter hosts to `"datacenter"` (`0.25x` multiplier) in `default_scorer`, `evaluate_step`, and `get_miner_telemetry_snapshot`.
- **Anti-SSRF HTTP Prober & Network Witness (`subnet/prober/http_prober.py`):**
  - Async read-only (`GET`/`HEAD`) `httpx` fetcher (`safe_fetch`) with IDNA punycode normalization, default port stripping, and DNS pre-resolution (`validate_public_host`), blocking private, loopback, link-local, cloud metadata, CGNAT, IPv4-mapped IPv6, IPv6 zone IDs, and `.localhost`/`.local`/`.internal` targets.
  - Pins the validated IP per request (`_pin_url`) while preserving `Host` and TLS `sni_hostname`, validates every manual redirect hop (max `5`), enforces `5.0s` default timeout and `2 MiB` body cap, and emits `network_witness` metadata (`probe_timestamp_utc`, `dns_answers`, `resolved_target_ip`, `tls_cert_sha256`).
- **Isolated Playwright Chromium Sandbox (`subnet/prober/browser_prober.py`, `deploy/`):**
  - Ephemeral Chromium contexts (`probe_tier="playwright_readonly"`) combine:
    1. App-layer `page.route` interception aborting non-`GET`/`HEAD`/`OPTIONS` HTTP methods and `navigator.sendBeacon` before validating every navigation/subresource URL via `validate_public_host`.
    2. Read-only EIP-1193 / EIP-6963 sentinel account (`0x000...dEaD`, zero private keys) and Solana wallet stub (`window.phantom.solana`, `window.solflare`) recording and aborting mutating RPC calls (`eth_sendTransaction`, `eth_sign`, `personal_sign`, `eth_signTypedData_v4`, Solana `signTransaction` / `signAllTransactions` / `signAndSendTransaction`), with `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`.
    3. Container-level IPv4 `iptables` and IPv6 `ip6tables` egress firewall in `deploy/sandbox-entrypoint.sh` (`deploy/Dockerfile.browser-sandbox`, `deploy/docker-compose.browser-sandbox.yml`), verified via `iptables -S OUTPUT` before writing the sandbox marker, exporting `VANTAGE_SANDBOX_VERIFIED=1`, and dropping privileges to UID `10001` via `gosu vantage`. Setting `VANTAGE_REQUIRE_BROWSER_SANDBOX=1` fails closed unless sandbox verification passes.
- **Prose-Safe Modern Drainer Parser (`subnet/detector/drainer_parser.py`):**
  - `BeautifulSoup` (`html.parser`) and regex analyzer detecting `Permit2`, `approve(0x095ea7b3)`, `setApprovalForAll(0xa22cb465)`, `permit(0xd505accf)`, `Seaport(0xfb0f3ee1)`, `UniversalRouter(0x3593564c)`, `increaseAllowance(0x39509351)`, `multicall(0xac9650d8)`, `eth_sendTransaction`, `eth_signTypedData_v4`, `eth_sign_phishing`, `solana_drainer`, `obfuscation:eval_hex`, `cloaking:webdriver`, and `cloaking:geo`, plus `compute_cloaking_delta`.
  - Active malicious triggers are scoped to executable `<script>` / `on*` / `javascript:` / `[data-vantage-canary="drainer-sim"]` surfaces so benign documentation prose and plain `<a href>` links do not trigger false positives.
- **Bittensor v11 Transport, Validator Re-Verification & SQLite Feed Sync (`subnet/protocol.py`, `subnet/validator.py`, `subnet/cli.py`):**
  - `VantageProbeSynapse` canonical SHA-256 `evidence_hash` signed via `bt.sp_core.Keypair` (`allow_hmac=False` in `bittensor` mode); `bt.ServeAxon` refuses loopback and RFC 5737 TEST-NET IPs in non-local modes.
  - `BaseValidator` enforces IDNA-normalized `600.0s` per-domain cooldown, immutable challenge bounds, bounded response sizes/depth, independent `drainer_parser` re-computation on `evidence_html`, WAF verification (`403`/`429`/`503` + matching non-malicious `dom_hash`), cryptographic `runtime_witness` and `egress_witness` verification, `epoch_count` + `canary_ratio_pct` runtime metrics, optional `VANTAGE_DB_PATH` SQLite feed sync (`BEGIN IMMEDIATE` when `scans` table exists), normalized `u16` weight quantization, and explicit `submitted` vs `included` vs `finalized` status tracking.
  - `vantage-validator` CLI (`subnet/cli.py`) supports `--targets-file`, `--regions`, `--canary-url`, `--canary-ratio`, and `--cohort-uids`.
- **Hard Gate, Anti-Gaming Reward Engine & Yuma CRv3 Simulator (`subnet/reward.py`, `simulator/yuma_sim.py`):**
  - `passes_hard_gate`, 5-factor `score_response`, `VANTAGE_TIER_MULTIPLIERS` (`1.0x` residential/mobile, `0.25x` datacenter, `0.0` unknown), prefix-level `/24` Sybil `1/k` decay regardless of `dom_hash`, prefix equivocation rejection (`0.0`), cross-`/24` consensus (`1.0` vs `0.50`), `0.30` WAF partial credit, `800ms` latency floor, EMA (`alpha = 0.20`, canary reset `0.0`), `^1.5` sharpening, and multi-validator Yuma + Commit-Reveal v3 (`CRv3`) weight-copying resistance.
- **Consensus Gateway, Pre-Click MV3 Guard, Optional Registry & Next.js UI (`api/`, `extension/`, `contracts/`, `web/`):**
  - `api/server.py` (SQLite WAL) adds `validator_consensus` mode (`VANTAGE_MINER_ENDPOINTS`), zero-credit `GET /v1/check` (cached verdict + punycode homograph detection), `POST /v1/rpc` (blocking Permit2/Seaport/max-approve/eth_sign/flagged origins with JSON-RPC `-32000`), `POST /v1/simulate` (`u16_sum == 65535`), `GET /v1/economics` (reconciled Model A metrics), `GET /v1/feed`, and `GET /v1/telemetry`.
  - `extension/` provides an unpackable Chrome MV3 Pre-Click Guard (`inpage.js` MAIN world + `content.js` ISOLATED world + `background.js` + `popup.html`).
  - `api/registry_bridge.py` + `contracts/src/VantageThreatRegistry.sol` (with self-contained Foundry tests in `contracts/test/VantageThreatRegistry.t.sol`) anchor deterministic Keccak-256 commitments (`domainHash`, `evidenceHash`, `cloakingDeltaBps`, `targetRegion`) for O(1) `isDomainFlagged` EVM consumer verification while Subtensor remains the source of truth for subnet consensus.
  - `web/` delivers the overhauled Next.js 15 / React 19 UI (`CloakingInspector`, `TelemetryBoard`, `YumaSimulatorPanel`, `PreClickGuardShowcase`, `ArchitectureOverview`).

### Local Cluster, Egress Witness & Testnet Ops Harnesses (`scripts/`)

- **`scripts/canary_server.py` & `scripts/run_local_cluster.py`:** Deterministic canary (`/`, `/permit2-kit`, `/seaport-kit`, `/clean` across `US-DC`, `APAC-ID`, `APAC-SG`, `LATAM-BR`, `EU-DE`) and one-command 5-miner cluster supervisor (`canary :8090`, 5 miners `:8091..8095`, validator loop, API `:8080`, web `:3000`).
- **`scripts/egress_witness_server.py`:** Standalone regional egress witness microservice issuing replay-protected cryptographic egress IP attestations (`POST /witness`).
- **`scripts/testnet_ops.py`, `scripts/run_subtensor_localnet_proof.py`, `scripts/prove_bittensor_runtime.py`:** Operational CLIs for Testnet preflight, wallet creation, NetUID registration, CRv3 configuration, and proof export (failing closed when unreachable or unfunded).

### Target Phase 3 / Phase 4 External Milestones (Not Yet Live)

1. **Funded Public Bittensor Testnet (`tTAO`) NetUID & CRv3:** Public Testnet NetUID registration, routable public `ServeAxon`, CRv3 hyperparameters, and included/finalized `set_weights` extrinsics.
2. **2-3 Physically Separate Regional Egress Hosts & External Egress Witness:** Distributed regional nodes running `scripts/egress_witness_server.py` (`egress_verified = true`, `multi_region_independent = true`).
3. **Live Docker Sandbox Execution Proof:** Running `deploy/docker-compose.browser-sandbox.yml` and `deploy/sandbox-entrypoint.sh` on a live Docker daemon with archived `iptables`/`ip6tables` logs.

---

## Differential Probing & Consensus Flow

1. **Profile A (Validator US-DC Baseline):** `run_validator_step` or `_run_consensus_probe` fetches baseline HTML from the validator/gateway host via `safe_fetch` (`http_prober.py`), enforcing `600s` IDNA domain cooldown.
2. **Authenticated Challenge Dispatch:** The validator builds a nonced `VantageProbeSynapse` (zero beacon secret in challenge payload), signs the HTTP request with its sr25519 hotkey (`subnet/auth.py`), and dispatches to active miners discovered via `bt.metagraph.fetch` (or `VANTAGE_MINER_ENDPOINTS` / `--miners`), measuring validator-side RTT.
3. **Profile B (Sandboxed Regional Probe & Evidence Binding):** Miners authenticate the validator via `CallerGuard`, execute `http_prober.py` (Tier-1) or isolated `browser_prober.py` (Tier-2 / `playwright_readonly`), attach `network_witness` and optional `runtime_witness_attestation`, bind canonical `evidence_hash`, and sign with their sr25519 hotkey.
4. **Profile C (Independent Verification, Weight Commit & Pre-Click Feed):** The validator verifies the miner signature, applies `subnet/asn_verifier.py` datacenter overrides, checks witness attestations, re-runs `drainer_parser` and `compute_cloaking_delta`, applies Hard Gate, equivocation rejection, cross-`/24` consensus, `/24` Sybil decay, EMA, `u16` quantization (`bt.set_weights` under CRv3), and updates the SQLite pre-click feed (`POST /v1/scan`, `GET /v1/check`, `POST /v1/rpc`, `GET /v1/feed`).
