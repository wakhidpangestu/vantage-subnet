# Vantage Compliance, Privacy, SSRF & Licensing Disclosures

This document records the compliance posture, security guardrails, telemetry disclosure standards, and open-source licensing boundaries verified in the Vantage codebase (`vantage-subnet` v0.1.0). It complements [SECURITY.md](../SECURITY.md) for hackathon judges, integrators, and node operators.

## 1. Data Minimization & Privacy Controls

Vantage enforces strict input sanitization and credential minimization at the FastAPI gateway boundary (`api/server.py`) and across subnet telemetry:

- **Sensitive Query-String & Credential Stripping (`sanitize_target_url`):**
  Before caching, logging, hashing, or dispatching any probe, `api/server.py` parses target URLs and strips case-insensitive query parameters listed in `SENSITIVE_QUERY_PARAMS`:
  `token`, `auth`, `session`, `email`, `wallet`, `access_token`, `auth_token`, `session_id`.
  URL fragments (`#...`) are removed, URLs exceeding 2048 characters are rejected, non-`http`/`https` schemes are blocked, and embedded URL credentials (`user:pass@host`) are rejected with HTTP `422`. Only `sanitized_url` is persisted in SQLite (`scans`) or included in `evidence_hash`.
- **No Raw API Key Persistence (`_validate_api_key` & `api_metering`):**
  Incoming `X-API-Key` headers are validated for control characters and length (max 128 chars), compared in constant time (`hmac.compare_digest`) when `VANTAGE_API_KEYS` is configured, and converted immediately via `_sha256_hex()` into a SHA-256 digest. SQLite `api_metering` stores only `api_key_hash` and a truncated `key_label` (such as `vant..._key` or `public-demo`), never raw API keys.
- **Rate Limiting & Abuse Prevention:**
  The gateway enforces an in-memory per-`(key_hash, client_host)` sliding-window rate limit (`VANTAGE_RATE_LIMIT_PER_MIN`, default `60` req/min) alongside SQLite credit metering (`DEFAULT_API_CREDITS = 1000`, HTTP `429` on exhaustion). `BaseValidator` (`subnet/validator.py`) additionally enforces a `600.0`-second per-domain global cooldown (`domain_cooldown_s`) across normalized IDNA hosts.
- **Node & On-Chain Anonymization:**
  Telemetry outputs expose `ip_prefix_hash`, region codes, and `asn_tier` categories rather than raw residential miner IP addresses. `contracts/src/VantageThreatRegistry.sol` anchors only `domainHash`, `evidenceHash`, `cloakingDeltaBps`, `timestamp`, `attester`, `revoked`, and `targetRegion` (zero PII and zero raw HTML on-chain). Note that `api/server.py` retains a bounded 220-character `dom_snippet` in off-chain scan diff responses when `drainer_parser` runs, and uses permissive demo CORS (`allow_origins=["*"]`, `allow_credentials=False`) that should be restricted to trusted origins in production deployments.

## 2. SSRF & Responsible Canary Probing Guardrails

Live HTTP inspection in `subnet/prober/http_prober.py` is passive, read-only (`GET` only), and hardened against Server-Side Request Forgery (SSRF) and DNS rebinding:

- **Scheme, Host & Credential Validation:**
  Only `http` and `https` schemes (`ALLOWED_SCHEMES`) are permitted. Control characters, embedded credentials, empty hosts, `localhost`, and `.localhost`, `.local`, `.internal` suffixes (`_BLOCKED_SUFFIXES`) are rejected with `SSRFBlockedError`. `api/server.py` also blocks cloud metadata hosts (`169.254.169.254`, `metadata.google.internal`) before probe dispatch.
- **Pre-Resolution IP Filtering & DNS Rebinding Defense:**
  `validate_public_host()` resolves all `A`/`AAAA` records via `socket.getaddrinfo()` before any socket connection and rejects the entire target if any returned address fails `_check_ip()`. Blocked ranges (`_BLOCKED_NETS` plus `not ip.is_global`) cover RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`, `::1/128`), link-local and cloud metadata (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`), CGNAT (`100.64.0.0/10`), unspecified (`0.0.0.0/8`), IPv6 ULA (`fc00::/7`), IPv6 zone IDs (`%`), and IPv4-mapped IPv6 (`::ffff:0:0/96`).
- **IP Pinning & Manual Redirect Re-Validation:**
  `safe_fetch()` rewrites the outbound connection target to the validated IP (`_pin_url`) while preserving the original `Host` header and TLS `sni_hostname` extension, preventing time-of-check-to-time-of-use (TOCTOU) DNS rebinding. `httpx.AsyncClient` runs with `follow_redirects=False` and `trust_env=False` (ignoring ambient proxy env vars); every `301`/`302`/`303`/`307`/`308` hop is manually re-validated up to `DEFAULT_MAX_REDIRECTS = 5` (`TooManyRedirectsError`). Response reads are bounded at `DEFAULT_TIMEOUT_S = 5.0` seconds and `MAX_BODY_BYTES = 2 MiB`.
- **Scoped Loopback Opt-In & Canary Nomenclature:**
  Loopback addresses are blocked by default (`allow_loopback_ports=()`). Local adversarial testing against `scripts/canary_server.py` requires an explicit opt-in via `VANTAGE_ALLOW_LOCAL_CANARY=1`, which restricts `api/server.py` to `allow_loopback_ports=(8090,)` only. Requests to any other loopback port (e.g., `127.0.0.1:9999`) continue to fail closed with `SSRFBlockedError` (HTTP `422`). In local canary verification, `canary_beacon_passed` proves challenge-fetch integrity, NOT physical residential geolocation unless backed by independent external egress verification.
- **Static Drainer Analysis & Zero Live Wallet Signing:**
  `subnet/detector/drainer_parser.py` inspects HTML and inline script patterns statically using `BeautifulSoup` and compiled regexes without executing untrusted scripts, submitting forms, or performing live wallet signing.

### 2.1 Isolated Playwright Chromium Sandbox Controls (`subnet/prober/browser_prober.py`)

`subnet/prober/browser_prober.py` (`probe_tier="playwright_readonly"`) is implemented in the current codebase as an optional ephemeral Chromium runtime to inspect client-side JavaScript or obfuscated Web3 drainer payloads with defense-in-depth containment:

- **Read-Only EIP-1193 / EIP-6963 Dummy Account (`0x000...dEaD`):**
  The sandbox injects a read-only mock Ethereum provider (`window.ethereum` and EIP-6963 provider announcement) bound exclusively to the non-spendable burn/sentinel dummy address (`0x000...dEaD`, i.e., `0x000000000000000000000000000000000000dEaD`) with **zero private keys**, zero mnemonic/seed material, and zero access to user wallets. Any transaction, signature, or state-mutating RPC request (such as `eth_sendTransaction`, `eth_sign`, `personal_sign`, `eth_signTypedData*`, or wallet permission mutations) is always aborted and rejected in-page.
- **Default Read-Only Side-Effect Blocking & WebRTC Mitigation:**
  In default read-only mode (`trigger_wallet_prompt=False`), popups, dialogs, downloads, form submissions, and unexpected cross-origin navigations are blocked. Chromium is launched with `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` to prevent non-proxied UDP WebRTC IP leaks.
- **SSRF Subresource Interception via `page.route` & Container Egress Boundary:**
  Every top-level navigation and browser subresource request (scripts, stylesheets, XHR/fetch calls, frames, and assets) is intercepted via Playwright's `page.route` hook, which invokes `validate_public_host` (`subnet/prober/http_prober.py`). Any request targeting disallowed schemes, private/loopback/link-local/metadata IP ranges (unless explicitly permitted via scoped `allow_loopback_ports`), or invalid hostnames is aborted before leaving the browser context. **Explicit Security Boundary:** Playwright `page.route` validates URLs at the application layer BEFORE Chromium fetches, which is NOT a replacement for OS/container network egress firewall isolation against DNS changes or browser-level socket paths. Operators running untrusted workloads must enforce OS/container network egress isolation (`deploy/Dockerfile.browser-sandbox` provides container/iptables egress isolation guidance).
- **Zero Persistent Profile or Cookies:**
  Each probe runs inside a fresh, ephemeral Chromium browser context with no persistent user-data directory, no persistent profile state, and zero cookies, `localStorage`, or session storage retained between probes. Contexts and pages are torn down immediately after inspection.
- **CI Execution Split (`browser-prober` vs Minimal Python Job):**
  A dedicated CI `browser-prober` job runs Playwright Chromium tests with 0 skips enforced, while the default minimal Python CI job installs `requirements.lock` without Playwright.

## 3. Synthetic/Simulation vs. Live Telemetry Disclosure Standards

To guarantee transparency for hackathon judges and downstream consumers, Vantage never presents simulated data as distributed multi-region mainnet telemetry. Every API payload and UI surface carries explicit provenance flags:

| Endpoint / Surface | Default Mode | Execution Mode Flag | `is_simulated` | `multi_region_independent` / `geo_verified` | Provenance Meaning |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `POST /v1/scan` (`live_probe=false`) | Deterministic Simulation | `synthetic_simulation` | `true` | `false` / `false` | Local deterministic/parser simulation using sanitized URL patterns; zero external HTTP traffic. |
| `POST /v1/scan` (`live_probe=true`) | Single-Host Live Probe | `single_host_canary` | `false` | `false` / `false` | Live SSRF-safe `http_prober` fetch from the gateway host (`US-DC` vs `target_region` header differentiation); not independent multi-region miner consensus. |
| `GET /v1/feed` | Live-Only by Default | `sqlite_gateway` | Computed per query | N/A | Filters `is_simulated = 0` unless `include_simulated=true` is explicitly passed; each item retains `is_simulated` and `execution_mode`. |
| `GET /v1/telemetry` | Cohort or Validator State | `synthetic_cohort` or `validator_state` | `true` or `false` | N/A | Uses persisted validator weights/EMA when `VANTAGE_VALIDATOR_STATE_PATH` is set (`validator_state`, `is_simulated: false`), else falls back to `_TELEMETRY_COHORT` (`synthetic_cohort`, `is_simulated: true`), alongside live `is_simulated = 0` SQLite `region_stats` and separate `simulated_scan_count`. |
| Web UI (`web/src/`) | Mode-Badged (`TopNav`, `CloakingInspector`, `TelemetryBoard`) | `demo`, `canary`, or `subnet` | Propagated from API | Propagated from API | Displays explicit badges (`Synthetic Cohort`, `Single-Host Canary Probe`) and falls back gracefully to labeled demo fixtures if the gateway is offline. |

### 3.1 Strict `/v1/telemetry` & `/v1/feed` Isolation Rules

- **Strict `/v1/feed` Filtering (`is_simulated = 0` Default):**
  `GET /v1/feed` queries `scans` with `WHERE is_cloaked = 1 AND is_simulated = 0` by default (`include_simulated=false`), preventing synthetic simulation records (`execution_mode = "synthetic_simulation"`) from leaking into the live threat feed. Callers must explicitly pass `include_simulated=true` to inspect simulated records, and every returned item preserves its individual `is_simulated` boolean and `execution_mode` string alongside the top-level `is_simulated`, `include_simulated`, and `execution_mode: "sqlite_gateway"` fields.
- **Strict `/v1/telemetry` Synthetic Cohort vs. Validator State Disclosure:**
  `GET /v1/telemetry` loads real persisted validator weights and EMA scores from `VANTAGE_VALIDATOR_STATE_PATH` when configured and valid (`execution_mode: "validator_state"`, `is_simulated: false`). Otherwise, it sets `execution_mode: "synthetic_cohort"` and `is_simulated: true` using the 4-miner `_TELEMETRY_COHORT` fixture. Live `region_stats` queries strictly filter `WHERE is_simulated = 0`, while simulated rows are counted separately in `simulated_scan_count`.
- **Cache-Key Isolation:**
  SQLite cache lookup keys (`UNIQUE(sanitized_url, target_region, execution_mode)`) isolate cached synthetic results (`is_simulated = 1`) from live probe results (`is_simulated = 0`) so simulation records never satisfy `live_probe=true` queries.

### 3.2 External Operational Prerequisites

Full end-to-end production subnet telemetry requires two external infrastructure prerequisites outside the self-contained local repository build:

1. **Funded Bittensor `tTAO` & NetUID Registration:** Live on-chain Bittensor Testnet (or Mainnet) metagraph registration, validator/miner hotkey bonding, and epoch `set_weights` submission require an externally funded wallet (`tTAO` for Testnet or `TAO` for Mainnet) and an active registered `netuid`. Without a funded NetUID registration, Bittensor runtime features remain gated and local gateway telemetry reports synthetic cohort state (`is_simulated: true`).
2. **Multi-Region Egress Hosts:** Independent geographic verification (`multi_region_independent = true`, `geo_verified = true`) requires deploying miner workers on physically distributed egress hosts across distinct regions and ASNs (e.g., `US`, `APAC`, `EU`, `LATAM`). Single-host gateway execution (`single_host_canary`) cannot substitute for independent multi-region residential/mobile egress and is explicitly flagged `multi_region_independent: false` and `geo_verified: false`. Likewise, local `canary_beacon_passed` proves challenge-fetch integrity, NOT physical residential geolocation unless backed by independent external egress verification.

## 4. Open-Source License & Hackathon Scope Boundary

- **License Alignment:**
  The repository root [LICENSE](../LICENSE) specifies the **MIT License** (`Copyright (c) 2026 Vantage Subnet Contributors`). This matches `license = {text = "MIT"}` in [pyproject.toml](../pyproject.toml) and `// SPDX-License-Identifier: MIT` in [VantageThreatRegistry.sol](../contracts/src/VantageThreatRegistry.sol). Note that `web/package.json` (`vantage-web` v0.1.0) is marked `"private": true` without a separate package-level `"license"` field and is governed by the root MIT `LICENSE`.
- **Active Hackathon Prototype Scope:**
  Delivered and verifiable in the repository: SSRF-safe `http_prober`, optional ephemeral Playwright Chromium runtime (`subnet/prober/browser_prober.py`, `probe_tier="playwright_readonly"`) with container/iptables egress isolation guidance (`deploy/Dockerfile.browser-sandbox`) and a dedicated CI `browser-prober` job (0 skips enforced, separate from the minimal `requirements.lock` Python CI job), static `drainer_parser`, Bittensor v11 compatible miner/validator CLI with HMAC/keypair challenge signing and canary beacon verification (`subnet/validator.py`, `subnet/miner.py`), Yuma EMA/Sybil reward scoring (`subnet/reward.py`), SQLite WAL FastAPI gateway (`api/server.py`), deterministic local canary (`scripts/canary_server.py`), EVM attestation contract (`contracts/src/VantageThreatRegistry.sol`), and Next.js dashboard (`web/`).
- **Out-of-Scope / External & Phase 2 Milestones:**
  Funded Bittensor `tTAO` NetUID live subnet operations across distributed multi-region residential egress hosts, pre-navigation browser extension distribution (`extension/`), and formal false-positive delisting governance SLAs remain external operational prerequisites or post-hackathon Phase 2 milestones.
- **Advisory Disclaimer ("AS IS"):**
  Pursuant to the MIT License and [SECURITY.md](../SECURITY.md), all threat scores, cloaking deltas, and on-chain evidence hashes are heuristic signals provided "AS IS" without warranty. Operators and consumers remain responsible for lawful authorization and independent verification before blocking domains or taking enforcement action.
