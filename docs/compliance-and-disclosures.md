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
- **Scoped Loopback Opt-In for Local Canary Verification:**
  Loopback addresses are blocked by default (`allow_loopback_ports=()`). Local adversarial testing against `scripts/canary_server.py` requires an explicit opt-in via `VANTAGE_ALLOW_LOCAL_CANARY=1`, which restricts `api/server.py` to `allow_loopback_ports=(8090,)` only. Requests to any other loopback port (e.g., `127.0.0.1:9999`) continue to fail closed with `SSRFBlockedError` (HTTP `422`).
- **Zero Untrusted Script Execution:**
  `subnet/detector/drainer_parser.py` inspects HTML and inline script patterns statically using `BeautifulSoup` and compiled regexes. No headless browser execution, form submission, or live wallet signing occurs in the active build.

## 3. Synthetic/Simulation vs. Live Telemetry Disclosure Standards

To guarantee transparency for hackathon judges and downstream consumers, Vantage never presents simulated data as distributed multi-region mainnet telemetry. Every API payload and UI surface carries explicit provenance flags:

| Endpoint / Surface | Default Mode | Execution Mode Flag | `is_simulated` | `multi_region_independent` / `geo_verified` | Provenance Meaning |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `POST /v1/scan` (`live_probe=false`) | Deterministic Simulation | `synthetic_simulation` | `true` | `false` / `false` | Local deterministic/parser simulation using sanitized URL patterns; zero external HTTP traffic. |
| `POST /v1/scan` (`live_probe=true`) | Single-Host Live Probe | `single_host_canary` | `false` | `false` / `false` | Live SSRF-safe `http_prober` fetch from the gateway host (`US-DC` vs `target_region` header differentiation); not independent multi-region miner consensus. |
| `GET /v1/feed` | Live-Only by Default | `sqlite_gateway` | Computed per query | N/A | Filters `is_simulated = 0` unless `include_simulated=true` is explicitly passed; each item retains `is_simulated` and `execution_mode`. |
| `GET /v1/telemetry` | Cohort + SQLite Stats | `synthetic_cohort` | `true` | N/A | Combines 4 deterministic cohort observations (`_TELEMETRY_COHORT`) for Yuma weight/EMA demonstration with live SQLite scan counts and credit totals. |
| Web UI (`web/src/`) | Mode-Badged (`TopNav`, `CloakingInspector`, `TelemetryBoard`) | `demo`, `canary`, or `subnet` | Propagated from API | Propagated from API | Displays explicit badges (`Synthetic Cohort`, `Single-Host Canary Probe`) and falls back gracefully to labeled demo fixtures if the gateway is offline. |

SQLite cache lookup keys (`UNIQUE(sanitized_url, target_region, execution_mode)`) also isolate cached synthetic results (`is_simulated = 1`) from live probe results (`is_simulated = 0`) so simulation records never satisfy `live_probe=true` queries.

## 4. Open-Source License & Hackathon Scope Boundary

- **License Alignment:**
  The repository root [LICENSE](../LICENSE) specifies the **MIT License** (`Copyright (c) 2026 Vantage Subnet Contributors`). This matches `license = {text = "MIT"}` in [pyproject.toml](../pyproject.toml) and `// SPDX-License-Identifier: MIT` in [VantageThreatRegistry.sol](../contracts/src/VantageThreatRegistry.sol). Note that `web/package.json` (`vantage-web` v0.1.0) is marked `"private": true` without a separate package-level `"license"` field and is governed by the root MIT `LICENSE`.
- **Active Hackathon Prototype Scope:**
  Delivered and verifiable today: SSRF-safe `http_prober`, static `drainer_parser`, Bittensor v11 compatible miner/validator CLI with HMAC/keypair challenge signing and canary beacon verification (`subnet/validator.py`, `subnet/miner.py`), Yuma EMA/Sybil reward scoring (`subnet/reward.py`), SQLite WAL FastAPI gateway (`api/server.py`), deterministic local canary (`scripts/canary_server.py`), EVM attestation contract (`contracts/src/VantageThreatRegistry.sol`), and Next.js dashboard (`web/`).
- **Out-of-Scope / Phase 2 Roadmap:**
  Production multi-region residential miner fleet operations, sandboxed rootless Playwright containers for obfuscated JS execution, pre-navigation browser extension distribution (`extension/`), and formal false-positive delisting governance SLAs remain post-hackathon Phase 2 milestones.
- **Advisory Disclaimer ("AS IS"):**
  Pursuant to the MIT License and [SECURITY.md](../SECURITY.md), all threat scores, cloaking deltas, and on-chain evidence hashes are heuristic signals provided "AS IS" without warranty. Operators and consumers remain responsible for lawful authorization and independent verification before blocking domains or taking enforcement action.
