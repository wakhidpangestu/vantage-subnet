# Security Policy, Acceptable Use & Legal Disclaimer

## 1. Defensive Scope & Active Probing Boundaries

Vantage is strictly a defensive threat intelligence prototype for detecting geo-cloaked phishing and Web3 drainer infrastructure. All components, miners, and validators MUST obey these boundaries:

- **Read-Only HTTP Inspection Only:** Active probing uses the safe async `http_prober` (`httpx`) to execute passive `GET` requests only. `POST` state mutations, form submissions, brute-force attacks, directory fuzzing, CAPTCHA/WAF bypass, and login-wall circumvention are strictly prohibited.
- **Static Drainer Detection & Zero Wallet Interaction:** Drainer detection uses `drainer_parser` (`beautifulsoup4` and static pattern/selector analysis) without executing untrusted browser scripts or interacting with live wallets. Never inject real user credentials, seed phrases, or sign live on-chain transactions.
- **Controlled Canary Verification:** Local adversarial and geo-cloaking demos run against the controlled `canary_server` (`scripts/canary_server.py`) or explicitly authorized test endpoints. Loopback access in `http_prober` is blocked by default unless explicitly scoped via `allow_loopback_ports` (in `api/server.py`, `VANTAGE_ALLOW_LOCAL_CANARY=1` permits port `8090` only).
- **Anti-SSRF Guardrails (Enforced in `http_prober` & FastAPI Gateway):**
  - `subnet/prober/http_prober.py` blocks all non-`http`/`https` schemes (`file://`, `data:`, `javascript:`, `ftp:`, `gopher:`), URL control characters, embedded URL credentials (`user:pass@host`), IPv6 zone IDs (`%`), IPv4-mapped IPv6 (`::ffff:0:0/96`), non-global/private/reserved IP ranges (`0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `::1/128`, `fc00::/7`, `fe80::/10`), and `localhost`, `.localhost`, `.local`, or `.internal` hostnames. It pre-resolves DNS, pins the resolved IP per request (`Host` header + `sni_hostname`), re-validates every manual redirect hop (`max_redirects=5`), and enforces a `2 MiB` response cap and `5.0s` default timeout.
  - `api/server.py` (`sanitize_target_url`) enforces scheme/credential checks and blocks cloud metadata hosts (`169.254.169.254`, `metadata.google.internal`) at input validation. Requests with `live_probe=True` delegate to `safe_fetch` and return HTTP `422` on SSRF or redirect policy violations without falling back to synthetic simulation.

## 2. Rate Limits, Access Control & Integrity

- **Validator Challenge Ledger, Auth & Circuit Breakers:** `BaseValidator` (`subnet/validator.py`) enforces global per-domain cooldown (`domain_cooldown_s = 600.0` seconds default) using IDNA-normalized hosts, immutable challenge constraints (`_issued_challenges`), canonical SHA-256 `evidence_hash` verification, strict asymmetric hotkey verification on Bittensor (`allow_hmac=False`, `expected_hotkey`), automatic canary geo-gating (`verify_canary_witness`), fail-closed `status_class` scoring, and metagraph pruning via `active_uids`.
- **API Gateway Auth, Rate Limiting, Cache Isolation & Credit Metering:** `api/server.py` enforces:
  - Optional `VANTAGE_API_KEYS` allowlist (`X-API-Key` verified with constant-time `hmac.compare_digest`, returning HTTP `401` on missing/unknown keys; open demo metering applies only when `VANTAGE_API_KEYS` is unset).
  - Sliding 60-second `VANTAGE_RATE_LIMIT_PER_MIN` per-key/client-host rate limiting (default `60` requests/minute, returning HTTP `429`).
  - SQLite `api_metering` credit caps (default `1000` credits, returning HTTP `429` when `credits_used >= credits_limit`), URL length caps (max `2048` chars), and strict Pydantic validation.
  - Cache and feed separation (`live_probe=True` never serves cached `synthetic_simulation` rows, and `GET /v1/feed` excludes `is_simulated = 1` rows by default unless `include_simulated=true`).
- **Target Backoff:** Probers must respect HTTP `429`/`503` responses without aggressive retries and must never retry rejected SSRF or private-network targets.

## 3. Query Parameter Sanitization, Privacy & Data Handling

- **Query Parameter & URL Sanitization:** `sanitize_target_url` in `api/server.py` strips sensitive query parameters (`token`, `auth`, `session`, `email`, `wallet`, `access_token`, `auth_token`, `session_id`), URL fragments (`#...`), and embedded credentials (`user:pass@`) before logging, caching, or dispatching probes.
- **Residential IP Anonymization:** Never store or publish raw residential miner IPs; expose only salted `ip_prefix_hash`, region buckets, and ASN categories.
- **Minimal Evidence Retention & On-Chain Hygiene:** `GET /v1/feed` and `contracts/src/VantageThreatRegistry.sol` expose/store cryptographic hashes (`domainHash`, `evidenceHash`), `cloakingDeltaBps`, `targetRegion`, and `revoked` status only, never PII, credentials, or full raw HTML bodies (local SQLite `scans` retains at most a truncated 220-character `dom_snippet` on sanitized URLs). Disputed verdicts must support a manual review and delisting/revocation workflow (`revoked = true` on-chain).

## 4. Post-Hackathon / Phase 2 Optional Controls

The following capabilities are NOT active in the current build and remain scoped to Post-Hackathon / Phase 2 Optional:

- **Playwright Full-Browser Container (Phase 2 Optional):** Full JS execution and read-only mock wallet injection (`window.ethereum` / EIP-6963) will require an isolated rootless Docker container (`--read-only`, `noexec tmpfs`, disabled downloads, disabled WebRTC) destroyed immediately after extraction, with TTL purge on captured HTML and screenshots.
- **Browser Extension Wedge (`extension/`, Phase 2 Optional):** Pre-navigation browser extension or wallet snap calling the FastAPI gateway before user interaction.
- **Operator Network Isolation:** When operating live regional nodes beyond local simulations, operators should isolate probing traffic from personal/home LANs via dedicated egress/VLAN interfaces.

## 5. Legal Disclaimer & Responsible Disclosure

- **Advisory Output Only ("AS IS"):** Vantage verdicts, cloaking deltas, `drainer_parser` indicators, and `VantageThreatRegistry.sol` records are automated heuristic signals provided "AS IS" without warranty of accuracy, completeness, or fitness for a particular purpose. They do not constitute legal, financial, or security-audit advice. Integrators and operators remain solely responsible for verifying verdicts before blocking domains or taking enforcement action.
- **Lawful & Authorized Use:** Operators and users must comply with all applicable laws and network terms of service. Use of Vantage software grants no authorization to probe restricted or non-public systems.
- **Responsible Disclosure & Delisting:** To report false positives, request domain allowlisting/delisting, or disclose a security vulnerability in Vantage, open a private security advisory on GitHub or contact the maintainers via the channel listed in the repository README.
