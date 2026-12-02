# Security Policy, Acceptable Use & Legal Disclaimer

## 1. Defensive Scope & Wave 1 Probing Boundaries

Vantage is strictly a defensive threat intelligence prototype for detecting geo-cloaked phishing and Web3 drainer infrastructure. All components, miners, and validators MUST obey these boundaries:

- **Read-Only HTTP Inspection Only (Wave 1 Active):** Active Wave 1 probing uses the safe async `http_prober` (`httpx`) to execute passive `GET`/`HEAD` requests only. `POST` state mutations, form submissions, brute-force attacks, directory fuzzing, CAPTCHA/WAF bypass, and login-wall circumvention are strictly prohibited.
- **Static Drainer Detection & Zero Wallet Interaction (Wave 1 Active):** Drainer detection uses `drainer_parser` (`beautifulsoup4` and static pattern/selector analysis) without executing untrusted browser scripts or interacting with live wallets. Never inject real user credentials, seed phrases, or sign live on-chain transactions.
- **Controlled Canary Verification:** Local adversarial and geo-cloaking demos run against the controlled `canary_server` (`scripts/canary_server.py`) or explicitly authorized test endpoints.
- **Anti-SSRF Guardrails (Enforced in `http_prober` & FastAPI Gateway):** Block all non-`http`/`https` schemes (`file://`, `data:`, `javascript:`, `ftp:`, `gopher:`), reject embedded URL credentials (`user:pass@host`), resolve DNS before connecting, and reject RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`, `::1`), link-local/cloud metadata (`169.254.0.0/16`, `fd00:ec2::254`, `fe80::/10`), CGNAT (`100.64.0.0/10`), IPv4-mapped IPv6 (`::ffff:127.0.0.0/104`), multicast/unspecified ranges, and `.local`/`.internal` hosts on initial requests and every redirect hop. Enforce bounded redirect hops, response size caps, and strict request timeouts.

## 2. Rate Limits & Circuit Breakers

- **Validator Global Domain Cooldown:** `BaseValidator` enforces global per-domain cooldown deduplication (`domain_cooldown_s = 600.0` seconds default) before dispatching probe tasks so target domains are never flooded.
- **API Gateway Rate Limiting & Credit Metering:** The FastAPI gateway (`api/server.py`) enforces `X-API-Key` credit metering (default `1000` credits, returning HTTP `429` when `credits_used >= credits_limit`), URL length caps (max `2048` chars), and strict Pydantic input validation at the trust boundary.
- **Target Backoff:** Probers must respect HTTP `429`/`503` responses without aggressive retries and must never retry rejected SSRF or private-network targets.

## 3. Query Parameter Sanitization, Privacy & Data Handling

- **Query Parameter & URL Sanitization:** `sanitize_target_url` in `api/server.py` and the prober strip sensitive query parameters (`token`, `auth`, `session`, `email`, `wallet`, `access_token`, `auth_token`, `session_id`), URL fragments (`#...`), and embedded credentials (`user:pass@`) before logging, caching, or dispatching probes.
- **Residential IP Anonymization:** Never store or publish raw residential miner IPs; expose only salted `ip_prefix_hash`, region buckets, and ASN categories.
- **Minimal Evidence Retention & On-Chain Hygiene:** Threat feeds and `contracts/src/VantageThreatRegistry.sol` store cryptographic hashes (`domainHash`, `evidenceHash`), `cloakingDeltaBps`, `targetRegion`, and `revoked` status only, never PII, credentials, or raw unredacted HTML bodies. Disputed verdicts must support a manual review and delisting/revocation workflow (`revoked = true` on-chain).

## 4. Post-Hackathon / Phase 2 Optional Controls

The following capabilities are NOT active in the Wave 1 build and remain scoped to Post-Hackathon / Phase 2 Optional:

- **Playwright Full-Browser Container (Phase 2 Optional):** Full JS execution and read-only mock wallet injection (`window.ethereum` / EIP-6963) will require an isolated rootless Docker container (`--read-only`, `noexec tmpfs`, disabled downloads, disabled WebRTC) destroyed immediately after extraction, with TTL purge on captured HTML and screenshots.
- **Browser Extension Wedge (`extension/`, Phase 2 Optional):** Pre-navigation browser extension or wallet snap calling the FastAPI gateway before user interaction.
- **Operator Network Isolation:** When operating live regional nodes beyond local simulations, operators should isolate probing traffic from personal/home LANs via dedicated egress/VLAN interfaces.

## 5. Legal Disclaimer & Responsible Disclosure

- **Advisory Output Only ("AS IS"):** Vantage verdicts, cloaking deltas, `drainer_parser` indicators, and `VantageThreatRegistry.sol` records are automated heuristic signals provided "AS IS" without warranty of accuracy, completeness, or fitness for a particular purpose. They do not constitute legal, financial, or security-audit advice. Integrators and operators remain solely responsible for verifying verdicts before blocking domains or taking enforcement action.
- **Lawful & Authorized Use:** Operators and users must comply with all applicable laws and network terms of service. Use of Vantage software grants no authorization to probe restricted or non-public systems.
- **Responsible Disclosure & Delisting:** To report false positives, request domain allowlisting/delisting, or disclose a security vulnerability in Vantage, open a private security advisory on GitHub or contact the maintainers via the channel listed in the repository README.
