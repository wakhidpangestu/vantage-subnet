# Security Policy & Acceptable Use Policy (AUP)

## 1. Defensive Scope & Non-Intrusive Probing Rules

Vantage is strictly a defensive threat intelligence subnet for detecting geo-cloaked phishing and Web3 drainer infrastructure. All miners and validators MUST obey these boundaries:

- **Read-Only Inspection Only:** Miners may execute passive `GET`/`HEAD` requests and initial headless page renders only. `POST` state mutations, form submissions, brute-force attacks, directory fuzzing, CAPTCHA/WAF bypass, or login-wall circumvention are strictly prohibited.
- **Zero Credential & Wallet Interaction:** Never inject real user credentials, seed phrases, or sign live on-chain transactions. Drainer detection uses read-only mock providers (`window.ethereum` / EIP-6963) and intercepts calldata locally before any broadcast.
- **Global Validator Rate Limits & Circuit Breakers:** Validators enforce global per-domain cooldown deduplication (`domain_cooldown_s = 600s` default) before dispatching cohorts so targets are never flooded, alongside automatic backoff on HTTP `429`/`503`.
- **Anti-SSRF Guardrails:** Block all non-`http`/`https` schemes (`file://`, `data:`, `javascript:`) and reject RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`, `::1`), link-local/cloud metadata (`169.254.0.0/16`, `fd00:ec2::254`, `fe80::/10`), CGNAT (`100.64.0.0/10`), IPv4-mapped IPv6 (`::ffff:127.0.0.0/104`), and `.local`/`.internal` hosts with DNS IP pinning on redirects.
- **Container Sandbox & Operator Safety:** One challenge runs inside one isolated rootless Docker context (`--read-only`, `noexec tmpfs`, disabled downloads, disabled WebRTC) destroyed immediately after extraction. Miner operators should isolate probing traffic from sensitive personal/home LANs using dedicated egress/VLAN interfaces to avoid retaliatory scanning or ISP abuse flags.

## 2. Privacy & Data Handling

- Strip sensitive query parameters (`token`, `auth`, `session`, `email`, `wallet`) at the API gateway before logging or dispatching probes.
- Never publish raw residential miner IPs; expose only salted `ip_prefix_hash`, region buckets, and ASN categories.
- Enforce automatic TTL purge on raw HTML/screenshots after consensus verification and provide a false-positive delisting workflow.

## 3. Responsible Disclosure & Abuse Contact

To report false positives, request domain allowlisting/delisting, or disclose a security vulnerability in Vantage, open a private security advisory on GitHub or contact the maintainers via the project abuse channel listed on the repository README.
