# Vantage - Checkpoint #1 Project Proposal (Track 1: Build a Subnet)

**Hackathon:** 2026 Bittensor Global Hackathon (Nov 27, 2026 - Jan 12, 2027)  
**Checkpoint #1 Submission Window:** Nov 30, 2026 23:00 - **Dec 6, 2026 22:59 UTC+8 (21:59 WIB)**  
**Official Typeform URL:** `https://xsxo494365r.typeform.com/to/xCL8Loac`  
**Selected Track:** Track 1 - Build a Subnet ($11,000 Prize Pool: $7,000 1st + Bitstarter Incubation Slot, $2,000 2nd, $1,000 3rd, 10x $100 Community)  
**Repository:** `https://github.com/wakhidpangestu/vantage-subnet`

> **How to use this document:** Sections 1 through 7 below map one-to-one to the 7 required fields on the Checkpoint #1 Typeform (`xCL8Loac`). Copy and paste each field directly. Section 8 provides a Rubric Coverage Matrix aligned to the exact Track 1 judging weights (30/25/15/10/10/10) with explicit separation between what is already built and verified in Wave 6 versus what is scheduled for Phase 3/4 Testnet and multi-region deployment.

---

## 1. Project Name

`Vantage`

---

## 2. Project Description

### Short Version (295 / 300 chars - for character-capped forms)

`Vantage is a Bittensor Track 1 subnet detecting geo-cloaked Web3 drainers missed by US datacenter scanners. Miners run signed challenges in an isolated Playwright sandbox; validators re-verify evidence_html, network/canary witnesses, and /24 consensus via Hard Gate rewards for a pre-click feed.`

### Full Proposal Description

**Vantage** is a decentralized **Geo-Cloaking Web3 Drainer Detection Subnet** on Bittensor (Track 1: Build a Subnet). Modern Web3 phishing kits and wallet drainers use geo-fencing, datacenter ASN blacklists (AWS, GCP, Azure, OVH, Hetzner), and browser/wallet fingerprinting to serve benign landing pages to centralized US datacenter scanners while delivering active drainer payloads (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `eth_sendTransaction`, `eth_signTypedData_v4`) to residential users in APAC, LATAM, and EU.

Transaction simulators such as Blockaid and Blowfish inspect calldata only *after* a victim visits a malicious domain, connects a wallet, and triggers a signing prompt. Vantage closes the **pre-click blind spot**: validators continuously compare a clean US datacenter baseline against signed, cryptographically bound regional probes from geographically diverse miners, then publish verifiable cloaking diffs and `evidence_hash` records into a cached pre-click threat feed (`GET /v1/feed`, `POST /v1/scan`) so wallets, RPC gateways, and security teams can block geo-cloaked domains before signature prompts ever appear.

---

## 3. Selected Track

`Track 1: Build a Subnet`

---

## 4. Proposed Solution

### The Blind Spot: Geo-Cloaked Web3 Drainers
Attackers running drainer-as-a-service kits routinely filter incoming HTTP requests by GeoIP, autonomous system number (ASN), and client runtime signals:
1. When a centralized security vendor scans a suspicious URL from US cloud IP space, the origin returns a harmless blog, protocol docs, or HTTP 404/200 decoy.
2. When a retail user in Indonesia (`APAC-ID`), Brazil (`LATAM-BR`), or Europe opens the exact same URL from a residential or mobile ISP with an EIP-6963 wallet provider present, the origin serves obfuscated JavaScript requesting `Permit2` or `setApprovalForAll` approvals.
3. Because full multi-region browser inspection takes 5 to 12 seconds, it cannot run synchronously on every user click. It must operate as an **asynchronous threat discovery and pre-click intelligence network** feeding fast cached lookups (`<250ms` cache hits) and public blocklists.

### Why Bittensor Is Structurally Required
Centralized security teams cannot sustainably operate unblockable vantage infrastructure across hundreds of residential and mobile ISPs: commercial proxy pools are rapidly fingerprinted, shared across abusive traffic, and expensive to keep clean, while single-vendor crawlers create a single point of failure and opaque verdicts. Bittensor solves all three constraints natively:
- **Unblockable Residential ASN Diversity:** Independent miners running across global residential and mobile ASNs provide organic IP diversity that attackers cannot trivially blacklist without blocking their own victims.
- **Adversarial Economic Alignment:** Yuma Consensus plus Vantage's Hard Gate, `1.0x` residential/mobile vs `0.25x` datacenter tier multiplier, and `/24` Sybil decay reward real regional vantage coverage and penalize datacenter spoofing, Sybil clusters, and canary fabrication.
- **Verifiable Multi-Vantage Consensus:** Independent cross-`/24` corroboration transforms subjective threat labels into reproducible, validator-verified differential evidence (`evidence_hash` bound to challenge nonces, DOM hashes, and network witnesses).

### Core Mechanism (Implemented & Tested in Wave 6)
- **Hard Gate (`passes_hard_gate` in `subnet/reward.py`):** Every response fails closed to `0.0` if `evidence_valid == False`, `canary_passed == False`, `geo_score < 0.70`, or `latency_ms` falls outside `[0.0, max_latency_ms]` (`5000ms` Tier-1 fast HTTP, `12000ms` Tier-2 / `playwright_readonly`).
- **5-Factor Weighted Reward + Vantage Tier Multiplier (`score_response`):**
  `S_i = (0.35 * correctness + 0.25 * geo_score + 0.20 * (0.60 * consensus_score + 0.40 * discovery_novelty) + 0.10 * evidence_quality + 0.10 * speed_score) * tier_multiplier * sybil_factor`
  - **Vantage Tier Multiplier:** `residential` and `mobile` ASNs earn `1.0x`; `datacenter` nodes (including transparent VPS testnet miners) earn `0.25x`; unknown tiers fail closed to `0.0`.
  - **Prefix-Level `/24` Sybil Decay:** All submissions sharing the same `ip_prefix_hash` decay by `1 / k` regardless of whether they vary `dom_hash`, preventing single-subnet Sybil splitting.
  - **Equivocation Rejection & Cross-`/24` Consensus:** Conflicting DOM hashes from the same `(region, prefix)` in one challenge score `0.0`. Corroborated multi-`/24` verdicts (`>= 2` distinct prefixes) earn up to `1.0`, while a lone uncorroborated minority prefix is capped at `0.50`.
  - **WAF Partial Credit, Latency Floor & Canary Reset:** Verified `waf_blocked` responses (`403`/`429`/`503` + matching `dom_hash`, non-malicious HTML) earn `0.30 * tier_multiplier * sybil_factor`. An `800ms` latency floor neutralizes datacenter ping advantage. Failing a validator canary resets `EMA_i(t) = 0.0`. Weights are sharpened (`^1.5`), normalized over `1_000_000` integer units (returning all `0.0` if every miner fails), and quantized to normalized `u16` vectors.
- **Anti-Gaming Hardening Roadmap (Phase 3/4):** Validator-side ASN lookup plus independent external egress witness attestation (`sign_egress_witness` / `verify_egress_witness` primitives already in `subnet/validator.py`), signed runtime witness attestation for browser `rpc_calls` (`sign_runtime_witness` / `verify_runtime_witness`), and Bittensor Commit-Reveal Weights (CRv3) to prevent validator weight copying.

---

## 5. Technical Architecture

### End-to-End Architecture Overview

```text
  [Target URL / Canary / B2B Queue]
                 |
                 v
  +-------------------------------------------------------------------+
  |  Vantage Validator (subnet/validator.py, Bittensor v11)           |
  |  - Profile A: US-DC Baseline fetch via anti-SSRF http_prober      |
  |  - Global per-domain cooldown (600s, IDNA-normalized)             |
  |  - Signs nonced VantageProbeSynapse requests (sr25519 hotkey)     |
  |  - Re-computes drainer_parser & Cloaking Delta on evidence_html   |
  |  - Verifies canary beacon, witness signatures, Hard Gate, EMA     |
  |  - Quantizes u16 weights -> bt.set_weights                        |
  +-------------------------------------------------------------------+
                 |  Authenticated HTTP POST (/probe, /VantageProbeSynapse)
                 v
  +-------------------------------------------------------------------+
  |  Geo-Vantage Miners (subnet/miner.py, subnet/auth.py)             |
  |  - Fail-closed CallerGuard (sr25519 sig, payload_digest, replay   |
  |    nonce defense, per-caller rate/target budgets, metagraph auth) |
  |  - Tier-1: http_prober.py (httpx GET/HEAD, DNS pre-resolve, IP    |
  |    pinning, SNI preservation, manual <=5 redirects, 2 MiB cap)    |
  |  - Tier-2: browser_prober.py (ephemeral Chromium, read-only       |
  |    EIP-1193/EIP-6963 dummy 0x000...dEaD, page.route SSRF/method   |
  |    block, deploy/sandbox-entrypoint.sh IPv4+IPv6 firewall)        |
  |  - Returns signed evidence_hash + evidence_html + network_witness |
  +-------------------------------------------------------------------+
                 |
                 v
  +-------------------------------------------------------------------+
  |  Pre-Click Threat Gateway & Inspector (api/server.py, web/)       |
  |  - SQLite WAL (scans + api_metering), X-API-Key & rate limits     |
  |  - POST /v1/scan (URL sanitization, strict no-synthetic option)   |
  |  - GET /v1/feed (live-only by default, evidence_hash + witness)   |
  |  - GET /v1/telemetry (3-tier provenance: onchain_verified vs      |
  |    persisted_local_validator vs synthetic_cohort)                 |
  |  - Next.js 15 / React 19 Split-Screen Cloaking Inspector          |
  +-------------------------------------------------------------------+
```

### Verified Wave 6 Engineering Foundation (Implemented & Tested Today)
1. **Fail-Closed Miner Authentication (`subnet/auth.py`, `subnet/miner.py`):** `POST /probe` and `POST /VantageProbeSynapse` enforce `CallerGuard` with sr25519 validator hotkey signatures, `payload_digest` binding, clock-skew bounds (`60s`), consumed-nonce replay defense, per-caller rate and distinct-target budgets (`429`), and dynamic metagraph validator authorization support (fail-closed by default; `--allow-open` required explicitly for local demos).
2. **SSRF-Hardened HTTP Prober (`subnet/prober/http_prober.py`):** Passive read-only `httpx` fetcher with DNS pre-resolution, blocking of private/loopback/link-local/CGNAT/metadata/IPv4-mapped-IPv6 addresses and `.localhost`/`.local`/`.internal` suffixes, IP pinning with preserved `Host` and TLS `sni_hostname`, manual redirect validation (max 5 hops), `2 MiB` body cap, and structured `network_witness` capture (`probe_timestamp_utc`, `dns_answers`, `resolved_target_ip`, `tls_cert_sha256`).
3. **Isolated Playwright Chromium Sandbox (`subnet/prober/browser_prober.py`, `deploy/`):** Ephemeral Chromium contexts inject a read-only EIP-1193/EIP-6963 sentinel account (`0x000...dEaD`, zero keys, mutating RPCs aborted), disable non-proxied WebRTC UDP, block mutating HTTP methods and `navigator.sendBeacon` via `page.route`, and pair with `deploy/Dockerfile.browser-sandbox` + `deploy/sandbox-entrypoint.sh` (IPv4 `iptables` and IPv6 `ip6tables` egress blocking verified via `iptables -S OUTPUT` before dropping to UID `10001` via `gosu`, gating `VANTAGE_SANDBOX_VERIFIED=1`). Dedicated CI `browser-prober` job runs Playwright tests with zero skips enforced.
4. **Prose-Safe Static Drainer Parser (`subnet/detector/drainer_parser.py`):** `BeautifulSoup` parser distinguishing executable `<script>` / `on*` / `javascript:` / canary surfaces from benign documentation prose, detecting `Permit2`, `approve(0x095ea7b3)`, `setApprovalForAll(0xa22cb465)`, `permit(0xd505accf)`, `eth_sendTransaction`, `eth_signTypedData_v4`, and `navigator.webdriver`/GeoIP cloaking markers, plus `compute_cloaking_delta`.
5. **Validator Evidence Verification & Proof Harness (`subnet/validator.py`, `scripts/run_subtensor_localnet_proof.py`):** Validator re-parses `evidence_html` independently, enforces WAF (`403`/`429`/`503` + `dom_hash`) and payload size/depth bounds, treats unattested `rpc_calls` as untrusted metadata unless backed by cryptographic `runtime_witness` signatures, separates `canary_beacon_passed` from external `egress_verified`, and exercises Bittensor v11 (`11.3.7`) transport (`bt.Wallet`, `bt.Subtensor`, `bt.ServeAxon`, `bt.metagraph.fetch`, `bt.set_weights`) with strict `submitted` vs `included` vs `finalized` tracking.
6. **Threat Gateway & Split-Screen Inspector (`api/server.py`, `web/`):** SQLite WAL gateway with URL query-parameter sanitization, `X-API-Key` allowlist (`VANTAGE_REQUIRE_API_KEY`) and credit metering, `VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1` fail-closed mode, explicit 3-tier telemetry honesty (`onchain_verified`, `persisted_local_validator`, `synthetic_cohort`), and Next.js 15 split-screen inspector.

### Honest Status Disclosure (What Is NOT Live Yet)
To remain 100% transparent at Checkpoint #1:
- **Public Bittensor Testnet NetUID:** Read-only public testnet connectivity (`scripts/prove_bittensor_runtime.py`) and local Subtensor proof harness (`scripts/run_subtensor_localnet_proof.py`) are built; acquiring funded `tTAO`, registering a live public Testnet NetUID, announcing public routable Axons, and recording included/finalized `set_weights` extrinsics are scheduled for **Phase 3 (Dec 6 - Dec 18, 2026)**.
- **Physically Separate Multi-Region Residential Egress:** Current demos run against the controlled local canary server (`scripts/canary_server.py`, `single_host_canary` mode, `canary_beacon_passed` only). Deploying 2 to 3 physically separate regional egress hosts (APAC, EU/LATAM, US baseline) with independent external egress witness verification (`egress_verified = true`) and live Docker container firewall runtime proof are scheduled for **Phase 3 & Phase 4**.
- **Frozen Non-Track-1 Scope:** `extension/`, `contracts/` (`VantageThreatRegistry.sol`), and `api/pricing.py` (conceptual commercial model) remain frozen outside Track 1 subnet consensus proof.

---

## 6. Bittensor Integration Plan

Vantage targets **Bittensor v11 (`bittensor>=11.0.0,<12.0.0`, tested against `11.3.7`)** using modern FastAPI HTTP miner endpoints paired with native Subtensor chain primitives:
1. **Protocol & Cryptography (`subnet/protocol.py`, `subnet/auth.py`):**
   - `VantageProbeSynapse` defines immutable challenge bounds (`task_id`, `task_type`, `target_url`, `target_region`, `probe_tier`, `nonce`, `deadline_ms`) and response commitments (`dom_hash`, `drainer_signals`, `cloaking_delta`, `network_witness`, `evidence_hash`, `signer_hotkey`).
   - Validators sign outbound probe requests with their `bt.Wallet` sr25519 hotkey; miners authenticate callers via `CallerGuard` (allowlist and dynamic metagraph validator checks) and sign responses with their own sr25519 hotkey (`allow_hmac=False` strictly enforced in Bittensor mode).
2. **Axon Announcement & Metagraph Discovery (`subnet/miner.py`, `subnet/validator.py`):**
   - Miners serve `GET /health`, `POST /probe`, and `POST /VantageProbeSynapse` via FastAPI/Uvicorn and announce routable public IP/port endpoints on-chain via `bt.ServeAxon` (loopback and RFC 5737 TEST-NET addresses fail closed in non-local modes).
   - Validators discover active UIDs and Axons via `bt.metagraph.fetch`, prune deregistered UIDs from EMA state, and decay missed UIDs.
3. **Epoch Scoring, Weight Quantization & Commit-Reveal (`subnet/reward.py`, `subnet/validator.py`):**
   - Each epoch applies Hard Gate filtering, cross-`/24` regional consensus with equivocation rejection, prefix-level `/24` Sybil decay, `1.0x`/`0.25x` Vantage Tier Multipliers, EMA (`alpha = 0.20`, canary reset to `0.0`), `^1.5` sharpening, and zero-sum-safe `u16` quantization (`_normalise_weight_vector`).
   - Validators commit weights on-chain via `bt.set_weights`, distinguishing `submitted` from block `included` and `finalized` states. Commit-Reveal Weights (CRv3) will be enabled on the registered Testnet subnet hyperparameters to neutralize validator weight copying.
4. **Testnet Deployment & Burn-In Plan (Phase 3 -> Phase 4):**
   - **Dec 6 - Dec 18 (Phase 3):** Fund Testnet wallets with `tTAO`, register live Testnet NetUID, deploy 1 US-DC Validator + 3 regional miners (at least 2 to 3 physically separate egress hosts across distinct regions/ASNs) inside the verified Docker browser sandbox, and verify live `ServeAxon` + included `set_weights` extrinsics.
   - **Dec 13 - Dec 22 (Checkpoint #2):** Submit live Working Prototype with Testnet NetUID, multi-region probes, and public dashboard.
   - **Jan 3 - Jan 11 (Phase 4):** Run 72-hour Testnet burn-in, multi-validator Yuma weight convergence verification, and final submission packaging with reproducible on-chain extrinsic hashes.

---

## 7. Initial Roadmap

All deadlines follow the official hackathon schedule in **UTC+8** (with **WIB / UTC+7** equivalent: `22:59 UTC+8 = 21:59 WIB`).

| Phase | Official Dates (UTC+8) | Concrete Milestones & Deliverables |
| :--- | :--- | :--- |
| **Phase 1: Registration** | Nov 26 23:00 - Nov 27 22:59 | Registered for Track 1 (Build a Subnet); locked problem scope on geo-cloaked Web3 drainers. |
| **Phase 2: Ideation & Wave 1-6 Foundation** | Nov 29 23:00 - Dec 4 22:59 | **Completed:** Built and unit-tested `subnet/` (Bittensor v11 transport, `CallerGuard` fail-closed auth, Hard Gate + 5-factor `reward.py`, anti-SSRF `http_prober`, read-only EIP-6963 `browser_prober`, prose-safe `drainer_parser`, `sandbox-entrypoint.sh` IPv4/IPv6 firewall), SQLite WAL gateway (`api/server.py`), Next.js inspector (`web/`), local canary demo, and localnet Subtensor proof harness. |
| **Checkpoint #1: Project Proposal** | Nov 30 23:00 - **Dec 6 22:59 UTC+8 (21:59 WIB)** | Submit Checkpoint #1 Proposal (`xCL8Loac`), lock incentive specification (`docs/incentive-design.md`), reconciled economics (`docs/economics.md`), and two-sided GTM strategy (`docs/gtm-pitch.md`). |
| **Phase 3: Core Building Sprint** | Dec 6 23:00 - Dec 18 22:59 | Acquire Testnet `tTAO`, register public Bittensor Testnet NetUID, run live Docker `sandbox-entrypoint.sh` runtime proof, deploy 2-3 physically separate geographic egress hosts + independent egress witness service, enable CRv3 hyperparameters, and verify included `set_weights` extrinsics on Testnet. |
| **Checkpoint #2: Working Prototype** | Dec 13 23:00 - **Dec 22 22:59 UTC+8 (21:59 WIB)** | Submit Working Prototype (`tUCKuQgw`) with live Testnet NetUID, real multi-region `egress_verified` cloaking diff demo, and live inspector UI showing `onchain_verified` telemetry. |
| **Holiday Break** | Dec 22 23:00 - Jan 3 22:59 | Passive Testnet uptime monitoring, canary corpus expansion, and stability observation. |
| **Phase 4: Testing, Iteration & Finalization** | Jan 3 23:00 - Jan 11 22:59 | 72-hour Testnet burn-in, multi-validator Yuma simulation and convergence audit, clean-clone verification, 2-3 minute Demo & Pitch video recording, and hard code freeze. |
| **Final Submission** | Jan 10 23:00 - **Jan 12 22:59 UTC+8 (21:59 WIB)** | Submit final Track 1 package (Project Overview, GitHub Repo, Working Prototype, Demo Video, Live Testnet NetUID + `set_weights` proof, Short Pitch). |
| **Reward Announcement** | **Jan 19, 2027 22:59 UTC+8 (21:59 WIB)** | Judging results and Bitstarter incubation selection. |

---

## 8. Track 1 Judging Rubric Coverage Matrix

| Judging Criterion | Weight | How Vantage Addresses It (Verified Today vs Phase 3/4 Roadmap) |
| :--- | :---: | :--- |
| **Incentive Mechanism Design** | **30%** | **Verified in `subnet/reward.py` & `subnet/validator.py`:** Fail-closed Hard Gate (`evidence_valid`, `canary_passed`, `geo_score >= 0.70`, bounded latency), 5-factor formula, `1.0x` residential/mobile vs `0.25x` datacenter multiplier (unknown tiers `0.0`), prefix-level `/24` Sybil `1/k` decay regardless of `dom_hash`, single-prefix equivocation `0.0`, cross-`/24` consensus (`1.0` corroborated vs `0.50` lone minority), WAF partial credit (`0.30`), `800ms` latency floor, canary EMA reset (`0.0`), normalized `u16` quantization, and explicit Threat Model (`docs/incentive-design.md`). **Phase 3/4:** CRv3 weight protection + live external ASN/egress witness checks. |
| **Technical Execution** | **25%** | **Verified in Wave 6 codebase & CI:** Bittensor v11 (`11.3.7`) FastAPI transport, fail-closed `CallerGuard` sr25519 + replay/payload-digest auth (`subnet/auth.py`), anti-SSRF IP-pinned `http_prober`, read-only EIP-6963 `browser_prober` + IPv4/IPv6 `sandbox-entrypoint.sh` firewall, prose-safe `drainer_parser`, SQLite WAL API gateway with 3-tier telemetry honesty, Next.js 15 inspector, and automated pytest + Chromium CI. **Phase 3/4:** Live public Testnet NetUID, Docker firewall runtime execution, and 2-3 physical egress hosts. |
| **Market Relevance & Commercial Potential** | **15%** | **Pre-click complement to Blockaid/Blowfish:** Closes the geo-cloaked drainer blind spot before users connect wallets. Clear buyers (wallet blocklists, RPC providers, DEX frontends, regional exchanges) and async discovery model (`<250ms` cache hits, `600s` domain cooldown deduplication). |
| **Suitability for Bittensor** | **10%** | Geo-vantage threat hunting fundamentally requires decentralized residential ASN diversity and cryptographic multi-party corroboration; centralized scanners and commercial proxy pools are trivially fingerprinted and blacklisted by drainer kits. |
| **Scalability & Economic Sustainability** | **10%** | Reconciled async discovery unit economics (`docs/economics.md`): cache-hit amortization + `600s` cooldown yield `$0.35-$0.65` COGS per 1,000 multi-region scans vs `$2.50-$4.00` blended revenue (`80%-85%` gross margin), transparent pre-split vs post-split break-even math (`$2,250 MRR` pre-split ops / `$11,250 MRR` if treasury-only), plus miner/validator dTAO sustainability assumptions. |
| **Go-To-Market Strategy** | **10%** | Credible two-sided GTM (`docs/gtm-pitch.md`): supply bootstrapping via Docker residential miner + APAC/LATAM/EU scarcity rewards; validator onboarding with Web3 security labs and RPC operators; demand funnel from free public `GET /v1/feed` -> wallet/RPC design partners -> paid SLA API tiers; clear Testnet -> Bitstarter / Mainnet path. |
