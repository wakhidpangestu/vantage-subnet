# Vantage - Checkpoint #1 Project Proposal (Track 1: Build a Subnet)

**Hackathon:** 2026 Bittensor Global Hackathon (Nov 27, 2026 00:00 UTC+8 - Jan 12, 2027 23:59 UTC+8 | Nov 26 23:00 - Jan 12 22:59 WIB)  
**Checkpoint #1 Submission Window:** Nov 30, 2026 - **Dec 6, 2026 23:59 UTC+8 (22:59 WIB)**  
**Official Typeform URL:** `https://xsxo494365r.typeform.com/to/xCL8Loac`  
**Selected Track:** Track 1 - Build a Subnet ($11,000 Prize Pool: $7,000 1st + Bitstarter Incubation Slot, $2,000 2nd, $1,000 3rd, 10x $100 Community)  
**Repository:** `https://github.com/wakhidpangestu/vantage-subnet`

> **How to use this document:** Sections 1 through 7 below map one-to-one to the 7 required fields on the Checkpoint #1 Typeform (`xCL8Loac`). Section 8 provides a Rubric Coverage Matrix aligned to the exact Track 1 judging weights (30/25/15/10/10/10) with explicit separation between what is already built and verified in Waves 1-7 versus the 3 external infrastructure tasks scheduled for Phase 3/4.

---

## 1. Project Name

`Vantage`

---

## 2. Project Description

### Short Version (295 / 300 chars - for character-capped forms)

`Vantage is a Bittensor Track 1 subnet detecting geo-cloaked Web3 drainers missed by US datacenter scanners. Miners run signed challenges in an isolated Playwright sandbox; validators re-verify evidence_html, network/canary witnesses, and /24 consensus via Hard Gate rewards for a pre-click feed.`

### Full Proposal Description

**Vantage** is a decentralized **Geo-Cloaking Web3 Drainer Detection Subnet** on Bittensor (Track 1: Build a Subnet). Modern Web3 phishing kits and wallet drainers use geo-fencing, datacenter ASN blacklists (AWS, GCP, Azure, OVH, Hetzner), and browser/wallet fingerprinting to serve benign landing pages to centralized US datacenter scanners while delivering active drainer payloads (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `Seaport`, `UniversalRouter`, `increaseAllowance`, `multicall`, `eth_sendTransaction`, `eth_signTypedData_v4`, `eth_sign`, Solana `signAllTransactions`) to residential users in APAC, LATAM, and EU.

Transaction simulators such as Blockaid and Blowfish inspect calldata only *after* a victim visits a malicious domain, connects a wallet, and triggers a signing prompt. Vantage closes the **pre-click blind spot**: validators continuously compare a clean US datacenter baseline against signed, cryptographically bound regional probes from geographically diverse miners, then publish verifiable cloaking diffs and `evidence_hash` records into a cached pre-click threat feed (`GET /v1/feed`, `POST /v1/scan`, `GET /v1/check`, `POST /v1/rpc`) and Chrome MV3 Pre-Click Guard (`extension/`) so wallets, RPC gateways, and users block geo-cloaked domains before signature prompts ever appear.

---

## 3. Selected Track

`Track 1: Build a Subnet`

---

## 4. Proposed Solution

### The Blind Spot: Geo-Cloaked Web3 Drainers
Attackers running drainer-as-a-service kits routinely filter incoming HTTP requests by GeoIP, autonomous system number (ASN), and client runtime signals:
1. When a centralized security vendor scans a suspicious URL from US cloud IP space, the origin returns a harmless blog, protocol docs, or HTTP 404/200 decoy.
2. When a retail user in Indonesia (`APAC-ID`), Brazil (`LATAM-BR`), or Europe opens the exact same URL from a residential or mobile ISP with an EIP-6963 or Solana wallet provider present, the origin serves obfuscated JavaScript requesting `Permit2`, `Seaport`, or `setApprovalForAll` approvals.
3. Because full multi-region browser inspection takes 5 to 12 seconds, it cannot run synchronously on every user click. It must operate as an **asynchronous threat discovery and pre-click intelligence network** feeding fast cached lookups (`<250ms` cache hits) and pre-sign RPC guards.

### Why Bittensor Is Structurally Required
Centralized security teams cannot sustainably operate unblockable vantage infrastructure across hundreds of residential and mobile ISPs: commercial proxy pools are rapidly fingerprinted, shared across abusive traffic, and expensive to keep clean, while single-vendor crawlers create a single point of failure and opaque verdicts. Bittensor solves all three constraints natively:
- **Unblockable Residential ASN Diversity:** Independent miners running across global residential and mobile ASNs provide organic IP diversity that attackers cannot trivially blacklist without blocking their own victims.
- **Adversarial Economic Alignment:** Yuma Consensus (with Commit-Reveal v3) plus Vantage's Hard Gate, `1.0x` residential/mobile vs `0.25x` datacenter tier multiplier, validator-side ASN/CIDR overrides (`subnet/asn_verifier.py`), and `/24` Sybil decay reward real regional vantage coverage and penalize datacenter spoofing, Sybil clusters, and canary fabrication.
- **Verifiable Multi-Vantage Consensus:** Independent cross-`/24` corroboration transforms subjective threat labels into reproducible, validator-verified differential evidence (`evidence_hash` bound to challenge nonces, DOM hashes, and network witnesses).

### Core Mechanism (Implemented & Tested in Waves 1-7)
- **Hard Gate (`passes_hard_gate` in `subnet/reward.py`):** Every response fails closed to `0.0` if `evidence_valid == False`, `canary_passed == False`, `geo_score < 0.70`, or `latency_ms` falls outside `[0.0, max_latency_ms]` (`5000ms` Tier-1 fast HTTP, `12000ms` Tier-2 / `playwright_readonly`).
- **5-Factor Weighted Reward + Vantage Tier Multiplier (`score_response`) + ASN Verifier (`subnet/asn_verifier.py`):**
  `S_i = (0.35 * correctness + 0.25 * geo_score + 0.20 * (0.60 * consensus_score + 0.40 * discovery_novelty) + 0.10 * evidence_quality + 0.10 * speed_score) * tier_multiplier * sybil_factor`
  - **Vantage Tier Multiplier & ASN Override:** `residential` and `mobile` ASNs earn `1.0x`; `datacenter` nodes earn `0.25x`; unknown tiers fail closed to `0.0`. `subnet/asn_verifier.py` checks observed public IPs and ASNs against `DATACENTER_ASNS`, `DATACENTER_CIDRS`, and pluggable `VANTAGE_ASN_DB_PATH` overrides so datacenter nodes claiming `residential` are automatically downgraded to `0.25x`.
  - **Prefix-Level `/24` Sybil Decay:** All submissions sharing the same `ip_prefix_hash` decay by `1 / k` regardless of whether they vary `dom_hash`, preventing single-subnet Sybil splitting.
  - **Equivocation Rejection & Cross-`/24` Consensus:** Conflicting DOM hashes from the same `(region, prefix)` in one challenge score `0.0`. Corroborated multi-`/24` verdicts (`>= 2` distinct prefixes) earn up to `1.0`, while a lone uncorroborated minority prefix is capped at `0.50`.
  - **WAF Partial Credit, Latency Floor, Canary Reset & Yuma CRv3:** Verified `waf_blocked` responses (`403`/`429`/`503` + matching `dom_hash`, non-malicious HTML) earn `0.30 * tier_multiplier * sybil_factor`. An `800ms` latency floor neutralizes datacenter ping advantage. Failing a validator canary resets `EMA_i(t) = 0.0`. Weights are sharpened (`^1.5`), normalized over `1_000_000` integer units, and quantized to normalized `u16` vectors. `simulator/yuma_sim.py` models Commit-Reveal v3 (`CRv3`) weight-copying resistance and minority validator clipping.

---

## 5. Technical Architecture

### End-to-End Architecture Overview

```text
  [Target URL / Canary Kits / B2B & Extension Queue]
                 |
                 v
  +-------------------------------------------------------------------+
  |  Vantage Validator (subnet/validator.py, subnet/asn_verifier.py)  |
  |  - Profile A: US-DC Baseline fetch via anti-SSRF http_prober      |
  |  - Global per-domain cooldown (600s, IDNA punycode-normalized)    |
  |  - Signs nonced VantageProbeSynapse requests (sr25519 hotkey)     |
  |  - Re-computes drainer_parser & Cloaking Delta on evidence_html   |
  |  - Enforces datacenter ASN/CIDR overrides, canary/egress witness  |
  |  - Quantizes u16 weights -> bt.set_weights (CRv3) + SQLite sync   |
  +-------------------------------------------------------------------+
                 |  Authenticated HTTP POST (/probe, /VantageProbeSynapse)
                 v
  +-------------------------------------------------------------------+
  |  Geo-Vantage Miners (subnet/miner.py, subnet/auth.py)             |
  |  - Fail-closed CallerGuard (sr25519 sig, payload_digest, replay   |
  |    nonce defense, per-caller rate/target budgets, metagraph auth) |
  |  - Tier-1: http_prober.py (httpx GET/HEAD, IDNA, IP pinning, SNI) |
  |  - Tier-2: browser_prober.py (Playwright Chromium, EIP-6963/1193  |
  |    & Solana read-only stubs, page.route SSRF/method block,        |
  |    deploy/sandbox-entrypoint.sh IPv4+IPv6 firewall)               |
  |  - Returns signed evidence_hash + evidence_html + runtime witness |
  +-------------------------------------------------------------------+
                 |
                 v
  +-------------------------------------------------------------------+
  |  Gateway, Pre-Click MV3 Guard & UI (api/, extension/, web/)       |
  |  - SQLite WAL (scans + api_metering), validator_consensus bridge  |
  |  - POST /v1/scan, GET /v1/check, POST /v1/rpc (-32000 blocker)    |
  |  - POST /v1/simulate, GET /v1/economics, GET /v1/feed, telemetry  |
  |  - Chrome MV3 extension + optional VantageThreatRegistry.sol      |
  |  - Next.js 15 Inspector, Telemetry, Yuma Sim & Pre-Click Showcase |
  +-------------------------------------------------------------------+
```

### Verified Waves 1-7 Engineering Foundation (Implemented & Tested Today)
1. **Fail-Closed Miner Authentication (`subnet/auth.py`, `subnet/miner.py`):** `CallerGuard` enforces sr25519 validator hotkey signatures, `payload_digest` binding, clock-skew bounds (`60s`), consumed-nonce replay defense, per-caller budgets (`429`), and dynamic metagraph validator authorization (`--allow-open` required explicitly for local demos).
2. **ASN Verifier & SSRF-Hardened Probers (`subnet/asn_verifier.py`, `subnet/prober/`):** `asn_verifier.py` classifies cloud ASNs/CIDRs and `VANTAGE_ASN_DB_PATH` overrides; `http_prober.py` performs IDNA punycode normalization, DNS pre-resolution, IP pinning (`Host` + TLS `sni_hostname`), manual `<=5` redirect validation, and `network_witness` capture.
3. **Isolated Playwright Chromium Sandbox (`subnet/prober/browser_prober.py`, `deploy/`):** Ephemeral Chromium injects read-only EIP-1193/EIP-6963 (`0x000...dEaD`) and Solana stubs, disables non-proxied WebRTC UDP, blocks mutating HTTP methods via `page.route`, and pairs with IPv4+IPv6 `deploy/sandbox-entrypoint.sh` (`VANTAGE_SANDBOX_VERIFIED=1`). Dedicated zero-skip CI `browser-prober` job validates Playwright Chromium live.
4. **Prose-Safe Modern Drainer Parser (`subnet/detector/drainer_parser.py`):** Detects `Permit2`, `approve(0x095ea7b3)`, `setApprovalForAll(0xa22cb465)`, `permit(0xd505accf)`, `Seaport(0xfb0f3ee1)`, `UniversalRouter(0x3593564c)`, `increaseAllowance(0x39509351)`, `multicall(0xac9650d8)`, `eth_sendTransaction`, `eth_signTypedData_v4`, `eth_sign_phishing`, `solana_drainer`, `obfuscation:eval_hex`, and `navigator.webdriver`/GeoIP cloaking while ignoring benign prose.
5. **Validator Re-Verification, Witness Services & Testnet Ops (`subnet/validator.py`, `scripts/`):** Independent `evidence_html` re-parsing, WAF validation, cryptographic `runtime_witness` and `egress_witness` verification (`scripts/egress_witness_server.py`), optional `VANTAGE_DB_PATH` SQLite feed sync, rotating `--targets-file`/`--regions`/`--canary-ratio` validator CLI (`subnet/cli.py`), `scripts/run_local_cluster.py`, `scripts/testnet_ops.py`, and `simulator/yuma_sim.py` (CRv3 + Yuma clipping).
6. **Consensus Gateway, Pre-Click MV3 Guard, Optional Registry & Next.js UI (`api/`, `extension/`, `contracts/`, `web/`):** `validator_consensus` mode (`VANTAGE_MINER_ENDPOINTS`), zero-credit `GET /v1/check`, EIP-1193 `POST /v1/rpc`, `POST /v1/simulate`, `GET /v1/economics`, Chrome MV3 extension (`extension/`), optional `VantageThreatRegistry.sol` + Keccak-256 bridge (`api/registry_bridge.py`), and Next.js 15 dashboard (`web/`), verified by a 5-job zero-skip CI pipeline.

### Honest Status Disclosure (3 Remaining External Operational Prerequisites)
1. **Public Bittensor Testnet NetUID + `tTAO`:** `scripts/testnet_ops.py`, `scripts/prove_bittensor_runtime.py`, and `scripts/run_subtensor_localnet_proof.py` are implemented and tested; acquiring funded `tTAO`, registering a live public Testnet NetUID with CRv3, announcing public routable Axons, and recording included/finalized `set_weights` extrinsics are scheduled for **Phase 3 (Dec 7 - Dec 18, 2026 UTC+8)**.
2. **Physically Separate Multi-Region Egress Hosts:** Current local clusters run against `scripts/canary_server.py` (`canary_beacon_passed`). Deploying 2-3 physically separate regional hosts running `scripts/egress_witness_server.py` (`egress_verified = true`, `multi_region_independent = true`) is scheduled for **Phase 3**.
3. **Live Docker Daemon Sandbox Execution:** Executing `deploy/docker-compose.browser-sandbox.yml` and `deploy/sandbox-entrypoint.sh` on a live Docker host and archiving `iptables`/`ip6tables` logs is scheduled for **Phase 3**.

---

## 6. Bittensor Integration Plan

Vantage targets **Bittensor v11 (`bittensor>=11.0.0,<12.0.0`, tested on `11.3.7`)**:
1. **Protocol & Cryptography (`subnet/protocol.py`, `subnet/auth.py`):** `VantageProbeSynapse` binds challenge parameters and response commitments signed via `bt.sp_core.Keypair` (`allow_hmac=False` in Bittensor mode).
2. **Axon Announcement & Metagraph Discovery (`subnet/miner.py`, `subnet/validator.py`):** Miners serve `/health`, `/probe`, `/VantageProbeSynapse` and register via `bt.ServeAxon` (loopback/TEST-NET IPs fail closed); validators discover UIDs via `bt.metagraph.fetch` and prune deregistered UIDs.
3. **Epoch Scoring, Quantization & CRv3 (`subnet/reward.py`, `simulator/yuma_sim.py`, `scripts/testnet_ops.py`):** Applies Hard Gate, ASN overrides, `/24` Sybil decay, equivocation rejection, EMA, `u16` quantization, and Commit-Reveal v3 (`CRv3`) hyperparameters via `scripts/testnet_ops.py configure-crv3`.
4. **Testnet Deployment & Burn-In Plan (Phase 3 -> Phase 4):**
   - **Dec 7 - Dec 18, 2026 (Phase 3):** Acquire `tTAO`, register public Testnet NetUID + CRv3, deploy 1 US-DC Validator + 2-3 physical regional miners with `egress_witness_server.py` and live Docker sandbox logs.
   - **Dec 13 - Dec 22, 2026 (Checkpoint #2):** Submit Working Prototype (`docs/proposal-checkpoint-2.md`) with live Testnet NetUID, multi-region probes, and public dashboard.
   - **Jan 2 - Jan 11, 2027 (Phase 4):** Run 72-hour Testnet burn-in, verify multi-validator Yuma weight convergence, and package final submission.

---

## 7. Initial Roadmap

All deadlines follow the official hackathon schedule in **UTC+8** (with **WIB / UTC+7** equivalent: `00:00 UTC+8 = 23:00 WIB prev day`, `23:59 UTC+8 = 22:59 WIB`).

| Phase | Official Dates (UTC+8) | Concrete Milestones & Deliverables |
| :--- | :--- | :--- |
| **Phase 1: Registration** | Nov 27, 2026 00:00 - Nov 27, 2026 23:59 | Registered for Track 1 (Build a Subnet); locked problem scope on geo-cloaked Web3 drainers. |
| **Phase 2: Ideation & Waves 1-7 Foundation** | Nov 30, 2026 00:00 - Dec 4, 2026 23:59 | **Completed:** Shipped full Waves 1-7 codebase (`subnet/`, `asn_verifier.py`, `yuma_sim.py`, `egress_witness_server.py`, `testnet_ops.py`, `validator_consensus` gateway, `/v1/check`, `/v1/rpc`, `/v1/simulate`, MV3 `extension/`, optional `VantageThreatRegistry.sol`, Next.js 15 UI, `run_local_cluster.py`, and 5-job zero-skip CI). |
| **Checkpoint #1: Project Proposal** | Nov 30 - **Dec 6, 2026 23:59 UTC+8 (22:59 WIB)** | Submit Checkpoint #1 Proposal (`xCL8Loac`), lock incentive spec, Model A economics, and GTM strategy. |
| **Phase 3: Core Building Sprint** | Dec 7, 2026 00:00 - Dec 18, 2026 23:59 | Acquire `tTAO`, register public Testnet NetUID + CRv3, deploy 2-3 physical regional egress hosts + `egress_witness_server.py`, capture live Docker `sandbox-entrypoint.sh` logs, and export included `set_weights` proofs. |
| **Checkpoint #2: Working Prototype** | Dec 13 - **Dec 22, 2026 23:59 UTC+8 (22:59 WIB)** | Submit Working Prototype (`tUCKuQgw`) with live Testnet NetUID, physical multi-region `egress_verified` cloaking diff, and live inspector UI. |
| **Holiday Break** | Dec 23, 2026 - Jan 1, 2027 | Passive Testnet uptime monitoring, canary corpus expansion, and stability observation. |
| **Phase 4: Testing, Iteration & Finalization** | Jan 2 - Jan 11, 2027 | 72-hour Testnet burn-in, multi-validator Yuma CRv3 audit, clean-clone verification, 2-3 minute Demo & Pitch video, and hard code freeze. |
| **Final Submission** | Jan 10 - **Jan 12, 2027 23:59 UTC+8 (22:59 WIB)** | Submit final Track 1 package (Project Overview, GitHub Repo, Working Prototype, Demo Video, Live Testnet NetUID + `set_weights` proof, Short Pitch). |
| **Winner Announcement** | **Jan 19, 2027 UTC+8 (22:59 WIB)** | Judging results and Bitstarter incubation selection. |

---

## 8. Track 1 Judging Rubric Coverage Matrix

| Judging Criterion | Weight | How Vantage Addresses It (Verified Today vs Phase 3/4 External Infra) |
| :--- | :---: | :--- |
| **Incentive Mechanism Design** | **30%** | **Verified in `subnet/reward.py`, `subnet/asn_verifier.py`, `subnet/validator.py`, `simulator/yuma_sim.py`:** Fail-closed Hard Gate, 5-factor formula, `1.0x`/`0.25x` multipliers with automated datacenter ASN/CIDR override, `/24` Sybil `1/k` decay regardless of `dom_hash`, equivocation `0.0`, cross-`/24` consensus, `0.30` WAF credit, `800ms` latency floor, canary EMA reset, `u16` quantization, and Yuma CRv3 simulation. **Phase 3/4:** Live CRv3 on Testnet + live external egress witness deployment. |
| **Technical Execution** | **25%** | **Verified in `main` & 5-job CI:** Bittensor v11 (`11.3.7`) FastAPI transport, fail-closed `CallerGuard` auth, anti-SSRF IP-pinned `http_prober`, read-only EIP-6963 + Solana `browser_prober` + IPv4/IPv6 sandbox, modern drainer `drainer_parser`, `validator_consensus` gateway + `/v1/check` + `/v1/rpc` + `/v1/simulate`, Chrome MV3 extension, Foundry-tested `VantageThreatRegistry.sol`, Next.js 15 UI, and 5-job zero-skip CI (`python`, `bittensor-v11`, `browser-prober`, `web`, `foundry`). **Phase 3/4:** Live Testnet NetUID, Docker daemon firewall logs, and 2-3 physical egress hosts. |
| **Market Relevance & Commercial Potential** | **15%** | **Pre-click complement to Blockaid/Blowfish:** Closes the geo-cloaked drainer blind spot before wallet connection via `GET /v1/check`, `POST /v1/rpc`, `GET /v1/feed`, and Chrome MV3 extension (`<250ms` cached lookups). |
| **Suitability for Bittensor** | **10%** | Geo-vantage threat hunting fundamentally requires decentralized residential ASN diversity and cryptographic multi-party corroboration; centralized scanners and proxy pools are trivially fingerprinted and blacklisted. |
| **Scalability & Economic Sustainability** | **10%** | Reconciled Model A unit economics (`docs/economics.md`, `/v1/economics`): `$0.35-$0.65` COGS vs `$2.50-$4.00` revenue per 1k scans (`80%-85%` gross margin), `$2,250 MRR` BEP (`$11,250` under alternative Model B), `$3,200` conservative MRR buffer, plus residential vs datacenter dTAO ROI math. |
| **Go-To-Market Strategy** | **10%** | Two-sided GTM (`docs/gtm-pitch.md`): zero-GPU residential miner kit + APAC/LATAM/EU scarcity rewards, security-lab validators, free `GET /v1/feed` + MV3 wedge -> wallet/RPC design partners -> paid SLA API tiers, and Testnet -> Bitstarter / Mainnet path. |
