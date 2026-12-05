# Vantage - Checkpoint #1 Project Proposal (Track 1: Build a Subnet)

**Hackathon:** 2026 Bittensor Global Hackathon (Nov 27, 2026 00:00 UTC+8 - Jan 12, 2027 23:59 UTC+8 | Nov 26 23:00 - Jan 12 22:59 WIB)  
**Checkpoint #1 Submission Window:** Nov 30, 2026 - **Dec 6, 2026 23:59 UTC+8 (22:59 WIB)**  
**Official Typeform URL:** `https://xsxo494365r.typeform.com/to/xCL8Loac`  
**Selected Track:** Track 1 - Build a Subnet ($11,000 Prize Pool: $7,000 1st + Bitstarter Incubation Slot, $2,000 2nd, $1,000 3rd, 10x $100 Community)  
**Repository:** `https://github.com/wakhidpangestu/vantage-subnet`

> **Hook:** Vantage is a Bittensor Track 1 subnet pairing decentralized residential geo-vantage consensus with a single-binary Rust pre-click firewall to stop geo-cloaked Web3 wallet drainers before a signing prompt ever appears.
>
> **How to use this document:** Sections 1 through 7 below map one-to-one to the 7 required fields on the Checkpoint #1 Typeform (`xCL8Loac`). Section 8 maps Vantage to the exact Track 1 judging weights (`30/25/15/10/10/10`) while cleanly separating the verified codebase (including measured `vantage.exe bench` and 6-job CI) from the 3 Phase 3/4 external infrastructure deployments.

---

## 1. Project Name

`Vantage`

---

## 2. Project Description

### Short Version (288 / 300 chars - for character-capped forms)

`Vantage is a Bittensor Track 1 subnet catching geo-cloaked Web3 drainers missed by US scanners. A single-binary Rust runtime powers sub-ms /v1/check & /v1/rpc pre-click firewalling, backed by thin Python Bittensor v11 CRv3 consensus, Hard Gate /24 rewards, and isolated Playwright probes.`

### Full Proposal Description

**Vantage** is a Bittensor Track 1 subnet pairing decentralized residential geo-vantage consensus with a single-binary Rust pre-click firewall to stop geo-cloaked Web3 wallet drainers before a signing prompt ever appears. Modern Web3 phishing kits and wallet drainers use geo-fencing, datacenter ASN blacklists (AWS, GCP, Azure, OVH, Hetzner), and browser/wallet fingerprinting to serve benign landing pages to centralized US datacenter scanners while delivering active drainer payloads (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `Seaport`, `UniversalRouter`, `increaseAllowance`, `multicall`, `eth_sendTransaction`, `eth_signTypedData_v4`, `eth_sign`, Solana `signAllTransactions`) to residential users in APAC, LATAM, and EU.

Transaction simulators such as Blockaid and Blowfish inspect calldata only *after* a victim visits a malicious domain, connects a wallet, and triggers a signing prompt. Vantage closes the **pre-click blind spot** using the **right runtime for each boundary**:
1. **Hybrid Rust-First Runtime & Sub-ms Firewall:** Single-binary `vantage` cluster executes sub-millisecond local/in-process `/v1/check` and `/v1/rpc` pre-click blocking (paired with Chrome MV3 guard & EIP-1193 `-32000` rejection), backed by thin Python Bittensor v11 (`11.3.8`) & isolated Playwright Chromium bridge verified via `45/45` Cargo tests (27 core + 18 services), `5/5` cross-language parity tests, `235` Python tests verified on Windows, and a 6-job zero-skip CI pipeline.
2. **Adversarial Yuma CRv3 Incentive Math (30% Rubric Core):** Enforces a fail-closed Hard Gate (`0.0`), automated cloud ASN/CIDR downgrade (`1.0x` residential/mobile vs `0.25x` datacenter via `asn_verifier`), prefix-level `/24` Sybil `1/k` decay regardless of `dom_hash`, equivocation rejection (`0.0`), `800ms` latency floor, normalized `u16` weights, and Commit-Reveal v3 (`CRv3`) weight-copying resistance.
3. **Pre-Click Commercial Wedge with Transparent Scope:** Complements Blockaid/Blowfish with reconciled Model A economics (`$0.35-$0.65` COGS per 1k scans, `80%-85%` gross margin, `$2,250 MRR` BEP, `live_billing_enabled: false`), transparently scheduling funded `tTAO` Testnet NetUID/CRv3 registration, 2-3 physical regional egress hosts, and live Docker firewall logs for Phase 3 (Dec 7-18, 2026 UTC+8).

---

## 3. Selected Track

`Track 1: Build a Subnet`

---

## 4. Proposed Solution

### The Blind Spot: Geo-Cloaked Web3 Drainers
Attackers running drainer-as-a-service kits filter incoming HTTP requests by GeoIP, autonomous system number (ASN), and client runtime signals:
1. When a centralized security vendor scans a suspicious URL from US cloud IP space, the origin returns a harmless blog, protocol docs, or HTTP 404/200 decoy.
2. When a retail user in Indonesia (`APAC-ID`), Brazil (`LATAM-BR`), or Europe opens the same URL from a residential or mobile ISP with an EIP-6963 or Solana wallet provider present, the origin serves obfuscated JavaScript requesting `Permit2`, `Seaport`, or `setApprovalForAll` approvals.
3. Because async multi-region browser discovery takes 5 to 12 seconds, it cannot run synchronously on every user click. Vantage decouples **asynchronous Bittensor discovery** from **sub-millisecond local/in-process `/v1/check` and `/v1/rpc` firewall inspection** inside the single-binary `vantage` cluster.

### Why Bittensor Is Structurally Required
Centralized security teams cannot sustainably operate unblockable vantage infrastructure across hundreds of residential and mobile ISPs: commercial proxy pools are rapidly fingerprinted, shared across abusive traffic, and expensive to keep clean, while single-vendor crawlers create a single point of failure and opaque verdicts. Bittensor solves all three constraints natively:
- **Unblockable Residential ASN Diversity:** Independent miners running across global residential and mobile ASNs provide organic IP diversity that attackers cannot trivially blacklist without blocking their own victims.
- **Adversarial Economic Alignment:** Yuma Consensus (with Commit-Reveal v3 via `bittensor-drand`) plus Vantage's Hard Gate, `1.0x` residential/mobile vs `0.25x` datacenter tier multiplier, validator-side ASN/CIDR overrides (`subnet/asn_verifier.py`), and `/24` Sybil decay reward real regional vantage coverage and penalize datacenter spoofing, Sybil clusters, and canary fabrication.
- **Verifiable Multi-Vantage Consensus:** Independent cross-`/24` corroboration transforms subjective threat labels into reproducible, validator-verified differential evidence (`evidence_hash` bound to challenge nonces, DOM hashes, and network witnesses).

### Core Mechanism (`vantage-core` + `subnet/reward.py` + `subnet/asn_verifier.py`)
- **Hard Gate (`passes_hard_gate`):** Every response fails closed to `0.0` if `evidence_valid == False`, `canary_passed == False`, `geo_score < 0.70`, or `latency_ms` falls outside `[0.0, max_latency_ms]` (`5000ms` Tier-1 fast HTTP, `12000ms` Tier-2 / `playwright_readonly`).
- **5-Factor Weighted Reward + Vantage Tier Multiplier (`score_response`):**
  `S_i = (0.35 * correctness + 0.25 * geo_score + 0.20 * (0.60 * consensus_score + 0.40 * discovery_novelty) + 0.10 * evidence_quality + 0.10 * speed_score) * tier_multiplier * sybil_factor`
  - **Vantage Tier Multiplier & ASN Override:** `residential` and `mobile` ASNs earn `1.0x`; `datacenter` nodes earn `0.25x`; unknown tiers fail closed to `0.0`. `subnet/asn_verifier.py` (mirrored in Rust `vantage-core`) checks observed public IPs and ASNs against `DATACENTER_ASNS`, `DATACENTER_CIDRS`, and `VANTAGE_ASN_DB_PATH` overrides so datacenter nodes claiming `residential` are automatically downgraded to `0.25x`.
  - **Prefix-Level `/24` Sybil Decay:** All submissions sharing the same `ip_prefix_hash` decay by `1 / k` regardless of `dom_hash`, preventing single-subnet Sybil splitting.
  - **Equivocation Rejection & Cross-`/24` Consensus:** Conflicting DOM hashes from the same `(region, prefix)` in one challenge score `0.0`. Corroborated multi-`/24` verdicts (`>= 2` distinct prefixes) earn up to `1.0`, while a lone uncorroborated minority prefix is capped at `0.50`.
  - **WAF Partial Credit, Latency Floor, Canary Reset & Yuma CRv3:** Verified `waf_blocked` responses (`403`/`429`/`503` + matching `dom_hash`, non-malicious HTML) earn `0.30 * tier_multiplier * sybil_factor`. An `800ms` latency floor neutralizes datacenter ping advantage. Failing a validator canary resets `EMA_i(t) = 0.0`. Weights are sharpened (`^1.5`), normalized over `1_000_000` integer units, and quantized to normalized `u16` vectors (`sum == 65535`). `simulator/yuma_sim.py` models Commit-Reveal v3 (`CRv3`) weight-copying resistance and minority validator clipping.

---

## 5. Technical Architecture

### Right Runtime for Each Boundary (Option A Hybrid Rust-First Runtime)

```text
  [Target URL / Canary Kits / MV3 Extension & RPC Consumers]
                 |
                 v
  +-------------------------------------------------------------------+
  |  Hot Path in Native Rust (vantage single-binary cluster)          |
  |  - rust/crates/vantage-core: Hard Gate, 5-factor Yuma + /24 Sybil |
  |    math, u16 quantization, drainer parser, ASN/CIDR enforcement,  |
  |    tiny-keccak Keccak-256 parity with VantageThreatRegistry.sol   |
  |  - rust/crates/vantage-services: tokio + axum sub-ms local/in-    |
  |    process /v1/check & /v1/rpc firewall, /v1/scan, /v1/feed,      |
  |    reqwest+rustls DNS-pinned SSRF prober, subtle constant-time    |
  |    HMAC, rusqlite (bundled) WAL BEGIN IMMEDIATE persistence       |
  |  - rust/crates/vantage-cli: vantage cluster & vantage bench       |
  +-------------------------------------------------------------------+
                 |  Chain & Browser Edge Boundary
                 v
  +-------------------------------------------------------------------+
  |  Thin Python Bittensor v11 CRv3 & Playwright Bridge (subnet/)     |
  |  - bittensor==11.3.8 SDK fidelity: ServeAxon, metagraph,          |
  |    set_weights, sr25519 CallerGuard, Commit-Reveal v3 (CRv3)      |
  |  - subnet/prober/browser_prober.py: Playwright Chromium EIP-6963  |
  |    & EIP-1193 sentinel (0x000...dEaD), Solana stub, page.route    |
  |    + deploy/sandbox-entrypoint.sh IPv4/IPv6 iptables & UID 10001  |
  +-------------------------------------------------------------------+
                 |
                 v
  +-------------------------------------------------------------------+
  |  Consumer Wedge & Dashboard (extension/, contracts/, web/)        |
  |  - Chrome MV3 Pre-Click Guard (MAIN/ISOLATED scripts + /v1/rpc)   |
  |  - Optional VantageThreatRegistry.sol (Foundry-tested O(1) proof) |
  |  - Next.js 16 App Router UI (/, /workbench, /architecture) + proxy   |
  +-------------------------------------------------------------------+
```

### Engineering Architecture & Boundary Guarantees
1. **Hot Path in Native Rust (`rust/crates/vantage-core`, `vantage-services`, `vantage-cli`):** Single-binary `vantage cluster` orchestrator (`vantage.exe` on Windows, with one-click Windows cluster launcher `START.bat` / `STOP.bat` and auto-install of `web/node_modules`) running `tokio` + `axum` for sub-millisecond local/in-process `/v1/check` and `/v1/rpc` wallet firewalling (`vantage.exe bench` release measured: `56.37 us` / `17,738.99 ops/s` `drainer_analyze_html`, `3.57 us` / `280,331.91 ops/s` `registry_compute_report_id`, `206.89 us` / `4,833.45 ops/s` 4-epoch Yuma), anti-SSRF `reqwest`+`rustls` DNS-pinned HTTP probing, `subtle` constant-time HMAC verification, `rusqlite` (`bundled`) WAL `BEGIN IMMEDIATE` persistence, `tiny-keccak` Keccak-256 parity, drainer parsing, ASN/CIDR enforcement, and Hard Gate + `/24` Sybil scoring.
2. **Chain & Browser Edge in Thin Python (`subnet/`, `deploy/`):** Preserves first-party SDK fidelity for `bittensor==11.3.8` (`bt.ServeAxon`, `bt.metagraph.fetch`, `bt.set_weights`, sr25519 `CallerGuard`, Commit-Reveal v3 via `bittensor-drand`), `subnet/asn_verifier.py` overrides, and isolated Playwright Chromium EIP-6963 / EIP-1193 sandboxing (`0x000...dEaD` + Solana stub, `page.route` SSRF/method blocking, IPv4+IPv6 `deploy/sandbox-entrypoint.sh` firewall dropping to UID `10001`).
3. **Consumer Wedge, Registry & 6-Job CI Pipeline (`extension/`, `contracts/`, `web/`, `.github/workflows/ci.yml`):** Chrome MV3 extension wired to `/v1/check` and `/v1/rpc` (`-32000` blocker), Foundry-tested `VantageThreatRegistry.sol`, 3-route Next.js 16 App Router UI (`/` overview with Quorum Activity chart & 4-step flow, `/workbench` 4-tab live security workspace, `/architecture` 5-stage `PipelineGraph`, Model A & 8-question FAQ) backed by `/api/gateway/[...path]`, `scripts/egress_witness_server.py`, `scripts/testnet_ops.py`, and the 6-job zero-skip CI pipeline (`rust` with `45/45` Cargo tests [27 core + 18 services] + `5/5` `tests/test_rust_parity.py`, `python` with `235` Python tests verified on Windows, `bittensor-v11`, `browser-prober`, `web`, `foundry`).

### Honest Status Disclosure (3 Remaining External Operational Prerequisites)
1. **Funded Public Bittensor Testnet (`tTAO`) NetUID + Live CRv3 + `ServeAxon`/`set_weights`:** `scripts/testnet_ops.py`, `scripts/prove_bittensor_runtime.py`, and `scripts/run_subtensor_localnet_proof.py` are implemented and tested; acquiring funded `tTAO`, registering a live public Testnet NetUID with CRv3 (`bittensor-drand`), announcing public routable `ServeAxon`, and capturing included/finalized `set_weights` extrinsics are scheduled for **Phase 3 (Dec 7 - Dec 18, 2026 UTC+8)**.
2. **2-3 Physically Separate Regional Egress Hosts:** Local clusters run against `scripts/canary_server.py` (`canary_beacon_passed`). Deploying 2-3 physically separate regional hosts running `scripts/egress_witness_server.py` (`egress_verified = true`, `multi_region_independent = true`) is scheduled for **Phase 3**.
3. **Live Docker Daemon Sandbox Execution:** Executing `deploy/docker-compose.browser-sandbox.yml` and `deploy/sandbox-entrypoint.sh` on a live Docker daemon and archiving `iptables`/`ip6tables` sandbox logs is scheduled for **Phase 3**.

---

## 6. Bittensor Integration Plan

Vantage preserves first-party **Bittensor v11 (`bittensor>=11.0.0,<12.0.0`, tested on `11.3.8`)** SDK fidelity in its thin Python bridge paired with the Rust-first hot path:
1. **Protocol & Cryptography (`subnet/protocol.py`, `subnet/auth.py`):** `VantageProbeSynapse` binds challenge parameters and response commitments signed via `bt.sp_core.Keypair` sr25519 (`allow_hmac=False` in Bittensor mode).
2. **Axon Announcement & Metagraph Discovery (`subnet/miner.py`, `subnet/validator.py`):** Miners serve `/health`, `/probe`, `/VantageProbeSynapse` and register via `bt.ServeAxon` (loopback/TEST-NET IPs fail closed); validators discover UIDs via `bt.metagraph.fetch` and prune deregistered UIDs.
3. **Epoch Scoring, Quantization & CRv3 (`vantage-core`, `subnet/reward.py`, `simulator/yuma_sim.py`, `scripts/testnet_ops.py`):** Applies Hard Gate, ASN overrides, `/24` Sybil decay, equivocation rejection, EMA, `u16` quantization, and Commit-Reveal v3 (`CRv3` / `bittensor-drand`) hyperparameters via `scripts/testnet_ops.py configure-crv3`.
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
| **Phase 2: Ideation & Foundation** | Nov 30, 2026 00:00 - Dec 4, 2026 23:59 | **Completed:** Shipped Bittensor v11 protocol, ASN verifier, Playwright EIP-6963 sandbox, Yuma CRv3 simulator, MV3 guard, Solidity registry, Next.js 16 UI, and designed Option A Rust-first hybrid runtime (`vantage`). |
| **Checkpoint #1: Project Proposal** | Nov 30 - **Dec 6, 2026 23:59 UTC+8 (22:59 WIB)** | Submit Checkpoint #1 Proposal (`xCL8Loac`), lock Option A hybrid runtime, incentive spec, Model A economics (`$2,250 MRR` BEP), and GTM strategy. |
| **Phase 3: Core Building Sprint** | Dec 7, 2026 00:00 - Dec 18, 2026 23:59 | Acquire `tTAO`, register public Testnet NetUID + CRv3, deploy 2-3 physical regional egress hosts + `egress_witness_server.py`, capture live Docker `iptables`/`ip6tables` sandbox logs, and export included `set_weights` proofs. |
| **Checkpoint #2: Working Prototype** | Dec 13 - **Dec 22, 2026 23:59 UTC+8 (22:59 WIB)** | Submit Working Prototype (`tUCKuQgw`) with live Testnet NetUID, physical multi-region `egress_verified` cloaking diff, and live inspector UI. |
| **Holiday Break** | Dec 23, 2026 - Jan 1, 2027 | Passive Testnet uptime monitoring, canary corpus expansion, and stability observation. |
| **Phase 4: Testing, Iteration & Finalization** | Jan 2 - Jan 11, 2027 | 72-hour Testnet burn-in, multi-validator Yuma CRv3 audit, clean-clone verification, 2-3 minute Demo & Pitch video, and hard code freeze. |
| **Final Submission** | Jan 10 - **Jan 12, 2027 23:59 UTC+8 (22:59 WIB)** | Submit final Track 1 package (Project Overview, GitHub Repo, Working Prototype, Demo Video, Live Testnet NetUID + `set_weights` proof, Short Pitch). |
| **Winner Announcement** | **Jan 19, 2027 UTC+8 (22:59 WIB)** | Judging results and Bitstarter incubation selection. |

---

## 8. Track 1 Judging Rubric Coverage Matrix

| Judging Criterion | Weight | How Vantage Addresses It (Verified Stack vs Phase 3-4 External Infra) |
| :--- | :---: | :--- |
| **Incentive Mechanism Design** | **30%** | **Verified in `vantage-core`, `subnet/reward.py`, `subnet/asn_verifier.py`, `simulator/yuma_sim.py`:** Fail-closed Hard Gate (`0.0`), 5-factor formula, `1.0x`/`0.25x` multipliers with automated datacenter ASN/CIDR override, `/24` Sybil `1/k` decay regardless of `dom_hash`, equivocation `0.0`, cross-`/24` consensus, `0.30` WAF credit, `800ms` latency floor, canary EMA reset, `u16` quantization, and Yuma CRv3 simulation. **Phase 3/4:** Live CRv3 on Testnet + live external egress witness deployment. |
| **Technical Execution** | **25%** | **Option A Hybrid Runtime & 6-Job Zero-Skip CI:** Native Rust `vantage` binary (`vantage-core`, `vantage-services`, `vantage-cli` with `tokio`, `axum`, `reqwest`+`rustls`, `rusqlite` WAL `BEGIN IMMEDIATE`, `tiny-keccak`, `subtle`; `45/45` Cargo tests [27 core + 18 services], `5/5` Python-Rust parity tests, `vantage.exe bench` `56.37 us` / `3.57 us` / `206.89 us`) + thin Python `bittensor==11.3.8` CRv3 & Playwright Chromium EIP-6963 bridge (`235` Python tests verified on Windows), fail-closed `CallerGuard` auth, Chrome MV3 extension, Foundry-tested `VantageThreatRegistry.sol`, 3-route Next.js 16 App Router UI (`/`, `/workbench`, `/architecture` + `/api/gateway/[...path]`), and 6-job zero-skip CI (`rust`, `python`, `bittensor-v11`, `browser-prober`, `web`, `foundry`). **Phase 3/4:** Live Testnet NetUID, Docker daemon firewall logs, and 2-3 physical egress hosts. |
| **Market Relevance & Commercial Potential** | **15%** | **Pre-click complement to Blockaid/Blowfish:** Closes the geo-cloaked drainer blind spot before wallet connection via sub-ms local/in-process `/v1/check` & `/v1/rpc` firewalling, `GET /v1/feed`, and Chrome MV3 extension. |
| **Suitability for Bittensor** | **10%** | Geo-vantage threat hunting fundamentally requires decentralized residential ASN diversity and cryptographic multi-party corroboration; centralized scanners and proxy pools are trivially fingerprinted and blacklisted. |
| **Scalability & Economic Sustainability** | **10%** | Reconciled Model A unit economics (`docs/economics.md`, `/v1/economics`, `live_billing_enabled: false`): `$0.35-$0.65` COGS vs `$2.50-$4.00` revenue per 1k scans (`80%-85%` gross margin), `$2,250 MRR` / `750,000` scans BEP (`$11,250` under alternative Model B), `$3,200` conservative MRR buffer, plus residential vs datacenter dTAO ROI math. |
| **Go-To-Market Strategy** | **10%** | Two-sided GTM (`docs/gtm-pitch.md`): zero-GPU residential miner kit + APAC/LATAM/EU scarcity rewards, security-lab validators, free `GET /v1/feed` + MV3 wedge -> wallet/RPC design partners -> paid SLA API tiers, and Testnet -> Bitstarter / Mainnet path. |
