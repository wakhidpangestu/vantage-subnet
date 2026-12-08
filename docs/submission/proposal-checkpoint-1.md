> **Status Header (Synced to `main`):** Live Bittensor Finney Testnet **NetUID 682** (`Vantage`, 6 UIDs / 4 coldkeys / 6 hotkeys, 2 validators with `validator_permit=true` and dual-validator CRv3 commits), **Subtensor EVM Testnet Chain 945** (`0x44B01f2A29Ad7a0c7396686bBD56aB25c3346C42`), **`443`-test 6/6 CI matrix** (`0.0%` live Top-20 DeFi FPR + `20/20` wild drainer recall), and **`2/4` Phase 3 external gates verified** (Docker UID `10001` sandbox + NetUID `682` CRv3; `2/4` pending external VPS deployment for Gate 3 physical egress hosts and Gate 4 public HTTPS URL). Synced 100% with [docs/submission/Vantage_Checkpoint_1_Proposal.pdf](Vantage_Checkpoint_1_Proposal.pdf) and [docs/submission/submission-answers.md](submission-answers.md); see [docs/submission/proposal-checkpoint-2.md](proposal-checkpoint-2.md) for the Checkpoint #2 Working Prototype dossier.

# Vantage - Checkpoint #1 Project Proposal (Track 1: Build a Subnet)

**Hackathon:** 2026 Bittensor Global Hackathon (Nov 27, 2026 00:00 UTC+8 - Jan 12, 2027 23:59 UTC+8 | Nov 26 23:00 - Jan 12 22:59 WIB)  
**Checkpoint #1 Typeform Cutoff:** **Dec 9, 2026 12:30 UTC (19:30 WIB / 20:30 UTC+8)** per official Typeform reminder (HackQuest portal window: Nov 30 - Dec 9, 2026 23:59 UTC+8 / 22:59 WIB)  
**Official Typeform URL:** `https://xsxo494365r.typeform.com/to/xCL8Loac`  
**Selected Track:** Track 1 - Build a Subnet ($11,000 Prize Pool: $7,000 1st + Bitstarter Incubation Slot, $2,000 2nd, $1,000 3rd, 10x $100 Community)  
**Repository:** `https://github.com/wakhidpangestu/vantage-subnet`

> **Hook:** Vantage is a Bittensor Track 1 subnet pairing decentralized residential geo-vantage consensus with a single-binary Rust pre-click firewall to stop geo-cloaked Web3 wallet drainers before a signing prompt ever appears.
>
> **Typeform Structure & Dossier Scope:** The Checkpoint #1 Typeform (`xCL8Loac`) asks 7 questions: `Q1. Your Name`, `Q2. Project Name`, `Q3. Your Telegram Account`, `Q4. Your E-mail Address`, `Q5. Project Description`, `Q6. Selected Track`, and `Q7. Doc Link (proposed solution, technical architecture, Bittensor integration plan, and initial roadmap)`. This document (synced Markdown mirror of `https://github.com/wakhidpangestu/vantage-subnet/blob/main/docs/submission/Vantage_Checkpoint_1_Proposal.pdf`) serves as the **Question 7 Doc Link** dossier, organized sequentially in Sections `01` through `07` while clearly separating verified `main` receipts (`NetUID 682`, Subtensor EVM Chain 945, Docker UID `10001` sandbox, `443`-test 6/6 CI) from the two remaining Phase 3/4 external VPS gates.

---

## Typeform Q1-Q6 Quick Reference

| Typeform Question | Field Label | Ready-to-Paste Value |
| :--- | :--- | :--- |
| **Q1** | Your Name | `Wakhid Pangestu` |
| **Q2** | Project Name | `Vantage` |
| **Q3** | Your Telegram Account | `[FILL: @your_telegram]` |
| **Q4** | Your E-mail Address | `wakhidpangestu1@gmail.com` |
| **Q5** | Project Description | See Section `01` (`288 / 300` char short version or full summary) |
| **Q6** | Selected Track | `Track 1: Build a Subnet` |
| **Q7** | Doc Link | `https://github.com/wakhidpangestu/vantage-subnet/blob/main/docs/submission/Vantage_Checkpoint_1_Proposal.pdf` (Sections `01-07` below; synced Markdown mirror `docs/submission/proposal-checkpoint-1.md`) |

---

## 01. Executive Summary & The Pre-Click Blind Spot

### Short Summary (288 / 300 chars - for character-capped forms)

`Vantage is a Bittensor Track 1 subnet catching geo-cloaked Web3 drainers missed by US scanners. A single-binary Rust runtime powers sub-ms /v1/check & /v1/rpc pre-click firewalling, backed by thin Python Bittensor v11 CRv3 consensus, Hard Gate /24 rewards, and isolated Playwright probes.`

### Full Executive Description

**Vantage** is a Bittensor Track 1 subnet pairing decentralized residential geo-vantage consensus with a single-binary Rust pre-click firewall to stop geo-cloaked Web3 wallet drainers before a signing prompt ever appears. Modern Web3 phishing kits and wallet drainers use geo-fencing, datacenter ASN blacklists (AWS, GCP, Azure, OVH, Hetzner), and browser/wallet fingerprinting to serve benign landing pages to centralized US datacenter scanners while delivering active drainer payloads (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `Seaport`, `UniversalRouter`, `increaseAllowance`, `multicall`, `eth_sendTransaction`, `eth_signTypedData_v4`, `eth_sign`, Solana `signAllTransactions`) to residential users in APAC, LATAM, and EU.

Transaction simulators such as Blockaid and Blowfish inspect calldata only *after* a victim visits a malicious domain, connects a wallet, and triggers a signing prompt. Vantage closes the **pre-click blind spot** using the **right runtime for each boundary**:
1. **Hybrid Rust-First Runtime & Sub-ms Firewall:** Single-binary `vantage` cluster executes sub-millisecond local/in-process `/v1/check` and `/v1/rpc` pre-click blocking (paired with Chrome MV3 guard & EIP-1193 `-32000` rejection), backed by thin Python Bittensor v11 (`11.3.8`) & isolated Playwright (`1.65.3`) Chromium bridge verified via `443` automated tests (`97` Rust Cargo [41 core + 55 services + 1 cli], `311` unique Pytest [300 Python job + `11` Rust-Python parity], `31` Foundry [30 unit/fuzz + 1 invariant], `4` Web) across a 6-job GitHub Actions CI matrix (0 skipped enforced on `rust`/parity, `bittensor-v11` [`36`], `browser-prober` [`17`], and `foundry` [`31`]), plus `0.0%` (`0/20`) live Top-20 DeFi FPR (`240.40 ms` p50 / `2,609.96 ms` p95) and `20/20` held-out wild drainer recall (`F1 = 1.0`).
2. **Adversarial Yuma CRv3 Incentive Math (30% Rubric Core):** Enforces a fail-closed Hard Gate (`0.0`), automated cloud ASN/CIDR downgrade (`1.0x` residential/mobile vs `0.25x` datacenter via `asn_verifier`), prefix-level `/24` Sybil `1/k` decay regardless of `dom_hash`, equivocation rejection (`0.0`), `800ms` latency floor, normalized `u16` weights (`sum == 65535`), and Commit-Reveal v3 (`CRv3`) weight-copying resistance, live on **Finney Testnet `NetUID 682`** (`6` UIDs / `4` coldkeys / `6` hotkeys, `2` validators with `validator_permit=true`) and **Subtensor EVM Chain 945** (`0x44B01f2A29Ad7a0c7396686bBD56aB25c3346C42`).
3. **Pre-Click Commercial Wedge with Honest Phase 3 Gate Scope:** Complements Blockaid/Blowfish with reconciled Model A economics (`$0.35-$0.65` COGS per 1k scans, `80%-85%` gross margin, `$1,800/mo` itemized fixed ops, `$2,250 MRR` BEP, `$3,200` `operating_buffer_mrr_usd`, `live_billing_enabled: false`, `$55-$85` 6-week hackathon burn). Phase 3 external readiness stands honestly at **`2/4` verified** (Gate 1 live Docker UID `10001` sandbox + Gate 2 live `NetUID 682` dual-validator CRv3) and **`2/4` pending external** (Gate 3: 2-3 physical regional egress hosts; Gate 4: public HTTPS dashboard/gateway URL).

---

## 02. Proposed Solution, Bittensor Fit & Adversarial Incentive Mechanism (30% Rubric Core)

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

## 03. Technical Architecture (Option A Hybrid Rust-First Runtime & Upgraded Stack)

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
  |    & EIP-1193 per-session zero-key sentinel (e.g. 0xf729...C24B), |
  |    Solana stub, page.route + deploy/sandbox-entrypoint.sh UID 10001|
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
1. **Hot Path in Native Rust (`rust/crates/vantage-core`, `vantage-services`, `vantage-cli`):** Single-binary `vantage cluster` orchestrator (`vantage` / `vantage.exe`, paired with `pnpm --dir web dev` for the Next.js UI) running `tokio 1.54.1` + `axum 0.8.9` (`tower-http 0.7.1`) for sub-millisecond local/in-process `/v1/check` and `/v1/rpc` wallet firewalling (GitHub Actions Ubuntu Linux CI release `vantage bench`, 2,000 iters, commit `3069bbb` / run `47533770650`: **`30.68 us`** / `32,592.25 ops/s` `drainer_analyze_html`, **`2.37 us`** / `421,775.42 ops/s` `registry_compute_report_id`, **`95.86 us`** / `10,431.64 ops/s` `reward_yuma_consensus_4epoch`; local Windows release baseline `51.58 us` / `3.65 us` / `204.85 us`), anti-SSRF `reqwest 0.12.28`+`rustls` DNS-pinned HTTP probing, `subtle 2.6.1` constant-time HMAC verification, `rusqlite 0.43.0` (`bundled`) WAL `BEGIN IMMEDIATE` persistence, `tiny-keccak 2.0.2` Keccak-256 parity, `scraper 0.29.0` + `regex 1.13.2` drainer parsing, `idna 1.1.0`, `clap 4.6.10`, ASN/CIDR enforcement, and Hard Gate + `/24` Sybil scoring.
2. **Chain & Browser Edge in Thin Python (`subnet/`, `deploy/`):** Preserves first-party SDK fidelity for `bittensor==11.3.8` (`bt.ServeAxon`, `bt.metagraph.fetch`, `bt.set_weights`, sr25519 `CallerGuard`, Commit-Reveal v3 via `bittensor-drand`), `fastapi 0.165.2`, `httpx 0.29.0`, `pydantic 2.14.4`, `uvicorn 0.55.0`, `idna 3.21`, `opentelemetry-api 1.46.1`, `pytest 9.2.0`, `subnet/asn_verifier.py` overrides, and isolated `playwright 1.65.3` Chromium EIP-6963 / EIP-1193 sandboxing (randomized per-session zero-key sentinel such as `0xf729269Db8F6A2D16C954E07F574C7C04c2cC24B` + Solana stub, `page.route` SSRF/method blocking, IPv4+IPv6 `deploy/sandbox-entrypoint.sh` firewall dropping to UID `10001`).
3. **Consumer Wedge, Registry & 6-Job CI Pipeline (`extension/`, `contracts/`, `web/`, `.github/workflows/ci.yml`):** Chrome MV3 extension wired to `/v1/check` and `/v1/rpc` (`-32000` blocker), Foundry-tested `VantageThreatRegistry.sol` (`31/31`, deployed on Subtensor EVM Testnet Chain ID 945 at `0x44B01f2A29Ad7a0c7396686bBD56aB25c3346C42`), 4-route `Next.js 16.5.0` / `React 19.3.1` / `Tailwind CSS 4.3.5` / `Framer Motion 15.0.1` / `TypeScript 6.0.3` App Router UI (`/`, `/workbench`, `/architecture`, `/docs`) backed by `/api/gateway/[...path]`, `scripts/servers/egress_witness_server.py`, `scripts/ops/testnet_ops.py`, and the **6-job GitHub Actions CI matrix (`443` total automated tests)**: `rust` (`97` Cargo + `11` parity, 0 skipped enforced + clippy + fmt + release bench), `python` (`300` Python job tests + `11` parity = `311` unique Python + `73`-case DeFi/drainer benchmark [`FPR = 0.0`, `Recall = 1.0`, `F1 = 1.0`] + `30`-case held-out wild drainer corpus [`20/20` wild recall, `0/10` benign FP, `F1 = 1.0`, live Top-20 DeFi `240.40 ms` p50 / `2,609.96 ms` p95, `0.0%` (`0/20`) live DeFi FPR]), `bittensor-v11` (`36` passed, 0 skipped enforced), `browser-prober` (`17` passed incl. `BrowserPool` & live Chromium MV3 E2E, 0 skipped enforced), `foundry` (`31` passed [30 unit/fuzz + 1 invariant], 0 skipped), and `web` (`4/4` tests, `pnpm --frozen-lockfile`, `tsc --noEmit`, `next build`).

### Honest Phase 3 External Gate Status (`2/4` Verified, `2/4` Pending External)
1. **Gate 1 - Live Docker Daemon Sandbox Runtime (`VERIFIED`, `artifacts/phase3/docker_sandbox_proof.json`):** Docker Engine `29.9.2` (`deploy/docker-compose.browser-sandbox.yml` + `deploy/sandbox-entrypoint.sh`), non-root `UID 10001`, `18` `iptables` + `16` `ip6tables` `OUTPUT` lines (`firewall_check.ok: true`), blocked metadata/RFC1918 egress (`169.254.169.254:80`, `10.0.0.1:80`, `192.168.1.1:80`), and Playwright Profile B EIP-6963 sentinel (`0xf729269Db8F6A2D16C954E07F574C7C04c2cC24B`, `stealth_globals_hidden: true`, `no_real_keys: true`).
2. **Gate 2 - Funded Public Bittensor Testnet (`tTAO`) NetUID 682 + Dual-Validator CRv3 (`VERIFIED`, `artifacts/phase3/testnet_proof.json`):** `NetUID 682` (`Vantage`) on `wss://test.finney.opentensor.ai:443` (`block 8616539`, registration `8606585-0006`, identity `8606593-0005`, CRv3 + Yuma3 start `8606594-0007`, `6` UIDs across `4` coldkeys / `6` hotkeys, `2` validators with `validator_permit=true`: Validator #1 `UID 0` committed `8616375-0006` for reveal round `34646471`, Validator #2 `UID 1` staked `0.4 tTAO` [`8616238-0006`] and revealed on-chain `8616333-0008` at round `34645029`, adversary `UID 5 = 0.0`) + Subtensor EVM Testnet Chain 945 `VantageThreatRegistry.sol` (`0x44B01f2A29Ad7a0c7396686bBD56aB25c3346C42`, `artifacts/phase3/evm_registry_proof.json`).
3. **Gate 3 - 2-3 Physically Separate Regional Egress Hosts (`PENDING_EXTERNAL`):** Local clusters run against `scripts/servers/canary_server.py`. Deploying 2-3 physically separate regional VPS hosts running `scripts/servers/egress_witness_server.py` (`egress_verified = true`, `multi_region_independent = true`) via `deploy/vps/bootstrap-ubuntu.sh` remains pending external VPS provisioning.
4. **Gate 4 - Public Web Dashboard & Gateway URL (`PENDING_EXTERNAL`):** Deploying `web/` + gateway over public HTTPS (`scripts/ops/checkpoint2_readiness.py --dashboard-url https://...`) remains pending external hosting provisioning.

---

## 04. Bittensor v11.3.8 Integration & Live NetUID 682 + Subtensor EVM Receipts

Vantage preserves first-party **Bittensor v11 (`bittensor>=11.3.8,<12.0.0`, tested on `11.3.8`)** SDK fidelity in its thin Python bridge paired with the Rust-first hot path:
1. **Protocol & Cryptography (`subnet/protocol.py`, `subnet/auth.py`):** `VantageProbeSynapse` binds challenge parameters and response commitments signed via `bt.sp_core.Keypair` sr25519 (`allow_hmac=False` in Bittensor mode).
2. **Axon Announcement & Metagraph Discovery (`subnet/miner.py`, `subnet/validator.py`):** Miners serve `/health`, `/probe`, `/VantageProbeSynapse` and register via `bt.ServeAxon` (loopback/TEST-NET IPs fail closed); validators discover UIDs via `bt.metagraph.fetch` and prune deregistered UIDs.
3. **Epoch Scoring, Quantization & CRv3 (`vantage-core`, `subnet/reward.py`, `simulator/yuma_sim.py`, `scripts/ops/testnet_ops.py`):** Applies Hard Gate, ASN overrides, `/24` Sybil decay, equivocation rejection, EMA, `u16` quantization, and Commit-Reveal v3 (`CRv3` / `bittensor-drand`) hyperparameters via `scripts/ops/testnet_ops.py configure-crv3`.
4. **Live NetUID 682 & Subtensor EVM Chain 945 Receipts + Phase 3/4 Schedule:**
   - **Verified Live Today (Gate 2):** Finney Testnet `NetUID 682` (`Vantage`, `block 8616539`, `6` UIDs / `4` coldkeys / `6` hotkeys, `2` validators with `validator_permit=true`; Validator #1 `UID 0` CRv3 commit `8616375-0006` reveal round `34646471`, Validator #2 `UID 1` CRv3 revealed `8616333-0008` round `34645029`, adversary `UID 5 = 0.0`) + Subtensor EVM Testnet Chain ID `945` (`0x44B01f2A29Ad7a0c7396686bBD56aB25c3346C42`, deploy block `8616296`, `anchorReport` block `8616299`).
   - **Remaining Phase 3 (`Dec 7 - Dec 18, 2026`):** Provision 2-3 physical regional egress hosts (`egress_witness_server.py`) and public HTTPS dashboard/gateway URL (`Gate 3` & `Gate 4`).
   - **Dec 13 - Dec 22, 2026 (Checkpoint #2):** Submit Working Prototype (`docs/submission/proposal-checkpoint-2.md`) with live Testnet NetUID 682, multi-region probes, and public dashboard.
   - **Jan 4 - Jan 11, 2027 (Phase 4):** Run 72-hour Testnet burn-in, verify multi-validator Yuma weight convergence, and package final submission.

---

## 05. Initial Roadmap & Official UTC+8 / WIB Schedule (Nov 27, 2026 - Jan 16, 2027)

All deadlines follow the official hackathon schedule in **UTC+8** (with **WIB / UTC+7** equivalent: `00:00 UTC+8 = 23:00 WIB prev day`, `23:59 UTC+8 = 22:59 WIB`), plus the official Typeform reminder cutoff for Checkpoint #1 (`Dec 9, 2026 12:30 UTC = 19:30 WIB / 20:30 UTC+8`).

| Phase | Official Dates (UTC+8) | Concrete Milestones & Deliverables |
| :--- | :--- | :--- |
| **Phase 1: Registration** | Nov 27, 2026 00:00 - Nov 27, 2026 23:59 | Registered for Track 1 (Build a Subnet); locked problem scope on geo-cloaked Web3 drainers. |
| **Phase 2: Ideation & Foundation** | Nov 30, 2026 00:00 - Dec 4, 2026 23:59 | **Completed:** Shipped Bittensor v11 protocol, ASN verifier, Playwright EIP-6963 sandbox, Yuma CRv3 simulator, MV3 guard, Solidity registry, Next.js 16 UI, and Option A Rust-first hybrid runtime (`vantage`). |
| **Checkpoint #1: Project Proposal** | Nov 30 - **Dec 9, 2026 12:30 UTC (19:30 WIB / 20:30 UTC+8 Typeform; 23:59 UTC+8 portal)** | Submit Checkpoint #1 Proposal (`xCL8Loac`), lock Option A hybrid runtime, incentive spec, Model A economics (`$2,250 MRR` BEP), and GTM strategy, backed by live NetUID 682 & Subtensor EVM receipts. |
| **Phase 3: Core Building Sprint** | Dec 7, 2026 00:00 - Dec 18, 2026 23:59 | **2/4 Verified (Gate 1 Docker UID `10001` + Gate 2 NetUID `682` CRv3 + EVM Chain 945); 2/4 Pending External:** deploy 2-3 physical regional egress hosts (`egress_witness_server.py`) and public HTTPS dashboard/gateway URL. |
| **Checkpoint #2: Working Prototype** | Dec 13 - **Dec 22, 2026 23:59 UTC+8 (22:59 WIB)** | Submit Working Prototype (`tUCKuQgw`) with live Testnet NetUID, physical multi-region `egress_verified` cloaking diff, and live inspector UI. |
| **Holiday Break** | Dec 23, 2026 - Jan 3, 2027 | Passive Testnet uptime monitoring, canary corpus expansion, and stability observation. |
| **Phase 4: Testing, Iteration & Finalization** | Jan 4 - Jan 11, 2027 | 72-hour Testnet burn-in, multi-validator Yuma CRv3 audit, clean-clone verification, 2-3 minute Demo & Pitch video, and hard code freeze. |
| **Final Submission** | Jan 10 - **Jan 12, 2027 23:59 UTC+8 (22:59 WIB)** | Submit final Track 1 package (Project Overview, GitHub Repo, Working Prototype, Demo Video, Live Testnet NetUID + `set_weights` proof, Short Pitch). |
| **Reward Announcement** | **Jan 16, 2027 UTC+8 (22:59 WIB)** | Judging results and Bitstarter incubation selection. |

---

## 06. Reconciled Model A Unit Economics, Break-Even P&L & Hackathon MVP Budget (`live_billing_enabled: false`)

> **Scope Honesty Notice:** `api/pricing.py` and `vantage-services` (`GET /v1/economics`) expose reconciled Model A commercial tier, unit-economics, and net-surplus split telemetry (`live_billing_enabled: false`). Today, the gateway runs local SQLite WAL credit metering (`1,000` default credits, `demo_metering_not_billing`, `60 req/min`); Stripe, x402, and on-chain splits are roadmap-only.

- **Tier List Rate vs. Blended Revenue (`$2.50 - $4.00/1k`, `$3.00` Baseline):** `Open Feed` (`$0/mo`, `1,000` demo credits, active MVP), `Builder` (`$199/mo`, `100,000` quota = `$1.99/1k` at 100% utilization; roadmap), `Growth` (`$999/mo`, `1,000,000` quota = `$1.00/1k` at 100% utilization; roadmap), `Enterprise` (`$3,500+/mo`, custom volume; roadmap), and `PAYG Verification Batches` (`$0.0025 - $0.005`/batch = `$2.50 - $5.00/1k`; roadmap). Because B2B security API buyers subscribe for peak SLA capacity and typically execute `30% - 40%` of subscribed quota (e.g., `2.1M` committed quota at `35.7%` utilization = `750,000` executed scans for `$2,250 MRR` = exact `$3.00/1k`), blended realized revenue models at **`$2.50 - $4.00/1k`** (`$3.00` baseline).
- **Bottom-Up Variable COGS (`$0.35 - $0.65/1k`, `$0.60` Baseline):** Fresh 5-region probe batch `~$2.00 - $2.50/1k` vs cached SQLite WAL hit (`600s` global domain cooldown) `~$0.02/1k`. At `75% - 85%` cache hit rate: `85%` hit = `$0.35/1k` (`88.3%` GM); `75%` hit = `$0.60/1k` (**exact `80.0%` baseline GM** at `$3.00/1k`).
- **Itemized Fixed Mainnet Ops (`$1,800/mo`):** HA API Gateway + Replicated WAL (`$450/mo`) + Validator Baseline Nodes & Egress Witness Endpoints (`$600/mo`) + Telemetry/Monitoring/WAF (`$300/mo`) + Canary Corpus & On-Call Ops (`$450/mo`) = **`$1,800/mo`**.
- **Model A Break-Even (`$2,250 MRR` / `750,000` scans/mo at `$3.00/1k`):** e.g., `2 Growth [$1,998] + 1 Builder [$199] + $53 PAYG = $2,250 MRR` (note `2 Growth + 2 Builder = $2,396 MRR` already exceeds BEP by `$146/mo`). P&L: `$2,250` rev - `$450` COGS = `$1,800` gross profit - `$1,800` fixed ops = `$0` net surplus.
- **Model A Operating Buffer (`model_a.operating_buffer_mrr_usd = $3,200 MRR`):** `~1.07M` scans/mo at `$3.00/1k` (`1,100,000` `operating_buffer_scans_mo` in `GET /v1/economics`): `$3,200` rev - `$640` COGS = `$2,560` gross profit - `$1,800` fixed ops = **`$760/mo` net surplus**, split `50/30/20` into `$380` dTAO Alpha Buyback/Lock, `$228` Active Pool Bonus, and `$152` Protocol Treasury. (Alternative Model B gross-margin split before fixed ops requires `$1,800 / 0.16 = $11,250 MRR` / `3,750,000` scans/mo.)
- **6-Week (`1.5`-Month) Hackathon MVP Burn (`$55 - $85`):** 1x US-DC Validator/Gateway (`$18-$24/mo` x `1.5` = `$27.00-$36.00`) + 3x Regional Egress Hosts (`$15-$25/mo` x `1.5` = `$22.50-$37.50`) + Domain/Cloudflare SSL (`$3.00-$12.00`, `tTAO` faucet `$0`) = `$52.50 - $85.50`, rounded to **`$55 - $85`** (`hackathon_mvp_burn_usd_range: [55, 85]`).

---

## 07. Track 1 Judging Rubric Coverage Matrix (`30/25/15/10/10/10`)

| Judging Criterion | Weight | How Vantage Addresses It (Verified Stack vs Phase 3-4 External Infra) |
| :--- | :---: | :--- |
| **Incentive Mechanism Design** | **30%** | **Verified in `vantage-core`, `subnet/reward.py`, `subnet/asn_verifier.py`, `simulator/yuma_sim.py`:** Fail-closed Hard Gate (`0.0`), 5-factor formula, `1.0x`/`0.25x` multipliers with automated datacenter ASN/CIDR override, `/24` Sybil `1/k` decay regardless of `dom_hash`, equivocation `0.0`, cross-`/24` consensus, `0.30` WAF credit, `800ms` latency floor, canary EMA reset, `u16` quantization (`sum == 65535`), and Yuma CRv3 simulation. **Phase 3/4:** Live CRv3 on Testnet + live external egress witness deployment. |
| **Technical Execution** | **25%** | **Option A Hybrid Runtime & `443`-Test 6-Job CI:** Native Rust `vantage` binary (`vantage-core`, `vantage-services`, `vantage-cli` with `tokio 1.54.1`, `axum 0.8.9`, `reqwest 0.12.28`+`rustls`, `rusqlite 0.43.0` WAL `BEGIN IMMEDIATE`, `tiny-keccak 2.0.2`, `subtle 2.6.1`; `97/97` Cargo tests [41 core + 55 services + 1 cli], `11/11` Python-Rust parity tests, Linux CI `vantage bench` `30.68 us` / `2.37 us` / `95.86 us`) + thin Python `bittensor==11.3.8` CRv3 & `playwright 1.65.3` Chromium EIP-6963 bridge (`311` unique Pytest tests [300 Python job + 11 parity], `0.0%` [`0/20`] live Top-20 DeFi FPR + `20/20` wild drainer recall), fail-closed `CallerGuard` auth, Chrome MV3 extension, Foundry-tested `VantageThreatRegistry.sol` (`31/31`, deployed on Subtensor EVM Testnet Chain 945 `0x44B01f2A29Ad7a0c7396686bBD56aB25c3346C42`), 4-route `Next.js 16.5.0` App Router UI (`/`, `/workbench`, `/architecture`, `/docs` + `/api/gateway/[...path]`, `4/4` web tests), and 6-job CI matrix (0 skipped enforced on `rust`/parity, `bittensor-v11` [`36`], `browser-prober` [`17`], and `foundry` [`31`]). **Phase 3 (`2/4` Verified, `2/4` Pending External):** Live Testnet `NetUID 682` (`block 8616539`, `6` UIDs / `4` coldkeys / `6` hotkeys, `2` validators with `validator_permit=true`) and Docker UID `10001` sandbox verified; 2-3 physical egress hosts and public HTTPS dashboard remain `PENDING_EXTERNAL`. |
| **Market Relevance & Commercial Potential** | **15%** | **Pre-click complement to Blockaid/Blowfish:** Closes the geo-cloaked drainer blind spot before wallet connection via sub-ms local/in-process `/v1/check` & `/v1/rpc` firewalling, `GET /v1/feed`, and Chrome MV3 extension. |
| **Suitability for Bittensor** | **10%** | Geo-vantage threat hunting fundamentally requires decentralized residential ASN diversity and cryptographic multi-party corroboration; centralized scanners and proxy pools are trivially fingerprinted and blacklisted. |
| **Scalability & Economic Sustainability** | **10%** | Reconciled Model A unit economics (`docs/economics.md`, `/v1/economics`, `live_billing_enabled: false`): `$0.35-$0.65` COGS vs `$2.50-$4.00` revenue per 1k scans (`80%-85%` gross margin), `$1,800/mo` itemized fixed ops, `$2,250 MRR` / `750,000` scans BEP (`$11,250` under alternative Model B), `$3,200` `operating_buffer_mrr_usd` (`$760/mo` surplus), `$55-$85` hackathon burn, plus residential vs datacenter dTAO ROI math. |
| **Go-To-Market Strategy** | **10%** | Two-sided GTM (`docs/submission/gtm-pitch.md`): zero-GPU residential miner kit + APAC/LATAM/EU scarcity rewards, security-lab validators, free `GET /v1/feed` + MV3 wedge -> wallet/RPC design partners -> paid SLA API tiers, and Testnet -> Bitstarter / Mainnet path. |
