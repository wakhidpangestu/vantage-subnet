# Vantage - Track 1 & Bitstarter Pitch Deck (10 Slides)

**Project:** Vantage (`wakhidpangestu/vantage-subnet`)  
**Track:** Track 1 - Build a Subnet ($11,000 Pool + Bitstarter Incubation Slot)  
**Tagline:** *"See what scanners miss. Stop geo-cloaked drainers."*

---

## Slide 1: Title & Thesis
- **Hook:** Vantage is a Bittensor Track 1 subnet pairing decentralized residential geo-vantage consensus with a single-binary Rust pre-click firewall to stop geo-cloaked Web3 wallet drainers before a signing prompt ever appears.
- **Proof 1 - Hybrid Rust-First Runtime & Sub-ms Firewall:** Single-binary `vantage` cluster executes sub-millisecond local/in-process `/v1/check` and `/v1/rpc` pre-click blocking (paired with upgraded multi-wallet EVM + Solana Chrome MV3 guard & 1:1 Rust/Python/Web EVM + Solana `-32000` rejection), backed by thin Python Bittensor v11 (`11.3.7` / `11.3.8`), authenticated CGNAT outbound pull relay, and opt-in Tier-2 pooled Playwright (`1.65.3`) `BrowserPool` (`-53.5%` peak RSS, `2.38x` throughput) verified via `443` automated tests (`97` Rust Cargo [41 core + 55 services + 1 cli], `311` unique Pytest [`300` in `python` job + `11` Rust-Python parity], `31` Foundry [30 unit/fuzz + 1 invariant], `4` Web) plus the `73`-case DeFi/drainer synthetic benchmark (`FPR = 0.0`, `Recall = 1.0`, `F1 = 1.0`) and `30`-case held-out wild drainer corpus (`20/20` recall, `0/10` benign FP, `F1 = 1.0`, live Top-20 DeFi `240.40 ms` p50 / `2,609.96 ms` p95 parse across `110` external JS, **`0/20` (`0.0%`) live DeFi FPR**) across a 6-job CI matrix (0 skipped enforced on `rust`/parity, `bittensor-v11` [`36`], `browser-prober` [`17` incl. live Chromium MV3 E2E], and `foundry`).
- **Proof 2 - Adversarial Yuma CRv3 Incentive Math (30% Rubric Core):** Enforces a fail-closed Hard Gate (`0.0`), automated cloud ASN/CIDR downgrade (`1.0x` residential/mobile vs `0.25x` datacenter via `asn_verifier`), prefix-level `/24` Sybil `1/k` decay regardless of `dom_hash`, equivocation rejection (`0.0`), `800ms` latency floor, normalized `u16` weights, and Commit-Reveal v3 (`CRv3`) weight-copying resistance.
- **Proof 3 - Pre-Click Commercial Wedge with Live Testnet, EVM & Sandbox Proofs (`2/4` External Gates Verified):** Complements Blockaid/Blowfish with reconciled Model A economics (`$0.35-$0.65` COGS per 1k scans, `80%-85%` gross margin, `$2,250 MRR` BEP, `live_billing_enabled: false`). Gate 1 (live Docker UID `10001` `iptables`/`ip6tables` + Playwright EIP-6963 sandbox proof) and Gate 2 (Bittensor Finney Testnet `NetUID 682`, `neuron_count: 6` across `4` coldkeys / `6` hotkeys, dual-validator CRv3 commits `8616375-0006` & `8616333-0008`, plus live Subtensor EVM Testnet `VantageThreatRegistry` `0x44B01f2A29Ad7a0c7396686bBD56aB25c3346C42`) are `VERIFIED`; Gate 3 (2-3 physical regional egress hosts) and Gate 4 (public HTTPS dashboard URL) remain `PENDING_EXTERNAL`.

---

## Slide 2: The Problem - Geo-Cloaked Drainers Beat Centralized Scanners
- Modern Drainer-as-a-Service kits inspect **GeoIP, ASN, and browser/wallet fingerprints** before serving payloads.
- **What US Datacenter Scanners See:** Clean protocol docs, art galleries, or harmless 200/404 decoys.
- **What Residential Users in APAC, LATAM & EU See:** Active `Permit2`, `Seaport`, `UniversalRouter`, `setApprovalForAll`, blind `eth_sign`, and Solana `signAllTransactions` drainers.
- **Why Post-Connect Simulators Aren't Enough:** Tools like Blockaid and Blowfish run *after* the user lands on the site and triggers a signing prompt. Centralized proxy pools are rapidly fingerprinted and blacklisted.

---

## Slide 3: The Solution - Right Runtime for Each Boundary
- **Layer 1: Async Bittensor v11 CRv3 Discovery Subnet (Thin Python + Playwright):**
  - Preserves first-party SDK fidelity for `bittensor==11.3.8` (`bt.ServeAxon`, `bt.metagraph.fetch`, `bt.set_weights`, sr25519 `CallerGuard`, Commit-Reveal v3 via `bittensor-drand`) and isolated Playwright Chromium EIP-6963 sandboxing.
  - Async multi-region discovery runs in 5 to 12 seconds off the user click path, comparing a US-DC baseline against regional DOM and runtime RPC witnesses.
- **Layer 2: Sub-ms Rust Pre-Click Wallet Firewall (`vantage` Binary):**
  - Native Rust (`tokio 1.54.1`, `axum 0.8.9`, `reqwest 0.12.28`+`rustls`, `rusqlite 0.43.0` `bundled` WAL `BEGIN IMMEDIATE`, `tiny-keccak 2.0.2`, `subtle 2.6.1`) executes sub-millisecond local/in-process `/v1/check` and `/v1/rpc` firewall inspection (Linux CI release `vantage bench`, 2,000 iters, commit `3069bbb`: `30.68 us` / `32,592.25 ops/s` drainer parse, `2.37 us` / `421,775.42 ops/s` Keccak report ID, `95.86 us` / `10,431.64 ops/s` 4-epoch Yuma).
  - Blocks punycode homographs (`xn--`), cached cloaked origins, `Permit2`, `Seaport`, `uint256.max` approvals, and blind `eth_sign` with JSON-RPC `-32000` via the Chrome MV3 Extension (`extension/`).

---

## Slide 4: Multi-Region Cloaking Verification & Sandbox Security
- **Prose-Safe Static + Dynamic Detection:** `vantage-core` / `drainer_parser.py` + ephemeral Profile B Playwright Chromium (`browser_prober.py`) with a read-only EIP-1193/EIP-6963 sentinel (randomized per-session address) and Solana stub, zero private keys, and `page.route` SSRF/method blocking.
- **Rust + Python Anti-SSRF & Constant-Time Auth:** `reqwest`+`rustls` DNS pre-resolution & IP pinning, manual redirect checks, and `subtle` constant-time HMAC / API-key verification.
- **Container Egress Firewall & Witnesses:** `deploy/sandbox-entrypoint.sh` enforces IPv4 `iptables` + IPv6 `ip6tables` rules (`VANTAGE_REQUIRE_BROWSER_SANDBOX=1` requires `VANTAGE_SANDBOX_ACTIVE=1` + root-owned marker file) before dropping to UID `10001`. `scripts/servers/egress_witness_server.py` separates `canary_beacon_passed` from physical `egress_verified`.

---

## Slide 5: Incentive Design & Yuma CRv3 Anti-Gaming (`30%` Weight)
- **Fail-Closed Hard Gate (`vantage-core` & `subnet/reward.py`):** `0.0` immediately on invalid evidence, failed canary, `geo_score < 0.70`, or bounded latency breach (`5000ms` Tier-1 / `12000ms` Tier-2).
- **5-Factor Formula + Tier Multipliers:** `residential` / `mobile` earn **`1.0x`**; `datacenter` earns **`0.25x`** (automatically overridden via `subnet/asn_verifier.py` on AWS/GCP/Azure/Hetzner/OVH ASNs & CIDRs); unknown tiers fail closed to `0.0`.
- **Sybil & Weight-Copying Defenses:** Prefix-level `/24` Sybil `1/k` decay regardless of `dom_hash`, equivocation rejection (`0.0`), cross-`/24` consensus (`1.0` vs `0.50`), `800ms` latency floor, canary EMA reset (`0.0`), `u16` quantization (`sum == 65535`), and **Commit-Reveal v3 (`CRv3` / `bittensor-drand`)** modeled in `simulator/yuma_sim.py`.

---

## Slide 6: Pre-Click MV3 Extension, RPC Guard & Optional EVM Registry
- **MV3 Extension (`extension/`):** `MAIN` world `inpage.js` wraps EVM (`window.ethereum.providers[]`, EIP-6963, Phantom, Rabby, OKX, Coinbase) + Solana (`window.solana`, `solflare`), `content.js` enforces top-frame isolation (`window === window.top`) & `bridgeSecret` routing to `background.js` calling `/v1/check` and `/v1/rpc` (blocking `Permit2`, `Seaport` `OrderComponents`/`BulkOrder`, `ERC20.transfer` `0xa9059cbb`, `SwapRouter02` `0x5ae401dc`, `uint256.max`), defaulting out of the box to `http://127.0.0.1:8080` with advisory fail-open (`failClosed: false`, amber `"OFF"` badge when gateway unreachable) plus a 1-click Strict Fail-Closed toggle, 8 canonical regions, Gateway Health pill, Guard History, popup-only 5m override, `X-API-Key` HTTPS guard, and `web/public/vantage-guard-mv3.zip` SHA-256 sync check.
- **Deterministic On-Chain Commitment (`contracts/src/VantageThreatRegistry.sol` + `vantage-core` `tiny-keccak`):**
  - Rust `tiny-keccak` and Python `api/registry_bridge.py` match Solidity `anchorReport(domainHash, evidenceHash, cloakingDeltaBps, targetRegion)` for O(1) `isDomainFlagged` consumer checks, deployed live on **Subtensor EVM Testnet (`Chain ID 945`)** at `0x44B01f2A29Ad7a0c7396686bBD56aB25c3346C42` (`anchorReport` block `8616299`, verified via `cast call` & `EvmRegistryClient`).
  - Bittensor Subtensor remains the sole source of truth for miner/validator consensus and weight setting (opt-in PBQC RTT `--require-rtt` and opt-in witness ML-DSA-65 `VANTAGE_WITNESS_PQC_ENABLED=1`).

---

## Slide 7: Reconciled Unit Economics (Model A - Net Operating Surplus)
- **Single-Binary Footprint Meets Async Caching:** Running the hot path (`/v1/check`, `/v1/rpc`, parallel probing, `rusqlite` WAL `BEGIN IMMEDIATE` state, and Hard Gate + `/24` Sybil scoring) inside the compiled single-binary `vantage` runtime eliminates Python GIL gateway overhead and keeps `600s`-cooldown cache amortization lean: **`$0.35 - $0.65` COGS per 1,000 scans** vs **`$2.50 - $4.00`** blended revenue (**`80% - 85%`** gross margin).
- **Model A Break-Even Reconciliation (`/v1/economics`):**
  - Fixed gateway & baseline cluster ops (`$1,800/mo`) and variable COGS are paid first (`live_billing_enabled: false` in Hackathon MVP).
  - **Model A BEP:** **`$2,250 MRR`** (**`750,000` scans/mo** at `$3.00/1k` vs `$11,250 MRR` under alternative Model B if ops relied solely on a 20% treasury slice).
  - **Operating Buffer (`$3,200 MRR`, `operating_buffer_mrr_usd`):** Covers `$1,800/mo` itemized ops + **`$760/mo` net surplus** allocated `50%` Buyback & Lock dTAO Alpha / `30%` Active Pool Bonus / `20%` Treasury. (6-week hackathon MVP burn: `$55 - $85`.)
- **Residential Miner ROI:** Zero-GPU single-binary node (`$5 - $15/mo`) earns `4x` per unit score over VPS (`0.25x`).

---

## Slide 8: Live Telemetry, Single-Binary Launch & Demo Flow
- **Single-Binary `vantage` Launch (`vantage cluster` + `pnpm --dir web dev`):**
  - One command launches the canary server (`:8090`: `/`, `/permit2-kit`, `/seaport-kit`, `/clean`), 5 regional miners (`APAC-ID`, `LATAM-BR`, `APAC-SG` Sybil pair, `EU-DE` `AS24940`), validator loop, gateway `:8080`, and Next.js 16 `:3000`.
- **4-Route Next.js 16 App Router UI (`web/` via `/api/gateway/[...path]`):**
  1. `/`: Tight overview, expanded Hero workbench with dual-series Quorum Activity chart, geometric pillar emblems, plain-English 4-step `How It Works` flow, 3-role guide, and Blockaid/Blowfish/ScamSniffer matrix.
  2. `/workbench` (4-tab live security workspace synced via `?tab=`): Cloaking Diff Inspector, Dotted 3D Signal Globe + Telemetry + Threat Feed, Yuma CRv3 Simulator (`u16_sum == 65535`), and Pre-Click RPC Guard + CircuitFlash radar (`-32000` blocking demo).
  3. `/architecture`: Interactive 5-stage `PipelineGraph`, Option A stack, wrapped 4-tuple `VantageThreatRegistry.sol`, Model A Unit Economics, live-vs-Phase3 matrix, and 8-question Plain-English & Judge FAQ.
  4. `/docs`: Interactive documentation hub (plus desktop `Install extension` MV3 `.zip` modal).

---

## Slide 9: Go-To-Market & Official Hackathon Roadmap
- **Two-Sided Flywheel:**
  - **Supply:** Zero-GPU Docker/binary miner + `1.0x` residential scarcity rewards across APAC/LATAM/EU.
  - **Demand:** Free `Open Feed` (`GET /v1/feed`, `GET /v1/check`) + MV3 wedge -> 3-5 wallet/RPC design partners -> `Builder` (`$199/mo`), `Growth` (`$999/mo`), `Enterprise` (`$3,500+/mo`) post-Mainnet.
- **Official Schedule (`UTC+8` / `WIB`):**
  - **Checkpoint #1 (Nov 30 - Dec 9, 2026 23:59 UTC+8 / 22:59 WIB):** Proposal (`xCL8Loac`).
  - **Phase 3 (`2/4` Verified):** Gate 1 Docker sandbox (`UID 10001`, `18` `iptables` + `16` `ip6tables` rules, `docker_sandbox_proof.json`) & Gate 2 Finney Testnet `NetUID 682` (`neuron_count: 6`, dual-validator CRv3 `8616375-0006` & `8616333-0008`, `testnet_proof.json`) + Subtensor EVM `VantageThreatRegistry` (`0x44B01f2A29Ad7a0c7396686bBD56aB25c3346C42`, `evm_registry_proof.json`) verified; Gate 3 (2-3 physical egress hosts) & Gate 4 (public HTTPS dashboard) `PENDING_EXTERNAL`.
  - **Checkpoint #2 (Dec 13 - Dec 22, 2026 23:59 UTC+8 / 22:59 WIB):** Working Prototype (`tUCKuQgw`).
  - **Final Submission (Jan 10 - Jan 12, 2027 23:59 UTC+8 / 22:59 WIB):** 72h Testnet burn-in, demo video, final submission (Reward Announcement: **Jan 16, 2027 UTC+8**).

---

## Slide 10: Verification & Bitstarter Ask
- **6-Job CI Matrix (`443` Total Automated Tests):** `.github/workflows/ci.yml` enforces a 6-job CI matrix (0 skipped enforced on dedicated `rust`/parity, `bittensor-v11`, `browser-prober`, and `foundry` jobs): `rust` (`97/97` Cargo tests [41 core + 55 services + 1 cli], Linux CI `vantage bench` `30.68 us` / `2.37 us` / `95.86 us`, and `11/11` parity tests), `python` (`311` unique Pytest collected [`300` in `python` job + `11` parity] + `73`-case DeFi/drainer benchmark [`FPR = 0.0`, `Recall = 1.0`, `F1 = 1.0`] + `30`-case held-out wild drainer corpus [`20/20` recall, `0/10` benign FP, `F1 = 1.0`, live Top-20 DeFi `240.40 ms` p50 / `2,609.96 ms` p95, **`0/20` (`0.0%`) live DeFi FPR**]), `bittensor-v11` (`36` passed), `browser-prober` (`17` passed incl. `BrowserPool` & live Chromium MV3 E2E), `web` (`4/4` `pnpm test`, `tsc --noEmit`, `next build`), and `foundry` (`31/31` [30 unit/fuzz + 1 invariant]).
- **Phase 3 External Gates (`2/4` Verified, `2/4` Remaining `PENDING_EXTERNAL`):**
  1. **Gate 1 (`VERIFIED`):** Live Docker daemon `iptables`/`ip6tables` sandbox logs (`artifacts/phase3/docker_sandbox_proof.json`, `UID 10001`, `18` IPv4 + `16` IPv6 lines, `stealth_globals_hidden: true`).
  2. **Gate 2 (`VERIFIED`):** Funded `tTAO` Finney Testnet `NetUID 682` (`Vantage`, `neuron_count: 6`, `4` coldkeys / `6` hotkeys, dual-validator CRv3 `8616375-0006` [reveal `34646471`] & `8616333-0008` [reveal `34645029`], `artifacts/phase3/testnet_proof.json`) + Subtensor EVM Testnet `VantageThreatRegistry` (`0x44B01f2A29Ad7a0c7396686bBD56aB25c3346C42`, Chain ID `945`, `artifacts/phase3/evm_registry_proof.json`).
  3. **Gate 3 (`PENDING_EXTERNAL`):** 2-3 physically separate regional egress hosts running `scripts/servers/egress_witness_server.py`.
  4. **Gate 4 (`PENDING_EXTERNAL`):** Public HTTPS web dashboard & gateway deployment (`web/` + `vantage`).
- **Bitstarter & Track 1 Ask:** Track 1 1st-place support & Bitstarter incubation to fund Mainnet NetUID registration, onboard 25+ residential miners across APAC/LATAM/EU, and convert 3-5 wallet/RPC design partners onto the pre-click feed.
