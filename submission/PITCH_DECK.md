# Vantage - Track 1 & Bitstarter Pitch Deck (10 Slides)

**Project:** Vantage (`wakhidpangestu/vantage-subnet`)  
**Track:** Track 1 - Build a Subnet ($11,000 Pool + Bitstarter Incubation Slot)  
**Tagline:** *"See what scanners miss. Stop geo-cloaked drainers."*  
**Final Submission Cutoff:** January 19, 2027, 23:59 UTC+8 (22:59 WIB) | **Reward Announcement:** January 23, 2027 UTC+8

---

## Slide 1: Title & Thesis
- **Hook:** Vantage is a Bittensor Track 1 subnet (**Finney NetUID 682**) pairing decentralized residential geo-vantage consensus with a single-binary Rust 3-tier pre-click firewall to stop geo-cloaked Web3 wallet drainers before a signing prompt ever appears.
- **Proof 1 - Hybrid Rust-First 3-Tier Runtime (`854` Unique CI Tests):** Single-binary `vantage` engine (`revm 43`, `LiteSVM 0.18`, `QuickJS 2 MiB`, `tract-onnx`, `vantage-tlsn` MPC-TLS) + thin Python Bittensor v11 CRv3 & Playwright `UID 10001` bridge verified across **6 CI jobs (`854` unique automated tests: `202` Cargo + `513` unique Python [incl. `19` parity, `38` `bittensor-v11`, `18` `browser-prober` zero-skip] + `77/77` Foundry + `62/62` Web)**, `0/20` (`0.0%`) live Top-20 DeFi FPR, `20/20` held-out synthetic kit-pattern recall (`F1 = 1.0`), `13.0%` of `685` real listed phishing pages with `0` of `334` popular sites wrongly flagged ([test](../docs/real-world-evidence.md#5-how-many-real-phishing-pages-the-page-detector-recognises)), and offline `make prove-mechanism` (`16/16` attacks neutralized, `0 / 1,000,000` Py/Rust/TS drift).
- **Proof 2 - Adversarial Yuma3 CRv3 Incentive Math (`30%` Rubric Core):** Fail-closed Hard Gate (`0.0`), verified `1.0x` residential/mobile vs `0.25x` datacenter ASN/CIDR override (`0.50x` unverified), `/24` IPv4 & `/48` IPv6 Sybil `1/k` decay before `^2` sharpening, `800 ms` latency floor, canary EMA zeroing, `u16_sum == 65535`, and Commit-Reveal v3 (`CRv3`), formally proven in [`docs/mechanism.md`](../docs/mechanism.md).
- **Proof 3 - Live Testnet Mechanism v2 + Residential CGNAT, Chain 945 v3 & Public Portal:** Gate 1 (Docker UID `10001`), Gate 2 (Finney `NetUID 682` Dec 15 settled `last_step = 8,664,943` / `head_block = 8,664,964`, `LiquidAlphaOn=True`, `WeightsVersion=2010`: Residential CGNAT `UID 4` `1.0x` = `0.828061` [`82.81%`, `122.2236` TAO-alpha], `UID 0` reserve burn = `0.085161` [`8.52%`, `160.1710` TAO-alpha], Azure Indonesia `UID 6` `0.25x` = `0.083528`, Azure HK `UID 7` `0.25x` = `0.003220` + Chain 945 `VantageThreatRegistry` v3 `0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`, `77/77` Foundry), and Gate 4 (`https://vantage-subnet.vercel.app`) are `VERIFIED`; Gate 3 single-region Residential CGNAT (`APAC-ID`, `UID 4`, `1.0x`) vs Datacenter (`0.25x`) is proven live on-chain while multi-region community residential expansion (`LATAM-BR`, `EU-DE`, etc.) is planned for Dec 23 - Jan 23 and post-hackathon rollout.

---

## Slide 2: The Problem & Sourced Market Reality
- **Crypto Scams & Phishing at Scale:**
  - **Chainalysis 2026 Crypto Crime Report (2025 full-year):** On-chain crypto scams received at least **`$14B`** (projected **`$17B+`** after attribution lag) with a **`+1,400%` YoY growth in impersonation scams**, plus **`>$3.4B`** in direct crypto hacks.
  - **Scam Sniffer 2025 Annual Report:** **`$83.85M`** stolen across **`106,106` EVM victims** (after `$494M` across `332k+` addresses in 2024), with **`Permit` / `Permit2` behind `38%` of the losses in cases `>$1M`** and **`EIP-7702`** emerging post-Pectra.
  - **Grand View Research:** Global blockchain security market is **`$6.37B` in 2025** (`$7.6B` est. 2026), reaching **`$31.3B` by 2033 (`22.4% CAGR`)**, with Asia Pacific the fastest-growing region.
- **Why Datacenter Scanners Fail:** Some drainer kits recognise cloud networks (AWS/GCP/Azure) and serve benign decoy pages to scanners while delivering `Permit2`, `Seaport`, `EIP-7702`, and Solana `signAllTransactions` drainers to home users. We measured it on Dec 23, 2026: `6` of `696` live listed phishing sites (`0.86%`) hid from our cloud machine, and MetaMask's blocklist covers only `27.3%` of the domains that it and Scam Sniffer list together ([method](../docs/real-world-evidence.md)).

---

## Slide 3: The Solution - Right Runtime for Each Boundary
- **Layer 1: Async Bittensor v11 CRv3 Discovery Subnet (Thin Python + Playwright + `vantage-tlsn`):**
  - Designed for home miners across 8 region codes (one home region, Indonesia, has run so far), including zero-port nodes behind ISP CGNAT via the outbound pull relay. Miners run 5-12s differential probes, comparing a US-DC baseline against regional DOM, QuickJS honey-wallet, and `vantage-tlsn` MPC-TLS witnesses.
- **Layer 2: Sub-ms Rust 3-Tier Pre-Click Firewall (`vantage` Binary + Chrome MV3 + MCP):**
  - **Tier 0:** `revm 43` live EVM fork (`30 us` warm) + `LiteSVM 0.18` Solana fork (`7.9 ms` warm) behind `2.07 us` calldata/SPL pre-filters.
  - **Tier 1:** `QuickJS` 2 MiB honey wallet (`1.7 ms` p50, `F1 = 1.000` on 28 kits we wrote, `0` FP on live Top-20 DeFi) + `tract-onnx` origin risk signal (flags `51.9%` of later MetaMask domains and `0.08%` of popular sites).
  - **Enforcement:** Chrome MV3 guard (`clients/extension/`) & JSON-RPC 2.0 MCP server (`api/mcp_server.py`) block malicious calls with `-32000` before signing prompts open.

---

## Slide 4: Multi-Region Verification & Sandbox Security
- **Tier-2 Hardened Browser Sandbox (`scripts/deploy/`):** Non-root **UID `10001`** Docker container with `18` `iptables` + `16` `ip6tables` `OUTPUT` rules blocking cloud metadata, RFC1918, NAT64, Teredo, 6to4, and UDP leaks, plus zero-key EIP-6963 & Solana sentinels (`BrowserPool`: `2.38x` throughput, `-53.5%` peak RAM).
- **Cryptographic Provenance (`vantage-tlsn` + PBQC RTT + Hybrid PQC):**
  - `vantage-tlsn` (`tlsn v0.1.0-beta.1` MPC-TLS) notarizes real HTTPS responses bound to `X-Vantage-Nonce` (`1.3 s` prove / `2 ms` verify, 7/8 live servers verified).
  - PBQC relativistic RTT (`200 km/ms` fiber physics, `1.35` meander) + egress-witness hybrid `ML-DSA-65 + Ed25519` (`775.06 us`, witness layer only, separate from Bittensor sr25519 hotkey auth).

---

## Slide 5: Incentive Design & Yuma3 CRv3 Anti-Gaming (`30%` Weight)
- **Fail-Closed Hard Gate (`subnet/reward.py` & `vantage-core`):** Immediate `0.0` on invalid evidence, failed canary, `geo_score < 0.70`, non-finite `NaN`/`Inf`/bool inputs, or bounded latency breach.
- **Paid for Looking:** Hidden test pages give every miner a skill factor (recall on threats plus pass rate on clean pages, minus one). Always answering "clean" paid `69.7%` of an honest miner before and pays `0%` now. Tried live on NetUID 682 on Dec 25, 2026 with our own `UID 5`: weight `0` from its first threat canary (epoch 148) to the end of the test (epoch 154), while the honest miners kept passing ([`docs/mechanism.md`](../docs/mechanism.md#38-detection-skill-looking-is-the-job), `python -m scripts.ops.skill_economics`).
- **Anyone Can Recompute the Payouts:** [`/verify`](https://vantage-subnet.vercel.app/verify) downloads the validator's public rounds and scores them again in the reader's browser.
- **5-Factor Score + Tier Multipliers:** Verified `residential`/`mobile` = **`1.0x`**, unverified claims capped at **`0.50x`**, `datacenter` overridden to **`0.25x`** across 26 cloud/VPS ASNs & CIDRs (`subnet/asn_verifier.py`).
- **Sybil, Collusion & Weight-Copying Immunity:** `/24` IPv4 & `/48` IPv6 `1/k` decay before `^2` sharpening, same-prefix equivocation rejection (`0.0`), `800 ms` latency floor, canary EMA reset (`0.0`), Yuma `kappa = 0.50` minority clipping (`W_bar_ij = min(W_ij, W_c_j)`), and live **Commit-Reveal v3 (`CRv3`)** on NetUID 682 (`18%` Owner / `41%` Validators / `41%` Miners). Stage B hardening (`btauth/1` receiver binding, per-miner nonces, `(uid, hotkey)` EMA reset, `asymmetric_consensus` validator wiring, `liquid_alpha_enabled=True`) is implemented and documented in [`docs/mechanism.md`](../docs/mechanism.md).

---

## Slide 6: Pre-Click MV3 Guard, MCP Agent Firewall & Chain 945 Merkle v3
- **Chrome MV3 Extension (`clients/extension/`):** Wraps EIP-6963, `window.ethereum`, Phantom, Rabby, OKX, Coinbase, and Solflare via `MessageChannel` + `bridgeSecret`, blocking EVM & Solana drainers with `-32000` (live Chromium E2E verified).
- **MCP Server (`api/mcp_server.py`):** Exposes `vantage_verify_tx`, `vantage_check_origin`, and `vantage_verify_merkle_threat` (`323.33 us` avg) so autonomous AI agents verify transactions before signing.
- **Chain 945 `VantageThreatRegistry.sol` v3 (`0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`):** 3-pass audit-hardened OpenZeppelin `StandardMerkleTree` per-epoch root registry (`77/77` Foundry unit/fuzz/audit/invariant tests), exact leaf parity across Solidity, Rust, Python, and TypeScript (`web/`), while Subtensor remains sole consensus truth.

---

## Slide 7: Reconciled Unit Economics, Competitive TCO & Finney Burn
- **Model A Net Operating Surplus (`docs/economics.md` & `GET /v1/economics`):**
  - `$0.35 - $0.65 / 1k` blended probe COGS (`75% - 85%` SQLite WAL cache hit rate) vs `$2.50 - $4.00 / 1k` blended revenue (**`80% - 85%` gross margin**).
  - Itemized cloud fixed ops `$1,800/mo` -> **Model A BEP = `$2,250 MRR` (`750,000` scans/mo)** (`live_billing_enabled: false` in MVP).
  - **Competitive TCO:** DIY commercial residential proxy + browser fleet (`$2,500 - $6,000+/mo`) & sales-led enterprise simulators vs Vantage (`$0` Open Feed / `$199` Builder / `$999` Growth / `$3,500+` Enterprise).
  - **Closest competitor on cloaking:** Netcraft says it runs 250+ residential nodes. Vantage does not claim to be first; it bets on open supply (anyone can add a network) and verdicts others can recompute.
- **dTAO & Finney Reality:** Live Finney Mainnet NetUID registration burn queried 2026-12-13 = **`192.0563 TAO`** (`tau 192.056259498`). Zero-GPU residential miners (`$5 - $15/mo`) remain profitable even at `$0.05` Alpha (`+$50/mo` net) where `0.25x` VPS operators lose money (`-$3/mo`).

---

## Slide 8: Live Portal, Workbench & 1-Command Verification
- **Public Portal (`https://vantage-subnet.vercel.app`):** 5-route Next.js 16 App Router UI (`/`, `/workbench` 4-tab Cloaking Diff Inspector + 3D Signal Globe + Chain 945 v3 Merkle Explorer + Yuma Simulator + EIP-6963 Pre-Click Guard, `/architecture`, `/docs`, `/verify`).
- **One-Command Judge Verification (`Makefile`):**
  - `git clone https://github.com/wakhidpangestu/vantage-subnet.git && cd vantage-subnet`
  - `make install && make test && make e2e && make test-foundry`
  - `vantage cluster` boots canary (`:8090`), 5 regional miners (`:8091..8095`), validator loop, and Rust gateway (`:8080`).

---

## Slide 9: First 3 Target Customer Cohorts & Official Roadmap
- **First 3 Target Customers (`submission/GTM_PITCH.md`):**
  1. **Consumer Self-Custody Browser Wallets** (Rabby, Backpack, APAC wallets) -> `$999` Growth / `$3,500+` Enterprise.
  2. **Web3 RPC & Transaction Security Infrastructure** (Alchemy, QuickNode, Ankr, Blockaid/Blowfish complementary feeds) -> `$3,500+` Enterprise metered (`$1 - $3/1k`).
  3. **Regional Licensed Exchanges & Autonomous Agent Subnets** (Indodax, Pintu SOC, DeFi agent teams via Vantage MCP) -> `$199` Builder / `$999` Growth.
- **Official Schedule (`UTC+8` / `WIB`):**
  - **Checkpoint #1 (Dec 9, 2026):** Completed.
  - **Checkpoint #2 (Dec 13 - Dec 25, 2026 23:59 UTC+8 / 22:59 WIB):** Submitted Dec 23, 2026 (`tUCKuQgw`).
  - **Final Submission Cutoff:** **Jan 19, 2027, 23:59 UTC+8 (22:59 WIB)** (internal pre-submit target **12:00 WIB**; NetUID 682 neurons run since **Dec 23, 2026**, planned to **Jan 23, 2027**).
  - **Reward Announcement:** **Jan 23, 2027 UTC+8**.

---

## Slide 10: Verification Proof & Bitstarter Ask
- **6-Job CI Matrix (`854` Unique Automated Tests):** `rust` (`202` Cargo + `19` parity + `prove_mechanism.py --require-rust`), `python` (`513` unique Python), `bittensor-v11` (`38` zero-skip), `browser-prober` (`18` zero-skip incl. live Chromium MV3 E2E), `web` (`62/62` + `tsc` + `next build`), `foundry` (`77/77`).
- **External Gate Status (`3/4` Verified; Gate 3 Single-Region Residential CGNAT Proven Live On-Chain):**
  1. **Gate 1 (`VERIFIED`):** Docker `UID 10001` sandbox (`artifacts/phase3/docker_sandbox_proof.json`).
  2. **Gate 2 (`VERIFIED`):** Finney Testnet `NetUID 682` (`8` UIDs / `6` coldkeys, Dec 15 settled `last_step = 8,664,943` / `head_block = 8,664,964`: `UID 4` `1.0x` CGNAT `0.828061`, `UID 0` reserve burn `0.085161`, `UID 6` `0.25x` `0.083528`, `UID 7` `0.25x` `0.003220`; CRv3 `8664293-0009`, `8664432-0006`, `8664541-0006`; `9` live blind canaries; Epoch 43 `80.33%` reserve-burn fallback; `artifacts/phase3/testnet_proof.json`) + Chain 945 `VantageThreatRegistry` v3 (`0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`, `artifacts/phase3/evm_registry_v3_proof.json`).
  3. **Gate 3 (`SINGLE-REGION LIVE ON-CHAIN; MULTI-REGION PLANNED`):** Single-region Residential CGNAT (`APAC-ID`, `UID 4`, `AS142319`, `1.0x` via `vantage relay`) vs Datacenter (`0.25x`) is proven live on-chain; multi-region community residential/mobile expansion (`LATAM-BR`, `EU-DE`, etc.) is planned for Dec 23 - Jan 23 and post-hackathon rollout.
  4. **Gate 4 (`VERIFIED`):** Public HTTPS web portal (`https://vantage-subnet.vercel.app`, 24/7 `live_finney_rpc` + Dec 15 fallback snapshot mode whenever the Azure gateway does not answer).
- **Bitstarter & Track 1 Ask:** Track 1 1st-place + Bitstarter incubation to fund Mainnet NetUID registration (`192.0563 TAO` live Finney benchmark), onboard 25+ residential miners across APAC/LATAM/EU, and convert 3-5 design partners across Wallets, RPCs, Exchanges, and AI Agent teams.
