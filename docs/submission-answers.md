# HackQuest Ready-to-Use Submission Answers (Vantage)

Copy-paste pack for both **Checkpoint #1 (Proposal, due Dec 6, 2026)** and the **Final Submission Form (due Jan 12, 2027, 22:59 WIB)**.

---

## Part 1: Final Submission Form Fields (`<= 300` chars where capped)

- **Which Prize Track Do You Belong To\*:** `Build a Subnet`
- **Selected Track\*:** `Build a subnet`
- **Custom Track:** `Build a Subnet`
- **Your Name\*:** `Wakhid Pangestu`
- **Project Name\*:** `Vantage`
- **Telegram Account\*:** `[FILL: @your_telegram]`
- **E-mail Address\*:** `[FILL: your_email]`
- **GitHub Repository Link\*:** `https://github.com/wakhidpangestu/vantage-subnet`
- **Project Description\* (285 / 300 chars):**
  `Vantage is a Bittensor Track 1 subnet detecting geo-cloaked Web3 drainers and phishing kits. Global residential miners capture regional DOM/ABI diffs missed by US datacenter scanners, verified by Hard Gate incentives, /24 Sybil defense, and canary traps for pre-click threat feeds.`
- **Project URL\*:** `[FILL AFTER DEPLOY: live web dashboard URL]`
- **Wallet Address\*:** `[FILL: non-custodial USDC wallet address]`
- **Anything else you'd like us to know? (Optional) (245 / 300 chars):**
  `Built fresh during the 2026 Bittensor Global Hackathon window under MIT License. Hard Gate incentive engine, /24 Sybil simulator (simulator/yuma_sim.py), and full blueprint are live in docs/BLUEPRINT.md. Pre-click threat intel complements on-chain tx simulators.`
- **Testnet NetUID:** `[FILL AFTER TESTNET REGISTRATION]`
- **Demo & Pitch Video Link\*:** `[FILL AFTER VIDEO RECORDING]`

---

## Part 2: Checkpoint #1 Project Proposal Copy-Paste (Dec 6, 2026)

### Project Overview & Tagline
**Vantage** (*"See what scanners miss. Stop geo-cloaked drainers."*) is a decentralized adversarial threat intelligence subnet on Bittensor Track 1. Modern Web3 wallet drainers and phishing kits use geo-cloaking, datacenter ASN blacklists, and wallet fingerprinting to render clean pages to US datacenter security scanners while serving active drainer payloads (`Permit2`, `setApprovalForAll`, `eth_sendTransaction`) to residential users in APAC, LATAM, and EU.

### Why Bittensor
Centralized security vendors cannot economically maintain unblockable residential vantage infrastructure across hundreds of regional ISPs, as static proxy IPs are easily fingerprinted and blacklisted. Bittensor provides natural ASN diversity across independent global miners, continuous competition on zero-day cloaked URL discovery and drainer classification, and Yuma consensus to verify multi-region differences without a central point of failure.

### Technical Architecture (3-Profile Differential Probing)
1. **Validator Baseline (Profile A):** Executes baseline US Datacenter probe, enforces global per-domain cooldowns (`domain_cooldown_s = 600s`), dispatches nonced `VantageProbeSynapse` challenges, injects Private Rotating Canaries (15-25%), and deterministically replays captured JS/ABI artifacts locally.
2. **Geo-Miner Probes (Profiles B & C):** Regional miners run isolated Tier-1 (`curl_cffi`, 5s) and Tier-2 (`playwright` with read-only mock `window.ethereum` / EIP-6963, 12s) checks, binding `nonce`, `region`, `asn`, and `dom_hash` into `evidence_hash` without exposing raw residential IPs.
3. **Gateway & Web Inspector:** FastAPI gateway (`POST /v1/scan` `<250ms` cache + `GET /v1/feed` blocklist) paired with a Next.js split-screen inspector contrasting `US Datacenter: Clean` vs `Regional Residential: Drainer Detected`.

### Incentive Mechanism & Anti-Gaming (30% Rubric)
- **Hard Gate (`passes_hard_gate`):** Invalid signature/nonce, `canary_passed == False`, `geo_score < 0.70`, or exceeded deadline scores `0.0` immediately.
- **5-Factor Weighted Score (`score_response`):** `0.35 * correctness + 0.25 * geo_score + 0.20 * (0.60 * consensus + 0.40 * discovery_novelty) + 0.10 * evidence_quality + 0.10 * speed_score`.
- **Vantage Tier Multiplier:** Residential/Mobile ASNs earn `1.0x` vs `0.25x` for Datacenter/VPS nodes, giving real residential nodes a 4x economic edge while keeping testnet VPS validation transparent.
- **Cross-`/24` Consensus vs `/24` Sybil Clustering:** Distinct `/24` miners reaching consensus pay zero novelty penalty; duplicate `(ip_prefix_hash, dom_hash)` clones sharing the same `/24` prefix decay by `1/k`.
- **Anti-Weight-Copying & Zero-Weight Safety:** Commit-Reveal Weights (CRv3), latency floor (`800ms`), WAF partial score (`0.30`), and safe zero-sum `normalize_weights` returning `0.0` if all miners fail.

### Go-To-Market & Sustainability (25% Rubric)
Vantage focuses on **pre-click domain intelligence, wallet blocklists, and brand protection** (complementing post-click on-chain transaction simulators). Commercial tiers (`$0` Open Feed, `$199` Builder, `$999` Growth, `$3,500+` Enterprise SOC) drive non-emission revenue split **50% Buyback/Lock dTAO Alpha / 30% Active Validator-Miner Pool / 20% Treasury**.

### Execution Milestones
- **Dec 6:** Proposal lock, Hard Gate incentive simulator (`pytest` + `simulator/yuma_sim.py`).
- **Dec 6-18:** Implement `prober/`, `detector/`, FastAPI gateway, Next.js inspector, and register Testnet NetUID.
- **Dec 22:** Live Bittensor Testnet prototype (1 Validator + 3 Geo-Miners) + canary demo.
- **Jan 12, 2027:** 72-hour burn-in, 2.5-min demo video, and final submission.
