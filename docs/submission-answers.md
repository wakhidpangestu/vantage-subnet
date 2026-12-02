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
- **Project Description\* (286 / 300 chars):**
  `Vantage is an asynchronous geo-vantage threat discovery & anti-cloaking subnet on Bittensor (Track 1). Distributed residential miners catch geo-cloaked Web3 drainers missed by US datacenter scanners, verified by Hard Gate, /24 Sybil defense, and canary traps for pre-click threat feeds.`
- **Project URL\*:** `[FILL AFTER DEPLOY: live web dashboard URL]`
- **Wallet Address\*:** `[FILL: non-custodial USDC wallet address]`
- **Anything else you'd like us to know? (Optional) (267 / 300 chars):**
  `Built fresh in the 2026 Bittensor Global Hackathon (MIT). Wave 1 ships VantageProbeSynapse, Hard Gate + /24 Sybil reward engine, async anti-SSRF http_prober, static drainer_parser, canary_server, web/ inspector & threat registry. extension/ is post-hackathon roadmap.`
- **Testnet NetUID:** `[FILL AFTER TESTNET REGISTRATION]`
- **Demo & Pitch Video Link\*:** `[FILL AFTER VIDEO RECORDING]`

---

## Part 2: Checkpoint #1 Project Proposal Copy-Paste (Dec 6, 2026)

### Project Overview & Tagline
**Vantage** (*"See what scanners miss. Stop geo-cloaked drainers."*) is an **Asynchronous Geo-Vantage Threat Discovery & Anti-Cloaking Subnet** on Bittensor Track 1. Modern Web3 wallet drainers and phishing kits use geo-cloaking, datacenter ASN blacklists, and header/referrer/wallet fingerprinting to render clean pages to US datacenter security scanners while serving active drainer payloads (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `eth_sendTransaction`) to residential users in APAC, LATAM, and EU. Because multi-region probing takes 5-12 seconds, Vantage runs asynchronous geo-vantage discovery and differential verification to populate cached pre-click blocklists and threat feeds.

### Why Bittensor
Centralized security vendors cannot economically maintain unblockable residential vantage infrastructure across hundreds of regional ISPs, as static proxy IPs are easily fingerprinted and blacklisted. Bittensor provides natural ASN diversity across independent global miners, continuous competition on zero-day cloaked URL discovery and drainer classification, and Yuma consensus to verify multi-region differences without a central point of failure.

### Technical Architecture (Wave 1 Active vs Post-Hackathon Roadmap)
1. **Validator & Protocol (`subnet/validator.py`, `subnet/protocol.py`):** Enforces global per-domain cooldowns (`domain_cooldown_s = 600.0s`), dispatches nonced `VantageProbeSynapse` challenges, injects controlled canary traps (`scripts/canary_server.py`), and evaluates epochs via `compute_epoch_weights`.
2. **Safe Async Prober & Static Drainer Parser (`subnet/miner.py`, `subnet/prober/http_prober.py`, `subnet/detector/drainer_parser.py`):** `BaseMiner` binds `nonce`, `target_url`, `region`, `asn`, and `dom_hash` into SHA-256 `evidence_hash` without exposing raw residential IPs. Active Wave 1 probing uses read-only `GET`/`HEAD` `http_prober` (`httpx` with strict anti-SSRF IP/redirect pinning) and static `drainer_parser` (`beautifulsoup4` + Cloaking Delta).
3. **Gateway, Web Inspector & Threat Registry (`api/`, `web/`, `contracts/`):** FastAPI gateway (`api/server.py`, `api/pricing.py`) with URL sanitization and rate limits, Next.js split-screen `CloakingInspector` (`web/`), and `VantageThreatRegistry.sol` (`contracts/`) recording `domainHash`, `evidenceHash`, `cloakingDeltaBps`, `targetRegion`, and `revoked` (zero PII).
4. **Post-Hackathon Roadmap / Phase 2 Optional (`extension/` & Deep Infra):** `Vantage Guard` browser extension and MetaMask Snap pre-navigation wedge (`extension/`) are explicitly post-hackathon roadmap, alongside isolated Playwright headless mock-wallet containers, `curl_cffi`, full `eth-abi` decoding, SQLite WAL persistence, and live commercial billing.

### Incentive Mechanism & Anti-Gaming (30% Rubric, `subnet/reward.py`)
- **Hard Gate (`passes_hard_gate`):** Invalid `evidence_valid` or `canary_passed == False`, `geo_score < 0.70`, or latency outside `[0.0, max_latency_ms]` (`5000ms` Tier-1, `12000ms` Tier-2) scores `0.0` immediately.
- **5-Factor Weighted Score (`score_response`):** `(0.35 * correctness + 0.25 * geo_score + 0.20 * (0.60 * consensus + 0.40 * discovery_novelty) + 0.10 * evidence_quality + 0.10 * speed_score) * tier_multiplier * sybil_factor`.
- **Vantage Tier Multiplier:** Residential/Mobile ASNs earn `1.0x` vs `0.25x` for Datacenter/VPS nodes, giving real residential nodes a 4x economic edge while keeping testnet VPS validation transparent.
- **Cross-`/24` Consensus vs `/24` Sybil Clustering:** Distinct `/24` miners reaching consensus pay zero penalty; duplicate `(ip_prefix_hash, dom_hash)` clones sharing the same `/24` prefix decay by `1/k`.
- **Anti-Weight-Copying & Zero-Weight Safety:** Commit-Reveal Weights (CRv3) on Testnet, `800.0ms` latency floor, WAF partial score (`0.30 * tier_multiplier * sybil_factor`), EMA (`alpha = 0.20`, canary failure reset to `0.0`), `^1.5` sharpening, and safe `normalize_weights` returning `0.0` if all miners fail.

### Go-To-Market & Sustainability (25% Rubric, `api/pricing.py`)
Vantage targets **asynchronous pre-click domain intelligence, cached blocklists, and brand protection** (complementing post-click on-chain transaction simulators). Commercial GTM tiers modeled in `api/pricing.py` (`$0` Open Feed, `$199` Builder, `$999` Growth, `$3,500+` Enterprise) drive a target **50% Buyback/Lock dTAO Alpha / 30% Active Pool Bonus / 20% Protocol Treasury** split (non-billing model in Wave 1), with `extension/` (`Vantage Guard`) planned post-hackathon as the end-user browser wedge.

### Execution Milestones
- **Dec 6 (Checkpoint #1 / Wave 1 Build):** Proposal lock, `VantageProbeSynapse`, Hard Gate + `/24` Sybil reward engine, async anti-SSRF `http_prober`, static `drainer_parser`, `canary_server.py`, offline simulator (`simulator/yuma_sim.py`), FastAPI gateway, `web/` inspector, `VantageThreatRegistry.sol`, and `SECURITY.md` audit alignment.
- **Dec 6-18 (Integration & Testnet Prep):** Wire end-to-end Bittensor Testnet NetUID integration, live validator-miner loops, and faucet tTAO verification.
- **Dec 22 (Checkpoint #2):** Live Bittensor Testnet prototype (1 Validator + 3 Geo-Tagged Miners) + end-to-end canary demo.
- **Jan 12, 2027 (Final Submission):** 72-hour burn-in, 2.5-min demo video, and final submission (`extension/` deferred to post-hackathon roadmap).
