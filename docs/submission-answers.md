# HackQuest Ready-to-Use Submission Answers (Vantage)

Copy-paste pack for **Checkpoint #1 Project Proposal (due Dec 6, 2026 22:59 UTC+8 / 21:59 WIB)**, **Checkpoint #2 Working Prototype (due Dec 22, 2026 22:59 UTC+8 / 21:59 WIB)**, and the **Final Submission Form (due Jan 12, 2027 22:59 UTC+8 / 21:59 WIB)**.

- **Checkpoint #1 Typeform:** `https://xsxo494365r.typeform.com/to/xCL8Loac` (full standalone proposal in [docs/proposal-checkpoint-1.md](proposal-checkpoint-1.md))
- **Checkpoint #2 Typeform:** `https://xsxo494365r.typeform.com/to/tUCKuQgw`
- **Track 1 (Build a Subnet) Prize Pool:** `$11,000` (`$7,000` 1st + Bitstarter Incubation Slot, `$2,000` 2nd, `$1,000` 3rd, `10x $100` Community)

---

## Official Schedule Reference (UTC+8 and WIB / UTC+7)

| Milestone | Official Window (UTC+8) | WIB (UTC+7) Cutoff |
| :--- | :--- | :--- |
| Phase 1 Registrations Open | Nov 26, 2026 23:00 - Nov 27, 2026 22:59 | Nov 27, 2026 21:59 WIB |
| Phase 2 Ideation & Technical Exploration | Nov 29, 2026 23:00 - Dec 4, 2026 22:59 | Dec 4, 2026 21:59 WIB |
| **Checkpoint #1 Project Proposal** | Nov 30, 2026 23:00 - **Dec 6, 2026 22:59** | **Dec 6, 2026 21:59 WIB** |
| Phase 3 Core Building Sprint | Dec 6, 2026 23:00 - Dec 18, 2026 22:59 | Dec 18, 2026 21:59 WIB |
| **Checkpoint #2 Working Prototype** | Dec 13, 2026 23:00 - **Dec 22, 2026 22:59** | **Dec 22, 2026 21:59 WIB** |
| Holiday Break | Dec 22, 2026 23:00 - Jan 3, 2027 22:59 | Jan 3, 2027 21:59 WIB |
| Phase 4 Testing, Iteration & Finalization | Jan 3, 2027 23:00 - Jan 11, 2027 22:59 | Jan 11, 2027 21:59 WIB |
| **Final Submission** | Jan 10, 2027 23:00 - **Jan 12, 2027 22:59** | **Jan 12, 2027 21:59 WIB** |
| Reward Announcement | Jan 19, 2027 22:59 | Jan 19, 2027 21:59 WIB |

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
- **Project Description\* (295 / 300 chars):**
  `Vantage is a Bittensor Track 1 subnet detecting geo-cloaked Web3 drainers missed by US datacenter scanners. Miners run signed challenges in an isolated Playwright sandbox; validators re-verify evidence_html, network/canary witnesses, and /24 consensus via Hard Gate rewards for a pre-click feed.`
- **Project URL\*:** `[FILL AFTER DEPLOY: live web dashboard URL]`
- **Wallet Address\*:** `[FILL: non-custodial USDC wallet address]`
- **Anything else you'd like us to know? (Optional) (300 / 300 chars):**
  `Track 1 focus only (extension/, contracts/, pricing.py frozen). Wave 6 ships Bittensor v11.3.7 signed protocol, fail-closed CallerGuard auth, IPv4/IPv6 Playwright sandbox, localnet proof & CI. Phase 3/4 roadmap: funded tTAO public Testnet NetUID, 2-3 physical regional egress hosts & live Docker run.`
- **Testnet NetUID:** `[FILL AFTER PHASE 3 LIVE TESTNET NETUID REGISTRATION, SERVEAXON & INCLUDED SET_WEIGHTS TX]`
- **Demo & Pitch Video Link\*:** `[FILL AFTER PHASE 4 VIDEO RECORDING]`

---

## Part 2: Checkpoint #1 Typeform Copy-Paste (7 Required Fields)

> Full long-form version with Rubric Coverage Matrix is in [docs/proposal-checkpoint-1.md](proposal-checkpoint-1.md).

### 1. Project Name
`Vantage`

### 2. Project Description
**Vantage** (*"See what scanners miss. Stop geo-cloaked drainers."*) is a decentralized **Geo-Cloaking Web3 Drainer Detection Subnet** on Bittensor Track 1. Modern Web3 phishing kits and wallet drainers use geo-fencing, datacenter ASN blacklists, and browser/wallet fingerprinting to serve benign pages to US datacenter scanners while delivering active drainer payloads (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `eth_sendTransaction`, `eth_signTypedData_v4`) to residential users in APAC, LATAM, and EU. As a pre-click complement to post-connect simulators like Blockaid and Blowfish, Vantage runs signed multi-region probes and publishes validator-verified cloaking diffs and `evidence_hash` records into a cached pre-click threat feed (`GET /v1/feed`, `POST /v1/scan`).

### 3. Selected Track
`Track 1: Build a Subnet`

### 4. Proposed Solution
Centralized security scanners and commercial proxy pools are trivially fingerprinted and blacklisted by modern drainer kits. Vantage uses Bittensor's decentralized residential ASN diversity and Yuma Consensus to make geo-cloaking detectable and economically verifiable:
- **Hard Gate (`passes_hard_gate` in `subnet/reward.py`):** Fails closed (`0.0`) on invalid `evidence_valid`, `canary_passed == False`, `geo_score < 0.70`, or latency outside `[0.0, max_latency_ms]` (`5000ms` Tier-1, `12000ms` Tier-2).
- **5-Factor Weighted Score + Vantage Tier Multiplier (`score_response`):** `(0.35 * correctness + 0.25 * geo_score + 0.20 * (0.60 * consensus_score + 0.40 * discovery_novelty) + 0.10 * evidence_quality + 0.10 * speed_score) * tier_multiplier * sybil_factor`, where `residential`/`mobile` = `1.0x`, `datacenter` = `0.25x`, and unknown tiers fail closed to `0.0`.
- **Anti-Sybil, Equivocation & WAF Controls:** Prefix-level `/24` Sybil decay (`1/k` across all submissions sharing `ip_prefix_hash` regardless of `dom_hash`), single-prefix equivocation rejection (`0.0`), cross-`/24` regional consensus (`1.0` for `>=2` corroborated prefixes vs `0.50` lone uncorroborated minority), verified WAF partial credit (`0.30 * tier_multiplier * sybil_factor` requiring HTTP `403`/`429`/`503` + matching non-malicious `dom_hash`), `800ms` latency floor, canary EMA reset (`EMA_i(t) = 0.0`), `^1.5` sharpening over `1_000_000` units, and zero-total-safe `u16` weight quantization.

### 5. Technical Architecture
- **Implemented & Tested in Wave 6:**
  - **Fail-Closed Miner Auth (`subnet/auth.py`, `subnet/miner.py`):** `CallerGuard` enforces sr25519 validator request signatures, `payload_digest` binding, `60s` clock skew, consumed-nonce replay rejection, per-caller rate/target budgets (`429`), and dynamic metagraph validator authorization support (`--allow-open` required explicitly for local demos).
  - **Anti-SSRF Probers & Prose-Safe Detector (`subnet/prober/`, `subnet/detector/`, `deploy/`):** Async read-only `http_prober.py` (`httpx` with DNS pre-resolution, IP pinning, SNI preservation, manual <=5 redirects, 2 MiB cap, `network_witness`), isolated `browser_prober.py` (Playwright headless Chromium + read-only EIP-1193/EIP-6963 dummy `0x000...dEaD`, `page.route` SSRF/method blocking), IPv4+IPv6 `deploy/sandbox-entrypoint.sh` firewall (`VANTAGE_REQUIRE_BROWSER_SANDBOX=1` -> `VANTAGE_SANDBOX_VERIFIED=1`), and prose-safe `drainer_parser.py` + `compute_cloaking_delta`.
  - **Validator Re-Verification & Gateway (`subnet/validator.py`, `api/server.py`, `web/`):** Validator independently re-parses `evidence_html`, verifies signed runtime/egress witness attestations (unattested `rpc_calls` are never scored), enforces `600s` IDNA domain cooldown, and pairs with the SQLite WAL FastAPI gateway (`VANTAGE_REQUIRE_API_KEY`, `VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1`, 3-tier telemetry provenance: `onchain_verified`, `persisted_local_validator`, `synthetic_cohort`) and Next.js 15 split-screen inspector (`web/`).
- **Honest External Blockers (Scheduled for Phase 3/4):**
  1. Funded public Bittensor Testnet (`tTAO`) NetUID registration, public routable `ServeAxon`, and included/finalized `set_weights` extrinsic hash (`scripts/run_subtensor_localnet_proof.py` covers local Subtensor; `scripts/prove_bittensor_runtime.py` is read-only public testnet connectivity).
  2. 2-3 physically separate regional egress hosts + independent external egress witness verification (`egress_verified = true`, `multi_region_independent = true`) and live Docker container firewall runtime proof.
- **Frozen / Excluded from Track 1 Scope:** `extension/`, `contracts/`, and `api/pricing.py`.

### 6. Bittensor Integration Plan
Vantage runs on **Bittensor v11 (`11.3.7`)** using FastAPI HTTP miner endpoints (`/health`, `/probe`, `/VantageProbeSynapse`) paired with `bt.Wallet`, `bt.Subtensor`, `bt.ServeAxon` (failing closed on loopback/TEST-NET IPs in non-local mode), `bt.metagraph.fetch`, `bt.set_weights` (tracking `submitted` vs `included` vs `finalized`), and `bt.sp_core.Keypair` sr25519 signatures (`allow_hmac=False` in Bittensor mode). Phase 3 registers the live Testnet NetUID, enables Commit-Reveal Weights (CRv3) anti-weight-copying hyperparameters, binds validator-side ASN lookup to externally witnessed egress IPs, and runs a 72-hour Testnet burn-in during Phase 4.

### 7. Initial Roadmap
- **Completed (Phase 1-2, Nov 26 - Dec 4, 2026):** Wave 1-6 core subnet, fail-closed auth, anti-SSRF HTTP + Playwright sandbox probers, prose-safe drainer parser, Hard Gate reward engine, SQLite WAL gateway, Next.js inspector, local canary demo, localnet Subtensor proof harness, and CI.
- **Checkpoint #1 (Dec 6, 2026 22:59 UTC+8 / 21:59 WIB):** Submit Proposal (`xCL8Loac`).
- **Phase 3 Core Sprint (Dec 6 - Dec 18, 2026):** Acquire `tTAO`, register public Testnet NetUID + CRv3, deploy 2-3 physically separate regional egress hosts + external egress witness, run live Docker firewall runtime proof, and verify included `set_weights` extrinsics.
- **Checkpoint #2 (Dec 22, 2026 22:59 UTC+8 / 21:59 WIB):** Submit Working Prototype (`tUCKuQgw`) with live Testnet NetUID and multi-region cloaking diff.
- **Phase 4 & Final Submission (Jan 3 - Jan 12, 2027 22:59 UTC+8 / 21:59 WIB):** 72-hour Testnet burn-in, multi-validator Yuma convergence audit, 2-3 minute Demo & Pitch Video, and final submission before **21:59 WIB on Jan 12, 2027**.

---

## Verified Local Quickstart Commands (Wave 6)

```bash
# Core test suite + isolated Playwright browser prober extra
pip install -e ".[dev]"
pip install -e ".[browser]"
playwright install chromium
pytest -v

# Local HTTP miner + validator demo against controlled local canary (127.0.0.1:8090)
python -m scripts.canary_server
vantage-miner --uid 1 --region APAC-ID --port 8091 --mode http --hmac-secret demo-secret --allow-open --allow-local-canary
vantage-validator --target-url http://127.0.0.1:8090 --miners http://127.0.0.1:8091 --mode http --hmac-secret demo-secret --allow-unverified-geo --once

# Hardened Playwright Chromium container sandbox (sets VANTAGE_SANDBOX_VERIFIED=1 inside container)
docker compose -f deploy/docker-compose.browser-sandbox.yml up --build -d

# Local Subtensor (localnet) proof + read-only public testnet check
python -m scripts.run_subtensor_localnet_proof
python -m scripts.prove_bittensor_runtime

# FastAPI gateway (SQLite WAL) + Next.js web inspector (or double-click START.bat / STOP.bat on Windows)
uvicorn api.server:app --host 127.0.0.1 --port 8080
cd web && pnpm install && pnpm dev
```
