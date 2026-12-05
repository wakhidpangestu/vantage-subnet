# HackQuest Ready-to-Use Submission Answers (Vantage)

Copy-paste pack for **Checkpoint #1 Project Proposal (due Dec 6, 2026 23:59 UTC+8 / 22:59 WIB)**, **Checkpoint #2 Working Prototype (due Dec 22, 2026 23:59 UTC+8 / 22:59 WIB)**, and the **Final Submission Form (due Jan 12, 2027 23:59 UTC+8 / 22:59 WIB)**.

- **Checkpoint #1 Typeform:** `https://xsxo494365r.typeform.com/to/xCL8Loac` (full standalone proposal in [docs/proposal-checkpoint-1.md](proposal-checkpoint-1.md))
- **Checkpoint #2 Typeform:** `https://xsxo494365r.typeform.com/to/tUCKuQgw` (full working prototype dossier in [docs/proposal-checkpoint-2.md](proposal-checkpoint-2.md))
- **Track 1 (Build a Subnet) Prize Pool:** `$11,000` (`$7,000` 1st + Bitstarter Incubation Slot, `$2,000` 2nd, `$1,000` 3rd, `10x $100` Community)

---

## Official Schedule Reference (UTC+8 and WIB / UTC+7)

| Milestone | Official Window (UTC+8) | WIB (UTC+7) Cutoff |
| :--- | :--- | :--- |
| Hackathon Window | Nov 27, 2026 00:00 - Jan 12, 2027 23:59 | Nov 26 23:00 - Jan 12, 2027 22:59 WIB |
| Phase 1 Registrations Open | Nov 27, 2026 00:00 - Nov 27, 2026 23:59 | Nov 27, 2026 22:59 WIB |
| Phase 2 Ideation & Technical Exploration | Nov 30, 2026 00:00 - Dec 4, 2026 23:59 | Dec 4, 2026 22:59 WIB |
| **Checkpoint #1 Project Proposal** | Nov 30, 2026 - **Dec 6, 2026 23:59** | **Dec 6, 2026 22:59 WIB** |
| Phase 3 Core Building Sprint | Dec 7, 2026 00:00 - Dec 18, 2026 23:59 | Dec 6 23:00 - Dec 18, 2026 22:59 WIB |
| **Checkpoint #2 Working Prototype** | Dec 13, 2026 - **Dec 22, 2026 23:59** | **Dec 22, 2026 22:59 WIB** |
| Holiday Break | Dec 23, 2026 - Jan 1, 2027 | Jan 1, 2027 22:59 WIB |
| Phase 4 Testing, Iteration & Finalization | Jan 2, 2027 - Jan 11, 2027 | Jan 11, 2027 22:59 WIB |
| **Final Submission** | Jan 10, 2027 - **Jan 12, 2027 23:59** | **Jan 12, 2027 22:59 WIB** |
| Winner Announcement | **Jan 19, 2027 UTC+8** | Jan 19, 2027 22:59 WIB |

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
- **Anything else you'd like us to know? (Optional) (298 / 300 chars):**
  `Wave 7 ships Bittensor v11.3.7 signed protocol, ASN verifier, Yuma CRv3 simulator, validator_consensus gateway (/v1/check, /v1/rpc), MV3 guard, Solidity registry, 5-miner cluster & 5-job zero-skip CI. Phase 3/4: funded tTAO Testnet NetUID, 2-3 physical egress hosts & live Docker sandbox run.`
- **Testnet NetUID:** `[FILL AFTER PHASE 3 LIVE TESTNET NETUID REGISTRATION, SERVEAXON & INCLUDED SET_WEIGHTS TX]`
- **Demo & Pitch Video Link\*:** `[FILL AFTER PHASE 4 VIDEO RECORDING]`

---

## Part 2: Checkpoint #1 Typeform Copy-Paste (7 Required Fields)

> Full long-form version with Rubric Coverage Matrix is in [docs/proposal-checkpoint-1.md](proposal-checkpoint-1.md).

### 1. Project Name
`Vantage`

### 2. Project Description
**Vantage** (*"See what scanners miss. Stop geo-cloaked drainers."*) is a decentralized **Geo-Cloaking Web3 Drainer Detection Subnet** on Bittensor Track 1. Modern Web3 phishing kits and wallet drainers use geo-fencing, datacenter ASN blacklists, and browser/wallet fingerprinting to serve benign pages to US datacenter scanners while delivering active drainer payloads (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `Seaport`, `UniversalRouter`, `eth_sendTransaction`, `eth_signTypedData_v4`, Solana `signAllTransactions`) to residential users in APAC, LATAM, and EU. As a pre-click complement to post-connect simulators like Blockaid and Blowfish, Vantage runs signed multi-region probes and publishes validator-verified cloaking diffs and `evidence_hash` records into a cached pre-click threat feed (`GET /v1/feed`, `GET /v1/check`, `POST /v1/rpc`, and Chrome MV3 extension).

### 3. Selected Track
`Track 1: Build a Subnet`

### 4. Proposed Solution
Centralized security scanners and commercial proxy pools are trivially fingerprinted and blacklisted by modern drainer kits. Vantage uses Bittensor's decentralized residential ASN diversity and Yuma Consensus to make geo-cloaking detectable and economically verifiable:
- **Hard Gate (`passes_hard_gate` in `subnet/reward.py`):** Fails closed (`0.0`) on invalid `evidence_valid`, `canary_passed == False`, `geo_score < 0.70`, or latency outside `[0.0, max_latency_ms]` (`5000ms` Tier-1, `12000ms` Tier-2).
- **5-Factor Weighted Score + ASN Verifier (`score_response`, `subnet/asn_verifier.py`):** `(0.35 * correctness + 0.25 * geo_score + 0.20 * (0.60 * consensus_score + 0.40 * discovery_novelty) + 0.10 * evidence_quality + 0.10 * speed_score) * tier_multiplier * sybil_factor`, where `residential`/`mobile` = `1.0x`, `datacenter` = `0.25x`, unknown tiers fail closed to `0.0`, and `subnet/asn_verifier.py` automatically overrides cloud/datacenter ASNs (`DATACENTER_ASNS`) or CIDRs (`DATACENTER_CIDRS`) to `datacenter` even if a miner self-reports `residential`.
- **Anti-Sybil, Equivocation, WAF & Yuma CRv3 Controls:** Prefix-level `/24` Sybil decay (`1/k` across all submissions sharing `ip_prefix_hash` regardless of `dom_hash`), single-prefix equivocation rejection (`0.0`), cross-`/24` regional consensus (`1.0` for `>=2` corroborated prefixes vs `0.50` lone uncorroborated minority), verified WAF partial credit (`0.30 * tier_multiplier * sybil_factor` requiring HTTP `403`/`429`/`503` + matching non-malicious `dom_hash`), `800ms` latency floor, canary EMA reset (`EMA_i(t) = 0.0`), `^1.5` sharpening over `1_000_000` units, normalized `u16` weight quantization, and multi-validator Yuma + Commit-Reveal v3 (`CRv3`) weight-copying resistance (`simulator/yuma_sim.py`).

### 5. Technical Architecture
- **Implemented & Tested in Waves 1-7 (`main`):**
  - **Fail-Closed Miner Auth & ASN Verification (`subnet/auth.py`, `subnet/miner.py`, `subnet/asn_verifier.py`):** `CallerGuard` enforces sr25519 validator request signatures, `payload_digest` binding, `60s` clock skew, consumed-nonce replay rejection, per-caller rate/target budgets (`429`), and dynamic metagraph validator authorization support (`--allow-open` required explicitly for local demos); `asn_verifier.py` enforces datacenter ASN/CIDR and `VANTAGE_ASN_DB_PATH` overrides.
  - **Anti-SSRF Probers & Prose-Safe Detector (`subnet/prober/`, `subnet/detector/`, `deploy/`):** Async read-only `http_prober.py` (IDNA punycode normalization, DNS pre-resolution, IP pinning, SNI preservation, manual `<=5` redirects, 2 MiB cap, `network_witness`), isolated `browser_prober.py` (Playwright headless Chromium + read-only EIP-1193/EIP-6963 dummy `0x000...dEaD` + Solana stub, `page.route` SSRF/method blocking), IPv4+IPv6 `deploy/sandbox-entrypoint.sh` firewall (`VANTAGE_REQUIRE_BROWSER_SANDBOX=1` -> `VANTAGE_SANDBOX_VERIFIED=1`), and prose-safe `drainer_parser.py` covering Permit2, Seaport, UniversalRouter, `increaseAllowance`, `multicall`, `eth_sign_phishing`, `solana_drainer`, and `obfuscation:eval_hex`.
  - **Validator Re-Verification, Consensus Gateway, MV3 Guard & Inspector (`subnet/validator.py`, `api/`, `extension/`, `contracts/`, `web/`):** Validator independently re-parses `evidence_html`, verifies signed `runtime_witness` / `egress_witness` attestations (`scripts/egress_witness_server.py`), optionally syncs verified cloaked findings into `VANTAGE_DB_PATH` via `BEGIN IMMEDIATE`, and pairs with the FastAPI gateway (`validator_consensus` mode via `VANTAGE_MINER_ENDPOINTS`, `POST /v1/scan`, `GET /v1/check`, `POST /v1/rpc`, `POST /v1/simulate`, `GET /v1/economics`, `GET /v1/feed`, `GET /v1/telemetry`), Chrome MV3 Pre-Click Guard (`extension/`), optional `VantageThreatRegistry.sol` (`contracts/` + `api/registry_bridge.py`), Next.js 15 dashboard (`web/`), and `scripts/run_local_cluster.py`.
- **Honest External Blockers (Scheduled for Phase 3/4):**
  1. Funded public Bittensor Testnet (`tTAO`) NetUID registration, public routable `ServeAxon`, CRv3 hyperparameters, and included/finalized `set_weights` extrinsic hash (`scripts/testnet_ops.py` & `scripts/run_subtensor_localnet_proof.py` ready).
  2. 2-3 physically separate regional egress hosts running `scripts/egress_witness_server.py` (`egress_verified = true`, `multi_region_independent = true`).
  3. Live Docker daemon execution logs for `deploy/docker-compose.browser-sandbox.yml` and `deploy/sandbox-entrypoint.sh`.

### 6. Bittensor Integration Plan
Vantage runs on **Bittensor v11 (`11.3.7`)** using FastAPI HTTP miner endpoints (`/health`, `/probe`, `/VantageProbeSynapse`) paired with `bt.Wallet`, `bt.Subtensor`, `bt.ServeAxon` (failing closed on loopback/TEST-NET IPs in non-local mode), `bt.metagraph.fetch`, `bt.set_weights` (tracking `submitted` vs `included` vs `finalized`), and `bt.sp_core.Keypair` sr25519 signatures (`allow_hmac=False` in Bittensor mode). Phase 3 runs `scripts/testnet_ops.py` with `tTAO` to register the live Testnet NetUID, enable Commit-Reveal Weights (CRv3), deploy 2-3 physical regional egress hosts, and run a 72-hour Testnet burn-in during Phase 4.

### 7. Initial Roadmap
- **Completed (Phase 1-2, Nov 27 - Dec 4, 2026 UTC+8):** Waves 1-7 core subnet, fail-closed auth, ASN verifier, modern drainer signatures, anti-SSRF HTTP + Playwright sandbox probers, Yuma + CRv3 simulator, consensus gateway + `/v1/check` + `/v1/rpc` + `/v1/simulate`, Chrome MV3 Pre-Click Guard, optional Solidity registry, Next.js 15 inspector, 5-miner cluster supervisor, and 5-job zero-skip CI.
- **Checkpoint #1 (Dec 6, 2026 23:59 UTC+8 / 22:59 WIB):** Submit Proposal (`xCL8Loac`).
- **Phase 3 Core Sprint (Dec 7, 2026 00:00 - Dec 18, 2026 23:59 UTC+8 / Dec 6 23:00 - Dec 18 22:59 WIB):** Acquire `tTAO`, register public Testnet NetUID + CRv3, deploy 2-3 physically separate regional egress hosts + `egress_witness_server.py`, run live Docker firewall runtime proof, and verify included `set_weights` extrinsics.
- **Checkpoint #2 (Dec 13 - Dec 22, 2026 23:59 UTC+8 / 22:59 WIB):** Submit Working Prototype (`tUCKuQgw`) with live Testnet NetUID and multi-region cloaking diff.
- **Holiday Break (Dec 23, 2026 - Jan 1, 2027 UTC+8):** Passive Testnet uptime monitoring.
- **Phase 4 & Final Submission (Jan 2 - Jan 12, 2027 23:59 UTC+8 / 22:59 WIB):** 72-hour Testnet burn-in, multi-validator Yuma convergence audit, 2-3 minute Demo & Pitch Video, and final submission before **22:59 WIB on Jan 12, 2027** (Winner Announcement: **Jan 19, 2027 UTC+8**).

---

## Verified Local Quickstart Commands

```bash
# Core test suite + isolated Playwright browser prober + Bittensor v11
pip install -e ".[dev]"
pip install -e ".[browser]"
playwright install chromium
pip install "bittensor==11.3.7"
pytest -v

# Full 5-miner local subnet cluster (canary :8090, 5 miners :8091..8095, validator, API :8080, web :3000)
python scripts/run_local_cluster.py

# Hardened Playwright Chromium container sandbox
docker compose -f deploy/docker-compose.browser-sandbox.yml up --build -d

# Local Subtensor proof + read-only public testnet check + testnet ops preflight
python -m scripts.run_subtensor_localnet_proof
python -m scripts.prove_bittensor_runtime
python -m scripts.testnet_ops check-env --network test
```
