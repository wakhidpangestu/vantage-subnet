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
- **Project Description\* (278 / 300 chars):**
  `Vantage is an asynchronous geo-vantage threat discovery & anti-cloaking subnet on Bittensor (Track 1). HTTP miners and validators on Bittensor v11 (11.3.7) catch geo-cloaked Web3 drainers missed by datacenter scanners, verified by Hard Gate, /24 Sybil defense, and canary traps.`
- **Project URL\*:** `[FILL AFTER DEPLOY: live web dashboard URL]`
- **Wallet Address\*:** `[FILL: non-custodial USDC wallet address]`
- **Anything else you'd like us to know? (Optional) (290 / 300 chars):**
  `Built in 2026 Bittensor Hackathon (MIT). Implemented locally: v11.3.7 HTTP nodes, Hard Gate + /24 Sybil reward, http_prober, Playwright EIP-6963 browser_prober, drainer_parser, SQLite API & UI. Still missing for live proof: funded tTAO NetUID/set_weights tx & 2-3 separate geo egress hosts.`
- **Testnet NetUID:** `[FILL AFTER LIVE TESTNET NETUID REGISTRATION, SERVEAXON & SET_WEIGHTS TX]`
- **Demo & Pitch Video Link\*:** `[FILL AFTER VIDEO RECORDING]`

---

## Part 2: Checkpoint #1 & Wave 3 Submission Copy-Paste

### Project Overview & Tagline
**Vantage** (*"See what scanners miss. Stop geo-cloaked drainers."*) is an **Asynchronous Geo-Vantage Threat Discovery & Anti-Cloaking Subnet** on Bittensor Track 1. Modern Web3 wallet drainers and phishing kits use geo-cloaking, datacenter ASN blacklists, and header/referrer/wallet fingerprinting to render clean pages to US datacenter security scanners while serving active drainer payloads (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `eth_sendTransaction`, `eth_signTypedData_v4`) to residential users in APAC, LATAM, and EU. Because multi-region probing takes 5-12 seconds, Vantage runs asynchronous geo-vantage discovery and differential verification to populate cached pre-click blocklists and threat feeds.

### Why Bittensor
Centralized security vendors cannot economically maintain unblockable residential vantage infrastructure across hundreds of regional ISPs, as static proxy IPs are easily fingerprinted and blacklisted. Bittensor provides natural ASN diversity across independent global miners, continuous competition on zero-day cloaked URL discovery and drainer classification, and Yuma consensus to verify multi-region differences without a central point of failure.

### Technical Architecture & Implementation Status (Honesty Breakdown)

#### 1. Implemented Now
- **Bittensor v11 (11.3.7) Protocol, Miner & Validator (`subnet/protocol.py`, `subnet/miner.py`, `subnet/validator.py`, `subnet/cli.py`):**
  - `VantageProbeSynapse` dataclass payload exchanged over FastAPI HTTP endpoints (`GET /health`, `POST /probe`, `POST /VantageProbeSynapse`), replacing legacy Bittensor v8 `bt.axon` / `bt.dendrite` / `bt.Synapse` RPC patterns.
  - Bittensor v11 (`11.3.7`) chain operations use `bt.Wallet`, `bt.subtensor`, `bt.ServeAxon` (miner endpoint announcement), `bt.metagraph.fetch` (validator neuron/axon discovery), `bt.set_weights` (on-chain weight setting), and `bt.sp_core.Keypair` signing/verification bound to canonical SHA-256 `evidence_hash` and `signer_hotkey` (`allow_hmac=False` enforced in Bittensor mode).
  - `BaseValidator` and `run_validator_step` enforce IDNA-normalized per-domain cooldowns (`600.0s`), immutable challenge bounds, canary witness checks (`verify_canary_witness`), atomic JSON state persistence, off-metagraph UID pruning, and missed-UID EMA decay.
- **Safe Read-Only Prober, Headless Browser Prober & Drainer Parser (`subnet/prober/http_prober.py`, `subnet/prober/browser_prober.py`, `subnet/detector/drainer_parser.py`):**
  - Async read-only (`GET`/`HEAD`) `http_prober` (`httpx`) with DNS pre-resolution, IP pinning, manual redirect validation (max 5 hops), 2 MiB body cap, and strict anti-SSRF CIDR/hostname blocking.
  - Playwright headless Chromium + read-only EIP-6963 spy (`subnet/prober/browser_prober.py`) implemented for isolated SPA execution alongside static `http_prober` + `drainer_parser` (local/isolated execution only, NOT live on testnet).
  - Static HTML/JS parser (`beautifulsoup4`) detecting EVM drainer selectors/calls and `navigator.webdriver`/GeoIP cloaking indicators, plus `compute_cloaking_delta`.
- **FastAPI Gateway & Web Inspector (`api/server.py`, `web/`):**
  - SQLite WAL gateway (`api/server.py`) with URL sanitization, sensitive query param stripping, `X-API-Key` metering, rate limits, `POST /v1/scan`, `GET /v1/feed`, and `GET /v1/telemetry` (explicitly returning `execution_mode`, `is_simulated`, `multi_region_independent: false`, and `geo_verified: false`).
  - Next.js 15 split-screen `CloakingInspector` and `TelemetryBoard` (`web/`).

#### 2. Canary, Runtime Check & Local Demo
- **Local Canary & Demo Verification (`scripts/canary_server.py`, `scripts/run_local_demo.py`):** Deterministic FastAPI canary server on `127.0.0.1:8090` returning benign protocol docs for default / `US-DC` requests and safe synthetic drainer markers for `APAC-ID` and `LATAM-BR` (`X-Vantage-Region`). Setting `VANTAGE_ALLOW_LOCAL_CANARY=1` allows `api/server.py` (`live_probe=true`) to probe the local canary in `single_host_canary` mode. `geo_verified` on local host is a canary witness only, not multi-region IP proof.
- **Read-Only Bittensor Runtime Check (`scripts/prove_bittensor_runtime.py`):** Proves read-only Bittensor `11.3.7` testnet block/metagraph connectivity only (NOT an on-chain NetUID registration, `ServeAxon`, or `set_weights` proof).
- **Offline Incentive Simulator (`scripts/run_local_sim.py`, `simulator/yuma_sim.py`):** Local epoch simulation verifying Hard Gate slashing, `/24` Sybil decay, WAF partial credit, and residential vs datacenter weight allocation.
- **Demo Fallbacks & Local Dev Flags:** `POST /v1/scan` defaults to `synthetic_simulation` (`is_simulated: true`) when `live_probe=false`, `GET /v1/telemetry` uses a synthetic miner cohort (`_TELEMETRY_COHORT`, `is_simulated: true`), and local HTTP mode supports shared HMAC (`VANTAGE_HMAC_SECRET`) plus `--allow-unverified-geo` for offline testing.

#### 3. Missing for Live Track 1 Proof (Not Yet Live)
1. **Funded Bittensor Testnet (`tTAO`) NetUID + Live On-Chain Loop:** NetUID registration, live `ServeAxon`, and an on-chain `set_weights` transaction hash on Bittensor Testnet (only read-only Bittensor `11.3.7` testnet block/metagraph connectivity via `scripts/prove_bittensor_runtime.py` is proven so far).
2. **2-3 Physically Separate Geographic Egress Hosts:** Independent multi-region egress hosts (`geo_verified` on local host is a canary witness only, not multi-region IP proof).

### Incentive Mechanism & Anti-Gaming (`subnet/reward.py`)
- **Hard Gate (`passes_hard_gate`):** Invalid `evidence_valid` or `canary_passed == False`, `geo_score < 0.70`, or latency outside `[0.0, max_latency_ms]` (`5000ms` Tier-1, `12000ms` Tier-2) scores `0.0` immediately.
- **5-Factor Weighted Score (`score_response`):** `(0.35 * correctness + 0.25 * geo_score + 0.20 * (0.60 * consensus + 0.40 * discovery_novelty) + 0.10 * evidence_quality + 0.10 * speed_score) * tier_multiplier * sybil_factor`.
- **Vantage Tier Multiplier:** Residential/Mobile ASNs earn `1.0x` vs `0.25x` for Datacenter/VPS nodes (unknown tiers fail closed to `0.0`), giving real residential nodes a 4x economic edge while keeping testnet VPS validation transparent.
- **Cross-`/24` Consensus vs `/24` Sybil Clustering:** Distinct `/24` miners reaching regional consensus pay zero penalty; duplicate `(ip_prefix_hash, dom_hash)` clones sharing the same `/24` prefix decay by `1/k`.
- **Anti-Weight-Copying & Zero-Weight Safety:** `800.0ms` latency floor, WAF partial credit (`0.30 * tier_multiplier * sybil_factor`), EMA (`alpha = 0.20`, canary failure reset to `0.0`), `^1.5` sharpening over `1_000_000` integer units, and safe `normalize_weights` returning `0.0` if all miners fail.

### Local Verification & Quickstart Commands
```bash
# Python test suite
pytest -v

# Read-only Bittensor 11.3.7 testnet block/metagraph check (no NetUID)
python -m scripts.prove_bittensor_runtime

# FastAPI gateway (SQLite WAL)
uvicorn api.server:app --host 127.0.0.1 --port 8080

# Next.js web inspector
cd web && npm install && npm run dev
```

### Optional / Out-of-Scope Footnotes
- `contracts/` (`VantageThreatRegistry.sol` + Foundry tests): Optional EVM attestation registry contract; out of scope for core Track 1 subnet verification.
- `extension/` (`extension/README.md`): Unbuilt placeholder for a future browser/MetaMask Snap wedge; out of scope.
- `api/pricing.py`: Non-billing commercial tier and split reference constants (`PRICING_TIERS`, `REVENUE_SPLIT`); informational only, no live billing rails.
