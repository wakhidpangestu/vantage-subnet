# Execution Roadmap (Nov 26, 2026 - Jan 19, 2027)

All dates and cutoffs follow the official **2026 Bittensor Global Hackathon** schedule in **UTC+8**, with **WIB (UTC+7)** equivalents (`22:59 UTC+8 = 21:59 WIB`).

---

## Official Hackathon Timeline

| Milestone / Phase | Official Window (UTC+8) | WIB (UTC+7) Cutoff | Status |
| :--- | :--- | :--- | :--- |
| **Registration Window** | Nov 26, 2026 23:00 - Jan 12, 2027 22:59 | Jan 12, 2027 21:59 WIB | Active |
| **Phase 1: Registrations Open** | Nov 26, 2026 23:00 - Nov 27, 2026 22:59 | Nov 27, 2026 21:59 WIB | Completed |
| **Phase 2: Ideation & Technical Exploration** | Nov 29, 2026 23:00 - Dec 4, 2026 22:59 | Dec 4, 2026 21:59 WIB | Completed (Wave 1-6 Foundation Built) |
| **Checkpoint #1: Project Proposal** | Nov 30, 2026 23:00 - **Dec 6, 2026 22:59** | **Dec 6, 2026 21:59 WIB** | **Current Gate** (`https://xsxo494365r.typeform.com/to/xCL8Loac`) |
| **Phase 3: Core Building Sprint** | Dec 6, 2026 23:00 - Dec 18, 2026 22:59 | Dec 18, 2026 21:59 WIB | Upcoming |
| **Checkpoint #2: Working Prototype** | Dec 13, 2026 23:00 - **Dec 22, 2026 22:59** | **Dec 22, 2026 21:59 WIB** | Upcoming (`https://xsxo494365r.typeform.com/to/tUCKuQgw`) |
| **Holiday Break** | Dec 22, 2026 23:00 - Jan 3, 2027 22:59 | Jan 3, 2027 21:59 WIB | Passive Monitoring |
| **Phase 4: Testing, Iteration & Finalization** | Jan 3, 2027 23:00 - Jan 11, 2027 22:59 | Jan 11, 2027 21:59 WIB | Upcoming |
| **Final Submission** | Jan 10, 2027 23:00 - **Jan 12, 2027 22:59** | **Jan 12, 2027 21:59 WIB** | Target submit by **18:00 WIB** |
| **Reward Announcement** | **Jan 19, 2027 22:59** | **Jan 19, 2027 21:59 WIB** | Judging Results |

---

## Completed Foundation: Phase 1 & Phase 2 (Wave 1 - Wave 6, Through Dec 4, 2026)

Instead of arriving at Checkpoint #1 with slides only, Vantage already has a tested Wave 6 engineering foundation in this repository:
- **Bittensor v11 Core & Fail-Closed Auth (`subnet/`):** `VantageProbeSynapse`, FastAPI HTTP miner endpoints (`/health`, `/probe`, `/VantageProbeSynapse`), `CallerGuard` fail-closed sr25519 request authentication with `payload_digest` binding, replay nonce defense, per-caller rate/target budgets, dynamic metagraph verifier support (`subnet/auth.py`), and `bt.Wallet` / `bt.Subtensor` / `bt.ServeAxon` / `bt.metagraph.fetch` / `bt.set_weights` transport.
- **Anti-SSRF Probers & Prose-Safe Detector (`subnet/prober/`, `subnet/detector/`, `deploy/`):** Async read-only `http_prober.py` (`httpx`, DNS pre-resolution, IP pinning, SNI preservation, manual <=5 redirects, 2 MiB cap, `network_witness`), isolated `browser_prober.py` (Playwright headless Chromium, read-only EIP-1193/EIP-6963 sentinel `0x000...dEaD`, `page.route` SSRF/method blocking), IPv4+IPv6 `deploy/sandbox-entrypoint.sh` firewall (`VANTAGE_SANDBOX_VERIFIED=1`), and prose-safe `drainer_parser.py` (`beautifulsoup4` + `compute_cloaking_delta`).
- **Hard Gate Incentive Engine (`subnet/reward.py`, `subnet/validator.py`, `simulator/yuma_sim.py`):** 5-factor formula, `1.0x`/`0.25x` Vantage Tier Multipliers (unknown tiers fail closed `0.0`), prefix-level `/24` Sybil `1/k` decay regardless of `dom_hash`, prefix equivocation rejection (`0.0`), cross-`/24` consensus (`1.0` vs `0.50`), WAF partial credit (`0.30`), `800ms` latency floor, canary EMA reset (`0.0`), normalized `u16` quantization, signed runtime/egress witness verification, and offline adversarial simulator.
- **Gateway, Inspector & Proof Harnesses (`api/server.py`, `web/`, `scripts/`):** SQLite WAL gateway (`POST /v1/scan`, `GET /v1/feed`, `GET /v1/telemetry`) with `VANTAGE_REQUIRE_API_KEY`, `VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1`, and 3-tier telemetry provenance; Next.js 15 split-screen inspector; `START.bat`/`STOP.bat` Windows launchers; deterministic local canary (`scripts/canary_server.py`, `scripts/run_local_demo.py`); local Subtensor proof harness (`scripts/run_subtensor_localnet_proof.py`); and read-only testnet connectivity check (`scripts/prove_bittensor_runtime.py`).
- **CI & Audits (`.github/workflows/ci.yml`, `FIXES.md`, `AUDIT_223977c.md`):** Automated Python pytest job, dedicated Playwright Chromium `browser-prober` job (0 skips enforced), Next.js `pnpm` build job, and two documented security audits with regression tests.

---

## Checkpoint #1 Gate (Nov 30 - Dec 6, 2026 22:59 UTC+8 / 21:59 WIB)

- Finalize and submit the 7-field Project Proposal (`docs/proposal-checkpoint-1.md`) to `https://xsxo494365r.typeform.com/to/xCL8Loac`.
- Lock Track 1 incentive spec (`docs/incentive-design.md`), reconciled unit economics (`docs/economics.md`), and two-sided GTM strategy (`docs/gtm-pitch.md`).

---

## Phase 3: Core Building Sprint (Dec 6 - Dec 18, 2026 22:59 UTC+8)

Focus exclusively on closing the remaining external infrastructure and runtime proof gaps:
1. **Funded Bittensor Testnet (`tTAO`) & Live NetUID Registration (Dec 6 - Dec 10):**
   - Acquire Testnet `tTAO` via faucet/community channels, register a live public Bittensor Testnet NetUID, and configure Commit-Reveal Weights (CRv3) subnet hyperparameters.
   - Verify live `bt.ServeAxon` with public routable IPs and confirm `bt.set_weights` block inclusion/finalization (`onchain_verified`, `chain_synced=true`).
2. **2-3 Physically Separate Regional Egress Hosts & External Egress Witness (Dec 10 - Dec 14):**
   - Deploy 1 US-DC Validator + 2 to 3 geographically distinct miner hosts (e.g., APAC, EU/LATAM, secondary prefix) plus an independent validator-controlled external egress witness endpoint so `egress_verified = true` and `multi_region_independent = true` are proven on live traffic.
   - Bind validator-side ASN/prefix lookup to externally witnessed egress IPs so datacenter hosts cannot self-report residential tier.
3. **Live Docker Sandbox Runtime Proof (Dec 14 - Dec 18):**
   - Execute `deploy/docker-compose.browser-sandbox.yml` and `deploy/sandbox-entrypoint.sh` on a live Docker host, verify `iptables -S OUTPUT` / `ip6tables -S OUTPUT` egress drops (metadata, RFC1918, loopback, non-DNS UDP), and capture reproducible runtime logs.

---

## Checkpoint #2 Gate: Working Prototype (Dec 13 - Dec 22, 2026 22:59 UTC+8 / 21:59 WIB)

- Deploy live web inspector connected to the Testnet validator telemetry state (`execution_mode: "onchain_verified"`).
- Run live multi-region cloaking diff probes against authorized geo-fenced test targets and record real `evidence_hash` + `set_weights` extrinsic hashes.
- Submit Working Prototype via `https://xsxo494365r.typeform.com/to/tUCKuQgw` before **Dec 22, 2026 21:59 WIB**.

---

## Holiday Break (Dec 22, 2026 - Jan 3, 2027 22:59 UTC+8)

- Passive Testnet uptime monitoring for the validator and regional miners.
- Expand safe geo-cloaking canary fixtures and log epoch weight stability without risky architectural changes.

---

## Phase 4: Testing, Iteration & Finalization (Jan 3 - Jan 11, 2027 22:59 UTC+8)

- **Jan 3 - Jan 6:** Execute a 72-hour continuous Testnet burn-in and run multi-validator Yuma weight convergence simulations (including adversarial canary, `/24` Sybil, and equivocation tests).
- **Jan 7 (Hard Code Freeze):** Freeze codebase; verify clean-clone setup (`pytest -v`, Chromium `browser-prober`, `pnpm build`, secret scan).
- **Jan 8 - Jan 10:** Record a crisp 2-3 minute Demo & Pitch Video showcasing live Testnet NetUID, multi-region cloaking diff, Hard Gate weight distribution, and pre-click API verdict.
- **Jan 11:** Audit all public URLs, repository README links, Testnet NetUID explorer references, and `docs/submission-checklist.md` character limits.

---

## Final Submission & Reward Announcement (Jan 10 - Jan 19, 2027)

- **Jan 10 - Jan 12 (Final Submission Gate):** Submit complete Track 1 deliverables (Project Overview & Track, GitHub Repo & Working Prototype, Demo Video, Live Bittensor Testnet NetUID + `set_weights` proof, Short Pitch) by **18:00 WIB on Jan 12, 2027** (nearly 4 hours ahead of the **22:59 UTC+8 / 21:59 WIB** deadline).
- **Jan 19, 2027 22:59 UTC+8 (21:59 WIB):** Reward Announcement ($11,000 Track 1 prize pool + Bitstarter Incubation Slot for 1st place).
