# Execution Roadmap (Nov 27, 2026 - Jan 19, 2027)

All dates and cutoffs follow the official **2026 Bittensor Global Hackathon** schedule in **UTC+8**, with **WIB (UTC+7)** equivalents (`00:00 UTC+8 = 23:00 WIB prev day`, `23:59 UTC+8 = 22:59 WIB`).

---

## Official Hackathon Timeline

| Milestone / Phase | Official Window (UTC+8) | WIB (UTC+7) Cutoff | Status |
| :--- | :--- | :--- | :--- |
| **Hackathon Window** | Nov 27, 2026 00:00 - Jan 12, 2027 23:59 | Nov 26 23:00 - Jan 12, 2027 22:59 WIB | Active |
| **Phase 1: Registrations Open** | Nov 27, 2026 00:00 - Nov 27, 2026 23:59 | Nov 27, 2026 22:59 WIB | Completed |
| **Phase 2: Ideation & Technical Exploration** | Nov 30, 2026 00:00 - Dec 4, 2026 23:59 | Dec 4, 2026 22:59 WIB | Completed |
| **Checkpoint #1: Project Proposal** | Nov 30, 2026 - **Dec 6, 2026 23:59** | **Dec 6, 2026 22:59 WIB** | **Current Gate** (`https://xsxo494365r.typeform.com/to/xCL8Loac`) |
| **Phase 3: Core Building Sprint** | Dec 7, 2026 00:00 - Dec 18, 2026 23:59 | Dec 6 23:00 - Dec 18, 2026 22:59 WIB | Upcoming (3 External Infra Tasks) |
| **Checkpoint #2: Working Prototype** | Dec 13, 2026 - **Dec 22, 2026 23:59** | **Dec 22, 2026 22:59 WIB** | Dossier Ready (`https://xsxo494365r.typeform.com/to/tUCKuQgw`) |
| **Holiday Break** | Dec 23, 2026 - Jan 1, 2027 | Jan 1, 2027 22:59 WIB | Passive Testnet Monitoring |
| **Phase 4: Testing, Iteration & Finalization** | Jan 2, 2027 - Jan 11, 2027 | Jan 11, 2027 22:59 WIB | Upcoming |
| **Final Submission** | Jan 10, 2027 - **Jan 12, 2027 23:59** | **Jan 12, 2027 22:59 WIB** | Target submit by **18:00 WIB** |
| **Winner Announcement** | **Jan 19, 2027 UTC+8** | **Jan 19, 2027 22:59 WIB** | Judging Results |

---

## Completed Foundation: Phase 1 & Phase 2

Vantage pairs an **Option A Hybrid Rust-First Runtime** (`rust/crates/vantage-core`, `vantage-services`, `vantage-cli`, single binary `vantage-rs` / `vantage.exe`) with a **Thin Python Bittensor v11 CRv3 & Playwright Profile B Bridge**:
- **Rust Hot Path (`rust/`):** `tokio 1.54.1` + `axum 0.8.9` pre-click wallet firewall delivering sub-millisecond local/in-process `/v1/check` and `/v1/rpc` inspection (Linux CI release `vantage bench`, 2,000 iters, commit `3069bbb`: `30.68 us` / `32,592.25 ops/s` `drainer_analyze_html`, `2.37 us` / `421,775.42 ops/s` `registry_compute_report_id`, `95.86 us` / `10,431.64 ops/s` 4-epoch Yuma; local Windows baseline `51.58 us` / `3.65 us` / `204.85 us`), `/v1/scan`, `/v1/feed`, anti-SSRF `reqwest 0.12.28`+`rustls` IP-pinned prober, `subtle 2.6.1` constant-time HMAC, `rusqlite 0.43.0` (`bundled`) WAL `BEGIN IMMEDIATE` persistence, `tiny-keccak 2.0.2` Keccak-256 parity with `VantageThreatRegistry.sol`, Hard Gate + `/24` Sybil + Yuma math, and `vantage cluster` / `vantage bench` CLI.
- **Bittensor v11 Core, ASN Verifier & Fail-Closed Auth (`subnet/`):** `VantageProbeSynapse`, FastAPI HTTP miner endpoints (`/health`, `/probe`, `/VantageProbeSynapse`), `CallerGuard` fail-closed sr25519 request authentication with `payload_digest` binding, replay nonce defense, per-caller rate/target budgets, dynamic metagraph verifier support (`subnet/auth.py`), `subnet/asn_verifier.py` validator-side datacenter ASN/CIDR overrides (`DATACENTER_ASNS`, `DATACENTER_CIDRS`, `VANTAGE_ASN_DB_PATH`), SQLite feed sync in `subnet/validator.py`, rotating `vantage-validator` CLI (`subnet/cli.py`), and `bt.Wallet` / `bt.Subtensor` / `bt.ServeAxon` / `bt.metagraph.fetch` / `bt.set_weights` (`CRv3` / `bittensor-drand`).
- **Anti-SSRF Probers & Modern Drainer Detector (`subnet/prober/`, `subnet/detector/`, `deploy/`):** Async read-only `http_prober.py` (IDNA punycode normalization, DNS pre-resolution, IP pinning, SNI preservation, manual `<=5` redirects, 2 MiB cap, `network_witness`), isolated `browser_prober.py` (Playwright headless Chromium Profile B, read-only EIP-1193/EIP-6963 sentinel with randomized per-session address, Solana provider stub, `page.route` SSRF/method blocking), IPv4+IPv6 `deploy/sandbox-entrypoint.sh` firewall (`VANTAGE_SANDBOX_ACTIVE=1` + root-owned marker file), and prose-safe `drainer_parser.py`.
- **Hard Gate Incentive Engine & Yuma CRv3 Simulator (`vantage-core`, `subnet/reward.py`, `simulator/yuma_sim.py`):** 5-factor formula, `1.0x`/`0.25x` Vantage Tier Multipliers (unknown tiers fail closed `0.0`), prefix-level `/24` Sybil `1/k` decay regardless of `dom_hash`, prefix equivocation rejection (`0.0`), cross-`/24` consensus (`1.0` vs `0.50`), WAF partial credit (`0.30`), `800ms` latency floor, canary EMA reset (`0.0`), `u16` quantization (`sum == 65535`), signed runtime/egress witness verification, and multi-validator Yuma + Commit-Reveal v3 (`CRv3`) simulation.
- **Pre-Click MV3 Guard, Optional Registry & Web UI (`extension/`, `contracts/`, `web/`, `scripts/`):** Chrome MV3 Pre-Click Guard (`extension/`), Foundry-tested `VantageThreatRegistry.sol`, 3-route Next.js 16 App Router UI (`/`, `/workbench`, `/architecture` backed by `/api/gateway/[...path]`), `scripts/canary_server.py`, `scripts/egress_witness_server.py`, `scripts/testnet_ops.py`, and `START.bat`/`STOP.bat`.
- **6-Job CI Matrix (`.github/workflows/ci.yml`, `300` Total Automated Tests):** `rust` (`cargo fmt --check`, `cargo clippy -- -D warnings`, `45/45` `cargo test --workspace` [27 core + 18 services], Linux CI `vantage bench`, and `5/5` `tests/test_rust_parity.py` with `0` skips), `python` (`224` core Python tests with `8` optional-extra tests routed to dedicated zero-skip jobs + demo/sim/audit export + zero-em-dash check), `bittensor-v11` (`31` passed, `0` skips enforced), `browser-prober` (`11` passed, `0` skips enforced), `web` (`tsc --noEmit` + `next build`), and `foundry` (`18` passed on `forge build && forge test`, `0` skips).

---

## Checkpoint #1 Gate (Nov 30 - Dec 6, 2026 23:59 UTC+8 / 22:59 WIB)

- Submit the Q7 Doc Link Proposal (`docs/submission/Vantage_Checkpoint_1_Proposal.pdf` / `docs/submission/proposal-checkpoint-1.md`) and Q1-Q6 fields to `https://xsxo494365r.typeform.com/to/xCL8Loac` before **Dec 6, 2026 23:59 UTC+8 (22:59 WIB)**.
- Lock Option A hybrid Rust-first runtime, Track 1 incentive spec (`docs/incentive-design.md`), reconciled Model A unit economics (`docs/economics.md`), and two-sided GTM strategy (`docs/submission/gtm-pitch.md`).

---

## Phase 3: Core Building Sprint (Dec 7, 2026 00:00 - Dec 18, 2026 23:59 UTC+8 / Dec 6 23:00 - Dec 18 22:59 WIB)

Focus exclusively on executing the 3 remaining external infrastructure deployments:
1. **Funded Bittensor Testnet (`tTAO`) & Live NetUID Registration:**
   - Acquire Testnet `tTAO`, run `python -m scripts.testnet_ops register-subnet` and `configure-crv3` for Commit-Reveal v3 (`bittensor-drand`) hyperparameters.
   - Verify live `bt.ServeAxon` with public routable IPs and export an included/finalized `set_weights` proof (`onchain_verified`, `chain_synced=true`) via `testnet_ops.py export-testnet-proof`.
2. **2-3 Physically Separate Regional Egress Hosts & External Egress Witness:**
   - Deploy 1 US-DC Validator + 2 to 3 geographically distinct miner hosts (APAC, LATAM, EU) running `scripts/egress_witness_server.py` so `egress_verified = true` and `multi_region_independent = true` are proven on live public traffic.
3. **Live Docker Sandbox Runtime Proof:**
   - Execute `deploy/docker-compose.browser-sandbox.yml` and `deploy/sandbox-entrypoint.sh` on a live Docker host, verify `iptables -S OUTPUT` / `ip6tables -S OUTPUT` egress drops, and archive container runtime logs.

---

## Checkpoint #2 Gate: Working Prototype (Dec 13 - Dec 22, 2026 23:59 UTC+8 / 22:59 WIB)

- Connect live web inspector and Rust/Python gateway to the public Bittensor Testnet validator telemetry state (`execution_mode: "onchain_verified"`).
- Run live multi-region cloaking diff probes and record real `evidence_hash` + `set_weights` extrinsic hashes.
- Submit Working Prototype (`docs/proposal-checkpoint-2.md`) via `https://xsxo494365r.typeform.com/to/tUCKuQgw` before **Dec 22, 2026 23:59 UTC+8 (22:59 WIB)**.

---

## Holiday Break (Dec 23, 2026 - Jan 1, 2027 UTC+8)

- Passive Testnet uptime monitoring for the validator and physical regional miners.
- Expand safe geo-cloaking canary fixtures and log epoch weight stability without risky architectural changes.

---

## Phase 4: Testing, Iteration & Finalization (Jan 2 - Jan 11, 2027 UTC+8)

- **Jan 2 - Jan 6:** Execute a 72-hour continuous Testnet burn-in and verify multi-validator Yuma + CRv3 weight convergence.
- **Jan 7 (Hard Code Freeze):** Freeze codebase; verify clean-clone setup (`cargo test --workspace`, `pytest -v`, `bittensor-v11`, Chromium `browser-prober`, `pnpm build`, `forge test`, secret scan).
- **Jan 8 - Jan 10:** Record a crisp 2-3 minute Demo & Pitch Video showcasing live Testnet NetUID, multi-region cloaking diff, Hard Gate + Yuma CRv3 weights, `vantage cluster`, and MV3 Pre-Click Guard interception.
- **Jan 11:** Audit all public URLs, repository README links, Testnet NetUID explorer references, and `docs/submission/submission-checklist.md` character limits.

---

## Final Submission & Winner Announcement (Jan 10 - Jan 19, 2027 UTC+8)

- **Jan 10 - Jan 12 (Final Submission Gate):** Submit complete Track 1 deliverables (Project Overview & Track, GitHub Repo & Working Prototype, Demo Video, Live Bittensor Testnet NetUID + `set_weights` proof, Short Pitch) by **18:00 WIB on Jan 12, 2027** (ahead of the **23:59 UTC+8 / 22:59 WIB** deadline).
- **Jan 19, 2027 UTC+8 (23:59 UTC+8 / 22:59 WIB):** Winner Announcement ($11,000 Track 1 prize pool + Bitstarter Incubation Slot for 1st place).
