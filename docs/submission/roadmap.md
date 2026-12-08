# Execution Roadmap (Nov 27, 2026 - Jan 16, 2027)

All dates and cutoffs follow the official **2026 Bittensor Global Hackathon** schedule in **UTC+8**, with **WIB (UTC+7)** equivalents (`00:00 UTC+8 = 23:00 WIB prev day`, `23:59 UTC+8 = 22:59 WIB`).

---

## Official Hackathon Timeline

| Milestone / Phase | Official Window (UTC+8) | WIB (UTC+7) Cutoff | Status |
| :--- | :--- | :--- | :--- |
| **Hackathon Window** | Nov 27, 2026 00:00 - Jan 12, 2027 23:59 | Nov 26 23:00 - Jan 12, 2027 22:59 WIB | Active |
| **Phase 1: Registrations Open** | Nov 27, 2026 00:00 - Nov 27, 2026 23:59 | Nov 27, 2026 22:59 WIB | Completed |
| **Phase 2: Ideation & Technical Exploration** | Nov 30, 2026 00:00 - Dec 4, 2026 23:59 | Dec 4, 2026 22:59 WIB | Completed |
| **Checkpoint #1: Project Proposal** | Nov 30, 2026 - **Dec 9, 2026 23:59** | **Dec 9, 2026 22:59 WIB** | **Current Gate** (`https://xsxo494365r.typeform.com/to/xCL8Loac`) |
| **Phase 3: Core Building Sprint** | Dec 7, 2026 00:00 - Dec 18, 2026 23:59 | Dec 6 23:00 - Dec 18, 2026 22:59 WIB | In Progress (`2/4` Verified, `2/4` `PENDING_EXTERNAL`) |
| **Checkpoint #2: Working Prototype** | Dec 13, 2026 - **Dec 22, 2026 23:59** | **Dec 22, 2026 22:59 WIB** | Dossier Ready (`https://xsxo494365r.typeform.com/to/tUCKuQgw`) |
| **Holiday Break** | Dec 23, 2026 - Jan 3, 2027 | Jan 3, 2027 22:59 WIB | Passive Testnet Monitoring |
| **Phase 4: Testing, Iteration & Finalization** | Jan 4, 2027 - Jan 11, 2027 | Jan 11, 2027 22:59 WIB | Upcoming |
| **Final Submission** | Jan 10, 2027 - **Jan 12, 2027 23:59** | **Jan 12, 2027 22:59 WIB** | Target submit by **18:00 WIB** |
| **Reward Announcement** | **Jan 16, 2027 UTC+8** | **Jan 16, 2027 22:59 WIB** | Judging Results |

---

## Completed Foundation: Phase 1 & Phase 2

Vantage pairs an **Option A Hybrid Rust-First Runtime** (`rust/crates/vantage-core`, `vantage-services`, `vantage-cli`, single binary `vantage-rs` / `vantage.exe`) with a **Thin Python Bittensor v11 CRv3 & Playwright Profile B Bridge**:
- **Rust Hot Path (`rust/`):** `tokio 1.54.1` + `axum 0.8.9` pre-click wallet firewall delivering sub-millisecond local/in-process `/v1/check` and `/v1/rpc` inspection (Linux CI release `vantage bench`, 2,000 iters, commit `3069bbb`: `30.68 us` / `32,592.25 ops/s` `drainer_analyze_html`, `2.37 us` / `421,775.42 ops/s` `registry_compute_report_id`, `95.86 us` / `10,431.64 ops/s` 4-epoch Yuma; local Windows baseline `51.58 us` / `3.65 us` / `204.85 us`), `/v1/scan`, `/v1/feed`, anti-SSRF `reqwest 0.12.28`+`rustls` IP-pinned prober, `subtle 2.6.1` constant-time HMAC, `rusqlite 0.43.0` (`bundled`) WAL `BEGIN IMMEDIATE` persistence, `tiny-keccak 2.0.2` Keccak-256 parity with `VantageThreatRegistry.sol`, Hard Gate + `/24` Sybil + Yuma math, and `vantage cluster` / `vantage bench` CLI.
- **Bittensor v11 Core, ASN Verifier & Fail-Closed Auth (`subnet/`):** `VantageProbeSynapse`, FastAPI HTTP miner endpoints (`/health`, `/probe`, `/VantageProbeSynapse`), `CallerGuard` fail-closed sr25519 request authentication with `payload_digest` binding, replay nonce defense, per-caller rate/target budgets, dynamic metagraph verifier support (`subnet/auth.py`), `subnet/asn_verifier.py` validator-side datacenter ASN/CIDR overrides (`DATACENTER_ASNS`, `DATACENTER_CIDRS`, `VANTAGE_ASN_DB_PATH`), SQLite feed sync in `subnet/validator.py`, rotating `vantage-validator` CLI (`subnet/cli.py`), and `bt.Wallet` / `bt.Subtensor` / `bt.ServeAxon` / `bt.metagraph.fetch` / `bt.set_weights` (`CRv3` / `bittensor-drand`).
- **Anti-SSRF Probers & Modern Drainer Detector (`subnet/prober/`, `subnet/detector/`, `deploy/`):** Async read-only `http_prober.py` (IDNA punycode normalization, DNS pre-resolution, IP pinning, SNI preservation, manual `<=5` redirects, 2 MiB cap, `network_witness`), isolated `browser_prober.py` (Playwright headless Chromium Profile B, read-only EIP-1193/EIP-6963 sentinel with randomized per-session address, Solana provider stub, `page.route` SSRF/method blocking), IPv4+IPv6 `deploy/sandbox-entrypoint.sh` firewall (`VANTAGE_SANDBOX_ACTIVE=1` + root-owned marker file), and prose-safe `drainer_parser.py`.
- **Hard Gate Incentive Engine & Yuma CRv3 Simulator (`vantage-core`, `subnet/reward.py`, `simulator/yuma_sim.py`):** 5-factor formula, `1.0x`/`0.25x` Vantage Tier Multipliers (unknown tiers fail closed `0.0`), prefix-level `/24` Sybil `1/k` decay regardless of `dom_hash`, prefix equivocation rejection (`0.0`), cross-`/24` consensus (`1.0` vs `0.50`), WAF partial credit (`0.30`), `800ms` latency floor, canary EMA reset (`0.0`), `u16` quantization (`sum == 65535`), signed runtime/egress witness verification, and multi-validator Yuma + Commit-Reveal v3 (`CRv3`) simulation.
- **Pre-Click MV3 Guard, Optional Registry & Web UI (`extension/`, `contracts/`, `web/`, `scripts/`):** Upgraded Chrome MV3 Pre-Click Guard (`extension/`: defaults to `http://127.0.0.1:8080` and advisory fail-open `failClosed: false` with amber `"OFF"` badge when offline, 1-click Strict Fail-Closed toggle, 8 canonical regions, multi-wallet EVM + Solana interception, `X-API-Key` HTTPS guard, Gateway Health pill, Guard History, popup-only 5m override, decoded warning banner, top-frame isolation, strict `bridgeSecret`, synced with `web/public/vantage-guard-mv3.zip`), Foundry-tested `VantageThreatRegistry.sol` (opt-in JSON-RPC lookup via `VANTAGE_EVM_RPC_URL` + `VANTAGE_REGISTRY_ADDRESS`), 4-route Next.js 16 App Router UI (`/`, `/workbench`, `/architecture`, `/docs` backed by `/api/gateway/[...path]`), `scripts/servers/canary_server.py`, `scripts/servers/egress_witness_server.py`, and `scripts/ops/testnet_ops.py`.
- **6-Job CI Matrix (`.github/workflows/ci.yml`, `443` Total Automated Tests):** `rust` (`cargo fmt --check`, `cargo clippy -- -D warnings`, `97/97` `cargo test --workspace` [41 core + 55 services + 1 cli], Linux CI `vantage bench`, and `11/11` `tests/core/test_rust_parity.py` with `0` skips), `python` (`311` unique Python tests collected [`300` in `python` job + `11` parity], `73`-case DeFi/drainer benchmark [`FPR = 0.0`, `Recall = 1.0`, `F1 = 1.0`] + `30`-case held-out wild drainer corpus [`20/20` wild recall, `0/10` benign FP, `F1 = 1.0`, live Top-20 DeFi `20/20 HTTP 200`, `240.40 ms` p50 / `2,609.96 ms` p95 parse across 110 external JS bundles, `0/20` (`0.0%`) live DeFi FPR], demo/sim/audit export, and zero-em-dash check), `bittensor-v11` (`36` passed, `0` skips enforced), `browser-prober` (`17` passed [`16` BrowserPool/sandbox + `1` live Chromium MV3 E2E], `0` skips enforced), `web` (`4/4` `pnpm test`, `tsc --noEmit` + `next build`), and `foundry` (`31` passed [30 unit/fuzz + 1 invariant] on `forge build && forge test`, `0` skips).

---

## Checkpoint #1 Gate (Nov 30 - Dec 9, 2026 23:59 UTC+8 / 22:59 WIB)

- Submit the Q7 Doc Link Proposal (`docs/submission/Vantage_Checkpoint_1_Proposal.pdf` / `docs/submission/proposal-checkpoint-1.md`) and Q1-Q6 fields to `https://xsxo494365r.typeform.com/to/xCL8Loac` before **Dec 9, 2026 23:59 UTC+8 (22:59 WIB)**.
- Lock Option A hybrid Rust-first runtime, Track 1 incentive spec (`docs/incentive-design.md`), reconciled Model A unit economics (`docs/economics.md`), and two-sided GTM strategy (`docs/submission/gtm-pitch.md`).

---

## Phase 3: Core Building Sprint (`2/4` External Gates Verified, `2/4` Remaining)

1. **Gate 1 - Live Docker Sandbox Runtime (`VERIFIED`, re-captured Dec 7, 2026 `19:32 UTC`):**
   - Executed `deploy/docker-compose.browser-sandbox.yml` and `deploy/sandbox-entrypoint.sh` live on Docker Engine `29.9.2` via `scripts/ops/capture_docker_sandbox_proof.py` (`artifacts/phase3/docker_sandbox_proof.json`). Verified non-root `UID 10001`, `18` `iptables` + `16` `ip6tables` `OUTPUT` lines (`firewall_check.ok: true`), blocked metadata/RFC1918 egress (`169.254.169.254:80`, `10.0.0.1:80`, `192.168.1.1:80`), and Playwright Profile B EIP-6963 sentinel (`stealth_globals_hidden: true`, `selected_address: "0xf729269Db8F6A2D16C954E07F574C7C04c2cC24B"`, `no_real_keys: true`).
2. **Gate 2 - Funded Bittensor Testnet (`tTAO`) NetUID 682 + Live CRv3 (`VERIFIED`):**
   - Registered `NetUID 682` (`Vantage`) on `wss://test.finney.opentensor.ai:443` (`block 8606585`, extrinsic `8606585-0006`), on-chain identity (`8606593-0005`), started subnet with `commit_reveal_weights_enabled: true` and `yuma3_enabled: true` (`8606594-0007`), `0.2 tTAO` Validator #1 + `0.4 tTAO` Validator #2 stakes (`8606609-0007`, `8616238-0006`), and live 6-UID dual-validator CRv3 cohort (`block 8616539`, `neuron_count: 6` across `4` coldkeys / `6` hotkeys; Validator #2 `8616333-0008` revealed on-chain at round `34645029`, Validator #1 `8616375-0006` committed for round `34646471`, `artifacts/phase3/testnet_proof.json`) plus Subtensor EVM Testnet `VantageThreatRegistry` (`0x44B01f2A29Ad7a0c7396686bBD56aB25c3346C42`).
3. **Gate 3 - 2-3 Physically Separate Regional Egress Hosts (`PENDING_EXTERNAL`):**
   - Deploy 1 US-DC Validator + 2 to 3 geographically distinct miner hosts (APAC, LATAM, EU) running `scripts/servers/egress_witness_server.py` and run `scripts/ops/verify_multi_region_egress.py` so `egress_verified = true` and `multi_region_independent = true` are proven on live public traffic.
4. **Gate 4 - Public Web Dashboard & Gateway URL (`PENDING_EXTERNAL`):**
   - Deploy `web/` + Rust gateway over public HTTPS and verify via `scripts/ops/checkpoint2_readiness.py --dashboard-url https://...`.

---

## Checkpoint #2 Gate: Working Prototype (Dec 13 - Dec 22, 2026 23:59 UTC+8 / 22:59 WIB)

- Connect live web inspector and Rust/Python gateway to the public Bittensor Testnet validator telemetry state (`execution_mode: "onchain_verified"`).
- Run live multi-region cloaking diff probes and record real `evidence_hash` + `set_weights` extrinsic hashes.
- Submit Working Prototype (`docs/submission/proposal-checkpoint-2.md`) via `https://xsxo494365r.typeform.com/to/tUCKuQgw` before **Dec 22, 2026 23:59 UTC+8 (22:59 WIB)**.

---

## Holiday Break (Dec 23, 2026 - Jan 3, 2027 UTC+8)

- Passive Testnet uptime monitoring for the validator and physical regional miners.
- Expand safe geo-cloaking canary fixtures and log epoch weight stability without risky architectural changes.

---

## Phase 4: Testing, Iteration & Finalization (Jan 4 - Jan 11, 2027 UTC+8)

- **Jan 4 - Jan 6:** Execute a 72-hour continuous Testnet burn-in and verify multi-validator Yuma + CRv3 weight convergence.
- **Jan 7 (Hard Code Freeze):** Freeze codebase; verify clean-clone setup (`cargo test --workspace`, `pytest -v`, `bittensor-v11`, Chromium `browser-prober`, `pnpm build`, `forge test`, secret scan).
- **Jan 8 - Jan 10:** Record a crisp 2-3 minute Demo & Pitch Video showcasing live Testnet NetUID, multi-region cloaking diff, Hard Gate + Yuma CRv3 weights, `vantage cluster`, and MV3 Pre-Click Guard interception.
- **Jan 11:** Audit all public URLs, repository README links, Testnet NetUID explorer references, and `docs/submission/submission-checklist.md` character limits.

---

## Final Submission & Reward Announcement (Jan 10 - Jan 16, 2027 UTC+8)

- **Jan 10 - Jan 12 (Final Submission Gate):** Submit complete Track 1 deliverables (Project Overview & Track, GitHub Repo & Working Prototype, Demo Video, Live Bittensor Testnet NetUID 682 + `set_weights` proof, Short Pitch) by **18:00 WIB on Jan 12, 2027** (ahead of the **23:59 UTC+8 / 22:59 WIB** deadline).
- **Jan 16, 2027 UTC+8 (23:59 UTC+8 / 22:59 WIB):** Reward Announcement ($11,000 Track 1 prize pool + Bitstarter Incubation Slot for 1st place).
