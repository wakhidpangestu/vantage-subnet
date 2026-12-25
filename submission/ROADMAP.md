# Execution Roadmap (Nov 27, 2026 - Jan 23, 2027)

All dates and cutoffs follow the official **2026 Bittensor Global Hackathon** schedule in **UTC+8**, with **WIB (UTC+7)** equivalents.

---

## Official Hackathon Timeline

| Milestone / Phase | Official Window (UTC+8) | WIB (UTC+7) Cutoff | Status |
| :--- | :--- | :--- | :--- |
| **Hackathon Window** | Nov 27, 2026 00:00 - **Jan 19, 2027 23:59** | Nov 26 23:00 - **Jan 19, 2027 22:59 WIB** | Active |
| **Phase 1: Registrations Open** | Nov 27, 2026 | Nov 27, 2026 | **Completed** |
| **Phase 2: Ideation & Technical Exploration** | Nov 30 - Dec 4, 2026 | Dec 4, 2026 | **Completed** |
| **Checkpoint #1: Project Proposal** | Nov 30 - Dec 9, 2026 | Dec 9, 2026 | **Completed** (`https://xsxo494365r.typeform.com/to/xCL8Loac`) |
| **Phase 3: Core Building Sprint** | Dec 7 - Dec 18, 2026 | Dec 18, 2026 | **Completed** (`3/4` gates verified; Gate 3 Single-Region Residential CGNAT Proven Live On-Chain) |
| **Checkpoint #2: Working Prototype** | **Dec 13 - Dec 25, 2026 23:59** | **Dec 25, 2026 22:59 WIB** | **Submitted Dec 23, 2026** (`https://xsxo494365r.typeform.com/to/tUCKuQgw`) |
| **Holiday Break** | Dec 23, 2026 - Jan 3, 2027 | Jan 3, 2027 | Active, testnet running since Dec 23 |
| **Phase 4: Testing, Iteration & Finalization** | Jan 4 - Jan 18, 2027 | Jan 18, 2027 | Upcoming (outside miners, final checks) |
| **Final Submission Cutoff** | Jan 17 - **Jan 19, 2027 23:59 UTC+8** | **Jan 19, 2027 22:59 WIB** | Internal pre-submit target **12:00 WIB** (roster lock end-of-day Jan 19 UTC+8) |
| **Live Judging Uptime Window** | **Jan 19 - Jan 23, 2027 UTC+8** | **Jan 19 - Jan 23, 2027 WIB** | Keep live Finney NetUID 682 validator & miners running continuously |
| **Reward Announcement** | **Jan 23, 2027 UTC+8** | **Jan 23, 2027 WIB** | Judging Results (`$11,000` Track 1 pool + Bitstarter slot) |

---

## Completed Foundation: Phase 1, Phase 2 & Checkpoint #1

Vantage pairs an **Option A Hybrid Rust-First 3-Tier Runtime** (`rust/crates/{vantage-core,vantage-services,vantage-cli,vantage-sim,vantage-jsbox,vantage-svm,vantage-ml}` + `rust/tlsn-witness`) with a **Thin Python Bittensor v11 CRv3 & Playwright Profile B Bridge**:
- **Rust 3-Tier Engine (`rust/`):** Tier-0 `revm 43` live EVM fork (`vantage-sim`) + `LiteSVM 0.18` Solana fork (`vantage-svm`), Tier-1 `QuickJS 2 MiB` honey wallet (`vantage-jsbox`) + `tract-onnx` domain classifier (`vantage-ml`), Tier-2 `vantage-tlsn` MPC-TLS notary/prover (`rust/tlsn-witness`), `tokio` + `axum` pre-click wallet firewall (`/v1/check`, `/v1/rpc`, `/v1/scan`, `/v1/feed`, `/v1/merkle/*`), anti-SSRF DNS-pinned prober, `rusqlite` WAL `BEGIN IMMEDIATE` storage, NIST FIPS 204 `ML-DSA-65` + `Ed25519` PQC, PBQC RTT bounds, and `vantage cluster` / `vantage relay` / `vantage bench`.
- **Bittensor v11 Core, ASN Verifier & Fail-Closed Auth (`subnet/`):** `VantageProbeSynapse`, `CallerGuard` fail-closed sr25519/Ed25519 auth with `payload_digest` and replay nonce defense, `subnet/asn_verifier.py` (`0.25x` datacenter override across 26 cloud/VPS ASNs & CIDRs, `0.50x` unverified cap), `subnet/asymmetric_consensus.py`, `subnet/relay.py` CGNAT pull worker, `subnet/tlsn_witness.py`, and `bt.Wallet` / `bt.Subtensor` / `bt.ServeAxon` / `bt.metagraph.fetch` / `bt.SetWeights` / `bt.CommitWeights` (`CRv3` / `bittensor-drand`).
- **Consumer Wedge, Registry v3 & 6-Job CI Matrix (`854` Unique Automated Tests):** Chrome MV3 Pre-Click Guard (`clients/extension/`), Telegram Guard (`@vantage_subnet_bot`), zero-dep Python/JS integrator quickstarts (`examples/`), MCP JSON-RPC 2.0 server (`api/mcp_server.py`), 3-pass audit-hardened `VantageThreatRegistry.sol` v3 on Chain 945 (`0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`, `77/77` Foundry tests), 5-route Next.js 16 App Router UI (`https://vantage-subnet.vercel.app`, `62/62` Web tests), `202` Rust Cargo tests + `19` Rust-Python parity tests, and `513` unique Python tests (`38` `bittensor-v11` + `18` `browser-prober` zero-skip in dedicated CI jobs).
- **Checkpoint #1 (`Dec 9, 2026`):** Completed and archived in [`submission/PROPOSAL_CHECKPOINT_1.md`](PROPOSAL_CHECKPOINT_1.md) and [`submission/Vantage_Checkpoint_1_Proposal.pdf`](Vantage_Checkpoint_1_Proposal.pdf).

---

## Phase 3: Core Building Sprint (`3/4` Verified; Gate 3 Single-Region Residential CGNAT Proven Live On-Chain)

1. **Gate 1 - Live Docker Sandbox Runtime (`VERIFIED`, Dec 7, 2026 `19:32 UTC`):**
   - `artifacts/phase3/docker_sandbox_proof.json` verifies non-root `UID 10001`, `18` `iptables` + `16` `ip6tables` `OUTPUT` lines, blocked metadata/RFC1918 egress, and hardened Playwright Profile B EIP-6963 sentinel (`0xf729269Db8F6A2D16C954E07F574C7C04c2cC24B`, zero private keys).
2. **Gate 2 - Funded Bittensor Testnet (`tTAO`) NetUID 682 + Mechanism v2 + Residential CGNAT + Chain 945 v3 (`VERIFIED`):**
   - `NetUID 682` (`Vantage`) on `wss://test.finney.opentensor.ai:443` (Dec 15 settled `last_step = 8,664,943` / `head_block = 8,664,964`: `neuron_count: 8` across `6` coldkeys / `8` hotkeys, Residential CGNAT `UID 4` [`AS142319`, `1.0x` via `vantage relay`] = `0.828061` [`122.2236` TAO-alpha], `UID 0` reserve burn = `0.085161` [`160.1710` TAO-alpha], Azure Indonesia `UID 6` `0.25x` = `0.083528`, Azure HK `UID 7` `0.25x` = `0.003220`; CRv3 commits `8664293-0009`, `8664432-0006`, `8664541-0006`, `9` live blind canaries, Epoch 43 `80.33%` reserve-burn fallback archived in `artifacts/phase3/testnet_proof.json`), plus live Subtensor EVM Chain 945 `VantageThreatRegistry.sol` v3 (`0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`, block `8649830`, `77/77` Foundry verified in `artifacts/phase3/evm_registry_v3_proof.json`).
3. **Gate 3 - Residential Egress & Multi-Region Expansion (`SINGLE-REGION LIVE ON-CHAIN; MULTI-REGION PLANNED`):**
   - Single-region Residential CGNAT (`APAC-ID`, `UID 4`, `AS142319`, `1.0x`) vs Datacenter (`UID 6`/`7`, `0.25x`) is proven live on-chain via `vantage relay`; multi-region expansion to independent community residential/mobile operators (`LATAM-BR`, `EU-DE`, etc.) + signed `egress_proof.json` remains planned for the Dec 23 - Jan 23 continuous window and post-hackathon rollout.
4. **Gate 4 - Public Web Dashboard & Gateway URL (`VERIFIED`):**
   - Live HTTPS web portal deployed 24/7 at `https://vantage-subnet.vercel.app` (`live_finney_rpc` + Dec 15 fallback snapshot mode whenever the Azure gateway does not answer, and `live_gateway` -> `https://48-193-41-41.sslip.io` when online).

---

## Checkpoint #2 Gate: Working Prototype (Submitted Dec 23, 2026; window closes Dec 25, 2026 23:59 UTC+8 / 22:59 WIB)

- Submitted Working Prototype dossier ([`submission/PROPOSAL_CHECKPOINT_2.md`](PROPOSAL_CHECKPOINT_2.md) & [`submission/Vantage_Checkpoint_2_Prototype.pdf`](Vantage_Checkpoint_2_Prototype.pdf)) via `https://xsxo494365r.typeform.com/to/tUCKuQgw` before **Dec 25, 2026 23:59 UTC+8 (22:59 WIB)**.
- **Done `[VERIFIED]` (Stage B code, Python + Rust, see [`docs/mechanism.md`](../docs/mechanism.md) section 4):** `btauth/1` + `receiver_hotkey` binding, per-miner `(task_id, 128-bit nonce)` parallel dispatch, hotkey-bound canary beacons, `(uid, hotkey)` state reset on UID recycling, fail-closed `observed_latency_ms`, LRU `MAX_LAST_PROBED`, `WEIGHTS_POWER = 2.0`, `evaluate_asymmetric_consensus` wired into `evaluate_step`, header-less canaries at the same `probe_tier` as organic probes, `--cheat-fraction` + `tests/e2e/test_cheater_miner_e2e.py`, `bittensor==11.3.11` with `version_key=SPEC_VERSION`, and `configure-crv3` applying all Track 1 hyperparameters.
- **Done `[VERIFIED]` (On-chain NetUID 682 hyperparameters & Dec 15 Mechanism v2 + Residential CGNAT settlement):** `liquid_alpha_enabled=True` (`8652966-0009`), `weights_version=2010` (`8652969-0007`), `commit_reveal_weights_enabled=True (period=1)`, `yuma3_enabled=True`, `immunity_period=5000`, and Dec 15 settled emissions at `last_step = 8,664,943` (`UID 4` `1.0x` Residential CGNAT = `0.828061` / `122.2236` TAO-alpha, `UID 0` reserve burn = `0.085161` / `160.1710` TAO-alpha, Azure Indonesia `UID 6` `0.25x` = `0.083528`, Azure HK `UID 7` `0.25x` = `0.003220`, `9` live blind canaries, and Epoch 43 `80.33%` reserve-burn fallback). Remaining operator step before final judging: retire legacy `UID 2`/`3` and expand community residential miners to additional regions (`LATAM-BR`, `EU-DE`, etc.) during the Dec 23 - Jan 23 window.

---

## Holiday Break (Dec 23, 2026 - Jan 3, 2027 UTC+8)

- NetUID 682 runs without a break since Dec 23, 2026: validator, two cloud miners and the gateway, plus one home miner while its operator's laptop is on.
- Since Dec 24, 2026 a URL typed in the portal is opened by the two cloud miners.
- Since Dec 25, 2026 an outside miner can join without our help: `vantage-join` checks the setup and starts mining ([guide](../docs/miner-guide.md)). Nobody outside the project has joined yet.

---

## Phase 4: Testing, Iteration & Finalization (Jan 4 - Jan 18, 2027 UTC+8)

- **Jan 4 - Jan 10:** Publish results from the continuous run on NetUID 682 and onboard outside miners.
- **Jan 14 (Hard Code Freeze):** Freeze codebase; verify clean-clone setup (`make install && make test && make e2e && make test-foundry`, secret scan, 6/6 CI green).
- **Jan 15 - Jan 17:** Refresh the [pitch](https://youtu.be/QcQGquOzdqk) and [demo](https://youtu.be/C5SYoOmjCgY) videos if results changed.
- **Jan 18:** Audit all public URLs (`https://vantage-subnet.vercel.app`, GitHub repo, NetUID 682 explorer, Chain 945 v3 contract) and [`submission/SUBMISSION_CHECKLIST.md`](SUBMISSION_CHECKLIST.md) character limits.

---

## Final Submission & Judging Uptime Window (Jan 17 - Jan 23, 2027 UTC+8)

- **Jan 17 - Jan 19 (Final Submission Cutoff):** Submit complete Track 1 deliverables (Project Overview, GitHub Repo & Working Prototype, Demo Video, Live Finney Testnet `NetUID 682` + `set_weights` proof, Short Pitch) by **12:00 WIB internal pre-submit target** ahead of the official **January 19, 2027, 23:59 UTC+8 (22:59 WIB)** cutoff (roster lock end-of-day Jan 19, 2027 UTC+8).
- **Jan 19 - Jan 23, 2027 (Judging Window):** Keep live Finney Testnet `NetUID 682` validator and miner neurons continuously running (`bt.ServeAxon` + active CRv3 weight setting) throughout judging.
- **Jan 23, 2027 UTC+8:** Reward Announcement (`$11,000` Track 1 prize pool + Bitstarter Incubation Slot for 1st place).
