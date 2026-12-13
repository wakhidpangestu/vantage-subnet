# Execution Roadmap (Nov 27, 2026 - Jan 16, 2027)

All dates and cutoffs follow the official **2026 Bittensor Global Hackathon** schedule in **UTC+8**, with **WIB (UTC+7)** equivalents.

---

## Official Hackathon Timeline

| Milestone / Phase | Official Window (UTC+8) | WIB (UTC+7) Cutoff | Status |
| :--- | :--- | :--- | :--- |
| **Hackathon Window** | Nov 27, 2026 00:00 - **Jan 12, 2027 15:59** | Nov 26 23:00 - **Jan 12, 2027 14:59 WIB** | Active |
| **Phase 1: Registrations Open** | Nov 27, 2026 | Nov 27, 2026 | **Completed** |
| **Phase 2: Ideation & Technical Exploration** | Nov 30 - Dec 4, 2026 | Dec 4, 2026 | **Completed** |
| **Checkpoint #1: Project Proposal** | Nov 30 - Dec 9, 2026 | Dec 9, 2026 | **Completed** (`https://xsxo494365r.typeform.com/to/xCL8Loac`) |
| **Phase 3: Core Building Sprint** | Dec 7 - Dec 18, 2026 | Dec 18, 2026 | In Progress (`3/4` Verified, `1/4` `PENDING_EXTERNAL`) |
| **Checkpoint #2: Working Prototype** | **Dec 13 - Dec 22, 2026 23:59** | **Dec 22, 2026 22:59 WIB** | **Active / Current Gate** (`https://xsxo494365r.typeform.com/to/tUCKuQgw`) |
| **Holiday Break** | Dec 23, 2026 - Jan 3, 2027 | Jan 3, 2027 | Passive Testnet Monitoring |
| **Phase 4: Testing, Iteration & Finalization** | Jan 4 - Jan 11, 2027 | Jan 11, 2027 | Upcoming (Stage B hardening + 72h Testnet burn-in) |
| **Final Submission Cutoff** | Jan 10 - **Jan 12, 2027 15:59 UTC+8** | **Jan 12, 2027 14:59 WIB** | Internal pre-submit target **12:00 WIB** (roster lock end-of-day Jan 12 UTC+8) |
| **Live Judging Uptime Window** | **Jan 12 - Jan 16, 2027 UTC+8** | **Jan 12 - Jan 16, 2027 WIB** | Keep live Finney NetUID 682 validator & miners running continuously |
| **Reward Announcement** | **Jan 16, 2027 UTC+8** | **Jan 16, 2027 WIB** | Judging Results (`$11,000` Track 1 pool + Bitstarter slot) |

---

## Completed Foundation: Phase 1, Phase 2 & Checkpoint #1

Vantage pairs an **Option A Hybrid Rust-First 3-Tier Runtime** (`rust/crates/{vantage-core,vantage-services,vantage-cli,vantage-sim,vantage-jsbox,vantage-svm,vantage-ml}` + `rust/tlsn-witness`) with a **Thin Python Bittensor v11 CRv3 & Playwright Profile B Bridge**:
- **Rust 3-Tier Engine (`rust/`):** Tier-0 `revm 43` live EVM fork (`vantage-sim`) + `LiteSVM 0.18` Solana fork (`vantage-svm`), Tier-1 `QuickJS 2 MiB` honey wallet (`vantage-jsbox`) + `tract-onnx` domain classifier (`vantage-ml`), Tier-2 `vantage-tlsn` MPC-TLS notary/prover (`rust/tlsn-witness`), `tokio` + `axum` pre-click wallet firewall (`/v1/check`, `/v1/rpc`, `/v1/scan`, `/v1/feed`, `/v1/merkle/*`), anti-SSRF DNS-pinned prober, `rusqlite` WAL `BEGIN IMMEDIATE` storage, NIST FIPS 204 `ML-DSA-65` + `Ed25519` PQC, PBQC RTT bounds, and `vantage cluster` / `vantage relay` / `vantage bench`.
- **Bittensor v11 Core, ASN Verifier & Fail-Closed Auth (`subnet/`):** `VantageProbeSynapse`, `CallerGuard` fail-closed sr25519/Ed25519 auth with `payload_digest` and replay nonce defense, `subnet/asn_verifier.py` (`0.25x` datacenter override across 26 cloud/VPS ASNs & CIDRs, `0.50x` unverified cap), `subnet/asymmetric_consensus.py`, `subnet/relay.py` CGNAT pull worker, `subnet/tlsn_witness.py`, and `bt.Wallet` / `bt.Subtensor` / `bt.ServeAxon` / `bt.metagraph.fetch` / `bt.set_weights` (`CRv3` / `bittensor-drand`).
- **Consumer Wedge, Registry v3 & 6-Job CI Matrix (`624` Unique Automated Tests):** Chrome MV3 Pre-Click Guard (`clients/extension/`), MCP JSON-RPC 2.0 server (`api/mcp_server.py`), 3-pass audit-hardened `VantageThreatRegistry.sol` v3 on Chain 945 (`0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`, `77/77` Foundry tests), 4-route Next.js 16 App Router UI (`https://vantage-subnet.vercel.app`, `16/16` Web tests), `160` Rust Cargo tests + `11` Rust-Python parity tests, and `371` unique Python tests (`36` `bittensor-v11` + `17` `browser-prober` zero-skip in dedicated CI jobs).
- **Checkpoint #1 (`Dec 9, 2026`):** Completed and archived in [`submission/PROPOSAL_CHECKPOINT_1.md`](PROPOSAL_CHECKPOINT_1.md) and [`submission/Vantage_Checkpoint_1_Proposal.pdf`](Vantage_Checkpoint_1_Proposal.pdf).

---

## Phase 3: Core Building Sprint (`3/4` External Gates Verified, `1/4` Remaining)

1. **Gate 1 - Live Docker Sandbox Runtime (`VERIFIED`, Dec 7, 2026 `19:32 UTC`):**
   - `artifacts/phase3/docker_sandbox_proof.json` verifies non-root `UID 10001`, `18` `iptables` + `16` `ip6tables` `OUTPUT` lines, blocked metadata/RFC1918 egress, and hardened Playwright Profile B EIP-6963 sentinel (`0xf729269Db8F6A2D16C954E07F574C7C04c2cC24B`, zero private keys).
2. **Gate 2 - Funded Bittensor Testnet (`tTAO`) NetUID 682 + Dual-Validator CRv3 + Chain 945 v3 (`VERIFIED`):**
   - `NetUID 682` (`Vantage`) on `wss://test.finney.opentensor.ai:443` (`block 8616539`, `neuron_count: 6` across `4` coldkeys / `6` hotkeys, Validator #2 `8616333-0008` revealed on-chain at round `34645029`, Validator #1 `8616375-0006` committed for round `34646471`, `artifacts/phase3/testnet_proof.json`), plus live Subtensor EVM Chain 945 `VantageThreatRegistry.sol` v3 (`0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`, block `8649830`, `77/77` Foundry verified in `artifacts/phase3/evm_registry_v3_proof.json`).
3. **Gate 3 - 2-3 Physically Separate Regional Egress Hosts (`PENDING_EXTERNAL`):**
   - Provision 2-3 physically separate VPS/residential hosts running `scripts/servers/egress_witness_server.py` (or `vantage witness`) and regional miners (`egress_verified = true`, `multi_region_independent = true`).
4. **Gate 4 - Public Web Dashboard & Gateway URL (`VERIFIED`):**
   - Live HTTPS web portal deployed at `https://vantage-subnet.vercel.app` (`web/` Next.js 16 App Router UI + `/api/gateway/[...path]` proxy + live `/api/subnet-status` Finney NetUID 682 & Chain 945 v3 telemetry).

---

## Checkpoint #2 Gate: Working Prototype (Active / Current Gate - Due Dec 22, 2026 23:59 UTC+8 / 22:59 WIB)

- Submit Working Prototype dossier ([`submission/PROPOSAL_CHECKPOINT_2.md`](PROPOSAL_CHECKPOINT_2.md) & [`submission/Vantage_Checkpoint_2_Prototype.pdf`](Vantage_Checkpoint_2_Prototype.pdf)) via `https://xsxo494365r.typeform.com/to/tUCKuQgw` before **Dec 22, 2026 23:59 UTC+8 (22:59 WIB)**.
- Complete Stage B protocol hardening items tracked in [`docs/mechanism.md`](../docs/mechanism.md): `btauth/1` receiver hotkey binding, per-miner distinct `(task_id, nonce)` parallel dispatch, `(uid, hotkey)` EMA reset on UID recycling, fail-closed `observed_latency_ms`, `evaluate_asymmetric_consensus` wiring into `BaseValidator.evaluate_step`, canary `probe_tier`/`VANTAGE_CANARY_HOSTS` production parity, `--cheat-fraction` CLI + `tests/e2e/test_cheater_miner_e2e.py`, and NetUID 682 operational upgrades (`liquid_alpha_enabled=True` + independent coldkey re-registration for `UID 2` and `UID 3`).

---

## Holiday Break (Dec 23, 2026 - Jan 3, 2027 UTC+8)

- Passive Testnet uptime monitoring for NetUID 682 validators and regional miners.
- Expand neutral canary fixtures and log epoch weight stability without breaking protocol changes.

---

## Phase 4: Testing, Iteration & Finalization (Jan 4 - Jan 11, 2027 UTC+8)

- **Jan 4 - Jan 6:** Execute 72-hour continuous Testnet burn-in on NetUID 682 and verify multi-validator Yuma3 + CRv3 weight convergence.
- **Jan 7 (Hard Code Freeze):** Freeze codebase; verify clean-clone setup (`make install && make test && make e2e && make test-foundry`, secret scan, 6/6 CI green).
- **Jan 8 - Jan 10:** Record crisp 2m 45s Demo & Pitch Video following [`submission/DEMO_VIDEO_SCRIPT.md`](DEMO_VIDEO_SCRIPT.md).
- **Jan 11:** Audit all public URLs (`https://vantage-subnet.vercel.app`, GitHub repo, NetUID 682 explorer, Chain 945 v3 contract) and [`submission/SUBMISSION_CHECKLIST.md`](SUBMISSION_CHECKLIST.md) character limits.

---

## Final Submission & Judging Uptime Window (Jan 10 - Jan 16, 2027 UTC+8)

- **Jan 10 - Jan 12 (Final Submission Cutoff):** Submit complete Track 1 deliverables (Project Overview, GitHub Repo & Working Prototype, Demo Video, Live Finney Testnet `NetUID 682` + `set_weights` proof, Short Pitch) by **12:00 WIB internal pre-submit target** ahead of the official **January 12, 2027, 15:59 UTC+8 (14:59 WIB)** cutoff (roster lock end-of-day Jan 12, 2027 UTC+8).
- **Jan 12 - Jan 16, 2027 (Judging Window):** Keep live Finney Testnet `NetUID 682` validator and miner neurons continuously running (`bt.ServeAxon` + active CRv3 weight setting) throughout judging.
- **Jan 16, 2027 UTC+8:** Reward Announcement (`$11,000` Track 1 prize pool + Bitstarter Incubation Slot for 1st place).
