# HackQuest Submission Checklist (2026 Bittensor Global Hackathon)

Official deadlines are in **UTC+8**, with **WIB (UTC+7)** equivalents.

---

## Official Schedule & Submission Links

| Gate / Phase | Official Window (UTC+8) | WIB (UTC+7) Deadline | Submission Link / Deliverables |
| :--- | :--- | :--- | :--- |
| **Hackathon Window** | Nov 27, 2026 00:00 - **Jan 12, 2027 15:59** | **Jan 12, 2027 14:59 WIB** | Full 2026 Bittensor Global Hackathon building window |
| **Phase 1: Registrations Open** | Nov 27, 2026 | Nov 27, 2026 | Track 1 registration completed |
| **Phase 2: Ideation & Technical Exploration** | Nov 30 - Dec 4, 2026 | Dec 4, 2026 | Architecture, incentive math, Bittensor v11 + Option A Rust-first design |
| **Checkpoint #1: Project Proposal** | Nov 30 - Dec 9, 2026 | Dec 9, 2026 | **Completed** (`https://xsxo494365r.typeform.com/to/xCL8Loac`) |
| **Phase 3: Core Building Sprint** | Dec 7 - Dec 18, 2026 | Dec 18, 2026 | Live NetUID 682 + CRv3, Docker UID 10001, Chain 945 v3, Vercel portal (`3/4` Verified; Gate 3 egress hosts `PENDING_EXTERNAL`) |
| **Checkpoint #2: Working Prototype** | **Dec 13 - Dec 22, 2026 23:59** | **Dec 22, 2026 22:59 WIB** | **Active / Current Gate** (`https://xsxo494365r.typeform.com/to/tUCKuQgw`) |
| **Holiday Break** | Dec 23, 2026 - Jan 3, 2027 | Jan 3, 2027 | Passive Testnet uptime monitoring |
| **Phase 4: Testing, Iteration & Finalization** | Jan 4 - Jan 11, 2027 | Jan 11, 2027 | Stage B hardening, 72-hour burn-in, Demo Video, clean-clone check (`make install && make test && make e2e`) |
| **Final Submission Cutoff** | Jan 10 - **Jan 12, 2027 15:59 UTC+8** | **Jan 12, 2027 14:59 WIB** | HackQuest Portal (internal pre-submit target **12:00 WIB**; roster lock end-of-day Jan 12 UTC+8) |
| **Live Testnet Judging Window** | **Jan 12 - Jan 16, 2027 UTC+8** | **Jan 12 - Jan 16, 2027 WIB** | Keep Finney Testnet `NetUID 682` validator & miners running continuously |
| **Reward Announcement** | **Jan 16, 2027 UTC+8** | **Jan 16, 2027 WIB** | Track 1 Pool: `$11,000` (`$7k` 1st + Bitstarter, `$2k` 2nd, `$1k` 3rd, `10x $100`) |

---

## Checkpoint #1 Typeform Questions (`xCL8Loac`, Completed Dec 9, 2026)

Archived in [`submission/PROPOSAL_CHECKPOINT_1.md`](PROPOSAL_CHECKPOINT_1.md) (PDF: [`submission/Vantage_Checkpoint_1_Proposal.pdf`](Vantage_Checkpoint_1_Proposal.pdf)) and [`submission/SUBMISSION_ANSWERS.md`](SUBMISSION_ANSWERS.md):

- [x] **1. Your Name:** `Wakhid Pangestu`
- [x] **2. Project Name:** `Vantage`
- [x] **3. Your Telegram Account:** Operator Telegram handle (entered on form)
- [x] **4. Your E-mail Address:** `wakhidpangestu1@gmail.com`
- [x] **5. Project Description:** Short (288 chars) + full description
- [x] **6. Selected Track:** `Track 1: Build a Subnet`
- [x] **7. Doc Link:** `submission/Vantage_Checkpoint_1_Proposal.pdf`

---

## Checkpoint #2 Working Prototype (`tUCKuQgw`, Active Gate - Due Dec 22, 2026 23:59 UTC+8 / 22:59 WIB)

Comprehensive prototype dossier is ready in [`submission/PROPOSAL_CHECKPOINT_2.md`](PROPOSAL_CHECKPOINT_2.md) (PDF: [`submission/Vantage_Checkpoint_2_Prototype.pdf`](Vantage_Checkpoint_2_Prototype.pdf)) and [`submission/PITCH_DECK.md`](PITCH_DECK.md):

- [x] Working local cluster, 3-tier Rust runtime, offline prover & `Makefile` verified (`make install && make test && make e2e && make prove-mechanism && make test-foundry`; **`751` unique automated tests** across 6 CI jobs: `187` Cargo + `451` unique Python + `77/77` Foundry + `36/36` Web; `0/20` [`0.0%`] live Top-20 DeFi FPR; `20/20` wild drainer recall; `15/15` attacks neutralized with `0 / 1,000,000` Py/Rust/TS drift)
- [x] Formal mechanism spec & honest boundaries authored in [`docs/mechanism.md`](../docs/mechanism.md) and [`docs/LIMITATIONS.md`](../docs/LIMITATIONS.md) (Single-Mech + Liquid Alpha rationale, verifier-vs-solver asymmetric cost proof, 15-row red-team matrix, Mechanism v2 Reserve Burn UID 0 / 5-type blind canaries / cross-prefix collusion / false-positive penalty parity-locked across Python, Rust and TypeScript, `18% / 41% / 41%` emission rationale, Yuma3 collusion proof)
- [x] Live Bittensor Testnet `NetUID 682` + Post-Reveal CRv3 (`bittensor-drand`) + Subtensor EVM Chain 945 `VantageThreatRegistry.sol` v3 (`artifacts/phase3/testnet_proof.json`, live `block 8655986` / `last_step 8655943`, `neuron_count: 8`, Azure `UID 6` [`0.9679` / `142.87 TAO-alpha`] & `UID 7` [`0.0321` / `4.73 TAO-alpha`] earning live on-chain incentives on independent coldkeys, legacy `UID 2-5 = 0.0000`; historical dual-validator CRv3 `8616375-0006` & `8616333-0008` preserved; `artifacts/phase3/evm_registry_v3_proof.json`, `0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`)
- [x] Live Docker browser sandbox firewall runtime proof (`artifacts/phase3/docker_sandbox_proof.json`, non-root `UID 10001`, `18 iptables + 16 ip6tables` `OUTPUT` lines, `stealth_globals_hidden: true`, `0xf729269Db8F6A2D16C954E07F574C7C04c2cC24B`)
- [x] Public dashboard HTTPS portal deployed at `https://vantage-subnet.vercel.app` (Gate 4 `VERIFIED`, navbar **Try** dropdown for Chrome MV3 extension + `@vantage_subnet_bot` Telegram Guard + Docs, zero-dep integrator quickstarts in `examples/`, `statusMode: live_gateway` when Azure VM is online) + upgraded Chrome MV3 extension verified in live Chromium E2E
- [ ] 2-3 physically separate regional egress hosts running `scripts/servers/egress_witness_server.py` (Gate 3 `PENDING_EXTERNAL`)

---

## Final Submission Form Fields (Due Jan 12, 2027 15:59 UTC+8 / 14:59 WIB; Pre-Submit Target 12:00 WIB)

- [ ] **Select the Project to Submit\*:** `Vantage`
- [ ] **Which Prize Track Do You Belong To\*:** `Build a Subnet`
- [ ] **Selected Track\*:** `Build a subnet`
- [ ] **Custom Track:** `Build a Subnet`
- [ ] **Your Name\*** (max 300 chars): `Wakhid Pangestu`
- [ ] **Project Name\*** (max 300 chars): `Vantage`
- [ ] **Telegram Account\*** (max 300 chars): Verified operator Telegram handle (entered on HackQuest form)
- [ ] **E-mail Address\*** (max 300 chars): `wakhidpangestu1@gmail.com`
- [ ] **GitHub Repository Link\*** (max 300 chars): `https://github.com/wakhidpangestu/vantage-subnet`
- [ ] **Project Description\*** (max 300 chars): Concise pitch within 300 chars (`288` chars ready in [`submission/SUBMISSION_ANSWERS.md`](SUBMISSION_ANSWERS.md))
- [ ] **Project URL\*** (max 300 chars): `https://vantage-subnet.vercel.app`
- [ ] **Wallet Address\*** (max 300 chars): Non-custodial USDC payout address (entered securely on HackQuest form)
- [ ] **Anything else you'd like us to know? (Optional)** (max 300 chars): Scope disclosures & 6-job CI summary (`286` chars ready in [`submission/SUBMISSION_ANSWERS.md`](SUBMISSION_ANSWERS.md))
- [ ] **Testnet NetUID** (max 300 chars): Live Finney Testnet `NetUID 682` + dual-validator CRv3 proof + Chain 945 v3 `0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`
- [ ] **Demo & Pitch Video Link\*** (max 300 chars): Public YouTube links live: [Pitch Video (03:16)](https://youtu.be/4Mb46bpT8Qk) and [Live Demo Video (03:20)](https://youtu.be/cVYTs8IU5oM) (script: [`submission/DEMO_VIDEO_SCRIPT.md`](DEMO_VIDEO_SCRIPT.md))
- [ ] **Live Judging Uptime Check (Jan 12 - Jan 16, 2027):** Verify Finney `NetUID 682` validator & miners remain continuously online throughout judging

---

## Track 1 Judging Rubric Reference

- **Incentive Mechanism Design:** 30% ([`docs/mechanism.md`](../docs/mechanism.md), [`docs/incentive-design.md`](../docs/incentive-design.md))
- **Technical Execution:** 25% ([`docs/architecture.md`](../docs/architecture.md), [`Makefile`](../Makefile), `751` CI tests)
- **Market Relevance & Commercial Potential:** 15% ([`submission/GTM_PITCH.md`](GTM_PITCH.md), [`submission/PITCH_DECK.md`](PITCH_DECK.md))
- **Suitability for Bittensor:** 10% ([`docs/mechanism.md`](../docs/mechanism.md), Finney `NetUID 682`)
- **Scalability & Economic Sustainability:** 10% ([`docs/economics.md`](../docs/economics.md))
- **Go-To-Market Strategy:** 10% ([`submission/GTM_PITCH.md`](GTM_PITCH.md))
