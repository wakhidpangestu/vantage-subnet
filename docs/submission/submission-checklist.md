# HackQuest Submission Checklist (2026 Bittensor Global Hackathon)

Official deadlines are in **UTC+8** (`00:00 UTC+8 = 23:00 WIB prev day`, `23:59 UTC+8 = 22:59 WIB`).

---

## Official Schedule & Submission Links

| Gate / Phase | Official Window (UTC+8) | WIB (UTC+7) Deadline | Submission Link / Deliverables |
| :--- | :--- | :--- | :--- |
| **Hackathon Window** | Nov 27, 2026 00:00 - Jan 12, 2027 23:59 | Jan 12, 2027 22:59 WIB | Full 2026 Bittensor Global Hackathon window |
| **Phase 1: Registrations Open** | Nov 27, 2026 00:00 - Nov 27, 2026 23:59 | Nov 27, 2026 22:59 WIB | Track 1 registration completed |
| **Phase 2: Ideation & Technical Exploration** | Nov 30, 2026 00:00 - Dec 4, 2026 23:59 | Dec 4, 2026 22:59 WIB | Architecture, incentive math, Bittensor v11 + Option A Rust-first design |
| **Checkpoint #1: Project Proposal** | Nov 30, 2026 - **Dec 9, 2026 23:59** | **Dec 9, 2026 22:59 WIB** | Typeform: `https://xsxo494365r.typeform.com/to/xCL8Loac` |
| **Phase 3: Core Building Sprint** | Dec 7, 2026 00:00 - Dec 18, 2026 23:59 | Dec 18, 2026 22:59 WIB | Live Testnet NetUID + CRv3, 2-3 physical egress hosts, Docker firewall run |
| **Checkpoint #2: Working Prototype** | Dec 13, 2026 - **Dec 22, 2026 23:59** | **Dec 22, 2026 22:59 WIB** | Typeform: `https://xsxo494365r.typeform.com/to/tUCKuQgw` |
| **Holiday Break** | Dec 23, 2026 - Jan 3, 2027 | Jan 3, 2027 22:59 WIB | Passive Testnet uptime monitoring |
| **Phase 4: Testing, Iteration & Finalization** | Jan 4, 2027 - Jan 11, 2027 | Jan 11, 2027 22:59 WIB | 72-hour burn-in, Demo Video, clean-clone check (`cargo test --workspace` + `pytest -v`) |
| **Final Submission** | Jan 10, 2027 - **Jan 12, 2027 23:59** | **Jan 12, 2027 22:59 WIB** | HackQuest Portal (target submit by 18:00 WIB) |
| **Reward Announcement** | **Jan 16, 2027 UTC+8** | **Jan 16, 2027 22:59 WIB** | Track 1 Pool: `$11,000` (`$7k` 1st + Bitstarter, `$2k` 2nd, `$1k` 3rd, `10x $100`) |

---

## Checkpoint #1 Typeform Questions (`xCL8Loac`, Due Dec 9, 2026 23:59 UTC+8 / 22:59 WIB)

Ready-to-paste content is in [docs/submission/proposal-checkpoint-1.md](proposal-checkpoint-1.md) (Q7 PDF at [docs/submission/Vantage_Checkpoint_1_Proposal.pdf](Vantage_Checkpoint_1_Proposal.pdf)) and [docs/submission/submission-answers.md](submission-answers.md):

- [ ] **1. Your Name:** `Wakhid Pangestu`
- [ ] **2. Project Name:** `Vantage`
- [ ] **3. Your Telegram Account:** `@...`
- [ ] **4. Your E-mail Address:** Contact email
- [ ] **5. Project Description:** Short (288 chars) + full description
- [ ] **6. Selected Track:** `Track 1: Build a Subnet`
- [ ] **7. Doc Link:** `docs/submission/Vantage_Checkpoint_1_Proposal.pdf` (proposed solution, technical architecture, Bittensor v11.3.8 integration plan, and initial roadmap)

---

## Checkpoint #2 Working Prototype (`tUCKuQgw`, Due Dec 22, 2026 23:59 UTC+8 / 22:59 WIB)

Comprehensive prototype dossier is ready in [docs/submission/proposal-checkpoint-2.md](proposal-checkpoint-2.md) and [docs/submission/pitch-deck.md](pitch-deck.md):

- [x] Working local cluster & Rust benchmark verified (`vantage cluster` / `cargo run --manifest-path rust/Cargo.toml -p vantage-cli -- cluster`, `validator_consensus`, 5 regional miners, `/permit2-kit`, `/seaport-kit`, `/clean`, Linux CI `vantage bench`: `30.68 us` / `2.37 us` / `95.86 us`; local Windows baseline `51.58 us` / `3.65 us` / `204.85 us`; `622` unique automated tests across 6 CI jobs; `0.0%` Top-20 Live DeFi FPR)
- [x] Live Bittensor Testnet NetUID 682 + Multi-UID Dual-Validator CRv3 (`bittensor-drand`) + Subtensor EVM `VantageThreatRegistry.sol` v3 (`artifacts/phase3/testnet_proof.json`, `neuron_count: 6`, dual-validator CRv3 `8616375-0006` & `8616333-0008`, `artifacts/phase3/evm_registry_v3_proof.json`, `0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`)
- [ ] 2-3 physical multi-region egress hosts running `scripts/servers/egress_witness_server.py` (Gate 3)
- [x] Live Docker browser sandbox firewall runtime proof (`artifacts/phase3/docker_sandbox_proof.json`, non-root `UID 10001`, `18 iptables + 16 ip6tables` `OUTPUT` lines, `stealth_globals_hidden: true`, `0xf729269Db8F6A2D16C954E07F574C7C04c2cC24B`)
- [ ] Public dashboard / API URL and upgraded Chrome MV3 extension demo (Gate 4)

---

## Final Submission Form Fields (Due Jan 12, 2027 23:59 UTC+8 / 22:59 WIB)

- [ ] **Select the Project to Submit\*:** Select HackQuest project entry (`Vantage`)
- [ ] **Which Prize Track Do You Belong To\*:** `Build a Subnet`
- [ ] **Selected Track\*:** `Build a subnet`
- [ ] **Custom Track:** `Build a Subnet`
- [ ] **Your Name\*** (max 300 chars): `Wakhid Pangestu`
- [ ] **Project Name\*** (max 300 chars): `Vantage`
- [ ] **Telegram Account\*** (max 300 chars): `@...`
- [ ] **E-mail Address\*** (max 300 chars): Contact email
- [ ] **GitHub Repository Link\*** (max 300 chars): `https://github.com/wakhidpangestu/vantage-subnet`
- [ ] **Project Description\*** (max 300 chars): Concise pitch within 300 chars (288 chars ready in `submission-answers.md`)
- [ ] **Project URL\*** (max 300 chars): Live dashboard / docs URL
- [ ] **Wallet Address\*** (max 300 chars): Non-custodial USDC wallet address for prize payout
- [ ] **Anything else you'd like us to know? (Optional)** (max 300 chars): Scope disclosures & 6-job CI summary (277 chars ready in `submission-answers.md`)
- [ ] **Testnet NetUID** (max 300 chars): Live Bittensor Testnet NetUID + included `set_weights` proof (required for Track 1)
- [ ] **Demo & Pitch Video Link\*** (max 300 chars): 2-3 minute walkthrough + pitch video link

---

## Track 1 Judging Rubric Reference

- **Incentive Mechanism Design:** 30%
- **Technical Execution:** 25%
- **Market Relevance & Commercial Potential:** 15%
- **Suitability for Bittensor:** 10%
- **Scalability & Economic Sustainability:** 10%
- **Go-To-Market Strategy:** 10%
