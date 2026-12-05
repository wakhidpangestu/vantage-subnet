# HackQuest Submission Checklist (2026 Bittensor Global Hackathon)

Official deadlines are in **UTC+8** (`00:00 UTC+8 = 23:00 WIB prev day`, `23:59 UTC+8 = 22:59 WIB`).

---

## Official Schedule & Submission Links

| Gate / Phase | Official Window (UTC+8) | WIB (UTC+7) Deadline | Submission Link / Deliverables |
| :--- | :--- | :--- | :--- |
| **Hackathon Window** | Nov 27, 2026 00:00 - Jan 12, 2027 23:59 | Jan 12, 2027 22:59 WIB | Full 2026 Bittensor Global Hackathon window |
| **Phase 1: Registrations Open** | Nov 27, 2026 00:00 - Nov 27, 2026 23:59 | Nov 27, 2026 22:59 WIB | Track 1 registration completed |
| **Phase 2: Ideation & Technical Exploration** | Nov 30, 2026 00:00 - Dec 4, 2026 23:59 | Dec 4, 2026 22:59 WIB | Architecture, incentive math, Bittensor v11 + Option A Rust-first design |
| **Checkpoint #1: Project Proposal** | Nov 30, 2026 - **Dec 6, 2026 23:59** | **Dec 6, 2026 22:59 WIB** | Typeform: `https://xsxo494365r.typeform.com/to/xCL8Loac` |
| **Phase 3: Core Building Sprint** | Dec 7, 2026 00:00 - Dec 18, 2026 23:59 | Dec 18, 2026 22:59 WIB | Live Testnet NetUID + CRv3, 2-3 physical egress hosts, Docker firewall run |
| **Checkpoint #2: Working Prototype** | Dec 13, 2026 - **Dec 22, 2026 23:59** | **Dec 22, 2026 22:59 WIB** | Typeform: `https://xsxo494365r.typeform.com/to/tUCKuQgw` |
| **Holiday Break** | Dec 23, 2026 - Jan 1, 2027 | Jan 1, 2027 22:59 WIB | Passive Testnet uptime monitoring |
| **Phase 4: Testing, Iteration & Finalization** | Jan 2, 2027 - Jan 11, 2027 | Jan 11, 2027 22:59 WIB | 72-hour burn-in, Demo Video, clean-clone check (`cargo test --workspace` + `pytest -v`) |
| **Final Submission** | Jan 10, 2027 - **Jan 12, 2027 23:59** | **Jan 12, 2027 22:59 WIB** | HackQuest Portal (target submit by 18:00 WIB) |
| **Winner Announcement** | **Jan 19, 2027 UTC+8** | **Jan 19, 2027 22:59 WIB** | Track 1 Pool: `$11,000` (`$7k` 1st + Bitstarter, `$2k` 2nd, `$1k` 3rd, `10x $100`) |

---

## Checkpoint #1 Typeform Fields (`xCL8Loac`, Due Dec 6, 2026 23:59 UTC+8 / 22:59 WIB)

Ready-to-paste content is in [docs/proposal-checkpoint-1.md](proposal-checkpoint-1.md) and [docs/submission-answers.md](submission-answers.md):

- [ ] **1. Project Name:** `Vantage`
- [ ] **2. Project Description:** Short (288 chars) + full description
- [ ] **3. Selected Track:** `Track 1: Build a Subnet`
- [ ] **4. Proposed Solution:** Geo-cloaked drainer blind spot, why Bittensor, Hard Gate + 5-factor + `1.0x`/`0.25x` + `/24` Sybil + equivocation + ASN verifier + CRv3 (`bittensor-drand`)
- [ ] **5. Technical Architecture:** Option A Rust-first hybrid runtime (`vantage` binary: `vantage-core`, `vantage-services`, `vantage-cli`) + thin Python Bittensor v11 / Playwright EIP-6963 bridge + honest Phase 3 external prerequisites
- [ ] **6. Bittensor Integration Plan:** Bittensor v11 (`11.3.8`) + Subtensor + `testnet_ops.py` + CRv3 plan
- [ ] **7. Initial Roadmap:** Official UTC+8 / WIB milestones through Jan 12, 2027

---

## Checkpoint #2 Working Prototype (`tUCKuQgw`, Due Dec 22, 2026 23:59 UTC+8 / 22:59 WIB)

Comprehensive prototype dossier is ready in [docs/proposal-checkpoint-2.md](proposal-checkpoint-2.md) and [docs/pitch-deck.md](pitch-deck.md):

- [x] Working local cluster & Rust benchmark verified (`vantage.exe cluster` / `START.bat` / `scripts/run_local_cluster.py`, `validator_consensus`, 5 regional miners, `/permit2-kit`, `/seaport-kit`, `/clean`, `vantage.exe bench`: `56.37 us` / `3.57 us` / `206.89 us`)
- [ ] Live Bittensor Testnet NetUID + CRv3 (`bittensor-drand`) + included `set_weights` proof (`scripts/testnet_ops.py`)
- [ ] 2-3 physical multi-region egress hosts running `scripts/egress_witness_server.py`
- [ ] Live Docker browser sandbox firewall runtime log (`deploy/sandbox-entrypoint.sh`)
- [ ] Public dashboard / API URL and Chrome MV3 extension demo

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
- [ ] **Anything else you'd like us to know? (Optional)** (max 300 chars): Scope disclosures & 6-job CI summary (297 chars ready in `submission-answers.md`)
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
