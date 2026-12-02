# Vantage

**Adversarial Geo-Vantage Cybersecurity & Anti-Cloaking Subnet on Bittensor (Track 1: Build a Subnet)**  
*"See what scanners miss. Stop geo-cloaked drainers."*

## Why Vantage

Modern Web3 drainers and phishing kits frequently use **geo-cloaking**, **datacenter ASN blacklists**, and **wallet-presence fingerprinting**. They serve benign pages to centralized US datacenter scanners while delivering active drainer payloads (`Permit2`, `setApprovalForAll`, `eth_sendTransaction`) to residential users in APAC, LATAM, and EU.

Vantage turns Bittensor's distributed residential ASN diversity and zero-day threat discovery into a verifiable **pre-click threat intelligence** layer before a user ever opens a link or triggers an on-chain wallet transaction.

## Documentation & Blueprint

- [Master Blueprint](docs/BLUEPRINT.md) : Full synthesis of concept, architecture, tools, Hard Gate incentive math, user flows, security, economics, GTM, and roadmap
- [Architecture](docs/architecture.md) : Validator US-DC Baseline vs Geo-Miner 3-profile differential probing & modules
- [Incentive Design](docs/incentive-design.md) : Hard Gate `passes_hard_gate`, 5-factor `score_response`, `1.0x`/`0.25x` Vantage Tier Multiplier, `/24` Sybil clustering vs cross-`/24` consensus, and zero-weight safety
- [User Flows & Demo Script](docs/user-flows.md) : Miner, Validator, Pre-Click B2B Consumer, and Judge Dashboard flows
- [Economics & Tokenomics](docs/economics.md) : Non-emission SaaS/API pricing, 50/30/20 buyback split, unit economics, and transparent MVP budget
- [GTM & Pitch Strategy](docs/gtm-pitch.md) : Pre-click blocklists, brand protection, pricing tiers, and Community Prize plan
- [Execution Roadmap](docs/roadmap.md) : Schedule aligned with HackQuest Checkpoints (#1 Dec 6, #2 Dec 22, Final Jan 12, 2027)
- [Security & AUP](SECURITY.md) : Read-only probing rules, validator global cooldown, anti-SSRF CIDRs, and miner operator isolation
- [Submission Checklist](docs/submission-checklist.md) : Saved HackQuest submission form fields
- [Submission Answers](docs/submission-answers.md) : Ready-to-paste answers for Checkpoint #1 Proposal and Final Form

## Monorepo Structure

```text
Bittensor-Hackathon/
├── subnet/              # VantageProbeSynapse, validator cooldown/scoring, miner, Hard Gate reward
│   ├── protocol.py
│   ├── reward.py
│   ├── validator.py
│   ├── miner.py
│   ├── prober/
│   └── detector/
├── simulator/           # Adversarial Hard Gate, /24 Sybil & tier multiplier simulator
│   └── yuma_sim.py
├── api/                 # Pre-click threat-feed & scan gateway
│   └── server.py
├── web/                 # Split-screen cloaking inspector & Yuma leaderboard UI
├── extension/           # Pre-navigation guard wedge placeholder
├── scripts/             # Local adversarial simulation & canary test scripts
│   └── run_local_sim.py
├── tests/               # Unit & adversarial incentive tests
│   └── test_incentive.py
├── docs/                # Synchronized blueprint & pitch documentation
├── LICENSE              # MIT License
├── SECURITY.md          # Defensive probing AUP & anti-SSRF rules
└── pyproject.toml
```

## Quick Start

```bash
# Run offline adversarial incentive simulation
python scripts/run_local_sim.py

# Run test suite
pytest -v
```
