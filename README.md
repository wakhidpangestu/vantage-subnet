# Vantage

**Decentralized Geo-Vantage Threat & Anti-Cloaking Subnet on Bittensor (Track 1: Build a Subnet)**  
*"See what scanners miss. Stop geo-cloaked drainers."*

## Why Vantage

Over 80% of modern Web3 wallet drainers and phishing kits use **geo-cloaking**, **datacenter ASN blacklists**, and **wallet-presence fingerprinting**. They render benign pages to centralized US datacenter security scanners while serving active drainer payloads (`Permit2`, `setApprovalForAll`, `eth_sendTransaction`) to residential users in APAC, LATAM, and EU.

Vantage turns Bittensor's distributed residential miner network into a cryptographically verified anti-cloaking defense layer.

## Documentation & Blueprint

- [Master Blueprint](docs/BLUEPRINT.md) : Full synthesis of concept, architecture, tools, incentive design, user flows, security, economics, GTM, legal, and roadmap
- [Architecture](docs/architecture.md) : End-to-end layers, 3-profile differential probing, and tech stack
- [Incentive Design](docs/incentive-design.md) : Hard Gate `G_i`, 5-factor scoring, Sybil clustering, CRv3 anti-weight-copying, and canary ground truth
- [User Flows & Demo Script](docs/user-flows.md) : Miner, Validator, B2B Consumer, and Judge Dashboard flows
- [Economics & Tokenomics](docs/economics.md) : Non-emission SaaS/API pricing, 50/30/20 buyback split, unit economics, and MVP budget
- [GTM & Pitch Strategy](docs/gtm-pitch.md) : ICPs, commercial tiers, `Vantage Guard` Snap/Extension wedge, and Community Prize plan
- [Execution Roadmap](docs/roadmap.md) : Schedule aligned with HackQuest Checkpoints (#1 Dec 6, #2 Dec 22, Final Jan 12, 2027)
- [Security & AUP](SECURITY.md) : Non-intrusive read-only probing rules, anti-SSRF CIDRs, and privacy guardrails
- [Submission Checklist](docs/submission-checklist.md) : Saved HackQuest submission form fields

## Monorepo Structure

```text
Bittensor-Hackathon/
├── subnet/              # Bittensor Synapse, validator, miner, reward engine
│   ├── protocol.py
│   ├── reward.py
│   ├── validator.py
│   └── miner.py
├── simulator/           # Offline Yuma consensus & Sybil/spoof simulator
│   └── yuma_sim.py
├── api/                 # FastAPI threat-feed & scan gateway (sub-250ms cache + metering)
│   └── server.py
├── web/                 # Next.js Geo-Vantage telemetry & split-screen cloaking inspector
├── scripts/             # Local simulation, mock cloaked canary server, testnet deploy
│   └── run_local_sim.py
├── tests/               # Unit & incentive robustness tests
│   └── test_incentive.py
├── docs/                # Complete blueprint & pitch documentation
├── LICENSE              # MIT License
├── SECURITY.md          # Defensive probing AUP & anti-SSRF rules
└── pyproject.toml
```

## Quick Start

```bash
# Run offline incentive simulation
python scripts/run_local_sim.py

# Run test suite
pytest -v
```
