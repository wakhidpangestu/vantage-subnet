# Vantage

**Asynchronous Geo-Vantage Threat Discovery & Anti-Cloaking Subnet on Bittensor (Track 1: Build a Subnet)**  
*"See what scanners miss. Stop geo-cloaked drainers."*

## Why Vantage

Modern Web3 drainers and phishing kits frequently use **geo-cloaking**, **datacenter ASN blacklists**, and **header/referrer/wallet fingerprinting**. They serve benign pages to centralized US datacenter scanners while delivering active drainer payloads (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `eth_sendTransaction`) to residential users in APAC, LATAM, and EU.

Because multi-region probing cannot run synchronously on every user click without blocking UX, Vantage operates as an **Asynchronous Geo-Vantage Threat Discovery & Anti-Cloaking Subnet**: distributed residential miners probe suspect URLs across global ASNs, verify regional DOM/payload diffs via Hard Gate consensus, and publish verified **pre-click threat feeds and cached verdicts** (`<250ms` cache lookup target) before a user clicks a link or signs a transaction.

## Wave 1 Scope Honesty (Active vs Post-Hackathon Roadmap)

- **Active in Wave 1 Build (`subnet/`, `simulator/`, `api/`, `web/`, `contracts/`, `scripts/`):**
  - `subnet/protocol.py`, `subnet/validator.py`, `subnet/miner.py`, `subnet/reward.py`: `VantageProbeSynapse`, global per-domain cooldown (`600.0s`), nonced SHA-256 `evidence_hash`, Hard Gate (`passes_hard_gate`), 5-factor `score_response`, `1.0x`/`0.25x` `VANTAGE_TIER_MULTIPLIERS`, `800ms` latency floor, `/24` Sybil clustering (`1/k`), WAF partial credit (`0.30`), EMA (`0.20`), `^1.5` sharpening, and zero-total safety
  - `subnet/prober/http_prober.py`: Safe async read-only HTTP (`GET`/`HEAD`) prober (`httpx`) with strict anti-SSRF DNS/IP validation across redirects, payload caps, and timeouts
  - `subnet/detector/drainer_parser.py`: Static HTML/JS parser (`beautifulsoup4`) detecting drainer selectors/patterns and computing Cloaking Delta across vantage profiles
  - `scripts/canary_server.py`, `scripts/run_local_demo.py`, `scripts/run_local_sim.py`, `simulator/yuma_sim.py`: Controlled local geo-cloaked canary server, end-to-end demo runner, and offline adversarial incentive simulator
  - `api/` (`api/server.py`, `api/pricing.py`): FastAPI gateway (health/scan/feed, URL sanitization, rate limits) + GTM tier/split model (`PRICING_TIERS`, `REVENUE_SPLIT`, `MVP_BENCHMARK_METRICS`; non-billing model in Wave 1)
  - `web/`: Next.js split-screen cloaking inspector (`CloakingInspector`) and telemetry UI
  - `contracts/src/VantageThreatRegistry.sol`: Solidity threat registry storing `domainHash`, `evidenceHash`, `cloakingDeltaBps`, `targetRegion`, and `revoked` (zero PII)
- **Post-Hackathon Roadmap / Phase 2 Optional (Not Active in Wave 1):**
  - `extension/` (`extension/README.md` placeholder): `Vantage Guard` browser extension and MetaMask Snap pre-navigation wedge consuming `POST /v1/scan` and `GET /v1/feed`
  - Isolated Playwright headless Chromium container with runtime mock `window.ethereum` / EIP-6963 and screenshot `pHash`
  - `curl_cffi` TLS/HTTP2 impersonation, full binary `eth-abi` decoder, live Subtensor Testnet/Mainnet daemon, SQLite WAL persistence, STIX/webhook commercial billing, and MPC-TLS / TEE / Firecracker

## Documentation & Blueprint

- [Master Blueprint](docs/BLUEPRINT.md) : Full synthesis of concept, Wave 1 active architecture, Hard Gate incentive math, security, GTM model, and roadmap
- [Architecture](docs/architecture.md) : Validator US-DC Baseline vs Geo-Miner 3-profile differential probing & modules
- [Incentive Design](docs/incentive-design.md) : Hard Gate `passes_hard_gate`, 5-factor `score_response`, `1.0x`/`0.25x` Vantage Tier Multiplier, `/24` Sybil clustering vs cross-`/24` consensus, and zero-weight safety
- [User Flows & Demo Script](docs/user-flows.md) : Miner, Validator, Pre-Click B2B Consumer, and Judge Dashboard flows
- [Economics & Tokenomics](docs/economics.md) : Async threat discovery pricing (`api/pricing.py`), 50/30/20 split target, unit economics, and transparent MVP budget
- [GTM & Pitch Strategy](docs/gtm-pitch.md) : Asynchronous threat-feed positioning, brand protection, pricing tiers, and Community Prize plan
- [Execution Roadmap](docs/roadmap.md) : Schedule aligned with HackQuest Checkpoints (#1 Dec 6, #2 Dec 22, Final Jan 12, 2027)
- [Security & AUP](SECURITY.md) : Read-only probing rules, validator global cooldown, anti-SSRF CIDRs, query sanitization, and legal disclaimer
- [Submission Checklist](docs/submission-checklist.md) : Saved HackQuest submission form fields
- [Submission Answers](docs/submission-answers.md) : Ready-to-paste answers for Checkpoint #1 Proposal and Final Form

## Monorepo Structure

```text
Bittensor-Hackathon/
├── subnet/              # VantageProbeSynapse, validator, miner, Hard Gate reward, prober & detector
│   ├── protocol.py
│   ├── reward.py
│   ├── validator.py
│   ├── miner.py
│   ├── prober/          # Safe async read-only http_prober (httpx + anti-SSRF)
│   └── detector/        # Static drainer_parser (beautifulsoup4 + Cloaking Delta)
├── simulator/           # Adversarial Hard Gate, /24 Sybil & tier multiplier simulator
│   └── yuma_sim.py
├── api/                 # FastAPI gateway & GTM pricing model (api/pricing.py)
│   ├── server.py
│   └── pricing.py
├── web/                 # Next.js split-screen cloaking inspector dashboard
├── contracts/           # Solidity VantageThreatRegistry.sol + Foundry tests
├── extension/           # Post-Hackathon Roadmap placeholder (Vantage Guard browser/Snap wedge)
├── scripts/             # Controlled canary server, local demo, and offline simulator scripts
│   ├── canary_server.py
│   ├── run_local_demo.py
│   └── run_local_sim.py
├── tests/               # Unit, prober, and adversarial incentive tests
├── docs/                # Blueprint, architecture, incentive, GTM, roadmap & submission docs
├── LICENSE              # MIT License
├── SECURITY.md          # Defensive probing AUP, anti-SSRF rules & advisory disclaimer
└── pyproject.toml
```

## Quick Start

```bash
# Run offline adversarial incentive simulation
python -m scripts.run_local_sim

# Run controlled local geo-cloaking demo
python -m scripts.run_local_demo

# Run test suite
pytest -v
```
