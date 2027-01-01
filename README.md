<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/readme/vantage-logo-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/assets/readme/vantage-logo-light.png" />
    <img alt="Vantage: Geo-Cloaking Web3 Drainer Detection Subnet on Bittensor NetUID 682" src="./docs/assets/readme/vantage-logo-light.png" width="380" />
  </picture>
</p>

<h3 align="center">Bittensor Decentralized Pre-Click Early-Warning &amp; Threat Feed.</h3>

<p align="center">
  A Bittensor testnet subnet (<strong>NetUID 682</strong>) that closes the <strong>89.6%</strong> pre-discovery phishing blind spot across <strong>466,487</strong> domains and pays home nodes to surface unlisted threats and datacenter-cloaked drainers before a wallet signs.
</p>

<p align="center">
  <a href="https://github.com/wakhidpangestu/vantage-subnet/actions/workflows/ci.yml"><img src="https://img.shields.io/badge/Bittensor-NetUID%20682%20(CRv3%20%2B%20Yuma3%20%2B%20Liquid%20Alpha)-FF451A?style=flat-square" alt="Bittensor NetUID 682" /></a>
  <img src="https://img.shields.io/badge/Engine-Hybrid%20Rust--First%203--Tier-18181B?style=flat-square" alt="Hybrid Rust-First 3-Tier Runtime" />
  <img src="https://img.shields.io/badge/CI%20Tests-854%20Passing%20(6%20Jobs)-16A34A?style=flat-square" alt="854 CI Tests" />
  <img src="https://img.shields.io/badge/Foundry-77%2F77%20v3%20Merkle-0EA5E9?style=flat-square" alt="Foundry 77/77" />
  <img src="https://img.shields.io/badge/Witness-vantage--tlsn%20(2PC--TLS)%20%2B%20PBQC%20RTT-2563EB?style=flat-square" alt="vantage-tlsn 2PC-TLS + PBQC RTT" />
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-6B7280?style=flat-square" alt="MIT License" /></a>
</p>

<p align="center">
  <a href="#the-problem">Problem</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#where-it-stands">Status</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#run-a-miner">Run a miner</a> ·
  <a href="#repository-map">Repository map</a> ·
  <a href="docs/evidence.md">Evidence</a> ·
  <a href="docs/LIMITATIONS.md">Limitations</a>
</p>

<p align="center">
  <img src="./docs/assets/readme/01-check-before-you-sign.jpg" alt="Check before you sign: the Vantage Chrome extension warns on a listed phishing address. The page shown is a test stand-in." width="100%" />
</p>

---

## 10-Second Judge Guide & TL;DR

**TL;DR (why Vantage wins Bittensor Track 1):**
- **Closes the 89.6% blind spot:** In our 151-day live study across **466,487** phishing domains, **89.6%** of new MetaMask phishing domains never reach Scam Sniffer's public list (which carries a 7-day delay), and MetaMask alone covers just **27.3%**. Vantage unifies both lists pre-click and runs an ONNX domain model (`0.08%` false alarms on 100k popular sites).
- **Catches datacenter-cloaked drainers before you sign:** Phishing kits serve clean decoy pages to cloud scanners (`0.86%` of live listed sites redirected our cloud server while attacking home IPs). Home Bittensor miners on NetUID 682 fetch from real ISP connections, backed by **200 km/ms PBQC fiber RTT**, **2PC-TLS** witnesses, and **hybrid Ed25519 + NIST ML-DSA-65** signatures.
- **Deterministic ground-truth pre-sign defense:** Every suspicious payload is simulated deterministically in **`revm` (EVM)** and **`LiteSVM` (Solana)** + **`rquickjs`** before a wallet popup opens, returning `JSON-RPC -32000` inside the Chrome MV3 extension and scoring miners on verifiable state-diff ground truth.

| Resource | Link | What to check in 10 seconds |
| :--- | :--- | :--- |
| **Live Workbench** | [vantage-subnet.vercel.app/workbench](https://vantage-subnet.vercel.app/workbench) | Click any of the 5 scenarios to see the Side-by-Side Split View (Datacenter vs Real User Wallet), Plain-English Verdict Card, and `revm`/`LiteSVM` simulation proof |
| **Pitch Video (01:12)** | [youtu.be/QcQGquOzdqk](https://youtu.be/QcQGquOzdqk) | Problem, 89.6% blind-spot evidence, and Bittensor NetUID 682 incentive thesis |
| **Demo Video (01:07)** | [youtu.be/C5SYoOmjCgY](https://youtu.be/C5SYoOmjCgY) | End-to-end live pre-click block + split-view inspection + round payout verification |
| **89.6% Blind Spot Proof** | [docs/real-world-evidence.md](docs/real-world-evidence.md) | 151-day MetaMask vs Scam Sniffer overlap study, 466,487 domains, and live cloaking field test |
| **On-Chain Round Verifier** | [vantage-subnet.vercel.app/verify](https://vantage-subnet.vercel.app/verify) | Recompute NetUID 682 miner weights directly in your browser |

Built for the **2026 Bittensor Global Hackathon, Track 1**. [Portal](https://vantage-subnet.vercel.app) · [What was built when](submission/README_DISCLOSURE.md)

## The problem

Web3 phishing detection suffers from a massive pre-discovery blind spot across public feeds, compounded by drainers that cloak against datacenter scanners. Scam Sniffer counted `$83.85M` stolen from `106,106` EVM wallets by signature phishing in 2025, down from `$494M` in 2024. We measured both gaps on live data across a 151-day snapshot study on 23 December 2026 ([method, data and limits](docs/real-world-evidence.md)):

- **Massive pre-discovery blind spot across public blocklists.** MetaMask's list covers just `27.3%` of the `466,487` domains that it and Scam Sniffer list together, and `89.6%` of MetaMask's new phishing domains never reach Scam Sniffer's public list (which carries a 7-day public delay). A wallet or dApp checking only one feed misses most active campaigns.
- **Unlisted threats need an early-warning market.** Relying on static vendor lists leaves users exposed during the launch window. Vantage combines both public lists with an ONNX domain-risk model (`51.9%` of new MetaMask domains flagged at `0.08%` false alarms on 100,000 popular sites) and pays decentralized Bittensor miners through an early-warning discovery pool to surface unlisted phishing origins before they spread.
- **Stealth drainers hide from cloud scanners.** Some phishing sites try to recognise security crawlers: if the visitor comes from a cloud provider, the site shows a harmless decoy, while a home or mobile visitor sees the drainer. In our live field study, `6` of `696` live listed phishing sites (`0.86%`, 95% CI `0.40%` to `1.87%`) redirected our cloud server to Google while serving their payload to a home connection (none of `219` popular sites did). Sites that evade public lists altogether are what decentralized home miners are built to catch.

<p align="center">
  <img src="./docs/assets/readme/02-blocklists-barely-overlap.jpg" alt="Of 466,487 listed phishing domains, only 11,431 are on both the MetaMask and the Scam Sniffer list" width="49%" />
  <img src="./docs/assets/readme/03-same-address-two-answers.jpg" alt="6 of 696 live phishing sites showed their page to a home visitor and sent our cloud server to Google. Page contents are an illustration." width="49%" />
</p>

## How it works

**The first check is instant and always on.** Both public blocklists and a domain-name model run on the portal, so `GET /api/check` and the Chrome extension answer even when the subnet is off. Sites that nobody has listed go to the miners:

1. **Validators** send each miner its own signed challenge for a suspicious URL and fetch the same URL themselves from a datacenter.
2. **Miners** on home and mobile connections open the URL and return the page they saw as evidence.
3. **Scoring** re-parses that evidence. A claim the returned evidence does not support earns nothing.
4. **Verified findings** go to a feed that the [Chrome extension](clients/extension/README.md), [Telegram bot](clients/telegram/README.md), HTTP API and MCP server check before a wallet signs.

**A URL you type in the portal is opened by two testnet miners** since 24 December 2026. Both run on cloud servers, so a page that looks quiet is shown as "not confirmed", never as safe. The home miner stays out of public scans, because a scanned site would see its operator's IP address.

```text
score = (0.35 detection + 0.25 location + 0.20 consensus and novelty + 0.10 evidence + 0.10 speed)
        x network tier (home 1.0, unverified 0.5, datacenter 0.25) x Sybil decay
```

<p align="center">
  <img src="./docs/assets/readme/04-home-answers-count-more.jpg" alt="A home answer counts 4x: network weight 1.0 for home miners and 0.25 for datacenter miners. Every miner is run by the project so far." width="70%" />
</p>

- **Looking is the job.** Hidden test pages measure how well each miner tells threats from clean pages, and pay is multiplied by that skill. A miner that always answers "clean" earned 70% of an honest miner's pay before; now it earns nothing. We ran that attack on the live testnet with our own spare miner: its pay went to zero at the first hidden threat page and stayed there ([numbers](docs/mechanism.md#38-detection-skill-looking-is-the-job)).
- A failed blind canary, bad signature, fake location or stale evidence scores `0.0`.
- Hotkeys that share an IP prefix split one score, then weights are squared, so cloning loses money.
- With a blocklist snapshot loaded, a finding pays more when it is **not** on public blocklists and the validator's datacenter fetch missed it ([`subnet/discovery_baseline.py`](subnet/discovery_baseline.py)).
- The **early-warning pool** pays up to 30% of miner emission to miners that name a phishing site before the public lists do. It is switched on for NetUID 682, and nobody has earned from it yet ([rules and replay on real data](docs/early-warning.md)).
- Emission goes to the owner UID as a burn when no miner reaches the quality target.
- The validator publishes a [round log](docs/operations.md#7-public-round-logs) for each epoch, three hours later. Anyone can recompute the same weights [in the browser](https://vantage-subnet.vercel.app/verify) or with one command.

Full math and the 16 tested attacks: [`docs/mechanism.md`](docs/mechanism.md).

## Where it stands

| | State |
| :--- | :--- |
| **Testnet subnet** | Registered as NetUID 682 with commit-reveal v3, Yuma3 and Liquid Alpha on |
| **Last settled scores** | Dec 25, 2026, block `8,736,583`: home miner `26.56%`, cloud miners `5.72%` and `5.26%`, reserve burn `62.46%`. The chain runs several rounds behind the validator |
| **Right now** | Validator, gateway and two cloud miners run since Dec 23, 2026, planned to Jan 23, 2027. They were off Dec 15 to Dec 23. In round 163 (Dec 25) all three miners passed every gate, with weights `0.844` for home and `0.078` and `0.079` for cloud, and no burn. The home miner starts by itself whenever its operator's laptop is on |
| **Public scans** | Two cloud miners (UID 6 and UID 7) open each submitted URL since Dec 24, 2026. No site is called safe yet, because that takes a home miner |
| **Home regions covered** | One (Indonesia). Every miner so far is run by the project |
| **Threat registry** | Live on Subtensor EVM chain 945, one anchored epoch (14 clean sites, no threats yet) |
| **Detection evidence** | `0/20` false positives on live top DeFi sites. The page detector flags `13.0%` of `685` readable pages from public phishing lists and misses the rest ([test](docs/real-world-evidence.md#5-how-many-real-phishing-pages-the-page-detector-recognises)). Domain model on later real domains: `51.9%` of new MetaMask entries flagged, `0.08%` of popular sites wrongly flagged |
| **Customers** | None yet; billing is off |

**Testnet identities.** Check them yourself with `btcli query metagraph --netuid 682 -n test`. Four registered UIDs are in use, all run by the project:

| UID | Role | Hotkey |
| :-: | :--- | :--- |
| `0` | Owner and validator, also the reserve burn address | `5FqQGQrk2Ym631Sgu59kNb44UosYJW5iG86rahHkcsxmGyMq` |
| `4` | Home miner, Indonesia | `5FvErcTzsCnD16NZZFGFwnV1mBWYLeJH5KVecSAPhN3fpwf9` |
| `6` | Cloud miner, Azure Indonesia | `5ELXZ6TuUGKVPUwfyBH837oaSBaGfJbQw1pBRELFMqipu9AG` |
| `7` | Cloud miner, Azure Hong Kong | `5DRmpwMAYY7heW5f5E6dYprPAbJfVtMm3JKY9MwscubWb4mU` |

UIDs 1, 2, 3 and 5 are our own older or test neurons and earn nothing.

Receipts for each row are in [`docs/evidence.md`](docs/evidence.md). What does not work yet is in [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md).

## How it compares

| | Vantage | Netcraft | Blockaid | Scam Sniffer |
| :--- | :--- | :--- | :--- | :--- |
| **Sees cloaked pages** | Home and mobile miners, one region live | [250+ residential nodes](https://www.netcraft.com/blog/detecting-cloaking-geofencing-evasion) | Mainly simulates the transaction | Crawler and blocklist |
| **Who can add a vantage point** | Anyone who registers a miner | The company | The company | The company |
| **Can you check the verdict** | Evidence rules, scoring and round logs are open | Closed service | Closed service | Open domain list, closed method |
| **Maturity** | Testnet prototype | Established company | Established company | Established company |

Netcraft already solves cloaking with a private residential network. Vantage's bet is that an open market can cover more networks at lower cost, and that a verdict others can recompute is worth more than one they must trust. That is not proven yet.

## Quick start

You need Rust (`1.100` or newer), Python `3.10+`, Node.js `20+` with pnpm, and optionally Docker and Foundry.

```bash
git clone https://github.com/wakhidpangestu/vantage-subnet.git && cd vantage-subnet
python3 -m venv .venv && source .venv/bin/activate
make install           # Python and web packages, and the first Rust build
make test              # Rust, Python and web tests, plus repo hygiene
make prove-mechanism   # 16 attacks against the real scoring code, offline
```

`make help` lists every target, including a local chain (`make localnet`) and the testnet commands.

| Run | Command |
| :--- | :--- |
| Local subnet: canary, 5 miners, validator, gateway | `cargo run --manifest-path rust/Cargo.toml -p vantage-cli -- cluster` |
| Web portal on `:3000` | `pnpm --dir web dev` |
| Isolated browser sandbox | `docker compose -f scripts/deploy/docker-compose.browser-sandbox.yml up --build -d` |
| Gateway on a VPS | [`scripts/deploy/vps/README.md`](scripts/deploy/vps/README.md) |
| Chrome extension | Load `clients/extension/` unpacked at `chrome://extensions` |

Call it from your own code with the dependency-free [Python](examples/integrator_quickstart.py) or [JavaScript](examples/integrator_quickstart.mjs) example.

## Run a miner

A home connection, no GPU and no open router port are enough. Once your hotkey is registered, `vantage-join` checks the setup and starts mining. The [miner guide](docs/miner-guide.md) goes from wallet to first score on testnet.

## Repository map

```text
vantage-subnet/
├── subnet/        Python miner, validator and vantage-join on Bittensor 11: scoring, probers, detector
├── rust/          Rust engine: gateway, relay, local cluster, transaction and page-script sandboxes
├── api/           Python reference gateway and the MCP server for AI agents
├── simulator/     Yuma and commit-reveal simulator
├── clients/       Chrome extension and Telegram bot
├── web/           Next.js portal: live check, round verifier, docs
├── contracts/     Threat registry in Solidity, with Foundry tests
├── examples/      Python and JavaScript integration examples
├── scripts/       Testnet operations, deployment, benchmarks, model training
├── tests/         Unit, security, gateway and end-to-end tests
├── artifacts/     Saved proofs, benchmark results and study data
├── docs/          Mechanism, evidence, limitations, guides
└── submission/    Hackathon checklist, pitch, go-to-market, disclosure
```

The layout follows the [Track 1 Master Repo](https://github.com/abhirupinspace/Bittensor-Global-Hackathon-Track-1-Master-Repo), with the same `make` targets for install, test, localnet, miners, validator and testnet. The code is our own, not a fork. Its `core/` corresponds to `subnet/` and `rust/crates/vantage-core/` here ([full mapping](docs/evidence.md#11-mapping-to-track-1-master-repo-structure)).

**For judges**, by criterion:

| Criterion | Weight | Start here |
| :--- | :-: | :--- |
| Incentive mechanism | 30% | [Mechanism](docs/mechanism.md), then `make prove-mechanism`. Code: [`subnet/reward.py`](subnet/reward.py), [`subnet/validator.py`](subnet/validator.py) |
| Technical execution | 25% | [Evidence](docs/evidence.md), [architecture](docs/architecture.md), [recompute a live round](https://vantage-subnet.vercel.app/verify) |
| Market | 15% | [Pitch deck](submission/PITCH_DECK.md), [real-world evidence](docs/real-world-evidence.md) |
| Fit with Bittensor | 10% | [Incentive design](docs/incentive-design.md) |
| Scale and sustainability | 10% | [Economics](docs/economics.md) |
| Go-to-market | 10% | [Go-to-market](submission/GTM_PITCH.md), [roadmap](submission/ROADMAP.md) |

## Documentation

| Read | For |
| :--- | :--- |
| [Real-world evidence](docs/real-world-evidence.md) | Blocklist gap, field study and domain model, measured on live data |
| [Evidence](docs/evidence.md) | On-chain receipts, benchmarks, attack matrix, API and CLI reference, CI matrix |
| [Limitations](docs/LIMITATIONS.md) | What does not work yet |
| [Mechanism](docs/mechanism.md) and [incentive design](docs/incentive-design.md) | Scoring math, threat model, emission split |
| [Architecture](docs/architecture.md) | Rust engine, Python bridge, browser sandbox |
| [Miner guide](docs/miner-guide.md), [operations](docs/operations.md), [configuration](docs/configuration.md) | Running it |
| [Economics](docs/economics.md) and [go-to-market](submission/GTM_PITCH.md) | Pricing, costs, market sources |
| [Contract](contracts/README.md) and [its audit](contracts/audit/2026-12-13-solidity-auditor.md) | Threat registry on chain 945 |
| [Security and acceptable use](.github/SECURITY.md) | Probing rules and reporting |
| [Submission dossier](submission/SUBMISSION_CHECKLIST.md) | Checklist, [disclosure](submission/README_DISCLOSURE.md), [pitch deck](submission/PITCH_DECK.md), [roadmap](submission/ROADMAP.md) |

## Hackathon disclosure

In accordance with the **2026 Bittensor Global Hackathon (HackQuest) Submission Rules** (mirrored verbatim in [`submission/README_DISCLOSURE.md`](submission/README_DISCLOSURE.md) and [`submission/SUBMISSION_ANSWERS.md`](submission/SUBMISSION_ANSWERS.md)):

- **Track:** Track 1 (Build a Subnet)
- **Timeline:** November 27, 2026 00:00 UTC+8 through January 19, 2027 23:59 UTC+8 (22:59 WIB)
- **Prior work & AI-assisted development disclosure:** None. All application source code in this repository (`rust/`, `subnet/`, `simulator/`, `api/`, `web/`, `clients/`, `contracts/`, `scripts/`, `tests/`, `docs/`, and `submission/`) is **100% net-new codebase authored during the 2026 Bittensor Global Hackathon** (work began **2026-12-02**, zero pre-existing prior code) specifically for Track 1 (Build a Subnet). AI coding and security-review assistants were used during development and audit hardening; see the full disclosure in [`submission/README_DISCLOSURE.md`](submission/README_DISCLOSURE.md) and [`submission/COMPLIANCE_AND_DISCLOSURES.md`](submission/COMPLIANCE_AND_DISCLOSURES.md).
- **Pre-existing third-party FOSS libraries only:** External dependencies consist exclusively of standard public open-source libraries, crates, and toolchains pinned in `rust/Cargo.lock`, `requirements.lock`, and `web/pnpm-lock.yaml`:
  - **Rust crates:** `tokio`, `axum`, `tower-http`, `reqwest` + `rustls`, `rusqlite` (`bundled`), `revm` (`43.0.3`), `rquickjs` (`0.15`), `litesvm`, `tract-onnx`, `tlsn` (`v0.1.0-beta.1` in `rust/tlsn-witness`), `serde` / `serde_json`, `clap`, `hmac`, `sha2`, `tiny-keccak`, `ed25519-dalek`, `subtle`, `ipnet`, `idna`, `regex`, `chrono`, `uuid`, `tracing`.
  - **Python packages:** `bittensor>=11.3.11,<12.0.0` (`bittensor-drand`), `fastapi`, `uvicorn`, `pydantic`, `httpx`, `beautifulsoup4`, `playwright>=1.65.3`, `pytest`.
  - **Web & smart contract toolchains:** `next` (Next.js 16), `react` (React 19), `tailwindcss`, `lucide-react`, `recharts`, `three` / `cobe`, Foundry (`forge`), OpenZeppelin `StandardMerkleTree` leaf parity, and Solidity `0.8.24`.
- **License:** Released under the MIT License ([`LICENSE`](LICENSE)).

