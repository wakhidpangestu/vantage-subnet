# Vantage

**Geo-Cloaking Web3 Drainer Detection Subnet on Bittensor (Track 1: Build a Subnet)**  
*"See what scanners miss. Stop geo-cloaked drainers."*

## Why Vantage

Modern Web3 drainers and phishing kits use **geo-cloaking**, **datacenter ASN blacklists**, and **header/referrer/browser fingerprinting**. They serve benign pages to US datacenter scanners while delivering active drainer payloads (`Permit`, `Permit2`, `setApprovalForAll`, `approve`, `Seaport`, `UniversalRouter`, `increaseAllowance`, `multicall`, `eth_sendTransaction`, `eth_signTypedData_v4`, `eth_sign`, Solana `signAllTransactions`) to residential users in APAC, LATAM, and EU.

Because multi-region browser probing takes 5-12 seconds and cannot block every user click synchronously, Vantage runs as an asynchronous **Geo-Cloaking Web3 Drainer Detection Subnet** on Bittensor Track 1 paired with a cached pre-click gateway and MV3 wallet guard:
- **Fail-Closed Signed Challenge Protocol:** Validators sign outbound challenges with their sr25519 hotkey (`subnet/auth.py` `CallerGuard`); miners authenticate callers and sign canonical `evidence_hash` responses (`signer_hotkey`).
- **Validator-Verified Evidence & ASN Enforcement:** Validators independently re-parse `evidence_html`, enforce `subnet/asn_verifier.py` datacenter ASN/CIDR overrides (`0.25x` even if a node claims `residential`), inspect DNS/IP/TLS witness metadata, verify signed runtime/egress witnesses, and check rotating Canary beacons.
- **Isolated Playwright Chromium Sandbox:** Headless browser drainer detection runs inside a hardened IPv4+IPv6 egress-firewalled sandbox (`deploy/docker-compose.browser-sandbox.yml`, `deploy/sandbox-entrypoint.sh`, `VANTAGE_REQUIRE_BROWSER_SANDBOX=1` -> `VANTAGE_SANDBOX_VERIFIED=1`).
- **Pre-Click Gateway, MV3 Guard & Optional EVM Registry:** Differential verdicts populate a cached threat feed (`GET /v1/feed`), zero-credit pre-click lookup (`GET /v1/check`), EIP-1193 RPC guard (`POST /v1/rpc`), interactive Next.js 15 dashboard (`web/`), Chrome MV3 extension (`extension/`), and optional `VantageThreatRegistry.sol` (`contracts/`).

## Implementation Status (Wave 7 Master Integration)

### 1. Core Track 1 Subnet Components

- **Fail-Closed Auth, Signed Challenge Protocol & Bittensor v11 Transport (`subnet/auth.py`, `subnet/protocol.py`, `subnet/miner.py`, `subnet/validator.py`, `subnet/cli.py`):**
  - `CallerGuard` + `CallerPolicy` (`subnet/auth.py`) enforce fail-closed sr25519 validator request authentication on `POST /probe` and `POST /VantageProbeSynapse` (`payload_digest` binding, `60s` clock skew, consumed-nonce replay defense, per-caller rate/target budgets returning `429`, and dynamic metagraph validator verifier support; `--allow-open` is required explicitly for local HTTP demos).
  - `VantageProbeSynapse` challenge/response payload served over FastAPI HTTP endpoints (`GET /health`, `POST /probe`, `POST /VantageProbeSynapse`) for Bittensor v11 (`bittensor>=11.0.0,<12.0.0`, tested on `11.3.7`), using `bt.Wallet`, `bt.Subtensor`, `bt.ServeAxon` (failing closed on loopback/TEST-NET IPs in non-local modes), `bt.metagraph.fetch`, and `bt.set_weights` (separating `submitted`, `included`, and `finalized`).
  - `BaseValidator` enforces IDNA-normalized per-domain cooldowns (`600.0s`), immutable challenge bounds, bounded payload sizes/depth, atomic JSON state persistence (including `epoch_count`, `canary_challenges_total`, `total_challenges_total`, `canary_ratio_pct`), optional `VANTAGE_DB_PATH` SQLite `scans` sync via `BEGIN IMMEDIATE`, off-metagraph UID pruning, missed-UID EMA decay, and normalized `u16` weight quantization.
  - CLI entrypoints `vantage-miner` and `vantage-validator` support `--mode auto|http|bittensor`, `--probe-tier tier1_fast|tier2_browser|playwright_readonly`, `--targets-file`, `--regions`, `--canary-url`, and `--canary-ratio`.
- **ASN Verifier, Evidence Pipeline & Modern Drainer Signatures (`subnet/asn_verifier.py`, `subnet/validator.py`, `subnet/prober/http_prober.py`, `subnet/detector/drainer_parser.py`):**
  - `subnet/asn_verifier.py` enforces validator-side datacenter ASN (`DATACENTER_ASNS`: AWS, GCP, Azure, Cloudflare, DigitalOcean, Hetzner, OVH, Vultr, Linode, Oracle) and CIDR (`DATACENTER_CIDRS`) overrides plus pluggable `VANTAGE_ASN_DB_PATH` JSON rules.
  - `default_scorer` independently re-computes `drainer_parser` and `compute_cloaking_delta` on `evidence_html`, verifies WAF `403`/`429`/`503` + `dom_hash` integrity, and requires cryptographic `runtime_witness` / `egress_witness` attestations (unattested `rpc_calls` are recorded as untrusted metadata and never scored).
  - `http_prober.py` runs async read-only (`GET`/`HEAD`) `httpx` fetches with IDNA punycode normalization, DNS pre-resolution, IP pinning (`Host` + TLS `sni_hostname`), manual redirect validation (max 5 hops), and 2 MiB body cap.
  - Prose-safe `drainer_parser.py` (`beautifulsoup4`) detects `Permit2`, `approve(0x095ea7b3)`, `setApprovalForAll(0xa22cb465)`, `permit(0xd505accf)`, `Seaport(0xfb0f3ee1)`, `UniversalRouter(0x3593564c)`, `increaseAllowance(0x39509351)`, `multicall(0xac9650d8)`, `eth_sendTransaction`, `eth_signTypedData_v4`, `eth_sign_phishing`, `solana_drainer`, `obfuscation:eval_hex`, and `navigator.webdriver`/GeoIP cloaking markers while excluding benign documentation prose.
- **Isolated Playwright Chromium Sandbox (`subnet/prober/browser_prober.py`, `deploy/`):**
  - Playwright headless Chromium + read-only EIP-1193/EIP-6963 sentinel (`0x000...dEaD`, zero keys, mutating EVM and Solana RPCs logged & aborted, non-`GET`/`HEAD`/`OPTIONS` HTTP methods aborted via `page.route`), enforced in CI by the zero-skip `browser-prober` job.
  - Container isolation via `deploy/sandbox-entrypoint.sh` applies IPv4 `iptables` and IPv6 `ip6tables` egress drops, verifies rules via `iptables -S OUTPUT`, exports `VANTAGE_SANDBOX_VERIFIED=1`, and drops privileges to UID `10001` via `gosu vantage`.
- **Hard Gate, Yuma Consensus & CRv3 Simulator (`subnet/reward.py`, `simulator/yuma_sim.py`):**
  - `passes_hard_gate` fails closed (`0.0`) on invalid `evidence_valid`, `canary_passed == False`, `geo_score < 0.70`, or out-of-bounds latency (`5000ms` Tier-1, `12000ms` Tier-2).
  - 5-factor `score_response` scaled by `VANTAGE_TIER_MULTIPLIERS` (`1.0x` residential/mobile, `0.25x` datacenter; unknown tiers fail closed to `0.0`) and prefix-level `/24` Sybil `1/k` decay (`ip_prefix_hash` regardless of `dom_hash`), cross-`/24` consensus (`1.0` corroborated vs `0.50` lone minority, `0.0` equivocation), `0.30` WAF partial credit, `800.0ms` latency floor, EMA (`alpha = 0.20`, canary reset `0.0`), `^1.5` sharpening, and `u16` quantization.
  - `simulator/yuma_sim.py` models multi-validator Yuma clipping, Commit-Reveal v3 (`CRv3`) anti-weight-copying penalties, and reproducibility reports.
- **FastAPI Gateway, Pre-Click MV3 Guard, Optional Registry & Web UI (`api/`, `extension/`, `contracts/`, `web/`):**
  - `api/server.py` (SQLite WAL) exposes `GET /health`, `POST /v1/scan` (`validator_consensus` mode via `VANTAGE_MINER_ENDPOINTS`, `single_host_canary`, or `synthetic_simulation`), `GET /v1/check` (zero-credit cached + punycode lookup), `POST /v1/rpc` (EIP-1193 pre-sign guard blocking Permit2/Seaport/max-approve/eth_sign/flagged origins with `-32000`), `POST /v1/simulate`, `GET /v1/economics` (reconciled Model A metrics, `live_billing_enabled: false`), `GET /v1/feed`, and `GET /v1/telemetry`.
  - `api/registry_bridge.py` + `contracts/src/VantageThreatRegistry.sol` (with self-contained Foundry tests) provide deterministic `Keccak-256` domain/report commitment proofs and O(1) `isDomainFlagged` lookups as an optional EVM consumer audit trail (while Subtensor remains the sole source of truth for subnet consensus).
  - `extension/` provides an unpackable Chrome MV3 Pre-Click Guard (`manifest.json`, `inpage.js`, `content.js`, `background.js`, `popup.html`) wired to `/v1/check` and `/v1/rpc`.
  - `web/` provides the Next.js 15 / React 19 dashboard (`CloakingInspector`, `TelemetryBoard`, `YumaSimulatorPanel`, `PreClickGuardShowcase`, `ArchitectureOverview`) plus `START.bat` / `STOP.bat` and `scripts/run_local_cluster.py`.

### 2. Local Cluster, Canary Kits, Egress Witness & Testnet Ops

- **Controlled Local Canary (`scripts/canary_server.py`, `scripts/run_local_demo.py`, `scripts/run_local_cluster.py`):**
  - `scripts/canary_server.py` serves `/`, `/permit2-kit`, `/seaport-kit`, and `/clean` across `US-DC`, `APAC-ID`, `APAC-SG`, `LATAM-BR`, and `EU-DE`, embedding `<meta name="vantage-beacon">` without exposing the beacon secret.
  - `scripts/run_local_cluster.py` boots the full local stack (canary `:8090`, 5 regional miners `:8091..8095` including a `/24` Sybil pair and a `0.25x` `AS24940` datacenter node, validator consensus loop, FastAPI `:8080`, and Next.js `:3000`).
- **Regional Egress Witness Service & Testnet Ops (`scripts/egress_witness_server.py`, `scripts/testnet_ops.py`):**
  - `scripts/egress_witness_server.py` issues replay-protected cryptographic egress IP attestations (`POST /witness`).
  - `scripts/testnet_ops.py` provides `check-env`, `create-wallets`, `check-balances`, `register-subnet`, `configure-crv3`, and `export-testnet-proof` (failing closed when Subtensor is unreachable or unfunded).

### 3. Remaining External Operational Prerequisites (Honest Phase 3/4 Blockers)

The following three external infrastructure steps remain **not yet live** on public infrastructure (scheduled for Phase 3/4, Dec 7, 2026 - Jan 11, 2027 UTC+8):
1. **Funded Bittensor Testnet (`tTAO`) NetUID + Live Public Testnet Loop:** Acquiring `tTAO`, registering a live public Bittensor Testnet NetUID with CRv3 hyperparameters, running public `ServeAxon`, and capturing an included/finalized `set_weights` extrinsic hash via `scripts/testnet_ops.py`.
2. **2-3 Physically Separate Geographic Egress Hosts:** Deploying `scripts/egress_witness_server.py` and regional miners on 2-3 physically distributed VPS/residential hosts (`"canary_beacon_passed"` on loopback is a challenge witness only, not physical multi-region `"egress_verified"` proof).
3. **Live Docker Sandbox Runtime Execution:** Executing `deploy/docker-compose.browser-sandbox.yml` and `deploy/sandbox-entrypoint.sh` on a live Docker daemon and archiving actual `iptables -S OUTPUT` / `ip6tables -S OUTPUT` runtime logs.

## Quick Start

### 1. Python Setup & Test Suite (`pytest`)

```bash
pip install -e ".[dev]"
pip install -e ".[browser]"
playwright install chromium
pip install "bittensor==11.3.7"

pytest -v
```

### 2. Full Local Subnet Cluster (`scripts/run_local_cluster.py` or `START.bat`)

**Windows One-Click Launch:** Double-click `START.bat` (starts canary `:8090`, 5 miners `:8091..8095`, validator state loop, FastAPI `:8080`, and Next.js `:3000`), and run `STOP.bat` to stop all processes cleanly.

**Cross-Platform CLI:**

```bash
# Full cluster (canary + 5 regional miners + validator + FastAPI :8080 + Next.js :3000)
python scripts/run_local_cluster.py

# Backend cluster only (without Next.js UI)
python scripts/run_local_cluster.py --no-web
```

### 3. Isolated Playwright Chromium Sandbox (Docker)

```bash
docker compose -f deploy/docker-compose.browser-sandbox.yml up --build -d
```

### 4. Demo, Simulation, Audit & Testnet Ops Scripts

```bash
python -m scripts.run_local_sim
python -m scripts.run_local_demo
python -m scripts.export_audit_bundle
python -m scripts.run_subtensor_localnet_proof
python -m scripts.prove_bittensor_runtime
python -m scripts.testnet_ops check-env --network test
```

## Monorepo Structure

```text
Bittensor-Hackathon/
├── subnet/              # Bittensor v11 miner/validator, ASN verifier, CallerGuard auth, reward, probers, detector
├── simulator/           # Multi-validator Yuma + CRv3 consensus & adversarial Hard Gate simulator
├── api/                 # FastAPI gateway (SQLite WAL, validator_consensus, /v1/check, /v1/rpc, /v1/simulate, /v1/economics)
├── web/                 # Next.js 15 Inspector, TelemetryBoard, YumaSimulatorPanel & PreClickGuardShowcase
├── extension/           # Chrome MV3 Pre-Click Guard (MAIN/ISOLATED content scripts, background SW, popup)
├── contracts/           # Optional VantageThreatRegistry.sol + self-contained Foundry tests
├── deploy/              # Hardened Playwright Chromium Docker sandbox (IPv4+IPv6 iptables/ip6tables + gosu)
├── scripts/             # run_local_cluster, canary_server, egress_witness_server, testnet_ops, audit/proof scripts
├── tests/               # Core, prober, API gateway, audit regression, Wave 7 protocol & E2E cluster tests
├── docs/                # Checkpoint #1 & #2 proposals, pitch deck, architecture, incentive, economics, GTM, roadmap
├── .github/workflows/   # 5-job zero-skip CI (python, bittensor-v11, browser-prober, web, foundry)
├── START.bat / STOP.bat # Windows cluster launchers
├── SECURITY.md          # Defensive probing AUP, anti-SSRF rules & advisory disclaimer
└── FIXES.md             # Audit remediation & external operational prerequisite ledger
```

## Documentation

- [Checkpoint #1 Project Proposal](docs/proposal-checkpoint-1.md) : 7-field proposal (`xCL8Loac`, due Dec 6, 2026 23:59 UTC+8 / 22:59 WIB)
- [Checkpoint #2 Working Prototype Dossier](docs/proposal-checkpoint-2.md) : Comprehensive Track 1 prototype dossier (`tUCKuQgw`, due Dec 22, 2026 23:59 UTC+8 / 22:59 WIB)
- [Track 1 + Bitstarter Pitch Deck](docs/pitch-deck.md) : 10-slide presentation deck
- [Architecture](docs/architecture.md) : Wave 7 differential probing, ASN verification, sandbox, pre-click wedge & Bittensor v11 architecture
- [Incentive Design](docs/incentive-design.md) : Hard Gate, 5-factor `score_response`, `1.0x`/`0.25x` multipliers, prefix-level `/24` Sybil decay, Yuma CRv3 & Threat Model
- [Execution Roadmap](docs/roadmap.md) : Official UTC+8 / WIB schedule (Nov 27, 2026 - Jan 19, 2027) and Phase 3/4 Testnet milestones
- [Economics & Tokenomics](docs/economics.md) : Reconciled Model A (`$2,250 MRR` BEP) vs Model B (`$11,250 MRR`) unit economics and dTAO assumptions
- [GTM & Pitch Strategy](docs/gtm-pitch.md) : Two-sided supply/validator/demand funnel and Testnet -> Bitstarter / Mainnet path
- [User Flows & Demo Script](docs/user-flows.md) : Miner, Validator, Consumer, MV3 Pre-Click Guard & 2.5-minute video storyboard
- [Security & AUP](SECURITY.md) & [Compliance & Disclosures](docs/compliance-and-disclosures.md) : Read-only probing, anti-SSRF, telemetry provenance & licensing
- [Audit Ledger (`FIXES.md`)](FIXES.md) & [Historical Audit (`AUDIT_223977c.md`)](AUDIT_223977c.md) : Transparent remediation record and remaining external blockers
- [Submission Checklist](docs/submission-checklist.md) & [Submission Answers](docs/submission-answers.md) : Official Typeform URLs, UTC+8/WIB deadlines, and copy-paste answers
