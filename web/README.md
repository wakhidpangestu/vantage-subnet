# Vantage Web Dashboard

Next.js 15 + React 19 + Tailwind CSS v4 frontend for Vantage (Bittensor Track 1 prototype: Geo-Vantage Cloaking Inspector, Yuma Telemetry & Miner Leaderboard, Interactive Incentive Simulator, Pre-Click Wallet RPC Guard, and Protocol Architecture).

## Prerequisites

- Node.js 20+
- `pnpm`
- Vantage local cluster (`python scripts/run_local_cluster.py`), the Rust Axum gateway (`vantage-rs`), or the Python FastAPI fallback (`api/server.py`) running at `NEXT_PUBLIC_API_URL` (default `http://127.0.0.1:8080`)

## Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `NEXT_PUBLIC_API_URL` | `http://127.0.0.1:8080` | Base URL for `/v1/scan`, `/v1/telemetry`, `/v1/feed`, `/v1/simulate`, `/v1/rpc`, and `/v1/check` |

## Setup & Commands

```bash
cd web
pnpm install --frozen-lockfile
pnpm dev
```

Verification & production build commands:

```bash
pnpm exec tsc --noEmit   # Strict TypeScript verification
pnpm build               # Production Next.js build (offline-safe fonts, zero network calls)
pnpm start               # Serve production bundle
```

## Full Local Cluster Quickstart

From the repository root:

- **Cross-platform Python supervisor:** `python scripts/run_local_cluster.py` (starts the local canary server on `:8090`, 5 regional miners on `:8091..8095`, initial + periodic `BaseValidator` state persistence, FastAPI gateway on `:8080`, and Next.js on `:3000`).
- **Windows one-click scripts:** `START.bat` to launch the backend cluster and web UI; `STOP.bat` to cleanly stop all repository-scoped processes and verify ports `8090, 8091-8095, 8080, 3000`.

## Option A Hybrid Rust-First Runtime

Vantage pairs a Rust hot-path gateway with a thin Python Bittensor and browser sandbox bridge:

- **Rust Hot Path (`vantage-rs` / Tokio / Axum on `:8080`):** Serves `/v1/scan`, `/v1/telemetry`, `/v1/feed`, `/v1/simulate`, `/v1/rpc`, and `/v1/check` (`engine: "vantage-rs"`), handling async HTTP probing, SSRF IP pinning, DOM diffing, EVM drainer selector decoding, and sub-millisecond Yuma incentive math without GIL contention.
- **Thin Python Bittensor v11 CRv3 & Playwright Browser Sandbox Bridge:** Handles Bittensor v11 subtensor/metagraph calls, Commit-Reveal v3 (`CRv3`) weight commits, `BaseValidator` state persistence (`VANTAGE_VALIDATOR_STATE_PATH`), and isolated Playwright Chromium EIP-6963 sandboxes (`browser_prober.py`), while keeping `api/server.py` (`engine: "python-fastapi"`) available as a compatible fallback gateway.
- **Runtime & Latency Telemetry:** The Cloaking Inspector (`#inspector`) and Telemetry Board (`#telemetry`) read `data.engine` to display `Rust Axum Engine` (`vantage-rs`) or `Python Gateway` (fallback/absent) and preserve sub-millisecond RTT formatting (`< 1 ms` or `0.42 ms`).

## Application Surfaces & Provenance Honesty

1. **Cloaking Inspector (`#inspector`, `POST /v1/scan`)**:
   - Includes 4 out-of-the-box local canary presets (`Local Canary Trap`, `Permit2 Drainer Kit`, `Seaport NFT Kit`, and `Verified Clean Baseline`) plus bare-domain normalization (`app.uniswap.org` -> `https://app.uniswap.org`).
   - Displays the active engine runtime pill (`Rust Axum Engine` vs `Python Gateway`), split-screen US Datacenter vs. Regional Residential observations, sub-millisecond-safe RTT latency (`< 1 ms`, `0.42 ms`), `Cached (<1ms)` vs `Fresh Probe` status, sanitized query params, copyable `evidenceHash`, and `VantageThreatRegistry` commitments.
2. **Telemetry & Threat Feed (`#telemetry`, `GET /v1/telemetry` & `GET /v1/feed`)**:
   - Displays the active engine runtime pill (`Rust Axum Engine` vs `Python Gateway`) alongside `onchain_verified`, `validator_consensus`, `persisted_local_validator`, `strict_disabled` (fail-closed HTTP `503` when `VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1` without persisted state, never substituting fake miners), `synthetic_cohort`, and `offline_demo`.
   - Provides expandable per-miner `NetworkWitness` provenance drawers, region-filtered threat cards, one-click **Inspect in Diff**, and **Export JSON Feed** download.
3. **Yuma Incentive Simulator (`#simulator`, `POST /v1/simulate`)**:
   - 5 instant adversarial scenarios plus live controls for `/24` Sybil clones (`1/k` decay), rotating canary slashes (`0.000000`), `1.0x` vs `0.25x` ASN tiers, `403` WAF partial credit (`0.30x`), `800ms` latency floor, `1,000,000` unit / `65,535` `u16` normalization, and CRv3 vs Naive Weight-Copier comparison.
4. **Pre-Click Wallet RPC Guard (`#guard`, `POST /v1/rpc` & `GET /v1/check`)**:
   - Tests EIP-1193 signing payloads (`Permit2`, `Seaport`, `ERC20.approve(maxUint256)`, `Safe Swap`), displays JSON-RPC `-32000` pre-sign blocks, previews `isDomainFlagged`, and documents `extension/` unpacked setup.
