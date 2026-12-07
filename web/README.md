# Vantage Web Dashboard

Next.js 16 + React 19 + Tailwind CSS v4 frontend for Vantage (Bittensor Track 1 prototype: Geo-Vantage Cloaking Inspector, Yuma Telemetry & Miner Leaderboard, Interactive Incentive Simulator, Pre-Click Wallet RPC Guard, and Protocol Architecture).

## Prerequisites

- Node.js 20+
- `pnpm`
- Vantage local cluster (`vantage.exe cluster` or `python scripts/run_local_cluster.py`), the Rust Axum gateway (`vantage-rs`), or the Python FastAPI fallback (`api/server.py`) running at `NEXT_PUBLIC_API_URL` (default `http://127.0.0.1:8080`)

## Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `NEXT_PUBLIC_API_URL` | `http://127.0.0.1:8080` | Base URL for `/health`, `/v1/scan`, `/v1/telemetry`, `/v1/feed`, `/v1/simulate`, `/v1/rpc`, `/v1/check`, and `/v1/economics` |

## Setup & Commands

```bash
cd web
pnpm install --frozen-lockfile
pnpm dev
```

Verification & production build commands:

```bash
pnpm exec tsc --noEmit   # Strict TypeScript verification
pnpm build               # Production Next.js build (bundled local Geist fonts, zero network calls)
pnpm start               # Serve production bundle
```

## Design System & Runtime Guarantees

- **Architectural Light & Dark System:** Monochrome light (`#ffffff` / `#0a0a0a`) and dark (`#0a0a0a` / `#fafafa`) surfaces anchored by electric cobalt (`#2f80ff` / `#3b82f6`), 45-degree chamfered controls (`CutButton`), `34px` top-right beveled cards (`BevelCard`), `14x14` `CornerPlus` crosshairs, and offline-safe bundled `Geist` and `Geist Mono` fonts via the `geist` package.
- **Responsive & Hydration Safety:** `overflow-x: clip` on `html` and `body`, `min-w-0` on every CSS Grid and Flex child, `overflow-x-auto` on all `<pre>` and `<table>` containers, and deterministic 2D canvas ASCII backdrops (`AsciiWaves`, `CircuitFlash`) gated by `IntersectionObserver` and `prefers-reduced-motion`.
- **Option A Hybrid Rust-First Runtime:** Reads `engine` from `/health`, `/v1/scan`, `/v1/telemetry`, and `/v1/simulate` to display `Rust Axum Engine` (`vantage-rs`) or `Python Gateway` (`python-fastapi`) accurately and preserves sub-millisecond latency formatting.

## Application Surfaces

1. **Hero & Live Overview Console (`VantageHero`)**: Embedded workspace switcher wired to live `GET /v1/telemetry` and `GET /v1/feed` KPIs plus a quick-probe bar that jumps directly to `#inspector`.
2. **Cloaking Diff Inspector (`#inspector`, `POST /v1/scan`)**: Four deterministic local canary presets (`Local Canary Trap`, `Permit2 Drainer Kit`, `Seaport NFT Kit`, `Verified Clean Baseline`), side-by-side US datacenter vs regional residential diff panes, copyable SHA-256/Keccak registry commitments, and fail-closed `503` (`strict_disabled`) handling.
3. **Subnet Telemetry & Threat Feed (`#telemetry`, `GET /v1/telemetry` & `GET /v1/feed`)**: Live 5-miner quorum table with expandable `NetworkWitness` provenance drawers, region-filtered threat feed cards (`All`, `APAC-ID`, `APAC-SG`, `LATAM-BR`, `EU-DE`), and JSON export.
4. **Adversarial Yuma + CRv3 Simulator (`#simulator`, `POST /v1/simulate`)**: Four adversarial scenarios and live parameter sliders parsing `normalized_weights` and `miners[].normalized_weight` directly from Rust/Python `/v1/simulate` with `u16_sum: 65535` verification.
5. **Pre-Click Wallet RPC Guard (`#guard`, `POST /v1/rpc` & `GET /v1/check`)**: Evaluates `Permit2`, `Seaport`, `ERC-20 approve(max)`, and `Safe Swap (Clean Baseline)` while sending both `region` and `target_region`, alongside Chrome/Brave MV3 `extension/` setup instructions.
6. **Architecture, Registry & Economics (`#architecture`, `GET /v1/economics`)**: Three-layer Option A runtime breakdown, exact 4-tuple `VantageThreatRegistry.sol` `isDomainFlagged` signature, Model A unit economics cells, and Phase 3 scope disclosures.
