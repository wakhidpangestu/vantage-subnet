# Vantage Web Dashboard

Next.js 15 + React 19 + Tailwind CSS v4 frontend for the Vantage Track 1 prototype (Geo-Vantage Cloaking Inspector, Yuma Telemetry & Miner Leaderboard, and Cloaked Threat Feed).

## Prerequisites

- Node.js 20+
- `pnpm`
- Vantage FastAPI gateway running locally (default `http://127.0.0.1:8080`) or reachable at `NEXT_PUBLIC_API_URL`

## Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `NEXT_PUBLIC_API_URL` | `http://127.0.0.1:8080` | Base URL for `POST /v1/scan`, `GET /v1/telemetry`, and `GET /v1/feed` |

## Setup & Commands

```bash
cd web
pnpm install
pnpm dev
```

Additional commands:

```bash
pnpm typecheck   # Run TypeScript check (tsc --noEmit)
pnpm build       # Build production Next.js bundle
pnpm start       # Serve production build
```

## Runtime Provenance Modes

- **Inspector (`POST /v1/scan`)**: Defaults to `live_probe: true` with an explicit **Live HTTP Probe** toggle and a **Run Demo Simulation** action. Failed or blocked probes surface the exact HTTP status and gateway `detail` without fabricating a live verdict; an explicit **Load Synthetic Sample** button is available for offline demos.
- **Telemetry (`GET /v1/telemetry`)**: Distinguishes `onchain_verified`, `persisted_local_validator` (both off-chain state and submitted-not-included weight extrinsics), `synthetic_cohort`, and `offline_demo` (when the API is unreachable).
- **Threat Feed (`GET /v1/feed`)**: Displays live SQLite gateway detections with relative timestamps and scan counts (or distinct `/24` proofs when provided by consensus).
