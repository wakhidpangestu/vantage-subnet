# Vantage Web Dashboard

Next.js 16 + React 19 + Tailwind CSS v4 frontend for Vantage (Bittensor NetUID 682 Track 1 prototype: Geo-Vantage Cloaking Inspector, Yuma Telemetry & 3D Signal Map, Interactive Incentive Simulator, Pre-Click Wallet RPC Guard, and Protocol Architecture / Docs).

## Prerequisites

- Node.js 22+
- `pnpm` 9+
- Vantage Rust cluster (`vantage.exe cluster --no-web` or `scripts/deploy/vps/docker-compose.gateway.yml`) or Python FastAPI gateway (`api/server.py`) reachable via `VANTAGE_API_URL` / `VANTAGE_GATEWAY_URL` (HTTPS in production, server-side local dev fallback when unset).

## Environment Variables

See `web/.env.example`:

| Variable | Default | Scope | Purpose |
| :--- | :--- | :--- | :--- |
| `VANTAGE_GATEWAY_URL` | `VANTAGE_API_URL` / local dev fallback | Server-only (Vercel / Node) | Primary upstream gateway target for `/api/gateway/[...path]` |
| `VANTAGE_API_URL` | local dev fallback | Server-only (Vercel / Node) | Production HTTPS gateway target for `/api/gateway/[...path]` |
| `VANTAGE_API_KEY` | unset | Server-only (Vercel / Node) | Optional `X-API-Key` forwarded when `VANTAGE_REQUIRE_API_KEY=1` |
| `NEXT_PUBLIC_API_URL` | `/api/gateway` | Fallback / direct mode | Optional gateway URL when `NEXT_PUBLIC_DIRECT_API=1` |

## Setup & Commands

```bash
pnpm --dir web install --frozen-lockfile
pnpm --dir web dev
```

Verification & production build commands:

```bash
pnpm --dir web test       # Node contract & proxy tests (tests/unit/gateway-proxy.test.mjs)
pnpm --dir web typecheck  # Strict TypeScript check (tsc --noEmit)
pnpm --dir web build      # Production Next.js build (offline-safe bundled Geist fonts)
pnpm --dir web start      # Serve production bundle
```

## Vercel Deployment

1. Import the repository into Vercel and set **Root Directory** to `web` (`web/vercel.json` configures `framework: "nextjs"`, `pnpm install --frozen-lockfile`, and `pnpm build`).
2. Add server-only environment variables `VANTAGE_GATEWAY_URL=https://<your-gateway-host>` and (if enabled on your gateway) `VANTAGE_API_KEY`.
3. Browser clients route through `/api/gateway/[...path]` (`maxDuration = 30`), enforcing the strict 15-route allowlist, 256 KiB body cap, `manual` redirect handling, and redacted 502 responses.

## Application Routes

1. **Overview (`/`):** Hero command surface with live Quorum Activity readout, 4-layer architecture walk-through, role guide, and comparison matrix.
2. **Security Workbench (`/workbench`):** 4-tab live console (`?tab=inspector|telemetry|simulator|guard`) wired to `POST /v1/scan`, `GET /v1/telemetry`, `GET /v1/feed`, `POST /v1/simulate`, `POST /v1/rpc`, and `GET /v1/check`.
3. **Architecture & Docs (`/architecture`, `/docs`):** Interactive 5-stage `PipelineGraph`, Hybrid Rust-First specification, `VantageThreatRegistry.sol` 4-tuple lookup contract, Model A economics (`GET /v1/economics`), and Phase 3/4 status disclosures.
