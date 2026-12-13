# Vantage Guard Telegram Link & Transaction Guard Bot

Inspect suspicious Web3 airdrop, claim, and DEX URLs, simulate EVM/Solana wallet RPC payloads, verify Epoch Merkle proofs on Chain 945, and switch regional probes directly inside Telegram DMs or group chats.

## Option A: Vercel Serverless Webhook (`/api/telegram`)

Set these environment variables in Vercel (or `.env.local`):

- `TELEGRAM_BOT_TOKEN`: Token issued by `@BotFather`
- `TELEGRAM_WEBHOOK_SECRET`: Random secret token checked in constant time on `X-Telegram-Bot-Api-Secret-Token`
- `VANTAGE_API_BASE` *(optional)*: Your deployed Vantage gateway HTTPS URL (falls back cleanly to `Static Heuristic Guard (Gateway Offline)` when unreachable; HTTP 422 policy/DNS responses are reported cleanly without claiming gateway offline)
- `VANTAGE_GATEWAY_API_KEY` *(optional)*: Issued or allowlisted `X-API-Key` for gateway calls

Register the webhook once:

```bash
curl -X POST "https://api.telegram.org/bot$TELEGRAM_BOT_TOKEN/setWebhook" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://vantage-subnet.vercel.app/api/telegram","secret_token":"'$TELEGRAM_WEBHOOK_SECRET'"}'
```

Verify webhook health without exposing secrets:

```bash
curl https://vantage-subnet.vercel.app/api/telegram
```

## Option B: Standalone Python Long-Polling Runner

Run directly from any laptop or VPS (requires `httpx`, no webhook exposure needed):

```bash
export TELEGRAM_BOT_TOKEN="123456:ABC..."
export VANTAGE_GATEWAY_URL="http://127.0.0.1:8080"   # optional
export VANTAGE_API_KEY="vtk_demo_..."                # optional
python integrations/telegram/bot.py
```

## Commands & Interactive Callbacks

- `/start` or `/help`: Usage summary with quick action buttons
- `/check <url> [REGION]` or `/scan <url> [REGION]`: Two-step lookup (`GET /v1/check` -> `POST /v1/scan`) with SSRF protection, IDN punycode warning, and explicit HTTP 422 policy/DNS handling
- `/tx <method_or_type> <origin_or_raw> [calldata_or_b64]` (alias `/rpc`): Calls `POST /v1/rpc` and reports JSON-RPC `-32000` / `SAFE_PASS` verdict, `state_diff`, `intent_mismatch`, `tier_executed`, and `simulation.mode` (`revm`, `litesvm`, or `static_only`)
- `/merkle <domain>`: Queries `GET /v1/merkle/latest` and `POST /v1/merkle/proof`, returning Gateway Epoch Root, proof status, and Subtensor EVM Chain 945 `VantageThreatRegistry.sol` v3 address (`0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`)
- `/status`: Queries `GET /v1/network/health`, Finney NetUID 682 block/epoch, Chain 945 contract status, and active 8 canonical regions
- `/region [CODE]`: Validates and persists your per-chat target region (`APAC-ID`, `APAC-SG`, `APAC-VN`, `EU-DE`, `EU-GB`, `US-DC`, `US-EAST`, `LATAM-BR`)
- Pasting any `http://` or `https://` URL directly in chat automatically checks it
- Inline buttons attach `Inspect in Workbench`, `Check Merkle Proof`, `Finney NetUID 682`, `Chain 945 Contract`, and `Switch Region` callback actions (`callback_query` handled in both `bot.py` and `/api/telegram`)
