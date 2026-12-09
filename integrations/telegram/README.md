# Vantage Guard Telegram Link-Checker Bot

Check suspicious Web3 airdrop, claim, and DEX URLs inside Telegram DMs or group chats before opening any wallet.

## Option A: Vercel Serverless Webhook (`/api/telegram`)

Set these environment variables in Vercel (or `.env.local`):

- `TELEGRAM_BOT_TOKEN`: Token issued by `@BotFather`
- `TELEGRAM_WEBHOOK_SECRET`: Random secret token checked in constant time on `X-Telegram-Bot-Api-Secret-Token`
- `VANTAGE_API_BASE` *(optional)*: Your deployed Vantage gateway HTTPS URL (falls back cleanly to `Static Heuristic Guard (Gateway Offline)` when unset)
- `VANTAGE_GATEWAY_API_KEY` *(optional)*: Issued or allowlisted `X-API-Key` for gateway `/v1/scan`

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

Commands supported:
- `/start` or `/help`: Usage summary
- `/check <url>` or `/scan <url>`: Inspect URL with SSRF protection (`localhost`, RFC1918, link-local metadata IPs blocked) and IDN punycode warning
- Pasting any `http://` or `https://` URL directly in chat automatically checks it
