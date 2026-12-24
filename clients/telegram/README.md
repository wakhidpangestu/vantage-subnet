# Vantage Guard Telegram Link & Transaction Guard Bot

Live bot handle: `@vantage_subnet_bot` (`https://t.me/vantage_subnet_bot`).

Send the bot a link before you open it. The reply starts with a plain verdict; the technical fields are folded underneath.

- **Private chat:** paste a link, or forward the message it came in. Links hidden behind words and on buttons are checked too, up to 3 per message, and the worst one decides the verdict.
- **Group:** reply `/check` to a message. If the bot is an admin (or its privacy mode is off) it also reads plain links, and speaks up only when one is dangerous or a close look-alike.
- **Transactions:** paste `0x` data, or use `/checktx` and `/tx`.
- **Region:** pick where pages are compared from. The webhook keeps no database, so a chat's region can reset; `/check example.com APAC-SG` always uses the region you name.

The live bot is Option A. Option B is an older runner with plain-text replies and without the group, button and hidden-link handling above.

## Option A: Vercel Serverless Webhook (`/api/telegram`)

Set these environment variables in Vercel (or `.env.local`):

- `TELEGRAM_BOT_TOKEN`: Token issued by `@BotFather`
- `TELEGRAM_WEBHOOK_SECRET`: Random secret token checked in constant time on `X-Telegram-Bot-Api-Secret-Token`
- `VANTAGE_API_BASE` *(optional)*: Your deployed Vantage gateway HTTPS URL (defaults to `https://48-193-41-41.sslip.io`, falling back to a static check when unreachable; HTTP 422 policy/DNS responses are reported cleanly without claiming gateway offline)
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
export VANTAGE_GATEWAY_URL="https://48-193-41-41.sslip.io"   # optional default; supports http://127.0.0.1:8080 override
export VANTAGE_API_KEY="vtk_demo_..."                # optional
python clients/telegram/bot.py
```

## Zero-Typing Interactive Hub, Commands & Callbacks

- `/start` or `/menu` or `/help`: Interactive inline button hub (`Scan URL`, `Decode Tx`, `Live NetUID 682`, `Merkle Proof`, `Switch Region`, `Open Workbench`). Long-polling also enables a persistent compact reply keyboard bar (`Scan URL`, `Decode Tx`, `Live NetUID 682`, `Merkle Proof`, `Region`, `Menu`).
- `/check <url> [REGION]` or `/scan <url> [REGION]`: Two-step lookup (`GET /v1/check` -> `POST /v1/scan` with `live_probe: true`) flagging geo-cloaking plus non-cloaked brand impersonation, typosquatting, multi-hyphen subdomains, and free-host phishing lures (`phishing_risk`), with SSRF protection and explicit HTTP 422 handling.
- `/checktx <selector_or_calldata>`: Decodes EVM calldata selectors (`0x30f28b7a` Permit2, `0xfb0f3ee1` Seaport BulkOrder, `0x095ea7b3` ERC20 approve, `0xa22cb465` setApprovalForAll, `0xa9059cbb` transfer).
- `/tx <method_or_type> <origin_or_raw> [calldata_or_b64]` (alias `/rpc`): Calls `POST /v1/rpc` and reports JSON-RPC `-32000` / `SAFE_PASS` verdict, `state_diff`, `intent_mismatch`, `tier_executed`, and `simulation.mode` (`revm`, `litesvm`, or `static_only`).
- `/telemetry`: Queries `GET /v1/telemetry` and `GET /health`, reporting live Finney NetUID 682 block (reference `#8664964`), epoch, and active UID 4 / UID 0 / UID 6 / UID 7 weights.
- `/merkle <domain>`: Queries `GET /v1/merkle/latest` and `POST /v1/merkle/proof`, returning Gateway Epoch Root, proof status, and Subtensor EVM Chain 945 `VantageThreatRegistry.sol` v3 address (`0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F`).
- `/status`: Queries `GET /v1/network/health`, Finney NetUID 682 block/epoch, Chain 945 contract status, and active 8 canonical regions.
- `/region [CODE]`: Validates and persists your per-chat target region (`APAC-ID`, `APAC-SG`, `APAC-VN`, `EU-DE`, `EU-GB`, `US-DC`, `US-EAST`, `LATAM-BR`).
- Paste any `http://`, `https://` URL, or `0x...` calldata directly in chat (or reply to any 1-tap `ForceReply` prompt) with zero slash commands needed.
- Inline buttons on `/scan` attach `Open in Workbench`, `Check Merkle Proof`, `Re-scan APAC-SG`, `Re-scan EU-DE`, `Live NetUID 682`, `Finney Explorer`, and `Back to Menu`.
