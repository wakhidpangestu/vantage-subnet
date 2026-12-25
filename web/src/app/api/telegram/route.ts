import { NextResponse } from "next/server";
import { hasConfiguredGateway } from "@/lib/gateway-proxy.mjs";
import {
  CANONICAL_REGIONS,
  EVM_CHAIN_ID,
  FINNEY_NETUID,
  REGISTRY_CONTRACT_ADDRESS,
  getTelegramDelivery,
  handleTelegramUpdate,
  normalizeTelegramBotToken,
  verifyTelegramWebhookSecret,
} from "@/lib/telegram-guard.mjs";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

export async function GET() {
  const botConfigured = Boolean(normalizeTelegramBotToken(process.env.TELEGRAM_BOT_TOKEN));
  const secretConfigured = Boolean((process.env.TELEGRAM_WEBHOOK_SECRET || "").trim());
  const gatewayConfigured = hasConfiguredGateway();

  return NextResponse.json(
    {
      ok: true,
      service: "vantage-telegram-guard",
      bot_configured: botConfigured,
      webhook_secret_configured: secretConfigured,
      gateway_configured: gatewayConfigured,
      telegram: await getTelegramDelivery(),
      netuid: FINNEY_NETUID,
      evm_chain_id: EVM_CHAIN_ID,
      registry_contract: REGISTRY_CONTRACT_ADDRESS,
      regions: CANONICAL_REGIONS,
      commands: [
        "/start",
        "/help",
        "/check",
        "/scan",
        "/tx",
        "/rpc",
        "/checktx",
        "/merkle",
        "/telemetry",
        "/status",
        "/region",
      ],
      callback_queries_supported: true,
      mode: gatewayConfigured
        ? "Live Gateway Consensus"
        : "Static Heuristic Guard (Gateway Offline)",
    },
    {
      status: 200,
      headers: {
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      },
    },
  );
}

export async function POST(request: Request) {
  if (!verifyTelegramWebhookSecret(request.headers, process.env)) {
    return NextResponse.json(
      { ok: false, detail: "Invalid or unconfigured webhook secret token" },
      { status: 401, headers: { "X-Content-Type-Options": "nosniff" } },
    );
  }

  let body: Record<string, unknown>;
  try {
    const parsed = await request.json();
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return NextResponse.json({ ok: false, detail: "Invalid update JSON" }, { status: 400 });
    }
    body = parsed as Record<string, unknown>;
  } catch {
    return NextResponse.json({ ok: false, detail: "Malformed JSON payload" }, { status: 400 });
  }

  const result = await handleTelegramUpdate(body);
  return NextResponse.json(result, {
    status: 200,
    headers: {
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}
