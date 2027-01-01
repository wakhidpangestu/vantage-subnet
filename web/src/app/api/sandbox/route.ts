import { NextRequest, NextResponse } from "next/server";
import { resolveUpstreamBase } from "@/lib/gateway-proxy.mjs";
import { buildSandboxVerdictPayload } from "@/lib/payload-sandbox.mjs";
import { DEFAULT_PUBLIC_GATEWAY_URL } from "@/lib/testnet-telemetry.mjs";

export const dynamic = "force-dynamic";
export const maxDuration = 20;

const MAX_BODY_BYTES = 64 * 1024;

function resolveSandboxGatewayBase() {
  const configured =
    process.env.VANTAGE_API_BASE?.trim() ||
    process.env.VANTAGE_GATEWAY_URL?.trim() ||
    process.env.VANTAGE_API_URL?.trim();
  if (configured) return configured.replace(/\/+$/, "");
  if (process.env.VERCEL || process.env.NODE_ENV === "production") {
    return DEFAULT_PUBLIC_GATEWAY_URL;
  }
  return resolveUpstreamBase();
}

export async function POST(request: NextRequest): Promise<NextResponse> {
  const rawText = await request.text();
  if (rawText.length > MAX_BODY_BYTES) {
    return NextResponse.json({ ok: false, detail: "Payload exceeds 64 KiB limit" }, { status: 413 });
  }

  let body: Record<string, unknown>;
  try {
    body = JSON.parse(rawText || "{}");
  } catch {
    return NextResponse.json({ ok: false, detail: "Invalid JSON body" }, { status: 400 });
  }

  const url = typeof body.url === "string" && body.url.trim() ? body.url.trim() : "https://sandbox-payload.example/";
  const targetRegion = typeof body.targetRegion === "string" && body.targetRegion.trim() ? body.targetRegion.trim() : "APAC-ID";
  const htmlOrJs = typeof body.htmlOrJs === "string" ? body.htmlOrJs : "";
  const method = typeof body.method === "string" ? body.method.trim() : "";
  const params = body.params ?? [];
  const claimedIntent = typeof body.claimedIntent === "string" && body.claimedIntent.trim() ? body.claimedIntent.trim() : "Claim / Interact with dApp";

  const upstreamBase = resolveSandboxGatewayBase();
  let liveGatewayResult: Record<string, unknown> | null = null;
  let liveSource: "live_gateway_sandbox" | "live_gateway_rpc" | "deterministic_sandbox" = "deterministic_sandbox";

  try {
    const sandboxRes = await fetch(`${upstreamBase}/v1/sandbox`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        url,
        target_region: targetRegion,
        html_or_js: htmlOrJs,
        method: method || null,
        params,
        claimed_intent: claimedIntent,
      }),
      cache: "no-store",
      signal: AbortSignal.timeout(6000),
    });
    if (sandboxRes.ok) {
      liveGatewayResult = (await sandboxRes.json()) as Record<string, unknown>;
      liveSource = "live_gateway_sandbox";
    } else if (method) {
      // Fallback to live Tier-0 revm/LiteSVM guard via POST /v1/rpc on existing gateway builds
      const rpcRes = await fetch(`${upstreamBase}/v1/rpc`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          id: 1,
          method,
          params,
          origin: url,
          target_region: targetRegion,
          claimed_intent: claimedIntent,
        }),
        cache: "no-store",
        signal: AbortSignal.timeout(6000),
      });
      if (rpcRes.ok) {
        liveGatewayResult = (await rpcRes.json()) as Record<string, unknown>;
        liveSource = "live_gateway_rpc";
      }
    }
  } catch {
    // Offline gateway falls through cleanly to deterministic in-process sandbox
  }

  const payload = buildSandboxVerdictPayload({
    url,
    targetRegion,
    htmlOrJs,
    method,
    params,
    claimedIntent,
    liveGatewayResult,
    liveSource,
  });

  return NextResponse.json(payload, {
    status: 200,
    headers: { "cache-control": "no-store", "x-content-type-options": "nosniff" },
  });
}
