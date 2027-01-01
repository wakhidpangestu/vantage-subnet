import { NextRequest, NextResponse } from "next/server";
import { DEFAULT_PUBLIC_GATEWAY_URL } from "@/lib/testnet-telemetry.mjs";

export const dynamic = "force-dynamic";
export const maxDuration = 30;

const ROUND_FILE = /^(index|epoch-\d{6,12})\.json$/;
const MAX_BYTES = 4 * 1024 * 1024;

function resolveRoundsUpstreamBase() {
  const raw =
    process.env.VANTAGE_ROUNDS_URL?.trim() ||
    process.env.VANTAGE_API_BASE?.trim() ||
    process.env.VANTAGE_GATEWAY_URL?.trim() ||
    process.env.VANTAGE_API_URL?.trim() ||
    DEFAULT_PUBLIC_GATEWAY_URL;
  return raw.replace(/\/+$/, "");
}

/** The validator's public round logs, byte for byte, so the reader can check their SHA-256. */
export async function GET(
  _request: NextRequest,
  context: { params: Promise<{ file: string }> },
): Promise<NextResponse> {
  const { file } = await context.params;
  if (!ROUND_FILE.test(file)) return NextResponse.json({ detail: "Not a round file" }, { status: 404 });
  try {
    const upstream = await fetch(`${resolveRoundsUpstreamBase()}/rounds/${file}`, {
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(15_000),
    });
    if (!upstream.ok) return NextResponse.json({ detail: "Round not published" }, { status: 404 });
    const body = await upstream.arrayBuffer();
    if (body.byteLength > MAX_BYTES) return NextResponse.json({ detail: "Round file too large" }, { status: 502 });
    return new NextResponse(body, {
      headers: {
        "content-type": "application/json",
        "x-content-type-options": "nosniff",
        "cache-control": file === "index.json" ? "public, s-maxage=30" : "public, s-maxage=3600",
      },
    });
  } catch {
    return NextResponse.json({ detail: "The validator host does not answer" }, { status: 502 });
  }
}
