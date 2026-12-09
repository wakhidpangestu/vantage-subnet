import { NextResponse } from "next/server";
import { fetchTestnetStatus } from "@/lib/testnet-telemetry.mjs";

export const dynamic = "force-dynamic";

export async function GET() {
  const snapshot = await fetchTestnetStatus();
  return NextResponse.json(snapshot, {
    status: 200,
    headers: {
      "Cache-Control": "public, s-maxage=12, stale-while-revalidate=30",
      "X-Content-Type-Options": "nosniff",
    },
  });
}
