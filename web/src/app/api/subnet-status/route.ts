import { NextResponse } from "next/server";
import { getSubnetStatus } from "@/lib/testnet-telemetry.mjs";

export const dynamic = "force-dynamic";

export async function GET() {
  const status = await getSubnetStatus();
  return NextResponse.json(status, {
    status: 200,
    headers: {
      "Cache-Control": "public, s-maxage=30, stale-while-revalidate=60",
      "X-Content-Type-Options": "nosniff",
    },
  });
}
