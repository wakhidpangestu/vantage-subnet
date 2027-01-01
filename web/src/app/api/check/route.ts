import { NextRequest, NextResponse } from "next/server";
import { publicCheck } from "@/lib/public-check.mjs";

export const dynamic = "force-dynamic";
export const maxDuration = 30;

// Public read-only answer: any wallet, dApp or extension may call it from a browser.
const HEADERS = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, OPTIONS",
  "x-content-type-options": "nosniff",
};

function isTruthyParam(val: string | null): boolean {
  if (!val) return false;
  const norm = val.trim().toLowerCase();
  return norm === "1" || norm === "true" || norm === "yes" || norm === "on";
}

export async function GET(request: NextRequest): Promise<NextResponse> {
  const url = request.nextUrl.searchParams.get("url") || "";
  if (!url || url.length > 2048) {
    return NextResponse.json({ ok: false, detail: "Add ?url= with a full http or https URL" }, { status: 400, headers: HEADERS });
  }
  const residential =
    isTruthyParam(request.nextUrl.searchParams.get("residential")) ||
    isTruthyParam(request.nextUrl.searchParams.get("compare_residential")) ||
    isTruthyParam(request.nextUrl.searchParams.get("relay"));
  const region = request.nextUrl.searchParams.get("region") || "APAC-ID";

  const result = await publicCheck(url, { residential, region });
  return NextResponse.json(result, {
    status: result.ok ? 200 : 400,
    headers: {
      ...HEADERS,
      "cache-control": residential
        ? "no-store"
        : result.ok
          ? "public, max-age=60, s-maxage=300"
          : "no-store",
    },
  });
}

export function OPTIONS(): NextResponse {
  return new NextResponse(null, { status: 204, headers: HEADERS });
}
