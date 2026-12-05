import { NextRequest, NextResponse } from "next/server";

const UPSTREAM_BASE =
  process.env.NEXT_PUBLIC_API_URL?.replace(/\/+$/, "") || "http://127.0.0.1:8080";

const ALLOWED_PREFIXES = new Set(["health", "v1"]);

async function forward(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> },
): Promise<NextResponse> {
  const { path } = await context.params;
  if (!path || path.length === 0 || !ALLOWED_PREFIXES.has(path[0])) {
    return NextResponse.json({ detail: "Invalid gateway path" }, { status: 404 });
  }

  const targetUrl = `${UPSTREAM_BASE}/${path.join("/")}${request.nextUrl.search}`;
  const headers = new Headers();
  const contentType = request.headers.get("content-type");
  if (contentType) headers.set("content-type", contentType);
  const vOrigin = request.headers.get("x-vantage-origin");
  if (vOrigin) headers.set("x-vantage-origin", vOrigin);
  const vRegion = request.headers.get("x-vantage-region");
  if (vRegion) headers.set("x-vantage-region", vRegion);

  try {
    const body =
      request.method === "GET" || request.method === "HEAD"
        ? undefined
        : await request.text();

    const upstreamRes = await fetch(targetUrl, {
      method: request.method,
      headers,
      body,
      cache: "no-store",
    });

    const responseText = await upstreamRes.text();
    return new NextResponse(responseText, {
      status: upstreamRes.status,
      headers: {
        "content-type":
          upstreamRes.headers.get("content-type") || "application/json; charset=utf-8",
      },
    });
  } catch (err) {
    return NextResponse.json(
      {
        detail: `Upstream gateway unreachable at ${UPSTREAM_BASE}`,
        error: err instanceof Error ? err.message : "fetch failed",
      },
      { status: 502 },
    );
  }
}

export async function GET(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> },
) {
  return forward(request, context);
}

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> },
) {
  return forward(request, context);
}
