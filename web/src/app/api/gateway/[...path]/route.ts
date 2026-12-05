import { NextRequest, NextResponse } from "next/server";

const UPSTREAM_BASE =
  process.env.NEXT_PUBLIC_API_URL?.replace(/\/+$/, "") || "http://127.0.0.1:8080";

function isSafeSegment(seg: string): boolean {
  if (!seg || seg === "." || seg === ".." || /[\\/?#\0]/.test(seg)) {
    return false;
  }
  try {
    const decoded = decodeURIComponent(seg);
    if (!decoded || decoded === "." || decoded === ".." || /[\\/?#\0]/.test(decoded)) {
      return false;
    }
  } catch {
    return false;
  }
  return true;
}

function buildUpstreamUrl(path: string[] | undefined, search: string): string | null {
  if (!path || path.length === 0) return null;
  if (!path.every(isSafeSegment)) return null;

  const isHealth = path.length === 1 && path[0] === "health";
  const isV1 = path.length >= 2 && path[0] === "v1";
  if (!isHealth && !isV1) return null;

  try {
    const base = new URL(UPSTREAM_BASE);
    if (base.protocol !== "http:" && base.protocol !== "https:") return null;
    const basePath = base.pathname.replace(/\/+$/, "");
    const joined = path.join("/");
    const resolved = new URL(`${basePath}/${joined}${search}`, base.origin);
    if (resolved.origin !== base.origin) return null;
    const expectedPrefix = isHealth ? `${basePath}/health` : `${basePath}/v1/`;
    if (isHealth ? resolved.pathname !== expectedPrefix : !resolved.pathname.startsWith(expectedPrefix)) {
      return null;
    }
    return resolved.toString();
  } catch {
    return null;
  }
}

async function forward(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> },
): Promise<NextResponse> {
  const { path } = await context.params;
  const targetUrl = buildUpstreamUrl(path, request.nextUrl.search);
  if (!targetUrl) {
    return NextResponse.json({ detail: "Invalid gateway path" }, { status: 404 });
  }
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
