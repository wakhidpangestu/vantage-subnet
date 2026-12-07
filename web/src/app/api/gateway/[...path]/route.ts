import { NextRequest, NextResponse } from "next/server";
import { proxyGatewayRequest } from "@/lib/gateway-proxy.mjs";

export const dynamic = "force-dynamic";
export const maxDuration = 30;

async function forward(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> },
): Promise<NextResponse> {
  const { path } = await context.params;
  const result = await proxyGatewayRequest(request, path);
  return new NextResponse(result.bodyText, {
    status: result.status,
    headers: result.headers,
  });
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
