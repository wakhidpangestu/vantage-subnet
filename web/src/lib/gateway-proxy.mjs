export const MAX_PROXY_BODY_BYTES = 256 * 1024;
export const UPSTREAM_TIMEOUT_MS = 15_000;

export const ALLOWED_GATEWAY_ROUTES = new Set([
  "GET /health",
  "GET /v1/network/health",
  "POST /v1/scan",
  "GET /v1/check",
  "POST /v1/rpc",
  "GET /v1/feed",
  "GET /v1/telemetry",
  "POST /v1/simulate",
  "GET /v1/economics",
]);

export const KNOWN_GATEWAY_PATHS = new Set([
  "/health",
  "/v1/network/health",
  "/v1/scan",
  "/v1/check",
  "/v1/rpc",
  "/v1/feed",
  "/v1/telemetry",
  "/v1/simulate",
  "/v1/economics",
]);

/**
 * @param {string} seg
 * @returns {boolean}
 */
export function isSafeSegment(seg) {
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

/**
 * @param {NodeJS.ProcessEnv} [env]
 * @returns {string}
 */
export function resolveUpstreamBase(env = process.env) {
  const raw =
    env.VANTAGE_GATEWAY_URL ||
    env.VANTAGE_API_URL ||
    env.NEXT_PUBLIC_API_URL ||
    "http://127.0.0.1:8080";
  return raw.replace(/\/+$/, "");
}

/**
 * @param {string} method
 * @param {string[] | undefined} path
 * @param {string} search
 * @param {string} upstreamBase
 * @returns {{ ok: true; url: string; normalizedPath: string } | { ok: false; status: 403 | 404; detail: string }}
 */
export function resolveAllowedGatewayTarget(method, path, search, upstreamBase) {
  if (!path || path.length === 0 || !path.every(isSafeSegment)) {
    return { ok: false, status: 404, detail: "Invalid gateway path" };
  }

  const normalizedPath = `/${path.join("/")}`;
  if (!KNOWN_GATEWAY_PATHS.has(normalizedPath)) {
    return { ok: false, status: 404, detail: "Gateway route not found" };
  }

  const upperMethod = String(method || "").toUpperCase();
  if (!ALLOWED_GATEWAY_ROUTES.has(`${upperMethod} ${normalizedPath}`)) {
    return { ok: false, status: 403, detail: "Method not allowed for gateway route" };
  }

  try {
    const base = new URL(upstreamBase);
    if (base.protocol !== "http:" && base.protocol !== "https:") {
      return { ok: false, status: 404, detail: "Invalid upstream configuration" };
    }
    const basePath = base.pathname.replace(/\/+$/, "");
    const resolved = new URL(`${basePath}${normalizedPath}${search || ""}`, base.origin);
    if (resolved.origin !== base.origin || resolved.pathname !== `${basePath}${normalizedPath}`) {
      return { ok: false, status: 404, detail: "Invalid gateway path" };
    }
    return { ok: true, url: resolved.toString(), normalizedPath };
  } catch {
    return { ok: false, status: 404, detail: "Invalid upstream configuration" };
  }
}

/**
 * @param {Headers} incomingHeaders
 * @param {NodeJS.ProcessEnv} [env]
 * @returns {Headers}
 */
export function buildUpstreamHeaders(incomingHeaders, env = process.env) {
  const headers = new Headers();
  const contentType = incomingHeaders.get("content-type");
  if (contentType) headers.set("content-type", contentType);
  const vOrigin = incomingHeaders.get("x-vantage-origin");
  if (vOrigin) headers.set("x-vantage-origin", vOrigin);
  const vRegion = incomingHeaders.get("x-vantage-region");
  if (vRegion) headers.set("x-vantage-region", vRegion);
  const apiKey = incomingHeaders.get("x-api-key") || env.VANTAGE_API_KEY;
  if (apiKey) headers.set("x-api-key", apiKey);
  return headers;
}

/**
 * Read request body enforcing maxBytes BEFORE buffering the full payload.
 * @param {Request} request
 * @param {number} [maxBytes]
 * @returns {Promise<{ ok: true; body: Uint8Array | undefined } | { ok: false; status: 413; detail: string }>}
 */
export async function readBoundedRequestBody(request, maxBytes = MAX_PROXY_BODY_BYTES) {
  const method = String(request.method || "").toUpperCase();
  if (method === "GET" || method === "HEAD") {
    return { ok: true, body: undefined };
  }

  const contentLengthHeader = request.headers.get("content-length");
  if (contentLengthHeader !== null) {
    const parsedLength = Number(contentLengthHeader);
    if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
      return { ok: false, status: 413, detail: "Request body exceeds 256 KiB limit" };
    }
  }

  if (!request.body) {
    return { ok: true, body: undefined };
  }

  const reader = request.body.getReader();
  const chunks = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel().catch(() => {});
          return { ok: false, status: 413, detail: "Request body exceeds 256 KiB limit" };
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, body: merged };
}

export const PROXY_RESPONSE_HEADERS = Object.freeze({
  "content-type": "application/json",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
});

/**
 * @param {Request} request
 * @param {string[] | undefined} path
 * @param {{ fetchImpl?: typeof fetch; env?: NodeJS.ProcessEnv; maxBodyBytes?: number; timeoutMs?: number }} [options]
 * @returns {Promise<{ status: number; bodyText: string; headers: Record<string, string> }>}
 */
export async function proxyGatewayRequest(request, path, options = {}) {
  const env = options.env || process.env;
  const fetchImpl = options.fetchImpl || fetch;
  const maxBodyBytes = options.maxBodyBytes ?? MAX_PROXY_BODY_BYTES;
  const timeoutMs = options.timeoutMs ?? UPSTREAM_TIMEOUT_MS;

  const urlObj = new URL(request.url);
  const upstreamBase = resolveUpstreamBase(env);
  const target = resolveAllowedGatewayTarget(request.method, path, urlObj.search, upstreamBase);
  if (!target.ok) {
    return {
      status: target.status,
      bodyText: JSON.stringify({ detail: target.detail }),
      headers: { ...PROXY_RESPONSE_HEADERS },
    };
  }

  const bodyResult = await readBoundedRequestBody(request, maxBodyBytes);
  if (!bodyResult.ok) {
    return {
      status: bodyResult.status,
      bodyText: JSON.stringify({ detail: bodyResult.detail }),
      headers: { ...PROXY_RESPONSE_HEADERS },
    };
  }

  const headers = buildUpstreamHeaders(request.headers, env);

  try {
    const upstreamRes = await fetchImpl(target.url, {
      method: request.method,
      headers,
      body: bodyResult.body,
      cache: "no-store",
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });

    const responseText = await upstreamRes.text();
    return {
      status: upstreamRes.status,
      bodyText: responseText,
      headers: { ...PROXY_RESPONSE_HEADERS },
    };
  } catch {
    return {
      status: 502,
      bodyText: JSON.stringify({ detail: "Upstream gateway unreachable" }),
      headers: { ...PROXY_RESPONSE_HEADERS },
    };
  }
}
