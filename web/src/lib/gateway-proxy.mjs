import crypto from "node:crypto";
import { publicCheck } from "./public-check.mjs";
import { minersOpenedPage } from "./vantage-contracts.mjs";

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
  "POST /v1/keys",
  "GET /v1/keys/me",
  "GET /v1/merkle/latest",
  "POST /v1/merkle/proof",
  "POST /v1/witness/tlsn/verify",
  "POST /mcp",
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
  "/v1/keys",
  "/v1/keys/me",
  "/v1/merkle/latest",
  "/v1/merkle/proof",
  "/v1/witness/tlsn/verify",
  "/mcp",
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

export function hasConfiguredGateway(env = process.env) {
  const candidates = [
    env.VANTAGE_API_BASE,
    env.VANTAGE_GATEWAY_URL,
    env.VANTAGE_API_URL,
    env.NEXT_PUBLIC_API_URL,
  ];
  return candidates.some((val) => typeof val === "string" && val.trim().length > 0);
}

/**
 * @param {NodeJS.ProcessEnv} [env]
 * @returns {string}
 */
export function resolveUpstreamBase(env = process.env) {
  const raw =
    env.VANTAGE_API_BASE?.trim() ||
    env.VANTAGE_GATEWAY_URL?.trim() ||
    env.VANTAGE_API_URL?.trim() ||
    env.NEXT_PUBLIC_API_URL?.trim() ||
    "http://127.0.0.1:8080";
  return raw.replace(/\/+$/, "");
}

/**
 * Returns a redacted HTTP 200 offline-replay envelope so unconfigured or unreachable
 * gateways never trigger 502 browser console errors while keeping provenance explicit.
 * @param {string} normalizedPath
 * @param {string} reason
 * @param {{ requestBody?: Uint8Array }} [extra]
 */
export function buildOfflineReplayResponse(normalizedPath, reason, extra = {}) {
  const base = {
    gateway_reachable: false,
    execution_mode: "offline_replay",
    status: "offline",
    detail: reason,
  };

  /** @type {Record<string, unknown>} */
  let payload = base;
  if (normalizedPath === "/v1/telemetry") {
    payload = {
      ...base,
      miners: [],
      regions: [],
      active_miners: 0,
      total_miners: 0,
      chain_synced: false,
      onchain_confirmed: false,
    };
  } else if (normalizedPath === "/v1/network/health" || normalizedPath === "/health") {
    payload = { ...base, engine: null, netuid: 682 };
  } else if (normalizedPath === "/v1/feed") {
    payload = { ...base, items: [] };
  } else if (normalizedPath === "/v1/economics") {
    payload = { ...base, live_billing_enabled: false };
  } else if (normalizedPath === "/v1/keys") {
    let keyLabel = "offline-preview";
    if (extra.requestBody && extra.requestBody.byteLength > 0) {
      try {
        const parsed = JSON.parse(new TextDecoder().decode(extra.requestBody));
        if (parsed && typeof parsed.label === "string") {
          const clean = parsed.label.replace(/[\u0000-\u001f\u007f]/g, "").trim();
          if (clean) keyLabel = clean.slice(0, 48);
        }
      } catch {
        // Ignore malformed preview JSON label
      }
    }
    const previewKey = `vtk_preview_${crypto.randomBytes(12).toString("hex")}`;
    payload = {
      ...base,
      api_key: previewKey,
      key_prefix: previewKey.slice(0, 16),
      key_label: keyLabel,
      credits: 1000,
      credits_limit: 1000,
      credits_used: 0,
      credits_remaining: 1000,
      auth_mode: "offline_preview",
      billing_status: "demo_metering_not_billing",
      billing_note: "demo_metering_not_billing",
      created_at: new Date().toISOString(),
    };
  } else if (normalizedPath === "/v1/keys/me") {
    payload = {
      ...base,
      authenticated: false,
      key_label: "offline-preview",
      auth_mode: "offline_preview",
      credits_limit: 1000,
      credits_used: 0,
      credits_remaining: 1000,
      billing_status: "demo_metering_not_billing",
      billing_note: "demo_metering_not_billing",
    };
  } else if (normalizedPath === "/v1/merkle/latest") {
    payload = {
      ...base,
      epoch: 0,
      root: null,
      leaf_count: 0,
      records: [],
      tree_layout: "openzeppelin_standard_merkle_tree_v1",
      registry_version: "VantageThreatRegistry.v3",
    };
  } else if (normalizedPath === "/v1/merkle/proof") {
    payload = {
      ...base,
      verified: false,
      epoch: 0,
      root: null,
      leaf: null,
      proof: [],
    };
  } else if (normalizedPath === "/v1/witness/tlsn/verify") {
    payload = {
      ...base,
      valid: false,
    };
  }

  return {
    status: 200,
    bodyText: JSON.stringify(payload),
    headers: {
      ...PROXY_RESPONSE_HEADERS,
      "x-vantage-gateway-status": "offline_replay",
    },
  };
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

export const SAFE_READ_ONLY_KEY_INJECT_ROUTES = new Set([
  "GET /health",
  "GET /v1/network/health",
  "GET /v1/check",
  "GET /v1/feed",
  "GET /v1/telemetry",
  "GET /v1/economics",
  "GET /v1/merkle/latest",
]);

/**
 * Build upstream headers without injecting privileged env.VANTAGE_API_KEY onto
 * unauthenticated write, billable, or key-scoped routes (such as POST /v1/scan,
 * POST /v1/keys, GET /v1/keys/me, POST /v1/rpc, or POST /mcp).
 * @param {Headers} incomingHeaders
 * @param {NodeJS.ProcessEnv} [env]
 * @param {string} [routeKey]
 * @returns {Headers}
 */
export function buildUpstreamHeaders(incomingHeaders, env = process.env, routeKey = "") {
  const headers = new Headers();
  const contentType = incomingHeaders.get("content-type");
  if (contentType) headers.set("content-type", contentType);
  const vOrigin = incomingHeaders.get("x-vantage-origin");
  if (vOrigin) headers.set("x-vantage-origin", vOrigin);
  const vRegion = incomingHeaders.get("x-vantage-region");
  if (vRegion) headers.set("x-vantage-region", vRegion);
  const clientApiKey = incomingHeaders.get("x-api-key");
  if (clientApiKey) {
    headers.set("x-api-key", clientApiKey);
  } else if (routeKey && SAFE_READ_ONLY_KEY_INJECT_ROUTES.has(routeKey) && env.VANTAGE_API_KEY) {
    headers.set("x-api-key", env.VANTAGE_API_KEY);
  }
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
 * @param {{ fetchImpl?: typeof fetch; publicCheckImpl?: typeof publicCheck; env?: NodeJS.ProcessEnv; maxBodyBytes?: number; timeoutMs?: number }} [options]
 * @returns {Promise<{ status: number; bodyText: string; headers: Record<string, string> }>}
 */
export async function proxyGatewayRequest(request, path, options = {}) {
  const result = await forwardToGateway(request, path, options);
  const url = new URL(request.url);
  const offline = result.headers["x-vantage-gateway-status"] === "offline_replay";
  if (result.status !== 200 || (path || []).join("/") !== "v1/check") return result;

  // The gateway knows only the sites that miners opened, so the public blocklists are always read.
  const lookup = options.publicCheckImpl || publicCheck;
  const listed = await lookup(url.searchParams.get("url") || "").catch(() => null);
  if (!listed || !listed.ok) return result;
  /** @type {Record<string, unknown>} */
  let body;
  try {
    body = JSON.parse(result.bodyText);
  } catch {
    return result;
  }
  if (offline) {
    body = { ...body, ...listed, gateway_reachable: false, status: "offline" };
  } else if (body.blocked !== true && (listed.blocked || !minersOpenedPage(body))) {
    body = { ...body, ...listed };
  }
  return { ...result, bodyText: JSON.stringify(body) };
}

/** @type {typeof proxyGatewayRequest} */
async function forwardToGateway(request, path, options) {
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

  if (!hasConfiguredGateway(env) && !options.fetchImpl && (env.VERCEL || env.NODE_ENV === "production")) {
    return buildOfflineReplayResponse(target.normalizedPath, "Upstream gateway not configured", {
      requestBody: bodyResult.body,
    });
  }

  const routeKey = `${String(request.method || "").toUpperCase()} ${target.normalizedPath}`;
  const headers = buildUpstreamHeaders(request.headers, env, routeKey);

  try {
    const upstreamRes = await fetchImpl(target.url, {
      method: request.method,
      headers,
      body: bodyResult.body,
      cache: "no-store",
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (upstreamRes.status === 502 || upstreamRes.status === 504) {
      return buildOfflineReplayResponse(target.normalizedPath, "Upstream gateway unreachable", {
        requestBody: bodyResult.body,
      });
    }

    const responseText = await upstreamRes.text();
    return {
      status: upstreamRes.status,
      bodyText: responseText,
      headers: { ...PROXY_RESPONSE_HEADERS },
    };
  } catch {
    return buildOfflineReplayResponse(target.normalizedPath, "Upstream gateway unreachable", {
      requestBody: bodyResult.body,
    });
  }
}
