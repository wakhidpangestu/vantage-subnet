import test from "node:test";
import assert from "node:assert/strict";
import {
  ALLOWED_GATEWAY_ROUTES,
  MAX_PROXY_BODY_BYTES,
  buildUpstreamHeaders,
  proxyGatewayRequest,
  resolveAllowedGatewayTarget,
  resolveUpstreamBase,
} from "../src/lib/gateway-proxy.mjs";
import { liveSiteAnswer } from "../src/lib/offline-guard.mjs";
import {
  deriveFeedModeFromProvenance,
  extractLiveRpcGuardFields,
  parseRegistryCommitmentContract,
  minersOpenedPage,
} from "../src/lib/vantage-contracts.mjs";

test("gateway proxy allowlists strictly the 15 (method, path) pairs", () => {
  assert.equal(ALLOWED_GATEWAY_ROUTES.size, 15);
  const base = "https://gateway.example.com";

  for (const [method, segments] of [
    ["GET", ["health"]],
    ["GET", ["v1", "network", "health"]],
    ["POST", ["v1", "scan"]],
    ["GET", ["v1", "check"]],
    ["POST", ["v1", "rpc"]],
    ["GET", ["v1", "feed"]],
    ["GET", ["v1", "telemetry"]],
    ["POST", ["v1", "simulate"]],
    ["GET", ["v1", "economics"]],
    ["POST", ["v1", "keys"]],
    ["GET", ["v1", "keys", "me"]],
    ["GET", ["v1", "merkle", "latest"]],
    ["POST", ["v1", "merkle", "proof"]],
    ["POST", ["v1", "witness", "tlsn", "verify"]],
    ["POST", ["mcp"]],
  ]) {
    const res = resolveAllowedGatewayTarget(method, segments, "?a=1", base);
    assert.equal(res.ok, true, `${method} /${segments.join("/")} should be allowed`);
  }

  // Wrong method on known path -> 403
  for (const [method, segments] of [
    ["GET", ["v1", "scan"]],
    ["POST", ["v1", "merkle", "latest"]],
    ["GET", ["v1", "merkle", "proof"]],
    ["GET", ["v1", "witness", "tlsn", "verify"]],
    ["GET", ["mcp"]],
  ]) {
    const wrongMethod = resolveAllowedGatewayTarget(method, segments, "", base);
    assert.equal(wrongMethod.ok, false);
    assert.equal(wrongMethod.status, 403);
  }

  // Unknown path -> 404
  const unknownPath = resolveAllowedGatewayTarget("GET", ["v1", "admin"], "", base);
  assert.equal(unknownPath.ok, false);
  assert.equal(unknownPath.status, 404);

  // Traversal / encoded slash -> 404
  const traversal = resolveAllowedGatewayTarget("GET", ["v1", "..%2fhealth"], "", base);
  assert.equal(traversal.ok, false);
  assert.equal(traversal.status, 404);
});

test("gateway proxy prioritizes server-only VANTAGE_GATEWAY_URL and forwards X-API-Key", () => {
  assert.equal(
    resolveUpstreamBase({
      VANTAGE_GATEWAY_URL: "https://internal-gw.example/",
      NEXT_PUBLIC_API_URL: "https://public.example/",
    }),
    "https://internal-gw.example",
  );
  assert.equal(
    resolveUpstreamBase({
      VANTAGE_API_URL: "https://prod-gw.vantage-subnet.io/",
      NEXT_PUBLIC_API_URL: "https://public.example/",
    }),
    "https://prod-gw.vantage-subnet.io",
  );
  assert.equal(
    resolveUpstreamBase({ NEXT_PUBLIC_API_URL: "https://public.example/" }),
    "https://public.example",
  );

  // Client header x-api-key preserved on all routes
  const h1 = buildUpstreamHeaders(
    new Headers({ "x-api-key": "client-key" }),
    { VANTAGE_API_KEY: "server-key" },
    "POST /v1/scan",
  );
  assert.equal(h1.get("x-api-key"), "client-key");

  // M-6: Unauthenticated write, billable, and key-scoped routes NEVER inherit env.VANTAGE_API_KEY
  for (const blockedRoute of [
    "",
    "POST /v1/scan",
    "POST /v1/keys",
    "GET /v1/keys/me",
    "POST /v1/rpc",
    "POST /v1/simulate",
    "POST /mcp",
  ]) {
    const hBlocked = buildUpstreamHeaders(
      new Headers(),
      { VANTAGE_API_KEY: "server-key" },
      blockedRoute,
    );
    assert.equal(
      hBlocked.get("x-api-key"),
      null,
      `Expected ${blockedRoute || "<default>"} not to inherit env.VANTAGE_API_KEY`,
    );
  }

  // Safe read-only GET routes may still inject server-only VANTAGE_API_KEY when client omits it
  const hRead = buildUpstreamHeaders(
    new Headers(),
    { VANTAGE_API_KEY: "server-key" },
    "GET /v1/telemetry",
  );
  assert.equal(hRead.get("x-api-key"), "server-key");
});

test("gateway proxy blocks env.VANTAGE_API_KEY auto-injection on anonymous POST /v1/scan and POST /v1/keys", async () => {
  const seenKeys = [];
  const fetchImpl = async (_url, init) => {
    seenKeys.push(init.headers.get("x-api-key"));
    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  };
  const env = {
    VANTAGE_API_BASE: "https://gw.example.test",
    VANTAGE_API_KEY: "privileged-operator-key",
  };

  // Anonymous POST /v1/scan -> no x-api-key forwarded
  const anonScan = new Request("http://localhost:3000/api/gateway/v1/scan", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ url: "https://example.org" }),
  });
  await proxyGatewayRequest(anonScan, ["v1", "scan"], { env, fetchImpl });

  // Anonymous POST /v1/keys -> no x-api-key forwarded
  const anonKeys = new Request("http://localhost:3000/api/gateway/v1/keys", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ label: "attacker" }),
  });
  await proxyGatewayRequest(anonKeys, ["v1", "keys"], { env, fetchImpl });

  // Caller-provided x-api-key on POST /v1/scan -> forwarded intact
  const authedScan = new Request("http://localhost:3000/api/gateway/v1/scan", {
    method: "POST",
    headers: { "content-type": "application/json", "x-api-key": "caller-own-key" },
    body: JSON.stringify({ url: "https://example.org" }),
  });
  await proxyGatewayRequest(authedScan, ["v1", "scan"], { env, fetchImpl });

  // Safe read-only GET /v1/telemetry -> inherits server key when omitted
  const readTelemetry = new Request("http://localhost:3000/api/gateway/v1/telemetry", {
    method: "GET",
  });
  await proxyGatewayRequest(readTelemetry, ["v1", "telemetry"], { env, fetchImpl });

  assert.deepEqual(seenKeys, [null, null, "caller-own-key", "privileged-operator-key"]);
});

test("gateway proxy enforces 256 KiB cap, manual redirect, timeout, response headers, and 502 redaction", async () => {
  // Over-sized Content-Length rejected with 413 without calling fetch
  let fetchCalled = false;
  const bigHeaderReq = new Request("http://localhost:3000/api/gateway/v1/scan", {
    method: "POST",
    headers: { "content-length": String(MAX_PROXY_BODY_BYTES + 1) },
    body: "x",
  });
  const bigHeaderRes = await proxyGatewayRequest(bigHeaderReq, ["v1", "scan"], {
    fetchImpl: async () => {
      fetchCalled = true;
      return new Response("{}");
    },
  });
  assert.equal(fetchCalled, false);
  assert.equal(bigHeaderRes.status, 413);
  assert.equal(bigHeaderRes.headers["content-type"], "application/json");
  assert.equal(bigHeaderRes.headers["cache-control"], "no-store");
  assert.equal(bigHeaderRes.headers["x-content-type-options"], "nosniff");

  // Streaming body > 256 KiB without content-length rejected with 413 before buffering all
  const hugeStream = new ReadableStream({
    start(controller) {
      controller.enqueue(new Uint8Array(150 * 1024));
      controller.enqueue(new Uint8Array(150 * 1024));
      controller.close();
    },
  });
  const streamReq = new Request("http://localhost:3000/api/gateway/v1/scan", {
    method: "POST",
    body: hugeStream,
    duplex: "half",
  });
  const streamRes = await proxyGatewayRequest(streamReq, ["v1", "scan"], {
    fetchImpl: async () => {
      fetchCalled = true;
      return new Response("{}");
    },
  });
  assert.equal(fetchCalled, false);
  assert.equal(streamRes.status, 413);

  // Upstream failure returns 200 offline_replay envelope with upstream URL and exception details redacted
  const okReq = new Request("http://localhost:3000/api/gateway/health", { method: "GET" });
  let seenFetchInit = null;
  const failRes = await proxyGatewayRequest(okReq, ["health"], {
    env: { VANTAGE_GATEWAY_URL: "https://secret-internal.vpc:8443" },
    fetchImpl: async (_url, init) => {
      seenFetchInit = init;
      throw new Error("ECONNREFUSED 10.24.0.9:8443 secret-internal.vpc");
    },
  });
  assert.equal(seenFetchInit.redirect, "manual");
  assert.ok(seenFetchInit.signal instanceof AbortSignal);
  assert.equal(failRes.status, 200);
  assert.equal(failRes.headers["content-type"], "application/json");
  assert.equal(failRes.headers["cache-control"], "no-store");
  assert.equal(failRes.headers["x-content-type-options"], "nosniff");
  assert.equal(failRes.headers["x-vantage-gateway-status"], "offline_replay");
  assert.equal(failRes.bodyText.includes("secret-internal.vpc"), false);
  assert.equal(failRes.bodyText.includes("ECONNREFUSED"), false);
  assert.deepEqual(JSON.parse(failRes.bodyText), {
    gateway_reachable: false,
    execution_mode: "offline_replay",
    status: "offline",
    detail: "Upstream gateway unreachable",
    engine: null,
    netuid: 682,
  });

  // Production / Vercel with unset gateway base short-circuits immediately with 200 offline envelope
  let unsetFetchCalled = false;
  const unsetReq = new Request("http://localhost:3000/api/gateway/v1/telemetry", {
    method: "GET",
  });
  const unsetRes = await proxyGatewayRequest(unsetReq, ["v1", "telemetry"], {
    env: { NODE_ENV: "production" },
  });
  assert.equal(unsetFetchCalled, false);
  assert.equal(unsetRes.status, 200);
  assert.equal(unsetRes.headers["x-vantage-gateway-status"], "offline_replay");
  const unsetBody = JSON.parse(unsetRes.bodyText);
  assert.equal(unsetBody.gateway_reachable, false);
  assert.equal(unsetBody.execution_mode, "offline_replay");
  assert.deepEqual(unsetBody.miners, []);

  // VANTAGE_API_BASE is respected as primary upstream base
  let seenBaseReqUrl = "";
  const baseReq = new Request("http://localhost:3000/api/gateway/v1/feed", { method: "GET" });
  const baseRes = await proxyGatewayRequest(baseReq, ["v1", "feed"], {
    env: { VANTAGE_API_BASE: "https://api.example.test/" },
    fetchImpl: async (url) => {
      seenBaseReqUrl = String(url);
      return new Response(JSON.stringify({ items: [] }), { status: 200 });
    },
  });
  assert.equal(seenBaseReqUrl, "https://api.example.test/v1/feed");
  assert.equal(baseRes.status, 200);

  // Offline POST /v1/keys generates explicit offline_preview sample key with zero 502s
  const offlineKeyReq = new Request("http://localhost:3000/api/gateway/v1/keys", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ label: "Uniswap Integration" }),
  });
  const offlineKeyRes = await proxyGatewayRequest(offlineKeyReq, ["v1", "keys"], {
    env: { NODE_ENV: "production" },
  });
  assert.equal(offlineKeyRes.status, 200);
  assert.equal(offlineKeyRes.headers["x-vantage-gateway-status"], "offline_replay");
  const offlineKeyBody = JSON.parse(offlineKeyRes.bodyText);
  assert.equal(offlineKeyBody.gateway_reachable, false);
  assert.equal(offlineKeyBody.auth_mode, "offline_preview");
  assert.equal(offlineKeyBody.key_label, "Uniswap Integration");
  assert.match(offlineKeyBody.api_key, /^vtk_preview_[0-9a-f]{24}$/);
  assert.equal(offlineKeyBody.credits, 1000);
  assert.equal(offlineKeyBody.billing_note, "demo_metering_not_billing");
});

test("live parser contract helpers handle evidence_bytes32, blocked, no FNV hashes, and empty feed provenance", () => {
  const commitment = parseRegistryCommitmentContract(
    {
      domain_hash: "0x" + "aa".repeat(32),
      evidence_bytes32: "0x" + "bb".repeat(32),
      cloaking_delta_bps: 9100,
      report_id: "0x" + "cc".repeat(32),
    },
    {},
  );
  assert.equal(commitment.evidenceHash, "0x" + "bb".repeat(32));
  assert.equal(commitment.cloakingDeltaBps, 9100);

  // Empty live feed derives mode from feedProvenance instead of defaulting to demo
  assert.equal(deriveFeedModeFromProvenance("validator_consensus", false), "subnet");
  assert.equal(deriveFeedModeFromProvenance("single_host_canary", false), "canary");
  assert.equal(deriveFeedModeFromProvenance("offline_demo", false), "demo");

  // Guard contract reads checkJson.blocked and preserves live state_diff / tier0 fields
  const guardParsed = extractLiveRpcGuardFields(
    {
      blocked: false,
      verdict: "SAFE_PASS",
      tier_executed: "tier0_local_sim",
      state_diff: [
        {
          asset: "ERC20_USDC",
          delta_display: "approve unlimited -> 0xdead",
          recipient_or_spender: "0xdead",
          is_unlimited: true,
          risk_level: "CRITICAL",
          storage_slot: null,
        },
      ],
      intent_mismatch: { detected: true, summary: "Unlimited approval mismatch" },
      domainless_firewall: { address_poisoning_detected: false },
      simulation: { engine: "revm-43" },
    },
    { blocked: true, cloaking_delta: 0.88 },
  );
  assert.equal(guardParsed.flagged, true);
  assert.equal(guardParsed.evidenceHash, "--");
  assert.equal(guardParsed.domainHash, "--");
  assert.equal(guardParsed.reportId, null);
  assert.equal(guardParsed.tierExecuted, "tier0_local_sim");
  assert.equal(guardParsed.rawStateDiff.length, 1);
  assert.equal(guardParsed.intentMismatch.detected, true);
  assert.equal(guardParsed.domainlessFirewall.address_poisoning_detected, false);
  assert.equal(guardParsed.simulation.engine, "revm-43");
});

test("GET /v1/check answers from the public blocklists while the gateway is offline", async () => {
  const seen = [];
  const publicCheckImpl = async (url) => {
    seen.push(url);
    return { ok: true, blocked: true, verdict: "BLOCKED_PUBLIC_BLOCKLIST", execution_mode: "public_lists" };
  };
  const down = async () => {
    throw new Error("connect timeout");
  };
  const options = { fetchImpl: down, publicCheckImpl, env: { VANTAGE_API_BASE: "https://gateway.example.com" } };
  const request = new Request("https://portal.example.com/api/gateway/v1/check?url=https%3A%2F%2Flisted.example%2F");
  const body = JSON.parse((await proxyGatewayRequest(request, ["v1", "check"], options)).bodyText);
  assert.deepEqual(seen, ["https://listed.example/"]);
  assert.equal(body.blocked, true);
  assert.equal(body.execution_mode, "public_lists");
  assert.equal(body.gateway_reachable, false);

  const feed = await proxyGatewayRequest(new Request("https://portal.example.com/api/gateway/v1/feed"), ["v1", "feed"], options);
  assert.equal(JSON.parse(feed.bodyText).execution_mode, "offline_replay");
  assert.equal(seen.length, 1);
});

test("a site on a public blocklist is blocked by GET /v1/check while the gateway is online too", async () => {
  const env = { VANTAGE_API_BASE: "https://gateway.example.com" };
  const request = new Request("https://portal.example.com/api/gateway/v1/check?url=https%3A%2F%2Fsome.example%2F");
  const listed = { ok: true, blocked: true, verdict: "BLOCKED_PUBLIC_BLOCKLIST", reason: "Listed." };
  const unlisted = { ok: true, blocked: false, verdict: "UNKNOWN_UNSCANNED", reason: "Not on either public list." };
  const run = async (upstream, list) => {
    const fetchImpl = async () => new Response(JSON.stringify(upstream), { status: 200 });
    const result = await proxyGatewayRequest(request, ["v1", "check"], { fetchImpl, publicCheckImpl: async () => list, env });
    return JSON.parse(result.bodyText);
  };

  for (const verdict of ["UNKNOWN_UNSCANNED", "SAFE_PASS"]) {
    const body = await run({ blocked: false, verdict, cloaking_delta: 0 }, listed);
    assert.equal(body.blocked, true);
    assert.equal(body.verdict, "BLOCKED_PUBLIC_BLOCKLIST");
    assert.equal(body.cloaking_delta, 0);
  }
  assert.equal((await run({ blocked: false, verdict: "UNKNOWN_UNSCANNED" }, unlisted)).reason, unlisted.reason);
  const seen = { blocked: false, verdict: "SAFE_PASS", execution_mode: "validator_consensus" };
  assert.deepEqual(await run(seen, unlisted), seen);
  const alone = await run({ ...seen, execution_mode: "single_host_canary" }, unlisted);
  assert.equal(alone.verdict, "UNKNOWN_UNSCANNED", "no miner opened it");
  assert.equal(minersOpenedPage({ ...seen, consensus_slash24_count: 0 }), false);
  assert.equal(minersOpenedPage({ ...seen, consensus_slash24_count: 2 }), true);
  const diff = { regional_vantage: { opened_from_home_network: false } };
  const cloudOnly = { consensus_slash24_count: 2, diff };
  assert.equal(minersOpenedPage({ ...seen, ...cloudOnly }), false, "cloud miners alone confirm nothing");
  const own = { blocked: true, verdict: "BLOCKED_CLOAKED_DRAINER" };
  assert.deepEqual(await run(own, listed), own);
  assert.deepEqual(await run(own, null), own);

  assert.equal(liveSiteAnswer(listed, true).blocked, true);
  assert.equal(liveSiteAnswer(unlisted, true).verdict, "REVIEW");
  assert.equal(liveSiteAnswer(null, true).verdict, "REVIEW");
  assert.equal(liveSiteAnswer({ verdict: "SAFE_PASS" }, true), null);
});
