import test from "node:test";
import assert from "node:assert/strict";
import {
  CANONICAL_REGIONS,
  REGISTRY_CONTRACT_ADDRESS,
  buildChecktxPresetsKeyboard,
  buildInlineKeyboard,
  buildMenuKeyboard,
  buildMerklePresetsKeyboard,
  buildRegionPickerKeyboard,
  buildScanPresetsKeyboard,
  checkUrlForTelegram,
  clampCallbackData,
  extractTelegramCommandAndUrl,
  getChatRegion,
  getNetworkStatusForTelegram,
  handleTelegramUpdate,
  inspectRpcTxForTelegram,
  lookupMerkleProofForTelegram,
  normalizeTelegramBotToken,
  parseTelegramCommand,
  setChatRegion,
  validateTargetUrl,
  verifyTelegramWebhookSecret,
} from "../src/lib/telegram-guard.mjs";

test("verifyTelegramWebhookSecret validates secret token in constant time and fails closed in production", () => {
  const noSecretHeaders = new Headers();
  assert.equal(verifyTelegramWebhookSecret(noSecretHeaders, {}), true);

  // H-7: Missing TELEGRAM_WEBHOOK_SECRET MUST fail closed in production or preview
  for (const prodEnv of [
    { NODE_ENV: "production" },
    { VERCEL_ENV: "production" },
    { VERCEL_ENV: "preview" },
  ]) {
    assert.equal(verifyTelegramWebhookSecret(new Headers(), prodEnv), false);
    assert.equal(
      verifyTelegramWebhookSecret(
        new Headers({ "x-telegram-bot-api-secret-token": "forged-token" }),
        prodEnv,
      ),
      false,
    );
  }

  const env = { NODE_ENV: "production", TELEGRAM_WEBHOOK_SECRET: "super-secret-hook" };
  assert.equal(verifyTelegramWebhookSecret(new Headers(), env), false);
  assert.equal(
    verifyTelegramWebhookSecret(
      new Headers({ "x-telegram-bot-api-secret-token": "wrong-secret" }),
      env,
    ),
    false,
  );
  assert.equal(
    verifyTelegramWebhookSecret(
      new Headers({ "x-telegram-bot-api-secret-token": "super-secret-hook" }),
      env,
    ),
    true,
  );
});

test("extractTelegramCommandAndUrl and parseTelegramCommand parse all commands and pasted URLs", () => {
  assert.deepEqual(extractTelegramCommandAndUrl("/start"), { command: "start", rawUrl: null });
  assert.deepEqual(extractTelegramCommandAndUrl("/help@VantageBot"), {
    command: "help",
    rawUrl: null,
  });
  assert.deepEqual(extractTelegramCommandAndUrl("/check@VantageBot https://app.uniswap.org"), {
    command: "check",
    rawUrl: "https://app.uniswap.org",
  });
  assert.deepEqual(extractTelegramCommandAndUrl("Hey check https://claim-airdrop.example/mint now"), {
    command: "check",
    rawUrl: "https://claim-airdrop.example/mint",
  });
  assert.deepEqual(extractTelegramCommandAndUrl("just normal chat"), {
    command: "none",
    rawUrl: null,
  });

  const scanReg = parseTelegramCommand("/scan https://app.uniswap.org APAC-SG");
  assert.equal(scanReg.command, "check");
  assert.equal(scanReg.rawUrl, "https://app.uniswap.org");
  assert.equal(scanReg.region, "APAC-SG");

  const rpcCmd = parseTelegramCommand("/rpc permit2 https://arb-airdrop-claim.xyz");
  assert.equal(rpcCmd.command, "tx");
  assert.deepEqual(rpcCmd.args, ["permit2", "https://arb-airdrop-claim.xyz"]);

  assert.equal(parseTelegramCommand("/merkle arb-airdrop-claim.xyz").command, "merkle");
  assert.equal(parseTelegramCommand("/status").command, "status");
  assert.equal(parseTelegramCommand("/region EU-DE").region, "EU-DE");
});

test("validateTargetUrl blocks SSRF vectors and detects punycode homographs", () => {
  for (const unsafe of [
    "http://127.0.0.1:8080/admin",
    "http://169.254.169.254/latest/meta-data/",
    "http://10.0.0.1/internal",
    "http://192.168.1.1/",
    "http://localhost:3000",
    "https://user:pass@app.uniswap.org/",
    "file:///etc/passwd",
  ]) {
    const res = validateTargetUrl(unsafe);
    assert.equal(res.ok, false, `Expected ${unsafe} to be blocked`);
  }

  const idn = validateTargetUrl("https://xn--unswap-bwa.example/claim");
  assert.equal(idn.ok, true);
  assert.equal(idn.hasPunycode, true);
});

test("checkUrlForTelegram performs two-step check->scan, handles HTTP 422 without false offline, and falls back offline", async () => {
  const ssrf = await checkUrlForTelegram("https://evil-rebind.example/", {
    env: {},
    lookupImpl: async () => [{ address: "127.0.0.1", family: 4 }],
  });
  assert.equal(ssrf.verdict, "BLOCKED");

  const drainer = await checkUrlForTelegram("https://drain-airdrop.example/claim", {
    env: {},
    lookupImpl: async () => [{ address: "93.184.216.34", family: 4 }],
    fetchImpl: async () =>
      new Response(
        `<script>const addr="0x000000000022d473030f116ddee9f6b43ac78ba3"; eth_signTypedData_v4(); permitTransferFrom(); setApprovalForAll(true);</script>`,
        { status: 200, headers: { "content-type": "text/html" } },
      ),
  });
  assert.equal(drainer.verdict, "HIGH RISK DRAINER");
  assert.match(drainer.reply_text, /Mode: Static Heuristic Guard \(Gateway Offline\)/);
  assert.equal(drainer.reply_text.includes("\u2014"), false);

  // Two-step GET /v1/check (miss) -> POST /v1/scan (live consensus)
  const seenUrls = [];
  const liveGw = await checkUrlForTelegram("https://app.uniswap.org/", {
    region: "EU-GB",
    env: { VANTAGE_API_BASE: "https://gw.vantage.test", VANTAGE_GATEWAY_API_KEY: "gw-secret" },
    fetchImpl: async (url, init) => {
      seenUrls.push(`${init.method} ${new URL(url).pathname}`);
      assert.equal(init.headers.get("x-api-key"), "gw-secret");
      if (String(url).includes("/v1/check")) {
        return new Response(
          JSON.stringify({ blocked: false, cached: false, verdict: "UNKNOWN_UNSCANNED" }),
          { status: 200 },
        );
      }
      const reqBody = JSON.parse(String(init.body));
      assert.equal(reqBody.target_region, "EU-GB");
      return new Response(
        JSON.stringify({
          is_cloaked: false,
          status_class: "clean",
          cloaking_delta: 0.0,
          drainer_signals: [],
          execution_mode: "validator_consensus",
          consensus_slash24_count: 2,
        }),
        { status: 200 },
      );
    },
  });
  assert.equal(liveGw.verdict, "SAFE");
  assert.deepEqual(seenUrls, ["GET /v1/check", "POST /v1/scan"]);
  assert.match(liveGw.reply_text, /Mode: Live Gateway Consensus/);
  assert.match(liveGw.reply_text, /Region: EU-GB/);
  assert.equal(liveGw.reply_markup.inline_keyboard[0][0].text, "Open in Workbench");
  assert.equal(liveGw.reply_text.includes("\u2014"), false);

  // A page that only the gateway opened is never called safe
  const alone = await checkUrlForTelegram("https://app.uniswap.org/", {
    env: { VANTAGE_API_BASE: "https://gw.vantage.test" },
    fetchImpl: async () =>
      new Response(JSON.stringify({ status_class: "clean", execution_mode: "single_host_canary" }), { status: 200 }),
  });
  assert.equal(alone.verdict, "UNVERIFIED");
  assert.match(alone.reply_text, /not confirmed safe/);
  assert.doesNotMatch(alone.reply_text, /Consensus/);

  // HTTP 422 on unknown domain NEVER says "Gateway Offline"
  const policy422 = await checkUrlForTelegram("https://nxdomain-422.example/claim", {
    env: { VANTAGE_API_BASE: "https://gw.vantage.test" },
    fetchImpl: async (url) => {
      if (String(url).includes("/v1/check")) {
        return new Response(
          JSON.stringify({ blocked: false, cached: false, verdict: "UNKNOWN_UNSCANNED" }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ detail: "DNS unresolvable" }), { status: 422 });
    },
  });
  assert.equal(policy422.verdict, "POLICY BLOCKED");
  assert.equal(policy422.mode, "gateway_policy_422");
  assert.match(policy422.reply_text, /HTTP 422/);
  assert.equal(policy422.reply_text.includes("Gateway Offline"), false);

  // HTTP 422 on verified demo threat fixture surfaces verified threat match cleanly
  const demo422 = await checkUrlForTelegram("https://arb-airdrop-claim.xyz/permit2", {
    env: { VANTAGE_API_BASE: "https://gw.vantage.test" },
    fetchImpl: async (url) => {
      if (String(url).includes("/v1/check")) {
        return new Response(
          JSON.stringify({ blocked: false, cached: false, verdict: "UNKNOWN_UNSCANNED" }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ detail: "DNS sinkholed" }), { status: 422 });
    },
  });
  assert.equal(demo422.verdict, "HIGH RISK DRAINER");
  assert.equal(demo422.mode, "gateway_policy_422_demo_match");
  assert.match(demo422.reply_text, /Permit2/);
  assert.equal(demo422.reply_text.includes("Gateway Offline"), false);
});

test("/tx, /merkle, /status, /region, inline keyboards, and callback_query handling", async () => {
  const tgApiCalls = [];
  const env = {
    VANTAGE_API_BASE: "https://gw.vantage.test",
    TELEGRAM_BOT_TOKEN: "999:secret",
  };
  const fetchImpl = async (url, init) => {
    const u = String(url);
    if (u.startsWith("https://api.telegram.org/")) {
      tgApiCalls.push({ url: u, body: JSON.parse(String(init.body)) });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }
    if (u.endsWith("/v1/rpc")) {
      const body = JSON.parse(String(init.body));
      const isSol = body.method === "solana_signTransaction";
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          allowed: false,
          blocked: true,
          verdict: "BLOCKED",
          error: { code: -32000, message: isSol ? "SPL SetAuthority drain" : "Permit2 drain" },
          reasons: [isSol ? "SPL SetAuthority drain" : "Permit2 drain"],
          tier_executed: "tier0_local_sim",
          simulation: { mode: isSol ? "litesvm" : "revm", reverted: false },
          state_diff: [{ asset: "USDC", delta: "-100% allowance" }],
          intent_mismatch: { detected: true, summary: "Simulated asset drain" },
        }),
        { status: 200 },
      );
    }
    if (u.endsWith("/v1/merkle/latest")) {
      return new Response(
        JSON.stringify({ epoch: 28, root: `0x${"ab".repeat(32)}`, leaf_count: 4 }),
        { status: 200 },
      );
    }
    if (u.endsWith("/v1/merkle/proof")) {
      const body = JSON.parse(String(init.body));
      if (body.domain === "not-flagged.example") {
        return new Response(JSON.stringify({ detail: "Not found" }), { status: 404 });
      }
      return new Response(
        JSON.stringify({
          verified: true,
          epoch: 28,
          root: `0x${"ab".repeat(32)}`,
          leaf_count: 4,
          leaf: `0x${"cd".repeat(32)}`,
          proof: [`0x${"11".repeat(32)}`],
        }),
        { status: 200 },
      );
    }
    if (u.endsWith("/v1/network/health")) {
      return new Response(
        JSON.stringify({
          status: "ok",
          engine: "vantage-rs",
          netuid: 682,
          epoch: 28,
          finney_block: 8655986,
          miner_count: 8,
          execution_mode: "validator_consensus",
        }),
        { status: 200 },
      );
    }
    return new Response("not found", { status: 404 });
  };

  // /tx revm and litesvm
  const txEvm = await inspectRpcTxForTelegram(["permit2", "https://arb-airdrop-claim.xyz"], { env, fetchImpl });
  assert.equal(txEvm.blocked, true);
  assert.equal(txEvm.rpc_code, -32000);
  assert.match(txEvm.reply_text, /Simulation: revm/);
  assert.match(txEvm.reply_text, /State Diff:/);
  assert.match(txEvm.reply_text, /Intent Mismatch:/);

  const txSol = await inspectRpcTxForTelegram(["solana_signTransaction", "https://jup.ag", "AQIDBA=="], {
    env,
    fetchImpl,
  });
  assert.equal(txSol.simulation_mode, "litesvm");
  assert.match(txSol.reply_text, /Simulation: litesvm/);

  // /merkle verified & 404
  const mOk = await lookupMerkleProofForTelegram("arb-airdrop-claim.xyz", { env, fetchImpl });
  assert.equal(mOk.verdict, "VERIFIED");
  assert.equal(mOk.reply_text.includes(REGISTRY_CONTRACT_ADDRESS), true);

  const mMiss = await lookupMerkleProofForTelegram("not-flagged.example", { env, fetchImpl });
  assert.equal(mMiss.verdict, "NOT_IN_EPOCH");
  assert.equal(mMiss.reply_text.includes(REGISTRY_CONTRACT_ADDRESS), true);

  // /status
  const statusRes = await getNetworkStatusForTelegram({ chatRegion: "APAC-VN", env, fetchImpl });
  assert.equal(statusRes.verdict, "ONLINE");
  assert.match(statusRes.reply_text, /NetUID 682/);
  assert.equal(statusRes.reply_text.includes(REGISTRY_CONTRACT_ADDRESS), true);
  for (const code of CANONICAL_REGIONS) {
    assert.equal(statusRes.reply_text.includes(code), true);
  }

  // /region command + callback_query
  const regRes = await handleTelegramUpdate(
    { message: { message_id: 20, chat: { id: 555 }, text: "/region APAC-SG" } },
    { env, fetchImpl },
  );
  assert.equal(regRes.verdict, "REGION_SET");
  assert.equal(getChatRegion(555), "APAC-SG");

  const cbRes = await handleTelegramUpdate(
    {
      callback_query: {
        id: "cb_99",
        data: "merkle:arb-airdrop-claim.xyz",
        from: { id: 555 },
        message: { chat: { id: 555 } },
      },
    },
    { env, fetchImpl },
  );
  assert.equal(cbRes.command, "callback_query");
  assert.equal(cbRes.verdict, "VERIFIED");
  assert.equal(cbRes.telegram_sent, true);
  assert.equal(cbRes.reply_text.includes("\u2014"), false);
  assert.ok(tgApiCalls.some((c) => c.url.includes("answerCallbackQuery")));
  assert.ok(tgApiCalls.some((c) => c.url.includes("sendMessage") && c.body.reply_markup?.inline_keyboard));

  // Reset test chat region
  setChatRegion(555, "APAC-ID");
});

test("handleTelegramUpdate returns structured JSON dry-run output without requiring TELEGRAM_BOT_TOKEN", async () => {
  const startRes = await handleTelegramUpdate(
    { message: { message_id: 10, chat: { id: 42 }, text: "/start" } },
    { env: {} },
  );
  assert.equal(startRes.ok, true);
  assert.equal(startRes.command, "start");
  assert.equal(startRes.telegram_sent, false);
  assert.match(startRes.reply_text, /\/check/);
  assert.match(startRes.reply_text, /\/tx/);
  assert.match(startRes.reply_text, /\/merkle/);
  assert.match(startRes.reply_text, /\/status/);
  assert.match(startRes.reply_text, /\/region/);
  assert.match(startRes.reply_text, /\/checktx/);
  assert.match(startRes.reply_text, /\/telemetry/);
  assert.match(startRes.reply_text, /@vantage_subnet_bot/);
  assert.ok(startRes.reply_markup?.inline_keyboard?.length >= 2);
});

test("telegram-guard detects phishing_risk at 0% cloaking, static lures, /telemetry, and /checktx", async () => {
  const phishGw = await checkUrlForTelegram("https://exodue.com/", {
    region: "APAC-ID",
    env: { VANTAGE_API_BASE: "https://gw.vantage.test" },
    fetchImpl: async (url, init) => {
      if (String(url).includes("/v1/check")) {
        return new Response(JSON.stringify({ blocked: false, cached: false, verdict: "UNKNOWN_UNSCANNED" }), {
          status: 200,
        });
      }
      const reqBody = JSON.parse(String(init.body));
      assert.equal(reqBody.live_probe, true);
      return new Response(
        JSON.stringify({
          is_cloaked: false,
          status_class: "phishing_risk",
          cloaking_delta: 0.0,
          risk_score: 0.8,
          drainer_signals: ["typosquat:exodus"],
        }),
        { status: 200 },
      );
    },
  });
  assert.equal(phishGw.verdict, "HIGH RISK PHISHING");
  assert.match(phishGw.reply_text, /typosquat:exodus/);

  const staticMoonpay = await checkUrlForTelegram("https://portal-moonpay-----cdn.gitbook.io/", {
    env: {},
    lookupImpl: async () => [{ address: "93.184.216.34", family: 4 }],
    fetchImpl: async () =>
      new Response("<html><head><title>Moonpay Login</title></head><body>Sign in</body></html>", {
        status: 200,
      }),
  });
  assert.equal(staticMoonpay.verdict, "HIGH RISK PHISHING");

  const telRes = await handleTelegramUpdate(
    { message: { message_id: 21, chat: { id: 888 }, text: "/telemetry" } },
    {
      env: { VANTAGE_API_BASE: "https://gw.vantage.test" },
      fetchImpl: async (url) => {
        if (String(url).endsWith("/v1/telemetry")) {
          return new Response(
            JSON.stringify({
              netuid: 682,
              epoch: 28,
              block_number: 8655986,
              execution_mode: "validator_consensus",
              miners: [
                { uid: 6, region: "APAC-ID", yuma_weight: 0.9679, latency_ms: 42 },
                { uid: 7, region: "APAC-SG", yuma_weight: 0.0321, latency_ms: 51 },
              ],
            }),
            { status: 200 },
          );
        }
        return new Response(JSON.stringify({ status: "ok", netuid: 682, engine: "vantage-rs" }), { status: 200 });
      },
    },
  );
  assert.equal(telRes.verdict, "ONLINE");
  assert.match(telRes.reply_text, /UID 6 \(APAC-ID\)/);
  assert.match(telRes.reply_text, /8655986/);

  const decRes = await handleTelegramUpdate(
    { message: { message_id: 22, chat: { id: 888 }, text: "/checktx 0x30f28b7a" } },
    { env: {} },
  );
  assert.equal(decRes.verdict, "CRITICAL");
  assert.match(decRes.reply_text, /Permit2\.permitTransferFrom/);
});

test("zero-typing button menus, presets, reply keyboard labels, bare 0x hex, and ForceReply flows", async () => {
  const menuRes = await handleTelegramUpdate(
    { message: { message_id: 30, chat: { id: 901 }, text: "Menu" } },
    { env: {} },
  );
  assert.equal(menuRes.command, "menu");
  assert.equal(menuRes.reply_markup.inline_keyboard[0][0].callback_data, "menu:scan");
  assert.equal(menuRes.reply_markup.inline_keyboard[0][1].callback_data, "menu:checktx");
  assert.equal(menuRes.reply_markup.inline_keyboard[1][0].callback_data, "telemetry");
  assert.equal(menuRes.reply_markup.inline_keyboard[1][1].callback_data, "menu:merkle");

  const scanLabel = await handleTelegramUpdate(
    { message: { message_id: 31, chat: { id: 901 }, text: "Scan URL" } },
    { env: {} },
  );
  assert.equal(scanLabel.verdict, "MENU_SCAN");
  assert.equal(scanLabel.reply_markup.inline_keyboard[1][0].callback_data, "scan_preset:moonpay");
  assert.equal(scanLabel.reply_markup.inline_keyboard[2][0].callback_data, "prompt:scan");

  const presetRes = await handleTelegramUpdate(
    {
      callback_query: {
        id: "cb_preset_1",
        data: "scan_preset:moonpay",
        from: { id: 901 },
        message: { chat: { id: 901 } },
      },
    },
    {
      env: { VANTAGE_API_BASE: "https://gw.vantage.test" },
      fetchImpl: async (url) => {
        if (String(url).includes("/v1/check")) {
          return new Response(JSON.stringify({ blocked: false, cached: false, verdict: "UNKNOWN_UNSCANNED" }), {
            status: 200,
          });
        }
        return new Response(
          JSON.stringify({
            is_cloaked: false,
            status_class: "phishing_risk",
            cloaking_delta: 0.0,
            risk_score: 0.85,
            drainer_signals: ["brand_impersonation:moonpay", "free_host_crypto_lure:gitbook.io"],
          }),
          { status: 200 },
        );
      },
    },
  );
  assert.equal(presetRes.verdict, "HIGH RISK PHISHING");
  assert.match(presetRes.reply_text, /brand_impersonation:moonpay/);

  const cbChecktxMenu = await handleTelegramUpdate(
    { callback_query: { id: "cb_tx_m", data: "menu:checktx", from: { id: 901 }, message: { chat: { id: 901 } } } },
    { env: {} },
  );
  assert.equal(cbChecktxMenu.verdict, "MENU_CHECKTX");
  assert.equal(cbChecktxMenu.reply_markup.inline_keyboard[0][0].callback_data, "checktx:0x30f28b7a");

  const cbChecktxRun = await handleTelegramUpdate(
    { callback_query: { id: "cb_tx_1", data: "checktx:0xfb0f3ee1", from: { id: 901 }, message: { chat: { id: 901 } } } },
    { env: {} },
  );
  assert.match(cbChecktxRun.reply_text, /Seaport\.fulfillBasicOrder/);

  // Bare 0x calldata auto-routes to decoder without slash command
  const bareHex = await handleTelegramUpdate(
    { message: { message_id: 32, chat: { id: 901 }, text: "0xa22cb465" } },
    { env: {} },
  );
  assert.equal(bareHex.command, "checktx");
  assert.match(bareHex.reply_text, /setApprovalForAll/);

  // ForceReply prompt + reply_to_message routing
  const promptScan = await handleTelegramUpdate(
    { callback_query: { id: "cb_p_scan", data: "prompt:scan", from: { id: 901 }, message: { chat: { id: 901 } } } },
    { env: {} },
  );
  assert.equal(promptScan.reply_markup.force_reply, true);

  const replyScan = await handleTelegramUpdate(
    {
      message: {
        message_id: 33,
        chat: { id: 901 },
        text: "exodue.com",
        reply_to_message: { text: promptScan.reply_text },
      },
    },
    {
      env: { VANTAGE_API_BASE: "https://gw.vantage.test" },
      fetchImpl: async (url) => {
        if (String(url).includes("/v1/check")) {
          return new Response(JSON.stringify({ blocked: false, cached: false, verdict: "UNKNOWN_UNSCANNED" }), {
            status: 200,
          });
        }
        return new Response(
          JSON.stringify({
            is_cloaked: false,
            status_class: "phishing_risk",
            cloaking_delta: 0.0,
            risk_score: 0.8,
            drainer_signals: ["typosquat:exodus"],
          }),
          { status: 200 },
        );
      },
    },
  );
  assert.equal(replyScan.command, "check");
  assert.equal(replyScan.verdict, "HIGH RISK PHISHING");

  const promptMerkle = await handleTelegramUpdate(
    { callback_query: { id: "cb_p_m", data: "prompt:merkle", from: { id: 901 }, message: { chat: { id: 901 } } } },
    { env: {} },
  );
  assert.equal(promptMerkle.reply_markup.force_reply, true);
});

test("normalizeTelegramBotToken strips whitespace, surrounding quotes, and leading bot prefix", () => {
  assert.equal(normalizeTelegramBotToken("  123456:ABC-xyz_99  "), "123456:ABC-xyz_99");
  assert.equal(normalizeTelegramBotToken('"123456:ABC-xyz_99"'), "123456:ABC-xyz_99");
  assert.equal(normalizeTelegramBotToken("'123456:ABC-xyz_99'"), "123456:ABC-xyz_99");
  assert.equal(normalizeTelegramBotToken('  "bot123456:ABC-xyz_99"  '), "123456:ABC-xyz_99");
  assert.equal(normalizeTelegramBotToken("'Bot987654:SecretToken'"), "987654:SecretToken");
  assert.equal(normalizeTelegramBotToken('""'), "");
  assert.equal(normalizeTelegramBotToken("   "), "");
});

test("dispatchTelegramApi retries without reply_to_message_id on 400 reply error and exposes non-secret diagnostics", async () => {
  const secretToken = "888777:SuperSecretTokenValue999";

  // 1. Token normalization + automatic retry without reply_to_message_id on HTTP 400 reply error
  const sendCalls = [];
  const retryRes = await handleTelegramUpdate(
    { message: { message_id: 77, chat: { id: 1001 }, text: "/start" } },
    {
      env: { TELEGRAM_BOT_TOKEN: `  "bot${secretToken}"  ` },
      fetchImpl: async (url, init) => {
        const u = String(url);
        assert.equal(u, `https://api.telegram.org/bot${secretToken}/sendMessage`);
        const body = JSON.parse(String(init.body));
        sendCalls.push(body);
        if (sendCalls.length === 1) {
          assert.equal(body.reply_to_message_id, 77);
          return new Response(
            JSON.stringify({
              ok: false,
              error_code: 400,
              description: "Bad Request: message to be replied not found",
            }),
            { status: 400 },
          );
        }
        assert.equal("reply_to_message_id" in body, false);
        return new Response(JSON.stringify({ ok: true, result: { message_id: 78 } }), { status: 200 });
      },
    },
  );
  assert.equal(sendCalls.length, 2);
  assert.equal(retryRes.telegram_sent, true);
  assert.equal("telegram_status" in retryRes, false);
  assert.equal("telegram_error" in retryRes, false);

  // 2. Non-secret error diagnostics on API failure (401/400) + network error redacting botToken
  const logged = [];
  const origConsoleError = console.error;
  console.error = (...args) => logged.push(args);
  try {
    const authFailRes = await handleTelegramUpdate(
      { message: { message_id: 78, chat: { id: 1001 }, text: "/start" } },
      {
        env: { TELEGRAM_BOT_TOKEN: secretToken },
        fetchImpl: async () =>
          new Response(
            JSON.stringify({
              ok: false,
              error_code: 401,
              description: "Unauthorized",
            }),
            { status: 401 },
          ),
      },
    );
    assert.equal(authFailRes.telegram_sent, false);
    assert.equal(authFailRes.telegram_status, 401);
    assert.equal(authFailRes.telegram_error, "Unauthorized");
    assert.equal(JSON.stringify(authFailRes).includes(secretToken), false);

    const netFailRes = await handleTelegramUpdate(
      { message: { message_id: 79, chat: { id: 1001 }, text: "/start" } },
      {
        env: { TELEGRAM_BOT_TOKEN: secretToken },
        fetchImpl: async () => {
          throw new Error(`connect ETIMEDOUT https://api.telegram.org/bot${secretToken}/sendMessage`);
        },
      },
    );
    assert.equal(netFailRes.telegram_sent, false);
    assert.equal(netFailRes.telegram_status, 0);
    assert.match(String(netFailRes.telegram_error), /ETIMEDOUT/);
    assert.equal(String(netFailRes.telegram_error).includes(secretToken), false);
    assert.equal(JSON.stringify(logged).includes(secretToken), false);
    assert.ok(logged.length >= 2);
  } finally {
    console.error = origConsoleError;
  }
});

test("all inline keyboard builders strictly obey Telegram 1..64 byte callback_data limit including 120-char domains", () => {
  const longDomain = `${"a".repeat(110)}.example.com`;
  const unicodeLongDomain = `${"\u8d28\u62bc".repeat(20)}.example.com`;
  const keyboards = [
    buildMenuKeyboard("APAC-ID"),
    buildScanPresetsKeyboard(),
    buildChecktxPresetsKeyboard(),
    buildMerklePresetsKeyboard(),
    buildRegionPickerKeyboard("LATAM-BR"),
    buildInlineKeyboard({ targetUrl: "https://arb-airdrop-claim.xyz", domain: "arb-airdrop-claim.xyz", region: "EU-DE" }),
    buildInlineKeyboard({ targetUrl: `https://${longDomain}/claim`, domain: longDomain, region: "APAC-ID" }),
    buildInlineKeyboard({ targetUrl: `https://${unicodeLongDomain}/claim`, domain: unicodeLongDomain, region: "APAC-SG" }),
  ];

  for (const kb of keyboards) {
    assert.ok(Array.isArray(kb.inline_keyboard) && kb.inline_keyboard.length > 0);
    for (const row of kb.inline_keyboard) {
      for (const btn of row) {
        if ("callback_data" in btn) {
          const byteLen = Buffer.byteLength(String(btn.callback_data), "utf8");
          assert.ok(
            byteLen >= 1 && byteLen <= 64,
            `callback_data "${btn.callback_data}" exceeded 1..64 bytes (${byteLen})`,
          );
        }
      }
    }
  }

  // Long domain safely omits oversized merkle callback_data and provides URL button instead
  const longKb = buildInlineKeyboard({ targetUrl: `https://${longDomain}/`, domain: longDomain });
  const merkleBtn = longKb.inline_keyboard[0].find((b) => b.text === "Check Merkle Proof");
  assert.ok(merkleBtn);
  assert.equal("callback_data" in merkleBtn, false);
  assert.ok(typeof merkleBtn.url === "string" && merkleBtn.url.includes(encodeURIComponent(longDomain)));

  // clampCallbackData safely handles multi-byte UTF-8 characters without exceeding 64 bytes
  const clamped = clampCallbackData(`merkle:${unicodeLongDomain}`, 64);
  assert.ok(Buffer.byteLength(clamped, "utf8") >= 1 && Buffer.byteLength(clamped, "utf8") <= 64);
});

test("a site on a public blocklist is blocked before any request reaches it", async () => {
  const never = async () => {
    throw new Error("the listed page must not be fetched");
  };
  const res = await checkUrlForTelegram("https://listed-drainer.example/claim", {
    env: {},
    fetchImpl: never,
    lookupImpl: never,
    publicCheckImpl: async () => ({ ok: true, blocked: true, reason: "Listed as phishing by MetaMask." }),
  });
  assert.equal(res.verdict, "BLOCKED");
  assert.equal(res.mode, "public_blocklist");
  assert.match(res.reply_text, /Listed as phishing by MetaMask/);
});
