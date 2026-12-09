import test from "node:test";
import assert from "node:assert/strict";
import {
  checkUrlForTelegram,
  extractTelegramCommandAndUrl,
  handleTelegramUpdate,
  validateTargetUrl,
  verifyTelegramWebhookSecret,
} from "../src/lib/telegram-guard.mjs";

test("verifyTelegramWebhookSecret validates secret token in constant time", () => {
  const noSecretHeaders = new Headers();
  assert.equal(verifyTelegramWebhookSecret(noSecretHeaders, {}), true);

  const env = { TELEGRAM_WEBHOOK_SECRET: "super-secret-hook" };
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

test("extractTelegramCommandAndUrl parses /start, /help, /check, and pasted URLs", () => {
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

test("checkUrlForTelegram flags static drainer offline, blocks SSRF DNS, and formats live gateway verdicts cleanly", async () => {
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

  const liveGw = await checkUrlForTelegram("https://app.uniswap.org/", {
    env: { VANTAGE_API_BASE: "https://gw.vantage.test", VANTAGE_GATEWAY_API_KEY: "gw-secret" },
    fetchImpl: async (_url, init) => {
      assert.equal(init.headers.get("x-api-key"), "gw-secret");
      return new Response(
        JSON.stringify({
          is_cloaked: false,
          status_class: "clean",
          cloaking_delta: 0.0,
          drainer_signals: [],
        }),
        { status: 200 },
      );
    },
  });
  assert.equal(liveGw.verdict, "SAFE");
  assert.match(liveGw.reply_text, /Mode: Live Gateway Consensus/);
  assert.equal(liveGw.reply_text.includes("\u2014"), false);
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
});
