import crypto from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";
import { buildUpstreamHeaders, hasConfiguredGateway, resolveUpstreamBase } from "./gateway-proxy.mjs";

const MAX_STATIC_HTML_BYTES = 512 * 1024;
const DEFAULT_TIMEOUT_MS = 4000;
const MAX_REDIRECT_HOPS = 2;

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "metadata.google.internal",
  "metadata.goog",
]);

const SENSITIVE_QUERY_KEYS = new Set([
  "token",
  "access_token",
  "auth",
  "sig",
  "signature",
  "key",
  "api_key",
  "apikey",
  "secret",
  "session",
  "utm_source",
  "utm_medium",
  "utm_campaign",
  "utm_term",
  "utm_content",
]);

const STATIC_DRAINER_RULES = [
  {
    id: "permit2",
    weight: 2,
    label: "Permit2 signature/contract reference",
    re: /\bpermittransferfrom\b|\bpermitwitness\b|0x000000000022d473030f116ddee9f6b43ac78ba3|\bpermit2\b/i,
  },
  {
    id: "seaport",
    weight: 2,
    label: "Seaport zero-consideration order hook",
    re: /\bfulfillbasicorder\b|\bfillorder\b|\bordercomponents\b|\bseaport\b|0x0000000000000068f116a894984e2db1123eb395/i,
  },
  {
    id: "approval_for_all",
    weight: 2,
    label: "setApprovalForAll / unlimited spender hook",
    re: /\bsetapprovalforall\b|0xa22cb465|0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff/i,
  },
  {
    id: "typed_data_sign",
    weight: 1,
    label: "eth_signTypedData_v4 request",
    re: /\beth_signtypeddata_v4\b|\beth_signtypeddata_v3\b/i,
  },
  {
    id: "solana_drain",
    weight: 2,
    label: "Solana signAllTransactions multi-tx hook",
    re: /\bsignalltransactions\b|\bsignandsendtransaction\b/i,
  },
];

/**
 * Constant-time verification of X-Telegram-Bot-Api-Secret-Token when TELEGRAM_WEBHOOK_SECRET is set.
 * Returns true if no secret is configured; false if configured and header is missing or mismatched.
 * @param {Headers} headers
 * @param {NodeJS.ProcessEnv} [env]
 */
export function verifyTelegramWebhookSecret(headers, env = process.env) {
  const configured = (env.TELEGRAM_WEBHOOK_SECRET || "").trim();
  if (!configured) return true;
  const provided = (headers.get("x-telegram-bot-api-secret-token") || "").trim();
  if (!provided) return false;
  const a = crypto.createHash("sha256").update(provided, "utf8").digest();
  const b = crypto.createHash("sha256").update(configured, "utf8").digest();
  return crypto.timingSafeEqual(a, b);
}

/**
 * @param {string} ip
 * @returns {boolean}
 */
export function isRestrictedIpAddress(ip) {
  let clean = String(ip || "").trim().toLowerCase();
  if (clean.startsWith("[") && clean.endsWith("]")) {
    clean = clean.slice(1, -1);
  }
  const zoneIdx = clean.indexOf("%");
  if (zoneIdx !== -1) clean = clean.slice(0, zoneIdx);

  if (clean.startsWith("::ffff:")) {
    clean = clean.slice("::ffff:".length);
  }

  const version = net.isIP(clean);
  if (version === 4) {
    const parts = clean.split(".").map((n) => Number.parseInt(n, 10));
    if (parts.length !== 4 || parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)) {
      return true;
    }
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
    if (a >= 224) return true; // multicast / reserved
    return false;
  }

  if (version === 6) {
    if (clean === "::" || clean === "::1") return true;
    const firstHextet = Number.parseInt(clean.split(":")[0] || "0", 16);
    if ((firstHextet & 0xfe00) === 0xfc00) return true; // ULA fc00::/7
    if ((firstHextet & 0xffc0) === 0xfe80) return true; // link-local fe80::/10
    if ((firstHextet & 0xff00) === 0xff00) return true; // multicast
    return false;
  }

  return true;
}

/**
 * @param {string} rawInput
 * @param {{ defaultHttps?: boolean }} [opts]
 * @returns {{ ok: true; sanitizedUrl: string; host: string; hasPunycode: boolean } | { ok: false; reason: string }}
 */
export function validateTargetUrl(rawInput, opts = {}) {
  const trimmed = String(rawInput || "").trim();
  if (!trimmed || trimmed.length > 2048) {
    return { ok: false, reason: "URL must be between 1 and 2048 characters." };
  }

  const candidate =
    opts.defaultHttps && !/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)
      ? `https://${trimmed}`
      : trimmed;

  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return { ok: false, reason: "Malformed URL." };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, reason: "Only http:// and https:// URLs are supported." };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: "Embedded URL credentials are blocked." };
  }

  const host = parsed.hostname.replace(/\.+$/, "").toLowerCase();
  if (!host || !host.includes(".") && net.isIP(host) === 0) {
    if (BLOCKED_HOSTNAMES.has(host) || !host) {
      return { ok: false, reason: "Local or single-label hostnames are blocked." };
    }
    return { ok: false, reason: "Target host must be a valid public domain." };
  }

  if (
    BLOCKED_HOSTNAMES.has(host) ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal")
  ) {
    return { ok: false, reason: "Internal or localhost hostnames are blocked." };
  }

  if (net.isIP(host.replace(/^\[|\]$/g, "")) !== 0) {
    if (isRestrictedIpAddress(host)) {
      return { ok: false, reason: "Private, loopback, or metadata IP addresses are blocked." };
    }
  }

  const hasPunycode = host.split(".").some((label) => label.startsWith("xn--"));

  const cleanParams = new URLSearchParams();
  for (const [k, v] of parsed.searchParams.entries()) {
    if (!SENSITIVE_QUERY_KEYS.has(k.toLowerCase())) {
      cleanParams.append(k, v);
    }
  }
  parsed.search = cleanParams.toString();
  parsed.hash = "";

  return {
    ok: true,
    sanitizedUrl: parsed.toString(),
    host,
    hasPunycode,
  };
}

/**
 * Extracts Telegram command (/start, /help, /check <url>, /scan <url>) or plain pasted URL.
 * @param {string} rawText
 */
export function extractTelegramCommandAndUrl(rawText) {
  const text = String(rawText || "").trim();
  if (!text) return { command: "none", rawUrl: null };

  const cmdMatch = text.match(/^\/(start|help|check|scan)(?:@[A-Za-z0-9_]+)?(?:\s+([\s\S]+))?$/i);
  if (cmdMatch) {
    const cmd = cmdMatch[1].toLowerCase();
    const rest = (cmdMatch[2] || "").trim();
    if (cmd === "start" || cmd === "help") {
      return { command: cmd, rawUrl: null };
    }
    const token = rest.split(/\s+/)[0] || "";
    return { command: "check", rawUrl: token || null };
  }

  const urlMatch = text.match(/https?:\/\/[^\s<>()"']+/i);
  if (urlMatch) {
    return { command: "check", rawUrl: urlMatch[0] };
  }

  return { command: "none", rawUrl: null };
}

/**
 * @param {string} urlStr
 * @param {{ fetchImpl?: typeof fetch; lookupImpl?: typeof dns.lookup; timeoutMs?: number }} [options]
 */
export async function inspectUrlStatic(urlStr, options = {}) {
  const fetchImpl = options.fetchImpl || fetch;
  const lookupImpl = options.lookupImpl || ((host) => dns.lookup(host, { all: true }));
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  let currentUrl = urlStr;
  let finalValidation = validateTargetUrl(currentUrl);
  if (!finalValidation.ok) {
    return {
      verdict: "BLOCKED",
      signals: [],
      hasPunycode: false,
      reason: finalValidation.reason,
      httpStatus: null,
      reachable: false,
    };
  }

  for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
    const parsed = new URL(currentUrl);
    const bareHost = parsed.hostname.replace(/^\[|\]$/g, "");
    if (net.isIP(bareHost) === 0) {
      let records = [];
      try {
        records = await lookupImpl(bareHost);
      } catch {
        return {
          verdict: finalValidation.hasPunycode ? "CAUTION" : "CAUTION",
          signals: finalValidation.hasPunycode ? ["IDN punycode domain (xn--)"] : [],
          hasPunycode: finalValidation.hasPunycode,
          reason: "DNS resolution failed or domain does not exist.",
          httpStatus: null,
          reachable: false,
        };
      }
      if (!Array.isArray(records) || records.length === 0) {
        return {
          verdict: "CAUTION",
          signals: finalValidation.hasPunycode ? ["IDN punycode domain (xn--)"] : [],
          hasPunycode: finalValidation.hasPunycode,
          reason: "No public DNS records resolved for host.",
          httpStatus: null,
          reachable: false,
        };
      }
      for (const rec of records) {
        if (isRestrictedIpAddress(rec.address)) {
          return {
            verdict: "BLOCKED",
            signals: [],
            hasPunycode: finalValidation.hasPunycode,
            reason: "Resolved IP belongs to a private, loopback, or metadata range (SSRF blocked).",
            httpStatus: null,
            reachable: false,
          };
        }
      }
    }

    let res;
    try {
      res = await fetchImpl(currentUrl, {
        method: "GET",
        headers: {
          "user-agent": "VantageTelegramGuard/1.0 (+https://vantage-subnet.vercel.app)",
          accept: "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5",
        },
        redirect: "manual",
        cache: "no-store",
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch {
      return {
        verdict: "CAUTION",
        signals: finalValidation.hasPunycode ? ["IDN punycode domain (xn--)"] : [],
        hasPunycode: finalValidation.hasPunycode,
        reason: "Target timed out or refused direct inspection.",
        httpStatus: null,
        reachable: false,
      };
    }

    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get("location");
      if (!loc || hop === MAX_REDIRECT_HOPS) {
        return {
          verdict: "CAUTION",
          signals: finalValidation.hasPunycode ? ["IDN punycode domain (xn--)"] : [],
          hasPunycode: finalValidation.hasPunycode,
          reason: `Exceeded safe redirect limit (${res.status}).`,
          httpStatus: res.status,
          reachable: true,
        };
      }
      let nextAbs;
      try {
        nextAbs = new URL(loc, currentUrl).toString();
      } catch {
        return {
          verdict: "BLOCKED",
          signals: [],
          hasPunycode: finalValidation.hasPunycode,
          reason: "Invalid redirect target blocked.",
          httpStatus: res.status,
          reachable: false,
        };
      }
      const nextCheck = validateTargetUrl(nextAbs);
      if (!nextCheck.ok) {
        return {
          verdict: "BLOCKED",
          signals: [],
          hasPunycode: nextCheck.hasPunycode || finalValidation.hasPunycode,
          reason: `Redirect blocked: ${nextCheck.reason}`,
          httpStatus: res.status,
          reachable: false,
        };
      }
      currentUrl = nextCheck.sanitizedUrl;
      finalValidation = nextCheck;
      continue;
    }

    const htmlText = await readBoundedText(res, MAX_STATIC_HTML_BYTES);
    const matched = STATIC_DRAINER_RULES.filter((rule) => rule.re.test(htmlText));
    const signals = matched.map((r) => r.label);
    let score = matched.reduce((acc, r) => acc + r.weight, 0);
    if (finalValidation.hasPunycode) {
      signals.unshift("IDN punycode domain (xn--)");
      score += 2;
    }

    if (score >= 3 || (matched.length >= 2)) {
      return {
        verdict: "HIGH RISK DRAINER",
        signals,
        hasPunycode: finalValidation.hasPunycode,
        reason: `Detected ${signals.join(", ")}.`,
        httpStatus: res.status,
        reachable: true,
      };
    }

    if (score >= 1 || res.status === 403 || res.status === 429) {
      return {
        verdict: "CAUTION",
        signals,
        hasPunycode: finalValidation.hasPunycode,
        reason:
          signals.length > 0
            ? `Found wallet/homograph indicator (${signals.join(", ")}). Static HTTP check cannot measure geo-cloaking across regions while gateway is offline.`
            : `Origin returned HTTP ${res.status} challenge/WAF protection.`,
        httpStatus: res.status,
        reachable: true,
      };
    }

    return {
      verdict: "SAFE",
      signals: [],
      hasPunycode: false,
      reason: `No Permit2, Seaport, or approval drainer hooks found on direct HTTP ${res.status} fetch.`,
      httpStatus: res.status,
      reachable: true,
    };
  }

  return {
    verdict: "CAUTION",
    signals: [],
    hasPunycode: finalValidation.hasPunycode,
    reason: "Inspection could not complete.",
    httpStatus: null,
    reachable: false,
  };
}

/**
 * @param {Response} res
 * @param {number} maxBytes
 */
async function readBoundedText(res, maxBytes) {
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        const remaining = maxBytes - total;
        if (remaining <= 0) {
          await reader.cancel().catch(() => {});
          break;
        }
        const slice = value.byteLength > remaining ? value.subarray(0, remaining) : value;
        chunks.push(slice);
        total += slice.byteLength;
        if (total >= maxBytes) {
          await reader.cancel().catch(() => {});
          break;
        }
      }
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: false }).decode(merged);
}

/**
 * Queries live Vantage gateway /v1/scan when configured, or falls back to static heuristic inspection.
 * @param {string} rawUrl
 * @param {{ env?: NodeJS.ProcessEnv; fetchImpl?: typeof fetch; lookupImpl?: typeof dns.lookup; timeoutMs?: number }} [options]
 */
export async function checkUrlForTelegram(rawUrl, options = {}) {
  const env = options.env || process.env;
  const fetchImpl = options.fetchImpl || fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  const validated = validateTargetUrl(rawUrl, { defaultHttps: true });
  if (!validated.ok) {
    const replyText = [
      "Vantage Guard: BLOCKED (Unsafe URL)",
      `Reason: ${validated.reason}`,
      "Mode: SSRF URL Guard",
    ].join("\n");
    return {
      ok: true,
      verdict: "BLOCKED",
      host: null,
      sanitizedUrl: null,
      mode: "ssrf_blocked",
      reply_text: replyText,
    };
  }

  if (hasConfiguredGateway(env)) {
    const gwBase = resolveUpstreamBase(env);
    const gwHeaders = buildUpstreamHeaders(new Headers({ "content-type": "application/json" }), env);
    const gwKey = (env.VANTAGE_GATEWAY_API_KEY || env.VANTAGE_API_KEY || "").trim();
    if (gwKey) gwHeaders.set("x-api-key", gwKey);

    try {
      const scanRes = await fetchImpl(`${gwBase}/v1/scan`, {
        method: "POST",
        headers: gwHeaders,
        body: JSON.stringify({
          url: validated.sanitizedUrl,
          target_region: "APAC-ID",
          live_probe: true,
        }),
        redirect: "manual",
        cache: "no-store",
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (scanRes.ok) {
        const data = await scanRes.json();
        if (data && data.gateway_reachable !== false && data.execution_mode !== "offline_replay") {
          const isCloaked = Boolean(data.is_cloaked || data.verdict === "CLOAKED_DRAINER");
          const delta = Number(data.cloaking_delta || 0);
          const statusClass = String(data.status_class || (isCloaked ? "cloaked_malicious" : "clean"));
          const signals = Array.isArray(data.drainer_signals) ? data.drainer_signals : [];
          const verdict = isCloaked
            ? "HIGH RISK DRAINER"
            : statusClass === "waf_challenge"
              ? "CAUTION"
              : "SAFE";
          const summary = isCloaked
            ? `Geo-cloaking detected (delta ${Math.round(delta * 100)}%).${signals.length ? ` Signals: ${signals.slice(0, 3).join(", ")}.` : ""}`
            : statusClass === "waf_challenge"
              ? "Site returned a WAF/challenge page without clean baseline parity."
              : `Consistent across US-DC and residential vantage (delta ${Math.round(delta * 100)}%).`;
          const replyText = [
            `Vantage Guard: ${verdict}`,
            `Target: ${validated.host}${validated.hasPunycode ? " (Warning: IDN punycode xn-- lookalike)" : ""}`,
            `Summary: ${summary}`,
            "Mode: Live Gateway Consensus",
          ].join("\n");
          return {
            ok: true,
            verdict,
            host: validated.host,
            sanitizedUrl: validated.sanitizedUrl,
            mode: "live_gateway_consensus",
            reply_text: replyText,
          };
        }
      }
    } catch {
      // Fall through cleanly to bounded static heuristic guard
    }
  }

  const staticRes = await inspectUrlStatic(validated.sanitizedUrl, {
    fetchImpl,
    lookupImpl: options.lookupImpl,
    timeoutMs,
  });

  const replyText = [
    `Vantage Guard: ${staticRes.verdict}`,
    `Target: ${validated.host}${staticRes.hasPunycode ? " (Warning: IDN punycode xn--)" : ""}`,
    `Summary: ${staticRes.reason}`,
    "Mode: Static Heuristic Guard (Gateway Offline)",
  ].join("\n");

  return {
    ok: true,
    verdict: staticRes.verdict,
    host: validated.host,
    sanitizedUrl: validated.sanitizedUrl,
    mode: "static_heuristic_guard",
    reply_text: replyText,
  };
}

export const TELEGRAM_HELP_TEXT = [
  "Vantage Guard Bot checks Web3 dApp and airdrop links before you open your wallet.",
  "Send /check https://app.uniswap.org or paste any URL directly in chat.",
  "Built for Bittensor NetUID 682.",
].join("\n");

/**
 * Processes one Telegram webhook update object cleanly.
 * Sends a Telegram sendMessage reply if TELEGRAM_BOT_TOKEN is configured.
 * @param {Record<string, unknown>} update
 * @param {{ env?: NodeJS.ProcessEnv; fetchImpl?: typeof fetch; lookupImpl?: typeof dns.lookup; timeoutMs?: number }} [options]
 */
export async function handleTelegramUpdate(update, options = {}) {
  const env = options.env || process.env;
  const fetchImpl = options.fetchImpl || fetch;
  const msg =
    (update?.message && typeof update.message === "object" ? update.message : null) ||
    (update?.edited_message && typeof update.edited_message === "object" ? update.edited_message : null);

  const rawText = typeof msg?.text === "string" ? msg.text : typeof msg?.caption === "string" ? msg.caption : "";
  const chatId = msg?.chat && typeof msg.chat === "object" ? msg.chat.id : null;
  const messageId = typeof msg?.message_id === "number" ? msg.message_id : undefined;

  const parsed = extractTelegramCommandAndUrl(rawText);
  let verdict = "INFO";
  let replyText = "";
  let mode = "command";

  if (parsed.command === "start" || parsed.command === "help") {
    replyText = TELEGRAM_HELP_TEXT;
  } else if (parsed.command === "check") {
    if (!parsed.rawUrl) {
      verdict = "USAGE";
      replyText = "Usage: /check https://example.com";
    } else {
      const checked = await checkUrlForTelegram(parsed.rawUrl, options);
      verdict = checked.verdict;
      replyText = checked.reply_text;
      mode = checked.mode;
    }
  } else {
    return {
      ok: true,
      command: "ignored",
      verdict: "IGNORED",
      mode: "noop",
      reply_text: "",
      telegram_sent: false,
    };
  }

  let telegramSent = false;
  const botToken = (env.TELEGRAM_BOT_TOKEN || "").trim();
  if (botToken && chatId !== null && chatId !== undefined && replyText) {
    try {
      const tgRes = await fetchImpl(`https://api.telegram.org/bot${botToken}/sendMessage`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          chat_id: chatId,
          text: replyText,
          reply_to_message_id: messageId,
          disable_web_page_preview: true,
        }),
        signal: AbortSignal.timeout(3500),
      });
      telegramSent = tgRes.ok;
    } catch {
      telegramSent = false;
    }
  }

  return {
    ok: true,
    command: parsed.command,
    verdict,
    mode,
    reply_text: replyText,
    telegram_sent: telegramSent,
  };
}
