import crypto from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";
import { buildUpstreamHeaders, hasConfiguredGateway, resolveUpstreamBase } from "./gateway-proxy.mjs";

const MAX_STATIC_HTML_BYTES = 512 * 1024;
const DEFAULT_TIMEOUT_MS = 6000;
const MAX_REDIRECT_HOPS = 2;
const MAX_TRACKED_CHATS = 2048;

export const DEFAULT_REGION = "APAC-ID";
export const CANONICAL_REGIONS = Object.freeze([
  "APAC-ID",
  "APAC-SG",
  "APAC-VN",
  "EU-DE",
  "EU-GB",
  "US-DC",
  "US-EAST",
  "LATAM-BR",
]);
const CANONICAL_REGION_SET = new Set(CANONICAL_REGIONS);

export const FINNEY_NETUID = 682;
export const EVM_CHAIN_ID = 945;
export const FINNEY_REFERENCE_BLOCK = 8616539;
export const REGISTRY_CONTRACT_ADDRESS = "0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F";
export const WORKBENCH_INSPECTOR_BASE = "https://vantage-subnet.vercel.app/workbench?tab=inspector";
export const FINNEY_EXPLORER_URL =
  "https://polkadot.js.org/apps/?rpc=wss%3A%2F%2Ftest.finney.opentensor.ai%3A443#/explorer/query/8606802";
export const CHAIN_945_CONTRACT_URL =
  "https://github.com/wakhidpangestu/vantage-subnet/blob/main/contracts/src/VantageThreatRegistry.sol";

const VERIFIED_DEMO_THREATS = Object.freeze({
  "arb-airdrop-claim.xyz": {
    label: "Permit2 Geo-Cloak",
    region: "LATAM-BR",
    delta: 0.895,
    signals: ["Permit2.PermitSingle", "setApprovalForAll", "eth_signTypedData_v4"],
    summary:
      "Verified geo-cloaked Permit2 drainer targeting Arbitrum USDC with max uint160 allowance (delta 90%).",
  },
  "blur-rewards-v2.app": {
    label: "Seaport BulkOrder",
    region: "EU-DE",
    delta: 0.912,
    signals: ["Seaport 1.6 OrderComponents", "BulkOrder zero-consideration"],
    summary:
      "Verified geo-cloaked Seaport 1.6 BulkOrder drainer with empty consideration array (delta 91%).",
  },
  "usdc-vault-bonus.xyz": {
    label: "ERC20 Unlimited Approval",
    region: "APAC-VN",
    delta: 0.905,
    signals: ["ERC20.approve uint256.max", "unverified spender"],
    summary:
      "Verified geo-cloaked ERC20 unlimited approval drainer targeting USDC holders (delta 91%).",
  },
  "jup-airdrop-claim.net": {
    label: "Solana signAllTransactions",
    region: "APAC-ID",
    delta: 0.934,
    signals: ["solana_signAllTransactions", "SPL SetAuthority"],
    summary: "Verified geo-cloaked Solana multi-transaction SetAuthority drainer (delta 93%).",
  },
});

/** @type {Map<string, string>} */
const chatRegions = new Map();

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

const STATIC_DANGEROUS_SELECTORS = Object.freeze({
  "0x095ea7b3": "ERC20.approve",
  "0xa22cb465": "setApprovalForAll",
  "0xd505accf": "ERC20.permit",
  "0x2b67b570": "Permit2.permit",
  "0x30f28b7a": "Permit2.permitTransferFrom",
  "0xfb0f3ee1": "Seaport.fulfillBasicOrder",
  "0xb3a34c4c": "Seaport.fulfillOrder",
  "0x3593564c": "UniversalRouter.execute",
});

/**
 * @param {string | null | undefined} rawRegion
 * @returns {string | null}
 */
export function normalizeRegion(rawRegion) {
  if (!rawRegion) return null;
  const cand = String(rawRegion).trim().toUpperCase();
  return CANONICAL_REGION_SET.has(cand) ? cand : null;
}

/**
 * @param {string | number | null | undefined} chatId
 * @returns {string}
 */
export function getChatRegion(chatId) {
  if (chatId === null || chatId === undefined) return DEFAULT_REGION;
  return chatRegions.get(String(chatId)) || DEFAULT_REGION;
}

/**
 * @param {string | number | null | undefined} chatId
 * @param {string} region
 * @returns {string}
 */
export function setChatRegion(chatId, region) {
  const norm = normalizeRegion(region);
  if (!norm) {
    throw new Error(`Unsupported region: ${region}`);
  }
  if (chatId !== null && chatId !== undefined) {
    const key = String(chatId);
    if (chatRegions.has(key)) {
      chatRegions.delete(key);
    }
    chatRegions.set(key, norm);
    while (chatRegions.size > MAX_TRACKED_CHATS) {
      const oldest = chatRegions.keys().next().value;
      if (oldest === undefined) break;
      chatRegions.delete(oldest);
    }
  }
  return norm;
}

/**
 * @param {string | null | undefined} targetUrl
 */
export function buildWorkbenchUrl(targetUrl) {
  if (typeof targetUrl === "string" && (targetUrl.startsWith("http://") || targetUrl.startsWith("https://"))) {
    return `${WORKBENCH_INSPECTOR_BASE}&url=${encodeURIComponent(targetUrl)}`;
  }
  return WORKBENCH_INSPECTOR_BASE;
}

/**
 * @param {{ targetUrl?: string | null; domain?: string | null; includeRegionSwitch?: boolean }} [opts]
 */
export function buildInlineKeyboard(opts = {}) {
  const { targetUrl = null, domain = null, includeRegionSwitch = true } = opts;
  const rows = [];
  const topRow = [{ text: "Inspect in Workbench", url: buildWorkbenchUrl(targetUrl) }];
  if (domain) {
    const cleanDom = String(domain).trim().toLowerCase().slice(0, 48);
    topRow.push({ text: "Check Merkle Proof", callback_data: `merkle:${cleanDom}` });
  }
  rows.push(topRow);

  rows.push([
    { text: "Finney NetUID 682", url: FINNEY_EXPLORER_URL },
    { text: "Chain 945 Contract", url: CHAIN_945_CONTRACT_URL },
  ]);

  if (includeRegionSwitch) {
    rows.push([
      { text: "Switch Region", callback_data: "region_menu" },
      { text: "Network Status", callback_data: "status" },
    ]);
  }
  return { inline_keyboard: rows };
}

/**
 * @param {string} currentRegion
 */
export function buildRegionPickerKeyboard(currentRegion) {
  const rows = [];
  let pair = [];
  for (const code of CANONICAL_REGIONS) {
    pair.push({
      text: code === currentRegion ? `${code} *` : code,
      callback_data: `region:${code}`,
    });
    if (pair.length === 2) {
      rows.push(pair);
      pair = [];
    }
  }
  if (pair.length > 0) rows.push(pair);
  rows.push([{ text: "Finney NetUID 682", url: FINNEY_EXPLORER_URL }]);
  return { inline_keyboard: rows };
}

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
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }

  if (version === 6) {
    if (clean === "::" || clean === "::1") return true;
    const firstHextet = Number.parseInt(clean.split(":")[0] || "0", 16);
    if ((firstHextet & 0xfe00) === 0xfc00) return true;
    if ((firstHextet & 0xffc0) === 0xfe80) return true;
    if ((firstHextet & 0xff00) === 0xff00) return true;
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
  if (!host || (!host.includes(".") && net.isIP(host) === 0)) {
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
 * Full command parser supporting /start, /help, /check, /scan, /tx, /rpc, /merkle, /status, /region, and pasted URLs.
 * @param {string} rawText
 */
export function parseTelegramCommand(rawText) {
  const text = String(rawText || "").trim();
  if (!text) return { command: "none", args: [], rawUrl: null, arg: null, region: null };

  const cmdMatch = text.match(
    /^\/(start|help|check|scan|tx|rpc|merkle|status|region)(?:@[A-Za-z0-9_]+)?(?:\s+([\s\S]+))?$/i,
  );
  if (cmdMatch) {
    const rawCmd = cmdMatch[1].toLowerCase();
    const rest = (cmdMatch[2] || "").trim();
    const tokens = rest ? rest.split(/\s+/) : [];

    if (rawCmd === "start" || rawCmd === "help" || rawCmd === "status") {
      return { command: rawCmd, args: tokens, rawUrl: null, arg: null, region: null };
    }
    if (rawCmd === "check" || rawCmd === "scan") {
      const token = tokens[0] || null;
      const explicitRegion = tokens.length >= 2 ? normalizeRegion(tokens[1]) : null;
      return {
        command: "check",
        rawCommand: rawCmd,
        args: tokens,
        rawUrl: token,
        arg: token,
        region: explicitRegion,
      };
    }
    if (rawCmd === "tx" || rawCmd === "rpc") {
      return {
        command: "tx",
        rawCommand: rawCmd,
        args: tokens,
        rawUrl: null,
        arg: rest || null,
        region: null,
      };
    }
    if (rawCmd === "merkle") {
      return {
        command: "merkle",
        args: tokens,
        rawUrl: null,
        arg: tokens[0] || null,
        region: null,
      };
    }
    if (rawCmd === "region") {
      return {
        command: "region",
        args: tokens,
        rawUrl: null,
        arg: tokens[0] || null,
        region: tokens[0] ? normalizeRegion(tokens[0]) : null,
      };
    }
  }

  const urlMatch = text.match(/https?:\/\/[^\s<>()"']+/i);
  if (urlMatch) {
    return {
      command: "check",
      rawCommand: "url",
      args: [urlMatch[0]],
      rawUrl: urlMatch[0],
      arg: urlMatch[0],
      region: null,
    };
  }

  return { command: "none", args: [], rawUrl: null, arg: null, region: null };
}

/**
 * Backward-compatible extractor returning { command, rawUrl }.
 * @param {string} rawText
 */
export function extractTelegramCommandAndUrl(rawText) {
  const parsed = parseTelegramCommand(rawText);
  if (parsed.command === "start" || parsed.command === "help" || parsed.command === "status" || parsed.command === "none") {
    return { command: parsed.command, rawUrl: null };
  }
  if (parsed.command === "check") {
    return { command: "check", rawUrl: parsed.rawUrl };
  }
  return { command: parsed.command, rawUrl: parsed.arg };
}

/**
 * @param {Response} res
 */
async function extractErrorDetail(res) {
  try {
    const text = await res.text();
    if (!text) return `HTTP ${res.status}`;
    try {
      const parsed = JSON.parse(text);
      if (parsed && typeof parsed.detail === "string" && parsed.detail.trim()) {
        return parsed.detail.trim();
      }
      if (parsed && typeof parsed.error === "string" && parsed.error.trim()) {
        return parsed.error.trim();
      }
      if (parsed && parsed.error && typeof parsed.error.message === "string") {
        return parsed.error.message.trim();
      }
    } catch {
      // Plain text error body
    }
    return text.slice(0, 220);
  } catch {
    return `HTTP ${res.status}`;
  }
}

/**
 * @param {unknown} stateDiff
 */
function formatStateDiff(stateDiff) {
  if (!stateDiff) return "";
  if (Array.isArray(stateDiff)) {
    const parts = [];
    for (const entry of stateDiff.slice(0, 3)) {
      if (typeof entry === "string" && entry.trim()) {
        parts.push(entry.trim());
      } else if (entry && typeof entry === "object") {
        const seg = [];
        if (entry.asset || entry.symbol || entry.kind) seg.push(String(entry.asset || entry.symbol || entry.kind));
        if (entry.delta || entry.amount || entry.change) seg.push(String(entry.delta || entry.amount || entry.change));
        if (entry.spender || entry.to || entry.authority) seg.push(`-> ${entry.spender || entry.to || entry.authority}`);
        if (entry.summary) seg.push(String(entry.summary));
        if (seg.length > 0) parts.push(seg.join(" "));
      }
    }
    return parts.join(" | ");
  }
  if (typeof stateDiff === "object") {
    return String(stateDiff.simulatedDelta || stateDiff.summary || "");
  }
  return "";
}

/**
 * @param {string} host
 * @param {string} sanitizedUrl
 * @param {string} region
 * @param {string} httpNote
 */
function buildDemoThreatReply(host, sanitizedUrl, region, httpNote) {
  const demo = VERIFIED_DEMO_THREATS[host.toLowerCase()];
  if (!demo) return null;
  const replyText = [
    "Vantage Guard: HIGH RISK DRAINER (Verified Threat Fixture)",
    `Target: ${host}`,
    `Region: ${region} (Fixture Region: ${demo.region})`,
    `Summary: ${demo.summary}`,
    `Signals: ${demo.signals.join(", ")}`,
    `Gateway Note: ${httpNote}`,
    "Mode: Live Gateway Policy Guard (Verified Demo Threat Match)",
  ].join("\n");
  return {
    ok: true,
    verdict: "HIGH RISK DRAINER",
    host,
    sanitizedUrl,
    region,
    mode: "gateway_policy_422_demo_match",
    reply_text: replyText,
    reply_markup: buildInlineKeyboard({ targetUrl: sanitizedUrl, domain: host }),
  };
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
          verdict: "CAUTION",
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

    if (score >= 3 || matched.length >= 2) {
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
 * @param {Record<string, unknown>} data
 * @param {{ host: string; sanitizedUrl: string; hasPunycode: boolean; region: string; fromCacheCheck?: boolean }} meta
 */
function formatLiveGatewayVerdict(data, meta) {
  const { host, sanitizedUrl, hasPunycode, region, fromCacheCheck = false } = meta;
  const isCloaked = Boolean(
    data.is_cloaked ||
      data.blocked === true ||
      data.verdict === "CLOAKED_DRAINER" ||
      data.verdict === "BLOCKED_CLOAKED_DRAINER" ||
      data.verdict === "BLOCKED_PUNYCODE_HOMOGRAPH",
  );
  const delta = Number(data.cloaking_delta || 0);
  const statusClass = String(data.status_class || (isCloaked ? "cloaked_malicious" : "clean"));
  const signals = Array.isArray(data.drainer_signals) ? data.drainer_signals : [];
  const verdict = isCloaked
    ? "HIGH RISK DRAINER"
    : statusClass === "waf_challenge" || statusClass === "waf_blocked"
      ? "CAUTION"
      : "SAFE";

  let summary;
  if (isCloaked) {
    const sigNote = signals.length ? ` Signals: ${signals.slice(0, 3).join(", ")}.` : "";
    summary =
      data.punycode_homograph || data.verdict === "BLOCKED_PUNYCODE_HOMOGRAPH"
        ? `IDN punycode homograph or cloaked drainer detected.${sigNote}`
        : `Geo-cloaking detected (delta ${Math.round(delta * 100)}%).${sigNote}`;
  } else if (statusClass === "waf_challenge" || statusClass === "waf_blocked") {
    summary = "Site returned a WAF/challenge page without clean baseline parity.";
  } else {
    summary = `Consistent across US-DC and ${region} vantage (delta ${Math.round(delta * 100)}%).`;
  }

  const lines = [
    `Vantage Guard: ${verdict}`,
    `Target: ${host}${hasPunycode ? " (Warning: IDN punycode xn-- lookalike)" : ""}`,
    `Region: ${region}`,
    `Summary: ${summary}`,
  ];
  const tier = data.tier_executed || data.execution_mode;
  if (tier) lines.push(`Tier: ${tier}`);
  const rc = data.registry_commitment;
  if (rc && typeof rc === "object" && (rc.report_id || rc.domain_hash)) {
    lines.push(`Registry Commitment: ${String(rc.report_id || rc.domain_hash).slice(0, 18)}...`);
  }
  lines.push(fromCacheCheck ? "Mode: Live Gateway Consensus (Cache Hit)" : "Mode: Live Gateway Consensus");

  return {
    ok: true,
    verdict,
    host,
    sanitizedUrl,
    region,
    mode: "live_gateway_consensus",
    reply_text: lines.join("\n"),
    reply_markup: buildInlineKeyboard({ targetUrl: sanitizedUrl, domain: host }),
  };
}

/**
 * @param {NodeJS.ProcessEnv} env
 */
function buildGatewayHeaders(env) {
  const gwHeaders = buildUpstreamHeaders(new Headers({ "content-type": "application/json" }), env);
  const gwKey = (env.VANTAGE_GATEWAY_API_KEY || env.VANTAGE_API_KEY || "").trim();
  if (gwKey) gwHeaders.set("x-api-key", gwKey);
  return gwHeaders;
}

/**
 * Two-step live lookup (GET /v1/check -> POST /v1/scan) with explicit HTTP 422 policy handling.
 * @param {string} rawUrl
 * @param {{ region?: string; env?: NodeJS.ProcessEnv; fetchImpl?: typeof fetch; lookupImpl?: typeof dns.lookup; timeoutMs?: number }} [options]
 */
export async function checkUrlForTelegram(rawUrl, options = {}) {
  const env = options.env || process.env;
  const fetchImpl = options.fetchImpl || fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const effectiveRegion = normalizeRegion(options.region) || DEFAULT_REGION;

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
      region: effectiveRegion,
      mode: "ssrf_blocked",
      reply_text: replyText,
      reply_markup: buildInlineKeyboard(),
    };
  }

  if (hasConfiguredGateway(env)) {
    const gwBase = resolveUpstreamBase(env);
    const gwHeaders = buildGatewayHeaders(env);

    try {
      // Step 1: Fast zero-credit GET /v1/check
      const checkUrl = `${gwBase}/v1/check?url=${encodeURIComponent(validated.sanitizedUrl)}&region=${encodeURIComponent(effectiveRegion)}`;
      const checkRes = await fetchImpl(checkUrl, {
        method: "GET",
        headers: gwHeaders,
        redirect: "manual",
        cache: "no-store",
        signal: AbortSignal.timeout(timeoutMs),
      });

      if (checkRes.status === 422) {
        const detail = await extractErrorDetail(checkRes);
        const demoMatch = buildDemoThreatReply(
          validated.host,
          validated.sanitizedUrl,
          effectiveRegion,
          `HTTP 422 (${detail})`,
        );
        if (demoMatch) return demoMatch;
        return {
          ok: true,
          verdict: "POLICY BLOCKED",
          host: validated.host,
          sanitizedUrl: validated.sanitizedUrl,
          region: effectiveRegion,
          mode: "gateway_policy_422",
          reply_text: [
            "Vantage Guard: POLICY BLOCKED (HTTP 422)",
            `Target: ${validated.host}`,
            `Region: ${effectiveRegion}`,
            `Summary: Policy / DNS unresolvable block: ${detail}`,
            "Mode: Live Gateway Policy Guard (HTTP 422)",
          ].join("\n"),
          reply_markup: buildInlineKeyboard({ targetUrl: validated.sanitizedUrl, domain: validated.host }),
        };
      }

      if (checkRes.ok) {
        const checkData = await checkRes.json();
        if (
          checkData &&
          checkData.gateway_reachable !== false &&
          checkData.execution_mode !== "offline_replay"
        ) {
          const isHit = Boolean(
            checkData.blocked === true ||
              checkData.cached === true ||
              checkData.verdict === "SAFE_PASS",
          );
          if (isHit && checkData.verdict !== "UNKNOWN_UNSCANNED") {
            return formatLiveGatewayVerdict(checkData, {
              host: validated.host,
              sanitizedUrl: validated.sanitizedUrl,
              hasPunycode: validated.hasPunycode,
              region: effectiveRegion,
              fromCacheCheck: true,
            });
          }
        }
      }

      // Step 2: Escalate to live POST /v1/scan on miss
      const scanRes = await fetchImpl(`${gwBase}/v1/scan`, {
        method: "POST",
        headers: gwHeaders,
        body: JSON.stringify({
          url: validated.sanitizedUrl,
          target_region: effectiveRegion,
          live_probe: true,
        }),
        redirect: "manual",
        cache: "no-store",
        signal: AbortSignal.timeout(timeoutMs),
      });

      if (scanRes.status === 422) {
        const detail = await extractErrorDetail(scanRes);
        const demoMatch = buildDemoThreatReply(
          validated.host,
          validated.sanitizedUrl,
          effectiveRegion,
          `HTTP 422 (${detail})`,
        );
        if (demoMatch) return demoMatch;
        return {
          ok: true,
          verdict: "POLICY BLOCKED",
          host: validated.host,
          sanitizedUrl: validated.sanitizedUrl,
          region: effectiveRegion,
          mode: "gateway_policy_422",
          reply_text: [
            "Vantage Guard: POLICY BLOCKED (HTTP 422)",
            `Target: ${validated.host}`,
            `Region: ${effectiveRegion}`,
            `Summary: Policy / DNS unresolvable block: ${detail}`,
            "Mode: Live Gateway Policy Guard (HTTP 422)",
          ].join("\n"),
          reply_markup: buildInlineKeyboard({ targetUrl: validated.sanitizedUrl, domain: validated.host }),
        };
      }

      if (scanRes.status === 502 || scanRes.status === 504) {
        const detail = await extractErrorDetail(scanRes);
        const demoMatch = buildDemoThreatReply(
          validated.host,
          validated.sanitizedUrl,
          effectiveRegion,
          `HTTP ${scanRes.status} (${detail})`,
        );
        if (demoMatch) return demoMatch;
        return {
          ok: true,
          verdict: "CAUTION",
          host: validated.host,
          sanitizedUrl: validated.sanitizedUrl,
          region: effectiveRegion,
          mode: "gateway_target_unreachable",
          reply_text: [
            "Vantage Guard: CAUTION (Target Unreachable)",
            `Target: ${validated.host}`,
            `Region: ${effectiveRegion}`,
            `Summary: Gateway is online, but target probe failed (${detail}).`,
            `Mode: Live Gateway (Target Unreachable HTTP ${scanRes.status})`,
          ].join("\n"),
          reply_markup: buildInlineKeyboard({ targetUrl: validated.sanitizedUrl, domain: validated.host }),
        };
      }

      if (scanRes.ok) {
        const data = await scanRes.json();
        if (data && data.gateway_reachable !== false && data.execution_mode !== "offline_replay") {
          return formatLiveGatewayVerdict(data, {
            host: validated.host,
            sanitizedUrl: validated.sanitizedUrl,
            hasPunycode: validated.hasPunycode,
            region: effectiveRegion,
            fromCacheCheck: false,
          });
        }
      }
    } catch {
      // Fall through cleanly to bounded static heuristic guard on network transport failure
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
    `Region: ${effectiveRegion}`,
    `Summary: ${staticRes.reason}`,
    "Mode: Static Heuristic Guard (Gateway Offline)",
  ].join("\n");

  return {
    ok: true,
    verdict: staticRes.verdict,
    host: validated.host,
    sanitizedUrl: validated.sanitizedUrl,
    region: effectiveRegion,
    mode: "static_heuristic_guard",
    reply_text: replyText,
    reply_markup: buildInlineKeyboard({ targetUrl: validated.sanitizedUrl, domain: validated.host }),
  };
}

/**
 * @param {string[]} tokens
 * @param {string} region
 */
function buildRpcRequestFromTokens(tokens, region) {
  const rawKind = String(tokens[0] || "").trim();
  const kindLower = rawKind.toLowerCase();
  const arg2 = String(tokens[1] || "").trim();
  const arg3 = String(tokens[2] || "").trim();

  let origin = null;
  let originHost = null;
  let rawPayload = arg3;

  if (arg2) {
    if (
      arg2.toLowerCase().startsWith("0x") ||
      (kindLower.startsWith("solana") && !arg2.includes(".") && !arg2.startsWith("http"))
    ) {
      rawPayload = arg2;
    } else {
      const val = validateTargetUrl(arg2, { defaultHttps: true });
      if (val.ok) {
        origin = val.sanitizedUrl;
        originHost = val.host;
      } else {
        rawPayload = arg2;
      }
    }
  }

  let method = rawKind;
  let params = [];

  if (kindLower === "permit2") {
    method = "eth_sendTransaction";
    const calldata = rawPayload.toLowerCase().startsWith("0x")
      ? rawPayload
      : `0x30f28b7a${"f".repeat(64)}`;
    params = [{ to: "0x000000000022D473030F116dDEE9F6B43aC78BA3", data: calldata }];
  } else if (kindLower === "seaport") {
    method = "eth_signTypedData_v4";
    params = [
      "0x2222222222222222222222222222222222222222",
      {
        primaryType: "OrderComponents",
        domain: {
          name: "Seaport",
          version: "1.6",
          verifyingContract: "0x0000000000000068F116a894984e2DB1123eB395",
        },
        message: {
          offerer: "0x2222222222222222222222222222222222222222",
          offer: [{ itemType: 2, token: "0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D" }],
          consideration: [],
        },
      },
    ];
  } else if (kindLower === "approve") {
    method = "eth_sendTransaction";
    const calldata = rawPayload.toLowerCase().startsWith("0x")
      ? rawPayload
      : `0x095ea7b3${"0".repeat(24)}${"de".repeat(20)}${"f".repeat(64)}`;
    params = [{ to: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", data: calldata }];
  } else if (kindLower === "solana") {
    method = "solana_signTransaction";
    params = [{ serialized_tx_b64: rawPayload || "AA==", transaction: rawPayload || "AA==" }];
  } else if (kindLower.startsWith("solana_")) {
    method = rawKind;
    if (kindLower === "solana_signalltransactions") {
      params = [
        {
          transactions_b64: rawPayload ? [rawPayload] : [],
          transactions: [rawPayload || "AA=="],
        },
      ];
    } else if (kindLower === "solana_signmessage") {
      params = [{ message: rawPayload || "Sign message" }];
    } else {
      params = [{ serialized_tx_b64: rawPayload || "AA==", transaction: rawPayload || "AA==" }];
    }
  } else if (kindLower === "eth_sign") {
    method = "eth_sign";
    params = ["0x2222222222222222222222222222222222222222", rawPayload || `0x${"11".repeat(32)}`];
  } else if (kindLower.startsWith("eth_signtypeddata")) {
    method = rawKind;
    params = ["0x2222222222222222222222222222222222222222", rawPayload || "{}"];
  } else {
    params = [{ to: "0x1111111111111111111111111111111111111111", data: rawPayload || "0x" }];
  }

  return {
    payload: {
      id: 1,
      method,
      params,
      origin,
      region,
      target_region: region,
    },
    origin,
    originHost,
    rawPayload,
  };
}

/**
 * Calls POST /v1/rpc for /tx and /rpc commands.
 * @param {string[]} tokens
 * @param {{ region?: string; env?: NodeJS.ProcessEnv; fetchImpl?: typeof fetch; timeoutMs?: number }} [options]
 */
export async function inspectRpcTxForTelegram(tokens, options = {}) {
  const env = options.env || process.env;
  const fetchImpl = options.fetchImpl || fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const effectiveRegion = normalizeRegion(options.region) || DEFAULT_REGION;

  if (!Array.isArray(tokens) || tokens.length === 0) {
    return {
      ok: true,
      verdict: "USAGE",
      mode: "command",
      reply_text: [
        "Usage: /tx <method_or_type> <origin_url> [calldata_or_b64]",
        "Examples:",
        "/tx permit2 https://arb-airdrop-claim.xyz",
        "/tx eth_sendTransaction https://app.uniswap.org 0x095ea7b3...",
        "/tx solana_signTransaction https://jup.ag <base64_tx>",
      ].join("\n"),
      reply_markup: buildInlineKeyboard(),
    };
  }

  const built = buildRpcRequestFromTokens(tokens, effectiveRegion);
  const reqBody = built.payload;

  if (hasConfiguredGateway(env)) {
    const gwBase = resolveUpstreamBase(env);
    const gwHeaders = buildGatewayHeaders(env);
    try {
      const res = await fetchImpl(`${gwBase}/v1/rpc`, {
        method: "POST",
        headers: gwHeaders,
        body: JSON.stringify(reqBody),
        redirect: "manual",
        cache: "no-store",
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (res.ok) {
        const data = await res.json();
        if (data && typeof data === "object") {
          const blocked = data.blocked === true;
          const rpcCode = data.error && typeof data.error === "object" ? data.error.code : null;
          const verdict = String(data.verdict || (blocked ? "BLOCKED" : "SAFE_PASS"));
          const codeNote = blocked ? ` (JSON-RPC ${rpcCode ?? -32000})` : "";
          const sim = data.simulation && typeof data.simulation === "object" ? data.simulation : {};
          const simMode = String(sim.mode || "static_only");
          const simRev = sim.reverted === true ? " [reverted]" : "";
          const tier = String(data.tier_executed || "tier0_local_sim");
          const stateDiffStr = formatStateDiff(data.state_diff);
          const intent = data.intent_mismatch && typeof data.intent_mismatch === "object" ? data.intent_mismatch : {};
          const reasons = Array.isArray(data.reasons) ? data.reasons : [];
          const warnings = Array.isArray(data.warnings) ? data.warnings : [];

          const lines = [
            `Vantage RPC Guard: ${verdict}${codeNote}`,
            `Method: ${reqBody.method}`,
            `Origin: ${built.originHost || "unspecified"} | Region: ${effectiveRegion}`,
            `Tier: ${tier} | Simulation: ${simMode}${simRev}`,
          ];
          if (stateDiffStr) lines.push(`State Diff: ${stateDiffStr}`);
          if (intent.detected) {
            lines.push(`Intent Mismatch: ${intent.summary || "Outcome diverges from claimed UI intent"}`);
          }
          if (reasons.length > 0) {
            lines.push(`Reasons: ${reasons.slice(0, 3).join("; ")}`);
          } else if (warnings.length > 0) {
            lines.push(`Warnings: ${warnings.slice(0, 3).join("; ")}`);
          }
          lines.push("Mode: Live Tier-0 RPC Guard");
          return {
            ok: true,
            verdict,
            blocked,
            rpc_code: blocked ? (rpcCode ?? -32000) : null,
            tier_executed: tier,
            simulation_mode: simMode,
            mode: "live_rpc_guard",
            reply_text: lines.join("\n"),
            reply_markup: buildInlineKeyboard({ targetUrl: built.origin, domain: built.originHost }),
          };
        }
      }
    } catch {
      // Fall through to static RPC fallback
    }
  }

  const methodLower = String(reqBody.method).toLowerCase();
  const rawLower = String(built.rawPayload || "").toLowerCase();
  const selector = rawLower.startsWith("0x") && rawLower.length >= 10 ? rawLower.slice(0, 10) : "";
  const reasonsStatic = [];
  if (methodLower === "eth_sign") reasonsStatic.push("Blind raw hash signature (eth_sign)");
  if (STATIC_DANGEROUS_SELECTORS[selector]) {
    reasonsStatic.push(`High-risk selector ${selector} (${STATIC_DANGEROUS_SELECTORS[selector]})`);
  }
  if (rawLower.includes("ffffffffffffffffffffffffffffffffffffffff")) {
    reasonsStatic.push("Unlimited approval sentinel detected");
  }
  if (methodLower === "solana_signalltransactions") {
    reasonsStatic.push("Multi-transaction Solana drain surface (solana_signAllTransactions)");
  }

  const blockedStatic = reasonsStatic.length > 0;
  const verdictStatic = blockedStatic ? "BLOCKED" : "SAFE_PASS";
  const lines = [
    `Vantage RPC Guard: ${verdictStatic}${blockedStatic ? " (JSON-RPC -32000)" : ""}`,
    `Method: ${reqBody.method}`,
    `Origin: ${built.originHost || "unspecified"} | Region: ${effectiveRegion}`,
    "Tier: static_rpc_fallback | Simulation: static_only",
  ];
  if (reasonsStatic.length > 0) lines.push(`Reasons: ${reasonsStatic.join("; ")}`);
  lines.push("Mode: Static RPC Guard (Gateway Offline)");

  return {
    ok: true,
    verdict: verdictStatic,
    blocked: blockedStatic,
    rpc_code: blockedStatic ? -32000 : null,
    tier_executed: "static_rpc_fallback",
    simulation_mode: "static_only",
    mode: "static_rpc_guard",
    reply_text: lines.join("\n"),
    reply_markup: buildInlineKeyboard({ targetUrl: built.origin, domain: built.originHost }),
  };
}

/**
 * Queries GET /v1/merkle/latest + POST /v1/merkle/proof for a domain.
 * @param {string} rawDomain
 * @param {{ env?: NodeJS.ProcessEnv; fetchImpl?: typeof fetch; timeoutMs?: number }} [options]
 */
export async function lookupMerkleProofForTelegram(rawDomain, options = {}) {
  const env = options.env || process.env;
  const fetchImpl = options.fetchImpl || fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  const val = validateTargetUrl(rawDomain || "", { defaultHttps: true });
  if (!val.ok) {
    return {
      ok: true,
      verdict: "USAGE",
      mode: "command",
      reply_text: "Usage: /merkle <domain> (example: /merkle arb-airdrop-claim.xyz)",
      reply_markup: buildInlineKeyboard(),
    };
  }

  const domain = val.host;
  const targetUrl = `https://${domain}/`;

  if (hasConfiguredGateway(env)) {
    const gwBase = resolveUpstreamBase(env);
    const gwHeaders = buildGatewayHeaders(env);
    try {
      const latestRes = await fetchImpl(`${gwBase}/v1/merkle/latest`, {
        method: "GET",
        headers: gwHeaders,
        redirect: "manual",
        cache: "no-store",
        signal: AbortSignal.timeout(timeoutMs),
      });
      const latestData = latestRes.ok ? await latestRes.json() : {};
      const epoch = latestData?.epoch ?? 1;
      const root = latestData?.root ?? null;
      const leafCount = latestData?.leaf_count ?? 0;

      const proofRes = await fetchImpl(`${gwBase}/v1/merkle/proof`, {
        method: "POST",
        headers: gwHeaders,
        body: JSON.stringify({ domain, epoch }),
        redirect: "manual",
        cache: "no-store",
        signal: AbortSignal.timeout(timeoutMs),
      });

      if (proofRes.ok) {
        const pdata = await proofRes.json();
        const verified = pdata?.verified === true;
        const proofList = Array.isArray(pdata?.proof) ? pdata.proof : [];
        const pRoot = pdata?.root || root || "none";
        const leaf = String(pdata?.leaf || "");
        return {
          ok: true,
          verdict: verified ? "VERIFIED" : "UNVERIFIED",
          mode: "live_merkle_proof",
          domain,
          root: pRoot,
          verified,
          reply_text: [
            `Vantage Merkle Proof: ${verified ? "VERIFIED" : "UNVERIFIED"}`,
            `Domain: ${domain}`,
            `Gateway Epoch: ${pdata?.epoch ?? epoch} | Leaves: ${pdata?.leaf_count ?? leafCount}`,
            `Epoch Root: ${pRoot}`,
            `Proof Depth: ${proofList.length} | Leaf: ${leaf ? `${leaf.slice(0, 18)}...` : "n/a"}`,
            `Chain ${EVM_CHAIN_ID} Registry (v3): ${REGISTRY_CONTRACT_ADDRESS}`,
            "Mode: Live Gateway Merkle Registry",
          ].join("\n"),
          reply_markup: buildInlineKeyboard({ targetUrl, domain }),
        };
      }

      if (proofRes.status === 404) {
        return {
          ok: true,
          verdict: "NOT_IN_EPOCH",
          mode: "live_merkle_not_found",
          domain,
          root,
          verified: false,
          reply_text: [
            "Vantage Merkle Proof: NOT IN CURRENT EPOCH",
            `Domain: ${domain}`,
            `Gateway Epoch: ${epoch} | Leaves: ${leafCount}`,
            `Latest Epoch Root: ${root || "no verified threat leaves anchored yet"}`,
            `Chain ${EVM_CHAIN_ID} Registry (v3): ${REGISTRY_CONTRACT_ADDRESS}`,
            "Mode: Live Gateway Merkle Registry",
          ].join("\n"),
          reply_markup: buildInlineKeyboard({ targetUrl, domain }),
        };
      }
    } catch {
      // Fall through cleanly
    }
  }

  return {
    ok: true,
    verdict: "OFFLINE",
    mode: "merkle_gateway_offline",
    domain,
    root: null,
    verified: false,
    reply_text: [
      "Vantage Merkle Registry: GATEWAY OFFLINE",
      `Domain: ${domain}`,
      `Chain ${EVM_CHAIN_ID} Registry (v3): ${REGISTRY_CONTRACT_ADDRESS}`,
      "Configure VANTAGE_API_BASE to query live /v1/merkle/latest and /v1/merkle/proof.",
    ].join("\n"),
    reply_markup: buildInlineKeyboard({ targetUrl, domain }),
  };
}

/**
 * Queries GET /v1/network/health + reports Finney NetUID 682, Chain 945, and 8 regions.
 * @param {{ chatRegion?: string; env?: NodeJS.ProcessEnv; fetchImpl?: typeof fetch; timeoutMs?: number }} [options]
 */
export async function getNetworkStatusForTelegram(options = {}) {
  const env = options.env || process.env;
  const fetchImpl = options.fetchImpl || fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const chatRegion = options.chatRegion || DEFAULT_REGION;

  let healthData = null;
  if (hasConfiguredGateway(env)) {
    const gwBase = resolveUpstreamBase(env);
    const gwHeaders = buildGatewayHeaders(env);
    try {
      const res = await fetchImpl(`${gwBase}/v1/network/health`, {
        method: "GET",
        headers: gwHeaders,
        redirect: "manual",
        cache: "no-store",
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (res.ok) {
        const parsed = await res.json();
        if (parsed && typeof parsed === "object" && parsed.gateway_reachable !== false) {
          healthData = parsed;
        }
      }
    } catch {
      healthData = null;
    }
  }

  if (healthData) {
    const engine = String(healthData.engine || "vantage");
    const netuid = healthData.netuid ?? FINNEY_NETUID;
    const finneyBlock = healthData.finney_block ?? healthData.block_number ?? FINNEY_REFERENCE_BLOCK;
    const epoch = healthData.epoch;
    const miners = healthData.miner_count ?? 0;
    const execMode = String(healthData.execution_mode || "live");
    return {
      ok: true,
      verdict: "ONLINE",
      mode: "live_network_health",
      reply_text: [
        `Vantage Network Status: ONLINE (${engine})`,
        `Finney Testnet: NetUID ${netuid} | Block #${finneyBlock}${epoch !== null && epoch !== undefined ? ` | Epoch ${epoch}` : ""}`,
        `Miners Active: ${miners} | Mode: ${execMode}`,
        `Subtensor EVM Chain ${EVM_CHAIN_ID}: VantageThreatRegistry v3 (${REGISTRY_CONTRACT_ADDRESS})`,
        `Active Regions (8): ${CANONICAL_REGIONS.join(", ")}`,
        `Your Chat Region: ${chatRegion}`,
      ].join("\n"),
      reply_markup: buildInlineKeyboard({ includeRegionSwitch: true }),
    };
  }

  return {
    ok: true,
    verdict: "OFFLINE",
    mode: "network_status_offline",
    reply_text: [
      "Vantage Network Status: GATEWAY STANDBY / OFFLINE",
      `Finney Testnet: NetUID ${FINNEY_NETUID} | Reference Block #${FINNEY_REFERENCE_BLOCK}`,
      `Subtensor EVM Chain ${EVM_CHAIN_ID}: VantageThreatRegistry v3 (${REGISTRY_CONTRACT_ADDRESS})`,
      `Canonical Regions (8): ${CANONICAL_REGIONS.join(", ")}`,
      `Your Chat Region: ${chatRegion}`,
    ].join("\n"),
    reply_markup: buildInlineKeyboard({ includeRegionSwitch: true }),
  };
}

export const TELEGRAM_HELP_TEXT = [
  "Vantage Guard Bot protects Web3 users before clicking dApp links or signing wallet RPC calls.",
  "Commands:",
  "/check <url> [REGION] or /scan <url> [REGION] - Inspect URL via Vantage two-step consensus",
  "/tx <method_or_type> <origin_or_raw> [calldata_or_b64] (alias /rpc) - Pre-sign Tier-0 EVM/SVM simulation",
  "/merkle <domain> - Verify Epoch Merkle root and Chain 945 proof",
  "/status - Live Gateway, Finney NetUID 682, and Chain 945 health",
  "/region [CODE] - View or switch your chat target region (8 canonical regions)",
  "Or paste any http:// or https:// URL directly in chat.",
].join("\n");

/**
 * @param {typeof fetch} fetchImpl
 * @param {string} botToken
 * @param {{ chatId: unknown; replyText: string; messageId?: number; replyMarkup?: unknown; callbackQueryId?: string; callbackToast?: string }} params
 */
async function dispatchTelegramApi(fetchImpl, botToken, params) {
  if (params.callbackQueryId) {
    try {
      await fetchImpl(`https://api.telegram.org/bot${botToken}/answerCallbackQuery`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          callback_query_id: params.callbackQueryId,
          text: params.callbackToast || "Done",
        }),
        signal: AbortSignal.timeout(3500),
      });
    } catch {
      // Non-fatal callback ack failure
    }
  }

  if (params.chatId === null || params.chatId === undefined || !params.replyText) {
    return false;
  }

  /** @type {Record<string, unknown>} */
  const body = {
    chat_id: params.chatId,
    text: params.replyText,
    disable_web_page_preview: true,
  };
  if (params.messageId !== undefined) body.reply_to_message_id = params.messageId;
  if (params.replyMarkup) body.reply_markup = params.replyMarkup;

  try {
    const tgRes = await fetchImpl(`https://api.telegram.org/bot${botToken}/sendMessage`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(3500),
    });
    return tgRes.ok;
  } catch {
    return false;
  }
}

/**
 * Processes one Telegram webhook update (message or callback_query).
 * @param {Record<string, unknown>} update
 * @param {{ env?: NodeJS.ProcessEnv; fetchImpl?: typeof fetch; lookupImpl?: typeof dns.lookup; timeoutMs?: number }} [options]
 */
export async function handleTelegramUpdate(update, options = {}) {
  const env = options.env || process.env;
  const fetchImpl = options.fetchImpl || fetch;
  const botToken = (env.TELEGRAM_BOT_TOKEN || "").trim();

  // Handle inline keyboard callback_query
  const cb = update?.callback_query && typeof update.callback_query === "object" ? update.callback_query : null;
  if (cb) {
    const cbId = typeof cb.id === "string" ? cb.id : "";
    const cbData = typeof cb.data === "string" ? cb.data.trim() : "";
    const cbMsg = cb.message && typeof cb.message === "object" ? cb.message : {};
    const cbChat = cbMsg.chat && typeof cbMsg.chat === "object" ? cbMsg.chat : {};
    const cbFrom = cb.from && typeof cb.from === "object" ? cb.from : {};
    const chatId = cbChat.id !== undefined ? cbChat.id : cbFrom.id ?? null;
    const currentRegion = getChatRegion(chatId);

    let verdict = "INFO";
    let mode = "callback";
    let replyText = "";
    let replyMarkup = null;
    let toast = "Updated";

    if (cbData.startsWith("merkle:")) {
      const domain = cbData.slice("merkle:".length).trim();
      const res = await lookupMerkleProofForTelegram(domain, options);
      verdict = res.verdict;
      mode = res.mode;
      replyText = res.reply_text;
      replyMarkup = res.reply_markup;
      toast = `Merkle: ${verdict}`;
    } else if (cbData === "region_menu") {
      verdict = "REGION_MENU";
      mode = "callback_region_menu";
      replyText = [
        `Select your target Vantage probe region (current: ${currentRegion}):`,
        `Supported: ${CANONICAL_REGIONS.join(", ")}`,
      ].join("\n");
      replyMarkup = buildRegionPickerKeyboard(currentRegion);
      toast = "Choose a region";
    } else if (cbData.startsWith("region:")) {
      const chosen = cbData.slice("region:".length).trim();
      const norm = normalizeRegion(chosen);
      if (norm) {
        setChatRegion(chatId, norm);
        verdict = "REGION_SET";
        mode = "callback_region_set";
        replyText = `Target Vantage region updated to ${norm} for this chat.`;
        replyMarkup = buildRegionPickerKeyboard(norm);
        toast = `Region set: ${norm}`;
      } else {
        verdict = "INVALID_REGION";
        mode = "callback_region_invalid";
        replyText = `Invalid region '${chosen}'. Choose one of: ${CANONICAL_REGIONS.join(", ")}`;
        replyMarkup = buildRegionPickerKeyboard(currentRegion);
        toast = "Invalid region";
      }
    } else if (cbData === "status") {
      const res = await getNetworkStatusForTelegram({ ...options, chatRegion: currentRegion });
      verdict = res.verdict;
      mode = res.mode;
      replyText = res.reply_text;
      replyMarkup = res.reply_markup;
      toast = `Status: ${verdict}`;
    } else {
      verdict = "IGNORED";
      mode = "noop";
      toast = "Unknown action";
    }

    let telegramSent = false;
    if (botToken && (cbId || (chatId !== null && replyText))) {
      telegramSent = await dispatchTelegramApi(fetchImpl, botToken, {
        chatId,
        replyText,
        replyMarkup,
        callbackQueryId: cbId || undefined,
        callbackToast: toast,
      });
    }

    return {
      ok: true,
      command: "callback_query",
      callback_data: cbData,
      verdict,
      mode,
      reply_text: replyText,
      reply_markup: replyMarkup,
      telegram_sent: telegramSent,
    };
  }

  const msg =
    (update?.message && typeof update.message === "object" ? update.message : null) ||
    (update?.edited_message && typeof update.edited_message === "object" ? update.edited_message : null);

  const rawText = typeof msg?.text === "string" ? msg.text : typeof msg?.caption === "string" ? msg.caption : "";
  const chatId = msg?.chat && typeof msg.chat === "object" ? msg.chat.id : null;
  const messageId = typeof msg?.message_id === "number" ? msg.message_id : undefined;
  const currentRegion = getChatRegion(chatId);

  const parsed = parseTelegramCommand(rawText);
  let verdict = "INFO";
  let replyText = "";
  let mode = "command";
  let replyMarkup = null;

  if (parsed.command === "start" || parsed.command === "help") {
    replyText = TELEGRAM_HELP_TEXT;
    replyMarkup = buildInlineKeyboard({ includeRegionSwitch: true });
  } else if (parsed.command === "check") {
    if (!parsed.rawUrl) {
      verdict = "USAGE";
      replyText = "Usage: /check <url> [REGION] or /scan <url> [REGION]";
      replyMarkup = buildInlineKeyboard({ includeRegionSwitch: true });
    } else {
      const checked = await checkUrlForTelegram(parsed.rawUrl, {
        ...options,
        region: parsed.region || currentRegion,
      });
      verdict = checked.verdict;
      replyText = checked.reply_text;
      mode = checked.mode;
      replyMarkup = checked.reply_markup;
    }
  } else if (parsed.command === "tx") {
    const txRes = await inspectRpcTxForTelegram(parsed.args, {
      ...options,
      region: currentRegion,
    });
    verdict = txRes.verdict;
    replyText = txRes.reply_text;
    mode = txRes.mode;
    replyMarkup = txRes.reply_markup;
  } else if (parsed.command === "merkle") {
    const mRes = await lookupMerkleProofForTelegram(parsed.arg || "", options);
    verdict = mRes.verdict;
    replyText = mRes.reply_text;
    mode = mRes.mode;
    replyMarkup = mRes.reply_markup;
  } else if (parsed.command === "status") {
    const sRes = await getNetworkStatusForTelegram({ ...options, chatRegion: currentRegion });
    verdict = sRes.verdict;
    replyText = sRes.reply_text;
    mode = sRes.mode;
    replyMarkup = sRes.reply_markup;
  } else if (parsed.command === "region") {
    if (!parsed.arg) {
      verdict = "REGION_INFO";
      replyText = [
        `Current Vantage target region: ${currentRegion}`,
        `Valid regions: ${CANONICAL_REGIONS.join(", ")}`,
        "Usage: /region APAC-SG or tap a button below.",
      ].join("\n");
      replyMarkup = buildRegionPickerKeyboard(currentRegion);
    } else {
      const norm = normalizeRegion(parsed.arg);
      if (norm) {
        setChatRegion(chatId, norm);
        verdict = "REGION_SET";
        replyText = `Target Vantage region set to ${norm} for this chat.`;
        replyMarkup = buildRegionPickerKeyboard(norm);
      } else {
        verdict = "INVALID_REGION";
        replyText = [
          `Unsupported region '${parsed.arg}'.`,
          `Choose one of: ${CANONICAL_REGIONS.join(", ")}`,
        ].join("\n");
        replyMarkup = buildRegionPickerKeyboard(currentRegion);
      }
    }
  } else {
    return {
      ok: true,
      command: "ignored",
      verdict: "IGNORED",
      mode: "noop",
      reply_text: "",
      reply_markup: null,
      telegram_sent: false,
    };
  }

  let telegramSent = false;
  if (botToken && chatId !== null && chatId !== undefined && replyText) {
    telegramSent = await dispatchTelegramApi(fetchImpl, botToken, {
      chatId,
      replyText,
      messageId,
      replyMarkup,
    });
  }

  return {
    ok: true,
    command: parsed.command,
    verdict,
    mode,
    reply_text: replyText,
    reply_markup: replyMarkup,
    telegram_sent: telegramSent,
  };
}
