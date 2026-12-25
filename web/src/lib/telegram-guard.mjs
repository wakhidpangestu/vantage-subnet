import crypto from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";
import { buildUpstreamHeaders, hasConfiguredGateway, resolveUpstreamBase } from "./gateway-proxy.mjs";
import { publicCheck } from "./public-check.mjs";
import { minersOpenedPage, NOT_OPENED_BY_MINERS } from "./vantage-contracts.mjs";

const MAX_STATIC_HTML_BYTES = 512 * 1024;
const DEFAULT_TIMEOUT_MS = 6000;
// A cached lookup is quick; a live scan opens the page from several networks and often takes 4 to 6 seconds.
const CHECK_TIMEOUT_MS = 4000;
const SCAN_TIMEOUT_MS = 11000;
const MAX_LINKS_PER_MESSAGE = 3;
const MAX_DETAIL_CHARS = 2400;
const TELEGRAM_API_TIMEOUT_MS = 8000;
const MAX_CALLBACK_DATA_BYTES = 64;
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
export const FINNEY_REFERENCE_BLOCK = 8664964;
export const REGISTRY_CONTRACT_ADDRESS = "0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F";
export const WORKBENCH_INSPECTOR_BASE = "https://vantage-subnet.vercel.app/workbench?tab=inspector";
export const WORKBENCH_MERKLE_BASE = "https://vantage-subnet.vercel.app/workbench?tab=telemetry";
export const TELEGRAM_BOT_URL = "https://t.me/vantage_subnet_bot";
export const TELEGRAM_BOT_HANDLE = "@vantage_subnet_bot";
export const FINNEY_EXPLORER_URL =
  "https://polkadot.js.org/apps/?rpc=wss%3A%2F%2Ftest.finney.opentensor.ai%3A443#/explorer/query/8664964";
export const CHAIN_945_CONTRACT_URL =
  "https://github.com/wakhidpangestu/vantage-subnet/blob/main/contracts/src/VantageThreatRegistry.sol";

const DEMO_THREATS = Object.freeze({
  "arb-airdrop-claim.xyz": {
    label: "Permit2 Geo-Cloak",
    region: "LATAM-BR",
    delta: 0.895,
    signals: ["Permit2.PermitSingle", "setApprovalForAll", "eth_signTypedData_v4"],
    summary:
      "Demo page imitating a geo-cloaked Permit2 drainer targeting Arbitrum USDC with max uint160 allowance (delta 90%).",
  },
  "blur-rewards-v2.app": {
    label: "Seaport BulkOrder",
    region: "EU-DE",
    delta: 0.912,
    signals: ["Seaport 1.6 OrderComponents", "BulkOrder zero-consideration"],
    summary:
      "Demo page imitating a geo-cloaked Seaport 1.6 BulkOrder drainer with empty consideration array (delta 91%).",
  },
  "usdc-vault-bonus.xyz": {
    label: "ERC20 Unlimited Approval",
    region: "APAC-VN",
    delta: 0.905,
    signals: ["ERC20.approve uint256.max", "unverified spender"],
    summary:
      "Demo page imitating a geo-cloaked ERC20 unlimited approval drainer targeting USDC holders (delta 91%).",
  },
  "jup-airdrop-claim.net": {
    label: "Solana signAllTransactions",
    region: "APAC-ID",
    delta: 0.934,
    signals: ["solana_signAllTransactions", "SPL SetAuthority"],
    summary: "Demo page imitating a geo-cloaked Solana multi-transaction SetAuthority drainer (delta 93%).",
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
  "0xa9059cbb": "ERC20.transfer",
});

const CHECKTX_SELECTORS = Object.freeze({
  "0x30f28b7a": {
    name: "Permit2.permitTransferFrom",
    risk: "CRITICAL",
    summary: "Authorizes Permit2 token transfer off-chain/on-chain; verify spender and token amount.",
  },
  "0xfb0f3ee1": {
    name: "Seaport.fulfillBasicOrder",
    risk: "CRITICAL",
    summary: "Executes Seaport NFT/token order; drainers use zero-consideration orders to steal assets.",
  },
  "0x095ea7b3": {
    name: "ERC20.approve",
    risk: "HIGH",
    summary: "Grants token spending allowance to a spender address; check for uint256.max unlimited approval.",
  },
  "0xa22cb465": {
    name: "setApprovalForAll",
    risk: "CRITICAL",
    summary: "Grants full operator control over an entire ERC-721/ERC-1155 NFT collection.",
  },
  "0xa9059cbb": {
    name: "ERC20.transfer",
    risk: "MEDIUM",
    summary: "Direct ERC-20 token transfer; verify the recipient address before signing.",
  },
});

const PROTECTED_WEB3_BRANDS = Object.freeze({
  metamask: ["metamask.io"],
  moonpay: ["moonpay.com", "moonpay.io"],
  ledger: ["ledger.com", "ledger.fr"],
  exodus: ["exodus.com", "exodus.io"],
  uniswap: ["uniswap.org", "uniswap.io"],
  opensea: ["opensea.io"],
  phantom: ["phantom.app", "phantom.com"],
  jupiter: ["jup.ag", "jup.eco"],
  trezor: ["trezor.io"],
  blur: ["blur.io"],
  arbitrum: ["arbitrum.io", "arbitrum.foundation"],
  coinbase: ["coinbase.com"],
  trustwallet: ["trustwallet.com"],
  raydium: ["raydium.io"],
  aave: ["aave.com"],
  lido: ["lido.fi"],
  pancakeswap: ["pancakeswap.finance", "pancake.xyz"],
  eigenlayer: ["eigenlayer.xyz"],
});

const OFFICIAL_SAFE_HOSTS = new Set([
  "vantage-subnet.vercel.app",
  "google.com",
  "www.google.com",
  "github.com",
  "www.github.com",
  "1inch.io",
  "compound.finance",
  "compound.xyz",
  "curve.fi",
  "ens.domains",
  "safe.global",
  "orca.so",
  "marinade.finance",
  "tensor.trade",
  "magiceden.io",
  "pendle.finance",
  "cow.fi",
  "morpho.org",
  "aerodrome.finance",
  "balancer.fi",
  "gmx.io",
  "ethena.fi",
  "stargate.finance",
  "hyperliquid.xyz",
  "polymarket.com",
]);

const FREE_HOST_SUFFIXES = [
  "sites.google.com",
  "gitbook.io",
  "webflow.io",
  "wixsite.com",
  "blogspot.com",
  "pages.dev",
  "netlify.app",
  "vercel.app",
];

const CRYPTO_ASSET_TOKENS = [
  "eth",
  "ethereum",
  "btc",
  "bitcoin",
  "usdt",
  "usdc",
  "sol",
  "solana",
  "bnb",
  "web3",
  "defi",
  "wallet",
  "crypto",
  "nft",
  "token",
  "airdrop",
  "staking",
  "stake",
];

const LURE_ACTION_TOKENS = [
  "login",
  "signin",
  "verify",
  "claim",
  "airdrop",
  "staking",
  "stake",
  "yield",
  "apy",
  "apr",
  "reward",
  "bonus",
  "connect",
  "restore",
  "seed",
  "mnemonic",
  "phrase",
  "recovery",
  "unlock",
  "wallet",
];

const CJK_CRYPTO_LURE_TERMS = [
  "\u8d28\u62bc",
  "\u5e74\u5316",
  "\u6536\u76ca",
  "\u7a7a\u6295",
  "\u94b1\u5305",
  "\u52a9\u8bb0\u8bcd",
  "\u79c1\u94a5",
  "\u767b\u5f55",
  "\u9a8c\u8bc1",
  "\u9886\u53d6",
];

const TYPOSQUAT_STOP_LABELS = new Set([
  "www",
  "app",
  "portal",
  "login",
  "cdn",
  "api",
  "docs",
  "help",
  "support",
  "blog",
  "mail",
  "static",
  "assets",
  "view",
  "example",
  "localhost",
  "google",
  "github",
  "gitbook",
  "webflow",
  "wixsite",
  "blogspot",
  "pages",
  "netlify",
  "vercel",
]);

function hostMatchesRoot(domain, root) {
  return domain === root || domain.endsWith(`.${root}`);
}

function isOfficialDomain(domain) {
  if (OFFICIAL_SAFE_HOSTS.has(domain)) return true;
  for (const root of OFFICIAL_SAFE_HOSTS) {
    if (root !== "google.com" && root !== "www.google.com" && root !== "vantage-subnet.vercel.app" && hostMatchesRoot(domain, root)) {
      return true;
    }
  }
  for (const roots of Object.values(PROTECTED_WEB3_BRANDS)) {
    if (roots.some((r) => hostMatchesRoot(domain, r))) return true;
  }
  return false;
}

function hasAsciiToken(haystackLower, token) {
  if (!token || !haystackLower.includes(token)) return false;
  let start = 0;
  while (true) {
    const idx = haystackLower.indexOf(token, start);
    if (idx === -1) return false;
    const end = idx + token.length;
    const leftOk = idx === 0 || !/[a-z0-9]/.test(haystackLower[idx - 1]);
    const rightOk = end === haystackLower.length || !/[a-z0-9]/.test(haystackLower[end]);
    if (leftOk && rightOk) return true;
    start = idx + 1;
  }
}

function damerauLevenshtein(a, b) {
  const n = a.length;
  const m = b.length;
  const d = Array.from({ length: n + 1 }, () => new Array(m + 1).fill(0));
  for (let i = 0; i <= n; i += 1) d[i][0] = i;
  for (let j = 0; j <= m; j += 1) d[0][j] = j;
  for (let i = 1; i <= n; i += 1) {
    for (let j = 1; j <= m; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let val = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        val = Math.min(val, d[i - 2][j - 2] + 1);
      }
      d[i][j] = val;
    }
  }
  return d[n][m];
}

/**
 * Deterministic brand-impersonation, free-host crypto lure, multi-hyphen, and typosquat detector.
 * @param {string} targetUrl
 * @param {string} domain
 * @param {string} [htmlText]
 */
export function analyzePhishingLure(targetUrl, domain, htmlText = "") {
  const normDomain = String(domain || "").trim().replace(/\.+$/, "").toLowerCase();
  if (!normDomain || isOfficialDomain(normDomain)) {
    return { isPhishing: false, riskScore: 0, signals: [] };
  }
  const signals = [];
  let rawScore = 0;
  const freeHost = FREE_HOST_SUFFIXES.find((s) => hostMatchesRoot(normDomain, s)) || null;
  let pathQuery = "";
  try {
    const u = new URL(targetUrl);
    pathQuery = decodeURIComponent(`${u.pathname}${u.search}`).toLowerCase();
  } catch {
    pathQuery = String(targetUrl || "").toLowerCase();
  }
  const titleMatch = String(htmlText || "").match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const titleLower = titleMatch ? titleMatch[1].replace(/\s+/g, " ").trim().toLowerCase() : "";
  const bodyLower = String(htmlText || "")
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .toLowerCase();
  const urlTitleSurface = `${pathQuery} ${titleLower}`;
  const fullSurface = `${pathQuery} ${titleLower} ${bodyLower}`;

  if (normDomain.split(".").some((lbl) => lbl.includes("---"))) {
    signals.push("suspicious_multi_hyphen_host");
    rawScore += 0.4;
  }

  const hasCjk = CJK_CRYPTO_LURE_TERMS.some((t) => fullSurface.includes(t));
  const hasLure = hasCjk || LURE_ACTION_TOKENS.some((t) => hasAsciiToken(fullSurface, t));
  const hasUrlTitleLure = hasCjk || LURE_ACTION_TOKENS.some((t) => hasAsciiToken(urlTitleSurface, t));

  let matchedBrand = false;
  for (const [brand, roots] of Object.entries(PROTECTED_WEB3_BRANDS)) {
    if (roots.some((r) => hostMatchesRoot(normDomain, r))) continue;
    const inDom =
      hasAsciiToken(normDomain, brand) ||
      (brand.length >= 6 && normDomain.split(".").some((l) => l.startsWith(brand) || l.endsWith(brand)));
    const inUrlOrTitle = hasAsciiToken(pathQuery, brand) || hasAsciiToken(titleLower, brand);
    if (inDom || (inUrlOrTitle && (freeHost !== null || hasUrlTitleLure))) {
      signals.push(`brand_impersonation:${brand}`);
      rawScore += 0.5;
      matchedBrand = true;
      continue;
    }
    if (freeHost === null && brand.length >= 5) {
      const labels = normDomain.split(".").filter(Boolean);
      const isTypo = labels.slice(0, -1).some((lbl) =>
        lbl.split("-").some((part) => {
          if (part.length < 5 || !/^[a-z0-9]+$/.test(part) || TYPOSQUAT_STOP_LABELS.has(part) || part === brand) {
            return false;
          }
          const dist = damerauLevenshtein(part, brand);
          const maxDist = brand.length >= 8 && part.length >= 7 ? 2 : 1;
          return dist > 0 && dist <= maxDist;
        }),
      );
      if (isTypo) {
        signals.push(`typosquat:${brand}`);
        rawScore += 0.8;
      }
    }
  }

  if (freeHost !== null) {
    const hasCrypto = matchedBrand || CRYPTO_ASSET_TOKENS.some((t) => hasAsciiToken(fullSurface, t));
    if (matchedBrand || (hasCrypto && hasLure)) {
      signals.push(`free_host_crypto_lure:${freeHost}`);
      rawScore += 0.45;
    }
  }

  const isPhishing = signals.length > 0;
  return {
    isPhishing,
    riskScore: isPhishing ? Math.min(1, Math.max(0.75, rawScore)) : 0,
    signals,
  };
}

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
export function buildWorkbenchUrl(targetUrl, region = null) {
  if (typeof targetUrl === "string" && (targetUrl.startsWith("http://") || targetUrl.startsWith("https://"))) {
    const reg = region ? `&region=${encodeURIComponent(region)}` : "";
    return `${WORKBENCH_INSPECTOR_BASE}&url=${encodeURIComponent(targetUrl)}${reg}`;
  }
  return WORKBENCH_INSPECTOR_BASE;
}

const SCAN_PRESETS = Object.freeze({
  uniswap: ["Uniswap Clean", "https://app.uniswap.org"],
  permit2: ["Permit2 Drainer", "https://arb-airdrop-claim.xyz"],
  moonpay: ["MoonPay Phishing", "https://portal-moonpay-----cdn.gitbook.io"],
  gsites: ["Google Sites Lure", "https://sites.google.com/view/yp9aoek7/ledger-%E8%B4%A8%E6%8A%BCeth"],
});

const REGION_NAMES = Object.freeze({
  "APAC-ID": "Indonesia",
  "APAC-SG": "Singapore",
  "APAC-VN": "Vietnam",
  "EU-DE": "Germany",
  "EU-GB": "United Kingdom",
  "US-DC": "US, Washington DC",
  "US-EAST": "US, East",
  "LATAM-BR": "Brazil",
});

// The reply handler recognises these prompts by their wording. The region travels in the text because
// a serverless instance may not remember the chat.
const FORCE_REPLY_SCAN_PROMPT = "Paste a suspicious URL or domain, for example exodue.com";
const FORCE_REPLY_CHECKTX_PROMPT = "Paste 0x hex calldata or a 4-byte selector, for example 0x095ea7b3";
const FORCE_REPLY_MERKLE_PROMPT =
  "Enter a domain to look up in the threat registry, for example arb-airdrop-claim.xyz";

const BUTTON_LABEL_MAP = Object.freeze({
  "scan url": "menu_scan",
  "decode tx": "menu_checktx",
  "live netuid 682": "telemetry",
  "merkle proof": "menu_merkle",
  "check a link": "menu_scan",
  "read a transaction": "menu_checktx",
  region: "menu_region",
  "switch region": "menu_region",
  menu: "menu",
});

export function buildMerkleWorkbenchUrl(domain = null) {
  const cleanDom = String(domain || "").trim().toLowerCase();
  if (cleanDom) {
    return `${WORKBENCH_MERKLE_BASE}&domain=${encodeURIComponent(cleanDom)}#merkle-registry`;
  }
  return `${WORKBENCH_MERKLE_BASE}#merkle-registry`;
}

/**
 * Normalize TELEGRAM_BOT_TOKEN defensively:
 * - Trim outer whitespace
 * - Strip accidental surrounding single or double quotes
 * - Strip accidental leading `bot` prefix before numeric bot ID (e.g. `bot123456:ABC...`)
 * @param {string | null | undefined} rawToken
 * @returns {string}
 */
export function normalizeTelegramBotToken(rawToken) {
  let token = String(rawToken || "").trim();
  while (
    token.length >= 2 &&
    ((token.startsWith('"') && token.endsWith('"')) ||
      (token.startsWith("'") && token.endsWith("'")))
  ) {
    token = token.slice(1, -1).trim();
  }
  token = token.replace(/^bot(?=\d+:)/i, "").trim();
  return token;
}

/**
 * Truncate callback_data safely on UTF-8 codepoint boundaries to at most maxBytes.
 * @param {string} value
 * @param {number} [maxBytes]
 * @returns {string}
 */
export function clampCallbackData(value, maxBytes = MAX_CALLBACK_DATA_BYTES) {
  const str = String(value || "").trim();
  if (!str || maxBytes <= 0) return "";
  if (Buffer.byteLength(str, "utf8") <= maxBytes) return str;
  let out = "";
  let used = 0;
  for (const ch of str) {
    const chBytes = Buffer.byteLength(ch, "utf8");
    if (used + chBytes > maxBytes) break;
    out += ch;
    used += chBytes;
  }
  return out;
}

/**
 * Ensure every button with callback_data in an inline keyboard obeys Telegram's 1..64 UTF-8 byte limit.
 * @param {Array<Array<Record<string, unknown>>>} rows
 */
function sanitizeInlineKeyboardRows(rows) {
  const cleanRows = [];
  for (const row of rows) {
    const cleanRow = [];
    for (const btn of row) {
      if (btn && typeof btn === "object" && "callback_data" in btn) {
        const safe = clampCallbackData(String(btn.callback_data || ""), MAX_CALLBACK_DATA_BYTES);
        if (!safe) continue;
        cleanRow.push({ ...btn, callback_data: safe });
      } else if (btn) {
        cleanRow.push(btn);
      }
    }
    if (cleanRow.length > 0) cleanRows.push(cleanRow);
  }
  return { inline_keyboard: cleanRows };
}

export function buildMenuKeyboard(currentRegion = DEFAULT_REGION) {
  return sanitizeInlineKeyboardRows([
    [
      { text: "Check a link", callback_data: "menu:scan" },
      { text: "Read a transaction", callback_data: "menu:checktx" },
    ],
    [
      { text: "Network status", callback_data: "telemetry" },
      { text: "Threat registry", callback_data: "menu:merkle" },
    ],
    [
      { text: `Region: ${REGION_NAMES[currentRegion] || currentRegion}`, callback_data: "menu:region" },
      { text: "Add to a group", url: `${TELEGRAM_BOT_URL}?startgroup=true` },
    ],
  ]);
}

export function buildScanPresetsKeyboard(region = DEFAULT_REGION) {
  return sanitizeInlineKeyboardRows([
    [
      { text: "Real: Uniswap", callback_data: "scan_preset:uniswap" },
      { text: "Demo: drainer", callback_data: "scan_preset:permit2" },
    ],
    [
      { text: "Fake MoonPay", callback_data: "scan_preset:moonpay" },
      { text: "Fake Ledger", callback_data: "scan_preset:gsites" },
    ],
    [
      { text: "Paste a link", callback_data: `prompt:scan:${region}` },
      { text: "Menu", callback_data: "menu:home" },
    ],
  ]);
}

export function buildChecktxPresetsKeyboard() {
  return sanitizeInlineKeyboardRows([
    [
      { text: "Permit2 transfer", callback_data: "checktx:0x30f28b7a" },
      { text: "Seaport order", callback_data: "checktx:0xfb0f3ee1" },
    ],
    [
      { text: "Token approval", callback_data: "checktx:0x095ea7b3" },
      { text: "NFT approval", callback_data: "checktx:0xa22cb465" },
    ],
    [
      { text: "Paste data", callback_data: "prompt:checktx" },
      { text: "Menu", callback_data: "menu:home" },
    ],
  ]);
}

export function buildMerklePresetsKeyboard() {
  return sanitizeInlineKeyboardRows([
    [
      { text: "arb-airdrop-claim.xyz", callback_data: "merkle:arb-airdrop-claim.xyz" },
      { text: "portal-moonpay-----cdn.gitbook.io", callback_data: "merkle:portal-moonpay-----cdn.gitbook.io" },
    ],
    [
      { text: "sites.google.com", callback_data: "merkle:sites.google.com" },
      { text: "Enter a domain", callback_data: "prompt:merkle" },
    ],
    [
      { text: "Open registry", url: buildMerkleWorkbenchUrl() },
      { text: "Menu", callback_data: "menu:home" },
    ],
  ]);
}

/**
 * @param {{ targetUrl?: string | null; domain?: string | null; region?: string | null; includeRegionSwitch?: boolean }} [opts]
 */
export function buildInlineKeyboard(opts = {}) {
  const { targetUrl = null, domain = null, region = null, includeRegionSwitch = true } = opts;
  const rows = [];
  /** @type {Array<Record<string, unknown>>} */
  const topRow = [{ text: targetUrl ? "Full report" : "Open Workbench", url: buildWorkbenchUrl(targetUrl, region) }];
  if (domain) {
    const cleanDom = String(domain).trim().toLowerCase();
    if (cleanDom) {
      const merkleCallback = `merkle:${cleanDom}`;
      if (Buffer.byteLength(merkleCallback, "utf8") <= MAX_CALLBACK_DATA_BYTES) {
        topRow.push({ text: "Registry proof", callback_data: merkleCallback });
      } else {
        topRow.push({ text: "Registry proof", url: buildMerkleWorkbenchUrl(cleanDom) });
      }
    }
  }
  rows.push(topRow);

  if (targetUrl) {
    const others = ["APAC-SG", "EU-DE", "APAC-ID"].filter((code) => code !== (region || DEFAULT_REGION)).slice(0, 2);
    rows.push(others.map((code) => ({ text: `Scan from ${REGION_NAMES[code]}`, callback_data: `rescan:${code}` })));
    rows.push([{ text: "Menu", callback_data: "menu:home" }]);
    return sanitizeInlineKeyboardRows(rows);
  }

  rows.push([
    { text: "Finney Explorer", url: FINNEY_EXPLORER_URL },
    { text: "Chain 945 Contract", url: CHAIN_945_CONTRACT_URL },
  ]);

  if (includeRegionSwitch) {
    rows.push([
      { text: "Region", callback_data: "menu:region" },
      { text: "Menu", callback_data: "menu:home" },
    ]);
  }
  return sanitizeInlineKeyboardRows(rows);
}

/**
 * @param {string} currentRegion
 */
export function buildRegionPickerKeyboard(currentRegion) {
  const rows = [];
  let pair = [];
  for (const code of CANONICAL_REGIONS) {
    pair.push({
      text: code === currentRegion ? `\u2713 ${REGION_NAMES[code]}` : REGION_NAMES[code],
      callback_data: `region:${code}`,
    });
    if (pair.length === 2) {
      rows.push(pair);
      pair = [];
    }
  }
  if (pair.length > 0) rows.push(pair);
  rows.push([
    { text: "Check a link", callback_data: `prompt:scan:${currentRegion}` },
    { text: "Menu", callback_data: "menu:home" },
  ]);
  return sanitizeInlineKeyboardRows(rows);
}

/**
 * Constant-time verification of X-Telegram-Bot-Api-Secret-Token.
 * Fails closed when TELEGRAM_WEBHOOK_SECRET is unset in production or preview environments;
 * allows unset secret only in explicit local dev/test environments.
 * @param {Headers} headers
 * @param {NodeJS.ProcessEnv} [env]
 */
export function verifyTelegramWebhookSecret(headers, env = process.env) {
  const configured = (env.TELEGRAM_WEBHOOK_SECRET || "").trim();
  if (!configured) {
    const isProductionOrPreview =
      env.NODE_ENV === "production" ||
      env.VERCEL_ENV === "production" ||
      env.VERCEL_ENV === "preview";
    return !isProductionOrPreview;
  }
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
    /^\/(start|menu|help|check|scan|tx|rpc|checktx|merkle|status|telemetry|region)(?:@[A-Za-z0-9_]+)?(?:\s+([\s\S]+))?$/i,
  );
  if (cmdMatch) {
    const rawCmd = cmdMatch[1].toLowerCase();
    const rest = (cmdMatch[2] || "").trim();
    const tokens = rest ? rest.split(/\s+/) : [];

    if (rawCmd === "start" || rawCmd === "menu" || rawCmd === "help" || rawCmd === "status" || rawCmd === "telemetry") {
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
    if (rawCmd === "checktx") {
      return {
        command: "checktx",
        rawCommand: rawCmd,
        args: tokens,
        rawUrl: null,
        arg: tokens[0] || rest || null,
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

  const buttonCmd = BUTTON_LABEL_MAP[text.toLowerCase()];
  if (buttonCmd) {
    return { command: buttonCmd, args: [], rawUrl: null, arg: null, region: null };
  }

  const firstTok = text.split(/\s+/)[0] || "";
  if (/^0x[0-9a-f]{8,}$/i.test(firstTok)) {
    return {
      command: "checktx",
      rawCommand: "hex",
      args: [firstTok],
      rawUrl: null,
      arg: firstTok,
      region: null,
    };
  }

  const urlMatch = text.match(/https?:\/\/[^\s<>()"']+/i);
  if (urlMatch) {
    const found = urlMatch[0].replace(/[.,;:!?]+$/, "");
    return {
      command: "check",
      rawCommand: "url",
      args: [found],
      rawUrl: found,
      arg: found,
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
  const demo = DEMO_THREATS[host.toLowerCase()];
  if (!demo) return null;
  const replyText = [
    "Vantage Guard: HIGH RISK DRAINER (demo page, not a live site)",
    `Target: ${host}`,
    `Region: ${region} (Demo Region: ${demo.region})`,
    `Summary: ${demo.summary}`,
    `Signals: ${demo.signals.join(", ")}`,
    `Gateway Note: ${httpNote}`,
    "Mode: Built-in demo case. No live site was scanned.",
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
    const phish = analyzePhishingLure(currentUrl, bareHost, htmlText);
    if (phish.isPhishing) {
      for (const sig of phish.signals) {
        if (!signals.includes(sig)) signals.push(sig);
      }
      return {
        verdict: "HIGH RISK PHISHING",
        signals,
        hasPunycode: finalValidation.hasPunycode,
        reason: `Phishing / brand-impersonation lure detected (${phish.signals.join(", ")}).`,
        httpStatus: res.status,
        reachable: true,
      };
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
      data.verdict === "CLOAKED_DRAINER" ||
      data.verdict === "BLOCKED_CLOAKED_DRAINER" ||
      data.verdict === "BLOCKED_PUNYCODE_HOMOGRAPH",
  );
  const delta = Number(data.cloaking_delta || 0);
  const riskScore = Number(data.risk_score || 0);
  const statusClass = String(data.status_class || (isCloaked ? "cloaked_malicious" : "clean"));
  const isPhishing =
    !isCloaked &&
    (statusClass === "phishing_risk" ||
      statusClass === "brand_impersonation" ||
      data.verdict === "BLOCKED_PHISHING_RISK" ||
      riskScore >= 0.5 ||
      data.blocked === true);
  const signals = Array.isArray(data.drainer_signals) ? data.drainer_signals : [];
  const verdict = isCloaked
    ? "HIGH RISK DRAINER"
    : isPhishing
      ? "HIGH RISK PHISHING"
      : statusClass === "waf_challenge" || statusClass === "waf_blocked"
        ? "CAUTION"
        : minersOpenedPage(data)
          ? "SAFE"
          : "UNVERIFIED";

  let summary;
  const sigNote = signals.length ? ` Signals: ${signals.slice(0, 4).join(", ")}.` : "";
  if (isCloaked) {
    summary =
      data.punycode_homograph || data.verdict === "BLOCKED_PUNYCODE_HOMOGRAPH"
        ? `IDN punycode homograph or cloaked drainer detected.${sigNote}`
        : `Geo-cloaking detected (delta ${Math.round(delta * 100)}%).${sigNote}`;
  } else if (isPhishing) {
    summary = `Phishing / brand-impersonation risk detected (risk ${Math.round(riskScore * 100)}%, delta ${Math.round(delta * 100)}%).${sigNote}`;
  } else if (statusClass === "waf_challenge" || statusClass === "waf_blocked") {
    summary = "Site returned a WAF/challenge page without clean baseline parity.";
  } else if (verdict === "SAFE") {
    summary = `Consistent across US-DC and ${region} vantage (delta ${Math.round(delta * 100)}%).`;
  } else {
    summary = `Nothing suspicious found from cloud servers. ${NOT_OPENED_BY_MINERS}`;
  }

  const lines = [
    `Vantage Guard: ${verdict}`,
    `Target: ${host}${hasPunycode ? " (Warning: IDN punycode xn-- lookalike)" : ""}`,
    `Region: ${region}`,
    `Risk Score: ${(riskScore * 100).toFixed(0)}% | Cloaking Delta: ${(delta * 100).toFixed(2)}%`,
    `Summary: ${summary}`,
  ];
  const tier = data.tier_executed || data.execution_mode;
  if (tier) lines.push(`Tier: ${tier}`);
  const rc = data.registry_commitment;
  if (rc && typeof rc === "object" && (rc.report_id || rc.domain_hash)) {
    lines.push(`Registry Commitment: ${String(rc.report_id || rc.domain_hash).slice(0, 18)}...`);
  }
  const consensus = minersOpenedPage(data);
  const source = consensus ? "Live Gateway Consensus" : "Live Gateway";
  lines.push(fromCacheCheck ? `Mode: ${source} (Cache Hit)` : `Mode: ${source}`);

  return {
    ok: true,
    verdict,
    host,
    sanitizedUrl,
    region,
    mode: consensus ? "live_gateway_consensus" : "live_gateway_single_host",
    signals,
    cloaked: isCloaked,
    homograph: Boolean(data.punycode_homograph || data.verdict === "BLOCKED_PUNYCODE_HOMOGRAPH"),
    status_class: statusClass,
    reply_text: lines.join("\n"),
    reply_markup: buildInlineKeyboard({ targetUrl: sanitizedUrl, domain: host, region }),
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

// Same limit as the browser extension: jupyter.org scores 0.9973.
const NAME_MODEL_AGREES = 0.998;

/**
 * @param {Record<string, any>} result
 * @param {Record<string, any> | null} listed
 */
function applyListKnowledge(result, listed) {
  if (!listed?.ok) return result;
  const signals = Array.isArray(result.signals) ? result.signals : [];
  const nameOnly = signals.length > 0 && signals.every((sig) => /^(brand_impersonation|typosquat|suspicious_multi)/.test(sig));
  if (listed.known_site === true && result.verdict === "HIGH RISK PHISHING" && nameOnly) {
    return {
      ...result,
      verdict: "UNVERIFIED",
      reply_text: result.reply_text
        .replace("Vantage Guard: HIGH RISK PHISHING", "Vantage Guard: UNVERIFIED")
        .concat("\nNote: an established site whose name only resembles another brand."),
    };
  }
  // The gateway matches brand names loosely (jupyter.org for Jupiter). When the name model sees no copy
  // of a listed phishing name, that is a reason to check the address, not to call the site phishing.
  if (result.verdict === "HIGH RISK PHISHING" && nameOnly && Number(listed.domain_model?.score) < NAME_MODEL_AGREES) {
    return {
      ...result,
      verdict: "CAUTION",
      lookalike: true,
      reply_text: result.reply_text
        .replace("Vantage Guard: HIGH RISK PHISHING", "Vantage Guard: CAUTION")
        .concat("\nNote: only the name resembles a wallet brand."),
    };
  }
  // Big real sites test for automated browsers to keep bots out, so that alone is not a drainer there.
  const botCheckOnly = signals.length > 0 && signals.every((sig) => sig === "cloaking:webdriver");
  if (listed.known_site === true && result.verdict === "HIGH RISK DRAINER" && botCheckOnly && !result.homograph) {
    return {
      ...result,
      verdict: "CAUTION",
      cloaked: false,
      bot_check: true,
      reply_text: result.reply_text
        .replace("Vantage Guard: HIGH RISK DRAINER", "Vantage Guard: CAUTION")
        .concat("\nNote: an established site that checks for bots."),
    };
  }
  if (result.verdict === "UNVERIFIED" && String(listed.verdict || "").startsWith("CAUTION_")) {
    return {
      ...result,
      verdict: "CAUTION",
      lookalike: true,
      reply_text: result.reply_text
        .replace("Vantage Guard: UNVERIFIED", "Vantage Guard: CAUTION")
        .concat(`\nBlocklists: ${listed.reason}`),
    };
  }
  return listed.known_site === true ? { ...result, known_site: true } : result;
}

/**
 * Public phishing blocklists first, then the two-step live lookup (GET /v1/check -> POST /v1/scan)
 * with explicit HTTP 422 policy handling. A listed page is never fetched.
 * @param {string} rawUrl
 * @param {{ region?: string; env?: NodeJS.ProcessEnv; fetchImpl?: typeof fetch; lookupImpl?: typeof dns.lookup; publicCheckImpl?: (url: string) => Promise<Record<string, any> | null>; timeoutMs?: number }} [options]
 */
export async function checkUrlForTelegram(rawUrl, options = {}) {
  const env = options.env || process.env;
  const fetchImpl = options.fetchImpl || fetch;
  const checkTimeoutMs = options.timeoutMs ?? CHECK_TIMEOUT_MS;
  const scanTimeoutMs = options.timeoutMs ?? SCAN_TIMEOUT_MS;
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

  // A caller that injects its own fetch (tests) must not reach the real blocklists.
  const lookup = options.publicCheckImpl || (options.fetchImpl ? null : publicCheck);
  const listed = lookup ? await lookup(validated.sanitizedUrl).catch(() => null) : null;
  if (listed?.blocked) {
    return {
      ok: true,
      verdict: "BLOCKED",
      host: validated.host,
      sanitizedUrl: validated.sanitizedUrl,
      region: effectiveRegion,
      mode: "public_blocklist",
      reply_text: [
        "Vantage Guard: BLOCKED (Known Phishing Site)",
        `Target: ${validated.host}`,
        `Reason: ${listed.reason}`,
        "Do not connect a wallet or sign anything there.",
        "Mode: Public Blocklists (MetaMask + Scam Sniffer)",
      ].join("\n"),
      reply_markup: buildInlineKeyboard({ targetUrl: validated.sanitizedUrl, domain: validated.host }),
    };
  }

  // The lists also know when a name merely resembles listed phishing sites, and when a site is well known.
  const settle = (result) => applyListKnowledge(result, listed);
  let gatewayAnswered = false;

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
        signal: AbortSignal.timeout(checkTimeoutMs),
      });

      gatewayAnswered = checkRes.status < 500;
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
            return settle(formatLiveGatewayVerdict(checkData, {
              host: validated.host,
              sanitizedUrl: validated.sanitizedUrl,
              hasPunycode: validated.hasPunycode,
              region: effectiveRegion,
              fromCacheCheck: true,
            }));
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
        signal: AbortSignal.timeout(scanTimeoutMs),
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
          return settle(formatLiveGatewayVerdict(data, {
            host: validated.host,
            sanitizedUrl: validated.sanitizedUrl,
            hasPunycode: validated.hasPunycode,
            region: effectiveRegion,
            fromCacheCheck: false,
          }));
        }
      }
    } catch {
      // Fall through cleanly to bounded static heuristic guard on network transport failure
    }
  }

  const staticRes = await inspectUrlStatic(validated.sanitizedUrl, {
    fetchImpl,
    lookupImpl: options.lookupImpl,
    timeoutMs: options.timeoutMs ?? CHECK_TIMEOUT_MS,
  });

  // Without the gateway there is no cross-region comparison, so a quiet page is unverified.
  const offlineVerdict = staticRes.verdict === "SAFE" ? "UNVERIFIED" : staticRes.verdict;
  const replyText = [
    `Vantage Guard: ${offlineVerdict}`,
    `Target: ${validated.host}${staticRes.hasPunycode ? " (Warning: IDN punycode xn--)" : ""}`,
    `Region: ${effectiveRegion}`,
    `Summary: ${staticRes.reason}`,
    ...(listed?.ok ? [`Blocklists: ${listed.reason}`] : []),
    `Mode: Static Heuristic Guard (${gatewayAnswered ? "Live Scan Did Not Finish" : "Gateway Offline"})`,
  ].join("\n");

  return settle({
    ok: true,
    signals: staticRes.signals,
    scan_finished: false,
    reachable: staticRes.reachable,
    verdict: offlineVerdict,
    host: validated.host,
    sanitizedUrl: validated.sanitizedUrl,
    region: effectiveRegion,
    mode: "static_heuristic_guard",
    reply_text: replyText,
    reply_markup: buildInlineKeyboard({ targetUrl: validated.sanitizedUrl, domain: validated.host }),
  });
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
  // Offline, "nothing matched" is not a safety verdict: no simulation or cloaking check ran.
  const verdictStatic = blockedStatic ? "BLOCKED" : "UNVERIFIED";
  const lines = [
    `Vantage RPC Guard: ${verdictStatic}${blockedStatic ? " (JSON-RPC -32000)" : ""}`,
    `Method: ${reqBody.method}`,
    `Origin: ${built.originHost || "unspecified"} | Region: ${effectiveRegion}`,
    "Tier: static_rpc_fallback | Simulation: static_only",
  ];
  lines.push(
    reasonsStatic.length > 0
      ? `Reasons: ${reasonsStatic.join("; ")}`
      : "No static red flag, but this transaction was not simulated. Do not treat it as safe.",
  );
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
    const finneyBlock = healthData.finney_block ?? healthData.block_number;
    const epoch = healthData.epoch;
    const miners = healthData.miner_count ?? 0;
    const execMode = String(healthData.execution_mode || "live");
    return {
      ok: true,
      verdict: "ONLINE",
      mode: "live_network_health",
      reply_text: [
        `Vantage Network Status: ONLINE (${engine})`,
        `Finney Testnet: NetUID ${netuid}${finneyBlock ? ` | Block #${finneyBlock}` : ""}${epoch !== null && epoch !== undefined ? ` | Epoch ${epoch}` : ""}`,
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
  `Vantage Guard (${TELEGRAM_BOT_HANDLE})`,
  "Send me a link before you open it. I check two public phishing lists, then ask miners on other networks whether the site shows them the same page.",
  "",
  "In this chat: paste a link, or forward the message it came in.",
  "In a group: reply /check to a message. Make me an admin and I also warn when someone posts a dangerous link. I stay quiet about the rest.",
  "",
  "All commands:",
  "/check <url> [REGION] or /scan: check a link",
  "/tx <type> <site> [data] or /rpc: test what a wallet request would do",
  "/checktx <0x data>: read transaction data",
  "/merkle <domain>: look up the threat registry",
  "/status and /telemetry: network health and miners",
  "/region [CODE]: choose where pages are compared from",
].join("\n");

const BOT_COMMANDS = [
  { command: "check", description: "Check a link, or reply to a message with it" },
  { command: "checktx", description: "Read transaction data" },
  { command: "region", description: "Choose where pages are compared from" },
  { command: "status", description: "Network health" },
  { command: "help", description: "What this bot can do" },
];

/**
 * Decodes EVM function selector / calldata for /checktx.
 * @param {string} rawInput
 */
export function decodeCalldataForTelegram(rawInput) {
  const cleaned = String(rawInput || "").trim().toLowerCase();
  if (!cleaned) {
    return {
      ok: true,
      verdict: "USAGE",
      mode: "command",
      reply_text:
        "Usage: /checktx <selector_or_calldata>\nSupported selectors: 0x30f28b7a (Permit2), 0xfb0f3ee1 (Seaport), 0x095ea7b3 (ERC20 approve), 0xa22cb465 (setApprovalForAll), 0xa9059cbb (ERC20 transfer).",
      reply_markup: buildInlineKeyboard({ includeRegionSwitch: true }),
    };
  }
  const hex = cleaned.startsWith("0x") ? cleaned : `0x${cleaned}`;
  if (!/^0x[0-9a-f]{8,}$/.test(hex)) {
    return {
      ok: true,
      verdict: "INVALID_CALLDATA",
      mode: "command",
      reply_text: "Invalid selector or calldata. Provide at least a 4-byte hex selector (e.g. 0x30f28b7a).",
      reply_markup: buildInlineKeyboard({ includeRegionSwitch: true }),
    };
  }
  if (hex.length === 42 || hex.length === 66) {
    return {
      ok: true,
      verdict: "NOT_CALLDATA",
      mode: "command",
      reply_text: [
        hex.length === 42 ? "That is an address, not transaction data" : "That is a transaction hash, not transaction data",
        "Paste the data field from the wallet popup. It starts with 0x and a 4-byte selector.",
      ].join("\n"),
      reply_markup: buildInlineKeyboard({ includeRegionSwitch: true }),
    };
  }
  const selector = hex.slice(0, 10);
  const spec = CHECKTX_SELECTORS[selector];
  const argsHex = hex.slice(10);
  const lines = [
    `Vantage Calldata Decoder: ${spec ? spec.name : `Unknown selector (${selector})`}`,
    `Selector: ${selector} | Risk: ${spec ? spec.risk : "UNKNOWN"}`,
  ];
  if (spec) {
    lines.push(`Summary: ${spec.summary}`);
  }
  if (argsHex.length >= 64) {
    const word0Addr = `0x${argsHex.slice(24, 64)}`;
    lines.push(`Word[0] Address: ${word0Addr}`);
  }
  if (argsHex.length >= 128) {
    const word1 = argsHex.slice(64, 128);
    if (word1 === "f".repeat(64)) {
      lines.push("Word[1] Value: UNLIMITED (uint256.max)");
    } else if (selector === "0xa22cb465") {
      lines.push(`Word[1] Approved: ${BigInt(`0x${word1}`) !== BigInt(0)}`);
    } else {
      lines.push(`Word[1] Value Hex: 0x${word1.replace(/^0+/, "") || "0"}`);
    }
  }
  return {
    ok: true,
    verdict: spec ? spec.risk : "UNKNOWN",
    selector,
    mode: "static_calldata_decode",
    reply_text: lines.join("\n"),
    reply_markup: buildInlineKeyboard({ includeRegionSwitch: true }),
  };
}

/**
 * Queries GET /v1/telemetry + GET /health for live NetUID 682 block, epoch, and UID 6/7 weights.
 * @param {{ chatRegion?: string; env?: NodeJS.ProcessEnv; fetchImpl?: typeof fetch; timeoutMs?: number }} [options]
 */
export async function getTelemetryForTelegram(options = {}) {
  const env = options.env || process.env;
  const fetchImpl = options.fetchImpl || fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const chatRegion = options.chatRegion || DEFAULT_REGION;

  if (hasConfiguredGateway(env)) {
    const gwBase = resolveUpstreamBase(env);
    const gwHeaders = buildGatewayHeaders(env);
    try {
      const [telRes, healthRes] = await Promise.all([
        fetchImpl(`${gwBase}/v1/telemetry`, {
          method: "GET",
          headers: gwHeaders,
          redirect: "manual",
          cache: "no-store",
          signal: AbortSignal.timeout(timeoutMs),
        }),
        fetchImpl(`${gwBase}/health`, {
          method: "GET",
          headers: gwHeaders,
          redirect: "manual",
          cache: "no-store",
          signal: AbortSignal.timeout(timeoutMs),
        }),
      ]);
      if (telRes.ok) {
        const tel = await telRes.json();
        const health = healthRes.ok ? await healthRes.json() : {};
        if (tel && tel.gateway_reachable !== false && tel.execution_mode !== "offline_replay") {
          const miners = Array.isArray(tel.miners) ? tel.miners : [];
          const uidLines = miners
            .filter((m) => m && (m.uid === 6 || m.uid === 7 || Number(m.yuma_weight ?? m.yumaWeight ?? 0) > 0))
            .slice(0, 6)
            .map((m) => {
              const w = Number(m.yuma_weight ?? m.yumaWeight ?? 0).toFixed(4);
              const reg = m.region || "unknown";
              const lat = m.latency_ms ?? m.latencyMs;
              return `UID ${m.uid} (${reg}): weight=${w}${lat !== null && lat !== undefined ? `, latency=${Math.round(Number(lat))}ms` : ""}`;
            });
          const block = tel.block_number ?? tel.finney_block;
          const epoch = tel.epoch ?? "--";
          const netuid = health?.netuid ?? tel.netuid ?? FINNEY_NETUID;
          const lines = [
            `Vantage Live Telemetry: NetUID ${netuid}`,
            `${block ? `Block: #${block} | ` : ""}Epoch: ${epoch} | Engine: ${health?.engine || tel.engine || "vantage-rs"}`,
            `Active Miners: ${miners.length} | Mode: ${tel.execution_mode || "live"}`,
          ];
          if (uidLines.length > 0) {
            lines.push(`Active UID Weights:\n${uidLines.join("\n")}`);
          }
          lines.push(`Chat Region: ${chatRegion}`);
          return {
            ok: true,
            verdict: "ONLINE",
            mode: "live_telemetry",
            reply_text: lines.join("\n"),
            reply_markup: buildInlineKeyboard({ includeRegionSwitch: true }),
          };
        }
      }
    } catch {
      // Fall through cleanly
    }
  }

  return {
    ok: true,
    verdict: "OFFLINE",
    mode: "telemetry_offline",
    reply_text: [
      `Vantage Telemetry Snapshot: NetUID ${FINNEY_NETUID}`,
      `Reference Block: #${FINNEY_REFERENCE_BLOCK} | Chain ${EVM_CHAIN_ID}: ${REGISTRY_CONTRACT_ADDRESS}`,
      "Gateway unreachable; configure VANTAGE_API_BASE for live UID 6/7 weights.",
    ].join("\n"),
    reply_markup: buildInlineKeyboard({ includeRegionSwitch: true }),
  };
}

/**
 * Remove any accidental bot token or secret URL path from error descriptions.
 * @param {string} rawText
 * @param {string} [botToken]
 * @returns {string}
 */
function sanitizeTelegramError(rawText, botToken = "") {
  let msg = String(rawText || "").trim();
  if (botToken) {
    msg = msg.split(botToken).join("[REDACTED]");
  }
  msg = msg.replace(/\/bot\d+:[^\s/]+/gi, "/bot[REDACTED]");
  return msg.slice(0, 240);
}

/**
 * Parse non-secret status and description from a Telegram Bot API response.
 * @param {Response} res
 * @param {string} botToken
 * @returns {Promise<{ ok: boolean; status: number; description: string | null; messageId?: number }>}
 */
async function readTelegramApiResult(res, botToken) {
  const status = typeof res.status === "number" ? res.status : 0;
  let description = null;
  let messageId;
  let apiOk = res.ok;
  try {
    const raw = await res.text();
    if (raw) {
      try {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === "object") {
          if (typeof parsed.ok === "boolean") {
            apiOk = res.ok && parsed.ok;
          }
          if (typeof parsed.result?.message_id === "number") messageId = parsed.result.message_id;
          if (typeof parsed.description === "string" && parsed.description.trim()) {
            description = sanitizeTelegramError(parsed.description, botToken);
          }
        }
      } catch {
        if (!res.ok) {
          description = sanitizeTelegramError(raw, botToken);
        }
      }
    }
  } catch {
    // Ignore body read error; fall back to HTTP status
  }
  if (!apiOk && !description) {
    description = `HTTP ${status || "error"}`;
  }
  return { ok: apiOk, status, description, messageId };
}

/**
 * @param {typeof fetch} fetchImpl
 * @param {string} botToken
 * @param {string} method
 * @param {Record<string, unknown>} payload
 * @returns {Promise<{ ok: boolean; status: number; description: string | null }>}
 */
async function callTelegram(fetchImpl, botToken, method, payload) {
  try {
    const tgRes = await fetchImpl(`https://api.telegram.org/bot${botToken}/${method}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(TELEGRAM_API_TIMEOUT_MS),
    });
    return await readTelegramApiResult(tgRes, botToken);
  } catch (err) {
    const errMsg =
      err && typeof err === "object" && "message" in err && typeof err.message === "string"
        ? err.message
        : String(err || "Network error");
    const errName =
      err && typeof err === "object" && "name" in err && typeof err.name === "string"
        ? err.name
        : "";
    const detail = errName && !errMsg.includes(errName) ? `${errName}: ${errMsg}` : errMsg;
    return {
      ok: false,
      status: 0,
      description: sanitizeTelegramError(detail || "Telegram API request failed", botToken),
    };
  }
}

/** @param {unknown} value */
function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

const BRAND_NAMES = Object.freeze({
  metamask: "MetaMask",
  moonpay: "MoonPay",
  opensea: "OpenSea",
  trustwallet: "Trust Wallet",
  pancakeswap: "PancakeSwap",
  eigenlayer: "EigenLayer",
});

/** @param {unknown} signals */
function imitatedBrand(signals) {
  for (const sig of Array.isArray(signals) ? signals : []) {
    const hit = /^(?:brand_impersonation|typosquat):([a-z0-9]+)/.exec(String(sig));
    if (hit) return BRAND_NAMES[hit[1]] || hit[1][0].toUpperCase() + hit[1].slice(1);
  }
  return null;
}

const DANGER = "\u{1F534}";
const CARE = "\u{1F7E1}";
const GOOD = "\u{1F7E2}";
const UNSURE = "\u26AA";
const STAY_AWAY = "Do not connect a wallet or sign anything there.";

/**
 * The verdict of a link check in plain words.
 * @param {Record<string, any>} res
 */
function describeCheck(res) {
  if (res.mode === "ssrf_blocked") {
    const reason = /^Reason: (.*)$/m.exec(res.reply_text)?.[1] || "";
    return { icon: UNSURE, title: "I cannot check that link", text: reason };
  }
  if (res.mode === "public_blocklist") {
    const reason = /^Reason: (.*)$/m.exec(res.reply_text)?.[1] || "";
    return { icon: DANGER, title: "Known phishing site", text: `${reason} ${STAY_AWAY}` };
  }
  if (res.mode === "gateway_policy_422_demo_match") {
    return {
      icon: DANGER,
      title: "Wallet drainer (demo page)",
      text: "This is our built-in example, not a live site. A real one would try to empty your wallet with one signature.",
    };
  }
  if (res.verdict === "POLICY BLOCKED") {
    return {
      icon: UNSURE,
      title: "Could not open this address",
      text: "The domain does not resolve or is not allowed, so nothing is confirmed about it. New scam sites often vanish like this.",
    };
  }
  if (res.homograph) {
    return {
      icon: DANGER,
      title: "This address is a look-alike",
      text: `It swaps normal letters for near-identical ones to pass as another site. ${STAY_AWAY}`,
    };
  }
  if (res.verdict === "HIGH RISK DRAINER") {
    return res.cloaked
      ? {
          icon: DANGER,
          title: "This site hides its real page from scanners",
          text: `Visitors get a different page than scanners do. Wallet drainers hide this way. ${STAY_AWAY}`,
        }
      : { icon: DANGER, title: "This page looks like a wallet drainer", text: `Its code asks for risky wallet permissions. ${STAY_AWAY}` };
  }
  if (res.verdict === "HIGH RISK PHISHING" || res.verdict === "BLOCKED") {
    const brand = imitatedBrand(res.signals);
    return brand
      ? {
          icon: DANGER,
          title: `This site imitates ${brand}`,
          text: `It uses the ${brand} name but does not belong to ${brand}. ${STAY_AWAY}`,
        }
      : { icon: DANGER, title: "This site looks like phishing", text: STAY_AWAY };
  }
  if (res.lookalike) {
    return {
      icon: CARE,
      title: "Check the address first",
      text: "It is on no phishing list, but the name resembles a wallet brand or a known phishing site. Open the official site from your own bookmark instead.",
    };
  }
  if (res.bot_check) {
    return {
      icon: CARE,
      title: "Known site, but scanners see another page",
      text: "This is an established site that checks for bots, which is common. Still read what you sign.",
    };
  }
  if (res.verdict === "CAUTION") {
    return res.mode === "gateway_target_unreachable" || res.reachable === false
      ? { icon: CARE, title: "The site did not answer", text: "It may be down or may be hiding from scanners. Nothing is confirmed about it." }
      : { icon: CARE, title: "Be careful with this site", text: "It blocked the scan or asks for wallet permissions, so I cannot confirm what it shows you." };
  }
  if (res.verdict === "SAFE") {
    return {
      icon: GOOD,
      title: "Same page everywhere",
      text: "Miners on other networks saw the same page, with no phishing signs. Still read what you sign.",
    };
  }
  if (res.known_site) {
    return {
      icon: UNSURE,
      title: "Well-known site, no warning found",
      text: "The address is an established one. No home or mobile miner has compared the page yet, so still read what you sign.",
    };
  }
  return {
    icon: UNSURE,
    title: "Not confirmed yet",
    text:
      res.scan_finished === false
        ? "I found no warning, but the live scan did not finish. Try again in a minute before you sign anything."
        : "I found no warning, but no home or mobile miner has opened this page. Be careful before you sign anything.",
  };
}

const TX_MEANING = Object.freeze({
  "0x30f28b7a": "It lets the other side move your tokens through Permit2.",
  "0xfb0f3ee1": "It fills an NFT order. Fake orders give your NFT away for nothing.",
  "0x095ea7b3": "It lets another address spend your tokens. Check who, and how much.",
  "0xa22cb465": "It lets another address move every NFT you own in this collection.",
  "0xa9059cbb": "It sends your tokens to another address. Check the address.",
});

/** @param {Record<string, any>} res */
function describe(res) {
  if (res.host !== undefined && res.sanitizedUrl !== undefined) return { ...describeCheck(res), subject: res.host };
  const lines = String(res.reply_text || "").split("\n");
  switch (res.mode) {
    case "live_rpc_guard":
    case "static_rpc_guard": {
      const why = /^(?:Reasons|Warnings): (.*)$/m.exec(res.reply_text)?.[1];
      return res.blocked
        ? { icon: DANGER, title: "Do not sign this", text: why || "It matches a known way to empty wallets." }
        : { icon: UNSURE, title: "No red flag found", text: why || "That is not a guarantee. Check the amount and the address before you sign." };
    }
    case "static_calldata_decode":
      return {
        icon: res.verdict === "CRITICAL" ? DANGER : res.verdict === "UNKNOWN" ? UNSURE : CARE,
        title: lines[0].replace("Vantage Calldata Decoder: ", ""),
        text: /UNLIMITED/.test(res.reply_text)
          ? "It gives another address permission to spend an unlimited amount of your tokens."
          : TX_MEANING[res.selector] || "I do not know this function. Do not sign what you cannot read.",
      };
    case "live_merkle_proof":
      return res.verified
        ? { icon: DANGER, title: "In the threat registry", subject: res.domain, text: `Miners flagged this domain and the proof checks out. ${STAY_AWAY}` }
        : { icon: UNSURE, title: "The proof did not check out", subject: res.domain, text: "Treat this domain as unconfirmed." };
    case "live_merkle_not_found":
      return { icon: UNSURE, title: "Not in the threat registry", subject: res.domain, text: "That does not mean it is safe. Send me the link to check it." };
    case "merkle_gateway_offline":
      return { icon: UNSURE, title: "The registry is not answering", subject: res.domain, text: "Try again in a few minutes." };
    case "live_telemetry":
    case "live_network_health":
      return { icon: GOOD, title: "The network is online", text: "Links are compared from several networks." };
    case "telemetry_offline":
    case "network_status_offline":
      return { icon: CARE, title: "The network is not answering", text: "I still check both public phishing lists and the page itself." };
    default:
      return null;
  }
}

/**
 * Telegram HTML: the answer first, the technical fields folded underneath.
 * @param {Record<string, any>} res
 * @param {string[]} [notes]
 */
export function renderReplyHtml(res, notes = []) {
  const plain = String(res.reply_text || "");
  const said = describe(res);
  if (!said) {
    const [first, ...rest] = plain.split("\n");
    return [`<b>${escapeHtml(first)}</b>`, ...rest.map(escapeHtml)].join("\n");
  }
  const out = [`${said.icon} <b>${escapeHtml(said.title)}</b>`];
  // Inside <code> Telegram does not turn the address into a tappable link.
  if (said.subject) out.push(`<code>${escapeHtml(String(said.subject).slice(0, 253))}</code>`);
  out.push("", escapeHtml(String(said.text).slice(0, 700)));
  for (const note of notes) out.push("", escapeHtml(note));
  const details = plain
    .split("\n")
    .filter((line) => !/^(Target|Domain): /.test(line))
    .join("\n")
    .slice(0, MAX_DETAIL_CHARS);
  out.push("", `<blockquote expandable>${escapeHtml(details)}</blockquote>`);
  return out.join("\n");
}

/**
 * Sends a reply, or replaces an existing message when editMessageId is given.
 * @param {typeof fetch} fetchImpl
 * @param {string} botToken
 * @param {{ chatId: unknown; replyText: string; replyHtml: string; messageId?: number; editMessageId?: number; replyMarkup?: unknown }} params
 * @returns {Promise<{ ok: boolean; status: number | null; description: string | null; messageId?: number }>}
 */
async function dispatchTelegramApi(fetchImpl, botToken, params) {
  if (params.chatId === null || params.chatId === undefined || !params.replyText) {
    return { ok: false, status: null, description: null };
  }

  /** @type {Record<string, unknown>} */
  const body = {
    chat_id: params.chatId,
    text: params.replyHtml,
    parse_mode: "HTML",
    disable_web_page_preview: true,
  };
  if (params.replyMarkup) body.reply_markup = params.replyMarkup;

  /** @param {string} method @param {Record<string, unknown>} payload */
  const deliver = async (method, payload) => {
    const first = await callTelegram(fetchImpl, botToken, method, payload);
    if (first.ok || first.status !== 400 || !/parse entities|unsupported start tag/i.test(first.description || "")) {
      return first;
    }
    const plain = { ...payload, text: params.replyText };
    delete plain.parse_mode;
    return callTelegram(fetchImpl, botToken, method, plain);
  };

  if (params.editMessageId !== undefined) {
    const edited = await deliver("editMessageText", { ...body, message_id: params.editMessageId });
    if (edited.ok || /not modified/i.test(edited.description || "")) return { ...edited, ok: true };
    // The message is gone or too old to edit: send a new one below.
  }

  if (params.messageId !== undefined) body.reply_to_message_id = params.messageId;
  let result = await deliver("sendMessage", body);
  if (
    !result.ok &&
    result.status === 400 &&
    body.reply_to_message_id !== undefined &&
    typeof result.description === "string" &&
    /reply|message to be replied/i.test(result.description)
  ) {
    const retryBody = { ...body };
    delete retryBody.reply_to_message_id;
    result = await deliver("sendMessage", retryBody);
  }

  if (!result.ok) {
    console.error("Telegram sendMessage failed", {
      status: result.status,
      description: result.description,
    });
  }
  return result;
}

/** @param {string} text */
function hostInText(text) {
  const hit = /^\s*(?:https?:\/\/)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/?#:]|\s*$)/i.exec(String(text || ""));
  return hit ? hit[1].toLowerCase().replace(/^www\./, "") : null;
}

/**
 * Every link a message carries: typed, hidden behind words, or on its buttons.
 * @param {Record<string, any> | null | undefined} msg
 * @returns {Array<{ url: string; shownAs: string | null }>}
 */
export function collectMessageLinks(msg) {
  if (!msg || typeof msg !== "object") return [];
  const found = [];
  const seen = new Set();
  const add = (rawUrl, shownAs = null) => {
    const valid = validateTargetUrl(String(rawUrl || "").replace(/[.,;:!?]+$/, ""), { defaultHttps: true });
    if (valid.ok === false || seen.has(valid.sanitizedUrl)) return;
    if (hostMatchesRoot(valid.host, "t.me") || hostMatchesRoot(valid.host, "telegram.me")) return;
    seen.add(valid.sanitizedUrl);
    const shownHost = hostInText(shownAs);
    found.push({ url: valid.sanitizedUrl, shownAs: shownHost && !hostMatchesRoot(valid.host, shownHost) ? shownHost : null });
  };
  for (const [text, entities] of [
    [msg.text, msg.entities],
    [msg.caption, msg.caption_entities],
  ]) {
    if (typeof text !== "string") continue;
    for (const entity of Array.isArray(entities) ? entities : []) {
      const words = text.substring(entity?.offset, entity?.offset + entity?.length);
      if (entity?.type === "text_link") add(entity.url, words);
      else if (entity?.type === "url") add(words);
    }
    for (const raw of text.match(/https?:\/\/[^\s<>()"']+/gi) || []) add(raw);
  }
  const rows = Array.isArray(msg.reply_markup?.inline_keyboard) ? msg.reply_markup.inline_keyboard : [];
  for (const button of rows.flat()) {
    if (typeof button?.url === "string") add(button.url, button.text);
  }
  return found;
}

const VERDICT_WEIGHT = Object.freeze({
  BLOCKED: 5,
  "HIGH RISK DRAINER": 5,
  "HIGH RISK PHISHING": 4,
  CAUTION: 3,
  "POLICY BLOCKED": 2,
  UNVERIFIED: 1,
  SAFE: 0,
});

/** @param {Record<string, any>} res */
function worthWarningAGroup(res) {
  if (res.mode === "ssrf_blocked") return false;
  return VERDICT_WEIGHT[res.verdict] >= 4 || res.lookalike === true;
}

/** @param {Record<string, any>} msg The site a verdict message is about, read from its own report button. */
function urlFromVerdictMessage(msg) {
  const rows = Array.isArray(msg?.reply_markup?.inline_keyboard) ? msg.reply_markup.inline_keyboard : [];
  for (const button of rows.flat()) {
    if (typeof button?.url !== "string" || !button.url.startsWith(WORKBENCH_INSPECTOR_BASE)) continue;
    const target = new URL(button.url).searchParams.get("url");
    if (target) return target;
  }
  const named = /^Target:\s*([^\s(]+)/m.exec(typeof msg?.text === "string" ? msg.text : "");
  return named ? `https://${named[1]}/` : null;
}

/** @param {Record<string, any>} msg */
function isVerdictMessage(msg) {
  const rows = Array.isArray(msg?.reply_markup?.inline_keyboard) ? msg.reply_markup.inline_keyboard : [];
  return rows.flat().some((button) => String(button?.callback_data || "").startsWith("rescan:"));
}

/** @param {string} verdict @param {string} mode @param {string} text @param {unknown} markup */
function screen(verdict, mode, text, markup) {
  return { verdict, mode, reply_text: text, reply_markup: markup };
}

/** @param {string} region */
function menuScreen(region) {
  return screen("MENU", "menu", "Vantage Guard\nPaste a link or 0x transaction data, or pick one:", buildMenuKeyboard(region));
}

/** @param {string} region */
function scanScreen(region) {
  return screen(
    "MENU_SCAN",
    "menu_scan",
    `Check a link\nPages are compared with ${REGION_NAMES[region] || region}. Paste your own link, or try an example:`,
    buildScanPresetsKeyboard(region),
  );
}

function checktxScreen() {
  return screen(
    "MENU_CHECKTX",
    "menu_checktx",
    "Read a transaction\nPaste the data field from your wallet popup, or see what a common one means:",
    buildChecktxPresetsKeyboard(),
  );
}

function merkleScreen() {
  return screen(
    "MENU_MERKLE",
    "menu_merkle",
    "Threat registry\nDomains that miners flagged, recorded on Chain 945. Pick an example or enter a domain:",
    buildMerklePresetsKeyboard(),
  );
}

/** @param {string} region */
function regionScreen(region) {
  return screen(
    "REGION_MENU",
    "menu_region",
    `Compare pages from: ${REGION_NAMES[region] || region}\nSome scam sites only show their real page in one country. Pick where to look from:`,
    buildRegionPickerKeyboard(region),
  );
}

/** @param {unknown} chatId @param {string} rawRegion @param {string} currentRegion */
function chooseRegion(chatId, rawRegion, currentRegion) {
  const norm = normalizeRegion(rawRegion);
  if (!norm) {
    return screen(
      "INVALID_REGION",
      "region_invalid",
      `I do not know the region ${rawRegion}\nPick one below, or use a code: ${CANONICAL_REGIONS.join(", ")}`,
      buildRegionPickerKeyboard(currentRegion),
    );
  }
  setChatRegion(/** @type {string | number | null} */ (chatId), norm);
  return screen(
    "REGION_SET",
    "region_set",
    `Now comparing from ${REGION_NAMES[norm]}\nTo be sure of the region later, add its code after the link: /check example.com ${norm}`,
    buildRegionPickerKeyboard(norm),
  );
}

/** @param {string} kind @param {string} region */
function promptScreen(kind, region) {
  const [verdict, text, placeholder] = {
    scan: ["PROMPT_SCAN", `${FORCE_REPLY_SCAN_PROMPT}\nRegion: ${region}`, "https://... or domain.com"],
    checktx: ["PROMPT_CHECKTX", FORCE_REPLY_CHECKTX_PROMPT, "0x095ea7b3..."],
    merkle: ["PROMPT_MERKLE", FORCE_REPLY_MERKLE_PROMPT, "arb-airdrop-claim.xyz"],
  }[kind];
  return screen(verdict, `prompt_${kind}`, text, {
    force_reply: true,
    selective: true,
    input_field_placeholder: placeholder,
  });
}

/** @param {string} data @param {string} region */
function callbackToast(data, region) {
  if (data.startsWith("rescan:")) {
    const code = normalizeRegion(data.slice("rescan:".length)) || region;
    return `Scanning from ${REGION_NAMES[code]}...`;
  }
  if (data.startsWith("scan_preset:")) return "Checking...";
  if (data.startsWith("merkle:")) return "Looking it up...";
  return "";
}

/**
 * @param {string} data
 * @param {Record<string, any>} msg The message that carries the button.
 * @param {unknown} chatId
 * @param {string} region
 * @param {Record<string, any>} options
 */
async function answerCallback(data, msg, chatId, region, options) {
  const [head, ...tail] = data.split(":");
  const rest = tail.join(":").trim();
  if (data === "menu:home") return menuScreen(region);
  if (data === "menu:scan") return scanScreen(region);
  if (data === "menu:checktx") return checktxScreen();
  if (data === "menu:merkle") return merkleScreen();
  if (data === "menu:region" || data === "region_menu") return regionScreen(region);
  if (data === "telemetry") return getTelemetryForTelegram({ ...options, chatRegion: region });
  if (data === "status") return getNetworkStatusForTelegram({ ...options, chatRegion: region });
  if (head === "region") return chooseRegion(chatId, rest, region);
  if (head === "checktx") return decodeCalldataForTelegram(rest);
  if (head === "merkle") return lookupMerkleProofForTelegram(rest, options);
  if (head === "prompt" && ["scan", "checktx", "merkle"].includes(tail[0])) {
    return promptScreen(tail[0], normalizeRegion(tail[1]) || region);
  }
  if (head === "scan_preset" && SCAN_PRESETS[rest.toLowerCase()]) {
    return checkUrlForTelegram(SCAN_PRESETS[rest.toLowerCase()][1], { ...options, region });
  }
  if (head === "rescan") {
    const target = urlFromVerdictMessage(msg);
    if (target) return checkUrlForTelegram(target, { ...options, region: normalizeRegion(rest) || region });
    return screen("USAGE", "callback_rescan_missing", "I lost track of that link\nPlease send it again.", buildMenuKeyboard(region));
  }
  return screen("IGNORED", "noop", "", null);
}

/**
 * Checks up to three links and answers with the worst one.
 * @param {Array<{ url: string; shownAs: string | null }>} links
 * @param {Record<string, any>} options
 */
async function checkLinks(links, options) {
  const chosen = links.slice(0, MAX_LINKS_PER_MESSAGE);
  const results = await Promise.all(chosen.map((link) => checkUrlForTelegram(link.url, options)));
  let worst = 0;
  results.forEach((res, index) => {
    if (VERDICT_WEIGHT[res.verdict] > VERDICT_WEIGHT[results[worst].verdict]) worst = index;
  });
  const notes = [];
  if (chosen[worst].shownAs) {
    notes.push(`The message shows ${defang(chosen[worst].shownAs)}, but the link opens a different site.`);
  }
  const others = results.filter((_res, index) => index !== worst);
  if (others.length > 0) {
    notes.push(`Also checked: ${others.map((res) => `${defang(res.host)} (${describeCheck(res).title.toLowerCase()})`).join(", ")}.`);
  }
  if (links.length > chosen.length) {
    notes.push(`The message has ${links.length} links. I checked the first ${chosen.length}.`);
  }
  return { ...results[worst], notes };
}

/** Keeps Telegram from turning a name into a tappable link. @param {unknown} host */
function defang(host) {
  return String(host || "").replace(/\./g, "[.]");
}

let commandsPublished = false;

/** @type {{ at: number; value: Record<string, unknown> } | null} */
let deliveryCache = null;

/**
 * Whether Telegram itself delivers messages to this webhook. Holds nothing secret; asked at most once a minute.
 * @param {{ env?: NodeJS.ProcessEnv; fetchImpl?: typeof fetch; now?: number }} [options]
 */
export async function getTelegramDelivery(options = {}) {
  const env = options.env || process.env;
  const fetchImpl = options.fetchImpl || fetch;
  const now = options.now ?? Date.now();
  const botToken = normalizeTelegramBotToken(env.TELEGRAM_BOT_TOKEN);
  if (!botToken) return { ok: false, detail: "No bot token configured" };
  if (deliveryCache && now - deliveryCache.at < 60_000) return deliveryCache.value;
  const ask = async (method) => {
    const res = await fetchImpl(`https://api.telegram.org/bot${botToken}/${method}`, {
      signal: AbortSignal.timeout(CHECK_TIMEOUT_MS),
    });
    const body = await res.json();
    if (!body?.ok) throw new Error(body?.description || `HTTP ${res.status}`);
    return body.result;
  };
  let value;
  try {
    const [me, hook] = await Promise.all([ask("getMe"), ask("getWebhookInfo")]);
    const time = (seconds) => (seconds ? new Date(seconds * 1000).toISOString() : null);
    value = {
      // Telegram keeps the last error after it recovers, so an error counts only while messages are stuck.
      ok:
        String(hook.url || "").endsWith("/api/telegram") &&
        !(hook.last_error_message && Number(hook.pending_update_count) > 0),
      bot: `@${me.username}`,
      reads_all_group_messages: me.can_read_all_group_messages === true,
      webhook_host: hook.url ? new URL(hook.url).host : null,
      pending_updates: hook.pending_update_count ?? null,
      allowed_updates: hook.allowed_updates ?? "default",
      last_error_at: time(hook.last_error_date),
      last_error: hook.last_error_message ? sanitizeTelegramError(hook.last_error_message, botToken) : null,
    };
  } catch (err) {
    value = { ok: false, detail: sanitizeTelegramError(err instanceof Error ? err.message : String(err), botToken) };
  }
  deliveryCache = { at: now, value };
  return value;
}

/** Puts the commands in Telegram's own menu button. Once per instance is enough. */
async function publishCommands(fetchImpl, botToken) {
  if (commandsPublished) return;
  const res = await callTelegram(fetchImpl, botToken, "setMyCommands", { commands: BOT_COMMANDS });
  commandsPublished = res.ok;
}

/**
 * Processes one Telegram webhook update (message or callback_query).
 * @param {Record<string, any>} update
 * @param {{ env?: NodeJS.ProcessEnv; fetchImpl?: typeof fetch; lookupImpl?: typeof dns.lookup; publicCheckImpl?: (url: string) => Promise<Record<string, any> | null>; timeoutMs?: number }} [options]
 */
export async function handleTelegramUpdate(update, options = {}) {
  const env = options.env || process.env;
  const fetchImpl = options.fetchImpl || fetch;
  const botToken = normalizeTelegramBotToken(env.TELEGRAM_BOT_TOKEN);

  /**
   * @param {string} command
   * @param {Record<string, any>} res
   * @param {{ chatId: unknown; messageId?: number; editMessageId?: number }} where
   * @param {Record<string, unknown>} [extra]
   */
  const finish = async (command, res, where, extra = {}) => {
    const replyText = String(res.reply_text || "");
    const sent =
      botToken && replyText
        ? await dispatchTelegramApi(fetchImpl, botToken, {
            ...where,
            replyText,
            replyHtml: renderReplyHtml(res, res.notes),
            replyMarkup: res.reply_markup,
          })
        : null;
    return {
      ok: true,
      command,
      ...extra,
      verdict: String(res.verdict),
      mode: String(res.mode),
      reply_text: replyText,
      reply_markup: res.reply_markup,
      telegram_sent: Boolean(sent?.ok),
      ...(sent && !sent.ok && sent.description !== null
        ? { telegram_status: sent.status, telegram_error: sent.description }
        : {}),
    };
  };

  const cb = update?.callback_query && typeof update.callback_query === "object" ? update.callback_query : null;
  if (cb) {
    const data = typeof cb.data === "string" ? cb.data.trim() : "";
    const cbMsg = cb.message && typeof cb.message === "object" ? cb.message : {};
    const chatId = cbMsg.chat?.id ?? cb.from?.id ?? null;
    const region = getChatRegion(chatId);

    // Answer the tap first: Telegram shows a spinner on the button until then.
    const ack =
      botToken && typeof cb.id === "string" && cb.id
        ? callTelegram(fetchImpl, botToken, "answerCallbackQuery", {
            callback_query_id: cb.id,
            text: callbackToast(data, region),
          }).then((res) => {
            if (!res.ok) {
              console.error("Telegram answerCallbackQuery failed", { status: res.status, description: res.description });
            }
          })
        : null;

    const [res] = await Promise.all([answerCallback(data, cbMsg, chatId, region, options), ack]);
    // A verdict stays on screen: only a re-scan of the same site may replace it.
    const mayReplace = data.startsWith("rescan:") || !isVerdictMessage(cbMsg);
    const isPrompt = String(res.mode).startsWith("prompt_");
    const editMessageId = mayReplace && !isPrompt && typeof cbMsg.message_id === "number" ? cbMsg.message_id : undefined;
    return finish("callback_query", res, { chatId, editMessageId }, { callback_data: data });
  }

  const msg =
    (update?.message && typeof update.message === "object" ? update.message : null) ||
    (update?.edited_message && typeof update.edited_message === "object" ? update.edited_message : null);

  const rawText = typeof msg?.text === "string" ? msg.text : typeof msg?.caption === "string" ? msg.caption : "";
  const chatId = msg?.chat && typeof msg.chat === "object" ? msg.chat.id : null;
  const messageId = typeof msg?.message_id === "number" ? msg.message_id : undefined;
  const inGroup = msg?.chat?.type === "group" || msg?.chat?.type === "supergroup";
  const currentRegion = getChatRegion(chatId);
  const parent = msg?.reply_to_message && typeof msg.reply_to_message === "object" ? msg.reply_to_message : null;

  let parsed = parseTelegramCommand(rawText);
  let region = parsed.region || currentRegion;
  const parentText = typeof parent?.text === "string" ? parent.text.toLowerCase() : "";
  if ((parsed.command === "none" || parsed.rawCommand === "url") && rawText.trim() && parentText) {
    const [firstTok, secondTok] = rawText.trim().split(/\s+/);
    if (parentText.includes("paste a suspicious url")) {
      region = normalizeRegion(secondTok) || normalizeRegion(/region: ([a-z-]+)/.exec(parentText)?.[1]) || currentRegion;
      parsed = { command: "check", rawCommand: "reply_scan", args: [firstTok], rawUrl: firstTok, arg: firstTok, region };
    } else if (parentText.includes("paste 0x hex calldata")) {
      parsed = { command: "checktx", rawCommand: "reply_checktx", args: [firstTok], rawUrl: null, arg: firstTok, region: null };
    } else if (parentText.includes("enter a domain")) {
      parsed = { command: "merkle", args: [firstTok], rawUrl: null, arg: firstTok, region: null };
    }
  }

  // Links the message carries itself. Nobody asked for a check, so a group only hears about danger.
  const unprompted = parsed.command === "none" || parsed.rawCommand === "url";
  /** @type {Array<{ url: string; shownAs: string | null }>} */
  let links = [];
  if (unprompted) {
    links = collectMessageLinks(msg);
  } else if (parsed.command === "check" && !parsed.rawUrl) {
    links = collectMessageLinks(parent);
  } else if (parsed.command === "check") {
    links = [{ url: String(parsed.rawUrl), shownAs: null }];
  }

  const where = { chatId, messageId };
  if (links.length > 0) {
    const quiet = inGroup && unprompted;
    let editMessageId;
    if (botToken && chatId !== null && !quiet) {
      const waiting = await callTelegram(fetchImpl, botToken, "sendMessage", {
        chat_id: chatId,
        text: "Checking. This can take a few seconds.",
        ...(messageId !== undefined ? { reply_parameters: { message_id: messageId, allow_sending_without_reply: true } } : {}),
      });
      if (waiting.ok) editMessageId = waiting.messageId;
    }
    const res = await checkLinks(links, { ...options, region });
    if (quiet && !worthWarningAGroup(res)) {
      return { ...(await finish("check", { ...res, reply_text: "" }, where)), mode: "group_quiet" };
    }
    return finish("check", res, { ...where, editMessageId });
  }

  const usage = (text) => screen("USAGE", "command", text, buildMenuKeyboard(currentRegion));
  switch (inGroup && parsed.rawCommand === "hex" ? "none" : parsed.command) {
    case "start":
    case "help":
    case "menu": {
      const done = await finish(parsed.command, screen("INFO", "command", TELEGRAM_HELP_TEXT, buildMenuKeyboard(currentRegion)), where);
      if (done.telegram_sent) await publishCommands(fetchImpl, botToken);
      return done;
    }
    case "menu_scan":
      return finish(parsed.command, scanScreen(currentRegion), where);
    case "menu_checktx":
      return finish(parsed.command, checktxScreen(), where);
    case "menu_merkle":
      return finish(parsed.command, merkleScreen(), where);
    case "menu_region":
      return finish(parsed.command, regionScreen(currentRegion), where);
    case "check":
      return finish("check", usage("Which link?\nSend /check followed by the link, or reply /check to a message that has one."), where);
    case "tx":
      return finish("tx", await inspectRpcTxForTelegram(parsed.args, { ...options, region: currentRegion }), where);
    case "checktx":
      return finish("checktx", decodeCalldataForTelegram(parsed.arg || ""), where);
    case "merkle":
      return finish("merkle", await lookupMerkleProofForTelegram(parsed.arg || "", options), where);
    case "telemetry":
      return finish("telemetry", await getTelemetryForTelegram({ ...options, chatRegion: currentRegion }), where);
    case "status":
      return finish("status", await getNetworkStatusForTelegram({ ...options, chatRegion: currentRegion }), where);
    case "region":
      return finish(
        "region",
        parsed.arg ? chooseRegion(chatId, parsed.arg, currentRegion) : regionScreen(currentRegion),
        where,
      );
    default:
      break;
  }

  if (msg?.chat?.type === "private") {
    return finish("hint", usage("Send me a link and I will check it\nYou can also forward the message it came in."), where);
  }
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
