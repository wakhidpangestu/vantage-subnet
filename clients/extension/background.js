// NOTE (Pre-Mainnet / M-14): 48-193-41-41.sslip.io is a hackathon testnet wildcard-DNS
// alias bound to a single Azure VM IP. If that IP is reassigned after deallocation, the
// hostname follows the IP. Before production mainnet, migrate to a dedicated TLS domain
// and configure it in chrome.storage.local (Extension Popup -> Gateway URL).
const DEFAULT_SETTINGS = {
  apiBaseUrl: "https://48-193-41-41.sslip.io",
  region: "APAC-ID",
  apiKey: "",
  failClosed: false
};

const CANONICAL_REGIONS = new Set([
  "APAC-ID",
  "APAC-SG",
  "APAC-VN",
  "EU-DE",
  "EU-GB",
  "US-DC",
  "US-EAST",
  "LATAM-BR"
]);

const SENSITIVE_QUERY_PARAMS = new Set([
  "access_token",
  "token",
  "session",
  "session_id",
  "email",
  "wallet",
  "address",
  "api_key",
  "apikey",
  "code",
  "id_token",
  "refresh_token",
  "secret",
  "jwt",
  "signature",
  "auth",
  "key"
]);

const CACHE_TTL_MS = 60_000;
const MAX_CACHE_ENTRIES = 500;
const MAX_HISTORY_ENTRIES = 20;
const OVERRIDE_TTL_MS = 5 * 60 * 1000;
const CHECK_TIMEOUT_MS = 5000;
const RPC_TIMEOUT_MS = 7500;
const HEALTH_TIMEOUT_MS = 3000;
const KEY_VERIFY_TIMEOUT_MS = 5000;
const SCAN_TIMEOUT_MS = 15000;
// Checks both public phishing blocklists. Runs on the portal host, so it works while the subnet is off.
const PUBLIC_CHECK_URL = "https://vantage-subnet.vercel.app/api/check";
// Longer than the portal's own list download limit (8 s), shorter than the page's wait (10.5 s).
const PUBLIC_CHECK_TIMEOUT_MS = 9500;

const verdictCache = new Map();
const tabState = new Map();
let historyWriteQueue = Promise.resolve();

function normalizeBaseUrl(rawUrl) {
  const cleaned = String(rawUrl || DEFAULT_SETTINGS.apiBaseUrl).trim().replace(/\/+$/, "");
  if (cleaned.startsWith("http://") || cleaned.startsWith("https://")) {
    return cleaned;
  }
  return DEFAULT_SETTINGS.apiBaseUrl;
}

function normalizeRegion(rawRegion) {
  const candidate = String(rawRegion || DEFAULT_SETTINGS.region).trim().toUpperCase();
  if (CANONICAL_REGIONS.has(candidate)) {
    return candidate;
  }
  return DEFAULT_SETTINGS.region;
}

function isLoopbackHostname(hostname) {
  const h = String(hostname || "").trim().toLowerCase();
  return h === "localhost" || h === "127.0.0.1" || h === "[::1]" || h === "::1";
}

function validateGatewaySecurity(settings) {
  if (!settings || !settings.apiKey) {
    return null;
  }
  let parsed;
  try {
    parsed = new URL(settings.apiBaseUrl);
  } catch (_err) {
    return "Invalid Gateway URL";
  }
  if (parsed.protocol === "http:" && !isLoopbackHostname(parsed.hostname)) {
    return (
      "Security error: refusing to send X-API-Key over plaintext HTTP to non-loopback host (" +
      parsed.hostname +
      "). Use HTTPS or localhost."
    );
  }
  return null;
}

function sanitizePageUrl(rawUrl) {
  const cleaned = String(rawUrl || "").trim();
  if (!cleaned) {
    throw new Error("URL is empty");
  }
  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch (_err) {
    throw new Error("Invalid URL");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Only http and https URLs are supported");
  }
  parsed.hash = "";
  const keys = Array.from(parsed.searchParams.keys());
  for (const key of keys) {
    if (SENSITIVE_QUERY_PARAMS.has(key.toLowerCase())) {
      parsed.searchParams.delete(key);
    }
  }
  return parsed.toString();
}

function sanitizeOriginUrl(rawOrigin) {
  if (typeof rawOrigin !== "string" || !rawOrigin.trim()) {
    return null;
  }
  try {
    return sanitizePageUrl(rawOrigin);
  } catch (_err) {
    return null;
  }
}

function canonicalizeOriginKey(rawUrlOrOrigin) {
  if (typeof rawUrlOrOrigin !== "string" || !rawUrlOrOrigin.trim()) {
    return null;
  }
  try {
    const parsed = new URL(rawUrlOrOrigin.trim());
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    return parsed.origin;
  } catch (_err) {
    return null;
  }
}

async function getSettings() {
  const stored = await chrome.storage.local.get([
    "apiBaseUrl",
    "region",
    "apiKey",
    "failClosed"
  ]);
  return {
    apiBaseUrl: normalizeBaseUrl(stored.apiBaseUrl),
    region: normalizeRegion(stored.region),
    apiKey: String(stored.apiKey || "").trim(),
    failClosed: typeof stored.failClosed === "boolean" ? stored.failClosed : DEFAULT_SETTINGS.failClosed
  };
}

function buildGatewayHeaders(settings, extraHeaders) {
  const headers = Object.assign({}, extraHeaders || {});
  if (settings && settings.apiKey) {
    const secErr = validateGatewaySecurity(settings);
    if (secErr) {
      throw new Error(secErr);
    }
    headers["X-API-Key"] = settings.apiKey;
  }
  return headers;
}

async function fetchWithTimeout(url, options, timeoutMs) {
  const canAbort = typeof AbortController !== "undefined" && typeof setTimeout === "function";
  if (!canAbort) {
    return fetch(url, options);
  }
  const controller = new AbortController();
  const timer = setTimeout(() => {
    try {
      controller.abort();
    } catch (_err) {
      // Ignore abort errors
    }
  }, timeoutMs);
  try {
    return await fetch(url, Object.assign({}, options || {}, { signal: controller.signal }));
  } finally {
    if (typeof clearTimeout === "function") {
      clearTimeout(timer);
    }
  }
}

function setBadge(tabId, status) {
  if (typeof tabId !== "number" || tabId < 0) {
    return;
  }
  if (!chrome || !chrome.action || typeof chrome.action.setBadgeText !== "function") {
    return;
  }
  const setBg =
    typeof chrome.action.setBadgeBackgroundColor === "function"
      ? chrome.action.setBadgeBackgroundColor.bind(chrome.action)
      : function () {};

  if (status === "RISK") {
    chrome.action.setBadgeText({ tabId, text: "RISK" });
    setBg({ tabId, color: "#F97316" });
  } else if (status === "BLK") {
    chrome.action.setBadgeText({ tabId, text: "BLK" });
    setBg({ tabId, color: "#DC2626" });
  } else if (status === "SAFE") {
    chrome.action.setBadgeText({ tabId, text: "SAFE" });
    setBg({ tabId, color: "#16A34A" });
  } else if (status === "?") {
    chrome.action.setBadgeText({ tabId, text: "?" });
    setBg({ tabId, color: "#6B7280" });
  } else if (status === "OFF") {
    chrome.action.setBadgeText({ tabId, text: "OFF" });
    setBg({ tabId, color: "#CA8A04" });
  } else {
    chrome.action.setBadgeText({ tabId, text: "" });
  }
}

function recordTabUpdate(tabId, patch) {
  if (typeof tabId !== "number" || tabId < 0) {
    return;
  }
  const prev = tabState.get(tabId) || { alerts: [] };
  const next = Object.assign({}, prev, patch);
  tabState.set(tabId, next);
}

async function getGuardHistory() {
  try {
    const stored = await chrome.storage.local.get(["guardHistory"]);
    return Array.isArray(stored.guardHistory) ? stored.guardHistory : [];
  } catch (_err) {
    return [];
  }
}

function isTimeoutError(err) {
  if (!err) {
    return false;
  }
  const name = typeof err.name === "string" ? err.name : "";
  const msg = typeof err.message === "string" ? err.message : "";
  return name === "AbortError" || name === "TimeoutError" || /abort|timed?\s*out/i.test(msg);
}

async function parseErrorDetail(resp) {
  try {
    const text = await resp.text();
    if (!text) {
      return "";
    }
    try {
      const parsed = JSON.parse(text);
      if (parsed && typeof parsed.detail === "string") {
        return parsed.detail;
      }
      if (parsed && typeof parsed.error === "string") {
        return parsed.error;
      }
      if (parsed && parsed.error && typeof parsed.error.message === "string") {
        return parsed.error.message;
      }
    } catch (_jsonErr) {
      // Plain text error body
    }
    return text.slice(0, 220);
  } catch (_readErr) {
    return "";
  }
}

function appendGuardHistory(entry) {
  historyWriteQueue = historyWriteQueue
    .then(async () => {
      const existing = await getGuardHistory();
      const item = {
        timestamp: new Date().toISOString(),
        origin: entry.origin || "",
        method: entry.method || "",
        verdict: entry.verdict || "",
        reason: entry.reason || "",
        tier_executed: entry.tier_executed || null,
        simulation_mode: entry.simulation_mode || (entry.simulation && entry.simulation.mode) || null,
        state_diff: Array.isArray(entry.state_diff) ? entry.state_diff.slice(0, 6) : null,
        intent_mismatch: entry.intent_mismatch || null,
        domainless_firewall: entry.domainless_firewall || null,
        registry_commitment: entry.registry_commitment || null
      };
      const next = [item, ...existing].slice(0, MAX_HISTORY_ENTRIES);
      await chrome.storage.local.set({ guardHistory: next });
      return next;
    })
    .catch(() => []);
  return historyWriteQueue;
}

async function getOriginOverrides() {
  try {
    const stored = await chrome.storage.local.get(["originOverrides"]);
    const raw = stored && stored.originOverrides;
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      return {};
    }
    const now = Date.now();
    const active = {};
    let pruned = false;
    for (const key of Object.keys(raw)) {
      const entry = raw[key];
      if (entry && typeof entry.expiresAt === "number" && entry.expiresAt > now) {
        active[key] = entry;
      } else {
        pruned = true;
      }
    }
    if (pruned) {
      await chrome.storage.local.set({ originOverrides: active });
    }
    return active;
  } catch (_err) {
    return {};
  }
}

async function getActiveOverrideForOrigin(rawUrlOrOrigin) {
  const originKey = canonicalizeOriginKey(rawUrlOrOrigin);
  if (!originKey) {
    return null;
  }
  const overrides = await getOriginOverrides();
  const entry = overrides[originKey];
  if (entry && typeof entry.expiresAt === "number" && entry.expiresAt > Date.now()) {
    return entry;
  }
  return null;
}

const OFFICIAL_BRAND_DOMAINS = {
  metamask: ["metamask.io", "consensys.io", "consensys.net"],
  moonpay: ["moonpay.com", "moonpay.io"],
  ledger: ["ledger.com", "ledger.fr"],
  exodus: ["exodus.com", "exodus.io"],
  uniswap: ["uniswap.org", "uniswap.io"],
  opensea: ["opensea.io"],
  phantom: ["phantom.app", "phantom.com"],
  jupiter: ["jup.ag", "jupiterapi.com"],
  trezor: ["trezor.io"],
  blur: ["blur.io"],
  arbitrum: ["arbitrum.io", "arbitrum.foundation", "offchainlabs.com"],
  coinbase: ["coinbase.com", "base.org"],
  trustwallet: ["trustwallet.com"],
  raydium: ["raydium.io"],
  aave: ["aave.com"],
  lido: ["lido.fi"],
  pancakeswap: ["pancakeswap.finance"],
  eigenlayer: ["eigenlayer.xyz", "eigenfoundation.org"]
};

const TYPOSQUAT_BRAND_KEYS = [
  "metamask",
  "moonpay",
  "ledger",
  "exodus",
  "uniswap",
  "opensea",
  "phantom",
  "jupiter",
  "trezor",
  "arbitrum",
  "coinbase",
  "trustwallet",
  "raydium",
  "pancakeswap",
  "eigenlayer"
];

const FREE_HOST_SUFFIXES = [
  "sites.google.com",
  "gitbook.io",
  "webflow.io",
  "wixsite.com",
  "blogspot.com",
  "pages.dev",
  "netlify.app",
  "vercel.app"
];

const VANTAGE_ALLOWLIST_HOSTS = new Set(["vantage-subnet.vercel.app"]);

const CRYPTO_LURE_TERMS = [
  "wallet",
  "login",
  "connect",
  "claim",
  "airdrop",
  "staking",
  "stake",
  "yield",
  "seed",
  "phrase",
  "verify",
  "sync",
  "eth",
  "sol",
  "btc",
  "\u8d28\u62bc",
  "\u5e74\u5316\u6536\u76ca",
  "\u6536\u76ca",
  "\u94b1\u5305",
  "\u7a7a\u6295",
  "\u767b\u5f55"
];

function hostMatchesDomain(host, domain) {
  return host === domain || host.endsWith("." + domain);
}

function damerauLevenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i += 1) dp[i][0] = i;
  for (let j = 0; j <= n; j += 1) dp[0][j] = j;
  for (let i = 1; i <= m; i += 1) {
    for (let j = 1; j <= n; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + cost);
      }
    }
  }
  return dp[m][n];
}

function detectClientPhishingLure(rawUrl) {
  const signals = [];
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch (_err) {
    return { isPhishing: false, signals, riskScore: 0.0, punycodeHomograph: false };
  }
  const host = String(parsed.hostname || "").toLowerCase().replace(/\.$/, "");
  if (!host || host === "127.0.0.1" || host === "localhost" || VANTAGE_ALLOWLIST_HOSTS.has(host)) {
    return { isPhishing: false, signals, riskScore: 0.0, punycodeHomograph: false };
  }

  let decodedUrl = String(rawUrl || "");
  try {
    decodedUrl = decodeURIComponent(decodedUrl);
  } catch (_err) {
    // Keep raw URL on malformed percent encoding
  }
  const urlLower = (host + " " + decodedUrl).toLowerCase();

  let punycodeHomograph = false;
  if (host.split(".").some((lbl) => lbl.startsWith("xn--"))) {
    punycodeHomograph = true;
    signals.push("punycode_homograph");
  }

  if (host.includes("---")) {
    signals.push("suspicious_multi_hyphen_host");
  }

  const freeHost = FREE_HOST_SUFFIXES.find((suffix) => hostMatchesDomain(host, suffix)) || null;
  let isOfficialBrandSite = false;
  for (const domains of Object.values(OFFICIAL_BRAND_DOMAINS)) {
    if (domains.some((dom) => hostMatchesDomain(host, dom))) {
      isOfficialBrandSite = true;
      break;
    }
  }

  if (!isOfficialBrandSite) {
    for (const [brand, domains] of Object.entries(OFFICIAL_BRAND_DOMAINS)) {
      if (domains.some((dom) => hostMatchesDomain(host, dom))) {
        continue;
      }
      if (host.includes(brand) || (freeHost && urlLower.includes(brand))) {
        signals.push("brand_impersonation:" + brand);
      }
    }

    if (freeHost) {
      const hasBrandSig = signals.some((s) => s.startsWith("brand_impersonation:"));
      const hasLure = CRYPTO_LURE_TERMS.some((term) => urlLower.includes(term));
      if (hasBrandSig || hasLure) {
        signals.push("free_host_crypto_lure:" + freeHost);
      }
    }

    const parts = host.split(".").filter(Boolean);
    const primaryLabel = parts.length >= 2 ? parts[parts.length - 2] : parts[0] || "";
    if (!freeHost && primaryLabel.length >= 4 && primaryLabel.length <= 24) {
      for (const brand of TYPOSQUAT_BRAND_KEYS) {
        if (primaryLabel === brand || host.includes(brand)) {
          continue;
        }
        const dist = damerauLevenshtein(primaryLabel, brand);
        if (dist >= 1 && dist <= 2) {
          signals.push("typosquat:" + brand);
          break;
        }
      }
    }
  }

  const deduped = Array.from(new Set(signals));
  const isPhishing = deduped.length > 0;
  return {
    isPhishing,
    punycodeHomograph,
    signals: deduped,
    riskScore: isPhishing ? Math.min(0.95, 0.72 + (deduped.length - 1) * 0.08) : 0.0
  };
}

/**
 * Whether miners on a proven network opened the page. Otherwise the gateway fetched it itself from one
 * cloud server, and a quiet result cannot tell a clean site from one that hides from clouds.
 */
function minersOpenedPage(data) {
  const mode = data && data.execution_mode;
  if (mode !== "validator_consensus" && mode !== "onchain_verified") {
    return false;
  }
  const regional = data.diff && data.diff.regional_vantage;
  if (regional && regional.opened_from_home_network === false) {
    return false;
  }
  const networks = data.consensus_slash24_count;
  return networks === undefined || networks === null || Number(networks) >= 1;
}

function isPhishingOrCloakedResult(data) {
  if (!data || typeof data !== "object") {
    return false;
  }
  const statusClass = String(data.status_class || "").toLowerCase();
  const verdict = String(data.verdict || "").toUpperCase();
  const risk = Number(data.risk_score || 0);
  return Boolean(
    data.blocked === true ||
      data.is_cloaked ||
      data.is_cloaking ||
      data.punycode_homograph ||
      statusClass === "phishing_risk" ||
      statusClass === "brand_impersonation" ||
      verdict === "BLOCKED_PHISHING_RISK" ||
      verdict === "BLOCKED_CLOAKED_DRAINER" ||
      risk >= 0.5
  );
}

/** Public blocklist answer for a page, or null when it cannot be reached. Never throws. */
async function fetchPublicCheck(rawUrl) {
  try {
    const page = new URL(String(rawUrl || ""));
    if (!page.hostname.includes(".") || isLoopbackHostname(page.hostname)) {
      return null;
    }
    // Host and path only: query strings can hold private values.
    const target = page.origin + page.pathname;
    const resp = await fetchWithTimeout(
      `${PUBLIC_CHECK_URL}?url=${encodeURIComponent(target)}`,
      { method: "GET" },
      PUBLIC_CHECK_TIMEOUT_MS
    );
    if (!resp.ok) {
      return null;
    }
    const data = await resp.json();
    return data && data.ok === true && data.execution_mode === "public_lists" ? data : null;
  } catch (_err) {
    return null;
  }
}

function publicCheckSignals(pub) {
  const listed = Array.isArray(pub.listed_by) ? pub.listed_by : [];
  return listed.map((hit) => "public_blocklist:" + String(hit.list));
}

async function checkUrlVerdict(url, forceRefresh) {
  const safeUrl = sanitizePageUrl(url);
  const localPhish = detectClientPhishingLure(safeUrl);
  const settings = await getSettings();
  const secErr = validateGatewaySecurity(settings);
  if (secErr) {
    throw new Error(secErr);
  }
  const cacheKey = `${settings.apiBaseUrl}|${settings.region}|${safeUrl}`;
  const now = Date.now();

  if (!forceRefresh && verdictCache.has(cacheKey)) {
    const entry = verdictCache.get(cacheKey);
    if (now - entry.ts < CACHE_TTL_MS) {
      return entry.data;
    }
    verdictCache.delete(cacheKey);
  }

  const endpoint = `${settings.apiBaseUrl}/v1/check?url=${encodeURIComponent(safeUrl)}&region=${encodeURIComponent(settings.region)}`;
  const publicCheck = fetchPublicCheck(safeUrl);
  let data;
  try {
    const resp = await fetchWithTimeout(
      endpoint,
      {
        method: "GET",
        headers: buildGatewayHeaders(settings)
      },
      CHECK_TIMEOUT_MS
    );
    if (!resp.ok) {
      if (resp.status === 422) {
        const detail = (await parseErrorDetail(resp)) || "Target URL rejected by gateway policy or DNS resolution failed";
        const policyErr = new Error(`Policy / DNS unresolvable block (HTTP 422): ${detail}`);
        policyErr.httpStatus = 422;
        policyErr.policyBlocked = true;
        policyErr.detail = detail;
        throw policyErr;
      }
      const err = new Error(`Gateway check returned HTTP ${resp.status}`);
      err.httpStatus = resp.status;
      throw err;
    }
    data = await resp.json();
  } catch (err) {
    if (err && err.policyBlocked) {
      throw err;
    }
    if (localPhish.isPhishing) {
      return {
        sanitizedUrl: safeUrl,
        blocked: true,
        is_cloaked: false,
        status_class: "phishing_risk",
        verdict: localPhish.punycodeHomograph ? "BLOCKED_PUNYCODE_HOMOGRAPH" : "BLOCKED_PHISHING_RISK",
        punycode_homograph: localPhish.punycodeHomograph,
        risk_score: localPhish.riskScore,
        cloaking_delta: 0.0,
        drainer_signals: localPhish.signals,
        execution_mode: "extension_client_heuristic",
        cached: false
      };
    }
    const pub = await publicCheck;
    if (!pub) {
      throw err;
    }
    data = {
      sanitizedUrl: safeUrl,
      blocked: pub.blocked === true,
      is_cloaked: false,
      status_class: pub.status_class,
      verdict: pub.verdict,
      reason: pub.reason,
      risk_score: pub.blocked === true ? 0.95 : 0.0,
      cloaking_delta: 0.0,
      drainer_signals: publicCheckSignals(pub),
      execution_mode: "public_lists",
      cached: false
    };
  }

  // An older gateway still answers SAFE_PASS for a page that only the gateway itself opened.
  if (data && data.verdict === "SAFE_PASS" && !minersOpenedPage(data)) {
    data = Object.assign({}, data, { verdict: "UNKNOWN_UNSCANNED", cached: false });
  }

  const listed = await publicCheck;
  if (listed && listed.blocked === true && !isPhishingOrCloakedResult(data)) {
    data = Object.assign({}, data, {
      blocked: true,
      status_class: "phishing_risk",
      verdict: listed.verdict,
      reason: listed.reason,
      risk_score: Math.max(Number(data.risk_score || 0), 0.95),
      drainer_signals: (Array.isArray(data.drainer_signals) ? data.drainer_signals : []).concat(publicCheckSignals(listed))
    });
  }

  if (localPhish.isPhishing && !isPhishingOrCloakedResult(data)) {
    const existingSignals = Array.isArray(data.drainer_signals) ? data.drainer_signals : [];
    const mergedSignals = Array.from(new Set(existingSignals.concat(localPhish.signals)));
    data = Object.assign({}, data, {
      blocked: true,
      status_class: data.status_class && data.status_class !== "clean" ? data.status_class : "phishing_risk",
      verdict: localPhish.punycodeHomograph ? "BLOCKED_PUNYCODE_HOMOGRAPH" : "BLOCKED_PHISHING_RISK",
      punycode_homograph: Boolean(data.punycode_homograph || localPhish.punycodeHomograph),
      risk_score: Math.max(Number(data.risk_score || 0), localPhish.riskScore),
      drainer_signals: mergedSignals
    });
  } else if (isPhishingOrCloakedResult(data) && !data.blocked) {
    data = Object.assign({}, data, {
      blocked: true,
      verdict:
        data.verdict && data.verdict !== "UNKNOWN_UNSCANNED" && data.verdict !== "SAFE_PASS"
          ? data.verdict
          : data.is_cloaked
            ? "BLOCKED_CLOAKED_DRAINER"
            : data.punycode_homograph
              ? "BLOCKED_PUNYCODE_HOMOGRAPH"
              : "BLOCKED_PHISHING_RISK"
    });
  }

  if (verdictCache.size >= MAX_CACHE_ENTRIES) {
    const oldestKey = verdictCache.keys().next().value;
    if (oldestKey !== undefined) {
      verdictCache.delete(oldestKey);
    }
  }
  verdictCache.set(cacheKey, { ts: now, data });
  return data;
}

async function checkGatewayHealth() {
  const settings = await getSettings();
  const secErr = validateGatewaySecurity(settings);
  if (secErr) {
    return {
      online: false,
      status: "insecure",
      engine: null,
      latencyMs: null,
      error: secErr
    };
  }
  const started = Date.now();
  try {
    const resp = await fetchWithTimeout(
      `${settings.apiBaseUrl}/health`,
      {
        method: "GET",
        headers: buildGatewayHeaders(settings)
      },
      HEALTH_TIMEOUT_MS
    );
    const latencyMs = Math.max(0, Date.now() - started);
    if (!resp.ok) {
      return {
        online: false,
        status: `http_${resp.status}`,
        engine: null,
        latencyMs,
        error: `Health returned HTTP ${resp.status}`
      };
    }
    const body = await resp.json();
    let netuid = body && typeof body.netuid === "number" ? body.netuid : 682;
    let block = body && typeof body.block === "number" ? body.block : null;
    let epoch = body && typeof body.epoch === "number" ? body.epoch : null;
    try {
      const telResp = await fetchWithTimeout(
        `${settings.apiBaseUrl}/v1/telemetry`,
        {
          method: "GET",
          headers: buildGatewayHeaders(settings)
        },
        HEALTH_TIMEOUT_MS
      );
      if (telResp && telResp.ok) {
        const tel = await telResp.json();
        if (tel && typeof tel === "object") {
          if (typeof tel.netuid === "number") netuid = tel.netuid;
          if (typeof tel.block === "number") block = tel.block;
          if (typeof tel.epoch === "number") epoch = tel.epoch;
        }
      }
    } catch (_err) {
      // Optional telemetry enrichment; ignore when endpoint is unavailable
    }
    return {
      online: true,
      status: body && body.status ? String(body.status) : "ok",
      engine: (body && (body.engine || body.mode)) || "vantage",
      netuid,
      block,
      epoch,
      latencyMs,
      error: null
    };
  } catch (err) {
    return {
      online: false,
      status: "offline",
      engine: null,
      latencyMs: null,
      error: err && err.message ? err.message : "Gateway unreachable"
    };
  }
}

async function guardRpcPayload(payload, tabId) {
  const settings = await getSettings();
  const secErr = validateGatewaySecurity(settings);
  if (secErr) {
    throw new Error(secErr);
  }
  const src = payload && typeof payload === "object" ? payload : {};
  const safeOrigin = sanitizeOriginUrl(src.origin);
  const originKey = canonicalizeOriginKey(safeOrigin || src.origin);
  const body = {
    id: src.id !== undefined ? src.id : 1,
    method: typeof src.method === "string" ? src.method : "",
    params: src.params !== undefined ? src.params : [],
    origin: safeOrigin,
    region: settings.region,
    target_region: settings.region
  };

  if (originKey) {
    const activeOverride = await getActiveOverrideForOrigin(originKey);
    if (activeOverride) {
      await appendGuardHistory({
        origin: originKey,
        method: body.method || "unknown",
        verdict: "OVERRIDDEN",
        reason: "Temporary 5m origin override active"
      });
      return {
        jsonrpc: "2.0",
        id: body.id,
        allowed: true,
        blocked: false,
        overridden: true,
        verdict: "OVERRIDDEN",
        reasons: [],
        warnings: ["Allowed via temporary user origin override"]
      };
    }
  }

  const publicCheck = originKey ? fetchPublicCheck(originKey) : Promise.resolve(null);
  let resp;
  try {
    resp = await fetchWithTimeout(
      `${settings.apiBaseUrl}/v1/rpc`,
      {
        method: "POST",
        headers: buildGatewayHeaders(settings, { "Content-Type": "application/json" }),
        body: JSON.stringify(body)
      },
      RPC_TIMEOUT_MS
    );
    if (!resp.ok) {
      throw new Error(`Gateway RPC guard returned HTTP ${resp.status}`);
    }
  } catch (err) {
    const timedOut = isTimeoutError(err);
    const rawMsg = err && err.message ? err.message : timedOut ? "Request aborted on timeout" : "Gateway unreachable";
    // Offline, the built-in lure check still applies: never fail open on a look-alike origin.
    const originLure = originKey ? detectClientPhishingLure(originKey) : { isPhishing: false, signals: [] };
    const listed = await publicCheck;
    const onPublicList = Boolean(listed && listed.blocked === true);
    if (originLure.isPhishing || onPublicList) {
      const verdict = onPublicList
        ? listed.verdict
        : originLure.punycodeHomograph
          ? "BLOCKED_PUNYCODE_HOMOGRAPH"
          : "BLOCKED_PHISHING_RISK";
      const reasons = [
        onPublicList
          ? listed.reason
          : "Look-alike or impersonating origin (offline check): " + originLure.signals.join(", ")
      ];
      const tierExecuted = onPublicList ? "public_lists" : "extension_client_heuristic";
      await appendGuardHistory({
        origin: originKey,
        method: body.method || "unknown",
        verdict,
        reason: reasons[0],
        tier_executed: tierExecuted
      });
      if (typeof tabId === "number" && tabId >= 0) {
        recordTabUpdate(tabId, { badgeStatus: "BLK", gatewayError: rawMsg });
        setBadge(tabId, "BLK");
      }
      return {
        jsonrpc: "2.0",
        id: body.id,
        allowed: false,
        blocked: true,
        verdict,
        reasons,
        warnings: [
          onPublicList
            ? "Gateway unreachable: decided by public phishing blocklists"
            : "Gateway unreachable: decided by the built-in check only"
        ],
        tier_executed: tierExecuted
      };
    }
    const errMsg = timedOut
      ? `Gateway RPC guard timed out after ${Math.round(RPC_TIMEOUT_MS / 100) / 10}s (${rawMsg})`
      : "Gateway unreachable: start local vantage cluster on :8080 or set HTTPS gateway URL (" +
        rawMsg +
        ")";
    await appendGuardHistory({
      origin: originKey || safeOrigin || "",
      method: body.method || "unknown",
      verdict: settings.failClosed ? "FAIL_CLOSED_BLOCK" : "FAIL_OPEN_ALLOW",
      reason: errMsg,
      tier_executed: timedOut ? "timeout_fallback" : "offline_fallback"
    });
    if (typeof tabId === "number" && tabId >= 0) {
      recordTabUpdate(tabId, { badgeStatus: "OFF", gatewayError: errMsg });
      setBadge(tabId, "OFF");
    }
    if (!settings.failClosed) {
      return {
        jsonrpc: "2.0",
        id: body.id,
        allowed: true,
        blocked: false,
        failOpen: true,
        gatewayTimedOut: timedOut,
        verdict: "FAIL_OPEN_ALLOW",
        reasons: [],
        warnings: [
          timedOut
            ? "Gateway RPC guard timed out; allowed in advisory fail-open mode"
            : "Gateway unreachable: start local vantage cluster on :8080 or set HTTPS gateway URL"
        ]
      };
    }
    throw err;
  }

  let data = await resp.json();
  const listed = data.blocked === true ? null : await publicCheck;
  if (listed && listed.blocked === true) {
    data = Object.assign({}, data, {
      allowed: false,
      blocked: true,
      verdict: listed.verdict,
      reasons: (Array.isArray(data.reasons) ? data.reasons : []).concat(listed.reason)
    });
  }
  if (data.blocked === true) {
    const reasons = Array.isArray(data.reasons) ? data.reasons : [];
    await appendGuardHistory({
      origin: originKey || safeOrigin || "",
      method: body.method || "unknown",
      verdict: data.verdict || "BLOCKED",
      reason: reasons.join("; ") || "Blocked by Vantage Pre-Sign RPC Guard",
      tier_executed: data.tier_executed || null,
      simulation: data.simulation || null,
      state_diff: data.state_diff || null,
      intent_mismatch: data.intent_mismatch || null,
      domainless_firewall: data.domainless_firewall || null,
      registry_commitment: data.registry_commitment || null
    });
    if (typeof tabId === "number" && tabId >= 0) {
      const prev = tabState.get(tabId) || { alerts: [] };
      const nextAlerts = [
        {
          method: body.method || "unknown",
          verdict: data.verdict || "BLOCKED",
          reasons,
          tier_executed: data.tier_executed || null,
          simulation: data.simulation || null,
          state_diff: data.state_diff || null,
          intent_mismatch: data.intent_mismatch || null,
          domainless_firewall: data.domainless_firewall || null,
          registry_commitment: data.registry_commitment || null,
          ts: new Date().toISOString()
        },
        ...(prev.alerts || [])
      ].slice(0, 10);
      recordTabUpdate(tabId, { alerts: nextAlerts, lastRpcVerdict: data, badgeStatus: "BLK" });
      setBadge(tabId, "BLK");
    }
  }
  return data;
}

async function verifyApiKeyQuota(overrideBaseUrl, overrideApiKey) {
  const stored = await getSettings();
  const effective = {
    apiBaseUrl: overrideBaseUrl ? normalizeBaseUrl(overrideBaseUrl) : stored.apiBaseUrl,
    region: stored.region,
    apiKey: typeof overrideApiKey === "string" ? overrideApiKey.trim() : stored.apiKey,
    failClosed: stored.failClosed
  };
  if (!effective.apiKey) {
    return { ok: false, authenticated: false, error: "Enter a Gateway API Key first." };
  }
  const secErr = validateGatewaySecurity(effective);
  if (secErr) {
    return { ok: false, authenticated: false, error: secErr };
  }
  try {
    const resp = await fetchWithTimeout(
      `${effective.apiBaseUrl}/v1/keys/me`,
      {
        method: "GET",
        headers: buildGatewayHeaders(effective)
      },
      KEY_VERIFY_TIMEOUT_MS
    );
    if (resp.status === 401 || resp.status === 403) {
      const detail = (await parseErrorDetail(resp)) || "Invalid or unauthorized API key";
      return { ok: false, authenticated: false, httpStatus: resp.status, error: detail };
    }
    if (!resp.ok) {
      const detail = (await parseErrorDetail(resp)) || `Key check returned HTTP ${resp.status}`;
      return { ok: false, authenticated: false, httpStatus: resp.status, error: detail };
    }
    const body = await resp.json();
    return {
      ok: true,
      authenticated: Boolean(body && body.authenticated !== false),
      key_label: (body && body.key_label) || "verified",
      auth_mode: (body && body.auth_mode) || "api_key",
      credits_limit: body && typeof body.credits_limit === "number" ? body.credits_limit : null,
      credits_used: body && typeof body.credits_used === "number" ? body.credits_used : null,
      credits_remaining:
        body && typeof body.credits_remaining === "number" ? body.credits_remaining : null,
      billing_status: (body && body.billing_status) || null
    };
  } catch (err) {
    return {
      ok: false,
      authenticated: false,
      error: err && err.message ? err.message : "Gateway unreachable during key check"
    };
  }
}

async function quickCheckUrl(rawInput) {
  const trimmed = String(rawInput || "").trim();
  if (!trimmed) {
    throw new Error("Enter a URL to inspect.");
  }
  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) ? trimmed : "https://" + trimmed;
  const safeUrl = sanitizePageUrl(withScheme);
  const settings = await getSettings();
  const secErr = validateGatewaySecurity(settings);
  if (secErr) {
    throw new Error(secErr);
  }

  let checkData;
  try {
    checkData = await checkUrlVerdict(safeUrl, true);
  } catch (err) {
    if (err && err.policyBlocked) {
      return {
        sanitizedUrl: safeUrl,
        policyBlocked: true,
        httpStatus: 422,
        verdict: "POLICY_BLOCKED_422",
        blocked: true,
        detail: err.detail || err.message,
        execution_mode: "gateway_policy_422"
      };
    }
    throw err;
  }

  if (checkData && (checkData.blocked === true || checkData.cached === true || checkData.verdict === "SAFE_PASS")) {
    return Object.assign({ sanitizedUrl: safeUrl, source: "check" }, checkData);
  }

  const scanResp = await fetchWithTimeout(
    `${settings.apiBaseUrl}/v1/scan`,
    {
      method: "POST",
      headers: buildGatewayHeaders(settings, { "Content-Type": "application/json" }),
      body: JSON.stringify({
        url: safeUrl,
        target_region: settings.region,
        live_probe: true,
        force_refresh: false
      })
    },
    SCAN_TIMEOUT_MS
  );
  if (scanResp.status === 422) {
    const detail =
      (await parseErrorDetail(scanResp)) || "Target URL rejected by policy or DNS unresolvable";
    return {
      sanitizedUrl: safeUrl,
      policyBlocked: true,
      httpStatus: 422,
      verdict: "POLICY_BLOCKED_422",
      blocked: true,
      detail,
      execution_mode: "gateway_policy_422"
    };
  }
  if (!scanResp.ok) {
    const detail = (await parseErrorDetail(scanResp)) || `Scan returned HTTP ${scanResp.status}`;
    return {
      sanitizedUrl: safeUrl,
      httpStatus: scanResp.status,
      targetUnreachable: scanResp.status === 502 || scanResp.status === 504,
      verdict: scanResp.status === 502 ? "TARGET_UNREACHABLE" : `HTTP_${scanResp.status}`,
      blocked: false,
      detail,
      execution_mode: "gateway_http_error"
    };
  }
  const scanData = await scanResp.json();
  const localPhish = detectClientPhishingLure(safeUrl);
  const existingSignals = Array.isArray(scanData.drainer_signals) ? scanData.drainer_signals : [];
  const mergedSignals = Array.from(new Set(existingSignals.concat(localPhish.signals)));
  const effectiveRisk = Math.max(Number(scanData.risk_score || 0), localPhish.riskScore);
  const statusClass = String(scanData.status_class || "").toLowerCase();
  const isPhish =
    !scanData.is_cloaked &&
    (statusClass === "phishing_risk" ||
      statusClass === "brand_impersonation" ||
      effectiveRisk >= 0.5 ||
      localPhish.isPhishing);
  const isBlocked = Boolean(scanData.is_cloaked || scanData.punycode_homograph || isPhish);
  const verdict = scanData.is_cloaked
    ? "BLOCKED_CLOAKED_DRAINER"
    : scanData.punycode_homograph || localPhish.punycodeHomograph
      ? "BLOCKED_PUNYCODE_HOMOGRAPH"
      : isPhish
        ? "BLOCKED_PHISHING_RISK"
        : minersOpenedPage(scanData)
          ? "SAFE_PASS"
          : "UNKNOWN_UNSCANNED";
  return Object.assign({}, scanData, {
    sanitizedUrl: safeUrl,
    source: "scan",
    blocked: isBlocked,
    status_class: statusClass && statusClass !== "clean" ? scanData.status_class : isPhish ? "phishing_risk" : scanData.status_class || "clean",
    risk_score: effectiveRisk,
    drainer_signals: mergedSignals,
    punycode_homograph: Boolean(scanData.punycode_homograph || localPhish.punycodeHomograph),
    verdict
  });
}

async function triggerLiveScan(url, liveProbe) {
  const safeUrl = sanitizePageUrl(url);
  const settings = await getSettings();
  const secErr = validateGatewaySecurity(settings);
  if (secErr) {
    throw new Error(secErr);
  }
  const resp = await fetchWithTimeout(
    `${settings.apiBaseUrl}/v1/scan`,
    {
      method: "POST",
      headers: buildGatewayHeaders(settings, { "Content-Type": "application/json" }),
      body: JSON.stringify({
        url: safeUrl,
        target_region: settings.region,
        live_probe: Boolean(liveProbe),
        force_refresh: true
      })
    },
    SCAN_TIMEOUT_MS
  );
  if (!resp.ok) {
    const text = await resp.text();
    throw new Error(text || `Scan returned HTTP ${resp.status}`);
  }
  const scanData = await resp.json();
  const cacheKey = `${settings.apiBaseUrl}|${settings.region}|${safeUrl}`;
  verdictCache.delete(cacheKey);
  return scanData;
}

function badgeStatusForCheck(data) {
  if (!data) {
    return "?";
  }
  if (isPhishingOrCloakedResult(data)) {
    return "RISK";
  }
  if (data.verdict === "SAFE_PASS") {
    return "SAFE";
  }
  return "?";
}

if (chrome && chrome.tabs && chrome.tabs.onRemoved && typeof chrome.tabs.onRemoved.addListener === "function") {
  chrome.tabs.onRemoved.addListener((tabId) => {
    tabState.delete(tabId);
  });
}

if (chrome && chrome.tabs && chrome.tabs.onActivated && typeof chrome.tabs.onActivated.addListener === "function") {
  chrome.tabs.onActivated.addListener((activeInfo) => {
    if (!activeInfo || typeof activeInfo.tabId !== "number") {
      return;
    }
    const state = tabState.get(activeInfo.tabId);
    if (state && state.badgeStatus) {
      setBadge(activeInfo.tabId, state.badgeStatus);
    } else if (state && state.check) {
      setBadge(activeInfo.tabId, badgeStatusForCheck(state.check));
    } else {
      setBadge(activeInfo.tabId, "?");
    }
  });
}

if (chrome && chrome.tabs && chrome.tabs.onUpdated && typeof chrome.tabs.onUpdated.addListener === "function") {
  chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (typeof tabId !== "number" || tabId < 0) {
      return;
    }
    if (changeInfo && changeInfo.status === "loading" && changeInfo.url) {
      const prev = tabState.get(tabId);
      if (!prev || prev.url !== changeInfo.url) {
        tabState.delete(tabId);
        setBadge(tabId, "?");
      }
      return;
    }
    if (changeInfo && changeInfo.status === "complete" && tab && tab.url) {
      if (tab.url.startsWith("http://") || tab.url.startsWith("https://")) {
        checkUrlVerdict(tab.url, false)
          .then((data) => {
            const status = badgeStatusForCheck(data);
            recordTabUpdate(tabId, {
              url: sanitizePageUrl(tab.url),
              check: data,
              badgeStatus: status
            });
            setBadge(tabId, status);
          })
          .catch(() => {
            setBadge(tabId, "OFF");
          });
      } else {
        setBadge(tabId, "");
      }
    }
  });
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const hasSenderTab = Boolean(sender && sender.tab);
  const isSubframe = Boolean(sender && typeof sender.frameId === "number" && sender.frameId !== 0);
  const tabId = hasSenderTab ? sender.tab.id : message && message.tabId;

  if (message && message.type === "VANTAGE_CHECK_URL") {
    checkUrlVerdict(message.url, Boolean(message.forceRefresh))
      .then(async (data) => {
        if (!isSubframe) {
          const status = badgeStatusForCheck(data);
          if (typeof tabId === "number" && tabId >= 0) {
            recordTabUpdate(tabId, {
              url: sanitizePageUrl(message.url),
              check: data,
              badgeStatus: status
            });
            setBadge(tabId, status);
          }
          if (data && data.blocked === true) {
            const signals = Array.isArray(data.drainer_signals) ? data.drainer_signals : [];
            await appendGuardHistory({
              origin: canonicalizeOriginKey(message.url) || sanitizePageUrl(message.url),
              method: "URL_CHECK",
              verdict: data.verdict || "RISK",
              reason: signals.join(", ") || "URL threat detected",
              tier_executed: data.tier_executed || data.execution_mode || null,
              state_diff: data.state_diff || null,
              intent_mismatch: data.intent_mismatch || null,
              domainless_firewall: data.domainless_firewall || null,
              registry_commitment: data.registry_commitment || null
            });
          }
        }
        sendResponse({ ok: true, data });
      })
      .catch((err) => {
        if (!isSubframe && typeof tabId === "number" && tabId >= 0) {
          setBadge(tabId, "OFF");
        }
        sendResponse({ ok: false, error: err.message });
      });
    return true;
  }

  if (message && message.type === "VANTAGE_RPC_GUARD") {
    guardRpcPayload(message.payload, tabId)
      .then((data) => sendResponse({ ok: true, data }))
      .catch((err) => sendResponse({ ok: false, error: err.message }));
    return true;
  }

  if (message && message.type === "VANTAGE_GET_HEALTH") {
    checkGatewayHealth()
      .then((health) => sendResponse(Object.assign({ ok: true, health }, health)))
      .catch((err) =>
        sendResponse({
          ok: true,
          online: false,
          status: "offline",
          engine: null,
          latencyMs: null,
          error: err && err.message ? err.message : "Health check failed"
        })
      );
    return true;
  }

  if (message && message.type === "VANTAGE_POPUP_STATUS") {
    if (hasSenderTab) {
      sendResponse({ ok: false, error: "Forbidden: VANTAGE_POPUP_STATUS is popup-only" });
      return false;
    }
    (async () => {
      const settings = await getSettings();
      const targetTabId = typeof (message && message.tabId) === "number" ? message.tabId : tabId;
      let state = (typeof targetTabId === "number" && tabState.get(targetTabId)) || { alerts: [] };
      const secErr = validateGatewaySecurity(settings);
      if (secErr) {
        state = Object.assign({}, state, { gatewayError: secErr });
      } else if (
        message.url &&
        (message.url.startsWith("http://") || message.url.startsWith("https://"))
      ) {
        try {
          const safeUrl = sanitizePageUrl(message.url);
          const checkData = await checkUrlVerdict(safeUrl, false);
          const status = badgeStatusForCheck(checkData);
          if (typeof targetTabId === "number" && targetTabId >= 0) {
            recordTabUpdate(targetTabId, {
              url: safeUrl,
              check: checkData,
              badgeStatus: status,
              gatewayError: null
            });
            setBadge(targetTabId, status);
            state = tabState.get(targetTabId) || state;
          } else {
            state = Object.assign({}, state, { url: safeUrl, check: checkData, gatewayError: null });
          }
        } catch (err) {
          if (err && err.policyBlocked) {
            state = Object.assign({}, state, {
              gatewayError: err.message,
              policyBlocked: true
            });
          } else {
            const configuredGateway = settings.apiBaseUrl || DEFAULT_SETTINGS.apiBaseUrl;
            state = Object.assign({}, state, {
              gatewayError: `Gateway unreachable: verify ${configuredGateway} or start local vantage cluster on :8080`
            });
            if (typeof targetTabId === "number" && targetTabId >= 0) {
              setBadge(targetTabId, "OFF");
            }
          }
        }
      }
      const guardHistory = await getGuardHistory();
      const activeOverride = message.url ? await getActiveOverrideForOrigin(message.url) : null;
      sendResponse({ ok: true, settings, state, guardHistory, activeOverride });
    })();
    return true;
  }

  if (message && message.type === "VANTAGE_TRIGGER_SCAN") {
    if (hasSenderTab) {
      sendResponse({ ok: false, error: "Forbidden: VANTAGE_TRIGGER_SCAN is popup-only" });
      return false;
    }
    triggerLiveScan(message.url, message.liveProbe !== false)
      .then(async (scanData) => {
        const localPhish = detectClientPhishingLure(sanitizePageUrl(message.url));
        const existingSignals = Array.isArray(scanData.drainer_signals) ? scanData.drainer_signals : [];
        const mergedSignals = Array.from(new Set(existingSignals.concat(localPhish.signals)));
        const effectiveRisk = Math.max(Number(scanData.risk_score || 0), localPhish.riskScore);
        const statusClass = String(scanData.status_class || "").toLowerCase();
        const isPhish =
          !scanData.is_cloaked &&
          (statusClass === "phishing_risk" ||
            statusClass === "brand_impersonation" ||
            effectiveRisk >= 0.5 ||
            localPhish.isPhishing);
        const mappedCheck = {
          blocked: Boolean(scanData.is_cloaked || scanData.punycode_homograph || isPhish),
          status_class: statusClass && statusClass !== "clean" ? scanData.status_class : isPhish ? "phishing_risk" : scanData.status_class || "clean",
          verdict: scanData.is_cloaked
            ? "BLOCKED_CLOAKED_DRAINER"
            : scanData.punycode_homograph || localPhish.punycodeHomograph
              ? "BLOCKED_PUNYCODE_HOMOGRAPH"
              : isPhish
                ? "BLOCKED_PHISHING_RISK"
                : minersOpenedPage(scanData)
                  ? "SAFE_PASS"
                  : "UNKNOWN_UNSCANNED",
          risk_score: effectiveRisk,
          cloaking_delta: scanData.cloaking_delta,
          drainer_signals: mergedSignals,
          evidence_hash: scanData.evidence_hash,
          registry_commitment: scanData.registry_commitment || null,
          punycode_homograph: Boolean(scanData.punycode_homograph || localPhish.punycodeHomograph),
          execution_mode: scanData.execution_mode,
          tier_executed: scanData.tier_executed || scanData.execution_mode || null,
          state_diff: scanData.state_diff || null,
          intent_mismatch: scanData.intent_mismatch || null,
          domainless_firewall: scanData.domainless_firewall || null,
          cached: Boolean(scanData.cached)
        };
        const status = badgeStatusForCheck(mappedCheck);
        if (typeof tabId === "number" && tabId >= 0) {
          recordTabUpdate(tabId, {
            url: sanitizePageUrl(message.url),
            check: mappedCheck,
            lastScan: scanData,
            badgeStatus: status,
            gatewayError: null
          });
          setBadge(tabId, status);
        }
        if (mappedCheck.blocked) {
          await appendGuardHistory({
            origin: canonicalizeOriginKey(message.url) || sanitizePageUrl(message.url),
            method: "LIVE_SCAN",
            verdict: mappedCheck.verdict,
            reason: mappedCheck.drainer_signals.join(", ") || "Phishing or cloaked drainer detected",
            tier_executed: mappedCheck.tier_executed,
            state_diff: mappedCheck.state_diff,
            intent_mismatch: mappedCheck.intent_mismatch,
            domainless_firewall: mappedCheck.domainless_firewall,
            registry_commitment: mappedCheck.registry_commitment
          });
        }
        sendResponse({ ok: true, data: scanData });
      })
      .catch((err) => {
        sendResponse({ ok: false, error: err.message });
      });
    return true;
  }

  if (message && message.type === "VANTAGE_SAVE_SETTINGS") {
    if (hasSenderTab) {
      sendResponse({ ok: false, error: "Forbidden: VANTAGE_SAVE_SETTINGS is popup-only" });
      return false;
    }
    const nextSettings = {
      apiBaseUrl: normalizeBaseUrl(message.apiBaseUrl),
      region: normalizeRegion(message.region),
      apiKey: typeof message.apiKey === "string" ? message.apiKey.trim() : "",
      failClosed:
        typeof message.failClosed === "boolean" ? message.failClosed : DEFAULT_SETTINGS.failClosed
    };
    const secErr = validateGatewaySecurity(nextSettings);
    if (secErr) {
      sendResponse({ ok: false, error: secErr });
      return false;
    }
    chrome.storage.local.set(nextSettings).then(() => {
      verdictCache.clear();
      sendResponse({ ok: true, settings: nextSettings });
    });
    return true;
  }

  if (message && message.type === "VANTAGE_SET_OVERRIDE") {
    if (hasSenderTab) {
      sendResponse({ ok: false, error: "Forbidden: VANTAGE_SET_OVERRIDE is popup-only" });
      return false;
    }
    const originKey = canonicalizeOriginKey(message.origin || message.url);
    if (!originKey) {
      sendResponse({ ok: false, error: "Valid http(s) origin is required" });
      return false;
    }
    (async () => {
      const overrides = await getOriginOverrides();
      const now = Date.now();
      const entry = {
        origin: originKey,
        createdAt: now,
        expiresAt: now + OVERRIDE_TTL_MS
      };
      overrides[originKey] = entry;
      await chrome.storage.local.set({ originOverrides: overrides });
      sendResponse({ ok: true, override: entry });
    })();
    return true;
  }

  if (message && message.type === "VANTAGE_CLEAR_OVERRIDE") {
    if (hasSenderTab) {
      sendResponse({ ok: false, error: "Forbidden: VANTAGE_CLEAR_OVERRIDE is popup-only" });
      return false;
    }
    (async () => {
      const rawOrigin = message.origin || message.url;
      if (rawOrigin) {
        const originKey = canonicalizeOriginKey(rawOrigin);
        const overrides = await getOriginOverrides();
        if (originKey && overrides[originKey]) {
          delete overrides[originKey];
          await chrome.storage.local.set({ originOverrides: overrides });
        }
      } else {
        await chrome.storage.local.set({ originOverrides: {} });
      }
      sendResponse({ ok: true });
    })();
    return true;
  }

  if (message && message.type === "VANTAGE_CLEAR_HISTORY") {
    if (hasSenderTab) {
      sendResponse({ ok: false, error: "Forbidden: VANTAGE_CLEAR_HISTORY is popup-only" });
      return false;
    }
    historyWriteQueue = historyWriteQueue
      .then(async () => {
        await chrome.storage.local.set({ guardHistory: [] });
        sendResponse({ ok: true, guardHistory: [] });
      })
      .catch((err) => {
        sendResponse({ ok: false, error: err && err.message ? err.message : "Failed to clear history" });
      });
    return true;
  }

  if (message && message.type === "VANTAGE_VERIFY_KEY") {
    if (hasSenderTab) {
      sendResponse({ ok: false, error: "Forbidden: VANTAGE_VERIFY_KEY is popup-only" });
      return false;
    }
    verifyApiKeyQuota(message.apiBaseUrl, message.apiKey)
      .then((res) => sendResponse(res))
      .catch((err) =>
        sendResponse({
          ok: false,
          authenticated: false,
          error: err && err.message ? err.message : "Key verification failed"
        })
      );
    return true;
  }

  if (message && message.type === "VANTAGE_QUICK_CHECK") {
    if (hasSenderTab) {
      sendResponse({ ok: false, error: "Forbidden: VANTAGE_QUICK_CHECK is popup-only" });
      return false;
    }
    quickCheckUrl(message.url)
      .then((data) => sendResponse({ ok: true, data }))
      .catch((err) =>
        sendResponse({
          ok: false,
          error: err && err.message ? err.message : "Quick check failed"
        })
      );
    return true;
  }

  return false;
});
