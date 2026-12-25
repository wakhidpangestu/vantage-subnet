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
const LIST_GRACE_MS = 800;

const verdictCache = new Map();
const pendingChecks = new Map();
const tabState = new Map();
// Origins where the user read the full-page warning and chose to go on. Signing stays guarded there.
const proceededOrigins = new Set();
const cautionedOrigins = new Set();

// Chrome stops this worker after about 30 idle seconds, so per-tab results also live in session storage.
const sessionArea = (chrome && chrome.storage && chrome.storage.session) || null;
let sessionLoaded = !sessionArea;
const sessionReady = sessionArea
  ? sessionArea
      .get(["tabState", "proceededOrigins", "cautionedOrigins"])
      .then((stored) => {
        for (const [id, value] of Object.entries(stored.tabState || {})) {
          if (!tabState.has(Number(id))) tabState.set(Number(id), value);
        }
        for (const origin of stored.proceededOrigins || []) proceededOrigins.add(origin);
        for (const origin of stored.cautionedOrigins || []) cautionedOrigins.add(origin);
      })
      .catch(() => {})
      .then(() => {
        sessionLoaded = true;
      })
  : Promise.resolve();

function saveSession() {
  if (!sessionArea) {
    return;
  }
  sessionReady
    .then(() =>
      sessionArea.set({
        tabState: Object.fromEntries(tabState),
        proceededOrigins: Array.from(proceededOrigins),
        cautionedOrigins: Array.from(cautionedOrigins)
      })
    )
    .catch(() => {});
}

function whenSessionReady(run) {
  if (sessionLoaded) {
    run();
  } else {
    sessionReady.then(run);
  }
}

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

/** A host that only exists on this computer or this network. Its address is never sent anywhere. */
function isPrivateHost(hostname) {
  const h = String(hostname || "").trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (!h || isLoopbackHostname(h) || /\.(localhost|local|internal|lan|home|corp|intranet|home\.arpa)$/.test(h)) {
    return true;
  }
  // An IPv4 address written as IPv6: [::ffff:127.0.0.1] arrives here as ::ffff:7f00:1.
  const mapped = /^::(?:ffff:)?([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(h);
  if (mapped) {
    const high = parseInt(mapped[1], 16);
    const low = parseInt(mapped[2], 16);
    return isPrivateHost([high >> 8, high & 255, low >> 8, low & 255].join("."));
  }
  if (h.includes(":")) {
    return /^(::1?$|f[cd]|fe[89ab])/.test(h);
  }
  if (!h.includes(".")) {
    return true;
  }
  const v4 = /^(\d+)\.(\d+)\.\d+\.\d+$/.exec(h);
  if (!v4) {
    return false;
  }
  const a = Number(v4[1]);
  const b = Number(v4[2]);
  return (
    a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
  );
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
  } else if (status === "!") {
    chrome.action.setBadgeText({ tabId, text: "!" });
    setBg({ tabId, color: "#CA8A04" });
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
  saveSession();
}

function pushTabAlert(tabId, alert) {
  if (typeof tabId !== "number" || tabId < 0) {
    return;
  }
  const prev = tabState.get(tabId) || { alerts: [] };
  const alerts = [Object.assign({ ts: new Date().toISOString() }, alert), ...(prev.alerts || [])].slice(0, 10);
  recordTabUpdate(tabId, { alerts, badgeStatus: "BLK" });
  setBadge(tabId, "BLK");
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
      const last = existing[0];
      // Reloading a blocked page is one event, not twenty.
      if (
        entry.method === "URL_CHECK" &&
        last &&
        last.method === entry.method &&
        last.origin === entry.origin &&
        last.verdict === entry.verdict &&
        Date.now() - Date.parse(last.timestamp) < CACHE_TTL_MS
      ) {
        return existing;
      }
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

// Real words and projects one or two letters away from a brand. Never treated as a typosquat.
const NOT_TYPOSQUATS = new Set(["jupyter", "tremor", "fantom", "tenor", "tezos", "razor", "lodger", "fledger"]);

// Words that turn a brand name in a domain into bait.
const HOST_BAIT_TOKENS = new Set([
  "airdrop", "airdrops", "app", "auth", "bonus", "claim", "claims", "connect", "drop", "help", "login", "mint",
  "official", "portal", "recover", "recovery", "restore", "reward", "rewards", "secure", "signin", "stake",
  "staking", "support", "sync", "unlock", "update", "validate", "verify", "wallet", "web3"
]);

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

const CRYPTO_TERMS = new Set([
  "airdrop", "bitcoin", "bnb", "btc", "crypto", "defi", "eth", "ethereum", "nft", "seed", "sol", "solana", "token",
  "usdc", "usdt", "wallet", "web3"
]);
const CJK_LURE_TERMS = [
  "\u8d28\u62bc",
  "\u5e74\u5316\u6536\u76ca",
  "\u6536\u76ca",
  "\u94b1\u5305",
  "\u7a7a\u6295",
  "\u767b\u5f55"
];

// Letters from other scripts that look like a Latin letter in a browser's address bar.
const LOOKALIKE_LETTERS = {
  "\u0430": "a", "\u0432": "b", "\u0435": "e", "\u043a": "k", "\u043c": "m", "\u043d": "h", "\u043e": "o",
  "\u0440": "p", "\u0441": "c", "\u0442": "t", "\u0443": "y", "\u0445": "x", "\u0455": "s", "\u0456": "i",
  "\u0458": "j", "\u0501": "d", "\u051b": "q", "\u051d": "w", "\u03b1": "a", "\u03bf": "o", "\u03c1": "p",
  "\u03bd": "v", "\u03b9": "i", "\u03ba": "k", "\u03c4": "t", "\u0131": "i", "\u0269": "i", "\u0261": "g",
  "\u0142": "l", "\u00f8": "o", "\u0111": "d", "\u00df": "b"
};

/** RFC 3492 decoder for one label without its xn-- prefix. Null when the label is not valid punycode. */
function decodePunycodeLabel(encoded) {
  const split = encoded.lastIndexOf("-");
  const out = split > 0 ? Array.from(encoded.slice(0, split), (ch) => ch.codePointAt(0)) : [];
  let n = 128;
  let i = 0;
  let bias = 72;
  let first = true;
  for (let pos = split > 0 ? split + 1 : 0; pos < encoded.length; ) {
    const before = i;
    let weight = 1;
    for (let k = 36; ; k += 36) {
      const code = encoded.charCodeAt(pos);
      pos += 1;
      const digit = code >= 97 && code <= 122 ? code - 97 : code >= 48 && code <= 57 ? code - 22 : -1;
      if (digit < 0) return null;
      i += digit * weight;
      const threshold = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
      if (digit < threshold) break;
      weight *= 36 - threshold;
    }
    const size = out.length + 1;
    let delta = first ? Math.floor((i - before) / 700) : Math.floor((i - before) / 2);
    first = false;
    delta += Math.floor(delta / size);
    let k = 0;
    for (; delta > 455; k += 36) delta = Math.floor(delta / 35);
    bias = k + Math.floor((36 * delta) / (delta + 38));
    n += Math.floor(i / size);
    i %= size;
    if (n > 0x10ffff) return null;
    out.splice(i, 0, n);
    i += 1;
  }
  return out.map((cp) => String.fromCodePoint(cp)).join("");
}

/** What a reader sees: accents dropped and foreign look-alike letters mapped to Latin. */
function readableSkeleton(text) {
  return Array.from(text.normalize("NFD").replace(/[\u0300-\u036f]/g, ""), (ch) => LOOKALIKE_LETTERS[ch] || ch).join("");
}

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

const NO_LURE = { isPhishing: false, isSuspicious: false, signals: [], riskScore: 0.0, punycodeHomograph: false };

/**
 * Judges a URL by its name alone. `isPhishing` blocks the page, so it needs an unmistakable imitation;
 * `isSuspicious` only shows a caution. A real site must never be blocked for a coincidental name.
 */
function detectClientPhishingLure(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch (_err) {
    return NO_LURE;
  }
  const host = String(parsed.hostname || "").toLowerCase().replace(/\.$/, "");
  if (!host || isPrivateHost(host) || VANTAGE_ALLOWLIST_HOSTS.has(host)) {
    return NO_LURE;
  }
  for (const domains of Object.values(OFFICIAL_BRAND_DOMAINS)) {
    if (domains.some((dom) => hostMatchesDomain(host, dom))) {
      return NO_LURE;
    }
  }

  const strong = [];
  const weak = [];
  const freeHost = FREE_HOST_SUFFIXES.find((suffix) => hostMatchesDomain(host, suffix)) || null;
  const ownName = freeHost ? host.slice(0, -freeHost.length - 1) : host;
  const labels = ownName.split(".").filter(Boolean);
  const nameTokens = labels.join("-").split("-").filter(Boolean);

  let path = parsed.pathname;
  try {
    path = decodeURIComponent(path);
  } catch (_err) {
    // Keep the raw path on malformed percent encoding
  }
  const pathTokens = path.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  const bait = nameTokens.some((t) => HOST_BAIT_TOKENS.has(t));

  let punycodeHomograph = false;
  let hasForeignLabel = false;
  const readableTokens = [];
  for (const label of labels) {
    if (!label.startsWith("xn--")) continue;
    hasForeignLabel = true;
    const decoded = decodePunycodeLabel(label.slice(4));
    if (decoded) {
      readableTokens.push(...readableSkeleton(decoded).split("-").filter(Boolean));
    }
  }

  const brands = Object.keys(OFFICIAL_BRAND_DOMAINS);
  for (const token of readableTokens) {
    if (brands.some((brand) => token === brand || (brand.length >= 6 && damerauLevenshtein(token, brand) === 1))) {
      punycodeHomograph = true;
    }
  }
  if (punycodeHomograph) {
    strong.push("punycode_homograph");
  } else if (hasForeignLabel) {
    weak.push("international_domain");
  }

  let brandHit = false;
  for (const brand of brands) {
    const asToken = nameTokens.includes(brand);
    // "metamaskio" imitates MetaMask, but "solidoak" has nothing to do with Lido.
    const glued =
      !asToken &&
      brand.length >= 7 &&
      nameTokens.some((t) => t.startsWith(brand) || t.endsWith(brand));
    const onFreeHostPath = freeHost !== null && pathTokens.includes(brand);
    if (!asToken && !glued && !onFreeHostPath) continue;
    brandHit = true;
    const signal = "brand_impersonation:" + brand;
    if (freeHost !== null || bait || host.includes("---")) {
      strong.push(signal);
    } else {
      weak.push(signal);
    }
  }

  if (host.includes("---")) {
    (brandHit ? strong : weak).push("suspicious_multi_hyphen_host");
  }

  if (freeHost !== null) {
    const words = nameTokens.concat(pathTokens);
    const cjk = CJK_LURE_TERMS.some((term) => path.includes(term));
    const lure = cjk || (words.some((t) => CRYPTO_TERMS.has(t)) && words.some((t) => HOST_BAIT_TOKENS.has(t)));
    if (brandHit) {
      strong.push("free_host_crypto_lure:" + freeHost);
    } else if (lure) {
      weak.push("free_host_crypto_lure:" + freeHost);
    }
  } else if (!brandHit && labels.length >= 2) {
    const primary = labels[labels.length - 2];
    for (const part of primary.startsWith("xn--") ? [] : primary.split("-")) {
      if (part.length < 5 || NOT_TYPOSQUATS.has(part)) continue;
      for (const brand of brands) {
        if (brand.length < 6) continue;
        const dist = damerauLevenshtein(part, brand);
        if (dist === 1) {
          strong.push("typosquat:" + brand);
        } else if (dist === 2 && brand.length >= 8) {
          weak.push("typosquat:" + brand);
        }
      }
    }
  }

  const isPhishing = strong.length > 0;
  const signals = Array.from(new Set(strong.concat(weak)));
  return {
    isPhishing,
    isSuspicious: !isPhishing && signals.length > 0,
    punycodeHomograph,
    signals,
    riskScore: isPhishing ? Math.min(0.95, 0.72 + (signals.length - 1) * 0.08) : signals.length > 0 ? 0.35 : 0.0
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

// Signals that come from the domain name alone. A real, well-known site can trip them by coincidence.
const NAME_ONLY_SIGNAL = /^(typosquat:|brand_impersonation:|free_host_crypto_lure:|suspicious_multi_hyphen_host|punycode)/;

function isNameOnlyThreat(data) {
  const signals = Array.isArray(data.drainer_signals) ? data.drainer_signals : [];
  if (data.is_cloaked || data.is_cloaking || data.verdict === "BLOCKED_CLOAKED_DRAINER") {
    return false;
  }
  return signals.every((s) => NAME_ONLY_SIGNAL.test(String(s))) && (signals.length > 0 || data.punycode_homograph === true);
}

// Below this, the public check's name model sees no copy of a listed phishing name (jupyter.org 0.9973).
const NAME_MODEL_AGREES = 0.998;

/** True when neither the built-in check nor the name model backs a gateway block for the name alone. */
function onlyGatewayDoubtsName(pub, local) {
  return !local.isPhishing && Number(pub && pub.domain_model && pub.domain_model.score) < NAME_MODEL_AGREES;
}

/**
 * The page differed for scanners and the only sign in its code is a test for automated browsers. Big
 * real sites do that to keep bots out (pypi.org), so on a known site it is not proof of a drainer.
 */
function isBotCheckOnly(data) {
  const signals = Array.isArray(data.drainer_signals) ? data.drainer_signals : [];
  return data.punycode_homograph !== true && signals.length > 0 && signals.every((s) => s === "cloaking:webdriver");
}

const BRAND_NAMES = {
  metamask: "MetaMask", moonpay: "MoonPay", opensea: "OpenSea", trustwallet: "Trust Wallet",
  pancakeswap: "PancakeSwap", eigenlayer: "EigenLayer"
};

function imitatedBrand(data) {
  const hit = (Array.isArray(data.drainer_signals) ? data.drainer_signals : [])
    .map((s) => /^(?:typosquat|brand_impersonation):([a-z]+)$/.exec(String(s)))
    .find(Boolean);
  return hit ? BRAND_NAMES[hit[1]] || hit[1][0].toUpperCase() + hit[1].slice(1) : "";
}

/** A verdict in two plain sentences, shared by the page warning and the toolbar popup. */
function explainVerdict(data) {
  const verdict = String(data.verdict || "");
  const brand = imitatedBrand(data);
  if (data.blocked === true) {
    const advice = " Do not connect a wallet or sign anything here.";
    if (data.is_cloaked || data.is_cloaking || verdict === "BLOCKED_CLOAKED_DRAINER") {
      return {
        title: "This site shows a different page to scanners",
        text: "Security scanners see a harmless page while visitors get another one. Wallet drainers hide this way." + advice
      };
    }
    if (verdict === "BLOCKED_PUBLIC_BLOCKLIST") {
      return { title: "This is a known phishing site", text: String(data.reason || "It is on a public phishing list.") + advice };
    }
    if (verdict === "BLOCKED_PUNYCODE_HOMOGRAPH") {
      return {
        title: "This address is a look-alike",
        text: "It swaps normal letters for near-identical ones to pass as another site." + advice
      };
    }
    if (brand) {
      return {
        title: "This site imitates " + brand,
        text: "The address copies the " + brand + " name but does not belong to " + brand + "." + advice
      };
    }
    return { title: "This site is dangerous", text: "It matches known wallet phishing patterns." + advice };
  }
  if (verdict === "CAUTION_BOT_CHECK") {
    return { title: "Known site, but scanners see another page", text: String(data.reason) };
  }
  if (/^(CAUTION|REVIEW)_/.test(verdict)) {
    return { title: "Check the address first", text: String(data.reason || "The name resembles a known brand.") };
  }
  if (verdict === "SAFE_PASS") {
    return {
      title: "Same page everywhere",
      text: "Miners on other networks saw the same page, with no phishing signs. Still read what you sign."
    };
  }
  if (verdict === "LOCAL_SITE") {
    return { title: "Local page", text: String(data.reason) };
  }
  return {
    title: "Not confirmed yet",
    text: "No warning on file, but no home or mobile miner has opened this page. Run a live scan before you sign."
  };
}

/**
 * One verdict from the three sources: the gateway (or a live scan), the public blocklists and the
 * built-in name check. Every path uses this, so a rescan can never quietly clear a listed site.
 */
function mergeVerdict(gatewayData, pub, local) {
  const merged = decideVerdict(gatewayData, pub, local);
  merged.explain = explainVerdict(merged);
  return merged;
}

function decideVerdict(gatewayData, pub, local) {
  let data = Object.assign({}, gatewayData);
  const signals = () => (Array.isArray(data.drainer_signals) ? data.drainer_signals : []);
  const known = Boolean(pub && pub.known_site === true);

  // An older gateway still answers SAFE_PASS for a page that only the gateway itself opened.
  if (data.verdict === "SAFE_PASS" && !minersOpenedPage(data)) {
    data = Object.assign(data, { verdict: "UNKNOWN_UNSCANNED", cached: false });
  }

  if (pub && pub.blocked === true) {
    const alreadyThreat = isPhishingOrCloakedResult(data);
    return Object.assign(data, {
      blocked: true,
      status_class: alreadyThreat ? data.status_class : "phishing_risk",
      verdict: alreadyThreat && /^BLOCKED_/.test(String(data.verdict || "")) ? data.verdict : pub.verdict,
      reason: pub.reason,
      risk_score: Math.max(Number(data.risk_score || 0), 0.95),
      drainer_signals: Array.from(new Set(signals().concat(publicCheckSignals(pub))))
    });
  }

  // Without the list, the gateway's wider name match needs the stricter local check to agree.
  const unconfirmed = pub ? onlyGatewayDoubtsName(pub, local) : !local.isPhishing;
  const namePlausible = known || unconfirmed || (data.punycode_homograph === true && !local.isPhishing && !local.punycodeHomograph);
  if (isPhishingOrCloakedResult(data) && namePlausible && isNameOnlyThreat(data)) {
    return Object.assign(data, {
      blocked: false,
      punycode_homograph: false,
      status_class: "unknown",
      verdict: "CAUTION_LOOKALIKE_DOMAIN",
      reason: known
        ? "The name resembles a wallet brand, but this is a known site."
        : data.punycode_homograph === true
          ? "The address uses international characters. Make sure it is the site you meant."
          : "The name resembles a wallet brand. Check the address before you connect a wallet.",
      risk_score: Math.min(Number(data.risk_score || 0), 0.35)
    });
  }

  if (known && isPhishingOrCloakedResult(data) && isBotCheckOnly(data)) {
    return Object.assign(data, {
      blocked: false,
      is_cloaked: false,
      is_cloaking: false,
      status_class: "unknown",
      verdict: "CAUTION_BOT_CHECK",
      reason: "This is an established site that checks for bots, which is common. Still read what you sign.",
      risk_score: Math.min(Number(data.risk_score || 0), 0.35)
    });
  }

  if (local.isPhishing && !known && !isPhishingOrCloakedResult(data)) {
    return Object.assign(data, {
      blocked: true,
      status_class: data.status_class && data.status_class !== "clean" ? data.status_class : "phishing_risk",
      verdict: local.punycodeHomograph ? "BLOCKED_PUNYCODE_HOMOGRAPH" : "BLOCKED_PHISHING_RISK",
      punycode_homograph: Boolean(data.punycode_homograph || local.punycodeHomograph),
      risk_score: Math.max(Number(data.risk_score || 0), local.riskScore),
      drainer_signals: Array.from(new Set(signals().concat(local.signals)))
    });
  }

  if (isPhishingOrCloakedResult(data)) {
    if (local.isPhishing || local.isSuspicious) {
      data.drainer_signals = Array.from(new Set(signals().concat(local.signals)));
    }
    if (!data.blocked || !/^BLOCKED/.test(String(data.verdict || ""))) {
      data.verdict = data.is_cloaked
        ? "BLOCKED_CLOAKED_DRAINER"
        : data.punycode_homograph
          ? "BLOCKED_PUNYCODE_HOMOGRAPH"
          : "BLOCKED_PHISHING_RISK";
    }
    data.blocked = true;
    return data;
  }

  const listCaution = pub && /^(CAUTION|REVIEW)_/.test(String(pub.verdict || "")) ? pub : null;
  const disputed = Boolean(listCaution && listCaution.verdict.startsWith("REVIEW_"));
  if (listCaution && !(disputed && data.verdict === "SAFE_PASS")) {
    return Object.assign(data, { blocked: false, verdict: listCaution.verdict, reason: listCaution.reason });
  }
  if (local.isSuspicious && !known) {
    return Object.assign(data, {
      blocked: false,
      verdict: "CAUTION_LOOKALIKE_DOMAIN",
      reason: local.signals.includes("international_domain")
        ? "The address uses international characters. Make sure it is the site you meant."
        : "The name resembles a wallet brand. Check the address before you connect a wallet.",
      risk_score: Math.max(Number(data.risk_score || 0), local.riskScore),
      drainer_signals: Array.from(new Set(signals().concat(local.signals)))
    });
  }
  return data;
}

function verdictCacheKey(settings, safeUrl) {
  return `${settings.apiBaseUrl}|${settings.region}|${safeUrl}`;
}

function storeVerdict(cacheKey, data) {
  if (verdictCache.size >= MAX_CACHE_ENTRIES) {
    const oldestKey = verdictCache.keys().next().value;
    if (oldestKey !== undefined) {
      verdictCache.delete(oldestKey);
    }
  }
  verdictCache.set(cacheKey, { ts: Date.now(), data });
}

/** Private addresses are only ever sent to a gateway that runs on this same computer. */
function staysOnThisComputer(safeUrl, settings) {
  try {
    return isPrivateHost(new URL(safeUrl).hostname) && !isLoopbackHostname(new URL(settings.apiBaseUrl).hostname);
  } catch (_err) {
    return false;
  }
}

/** Host and path. Pages are checked automatically, so search terms and form values must stay here. */
function withoutQuery(rawUrl) {
  const parsed = new URL(sanitizePageUrl(rawUrl));
  parsed.search = "";
  return parsed.toString();
}

/**
 * @param {string} url
 * @param {boolean} [askedByUser] True for an address the user typed: it is checked exactly as given.
 */
async function checkUrlVerdict(url, askedByUser) {
  const safeUrl = askedByUser ? sanitizePageUrl(url) : withoutQuery(url);
  const settings = await getSettings();
  const secErr = validateGatewaySecurity(settings);
  if (secErr) {
    throw new Error(secErr);
  }
  if (staysOnThisComputer(safeUrl, settings)) {
    const localSite = {
      sanitizedUrl: safeUrl,
      blocked: false,
      verdict: "LOCAL_SITE",
      status_class: "unknown",
      reason: "This address only exists on your own network, so it was not sent anywhere.",
      risk_score: 0,
      cloaking_delta: 0,
      drainer_signals: [],
      execution_mode: "not_checked"
    };
    return Object.assign(localSite, { explain: explainVerdict(localSite) });
  }
  const cacheKey = verdictCacheKey(settings, safeUrl);
  if (!askedByUser) {
    const entry = verdictCache.get(cacheKey);
    if (entry && Date.now() - entry.ts < CACHE_TTL_MS) {
      return entry.data;
    }
    verdictCache.delete(cacheKey);
    // The page and the tab listener ask about the same address at the same moment.
    if (pendingChecks.has(cacheKey)) {
      return pendingChecks.get(cacheKey);
    }
  }
  const run = fetchUrlVerdict(safeUrl, settings)
    .then((data) => {
      storeVerdict(cacheKey, data);
      return data;
    })
    .finally(() => pendingChecks.delete(cacheKey));
  pendingChecks.set(cacheKey, run);
  return run;
}

async function fetchUrlVerdict(safeUrl, settings) {
  const local = detectClientPhishingLure(safeUrl);
  const publicCheck = fetchPublicCheck(safeUrl);
  const endpoint = `${settings.apiBaseUrl}/v1/check?url=${encodeURIComponent(safeUrl)}&region=${encodeURIComponent(settings.region)}`;
  let data = null;
  let gatewayErr = null;
  try {
    const resp = await fetchWithTimeout(
      endpoint,
      {
        method: "GET",
        headers: buildGatewayHeaders(settings)
      },
      CHECK_TIMEOUT_MS
    );
    if (resp.status === 422) {
      const detail = (await parseErrorDetail(resp)) || "Target URL rejected by gateway policy or DNS resolution failed";
      gatewayErr = new Error(`Policy / DNS unresolvable block (HTTP 422): ${detail}`);
      gatewayErr.httpStatus = 422;
      gatewayErr.policyBlocked = true;
      gatewayErr.detail = detail;
    } else if (!resp.ok) {
      gatewayErr = new Error(`Gateway check returned HTTP ${resp.status}`);
      gatewayErr.httpStatus = resp.status;
    } else {
      data = await resp.json();
    }
  } catch (err) {
    gatewayErr = err;
  }

  // When the danger is already clear, warn now: a slow list lookup must not hold the warning back while
  // the page is usable. A gateway block for the name or a bot check alone waits: the list knows real sites.
  const alreadyDangerous =
    local.isPhishing || Boolean(data && isPhishingOrCloakedResult(data) && !isNameOnlyThreat(data) && !isBotCheckOnly(data));
  const pub = alreadyDangerous
    ? await Promise.race([publicCheck, new Promise((resolve) => setTimeout(resolve, LIST_GRACE_MS, null))])
    : await publicCheck;
  if (!data) {
    // A gateway that cannot open the page says nothing about it: the other two checks still decide.
    const decided = local.isPhishing || Boolean(pub && (pub.blocked === true || !gatewayErr.policyBlocked));
    if (!decided) {
      throw gatewayErr;
    }
    data = {
      sanitizedUrl: safeUrl,
      blocked: false,
      is_cloaked: false,
      status_class: "unknown",
      verdict: "UNKNOWN_UNSCANNED",
      reason: pub ? pub.reason : undefined,
      risk_score: 0,
      cloaking_delta: 0,
      drainer_signals: [],
      execution_mode: pub ? "public_lists" : "extension_client_heuristic",
      cached: false
    };
  }
  return mergeVerdict(data, pub, local);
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
    const knownSite = Boolean(listed && listed.known_site === true);
    if (onPublicList || (originLure.isPhishing && !knownSite)) {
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
      recordTabUpdate(tabId, { gatewayError: rawMsg });
      pushTabAlert(tabId, { method: body.method || "unknown", verdict, reasons, tier_executed: tierExecuted });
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
  if (data.blocked !== true && originKey) {
    const pub = await publicCheck;
    const lure = detectClientPhishingLure(originKey);
    const listed = Boolean(pub && pub.blocked === true);
    if (listed || (lure.isPhishing && !(pub && pub.known_site === true))) {
      data = Object.assign({}, data, {
        allowed: false,
        blocked: true,
        verdict: listed
          ? pub.verdict
          : lure.punycodeHomograph
            ? "BLOCKED_PUNYCODE_HOMOGRAPH"
            : "BLOCKED_PHISHING_RISK",
        reasons: (Array.isArray(data.reasons) ? data.reasons : []).concat(
          listed ? pub.reason : "This site imitates a wallet brand: " + lure.signals.join(", ")
        )
      });
    }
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
    recordTabUpdate(tabId, { lastRpcVerdict: data });
    pushTabAlert(tabId, {
      method: body.method || "unknown",
      verdict: data.verdict || "BLOCKED",
      reasons,
      tier_executed: data.tier_executed || null,
      simulation: data.simulation || null,
      state_diff: data.state_diff || null,
      intent_mismatch: data.intent_mismatch || null,
      domainless_firewall: data.domainless_firewall || null,
      registry_commitment: data.registry_commitment || null
    });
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

  if (checkData && checkData.verdict === "LOCAL_SITE") {
    return checkData;
  }

  let scanResp;
  try {
    scanResp = await fetchWithTimeout(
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
  } catch (_err) {
    // No live scan, but the blocklists and the name check did answer.
    return Object.assign({ sanitizedUrl: safeUrl, source: "check" }, checkData, {
      reason: "The live scan did not answer. " + (checkData.reason || "This page is not confirmed safe.")
    });
  }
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
  return Object.assign(await verdictFromScan(scanData, safeUrl), { sanitizedUrl: safeUrl, source: "scan" });
}

/** Turns a raw scan into a verdict with the same rules as the page check. */
async function verdictFromScan(scanData, safeUrl) {
  const quiet = minersOpenedPage(scanData) ? "SAFE_PASS" : "UNKNOWN_UNSCANNED";
  const base = Object.assign({}, scanData, {
    blocked: false,
    verdict: scanData.is_cloaked ? "BLOCKED_CLOAKED_DRAINER" : quiet,
    status_class: scanData.status_class || "clean",
    drainer_signals: Array.isArray(scanData.drainer_signals) ? scanData.drainer_signals : [],
    tier_executed: scanData.tier_executed || scanData.execution_mode || null
  });
  return mergeVerdict(base, await fetchPublicCheck(safeUrl), detectClientPhishingLure(safeUrl));
}

async function triggerLiveScan(url, liveProbe) {
  const safeUrl = sanitizePageUrl(url);
  const settings = await getSettings();
  const secErr = validateGatewaySecurity(settings);
  if (secErr) {
    throw new Error(secErr);
  }
  if (staysOnThisComputer(safeUrl, settings)) {
    throw new Error("This address only exists on your own network, so miners cannot open it.");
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
    throw new Error((await parseErrorDetail(resp)) || `Scan returned HTTP ${resp.status}`);
  }
  const scanData = await resp.json();
  const check = await verdictFromScan(scanData, safeUrl);
  storeVerdict(verdictCacheKey(settings, withoutQuery(safeUrl)), check);
  return { scanData, check };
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
  if (/^(CAUTION|REVIEW)_/.test(String(data.verdict || ""))) {
    return "!";
  }
  return data.verdict === "LOCAL_SITE" ? "" : "?";
}

if (chrome && chrome.tabs && chrome.tabs.onRemoved && typeof chrome.tabs.onRemoved.addListener === "function") {
  chrome.tabs.onRemoved.addListener((tabId) => {
    tabState.delete(tabId);
    saveSession();
  });
}

if (chrome && chrome.tabs && chrome.tabs.onActivated && typeof chrome.tabs.onActivated.addListener === "function") {
  chrome.tabs.onActivated.addListener((activeInfo) => {
    if (!activeInfo || typeof activeInfo.tabId !== "number") {
      return;
    }
    whenSessionReady(() => {
      const state = tabState.get(activeInfo.tabId);
      if (state && typeof state.badgeStatus === "string") {
        setBadge(activeInfo.tabId, state.badgeStatus);
      } else if (state && state.check) {
        setBadge(activeInfo.tabId, badgeStatusForCheck(state.check));
      } else {
        setBadge(activeInfo.tabId, "?");
      }
    });
  });
}

if (chrome && chrome.tabs && chrome.tabs.onUpdated && typeof chrome.tabs.onUpdated.addListener === "function") {
  chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (typeof tabId !== "number" || tabId < 0) {
      return;
    }
    if (changeInfo && changeInfo.status === "loading" && changeInfo.url) {
      whenSessionReady(() => {
        const prev = tabState.get(tabId);
        if (!prev || prev.url !== changeInfo.url) {
          tabState.delete(tabId);
          saveSession();
          setBadge(tabId, "?");
        }
      });
      return;
    }
    if (changeInfo && changeInfo.status === "complete" && tab && tab.url) {
      if (tab.url.startsWith("http://") || tab.url.startsWith("https://")) {
        checkUrlVerdict(tab.url)
          .then((data) => {
            const prev = tabState.get(tabId);
            // A transaction blocked while the page loaded outranks the page verdict.
            const status = prev && prev.badgeStatus === "BLK" ? "BLK" : badgeStatusForCheck(data);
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

  if (message && (message.type === "VANTAGE_PROCEED" || message.type === "VANTAGE_LEAVE")) {
    // Only the warning page that our own content script draws in a tab's top frame may ask for these.
    if (!hasSenderTab || isSubframe) {
      sendResponse({ ok: false, error: "Forbidden: only a page warning can send this" });
      return false;
    }
    if (message.type === "VANTAGE_LEAVE") {
      if (chrome.tabs && typeof chrome.tabs.update === "function") {
        chrome.tabs.update(tabId, { url: "chrome://newtab/" });
      }
      sendResponse({ ok: true });
      return false;
    }
    const originKey = canonicalizeOriginKey(sender.url || sender.tab.url || message.url);
    if (originKey) {
      proceededOrigins.add(originKey);
      saveSession();
      appendGuardHistory({ origin: originKey, method: "URL_CHECK", verdict: "PROCEEDED", reason: "You opened this site after the warning" });
    }
    sendResponse({ ok: Boolean(originKey) });
    return false;
  }

  if (message && message.type === "VANTAGE_CHECK_URL") {
    sessionReady
      .then(() => checkUrlVerdict(message.url))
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
              reason: data.reason || signals.join(", ") || "URL threat detected",
              tier_executed: data.tier_executed || data.execution_mode || null,
              state_diff: data.state_diff || null,
              intent_mismatch: data.intent_mismatch || null,
              domainless_firewall: data.domainless_firewall || null,
              registry_commitment: data.registry_commitment || null
            });
          }
        }
        const originKey = canonicalizeOriginKey(message.url);
        // A caution is said once per site and browser session.
        let showCaution = false;
        if (!isSubframe && hasSenderTab && badgeStatusForCheck(data) === "!" && !cautionedOrigins.has(originKey)) {
          showCaution = true;
          cautionedOrigins.add(originKey);
          saveSession();
        }
        sendResponse({ ok: true, data, showCaution, proceeded: proceededOrigins.has(originKey) });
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
    sessionReady
      .then(() => guardRpcPayload(message.payload, tabId))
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
      await sessionReady;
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
          const checkData = await checkUrlVerdict(safeUrl);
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
      .then(async ({ scanData, check: mappedCheck }) => {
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
