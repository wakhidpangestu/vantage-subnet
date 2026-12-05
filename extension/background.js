const DEFAULT_SETTINGS = {
  apiBaseUrl: "http://127.0.0.1:8080",
  region: "APAC-ID"
};

const CACHE_TTL_MS = 60_000;
const MAX_CACHE_ENTRIES = 500;
const verdictCache = new Map();
const tabState = new Map();

function normalizeBaseUrl(rawUrl) {
  const cleaned = String(rawUrl || DEFAULT_SETTINGS.apiBaseUrl).trim().replace(/\/+$/, "");
  if (cleaned.startsWith("http://") || cleaned.startsWith("https://")) {
    return cleaned;
  }
  return DEFAULT_SETTINGS.apiBaseUrl;
}

async function getSettings() {
  const stored = await chrome.storage.local.get(["apiBaseUrl", "region"]);
  return {
    apiBaseUrl: normalizeBaseUrl(stored.apiBaseUrl),
    region: String(stored.region || DEFAULT_SETTINGS.region).trim().toUpperCase()
  };
}

function setBadge(tabId, status) {
  if (typeof tabId !== "number" || tabId < 0) {
    return;
  }
  if (status === "RISK") {
    chrome.action.setBadgeText({ tabId, text: "RISK" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#F97316" });
  } else if (status === "SAFE") {
    chrome.action.setBadgeText({ tabId, text: "SAFE" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#16A34A" });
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

async function checkUrlVerdict(url, forceRefresh) {
  const settings = await getSettings();
  const cacheKey = `${settings.apiBaseUrl}|${settings.region}|${url}`;
  const now = Date.now();

  if (!forceRefresh && verdictCache.has(cacheKey)) {
    const entry = verdictCache.get(cacheKey);
    if (now - entry.ts < CACHE_TTL_MS) {
      return entry.data;
    }
    verdictCache.delete(cacheKey);
  }

  const endpoint = `${settings.apiBaseUrl}/v1/check?url=${encodeURIComponent(url)}&region=${encodeURIComponent(settings.region)}`;
  const resp = await fetch(endpoint, { method: "GET" });
  if (!resp.ok) {
    throw new Error(`Gateway check returned HTTP ${resp.status}`);
  }
  const data = await resp.json();
  if (verdictCache.size >= MAX_CACHE_ENTRIES) {
    const oldestKey = verdictCache.keys().next().value;
    if (oldestKey !== undefined) {
      verdictCache.delete(oldestKey);
    }
  }
  verdictCache.set(cacheKey, { ts: now, data });
  return data;
}

async function guardRpcPayload(payload, tabId) {
  const settings = await getSettings();
  const body = Object.assign({}, payload || {}, { region: settings.region });
  const resp = await fetch(`${settings.apiBaseUrl}/v1/rpc`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });
  if (!resp.ok) {
    throw new Error(`Gateway RPC guard returned HTTP ${resp.status}`);
  }
  const data = await resp.json();
  if (data.blocked === true && typeof tabId === "number" && tabId >= 0) {
    const prev = tabState.get(tabId) || { alerts: [] };
    const nextAlerts = [
      {
        method: body.method || "unknown",
        reasons: Array.isArray(data.reasons) ? data.reasons : [],
        ts: new Date().toISOString()
      },
      ...(prev.alerts || [])
    ].slice(0, 10);
    recordTabUpdate(tabId, { alerts: nextAlerts, lastRpcVerdict: data });
    setBadge(tabId, "RISK");
  }
  return data;
}

async function triggerLiveScan(url, liveProbe) {
  const settings = await getSettings();
  const resp = await fetch(`${settings.apiBaseUrl}/v1/scan`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      url,
      target_region: settings.region,
      live_probe: Boolean(liveProbe),
      force_refresh: true
    })
  });
  if (!resp.ok) {
    const text = await resp.text();
    throw new Error(text || `Scan returned HTTP ${resp.status}`);
  }
  const scanData = await resp.json();
  const cacheKey = `${settings.apiBaseUrl}|${settings.region}|${url}`;
  verdictCache.delete(cacheKey);
  return scanData;
}

function badgeStatusForCheck(data) {
  if (!data) {
    return "";
  }
  if (data.blocked === true) {
    return "RISK";
  }
  if (data.verdict === "SAFE_PASS" || data.cached === true) {
    return "SAFE";
  }
  return "";
}

chrome.tabs.onRemoved.addListener((tabId) => {
  tabState.delete(tabId);
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const tabId = sender && sender.tab ? sender.tab.id : message.tabId;

  if (message && message.type === "VANTAGE_CHECK_URL") {
    checkUrlVerdict(message.url, Boolean(message.forceRefresh))
      .then((data) => {
        if (typeof tabId === "number" && tabId >= 0) {
          recordTabUpdate(tabId, { url: message.url, check: data });
          setBadge(tabId, badgeStatusForCheck(data));
        }
        sendResponse({ ok: true, data });
      })
      .catch((err) => {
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

  if (message && message.type === "VANTAGE_POPUP_STATUS") {
    (async () => {
      const settings = await getSettings();
      const targetTabId = typeof message.tabId === "number" ? message.tabId : tabId;
      let state = (typeof targetTabId === "number" && tabState.get(targetTabId)) || { alerts: [] };
      if (message.url && (message.url.startsWith("http://") || message.url.startsWith("https://"))) {
        try {
          const checkData = await checkUrlVerdict(message.url, false);
          if (typeof targetTabId === "number" && targetTabId >= 0) {
            recordTabUpdate(targetTabId, { url: message.url, check: checkData });
            setBadge(targetTabId, badgeStatusForCheck(checkData));
            state = tabState.get(targetTabId) || state;
          } else {
            state = Object.assign({}, state, { url: message.url, check: checkData });
          }
        } catch (err) {
          state = Object.assign({}, state, { gatewayError: err.message });
        }
      }
      sendResponse({ ok: true, settings, state });
    })();
    return true;
  }

  if (message && message.type === "VANTAGE_TRIGGER_SCAN") {
    triggerLiveScan(message.url, message.liveProbe !== false)
      .then((scanData) => {
        if (typeof tabId === "number" && tabId >= 0) {
          const mappedCheck = {
            blocked: Boolean(scanData.is_cloaked || scanData.punycode_homograph),
            verdict: scanData.is_cloaked
              ? "BLOCKED_CLOAKED_DRAINER"
              : scanData.punycode_homograph
                ? "BLOCKED_PUNYCODE_HOMOGRAPH"
                : "SAFE_PASS",
            risk_score: scanData.risk_score,
            cloaking_delta: scanData.cloaking_delta,
            drainer_signals: scanData.drainer_signals || [],
            evidence_hash: scanData.evidence_hash,
            registry_commitment: scanData.registry_commitment || null,
            punycode_homograph: Boolean(scanData.punycode_homograph),
            execution_mode: scanData.execution_mode,
            cached: Boolean(scanData.cached)
          };
          recordTabUpdate(tabId, { url: message.url, check: mappedCheck, lastScan: scanData });
          setBadge(tabId, mappedCheck.blocked ? "RISK" : "SAFE");
        }
        sendResponse({ ok: true, data: scanData });
      })
      .catch((err) => {
        sendResponse({ ok: false, error: err.message });
      });
    return true;
  }

  if (message && message.type === "VANTAGE_SAVE_SETTINGS") {
    const nextSettings = {
      apiBaseUrl: normalizeBaseUrl(message.apiBaseUrl),
      region: String(message.region || DEFAULT_SETTINGS.region).trim().toUpperCase()
    };
    chrome.storage.local.set(nextSettings).then(() => {
      verdictCache.clear();
      sendResponse({ ok: true, settings: nextSettings });
    });
    return true;
  }

  return false;
});
