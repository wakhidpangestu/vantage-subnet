(function () {
  "use strict";

  // NOTE (Pre-Mainnet / M-14): 48-193-41-41.sslip.io is a hackathon testnet wildcard-DNS
  // alias bound to a single Azure VM IP. If that IP is reassigned after deallocation, the
  // hostname follows the IP. Override with a dedicated TLS domain via the Gateway URL field
  // (persisted in chrome.storage.local) before production mainnet use.
  const DEFAULT_GATEWAY_URL = "https://48-193-41-41.sslip.io";
  const WORKBENCH_BASE_URL = "https://vantage-subnet.vercel.app/workbench?tab=inspector";
  const MERKLE_WORKBENCH_BASE = "https://vantage-subnet.vercel.app/workbench?tab=telemetry";
  const FINNEY_EXPLORER_URL =
    "https://polkadot.js.org/apps/?rpc=wss%3A%2F%2Ftest.finney.opentensor.ai%3A443#/explorer/query/8655986";
  const CHAIN_945_CONTRACT_URL =
    "https://github.com/wakhidpangestu/vantage-subnet/blob/main/contracts/src/VantageThreatRegistry.sol";

  const strictPill = document.getElementById("strict-pill");
  const healthPill = document.getElementById("health-pill");
  const statusPill = document.getElementById("status-pill");
  const activeWorkbenchLink = document.getElementById("active-workbench-link");
  const activeMerkleLink = document.getElementById("active-merkle-link");
  const tabUrlEl = document.getElementById("tab-url");
  const riskScoreEl = document.getElementById("risk-score");
  const cloakingDeltaEl = document.getElementById("cloaking-delta");
  const execModeEl = document.getElementById("exec-mode");
  const verdictSummaryEl = document.getElementById("verdict-summary");
  const signalsWrap = document.getElementById("signals-wrap");
  const verdictMetaEl = document.getElementById("verdict-meta");
  const quickUrlInput = document.getElementById("quick-url-input");
  const quickCheckBtn = document.getElementById("quick-check-btn");
  const quickCheckResult = document.getElementById("quick-check-result");
  const alertsList = document.getElementById("alerts-list");
  const historyList = document.getElementById("history-list");
  const clearHistoryBtn = document.getElementById("clear-history-btn");
  const overrideStatusEl = document.getElementById("override-status");
  const overrideBtn = document.getElementById("override-btn");
  const revokeOverrideBtn = document.getElementById("revoke-override-btn");
  const regionSelect = document.getElementById("region-select");
  const gatewayInput = document.getElementById("gateway-url");
  const localDevBtn = document.getElementById("local-dev-btn");
  const apiKeyInput = document.getElementById("api-key");
  const verifyKeyBtn = document.getElementById("verify-key-btn");
  const keyStatusEl = document.getElementById("key-status");
  const failClosedToggle = document.getElementById("fail-closed-toggle");
  const failOpenWarning = document.getElementById("fail-open-warning");
  const gatewayOfflineWarning = document.getElementById("gateway-offline-warning");
  const scanBtn = document.getElementById("scan-btn");
  const saveBtn = document.getElementById("save-btn");
  const feedbackEl = document.getElementById("feedback");
  const heroEl = document.getElementById("hero");
  const heroTitleEl = document.getElementById("hero-title");
  const leaveBtn = document.getElementById("leave-btn");
  const regionButton = document.getElementById("region-button");
  const regionValueEl = document.getElementById("region-value");
  const regionList = document.getElementById("region-list");

  let activeTab = null;
  let activeOverride = null;
  let overrideTimerId = null;

  function clearChildren(el) {
    if (!el) {
      return;
    }
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function buildWorkbenchUrl(rawUrl, region) {
    if (typeof rawUrl === "string" && (rawUrl.startsWith("http://") || rawUrl.startsWith("https://"))) {
      let out = WORKBENCH_BASE_URL + "&url=" + encodeURIComponent(rawUrl);
      const selectedRegion = region || (regionSelect && regionSelect.value) || "";
      if (selectedRegion) {
        out += "&region=" + encodeURIComponent(selectedRegion);
      }
      return out;
    }
    return WORKBENCH_BASE_URL;
  }

  function extractDomainForMerkle(rawUrl) {
    try {
      return new URL(rawUrl).hostname.toLowerCase();
    } catch (_err) {
      return "";
    }
  }

  function buildMerkleUrl(rawUrl) {
    const dom = extractDomainForMerkle(rawUrl);
    if (dom) {
      return MERKLE_WORKBENCH_BASE + "&domain=" + encodeURIComponent(dom) + "#merkle-registry";
    }
    return MERKLE_WORKBENCH_BASE + "#merkle-registry";
  }

  function isThreatVerdict(item) {
    if (!item || typeof item !== "object") {
      return false;
    }
    const statusClass = String(item.status_class || "").toLowerCase();
    const verdict = String(item.verdict || "").toUpperCase();
    const risk = Number(item.risk_score || 0);
    return Boolean(
      item.blocked ||
        item.is_cloaking ||
        item.is_cloaked ||
        item.punycode_homograph ||
        statusClass === "phishing_risk" ||
        statusClass === "brand_impersonation" ||
        verdict === "BLOCKED_PHISHING_RISK" ||
        verdict === "BLOCKED_CLOAKED_DRAINER" ||
        risk >= 0.5
    );
  }

  function formatDisplayMode(rawMode) {
    const val = typeof rawMode === "string" ? rawMode.trim() : "";
    if (!val || val === "cache_miss") {
      return "unscanned";
    }
    const names = {
      validator_consensus: "Miners on several networks",
      onchain_verified: "Miners, recorded on chain",
      single_host_canary: "Gateway server only",
      public_lists: "Public phishing lists",
      extension_client_heuristic: "Built-in name check",
      not_checked: "Not checked"
    };
    return names[val] || val.replace(/_/g, " ");
  }

  function formatStateDiff(stateDiff) {
    if (!stateDiff) {
      return "";
    }
    if (Array.isArray(stateDiff)) {
      const parts = [];
      for (let i = 0; i < Math.min(stateDiff.length, 3); i += 1) {
        const entry = stateDiff[i];
        if (!entry) continue;
        if (typeof entry === "string") {
          parts.push(entry);
        } else if (typeof entry === "object") {
          const seg = [];
          if (entry.asset || entry.symbol || entry.kind) {
            seg.push(String(entry.asset || entry.symbol || entry.kind));
          }
          if (entry.delta || entry.amount || entry.change) {
            seg.push(String(entry.delta || entry.amount || entry.change));
          }
          if (entry.spender || entry.to || entry.authority) {
            seg.push("-> " + String(entry.spender || entry.to || entry.authority));
          }
          if (entry.summary) {
            seg.push(String(entry.summary));
          }
          if (seg.length > 0) {
            parts.push(seg.join(" "));
          }
        }
      }
      return parts.join(" | ");
    }
    if (typeof stateDiff === "object") {
      if (typeof stateDiff.simulatedDelta === "string" && stateDiff.simulatedDelta) {
        return stateDiff.simulatedDelta;
      }
      if (typeof stateDiff.summary === "string" && stateDiff.summary) {
        return stateDiff.summary;
      }
    }
    return "";
  }

  function buildRichMetaLines(item) {
    if (!item || typeof item !== "object") {
      return [];
    }
    const lines = [];
    const tierParts = [];
    if (item.tier_executed && item.tier_executed !== "cache_miss") {
      tierParts.push("Tier: " + String(item.tier_executed));
    }
    const simMode =
      item.simulation_mode ||
      (item.simulation && typeof item.simulation === "object" && item.simulation.mode);
    if (simMode) {
      const rev = item.simulation && item.simulation.reverted === true ? " (reverted)" : "";
      tierParts.push("Sim: " + String(simMode) + rev);
    }
    if (tierParts.length > 0) {
      lines.push({ text: tierParts.join(" | "), tone: "info" });
    }
    const diffText = formatStateDiff(item.state_diff);
    if (diffText) {
      lines.push({ text: "State Diff: " + diffText, tone: "risk" });
    }
    if (item.intent_mismatch && typeof item.intent_mismatch === "object" && item.intent_mismatch.detected) {
      const msg = item.intent_mismatch.summary || item.intent_mismatch.reason || "Intent mismatch detected";
      lines.push({ text: "Intent Mismatch: " + String(msg), tone: "warn" });
    }
    if (
      item.domainless_firewall &&
      typeof item.domainless_firewall === "object" &&
      item.domainless_firewall.address_poisoning_detected
    ) {
      const cp = item.domainless_firewall.matched_counterparty || "counterparty";
      lines.push({ text: "Domainless Firewall: Address poisoning (" + String(cp) + ")", tone: "risk" });
    }
    if (item.registry_commitment && typeof item.registry_commitment === "object") {
      const rc = item.registry_commitment;
      const parts = [];
      if (rc.report_id || rc.latest_report_id) {
        parts.push("Report " + String(rc.report_id || rc.latest_report_id).slice(0, 14) + "...");
      }
      if (rc.domain_hash) {
        parts.push("Hash " + String(rc.domain_hash).slice(0, 14) + "...");
      }
      if (typeof rc.cloaking_delta_bps === "number") {
        parts.push("Delta " + String((rc.cloaking_delta_bps / 100).toFixed(1)) + "%");
      }
      if (parts.length > 0) {
        lines.push({ text: "Registry: " + parts.join(" | "), tone: "safe" });
      }
    }
    return lines;
  }

  function renderHealth(health) {
    if (!healthPill) {
      return;
    }
    if (!health) {
      healthPill.textContent = "Connecting";
      healthPill.className = "pill pill-neutral";
      return;
    }
    if (health.online) {
      healthPill.textContent = "Online";
      healthPill.className = "pill pill-safe";
      healthPill.title =
        "NetUID " +
        String(typeof health.netuid === "number" ? health.netuid : 682) +
        (typeof health.block === "number" ? " at block " + String(health.block) : "") +
        (typeof health.latencyMs === "number" ? ", " + String(health.latencyMs) + " ms" : "");
    } else {
      healthPill.textContent = health.status === "insecure" ? "Gateway URL insecure" : "Offline";
      healthPill.className = "pill pill-warn";
    }
    if (gatewayOfflineWarning) {
      gatewayOfflineWarning.hidden = Boolean(health.online);
    }
  }

  const TONES = {
    risk: { pill: "DANGER", pillClass: "pill pill-risk", title: "This site is dangerous" },
    warn: { pill: "CAUTION", pillClass: "pill pill-warn", title: "Check the address first" },
    safe: { pill: "SAFE", pillClass: "pill pill-safe", title: "Same page everywhere" },
    local: { pill: "LOCAL", pillClass: "pill pill-neutral", title: "Local page" },
    neutral: { pill: "NOT CONFIRMED", pillClass: "pill pill-neutral", title: "Not confirmed yet" }
  };

  function toneFor(check) {
    if (isThreatVerdict(check)) {
      return "risk";
    }
    const verdict = String((check && check.verdict) || "");
    if (verdict === "SAFE_PASS") {
      return "safe";
    }
    if (verdict === "LOCAL_SITE") {
      return "local";
    }
    return /^(CAUTION|REVIEW)_/.test(verdict) ? "warn" : "neutral";
  }

  function setHero(toneName, titleText, bodyText) {
    const tone = TONES[toneName];
    statusPill.textContent = tone.pill;
    statusPill.className = tone.pillClass;
    if (heroEl) {
      heroEl.setAttribute("data-tone", toneName === "local" ? "neutral" : toneName);
    }
    if (heroTitleEl) {
      heroTitleEl.textContent = titleText || tone.title;
    }
    if (verdictSummaryEl) {
      verdictSummaryEl.textContent = bodyText || "";
      verdictSummaryEl.hidden = !bodyText;
    }
    if (leaveBtn) {
      leaveBtn.hidden = toneName !== "risk";
      scanBtn.hidden = toneName === "risk" || toneName === "local";
    }
  }

  function renderCheck(check) {
    if (!check) {
      setHero("neutral", "Not checked", "");
      execModeEl.textContent = "unscanned";
      clearChildren(verdictMetaEl);
      return;
    }

    const explain = check.explain || {};
    setHero(toneFor(check), explain.title, explain.text || check.reason);

    const deltaRatio = Number(check.cloaking_delta || 0);
    riskScoreEl.textContent = Number(check.risk_score || 0).toFixed(2);
    cloakingDeltaEl.textContent = (deltaRatio * 100).toFixed(2) + "%";
    execModeEl.textContent = formatDisplayMode(check.execution_mode);

    clearChildren(signalsWrap);
    const signals = Array.isArray(check.drainer_signals) ? check.drainer_signals : [];
    signals.forEach(function (sig) {
      const chip = document.createElement("span");
      chip.className = "signal-chip";
      chip.textContent = String(sig).replace(/_/g, " ");
      signalsWrap.appendChild(chip);
    });

    if (verdictMetaEl) {
      clearChildren(verdictMetaEl);
      const metaLines = buildRichMetaLines(check);
      metaLines.forEach(function (entry) {
        const div = document.createElement("div");
        div.className = "meta-line";
        div.textContent = entry.text;
        verdictMetaEl.appendChild(div);
      });
    }
  }

  // Older history entries hold raw signal names such as "brand_impersonation:metamask".
  function plainReason(raw) {
    return String(raw || "")
      .replace(/brand_impersonation:(\w+)/g, "imitates $1")
      .replace(/_/g, " ")
      .replace(/^./, (c) => c.toUpperCase());
  }

  function requestName(method) {
    const m = String(method || "").toLowerCase();
    if (m === "url_check" || m === "live_scan") {
      return "Site";
    }
    if (/transaction|sendcalls/.test(m)) {
      return "Transaction";
    }
    return /sign/.test(m) ? "Signature" : "Wallet request";
  }

  function historyTitle(item) {
    const verdict = String((item && item.verdict) || "");
    const what = requestName(item && item.method);
    if (verdict === "OVERRIDDEN") {
      return what + " allowed while the guard was paused";
    }
    if (verdict === "FAIL_OPEN_ALLOW") {
      return what + " allowed, gateway was offline";
    }
    if (verdict === "FAIL_CLOSED_BLOCK") {
      return what + " stopped by strict mode";
    }
    if (verdict === "PROCEEDED") {
      return "You opened a blocked site";
    }
    return what + (what === "Site" ? " blocked" : " stopped");
  }

  function timeLabel(timestamp) {
    const at = new Date(timestamp || "");
    if (isNaN(at.getTime())) {
      return "";
    }
    const pad = (n) => String(n).padStart(2, "0");
    const clock = pad(at.getHours()) + ":" + pad(at.getMinutes());
    return at.toDateString() === new Date().toDateString()
      ? clock
      : pad(at.getDate()) + "/" + pad(at.getMonth() + 1) + " " + clock;
  }

  function feedHead(titleText, timestamp) {
    const head = document.createElement("div");
    head.className = "feed-head";
    const title = document.createElement("span");
    title.textContent = titleText;
    head.appendChild(title);
    const time = document.createElement("time");
    time.textContent = timeLabel(timestamp);
    head.appendChild(time);
    return head;
  }

  function renderAlerts(alerts) {
    clearChildren(alertsList);
    if (!Array.isArray(alerts) || alerts.length === 0) {
      const li = document.createElement("li");
      li.className = "muted";
      li.textContent = "Nothing stopped on this tab.";
      alertsList.appendChild(li);
      return;
    }
    alerts.forEach(function (alertItem) {
      const li = document.createElement("li");
      const reasons = Array.isArray(alertItem.reasons) ? alertItem.reasons.map(plainReason).join("; ") : "";
      li.appendChild(feedHead(requestName(alertItem.method) + " stopped", alertItem.ts));
      if (reasons) {
        const why = document.createElement("div");
        why.textContent = reasons;
        li.appendChild(why);
      }

      const metaLines = buildRichMetaLines(alertItem);
      metaLines.forEach(function (m) {
        const sub = document.createElement("div");
        sub.className = "history-sub";
        sub.textContent = m.text;
        li.appendChild(sub);
      });
      alertsList.appendChild(li);
    });
  }

  function renderHistory(historyItems) {
    if (!historyList) {
      return;
    }
    clearChildren(historyList);
    if (!Array.isArray(historyItems) || historyItems.length === 0) {
      const li = document.createElement("li");
      li.className = "muted";
      li.textContent = "Nothing here yet.";
      historyList.appendChild(li);
      return;
    }
    historyItems.forEach(function (item) {
      const li = document.createElement("li");
      const origin = item && item.origin ? String(item.origin) : "";
      li.appendChild(feedHead(historyTitle(item), item && item.timestamp));
      if (origin) {
        const site = document.createElement("div");
        site.className = "feed-site";
        site.textContent = origin.replace(/^https?:\/\//, "");
        li.appendChild(site);
      }
      if (item && item.reason) {
        const why = document.createElement("div");
        why.textContent = plainReason(item.reason);
        li.appendChild(why);
      }

      const metaLines = buildRichMetaLines(item);
      metaLines.forEach(function (m) {
        const sub = document.createElement("div");
        sub.className = "history-sub";
        sub.textContent = m.text;
        li.appendChild(sub);
      });

      if (origin && (origin.startsWith("http://") || origin.startsWith("https://"))) {
        const linksRow = document.createElement("div");
        linksRow.className = "history-links";

        const wbLink = document.createElement("a");
        wbLink.className = "history-link";
        wbLink.href = buildWorkbenchUrl(origin);
        wbLink.target = "_blank";
        wbLink.rel = "noopener noreferrer";
        wbLink.textContent = "Full report";
        linksRow.appendChild(wbLink);

        if (item && item.registry_commitment) {
          const chainLink = document.createElement("a");
          chainLink.className = "history-link";
          chainLink.href = CHAIN_945_CONTRACT_URL;
          chainLink.target = "_blank";
          chainLink.rel = "noopener noreferrer";
          chainLink.textContent = "Chain 945 Registry";
          linksRow.appendChild(chainLink);
        }

        li.appendChild(linksRow);
      }

      historyList.appendChild(li);
    });
  }

  function renderQuickResult(data, errText) {
    if (!quickCheckResult) {
      return;
    }
    clearChildren(quickCheckResult);
    quickCheckResult.hidden = false;

    if (errText) {
      quickCheckResult.className = "quick-result quick-warn";
      const line = document.createElement("div");
      line.textContent = errText;
      quickCheckResult.appendChild(line);
      return;
    }

    if (!data) {
      quickCheckResult.hidden = true;
      return;
    }

    let tone = toneFor(data);
    let title = (data.explain && data.explain.title) || TONES[tone].title;
    let body = (data.explain && data.explain.text) || data.reason || "";
    if (data.policyBlocked || data.httpStatus === 422) {
      tone = "warn";
      title = "Could not open this address";
      body = (data.detail || "The domain does not resolve or is not allowed") + " (HTTP 422)";
    } else if (data.httpStatus >= 400) {
      tone = "warn";
      title = data.targetUnreachable ? "The site did not answer" : "The scan did not finish";
      body = (data.detail || "Try again in a moment") + " (HTTP " + String(data.httpStatus) + ")";
    }
    quickCheckResult.className = "quick-result quick-" + tone;

    const head = document.createElement("div");
    head.className = "quick-title";
    head.textContent = title;
    quickCheckResult.appendChild(head);
    const why = document.createElement("div");
    why.textContent = body;
    quickCheckResult.appendChild(why);

    const metaLines = buildRichMetaLines(data);
    metaLines.forEach(function (m) {
      const sub = document.createElement("div");
      sub.className = "history-sub";
      sub.textContent = m.text;
      quickCheckResult.appendChild(sub);
    });

    if (data.sanitizedUrl) {
      const linksRow = document.createElement("div");
      linksRow.className = "history-links";
      const wbLink = document.createElement("a");
      wbLink.className = "history-link";
      wbLink.href = buildWorkbenchUrl(data.sanitizedUrl, regionSelect ? regionSelect.value : "");
      wbLink.target = "_blank";
      wbLink.rel = "noopener noreferrer";
      wbLink.textContent = "Full report";
      linksRow.appendChild(wbLink);

      quickCheckResult.appendChild(linksRow);
    }
  }

  function renderOverrideState(overrideObj) {
    activeOverride = overrideObj || null;
    if (overrideTimerId !== null && typeof clearInterval === "function") {
      clearInterval(overrideTimerId);
      overrideTimerId = null;
    }
    const hasHttpTab =
      activeTab &&
      activeTab.url &&
      (activeTab.url.startsWith("http://") || activeTab.url.startsWith("https://"));

    if (overrideBtn) {
      overrideBtn.disabled = !hasHttpTab;
    }

    function updateCountdown() {
      if (!overrideStatusEl) {
        return;
      }
      if (!activeOverride || typeof activeOverride.expiresAt !== "number") {
        overrideStatusEl.textContent = "Stops dangerous requests";
        overrideStatusEl.className = "override-status";
        if (revokeOverrideBtn) {
          revokeOverrideBtn.hidden = true;
        }
        if (overrideBtn) {
          overrideBtn.hidden = false;
        }
        return;
      }
      const remainingMs = activeOverride.expiresAt - Date.now();
      if (remainingMs <= 0) {
        activeOverride = null;
        overrideStatusEl.textContent = "Stops dangerous requests";
        overrideStatusEl.className = "override-status";
        if (revokeOverrideBtn) {
          revokeOverrideBtn.hidden = true;
        }
        if (overrideBtn) {
          overrideBtn.hidden = false;
        }
        if (overrideTimerId !== null && typeof clearInterval === "function") {
          clearInterval(overrideTimerId);
          overrideTimerId = null;
        }
        return;
      }
      const totalSec = Math.ceil(remainingMs / 1000);
      const mins = Math.floor(totalSec / 60);
      const secs = totalSec % 60;
      overrideStatusEl.textContent =
        "Paused here for " + String(mins) + ":" + String(secs).padStart(2, "0");
      overrideStatusEl.className = "override-status active";
      if (revokeOverrideBtn) {
        revokeOverrideBtn.hidden = false;
      }
      if (overrideBtn) {
        overrideBtn.hidden = true;
      }
    }

    updateCountdown();
    if (activeOverride && typeof setInterval === "function") {
      overrideTimerId = setInterval(updateCountdown, 1000);
    }
  }

  function syncFailClosedWarning() {
    const strictOn = Boolean(failClosedToggle && failClosedToggle.checked);
    if (failOpenWarning) {
      failOpenWarning.hidden = strictOn;
    }
    if (strictPill) {
      strictPill.hidden = !strictOn;
      strictPill.textContent = "STRICT";
    }
  }

  function syncLocalDevToggleLabel() {
    if (!localDevBtn || !gatewayInput) {
      return;
    }
    const val = String(gatewayInput.value || "").trim().toLowerCase();
    const isLocal = val.startsWith("http://127.0.0.1") || val.startsWith("http://localhost");
    localDevBtn.textContent = isLocal ? "Use Hosted Gateway" : "Use Local :8080";
  }

  function displayUrl(url) {
    const short = url.replace(/^https?:\/\//, "").replace(/[?#].*$/, "").replace(/\/$/, "");
    return short.length > 90 ? short.slice(0, 89) + "\u2026" : short;
  }

  function refreshHealth() {
    chrome.runtime.sendMessage({ type: "VANTAGE_GET_HEALTH" }, function (resp) {
      if (chrome.runtime.lastError || !resp) {
        renderHealth({ online: false, status: "offline" });
        return;
      }
      renderHealth(resp);
    });
  }

  async function refreshStatus() {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    activeTab = tabs[0] || null;
    const url = activeTab && activeTab.url ? activeTab.url : "";
    const isHttp = url.startsWith("http://") || url.startsWith("https://");
    tabUrlEl.textContent = isHttp ? displayUrl(url) : "Open a website to check it";
    const activeRegion = regionSelect ? regionSelect.value : "APAC-ID";
    if (activeWorkbenchLink) {
      activeWorkbenchLink.hidden = !isHttp;
      if (isHttp) {
        activeWorkbenchLink.href = buildWorkbenchUrl(url, activeRegion);
      }
    }
    if (activeMerkleLink) {
      activeMerkleLink.hidden = !isHttp;
      if (isHttp) {
        activeMerkleLink.href = buildMerkleUrl(url);
      }
    }

    refreshHealth();

    chrome.runtime.sendMessage(
      {
        type: "VANTAGE_POPUP_STATUS",
        tabId: activeTab ? activeTab.id : -1,
        url: url
      },
      function (resp) {
        if (chrome.runtime.lastError || !resp || !resp.ok) {
          feedbackEl.textContent = "The extension did not answer. Close and reopen this window.";
          return;
        }
        const settings = resp.settings || {};
        regionSelect.value = settings.region || "APAC-ID";
        gatewayInput.value = settings.apiBaseUrl || DEFAULT_GATEWAY_URL;
        if (activeWorkbenchLink && isHttp) {
          activeWorkbenchLink.href = buildWorkbenchUrl(url, regionSelect.value);
        }
        syncLocalDevToggleLabel();
        if (apiKeyInput) {
          apiKeyInput.value = settings.apiKey || "";
        }
        if (failClosedToggle) {
          failClosedToggle.checked = settings.failClosed === true;
          syncFailClosedWarning();
        }

        const state = resp.state || {};
        renderCheck(state.check || null);
        if (state.gatewayError && !state.policyBlocked && !state.check) {
          setHero("neutral", "Could not check this page", "Neither the gateway nor the phishing lists answered. Do not treat this page as safe.");
          execModeEl.textContent = "gateway offline";
        }
        renderAlerts(state.alerts || []);
        renderHistory(resp.guardHistory || []);
        renderOverrideState(resp.activeOverride || null);
        if (state.policyBlocked && !state.check) {
          setHero("neutral", "Could not check this page", "The gateway could not open this address, so nothing is confirmed about it.");
        }
        syncRegionPicker();
      }
    );
  }

  // ---- Tabs -------------------------------------------------------------------------------------

  const TAB_NAMES = ["site", "activity", "settings"];

  function selectTab(name, moveFocus) {
    TAB_NAMES.forEach(function (key) {
      const tab = document.getElementById("tab-" + key);
      const panel = document.getElementById("panel-" + key);
      if (!tab || !panel) {
        return;
      }
      const on = key === name;
      tab.setAttribute("aria-selected", String(on));
      tab.tabIndex = on ? 0 : -1;
      panel.hidden = !on;
      if (on && moveFocus) {
        tab.focus();
      }
    });
    feedbackEl.textContent = "";
  }

  TAB_NAMES.forEach(function (key, index) {
    const tab = document.getElementById("tab-" + key);
    if (!tab) {
      return;
    }
    tab.addEventListener("click", function () {
      selectTab(key, false);
    });
    tab.addEventListener("keydown", function (ev) {
      const step = ev.key === "ArrowRight" ? 1 : ev.key === "ArrowLeft" ? -1 : 0;
      if (step !== 0) {
        ev.preventDefault();
        selectTab(TAB_NAMES[(index + step + TAB_NAMES.length) % TAB_NAMES.length], true);
      }
    });
  });

  // ---- Region picker: a glass listbox on top of the hidden select that holds the value -----------

  let activeRegionIndex = -1;

  function markActiveRegion(index) {
    const items = regionList.children;
    activeRegionIndex = Math.max(0, Math.min(items.length - 1, index));
    for (let i = 0; i < items.length; i += 1) {
      items[i].classList.toggle("active", i === activeRegionIndex);
    }
    regionButton.setAttribute("aria-activedescendant", items[activeRegionIndex].id);
  }

  function openRegionList(open) {
    regionList.hidden = !open;
    regionButton.setAttribute("aria-expanded", String(open));
    if (open) {
      markActiveRegion(regionSelect.selectedIndex);
      regionList.children[activeRegionIndex].scrollIntoView({ block: "nearest" });
    } else {
      regionButton.removeAttribute("aria-activedescendant");
    }
  }

  function chooseRegion(index) {
    regionSelect.selectedIndex = index;
    syncRegionPicker();
    openRegionList(false);
    feedbackEl.textContent = "Press Save to keep this change.";
  }

  function syncRegionPicker() {
    if (!regionButton || !regionList) {
      return;
    }
    const chosen = regionSelect.selectedIndex;
    regionValueEl.textContent = regionSelect.options[chosen] ? regionSelect.options[chosen].textContent : "";
    for (let i = 0; i < regionList.children.length; i += 1) {
      regionList.children[i].setAttribute("aria-selected", String(i === chosen));
    }
  }

  if (regionButton && regionList) {
    Array.from(regionSelect.options).forEach(function (option, index) {
      const li = document.createElement("li");
      li.id = "region-" + option.value;
      li.setAttribute("role", "option");
      li.textContent = option.textContent;
      li.addEventListener("click", function () {
        chooseRegion(index);
      });
      regionList.appendChild(li);
    });
    regionButton.addEventListener("click", function () {
      openRegionList(regionList.hidden);
    });
    regionButton.addEventListener("keydown", function (ev) {
      const isOpen = !regionList.hidden;
      if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
        ev.preventDefault();
        if (isOpen) {
          markActiveRegion(activeRegionIndex + (ev.key === "ArrowDown" ? 1 : -1));
        } else {
          openRegionList(true);
        }
      } else if (isOpen && (ev.key === "Enter" || ev.key === " ")) {
        ev.preventDefault();
        chooseRegion(activeRegionIndex);
      } else if (isOpen && ev.key === "Escape") {
        ev.preventDefault();
        openRegionList(false);
      }
    });
    document.addEventListener("click", function (ev) {
      if (!regionList.hidden && !document.getElementById("region-picker").contains(ev.target)) {
        openRegionList(false);
      }
    });
  }

  if (leaveBtn) {
    leaveBtn.addEventListener("click", function () {
      if (activeTab && typeof activeTab.id === "number") {
        chrome.tabs.update(activeTab.id, { url: "chrome://newtab/" });
        window.close();
      }
    });
  }

  if (failClosedToggle) {
    failClosedToggle.addEventListener("change", syncFailClosedWarning);
  }

  if (gatewayInput) {
    gatewayInput.addEventListener("input", syncLocalDevToggleLabel);
  }

  if (localDevBtn && gatewayInput) {
    localDevBtn.addEventListener("click", function () {
      const val = String(gatewayInput.value || "").trim().toLowerCase();
      const isLocal = val.startsWith("http://127.0.0.1") || val.startsWith("http://localhost");
      if (isLocal) {
        gatewayInput.value = DEFAULT_GATEWAY_URL;
        if (typeof gatewayInput.focus === "function") {
          gatewayInput.focus();
        }
        feedbackEl.textContent = "Switched to the hosted testnet gateway. Click Save Settings to apply.";
      } else {
        gatewayInput.value = "http://127.0.0.1:8080";
        feedbackEl.textContent = "Switched to local :8080 gateway. Click Save Settings to apply.";
      }
      syncLocalDevToggleLabel();
    });
  }

  if (verifyKeyBtn) {
    verifyKeyBtn.addEventListener("click", function () {
      const rawKey = apiKeyInput ? String(apiKeyInput.value || "").trim() : "";
      if (!rawKey) {
        if (keyStatusEl) {
          keyStatusEl.hidden = false;
          keyStatusEl.className = "key-status key-err";
          keyStatusEl.textContent = "Enter a Gateway API Key first.";
        }
        return;
      }
      verifyKeyBtn.disabled = true;
      if (keyStatusEl) {
        keyStatusEl.hidden = false;
        keyStatusEl.className = "key-status";
        keyStatusEl.textContent = "Verifying API key quota...";
      }
      chrome.runtime.sendMessage(
        {
          type: "VANTAGE_VERIFY_KEY",
          apiBaseUrl: gatewayInput ? gatewayInput.value : "",
          apiKey: rawKey
        },
        function (resp) {
          verifyKeyBtn.disabled = false;
          if (!keyStatusEl) {
            return;
          }
          keyStatusEl.hidden = false;
          if (chrome.runtime.lastError || !resp || !resp.ok || !resp.authenticated) {
            keyStatusEl.className = "key-status key-err";
            keyStatusEl.textContent =
              "Key invalid: " + ((resp && resp.error) || "unable to authenticate");
            return;
          }
          keyStatusEl.className = "key-status key-ok";
          const label = resp.key_label ? String(resp.key_label) : "verified";
          const quota =
            typeof resp.credits_remaining === "number" && typeof resp.credits_limit === "number"
              ? " (" + String(resp.credits_remaining) + "/" + String(resp.credits_limit) + " credits left)"
              : "";
          keyStatusEl.textContent = "Verified: " + label + quota;
        }
      );
    });
  }

  if (quickCheckBtn && quickUrlInput) {
    const runQuickCheck = function () {
      const raw = String(quickUrlInput.value || "").trim();
      if (!raw) {
        renderQuickResult(null, "Paste a link first.");
        return;
      }
      quickCheckBtn.disabled = true;
      renderQuickResult(null, "Checking. This can take a few seconds.");
      chrome.runtime.sendMessage(
        { type: "VANTAGE_QUICK_CHECK", url: raw },
        function (resp) {
          quickCheckBtn.disabled = false;
          if (chrome.runtime.lastError || !resp || !resp.ok) {
            renderQuickResult(
              null,
              "Quick check failed: " + ((resp && resp.error) || "gateway error")
            );
            return;
          }
          renderQuickResult(resp.data || null, null);
        }
      );
    };
    quickCheckBtn.addEventListener("click", runQuickCheck);
    quickUrlInput.addEventListener("keydown", function (ev) {
      if (ev && ev.key === "Enter") {
        runQuickCheck();
      }
    });
  }

  saveBtn.addEventListener("click", function () {
    chrome.runtime.sendMessage(
      {
        type: "VANTAGE_SAVE_SETTINGS",
        apiBaseUrl: gatewayInput.value,
        region: regionSelect.value,
        apiKey: apiKeyInput ? apiKeyInput.value : "",
        failClosed: failClosedToggle ? Boolean(failClosedToggle.checked) : false
      },
      function (resp) {
        if (chrome.runtime.lastError || !resp || !resp.ok) {
          feedbackEl.textContent =
            (resp && resp.error) || "Failed to save settings.";
          return;
        }
        feedbackEl.textContent = "Settings saved.";
        refreshStatus();
      }
    );
  });

  scanBtn.addEventListener("click", function () {
    if (
      !activeTab ||
      !activeTab.url ||
      (!activeTab.url.startsWith("http://") && !activeTab.url.startsWith("https://"))
    ) {
      feedbackEl.textContent = "Open an http(s) page to run a live scan.";
      return;
    }
    scanBtn.disabled = true;
    feedbackEl.textContent = "Miners are opening the page. This can take a few seconds.";
    chrome.runtime.sendMessage(
      {
        type: "VANTAGE_TRIGGER_SCAN",
        tabId: activeTab.id,
        url: activeTab.url,
        liveProbe: true
      },
      function (resp) {
        scanBtn.disabled = false;
        if (chrome.runtime.lastError || !resp || !resp.ok) {
          feedbackEl.textContent = "Scan failed: " + ((resp && resp.error) || "gateway error");
          return;
        }
        feedbackEl.textContent = "Live scan done.";
        refreshStatus();
      }
    );
  });

  if (overrideBtn) {
    overrideBtn.addEventListener("click", function () {
      if (!activeTab || !activeTab.url) {
        return;
      }
      chrome.runtime.sendMessage(
        {
          type: "VANTAGE_SET_OVERRIDE",
          url: activeTab.url,
          tabId: activeTab.id
        },
        function (resp) {
          if (chrome.runtime.lastError || !resp || !resp.ok) {
            feedbackEl.textContent = (resp && resp.error) || "Failed to set override.";
            return;
          }
          feedbackEl.textContent = "Wallet guard paused on this site for 5 minutes.";
          renderOverrideState(resp.override || null);
        }
      );
    });
  }

  if (revokeOverrideBtn) {
    revokeOverrideBtn.addEventListener("click", function () {
      if (!activeTab || !activeTab.url) {
        return;
      }
      chrome.runtime.sendMessage(
        {
          type: "VANTAGE_CLEAR_OVERRIDE",
          url: activeTab.url
        },
        function (resp) {
          if (chrome.runtime.lastError || !resp || !resp.ok) {
            feedbackEl.textContent = (resp && resp.error) || "Failed to revoke override.";
            return;
          }
          feedbackEl.textContent = "Wallet guard is back on.";
          renderOverrideState(null);
        }
      );
    });
  }

  if (clearHistoryBtn) {
    clearHistoryBtn.addEventListener("click", function () {
      chrome.runtime.sendMessage({ type: "VANTAGE_CLEAR_HISTORY" }, function (resp) {
        if (chrome.runtime.lastError || !resp || !resp.ok) {
          feedbackEl.textContent = (resp && resp.error) || "Failed to clear activity.";
          return;
        }
        renderHistory([]);
        feedbackEl.textContent = "Recent activity cleared.";
      });
    });
  }

  if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    window.addEventListener("unload", function () {
      if (overrideTimerId !== null && typeof clearInterval === "function") {
        clearInterval(overrideTimerId);
        overrideTimerId = null;
      }
    });
  }

  refreshStatus();
})();
