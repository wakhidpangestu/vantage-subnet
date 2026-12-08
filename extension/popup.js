(function () {
  "use strict";

  const healthPill = document.getElementById("health-pill");
  const statusPill = document.getElementById("status-pill");
  const tabUrlEl = document.getElementById("tab-url");
  const riskScoreEl = document.getElementById("risk-score");
  const cloakingDeltaEl = document.getElementById("cloaking-delta");
  const execModeEl = document.getElementById("exec-mode");
  const signalsWrap = document.getElementById("signals-wrap");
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
  const failClosedToggle = document.getElementById("fail-closed-toggle");
  const failOpenWarning = document.getElementById("fail-open-warning");
  const gatewayOfflineWarning = document.getElementById("gateway-offline-warning");
  const scanBtn = document.getElementById("scan-btn");
  const saveBtn = document.getElementById("save-btn");
  const feedbackEl = document.getElementById("feedback");

  let activeTab = null;
  let activeOverride = null;
  let overrideTimerId = null;

  function renderHealth(health) {
    if (!healthPill) {
      return;
    }
    if (!health) {
      healthPill.textContent = "GW: ...";
      healthPill.className = "pill pill-neutral";
      return;
    }
    if (health.online) {
      const engine = health.engine ? String(health.engine) : "vantage";
      const latency = typeof health.latencyMs === "number" ? String(health.latencyMs) + "ms" : "";
      healthPill.textContent = "GW: " + engine + (latency ? " " + latency : "");
      healthPill.className = "pill pill-safe";
      if (gatewayOfflineWarning) {
        gatewayOfflineWarning.hidden = true;
      }
    } else if (health.status === "insecure") {
      healthPill.textContent = "GW: insecure";
      healthPill.className = "pill pill-warn";
      if (gatewayOfflineWarning) {
        gatewayOfflineWarning.hidden = false;
      }
    } else {
      healthPill.textContent = "GW: offline";
      healthPill.className = "pill pill-warn";
      if (gatewayOfflineWarning) {
        gatewayOfflineWarning.hidden = false;
      }
    }
  }

  function renderCheck(check) {
    if (!check) {
      statusPill.textContent = "UNSCANNED";
      statusPill.className = "pill pill-neutral";
      return;
    }

    const isRisk = Boolean(check.blocked || check.is_cloaking || check.is_cloaked);
    const isSafe = !isRisk && (check.verdict === "SAFE_PASS" || Boolean(check.cached));

    if (isRisk) {
      statusPill.textContent = "RISK";
      statusPill.className = "pill pill-risk";
    } else if (isSafe) {
      statusPill.textContent = "SAFE";
      statusPill.className = "pill pill-safe";
    } else {
      statusPill.textContent = "UNSCANNED";
      statusPill.className = "pill pill-neutral";
    }

    riskScoreEl.textContent = Number(check.risk_score || 0).toFixed(2);
    cloakingDeltaEl.textContent = Number(check.cloaking_delta || 0).toFixed(2);
    execModeEl.textContent = check.execution_mode || "cache_miss";

    while (signalsWrap.firstChild) {
      signalsWrap.removeChild(signalsWrap.firstChild);
    }
    const signals = Array.isArray(check.drainer_signals) ? check.drainer_signals : [];
    signals.forEach(function (sig) {
      const chip = document.createElement("span");
      chip.className = "signal-chip";
      chip.textContent = sig;
      signalsWrap.appendChild(chip);
    });
  }

  function renderAlerts(alerts) {
    while (alertsList.firstChild) {
      alertsList.removeChild(alertsList.firstChild);
    }
    if (!Array.isArray(alerts) || alerts.length === 0) {
      const li = document.createElement("li");
      li.className = "muted";
      li.textContent = "No blocked RPC calls on this tab.";
      alertsList.appendChild(li);
      return;
    }
    alerts.forEach(function (alertItem) {
      const li = document.createElement("li");
      const reasons = Array.isArray(alertItem.reasons) ? alertItem.reasons.join("; ") : "";
      li.textContent = (alertItem.method || "RPC") + ": " + reasons;
      alertsList.appendChild(li);
    });
  }

  function renderHistory(historyItems) {
    if (!historyList) {
      return;
    }
    while (historyList.firstChild) {
      historyList.removeChild(historyList.firstChild);
    }
    if (!Array.isArray(historyItems) || historyItems.length === 0) {
      const li = document.createElement("li");
      li.className = "muted";
      li.textContent = "No guard activity recorded yet.";
      historyList.appendChild(li);
      return;
    }
    historyItems.forEach(function (item) {
      const li = document.createElement("li");
      const verdict = item && item.verdict ? String(item.verdict) : "UNKNOWN";
      if (verdict === "OVERRIDDEN" || verdict === "FAIL_OPEN_ALLOW") {
        li.className = "history-override";
      } else {
        li.className = "history-block";
      }
      const method = item && item.method ? String(item.method) : "";
      const origin = item && item.origin ? String(item.origin) : "";
      const reason = item && item.reason ? String(item.reason) : "";
      const timeLabel = item && item.timestamp ? String(item.timestamp).slice(11, 19) + "Z" : "";
      const parts = [verdict];
      if (method) {
        parts.push(method);
      }
      if (origin) {
        parts.push(origin);
      }
      if (timeLabel) {
        parts.push(timeLabel);
      }
      li.textContent = parts.join(" | ") + (reason ? " - " + reason : "");
      historyList.appendChild(li);
    });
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
        overrideStatusEl.textContent = "Origin override: inactive";
        overrideStatusEl.className = "override-status";
        if (revokeOverrideBtn) {
          revokeOverrideBtn.hidden = true;
        }
        return;
      }
      const remainingMs = activeOverride.expiresAt - Date.now();
      if (remainingMs <= 0) {
        activeOverride = null;
        overrideStatusEl.textContent = "Origin override: inactive";
        overrideStatusEl.className = "override-status";
        if (revokeOverrideBtn) {
          revokeOverrideBtn.hidden = true;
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
        "Override active: " + String(mins) + "m " + String(secs).padStart(2, "0") + "s";
      overrideStatusEl.className = "override-status active";
      if (revokeOverrideBtn) {
        revokeOverrideBtn.hidden = false;
      }
    }

    updateCountdown();
    if (activeOverride && typeof setInterval === "function") {
      overrideTimerId = setInterval(updateCountdown, 1000);
    }
  }

  function syncFailClosedWarning() {
    if (!failClosedToggle || !failOpenWarning) {
      return;
    }
    failOpenWarning.hidden = Boolean(failClosedToggle.checked);
  }

  function syncLocalDevToggleLabel() {
    if (!localDevBtn || !gatewayInput) {
      return;
    }
    const val = String(gatewayInput.value || "").trim().toLowerCase();
    const isLocal = val.startsWith("http://127.0.0.1") || val.startsWith("http://localhost");
    localDevBtn.textContent = isLocal ? "Set HTTPS URL" : "Use Local :8080";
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
    tabUrlEl.textContent = url || "No active HTTP/HTTPS tab";

    refreshHealth();

    chrome.runtime.sendMessage(
      {
        type: "VANTAGE_POPUP_STATUS",
        tabId: activeTab ? activeTab.id : -1,
        url: url
      },
      function (resp) {
        if (chrome.runtime.lastError || !resp || !resp.ok) {
          feedbackEl.textContent = "Unable to query background worker.";
          return;
        }
        const settings = resp.settings || {};
        regionSelect.value = settings.region || "APAC-ID";
        gatewayInput.value = settings.apiBaseUrl || "http://127.0.0.1:8080";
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
        renderAlerts(state.alerts || []);
        renderHistory(resp.guardHistory || []);
        renderOverrideState(resp.activeOverride || null);
        if (state.gatewayError) {
          feedbackEl.textContent = "Gateway warning: " + state.gatewayError;
        }
      }
    );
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
        gatewayInput.value = "https://";
        if (typeof gatewayInput.focus === "function") {
          gatewayInput.focus();
        }
        feedbackEl.textContent = "Enter your deployed HTTPS gateway URL and click Save Settings.";
      } else {
        gatewayInput.value = "http://127.0.0.1:8080";
        feedbackEl.textContent = "Switched to local :8080 gateway. Click Save Settings to apply.";
      }
      syncLocalDevToggleLabel();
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
    feedbackEl.textContent = "Running live probe...";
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
        feedbackEl.textContent = "Live scan complete.";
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
          feedbackEl.textContent = "Temporary 5-minute override enabled for this origin.";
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
          feedbackEl.textContent = "Temporary origin override revoked.";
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
