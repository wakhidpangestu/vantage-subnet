(function () {
  "use strict";

  const statusPill = document.getElementById("status-pill");
  const tabUrlEl = document.getElementById("tab-url");
  const riskScoreEl = document.getElementById("risk-score");
  const cloakingDeltaEl = document.getElementById("cloaking-delta");
  const execModeEl = document.getElementById("exec-mode");
  const signalsWrap = document.getElementById("signals-wrap");
  const alertsList = document.getElementById("alerts-list");
  const regionSelect = document.getElementById("region-select");
  const gatewayInput = document.getElementById("gateway-url");
  const apiKeyInput = document.getElementById("api-key");
  const scanBtn = document.getElementById("scan-btn");
  const saveBtn = document.getElementById("save-btn");
  const feedbackEl = document.getElementById("feedback");

  let activeTab = null;

  function renderCheck(check) {
    if (!check) {
      statusPill.textContent = "UNSCANNED";
      statusPill.className = "pill pill-neutral";
      return;
    }

    if (check.blocked) {
      statusPill.textContent = "RISK";
      statusPill.className = "pill pill-risk";
    } else if (check.cached) {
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

  async function refreshStatus() {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    activeTab = tabs[0] || null;
    const url = activeTab && activeTab.url ? activeTab.url : "";
    tabUrlEl.textContent = url || "No active HTTP/HTTPS tab";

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
        if (apiKeyInput) {
          apiKeyInput.value = settings.apiKey || "";
        }

        const state = resp.state || {};
        renderCheck(state.check || null);
        renderAlerts(state.alerts || []);
        if (state.gatewayError) {
          feedbackEl.textContent = "Gateway unreachable: " + state.gatewayError;
        }
      }
    );
  }

  saveBtn.addEventListener("click", function () {
    chrome.runtime.sendMessage(
      {
        type: "VANTAGE_SAVE_SETTINGS",
        apiBaseUrl: gatewayInput.value,
        region: regionSelect.value,
        apiKey: apiKeyInput ? apiKeyInput.value : ""
      },
      function (resp) {
        if (chrome.runtime.lastError || !resp || !resp.ok) {
          feedbackEl.textContent = "Failed to save settings.";
          return;
        }
        feedbackEl.textContent = "Settings saved.";
        refreshStatus();
      }
    );
  });

  scanBtn.addEventListener("click", function () {
    if (!activeTab || !activeTab.url || (!activeTab.url.startsWith("http://") && !activeTab.url.startsWith("https://"))) {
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

  refreshStatus();
})();
