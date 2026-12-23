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
    return val;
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
    if (item.tier_executed) {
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
      healthPill.textContent = "NetUID 682: ...";
      healthPill.className = "pill pill-neutral";
      return;
    }
    if (health.online) {
      const netuid = typeof health.netuid === "number" ? health.netuid : 682;
      const engine = health.engine ? String(health.engine) : "vantage";
      const latency = typeof health.latencyMs === "number" ? String(health.latencyMs) + "ms" : "";
      const blockStr = typeof health.block === "number" ? " #" + String(health.block) : "";
      healthPill.textContent = "NetUID " + String(netuid) + blockStr + " · " + engine + (latency ? " " + latency : "");
      healthPill.className = "pill pill-safe";
      if (gatewayOfflineWarning) {
        gatewayOfflineWarning.hidden = true;
      }
    } else if (health.status === "insecure") {
      healthPill.textContent = "Gateway URL insecure";
      healthPill.className = "pill pill-warn";
      if (gatewayOfflineWarning) {
        gatewayOfflineWarning.hidden = false;
      }
    } else {
      healthPill.textContent = "Gateway offline";
      healthPill.className = "pill pill-warn";
      if (gatewayOfflineWarning) {
        gatewayOfflineWarning.hidden = false;
      }
    }
  }

  function signalsFromPublicLists(check) {
    return (
      check.execution_mode === "public_lists" ||
      (Array.isArray(check.drainer_signals) && check.drainer_signals.some((s) => String(s).startsWith("public_blocklist:")))
    );
  }

  function renderCheck(check) {
    if (!check) {
      statusPill.textContent = "UNSCANNED";
      statusPill.className = "pill pill-neutral";
      execModeEl.textContent = "unscanned";
      if (verdictSummaryEl) {
        verdictSummaryEl.hidden = true;
        verdictSummaryEl.textContent = "";
      }
      clearChildren(verdictMetaEl);
      return;
    }

    const isRisk = isThreatVerdict(check);
    const isSafe = !isRisk && check.verdict === "SAFE_PASS";
    const isCaution = !isRisk && !isSafe && /^(CAUTION|REVIEW)_/.test(String(check.verdict || ""));
    const publicReason = check.reason && signalsFromPublicLists(check) ? String(check.reason) : "";
    const statusClass = String(check.status_class || "").toLowerCase();
    const isPhishing = isRisk && !check.is_cloaked && !check.is_cloaking;

    if (isRisk) {
      statusPill.textContent = "RISK";
      statusPill.className = "pill pill-risk";
    } else if (isSafe) {
      statusPill.textContent = "SAFE";
      statusPill.className = "pill pill-safe";
    } else if (isCaution) {
      statusPill.textContent = "CAUTION";
      statusPill.className = "pill pill-warn";
    } else {
      statusPill.textContent = "UNSCANNED";
      statusPill.className = "pill pill-neutral";
    }

    const deltaRatio = Number(check.cloaking_delta || 0);
    riskScoreEl.textContent = Number(check.risk_score || 0).toFixed(2);
    cloakingDeltaEl.textContent = (deltaRatio * 100).toFixed(2) + "%";
    execModeEl.textContent = formatDisplayMode(check.execution_mode);

    clearChildren(signalsWrap);
    const signals = Array.isArray(check.drainer_signals) ? check.drainer_signals : [];
    signals.forEach(function (sig) {
      const chip = document.createElement("span");
      chip.className = "signal-chip";
      chip.textContent = sig;
      signalsWrap.appendChild(chip);
    });

    if (verdictSummaryEl) {
      if (publicReason) {
        verdictSummaryEl.hidden = false;
        verdictSummaryEl.className = "verdict-summary " + (isRisk || isCaution ? "summary-warn" : "summary-neutral");
        verdictSummaryEl.textContent = publicReason;
      } else if (isPhishing || statusClass === "phishing_risk" || statusClass === "brand_impersonation") {
        verdictSummaryEl.hidden = false;
        verdictSummaryEl.className = "verdict-summary summary-warn";
        verdictSummaryEl.textContent =
          "Phishing / brand-impersonation risk detected (" +
          (deltaRatio * 100).toFixed(2) +
          "% geo-cloaking; non-cloaked phishing still flagged): " +
          (signals.length > 0 ? signals.join(", ") : String(check.verdict || "phishing_risk"));
      } else if (isRisk) {
        verdictSummaryEl.hidden = false;
        verdictSummaryEl.className = "verdict-summary summary-risk";
        verdictSummaryEl.textContent =
          "Geo-cloaked or drainer threat detected (" +
          (deltaRatio * 100).toFixed(2) +
          "% DOM divergence)" +
          (signals.length > 0 ? ": " + signals.join(", ") : ".");
      } else if (isSafe) {
        verdictSummaryEl.hidden = false;
        verdictSummaryEl.className = "verdict-summary summary-safe";
        verdictSummaryEl.textContent =
          "Consistent view verified (" + (deltaRatio * 100).toFixed(2) + "% delta). No phishing or cloaking signals.";
      } else {
        verdictSummaryEl.hidden = false;
        verdictSummaryEl.className = "verdict-summary summary-neutral";
        verdictSummaryEl.textContent =
          "No miner on a home or mobile network has opened this page, so it is not confirmed safe.";
      }
    }

    if (verdictMetaEl) {
      clearChildren(verdictMetaEl);
      const metaLines = buildRichMetaLines(check);
      metaLines.forEach(function (entry) {
        const div = document.createElement("div");
        div.className =
          entry.tone === "risk"
            ? "meta-line meta-risk"
            : entry.tone === "warn"
              ? "meta-line meta-warn"
              : entry.tone === "safe"
                ? "meta-line meta-safe"
                : "meta-line";
        div.textContent = entry.text;
        verdictMetaEl.appendChild(div);
      });
    }
  }

  function renderAlerts(alerts) {
    clearChildren(alertsList);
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
      const head = document.createElement("div");
      head.textContent = (alertItem.method || "RPC") + ": " + reasons;
      li.appendChild(head);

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
      const titleDiv = document.createElement("div");
      titleDiv.textContent = parts.join(" | ") + (reason ? " - " + reason : "");
      li.appendChild(titleDiv);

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
        wbLink.textContent = "Inspect in Workbench";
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

    const isPolicy422 = Boolean(data.policyBlocked || data.httpStatus === 422);
    const isRisk = !isPolicy422 && isThreatVerdict(data);
    const isSafe = !isPolicy422 && !isRisk && data.verdict === "SAFE_PASS";

    quickCheckResult.className = isRisk
      ? "quick-result quick-risk"
      : isSafe
        ? "quick-result quick-safe"
        : "quick-result quick-warn";

    const head = document.createElement("div");
    if (isPolicy422) {
      head.textContent = "POLICY BLOCKED (HTTP 422): " + (data.detail || "DNS unresolvable or disallowed URL");
    } else if (data.targetUnreachable) {
      head.textContent = "TARGET UNREACHABLE (HTTP " + String(data.httpStatus || 502) + "): " + (data.detail || "Target host could not be fetched");
    } else {
      const verdict = data.verdict || (isRisk ? "BLOCKED_PHISHING_RISK" : "SAFE_PASS");
      const deltaPct =
        typeof data.cloaking_delta === "number" ? " | Delta " + (data.cloaking_delta * 100).toFixed(2) + "%" : "";
      const riskStr =
        typeof data.risk_score === "number" ? " | Risk " + Number(data.risk_score).toFixed(2) : "";
      head.textContent = "Verdict: " + String(verdict) + deltaPct + riskStr;
    }
    quickCheckResult.appendChild(head);

    if (Array.isArray(data.drainer_signals) && data.drainer_signals.length > 0) {
      const sigLine = document.createElement("div");
      sigLine.className = "history-sub";
      sigLine.textContent = "Signals: " + data.drainer_signals.join(", ");
      quickCheckResult.appendChild(sigLine);
    }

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
      wbLink.textContent = "Open in Workbench";
      linksRow.appendChild(wbLink);

      const merkleLink = document.createElement("a");
      merkleLink.className = "history-link";
      merkleLink.href = buildMerkleUrl(data.sanitizedUrl);
      merkleLink.target = "_blank";
      merkleLink.rel = "noopener noreferrer";
      merkleLink.textContent = "Verify Merkle Proof";
      linksRow.appendChild(merkleLink);

      const finneyLink = document.createElement("a");
      finneyLink.className = "history-link";
      finneyLink.href = FINNEY_EXPLORER_URL;
      finneyLink.target = "_blank";
      finneyLink.rel = "noopener noreferrer";
      finneyLink.textContent = "NetUID 682";
      linksRow.appendChild(finneyLink);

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

    const isHttp = url.startsWith("http://") || url.startsWith("https://");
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
          feedbackEl.textContent = "Unable to query background worker.";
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
          statusPill.textContent = "NOT CHECKED";
          statusPill.className = "pill pill-warn";
          execModeEl.textContent = "gateway offline";
        }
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
        renderQuickResult(null, "Type a URL before clicking Check.");
        return;
      }
      quickCheckBtn.disabled = true;
      renderQuickResult(null, "Checking URL against Vantage gateway...");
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
