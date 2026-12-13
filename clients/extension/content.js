(function () {
  "use strict";

  const INPAGE_SOURCE = "vantage-guard-inpage";
  const CONTENT_SOURCE = "vantage-guard-content";
  const BANNER_ID = "vantage-guard-warning-banner";

  const SELECTOR_LABELS = {
    "0x095ea7b3": "ERC20 approve",
    "0x39509351": "ERC20 increaseAllowance",
    "0xa22cb465": "setApprovalForAll",
    "0xd505accf": "ERC20 permit",
    "0x2b67b570": "Permit2 permit",
    "0x30f28b7a": "Permit2 permitTransferFrom",
    "0xac9650d8": "multicall",
    "0x5ae401dc": "multicall",
    "0xfb0f3ee1": "Seaport fulfillBasicOrder",
    "0xb3a34c4c": "Seaport fulfillOrder",
    "0x3593564c": "UniversalRouter execute",
    "0xa9059cbb": "ERC20 transfer",
    "0x23b872dd": "ERC20 transferFrom",
    "0x42842e0e": "ERC721 safeTransferFrom",
    "0xb88d4fde": "ERC721 safeTransferFrom(data)"
  };

  function extractRpcSummary(safePayload) {
    const method =
      safePayload && typeof safePayload.method === "string" ? safePayload.method : "unknown";
    const methodLower = method.toLowerCase();
    const params = safePayload ? safePayload.params : [];
    const paramsArr = Array.isArray(params) ? params : params && typeof params === "object" ? [params] : [];

    let toAddr = "";
    let actionSummary = "";

    if (
      methodLower === "eth_sendtransaction" ||
      methodLower === "eth_signtransaction" ||
      methodLower === "wallet_sendcalls"
    ) {
      let txObj = paramsArr[0] && typeof paramsArr[0] === "object" ? paramsArr[0] : null;
      if (methodLower === "wallet_sendcalls" && txObj && Array.isArray(txObj.calls) && txObj.calls[0]) {
        txObj = txObj.calls[0];
      }
      if (txObj && typeof txObj === "object") {
        if (typeof txObj.to === "string" && txObj.to.trim()) {
          toAddr = txObj.to.trim();
        }
        const rawData =
          typeof txObj.data === "string"
            ? txObj.data
            : typeof txObj.input === "string"
              ? txObj.input
              : "";
        const normData = rawData.trim().toLowerCase();
        if (normData.startsWith("0x") && normData.length >= 10) {
          const selector = normData.slice(0, 10);
          const label = SELECTOR_LABELS[selector];
          actionSummary = label ? label + " (" + selector + ")" : "Contract call (" + selector + ")";
        } else if (txObj.value) {
          actionSummary = "Native asset transfer";
        }
      }
    } else if (methodLower.startsWith("eth_signtypeddata")) {
      let typed = paramsArr[1] !== undefined ? paramsArr[1] : paramsArr[0];
      if (typeof typed === "string") {
        try {
          typed = JSON.parse(typed);
        } catch (_err) {
          typed = null;
        }
      }
      if (typed && typeof typed === "object") {
        const primary = typeof typed.primaryType === "string" ? typed.primaryType : "";
        const domainName =
          typed.domain && typeof typed.domain.name === "string" ? typed.domain.name : "";
        const verifying =
          typed.domain && typeof typed.domain.verifyingContract === "string"
            ? typed.domain.verifyingContract
            : "";
        if (primary && domainName) {
          actionSummary = primary + " (" + domainName + ")";
        } else if (primary) {
          actionSummary = primary;
        }
        if (verifying) {
          toAddr = verifying;
        }
      }
    } else if (methodLower === "eth_sign") {
      actionSummary = "Blind raw hash signature";
    } else if (methodLower === "personal_sign") {
      actionSummary = "Personal message signature";
    } else if (methodLower === "wallet_requestpermissions") {
      actionSummary = "Wallet permissions request";
    } else if (methodLower.startsWith("solana_")) {
      actionSummary =
        methodLower === "solana_signmessage"
          ? "Solana message signature"
          : "Solana transaction signature";
    }

    return {
      method: method,
      action: actionSummary,
      to: toAddr
    };
  }

  function formatStateDiffLine(stateDiff) {
    if (!stateDiff) {
      return "";
    }
    if (Array.isArray(stateDiff)) {
      const parts = [];
      for (let i = 0; i < Math.min(stateDiff.length, 4); i += 1) {
        const item = stateDiff[i];
        if (!item) continue;
        if (typeof item === "string") {
          parts.push(item);
        } else if (typeof item === "object") {
          const seg = [];
          if (item.asset || item.symbol || item.kind) {
            seg.push(String(item.asset || item.symbol || item.kind));
          }
          if (item.delta || item.amount || item.change) {
            seg.push(String(item.delta || item.amount || item.change));
          }
          if (item.spender || item.to || item.authority) {
            seg.push("-> " + String(item.spender || item.to || item.authority));
          }
          if (item.summary) {
            seg.push(String(item.summary));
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

  function formatRegistryCommitment(commitment) {
    if (!commitment || typeof commitment !== "object") {
      return "";
    }
    const parts = [];
    if (typeof commitment.report_id === "string" && commitment.report_id) {
      parts.push("Report " + commitment.report_id.slice(0, 14) + "...");
    } else if (typeof commitment.latest_report_id === "string" && commitment.latest_report_id) {
      parts.push("Report " + commitment.latest_report_id.slice(0, 14) + "...");
    }
    if (typeof commitment.domain_hash === "string" && commitment.domain_hash) {
      parts.push("DomainHash " + commitment.domain_hash.slice(0, 14) + "...");
    }
    if (typeof commitment.cloaking_delta_bps === "number") {
      parts.push("Delta " + String((commitment.cloaking_delta_bps / 100).toFixed(1)) + "%");
    }
    return parts.join(" | ");
  }

  function appendBannerLine(parent, text, color, marginTop) {
    if (!text) {
      return;
    }
    const line = document.createElement("div");
    line.textContent = text;
    if (color) {
      line.style.color = color;
    }
    if (marginTop) {
      line.style.marginTop = marginTop;
    }
    line.style.fontSize = "12px";
    line.style.wordBreak = "break-word";
    parent.appendChild(line);
  }

  function renderWarningBanner(titleText, detailInput) {
    if (!document.documentElement) {
      return;
    }
    let banner = document.getElementById(BANNER_ID);
    if (!banner) {
      banner = document.createElement("div");
      banner.id = BANNER_ID;
      banner.setAttribute("role", "alert");
      banner.style.position = "fixed";
      banner.style.top = "12px";
      banner.style.left = "50%";
      banner.style.transform = "translateX(-50%)";
      banner.style.zIndex = "2147483647";
      banner.style.maxWidth = "680px";
      banner.style.width = "calc(100% - 32px)";
      banner.style.background = "#111113";
      banner.style.color = "#FAF7F2";
      banner.style.border = "2px solid #F97316";
      banner.style.borderRadius = "10px";
      banner.style.padding = "12px 16px";
      banner.style.boxShadow = "0 12px 32px rgba(17, 17, 19, 0.32)";
      banner.style.fontFamily = "system-ui, -apple-system, Segoe UI, Roboto, sans-serif";
      banner.style.fontSize = "13px";
      banner.style.lineHeight = "1.4";
      banner.style.display = "flex";
      banner.style.alignItems = "flex-start";
      banner.style.justifyContent = "space-between";
      banner.style.gap = "12px";
      document.documentElement.appendChild(banner);
    }

    while (banner.firstChild) {
      banner.removeChild(banner.firstChild);
    }

    const contentWrap = document.createElement("div");
    const badge = document.createElement("div");
    badge.textContent = titleText;
    badge.style.fontWeight = "700";
    badge.style.color = "#F97316";
    badge.style.marginBottom = "4px";
    contentWrap.appendChild(badge);

    if (typeof detailInput === "string") {
      appendBannerLine(contentWrap, detailInput, "#FAF7F2", "0");
    } else if (detailInput && typeof detailInput === "object") {
      const metaParts = [];
      if (detailInput.method) {
        metaParts.push("Method: " + detailInput.method);
      }
      if (detailInput.action) {
        metaParts.push("Action: " + detailInput.action);
      }
      if (detailInput.to) {
        metaParts.push("To: " + detailInput.to);
      }
      if (metaParts.length > 0) {
        appendBannerLine(contentWrap, metaParts.join(" | "), "#E4E4E7", "2px");
      }

      const engineParts = [];
      if (detailInput.tier_executed) {
        engineParts.push("Tier: " + String(detailInput.tier_executed));
      }
      if (detailInput.simulation && typeof detailInput.simulation === "object" && detailInput.simulation.mode) {
        const simMode = String(detailInput.simulation.mode);
        const simRev = detailInput.simulation.reverted === true ? " (reverted)" : "";
        engineParts.push("Sim: " + simMode + simRev);
      }
      if (engineParts.length > 0) {
        appendBannerLine(contentWrap, engineParts.join(" | "), "#93C5FD", "3px");
      }

      const stateDiffText = formatStateDiffLine(detailInput.state_diff);
      if (stateDiffText) {
        appendBannerLine(contentWrap, "State Diff: " + stateDiffText, "#FDA4AF", "3px");
      }

      if (detailInput.intent_mismatch && typeof detailInput.intent_mismatch === "object" && detailInput.intent_mismatch.detected) {
        const mismatchText =
          detailInput.intent_mismatch.summary ||
          detailInput.intent_mismatch.reason ||
          "Simulated transaction outcome diverges from claimed UI intent";
        appendBannerLine(contentWrap, "Intent Mismatch: " + String(mismatchText), "#FB923C", "3px");
      }

      if (
        detailInput.domainless_firewall &&
        typeof detailInput.domainless_firewall === "object" &&
        detailInput.domainless_firewall.address_poisoning_detected
      ) {
        const cp = detailInput.domainless_firewall.matched_counterparty || "known counterparty";
        appendBannerLine(contentWrap, "Domainless Firewall: Address poisoning lookalike (" + String(cp) + ")", "#F87171", "3px");
      }

      const regText = formatRegistryCommitment(detailInput.registry_commitment);
      if (regText) {
        appendBannerLine(contentWrap, "Registry Commitment: " + regText, "#86EFAC", "3px");
      }

      const reasons = Array.isArray(detailInput.reasons) ? detailInput.reasons : [];
      if (reasons.length > 0) {
        appendBannerLine(contentWrap, "Reasons: " + reasons.join("; "), "#FAF7F2", "4px");
      }

      const warnings = Array.isArray(detailInput.warnings) ? detailInput.warnings : [];
      if (warnings.length > 0) {
        appendBannerLine(contentWrap, "Warnings: " + warnings.join("; "), "#FCD34D", "3px");
      }
    }

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.textContent = "Dismiss";
    closeBtn.style.background = "transparent";
    closeBtn.style.color = "#FAF7F2";
    closeBtn.style.border = "1px solid rgba(250, 247, 242, 0.35)";
    closeBtn.style.borderRadius = "6px";
    closeBtn.style.padding = "4px 10px";
    closeBtn.style.cursor = "pointer";
    closeBtn.style.fontSize = "12px";
    closeBtn.style.flexShrink = "0";
    closeBtn.addEventListener("click", function () {
      if (banner && banner.parentNode) {
        banner.parentNode.removeChild(banner);
      }
    });

    banner.appendChild(contentWrap);
    banner.appendChild(closeBtn);
  }

  function resolveSafeOrigin() {
    try {
      const rawOrigin =
        window.location && typeof window.location.origin === "string"
          ? window.location.origin
          : "";
      if (
        rawOrigin &&
        rawOrigin !== "null" &&
        (rawOrigin.startsWith("http://") || rawOrigin.startsWith("https://"))
      ) {
        return rawOrigin;
      }
      const href =
        window.location && typeof window.location.href === "string"
          ? window.location.href
          : "";
      if (href && (href.startsWith("http://") || href.startsWith("https://"))) {
        return href;
      }
    } catch (_err) {
      // Ignore restricted origin access
    }
    return null;
  }

  function runPreClickCheck() {
    const href = window.location && typeof window.location.href === "string" ? window.location.href : "";
    if (!href || (!href.startsWith("http://") && !href.startsWith("https://"))) {
      return;
    }
    chrome.runtime.sendMessage(
      { type: "VANTAGE_CHECK_URL", url: href },
      function (resp) {
        if (chrome.runtime.lastError || !resp || !resp.ok || !resp.data) {
          return;
        }
        const data = resp.data;
        if (data.blocked === true) {
          const signals =
            Array.isArray(data.drainer_signals) && data.drainer_signals.length > 0
              ? ["Signals: " + data.drainer_signals.join(", ")]
              : ["Potential geo-cloaked drainer or punycode lookalike detected."];
          renderWarningBanner(
            "Vantage Guard Warning: " + (data.verdict || "RISK_DETECTED"),
            {
              reasons: signals,
              tier_executed: data.tier_executed || data.execution_mode || null,
              state_diff: data.state_diff || null,
              intent_mismatch: data.intent_mismatch || null,
              domainless_firewall: data.domainless_firewall || null,
              registry_commitment: data.registry_commitment || null
            }
          );
        }
      }
    );
  }

  function buildSafeRpcPayload(rawPayload) {
    const payloadObj = rawPayload && typeof rawPayload === "object" ? rawPayload : {};
    return {
      id: payloadObj.id !== undefined ? payloadObj.id : 1,
      method: typeof payloadObj.method === "string" ? payloadObj.method : "",
      params: payloadObj.params !== undefined ? payloadObj.params : [],
      origin: resolveSafeOrigin()
    };
  }

  function forwardRpcCheck(msg, replyFn) {
    if (
      !msg ||
      typeof msg !== "object" ||
      msg.source !== INPAGE_SOURCE ||
      msg.type !== "VANTAGE_RPC_CHECK" ||
      typeof msg.requestId !== "string" ||
      !msg.requestId
    ) {
      return;
    }
    const safePayload = buildSafeRpcPayload(msg.payload);
    chrome.runtime.sendMessage(
      { type: "VANTAGE_RPC_GUARD", payload: safePayload },
      function (resp) {
        const ok = !chrome.runtime.lastError && resp && resp.ok && resp.data;
        const result = ok
          ? resp.data
          : {
              blocked: false,
              bridgeError: true,
              error: {
                code: -32000,
                message:
                  (chrome.runtime.lastError && chrome.runtime.lastError.message) ||
                  (resp && resp.error) ||
                  "Vantage RPC guard bridge error"
              }
            };
        if (result.blocked === true) {
          const summary = extractRpcSummary(safePayload);
          const reasons =
            Array.isArray(result.reasons) && result.reasons.length > 0
              ? result.reasons
              : ["Dangerous wallet request blocked before signing."];
          const warnings = Array.isArray(result.warnings) ? result.warnings : [];
          renderWarningBanner("Vantage Pre-Sign RPC Guard Blocked Request", {
            method: summary.method,
            action: summary.action,
            to: summary.to,
            reasons: reasons,
            warnings: warnings,
            tier_executed: result.tier_executed || null,
            simulation: result.simulation || null,
            state_diff: result.state_diff || null,
            intent_mismatch: result.intent_mismatch || null,
            domainless_firewall: result.domainless_firewall || null,
            registry_commitment: result.registry_commitment || null
          });
        }
        replyFn({
          source: CONTENT_SOURCE,
          type: "VANTAGE_RPC_RESULT",
          requestId: msg.requestId,
          result: result
        });
      }
    );
  }

  let bridgePort = null;
  let bridgeInitialized = false;
  let bridgeSecret = null;

  function onWindowMessage(event) {
    if (!event || event.source !== window || !event.data || typeof event.data !== "object") {
      return;
    }
    const msg = event.data;
    if (msg.source !== INPAGE_SOURCE) {
      return;
    }

    if (msg.type === "VANTAGE_BRIDGE_INIT") {
      if (bridgeInitialized) {
        return;
      }
      if (event.ports && event.ports[0]) {
        bridgeInitialized = true;
        bridgePort = event.ports[0];
        if (typeof event.stopImmediatePropagation === "function") {
          event.stopImmediatePropagation();
        }
        bridgePort.onmessage = function (portEvent) {
          forwardRpcCheck(portEvent && portEvent.data, function (responseMsg) {
            bridgePort.postMessage(responseMsg);
          });
        };
        if (typeof window.removeEventListener === "function") {
          window.removeEventListener("message", onWindowMessage, true);
        }
        return;
      }
      if (typeof msg.bridgeSecret === "string" && msg.bridgeSecret) {
        bridgeInitialized = true;
        bridgeSecret = msg.bridgeSecret;
        if (typeof event.stopImmediatePropagation === "function") {
          event.stopImmediatePropagation();
        }
        return;
      }
    }

    // Fallback secret channel when MessageChannel is unavailable; never active once bridgePort is locked.
    if (
      !bridgePort &&
      bridgeSecret &&
      msg.type === "VANTAGE_RPC_CHECK" &&
      typeof msg.bridgeSecret === "string" &&
      msg.bridgeSecret === bridgeSecret
    ) {
      const postTargetOrigin =
        window.location && window.location.origin && window.location.origin !== "null"
          ? window.location.origin
          : "*";
      forwardRpcCheck(msg, function (responseMsg) {
        window.postMessage(
          Object.assign({}, responseMsg, { bridgeSecret: bridgeSecret }),
          postTargetOrigin
        );
      });
    }
  }

  window.addEventListener("message", onWindowMessage, true);

  let isTopFrame = false;
  try {
    isTopFrame = typeof window.top === "undefined" || window === window.top;
  } catch (_err) {
    isTopFrame = false;
  }
  if (isTopFrame) {
    runPreClickCheck();
  }
})();
