(function () {
  "use strict";

  const INPAGE_SOURCE = "vantage-guard-inpage";
  const CONTENT_SOURCE = "vantage-guard-content";
  const BANNER_ID = "vantage-guard-warning-banner";

  function renderWarningBanner(titleText, detailText) {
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
    badge.style.marginBottom = "2px";

    const detail = document.createElement("div");
    detail.textContent = detailText;
    detail.style.color = "#FAF7F2";

    contentWrap.appendChild(badge);
    contentWrap.appendChild(detail);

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
              ? "Signals: " + data.drainer_signals.join(", ")
              : "Potential geo-cloaked drainer or punycode lookalike detected.";
          renderWarningBanner(
            "Vantage Guard Warning: " + (data.verdict || "RISK_DETECTED"),
            signals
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
          const reasonList =
            Array.isArray(result.reasons) && result.reasons.length > 0
              ? result.reasons.join("; ")
              : "Dangerous wallet request blocked before signing.";
          renderWarningBanner("Vantage Pre-Sign RPC Guard Blocked Request", reasonList);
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
    if (!bridgePort && bridgeSecret && msg.type === "VANTAGE_RPC_CHECK") {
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

  runPreClickCheck();
})();
