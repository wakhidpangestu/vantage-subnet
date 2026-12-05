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
      const rawOrigin = window.location && typeof window.location.origin === "string"
        ? window.location.origin
        : "";
      if (
        rawOrigin &&
        rawOrigin !== "null" &&
        (rawOrigin.startsWith("http://") || rawOrigin.startsWith("https://"))
      ) {
        return rawOrigin;
      }
      const href = window.location && typeof window.location.href === "string"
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
    const href = window.location.href;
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
          const signals = Array.isArray(data.drainer_signals) && data.drainer_signals.length > 0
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

  window.addEventListener("message", function (event) {
    if (!event || event.source !== window || !event.data || typeof event.data !== "object") {
      return;
    }
    const msg = event.data;
    if (
      msg.source !== INPAGE_SOURCE ||
      msg.type !== "VANTAGE_RPC_CHECK" ||
      typeof msg.requestId !== "string" ||
      !msg.requestId
    ) {
      return;
    }
    const payloadObj = msg.payload && typeof msg.payload === "object" ? msg.payload : {};
    const safePayload = Object.assign({}, payloadObj, {
      origin: resolveSafeOrigin()
    });
    const postTargetOrigin =
      window.location.origin && window.location.origin !== "null"
        ? window.location.origin
        : "*";
    chrome.runtime.sendMessage(
      { type: "VANTAGE_RPC_GUARD", payload: safePayload },
      function (resp) {
        const result =
          !chrome.runtime.lastError && resp && resp.ok && resp.data
            ? resp.data
            : { blocked: false };
        if (result.blocked === true) {
          const reasonList = Array.isArray(result.reasons) && result.reasons.length > 0
            ? result.reasons.join("; ")
            : "Dangerous wallet request blocked before signing.";
          renderWarningBanner("Vantage Pre-Sign RPC Guard Blocked Request", reasonList);
        }
        window.postMessage(
          {
            source: CONTENT_SOURCE,
            type: "VANTAGE_RPC_RESULT",
            requestId: msg.requestId,
            result: result
          },
          postTargetOrigin
        );
      }
    );
  });

  runPreClickCheck();
})();
