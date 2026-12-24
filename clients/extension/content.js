(function () {
  "use strict";

  const INPAGE_SOURCE = "vantage-guard-inpage";
  const CONTENT_SOURCE = "vantage-guard-content";
  const BANNER_ID = "vantage-guard-warning-banner";

  let isTopFrame = false;
  try {
    isTopFrame = typeof window.top === "undefined" || window === window.top;
  } catch (_err) {
    isTopFrame = false;
  }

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

  // What the request would have allowed, in words a first-time wallet user understands.
  const PLAIN_BY_SELECTOR = {
    "0x095ea7b3": "It asked for permission to spend your tokens.",
    "0x39509351": "It asked for permission to spend more of your tokens.",
    "0xa22cb465": "It asked for control over a whole NFT collection.",
    "0xd505accf": "It asked for permission to spend your tokens.",
    "0x2b67b570": "It asked for permission to spend your tokens.",
    "0x30f28b7a": "It would have moved tokens out of your wallet.",
    "0xfb0f3ee1": "It would have traded an NFT or token from your wallet.",
    "0xb3a34c4c": "It would have traded an NFT or token from your wallet.",
    "0xa9059cbb": "It would have sent your tokens to another address.",
    "0x23b872dd": "It would have sent your tokens to another address.",
    "0x42842e0e": "It would have sent your NFT to another address.",
    "0xb88d4fde": "It would have sent your NFT to another address."
  };

  function plainForTypedData(primaryType) {
    if (/^permit/i.test(primaryType)) {
      return "This signature gives another address permission to spend your tokens.";
    }
    if (/order/i.test(primaryType)) {
      return "This signature lists your NFT or tokens for sale.";
    }
    return "";
  }

  function extractRpcSummary(safePayload) {
    const method =
      safePayload && typeof safePayload.method === "string" ? safePayload.method : "unknown";
    const methodLower = method.toLowerCase();
    const params = safePayload ? safePayload.params : [];
    const paramsArr = Array.isArray(params) ? params : params && typeof params === "object" ? [params] : [];

    let toAddr = "";
    let actionSummary = "";
    let plain = "";
    let callCount = 1;

    if (
      methodLower === "eth_sendtransaction" ||
      methodLower === "eth_signtransaction" ||
      methodLower === "wallet_sendcalls"
    ) {
      let txObj = paramsArr[0] && typeof paramsArr[0] === "object" ? paramsArr[0] : null;
      if (methodLower === "wallet_sendcalls" && txObj && Array.isArray(txObj.calls) && txObj.calls[0]) {
        callCount = txObj.calls.length;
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
          plain = PLAIN_BY_SELECTOR[selector] || "";
        } else if (txObj.value) {
          actionSummary = "Native asset transfer";
          plain = "It would have sent coins from your wallet to another address.";
        }
        if (callCount > 1) {
          actionSummary = (actionSummary || "Contract call") + " and " + String(callCount - 1) + " more";
          plain = "It bundled " + String(callCount) + " actions into one approval.";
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
        plain = plainForTypedData(primary);
        if (verifying) {
          toAddr = verifying;
        }
      }
    } else if (methodLower === "eth_sign") {
      actionSummary = "Blind raw hash signature";
      plain = "It hid what you were about to sign, and such a signature can empty a wallet.";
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
      plain: plain,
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

  // ---- On-page warnings -------------------------------------------------------------------------
  // Everything is drawn inside a closed shadow root in the browser's top layer: the page underneath can
  // neither read it, restyle it, nor cover it with a higher z-index. Text is only ever set as textContent.

  const TOAST_ID = "vantage-guard-toast";
  const MAX_REATTACH = 20;
  const ARM_DELAY_MS = 500;
  const CHECKING_DELAY_MS = 700;

  const UI_CSS = `
    :host { all: initial; }
    * { box-sizing: border-box; margin: 0; }
    dialog, .toast {
      font: 400 15px/1.5 ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      color: #f4f4f5; -webkit-font-smoothing: antialiased; color-scheme: dark;
    }
    dialog { border: 0; padding: 0; background: none; max-width: none; max-height: none; }
    dialog.page { position: fixed; inset: 0; width: 100vw; height: 100vh; height: 100dvh; overflow: auto;
      background: radial-gradient(90% 60% at 50% -10%, #2a2b30 0%, #121215 45%, #08080a 100%); }
    dialog.page::backdrop { background: #08080a; }
    dialog.tx { position: fixed; inset: 0; margin: auto; width: min(440px, calc(100vw - 32px)); height: fit-content;
      max-height: calc(100vh - 32px); overflow: auto; border-radius: 28px; }
    dialog.tx::backdrop { background: rgba(6, 6, 8, .62); backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px); }
    .wrap { min-height: 100%; display: grid; place-items: center; padding: 32px 20px; }
    .card { width: min(520px, 100%); padding: 32px; border-radius: 32px; position: relative;
      background: linear-gradient(180deg, rgba(58, 59, 66, .72), rgba(24, 24, 28, .86));
      border: 1px solid rgba(255, 255, 255, .12);
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, .14), 0 32px 80px rgba(0, 0, 0, .55); }
    .tx .card { width: 100%; padding: 24px; border-radius: 28px; background: linear-gradient(180deg, #313238, #1a1a1e); }
    .icon { width: 60px; height: 60px; border-radius: 20px; display: grid; place-items: center; margin-bottom: 20px;
      color: #ff6b6b; background: rgba(255, 86, 86, .13); box-shadow: inset 0 1px 0 rgba(255, 255, 255, .1); }
    .tx .icon { width: 48px; height: 48px; border-radius: 16px; margin-bottom: 16px; }
    svg { display: block; width: 56%; height: 56%; }
    h1 { font-size: 30px; line-height: 1.12; font-weight: 700; letter-spacing: -.03em; text-wrap: balance; }
    .tx h1 { font-size: 22px; line-height: 1.2; }
    .site { display: inline-block; max-width: 100%; margin-top: 14px; padding: 6px 12px; border-radius: 12px;
      font: 500 14px/1.4 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; overflow-wrap: anywhere;
      background: rgba(0, 0, 0, .34); border: 1px solid rgba(255, 255, 255, .08); }
    .lead { margin-top: 14px; color: #c9c9cf; }
    ul { list-style: none; padding: 0; margin-top: 16px; display: grid; gap: 8px; }
    li { padding: 10px 14px; border-radius: 14px; background: rgba(255, 255, 255, .055); color: #e6e6e8;
      font-size: 14px; overflow-wrap: anywhere; }
    .row { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 24px; }
    button { font: inherit; font-weight: 600; min-height: 46px; padding: 0 22px; border-radius: 999px; cursor: pointer;
      border: 1px solid rgba(255, 255, 255, .14); background: rgba(255, 255, 255, .08); color: #f4f4f5;
      transition: background .15s, transform .15s; }
    button:hover { background: rgba(255, 255, 255, .14); }
    button:active { transform: scale(.98); }
    button.main { flex: 1 1 auto; background: #f4f4f5; border-color: #f4f4f5; color: #0e0e10; }
    button.main:hover { background: #fff; }
    button.quiet { min-height: 40px; padding: 0 14px; font-size: 13px; font-weight: 500; color: #b9b9be; background: none; }
    button.quiet.armed { color: #ff8f8f; border-color: rgba(255, 107, 107, .5); }
    button:focus-visible { outline: 2px solid #fff; outline-offset: 3px; }
    .details { margin-top: 18px; padding-top: 18px; border-top: 1px solid rgba(255, 255, 255, .09); }
    .details[hidden] { display: none; }
    .line { color: #a9a9b0; font: 400 12px/1.55 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      overflow-wrap: anywhere; margin-bottom: 6px; }
    .by { margin-top: 20px; font-size: 12px; color: #9b9ba1; }
    .toast { position: fixed; inset: 16px 16px auto auto; width: min(360px, calc(100vw - 32px)); margin: 0; border: 0;
      padding: 14px 14px 14px 16px; border-radius: 22px; display: flex; gap: 12px; align-items: flex-start; font-size: 13.5px;
      background: linear-gradient(180deg, rgba(56, 57, 63, .96), rgba(26, 26, 30, .97));
      border: 1px solid rgba(255, 255, 255, .13);
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, .13), 0 18px 48px rgba(0, 0, 0, .42); }
    .toast .icon { flex: none; width: 34px; height: 34px; border-radius: 12px; margin: 0; }
    .toast.warn .icon { color: #facc15; background: rgba(250, 204, 21, .13); }
    .toast.busy .icon { color: #f4f4f5; background: rgba(255, 255, 255, .08); }
    .toast.busy svg { animation: spin 1s linear infinite; }
    .toast .copy { flex: 1; min-width: 0; }
    .toast b { display: block; font-weight: 650; font-size: 14px; }
    .toast p { color: #b9b9be; margin-top: 2px; overflow-wrap: anywhere; }
    .toast button { min-height: 32px; padding: 0 13px; font-size: 12.5px; flex: none; align-self: center; }
    @keyframes spin { to { transform: rotate(360deg); } }
    @keyframes rise { from { opacity: 0; transform: translateY(14px) scale(.985); } }
    .card, .toast { animation: rise .28s cubic-bezier(.2, .8, .2, 1); }
    @media (max-width: 480px) { .card { padding: 24px; border-radius: 28px; } h1 { font-size: 26px; } .row button { flex: 1 1 100%; } }
    @media (prefers-reduced-motion: reduce) { .card, .toast { animation: none; } button { transition: none; } .toast.busy svg { animation-duration: 3s; } }
  `;

  // Soft, rounded shapes drawn for Vantage on a 24 px grid.
  const ICONS = {
    stop: "M12 2.6c.9 0 1.7.3 2.3 1l6.1 6.1c1.3 1.3 1.3 3.3 0 4.6l-6.1 6.1c-1.3 1.3-3.3 1.3-4.6 0l-6.1-6.1c-1.3-1.3-1.3-3.3 0-4.6l6.1-6.1c.6-.7 1.4-1 2.3-1Zm0 4.6c-.8 0-1.4.7-1.3 1.5l.4 4.1c.1.5.4.8.9.8s.8-.3.9-.8l.4-4.1c.1-.8-.5-1.5-1.3-1.5Zm0 7.7a1.3 1.3 0 1 0 0 2.6 1.3 1.3 0 0 0 0-2.6Z",
    spinner: "M12 2.8a1.4 1.4 0 0 1 0 2.8A6.4 6.4 0 1 0 18.4 12a1.4 1.4 0 0 1 2.8 0A9.2 9.2 0 1 1 12 2.8Z"
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text) {
      node.textContent = text;
    }
    return node;
  }

  function icon(name) {
    const box = el("div", "icon");
    if (typeof document.createElementNS === "function") {
      const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
      svg.setAttribute("viewBox", "0 0 24 24");
      svg.setAttribute("aria-hidden", "true");
      const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
      path.setAttribute("fill", "currentColor");
      path.setAttribute("fill-rule", "evenodd");
      path.setAttribute("d", ICONS[name]);
      svg.appendChild(path);
      box.appendChild(svg);
    }
    return box;
  }

  /** Runs on a real click only, and not in the first half second, so a page cannot steal the click. */
  function onRealClick(button, run) {
    const shownAt = Date.now();
    button.addEventListener("click", function (event) {
      if (event && event.isTrusted === true && Date.now() - shownAt >= ARM_DELAY_MS) {
        run();
      }
    });
  }

  const surfaces = {};

  function closeSurface(id) {
    const surface = surfaces[id];
    if (!surface) {
      return;
    }
    delete surfaces[id];
    if (surface.observer) {
      surface.observer.disconnect();
    }
    if (surface.host.parentNode) {
      surface.host.parentNode.removeChild(surface.host);
    }
  }

  const HOST_STYLE =
    "all: initial !important; display: block !important; position: fixed !important; " +
    "visibility: visible !important; opacity: 1 !important; z-index: 2147483647 !important;";

  // The browser stores the style in its own spelling, so compare with what it stored. Comparing with
  // HOST_STYLE would write on every pass and wake the observer forever.
  let storedHostStyle = null;

  function pinHostStyle(host) {
    if (typeof host.getAttribute !== "function" || typeof host.setAttribute !== "function") {
      return;
    }
    if (storedHostStyle === null || host.getAttribute("style") !== storedHostStyle) {
      host.setAttribute("style", "");
      if (host.style) {
        host.style.cssText = HOST_STYLE;
      }
      storedHostStyle = host.getAttribute("style");
    }
  }

  /** Puts `content` on screen. `keep` surfaces come back when the page removes or restyles them. */
  function openSurface(id, content, show, keep, busy) {
    if (!document.documentElement) {
      return;
    }
    closeSurface(id);
    const host = document.createElement("div");
    host.id = id;
    pinHostStyle(host);
    let root = host;
    if (typeof host.attachShadow === "function") {
      root = host.attachShadow({ mode: "closed" });
      try {
        const sheet = new CSSStyleSheet();
        sheet.replaceSync(UI_CSS);
        root.adoptedStyleSheets = [sheet];
      } catch (_err) {
        const style = document.createElement("style");
        style.textContent = UI_CSS;
        root.appendChild(style);
      }
    }
    root.appendChild(content);
    document.documentElement.appendChild(host);
    show();

    const surface = { host: host, observer: null, busy: Boolean(busy) };
    surfaces[id] = surface;
    if (keep && typeof MutationObserver === "function") {
      let reattached = 0;
      surface.observer = new MutationObserver(function () {
        pinHostStyle(host);
        if (host.isConnected) {
          return;
        }
        reattached += 1;
        if (reattached > MAX_REATTACH) {
          chrome.runtime.sendMessage({ type: "VANTAGE_LEAVE" });
          return;
        }
        (document.documentElement || document).appendChild(host);
        show();
      });
      surface.observer.observe(document, { childList: true, subtree: false });
      surface.observer.observe(document.documentElement, { childList: true });
      surface.observer.observe(host, { attributes: true, attributeFilter: ["style", "class", "hidden", "popover"] });
    }
  }

  function showAsModal(dialog) {
    return function () {
      if (typeof dialog.showModal !== "function") {
        return;
      }
      try {
        if (dialog.open) {
          dialog.close();
        }
        dialog.showModal();
      } catch (_err) {
        dialog.setAttribute("open", "");
      }
    };
  }

  function buildDetails(lines) {
    const box = el("div", "details");
    box.hidden = true;
    lines.filter(Boolean).forEach(function (text) {
      box.appendChild(el("div", "line", text));
    });
    return box;
  }

  function detailsButton(box) {
    const button = el("button", "", "Details");
    button.type = "button";
    button.setAttribute("aria-expanded", "false");
    button.addEventListener("click", function () {
      box.hidden = !box.hidden;
      button.textContent = box.hidden ? "Details" : "Hide details";
      button.setAttribute("aria-expanded", String(!box.hidden));
    });
    return button;
  }

  function buildDialog(kind, titleText) {
    const dialog = el("dialog", kind);
    dialog.setAttribute("role", "alertdialog");
    dialog.setAttribute("aria-label", titleText);
    const card = el("div", "card");
    card.appendChild(icon("stop"));
    card.appendChild(el("h1", "", titleText));
    if (kind === "page") {
      const wrap = el("div", "wrap");
      wrap.appendChild(card);
      dialog.appendChild(wrap);
    } else {
      dialog.appendChild(card);
    }
    return { dialog: dialog, card: card };
  }

  function appendPoints(card, points) {
    if (points.length === 0) {
      return;
    }
    const list = el("ul");
    points.forEach(function (text) {
      list.appendChild(el("li", "", text));
    });
    card.appendChild(list);
  }

  function leaveSite() {
    chrome.runtime.sendMessage({ type: "VANTAGE_LEAVE" });
  }

  function pageHost() {
    try {
      return new URL(window.location.href).hostname;
    } catch (_err) {
      return String((window.location && window.location.origin) || "").replace(/^https?:\/\//, "");
    }
  }

  function technicalLines(input) {
    const lines = [];
    const call = [];
    if (input.method) {
      call.push("Method: " + input.method);
    }
    if (input.action) {
      call.push("Action: " + input.action);
    }
    if (input.to) {
      call.push("To: " + input.to);
    }
    lines.push(call.join(" | "));

    const engine = [];
    if (input.tier_executed) {
      engine.push("Tier: " + String(input.tier_executed));
    }
    if (input.simulation && typeof input.simulation === "object" && input.simulation.mode) {
      engine.push("Sim: " + String(input.simulation.mode) + (input.simulation.reverted === true ? " (reverted)" : ""));
    }
    lines.push(engine.join(" | "));

    const stateDiffText = formatStateDiffLine(input.state_diff);
    lines.push(stateDiffText && "State Diff: " + stateDiffText);
    if (input.intent_mismatch && input.intent_mismatch.detected) {
      lines.push(
        "Intent Mismatch: " +
          String(
            input.intent_mismatch.summary ||
              input.intent_mismatch.reason ||
              "Simulated transaction outcome diverges from claimed UI intent"
          )
      );
    }
    if (input.domainless_firewall && input.domainless_firewall.address_poisoning_detected) {
      lines.push(
        "Domainless Firewall: Address poisoning lookalike (" +
          String(input.domainless_firewall.matched_counterparty || "known counterparty") +
          ")"
      );
    }
    const regText = formatRegistryCommitment(input.registry_commitment);
    lines.push(regText && "Registry Commitment: " + regText);
    const signals = Array.isArray(input.drainer_signals) ? input.drainer_signals : [];
    lines.push(signals.length > 0 && "Signals: " + signals.join(", "));
    const reasons = Array.isArray(input.reasons) ? input.reasons : [];
    lines.push(reasons.length > 0 && "Reasons: " + reasons.join("; "));
    const warnings = Array.isArray(input.warnings) ? input.warnings : [];
    lines.push(warnings.length > 0 && "Warnings: " + warnings.join("; "));
    lines.push(input.verdict && "Verdict: " + String(input.verdict));
    return lines.filter(Boolean);
  }

  /** The full page is covered: a listed or imitating site gets no chance to show its connect button. */
  function showSiteWarning(data) {
    const explain = data.explain || { title: "This site is dangerous", text: "Do not connect a wallet or sign anything here." };
    const ui = buildDialog("page", explain.title);
    ui.card.appendChild(el("div", "site", pageHost()));
    ui.card.appendChild(el("p", "lead", explain.text));

    const details = buildDetails(technicalLines(data));
    const stay = el("button", "quiet", "Open this site anyway");
    stay.type = "button";
    let armed = false;
    onRealClick(stay, function () {
      if (!armed) {
        armed = true;
        stay.className = "quiet armed";
        stay.textContent = "I know the risk. Click again to open";
        return;
      }
      chrome.runtime.sendMessage({ type: "VANTAGE_PROCEED", url: window.location.href }, function () {
        void chrome.runtime.lastError;
        closeSurface(BANNER_ID);
        showRiskReminder();
      });
    });
    details.appendChild(stay);

    const row = el("div", "row");
    const leave = el("button", "main", "Leave this site");
    leave.type = "button";
    leave.setAttribute("autofocus", "");
    onRealClick(leave, leaveSite);
    row.appendChild(leave);
    row.appendChild(detailsButton(details));
    ui.card.appendChild(row);
    ui.card.appendChild(details);
    ui.card.appendChild(el("p", "by", "Blocked by Vantage Guard, before your wallet was asked for anything."));

    // Escape must not dismiss this one.
    ui.dialog.addEventListener("cancel", function (event) {
      event.preventDefault();
    });
    openSurface(BANNER_ID, ui.dialog, showAsModal(ui.dialog), true);
  }

  function showTransactionWarning(summary, result) {
    const isSignature = !/transaction|sendcalls/i.test(summary.method);
    const title = isSignature ? "Signature stopped" : "Transaction stopped";
    const ui = buildDialog("tx", title);
    ui.card.appendChild(
      el("p", "lead", "Your wallet was not opened and nothing was signed." + (summary.plain ? " " + summary.plain : ""))
    );
    const reasons =
      Array.isArray(result.reasons) && result.reasons.length > 0
        ? result.reasons
        : ["Dangerous wallet request blocked before signing."];
    appendPoints(ui.card, reasons.slice(0, 3).map(String));

    const details = buildDetails(technicalLines(Object.assign({}, result, summary, { reasons: reasons })));
    const row = el("div", "row");
    const ok = el("button", "main", "Got it");
    ok.type = "button";
    ok.setAttribute("autofocus", "");
    ok.addEventListener("click", function () {
      closeSurface(BANNER_ID);
    });
    row.appendChild(ok);
    if (isTopFrame) {
      const leave = el("button", "", "Leave site");
      leave.type = "button";
      onRealClick(leave, leaveSite);
      row.appendChild(leave);
    }
    row.appendChild(detailsButton(details));
    ui.card.appendChild(row);
    ui.card.appendChild(details);
    ui.card.appendChild(
      el("p", "by", "Vantage Guard. Sure it is safe? Pause the guard for 5 minutes from the toolbar icon, then try again.")
    );
    ui.dialog.addEventListener("close", function () {
      if (surfaces[BANNER_ID] && surfaces[BANNER_ID].host.isConnected && !ui.dialog.open) {
        closeSurface(BANNER_ID);
      }
    });
    openSurface(BANNER_ID, ui.dialog, showAsModal(ui.dialog), false);
  }

  function showToast(tone, titleText, bodyText, buttonText, onButton) {
    const toast = el("div", "toast " + tone);
    toast.setAttribute("role", tone === "busy" ? "status" : "alert");
    toast.setAttribute("popover", "manual");
    toast.appendChild(icon(tone === "busy" ? "spinner" : "stop"));
    const copy = el("div", "copy");
    copy.appendChild(el("b", "", titleText));
    copy.appendChild(el("p", "", bodyText));
    toast.appendChild(copy);
    if (buttonText) {
      const button = el("button", "", buttonText);
      button.type = "button";
      onRealClick(button, onButton);
      toast.appendChild(button);
    }
    openSurface(
      TOAST_ID,
      toast,
      function () {
        if (typeof toast.showPopover === "function") {
          try {
            toast.showPopover();
          } catch (_err) {
            // Already open, or popovers are unavailable: the fixed position still shows it.
          }
        }
      },
      false,
      tone === "busy"
    );
  }

  function showRiskReminder() {
    showToast("risk", "You opened a blocked site", "Vantage still checks every signature here.", "Leave", leaveSite);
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
          if (resp.proceeded) {
            showRiskReminder();
          } else {
            showSiteWarning(data);
          }
        } else if (resp.showCaution && data.explain) {
          showToast("warn", data.explain.title, data.explain.text, "OK", function () {
            closeSurface(TOAST_ID);
          });
        }
      }
    );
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
    // A slow answer must not look like a dead button on the page.
    const slowTimer =
      typeof setTimeout === "function"
        ? setTimeout(function () {
            showToast("busy", "Checking before you sign", "Your wallet opens as soon as this is done.");
          }, CHECKING_DELAY_MS)
        : null;
    chrome.runtime.sendMessage(
      { type: "VANTAGE_RPC_GUARD", payload: safePayload },
      function (resp) {
        const ok = !chrome.runtime.lastError && resp && resp.ok && resp.data;
        if (slowTimer !== null) {
          clearTimeout(slowTimer);
          if (surfaces[TOAST_ID] && surfaces[TOAST_ID].busy) {
            closeSurface(TOAST_ID);
          }
        }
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
          showTransactionWarning(extractRpcSummary(safePayload), result);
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

  if (isTopFrame) {
    runPreClickCheck();
  }
})();
