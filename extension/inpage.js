(function () {
  "use strict";

  const INPAGE_SOURCE = "vantage-guard-inpage";
  const CONTENT_SOURCE = "vantage-guard-content";
  const RPC_TIMEOUT_MS = 4000;
  const GUARDED_METHODS = new Set([
    "eth_sendtransaction",
    "eth_signtransaction",
    "eth_sendrawtransaction",
    "eth_signtypeddata",
    "eth_signtypeddata_v1",
    "eth_signtypeddata_v3",
    "eth_signtypeddata_v4",
    "eth_sign",
    "personal_sign"
  ]);

  const wrappedProviders = new WeakSet();
  const pendingRequests = new Map();
  let nextReqSeq = 1;

  window.addEventListener("message", function (event) {
    if (event.source !== window || !event.data) {
      return;
    }
    const msg = event.data;
    if (msg.source !== CONTENT_SOURCE || msg.type !== "VANTAGE_RPC_RESULT") {
      return;
    }
    const resolver = pendingRequests.get(msg.requestId);
    if (resolver) {
      pendingRequests.delete(msg.requestId);
      resolver(msg.result || { blocked: false });
    }
  });

  function checkRpcWithVantage(method, params, rpcId) {
    return new Promise(function (resolve) {
      const requestId = "vg_" + Date.now() + "_" + nextReqSeq++;
      const timer = setTimeout(function () {
        if (pendingRequests.has(requestId)) {
          pendingRequests.delete(requestId);
          resolve({ blocked: false, timedOut: true });
        }
      }, RPC_TIMEOUT_MS);

      pendingRequests.set(requestId, function (result) {
        clearTimeout(timer);
        resolve(result);
      });

      window.postMessage(
        {
          source: INPAGE_SOURCE,
          type: "VANTAGE_RPC_CHECK",
          requestId: requestId,
          payload: {
            id: rpcId !== undefined ? rpcId : 1,
            method: method,
            params: params !== undefined ? params : [],
            origin: window.location.origin
          }
        },
        "*"
      );
    });
  }

  function wrapProvider(provider) {
    if (!provider || (typeof provider !== "object" && typeof provider !== "function")) {
      return provider;
    }
    if (wrappedProviders.has(provider) || typeof provider.request !== "function") {
      return provider;
    }

    const originalRequest = provider.request.bind(provider);
    const wrappedRequest = async function (args) {
      const method = args && typeof args.method === "string" ? args.method : "";
      if (GUARDED_METHODS.has(method.toLowerCase())) {
        const check = await checkRpcWithVantage(method, args.params, args.id);
        if (check && check.blocked === true) {
          const reason =
            (check.error && check.error.message) ||
            (Array.isArray(check.reasons) && check.reasons.join("; ")) ||
            "Blocked by Vantage Pre-Click Guard";
          const err = new Error(reason);
          err.code = 4001;
          err.data = {
            vantageBlocked: true,
            reasons: check.reasons || [],
            registry_commitment: check.registry_commitment || null
          };
          throw err;
        }
      }
      return originalRequest(args);
    };

    try {
      Object.defineProperty(provider, "request", {
        value: wrappedRequest,
        configurable: true,
        writable: true
      });
    } catch (_err) {
      provider.request = wrappedRequest;
    }
    wrappedProviders.add(provider);
    return provider;
  }

  if (window.ethereum) {
    wrapProvider(window.ethereum);
  } else {
    let currentEthereum;
    try {
      Object.defineProperty(window, "ethereum", {
        configurable: true,
        enumerable: true,
        get: function () {
          return currentEthereum;
        },
        set: function (val) {
          currentEthereum = wrapProvider(val);
        }
      });
    } catch (_err) {
      // Host page locked window.ethereum; rely on EIP-6963 and polling fallback.
    }
  }

  window.addEventListener("eip6963:announceProvider", function (event) {
    if (event && event.detail && event.detail.provider) {
      wrapProvider(event.detail.provider);
    }
  });
})();
