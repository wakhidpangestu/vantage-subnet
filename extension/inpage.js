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
    if (!event || event.source !== window || !event.data || typeof event.data !== "object") {
      return;
    }
    const msg = event.data;
    if (
      msg.source !== CONTENT_SOURCE ||
      msg.type !== "VANTAGE_RPC_RESULT" ||
      typeof msg.requestId !== "string" ||
      !msg.requestId
    ) {
      return;
    }
    const resolver = pendingRequests.get(msg.requestId);
    if (resolver) {
      pendingRequests.delete(msg.requestId);
      resolver(msg.result && typeof msg.result === "object" ? msg.result : { blocked: false });
    }
  });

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
            origin: resolveSafeOrigin()
          }
        },
        "*"
      );
    });
  }

  function createProviderProxy(targetProvider, wrappedReq) {
    try {
      // Use a fresh mutable shadow target so ES6 Proxy invariants allow overriding
      // a non-configurable, non-writable "request" property on frozen providers.
      const proto = typeof targetProvider === "object" && targetProvider !== null
        ? Object.getPrototypeOf(targetProvider)
        : Object.prototype;
      const shadow = Object.create(proto);
      Object.defineProperty(shadow, "request", {
        value: wrappedReq,
        configurable: true,
        writable: true,
        enumerable: true
      });
      const proxy = new Proxy(shadow, {
        get: function (_target, prop) {
          if (prop === "request") {
            return wrappedReq;
          }
          const value = Reflect.get(targetProvider, prop, targetProvider);
          return typeof value === "function" ? value.bind(targetProvider) : value;
        },
        set: function (_target, prop, value) {
          if (prop === "request") {
            return false;
          }
          return Reflect.set(targetProvider, prop, value, targetProvider);
        },
        has: function (_target, prop) {
          return prop === "request" || Reflect.has(targetProvider, prop);
        }
      });
      wrappedProviders.add(targetProvider);
      wrappedProviders.add(proxy);
      return proxy;
    } catch (_proxyErr) {
      return targetProvider;
    }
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

    const desc = Object.getOwnPropertyDescriptor(provider, "request");
    const canDefine = Object.isExtensible(provider) && (!desc || desc.configurable === true);
    if (canDefine) {
      try {
        Object.defineProperty(provider, "request", {
          value: wrappedRequest,
          configurable: true,
          writable: true,
          enumerable: desc ? Boolean(desc.enumerable) : true
        });
        wrappedProviders.add(provider);
        return provider;
      } catch (_defineErr) {
        // Fall through to Proxy wrapper without assigning directly in strict mode.
      }
    } else if (desc && desc.writable === true && !Object.isFrozen(provider)) {
      try {
        provider.request = wrappedRequest;
        if (provider.request === wrappedRequest) {
          wrappedProviders.add(provider);
          return provider;
        }
      } catch (_assignErr) {
        // Fall through to Proxy wrapper.
      }
    }

    return createProviderProxy(provider, wrappedRequest);
  }

  let currentEthereum;
  let ethereumHookInstalled = false;

  function installEthereumHook() {
    if (ethereumHookInstalled) {
      return;
    }
    const winDesc = Object.getOwnPropertyDescriptor(window, "ethereum");
    if (winDesc && winDesc.configurable === false) {
      return;
    }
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
      ethereumHookInstalled = true;
    } catch (_err) {
      // Host page locked window.ethereum; rely on EIP-6963 and polling fallback.
    }
  }

  function ensureEthereumWrapped() {
    let eth;
    try {
      eth = window.ethereum;
    } catch (_err) {
      return false;
    }
    if (!eth) {
      if (!ethereumHookInstalled) {
        installEthereumHook();
      }
      return false;
    }
    if (wrappedProviders.has(eth)) {
      return true;
    }
    const wrapped = wrapProvider(eth);
    if (wrapped !== eth) {
      const winDesc = Object.getOwnPropertyDescriptor(window, "ethereum");
      if (!winDesc || winDesc.configurable !== false) {
        try {
          currentEthereum = wrapped;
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
          ethereumHookInstalled = true;
          return true;
        } catch (_defineErr) {
          return false;
        }
      }
      return false;
    }
    return true;
  }

  if (window.ethereum) {
    ensureEthereumWrapped();
  } else {
    installEthereumHook();
  }

  const POLL_INTERVAL_MS = 50;
  const MAX_POLL_MS = 10000;
  const STABLE_TICKS_TO_STOP = 20;
  const pollStartMs = Date.now();
  let stableWrappedTicks = 0;
  let lastSeenEth;

  const pollTimer = setInterval(function () {
    const elapsed = Date.now() - pollStartMs;
    let currentEth;
    try {
      currentEth = window.ethereum;
    } catch (_err) {
      currentEth = undefined;
    }
    if (currentEth) {
      const wrappedOk = ensureEthereumWrapped();
      let afterEth;
      try {
        afterEth = window.ethereum;
      } catch (_err) {
        afterEth = currentEth;
      }
      if (wrappedOk && afterEth === lastSeenEth) {
        stableWrappedTicks += 1;
      } else {
        stableWrappedTicks = wrappedOk ? 1 : 0;
        lastSeenEth = afterEth;
      }
      if (stableWrappedTicks >= STABLE_TICKS_TO_STOP) {
        clearInterval(pollTimer);
        return;
      }
    }
    if (elapsed >= MAX_POLL_MS) {
      clearInterval(pollTimer);
    }
  }, POLL_INTERVAL_MS);

  window.addEventListener(
    "eip6963:announceProvider",
    function (event) {
      if (!event || !event.detail || !event.detail.provider) {
        return;
      }
      const originalProvider = event.detail.provider;
      if (wrappedProviders.has(originalProvider)) {
        return;
      }
      const wrapped = wrapProvider(originalProvider);
      if (wrapped !== originalProvider) {
        try {
          event.stopImmediatePropagation();
          const safeDetail = Object.freeze({
            info: event.detail.info,
            provider: wrapped
          });
          window.dispatchEvent(
            new CustomEvent("eip6963:announceProvider", { detail: safeDetail })
          );
        } catch (_err) {
          // Ignore restricted event re-dispatch failures safely.
        }
      }
    },
    true
  );

  try {
    window.dispatchEvent(new Event("eip6963:requestProvider"));
  } catch (_err) {
    // Ignore restricted startup dispatch failures safely.
  }
})();
