(function () {
  "use strict";

  const INPAGE_SOURCE = "vantage-guard-inpage";
  const CONTENT_SOURCE = "vantage-guard-content";
  const RPC_TIMEOUT_MS = 4000;

  // Cache pristine built-ins at document_start before page scripts can mutate prototypes.
  const setHas = Set.prototype.has;
  const mapGet = Map.prototype.get;
  const mapSet = Map.prototype.set;
  const mapDelete = Map.prototype.delete;
  const mapHas = Map.prototype.has;
  const weakSetHas = WeakSet.prototype.has;
  const weakSetAdd = WeakSet.prototype.add;
  const jsonStringify = JSON.stringify;
  const jsonParse = JSON.parse;
  const nativeStructuredClone = typeof structuredClone === "function" ? structuredClone : null;
  const postWinMessage =
    typeof window.postMessage === "function" ? window.postMessage.bind(window) : null;
  const addWinListener =
    typeof window.addEventListener === "function" ? window.addEventListener.bind(window) : null;
  const dispatchWinEvent =
    typeof window.dispatchEvent === "function" ? window.dispatchEvent.bind(window) : null;
  const setTimeoutFn = typeof setTimeout === "function" ? setTimeout : null;
  const clearTimeoutFn = typeof clearTimeout === "function" ? clearTimeout : null;
  const setIntervalFn = typeof setInterval === "function" ? setInterval : null;
  const clearIntervalFn = typeof clearInterval === "function" ? clearInterval : null;
  const dateNow = Date.now;
  const toLower = String.prototype.toLowerCase;
  const strStartsWith = String.prototype.startsWith;
  const isArray = Array.isArray;
  const arrayJoin = Array.prototype.join;
  const objDefineProperty = Object.defineProperty;
  const objGetOwnPropDesc = Object.getOwnPropertyDescriptor;
  const objIsExtensible = Object.isExtensible;
  const objIsFrozen = Object.isFrozen;
  const objCreate = Object.create;
  const objGetProto = Object.getPrototypeOf;
  const objFreeze = Object.freeze;
  const reflectGet = Reflect.get;
  const reflectSet = Reflect.set;
  const reflectHas = Reflect.has;
  const PromiseCtor = Promise;
  const ErrorCtor = Error;
  const EventCtor = typeof Event === "function" ? Event : null;
  const CustomEventCtor = typeof CustomEvent === "function" ? CustomEvent : null;
  const mathRandom = Math.random;
  const cryptoObj = typeof crypto === "object" && crypto !== null ? crypto : null;
  const getRandomValues =
    cryptoObj && typeof cryptoObj.getRandomValues === "function"
      ? cryptoObj.getRandomValues.bind(cryptoObj)
      : null;

  const GUARDED_METHODS = new Set([
    "eth_sendtransaction",
    "eth_signtransaction",
    "eth_sendrawtransaction",
    "eth_signtypeddata",
    "eth_signtypeddata_v1",
    "eth_signtypeddata_v3",
    "eth_signtypeddata_v4",
    "eth_sign",
    "personal_sign",
    "wallet_sendcalls",
    "wallet_addethereumchain",
    "wallet_watchasset"
  ]);

  const MUTATING_METHODS = new Set([
    "eth_sendtransaction",
    "eth_signtransaction",
    "eth_sendrawtransaction",
    "eth_signtypeddata",
    "eth_signtypeddata_v1",
    "eth_signtypeddata_v3",
    "eth_signtypeddata_v4",
    "eth_sign",
    "personal_sign",
    "wallet_sendcalls",
    "wallet_addethereumchain",
    "wallet_watchasset"
  ]);

  const wrappedProviders = new WeakSet();
  const pendingRequests = new Map();
  let nextReqSeq = 1;

  function isGuardedMethod(methodLower) {
    return (
      setHas.call(GUARDED_METHODS, methodLower) ||
      strStartsWith.call(methodLower, "eth_signtypeddata")
    );
  }

  function isMutatingMethod(methodLower) {
    return (
      setHas.call(MUTATING_METHODS, methodLower) ||
      strStartsWith.call(methodLower, "eth_signtypeddata")
    );
  }

  function createBridgeSecret() {
    if (getRandomValues && typeof Uint8Array === "function") {
      const bytes = new Uint8Array(16);
      getRandomValues(bytes);
      let hex = "";
      for (let i = 0; i < bytes.length; i += 1) {
        hex += bytes[i].toString(16).padStart(2, "0");
      }
      return hex;
    }
    return "sec_" + String(dateNow()) + "_" + String(mathRandom()).slice(2);
  }

  function handleRpcResultData(msg) {
    if (!msg || typeof msg !== "object") {
      return;
    }
    if (
      msg.source !== CONTENT_SOURCE ||
      msg.type !== "VANTAGE_RPC_RESULT" ||
      typeof msg.requestId !== "string" ||
      !msg.requestId
    ) {
      return;
    }
    const resolver = mapGet.call(pendingRequests, msg.requestId);
    if (resolver) {
      mapDelete.call(pendingRequests, msg.requestId);
      resolver(
        msg.result && typeof msg.result === "object"
          ? msg.result
          : { blocked: false, bridgeError: true }
      );
    }
  }

  let bridgePortPost = null;
  let fallbackSecret = null;

  if (typeof MessageChannel === "function") {
    try {
      const channel = new MessageChannel();
      const port1 = channel.port1;
      bridgePortPost = port1.postMessage.bind(port1);
      port1.onmessage = function (event) {
        handleRpcResultData(event && event.data);
      };
      if (postWinMessage) {
        postWinMessage(
          {
            source: INPAGE_SOURCE,
            type: "VANTAGE_BRIDGE_INIT"
          },
          "*",
          [channel.port2]
        );
      }
    } catch (_mcErr) {
      bridgePortPost = null;
    }
  }

  if (!bridgePortPost) {
    fallbackSecret = createBridgeSecret();
    if (postWinMessage) {
      postWinMessage(
        {
          source: INPAGE_SOURCE,
          type: "VANTAGE_BRIDGE_INIT",
          bridgeSecret: fallbackSecret
        },
        "*"
      );
    }
    if (addWinListener) {
      addWinListener("message", function (event) {
        if (!event || event.source !== window || !event.data || typeof event.data !== "object") {
          return;
        }
        const msg = event.data;
        if (msg.bridgeSecret !== fallbackSecret) {
          return;
        }
        handleRpcResultData(msg);
      });
    }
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
        (strStartsWith.call(rawOrigin, "http://") || strStartsWith.call(rawOrigin, "https://"))
      ) {
        return rawOrigin;
      }
      const href =
        window.location && typeof window.location.href === "string"
          ? window.location.href
          : "";
      if (
        href &&
        (strStartsWith.call(href, "http://") || strStartsWith.call(href, "https://"))
      ) {
        return href;
      }
    } catch (_err) {
      // Ignore restricted origin access
    }
    return null;
  }

  function makeRpcError(message, code, reasons, registryCommitment) {
    const err = new ErrorCtor(message);
    err.code = code;
    err.data = {
      vantageBlocked: true,
      reasons: reasons || [],
      registry_commitment: registryCommitment || null
    };
    return err;
  }

  function snapshotValue(value) {
    if (value === null || typeof value !== "object") {
      return value;
    }
    try {
      return jsonParse(jsonStringify(value));
    } catch (_jsonErr) {
      if (nativeStructuredClone) {
        return nativeStructuredClone(value);
      }
      throw _jsonErr;
    }
  }

  function snapshotRpcArgs(rawArgs) {
    if (!rawArgs || typeof rawArgs !== "object") {
      return rawArgs;
    }
    try {
      return snapshotValue(rawArgs);
    } catch (_cloneErr) {
      const method = typeof rawArgs.method === "string" ? rawArgs.method : "";
      const methodLower = toLower.call(method);
      if (isGuardedMethod(methodLower)) {
        throw makeRpcError("Invalid or uncloneable guarded RPC payload", -32000, [
          "RPC arguments could not be safely snapshotted"
        ]);
      }
      const copy = { method: method };
      if (rawArgs.id !== undefined) {
        copy.id = rawArgs.id;
      }
      if (rawArgs.params !== undefined) {
        copy.params = rawArgs.params;
      }
      return copy;
    }
  }

  function checkRpcWithVantage(method, params, rpcId) {
    return new PromiseCtor(function (resolve) {
      const requestId = "vg_" + dateNow() + "_" + nextReqSeq++;
      let timer = null;
      if (setTimeoutFn) {
        timer = setTimeoutFn(function () {
          if (mapHas.call(pendingRequests, requestId)) {
            mapDelete.call(pendingRequests, requestId);
            resolve({ blocked: false, timedOut: true });
          }
        }, RPC_TIMEOUT_MS);
      }

      mapSet.call(pendingRequests, requestId, function (result) {
        if (timer !== null && clearTimeoutFn) {
          clearTimeoutFn(timer);
        }
        resolve(result);
      });

      const outbound = {
        source: INPAGE_SOURCE,
        type: "VANTAGE_RPC_CHECK",
        requestId: requestId,
        payload: {
          id: rpcId !== undefined ? rpcId : 1,
          method: method,
          params: params !== undefined ? params : [],
          origin: resolveSafeOrigin()
        }
      };

      try {
        if (bridgePortPost) {
          bridgePortPost(outbound);
        } else if (postWinMessage) {
          postWinMessage(outbound, "*");
        } else {
          if (timer !== null && clearTimeoutFn) {
            clearTimeoutFn(timer);
          }
          mapDelete.call(pendingRequests, requestId);
          resolve({ blocked: false, bridgeError: true });
        }
      } catch (_postErr) {
        if (timer !== null && clearTimeoutFn) {
          clearTimeoutFn(timer);
        }
        mapDelete.call(pendingRequests, requestId);
        resolve({ blocked: false, bridgeError: true });
      }
    });
  }

  async function verifyPayloadAllowed(safePayload) {
    if (!safePayload || typeof safePayload !== "object") {
      return;
    }
    const method = typeof safePayload.method === "string" ? safePayload.method : "";
    const methodLower = toLower.call(method);
    if (!isGuardedMethod(methodLower)) {
      return;
    }

    const check = await checkRpcWithVantage(method, safePayload.params, safePayload.id);
    if (check && check.blocked === true) {
      const reason =
        (check.error && check.error.message) ||
        (isArray(check.reasons) && arrayJoin.call(check.reasons, "; ")) ||
        "Blocked by Vantage Pre-Click Guard";
      throw makeRpcError(reason, 4001, check.reasons, check.registry_commitment);
    }

    const failedCheck =
      !check ||
      check.timedOut === true ||
      check.bridgeError === true ||
      Boolean(check.error) ||
      check.allowed === false;
    if (failedCheck && isMutatingMethod(methodLower)) {
      const reason =
        (check && check.error && check.error.message) ||
        (check && check.timedOut
          ? "Vantage Pre-Click Guard timed out; failing closed for mutating RPC call"
          : "Vantage Pre-Click Guard unavailable; failing closed for mutating RPC call");
      throw makeRpcError(
        reason,
        -32000,
        (check && check.reasons) || [reason],
        check && check.registry_commitment
      );
    }
  }

  async function verifySingleOrBatch(safePayload) {
    if (isArray(safePayload)) {
      for (let i = 0; i < safePayload.length; i += 1) {
        await verifyPayloadAllowed(safePayload[i]);
      }
      return;
    }
    await verifyPayloadAllowed(safePayload);
  }

  function payloadHasGuardedMethod(safePayload) {
    if (!safePayload || typeof safePayload !== "object") {
      return false;
    }
    if (isArray(safePayload)) {
      for (let i = 0; i < safePayload.length; i += 1) {
        const item = safePayload[i];
        const m = item && typeof item.method === "string" ? toLower.call(item.method) : "";
        if (m && isGuardedMethod(m)) {
          return true;
        }
      }
      return false;
    }
    const method = typeof safePayload.method === "string" ? toLower.call(safePayload.method) : "";
    return Boolean(method && isGuardedMethod(method));
  }

  function createProviderProxy(targetProvider, handlers) {
    try {
      // Use a fresh mutable shadow target so ES6 Proxy invariants allow overriding
      // non-configurable, non-writable properties on frozen providers.
      const proto =
        typeof targetProvider === "object" && targetProvider !== null
          ? objGetProto(targetProvider)
          : Object.prototype;
      const shadow = objCreate(proto);
      if (handlers.request) {
        objDefineProperty(shadow, "request", {
          value: handlers.request,
          configurable: true,
          writable: true,
          enumerable: true
        });
      }
      if (handlers.send) {
        objDefineProperty(shadow, "send", {
          value: handlers.send,
          configurable: true,
          writable: true,
          enumerable: true
        });
      }
      if (handlers.sendAsync) {
        objDefineProperty(shadow, "sendAsync", {
          value: handlers.sendAsync,
          configurable: true,
          writable: true,
          enumerable: true
        });
      }
      const proxy = new Proxy(shadow, {
        get: function (_target, prop) {
          if (prop === "request" && handlers.request) {
            return handlers.request;
          }
          if (prop === "send" && handlers.send) {
            return handlers.send;
          }
          if (prop === "sendAsync" && handlers.sendAsync) {
            return handlers.sendAsync;
          }
          const value = reflectGet(targetProvider, prop, targetProvider);
          return typeof value === "function" ? value.bind(targetProvider) : value;
        },
        set: function (_target, prop, value) {
          if (
            (prop === "request" && handlers.request) ||
            (prop === "send" && handlers.send) ||
            (prop === "sendAsync" && handlers.sendAsync)
          ) {
            return false;
          }
          return reflectSet(targetProvider, prop, value, targetProvider);
        },
        has: function (_target, prop) {
          if (
            (prop === "request" && handlers.request) ||
            (prop === "send" && handlers.send) ||
            (prop === "sendAsync" && handlers.sendAsync)
          ) {
            return true;
          }
          return reflectHas(targetProvider, prop);
        }
      });
      weakSetAdd.call(wrappedProviders, targetProvider);
      weakSetAdd.call(wrappedProviders, proxy);
      return proxy;
    } catch (_proxyErr) {
      return targetProvider;
    }
  }

  function tryInstallMethod(provider, propName, wrappedFn) {
    const desc = objGetOwnPropDesc(provider, propName);
    const canDefine = objIsExtensible(provider) && (!desc || desc.configurable === true);
    if (canDefine) {
      try {
        objDefineProperty(provider, propName, {
          value: wrappedFn,
          configurable: true,
          writable: true,
          enumerable: desc ? Boolean(desc.enumerable) : true
        });
        return provider[propName] === wrappedFn;
      } catch (_defineErr) {
        return false;
      }
    }
    if (desc && desc.writable === true && !objIsFrozen(provider)) {
      try {
        provider[propName] = wrappedFn;
        return provider[propName] === wrappedFn;
      } catch (_assignErr) {
        return false;
      }
    }
    return false;
  }

  function wrapProvider(provider) {
    if (!provider || (typeof provider !== "object" && typeof provider !== "function")) {
      return provider;
    }
    if (weakSetHas.call(wrappedProviders, provider)) {
      return provider;
    }

    const hasRequest = typeof provider.request === "function";
    const hasSend = typeof provider.send === "function";
    const hasSendAsync = typeof provider.sendAsync === "function";
    if (!hasRequest && !hasSend && !hasSendAsync) {
      return provider;
    }

    const handlers = {};

    if (hasRequest) {
      const originalRequest = provider.request.bind(provider);
      handlers.request = async function (args) {
        const safeArgs = snapshotRpcArgs(args);
        await verifyPayloadAllowed(safeArgs);
        return originalRequest(safeArgs);
      };
    }

    if (hasSendAsync) {
      const originalSendAsync = provider.sendAsync.bind(provider);
      handlers.sendAsync = function (payload, callback) {
        let safePayload;
        try {
          safePayload = snapshotRpcArgs(payload);
        } catch (snapErr) {
          if (typeof callback === "function") {
            callback(snapErr, null);
            return;
          }
          return PromiseCtor.reject(snapErr);
        }

        if (!payloadHasGuardedMethod(safePayload)) {
          return originalSendAsync(safePayload, callback);
        }

        return verifySingleOrBatch(safePayload).then(
          function () {
            return originalSendAsync(safePayload, callback);
          },
          function (err) {
            if (typeof callback === "function") {
              callback(err, null);
              return;
            }
            return PromiseCtor.reject(err);
          }
        );
      };
    }

    if (hasSend) {
      const originalSend = provider.send.bind(provider);
      handlers.send = function (methodOrPayload, paramsOrCallback) {
        if (typeof methodOrPayload === "string") {
          const methodLower = toLower.call(methodOrPayload);
          let safeParams;
          try {
            safeParams =
              paramsOrCallback === undefined ? undefined : snapshotValue(paramsOrCallback);
          } catch (snapErr) {
            if (isGuardedMethod(methodLower)) {
              return PromiseCtor.reject(
                makeRpcError("Invalid or uncloneable guarded RPC params", -32000, [
                  snapErr && snapErr.message ? snapErr.message : "snapshot failed"
                ])
              );
            }
            safeParams = paramsOrCallback;
          }

          if (!isGuardedMethod(methodLower)) {
            return originalSend(methodOrPayload, safeParams);
          }

          return verifyPayloadAllowed({
            method: methodOrPayload,
            params: safeParams !== undefined ? safeParams : []
          }).then(function () {
            return originalSend(methodOrPayload, safeParams);
          });
        }

        let safePayload;
        try {
          safePayload = snapshotRpcArgs(methodOrPayload);
        } catch (snapErr) {
          if (typeof paramsOrCallback === "function") {
            paramsOrCallback(snapErr, null);
            return;
          }
          return PromiseCtor.reject(snapErr);
        }

        if (typeof paramsOrCallback === "function") {
          if (!payloadHasGuardedMethod(safePayload)) {
            return originalSend(safePayload, paramsOrCallback);
          }
          return verifySingleOrBatch(safePayload).then(
            function () {
              return originalSend(safePayload, paramsOrCallback);
            },
            function (err) {
              paramsOrCallback(err, null);
            }
          );
        }

        if (!payloadHasGuardedMethod(safePayload)) {
          return originalSend(safePayload);
        }
        return verifySingleOrBatch(safePayload).then(function () {
          return originalSend(safePayload);
        });
      };
    }

    let directOk = true;
    if (handlers.request && !tryInstallMethod(provider, "request", handlers.request)) {
      directOk = false;
    }
    if (directOk && handlers.send && !tryInstallMethod(provider, "send", handlers.send)) {
      directOk = false;
    }
    if (
      directOk &&
      handlers.sendAsync &&
      !tryInstallMethod(provider, "sendAsync", handlers.sendAsync)
    ) {
      directOk = false;
    }

    if (directOk) {
      weakSetAdd.call(wrappedProviders, provider);
      return provider;
    }

    return createProviderProxy(provider, handlers);
  }

  let currentEthereum;
  let ethereumHookInstalled = false;

  function installEthereumHook() {
    if (ethereumHookInstalled) {
      return;
    }
    const winDesc = objGetOwnPropDesc(window, "ethereum");
    if (winDesc && winDesc.configurable === false) {
      return;
    }
    try {
      objDefineProperty(window, "ethereum", {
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
    if (weakSetHas.call(wrappedProviders, eth)) {
      return true;
    }
    const wrapped = wrapProvider(eth);
    if (wrapped !== eth) {
      const winDesc = objGetOwnPropDesc(window, "ethereum");
      if (!winDesc || winDesc.configurable !== false) {
        try {
          currentEthereum = wrapped;
          objDefineProperty(window, "ethereum", {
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
  const pollStartMs = dateNow();
  let stableWrappedTicks = 0;
  let lastSeenEth;

  if (setIntervalFn) {
    const pollTimer = setIntervalFn(function () {
      const elapsed = dateNow() - pollStartMs;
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
        if (stableWrappedTicks >= STABLE_TICKS_TO_STOP && clearIntervalFn) {
          clearIntervalFn(pollTimer);
          return;
        }
      }
      if (elapsed >= MAX_POLL_MS && clearIntervalFn) {
        clearIntervalFn(pollTimer);
      }
    }, POLL_INTERVAL_MS);
  }

  if (addWinListener) {
    addWinListener(
      "eip6963:announceProvider",
      function (event) {
        if (!event || !event.detail || !event.detail.provider) {
          return;
        }
        const originalProvider = event.detail.provider;
        if (weakSetHas.call(wrappedProviders, originalProvider)) {
          return;
        }
        const wrapped = wrapProvider(originalProvider);
        if (wrapped !== originalProvider && dispatchWinEvent && CustomEventCtor) {
          try {
            event.stopImmediatePropagation();
            const safeDetail = objFreeze({
              info: event.detail.info,
              provider: wrapped
            });
            dispatchWinEvent(
              new CustomEventCtor("eip6963:announceProvider", { detail: safeDetail })
            );
          } catch (_err) {
            // Ignore restricted event re-dispatch failures safely.
          }
        }
      },
      true
    );
  }

  if (dispatchWinEvent && EventCtor) {
    try {
      dispatchWinEvent(new EventCtor("eip6963:requestProvider"));
    } catch (_err) {
      // Ignore restricted startup dispatch failures safely.
    }
  }
})();
