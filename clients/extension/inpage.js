(function () {
  "use strict";

  const INPAGE_SOURCE = "vantage-guard-inpage";
  const CONTENT_SOURCE = "vantage-guard-content";
  const RPC_TIMEOUT_MS = 10500;
  const MAX_SOLANA_TX_BYTES = 16384;
  const BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

  // Cache pristine built-ins at document_start before page scripts can mutate prototypes.
  const setHas = Set.prototype.has;
  const setAdd = Set.prototype.add;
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
  const arraySlice = Array.prototype.slice;
  const stringFromCharCode = String.fromCharCode;
  const objDefineProperty = Object.defineProperty;
  const objGetOwnPropDesc = Object.getOwnPropertyDescriptor;
  const objIsExtensible = Object.isExtensible;
  const objIsFrozen = Object.isFrozen;
  const objCreate = Object.create;
  const objGetProto = Object.getPrototypeOf;
  const objFreeze = Object.freeze;
  const objKeys = Object.keys;
  const hasOwnProp = Object.prototype.hasOwnProperty;
  const reflectGet = Reflect.get;
  const reflectSet = Reflect.set;
  const reflectHas = Reflect.has;
  const reflectApply = Reflect.apply;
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
    "wallet_watchasset",
    "wallet_requestpermissions",
    "solana_signtransaction",
    "solana_signalltransactions",
    "solana_signandsendtransaction",
    "solana_signmessage"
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
    "wallet_watchasset",
    "wallet_requestpermissions",
    "solana_signtransaction",
    "solana_signalltransactions",
    "solana_signandsendtransaction",
    "solana_signmessage"
  ]);

  const SOLANA_METHOD_MAP = {
    signTransaction: "solana_signTransaction",
    signAllTransactions: "solana_signAllTransactions",
    signAndSendTransaction: "solana_signAndSendTransaction",
    signMessage: "solana_signMessage"
  };

  const EVM_GLOBAL_NAMES = ["ethereum", "rabby", "okxwallet", "coinbaseWalletExtension"];
  const SOLANA_GLOBAL_NAMES = ["solana", "solflare"];

  const wrappedProviders = new WeakSet();
  const wrappedSolanaProviders = new WeakSet();
  const hookedGlobals = new Set();
  const hookedPhantomSubProps = new WeakSet();
  const globalShadowValues = objCreate(null);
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
        if (typeof msg.bridgeSecret !== "string" || msg.bridgeSecret !== fallbackSecret) {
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

  function makeRpcError(message, code, detailOrReasons, registryCommitment) {
    const err = new ErrorCtor(message);
    err.code = code;
    const isDetailObj =
      detailOrReasons && typeof detailOrReasons === "object" && !isArray(detailOrReasons);
    const reasons = isDetailObj
      ? isArray(detailOrReasons.reasons)
        ? detailOrReasons.reasons
        : [message]
      : isArray(detailOrReasons)
        ? detailOrReasons
        : [message];
    const resolvedCommitment =
      registryCommitment !== undefined
        ? registryCommitment
        : isDetailObj
          ? detailOrReasons.registry_commitment
          : null;
    err.data = {
      source: "vantage-guard",
      vantageBlocked: true,
      reason: message,
      reasons: reasons,
      verdict: isDetailObj && detailOrReasons.verdict ? detailOrReasons.verdict : "BLOCKED",
      state_diff: isDetailObj && detailOrReasons.state_diff !== undefined ? detailOrReasons.state_diff : null,
      intent_mismatch:
        isDetailObj && detailOrReasons.intent_mismatch !== undefined
          ? detailOrReasons.intent_mismatch
          : null,
      tier_executed:
        isDetailObj && detailOrReasons.tier_executed !== undefined
          ? detailOrReasons.tier_executed
          : null,
      domainless_firewall:
        isDetailObj && detailOrReasons.domainless_firewall !== undefined
          ? detailOrReasons.domainless_firewall
          : null,
      simulation:
        isDetailObj && detailOrReasons.simulation !== undefined ? detailOrReasons.simulation : null,
      registry_commitment: resolvedCommitment || null
    };
    return err;
  }

  function bytesToBase64(bytes) {
    if (!bytes || typeof bytes.length !== "number") {
      return null;
    }
    const len = bytes.length;
    if (len === 0) {
      return "";
    }
    if (len > MAX_SOLANA_TX_BYTES) {
      return null;
    }
    const chunks = [];
    for (let i = 0; i < len; i += 3) {
      const b0 = bytes[i] & 0xff;
      const hasB1 = i + 1 < len;
      const hasB2 = i + 2 < len;
      const b1 = hasB1 ? bytes[i + 1] & 0xff : 0;
      const b2 = hasB2 ? bytes[i + 2] & 0xff : 0;
      const triplet = (b0 << 16) | (b1 << 8) | b2;
      chunks.push(
        BASE64_ALPHABET[(triplet >> 18) & 0x3f] +
          BASE64_ALPHABET[(triplet >> 12) & 0x3f] +
          (hasB1 ? BASE64_ALPHABET[(triplet >> 6) & 0x3f] : "=") +
          (hasB2 ? BASE64_ALPHABET[triplet & 0x3f] : "=")
      );
    }
    return arrayJoin.call(chunks, "");
  }

  function extractBase58Key(val) {
    if (!val) {
      return null;
    }
    if (typeof val === "string") {
      return val;
    }
    try {
      if (typeof val.toBase58 === "function") {
        const b58 = val.toBase58();
        if (typeof b58 === "string" && b58) {
          return b58;
        }
      }
    } catch (_err) {
      // Ignore toBase58 failure
    }
    return null;
  }

  function trySerializeSolanaTxBytes(txObj) {
    if (!txObj || typeof txObj !== "object" || typeof txObj.serialize !== "function") {
      return null;
    }
    let raw = null;
    try {
      raw = txObj.serialize({ requireAllSignatures: false, verifySignatures: false });
    } catch (_optErr) {
      try {
        raw = txObj.serialize();
      } catch (_plainErr) {
        return null;
      }
    }
    if (typeof Uint8Array === "function" && raw instanceof Uint8Array) {
      return raw;
    }
    if (raw && typeof raw.length === "number" && raw.length >= 0 && raw.length <= MAX_SOLANA_TX_BYTES) {
      try {
        if (typeof Uint8Array === "function") {
          return new Uint8Array(raw);
        }
        return raw;
      } catch (_wrapErr) {
        return null;
      }
    }
    return null;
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

  // Wallets sign messages as bytes. The gateway looks for phishing wording, so it needs the words too.
  function readableText(bytes) {
    let text = "";
    const length = bytes.length > 4096 ? 4096 : bytes.length;
    for (let i = 0; i < length; i += 1) {
      const code = bytes[i];
      if ((code < 32 && code !== 9 && code !== 10 && code !== 13) || code === 127) {
        return "";
      }
      text += stringFromCharCode(code);
    }
    return text;
  }

  function summarizeSolanaArg(arg, depth) {
    if (arg === null || arg === undefined) {
      return null;
    }
    if (typeof arg === "string" || typeof arg === "number" || typeof arg === "boolean") {
      return arg;
    }
    if (typeof Uint8Array === "function" && arg instanceof Uint8Array) {
      const b64 = bytesToBase64(arg);
      const out = {
        type: "Uint8Array",
        byteLength: arg.byteLength
      };
      if (b64 !== null) {
        out.serialized_tx_b64 = b64;
      }
      const text = readableText(arg);
      if (text) {
        out.text = text;
      }
      return out;
    }
    if (depth > 2) {
      return "[Object]";
    }
    if (isArray(arg)) {
      const out = [];
      const maxLen = arg.length > 8 ? 8 : arg.length;
      for (let i = 0; i < maxLen; i += 1) {
        out.push(summarizeSolanaArg(arg[i], depth + 1));
      }
      return out;
    }
    if (typeof arg === "object") {
      const serializedBytes = trySerializeSolanaTxBytes(arg);
      if (serializedBytes !== null) {
        const b64 = bytesToBase64(serializedBytes);
        const isVersioned = arg.version !== undefined && arg.version !== null;
        const summary = {
          type: isVersioned ? "VersionedTransaction" : "Transaction",
          byteLength: serializedBytes.byteLength !== undefined ? serializedBytes.byteLength : serializedBytes.length
        };
        if (b64 !== null) {
          summary.serialized_tx_b64 = b64;
        }
        if (isVersioned) {
          summary.version = arg.version;
        }
        const feePayer = extractBase58Key(arg.feePayer);
        if (feePayer) {
          summary.feePayer = feePayer;
        }
        if (typeof arg.recentBlockhash === "string" && arg.recentBlockhash) {
          summary.recentBlockhash = arg.recentBlockhash;
        } else if (
          arg.message &&
          typeof arg.message === "object" &&
          typeof arg.message.recentBlockhash === "string"
        ) {
          summary.recentBlockhash = arg.message.recentBlockhash;
        }
        if (isArray(arg.instructions)) {
          summary.instructionCount = arg.instructions.length;
        } else if (
          arg.message &&
          typeof arg.message === "object" &&
          isArray(arg.message.compiledInstructions)
        ) {
          summary.instructionCount = arg.message.compiledInstructions.length;
        }
        return summary;
      }
      try {
        return jsonParse(jsonStringify(arg));
      } catch (_err) {
        return { type: "SolanaObject" };
      }
    }
    return String(typeof arg);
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
          if (fallbackSecret) {
            outbound.bridgeSecret = fallbackSecret;
          }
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
      throw makeRpcError(reason, -32000, check, check.registry_commitment);
    }

    if (check && check.failOpen === true && check.allowed === true && check.blocked === false) {
      return;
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
        check || [reason],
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

  function createProviderProxy(targetProvider, handlers, trackingSet) {
    try {
      // Use a fresh mutable shadow target so ES6 Proxy invariants allow overriding
      // non-configurable, non-writable properties on frozen providers.
      const proto =
        typeof targetProvider === "object" && targetProvider !== null
          ? objGetProto(targetProvider)
          : Object.prototype;
      const shadow = objCreate(proto);
      const handlerKeys = objKeys(handlers);
      for (let i = 0; i < handlerKeys.length; i += 1) {
        const key = handlerKeys[i];
        if (handlers[key]) {
          objDefineProperty(shadow, key, {
            value: handlers[key],
            configurable: true,
            writable: true,
            enumerable: true
          });
        }
      }
      const proxy = new Proxy(shadow, {
        get: function (_target, prop) {
          if (typeof prop === "string" && hasOwnProp.call(handlers, prop) && handlers[prop]) {
            return handlers[prop];
          }
          const value = reflectGet(targetProvider, prop, targetProvider);
          return typeof value === "function" ? value.bind(targetProvider) : value;
        },
        set: function (_target, prop, value) {
          if (typeof prop === "string" && hasOwnProp.call(handlers, prop) && handlers[prop]) {
            return false;
          }
          return reflectSet(targetProvider, prop, value, targetProvider);
        },
        has: function (_target, prop) {
          if (typeof prop === "string" && hasOwnProp.call(handlers, prop) && handlers[prop]) {
            return true;
          }
          return reflectHas(targetProvider, prop);
        }
      });
      weakSetAdd.call(trackingSet, targetProvider);
      weakSetAdd.call(trackingSet, proxy);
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

  function installHandlers(provider, handlers, trackingSet) {
    let directOk = true;
    const handlerKeys = objKeys(handlers);
    for (let i = 0; i < handlerKeys.length; i += 1) {
      const key = handlerKeys[i];
      if (handlers[key] && !tryInstallMethod(provider, key, handlers[key])) {
        directOk = false;
        break;
      }
    }
    if (directOk) {
      weakSetAdd.call(trackingSet, provider);
      return provider;
    }
    return createProviderProxy(provider, handlers, trackingSet);
  }

  function wrapProviderList(list, parentProvider) {
    if (!isArray(list)) {
      return;
    }
    for (let i = 0; i < list.length; i += 1) {
      const sub = list[i];
      if (!sub || sub === parentProvider || (typeof sub !== "object" && typeof sub !== "function")) {
        continue;
      }
      if (weakSetHas.call(wrappedProviders, sub)) {
        continue;
      }
      const wrappedSub = wrapProvider(sub);
      if (wrappedSub !== sub && !objIsFrozen(list)) {
        try {
          list[i] = wrappedSub;
        } catch (_arrErr) {
          // Ignore non-writable provider array slot
        }
      }
    }
  }

  function wrapProvider(provider) {
    if (!provider || (typeof provider !== "object" && typeof provider !== "function")) {
      return provider;
    }
    if (weakSetHas.call(wrappedProviders, provider)) {
      try {
        if (isArray(provider.providers)) {
          wrapProviderList(provider.providers, provider);
        }
      } catch (_err) {
        // Ignore getter errors
      }
      return provider;
    }

    const hasRequest = typeof provider.request === "function";
    const hasSend = typeof provider.send === "function";
    const hasSendAsync = typeof provider.sendAsync === "function";
    if (!hasRequest && !hasSend && !hasSendAsync) {
      try {
        if (isArray(provider.providers)) {
          wrapProviderList(provider.providers, provider);
        }
      } catch (_err) {
        // Ignore getter errors
      }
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

    const resultProvider = installHandlers(provider, handlers, wrappedProviders);

    try {
      if (isArray(provider.providers)) {
        wrapProviderList(provider.providers, provider);
      }
    } catch (_err) {
      // Ignore getter errors
    }

    return resultProvider;
  }

  function wrapSolanaProvider(provider) {
    if (!provider || (typeof provider !== "object" && typeof provider !== "function")) {
      return provider;
    }
    if (weakSetHas.call(wrappedSolanaProviders, provider)) {
      return provider;
    }

    const handlers = {};
    let hasSolanaMethod = false;
    const solMethodKeys = objKeys(SOLANA_METHOD_MAP);
    for (let i = 0; i < solMethodKeys.length; i += 1) {
      const propName = solMethodKeys[i];
      if (typeof provider[propName] === "function") {
        hasSolanaMethod = true;
        const originalFn = provider[propName].bind(provider);
        const rpcName = SOLANA_METHOD_MAP[propName];
        handlers[propName] = async function () {
          const rawArgs = arraySlice.call(arguments);
          let payloadParams;
          if (propName === "signAllTransactions" && isArray(rawArgs[0])) {
            const summarizedList = summarizeSolanaArg(rawArgs[0], 0);
            const txB64List = [];
            if (isArray(summarizedList)) {
              for (let j = 0; j < summarizedList.length; j += 1) {
                const entry = summarizedList[j];
                if (entry && typeof entry === "object" && typeof entry.serialized_tx_b64 === "string") {
                  txB64List.push(entry.serialized_tx_b64);
                } else if (typeof entry === "string" && entry.length > 0) {
                  txB64List.push(entry);
                }
              }
            }
            const batchObj = {
              transactions: summarizedList,
              transactions_b64: txB64List
            };
            payloadParams = [batchObj];
            if (rawArgs.length > 1) {
              for (let k = 1; k < rawArgs.length; k += 1) {
                payloadParams.push(summarizeSolanaArg(rawArgs[k], 0));
              }
            }
          } else {
            const safeParams = summarizeSolanaArg(rawArgs, 0);
            payloadParams = isArray(safeParams) ? safeParams : [safeParams];
            if (
              (propName === "signTransaction" || propName === "signAndSendTransaction") &&
              payloadParams[0] &&
              typeof payloadParams[0] === "object" &&
              typeof payloadParams[0].serialized_tx_b64 === "string"
            ) {
              payloadParams[0].transactions_b64 = [payloadParams[0].serialized_tx_b64];
            }
          }
          await verifyPayloadAllowed({
            method: rpcName,
            params: payloadParams
          });
          return reflectApply(originalFn, provider, rawArgs);
        };
      }
    }

    if (!hasSolanaMethod) {
      return provider;
    }

    if (typeof provider.request === "function" && !weakSetHas.call(wrappedProviders, provider)) {
      const originalRequest = provider.request.bind(provider);
      handlers.request = async function (args) {
        const safeArgs = snapshotRpcArgs(args);
        await verifyPayloadAllowed(safeArgs);
        return originalRequest(safeArgs);
      };
    }

    return installHandlers(provider, handlers, wrappedSolanaProviders);
  }

  function installGlobalProviderHook(propName, wrapperFn) {
    if (setHas.call(hookedGlobals, propName)) {
      return;
    }
    const winDesc = objGetOwnPropDesc(window, propName);
    if (winDesc && winDesc.configurable === false) {
      return;
    }
    try {
      objDefineProperty(window, propName, {
        configurable: true,
        enumerable: true,
        get: function () {
          return globalShadowValues[propName];
        },
        set: function (val) {
          globalShadowValues[propName] = wrapperFn(val);
        }
      });
      setAdd.call(hookedGlobals, propName);
    } catch (_err) {
      // Host page locked property; rely on polling fallback.
    }
  }

  function ensureGlobalProviderWrapped(propName, wrapperFn, trackingSet) {
    let prov;
    try {
      prov = window[propName];
    } catch (_err) {
      return false;
    }
    if (!prov) {
      if (!setHas.call(hookedGlobals, propName)) {
        installGlobalProviderHook(propName, wrapperFn);
      }
      return false;
    }
    if (weakSetHas.call(trackingSet, prov)) {
      if (wrapperFn === wrapProvider) {
        try {
          if (isArray(prov.providers)) {
            wrapProviderList(prov.providers, prov);
          }
        } catch (_err) {
          // Ignore getter errors
        }
      }
      return true;
    }
    const wrapped = wrapperFn(prov);
    if (wrapped !== prov) {
      const winDesc = objGetOwnPropDesc(window, propName);
      if (!winDesc || winDesc.configurable !== false) {
        try {
          globalShadowValues[propName] = wrapped;
          objDefineProperty(window, propName, {
            configurable: true,
            enumerable: true,
            get: function () {
              return globalShadowValues[propName];
            },
            set: function (val) {
              globalShadowValues[propName] = wrapperFn(val);
            }
          });
          setAdd.call(hookedGlobals, propName);
          return true;
        } catch (_defineErr) {
          return false;
        }
      }
      return false;
    }
    return true;
  }

  function ensurePhantomSubPropWrapped(phantomObj, subKey, wrapperFn, trackingSet) {
    let val;
    try {
      val = phantomObj[subKey];
    } catch (_err) {
      return;
    }
    if (!val || weakSetHas.call(trackingSet, val)) {
      return;
    }
    const wrapped = wrapperFn(val);
    if (wrapped !== val && !objIsFrozen(phantomObj)) {
      const desc = objGetOwnPropDesc(phantomObj, subKey);
      if (!desc || desc.configurable !== false) {
        try {
          objDefineProperty(phantomObj, subKey, {
            value: wrapped,
            configurable: true,
            writable: true,
            enumerable: desc ? Boolean(desc.enumerable) : true
          });
        } catch (_err) {
          // Ignore non-writable phantom sub-property
        }
      }
    }
  }

  function wrapPhantomNamespace(phantomObj) {
    if (!phantomObj || typeof phantomObj !== "object") {
      return phantomObj;
    }
    ensurePhantomSubPropWrapped(phantomObj, "ethereum", wrapProvider, wrappedProviders);
    ensurePhantomSubPropWrapped(phantomObj, "solana", wrapSolanaProvider, wrappedSolanaProviders);
    if (!weakSetHas.call(hookedPhantomSubProps, phantomObj) && objIsExtensible(phantomObj)) {
      weakSetAdd.call(hookedPhantomSubProps, phantomObj);
      try {
        if (!phantomObj.ethereum) {
          let ethVal;
          const desc = objGetOwnPropDesc(phantomObj, "ethereum");
          if (!desc || desc.configurable !== false) {
            objDefineProperty(phantomObj, "ethereum", {
              configurable: true,
              enumerable: true,
              get: function () {
                return ethVal;
              },
              set: function (v) {
                ethVal = wrapProvider(v);
              }
            });
          }
        }
      } catch (_err) {
        // Ignore
      }
      try {
        if (!phantomObj.solana) {
          let solVal;
          const desc = objGetOwnPropDesc(phantomObj, "solana");
          if (!desc || desc.configurable !== false) {
            objDefineProperty(phantomObj, "solana", {
              configurable: true,
              enumerable: true,
              get: function () {
                return solVal;
              },
              set: function (v) {
                solVal = wrapSolanaProvider(v);
              }
            });
          }
        }
      } catch (_err) {
        // Ignore
      }
    }
    return phantomObj;
  }

  function ensurePhantomWrapped() {
    let ph;
    try {
      ph = window.phantom;
    } catch (_err) {
      return false;
    }
    if (!ph) {
      installGlobalProviderHook("phantom", wrapPhantomNamespace);
      return false;
    }
    wrapPhantomNamespace(ph);
    return true;
  }

  function ensureAllProvidersWrapped() {
    const ethWrapped = ensureGlobalProviderWrapped("ethereum", wrapProvider, wrappedProviders);
    for (let i = 1; i < EVM_GLOBAL_NAMES.length; i += 1) {
      ensureGlobalProviderWrapped(EVM_GLOBAL_NAMES[i], wrapProvider, wrappedProviders);
    }
    for (let i = 0; i < SOLANA_GLOBAL_NAMES.length; i += 1) {
      ensureGlobalProviderWrapped(SOLANA_GLOBAL_NAMES[i], wrapSolanaProvider, wrappedSolanaProviders);
    }
    ensurePhantomWrapped();
    return ethWrapped;
  }

  ensureAllProvidersWrapped();

  const POLL_INTERVAL_MS = 50;
  const MAX_POLL_MS = 10000;
  const STABLE_TICKS_TO_STOP = 20;
  const pollStartMs = dateNow();
  let stableWrappedTicks = 0;
  let lastSeenEth;

  if (setIntervalFn) {
    const pollTimer = setIntervalFn(function () {
      const elapsed = dateNow() - pollStartMs;
      const wrappedOk = ensureAllProvidersWrapped();
      let currentEth;
      try {
        currentEth = window.ethereum;
      } catch (_err) {
        currentEth = undefined;
      }
      if (currentEth) {
        if (wrappedOk && currentEth === lastSeenEth) {
          stableWrappedTicks += 1;
        } else {
          stableWrappedTicks = wrappedOk ? 1 : 0;
          lastSeenEth = currentEth;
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

  // ---- Wallet Standard ----------------------------------------------------------------------------
  // Most Solana dApps never touch window.solana: they receive wallets through these two window events
  // and call wallet.features["solana:signTransaction"]. Each wallet is wrapped on its way to the dApp.

  const STANDARD_SIGN_FEATURES = {
    "solana:signTransaction": { fn: "signTransaction", one: "solana_signTransaction", key: "transaction" },
    "solana:signAndSendTransaction": { fn: "signAndSendTransaction", one: "solana_signAndSendTransaction", key: "transaction" },
    "solana:signAndSendAllTransactions": { fn: "signAndSendAllTransactions", one: "solana_signAllTransactions", key: "transaction" },
    "solana:signMessage": { fn: "signMessage", one: "solana_signMessage", key: "message" }
  };
  const standardWallets = new WeakMap();
  const weakMapGet = WeakMap.prototype.get;
  const weakMapSet = WeakMap.prototype.set;
  const relayedEvents = new WeakSet();

  function copyBytes(value) {
    return typeof Uint8Array === "function" && value instanceof Uint8Array ? new Uint8Array(value) : value;
  }

  function copyStandardInput(input, key) {
    if (!input || typeof input !== "object" || isArray(input)) {
      return input;
    }
    const copy = {};
    const names = objKeys(input);
    for (let i = 0; i < names.length; i += 1) {
      copy[names[i]] = input[names[i]];
    }
    copy[key] = copyBytes(input[key]);
    return copy;
  }

  function wrapStandardFeature(feature, spec) {
    const original = feature && feature[spec.fn];
    if (typeof original !== "function") {
      return feature;
    }
    const wrapped = {};
    const names = objKeys(feature);
    for (let i = 0; i < names.length; i += 1) {
      wrapped[names[i]] = feature[names[i]];
    }
    wrapped[spec.fn] = async function () {
      const rawArgs = arraySlice.call(arguments);
      const safeArgs = [];
      const summaries = [];
      const payloads = [];
      for (let i = 0; i < rawArgs.length; i += 1) {
        const arg = rawArgs[i];
        if (isArray(arg)) {
          // signAndSendAllTransactions(inputs, options)
          const list = [];
          for (let j = 0; j < arg.length; j += 1) {
            list[j] = copyStandardInput(arg[j], spec.key);
            payloads[payloads.length] = list[j][spec.key];
          }
          safeArgs[i] = list;
        } else {
          safeArgs[i] = copyStandardInput(arg, spec.key);
          if (arg && typeof arg === "object" && arg[spec.key] !== undefined) {
            payloads[payloads.length] = safeArgs[i][spec.key];
          }
        }
      }
      const b64 = [];
      for (let i = 0; i < payloads.length; i += 1) {
        const summary = summarizeSolanaArg(payloads[i], 0);
        summaries[i] = summary;
        if (summary && typeof summary.serialized_tx_b64 === "string") {
          b64[b64.length] = summary.serialized_tx_b64;
        }
      }
      const isBatch = spec.key === "transaction" && summaries.length > 1;
      const first = summaries[0] && typeof summaries[0] === "object" ? summaries[0] : {};
      if (spec.key === "transaction" && !isBatch) {
        first.transactions_b64 = b64;
      }
      await verifyPayloadAllowed({
        method: isBatch ? "solana_signAllTransactions" : spec.one,
        params: [isBatch ? { transactions: summaries, transactions_b64: b64 } : first]
      });
      return reflectApply(original, feature, safeArgs);
    };
    return wrapped;
  }

  function wrapStandardWallet(wallet) {
    if (!wallet || typeof wallet !== "object") {
      return wallet;
    }
    const known = weakMapGet.call(standardWallets, wallet);
    if (known) {
      return known;
    }
    let seenFeatures = null;
    let wrappedFeatures = null;
    const proxy = new Proxy(objCreate(objGetProto(wallet)), {
      get: function (_target, prop) {
        const value = reflectGet(wallet, prop, wallet);
        if (prop !== "features" || !value || typeof value !== "object") {
          return typeof value === "function" ? value.bind(wallet) : value;
        }
        if (value !== seenFeatures) {
          const next = {};
          const names = objKeys(value);
          for (let i = 0; i < names.length; i += 1) {
            const name = names[i];
            next[name] = hasOwnProp.call(STANDARD_SIGN_FEATURES, name)
              ? wrapStandardFeature(value[name], STANDARD_SIGN_FEATURES[name])
              : value[name];
          }
          seenFeatures = value;
          wrappedFeatures = next;
        }
        return wrappedFeatures;
      },
      has: function (_target, prop) {
        return reflectHas(wallet, prop);
      },
      set: function (_target, prop, value) {
        return reflectSet(wallet, prop, value, wallet);
      }
    });
    weakMapSet.call(standardWallets, wallet, proxy);
    weakMapSet.call(standardWallets, proxy, proxy);
    return proxy;
  }

  function wrapRegisterApi(api) {
    const register = api && api.register;
    if (typeof register !== "function") {
      return api;
    }
    return objFreeze({
      register: function () {
        const wallets = [];
        for (let i = 0; i < arguments.length; i += 1) {
          wallets[i] = wrapStandardWallet(arguments[i]);
        }
        return reflectApply(register, api, wallets);
      }
    });
  }

  function relayStandardEvent(type, wrapDetail) {
    addWinListener(
      type,
      function (event) {
        if (!event || !event.detail || weakSetHas.call(relayedEvents, event)) {
          return;
        }
        const relayed = new CustomEventCtor(type, { detail: wrapDetail(event.detail) });
        weakSetAdd.call(relayedEvents, relayed);
        event.stopImmediatePropagation();
        dispatchWinEvent(relayed);
      },
      true
    );
  }

  if (addWinListener && dispatchWinEvent && CustomEventCtor) {
    // A wallet announces itself with a callback that receives the dApp's register().
    relayStandardEvent("wallet-standard:register-wallet", function (callback) {
      if (typeof callback !== "function") {
        return callback;
      }
      return function (api) {
        return callback(wrapRegisterApi(api));
      };
    });
    // A dApp that loads later announces register() itself.
    relayStandardEvent("wallet-standard:app-ready", wrapRegisterApi);
  }

  if (dispatchWinEvent && EventCtor) {
    try {
      dispatchWinEvent(new EventCtor("eip6963:requestProvider"));
    } catch (_err) {
      // Ignore restricted startup dispatch failures safely.
    }
  }
})();
