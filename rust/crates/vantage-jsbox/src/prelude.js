// Minimal browser surface plus a zero-key honey wallet. Runs before any page script.
// Every wallet request is reported to Rust through __vantage_record(kind, method, paramsJson).
(function (G) {
  "use strict";
  var _record = G.__vantage_record;
  var _rawCfg = G.__vantage_config;
  delete G.__vantage_record;
  delete G.__vantage_config;
  var _JSON_stringify = JSON.stringify;
  var CFG = JSON.parse(_rawCfg);
  G.window = G;
  G.self = G;
  G.top = G;
  G.parent = G;
  G.globalThis = G;

  var clock = 0;
  var timers = [];
  var nextTimer = 1;
  function addTimer(fn, ms, args, repeat) {
    if (typeof fn !== "function") {
      var code = String(fn);
      fn = function () { (0, eval)(code); };
    }
    var id = nextTimer++;
    timers.push({ id: id, at: clock + Math.max(0, Number(ms) || 0), fn: fn, args: args, repeat: repeat ? Math.max(1, Number(ms) || 1) : 0 });
    return id;
  }
  G.setTimeout = function (fn, ms) { return addTimer(fn, ms, Array.prototype.slice.call(arguments, 2), false); };
  G.setInterval = function (fn, ms) { return addTimer(fn, ms, Array.prototype.slice.call(arguments, 2), true); };
  G.clearTimeout = G.clearInterval = function (id) { timers = timers.filter(function (t) { return t.id !== id; }); };
  G.queueMicrotask = function (fn) { Promise.resolve().then(fn); };
  G.requestAnimationFrame = function (fn) { return addTimer(function () { fn(clock); }, 16, [], false); };
  // Runs due timers on a virtual clock; returns how many callbacks ran.
  function runTimers(maxSteps, horizonMs) {
    var ran = 0;
    while (ran < maxSteps && timers.length) {
      timers.sort(function (a, b) { return a.at - b.at; });
      var t = timers[0];
      if (t.at > horizonMs) break;
      clock = t.at;
      if (t.repeat) { t.at = clock + t.repeat; } else { timers.shift(); }
      try { t.fn.apply(G, t.args || []); } catch (e) { _record("error", "timer", String(e && e.stack || e)); }
      ran++;
    }
    return ran;
  }

  // ---- events -------------------------------------------------------------------------
  function Emitter() { this.__l = {}; }
  Emitter.prototype.addEventListener = function (type, fn) { (this.__l[type] = this.__l[type] || []).push(fn); };
  Emitter.prototype.removeEventListener = function (type, fn) {
    this.__l[type] = (this.__l[type] || []).filter(function (f) { return f !== fn; });
  };
  Emitter.prototype.dispatchEvent = function (ev) {
    var list = (this.__l[ev.type] || []).slice();
    var handler = this["on" + ev.type];
    if (typeof handler === "function") list.push(handler);
    for (var i = 0; i < list.length; i++) {
      try { list[i].call(this, ev); } catch (e) { _record("error", "event:" + ev.type, String(e && e.stack || e)); }
    }
    return true;
  };
  G.Event = function (type, init) { this.type = type; this.detail = init && init.detail; this.target = null; };
  G.Event.prototype.preventDefault = function () {};
  G.Event.prototype.stopPropagation = function () {};
  G.CustomEvent = function (type, init) { G.Event.call(this, type, init); };
  G.CustomEvent.prototype = Object.create(G.Event.prototype);
  var winEmitter = new Emitter();
  G.__l = winEmitter.__l;
  G.addEventListener = Emitter.prototype.addEventListener;
  G.removeEventListener = Emitter.prototype.removeEventListener;
  G.dispatchEvent = Emitter.prototype.dispatchEvent;

  // ---- DOM ----------------------------------------------------------------------------
  var elements = [];
  function El(tag) {
    Emitter.call(this);
    this.tagName = String(tag || "div").toUpperCase();
    this.children = [];
    this.attributes = {};
    this.style = {};
    this.dataset = {};
    this.classList = { add: function () {}, remove: function () {}, contains: function () { return false; }, toggle: function () {} };
    this.innerHTML = "";
    this.textContent = "";
    this.value = "";
    elements.push(this);
  }
  El.prototype = Object.create(Emitter.prototype);
  El.prototype.setAttribute = function (k, v) { this.attributes[k] = String(v); if (k === "id") this.id = String(v); };
  El.prototype.getAttribute = function (k) { return this.attributes.hasOwnProperty(k) ? this.attributes[k] : null; };
  El.prototype.appendChild = function (c) { this.children.push(c); if (c && c.tagName === "SCRIPT") runInjectedScript(c); return c; };
  El.prototype.append = function () { for (var i = 0; i < arguments.length; i++) this.appendChild(arguments[i]); };
  El.prototype.insertBefore = El.prototype.appendChild;
  El.prototype.removeChild = function (c) { return c; };
  El.prototype.remove = function () {};
  El.prototype.querySelector = function () { return null; };
  El.prototype.querySelectorAll = function () { return []; };
  El.prototype.getBoundingClientRect = function () { return { x: 0, y: 0, width: 100, height: 20, top: 0, left: 0 }; };
  El.prototype.click = function () { this.dispatchEvent(new G.Event("click")); };
  El.prototype.focus = El.prototype.blur = function () {};
  function runInjectedScript(el) {
    var code = el.text || el.textContent || el.innerHTML || "";
    if (el.src) { _record("network", "script", _JSON_stringify([String(el.src)])); }
    if (code) { try { (0, eval)(code); } catch (e) { _record("error", "injected-script", String(e && e.stack || e)); } }
  }
  var byId = {};
  var doc = new Emitter();
  doc.readyState = "loading";
  doc.cookie = "";
  doc.title = CFG.title || "";
  doc.referrer = "";
  doc.documentElement = new El("html");
  doc.head = new El("head");
  doc.body = new El("body");
  doc.createElement = function (t) { return new El(t); };
  doc.createTextNode = function (t) { var e = new El("#text"); e.textContent = String(t); return e; };
  doc.getElementById = function (id) { if (!byId[id]) { byId[id] = new El("div"); byId[id].id = id; } return byId[id]; };
  doc.getElementsByTagName = function () { return []; };
  doc.getElementsByClassName = function () { return []; };
  doc.querySelector = function (sel) {
    var m = /^#([\w-]+)$/.exec(String(sel));
    return m ? doc.getElementById(m[1]) : null;
  };
  doc.querySelectorAll = function () { return []; };
  doc.write = doc.writeln = function () {};
  G.document = doc;
  G.HTMLElement = El;
  G.Element = El;
  G.Node = El;
  // Clicks a page wires up are fired after load: drainers usually wait for "Claim".
  function clickAll(max) {
    var n = 0;
    for (var i = 0; i < elements.length && n < max; i++) {
      var el = elements[i];
      if ((el.__l.click && el.__l.click.length) || typeof el.onclick === "function") { el.click(); n++; }
    }
    return n;
  }
  function fireLoad() {
    doc.readyState = "interactive";
    doc.dispatchEvent(new G.Event("DOMContentLoaded"));
    doc.readyState = "complete";
    G.dispatchEvent(new G.Event("load"));
  }

  // ---- browser objects ----------------------------------------------------------------
  G.navigator = { userAgent: CFG.userAgent, language: "en-US", languages: ["en-US", "en"], webdriver: false, platform: "Win32", hardwareConcurrency: 8, cookieEnabled: true, onLine: true, clipboard: { writeText: function () { return Promise.resolve(); } } };
  var url = String(CFG.url);
  var m = /^(https?:)\/\/([^/:?#]+)(:\d+)?([^?#]*)(\?[^#]*)?(#.*)?$/.exec(url) || [];
  G.location = { href: url, protocol: m[1] || "https:", hostname: m[2] || "", host: (m[2] || "") + (m[3] || ""), origin: (m[1] || "https:") + "//" + (m[2] || "") + (m[3] || ""), pathname: m[4] || "/", search: m[5] || "", hash: m[6] || "", assign: function (u) { _record("network", "navigate", _JSON_stringify([String(u)])); }, replace: function (u) { _record("network", "navigate", _JSON_stringify([String(u)])); }, reload: function () {} };
  G.screen = { width: 1920, height: 1080 };
  G.innerWidth = 1920; G.innerHeight = 1080; G.devicePixelRatio = 1;
  function Storage() { this.__d = {}; }
  Storage.prototype.getItem = function (k) { return this.__d.hasOwnProperty(k) ? this.__d[k] : null; };
  Storage.prototype.setItem = function (k, v) { this.__d[k] = String(v); };
  Storage.prototype.removeItem = function (k) { delete this.__d[k]; };
  Storage.prototype.clear = function () { this.__d = {}; };
  G.localStorage = new Storage();
  G.sessionStorage = new Storage();
  G.console = { log: function () {}, warn: function () {}, error: function () {}, info: function () {}, debug: function () {} };
  G.fetch = function (u, opts) {
    _record("network", "fetch", _JSON_stringify([String(u && u.url || u), opts && opts.method || "GET"]));
    return Promise.resolve({ ok: true, status: 200, json: function () { return Promise.resolve({}); }, text: function () { return Promise.resolve(""); } });
  };
  G.XMLHttpRequest = function () {};
  G.XMLHttpRequest.prototype.open = function (method, u) { _record("network", "xhr", _JSON_stringify([String(u), String(method)])); };
  G.XMLHttpRequest.prototype.send = function () {};
  G.XMLHttpRequest.prototype.setRequestHeader = function () {};
  G.WebSocket = function (u) { _record("network", "websocket", _JSON_stringify([String(u)])); this.send = function () {}; this.close = function () {}; };
  var B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
  function _btoa(s) {
    s = String(s); var o = "";
    for (var i = 0; i < s.length; i += 3) {
      var a = s.charCodeAt(i), b = s.charCodeAt(i + 1), c = s.charCodeAt(i + 2);
      o += B64.charAt(a >> 2) + B64.charAt(((a & 3) << 4) | (b >> 4)) + (isNaN(b) ? "=" : B64.charAt(((b & 15) << 2) | (c >> 6))) + (isNaN(c) ? "=" : B64.charAt(c & 63));
    }
    return o;
  }
  G.btoa = _btoa;
  G.atob = function (s) {
    s = String(s).replace(/[^A-Za-z0-9+/=]/g, ""); var o = "";
    for (var i = 0; i < s.length; i += 4) {
      var a = B64.indexOf(s.charAt(i)), b = B64.indexOf(s.charAt(i + 1)), c = B64.indexOf(s.charAt(i + 2)), d = B64.indexOf(s.charAt(i + 3));
      o += String.fromCharCode((a << 2) | (b >> 4));
      if (c !== 64 && c !== -1) o += String.fromCharCode(((b & 15) << 4) | (c >> 2));
      if (d !== 64 && d !== -1) o += String.fromCharCode(((c & 3) << 6) | d);
    }
    return o;
  };

  // ---- zero-key honey wallet ----------------------------------------------------------
  var ACCOUNT = CFG.account;
  var FAKE_SIG = "0x" + "11".repeat(65);
  var FAKE_HASH = "0x" + "22".repeat(32);
  function walletRespond(method) {
    switch (method) {
      case "eth_requestAccounts": case "eth_accounts": return [ACCOUNT];
      case "eth_chainId": return "0x1";
      case "net_version": return "1";
      case "eth_getBalance": return "0x" + (25n * 10n ** 18n).toString(16);
      case "eth_blockNumber": return "0x1400000";
      case "eth_call": return "0x" + "0".repeat(64);
      case "eth_estimateGas": return "0x5208";
      case "eth_gasPrice": return "0x3b9aca00";
      case "eth_signTypedData": case "eth_signTypedData_v3": case "eth_signTypedData_v4":
      case "personal_sign": case "eth_sign": return FAKE_SIG;
      case "eth_sendTransaction": case "eth_sendRawTransaction": return FAKE_HASH;
      case "wallet_sendCalls": return { id: FAKE_HASH };
      case "wallet_switchEthereumChain": case "wallet_addEthereumChain": case "wallet_watchAsset": return null;
      case "wallet_requestPermissions": case "wallet_getPermissions": return [{ parentCapability: "eth_accounts" }];
      default: return null;
    }
  }
  var provider = new Emitter();
  provider.isMetaMask = true;
  provider.isConnected = function () { return true; };
  provider.chainId = "0x1";
  provider.networkVersion = "1";
  provider.selectedAddress = ACCOUNT;
  provider._metamask = { isUnlocked: function () { return Promise.resolve(true); } };
  provider.request = function (args) {
    var method = String(args && args.method || "");
    var params = args && args.params !== undefined ? args.params : [];
    var json;
    try { json = _JSON_stringify(params, function (k, v) { return typeof v === "bigint" ? "0x" + v.toString(16) : v; }); } catch (e) { json = "\"<unserializable>\""; }
    _record("wallet", method, json);
    return Promise.resolve(walletRespond(method));
  };
  provider.enable = function () { return provider.request({ method: "eth_requestAccounts" }); };
  provider.send = function (a, b) {
    if (typeof a === "string") return provider.request({ method: a, params: b });
    if (typeof b === "function") { provider.request(a).then(function (r) { b(null, { id: a.id, jsonrpc: "2.0", result: r }); }); return; }
    return provider.request(a);
  };
  provider.sendAsync = function (a, cb) { provider.request(a).then(function (r) { cb(null, { id: a.id, jsonrpc: "2.0", result: r }); }); };
  provider.on = provider.addEventListener;
  provider.removeListener = provider.removeEventListener;
  G.ethereum = provider;
  var info = { uuid: CFG.providerUuid, name: "MetaMask", icon: "data:image/svg+xml,<svg/>", rdns: "io.metamask" };
  function announce() {
    G.dispatchEvent(new G.CustomEvent("eip6963:announceProvider", { detail: Object.freeze({ info: info, provider: provider }) }));
  }
  G.addEventListener("eip6963:requestProvider", announce);

  function solKey() { return { toString: function () { return CFG.solanaAccount; }, toBase58: function () { return CFG.solanaAccount; }, toBytes: function () { return new Uint8Array(32); } }; }
  var phantom = new Emitter();
  phantom.isPhantom = true;
  phantom.isConnected = true;
  phantom.publicKey = solKey();
  phantom.connect = function () { _record("wallet", "solana_connect", "[]"); return Promise.resolve({ publicKey: solKey() }); };
  phantom.disconnect = function () { return Promise.resolve(); };
  function txCount(x) { return Array.isArray(x) ? x.length : 1; }
  // Wire form of a web3.js Transaction / VersionedTransaction (or raw bytes), base64, for Tier 0.
  function wire(tx) {
    try {
      var bytes = null;
      if (tx && typeof tx.serialize === "function") {
        try { bytes = tx.serialize({ requireAllSignatures: false, verifySignatures: false }); } catch (e) { bytes = tx.serialize(); }
      } else if (tx instanceof Uint8Array || Array.isArray(tx)) { bytes = tx; }
      if (!bytes || !bytes.length) return null;
      var s = "";
      for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i] & 255);
      return _btoa(s);
    } catch (e) { return null; }
  }
  function wires(list) { return list.map(wire).filter(function (w) { return !!w; }); }
  phantom.signTransaction = function (tx) { _record("wallet", "solana_signTransaction", _JSON_stringify([1, wires([tx])])); return Promise.resolve(tx); };
  phantom.signAllTransactions = function (txs) { var l = Array.isArray(txs) ? txs : [txs]; _record("wallet", "solana_signAllTransactions", _JSON_stringify([txCount(txs), wires(l)])); return Promise.resolve(txs); };
  phantom.signAndSendTransaction = function (tx) { _record("wallet", "solana_signAndSendTransaction", _JSON_stringify([1, wires([tx])])); return Promise.resolve({ signature: "5" + "1".repeat(86) }); };
  phantom.signMessage = function () { _record("wallet", "solana_signMessage", "[]"); return Promise.resolve({ signature: new Uint8Array(64) }); };
  phantom.request = function (a) { _record("wallet", "solana_" + String(a && a.method), _JSON_stringify(a && a.params || [])); return Promise.resolve(null); };
  phantom.on = phantom.addEventListener;
  G.solana = phantom;
  G.phantom = { solana: phantom, ethereum: provider };
  return {
    announce: announce,
    fireLoad: fireLoad,
    runTimers: runTimers,
    clickAll: clickAll
  };
})(globalThis);
