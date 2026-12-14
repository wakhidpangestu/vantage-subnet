/**
 * Vantage integrator quickstart (JavaScript, zero dependencies, Node.js >= 18 or any browser).
 *
 * 1. Pre-click origin check: GET /v1/check?url=...&region=... (geo-cloaked drainers and
 *    non-cloaked brand phishing, status_class "phishing_risk").
 * 2. EIP-1193 firewall: wrapProvider(window.ethereum, client) sends every signing request to
 *    POST /v1/rpc first and rejects blocked ones with { code: -32000 } before the wallet popup.
 * 3. On-chain check: isDomainFlagged(bytes32) on VantageThreatRegistry (Subtensor EVM chain 945)
 *    through a plain eth_call, so the verdict can be verified without trusting the gateway.
 *
 *   node examples/integrator_quickstart.mjs https://metamask-airdrop.example/claim
 *   VANTAGE_GATEWAY_URL=https://your-gateway node examples/integrator_quickstart.mjs <url> --chain
 *
 * Pinned by web/tests/integrator-quickstart.test.mjs (Keccak and calldata against the
 * repository's Merkle registry mirror). Verdicts are advisory risk signals.
 */

export const CHAIN_945_RPC = "https://test.chain.opentensor.ai";
export const REGISTRY_ADDRESS = "0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F";
export const SIGNING_METHODS = new Set([
  "eth_sendTransaction",
  "eth_signTransaction",
  "eth_sign",
  "personal_sign",
  "eth_signTypedData",
  "eth_signTypedData_v3",
  "eth_signTypedData_v4",
  "wallet_sendCalls",
  "signTransaction",
  "signAllTransactions",
  "signAndSendTransaction",
  "signMessage",
]);

// ------------------------------------------------------------------ keccak-256 (Ethereum)
const RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const ROTC = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
const PILN = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];
const M64 = 0xffffffffffffffffn;
const rotl = (x, n) => ((x << BigInt(n)) | (x >> BigInt(64 - n))) & M64;

function keccakF(s) {
  const bc = new BigUint64Array(5);
  for (let r = 0; r < 24; r += 1) {
    for (let x = 0; x < 5; x += 1) bc[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
    for (let x = 0; x < 5; x += 1) {
      const t = bc[(x + 4) % 5] ^ rotl(bc[(x + 1) % 5], 1);
      for (let y = 0; y < 25; y += 5) s[y + x] ^= t;
    }
    let t = s[1];
    for (let i = 0; i < 24; i += 1) {
      const j = PILN[i];
      const tmp = s[j];
      s[j] = rotl(t, ROTC[i]);
      t = tmp;
    }
    for (let y = 0; y < 25; y += 5) {
      for (let x = 0; x < 5; x += 1) bc[x] = s[y + x];
      for (let x = 0; x < 5; x += 1) s[y + x] ^= ~bc[(x + 1) % 5] & bc[(x + 2) % 5];
    }
    s[0] ^= RC[r];
  }
}

/** @param {Uint8Array | string} input @returns {string} 0x-prefixed hex */
export function keccak256(input) {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const rate = 136;
  const len = Math.ceil((bytes.length + 1) / rate) * rate;
  const p = new Uint8Array(len);
  p.set(bytes);
  p[bytes.length] ^= 0x01;
  p[len - 1] ^= 0x80;
  const s = new BigUint64Array(25);
  for (let off = 0; off < len; off += rate) {
    for (let i = 0; i < 17; i += 1) {
      let lane = 0n;
      for (let b = 0; b < 8; b += 1) lane |= BigInt(p[off + i * 8 + b]) << BigInt(b * 8);
      s[i] ^= lane;
    }
    keccakF(s);
  }
  let hex = "0x";
  for (let i = 0; i < 4; i += 1) {
    for (let b = 0; b < 8; b += 1) hex += Number((s[i] >> BigInt(b * 8)) & 0xffn).toString(16).padStart(2, "0");
  }
  return hex;
}

// ------------------------------------------------------------------ registry ABI
export const IS_DOMAIN_FLAGGED_SELECTOR = keccak256("isDomainFlagged(bytes32)").slice(0, 10);

/** Host of a URL or bare domain, lowercased IDNA ASCII without trailing dot (contract input). */
export function normalizeDomain(domainOrUrl) {
  const text = String(domainOrUrl).trim();
  const host = text.includes("://") ? new URL(text).hostname : new URL(`http://${text}`).hostname;
  const clean = host.replace(/\.$/, "").toLowerCase();
  if (!clean) throw new Error("empty domain");
  return clean;
}

export const domainHash = (domainOrUrl) => keccak256(normalizeDomain(domainOrUrl));

export function encodeIsDomainFlagged(hash) {
  const body = String(hash).replace(/^0x/i, "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(body)) throw new Error("domain hash must be 32 bytes");
  return `${IS_DOMAIN_FLAGGED_SELECTOR}${body}`;
}

export function decodeIsDomainFlagged(resultHex) {
  const body = String(resultHex).replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]{256}$/.test(body)) throw new Error("expected 4 ABI words");
  const word = (i) => BigInt(`0x${body.slice(i * 64, (i + 1) * 64)}`);
  if (word(0) > 1n || word(2) >= 1n << 16n || word(3) >= 1n << 40n) throw new Error("non-canonical ABI return");
  return {
    flagged: word(0) === 1n,
    latestReportId: `0x${body.slice(64, 128).toLowerCase()}`,
    cloakingDeltaBps: Number(word(2)),
    timestamp: Number(word(3)),
  };
}

// ------------------------------------------------------------------ gateway client
export class VantageClient {
  constructor({ gateway = "http://127.0.0.1:8080", apiKey, fetchImpl = globalThis.fetch } = {}) {
    if (!/^https?:\/\//.test(gateway)) throw new Error("gateway must be an http(s) URL");
    this.gateway = gateway.replace(/\/+$/, "");
    this.headers = { "Content-Type": "application/json", ...(apiKey ? { "X-API-Key": apiKey } : {}) };
    this.fetch = fetchImpl;
  }

  async #json(url, init) {
    const res = await this.fetch(url, { ...init, headers: { ...this.headers, ...(init?.headers ?? {}) } });
    if (!res.ok) throw new Error(`${url} failed: HTTP ${res.status}`);
    return res.json();
  }

  /** 1. Pre-click origin check. */
  check(url, region = "APAC-ID") {
    const q = new URLSearchParams({ url, region });
    return this.#json(`${this.gateway}/v1/check?${q}`, { method: "GET" });
  }

  static preclickAction(v) {
    if (v.verdict === "BLOCKED_CLOAKED_DRAINER") return "block:cloaked_drainer";
    if (v.status_class === "phishing_risk" || v.verdict === "BLOCKED_PHISHING_RISK") return "warn:phishing_risk";
    if (v.blocked) return `block:${String(v.verdict ?? "blocked").toLowerCase()}`;
    if (v.verdict === "UNKNOWN_UNSCANNED") return "allow:unscanned";
    return "allow";
  }

  /** 2. Pre-sign firewall for one EIP-1193 request. */
  guardRpc({ method, params = [], origin, region = "APAC-ID", id = 1 }) {
    return this.#json(`${this.gateway}/v1/rpc`, {
      method: "POST",
      body: JSON.stringify({ id, method, params, origin, region }),
    });
  }

  /** 3. On-chain verification on chain 945. */
  async isDomainFlagged(domainOrUrl, { chainRpc = CHAIN_945_RPC, registry = REGISTRY_ADDRESS } = {}) {
    const hash = domainHash(domainOrUrl);
    const res = await this.fetch(chainRpc, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "eth_call",
        params: [{ to: registry.toLowerCase(), data: encodeIsDomainFlagged(hash) }, "latest"],
      }),
    });
    const body = await res.json();
    if (!res.ok || typeof body?.result !== "string") throw new Error(`eth_call failed: ${JSON.stringify(body)}`);
    return { domainHash: hash, ...decodeIsDomainFlagged(body.result) };
  }
}

/**
 * Wrap an EIP-1193 provider (window.ethereum or an EIP-6963 announced provider): signing requests
 * are checked by Vantage first and rejected with ProviderRpcError { code: -32000 } when blocked.
 */
export function wrapProvider(provider, client, { origin = globalThis.location?.origin, region = "APAC-ID" } = {}) {
  return {
    ...provider,
    async request(args) {
      if (SIGNING_METHODS.has(args?.method)) {
        const verdict = await client.guardRpc({ method: args.method, params: args.params ?? [], origin, region });
        if (verdict.blocked || verdict.error?.code === -32000) {
          const err = new Error(verdict.error?.message ?? "Blocked by Vantage Pre-Click Guard");
          err.code = -32000;
          err.data = { reasons: verdict.reasons ?? [] };
          throw err;
        }
      }
      return provider.request(args);
    },
  };
}

// ------------------------------------------------------------------ CLI
const isMain = typeof process !== "undefined" && process.argv?.[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, "/"));
if (isMain) {
  const url = process.argv.slice(2).find((a) => !a.startsWith("--")) ?? "https://metamask-airdrop.example/claim";
  const client = new VantageClient({ gateway: process.env.VANTAGE_GATEWAY_URL, apiKey: process.env.VANTAGE_API_KEY });
  const verdict = await client.check(url);
  console.log(`[1] /v1/check ${url} -> ${verdict.verdict} (${VantageClient.preclickAction(verdict)})`);
  const wallet = { request: async () => "0xsigned" };
  const guarded = wrapProvider(wallet, client, { origin: url });
  try {
    await guarded.request({
      method: "eth_signTypedData_v4",
      params: [
        "0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",
        {
          primaryType: "PermitSingle",
          domain: { name: "Permit2", verifyingContract: "0x000000000022d473030f116ddee9f6b43ac78ba3" },
          message: {
            details: { token: "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", amount: "1461501637330902918203684832716283019655932542975" },
            spender: "0xbad0000000000000000000000000000000000bad",
          },
        },
      ],
    });
    console.log("[2] /v1/rpc unlimited Permit2 -> allowed");
  } catch (err) {
    console.log(`[2] /v1/rpc unlimited Permit2 -> rejected with EIP-1193 code ${err.code}: ${err.message}`);
  }
  const hash = domainHash(url);
  console.log(`[3] domainHash(${normalizeDomain(url)}) = ${hash}\n    isDomainFlagged calldata = ${encodeIsDomainFlagged(hash)}`);
  if (process.argv.includes("--chain")) {
    const onchain = await client.isDomainFlagged(url);
    console.log(`    chain 945 ${REGISTRY_ADDRESS}: flagged=${onchain.flagged} delta_bps=${onchain.cloakingDeltaBps}`);
  }
}
