import { DEFAULT_FINNEY_RPC, fetchFinneyMetagraph } from "./finney-metagraph.mjs";

export const DEFAULT_FINNEY_RPC_URL = DEFAULT_FINNEY_RPC;
export const DEFAULT_EVM_RPC_URL = "https://test.chain.opentensor.ai";
export const DEFAULT_PUBLIC_GATEWAY_URL = "https://48-193-41-41.sslip.io";
export const REGISTRY_CONTRACT_ADDRESS = "0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F";
export const FINNEY_NETUID = 682;
export const EVM_CHAIN_ID = 945;
export const FINNEY_EXPLORER_BASE_URL =
  "https://polkadot.js.org/apps/?rpc=wss%3A%2F%2Ftest.finney.opentensor.ai%3A443#/explorer/query/";
export const FINNEY_EXPLORER_ROOT_URL =
  "https://polkadot.js.org/apps/?rpc=wss%3A%2F%2Ftest.finney.opentensor.ai%3A443#/explorer";
export const FINNEY_EXPLORER_URL = FINNEY_EXPLORER_ROOT_URL;
export const CONTRACT_SOURCE_URL =
  "https://github.com/wakhidpangestu/vantage-subnet/blob/main/contracts/src/VantageThreatRegistry.sol";
export const EVM_EXPLORER_URL = CONTRACT_SOURCE_URL;

/**
 * Returns a dynamic Polkadot.js Finney Explorer URL for a given block number,
 * or the live Finney explorer root when no block number has been observed yet.
 * @param {number | null | undefined} blockNumber
 */
export function getFinneyExplorerUrl(blockNumber) {
  if (typeof blockNumber === "number" && Number.isSafeInteger(blockNumber) && blockNumber > 0) {
    return `${FINNEY_EXPLORER_BASE_URL}${blockNumber}`;
  }
  return FINNEY_EXPLORER_ROOT_URL;
}

// Verified 4-byte Keccak selectors from VantageThreatRegistry.sol (v2 + v3)
const SELECTOR_ATTESTER_COUNT = "0x1481103f";
const SELECTOR_QUORUM_THRESHOLD = "0x7b7a91dd";
const SAMPLE_DOMAIN_HASH =
  "b7f5fef665275a98dc6692aa554917ecf7d650a5a4a65ef51860b17a7110374c";
const CALLDATA_SAMPLE_IS_FLAGGED = `0x91b644e7${SAMPLE_DOMAIN_HASH}`;
const SELECTOR_LATEST_EPOCH = "0x9cb118bf";
const SELECTOR_LATEST_ROOT = "0xd7b0fef1";
const SELECTOR_PAUSED = "0x5c975abb";

export const SUBNET_STATUS_CACHE_TTL_MS = 30_000;

/** @type {{ expiresAt: number; value: unknown } | null} */
let cachedSubnetStatus = null;

/**
 * @param {unknown} hex
 * @returns {number | null}
 */
function parseHexInt(hex) {
  if (typeof hex !== "string" || !hex.startsWith("0x")) return null;
  if (hex === "0x") return 0;
  const parsed = Number.parseInt(hex, 16);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

/**
 * @param {unknown} hex
 * @param {number} [wordIndex]
 * @returns {number | null}
 */
function parseUintWord(hex, wordIndex = 0) {
  if (typeof hex !== "string" || !hex.startsWith("0x")) return null;
  const start = 2 + wordIndex * 64;
  if (hex.length < start + 64) return null;
  const word = hex.slice(start, start + 64);
  const parsed = Number.parseInt(word, 16);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

/**
 * @param {unknown} hex
 * @param {number} [wordIndex]
 * @returns {boolean | null}
 */
function parseBoolWord(hex, wordIndex = 0) {
  if (typeof hex !== "string" || !hex.startsWith("0x")) return null;
  const start = 2 + wordIndex * 64;
  if (hex.length < start + 64) return null;
  return BigInt(`0x${hex.slice(start, start + 64)}`) !== BigInt(0);
}

/**
 * @param {unknown} hex
 * @param {number} [wordIndex]
 * @returns {string | null}
 */
function parseBytes32Word(hex, wordIndex = 0) {
  if (typeof hex !== "string" || !hex.startsWith("0x")) return null;
  const start = 2 + wordIndex * 64;
  if (hex.length < start + 64) return null;
  return `0x${hex.slice(start, start + 64).toLowerCase()}`;
}

/**
 * @param {unknown} hex
 * @param {number} [wordIndex]
 * @returns {string | null}
 */
function parseAddressWord(hex, wordIndex = 0) {
  if (typeof hex !== "string" || !hex.startsWith("0x")) return null;
  const start = 2 + wordIndex * 64;
  if (hex.length < start + 64) return null;
  return `0x${hex.slice(start + 24, start + 64).toLowerCase()}`;
}

/**
 * @param {unknown} hex
 */
function parseLatestRootTuple(hex) {
  if (typeof hex !== "string" || !hex.startsWith("0x") || hex.length < 2 + 7 * 64) {
    return null;
  }
  const epoch = parseUintWord(hex, 0);
  const root = parseBytes32Word(hex, 1);
  const leafCount = parseUintWord(hex, 2);
  const publishedAt = parseUintWord(hex, 3);
  const signers = parseUintWord(hex, 4);
  const revoked = parseBoolWord(hex, 5);
  const publisher = parseAddressWord(hex, 6);
  if (epoch === null || !root) return null;
  return {
    epoch,
    root,
    leafCount: leafCount ?? 0,
    publishedAt: publishedAt ?? 0,
    signers: signers ?? 0,
    revoked: Boolean(revoked),
    publisher: publisher ?? "0x0000000000000000000000000000000000000000",
  };
}

/**
 * Queries public read-only Finney (NetUID 682 header + live SCALE metagraph) and Subtensor EVM (Chain 945) RPCs.
 * Never throws; returns explicit reachable booleans so UI stays honest on RPC timeouts.
 * @param {{ env?: NodeJS.ProcessEnv; fetchImpl?: typeof fetch; timeoutMs?: number; includeMetagraph?: boolean }} [options]
 */
export async function fetchTestnetStatus(options = {}) {
  const env = options.env || process.env;
  const fetchImpl = options.fetchImpl || fetch;
  const timeoutMs = options.timeoutMs ?? 4500;
  const includeMetagraph = options.includeMetagraph ?? true;

  const finneyRpcUrl = (env.VANTAGE_FINNEY_RPC_URL || DEFAULT_FINNEY_RPC_URL).trim();
  const evmRpcUrl = (env.VANTAGE_EVM_TESTNET_RPC_URL || DEFAULT_EVM_RPC_URL).trim();
  const registryTarget = REGISTRY_CONTRACT_ADDRESS.toLowerCase();

  const [finneyRes, metagraphRes, evmRes] = await Promise.allSettled([
    fetchImpl(finneyRpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "chain_getHeader", params: [] }),
      cache: "no-store",
      signal: AbortSignal.timeout(timeoutMs),
    }),
    includeMetagraph
      ? fetchFinneyMetagraph({ rpcUrl: finneyRpcUrl, fetchImpl, timeoutMs })
      : Promise.resolve(null),
    fetchImpl(evmRpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify([
        { jsonrpc: "2.0", id: 1, method: "eth_blockNumber", params: [] },
        { jsonrpc: "2.0", id: 2, method: "eth_getCode", params: [registryTarget, "latest"] },
        { jsonrpc: "2.0", id: 3, method: "eth_call", params: [{ to: registryTarget, data: SELECTOR_ATTESTER_COUNT }, "latest"] },
        { jsonrpc: "2.0", id: 4, method: "eth_call", params: [{ to: registryTarget, data: SELECTOR_QUORUM_THRESHOLD }, "latest"] },
        { jsonrpc: "2.0", id: 5, method: "eth_call", params: [{ to: registryTarget, data: CALLDATA_SAMPLE_IS_FLAGGED }, "latest"] },
        { jsonrpc: "2.0", id: 6, method: "eth_call", params: [{ to: registryTarget, data: SELECTOR_LATEST_EPOCH }, "latest"] },
        { jsonrpc: "2.0", id: 7, method: "eth_call", params: [{ to: registryTarget, data: SELECTOR_LATEST_ROOT }, "latest"] },
        { jsonrpc: "2.0", id: 8, method: "eth_call", params: [{ to: registryTarget, data: SELECTOR_PAUSED }, "latest"] },
      ]),
      cache: "no-store",
      signal: AbortSignal.timeout(timeoutMs),
    }),
  ]);

  const metagraph = metagraphRes.status === "fulfilled" ? metagraphRes.value : null;

  let finney = {
    reachable: false,
    network: "Finney Testnet",
    netuid: FINNEY_NETUID,
    rpcUrl: finneyRpcUrl,
    blockNumber: /** @type {number | null} */ (null),
    parentHash: /** @type {string | null} */ (null),
    metagraph: /** @type {ReturnType<typeof import("./finney-metagraph.mjs").decodeFinneyMetagraphHex>} */ (
      null
    ),
  };

  if (finneyRes.status === "fulfilled" && finneyRes.value.ok) {
    try {
      const json = await finneyRes.value.json();
      const header = json && typeof json === "object" ? json.result : null;
      const blockNumber = parseHexInt(header?.number) ?? metagraph?.blockNumber ?? null;
      if (blockNumber !== null) {
        finney = {
          reachable: true,
          network: "Finney Testnet",
          netuid: FINNEY_NETUID,
          rpcUrl: finneyRpcUrl,
          blockNumber,
          parentHash: typeof header?.parentHash === "string" ? header.parentHash : null,
          metagraph,
        };
      }
    } catch {
      // Malformed JSON keeps reachable: false unless metagraph succeeded
    }
  }
  if (!finney.reachable && metagraph) {
    finney = {
      reachable: true,
      network: "Finney Testnet",
      netuid: FINNEY_NETUID,
      rpcUrl: finneyRpcUrl,
      blockNumber: metagraph.blockNumber,
      parentHash: null,
      metagraph,
    };
  }

  let evm = {
    reachable: false,
    chainId: EVM_CHAIN_ID,
    network: "Subtensor EVM Testnet",
    rpcUrl: evmRpcUrl,
    blockNumber: /** @type {number | null} */ (null),
    registryAddress: REGISTRY_CONTRACT_ADDRESS,
    contractDeployed: false,
    attesterCount: /** @type {number | null} */ (null),
    quorumThreshold: /** @type {number | null} */ (null),
    sampleReportFlagged: /** @type {boolean | null} */ (null),
    latestEpoch: /** @type {number | null} */ (null),
    paused: /** @type {boolean | null} */ (null),
    latestRoot: /** @type {ReturnType<typeof parseLatestRootTuple>} */ (null),
  };

  if (evmRes.status === "fulfilled" && evmRes.value.ok) {
    try {
      const batch = await evmRes.value.json();
      const rows = Array.isArray(batch) ? batch : [batch];
      const byId = new Map();
      for (const row of rows) {
        if (row && typeof row === "object" && typeof row.id === "number") {
          byId.set(row.id, row.result);
        }
      }
      const blockNumber = parseHexInt(byId.get(1));
      const code = byId.get(2);
      const contractDeployed = typeof code === "string" && code.startsWith("0x") && code.length > 2;
      if (blockNumber !== null) {
        evm = {
          reachable: true,
          chainId: EVM_CHAIN_ID,
          network: "Subtensor EVM Testnet",
          rpcUrl: evmRpcUrl,
          blockNumber,
          registryAddress: REGISTRY_CONTRACT_ADDRESS,
          contractDeployed,
          attesterCount: parseUintWord(byId.get(3)),
          quorumThreshold: parseUintWord(byId.get(4)),
          sampleReportFlagged: parseBoolWord(byId.get(5)),
          latestEpoch: parseUintWord(byId.get(6)),
          paused: parseBoolWord(byId.get(8)),
          latestRoot: parseLatestRootTuple(byId.get(7)),
        };
      }
    } catch {
      // Malformed JSON keeps reachable: false
    }
  }

  return {
    checkedAt: new Date().toISOString(),
    finney,
    evm,
  };
}

/**
 * Merges Finney metagraph neurons with live gateway miner telemetry so UI surfaces receive
 * live hotkeys, coldkeys, axons, weights, incentives, regions, and ASN tiers without stale mocks.
 * @param {any} metagraph
 * @param {any[]} gatewayMiners
 * @param {Record<string, unknown> | null} gatewayWeights
 */
function mergeLiveNeurons(metagraph, gatewayMiners, gatewayWeights) {
  const gwByUid = new Map();
  for (const m of gatewayMiners) {
    if (m && typeof m === "object" && typeof m.uid === "number") {
      gwByUid.set(m.uid, m);
    }
  }

  const baseNeurons = Array.isArray(metagraph?.neurons) ? metagraph.neurons : [];
  if (baseNeurons.length > 0) {
    return baseNeurons.map((n) => {
      const gw = gwByUid.get(n.uid);
      const gwWeight =
        gw && typeof gw.weight === "number"
          ? gw.weight
          : gatewayWeights && typeof gatewayWeights[String(n.uid)] === "number"
            ? Number(gatewayWeights[String(n.uid)])
            : null;
      const role = n.uid === 0
        ? "Validator #1 + Reserve Burn UID 0"
        : gw?.region
          ? `${gw.region} ${gw.asn_tier || "miner"}`
          : n.validatorPermit
            ? "Validator"
            : n.axon
              ? "Active Miner"
              : "Registered UID";
      return {
        uid: n.uid,
        role,
        hotkey: n.hotkey,
        hotkeyPrefix: n.hotkeyPrefix,
        coldkey: n.coldkey,
        coldkeyPrefix: n.coldkeyPrefix,
        axon: n.axon,
        active: n.active,
        validatorPermit: n.validatorPermit,
        lastUpdate: n.lastUpdate,
        incentiveU16: n.incentiveU16,
        incentive: n.incentive,
        dividend: n.dividend,
        consensus: n.consensus,
        emissionAlpha: n.emissionAlpha,
        weight: gwWeight ?? n.weight,
        region: typeof gw?.region === "string" ? gw.region : "unobserved",
        asnTier: typeof gw?.asn_tier === "string" ? gw.asn_tier : "unobserved",
        latencyMs: typeof gw?.latency_ms === "number" ? gw.latency_ms : null,
        hardGatePassed: typeof gw?.hard_gate_passed === "boolean" ? gw.hard_gate_passed : null,
        canaryPassed: typeof gw?.canary_passed === "boolean" ? gw.canary_passed : null,
        ipPrefixHash: typeof gw?.ip_prefix_hash === "string" ? gw.ip_prefix_hash : null,
        statusClass: typeof gw?.status_class === "string" ? gw.status_class : n.active ? "ok" : "offline",
        networkWitness: gw?.network_witness ?? null,
      };
    });
  }

  return gatewayMiners
    .filter((m) => m && typeof m === "object" && typeof m.uid === "number")
    .map((m) => ({
      uid: m.uid,
      role: m.uid === 0 ? "Validator #1 + Reserve Burn UID 0" : `${m.region || "unobserved"} miner`,
      hotkey: null,
      hotkeyPrefix: `UID-${m.uid}`,
      coldkey: null,
      coldkeyPrefix: null,
      axon: m.network_witness?.axon_observed_ip ?? null,
      active: m.status_class !== "offline",
      validatorPermit: m.uid === 0,
      lastUpdate: null,
      incentiveU16: null,
      incentive: typeof m.weight === "number" ? m.weight : 0,
      dividend: m.uid === 0 ? 1 : 0,
      consensus: null,
      emissionAlpha: null,
      weight:
        typeof m.weight === "number"
          ? m.weight
          : gatewayWeights && typeof gatewayWeights[String(m.uid)] === "number"
            ? Number(gatewayWeights[String(m.uid)])
            : 0,
      region: typeof m.region === "string" ? m.region : "unobserved",
      asnTier: typeof m.asn_tier === "string" ? m.asn_tier : "unobserved",
      latencyMs: typeof m.latency_ms === "number" ? m.latency_ms : null,
      hardGatePassed: typeof m.hard_gate_passed === "boolean" ? m.hard_gate_passed : null,
      canaryPassed: typeof m.canary_passed === "boolean" ? m.canary_passed : null,
      ipPrefixHash: typeof m.ip_prefix_hash === "string" ? m.ip_prefix_hash : null,
      statusClass: typeof m.status_class === "string" ? m.status_class : "unknown",
      networkWitness: m.network_witness ?? null,
    }));
}

/**
 * Streams live Finney NetUID 682 metagraph neurons, weights, Chain 945 EVM state,
 * optional live gateway telemetry, and recent round logs into /api/subnet-status and /verify.
 * Never falls back to stale historical blocks; reports honest live timestamps and reachability.
 * @param {{ env?: NodeJS.ProcessEnv; fetchImpl?: typeof fetch; timeoutMs?: number; bypassCache?: boolean; gatewayBase?: string | null }} [options]
 */
export async function getSubnetStatus(options = {}) {
  const canUseCache =
    !options.bypassCache && !options.fetchImpl && !options.env && options.gatewayBase === undefined;
  if (canUseCache && cachedSubnetStatus && Date.now() < cachedSubnetStatus.expiresAt) {
    return cachedSubnetStatus.value;
  }

  const env = options.env || process.env;
  const fetchImpl = options.fetchImpl || fetch;
  const timeoutMs = options.timeoutMs ?? 4500;

  const configuredGateway =
    env.VANTAGE_API_BASE?.trim() ||
    env.VANTAGE_GATEWAY_URL?.trim() ||
    env.VANTAGE_API_URL?.trim() ||
    "";
  const gatewayBaseRaw =
    options.gatewayBase !== undefined
      ? options.gatewayBase || ""
      : configuredGateway || DEFAULT_PUBLIC_GATEWAY_URL;
  const gatewayBase = gatewayBaseRaw ? gatewayBaseRaw.replace(/\/+$/, "") : "";
  const roundsBaseRaw = env.VANTAGE_ROUNDS_URL?.trim() || gatewayBase || DEFAULT_PUBLIC_GATEWAY_URL;
  const roundsBase = roundsBaseRaw ? roundsBaseRaw.replace(/\/+$/, "") : "";

  const testnetPromise = fetchTestnetStatus({ env, fetchImpl, timeoutMs, includeMetagraph: true });
  const gatewayPromise = gatewayBase
    ? fetchImpl(`${gatewayBase}/v1/telemetry`, {
        method: "GET",
        headers: env.VANTAGE_API_KEY ? { "x-api-key": env.VANTAGE_API_KEY } : {},
        cache: "no-store",
        signal: AbortSignal.timeout(Math.min(timeoutMs, 3500)),
      })
    : Promise.resolve(null);
  const roundsPromise = roundsBase
    ? fetchImpl(`${roundsBase}/rounds/index.json`, {
        method: "GET",
        cache: "no-store",
        signal: AbortSignal.timeout(Math.min(timeoutMs, 3500)),
      })
    : Promise.resolve(null);

  const [testnet, gwRes, roundsRes] = await Promise.all([
    testnetPromise,
    gatewayPromise.catch(() => null),
    roundsPromise.catch(() => null),
  ]);

  let gateway = {
    configured: Boolean(gatewayBase),
    reachable: false,
    engine: /** @type {string | null} */ (null),
    minerCount: /** @type {number | null} */ (null),
    epoch: /** @type {number | null} */ (null),
    blockNumber: /** @type {number | null} */ (null),
    fetchedAt: /** @type {string | null} */ (null),
    weights: /** @type {Record<string, number> | null} */ (null),
    mechanism: /** @type {Record<string, unknown> | null} */ (null),
    validatorRuntime: /** @type {Record<string, unknown> | null} */ (null),
  };
  let gatewayMiners = /** @type {any[]} */ ([]);

  if (gwRes && gwRes.ok) {
    try {
      const gwData = await gwRes.json();
      if (
        gwData &&
        typeof gwData === "object" &&
        !Array.isArray(gwData) &&
        gwData.gateway_reachable !== false &&
        gwData.execution_mode !== "offline_replay"
      ) {
        const miners = Array.isArray(gwData.miners) ? gwData.miners : [];
        gatewayMiners = miners;
        const rawWeights =
          gwData.weights && typeof gwData.weights === "object" && !Array.isArray(gwData.weights)
            ? gwData.weights
            : null;
        gateway = {
          configured: true,
          reachable: true,
          engine:
            typeof gwData.engine === "string" && gwData.engine.trim().length > 0
              ? gwData.engine.trim()
              : null,
          minerCount: miners.length > 0 ? miners.length : null,
          epoch: typeof gwData.epoch === "number" ? gwData.epoch : null,
          blockNumber: typeof gwData.block_number === "number" ? gwData.block_number : null,
          fetchedAt: new Date().toISOString(),
          weights: rawWeights,
          mechanism:
            gwData.mechanism && typeof gwData.mechanism === "object" ? gwData.mechanism : null,
          validatorRuntime:
            gwData.validator_runtime && typeof gwData.validator_runtime === "object"
              ? gwData.validator_runtime
              : null,
        };
      }
    } catch {
      // Ignore malformed gateway payload
    }
  }

  let recentRounds = {
    reachable: false,
    fetchedAt: /** @type {string | null} */ (null),
    totalRounds: 0,
    latestEpoch: /** @type {number | null} */ (null),
    rounds: /** @type {any[]} */ ([]),
  };

  if (roundsRes && roundsRes.ok) {
    try {
      const idxData = await roundsRes.json();
      const rawList = Array.isArray(idxData?.rounds) ? idxData.rounds : [];
      if (rawList.length > 0) {
        const newestFirst = [...rawList]
          .filter((r) => r && typeof r === "object" && typeof r.epoch === "number")
          .sort((a, b) => b.epoch - a.epoch);
        recentRounds = {
          reachable: true,
          fetchedAt: new Date().toISOString(),
          totalRounds: newestFirst.length,
          latestEpoch: newestFirst[0]?.epoch ?? null,
          rounds: newestFirst.slice(0, 12),
        };
      }
    } catch {
      // Ignore malformed rounds index payload
    }
  }

  const metagraphRaw = testnet.finney.metagraph;
  const mergedNeurons = mergeLiveNeurons(metagraphRaw, gatewayMiners, gateway.weights);
  const weightsByUid =
    gateway.weights ??
    (mergedNeurons.length > 0
      ? Object.fromEntries(mergedNeurons.map((n) => [String(n.uid), n.weight]))
      : recentRounds.rounds[0]?.weights ?? {});

  const blockNumber =
    gateway.blockNumber ??
    testnet.finney.blockNumber ??
    metagraphRaw?.blockNumber ??
    recentRounds.rounds[0]?.metagraph_block ??
    null;

  const epoch =
    gateway.epoch ??
    recentRounds.latestEpoch ??
    (testnet.evm.latestEpoch !== null && testnet.evm.latestEpoch > 0
      ? testnet.evm.latestEpoch
      : null);

  const minersCount =
    gateway.minerCount ??
    metagraphRaw?.neuronCount ??
    (mergedNeurons.length > 0 ? mergedNeurons.length : 0);

  const statusMode = gateway.reachable
    ? "live_gateway"
    : testnet.finney.reachable || testnet.evm.reachable
      ? "live_finney_rpc"
      : "offline";

  const value = {
    checkedAt: testnet.checkedAt,
    cacheTtlSec: Math.round(SUBNET_STATUS_CACHE_TTL_MS / 1000),
    statusMode,
    netuid: FINNEY_NETUID,
    blockNumber,
    epoch,
    minersCount,
    weights: weightsByUid,
    explorerUrl: getFinneyExplorerUrl(blockNumber),
    registryExplorerUrl: EVM_EXPLORER_URL,
    finney: {
      reachable: testnet.finney.reachable,
      network: testnet.finney.network,
      netuid: testnet.finney.netuid,
      rpcUrl: testnet.finney.rpcUrl,
      blockNumber: testnet.finney.blockNumber,
      parentHash: testnet.finney.parentHash,
    },
    metagraph: {
      reachable: Boolean(metagraphRaw || gateway.reachable),
      source: metagraphRaw ? "finney_state_call" : gateway.reachable ? "gateway" : "unavailable",
      blockNumber: metagraphRaw?.blockNumber ?? blockNumber,
      lastStep: metagraphRaw?.lastStep ?? null,
      neuronCount: metagraphRaw?.neuronCount ?? mergedNeurons.length,
      distinctHotkeys: metagraphRaw?.distinctHotkeys ?? null,
      distinctColdkeys: metagraphRaw?.distinctColdkeys ?? null,
      incentivesU16: metagraphRaw?.incentivesU16 ?? null,
      neurons: mergedNeurons,
    },
    recentRounds,
    evm: testnet.evm,
    gateway,
  };

  if (canUseCache) {
    cachedSubnetStatus = {
      expiresAt: Date.now() + SUBNET_STATUS_CACHE_TTL_MS,
      value,
    };
  }

  return value;
}

export function clearSubnetStatusCache() {
  cachedSubnetStatus = null;
}
