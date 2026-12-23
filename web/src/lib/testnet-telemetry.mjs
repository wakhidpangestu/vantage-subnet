export const DEFAULT_FINNEY_RPC_URL = "https://test.finney.opentensor.ai";
export const DEFAULT_EVM_RPC_URL = "https://test.chain.opentensor.ai";
export const REGISTRY_CONTRACT_ADDRESS = "0x29dDEa8952Fc0D5426DC68ED738139c0d7e3944F";
export const FINNEY_NETUID = 682;
export const EVM_CHAIN_ID = 945;
export const FINNEY_EXPLORER_BASE_URL =
  "https://polkadot.js.org/apps/?rpc=wss%3A%2F%2Ftest.finney.opentensor.ai%3A443#/explorer/query/";
export const FINNEY_EXPLORER_URL = `${FINNEY_EXPLORER_BASE_URL}8664964`;
export const CONTRACT_SOURCE_URL =
  "https://github.com/wakhidpangestu/vantage-subnet/blob/main/contracts/src/VantageThreatRegistry.sol";
export const EVM_EXPLORER_URL = CONTRACT_SOURCE_URL;

/**
 * Returns a dynamic Polkadot.js Finney Explorer URL for a given block number,
 * falling back to the verified NetUID 682 snapshot block 8664964.
 * @param {number | null | undefined} blockNumber
 */
export function getFinneyExplorerUrl(blockNumber) {
  const valid =
    typeof blockNumber === "number" && Number.isSafeInteger(blockNumber) && blockNumber > 0
      ? blockNumber
      : 8664964;
  return `${FINNEY_EXPLORER_BASE_URL}${valid}`;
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

export const VERIFIED_NETUID_682_SNAPSHOT = Object.freeze({
  netuid: FINNEY_NETUID,
  subnetName: "Vantage",
  network: "Finney Testnet",
  blockNumber: 8664964,
  lastStep: 8664943,
  validatorBlock: 8664978,
  epoch: 44,
  neuronCount: 8,
  distinctColdkeys: 6,
  distinctHotkeys: 8,
  crv3RevealRound: 34841493,
  crv3RevealPending: false,
  crv3RevealedRound: 34841493,
  extrinsicId: "8664541-0006",
  crv3CommitExtrinsics: ["8664293-0009", "8664432-0006", "8664541-0006"],
  revealBlocks: [8664588, 8664589],
  revealedExtrinsicId: "8616333-0008",
  incentivesU16: [5581, 0, 0, 0, 54267, 0, 5474, 211],
  mechanismV2Live: {
    liquidAlphaOn: true,
    commitRevealPeriod: 1,
    yumaVersion: 3,
    weightsVersion: 2010,
    canaryChallengesTotal: 9,
    reserveBurnSettledShare: 0.085161,
    epoch43ReserveBurnFallback: 0.80332,
  },
  activeGateway: "https://48-193-41-41.sslip.io",
  foundryTestsPassed: 77,
  foundryTestsTotal: 77,
  explorerUrl: FINNEY_EXPLORER_URL,
  registryAddress: REGISTRY_CONTRACT_ADDRESS,
  registryExplorerUrl: EVM_EXPLORER_URL,
  sampleAnchoredDomain: "arb-airdrop-claim.example",
  sampleDomainHash: `0x${SAMPLE_DOMAIN_HASH}`,
  sampleReportId: "0xc76db7c292ecfdbeb926da484726c11fcdfff194736786e541c684dee4c7bc2d",
  sampleDeployTx: "0xfff052a7e15f0dcc532a4d4091a5e1dece5f2d0277e7fd2b53b4d010cb142f6f",
  sampleAnchorTx: "0x88a91eb8e8a29023514c5ff1654ec7c2a18ad635be8f9422a0e56334bdc63e85",
  neurons: [
    { uid: 0, role: "Validator #1 + Reserve Burn UID 0 (Mechanism v2)", region: "APAC-SG", asnTier: "datacenter", validatorPermit: true, hotkeyPrefix: "5FqQGQrk", weight: 0.085159, incentive: 0.085161, dividends: 1.0, emissionAlpha: 160.1710 },
    { uid: 1, role: "Validator #2 (historical)", region: "EU-GB", asnTier: "datacenter", validatorPermit: true, hotkeyPrefix: "5GqHkNaz", weight: 0.0, incentive: 0.0, legacyInactive: true },
    { uid: 2, role: "Legacy APAC-ID Miner", region: "APAC-ID", asnTier: "residential", validatorPermit: false, hotkeyPrefix: "5HDku9dz", weight: 0.0, incentive: 0.0, legacyInactive: true },
    { uid: 3, role: "Legacy EU-DE Miner", region: "EU-DE", asnTier: "residential", validatorPermit: false, hotkeyPrefix: "5HgBmYKm", weight: 0.0, incentive: 0.0, legacyInactive: true },
    { uid: 4, role: "APAC-ID Residential CGNAT Miner (1.0x via vantage relay, AS142319)", region: "APAC-ID", asnTier: "residential", validatorPermit: true, hotkeyPrefix: "5FvErcTz", egressIp: "103.26.188.5", weight: 0.828069, incentive: 0.828061, emissionAlpha: 122.2236 },
    { uid: 5, role: "Legacy US-DC Canary Adversary", region: "US-DC", asnTier: "datacenter", validatorPermit: false, hotkeyPrefix: "5G6ttbtw", weight: 0.0, incentive: 0.0, legacyInactive: true },
    { uid: 6, role: "APAC-ID Azure Indonesia Miner (0.25x AS8075, independent coldkey)", region: "APAC-ID", asnTier: "datacenter", validatorPermit: true, hotkeyPrefix: "5ELXZ6Tu", axon: "48.193.41.41:8091", weight: 0.083536, incentive: 0.083528, emissionAlpha: 12.3296 },
    { uid: 7, role: "APAC-SG Azure HK Miner (0.25x AS8075, independent coldkey)", region: "APAC-SG", asnTier: "datacenter", validatorPermit: true, hotkeyPrefix: "5DRmpwMA", axon: "20.205.40.66:8092", weight: 0.003236, incentive: 0.003220, emissionAlpha: 0.4774 },
  ],
});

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
 * Queries public read-only Finney (NetUID 682) and Subtensor EVM (Chain 945) RPCs.
 * Never throws; returns explicit reachable booleans so UI stays honest on RPC timeouts.
 * @param {{ env?: NodeJS.ProcessEnv; fetchImpl?: typeof fetch; timeoutMs?: number }} [options]
 */
export async function fetchTestnetStatus(options = {}) {
  const env = options.env || process.env;
  const fetchImpl = options.fetchImpl || fetch;
  const timeoutMs = options.timeoutMs ?? 3500;

  const finneyRpcUrl = (env.VANTAGE_FINNEY_RPC_URL || DEFAULT_FINNEY_RPC_URL).trim();
  const evmRpcUrl = (env.VANTAGE_EVM_TESTNET_RPC_URL || DEFAULT_EVM_RPC_URL).trim();
  const registryTarget = REGISTRY_CONTRACT_ADDRESS.toLowerCase();

  const [finneyRes, evmRes] = await Promise.allSettled([
    fetchImpl(finneyRpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "chain_getHeader", params: [] }),
      cache: "no-store",
      signal: AbortSignal.timeout(timeoutMs),
    }),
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

  let finney = {
    reachable: false,
    network: "Finney Testnet",
    netuid: FINNEY_NETUID,
    rpcUrl: finneyRpcUrl,
    blockNumber: /** @type {number | null} */ (null),
    parentHash: /** @type {string | null} */ (null),
  };

  if (finneyRes.status === "fulfilled" && finneyRes.value.ok) {
    try {
      const json = await finneyRes.value.json();
      const header = json && typeof json === "object" ? json.result : null;
      const blockNumber = parseHexInt(header?.number);
      if (blockNumber !== null) {
        finney = {
          reachable: true,
          network: "Finney Testnet",
          netuid: FINNEY_NETUID,
          rpcUrl: finneyRpcUrl,
          blockNumber,
          parentHash: typeof header?.parentHash === "string" ? header.parentHash : null,
        };
      }
    } catch {
      // Malformed JSON keeps reachable: false
    }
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
 * Queries optional configured gateway telemetry (when VANTAGE_GATEWAY_URL / VANTAGE_API_BASE is set),
 * live Finney NetUID 682 + Chain 945 RPC, and provides the verified NetUID 682 snapshot fallback.
 * `gateway.reachable` stays false while the gateway is down so the UI can say so.
 * @param {{ env?: NodeJS.ProcessEnv; fetchImpl?: typeof fetch; timeoutMs?: number; bypassCache?: boolean }} [options]
 */
export async function getSubnetStatus(options = {}) {
  const canUseCache = !options.bypassCache && !options.fetchImpl && !options.env;
  if (canUseCache && cachedSubnetStatus && Date.now() < cachedSubnetStatus.expiresAt) {
    return cachedSubnetStatus.value;
  }

  const env = options.env || process.env;
  const fetchImpl = options.fetchImpl || fetch;
  const timeoutMs = options.timeoutMs ?? 3000;

  const gatewayBaseRaw =
    env.VANTAGE_API_BASE?.trim() ||
    env.VANTAGE_GATEWAY_URL?.trim() ||
    env.VANTAGE_API_URL?.trim() ||
    "";
  const gatewayBase = gatewayBaseRaw ? gatewayBaseRaw.replace(/\/+$/, "") : "";

  const testnetPromise = fetchTestnetStatus({ env, fetchImpl, timeoutMs });
  const gatewayPromise = gatewayBase
    ? fetchImpl(`${gatewayBase}/v1/telemetry`, {
        method: "GET",
        headers: env.VANTAGE_API_KEY ? { "x-api-key": env.VANTAGE_API_KEY } : {},
        cache: "no-store",
        signal: AbortSignal.timeout(Math.min(timeoutMs, 2500)),
      })
    : Promise.resolve(null);

  const [testnet, gwRes] = await Promise.all([testnetPromise, gatewayPromise.catch(() => null)]);

  let gateway = {
    configured: Boolean(gatewayBase),
    reachable: false,
    engine: /** @type {string | null} */ (null),
    minerCount: /** @type {number | null} */ (null),
    epoch: /** @type {number | null} */ (null),
    blockNumber: /** @type {number | null} */ (null),
  };

  if (gwRes && gwRes.ok) {
    try {
      const gwData = await gwRes.json();
      if (
        gwData &&
        typeof gwData === "object" &&
        gwData.gateway_reachable !== false &&
        gwData.execution_mode !== "offline_replay"
      ) {
        const miners = Array.isArray(gwData.miners) ? gwData.miners : [];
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
        };
      }
    } catch {
      // Ignore malformed gateway payload
    }
  }

  const blockNumber =
    gateway.blockNumber ??
    (testnet.finney.reachable && testnet.finney.blockNumber !== null
      ? testnet.finney.blockNumber
      : VERIFIED_NETUID_682_SNAPSHOT.blockNumber);

  const epoch =
    gateway.epoch ??
    (testnet.evm.latestEpoch !== null && testnet.evm.latestEpoch > 0
      ? testnet.evm.latestEpoch
      : VERIFIED_NETUID_682_SNAPSHOT.epoch);

  const minersCount = gateway.minerCount ?? VERIFIED_NETUID_682_SNAPSHOT.neuronCount;

  const statusMode = gateway.reachable
    ? "live_gateway"
    : testnet.finney.reachable || testnet.evm.reachable
      ? "live_finney_rpc"
      : "verified_snapshot";

  const value = {
    checkedAt: testnet.checkedAt,
    cacheTtlSec: Math.round(SUBNET_STATUS_CACHE_TTL_MS / 1000),
    statusMode,
    netuid: FINNEY_NETUID,
    blockNumber,
    epoch,
    minersCount,
    explorerUrl: getFinneyExplorerUrl(blockNumber),
    registryExplorerUrl: EVM_EXPLORER_URL,
    finney: testnet.finney,
    evm: testnet.evm,
    gateway,
    snapshot: VERIFIED_NETUID_682_SNAPSHOT,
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
