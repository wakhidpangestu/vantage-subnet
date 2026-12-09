export const DEFAULT_FINNEY_RPC_URL = "https://test.finney.opentensor.ai";
export const DEFAULT_EVM_RPC_URL = "https://test.chain.opentensor.ai";
export const REGISTRY_CONTRACT_ADDRESS = "0x44B01f2A29Ad7a0c7396686bBD56aB25c3346C42";
export const FINNEY_NETUID = 682;
export const EVM_CHAIN_ID = 945;

// Verified 4-byte Keccak selectors from VantageThreatRegistry.sol
const SELECTOR_ATTESTER_COUNT = "0x1481103f";
const SELECTOR_QUORUM_THRESHOLD = "0x7b7a91dd";
const SAMPLE_DOMAIN_HASH =
  "b7f5fef665275a98dc6692aa554917ecf7d650a5a4a65ef51860b17a7110374c";
const CALLDATA_SAMPLE_IS_FLAGGED = `0x91b644e7${SAMPLE_DOMAIN_HASH}`;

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
 * @returns {number | null}
 */
function parseUintWord(hex) {
  if (typeof hex !== "string" || !hex.startsWith("0x") || hex.length < 66) return null;
  const word = hex.slice(2, 66);
  const parsed = Number.parseInt(word, 16);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

/**
 * @param {unknown} hex
 * @returns {boolean | null}
 */
function parseBoolFirstWord(hex) {
  if (typeof hex !== "string" || !hex.startsWith("0x") || hex.length < 66) return null;
  return BigInt(`0x${hex.slice(2, 66)}`) !== BigInt(0);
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
        {
          jsonrpc: "2.0",
          id: 2,
          method: "eth_getCode",
          params: [REGISTRY_CONTRACT_ADDRESS.toLowerCase(), "latest"],
        },
        {
          jsonrpc: "2.0",
          id: 3,
          method: "eth_call",
          params: [{ to: REGISTRY_CONTRACT_ADDRESS.toLowerCase(), data: SELECTOR_ATTESTER_COUNT }, "latest"],
        },
        {
          jsonrpc: "2.0",
          id: 4,
          method: "eth_call",
          params: [{ to: REGISTRY_CONTRACT_ADDRESS.toLowerCase(), data: SELECTOR_QUORUM_THRESHOLD }, "latest"],
        },
        {
          jsonrpc: "2.0",
          id: 5,
          method: "eth_call",
          params: [{ to: REGISTRY_CONTRACT_ADDRESS.toLowerCase(), data: CALLDATA_SAMPLE_IS_FLAGGED }, "latest"],
        },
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
          sampleReportFlagged: parseBoolFirstWord(byId.get(5)),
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
