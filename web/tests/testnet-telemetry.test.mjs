import test from "node:test";
import assert from "node:assert/strict";
import {
  EVM_CHAIN_ID,
  FINNEY_NETUID,
  REGISTRY_CONTRACT_ADDRESS,
  fetchTestnetStatus,
} from "../src/lib/testnet-telemetry.mjs";

test("fetchTestnetStatus parses live Finney NetUID 682 and EVM Chain 945 RPC payloads", async () => {
  const result = await fetchTestnetStatus({
    fetchImpl: async (url) => {
      const target = String(url);
      if (target.includes("finney")) {
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            result: {
              number: "0x837a2b",
              parentHash: "0x" + "11".repeat(32),
            },
          }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify([
          { jsonrpc: "2.0", id: 1, result: "0x837a30" },
          { jsonrpc: "2.0", id: 2, result: "0x6080604052" },
          {
            jsonrpc: "2.0",
            id: 3,
            result: "0x" + "0".repeat(63) + "2",
          },
          {
            jsonrpc: "2.0",
            id: 4,
            result: "0x" + "0".repeat(63) + "1",
          },
          {
            jsonrpc: "2.0",
            id: 5,
            result: "0x" + "0".repeat(63) + "1",
          },
        ]),
        { status: 200 },
      );
    },
  });

  assert.equal(result.finney.reachable, true);
  assert.equal(result.finney.netuid, FINNEY_NETUID);
  assert.equal(result.finney.blockNumber, 0x837a2b);
  assert.equal(result.evm.reachable, true);
  assert.equal(result.evm.chainId, EVM_CHAIN_ID);
  assert.equal(result.evm.registryAddress, REGISTRY_CONTRACT_ADDRESS);
  assert.equal(result.evm.blockNumber, 0x837a30);
  assert.equal(result.evm.contractDeployed, true);
  assert.equal(result.evm.attesterCount, 2);
  assert.equal(result.evm.quorumThreshold, 1);
  assert.equal(result.evm.sampleReportFlagged, true);
});

test("fetchTestnetStatus fails safely to offline metadata without throwing when RPCs fail", async () => {
  const result = await fetchTestnetStatus({
    fetchImpl: async () => {
      throw new Error("network timeout");
    },
  });

  assert.equal(result.finney.reachable, false);
  assert.equal(result.finney.blockNumber, null);
  assert.equal(result.evm.reachable, false);
  assert.equal(result.evm.contractDeployed, false);
  assert.equal(result.evm.attesterCount, null);
});
