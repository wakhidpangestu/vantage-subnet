import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  CONTRACT_SOURCE_URL,
  EVM_CHAIN_ID,
  EVM_EXPLORER_URL,
  FINNEY_EXPLORER_ROOT_URL,
  FINNEY_EXPLORER_URL,
  FINNEY_NETUID,
  REGISTRY_CONTRACT_ADDRESS,
  fetchTestnetStatus,
  getFinneyExplorerUrl,
} from "../src/lib/testnet-telemetry.mjs";

const SRC_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../src");

function collectSourceFiles(dir) {
  const files = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...collectSourceFiles(fullPath));
    } else if (entry.isFile()) {
      files.push(fullPath);
    }
  }
  return files;
}

test("fetchTestnetStatus parses live Finney NetUID 682 and EVM Chain 945 RPC payloads", async () => {
  const result = await fetchTestnetStatus({
    includeMetagraph: false,
    fetchImpl: async (url) => {
      const target = String(url);
      if (target.includes("finney")) {
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            result: {
              number: "0x861641",
              parentHash: "0x" + "11".repeat(32),
            },
          }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify([
          { jsonrpc: "2.0", id: 1, result: "0x861645" },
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
  assert.equal(result.finney.blockNumber, 0x861641);
  assert.equal(result.evm.reachable, true);
  assert.equal(result.evm.chainId, EVM_CHAIN_ID);
  assert.equal(result.evm.registryAddress, REGISTRY_CONTRACT_ADDRESS);
  assert.equal(result.evm.blockNumber, 0x861645);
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

test("web/src contains zero dead explorer URLs and uses live Polkadot.js Finney & GitHub contract links", () => {
  const bannedHosts = [
    "testnet.taostats.io",
    "test.taostats.io",
    "evm-testscan.dev.opentensor.ai",
    "evm.taostats.io",
  ];

  const sourceFiles = collectSourceFiles(SRC_DIR);
  assert.ok(sourceFiles.length > 0, "expected source files under web/src");

  for (const filePath of sourceFiles) {
    const content = fs.readFileSync(filePath, "utf8");
    for (const host of bannedHosts) {
      assert.equal(
        content.includes(host),
        false,
        `Found dead explorer host "${host}" in ${path.relative(SRC_DIR, filePath)}`,
      );
    }
  }

  assert.equal(FINNEY_EXPLORER_URL, FINNEY_EXPLORER_ROOT_URL);
  assert.equal(getFinneyExplorerUrl(null), FINNEY_EXPLORER_ROOT_URL);
  assert.equal(
    getFinneyExplorerUrl(8787546),
    "https://polkadot.js.org/apps/?rpc=wss%3A%2F%2Ftest.finney.opentensor.ai%3A443#/explorer/query/8787546",
  );
  assert.equal(
    CONTRACT_SOURCE_URL,
    "https://github.com/wakhidpangestu/vantage-subnet/blob/main/contracts/src/VantageThreatRegistry.sol",
  );
  assert.equal(EVM_EXPLORER_URL, CONTRACT_SOURCE_URL);
});

test("public UI components and pages leak zero local/dev endpoints or raw env vars", () => {
  const publicUiDirs = [
    path.join(SRC_DIR, "components"),
    path.join(SRC_DIR, "app"),
  ];
  const bannedStrings = [
    "127.0.0.1",
    "localhost",
    "$VANTAGE_",
    "VANTAGE_VALIDATOR_STATE_PATH",
    "VANTAGE_DISABLE_SYNTHETIC_FALLBACK",
    "Dec 15 snapshot",
  ];

  for (const dir of publicUiDirs) {
    const files = collectSourceFiles(dir);
    assert.ok(files.length > 0, `expected files under ${dir}`);
    for (const filePath of files) {
      const content = fs.readFileSync(filePath, "utf8");
      for (const banned of bannedStrings) {
        assert.equal(
          content.includes(banned),
          false,
          `Found banned/stale string "${banned}" in ${path.relative(SRC_DIR, filePath)}`,
        );
      }
    }
  }
});
