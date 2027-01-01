import test from "node:test";
import assert from "node:assert/strict";
import {
  clearSubnetStatusCache,
  getFinneyExplorerUrl,
  getSubnetStatus,
} from "../src/lib/testnet-telemetry.mjs";
import { encodeSs58Address } from "../src/lib/finney-metagraph.mjs";
import {
  buildThreatTree,
  computeThreatLeaf,
  encodeVerifyThreatCall,
  keccak256Hex,
  verifyThreatProof,
} from "../src/lib/threat-merkle.mjs";
import { parseWorkbenchTabParam } from "../src/lib/workbench-tabs.mjs";

test("getSubnetStatus streams live Finney NetUID 682, Chain 945, recent rounds, and honest offline state", async () => {
  clearSubnetStatusCache();

  // Case 1: RPCs + gateway + rounds all fail -> honest offline mode (no stale Dec 15 8664964 fallback)
  const offline = await getSubnetStatus({
    bypassCache: true,
    env: {},
    fetchImpl: async () => {
      throw new Error("RPC unavailable");
    },
  });
  assert.equal(offline.statusMode, "offline");
  assert.equal(offline.netuid, 682);
  assert.equal(offline.blockNumber, null);
  assert.equal(offline.epoch, null);
  assert.equal(offline.minersCount, 0);
  assert.equal(offline.metagraph.reachable, false);
  assert.deepEqual(offline.metagraph.neurons, []);
  assert.equal(offline.recentRounds.reachable, false);
  assert.deepEqual(offline.recentRounds.rounds, []);

  // Case 2: Live Finney + Chain 945 v3 + recent rounds index parsed without stale fallback
  const epochHex = "0".repeat(62) + "1d"; // 29
  const rootHex = "aa".repeat(32);
  const leafCountHex = "0".repeat(63) + "4";
  const tsHex = "0".repeat(56) + "69000001";
  const signersHex = "0".repeat(63) + "2";
  const revokedHex = "0".repeat(64);
  const publisherHex = "0".repeat(24) + "11".repeat(20);
  const latestRootResult =
    "0x" + epochHex + rootHex + leafCountHex + tsHex + signersHex + revokedHex + publisherHex;

  const live = await getSubnetStatus({
    bypassCache: true,
    env: {},
    gatewayBase: "https://gw.example.test",
    fetchImpl: async (url) => {
      const target = String(url);
      if (target.includes("finney")) {
        return new Response(
          JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            result: { number: "0x861641", parentHash: "0x" + "22".repeat(32) },
          }),
          { status: 200 },
        );
      }
      if (target.endsWith("/rounds/index.json")) {
        return new Response(
          JSON.stringify({
            netuid: 682,
            rounds: [
              {
                epoch: 633,
                file: "epoch-000633.json",
                sha256: "bb".repeat(32),
                metagraph_block: 8786476,
                observations: 2,
                weights: { "0": 0.645676, "6": 0.18371, "7": 0.170614 },
                recomputes: true,
              },
            ],
          }),
          { status: 200 },
        );
      }
      if (target.endsWith("/v1/telemetry")) {
        return new Response("", { status: 503 });
      }
      return new Response(
        JSON.stringify([
          { jsonrpc: "2.0", id: 1, result: "0x861645" },
          { jsonrpc: "2.0", id: 2, result: "0x6080" },
          { jsonrpc: "2.0", id: 3, result: "0x" + "0".repeat(63) + "3" },
          { jsonrpc: "2.0", id: 4, result: "0x" + "0".repeat(63) + "2" },
          { jsonrpc: "2.0", id: 5, result: "0x" + "0".repeat(63) + "1" },
          { jsonrpc: "2.0", id: 6, result: "0x" + epochHex },
          { jsonrpc: "2.0", id: 7, result: latestRootResult },
          { jsonrpc: "2.0", id: 8, result: "0x" + "0".repeat(64) },
        ]),
        { status: 200 },
      );
    },
  });

  assert.equal(live.statusMode, "live_finney_rpc");
  assert.equal(live.blockNumber, 0x861641);
  assert.equal(live.epoch, 633);
  assert.equal(live.recentRounds.reachable, true);
  assert.equal(live.recentRounds.rounds[0].file, "epoch-000633.json");
  assert.equal(live.evm.latestEpoch, 29);
  assert.equal(live.evm.paused, false);
  assert.equal(live.evm.latestRoot.root, "0x" + rootHex);
  assert.equal(live.evm.latestRoot.leafCount, 4);
  assert.equal(live.evm.latestRoot.signers, 2);
  assert.equal(live.explorerUrl, getFinneyExplorerUrl(0x861641));

  // Case 3: Live gateway omits engine -> engine stays null (never falsely defaulted to vantage-rs)
  const gwNoEngine = await getSubnetStatus({
    bypassCache: true,
    env: { VANTAGE_GATEWAY_URL: "https://gw.example.test" },
    fetchImpl: async (url) => {
      const target = String(url);
      if (target.endsWith("/v1/telemetry")) {
        return new Response(
          JSON.stringify({
            miners: [{ uid: 0, weight: 0.64 }, { uid: 6, weight: 0.36, region: "APAC-ID" }],
            epoch: 642,
            block_number: 8787441,
          }),
          { status: 200 },
        );
      }
      throw new Error("RPC unavailable");
    },
  });
  assert.equal(gwNoEngine.statusMode, "live_gateway");
  assert.equal(gwNoEngine.gateway.reachable, true);
  assert.equal(gwNoEngine.gateway.engine, null);
  assert.equal(gwNoEngine.minersCount, 2);
  assert.equal(gwNoEngine.metagraph.neurons.length, 2);
  assert.equal(gwNoEngine.explorerUrl, getFinneyExplorerUrl(8787441));
});

test("encodeSs58Address encodes 32-byte Substrate pubkeys deterministically", () => {
  const zeros = new Uint8Array(32);
  const addr = encodeSs58Address(zeros);
  assert.equal(addr, "5C4hrfjw9DjXZTzV3MwzrrAr9P1MJhSrvWGWqi1eSuyUpnhM");
});

test("threat-merkle matches VantageThreatRegistry v3 OZ StandardMerkleTree parity", () => {
  const d1 = keccak256Hex("arb-airdrop-claim.example");
  assert.equal(d1, "0xb7f5fef665275a98dc6692aa554917ecf7d650a5a4a65ef51860b17a7110374c");

  const c1 = keccak256Hex("pres1");
  const l1 = computeThreatLeaf({
    domainHash: d1,
    presentationCommitment: c1,
    region: "LATAM-BR",
    verdict: 3,
    epoch: 28,
  });
  assert.equal(l1, "0xd1590ec06c8b4a97018c3d5dc78d2238b7930dda986cc9f2eb7f9338e59f13fa");

  const d2 = keccak256Hex("blur-rewards-v2.app");
  const c2 = keccak256Hex("pres2");
  const l2 = computeThreatLeaf({
    domainHash: d2,
    presentationCommitment: c2,
    region: "EU-DE",
    verdict: 3,
    epoch: 28,
  });

  const tree = buildThreatTree([l1, l2]);
  assert.equal(tree.root, "0x045ae10ef80107240af1d7e59a47cfb21eaa28c90df8d7a2dea4af2cf2b48705");

  const proof = tree.getProof(l1);
  assert.equal(verifyThreatProof(tree.root, l1, proof), true);
  assert.equal(verifyThreatProof(tree.root, l2, proof), false);

  const calldata = encodeVerifyThreatCall({
    epoch: 28,
    domainHash: d1,
    presentationCommitment: c1,
    region: "LATAM-BR",
    verdict: 3,
    proof,
  });
  assert.ok(calldata.startsWith("0x98c6f7d9"));
});

test("parseWorkbenchTabParam routes guard, telemetry, simulator, and inspector deterministically", () => {
  assert.equal(parseWorkbenchTabParam("guard"), "guard");
  assert.equal(parseWorkbenchTabParam("rpc-guard"), "guard");
  assert.equal(parseWorkbenchTabParam("telemetry"), "telemetry");
  assert.equal(parseWorkbenchTabParam("simulator"), "simulator");
  assert.equal(parseWorkbenchTabParam("yuma"), "simulator");
  assert.equal(parseWorkbenchTabParam("inspector"), "inspector");
  assert.equal(parseWorkbenchTabParam(null), "inspector");
  assert.equal(parseWorkbenchTabParam("unknown"), "inspector");
});
