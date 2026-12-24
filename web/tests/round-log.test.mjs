import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { recomputeWeights, weightsMatch } from "../src/lib/round-log.ts";

const fixture = new URL("../../tests/fixtures/public_round_logs.json", import.meta.url);
const logs = JSON.parse(readFileSync(fileURLToPath(fixture), "utf8"));

test("the browser reproduces every weight the Python validator wrote", () => {
  assert.equal(logs.length, 60);
  for (const log of logs) assert.deepEqual(recomputeWeights(log), log.weights, `epoch ${log.epoch}`);

  // Rounds the live validator published under version 1.
  const live = new URL("../../tests/fixtures/live_round_logs.json", import.meta.url);
  const rounds = JSON.parse(readFileSync(fileURLToPath(live), "utf8"));
  assert.equal(rounds.length, 8);
  for (const log of rounds) assert.deepEqual(recomputeWeights(log), log.weights, `epoch ${log.epoch}`);
});

test("an edited weight or an edited observation is caught", () => {
  const log = logs.find((l) => Object.values(l.weights).filter((w) => w > 0).length > 2);
  const [a, b] = Object.keys(log.weights).filter((uid) => log.weights[uid] > 0);
  const forged = { ...log.weights, [a]: log.weights[a] + 0.000001, [b]: log.weights[b] - 0.000001 };
  assert.equal(weightsMatch(forged, recomputeWeights(log)), false);
  assert.equal(weightsMatch({ ...log.weights, 99: 0.1 }, recomputeWeights(log)), false);
  assert.throws(() => recomputeWeights({ ...log, schema: "vantage-round-log/9" }), /Unsupported/);
});
