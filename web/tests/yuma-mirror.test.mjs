import test from "node:test";
import assert from "node:assert/strict";
import { computeSybilFactors, UNVERIFIED_PREFIX_BUCKET } from "../src/lib/yuma-mirror.ts";

const miner = (uid, ipPrefixHash, domHash = "dom-a") => ({ uid, ipPrefixHash, domHash });

test("offline yuma mirror buckets missing ipPrefixHash under __unverified_prefix__ (1/k, Python and Rust parity)", () => {
  assert.equal(UNVERIFIED_PREFIX_BUCKET, "__unverified_prefix__");
  const factors = computeSybilFactors([
    miner(0, "prefix-a"),
    miner(1, "prefix-a", "dom-b"),
    miner(2, "prefix-b"),
    miner(3, ""),
    miner(4, "   "),
    miner(5, undefined, ""),
  ]);
  // Shared /24 decays by 1/k even when dom hashes differ.
  assert.equal(factors[0], 0.5);
  assert.equal(factors[1], 0.5);
  assert.equal(factors[2], 1.0);
  // Missing, blank, or absent prefixes are never a free pass: they share one bucket of k = 3.
  assert.equal(factors[3], 1 / 3);
  assert.equal(factors[4], 1 / 3);
  assert.equal(factors[5], 1 / 3);
});
