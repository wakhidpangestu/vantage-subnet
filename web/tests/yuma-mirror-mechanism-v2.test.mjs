import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  applyReserveBurn,
  computeCollusionClusters,
  computeCohortMirror,
  detectionSkill,
  normalizeWeightUnits,
  normaliseU16Vector,
  QUALITY_EMISSION_TARGET,
  RESERVE_BURN_UID,
  FALSE_POSITIVE_TRUST_PENALTY,
  WEIGHT_UNITS,
} from "../src/lib/yuma-mirror.ts";

// Same inputs as the Rust (include_str!) and Python engines; expected values are the Rust output.
const root = new URL("../../tests/fixtures/", import.meta.url);
const inputs = JSON.parse(readFileSync(fileURLToPath(new URL("mechanism_parity_inputs.json", root)), "utf8"));
const golden = JSON.parse(readFileSync(fileURLToPath(new URL("mechanism_parity_expected.json", root)), "utf8"));

const num = (v) => (v === "NaN" ? NaN : v === "Infinity" ? Infinity : v === "-Infinity" ? -Infinity : Number(v));
const scoreMap = (raw) => Object.fromEntries(Object.entries(raw).map(([k, v]) => [Number(k), num(v)]));
const unitMap = (raw) => Object.fromEntries(Object.entries(raw).map(([k, v]) => [String(k), v]));

test("constants mirror Python and Rust", () => {
  assert.equal(QUALITY_EMISSION_TARGET, golden.constants.quality_emission_target);
  assert.equal(RESERVE_BURN_UID, golden.constants.reserve_burn_uid);
  assert.equal(FALSE_POSITIVE_TRUST_PENALTY, golden.constants.false_positive_trust_penalty);
  assert.equal(WEIGHT_UNITS, golden.constants.weight_units);
});

test("detection skill matches Rust exactly", () => {
  assert.deepEqual(inputs.skill_cases.map((c) => detectionSkill(...c)), golden.detection_skill);
});

test("quality-floored reserve burn matches Rust unit for unit", () => {
  inputs.burn_cases.forEach((c, i) => {
    const out = applyReserveBurn(scoreMap(c.ema), {
      burnUid: c.burn_uid,
      target: c.target,
      anyHardGatePass: c.any_pass,
    });
    const want = golden.burn[i];
    assert.deepEqual(unitMap(out.units), want.units, c.name);
    assert.equal(Object.values(out.units).reduce((a, b) => a + b, 0), WEIGHT_UNITS);
    assert.equal(out.reserveBurnShare, want.reserve_burn_share, c.name);
    assert.equal(out.minerShare, want.miner_share, c.name);
    assert.equal(out.topMinerScore, want.top_miner_score, c.name);
    assert.equal(out.triggered, want.triggered, c.name);
  });
});

test("fixed-point units and u16 vectors match Rust with deterministic tie-breaks", () => {
  inputs.unit_cases.forEach((c, i) => {
    const units = normalizeWeightUnits(scoreMap(c.scores));
    const want = golden.units[i];
    assert.deepEqual(unitMap(units), want.units, c.name);
    const ordered = Object.keys(units)
      .map(Number)
      .sort((a, b) => a - b)
      .map((u) => units[u] / WEIGHT_UNITS);
    assert.deepEqual(normaliseU16Vector(ordered), want.u16_weights, c.name);
  });
});

test("cross-prefix collusion clusters match Rust and spare honest structural consensus", () => {
  inputs.observation_cases.forEach((c, i) => {
    const cohort = c.observations.map((o) => ({
      uid: o.uid,
      label: `uid-${o.uid}`,
      region: o.region ?? "",
      asnTier: o.asn_tier ?? "residential",
      ipPrefixHash: o.ip_prefix_hash ?? "",
      domHash: o.dom_hash ?? "",
      correctness: o.correctness,
      geoScore: o.geo_score,
      discoveryNovelty: o.discovery_novelty,
      evidenceQuality: 1.0,
      latencyMs: o.latency_ms,
      maxLatencyMs: 12000,
      evidenceValid: true,
      canaryPassed: true,
      statusClass: "ok",
      falsePositive: o.false_positive === true,
      baselineDomHash: o.baseline_dom_hash,
      volatileMarkup: o.volatile_markup === true,
      witnessDigest: o.witness_digest,
    }));
    assert.deepEqual(computeCollusionClusters(cohort), golden.observations[i].clusters, c.name);
  });
});

test("false-positive spammer is crushed below an honest miner in the mirror", () => {
  const base = {
    region: "APAC-ID",
    asnTier: "residential",
    domHash: "",
    geoScore: 0.95,
    discoveryNovelty: 0.8,
    evidenceQuality: 1.0,
    latencyMs: 1200,
    maxLatencyMs: 12000,
    evidenceValid: true,
    canaryPassed: true,
    statusClass: "ok",
  };
  const [honest, spammer] = computeCohortMirror([
    { ...base, uid: 1, label: "honest", ipPrefixHash: "pA", correctness: 0.9 },
    { ...base, uid: 2, label: "spammer", ipPrefixHash: "pB", correctness: 0.95, falsePositive: true },
  ]);
  assert.ok(spammer.rawScore < honest.rawScore * 0.5);
  assert.ok(spammer.yumaWeight < 0.1);
});
